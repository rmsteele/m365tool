"""Dashboard sign-in: Microsoft sign-in (OpenID Connect, code flow + PKCE), a user list, server-side sessions.

The "m365tool console" app registration is used for sign-in only. It signs its token request with a certificate
(secrets/console-app.key, never leaves the VM) and asks for openid, profile and email: the token it gets reaches
no tenant data. MFA is Entra's job (Conditional Access); the dashboard never sees a password.

People are matched by tenant ID + object ID, never by email. Sessions live in state/console.db; the browser's
cookie holds only a random 32-byte ID, and only its SHA-256 is stored. Limits: 30 minutes idle, 12 hours total.
Every sign-in, refused sign-in, sign-out and emergency link is written to the audit table.
"""
import base64, hashlib, hmac, json, os, secrets, sqlite3, subprocess, threading, time, urllib.error
import urllib.parse, urllib.request, uuid
from m365lib import ROOT, b64u, iso, primary_env, utcnow

CONF_FILE = f"{ROOT}/config/console.env"
DB_PATH = f"{ROOT}/state/console.db"
REDIRECT_URI = "http://localhost:8443/auth/callback"
COOKIE = "m365s"
IDLE, MAX_AGE = 30 * 60, 12 * 3600
ROLES = ("admin", "tech", "viewer")
ROLE_NAMES = {"admin": "Admin", "tech": "Tech", "viewer": "Customer viewer"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL, object_id TEXT NOT NULL,
    email TEXT, name TEXT, role TEXT NOT NULL CHECK (role IN ('admin','tech','viewer')), scope TEXT NOT NULL DEFAULT '*',
    added TEXT, added_by TEXT, disabled INTEGER NOT NULL DEFAULT 0, last_signin TEXT, UNIQUE (tenant_id, object_id));
CREATE TABLE IF NOT EXISTS sessions (id_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created REAL NOT NULL,
    last_seen REAL NOT NULL, ip TEXT, agent TEXT, csrf TEXT NOT NULL, via TEXT, ended REAL, end_reason TEXT);
CREATE INDEX IF NOT EXISTS ses_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS emergency (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created REAL,
    expires REAL, used REAL);
CREATE TABLE IF NOT EXISTS setup (code_hash TEXT PRIMARY KEY, created REAL, expires REAL, tries INTEGER NOT NULL DEFAULT 0,
    used REAL);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, at TEXT NOT NULL, user_id INTEGER, email TEXT,
    tenant_id TEXT, action TEXT NOT NULL, detail TEXT, ip TEXT);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
"""

_local = threading.local()
_pending, _plock = {}, threading.Lock()      # sign-ins in flight: state -> (nonce, verifier, next, created, setup)


def db():
    if not hasattr(_local, "c"):
        new = not os.path.exists(DB_PATH)
        c = sqlite3.connect(DB_PATH, check_same_thread=False)
        if new:
            os.chmod(DB_PATH, 0o600)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA busy_timeout=10000")
        c.executescript(SCHEMA)
        c.row_factory = sqlite3.Row
        _local.c = c
    return _local.c


def conf():
    c = {}
    if os.path.exists(CONF_FILE):
        with open(CONF_FILE, encoding="utf-8") as f:
            for line in f:
                if "=" in line and not line.lstrip().startswith("#"):
                    k, v = line.split("=", 1)
                    c[k.strip()] = v.strip()
    if not c.get("TENANT_ID"):
        c["TENANT_ID"] = primary_env().get("TENANT_ID", "")
    c.setdefault("CERT_KEY", f"{ROOT}/secrets/console-app.key")
    c.setdefault("CERT_CRT", f"{ROOT}/secrets/console-app.crt")
    return c


def save_conf(updates):
    c = {k: v for k, v in conf().items() if k in ("CLIENT_ID", "TENANT_ID", "CERT_KEY", "CERT_CRT")}
    c.update(updates)
    tmp = CONF_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("# m365tool console sign-in app (\"m365tool console\" registration). Not secret; the key file is.\n")
        for k in ("TENANT_ID", "CLIENT_ID", "CERT_KEY", "CERT_CRT"):
            f.write(f"{k}={c.get(k, '')}\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONF_FILE)


def ready():
    c = conf()
    return bool(c.get("CLIENT_ID") and c.get("TENANT_ID")) and os.path.exists(c["CERT_KEY"])


def audit(action, detail="", user=None, ip=None, email=None, tenant_id=None):
    u = user or {}
    db().execute("INSERT INTO audit (at, user_id, email, tenant_id, action, detail, ip) VALUES (?,?,?,?,?,?,?)",
                 (iso(utcnow()), u.get("id"), email or u.get("email"), tenant_id or u.get("tenant_id"),
                  action, detail[:2000], ip))
    db().commit()


def _h(s):
    return hashlib.sha256(s.encode()).hexdigest()


# ---------- Microsoft sign-in ----------

def start(next_path="/", setup=None):
    """Returns the Microsoft sign-in address for a new sign-in. setup: first-run only, {"conf": ..., "code_hash": ...}."""
    c = setup["conf"] if setup else conf()
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), b64u(secrets.token_bytes(48))
    with _plock:
        now = time.time()
        for k in [k for k, v in _pending.items() if now - v[3] > 600]:
            del _pending[k]
        if len(_pending) > 200:
            _pending.clear()
        _pending[state] = (nonce, verifier, safe_next(next_path), now, setup)
    q = {"client_id": c["CLIENT_ID"], "response_type": "code", "redirect_uri": REDIRECT_URI, "response_mode": "query",
         "scope": "openid profile email", "state": state, "nonce": nonce,
         "code_challenge": b64u(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"}
    return f"https://login.microsoftonline.com/{c['TENANT_ID']}/oauth2/v2.0/authorize?" + urllib.parse.urlencode(q)


def safe_next(p):
    """Only a path on this site: never send someone on to another address after sign-in."""
    p = p or "/"
    if not p.startswith("/") or p.startswith("//") or "\\" in p or p.startswith("/auth/") or p.startswith("/login"):
        return "/"
    return p[:2000]


def _assertion(c, aud):
    der = subprocess.run(["openssl", "x509", "-in", c["CERT_CRT"], "-outform", "DER"], capture_output=True, check=True).stdout
    now = int(time.time())
    h = b64u(json.dumps({"alg": "RS256", "typ": "JWT", "x5t": b64u(hashlib.sha1(der).digest())}).encode())
    p = b64u(json.dumps({"aud": aud, "iss": c["CLIENT_ID"], "sub": c["CLIENT_ID"], "jti": str(uuid.uuid4()),
                         "nbf": now - 60, "exp": now + 600}).encode())
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", c["CERT_KEY"]], input=f"{h}.{p}".encode(),
                         capture_output=True, check=True).stdout
    return f"{h}.{p}.{b64u(sig)}"


def _claims(tok):
    try:
        part = tok.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError):
        return {}


class Refused(Exception):
    """A sign-in that must not go ahead. The message is safe to show."""


def finish(params, ip=None):
    """The callback. Returns the user row. Raises Refused with a message to show."""
    if params.get("error"):
        raise Refused(f"Microsoft did not sign you in: {params.get('error_description', params['error'])[:300]}")
    with _plock:
        p = _pending.pop(params.get("state", ""), None)
    if not p or time.time() - p[3] > 600:
        raise Refused("That sign-in had expired or did not start here. Start again.")
    nonce, verifier, nxt, _, setup = p
    c = setup["conf"] if setup else conf()
    url = f"https://login.microsoftonline.com/{c['TENANT_ID']}/oauth2/v2.0/token"
    data = urllib.parse.urlencode({
        "client_id": c["CLIENT_ID"], "grant_type": "authorization_code", "code": params.get("code", ""),
        "redirect_uri": REDIRECT_URI, "code_verifier": verifier, "scope": "openid profile email",
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": _assertion(c, url)}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data), timeout=30) as r:
            j = json.load(r)
    except urllib.error.HTTPError as ex:
        try:
            d = json.loads(ex.read()).get("error_description", "")
        except Exception:
            d = ""
        raise Refused(f"Microsoft refused the sign-in: {d.splitlines()[0][:300] if d else ex.code}")
    # The ID token came straight from Microsoft's token endpoint over TLS, in exchange for our signed request,
    # so OpenID Connect lets us skip its signature check (Core 3.1.3.7). Every claim is still checked.
    cl = _claims(j.get("id_token", "x.e30.x"))
    tid, now = c["TENANT_ID"], time.time()
    checks = [(cl.get("iss") == f"https://login.microsoftonline.com/{tid}/v2.0", "issuer"),
              (cl.get("aud") == c["CLIENT_ID"], "audience"), (cl.get("tid") == tid, "tenant"),
              (cl.get("nonce") == nonce, "nonce"), (float(cl.get("exp", 0)) > now, "expiry"),
              (abs(now - float(cl.get("iat", 0))) < 600, "issue time"), (bool(cl.get("oid")), "object ID")]
    bad = [n for ok, n in checks if not ok]
    email = cl.get("preferred_username") or cl.get("email") or ""
    if bad:
        audit("signin.refused", f"token check failed: {', '.join(bad)}", ip=ip, email=email, tenant_id=cl.get("tid"))
        raise Refused("The sign-in could not be verified. Start again.")
    if setup:
        claim_first_admin(setup, cl, email, ip)
    u = db().execute("SELECT * FROM users WHERE tenant_id=? AND object_id=?", (cl["tid"], cl["oid"])).fetchone()
    if not u or u["disabled"]:
        audit("signin.refused", "not on the user list" if not u else "user disabled", ip=ip, email=email, tenant_id=cl["tid"])
        raise Refused(f"{email or 'This account'} does not have access to m365tool. Ask an m365tool admin.")
    db().execute("UPDATE users SET email=?, name=?, last_signin=? WHERE id=?",
                 (email or u["email"], cl.get("name") or u["name"], iso(utcnow()), u["id"]))
    db().commit()
    u = dict(db().execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone())
    audit("signin", f"Microsoft sign-in; amr={','.join(cl.get('amr', [])) or 'not sent'}", user=u, ip=ip)
    return u, nxt


# ---------- sessions ----------

def new_session(user, ip=None, agent=None, via="microsoft"):
    sid = secrets.token_urlsafe(32)
    now = time.time()
    db().execute("INSERT INTO sessions (id_hash, user_id, created, last_seen, ip, agent, csrf, via) VALUES (?,?,?,?,?,?,?,?)",
                 (_h(sid), user["id"], now, now, ip, (agent or "")[:300], secrets.token_urlsafe(32), via))
    db().commit()
    return sid


def lookup(sid):
    """The session for a cookie value, or None. Ends sessions past their limits. Updates last_seen once a minute."""
    if not sid or len(sid) > 100:
        return None
    s = db().execute("SELECT s.*, u.email, u.name, u.role, u.scope, u.tenant_id, u.disabled, u.id AS uid FROM sessions s "
                     "JOIN users u ON u.id = s.user_id WHERE s.id_hash=? AND s.ended IS NULL", (_h(sid),)).fetchone()
    if not s:
        return None
    now = time.time()
    reason = "user disabled" if s["disabled"] else "idle" if now - s["last_seen"] > IDLE else \
        "12-hour limit" if now - s["created"] > MAX_AGE else None
    if reason:
        db().execute("UPDATE sessions SET ended=?, end_reason=? WHERE id_hash=?", (now, reason, s["id_hash"]))
        db().commit()
        return None
    if now - s["last_seen"] > 60:
        db().execute("UPDATE sessions SET last_seen=? WHERE id_hash=?", (now, s["id_hash"]))
        db().commit()
    d = dict(s)
    d["id"] = d["uid"]
    return d


def end(sid, reason="signed out"):
    db().execute("UPDATE sessions SET ended=?, end_reason=? WHERE id_hash=? AND ended IS NULL", (time.time(), reason, _h(sid)))
    db().commit()


def end_all(user_id=None, reason="ended by admin"):
    sql = "UPDATE sessions SET ended=?, end_reason=? WHERE ended IS NULL" + (" AND user_id=?" if user_id else "")
    n = db().execute(sql, (time.time(), reason) + ((user_id,) if user_id else ())).rowcount
    db().commit()
    return n


# ---------- first-run setup ----------

SETUP_LIFE, SETUP_TRIES = 3600, 10


def needs_setup():
    """True until someone is an admin. The setup page exists only while this is true."""
    return db().execute("SELECT 1 FROM users WHERE role='admin' AND disabled=0 LIMIT 1").fetchone() is None


def new_setup_code():
    """A one-time code, shown only on the server (service log or users.py setup-code). Voids any earlier code."""
    if not needs_setup():
        raise ValueError("m365tool already has an admin; setup is closed.")
    raw = base64.b32encode(secrets.token_bytes(10)).decode()          # 80 random bits, 16 letters and digits
    code, now = "-".join(raw[i:i + 4] for i in range(0, 16, 4)), time.time()
    db().execute("DELETE FROM setup")
    db().execute("INSERT INTO setup (code_hash, created, expires) VALUES (?,?,?)", (_h(raw), now, now + SETUP_LIFE))
    db().commit()
    return code


def check_setup_code(code, ip=None):
    """Returns the code's hash, or raises Refused. Ten wrong tries void the code."""
    if not needs_setup():
        raise Refused("Setup is closed.")
    h = _h("".join(ch for ch in (code or "").upper() if ch.isalnum()))
    row = db().execute("SELECT * FROM setup WHERE used IS NULL").fetchone()
    if not row or time.time() > row["expires"] or row["tries"] >= SETUP_TRIES:
        raise Refused("There is no setup code to use, or it has expired. Get a new one on the server.")
    if not hmac.compare_digest(h, row["code_hash"]):
        db().execute("UPDATE setup SET tries=tries+1 WHERE code_hash=?", (row["code_hash"],))
        db().commit()
        audit("setup.refused", "wrong setup code", ip=ip)
        raise Refused("That setup code is not right.")
    return h


def claim_first_admin(setup, cl, email, ip):
    """The person who signed in with a valid code becomes the first admin. One transaction, so only one can win."""
    c = db()
    c.execute("BEGIN IMMEDIATE")
    try:
        if not needs_setup():
            raise Refused("Setup is closed: m365tool already has an admin.")
        n = c.execute("UPDATE setup SET used=? WHERE code_hash=? AND used IS NULL AND expires>? AND tries<?",
                      (time.time(), setup["code_hash"], time.time(), SETUP_TRIES)).rowcount
        if n != 1:
            raise Refused("The setup code has expired or was used. Get a new one on the server.")
        c.execute("INSERT INTO users (tenant_id, object_id, email, name, role, scope, added, added_by) VALUES (?,?,?,?,'admin','*',?,'first-run setup') "
                  "ON CONFLICT(tenant_id, object_id) DO UPDATE SET role='admin', disabled=0",
                  (cl["tid"], cl["oid"], email, cl.get("name"), iso(utcnow())))
        save_conf({"CLIENT_ID": setup["conf"]["CLIENT_ID"], "TENANT_ID": setup["conf"]["TENANT_ID"]})
        c.commit()
    except BaseException:
        c.rollback()
        raise
    audit("setup", f"first admin {email}; sign-in app {setup['conf']['CLIENT_ID']}", ip=ip, email=email, tenant_id=cl["tid"])


# ---------- emergency link (from the VM shell only) ----------

def emergency_link(user_id):
    tok = secrets.token_urlsafe(32)
    now = time.time()
    db().execute("INSERT INTO emergency (token_hash, user_id, created, expires) VALUES (?,?,?,?)", (_h(tok), user_id, now, now + 900))
    db().commit()
    return "http://localhost:8443/auth/emergency?t=" + tok


def use_emergency(tok, ip=None):
    row = db().execute("SELECT * FROM emergency WHERE token_hash=?", (_h(tok or ""),)).fetchone()
    now = time.time()
    if not row or row["used"] or now > row["expires"]:
        audit("emergency.refused", "unknown, used or expired link", ip=ip)
        raise Refused("That emergency link is not valid. Links work once, for 15 minutes.")
    db().execute("UPDATE emergency SET used=? WHERE token_hash=?", (now, row["token_hash"]))
    db().commit()
    u = db().execute("SELECT * FROM users WHERE id=? AND disabled=0", (row["user_id"],)).fetchone()
    if not u or u["role"] != "admin":
        raise Refused("That emergency link is not valid.")
    u = dict(u)
    audit("signin.emergency", "one-time emergency link", user=u, ip=ip)
    return u
