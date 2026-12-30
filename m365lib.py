"""Shared pieces for the m365tool dev stack: config, certificate sign-in, HTTP, database."""
import base64, contextlib, datetime as dt, email.utils, functools, hashlib, json, logging, os, re, sqlite3, subprocess, threading, time, uuid, zoneinfo
import urllib.error, urllib.parse, urllib.request

ROOT = "/srv/m365tool"
ENV_FILE = f"{ROOT}/config/tenant.env"
DB_PATH = f"{ROOT}/state/collector.db"
RAW_DIR = f"{ROOT}/raw/audit"
log = logging.getLogger("m365tool")


TENANTS_FILE = f"{ROOT}/config/tenants.json"       # customers connected with the wizard (onboard.py)


def primary_env():
    """config/tenant.env: our own tenant, set up by hand. {} on an install that has none yet."""
    try:
        return dict(l.strip().split("=", 1) for l in open(ENV_FILE) if "=" in l and not l.startswith("#"))
    except FileNotFoundError:
        return {}


def customer_tenants():
    """Every tenant in tenants.json, whatever its state: {tenant_id: {...}}."""
    try:
        with open(TENANTS_FILE, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def load_tenants():
    """Tenants to collect: our own (tenant.env), then each customer the wizard has started. "exchange" and "ai" say
    whether Exchange is read and whether findings may go to the AI analyst; both start off for customers. "premium" is
    Entra ID P1 or better: without it Microsoft gives no sign-in log, last sign-in dates or MFA registration report."""
    env, out = primary_env(), []
    if env.get("TENANT_ID") and env.get("CLIENT_ID"):
        out.append({"tenant_id": env["TENANT_ID"], "client_id": env["CLIENT_ID"],
                    "key": env["CERT_KEY"], "crt": env["CERT_CRT"], "exchange": True, "ai": True, "premium": True})
    for tid, t in customer_tenants().items():
        if t.get("state") == "active" and tid != env.get("TENANT_ID"):
            out.append({"tenant_id": tid, "client_id": t["client_id"], "key": f"{ROOT}/secrets/reader-app.key",
                        "crt": f"{ROOT}/secrets/reader-app.crt", "exchange": bool(t.get("exchange")), "ai": bool(t.get("ai")),
                        "premium": bool(t.get("premium"))})
    return out


def ai_allowed(tid):
    return any(t["tenant_id"] == tid and t["ai"] for t in load_tenants())


def utcnow():
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S")


def parse(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).replace(tzinfo=None)


# ---------------------------------------------------------------- showing times
# Everything is stored in UTC. A dashboard page shows times in the time zone of the browser that asked for it
# (dashboard.py sets it per request); alerts, email, the AI step and the command line use this server's time zone.
_VIEW = threading.local()
OLD_ZONES = {"America/Indianapolis": "America/Indiana/Indianapolis", "America/Fort_Wayne": "America/Indiana/Indianapolis",
             "America/Louisville": "America/Kentucky/Louisville", "America/Buenos_Aires": "America/Argentina/Buenos_Aires",
             "America/Catamarca": "America/Argentina/Catamarca", "America/Cordoba": "America/Argentina/Cordoba",
             "America/Jujuy": "America/Argentina/Jujuy", "America/Mendoza": "America/Argentina/Mendoza",
             "America/Coral_Harbour": "America/Atikokan", "America/Godthab": "America/Nuuk", "Asia/Calcutta": "Asia/Kolkata",
             "Asia/Katmandu": "Asia/Kathmandu", "Asia/Saigon": "Asia/Ho_Chi_Minh", "Asia/Rangoon": "Asia/Yangon",
             "Africa/Asmera": "Africa/Asmara", "Atlantic/Faeroe": "Atlantic/Faroe", "Pacific/Ponape": "Pacific/Pohnpei",
             "Pacific/Truk": "Pacific/Chuuk", "Pacific/Enderbury": "Pacific/Kanton", "Europe/Kiev": "Europe/Kyiv"}


@functools.lru_cache(maxsize=1)
def _zones():
    return zoneinfo.available_timezones()


def set_zone(name):
    """Time zone for everything this thread shows. None or an unknown name: this server's own time zone."""
    name = name if name in _zones() else OLD_ZONES.get(name)
    _VIEW.zone = zoneinfo.ZoneInfo(name) if name in _zones() else None


def zone_name():
    z = getattr(_VIEW, "zone", None)
    return z.key if z else None


@contextlib.contextmanager
def for_storage():
    """Text written now but read later (alert details, AI evidence): UTC on a 24-hour clock, marked UTC, so that
    localize() can turn it into each reader's own time."""
    old = zone_name(), getattr(_VIEW, "plain", False)
    set_zone("UTC")
    _VIEW.plain = True
    try:
        yield
    finally:
        set_zone(old[0])
        _VIEW.plain = old[1]


def _abbr(t):
    n = t.strftime("%Z")
    return n if n[:1].isalpha() else "UTC" + n       # some zones have no letters, only +03


def to_local(s):
    """Stored UTC text -> aware local datetime, or None when it is not a date with a time."""
    if not isinstance(s, str) or not re.match(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d", s):
        return None
    try:
        t = dt.datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
        return (t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)).astimezone(getattr(_VIEW, "zone", None))
    except (ValueError, OverflowError, OSError):
        return None                                  # e.g. 0001-01-01, which means "never" at Microsoft


_CLOCK = {13: "%I %p", 16: "%I:%M %p", 19: "%I:%M:%S %p"}


def show(s, n=19, zone=False):
    """2026-12-30 3:29:28 PM in the viewer's time zone. n is the length to keep of the stored text: 16 leaves out the
    seconds, 13 the minutes, 10 the time. zone=True adds CST. For reading only: sort by the stored value, not by this."""
    t = to_local(s)
    if not t:
        return str(s or "").replace("T", " ")[:n]
    if n == 10 or getattr(_VIEW, "plain", False):
        text = t.strftime("%Y-%m-%d %H:%M:%S")[:n]
    else:
        text = f"{t:%Y-%m-%d} " + t.strftime(_CLOCK[n]).lstrip("0")
    return text + (f" {_abbr(t)}" if zone else "")


def zone_abbr():
    return _abbr(to_local(iso(utcnow())))


@functools.lru_cache(maxsize=100000)
def _day(zone, minute):
    return show(minute, 10)


def local_day(s):
    """The viewer's calendar day for a stored time. Also an SQL function on the dashboard's connection."""
    return _day(zone_name(), s[:16]) if s else s


def local_today():
    return dt.date.fromisoformat(local_day(iso(utcnow())))


def day_range(day):
    """First second of a local day and of the day after it, as stored UTC text. An impossible date matches nothing."""
    try:
        d, z = dt.date.fromisoformat(day), getattr(_VIEW, "zone", None)
        edge = lambda x: iso(dt.datetime.combine(x, dt.time(), tzinfo=z).astimezone(dt.timezone.utc))
        return edge(d), edge(d + dt.timedelta(days=1))
    except (ValueError, OverflowError):
        return "9999", "9999"


_MARKED = re.compile(r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z\b| ?UTC\b|\+00:00)")


def localize(x, exact=False):
    """Convert times inside text, lists and dicts. In running text only times marked as UTC are touched.
    exact=True also keeps fractions of a second, for raw records."""
    if isinstance(x, dict):
        return {k: localize(v, exact) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [localize(v, exact) for v in x]
    if type(x) is not str or len(x) < 16:
        return x

    def one(s):
        s0 = re.sub(r" ?UTC$", "", s)
        if not to_local(s0):
            return s
        out, part = show(s0, 19 if s.count(":") > 1 else 16, True), re.search(r":\d\d(\.\d*[1-9])", s0)
        return re.sub(r"(:\d\d:\d\d)", lambda m: m[1] + part[1], out, count=1) if exact and part else out
    if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|\+00:00)?", x):
        return one(x)
    return _MARKED.sub(lambda m: one(m[0]), x)


def show_mail_date(s):
    """An email's Date header, in the viewer's time zone."""
    try:
        t = email.utils.parsedate_to_datetime(s)
        t = t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
        return show(iso(t.astimezone(dt.timezone.utc)), 19, True)
    except (ValueError, TypeError, OverflowError, AttributeError):
        return s or ""


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Token:
    """App-only token from a certificate (client assertion). Cached until 5 minutes before expiry."""

    def __init__(self, tenant, scope):
        self.t, self.scope, self.value, self.expires = tenant, scope, None, 0

    def get(self):
        if time.time() < self.expires - 300:
            return self.value
        t = self.t
        url = f"https://login.microsoftonline.com/{t['tenant_id']}/oauth2/v2.0/token"
        der = subprocess.run(["openssl", "x509", "-in", t["crt"], "-outform", "DER"],
                             capture_output=True, check=True).stdout
        now = int(time.time())
        h = b64u(json.dumps({"alg": "RS256", "typ": "JWT", "x5t": b64u(hashlib.sha1(der).digest())}).encode())
        p = b64u(json.dumps({"aud": url, "iss": t["client_id"], "sub": t["client_id"], "jti": str(uuid.uuid4()),
                             "nbf": now - 60, "exp": now + 600}).encode())
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", t["key"]], input=f"{h}.{p}".encode(),
                             capture_output=True, check=True).stdout
        data = urllib.parse.urlencode({
            "client_id": t["client_id"], "scope": self.scope, "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": f"{h}.{p}.{b64u(sig)}"}).encode()
        with urllib.request.urlopen(urllib.request.Request(url, data=data), timeout=30) as r:
            j = json.load(r)
        self.value, self.expires = j["access_token"], time.time() + int(j.get("expires_in", 3599))
        return self.value


def http_get(token, url, headers=None, tries=6):
    """GET only. Retries throttling and server errors. Returns (json, response headers)."""
    for attempt in range(tries):
        hdr = {"Authorization": f"Bearer {token.get()}", **(headers or {})}
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=60) as r:
                raw = r.read()
                return (json.loads(raw) if raw.strip()[:1] in (b"{", b"[") else raw.decode()), r.headers
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")[:300]
            if e.code in (429, 500, 502, 503, 504) and attempt < tries - 1:
                wait = int(e.headers.get("Retry-After") or 0) or min(2 ** attempt * 5, 120)
                log.warning("HTTP %s on %s, retry in %ss", e.code, url.split("?")[0], wait)
                time.sleep(wait)
                continue
            if e.code == 401 and attempt < tries - 1:
                token.expires = 0
                continue
            raise RuntimeError(f"HTTP {e.code} {url.split('?')[0]}: {body}")
        except (urllib.error.URLError, TimeoutError):
            if attempt < tries - 1:
                time.sleep(min(2 ** attempt * 5, 120))
                continue
            raise


def graph_all(token, url, headers=None, limit=100000):
    """Follow @odata.nextLink pages."""
    out = []
    while url and len(out) < limit:
        j, _ = http_get(token, url, headers)
        out.extend(j.get("value", []))
        url = j.get("@odata.nextLink")
    return out


SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (tenant_id TEXT PRIMARY KEY, name TEXT, added TEXT);
CREATE TABLE IF NOT EXISTS cursor (tenant_id TEXT, content_type TEXT, last_end TEXT NOT NULL,
    PRIMARY KEY (tenant_id, content_type));
CREATE TABLE IF NOT EXISTS blobs (content_id TEXT PRIMARY KEY, tenant_id TEXT, content_type TEXT,
    content_created TEXT, fetched_at TEXT, records INTEGER, path TEXT);
CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, tenant_id TEXT, content_type TEXT, creation_time TEXT,
    workload TEXT, operation TEXT, user_id TEXT, client_ip TEXT, result_status TEXT, record_type INTEGER,
    raw TEXT);
CREATE INDEX IF NOT EXISTS ev_t_time ON events(tenant_id, creation_time);
CREATE INDEX IF NOT EXISTS ev_t_wl_op ON events(tenant_id, workload, operation);
CREATE INDEX IF NOT EXISTS ev_t_user ON events(tenant_id, user_id);
CREATE INDEX IF NOT EXISTS ev_t_op_time ON events(tenant_id, operation, creation_time);
CREATE TABLE IF NOT EXISTS signins (id TEXT PRIMARY KEY, tenant_id TEXT, created TEXT, upn TEXT, user_id TEXT,
    app TEXT, ip TEXT, city TEXT, country TEXT, error_code INTEGER, failure_reason TEXT, client_app TEXT,
    ca_status TEXT, risk_level TEXT, interactive INTEGER, raw TEXT);
CREATE INDEX IF NOT EXISTS si_t_time ON signins(tenant_id, created);
CREATE INDEX IF NOT EXISTS si_t_user ON signins(tenant_id, user_id);
CREATE TABLE IF NOT EXISTS snapshots (tenant_id TEXT, kind TEXT, taken TEXT, ok INTEGER, data TEXT,
    PRIMARY KEY (tenant_id, kind));
CREATE TABLE IF NOT EXISTS runs (tenant_id TEXT, started TEXT, finished TEXT, blobs_new INTEGER,
    events_new INTEGER, signins_new INTEGER, snapshot INTEGER, ok INTEGER, error TEXT);
"""


def db(readonly=False):
    if readonly:
        c = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, check_same_thread=False)
    else:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        c = sqlite3.connect(DB_PATH)
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
    c.execute("PRAGMA busy_timeout=30000")   # the collector and the Exchange inventory can write at the same time
    c.row_factory = sqlite3.Row
    return c
