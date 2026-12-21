#!/usr/bin/env python3
"""Sophos Central API client. READ-ONLY by construction. It sends three kinds of request and no others:
  - the sign-in (a POST to Sophos's token service, which changes nothing);
  - GET requests;
  - Sophos Email's quarantine SEARCH, which Sophos offers only as a POST. It reads and changes nothing. search() allows
    exactly the two search paths in SEARCH_PATHS and refuses any other POST. Release, delete, clawback and download
    are never sent.

Uses one API credential (client ID + secret) created in Sophos Central with the role "Service Principal ReadOnly".
A partner (MSP) credential reaches every customer the partner manages; a customer credential reaches one.
The secret lives in config/alerts.env (encrypted disk, mode 600) like the other secrets and is never shown again.

Each Microsoft 365 tenant is linked to one Sophos customer: automatically when the names match, or as chosen on the
Settings page (state/sophos_map.json). collect() copies that customer's quarantine records and Sophos Central alerts
into the database hourly (exo.py runs it), for message history, reports and alerts.

  sophos.py test      sign in and list what the credential can see
  sophos.py collect   copy quarantine and alerts for every linked tenant now
"""
import datetime as dt, json, logging, os, re, sys, time, urllib.error, urllib.parse, urllib.request
import settings as ST
from m365lib import ROOT, db, iso, load_tenants, parse, utcnow

TOKEN_URL = "https://id.sophos.com/api/v2/oauth2/token"
GLOBAL = "https://api.central.sophos.com"
STATUS_FILE = f"{ROOT}/state/sophos_status.json"
MAP_FILE = f"{ROOT}/state/sophos_map.json"
SEARCH_PATHS = {"quarantine": "/email/v1/quarantine/messages/search",
                "post-delivery": "/email/v1/post-delivery-quarantine/messages/search"}
API_RX = re.compile(r"^https://api-[a-z0-9]{2,12}\.central\.sophos\.com$")
KEEP_DAYS = 30            # what Sophos keeps in quarantine; the first copy backfills this far
log = logging.getLogger("sophos")
_tok = {"value": None, "exp": 0, "cid": None}


class SophosError(Exception):
    pass


def creds(c=None):
    c = c or ST.load()
    return (c.get("SOPHOS_CLIENT_ID") or "").strip(), (c.get("SOPHOS_CLIENT_SECRET") or "").strip()


def configured(c=None):
    cid, sec = creds(c)
    return bool(cid and sec)


def _read(req, timeout=30):
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as ex:
        body = ex.read().decode("utf-8", "replace")[:400]
        try:
            j = json.loads(body)
            body = j.get("message") or j.get("error_description") or j.get("error") or body
        except ValueError:
            pass
        raise SophosError(f"Sophos answered {ex.code}: {body}") from None
    except urllib.error.URLError as ex:
        raise SophosError(f"Could not reach Sophos: {ex.reason}") from None


def token(c=None):
    cid, sec = creds(c)
    if not (cid and sec):
        raise SophosError("No Sophos API credential saved yet.")
    if _tok["value"] and _tok["cid"] == cid and time.time() < _tok["exp"] - 120:
        return _tok["value"]
    data = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": cid, "client_secret": sec,
                                   "scope": "token"}).encode()
    j = _read(urllib.request.Request(TOKEN_URL, data=data, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"}))
    if not j.get("access_token"):
        raise SophosError("Sophos did not return a token: " + str(j.get("errorCode") or j.get("message") or "no reason given"))
    _tok.update(value=j["access_token"], exp=time.time() + int(j.get("expires_in") or 3600), cid=cid)
    return _tok["value"]


def get(url, params=None, headers=None, c=None):
    """The only data call: GET. There is deliberately no post/put/patch/delete here."""
    if params:
        url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
    h = {"Authorization": "Bearer " + token(c), "Accept": "application/json"}
    h.update(headers or {})
    return _read(urllib.request.Request(url, headers=h, method="GET"))


def search(api, stid, kind, body, c=None):
    """Quarantine search. The one POST besides sign-in: allowed only for the fixed search paths, on a Sophos API host."""
    path = SEARCH_PATHS[kind]                       # KeyError for anything else: no other POST is possible
    if not API_RX.match(api or ""):
        raise SophosError(f"Refused: {api!r} is not a Sophos Central API address.")
    h = {"Authorization": "Bearer " + token(c), "Accept": "application/json", "Content-Type": "application/json",
         "X-Tenant-ID": stid}
    return _read(urllib.request.Request(api + path, data=json.dumps(body).encode(), headers=h, method="POST"))


def whoami(c=None):
    return get(GLOBAL + "/whoami/v1", c=c)


def partner_tenants(pid, c=None):
    out, page = [], 1
    while True:
        j = get(GLOBAL + "/partner/v1/tenants", {"page": page, "pageSize": 100, "pageTotal": "true"},
                {"X-Partner-ID": pid}, c=c)
        out += j.get("items") or []
        total = (j.get("pages") or {}).get("total") or 1
        if page >= total or page >= 50:
            return out
        page += 1


def test(c=None):
    """Sign in, see who the credential is and what it reaches. Saves the result (no secrets) for the Settings page."""
    st = {"tested": iso(utcnow()), "ok": False}
    try:
        w = whoami(c)
        st.update(kind=w.get("idType"), id=w.get("id"))
        if w.get("idType") == "partner":
            ts = partner_tenants(w["id"], c)
            st["tenants"] = sorted(({"id": t.get("id"), "name": t.get("name"), "region": t.get("dataRegion"),
                                     "api": t.get("apiHost"), "status": t.get("status")} for t in ts),
                                   key=lambda t: (t["name"] or "").lower())
        elif w.get("idType") == "tenant":
            st["tenants"] = [{"id": w.get("id"), "name": "(this customer)", "api": (w.get("apiHosts") or {}).get("dataRegion")}]
        st["ok"] = True
    except SophosError as ex:
        st["error"] = str(ex)
    save_status(st)
    return st


def save_status(st):
    tmp = STATUS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATUS_FILE)


def status():
    try:
        return json.load(open(STATUS_FILE, encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def forget():
    _tok.update(value=None, exp=0, cid=None)
    try:
        os.remove(STATUS_FILE)
    except OSError:
        pass


# ------------------------------------------------------------------ which Sophos customer is which tenant
SUFFIX = re.compile(r"\b(the|inc|llc|pllc|pc|pa|ltd|limited|co|corp|corporation|company|group|lp|llp)\b")


def norm(name):
    s = re.sub(r"[^a-z0-9 ]", " ", (name or "").lower().replace("&", " and "))
    return " ".join(SUFFIX.sub(" ", s).split()) or " ".join(s.split())


def org_name(conn, tid):
    row = conn.execute("SELECT data FROM snapshots WHERE tenant_id=? AND kind='organization'", (tid,)).fetchone()
    org = json.loads(row[0]) if row else {}
    org = org[0] if isinstance(org, list) and org else (org if isinstance(org, dict) else {})
    return org.get("displayName") or ""


def load_map():
    try:
        return json.load(open(MAP_FILE, encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_map(m):
    tmp = MAP_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(m, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, MAP_FILE)


def link(conn, tid):
    """The Sophos customer for this tenant: {"tenant": {...} or None, "how": "chosen" | "name" | "none" | "off"}."""
    st = status()
    ts = st.get("tenants") or [] if st.get("ok") else []
    chosen = load_map().get(tid)
    if chosen == "none":
        return {"tenant": None, "how": "off"}
    if chosen:
        t = next((t for t in ts if t["id"] == chosen), None)
        return {"tenant": t, "how": "chosen" if t else "none"}
    n = norm(org_name(conn, tid))
    hits = [t for t in ts if n and norm(t.get("name")) == n]
    return {"tenant": hits[0], "how": "name"} if len(hits) == 1 else {"tenant": None, "how": "none"}


# ------------------------------------------------------------------ hourly copy
SCHEMA = """
CREATE TABLE IF NOT EXISTS sophos_quarantine (tenant_id TEXT, id TEXT, kind TEXT, mime_id TEXT, envelope_sender TEXT,
    sender TEXT, recipients TEXT, for_recipient TEXT, subject TEXT, direction TEXT, reason TEXT, reason_detail TEXT,
    product TEXT, client_ip TEXT, sent TEXT, received TEXT, quarantined TEXT, size INTEGER, attachments INTEGER,
    PRIMARY KEY (tenant_id, id, kind));
CREATE INDEX IF NOT EXISTS sq_t_mid ON sophos_quarantine(tenant_id, mime_id);
CREATE INDEX IF NOT EXISTS sq_t_time ON sophos_quarantine(tenant_id, quarantined);
CREATE TABLE IF NOT EXISTS sophos_alerts (tenant_id TEXT, id TEXT, raised TEXT, product TEXT, category TEXT, type TEXT,
    severity TEXT, description TEXT, person TEXT, device TEXT, seen TEXT, data TEXT, PRIMARY KEY (tenant_id, id));
"""


def prepare(conn):
    conn.executescript(SCHEMA)


def zt(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _addr(v):
    if isinstance(v, list):
        return ", ".join(_addr(x) for x in v if x)
    if isinstance(v, dict):
        return v.get("address") or v.get("email") or v.get("name") or ""
    return str(v or "")


def _t(v):
    return (v or "").replace("Z", "")[:19]


def copy_quarantine(conn, tid, st, kind, start, end):
    n, key = 0, None
    for _ in range(400):                            # 400 pages x 100: far more than any customer's 30 days
        body = {"beginDate": zt(start), "endDate": zt(end), "pageSize": 100}
        if key:
            body["pageFromKey"] = key
        j = search(st["api"], st["id"], kind, body)
        for m in j.get("items") or []:
            conn.execute("INSERT OR REPLACE INTO sophos_quarantine VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         (tid, m.get("id"), kind, (m.get("mimeMessageId") or "").strip(), _addr(m.get("envelopeSender")).lower(),
                          _addr(m.get("from")).lower(), _addr(m.get("envelopeRecipients") or m.get("to")).lower(),
                          _addr(m.get("forRecipient")).lower(), m.get("subject") or "", m.get("direction") or "",
                          m.get("reason") or "", _addr(m.get("reasonDetail")), m.get("productType") or "",
                          m.get("clientIp") or "", _t(m.get("sentAt")), _t(m.get("receivedAt")), _t(m.get("quarantinedAt")),
                          int(m.get("sizeInBytes") or 0), int((m.get("attachments") or {}).get("total") or 0)))
            n += 1
        key = (j.get("pages") or {}).get("nextKey")
        if not key or not j.get("items"):
            break
    return n


def copy_alerts(conn, tid, st, start):
    n, key, now = 0, None, iso(utcnow())
    for _ in range(100):
        p = {"pageSize": 100, "from": start.strftime("%Y-%m-%dT%H:%M:%SZ")}
        if key:
            p["pageFromKey"] = key
        if not API_RX.match(st.get("api") or ""):
            raise SophosError("Refused: not a Sophos Central API address.")
        j = get(st["api"] + "/common/v1/alerts", p, {"X-Tenant-ID": st["id"]})
        for x in j.get("items") or []:
            conn.execute("INSERT INTO sophos_alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(tenant_id, id) DO UPDATE SET "
                         "seen=excluded.seen, severity=excluded.severity, description=excluded.description, data=excluded.data",
                         (tid, x.get("id"), _t(x.get("raisedAt")), x.get("product") or "", x.get("category") or "",
                          x.get("type") or "", (x.get("severity") or "").lower(), x.get("description") or "",
                          (x.get("person") or {}).get("name") or "", (x.get("managedAgent") or {}).get("name") or "",
                          now, json.dumps(x)))
            n += 1
        key = (j.get("pages") or {}).get("nextKey")
        if not key or not j.get("items"):
            break
    return n


def collect(conn, tid):
    """Copy quarantine records since the last copy (first time: 30 days) and the current Sophos alerts.
    Records the result as snapshot kind "sophos". Returns the summary dict."""
    prepare(conn)
    lk = link(conn, tid)
    st = lk["tenant"]
    res = {"ok": False, "linked": bool(st), "how": lk["how"], "sophos_name": (st or {}).get("name"), "quarantine": 0,
           "post_delivery": 0, "alerts": 0}
    if not configured() or not st:
        res["error"] = "No Sophos credential saved." if not configured() else "Not linked to a Sophos customer."
    else:
        now = utcnow().replace(microsecond=0)
        try:
            for kind, label in (("quarantine", "quarantine"), ("post-delivery", "post_delivery")):
                ct = "sophos_" + kind
                row = conn.execute("SELECT last_end FROM cursor WHERE tenant_id=? AND content_type=?", (tid, ct)).fetchone()
                start = (parse(row[0]) - dt.timedelta(hours=2)) if row else now - dt.timedelta(days=KEEP_DAYS)
                res[label] = copy_quarantine(conn, tid, st, kind, start, now)
                conn.execute("INSERT INTO cursor VALUES (?,?,?) ON CONFLICT(tenant_id, content_type) DO UPDATE SET "
                             "last_end=excluded.last_end", (tid, ct, iso(now)))
            # Sophos lists the alerts that are still open; anything not seen this time was cleared in Sophos Central
            conn.execute("UPDATE sophos_alerts SET seen=NULL WHERE tenant_id=?", (tid,))
            res["alerts"] = copy_alerts(conn, tid, st, now - dt.timedelta(days=KEEP_DAYS))
            res["ok"] = True
        except SophosError as ex:
            res["error"] = str(ex)
        conn.commit()
    conn.execute("INSERT INTO snapshots (tenant_id, kind, taken, ok, data) VALUES (?,?,?,?,?) ON CONFLICT(tenant_id, kind) "
                 "DO UPDATE SET taken=excluded.taken, ok=excluded.ok, data=excluded.data",
                 (tid, "sophos", iso(utcnow()), 1 if res["ok"] else 0, json.dumps(res)))
    conn.commit()
    return res


def last_copy(conn, tid):
    r = conn.execute("SELECT taken, ok, data FROM snapshots WHERE tenant_id=? AND kind='sophos'", (tid,)).fetchone()
    return ({**json.loads(r["data"]), "taken": r["taken"]} if r else None)


def records_for(conn, tid, mid):
    """Stored Sophos quarantine records for one Internet message ID."""
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE name='sophos_quarantine'").fetchone():
        return []
    ids = {mid, mid.strip("<>"), "<" + mid.strip("<>") + ">"}
    return [dict(r) for r in conn.execute(
        f"SELECT * FROM sophos_quarantine WHERE tenant_id=? AND mime_id IN ({','.join('?' * len(ids))}) ORDER BY quarantined",
        (tid, *ids))]


REASONS = {"spam": "spam", "maliciousUrl": "a dangerous link", "malware": "malware", "domainAnomaly":
           "an unusual or lookalike sender domain", "phishing": "phishing", "impersonation": "impersonation of a known sender",
           "dlp": "a data loss prevention policy", "policy": "a mail policy rule", "suspicious": "suspicious content",
           "virus": "a virus", "bulk": "bulk mail", "authentication": "failed sender checks (SPF, DKIM or DMARC)",
           "blockedSender": "a blocked sender", "contentControl": "a content control rule", "unscannable": "an attachment Sophos could not scan"}


def detail_text(v):
    """Sophos gives the reason detail as JSON text, e.g. {"urls": [...]}: turn it into words."""
    try:
        d = json.loads(v) if isinstance(v, str) and v.strip()[:1] in "{[" else v
    except ValueError:
        return v or ""
    if isinstance(d, dict):
        parts = []
        for k, x in d.items():
            x = ", ".join(map(str, x[:5])) + (f" and {len(x) - 5} more" if len(x) > 5 else "") if isinstance(x, list) else str(x)
            if x:
                parts.append(f'{ {"urls": "links", "attachments": "attachments", "threats": "threats"}.get(k, k)}: {x}')
        return "; ".join(parts)
    return ", ".join(map(str, d)) if isinstance(d, list) else str(d or "")


def reason_text(r):
    return REASONS.get(r or "", r or "an unspecified reason")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "collect":
        logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stdout)
        c = db()
        for t in load_tenants():
            print(t["tenant_id"][:8], json.dumps(collect(c, t["tenant_id"])))
        sys.exit(0)
    r = test()
    print(json.dumps({k: v for k, v in r.items() if k != "tenants"}, indent=1),
          f'\n{len(r.get("tenants") or [])} customer(s):', ", ".join(t["name"] or "?" for t in (r.get("tenants") or [])[:50]))
    sys.exit(0 if r["ok"] else 1)
