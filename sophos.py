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
into the database hourly (exo.py runs it), for message history, reports and alerts. It also copies the email entries
of Sophos's audit log (who released or deleted a quarantined message, and who added allow/block entries), because
Sophos drops a message from the quarantine list once it is released. outcomes() puts the three sources together.

  sophos.py test      sign in and list what the credential can see
  sophos.py collect   copy quarantine and alerts for every linked tenant now
"""
import datetime as dt, json, logging, os, re, sys, time, urllib.error, urllib.parse, urllib.request
import settings as ST
from m365lib import ROOT, db, iso, load_tenants, localize, parse, utcnow

TOKEN_URL = "https://id.sophos.com/api/v2/oauth2/token"
GLOBAL = "https://api.central.sophos.com"
AUDIT_URL = GLOBAL + "/audit/v1/audit-events"      # GET only; Sophos keeps 90 days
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
CREATE TABLE IF NOT EXISTS sophos_audit (tenant_id TEXT, id TEXT, at TEXT, action TEXT, who TEXT, who_type TEXT, ip TEXT,
    detail TEXT, PRIMARY KEY (tenant_id, id));
CREATE INDEX IF NOT EXISTS sa_t_at ON sophos_audit(tenant_id, at);
CREATE TABLE IF NOT EXISTS sophos_alerts (tenant_id TEXT, id TEXT, raised TEXT, product TEXT, category TEXT, type TEXT,
    severity TEXT, description TEXT, person TEXT, device TEXT, seen TEXT, data TEXT, PRIMARY KEY (tenant_id, id));
"""


def prepare(conn):
    conn.executescript(SCHEMA)
    if "gone" not in [r[1] for r in conn.execute("PRAGMA table_info(sophos_quarantine)")]:
        conn.execute("ALTER TABLE sophos_quarantine ADD COLUMN gone TEXT")     # when Sophos stopped listing it


def zt(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _addr(v):
    if isinstance(v, list):
        return ", ".join(_addr(x) for x in v if x)
    if isinstance(v, dict):
        if v.get("localAddress") and v.get("domainAddress"):
            return f'{v["localAddress"]}@{v["domainAddress"]}'
        return v.get("address") or v.get("email") or v.get("name") or ""
    return str(v or "")


def _t(v):
    return (v or "").replace("Z", "")[:19]


def copy_quarantine(conn, tid, st, kind, start, end, sender=None):
    """Copy what Sophos lists as quarantined between start and end (only one sender's mail when given). A stored record
    in that range that Sophos no longer lists has left quarantine: it gets a "gone" time."""
    n, key, seen, done = 0, None, set(), False
    for _ in range(400):                            # 400 pages x 100: far more than any customer's 30 days
        body = {"beginDate": zt(start), "endDate": zt(end), "pageSize": 100}
        if sender:
            body["filter"] = {"fromContains": sender}
        if key:
            body["pageFromKey"] = key
        j = search(st["api"], st["id"], kind, body)
        for m in j.get("items") or []:
            seen.add(m.get("id"))
            conn.execute("INSERT OR REPLACE INTO sophos_quarantine (tenant_id, id, kind, mime_id, envelope_sender, sender, "
                         "recipients, for_recipient, subject, direction, reason, reason_detail, product, client_ip, sent, "
                         "received, quarantined, size, attachments) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         (tid, m.get("id"), kind, (m.get("mimeMessageId") or "").strip(), _addr(m.get("envelopeSender")).lower(),
                          _addr(m.get("from")).lower(), _addr(m.get("envelopeRecipients") or m.get("to")).lower(),
                          _addr(m.get("forRecipient")).lower(), m.get("subject") or "", m.get("direction") or "",
                          m.get("reason") or "", _addr(m.get("reasonDetail")), m.get("productType") or "",
                          m.get("clientIp") or "", _t(m.get("sentAt")), _t(m.get("receivedAt")), _t(m.get("quarantinedAt")),
                          int(m.get("sizeInBytes") or 0), int((m.get("attachments") or {}).get("total") or 0)))
            n += 1
        conn.commit()                               # do not hold the database while waiting for the next page
        key = (j.get("pages") or {}).get("nextKey")
        if not key or not j.get("items"):
            done = True
            break
    if done:
        sql, args = "tenant_id=? AND kind=? AND gone IS NULL AND quarantined>=? AND quarantined<=?", [tid, kind, _t(zt(start)), _t(zt(end))]
        if sender:
            sql, args = sql + " AND sender=?", args + [sender.lower()]
        for (i,) in conn.execute(f"SELECT id FROM sophos_quarantine WHERE {sql}", args).fetchall():
            if i not in seen:
                conn.execute("UPDATE sophos_quarantine SET gone=? WHERE tenant_id=? AND kind=? AND id=?", (iso(utcnow()), tid, kind, i))
        conn.commit()
    return n


def copy_audit(conn, tid, st, start):
    """Email entries of Sophos's audit log: releases, deletions, allow/block entries."""
    n, key = 0, None
    for _ in range(200):
        p = {"startDate": zt(start), "pageSize": 500}
        if key:
            p["pageFromKey"] = key
        j = get(AUDIT_URL, p, {"X-Tenant-ID": st["id"]})
        for x in j.get("items") or []:
            if x.get("itemType") != "xg_email":
                continue
            conn.execute("INSERT OR REPLACE INTO sophos_audit VALUES (?,?,?,?,?,?,?,?)",
                         (tid, x.get("id"), _t(x.get("occurredAt")), x.get("description") or "", (x.get("modifiedBy") or "").lower(),
                          x.get("modifierType") or "", x.get("originIpAddress") or "", x.get("itemModified") or ""))
            n += 1
        conn.commit()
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
                full = conn.execute("SELECT last_end FROM cursor WHERE tenant_id=? AND content_type=?", (tid, ct + "_full")).fetchone()
                sweep = not row or not full or now - parse(full[0]) > dt.timedelta(hours=6)    # re-read all 30 days: what has left?
                start = now - dt.timedelta(days=KEEP_DAYS) if sweep else parse(row[0]) - dt.timedelta(hours=2)
                res[label] = copy_quarantine(conn, tid, st, kind, start, now)
                conn.execute("INSERT INTO cursor VALUES (?,?,?) ON CONFLICT(tenant_id, content_type) DO UPDATE SET "
                             "last_end=excluded.last_end", (tid, ct, iso(now)))
                if sweep:
                    conn.execute("INSERT OR REPLACE INTO cursor VALUES (?,?,?)", (tid, ct + "_full", iso(now)))
                conn.commit()
            try:
                row = conn.execute("SELECT last_end FROM cursor WHERE tenant_id=? AND content_type='sophos_audit'", (tid,)).fetchone()
                res["audit"] = copy_audit(conn, tid, st, parse(row[0]) - dt.timedelta(hours=2) if row else now - dt.timedelta(days=89))
                conn.execute("INSERT OR REPLACE INTO cursor VALUES (?,?,?)", (tid, "sophos_audit", iso(now)))
            except SophosError as ex:                # the quarantine copy is still good without it
                res["audit_error"] = str(ex)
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


def refresh(conn, tid, max_age=600):
    """Copy now when the last copy is old, failed, or was made before this tenant was linked. Returns the last copy."""
    prepare(conn)
    if not configured() or not link(conn, tid)["tenant"]:
        return None
    lc = last_copy(conn, tid)
    if not lc or not lc.get("ok") or "audit" not in lc and "audit_error" not in lc or \
            (utcnow() - parse(lc["taken"])).total_seconds() > max_age:
        collect(conn, tid)
        lc = last_copy(conn, tid)
    return lc


def check_sender(conn, tid, sender, day):
    """Ask Sophos right now what it still holds from one sender around a date, so held/released is current."""
    st = link(conn, tid)["tenant"]
    if st and sender and utcnow() - day < dt.timedelta(days=KEEP_DAYS - 1):
        for kind in SEARCH_PATHS:
            copy_quarantine(conn, tid, st, kind, day - dt.timedelta(days=1), min(utcnow(), day + dt.timedelta(days=7)), sender)


# ------------------------------------------------------------------ what happened to a held message
def _words(s):
    return " ".join((s or "").split()).lower()


def audit_events(conn, tid):
    """The audit log's email entries, parsed: {at, what: release|delete|entry|entry_removed|allow|block, who, messages, addresses}."""
    out = []
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE name='sophos_audit'").fetchone():
        return out
    for r in conn.execute("SELECT at, action, who, who_type, detail FROM sophos_audit WHERE tenant_id=? ORDER BY at", (tid,)):
        act, d = r["action"].upper(), r["detail"]
        ev = {"at": r["at"], "t": parse(r["at"]), "who": r["who"], "own": r["who_type"] == "SELF_SERVICE", "messages": set(), "addresses": set()}
        if "ALLOW_BLOCK" in act:
            ev["what"] = "entry_removed" if re.search(r"DELETE|REMOVE", act) else "entry"
        elif "BANNER_ACTION" in act:
            if "not performed" in d:
                continue
            ev["what"] = "block" if "BLOCK" in act else "allow"
        elif act.startswith("RELEASE"):
            ev["what"] = "release"
        elif act.startswith("DELETE_MESSAGE"):
            ev["what"] = "delete"
        else:
            continue
        if ev["what"] in ("release", "delete"):
            try:
                for m in json.loads(d, strict=False):
                    for rc in re.split(r"[;,\s]+", (m.get("Recipients") or "").lower()):
                        ev["messages"].add((_words(m.get("Subject")), rc))
            except (ValueError, AttributeError, TypeError):
                continue
        else:
            ev["addresses"] = {a.strip("<>.").lower() for a in re.findall(r"[^\s;,<>]+@?[^\s;,<>]*\.[^\s;,<>]+", d)}
        out.append(ev)
    # Sophos does not say whether an entry allows or blocks. It is written together with the release or the deletion.
    acts = [x for x in out if x["what"] in ("release", "delete")]
    for ev in out:
        if ev["what"] == "entry":
            near = [x for x in acts if x["who"] == ev["who"] and abs((x["t"] - ev["t"]).total_seconds()) <= 10]
            if near:
                ev["what"] = "allow" if min(near, key=lambda x: abs((x["t"] - ev["t"]).total_seconds()))["what"] == "release" else "block"
    return out


SLOW = 15 * 60          # Sophos hands mail back within seconds or a few minutes; much longer usually means it was held


def outcomes(events, sender, subject, rows, recs, others=()):
    """What Sophos did with one message, per recipient: a list of {recipient, state, reason, ...}, only for recipients
    where it was held. States: held, released, deleted, expired, left (gone from quarantine, not known how), likely (no Sophos
    record, but it came back much later than normal).
      events  audit_events(); rows  its message trace rows; recs  its sophos_quarantine rows (kind quarantine)
      others  other quarantine records from the same sender, for the reason when Sophos has dropped this one's record"""
    sender, dom, out = (sender or "").lower(), (sender or "").lower().split("@")[-1], []
    inbound = {(r["recipient"] or "").lower() for r in rows}
    by_rc = {}
    for x in recs:
        if x["kind"] == "quarantine":
            by_rc.setdefault(x["for_recipient"] or x["recipients"], x)
    for rc in sorted(set(by_rc) | inbound):
        x = by_rc.get(rc)
        mine = [r for r in rows if (r["recipient"] or "").lower() == rc and r["received"]]
        sent_out = [parse(r["received"][:19]) for r in mine if r["to_ip"]]
        back = [parse(r["received"][:19]) for r in mine if not r["to_ip"] and r["status"] in ("Delivered", "FilteredAsSpam", "Resolved", "Expanded")]
        held_at = parse(x["quarantined"] or x["received"]) if x and (x["quarantined"] or x["received"]) else None
        came = held_at or (min(sent_out) if sent_out else None)
        back = [b for b in back if not came or b > came]
        ret = min(back) if back else None
        acts = [ev for ev in events if ev["what"] in ("release", "delete") and (_words(subject), rc) in ev["messages"]
                and (not came or ev["t"] >= came)]
        o = {"recipient": rc, "state": None, "reason": x["reason"] if x else None, "detail": x["reason_detail"] if x else "",
             "held_at": iso(came) if came else None, "at": None, "who": None, "back": iso(ret) if ret else None,
             "minutes": round((ret - min(sent_out)).total_seconds() / 60) if ret and sent_out else None}
        rel = [ev for ev in acts if ev["what"] == "release"]
        if ret:                                      # the release that brought it back, not one for a similar message
            rel = [ev for ev in rel if -60 <= (ret - ev["t"]).total_seconds() <= SLOW]
            rel = rel[-1:]
        if x and not x["gone"] and not ret:
            o["state"] = "held"
        elif ret and (rel or held_at):
            o["state"] = "released"
        elif rel and (x or sent_out) and not ret:
            o["state"] = "released"
        elif not ret and any(ev["what"] == "delete" for ev in acts) and (x or sent_out):
            ev = next(ev for ev in acts if ev["what"] == "delete")
            o.update(state="deleted", at=ev["at"], who=ev["who"])
        elif x and x["gone"]:
            o["state"] = "expired" if held_at and parse(x["gone"]) - held_at > dt.timedelta(days=KEEP_DAYS - 1) else "left"
        elif ret and sent_out and (ret - min(sent_out)).total_seconds() >= SLOW:
            o["state"] = "likely"
        if not o["state"]:
            continue
        if o["state"] == "released":
            o.update(at=rel[0]["at"] if rel else o["back"], who=rel[0]["who"] if rel else None)
        if not o["reason"]:
            o["others"] = sorted({y["reason"] for y in others if y["reason"] and rc == (y["for_recipient"] or y["recipients"])})
        # allow list: entries naming the sender or the sender's domain, made by this recipient or by an admin
        ent = [ev for ev in events if ev["what"] in ("allow", "block", "entry", "entry_removed") and
               ev["addresses"] & {sender, dom, "@" + dom, "*@" + dom} and (ev["who"] == rc or not ev["own"])]
        brief = lambda ev: {"at": ev["at"], "who": ev["who"], "what": ev["what"], "own": ev["own"]}
        o["entries"] = [brief(ev) for ev in ent]
        o["allowed_with_release"] = next((brief(ev) for ev in ent if ev["what"] == "allow" and rel and o["state"] == "released"
                                          and abs((ev["t"] - rel[0]["t"]).total_seconds()) <= 10), None)
        o["allowed_before"] = [brief(ev) for ev in ent if ev["what"] == "allow" and came and ev["t"] < came]
        first = next((ev["t"] for ev in ent if ev["what"] == "allow"), None)
        o["held_after_allow"] = sorted(y["quarantined"] for y in others if first and y["quarantined"] and
                                       rc == (y["for_recipient"] or y["recipients"]) and parse(y["quarantined"]) > first)
        out.append(o)
    return out


def others_from(conn, tid, sender, mid):
    return [dict(r) for r in conn.execute("SELECT * FROM sophos_quarantine WHERE tenant_id=? AND kind='quarantine' AND "
                                          "(sender=? OR envelope_sender=?) AND mime_id<>? ORDER BY quarantined",
                                          (tid, (sender or "").lower(), (sender or "").lower(), mid))]


STATE = {"held": ("Critical", "Still in quarantine"), "released": ("Medium", "Was quarantined, released"),
         "deleted": ("High", "Quarantined, then deleted"), "expired": ("High", "Quarantined, expired"),
         "left": ("Medium", "Left quarantine"), "likely": ("Low", "Probably quarantined, released")}

# why each check exists and what to do about it
EXPLAIN = {
    "dmarc": "DMARC is the check that a message really comes from the domain in its From address. It failed, so Sophos could not tell "
             "this message from a forged one. This is usually a gap in the sender's own email setup, not something they wrote.",
    "spf": "SPF is the sender's list of servers allowed to send its mail. This message came from a server that is not on it.",
    "dkim": "DKIM is a signature that proves a message was not changed on the way. It was missing or did not match.",
    "spam": "Sophos's spam filter scored the wording, links or sending server as spam.",
    "suspectedSpam": "Sophos's spam filter found it spam-like, but was less sure than for confirmed spam.",
    "bulk": "Sophos saw it as mass mail such as a newsletter or marketing.",
    "maliciousUrl": "A link in the message leads to a site Sophos rates as dangerous. Do not release it without checking the link.",
    "malware": "Sophos found malware. Do not release it.",
    "domainAnomaly": "The sender's domain looks unusual or imitates a known one. Check the address letter by letter.",
    "headerAnomaly": "The technical headers do not add up, for example the display name and the real address differ.",
    "impersonation": "The sender's name or address resembles someone your organization knows. Confirm by phone before trusting it.",
    "unscannable": "Sophos could not open an attachment to scan it, usually because it is encrypted or password-protected.",
    "nrdSpam": "The sender's domain was registered very recently, which is common for scams.",
    "countrySpam": "A policy blocks mail from the country it came from.", "languageSpam": "A policy blocks mail in this language.",
    "dataControl": "A data control policy matched the content.",
}


def explain_reason(o):
    r = o.get("reason")
    if r:
        d = detail_text(o.get("detail"))
        return f"It was held because of {reason_text(r)}." + (f" ({d})" if d else "") + (" " + EXPLAIN[r] if r in EXPLAIN else "")
    also = o.get("others") or []
    return ("Sophos removes the reason from its list when a message is released, and m365tool had not copied this one before then, so "
            "the exact reason is not on file." + (f" Other mail from this sender to {o['recipient']} was held because of "
            f"{', '.join(reason_text(x) for x in also)}, so that is the likely reason." if also else ""))


def explain_state(o, fmt):
    s, rc = o["state"], o["recipient"]
    who = lambda w: "the recipient" if w == rc else w or "someone"
    if s == "held":
        return f"Sophos still has it in quarantine, so {rc} has not received it. Someone has to release it in Sophos Central."
    if s == "released":
        return ((f"Released by {who(o['who'])} on {fmt(o['at'])}" if o["who"] else f"Released (Sophos's log does not show by whom); it came back on {fmt(o['at'])}")
                + (f", {o['minutes']:,} minutes after it was first sent to Sophos" if o.get("minutes") else "")
                + ("." if o["back"] else ". Microsoft's trace does not show it arriving yet."))
    if s == "deleted":
        return f"Deleted from quarantine by {who(o['who'])} on {fmt(o['at'])}. It was never delivered."
    if s == "expired":
        return "It stayed in quarantine until Sophos deleted it after 30 days. It was never delivered."
    if s == "left":
        return "Sophos no longer lists it, but its log does not show who released or deleted it, and Microsoft's trace does not show it arriving."
    return (f"Sophos kept it for {o['minutes']:,} minutes; normally it takes seconds. It was most likely quarantined and released, "
            "but Sophos's log has no matching release, so it could also have been a slow scan.")


def explain_allow(o, fmt):
    rc = o["recipient"]
    who = lambda x: "the recipient (for their own mailbox only)" if x["own"] and x["who"] == rc else x["who"] or "an administrator"
    out = []
    w, before = o.get("allowed_with_release"), o.get("allowed_before") or []
    if w:
        out.append(f"Yes. The sender was added to the allow list with the release, by {who(w)}.")
    elif before:
        out.append(f"The sender was already on the allow list when this arrived: added {fmt(before[-1]['at'])} by {who(before[-1])}.")
    else:
        ent = o.get("entries") or []
        kinds = {"allow": "added to the allow list", "block": "added to the block list", "entry": "added to the allow or block list "
                 "(Sophos does not log which)", "entry_removed": "removed from the allow or block list"}
        out.append(f"Not with this message. The sender was {kinds[ent[-1]['what']]} on {fmt(ent[-1]['at'])} by {who(ent[-1])}." if ent else
                   "No. Sophos's log for the last 90 days shows no allow list entry for this sender. Older entries would not show here.")
    if before or o.get("held_after_allow"):
        out.append("Being on the allow list did not stop Sophos from holding "
                   + ("this message" if before else f"a later message from the same sender ({fmt(o['held_after_allow'][0])})") + ".")
        if o.get("reason") in ("dmarc", "spf", "dkim") or set(o.get("others") or []) & {"dmarc", "spf", "dkim"}:
            out.append("The likely cause: that entry does not override failed sender checks. The lasting fix is for the sender to "
                       "correct their domain's SPF and DKIM.")
    return " ".join(out)


REASONS = {"spam": "spam", "maliciousUrl": "a dangerous link", "malware": "malware", "domainAnomaly":
           "an unusual or lookalike sender domain", "phishing": "phishing", "impersonation": "impersonation of a known sender",
           "dlp": "a data loss prevention policy", "policy": "a mail policy rule", "suspicious": "suspicious content",
           "virus": "a virus", "dmarc": "a failed sender check (DMARC)", "spf": "a failed sender check (SPF)",
           "dkim": "a failed sender check (DKIM)", "suspectedSpam": "suspected spam", "headerAnomaly": "suspicious message headers",
           "imageAnalysis": "an unsafe image", "intelixMalicious": "a dangerous attachment or link", "intelixSuspicious":
           "a suspicious attachment or link", "intelixUnscannable": "an attachment Sophos could not scan", "dataControl":
           "a data control policy", "s/mime": "an S/MIME problem", "countrySpam": "the country it came from", "languageSpam":
           "the language it is in", "batvSpam": "a forged bounce message", "nrdSpam": "a newly registered sender domain", "bulk": "bulk mail", "authentication": "failed sender checks (SPF, DKIM or DMARC)",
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
    print(json.dumps(localize({k: v for k, v in r.items() if k != "tenants"}), indent=1),
          f'\n{len(r.get("tenants") or [])} customer(s):', ", ".join(t["name"] or "?" for t in (r.get("tenants") or [])[:50]))
    sys.exit(0 if r["ok"] else 1)
