#!/usr/bin/env python3
"""m365tool dev collector. Read-only against each tenant (GET calls only).

  collector.py run       audit feeds + sign-ins every run; posture snapshot when older than 60 minutes
  collector.py status    what has been collected
  collector.py reindex   rebuild the events table from the raw audit files on disk
"""
import datetime as dt, fcntl, glob, gzip, json, logging, os, sys, urllib.parse
from m365lib import (RAW_DIR, ROOT, Token, db, graph_all, http_get, iso, load_tenants, log, parse, show, utcnow, zone_abbr)

CONTENT_TYPES = ["Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.SharePoint", "Audit.General"]
RETENTION = dt.timedelta(days=7)        # Microsoft keeps feed content 7 days
OVERLAP = dt.timedelta(hours=2)         # re-list behind the cursor to catch late blobs
MAX_WINDOW = dt.timedelta(hours=24)     # API limit per list call
SNAPSHOT_EVERY = dt.timedelta(minutes=60)
SIGNIN_BACKFILL = dt.timedelta(days=7)
G = "https://graph.microsoft.com/v1.0"
LOCK = f"{ROOT}/state/collector.lock"


# ---------- audit feeds ----------
def event_row(tid, ct, r):
    return (r.get("Id"), tid, ct, r.get("CreationTime"), r.get("Workload"), r.get("Operation"), r.get("UserId"),
            r.get("ClientIP") or r.get("ClientIPAddress"), r.get("ResultStatus"), r.get("RecordType"),
            json.dumps(r, separators=(",", ":")))


def insert_events(c, rows):
    before = c.total_changes
    c.executemany("INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?)", [r for r in rows if r[0]])
    return c.total_changes - before


def collect_audit(c, t, tok):
    tid = t["tenant_id"]
    api = f"https://manage.office.com/api/v1.0/{tid}/activity/feed"
    now = utcnow() - dt.timedelta(minutes=1)
    floor = now - RETENTION + dt.timedelta(minutes=10)
    blobs = events = 0
    for ct in CONTENT_TYPES:
        row = c.execute("SELECT last_end FROM cursor WHERE tenant_id=? AND content_type=?", (tid, ct)).fetchone()
        start = max(floor, parse(row[0]) - OVERLAP) if row else floor
        nb = ne = 0
        while start < now:
            end = min(start + MAX_WINDOW, now)
            url = f"{api}/subscriptions/content?" + urllib.parse.urlencode(
                {"contentType": ct, "startTime": iso(start), "endTime": iso(end)})
            while url:
                items, headers = http_get(tok, url)
                for item in items:
                    if c.execute("SELECT 1 FROM blobs WHERE content_id=?", (item["contentId"],)).fetchone():
                        continue
                    recs, _ = http_get(tok, item["contentUri"])
                    day = parse(item["contentCreated"]).strftime("%Y-%m-%d")
                    d = os.path.join(RAW_DIR, tid, ct, day)
                    os.makedirs(d, exist_ok=True)
                    path = os.path.join(d, f'{item["contentId"]}.jsonl.gz')
                    with gzip.open(path + ".tmp", "wt", encoding="utf-8") as f:
                        for r in recs:
                            f.write(json.dumps(r, separators=(",", ":")) + "\n")
                    os.replace(path + ".tmp", path)
                    ne += insert_events(c, [event_row(tid, ct, r) for r in recs])
                    c.execute("INSERT INTO blobs VALUES (?,?,?,?,?,?,?)", (item["contentId"], tid, ct,
                              item["contentCreated"], iso(utcnow()), len(recs), path))
                    c.commit()
                    nb += 1
                url = headers.get("NextPageUri")
            c.execute("INSERT INTO cursor VALUES (?,?,?) ON CONFLICT(tenant_id, content_type) "
                      "DO UPDATE SET last_end=excluded.last_end", (tid, ct, iso(end)))
            c.commit()
            start = end
        log.info("%s: %d new blobs, %d new events", ct, nb, ne)
        blobs += nb
        events += ne
    return blobs, events


# ---------- sign-ins (Graph) ----------
def collect_signins(c, t, tok):
    tid = t["tenant_id"]
    if not t["premium"]:
        log.info("sign-ins: not available without Entra ID P1")
        return 0
    last = c.execute("SELECT MAX(created) FROM signins WHERE tenant_id=?", (tid,)).fetchone()[0]
    since = (parse(last) - dt.timedelta(minutes=30)) if last else utcnow() - SIGNIN_BACKFILL
    url = f"{G}/auditLogs/signIns?$top=1000&$filter=" + urllib.parse.quote(f"createdDateTime ge {iso(since)}Z")
    rows = []
    for s in graph_all(tok, url):
        loc, st, dev = s.get("location") or {}, s.get("status") or {}, s.get("deviceDetail") or {}
        rows.append((s["id"], tid, s.get("createdDateTime"), s.get("userPrincipalName"), s.get("userId"),
                     s.get("appDisplayName"), s.get("ipAddress"), loc.get("city"), loc.get("countryOrRegion"),
                     st.get("errorCode"), st.get("failureReason"), s.get("clientAppUsed"),
                     s.get("conditionalAccessStatus"), s.get("riskLevelDuringSignIn"),
                     1 if s.get("isInteractive", True) else 0, json.dumps(s, separators=(",", ":"))))
    before = c.total_changes
    c.executemany("INSERT OR IGNORE INTO signins VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    c.commit()
    n = c.total_changes - before
    log.info("sign-ins: %d new", n)
    return n


# ---------- posture snapshot (Graph) ----------
SNAPSHOTS = {
    "organization": (f"{G}/organization", None),
    "users": (f"{G}/users?$top=999&$select=id,displayName,userPrincipalName,mail,accountEnabled,userType,"
              "assignedLicenses,createdDateTime,signInActivity,jobTitle,department,passwordPolicies,"
              "lastPasswordChangeDateTime,onPremisesSyncEnabled,creationType,usageLocation,externalUserState,"
              "companyName,officeLocation,city,country", None),
    "groups": (f"{G}/groups?$top=999&$select=id,displayName,groupTypes,mailEnabled,securityEnabled,createdDateTime",
               None),
    "mfa": (f"{G}/reports/authenticationMethods/userRegistrationDetails?$top=999", None),
    "roles": (f"{G}/directoryRoles?$expand=members($select=id,displayName,userPrincipalName)", None),
    "ca_policies": (f"{G}/identity/conditionalAccess/policies", None),
    "skus": (f"{G}/subscribedSkus", None),
    "secure_scores": (f"{G}/security/secureScores?$top=30", None),
    "score_controls": (f"{G}/security/secureScoreControlProfiles?$top=999", None),
    "security_defaults": (f"{G}/policies/identitySecurityDefaultsEnforcementPolicy", "single"),
}


def collect_snapshot(c, t, tok):
    tid = t["tenant_id"]
    row = c.execute("SELECT MIN(taken) FROM snapshots WHERE tenant_id=?", (tid,)).fetchone()[0]
    have = c.execute("SELECT COUNT(*) FROM snapshots WHERE tenant_id=?", (tid,)).fetchone()[0]
    if row and have >= len(SNAPSHOTS) and utcnow() - parse(row) < SNAPSHOT_EVERY:
        return 0
    failed = []
    for kind, (url, mode) in SNAPSHOTS.items():
        if not t["premium"]:
            url = url.replace("signInActivity,", "")
            if kind == "mfa":
                c.execute("INSERT OR REPLACE INTO snapshots VALUES (?,?,?,?,?)",
                          (tid, kind, iso(utcnow()), 0, json.dumps("not available without Entra ID P1")))
                continue
        try:
            data = http_get(tok, url)[0] if mode == "single" else graph_all(tok, url)
            c.execute("INSERT OR REPLACE INTO snapshots VALUES (?,?,?,?,?)",
                      (tid, kind, iso(utcnow()), 1, json.dumps(data, separators=(",", ":"))))
        except Exception as e:
            failed.append(kind)
            log.warning("snapshot %s failed: %s", kind, e)
            prev = c.execute("SELECT 1 FROM snapshots WHERE tenant_id=? AND kind=?", (tid, kind)).fetchone()
            if prev:   # keep the last good data, mark it stale
                c.execute("UPDATE snapshots SET ok=0 WHERE tenant_id=? AND kind=?", (tid, kind))
            else:
                c.execute("INSERT INTO snapshots VALUES (?,?,?,?,?)", (tid, kind, iso(utcnow()), 0, json.dumps(str(e))))
        c.commit()
    org = c.execute("SELECT data FROM snapshots WHERE tenant_id=? AND kind='organization' AND ok=1", (tid,)).fetchone()
    if org:
        name = (json.loads(org[0]) or [{}])[0].get("displayName")
        c.execute("INSERT INTO tenants VALUES (?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET name=excluded.name",
                  (tid, name, iso(utcnow())))
        c.commit()
    log.info("snapshot taken (%d kinds, %d failed%s)", len(SNAPSHOTS), len(failed),
             ": " + ", ".join(failed) if failed else "")
    return 1


# ---------- commands ----------
def run():
    os.makedirs(os.path.dirname(LOCK), exist_ok=True)
    lock = open(LOCK, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log.info("another run is in progress; exiting")
        return 0
    c = db()
    rc = 0
    for t in load_tenants():
        started, errors = utcnow(), []
        blobs = events = signins = snap = 0
        mtok = Token(t, "https://manage.office.com/.default")
        gtok = Token(t, "https://graph.microsoft.com/.default")
        for name, fn, tok in (("audit", collect_audit, mtok), ("signins", collect_signins, gtok),
                              ("snapshot", collect_snapshot, gtok)):
            try:
                r = fn(c, t, tok)
                if name == "audit":
                    blobs, events = r
                elif name == "signins":
                    signins = r
                else:
                    snap = r
            except Exception as e:
                log.error("%s failed: %s", name, e)
                errors.append(f"{name}: {e}")
        c.execute("INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?)", (t["tenant_id"], iso(started), iso(utcnow()),
                  blobs, events, signins, snap, 0 if errors else 1, "; ".join(errors)[:1000] or None))
        c.commit()
        log.info("tenant %s done: blobs+%d events+%d signins+%d snapshot=%d %s", t["tenant_id"][:8], blobs,
                 events, signins, snap, "OK" if not errors else "ERRORS")
        rc = rc or (1 if errors else 0)
    try:
        import history
        log.info("history: %d change(s) added", history.index(c))
    except Exception as e:
        log.error("history failed: %s", e)
    try:
        import alerts
        alerts.run(c)
    except Exception as e:
        log.error("alerts failed: %s", e)
    return rc


def reindex():
    """Rebuild events (and blobs) from the raw files. Layout: raw/audit/<tenant>/<type>/<day>/<id>.jsonl.gz"""
    c = db()
    n = 0
    for path in sorted(glob.glob(os.path.join(RAW_DIR, "*", "*", "*", "*.jsonl.gz"))):
        tid, ct, day, fn = path.split(os.sep)[-4:]
        recs = [json.loads(l) for l in gzip.open(path, "rt", encoding="utf-8")]
        n += insert_events(c, [event_row(tid, ct, r) for r in recs])
        c.execute("INSERT OR IGNORE INTO blobs VALUES (?,?,?,?,?,?,?)",
                  (fn[:-len(".jsonl.gz")], tid, ct, day + "T00:00:00", iso(utcnow()), len(recs), path))
    c.commit()
    import history
    print("reindexed", n, "events;", history.index(c, rebuild=True), "changes")


def status():
    c = db()
    for t in c.execute("SELECT * FROM tenants"):
        print(f"Tenant {t['name']} ({t['tenant_id']})")
    print("Events by feed:")
    for r in c.execute("SELECT content_type, COUNT(*) n, MIN(creation_time) lo, MAX(creation_time) hi "
                       "FROM events GROUP BY 1 ORDER BY 2 DESC"):
        print(f"  {r['content_type']:28} {r['n']:>8}   {show(r['lo'])} .. {show(r['hi'])}")
    print("Events:", c.execute("SELECT COUNT(*) FROM events").fetchone()[0],
          "| blobs:", c.execute("SELECT COUNT(*) FROM blobs").fetchone()[0],
          "| sign-ins:", c.execute("SELECT COUNT(*) FROM signins").fetchone()[0])
    print("Snapshots:", ", ".join(f"{r['kind']}{'' if r['ok'] else '(STALE)'}" for r in
                                  c.execute("SELECT kind, ok FROM snapshots ORDER BY kind")))
    print(f"Last runs (times in {zone_abbr()}):")
    for r in c.execute("SELECT * FROM runs ORDER BY started DESC LIMIT 5"):
        print(f"  {show(r['started'])} -> {show(r['finished'])}  blobs+{r['blobs_new']} events+{r['events_new']} "
              f"signins+{r['signins_new']} snap={r['snapshot']}  {'OK' if r['ok'] else 'ERROR ' + str(r['error'])}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stdout)
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    sys.exit({"run": run, "status": lambda: status() or 0, "reindex": lambda: reindex() or 0}[cmd]())
