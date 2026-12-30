#!/usr/bin/env python3
"""Exchange Online inventory: every inbox rule (hidden ones too), mailbox forwarding, mail flow rules and the
auto-forwarding policies, read app-only and READ-ONLY through exo_inventory.ps1 (PowerShell 7 + Microsoft's
ExchangeOnlineManagement module). Stored as the snapshot kind "exo"; feeds mailrules.inventory() and the
"Mail rules" reports. Then copies new message trace rows (mailtrace.collect) for Find email and the Mail flow
reports, and, when a Sophos credential is saved, Sophos Email quarantine and alerts (sophos.collect). Runs hourly from m365tool-exo.timer, then lets the alert engine evaluate.

Needs, per tenant: the Office 365 Exchange Online application permission Exchange.ManageAsApp (admin consent) and the
read-only Exchange roles given to the app (see README, "Exchange rule inventory").

  exo.py run       inventory every tenant, then evaluate alerts
  exo.py status    when it last ran and what it found
"""
import json, logging, os, re, subprocess, sys, time
from m365lib import ROOT, db, iso, load_tenants, show, utcnow

log = logging.getLogger("exo")
SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "exo_inventory.ps1")
READ_LIMIT = 600       # seconds for one tenant; normal reads take 1 to 3 minutes. A stalled one is stopped and tried once more.


def initial_domain(conn, tid):
    row = conn.execute("SELECT data FROM snapshots WHERE tenant_id=? AND kind='organization'", (tid,)).fetchone()
    org = json.loads(row[0]) if row else {}
    org = org[0] if isinstance(org, list) and org else (org if isinstance(org, dict) else {})
    for d in org.get("verifiedDomains") or []:
        if d.get("isInitial"):
            return d["name"]
    return None


def inventory(conn, t):
    tid = t["tenant_id"]
    org = initial_domain(conn, tid)
    if not org:
        raise RuntimeError("no organization snapshot yet (the collector takes one hourly)")
    started = time.time()
    env = {**os.environ, "NO_COLOR": "1", "POWERSHELL_TELEMETRY_OPTOUT": "1", "TZ": "UTC"}   # Exchange reads dates as local time
    cmd = ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", SCRIPT, "-AppId", t["client_id"],
           "-Organization", org, "-CertFile", t["crt"], "-KeyFile", t["key"]]
    for attempt in (1, 2):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=READ_LIMIT, env=env)
            break
        except subprocess.TimeoutExpired:
            if attempt == 2:
                raise RuntimeError(f"Exchange did not answer within {READ_LIMIT // 60} minutes, twice. It is tried again next hour.") from None
            log.warning("tenant %s: Exchange did not answer within %d minutes; trying once more", tid[:8], READ_LIMIT // 60)
    out = p.stdout.strip().splitlines()
    data = None
    for line in reversed(out):
        if line.startswith("{"):
            data = json.loads(line)
            break
    if p.returncode != 0 or data is None:
        err = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", p.stderr or p.stdout or "").strip().splitlines()
        msg = next((l for l in err if "rror" in l or "denied" in l.lower() or "unauthor" in l.lower()), err[-1] if err else "no output")
        raise RuntimeError(f"pwsh exit {p.returncode}: {msg[:400]}")
    data["seconds"] = round(time.time() - started)
    conn.execute("INSERT INTO snapshots (tenant_id, kind, taken, ok, data) VALUES (?,?,?,?,?) "
                 "ON CONFLICT(tenant_id, kind) DO UPDATE SET taken=excluded.taken, ok=excluded.ok, data=excluded.data",
                 (tid, "exo", iso(utcnow()), 1 if data.get("ok") else 0, json.dumps(data)))
    conn.commit()
    return data


def run():
    conn = db()
    rc = 0
    for t in load_tenants():
        if not t["exchange"]:
            log.info("tenant %s: Exchange reading is off", t["tenant_id"][:8])
            continue
        try:
            data = inventory(conn, t)
            log.info("tenant %s: %d mailboxes, %d inbox rules (%d hidden), %d mail flow rules, %d error(s), %ss",
                     t["tenant_id"][:8], len(data.get("mailboxes") or []), len(data.get("inbox_rules") or []),
                     sum(1 for r in data.get("inbox_rules") or [] if r.get("hidden")), len(data.get("transport_rules") or []),
                     len(data.get("errors") or []), data["seconds"])
            for e in (data.get("errors") or [])[:10]:
                log.warning("  %s", e[:300])
            import mailrules
            mailrules.inventory(conn, t["tenant_id"], data)
            try:
                import mailtrace
                log.info("tenant %s: %d message trace rows copied", t["tenant_id"][:8], mailtrace.collect(conn, t["tenant_id"]))
            except Exception as ex:
                log.error("tenant %s: message trace copy failed: %s", t["tenant_id"][:8], ex)
            finally:
                try:
                    import mailtrace
                    mailtrace.stop_all()
                except Exception:
                    pass
        except Exception as ex:
            log.error("tenant %s: Exchange inventory failed: %s", t["tenant_id"][:8], ex)
            conn.execute("INSERT INTO snapshots (tenant_id, kind, taken, ok, data) VALUES (?,?,?,0,?) "
                         "ON CONFLICT(tenant_id, kind) DO UPDATE SET taken=excluded.taken, ok=0, "
                         "data=json_set(COALESCE(snapshots.data,'{}'), '$.last_error', ?)",
                         (t["tenant_id"], "exo", iso(utcnow()), json.dumps({"last_error": str(ex)}), str(ex)))
            conn.commit()
            rc = 1
    try:
        import sophos
        if sophos.configured():
            for t in load_tenants():
                r = sophos.collect(conn, t["tenant_id"])
                if r.get("ok"):
                    log.info("tenant %s: Sophos (%s): %d quarantine, %d post-delivery, %d open alert(s) copied",
                             t["tenant_id"][:8], r.get("sophos_name"), r["quarantine"], r["post_delivery"], r["alerts"])
                elif r.get("linked"):
                    log.error("tenant %s: Sophos copy failed: %s", t["tenant_id"][:8], r.get("error"))
    except Exception as ex:
        log.error("sophos: %s", ex)
    try:
        import alerts
        alerts.run(conn)
    except Exception as ex:
        log.error("alerts: %s", ex)
    conn.close()
    return rc


def status():
    conn = db()
    for t in load_tenants():
        r = conn.execute("SELECT taken, ok, data FROM snapshots WHERE tenant_id=? AND kind='exo'", (t["tenant_id"],)).fetchone()
        if not r:
            print(t["tenant_id"], "never run")
            continue
        d = json.loads(r["data"])
        print(t["tenant_id"], "taken", show(r["taken"]), "ok" if r["ok"] else "FAILED", d.get("last_error", ""),
              f'mailboxes {len(d.get("mailboxes") or [])}, inbox rules {len(d.get("inbox_rules") or [])}, '
              f'mail flow rules {len(d.get("transport_rules") or [])}, errors {len(d.get("errors") or [])}')
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stdout)
    sys.exit({"run": run, "status": status}.get(sys.argv[1] if len(sys.argv) > 1 else "status", status)())
