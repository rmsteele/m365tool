#!/usr/bin/env python3
"""Alert engine: turns finding changes into alerts and delivers them.

After each collector pass it compares every tenant's findings with the last known state and records:
  new        a finding that was not open before
  escalated  an open finding whose severity went up
  evidence   an open finding that gained a new member (a new user, event, country...)
  resolved   an open finding that is gone
Alerts at or above ALERT_MIN_SEVERITY (default High) are delivered; every change is kept for the dashboard.

Delivery channels (dashboard Settings page, stored in config/alerts.env; none set = alerts wait, shown as unsent):
  email: EMAIL_METHOD=relay (any SMTP server or relay, e.g. SMTPRelay365) or oauth (a Microsoft 365 mailbox
         connected with "Sign in with Microsoft", sent through Graph; see mailsend.py); SMTP_TO = recipients
  TEAMS_WEBHOOK_URL   a Teams Workflows "post to a channel when a webhook request is received" URL
  DASHBOARD_BASE      link base for evidence links (default http://localhost:8443)

  alerts.py run        evaluate + deliver (the collector calls this after each pass)
  alerts.py preview    show what would be sent, send nothing
  alerts.py test       send one test message to every configured channel
  alerts.py failure    send a "collector failed" alert (systemd OnFailure hook)
"""
import datetime as dt, json, logging, os, smtplib, ssl, sys, urllib.error, urllib.request
from email.message import EmailMessage
import findings as F
import mailsend, settings
from m365lib import ROOT, customer_tenants, db, for_storage, iso, load_tenants, localize, show, utcnow

log = logging.getLogger("alerts")
CONF_FILE = settings.CONF_FILE
SEV_ORDER = F.SEV_ORDER
MAX_TRIES = 5

SCHEMA = """
CREATE TABLE IF NOT EXISTS finding_state (tenant_id TEXT, key TEXT, sev TEXT, title TEXT, detail TEXT, link TEXT,
    evidence TEXT, first_seen TEXT, last_seen TEXT, PRIMARY KEY (tenant_id, key));
CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT, key TEXT, kind TEXT,
    sev TEXT, title TEXT, detail TEXT, link TEXT, new_items TEXT, created TEXT, notify INTEGER,
    tries INTEGER DEFAULT 0, delivered_at TEXT, delivered_to TEXT, error TEXT);
CREATE INDEX IF NOT EXISTS al_created ON alerts(created);
"""


def conf():
    return settings.load(CONF_FILE)


def channels(c):
    out = []
    if c.get("TEAMS_WEBHOOK_URL"):
        out.append("teams")
    m = c.get("EMAIL_METHOD")
    if c.get("SMTP_TO") and ((m == "relay" and c.get("SMTP_HOST") and c.get("SMTP_FROM")) or
                             (m == "oauth" and c.get("OAUTH_CLIENT_ID") and mailsend.status().get("refresh_token"))):
        out.append("email")
    return out


def prepare(conn):
    conn.executescript(SCHEMA)
    conn.commit()


# ---------------------------------------------------------------- evaluate
def evaluate(conn, tid, min_sev):
    """Compare current findings with stored state; write alert rows. Returns the new alert rows."""
    F.use(lambda: conn)
    now = iso(utcnow())
    with for_storage():              # stored in UTC; converted for each reader (delivery below, the Alerts page)
        current = {f["key"]: f for f in F.findings(tid)}
    old = {r["key"]: r for r in conn.execute("SELECT * FROM finding_state WHERE tenant_id=?", (tid,))}
    limit = SEV_ORDER.get(min_sev, 1)
    if not old and tid in customer_tenants() and not conn.execute("SELECT 1 FROM alerts WHERE tenant_id=? LIMIT 1", (tid,)).fetchone():
        limit = 0          # a customer's first pass finds everything at once: only Critical goes out, the rest is listed
    made = []

    def alert(kind, f, new_items=()):
        notify = 1 if SEV_ORDER[f["sev"]] <= limit else 0
        cur = conn.execute("INSERT INTO alerts (tenant_id, key, kind, sev, title, detail, link, new_items, created, notify) "
                           "VALUES (?,?,?,?,?,?,?,?,?,?)", (tid, f["key"], kind, f["sev"], f["title"], f["detail"],
                                                           f["link"], json.dumps(sorted(new_items)), now, notify))
        made.append({"id": cur.lastrowid, "kind": kind, "notify": notify, **f})

    for key, f in current.items():
        if key == "collector":          # the collector itself is running; staleness is watched elsewhere
            continue
        o = old.get(key)
        ev = set(f["evidence"])
        if not o:
            alert("new", f, ev)
        else:
            if SEV_ORDER[f["sev"]] < SEV_ORDER.get(o["sev"], 9):
                alert("escalated", f)
            gained = ev - set(json.loads(o["evidence"] or "[]"))
            if gained and o["evidence"] is not None:
                alert("evidence", f, gained)
        conn.execute("INSERT INTO finding_state VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(tenant_id, key) DO UPDATE SET "
                     "sev=excluded.sev, title=excluded.title, detail=excluded.detail, link=excluded.link, "
                     "evidence=excluded.evidence, last_seen=excluded.last_seen",
                     (tid, key, f["sev"], f["title"], f["detail"], f["link"], json.dumps(sorted(ev)),
                      o["first_seen"] if o else now, now))
    for key, o in old.items():
        if key not in current:
            alert("resolved", {"key": key, "sev": o["sev"], "title": o["title"], "detail": "No longer open: each one was removed, or an admin marked it as expected."
                               if key == "mail_threats" else "No longer found.",
                               "link": o["link"], "evidence": []})
            conn.execute("DELETE FROM finding_state WHERE tenant_id=? AND key=?", (tid, key))
    conn.commit()
    return made


# ---------------------------------------------------------------- delivery
KIND_LABEL = {"new": "New finding", "escalated": "Severity raised", "evidence": "New activity",
              "resolved": "Resolved", "test": "Test", "failure": "Collector failure"}
SEV_COLOR = {"Critical": "attention", "High": "attention", "Medium": "warning", "Low": "accent", "Info": "default"}


GUIDISH = __import__("re").compile(r"^[0-9a-fA-F-]{30,}$")


def readable(items, limit=10):
    """Names, addresses and countries are worth showing; raw record IDs are not (the evidence link has them)."""
    items = [i for i in items if not GUIDISH.match(i)]
    if not items:
        return ""
    return ", ".join(items[:limit]) + (f" and {len(items) - limit} more" if len(items) > limit else "")


def full_link(c, link):
    return c["DASHBOARD_BASE"].rstrip("/") + link if link and link.startswith("/") else (link or c["DASHBOARD_BASE"])


def summary_line(a, tenant):
    return f'[{a["sev"]}] {tenant}: {a["title"]}' if a["kind"] != "resolved" else f'[Resolved] {tenant}: {a["title"]}'


def teams_payload(c, a, tenant):
    items = json.loads(a.get("new_items") or "[]") if isinstance(a.get("new_items"), str) else list(a.get("new_items") or [])
    facts = [{"title": "Tenant", "value": tenant}, {"title": "Severity", "value": a["sev"]},
             {"title": "Change", "value": KIND_LABEL.get(a["kind"], a["kind"])},
             {"title": "Time", "value": show(a.get("created") or iso(utcnow()), 16, True)}]
    shown = readable(items)
    if shown:
        facts.append({"title": "New items", "value": shown})
    card = {"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "version": "1.4",
            "body": [{"type": "TextBlock", "text": f'{KIND_LABEL.get(a["kind"], "")}: {a["title"]}', "weight": "Bolder",
                      "size": "Medium", "wrap": True, "color": "good" if a["kind"] == "resolved" else SEV_COLOR.get(a["sev"], "default")},
                     {"type": "TextBlock", "text": localize(a.get("detail") or ""), "wrap": True},
                     {"type": "FactSet", "facts": facts}],
            "actions": [{"type": "Action.OpenUrl", "title": "Open evidence", "url": full_link(c, a.get("link"))}]}
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                                 "contentUrl": None, "content": card}]}


def send_teams(c, a, tenant):
    body = json.dumps(teams_payload(c, a, tenant)).encode()
    req = urllib.request.Request(c["TEAMS_WEBHOOK_URL"], data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        if r.status >= 300:
            raise RuntimeError(f"Teams webhook HTTP {r.status}")


def compose_email(c, a, tenant):
    """Subject, plain-text body and whether to mark it High importance."""
    urgent = a["kind"] == "test" or (a["kind"] != "resolved" and a["sev"] in ("Critical", "High"))
    mail = a.get("key") == "mail_threats" and a["kind"] != "resolved"
    subject = ("HIGH ALERT: " if mail else "") + "m365tool alert " + summary_line(a, tenant)
    items = json.loads(a.get("new_items") or "[]") if isinstance(a.get("new_items"), str) else list(a.get("new_items") or [])
    lines = [f'{KIND_LABEL.get(a["kind"], a["kind"])}: {a["title"]}', "", localize(a.get("detail") or ""), "",
             f"Tenant: {tenant}", f'Severity: {a["sev"]}', f'Time: {show(a.get("created") or iso(utcnow()), 16, True)}']
    if mail and items:
        lines += ["", "New since the last alert:"] + [f"- {i}" for i in items[:20]]
        lines += ["", "What to do now: check the rule or forward with the mailbox owner. If they did not set it up, remove it,",
                  "reset the password, revoke sessions and check that mailbox's sign-ins. The evidence page has the steps.",
                  "This stays on the dashboard until the audit log shows it removed."]
    elif readable(items):
        lines.append("New items: " + readable(items))
    lines += ["", "Evidence: " + full_link(c, a.get("link")),
              "(Open the dashboard tunnel first: Documents\\m365tool-dev\\Open dashboard.cmd)"]
    return subject, "\n".join(lines), urgent


def recipients(c):
    return [x.strip() for x in (c.get("SMTP_TO") or "").replace(";", ",").split(",") if x.strip()]


def send_relay(c, subject, body, high):
    m = EmailMessage()
    m["Subject"] = subject
    m["From"] = c["SMTP_FROM"]
    m["To"] = ", ".join(recipients(c))
    if high:                               # shows as High importance in Outlook and most other mail apps
        m["Importance"] = "High"
        m["X-Priority"] = "1 (Highest)"
        m["X-MSMail-Priority"] = "High"
        m["Priority"] = "urgent"
    m.set_content(body)
    port = int(c.get("SMTP_PORT") or 587)
    sec = c.get("SMTP_SECURITY") or "starttls"
    ctx = ssl.create_default_context()
    if sec == "tls":
        s = smtplib.SMTP_SSL(c["SMTP_HOST"], port, context=ctx, timeout=30)
    else:
        s = smtplib.SMTP(c["SMTP_HOST"], port, timeout=30)
        if sec == "starttls":
            s.starttls(context=ctx)
    with s:
        if c.get("SMTP_USER"):
            s.login(c["SMTP_USER"], c.get("SMTP_PASSWORD", ""))
        s.send_message(m)


def send_email(c, a, tenant):
    subject, body, high = compose_email(c, a, tenant)
    if c.get("EMAIL_METHOD") == "oauth":
        mailsend.send(c, subject, body, recipients(c), high)
    else:
        send_relay(c, subject, body, high)


SENDERS = {"teams": send_teams, "email": send_email}


def tenant_names(conn):
    return {r[0]: r[1] or r[0] for r in conn.execute("SELECT tenant_id, name FROM tenants")}


def deliver(conn, c):
    chans = channels(c)
    if not chans:
        return 0
    names = tenant_names(conn)
    sent = 0
    for a in conn.execute("SELECT * FROM alerts WHERE notify=1 AND delivered_at IS NULL AND tries<? ORDER BY id",
                          (MAX_TRIES,)).fetchall():
        a = dict(a)
        ok, errs = [], []
        for ch in chans:
            try:
                SENDERS[ch](c, a, names.get(a["tenant_id"], a["tenant_id"]))
                ok.append(ch)
            except Exception as ex:
                errs.append(f"{ch}: {ex}")
        conn.execute("UPDATE alerts SET tries=tries+1, delivered_at=?, delivered_to=?, error=? WHERE id=?",
                     (iso(utcnow()) if ok else None, ",".join(ok) or None, "; ".join(errs)[:500] or None, a["id"]))
        conn.commit()
        sent += bool(ok)
        log.info("alert %s %s -> %s%s", a["id"], a["title"], ",".join(ok) or "not sent", (" | " + "; ".join(errs)) if errs else "")
    return sent


# ---------------------------------------------------------------- commands
def run(conn=None):
    own = conn is None
    conn = conn or db()
    prepare(conn)
    c = conf()
    total = 0
    changed = []
    for t in load_tenants():
        try:                               # suspicious inbox rules and forwards, from the events just collected
            import mailrules
            mailrules.scan(conn, t["tenant_id"])
        except Exception as ex:
            log.error("mail threat scan: %s", ex)
        made = evaluate(conn, t["tenant_id"], c["ALERT_MIN_SEVERITY"])
        total += len(made)
        changed += [(t["tenant_id"], a) for a in made]
        for a in made:
            log.info("change: %s %s [%s]%s", a["kind"], a["title"], a["sev"], "" if a["notify"] else " (below threshold)")
    try:                                   # AI analysis of what changed (off unless config/ai.env enables it)
        import analyst
        analyst.prepare(conn)
        analyst.auto_for_alerts(conn, changed)
    except Exception as ex:
        log.error("AI analyst: %s", ex)
    sent = deliver(conn, c)
    if not channels(c):
        pending = conn.execute("SELECT COUNT(*) FROM alerts WHERE notify=1 AND delivered_at IS NULL").fetchone()[0]
        if pending:
            log.info("%d alert(s) waiting: no delivery channel configured in %s", pending, CONF_FILE)
    log.info("alerts: %d change(s), %d delivered", total, sent)
    if own:
        conn.close()
    return 0


def preview():
    conn = db()
    prepare(conn)
    c = conf()
    names = tenant_names(conn)
    print("Channels configured:", ", ".join(channels(c)) or "none", "| threshold:", c["ALERT_MIN_SEVERITY"])
    for t in load_tenants():
        tid = t["tenant_id"]
        F.use(lambda: conn)
        old = {r["key"]: r for r in conn.execute("SELECT * FROM finding_state WHERE tenant_id=?", (tid,))}
        for f in F.findings(tid):
            if f["key"] == "collector":
                continue
            state = "already open" if f["key"] in old else "NEW"
            send = SEV_ORDER[f["sev"]] <= SEV_ORDER.get(c["ALERT_MIN_SEVERITY"], 1)
            print(f'  {state:12} {"SEND" if send and state == "NEW" else "    "}  [{f["sev"]}] {f["title"]}')
    pend = conn.execute("SELECT id, sev, title FROM alerts WHERE notify=1 AND delivered_at IS NULL").fetchall()
    print(f"Waiting to send: {len(pend)}")
    for r in pend:
        print(f"  #{r['id']} [{r['sev']}] {r['title']}")
    sample = {"kind": "new", "sev": "High", "title": "Example finding", "detail": "Example detail.",
              "link": "/", "new_items": "[]", "created": iso(utcnow())}
    print("Teams card sample:", json.dumps(teams_payload(c, sample, next(iter(names.values()), "tenant")))[:400], "...")
    return 0


def test_email(c):
    """One test message by email only (the Settings page's button). Returns a line for the operator."""
    if "email" not in channels(c):
        return False, "Email is not fully set up: choose a method, fill in its fields and the recipients, then save."
    a = {"kind": "test", "sev": "Info", "title": "Test alert from m365tool",
         "detail": "If you can read this, alert email works. It is marked High importance, as real alerts will be.",
         "link": "/", "new_items": "[]", "created": iso(utcnow())}
    try:
        send_email(c, a, "m365tool")
        how = f'through {c.get("SMTP_HOST")}' if c.get("EMAIL_METHOD") == "relay" else f'from {mailsend.status().get("account")}'
        return True, f"Test email sent {how} to {', '.join(recipients(c))}."
    except Exception as ex:
        return False, f"Test email failed: {ex}"


def test():
    c = conf()
    chans = channels(c)
    if not chans:
        print(f"No channel configured in {CONF_FILE}")
        return 1
    a = {"kind": "test", "sev": "Info", "title": "Test alert from m365tool",
         "detail": "If you can read this, alert delivery works.", "link": "/", "new_items": "[]", "created": iso(utcnow())}
    rc = 0
    for ch in chans:
        try:
            SENDERS[ch](c, a, "m365tool dev")
            print(f"{ch}: sent")
        except Exception as ex:
            print(f"{ch}: FAILED {ex}")
            rc = 1
    return rc


def failure():
    """Called by systemd when the collector service fails."""
    conn = db()
    prepare(conn)
    conn.execute("INSERT INTO alerts (tenant_id, key, kind, sev, title, detail, link, new_items, created, notify) "
                 "VALUES (?,?,?,?,?,?,?,?,?,1)", ("", "collector_failed", "failure", "High", "Collector run failed",
                                                 "The m365tool collector exited with an error. Audit content older than "
                                                 "7 days is lost if collection stays down. Check the health page.",
                                                 "/health", "[]", iso(utcnow())))
    conn.commit()
    deliver(conn, conf())
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stdout)
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    sys.exit({"run": run, "preview": preview, "test": test, "failure": failure}[cmd]())
