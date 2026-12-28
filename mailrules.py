#!/usr/bin/env python3
"""Mail threat detector: suspicious inbox rules, mailbox forwarding and mail-flow (transport) rules.

Reads the audit events the collector stored and keeps one row per rule or forward in `mail_threats`.
A threat stays open until the audit log or the hourly Exchange inventory shows it removed, disabled or cleared, or an
admin marks it as expected. It does not age out after 7 days like the other findings.

Expected: silenced for everyone, but only as it is now. The approval holds a fingerprint of the whole rule (conditions
too, not only where mail goes). It opens again when the inventory shows a different rule, when a second rule has the
same name, or when an audit record shows an edit made after the approved state was read, even one that was undone.

What gets flagged (High; Critical when mail leaves the organization):
  - inbox rules that forward, redirect or forward-as-attachment
  - inbox rules that move mail to folders people rarely look in (RSS Feeds, Conversation History, Archive,
    Deleted Items, Junk Email...) or delete it
  - inbox rules with names that are not real names: blank, 1-2 characters, only punctuation or digits,
    one repeated character, or a short run of consonants
  - inbox rules that match money or security words (invoice, payment, wire, password...) and hide the mail
  - mailbox forwarding (ForwardingSmtpAddress / ForwardingAddress)
  - transport rules that redirect, BCC or add recipients
Inbox rules with none of these stay in the ordinary "inbox rule changes" finding.

  mailrules.py scan                     process new audit events (the alert engine runs this every pass)
  mailrules.py list [all]               open threats (or all)
  mailrules.py expect <id> <note...>    mark one as expected (same as the button in the dashboard)
  mailrules.py rescan                   forget the cursor and re-read every stored event
"""
import hashlib, json, logging, re, sys
from m365lib import db, iso, utcnow

log = logging.getLogger("mailrules")

SCHEMA = """
CREATE TABLE IF NOT EXISTS mail_threats (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT, rule_key TEXT,
    kind TEXT, mailbox TEXT, rule_name TEXT, sev TEXT, reasons TEXT, actions TEXT, targets TEXT, external TEXT,
    actor TEXT, client_ip TEXT, first_event TEXT, last_event TEXT, events TEXT, first_seen TEXT, last_seen TEXT,
    status TEXT, resolved_at TEXT, resolved_how TEXT, UNIQUE (tenant_id, rule_key));
CREATE INDEX IF NOT EXISTS mt_status ON mail_threats(status);
CREATE TABLE IF NOT EXISTS mail_scan (tenant_id TEXT PRIMARY KEY, last_rowid INTEGER);
"""

ADDED = ("print", "ex_by", "ex_at", "ex_note", "ex_seen", "ex_print", "ex_ended")    # columns added later, all TEXT

RULE_SET = {"new-inboxrule", "set-inboxrule", "enable-inboxrule"}
RULE_OFF = {"remove-inboxrule", "disable-inboxrule"}
TRANSPORT_SET = {"new-transportrule", "set-transportrule", "enable-transportrule"}
TRANSPORT_OFF = {"remove-transportrule", "disable-transportrule"}
OPS = ["New-InboxRule", "Set-InboxRule", "Enable-InboxRule", "Remove-InboxRule", "Disable-InboxRule", "UpdateInboxRules",
       "Set-Mailbox", "New-TransportRule", "Set-TransportRule", "Enable-TransportRule", "Remove-TransportRule",
       "Disable-TransportRule"]

HIDDEN_FOLDERS = {"rss feeds", "rss subscriptions", "conversation history", "archive", "deleted items", "junk email",
                  "junk e-mail", "notes", "sync issues", "conflicts", "local failures", "server failures", "outbox",
                  "recoverable items", "journal", "scheduled"}
LURE_WORDS = ["invoice", "payment", "wire", "bank", "transfer", "remittance", "ach", "payroll", "direct deposit",
              "w-2", "w2", "password", "mfa", "verification", "security", "phish", "hack", "compromis", "fraud",
              "scam", "suspicious", "spam", "virus", "unusual", "do not reply", "delivery", "undeliverable"]
EMAIL = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
TRUE = {"true", "1", "yes", "$true"}


# ---------------------------------------------------------------- parsing helpers
def params(rec):
    """Parameters and OperationProperties as one {lowercase name: value} dict."""
    out = {}
    for key in ("Parameters", "OperationProperties"):
        for p in rec.get(key) or []:
            if isinstance(p, dict) and p.get("Name"):
                out[p["Name"].lower()] = p.get("Value")
    return out


def addresses(v):
    if v is None:
        return []
    if not isinstance(v, str):
        v = json.dumps(v)
    return sorted({a.lower() for a in EMAIL.findall(v)})


def last_part(s):
    return (s or "").replace("/", "\\").split("\\")[-1].strip()


def mailbox_of(rec, pr):
    """The mailbox a rule belongs to: the Mailbox parameter, the owner of the Identity / ObjectId path, or the actor."""
    for v in (pr.get("mailbox"), rec.get("MailboxOwnerUPN")):
        if v:
            a = addresses(v)
            return a[0] if a else str(v).strip().lower()
    for v in (pr.get("identity"), rec.get("ObjectId")):
        if v and "\\" in str(v):
            owner = str(v).replace("/", "\\").split("\\")[-2]
            a = addresses(owner)
            return a[0] if a else owner.strip().lower()
    a = addresses(rec.get("UserId"))
    return a[0] if a else (rec.get("UserId") or "").lower()


def odd_name(name):
    """Attackers name rules '.', '..', ',', 'a', '1111' or random letters so nobody notices them."""
    n = (name or "").strip()
    if len(n) < 3:
        return "the rule has no real name" if not n else f'the rule name "{n}" is too short to be a real name'
    if not re.search(r"[A-Za-z]", n):
        return f'the rule name "{n}" has no letters'
    if len(set(n.lower().replace(" ", ""))) == 1:
        return f'the rule name "{n}" is one repeated character'
    if len(n) <= 6 and not re.search(r"[aeiouyAEIOUY]", n):
        return f'the rule name "{n}" looks random'
    return None


def domain(addr):
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""


def org_domains(conn, tid):
    row = conn.execute("SELECT data FROM snapshots WHERE tenant_id=? AND kind='organization'", (tid,)).fetchone()
    if not row:
        return set()
    org = json.loads(row[0])
    org = org[0] if isinstance(org, list) and org else (org if isinstance(org, dict) else {})
    return {(d.get("name") or "").lower() for d in org.get("verifiedDomains") or []}


def is_external(addr, domains):
    d = domain(addr)
    return bool(d) and bool(domains) and d not in domains and not any(d.endswith("." + x) for x in domains)


# ---------------------------------------------------------------- what an event says about a rule
def inbox_rule_state(rec, pr):
    """New-/Set-InboxRule parameters -> the rule's settings we care about (only those present)."""
    st = {}
    for k in ("forwardto", "redirectto", "forwardasattachmentto"):
        if k in pr:
            st[k] = addresses(pr[k])
    if "movetofolder" in pr:
        st["folder"] = last_part(str(pr["movetofolder"] or "").replace(":", "\\"))
    for k in ("deletemessage", "softdeletemessage", "permanentdelete", "markasread", "stopprocessingrules"):
        if k in pr:
            st[k] = str(pr[k]).strip().lower() in TRUE
    words = []
    for k in ("subjectcontainswords", "bodycontainswords", "subjectorbodycontainswords", "fromaddresscontainswords"):
        if pr.get(k):
            words.append(str(pr[k]))
    if words:
        st["words"] = " ".join(words)
    if pr.get("from"):
        st["from"] = str(pr["from"])
    return st


def outlook_rule_state(pr):
    """UpdateInboxRules (rules saved from Outlook) -> the same settings, read from the RuleActions text."""
    acts = str(pr.get("ruleactions") or "")
    cond = str(pr.get("rulecondition") or "")
    st = {}
    low = acts.lower()
    fwd = addresses(acts)
    if "redirect" in low:
        st["redirectto"] = fwd
    elif "forwardasattachment" in low:
        st["forwardasattachmentto"] = fwd
    elif "forward" in low:
        st["forwardto"] = fwd
    m = re.search(r'"(?:FolderName|DisplayName|Path)"\s*:\s*"([^"]+)"', acts) or re.search(r"MoveToFolder[^A-Za-z]+([A-Za-z][^\"\\,}]+)", acts)
    if m:
        st["folder"] = last_part(m.group(1).replace("\\\\", "\\"))
    if re.search(r"\bdelete", low):
        st["deletemessage"] = True
    if "markasread" in low or "mark as read" in low:
        st["markasread"] = True
    if cond:
        st["words"] = cond
    return st


def judge_rule(name, st, domains):
    """Settings -> (severity or None, reasons, action summary, all targets, external targets)."""
    reasons, actions = [], []
    targets = sorted({a for k in ("forwardto", "redirectto", "forwardasattachmentto") for a in st.get(k) or []})
    ext = [a for a in targets if is_external(a, domains)]
    for k, label in (("forwardto", "forwards"), ("redirectto", "redirects"), ("forwardasattachmentto", "forwards as attachment")):
        if st.get(k):
            actions.append(f"{label} to {', '.join(st[k])}")
    if targets:
        reasons.append("sends mail out of the mailbox" + (f" to an outside address ({', '.join(ext)})" if ext else ""))
    folder = (st.get("folder") or "").strip()
    hides = False
    if folder:
        actions.append(f'moves to "{folder}"')
        if folder.lower() in HIDDEN_FOLDERS:
            reasons.append(f'moves mail to "{folder}", a folder people rarely check')
            hides = True
    if st.get("deletemessage") or st.get("softdeletemessage") or st.get("permanentdelete"):
        actions.append("deletes")
        reasons.append("deletes matching mail")
        hides = True
    if st.get("markasread"):
        actions.append("marks as read")
    if st.get("stopprocessingrules"):
        actions.append("stops other rules")
    bad = odd_name(name)
    if bad:
        reasons.append(bad)
    words = (st.get("words") or "").lower()
    lures = [w for w in LURE_WORDS if re.search(r"\b" + re.escape(w), words)]
    if lures and (hides or targets or st.get("markasread")):
        reasons.append("targets mail about " + ", ".join(lures[:5]))
    if st.get("markasread") and (hides or targets) and "marks" not in " ".join(reasons):
        reasons.append("marks the mail as read so the owner does not see it arrive")
    if not reasons:
        return None, [], actions, targets, ext
    return ("Critical" if ext else "High"), reasons, actions, targets, ext


# ---------------------------------------------------------------- the store
def prepare(conn):
    conn.executescript(SCHEMA)
    have = {r[1] for r in conn.execute("PRAGMA table_info(mail_threats)")}
    for c in ADDED:
        if c not in have:
            conn.execute(f"ALTER TABLE mail_threats ADD COLUMN {c} TEXT")
    conn.commit()


# Fields that change without the rule doing anything different.
VOLATILE = {"priority", "identity", "ruleidentity", "enabled", "state", "errortype", "inerror", "isvalid", "supportedbytask",
            "whenchanged"}


def fingerprint(items):
    """One hash for everything Exchange lists under a rule key (names are not unique, so there can be several)."""
    def norm(v):
        return sorted(norm(x) for x in v) if isinstance(v, list) else " ".join(str(v).split())
    rows = sorted(json.dumps({k.lower(): norm(v) for k, v in i.items() if k.lower() not in VOLATILE and v not in (None, "", [])},
                             sort_keys=True) for i in items)
    return hashlib.sha256("\n".join(rows).encode()).hexdigest()


def version(t):
    """What the admin is looking at. The form sends it back, so a rule that changed meanwhile is not approved unseen."""
    return hashlib.sha256("|".join(str(t.get(k) or "") for k in ("sev", "actions", "targets", "print")).encode()).hexdigest()[:24]


def expect(conn, tid, mid, by, note, seen=None):
    """Mark one open threat as expected. Returns the row as it was; raises ValueError in plain words."""
    prepare(conn)
    note = " ".join((note or "").split())[:300]
    if len(note) < 3:
        raise ValueError("Write a short note saying why this is expected.")
    row = conn.execute("SELECT * FROM mail_threats WHERE id=?" + (" AND tenant_id=?" if tid else ""), (mid, tid) if tid else (mid,)).fetchone()
    if not row or row["status"] != "open":
        raise ValueError("That one is no longer open.")
    t = dict(row)
    if seen is not None and seen != version(t):
        raise ValueError("The rule changed while the page was open. Look at it again before approving it.")
    n = conn.execute("UPDATE mail_threats SET status='expected', ex_by=?, ex_at=?, ex_note=?, ex_seen=last_seen, ex_print=print, ex_ended=NULL "
                     "WHERE id=? AND status='open' AND last_event IS ? AND print IS ? AND actions IS ? AND targets IS ?",
                     (by, iso(utcnow()), note, mid, t["last_event"], t["print"], t["actions"], t["targets"])).rowcount
    conn.commit()
    if not n:
        raise ValueError("The rule changed just now. Look at it again before approving it.")
    return t


def unexpect(conn, tid, mid):
    """Undo: the alert is open again."""
    n = conn.execute("UPDATE mail_threats SET status='open', ex_by=NULL, ex_at=NULL, ex_note=NULL, ex_seen=NULL, ex_print=NULL "
                     "WHERE id=? AND tenant_id=? AND status='expected'", (mid, tid)).rowcount
    conn.commit()
    return bool(n)


def still_expected(conn, row, actions, targets, ev_id, when, fp):
    """Is this the rule the admin approved?"""
    if ev_id != "inventory":               # an audit record: only edits made after the approved state count
        return (when or "").rstrip("Z") <= (row["ex_seen"] or "").rstrip("Z")
    if row["ex_print"]:
        return fp == row["ex_print"]
    if json.loads(row["actions"] or "[]") != actions or json.loads(row["targets"] or "[]") != targets:
        return False                       # approved from an audit record alone, and Exchange shows something else
    conn.execute("UPDATE mail_threats SET ex_print=? WHERE id=?", (fp, row["id"]))
    return True


def upsert(conn, tid, key, kind, mailbox, name, sev, reasons, actions, targets, ext, rec, ev_id, when, fp=None):
    row = conn.execute("SELECT * FROM mail_threats WHERE tenant_id=? AND rule_key=?", (tid, key)).fetchone()
    actor = rec.get("UserId") or (row["actor"] if row else "") or ""
    ip = rec.get("ClientIP") or rec.get("ClientIPAddress") or (row["client_ip"] if row else "") or ""
    if row is not None and row["status"] == "resolved" and (row["resolved_at"] or "") >= (when or "").rstrip("Z"):
        return "stale"                      # an old record arriving after the rule was already seen removed
    if row is not None and row["status"] == "expected" and still_expected(conn, row, actions, targets, ev_id, when, fp):
        if ev_id == "inventory":
            conn.execute("UPDATE mail_threats SET last_seen=? WHERE id=?", (when, row["id"]))
        return "expected"
    if row is None:
        conn.execute("INSERT INTO mail_threats (tenant_id, rule_key, kind, mailbox, rule_name, sev, reasons, actions, targets, "
                     "external, actor, client_ip, first_event, last_event, events, first_seen, last_seen, print, status) "
                     "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'open')",
                     (tid, key, kind, mailbox, name, sev, json.dumps(reasons), json.dumps(actions), json.dumps(targets),
                      json.dumps(ext), actor, ip, ev_id, ev_id, json.dumps([ev_id]), when, when, fp))
        return "new"
    evs = json.loads(row["events"] or "[]")
    if ev_id not in evs:
        evs.append(ev_id)
    conn.execute("UPDATE mail_threats SET sev=?, reasons=?, actions=?, targets=?, external=?, actor=?, client_ip=?, "
                 "last_event=?, events=?, last_seen=?, print=?, ex_ended=CASE WHEN status='expected' THEN ? ELSE ex_ended END, "
                 "status='open', resolved_at=NULL, resolved_how=NULL WHERE id=?",
                 (sev, json.dumps(reasons), json.dumps(actions), json.dumps(targets), json.dumps(ext), actor, ip,
                  ev_id, json.dumps(evs[-50:]), when, fp, when, row["id"]))
    return "reopened" if row["status"] != "open" else "updated"


def resolve(conn, tid, key, how, ev_id, when):
    row = conn.execute("SELECT id, status, events, ex_seen FROM mail_threats WHERE tenant_id=? AND rule_key=?", (tid, key)).fetchone()
    if not row or row["status"] not in ("open", "expected"):
        return False
    if row["status"] == "expected" and ev_id and (when or "").rstrip("Z") <= (row["ex_seen"] or "").rstrip("Z"):
        return False                       # an old record: the approved rule was read after this
    evs = json.loads(row["events"] or "[]") + ([ev_id] if ev_id else [])
    conn.execute("UPDATE mail_threats SET status='resolved', resolved_at=?, resolved_how=?, events=?, last_event=? WHERE id=?",
                 (when, how, json.dumps(evs[-50:]), ev_id, row["id"]))
    return True


def merged_state(conn, tid, key):
    """A Set-InboxRule carries only the changed settings; start from what we already know about the rule."""
    row = conn.execute("SELECT actions, targets FROM mail_threats WHERE tenant_id=? AND rule_key=?", (tid, key)).fetchone()
    return json.loads(row["actions"]) if row else None


# ---------------------------------------------------------------- scan
def handle(conn, tid, ev, domains, stats):
    rec = json.loads(ev["raw"])
    op = (ev["operation"] or "").lower()
    pr = params(rec)
    when = ev["creation_time"]
    ok = str(rec.get("ResultStatus", "True")).lower() not in ("false", "failed", "failure")
    if not ok:
        return
    if op in RULE_SET or op in RULE_OFF or op == "updateinboxrules":
        mbx = mailbox_of(rec, pr)
        if op == "updateinboxrules":
            name = str(pr.get("rulename") or "").strip()
            rop = str(pr.get("ruleoperation") or "").lower()
            key = f"inbox|{mbx}|{name.lower()}"
            if "remove" in rop or "delete" in rop or str(pr.get("rulestate") or "").lower() == "disabled":
                stats["resolved"] += resolve(conn, tid, key, f"rule removed or turned off in Outlook ({rop or 'disabled'})", ev["id"], when)
                return
            st = outlook_rule_state(pr)
        else:
            name = str(pr.get("name") or last_part(pr.get("identity") or rec.get("ObjectId"))).strip()
            key = f"inbox|{mbx}|{name.lower()}"
            if op in RULE_OFF:
                stats["resolved"] += resolve(conn, tid, key, f"{ev['operation']} by {rec.get('UserId') or 'unknown'}", ev["id"], when)
                return
            st = inbox_rule_state(rec, pr)
            if op == "set-inboxrule" and "newname" in pr:
                name = str(pr["newname"]).strip()
        sev, reasons, actions, targets, ext = judge_rule(name, st, domains)
        if sev:
            stats[upsert(conn, tid, key, "inbox_rule", mbx, name, sev, reasons, actions, targets, ext, rec, ev["id"], when)] += 1
        elif op.startswith("set") and merged_state(conn, tid, key) is not None and \
                any(k in st for k in ("forwardto", "redirectto", "forwardasattachmentto", "folder", "deletemessage")):
            # an edit that removed the bad parts of a rule we were tracking
            stats["resolved"] += resolve(conn, tid, key, "rule edited: the flagged actions were removed", ev["id"], when)
        return
    if op == "set-mailbox":
        if not any(k in pr for k in ("forwardingsmtpaddress", "forwardingaddress")):
            return
        ident = str(pr.get("identity") or rec.get("ObjectId") or "")
        found = addresses(ident)
        mbx = found[0] if found else last_part(ident).lower()
        key = f"forward|{mbx}"
        smtp = str(pr.get("forwardingsmtpaddress") or "").strip()
        internal = str(pr.get("forwardingaddress") or "").strip()
        if not smtp and not internal:
            stats["resolved"] += resolve(conn, tid, key, f"forwarding cleared by {rec.get('UserId') or 'unknown'}", ev["id"], when)
            return
        targets = addresses(smtp) + ([internal] if internal and not addresses(internal) else addresses(internal))
        ext = [a for a in targets if is_external(a, domains)]
        keep = str(pr.get("delivertomailboxandforward", "")).lower() in TRUE
        reasons = ["all mail is forwarded" + (f" to an outside address ({', '.join(ext)})" if ext else ""),
                   "a copy stays in the mailbox, so the owner may not notice" if keep else
                   "mail is not kept in the mailbox"]
        actions = [f"forwards all mail to {', '.join(targets) or internal}"]
        stats[upsert(conn, tid, key, "mailbox_forward", mbx, "", "Critical" if ext else "High", reasons, actions,
                     targets, ext, rec, ev["id"], when)] += 1
        return
    if op in TRANSPORT_SET or op in TRANSPORT_OFF:
        name = str(pr.get("name") or last_part(pr.get("identity") or rec.get("ObjectId"))).strip()
        key = f"transport|{name.lower()}"
        if op in TRANSPORT_OFF:
            stats["resolved"] += resolve(conn, tid, key, f"{ev['operation']} by {rec.get('UserId') or 'unknown'}", ev["id"], when)
            return
        targets, actions = [], []
        for k, label in (("redirectmessageto", "redirects to"), ("blindcopyto", "BCCs"), ("addtorecipients", "adds recipient"),
                         ("copyto", "copies to")):
            if pr.get(k):
                a = addresses(pr[k]) or [str(pr[k])]
                targets += a
                actions.append(f"{label} {', '.join(a)}")
        if not targets:
            return
        ext = [a for a in targets if is_external(a, domains)]
        reasons = ["an organization-wide mail flow rule copies or redirects mail" +
                   (f" to an outside address ({', '.join(ext)})" if ext else "")]
        stats[upsert(conn, tid, key, "transport_rule", "(all mailboxes)", name, "Critical" if ext else "High", reasons,
                     actions, sorted(set(targets)), ext, rec, ev["id"], when)] += 1


def scan(conn, tid, full=False):
    prepare(conn)
    domains = org_domains(conn, tid)
    row = conn.execute("SELECT last_rowid FROM mail_scan WHERE tenant_id=?", (tid,)).fetchone()
    top = conn.execute("SELECT COALESCE(MAX(rowid),0) FROM events").fetchone()[0]
    start = 0 if full or not row or row[0] > top else row[0]   # events were reindexed: read them all again
    marks = ",".join("?" * len(OPS))
    evs = conn.execute(f"SELECT rowid, id, operation, creation_time, raw FROM events WHERE tenant_id=? AND rowid>? "
                       f"AND operation IN ({marks}) ORDER BY creation_time, rowid", (tid, start, *OPS)).fetchall()
    stats = {"new": 0, "updated": 0, "reopened": 0, "resolved": 0, "stale": 0, "expected": 0}
    for ev in evs:
        try:
            handle(conn, tid, ev, domains, stats)
        except Exception as ex:
            log.error("mail threat scan: event %s: %r", ev["id"], ex)
    conn.execute("INSERT INTO mail_scan VALUES (?,?) ON CONFLICT(tenant_id) DO UPDATE SET last_rowid=excluded.last_rowid",
                 (tid, top))
    conn.commit()
    if any(stats.values()):
        log.info("mail threats: %s", ", ".join(f"{k} {v}" for k, v in stats.items() if v))
    return stats


# Hidden rules Exchange itself keeps in mailboxes (Outlook's junk mail settings). Exempt only while they have no
# forward, move, delete or similar action, so an attacker's rule cannot hide behind the name.
SYSTEM_HIDDEN = {"junk e-mail rule"}


def inventory(conn, tid, data):
    """Current-state check from the Exchange inventory (exo.py): flags suspicious rules and forwards that exist now,
    including ones made before m365tool started collecting, and resolves open threats that no longer exist."""
    prepare(conn)
    domains = org_domains(conn, tid)
    when = (data.get("taken") or iso(utcnow())).rstrip("Z")
    stats = {"new": 0, "updated": 0, "reopened": 0, "resolved": 0, "stale": 0, "expected": 0}
    seen, listed = set(), {}
    for r in data.get("inbox_rules") or []:
        if str(r.get("Enabled")).lower() != "false":
            listed.setdefault(f"inbox|{(r.get('mailbox') or '').lower()}|{(r.get('Name') or '').strip().lower()}", []).append(r)
    for t in data.get("transport_rules") or []:
        if (t.get("State") or "").lower() == "enabled":
            listed.setdefault(f"transport|{(t.get('Name') or '').strip().lower()}", []).append(t)
    failed_mbx = {e.split(" ", 2)[1].split(":")[0].lower() for e in data.get("errors") or [] if e.startswith("Get-InboxRule")}
    for r in data.get("inbox_rules") or []:
        mbx = (r.get("mailbox") or "").lower()
        name = (r.get("Name") or "").strip()
        key = f"inbox|{mbx}|{name.lower()}"
        if str(r.get("Enabled")).lower() == "false":
            continue
        pr = {k.lower(): v for k, v in r.items()}
        st = inbox_rule_state({}, pr)
        sev, reasons, actions, targets, ext = judge_rule(name, st, domains)
        if r.get("hidden") and not (name.lower() in SYSTEM_HIDDEN and not actions):
            reasons.insert(0, "the rule is hidden: it does not show in Outlook or Outlook on the web")
            sev = sev or "High"
        if sev:
            seen.add(key)
            stats[upsert(conn, tid, key, "inbox_rule", mbx, name, sev, reasons, actions, targets, ext,
                         {}, "inventory", when, fingerprint(listed[key]))] += 1
    for m in data.get("mailboxes") or []:
        mbx = (m.get("smtp") or m.get("upn") or "").lower()
        fwd = addresses(m.get("forwarding_smtp")) + addresses(m.get("forwarding_address"))
        if not (m.get("forwarding_smtp") or m.get("forwarding_address")):
            continue
        targets = fwd or [str(m.get("forwarding_address"))]
        ext = [a for a in targets if is_external(a, domains)]
        keep = bool(m.get("deliver_and_forward"))
        reasons = ["all mail is forwarded" + (f" to an outside address ({', '.join(ext)})" if ext else ""),
                   "a copy stays in the mailbox, so the owner may not notice" if keep else "mail is not kept in the mailbox"]
        key = f"forward|{mbx}"
        seen.add(key)
        stats[upsert(conn, tid, key, "mailbox_forward", mbx, "", "Critical" if ext else "High", reasons,
                     [f"forwards all mail to {', '.join(targets)}"], targets, ext, {}, "inventory", when,
                     fingerprint([{"to": sorted(targets), "keep": keep}]))] += 1
    for t in data.get("transport_rules") or []:
        if (t.get("State") or "").lower() != "enabled":
            continue
        targets, actions = [], []
        for k, label in (("RedirectMessageTo", "redirects to"), ("BlindCopyTo", "BCCs"), ("AddToRecipients", "adds recipient"),
                         ("CopyTo", "copies to")):
            if t.get(k):
                a = addresses(t[k]) or [str(t[k])]
                targets += a
                actions.append(f"{label} {', '.join(a)}")
        if not targets:
            continue
        name = (t.get("Name") or "").strip()
        ext = [a for a in targets if is_external(a, domains)]
        key = f"transport|{name.lower()}"
        seen.add(key)
        stats[upsert(conn, tid, key, "transport_rule", "(all mailboxes)", name, "Critical" if ext else "High",
                     ["an organization-wide mail flow rule copies or redirects mail" +
                      (f" to an outside address ({', '.join(ext)})" if ext else "")],
                     actions, sorted(set(targets)), ext, {}, "inventory", when, fingerprint(listed[key]))] += 1
    if data.get("ok") and not any(e.startswith(("Get-EXOMailbox", "Get-TransportRule")) for e in data.get("errors") or []):
        for t in open_threats(conn, tid, ("open", "expected")):
            if t["rule_key"] in seen or (t["last_seen"] or "") > when:
                continue
            if t["kind"] == "inbox_rule" and t["mailbox"] in failed_mbx:
                continue                    # could not read that mailbox this time; leave it open
            stats["resolved"] += resolve(conn, tid, t["rule_key"], "no longer present in Exchange (inventory)", None, when)
    conn.commit()
    if any(stats.values()):
        log.info("mail threats from inventory: %s", ", ".join(f"{k} {v}" for k, v in stats.items() if v))
    return stats


def open_threats(conn, tid=None, states=("open",)):
    try:
        sql = f"SELECT * FROM mail_threats WHERE status IN ({','.join(repr(s) for s in states)})" + (" AND tenant_id=?" if tid else "") + \
              " ORDER BY CASE sev WHEN 'Critical' THEN 0 ELSE 1 END, last_seen DESC"
        return [dict(r) for r in conn.execute(sql, (tid,) if tid else ())]
    except Exception:          # table not made yet
        return []


def describe(t):
    """One line per threat, used as the alert evidence and in email."""
    what = {"inbox_rule": f'inbox rule "{t["rule_name"]}"', "mailbox_forward": "mailbox forwarding",
            "transport_rule": f'mail flow rule "{t["rule_name"]}"'}[t["kind"]]
    reasons = json.loads(t["reasons"] or "[]")
    return f'#{t["id"]} {t["mailbox"]}: {what}' + (f' - {reasons[0]}' if reasons else "") + \
        (" (changed after it was marked as expected)" if t.get("ex_ended") else "")


# ---------------------------------------------------------------- commands
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stdout)
    from m365lib import load_tenants
    args = sys.argv[1:] or ["list"]
    conn = db()
    prepare(conn)
    if args[0] in ("scan", "rescan"):
        for t in load_tenants():
            print(t["tenant_id"], scan(conn, t["tenant_id"], full=args[0] == "rescan"))
    elif args[0] == "list":
        rows = conn.execute("SELECT * FROM mail_threats" + ("" if args[1:] == ["all"] else " WHERE status='open'") +
                            " ORDER BY id").fetchall()
        for t in rows:
            print(f'[{t["status"]}] [{t["sev"]}] {describe(dict(t))}' + (f' -- {t["resolved_how"]}' if t["resolved_how"] else ""))
        print(f"{len(rows)} threat(s)")
    elif args[0] == "expect" and len(args) >= 3:
        try:
            print("expected:", describe(expect(conn, None, int(args[1]), "server command line", " ".join(args[2:]))))
        except ValueError as ex:
            print(ex)
    else:
        print(__doc__)
