"""Search: one page over everything collected, for one customer (/t/<tenant>/search) or all of them (/search).

Exact searches on our own server. Nothing typed here and nothing found is sent anywhere. The pages are drawn by
dashboard.py, which hands itself over with bind(). What the audit records mean is worked out in history.py.
"""
import csv, datetime as dt, io, json, re
import history as H, sophos as SO
from m365lib import day_range, iso, local_day, show, utcnow

D = None


def bind(dashboard):
    global D
    D = dashboard


# key, label, icon, what it answers, hint for the search box
KINDS = [
    ("all", "All changes", "history", "Everything done to or by someone, in one timeline.", "A person, mailbox, group, file or app"),
    ("mailbox", "Mailbox access", "inbox", "Was this person ever a member of a shared mailbox? Who could open this mailbox, or send as it, and who removed them?",
     "A person or a mailbox"),
    ("group", "Groups and teams", "groups", "Was this person ever in this group or team? Who added or removed them?", "A person, group or team"),
    ("role", "Admin roles", "roles", "Has this person ever been an admin? Who made them one?", "A person or a role, e.g. Global Administrator"),
    ("account", "Accounts", "user", "When was an account created, blocked, deleted or restored? Who reset the password or changed MFA?", "A person"),
    ("license", "Licenses", "licenses", "Which licenses did someone have, and when were they removed?", "A person or a license"),
    ("forward", "Forwarding and rules", "mailflow", "Was mail ever forwarded? Who made, changed or deleted an inbox rule?", "A person, a rule name or a forwarding address"),
    ("sharing", "Sharing", "sharing", "What was shared with this person, by whom, and with what kind of link?", "A person, file or folder"),
    ("file", "Files", "files", "Who opened, downloaded, renamed, moved or deleted this file?", "A file, a folder or a person"),
    ("app", "Apps", "link", "Which apps were approved, what may they do, and who approved them?", "An app, a permission or a person"),
    ("device", "Devices", "mfa", "When was a device added or removed, and for whom?", "A device or a person"),
    ("settings", "Settings and policies", "settings", "Who changed a policy or an Exchange setting?", "A policy, a setting or a person"),
    ("people", "People", "users", "Find a person at any customer, including people who have left.", "A name or an address"),
    ("signins", "Sign-ins", "signins", "Where and when did someone sign in, or try to?", "A person, IP address, app, city or country"),
    ("email", "Email", "mail", "Messages by sender, recipient or subject, from the last 90 days onward.", "An address or words from the subject"),
    ("held", "Sophos quarantine", "quarantine", "Messages Sophos held back, now or earlier.", "An address or words from the subject"),
    ("audit", "Full audit log", "audit", "Every record exactly as Microsoft wrote it.", "An operation, a person or an IP address"),
]
KIND = {k[0]: k for k in KINDS}
CHANGE_KINDS = {k[0] for k in KINDS[1:12]}
MAX_CSV = 50000
DEEP_DAYS = 30

LIST_COLS = {
    "changes": (["Time", "Customer", "What happened", "Who it was about", "Mailbox, group, role, file or app", "Done by", "Details"],
                ["c.at", "t.name", "c.act", "c.who", "c.obj", "c.actor", "c.detail"]),
    "signins": (["Time", "Customer", "User", "App", "Location", "IP address", "Result"],
                ["s.created", "t.name", "s.upn", "s.app", "s.country||' '||s.city", "s.ip",
                 "CASE s.error_code WHEN 0 THEN 'Success' ELSE 'Failed '||s.failure_reason END"]),
    "email": (["Received", "Customer", "From", "To", "Subject", "Delivery"],
              ["m.received", "t.name", "m.sender", "m.recipient", "m.subject", "m.status"]),
    "held": (["Quarantined", "Customer", "From", "To", "Subject", "Why", "Now"],
             ["h.quarantined", "t.name", "COALESCE(NULLIF(h.envelope_sender,''),h.sender)", "COALESCE(NULLIF(h.for_recipient,''),h.recipients)", "h.subject",
              "h.reason", "CASE WHEN h.gone IS NULL OR h.gone='' THEN 'Still in quarantine' ELSE 'No longer in quarantine' END"]),
    "audit": (["Time", "Customer", "Operation", "User", "Workload", "IP address", "Result"],
              ["e.creation_time", "t.name", "e.operation", "e.user_id", "e.workload", "e.client_ip", "e.result_status"]),
    "people": (["Name", "Customer", "Sign-in name", "State", "Type", "Admin roles", "Licenses", "MFA", "Last sign-in"], [""] * 9),
}
# table and time column, text that the search box looks in, who did it, who it was about, object
SOURCE = {
    "changes": ("changes c", "c", "c.at", "c.who||' '||c.obj||' '||c.actor||' '||c.act||' '||c.detail", "c.actor", "c.who", "c.obj"),
    "signins": ("signins s", "s", "s.created", "COALESCE(s.upn,'')||' '||COALESCE(s.ip,'')||' '||COALESCE(s.app,'')||' '||COALESCE(s.city,'')||' '||COALESCE(s.country,'')"
                "||' '||CASE s.error_code WHEN 0 THEN 'Success' ELSE 'Failed '||COALESCE(s.failure_reason,'') END",
                "s.upn", "s.upn", None),
    "email": ("mail_trace m", "m", "m.received", "COALESCE(m.sender,'')||' '||COALESCE(m.recipient,'')||' '||COALESCE(m.subject,'')", None, None, None),
    "held": ("sophos_quarantine h", "h", "h.quarantined", "COALESCE(h.envelope_sender,'')||' '||COALESCE(h.sender,'')||' '||COALESCE(h.recipients,'')||' '||"
             "COALESCE(h.for_recipient,'')||' '||COALESCE(h.subject,'')", None, None, None),
    "audit": ("events e", "e", "e.creation_time", "COALESCE(e.operation,'')||' '||COALESCE(e.user_id,'')||' '||COALESCE(e.client_ip,'')||' '||COALESCE(e.workload,'')",
              "e.user_id", "e.user_id", None),
}


def source(kind):
    return "changes" if kind == "all" or kind in CHANGE_KINDS else kind


def has(table):
    return bool(D.q1("SELECT 1 FROM sqlite_master WHERE name=?", table))


def like(word):
    return "%" + re.sub(r"([\\%_])", r"\\\1", word) + "%"


def words(text, expr):
    """Every word has to appear somewhere in expr. Returns (sql, args)."""
    ws = text.split()[:8]
    return " AND ".join([f"{expr} LIKE ? ESCAPE '\\'"] * len(ws)), [like(w) for w in ws]


def clean(params, tid):
    f = {k: (params.get(k) or "").strip()[:200] for k in ("find", "who", "obj", "by")}
    f["kind"] = params.get("kind") if params.get("kind") in KIND else ""
    for k in ("start", "end"):
        f[k] = params.get(k) if D.DATE_RX.match(params.get(k) or "") else ""
    f["tenant"] = tid or (params.get("tenant") if D.q1("SELECT 1 FROM tenants WHERE tenant_id=?", params.get("tenant") or "") else "")
    f["auto"] = "1" if params.get("auto") == "1" else ""
    f["deep"] = "1" if params.get("deep") == "1" else ""
    return f


def where(f):
    """The filter as SQL. Returns (sql, args, notes)."""
    src = source(f["kind"])
    _, al, at, text, by, who, obj = SOURCE[src]
    w, args, notes = ["1=1"], [], []
    if f["tenant"]:
        w.append(f"{al}.tenant_id=?")
        args.append(f["tenant"])
    if src == "changes":
        if f["kind"] != "all":
            w.append("c.cat=?")
            args.append(f["kind"])
        if not f["auto"]:
            w.append("c.sys=0")
    start = f["start"]
    if src == "audit" and f["deep"] and f["find"] and not start:
        start = local_day(iso(utcnow() - dt.timedelta(days=DEEP_DAYS)))
        notes.append(f"Looking inside full records covers the last {DEEP_DAYS} days unless you set a From date.")
    if start:
        w.append(f"{at}>=?")
        args.append(day_range(start)[0])
    if f["end"]:
        w.append(f"{at}<?")
        args.append(day_range(f["end"])[1])
    for key, expr in (("find", text), ("who", who), ("obj", obj), ("by", by)):
        if not f[key] or not expr:
            continue
        if key == "find" and src == "audit" and f["deep"]:
            expr = "e.raw"
        text_, lands = f[key], []
        if src == "signins" and key == "find":     # two capitals are a country code: RU must not find "Bruce"
            lands = re.findall(r"(?<!\S)[A-Z]{2}(?!\S)", text_)
            text_ = re.sub(r"(?<!\S)[A-Z]{2}(?!\S)", " ", text_)
        sql, a = words(text_, expr)
        if lands:
            sql, a = " AND ".join(filter(None, [sql, f"s.country IN ({','.join('?' * len(lands))})"])), a + lands
        alts = []
        if src in ("changes", "signins", "audit") and not (src == "audit" and f["deep"]) and has("names"):
            alts = [x for x in H.also_known_as(D.con(), f["tenant"], f[key]) if f[key].lower() not in x.lower()]
        if alts:                                  # the same person under an earlier or another address
            cols = [c for c in ((who, obj, by) if key == "find" else (expr,)) if c]
            marks = ",".join("?" * len(alts))
            sql = f"(({sql}) OR " + " OR ".join(f"{c} COLLATE NOCASE IN ({marks})" for c in cols) + ")"
            a += alts * len(cols)
            notes.append(f"“{f[key]}” also matches {', '.join(alts[:5])}{' and others' if len(alts) > 5 else ''}.")
        w.append(sql)
        args += a
    return " AND ".join(w), args, notes


# ---------------------------------------------------------------- rows
def person(tid, name):
    return D.a(f"/t/{tid}/search?" + D.urllib.parse.urlencode({"kind": "all", "find": name}), name) if name else '<span class="muted">—</span>'


def draw(src, r, f, all_tenants):
    """One database row -> (cells as HTML, the same as plain text for the CSV file)."""
    a, e, url, T = D.a, D.e, D.url, f"/t/{r['tenant_id']}"
    cust = a(T, r["tname"]) if all_tenants else a(f"{T}/search", r["tname"])
    dash = '<span class="muted">—</span>'
    if src == "changes":
        ev = f"{T}/event/{r['event_id']}"
        fail = "" if r["ok"] else ' <span class="sev Medium">did not go through</span>'
        long = lambda v: f'<span class="wrap">{e(v)}</span>'
        obj = a(url(f"{T}/search", kind=r["cat"], obj=r["obj"]), r["obj"]) if r["obj"] else dash
        return ((a(ev, show(r["at"])), cust, a(ev, r["act"]) + fail, person(r["tenant_id"], r["who"]), f'<span class="wrap">{obj}</span>',
                 person(r["tenant_id"], r["actor"]), long(r["detail"])),
                [show(r["at"]), r["tname"], r["act"] + ("" if r["ok"] else " (did not go through)"), r["who"], r["obj"], r["actor"], r["detail"]])
    if src == "signins":
        lk = f"{T}/signin/{r['id']}"
        loc = ", ".join(x for x in (r["city"], r["country"]) if x)
        good = r["error_code"] == 0
        return ((a(lk, show(r["created"])), cust, a(url(f"{T}/signins", user=r["upn"]), r["upn"]), a(url(f"{T}/signins", app=r["app"]), r["app"]),
                 a(url(f"{T}/signins", country=r["country"]), loc) if loc else dash, a(url(f"{T}/signins", ip=r["ip"]), r["ip"]) if r["ip"] else dash,
                 a(lk, "Success") if good else f'<a href="{e(lk)}"><span class="sev High">Failed</span></a> <span class="muted">{e(r["failure_reason"])}</span>'),
                [show(r["created"]), r["tname"], r["upn"], r["app"], loc, r["ip"], "Success" if good else f"Failed: {r['failure_reason'] or ''}"])
    if src == "email":
        lk = url(f"{T}/message", mid=r["message_id"], d=(r["received"] or "")[:10]) if r["message_id"] else None
        subj = r["subject"] or "(no subject)"
        return ((a(lk, show(r["received"])) if lk else e(show(r["received"])), cust, a(url(f"{T}/mail-search", go=1, **{"from": r["sender"]}), r["sender"]),
                 a(url(f"{T}/mail-search", go=1, to=r["recipient"]), r["recipient"]), a(lk, subj) if lk else e(subj), e(r["status"])),
                [show(r["received"]), r["tname"], r["sender"], r["recipient"], subj, r["status"]])
    if src == "held":
        mid = (r["mime_id"] or "").strip()
        lk = url(f"{T}/message", mid=mid, d=(r["quarantined"] or "")[:10]) if mid else None
        subj, to = r["subject"] or "(no subject)", r["for_recipient"] or r["recipients"]
        frm, now = r["envelope_sender"] or r["sender"], "No longer in quarantine" if r["gone"] else "Still in quarantine"
        why = SO.reason_text(r["reason"])
        return ((a(lk, show(r["quarantined"])) if lk else e(show(r["quarantined"])), cust, e(frm), e(to), a(lk, subj) if lk else e(subj), e(why), e(now)),
                [show(r["quarantined"]), r["tname"], frm, to, subj, why, now])
    ev = f"{T}/event/{r['id']}"
    return ((a(ev, show(r["creation_time"])), cust, a(url(f"{T}/events", workload=r["workload"], op=r["operation"]), r["operation"]),
             a(url(f"{T}/events", user=r["user_id"]), r["user_id"]) if r["user_id"] else dash, a(url(f"{T}/activity", workload=r["workload"]), r["workload"]),
             a(url(f"{T}/events", ip=r["client_ip"]), r["client_ip"]) if r["client_ip"] else dash, a(ev, r["result_status"]) if r["result_status"] else dash),
            [show(r["creation_time"]), r["tname"], r["operation"], r["user_id"], r["workload"], r["client_ip"], r["result_status"]])


WANT = {"changes": "c.*", "signins": "s.id, s.tenant_id, s.created, s.upn, s.app, s.ip, s.city, s.country, s.error_code, s.failure_reason",
        "email": "m.*", "held": "h.*", "audit": "e.id, e.tenant_id, e.creation_time, e.operation, e.user_id, e.workload, e.client_ip, e.result_status"}


def fetch(f, col, desc, limit, offset):
    """(rows, total, notes) for every kind that lives in a database table."""
    src = source(f["kind"])
    table, al, at, *_ = SOURCE[src]
    if not has(table.split()[0]):
        return [], 0, ["Nothing of this kind has been collected yet."]
    w, args, notes = where(f)
    exprs = LIST_COLS[src][1]
    order = f"{at} {'DESC' if desc else 'ASC'}" if col == 0 else D.sort_sql(exprs, col, desc, f"{at} DESC")
    frm = f"FROM {table} LEFT JOIN tenants t ON t.tenant_id={al}.tenant_id WHERE {w}"
    total = D.q1(f"SELECT COUNT(*) FROM {table} WHERE {w}", *args)
    return D.q(f"SELECT {WANT[src]}, t.name tname {frm} ORDER BY {order} LIMIT ? OFFSET ?", *args, limit, offset), total, notes


def people(f):
    """Today's directory plus everyone this tool has seen who is no longer in it. Returns [(html cells, plain cells)]."""
    a, e, url, out = D.a, D.e, D.url, []
    ws = [w.lower() for w in " ".join((f["find"], f["who"])).split()]
    for t in D.q("SELECT tenant_id, name FROM tenants" + (" WHERE tenant_id=?" if f["tenant"] else ""), *([f["tenant"]] if f["tenant"] else [])):
        tid, T = t["tenant_id"], f"/t/{t['tenant_id']}"
        ids, old = set(), {}
        for r in D.q("SELECT id, upn, name, kind, last FROM names WHERE tenant_id=? AND kind='user' ORDER BY last", tid) if has("names") else []:
            old.setdefault(r["id"], []).append(r)
        for u in D.posture(tid)["users"]:
            ids.add((u.get("id") or "").lower())
            seen = " ".join([u.get("displayName") or "", u.get("userPrincipalName") or "", u.get("mail") or ""] +
                            [f"{r['upn']} {r['name']}" for r in old.get((u.get("id") or "").lower(), [])]).lower()
            if not all(w in seen for w in ws):
                continue
            lk, upn = f"{T}/user/{u['id']}", u.get("userPrincipalName") or ""
            name = u.get("displayName") or upn
            state, mfa = "Enabled" if u.get("accountEnabled") else "Blocked", "Yes" if u["_mfa_ok"] else "Unknown" if u["_mfa_ok"] is None else "No"
            last, roles, sk = show(u["_last"], 16) or "Never", ", ".join(u["_roles"]), ", ".join(u["_skus"])
            out.append(((a(lk, name), a(T, t["name"]), a(url(f"{T}/search", kind="all", find=upn), upn), e(state), e(u.get("userType")), e(roles) or "—",
                         e(sk) or "—", a(lk, mfa) if mfa != "No" else f'<a href="{e(lk)}"><span class="sev High">No</span></a>',
                         a(url(f"{T}/signins", user=upn), last)),
                        [name, t["name"], upn, state, u.get("userType") or "", roles, sk, mfa, last]))
        for i, rs in old.items():
            if i in ids or not D.q1("SELECT 1 FROM snapshots WHERE tenant_id=? AND kind='users' AND ok=1", tid):
                continue
            upn = next((r["upn"] for r in reversed(rs) if r["upn"]), "")
            name = next((r["name"] for r in reversed(rs) if r["name"]), "") or upn
            if upn.lower().startswith("healthmailbox") or not all(w in " ".join(f"{r['upn']} {r['name']}" for r in rs).lower() for w in ws):
                continue
            state = f"Not in the directory (last seen {show(rs[-1]['last'], 10)})"
            out.append(((a(url(f"{T}/search", kind="all", find=upn or name), name), a(T, t["name"]), a(url(f"{T}/search", kind="all", find=upn or name), upn or "—"),
                         f'<span class="sev Info">{e(state)}</span>', "—", "—", "—", "—", "—"), [name, t["name"], upn, state, "", "", "", "", ""]))
    return out


# ---------------------------------------------------------------- the answer in words
PAIR = {"mailbox": ("had access to", "has been given access to"), "group": ("was a member of", "was added to"),
        "role": ("had the admin role", "was given the admin role"), "license": ("had the license", "was given the license")}


def right(act):
    return re.sub(r" (given|removed|changed)$", "", act)


def answer(f):
    """Sentences for "was X ever in Y": each person, each thing, what was given and taken away, and by whom."""
    if f["kind"] not in PAIR or not (f["find"] or f["who"] or f["obj"]):
        return ""
    w, args, _ = where(f)
    rows = D.q(f"SELECT c.*, t.name tname FROM changes c LEFT JOIN tenants t ON t.tenant_id=c.tenant_id WHERE {w} AND c.sign<>0 AND c.ok=1 "
               "ORDER BY c.at LIMIT 2000", *args)
    pairs = {}
    for r in rows:
        what = right(r["act"]) if f["kind"] == "mailbox" else ""
        pairs.setdefault((r["tenant_id"], r["who"].lower(), r["obj"].lower(), what), []).append(r)
    if not pairs:
        return ""
    out = []
    for (tid, _, _, what), rs in sorted(pairs.items(), key=lambda kv: kv[1][-1]["at"], reverse=True)[:25]:
        last, first = rs[-1], rs[0]
        ev = lambda r: D.a(f"/t/{tid}/event/{r['event_id']}", show(r["at"], 16))
        who, obj = f"<b>{D.e(last['who'] or '(unknown)')}</b>", f"<b>{D.e(last['obj'] or '(unknown)')}</b>"
        verb = f"had {D.e(what)} on" if what else PAIR[f["kind"]][0]
        given = [r for r in rs if r["sign"] > 0]
        if last["sign"] < 0:
            s = f"{who} {verb} {obj} until {ev(last)}, when {D.e(last['actor'])} removed {'them' if f['kind'] == 'group' else 'it'}."
            prev = next((r for r in reversed(rs[:-1]) if r["sign"] > 0), None)
            s += f" It was given on {ev(prev)} by {D.e(prev['actor'])}." if prev else \
                f" When it was given is not on record: records for this customer begin {D.e(show(begins(tid), 10))}."
        else:
            s = f"{who} {'was given ' + D.e(what) + ' on' if what else PAIR[f['kind']][1]} {obj} on {ev(last)} by {D.e(last['actor'])}. No removal since then is on record."
        if len(rs) > 2 or (len(rs) == 2 and first["sign"] == last["sign"]):
            s += f' <span class="muted">({len(given)} time(s) given, {len(rs) - len(given)} removed in all.)</span>'
        out.append(f"<li>{s}</li>")
    more = f'<p class="muted">The 25 most recent of {len(pairs)}. The full list is below.</p>' if len(pairs) > 25 else ""
    group_note = '<p class="muted">A group can also give access. If the person is not listed, check ' + \
        D.a(D.url(base(f), kind="group", find=f["who"] or f["find"], tenant=None), "their group changes") + " too.</p>" if f["kind"] == "mailbox" else ""
    return f'<div class="card answer"><b>In short</b><ul>{"".join(out)}</ul>{more}{group_note}</div>'


# ---------------------------------------------------------------- how far back
def begins(tid, src="changes"):
    table, col = {"signins": ("signins", "created"), "email": ("mail_trace", "received"), "held": ("sophos_quarantine", "quarantined")}.get(
        src, ("events", "creation_time"))
    return D.q1(f"SELECT MIN({col}) FROM {table} WHERE tenant_id=?", tid) if has(table) else None


def reach(f, src, total):
    ts = D.q("SELECT tenant_id, name FROM tenants" + (" WHERE tenant_id=?" if f["tenant"] else "") + " ORDER BY name", *([f["tenant"]] if f["tenant"] else []))
    got = [(t, begins(t["tenant_id"], src)) for t in ts]
    have = [b for _, b in got if b]
    if not have:
        return '<p class="muted">No records of this kind have been collected yet.</p>'
    none = "<b>Nothing on record is not the same as never.</b> " if not total else ""
    if len(got) == 1:
        return f'<p class="muted">{none}Records for {D.e(got[0][0]["name"])} begin {D.e(show(have[0], 10))}. Anything earlier cannot be seen here.</p>'
    tab = D.table(["Customer", "Records begin"], [(D.a(f"/t/{t['tenant_id']}/search", t["name"]), D.e(show(b, 16)) if b else "none yet") for t, b in got])
    return f'<p class="muted">{none}Records begin between {D.e(show(min(have), 10))} and {D.e(show(max(have), 10))}, depending on the customer. ' \
           f'Anything earlier cannot be seen here.</p><details><summary>When records begin for each customer</summary>{tab}</details>'


# ---------------------------------------------------------------- questions in plain English (ask.py)
def ask_box(tid, question=""):
    import ask as Q
    if not Q.ready():
        return ""
    if tid and not D.ai_allowed(tid):
        return '<p class="muted">Questions in plain English are off for this customer, because AI is off for it. The search below works as usual.</p>'
    return f'''<form class="hist card ask" method="post" action="/ask">{D.hidden()}<input type="hidden" name="tenant" value="{D.e(tid or "")}">
<div class="row"><label>Ask in plain English<input class="big" type="search" name="q" maxlength="{Q.MAX_LEN}" required value="{D.e(question)}" placeholder="Was Jane ever in the billing mailbox?"></label>
<button class="btn" type="submit" data-busy="Thinking…">Ask</button><button class="btn sec" type="submit" name="preview" value="1">Show what would be sent</button></div>
<p class="muted" style="margin:8px 0 0">The AI only picks the search. Names in your question are swapped for placeholders first, and no records or results are sent.</p></form>'''


def ask_card(params):
    """What was asked and how it was understood, above the result."""
    import ask as Q
    r = Q.load(params.get("ask"), D.LOCAL.sess)
    if not r:
        return D.shown_note(params)
    e, m = D.e, r["mapping"]
    sent = D.a(f"/ask/{r['id']}", "What was sent ›")
    fixed = "".join(f' Read “{e(a)}” as “{e(b)}”.' for a, b in m.get("fixed", []))
    if r["status"] == "error":
        return f'<div class="card"><b>The question could not be read</b><p>{e(r["error"])}</p><p>Use the search boxes below. {sent}</p></div>'
    if r["status"] != "ok":
        return ""
    s = r["search"]
    if not s:
        return f'<div class="card"><b>No search fits that question</b><p>You asked: {e(r["question"])}</p><p>{e(r["reading"])}</p><p class="muted">{fixed} {sent}</p></div>'
    extra = ""
    if s["kind"] == "report" and not s["tenant"]:
        import reports as RP
        rep = RP.BY_ID[s["report"]]
        extra = f"<p>The report <b>{e(rep['title'])}</b> is made for one customer at a time. Pick one:</p><p>" + "".join(
            f'<a class="pill" href="/t/{t["tenant_id"]}/report/{rep["id"]}?ask={r["id"]}">{e(t["name"])}</a>' for t in D.q("SELECT tenant_id, name FROM tenants ORDER BY name")) + "</p>"
    return f'<div class="card"><p style="margin-top:0">You asked: <b>{e(r["question"])}</b></p><p>Looked up: {e(r["reading"])}</p>{extra}' \
           f'<p class="muted">Not what you meant? Change the boxes below, or ask again.{fixed} {sent}</p></div>'


def ask_post(f):
    """POST /ask -> where to go next."""
    import ask as Q
    tid = f.get("tenant") if D.q1("SELECT 1 FROM tenants WHERE tenant_id=?", f.get("tenant") or "") else None
    home = f"/t/{tid}/search" if tid else "/search"
    try:
        aid = Q.ask(f.get("q"), tid, D.LOCAL.sess["id"], preview=f.get("preview") == "1")
    except Q.Refused as ex:
        return D.note(False, str(ex), home)
    r = Q.load(aid, D.LOCAL.sess)
    if r["status"] == "preview":
        return f"/ask/{aid}"
    s = r.get("search")
    if not s or (s["kind"] == "report" and not s["tenant"]):
        return D.url(home, ask=aid)
    t = s.pop("tenant", "")
    if s["kind"] == "report":
        return D.url(f"/t/{t}/report/{s['report']}", ask=aid)
    return D.url(f"/t/{t}/search" if t else "/search", **s, ask=aid)


def p_ask(aid):
    import ask as Q
    r = Q.load(aid, D.LOCAL.sess)
    if not r:
        return None
    e, T = D.e, f"/t/{r['tenant_id']}/search" if r["tenant_id"] else "/search"
    pre = r["status"] == "preview"
    swaps = D.table(["Placeholder", "What it stands for (stays here)"], [(e(k), e(v)) for k, v in r["mapping"]["map"].items()], "No names were found in the question.")
    go = f'''<form class="inline" method="post" action="/ask">{D.hidden()}<input type="hidden" name="tenant" value="{e(r["tenant_id"])}"><input type="hidden" name="q" value="{e(r["question"])}">
<button class="btn" type="submit" data-busy="Thinking…">Ask it now</button></form>''' if pre else ""
    cost = "" if pre or not r["cost_usd"] else f'<p class="muted">{e(r["model"])} · {r["input_tokens"]} in / {r["output_tokens"]} out tokens · ${r["cost_usd"]:.4f}</p>'
    got = f'<h2>What came back</h2><pre>{e(json.dumps(r["out"], indent=1))}</pre>' if r.get("out") else ""
    return D.page("What would be sent" if pre else "What was sent", [("/", "All tenants"), (T, "Search"), (None, "Question")],
                  f'<p>Your question: <b>{e(r["question"])}</b></p>{go}<h2>{"Would be sent" if pre else "Sent"}</h2><pre>{e(r["sent"])}</pre><h2>Names that stay on this server</h2>{swaps}{got}{cost}'
                  f'<details><summary>The fixed instructions that go with every question</summary><pre>{e(Q.system())}</pre></details>',
                  "Nothing has been sent yet." if pre else "The exact text sent to the AI, apart from the fixed instructions at the bottom.")


# ---------------------------------------------------------------- the page
def base(f):
    return f"/t/{f['tenant']}/search" if f.get("_one") else "/search"


def safe(v):
    """A spreadsheet must not run a subject line or file name as a formula."""
    v = "" if v is None else str(v)
    return "'" + v if v and v[0] in "=+-@\t\r" and not re.fullmatch(r"[+-]?[\d.,]+", v) else v


def form(f, tid):
    e, k = D.e, f["kind"] or "all"
    src = source(k)
    opts = "".join(f'<option value="{x[0]}"{" selected" if x[0] == k else ""}>{e(x[1])}</option>' for x in KINDS)
    out = [f'<form class="hist card" method="get" action="{e(base(f))}"><div class="row">'
           f'<label>Search for<input class="big" type="search" name="find" value="{e(f["find"])}" placeholder="{e(KIND[k][4])}" autofocus></label>'
           f'<label>In<select name="kind">{opts}</select></label>']
    if not tid:
        ts = "".join(f'<option value="{e(t["tenant_id"])}"{" selected" if t["tenant_id"] == f["tenant"] else ""}>{e(t["name"])}</option>'
                     for t in D.q("SELECT tenant_id, name FROM tenants ORDER BY name"))
        out.append(f'<label>Customer<select name="tenant"><option value="">All customers</option>{ts}</select></label>')
    out.append('<button class="btn" type="submit">Search</button></div>')
    extra = []
    if src != "people":
        extra += [f'<label>From date<input type="date" name="start" value="{e(f["start"])}"></label>', f'<label>To date<input type="date" name="end" value="{e(f["end"])}"></label>']
    if src == "changes":
        extra += [f'<label>Who it was about<input type="search" name="who" value="{e(f["who"])}"></label>',
                  f'<label>Mailbox, group, role, file or app<input type="search" name="obj" value="{e(f["obj"])}"></label>',
                  f'<label>Done by<input type="search" name="by" value="{e(f["by"])}"></label>',
                  f'<label class="ck"><input type="checkbox" name="auto" value="1"{" checked" if f["auto"] else ""}>Include Microsoft\'s automatic changes</label>']
    if src == "audit":
        extra += [f'<label class="ck"><input type="checkbox" name="deep" value="1"{" checked" if f["deep"] else ""}>Also look inside the full records (slower)</label>']
    if extra:
        is_open = any(f[x] for x in ("start", "end", "who", "obj", "by", "auto", "deep"))
        out.append(f'<details{" open" if is_open else ""} style="margin-top:10px"><summary>More filters</summary><div class="row" style="margin-top:8px">{"".join(extra)}</div></details>')
    return "".join(out) + "</form>"


def p_search(tid, params):
    f = clean(params, tid)
    f["_one"] = bool(tid)
    B = base(f)
    if f["kind"] == "" and any(f[k] for k in ("find", "who", "obj", "by")):
        f["kind"] = "all"
    crumbs = D.tcrumbs(tid, (B, "Search history")) if tid else [("/", "All tenants"), (B, "Search")]
    head = (D.tabs(tid, "/search") if tid else "") + ask_box(tid) + ask_card(params)
    title = "Search history" if tid else "Search"
    sub = ("Everything collected for this customer." if tid else "Everything collected, for every customer at once.") + \
        " Searches run on this server only."
    keep = {k: v for k, v in f.items() if v and k not in ("_one",) and not (tid and k == "tenant")}
    asked = {"ask": params["ask"]} if re.fullmatch(r"\d{1,9}", params.get("ask") or "") else {}
    if not f["kind"]:
        cards = D.table(["Search", "What it answers"], [
            (f'<a href="{D.e(D.url(B, kind=k))}">{D.icon(ic)} {D.e(lab)}</a>', D.e(what)) for k, lab, ic, what, _ in KINDS])
        return D.page(title, crumbs[:-1] + [(None, crumbs[-1][1])], head + form(f, tid) + "<h2>Or pick what you want to know</h2>" + cards, sub)
    kind, src = KIND[f["kind"]], source(f["kind"])
    cols = LIST_COLS[src][0]
    default = (0, False) if src == "people" else (0, True)
    col, desc = D.order_by(params, len(cols), default)
    pg = int(params["page"]) if str(params.get("page", "")).isdigit() and 0 < int(params["page"]) < 10 ** 6 else 1
    want_csv = params.get("format") == "csv"
    limit, offset = (MAX_CSV, 0) if want_csv else (D.PAGE, (pg - 1) * D.PAGE)
    notes = []
    if src == "people":
        got = people(f)
        import reports as RP
        order = RP.sort_rows([(*p, h) for h, p in got], col, desc)
        total, rows = len(order), [(r[-1], list(r[:-1])) for r in order[offset:offset + limit]]
    else:
        raw, total, notes = fetch(f, col, desc, limit, offset)
        rows = [draw(src, r, f, not tid) for r in raw]
    if want_csv:
        buf = io.StringIO()
        wr = csv.writer(buf)
        wr.writerow(cols)
        for _, plain in rows:
            wr.writerow([safe(x) for x in plain])
        return ("csv", f"search-{f['kind']}.csv", buf.getvalue())
    hide = [i for i, c in enumerate(cols) if c == "Customer"] if tid else []
    shown = [c for i, c in enumerate(cols) if i not in hide]
    real = [i for i in range(len(cols)) if i not in hide]
    srt = {"sort": params.get("sort"), "dir": params.get("dir")} if (col, desc) != default else {}
    link = lambda i, d: D.url(B, **keep, **asked, sort=real[i], dir=d)
    pills = "".join(f'<a class="pill {"on" if k[0] == f["kind"] else ""}" href="{D.e(D.url(B, **{**keep, "kind": k[0]}))}">{D.e(k[1])}</a>' for k in KINDS)
    said = "".join(f'<p class="muted">{D.e(n)}</p>' for n in notes)
    csv_link = D.a(D.url(B, **keep, **srt, format="csv"), "Download CSV") + (f" (first {MAX_CSV:,} rows)" if total > MAX_CSV else "") if total else ""
    pgr = D.pager(B, {**keep, **srt, **asked}, pg, total)
    body = head + form(f, tid) + f"<div>{pills}</div>" + (answer(f) if src == "changes" and has("changes") and pg == 1 else "") + \
        f"<h2>{D.e(kind[1])}: {total:,} found</h2><p>{csv_link}</p>" + said + pgr + \
        D.table(shown, [tuple(c for i, c in enumerate(h) if i not in hide) for h, _ in rows],
                "Nothing on record matches. Try part of a name, or a different search above.",
                sort=(link, real.index(col) if col in real else -1, desc, range(len(shown)))) + pgr + \
        (reach(f, src, total) if src != "people" else "")
    return D.page(kind[1], crumbs + [(None, kind[1])], body, D.e(kind[3]))
