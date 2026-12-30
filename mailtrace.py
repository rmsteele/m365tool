#!/usr/bin/env python3
"""Message finder and message history ("life story of an email"). Read-only.

Sources, all read-only:
  - Exchange message trace (Get-MessageTraceV2 / Get-MessageTraceDetailV2, 90 days kept by Microsoft), copied hourly
    into the mail_trace table so searches are instant, and asked live for anything newer.
  - Quarantine (Get-QuarantineMessage).
  - Sophos Email quarantine, when a Sophos credential is saved: the hourly copy in sophos_quarantine, matched by the
    Internet message ID (refreshed first if the copy is more than 10 minutes old).
  - The unified audit log the collector already stores: Send, Create, MailItemsAccessed (opened), Move,
    MoveToDeletedItems, SoftDelete, HardDelete, Defender detections (TIMailData) and quarantine actions, matched by
    the message's Internet message ID.
  - Microsoft Graph, only if the read-only app was given a mail permission: where the message is now (folder, read
    state, Outlook on the web link) in each internal mailbox, including Recoverable Items; with Mail.Read also
    searching message text.

  mailtrace.py collect      hourly copy of message trace (run by exo.py)
  mailtrace.py search k=v   test a search from the command line (from, to, subject, text, start, end)
"""
import base64, datetime as dt, json, logging, os, queue, re, subprocess, sys, threading, time, urllib.parse
from m365lib import Token, day_range, db, http_get, iso, load_tenants, local_day, parse, show, to_local, utcnow

log = logging.getLogger("mailtrace")
HERE = os.path.dirname(os.path.abspath(__file__))
WORKER = os.path.join(HERE, "exo_worker.ps1")
GRAPH = "https://graph.microsoft.com/v1.0"
KEEP_DAYS = 90            # what Microsoft keeps; the first collection backfills this far
CHUNK_DAYS = 10           # Get-MessageTraceV2 allows at most 10 days per query

SCHEMA = """
CREATE TABLE IF NOT EXISTS mail_trace (tenant_id TEXT, trace_id TEXT, recipient TEXT, received TEXT, sender TEXT,
    subject TEXT, status TEXT, from_ip TEXT, to_ip TEXT, size INTEGER, message_id TEXT,
    PRIMARY KEY (tenant_id, trace_id, recipient));
CREATE INDEX IF NOT EXISTS mt_t_time ON mail_trace(tenant_id, received);
CREATE INDEX IF NOT EXISTS mt_t_mid ON mail_trace(tenant_id, message_id);
"""


def prepare(conn):
    conn.executescript(SCHEMA)


def org_domains(conn, tid):
    row = conn.execute("SELECT data FROM snapshots WHERE tenant_id=? AND kind='organization'", (tid,)).fetchone()
    org = json.loads(row[0]) if row else {}
    org = org[0] if isinstance(org, list) and org else (org if isinstance(org, dict) else {})
    return {d["name"].lower() for d in org.get("verifiedDomains") or []}


def initial_domain(conn, tid):
    row = conn.execute("SELECT data FROM snapshots WHERE tenant_id=? AND kind='organization'", (tid,)).fetchone()
    org = json.loads(row[0]) if row else {}
    org = org[0] if isinstance(org, list) and org else (org if isinstance(org, dict) else {})
    return next((d["name"] for d in org.get("verifiedDomains") or [] if d.get("isInitial")), None)


def tenant(tid):
    t = next((t for t in load_tenants() if t["tenant_id"] == tid), None)
    if not t:
        raise RuntimeError("this tenant is disconnected")
    return t


# ------------------------------------------------------------------ PowerShell helper
class Worker:
    """One long-running pwsh per tenant, signed in once. Thread-safe; restarts when it dies; stops when idle."""
    IDLE = 20 * 60

    def __init__(self, tid):
        self.tid, self.p, self.lock, self.used = tid, None, threading.Lock(), 0
        self.out = queue.Queue()

    def _start(self):
        if not tenant(self.tid)["exchange"]:
            raise RuntimeError("Exchange reading is not turned on for this tenant (Settings > Tenants)")
        conn = db(readonly=True)
        org = initial_domain(conn, self.tid)
        conn.close()
        if not org:
            raise RuntimeError("no organization snapshot yet")
        t = tenant(self.tid)
        env = {**os.environ, "NO_COLOR": "1", "POWERSHELL_TELEMETRY_OPTOUT": "1", "TZ": "UTC"}   # Exchange reads dates as local time
        self.p = subprocess.Popen(["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", WORKER, "-AppId", t["client_id"],
                                   "-Organization", org, "-CertFile", t["crt"], "-KeyFile", t["key"]],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                  bufsize=1, env=env)
        self.out = queue.Queue()
        err = []
        threading.Thread(target=self._read, args=(self.p.stdout, self.out), daemon=True).start()
        threading.Thread(target=self._drain, args=(self.p.stderr, err), daemon=True).start()
        self.err = err
        line = self._next(120)
        while line is not None and line != "@@READY":
            line = self._next(120)
        if line != "@@READY":
            self.stop()
            msg = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", " ".join(err[-5:]))
            raise RuntimeError("Exchange sign-in failed: " + (msg[:300] or "no answer"))

    @staticmethod
    def _read(stream, q):
        for line in stream:
            q.put(line.rstrip("\n"))
        q.put(None)

    @staticmethod
    def _drain(stream, keep):
        for line in stream:
            keep.append(line.strip())
            del keep[:-20]

    def _next(self, timeout):
        try:
            return self.out.get(timeout=timeout)
        except queue.Empty:
            return None

    def call(self, req, timeout=300):
        with self.lock:
            if self.p is None or self.p.poll() is not None:
                self._start()
            self.p.stdin.write(json.dumps(req) + "\n")
            self.p.stdin.flush()
            deadline = time.time() + timeout
            while True:
                line = self._next(max(1, deadline - time.time()))
                if line is None:
                    self.stop()
                    raise RuntimeError("Exchange lookup timed out or the helper stopped")
                if line.startswith("@@RESULT "):
                    self.used = time.time()
                    res = json.loads(line[9:])
                    if not res.get("ok"):
                        raise RuntimeError(res.get("error") or "Exchange lookup failed")
                    return res

    def stop(self):
        if self.p:
            try:
                self.p.stdin.close()
                self.p.wait(10)
            except Exception:
                self.p.kill()
        self.p = None


WORKERS, WLOCK = {}, threading.Lock()


def worker(tid):
    with WLOCK:
        if tid not in WORKERS:
            WORKERS[tid] = Worker(tid)
            threading.Thread(target=_reaper, daemon=True).start() if len(WORKERS) == 1 else None
        return WORKERS[tid]


def _reaper():
    while True:
        time.sleep(60)
        for w in list(WORKERS.values()):
            if w.p and time.time() - w.used > Worker.IDLE and w.lock.acquire(blocking=False):
                try:
                    w.stop()
                finally:
                    w.lock.release()


def stop_all():
    for w in WORKERS.values():
        w.stop()


# ------------------------------------------------------------------ message trace copy
def isoz(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def store(conn, tid, rows):
    n = 0
    for r in rows:
        tr, rc = r.get("MessageTraceId"), (r.get("RecipientAddress") or "").lower()
        if not tr or not rc:
            continue
        conn.execute("INSERT INTO mail_trace VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(tenant_id, trace_id, recipient) DO UPDATE SET "
                     "status=excluded.status, to_ip=excluded.to_ip, received=excluded.received",
                     (tid, tr, rc, (r.get("Received") or "").rstrip("Z"), (r.get("SenderAddress") or "").lower(),
                      r.get("Subject") or "", r.get("Status") or "", r.get("FromIP") or "", r.get("ToIP") or "",
                      int(r.get("Size") or 0), r.get("MessageId") or ""))
        n += 1
    conn.commit()
    return n


def trace_range(tid, start, end, **filters):
    """Live message trace over any range up to 90 days, in 10-day pieces."""
    w, out, truncated = worker(tid), [], False
    floor = utcnow() - dt.timedelta(days=KEEP_DAYS) + dt.timedelta(minutes=5)
    s = max(start, floor)
    while s < end:
        e = min(end, s + dt.timedelta(days=CHUNK_DAYS))
        res = w.call({"cmd": "trace", "start": isoz(s), "end": isoz(e), **{k: v for k, v in filters.items() if v}})
        out += res.get("rows") or []
        truncated = truncated or res.get("truncated")
        s = e
    return out, truncated


def collect(conn, tid):
    """Hourly: copy message trace since the last copy (first time: the last 90 days)."""
    prepare(conn)
    row = conn.execute("SELECT last_end FROM cursor WHERE tenant_id=? AND content_type='mailtrace'", (tid,)).fetchone()
    now = utcnow().replace(microsecond=0)
    start = (parse(row[0]) - dt.timedelta(hours=2)) if row else now - dt.timedelta(days=KEEP_DAYS)
    rows, _ = trace_range(tid, start, now)
    n = store(conn, tid, rows)
    conn.execute("INSERT INTO cursor VALUES (?,?,?) ON CONFLICT(tenant_id, content_type) DO UPDATE SET last_end=excluded.last_end",
                 (tid, "mailtrace", iso(now)))
    conn.commit()
    return n


# ------------------------------------------------------------------ Microsoft Graph (optional mail permission)
TOKENS = {}


def gtoken(tid):
    t = tenant(tid)
    if tid not in TOKENS:
        TOKENS[tid] = Token(t, "https://graph.microsoft.com/.default")
    return TOKENS[tid]


def mail_perms(tid):
    """Which Graph mail permissions the read-only app holds: set of 'Mail.Read', 'Mail.ReadBasic.All', ..."""
    try:
        tok = gtoken(tid).get()
        body = tok.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        return {r for r in claims.get("roles") or [] if r.startswith("Mail.")}
    except Exception as ex:
        log.warning("token roles: %s", ex)
        return set()


def can_locate(perms):
    return bool(perms & {"Mail.Read", "Mail.ReadBasic.All", "Mail.ReadBasic", "Mail.ReadWrite"})


def can_search_text(perms):
    return bool(perms & {"Mail.Read", "Mail.ReadWrite"})


def gget(tid, path):
    j, _ = http_get(gtoken(tid), GRAPH + path, tries=3)
    return j


def folder_path(tid, upn, fid, cache):
    names, guard = [], 0
    while fid and guard < 12:
        key = (upn, fid)
        if key not in cache:
            try:
                cache[key] = gget(tid, f"/users/{urllib.parse.quote(upn)}/mailFolders/{fid}?$select=displayName,parentFolderId")
            except Exception:
                cache[key] = None
        f = cache[key]
        if not f or not f.get("displayName"):
            break          # the hidden root above Top of Information Store has no name and is its own parent
        names.append(f["displayName"])
        parent = f.get("parentFolderId")
        fid, guard = (None if parent == fid else parent), guard + 1
    names = [n for n in reversed(names) if n not in ("Top of Information Store", "")]
    return " › ".join(names) or "?"


RECOVERABLE = (("recoverableitemsdeletions", "Recoverable Items › Deletions (deleted from Deleted Items; the user can still "
                "restore it with Recover deleted items)"),
               ("recoverableitemspurges", "Recoverable Items › Purges (purged; kept only because of a hold or retention policy)"),
               ("recoverableitemsversions", "Recoverable Items › Versions (an earlier copy kept by a hold)"))


def locate(tid, upn, mid):
    """Where is this message in this mailbox right now? Returns a list of copies."""
    sel = "$select=id,subject,parentFolderId,receivedDateTime,sentDateTime,isRead,webLink,flag,isDraft"
    flt = "$filter=" + urllib.parse.quote(f"internetMessageId eq '{mid}'")
    u = urllib.parse.quote(upn)
    cache, out = {}, []
    try:
        for m in gget(tid, f"/users/{u}/messages?{flt}&{sel}").get("value", []):
            out.append({"mailbox": upn, "folder": folder_path(tid, upn, m.get("parentFolderId"), cache), "read": m.get("isRead"),
                        "link": m.get("webLink"), "flag": (m.get("flag") or {}).get("flagStatus"), "recoverable": False})
    except Exception as ex:
        return [{"mailbox": upn, "error": str(ex)[:200]}]
    for wk, label in RECOVERABLE:
        try:
            for m in gget(tid, f"/users/{u}/mailFolders/{wk}/messages?{flt}&{sel}").get("value", []):
                out.append({"mailbox": upn, "folder": label, "read": m.get("isRead"), "link": None, "recoverable": True})
        except Exception:
            pass
    return out


def text_search(tid, mailboxes, text, start, end, limit=50):
    """Search message text and subjects in each mailbox (needs Mail.Read). Returns trace-like rows."""
    rows = []
    kql = '"' + text.replace('"', " ") + '"'
    for upn in mailboxes:
        try:
            j = gget(tid, f"/users/{urllib.parse.quote(upn)}/messages?$search={urllib.parse.quote(kql)}&$top={limit}"
                          "&$select=internetMessageId,subject,from,toRecipients,receivedDateTime,parentFolderId")
        except Exception as ex:
            log.warning("text search %s: %s", upn, ex)
            continue
        for m in j.get("value", []):
            rd = (m.get("receivedDateTime") or "").rstrip("Z")
            if rd and (rd < iso(start) or rd > iso(end)):
                continue
            rows.append({"received": rd, "sender": ((m.get("from") or {}).get("emailAddress") or {}).get("address", "").lower(),
                         "recipient": upn.lower(), "subject": m.get("subject") or "", "status": "Found in mailbox",
                         "message_id": m.get("internetMessageId") or "", "trace_id": "", "size": 0, "from_ip": "", "to_ip": ""})
    return rows


# ------------------------------------------------------------------ search
def search(tid, f, live=True):
    """f: from, to, subject, text, start, end (YYYY-MM-DD). Returns dict(rows, notes)."""
    conn = db()
    prepare(conn)
    notes = []
    end = parse(day_range(f["end"])[1]) - dt.timedelta(seconds=1) if f.get("end") else utcnow()
    start = parse(day_range(f["start"])[0]) if f.get("start") else end - dt.timedelta(days=10)
    if end > utcnow():
        end = utcnow()
    oldest = utcnow() - dt.timedelta(days=KEEP_DAYS)
    if start < oldest:
        notes.append(f"Microsoft keeps message trace for 90 days, so the search starts at {local_day(iso(oldest))}.")
    fr, to, subj = (f.get("from") or "").strip().lower(), (f.get("to") or "").strip().lower(), (f.get("subject") or "").strip()
    if live:
        def addr(v):
            return v if re.fullmatch(r"[^@\s]+@[^@\s]+", v) else (f"*{v}" if re.fullmatch(r"@[^@\s]+", v) else None)
        try:
            rows, trunc = trace_range(tid, start, end, sender=addr(fr), recipient=addr(to), subject=subj or None)
            store(conn, tid, rows)
            if trunc:
                notes.append("Exchange returned its maximum number of results: narrow the search to see everything.")
        except Exception as ex:
            notes.append(f"Live Exchange search failed ({str(ex)[:160]}); showing the stored copy only.")
    cond, args = ["tenant_id=?", "received>=?", "received<=?"], [tid, iso(start), iso(end)]
    for col, v in (("sender", fr), ("recipient", to)):
        if v:
            cond.append(f"{col} LIKE ?")
            args.append(f"%{v}%")
    if subj:
        cond.append("subject LIKE ?")
        args.append(f"%{subj}%")
    rows = [dict(r) for r in conn.execute(f"SELECT * FROM mail_trace WHERE {' AND '.join(cond)} ORDER BY received DESC LIMIT 2000", args)]
    text = (f.get("text") or "").strip()
    if text:
        perms = mail_perms(tid)
        if not can_search_text(perms):
            notes.append("Searching the message text needs the Mail.Read permission on the read-only app (see Settings). "
                         "The other fields were searched.")
        else:
            internal = mailbox_list(conn, tid)
            if to:
                internal = [m for m in internal if to in m] or internal
            elif fr and any(fr in m for m in internal):
                internal = [m for m in internal if fr in m]
            hits = text_search(tid, internal, text, start, end)
            if fr:
                hits = [h for h in hits if fr in h["sender"] or fr in h["recipient"]]
            if subj:
                hits = [h for h in hits if subj.lower() in h["subject"].lower()]
            ids = {h["message_id"] for h in hits}
            known = [r for r in rows if r["message_id"] in ids]
            seen = {r["message_id"] for r in known}
            rows = known + [h for h in hits if h["message_id"] not in seen]
            notes.append(f"Message text searched in {len(internal)} mailbox(es).")
    try:
        import sophos as SO
        SO.refresh(conn, tid)                     # so the list can say what Sophos held or released
    except Exception as ex:
        notes.append(f"Sophos quarantine check failed: {str(ex)[:160]}")
    conn.close()
    return {"rows": rows, "notes": notes, "start": iso(start), "end": iso(end)}


def mailbox_list(conn, tid):
    row = conn.execute("SELECT data FROM snapshots WHERE tenant_id=? AND kind='exo'", (tid,)).fetchone()
    if row:
        d = json.loads(row[0])
        return sorted({(m.get("smtp") or "").lower() for m in d.get("mailboxes") or [] if m.get("smtp")})
    row = conn.execute("SELECT data FROM snapshots WHERE tenant_id=? AND kind='users'", (tid,)).fetchone()
    return sorted({(u.get("mail") or "").lower() for u in json.loads(row[0]) if u.get("mail")}) if row else []


# ------------------------------------------------------------------ message history
def mep(data):
    """Message trace detail Data XML -> {name: value}."""
    return {m.group(1): m.group(3) for m in re.finditer(r'<MEP Name="([^"]+)" (\w+)="([^"]*)"', data or "")}


CLIENTS = [("OWA", "Outlook on the web"), ("MSExchangeRPC", "Outlook for Windows"), ("OutlookService", "Outlook mobile"),
           ("ActiveSync", "a phone mail app (Exchange ActiveSync)"), ("IMAP4", "an IMAP mail program"), ("POP3", "a POP mail program"),
           ("WebServices", "a program using Exchange Web Services"), ("REST", "an app using Microsoft Graph or the new Outlook"),
           ("Microsoft Exchange Server", "Exchange itself (for example an inbox rule)"), ("Monarch", "the new Outlook")]


def client_name(ci):
    ci = ci or ""
    for k, v in CLIENTS:
        if f"Client={k}" in ci or (k == "Monarch" and "Monarch" in ci):
            return v
    return "an unknown program" if not ci else ci.split(";")[0].replace("Client=", "")


def fmt_time(s, zone=True):
    t = to_local(s)
    return f"{t:%a %b %d %Y}, {show(s, 19, zone)[11:]}" if t else s or "?"


DETAIL_EVENTS = {
    "Receive": "Microsoft 365 received the message",
    "Submit": "the message was handed to Microsoft 365's mail delivery service",
    "Spam Diagnostics": "the spam filter checked the message",
    "Spam": "the spam filter marked the message as spam",
    "Malware": "the malware scanner checked the message",
    "Transport rule": "a mail flow rule acted on the message",
    "Deliver": "the message was delivered to the mailbox",
    "Send external": "the message was sent out to the recipient's mail server on the internet",
    "Fail": "delivery failed",
    "Defer": "delivery was delayed and will be retried",
    "Expand": "a group address was expanded to its members",
    "Redirect": "the message was redirected to another address",
    "Resolve": "the recipient address was resolved to a mailbox",
    "Drop": "the message was dropped (not delivered)",
    "Journal": "a copy was made for journaling",
    "Quarantine": "the message was put in quarantine",
    "Moderation": "the message is waiting for a moderator",
    "Process": "the message was processed",
}


def history(tid, mid, when=None):
    """Everything known about one message (Internet message ID). Returns dict for the dashboard."""
    conn = db()
    prepare(conn)
    notes, steps, copies = [], [], []
    domains = org_domains(conn, tid)
    internal = lambda a: (a or "").split("@")[-1].lower() in domains
    # 1. trace rows (stored, then live around the date)
    rows = [dict(r) for r in conn.execute("SELECT * FROM mail_trace WHERE tenant_id=? AND message_id=? ORDER BY received", (tid, mid))]
    center = parse(rows[0]["received"]) if rows else (parse(when + "T12:00:00") if when else None)
    try:
        if center:
            live, _ = trace_range(tid, center - dt.timedelta(days=2), min(utcnow(), center + dt.timedelta(days=3)), messageId=mid)
        else:
            live, _ = trace_range(tid, utcnow() - dt.timedelta(days=KEEP_DAYS), utcnow(), messageId=mid)
        store(conn, tid, live)
        rows = [dict(r) for r in conn.execute("SELECT * FROM mail_trace WHERE tenant_id=? AND message_id=? ORDER BY received", (tid, mid))]
    except Exception as ex:
        notes.append(f"Live message trace failed: {str(ex)[:200]}")
    sender = rows[0]["sender"] if rows else ""
    subject = rows[0]["subject"] if rows else ""
    recipients = sorted({r["recipient"] for r in rows})
    # 2. trace detail per recipient
    w, seen_lines = None, set()
    for r in rows:
        try:
            w = w or worker(tid)
            det = w.call({"cmd": "detail", "traceId": r["trace_id"], "recipient": r["recipient"]}).get("rows") or []
        except Exception as ex:
            notes.append(f"Trace details for {r['recipient']} failed: {str(ex)[:160]}")
            continue
        for d in det:
            ev = d.get("Event") or ""
            data = mep(d.get("Data"))
            text = DETAIL_EVENTS.get(ev, ev or "event")
            extra = []
            det_txt = (d.get("Detail") or "").strip()
            m = re.search(r"Transport rule: '([^']+)'", det_txt)
            if ev == "Transport rule" and m:
                text, det_txt = f"the mail flow rule “{m.group(1)}” acted on the message", ""
            elif ev == "Send external" and internal(r["recipient"]):
                hm = re.search(r"Message sent to (\S+)(?: at (\S+))?", det_txt)
                text = ("the message was sent out to an outside service" + (f" ({hm.group(1)})" if hm else "") +
                        " for scanning before delivery; clean mail comes back to Microsoft 365 afterwards")
                det_txt = ""
            elif ev == "Defer" and "detonation" in det_txt.lower():
                text, det_txt = ("delivery waited while Microsoft Defender tested the message's links or attachments in a "
                                 "safe sandbox"), ""
            elif ev == "Spam":
                text = "the spam filter marked the message as spam"
                det_txt = "" if "No detail" in det_txt else det_txt
            if ev == "Spam Diagnostics":
                scl = data.get("SCL") or data.get("SpamConfidenceLevel")
                if scl not in (None, ""):
                    extra.append({"-1": "skipped: trusted sender or internal mail", "0": "not spam", "1": "not spam",
                                  "5": "spam", "6": "spam", "9": "high-confidence spam"}.get(scl, f"spam score {scl}"))
            for k in ("DeliveryFolder", "Folder", "FolderPath"):
                if data.get(k):
                    extra.append(f"folder: {data[k]}")
            if det_txt:
                extra.append(det_txt.rstrip("."))
            line = f"For {r['recipient']}: {text}" + (" (" + "; ".join(extra) + ")" if extra else "") + "."
            tm = d.get("Date") or r["received"]
            if (tm, line) in seen_lines:
                continue
            seen_lines.add((tm, line))
            steps.append({"time": tm, "who": "Microsoft 365", "kind": "transport", "text": line,
                          "raw": {k: v for k, v in d.items() if k in ("Event", "Action", "Detail", "Data")}})
    for r in rows:
        if not internal(r["recipient"]) and r["status"] == "Delivered":
            steps.append({"time": r["received"], "who": "Microsoft 365", "kind": "outside",
                          "text": f"{r['recipient']} is outside your organization. Their mail server" +
                                  (f" ({r['to_ip']})" if r["to_ip"] else "") + " accepted the message. After this it is in the "
                                  "other company's system and cannot be traced from here.", "raw": None})
    # 3. quarantine
    quarantine = []
    try:
        w = w or worker(tid)
        quarantine = w.call({"cmd": "quarantine", "messageId": mid}).get("rows") or []
    except Exception as ex:
        notes.append(f"Quarantine check failed: {str(ex)[:160]}")
    for qm in quarantine:
        rel = qm.get("ReleaseStatus") or ""
        steps.append({"time": qm.get("ReceivedTime") or "", "who": "Microsoft Defender", "kind": "quarantine",
                      "text": f"The message was held in quarantine as {qm.get('QuarantineTypes') or qm.get('Type') or 'suspicious'}"
                              + (f" by policy {qm['PolicyName']}" if qm.get("PolicyName") else "")
                              + (f". Release status: {rel}" if rel else "")
                              + (f". It will be deleted automatically on {fmt_time(qm['Expires'])}" if qm.get("Expires") else "") + ".",
                      "raw": None})
    # 3b. Sophos Email quarantine (the hourly copy, refreshed when old, plus a live check of this sender)
    sophos_recs, sophos_out, sender_dns = [], [], None
    try:
        import sophos as SO
        if SO.configured():
            lc = SO.refresh(conn, tid)
            if lc and lc.get("ok") and sender and center:
                SO.check_sender(conn, tid, sender, center)
            sophos_recs = SO.records_for(conn, tid, mid)
            if lc and not lc.get("ok"):
                notes.append(f"Sophos quarantine check failed: {str(lc.get('error'))[:160]}")
            elif lc and lc.get("audit_error"):
                notes.append("Sophos's audit log could not be read, so who released a message or allowed its sender is not known: "
                             + str(lc["audit_error"])[:160])
            if lc:
                frm = sender or next((x["sender"] for x in sophos_recs), "")
                sophos_out = SO.outcomes(SO.audit_events(conn, tid), frm, subject or next((x["subject"] for x in sophos_recs), ""),
                                         [r for r in rows if internal(r["recipient"])], sophos_recs, SO.others_from(conn, tid, frm, mid))
                if frm and any({o["reason"], *(o.get("others") or [])} & {"dmarc", "spf", "dkim"} for o in sophos_out):
                    import emailcheck
                    sender_dns = {"domain": frm.split("@")[-1], **emailcheck.dns_profile(frm.split("@")[-1])}
    except Exception as ex:
        notes.append(f"Sophos quarantine check failed: {str(ex)[:160]}")
    for sq in sophos_recs:
        who_for = sq["for_recipient"] or sq["recipients"] or "the recipient"
        if not subject:
            subject = sq["subject"]
        if sq["kind"] == "post-delivery":
            txt = (f"Sophos Email took the message back out of {who_for}'s mailbox after it was delivered and put it in "
                   f"post-delivery quarantine because of {SO.reason_text(sq['reason'])}")
        else:
            txt = f"Sophos Email put the message for {who_for} in quarantine because of {SO.reason_text(sq['reason'])}"
        if sq["reason_detail"]:
            txt += f" ({SO.detail_text(sq['reason_detail'])})"
        txt += "." if sq["gone"] else (". It stays there until someone releases it or it expires (normally after 30 days). "
                                       "Release or delete it in Sophos Central; m365tool only reads.")
        steps.append({"time": sq["quarantined"] or sq["received"], "who": "Sophos Email", "kind": "sophos", "text": txt,
                      "link": "https://central.sophos.com/manage/email/quarantine", "link_text": "Sophos Central quarantine",
                      "raw": None})
    for o in sophos_out:
        if o["state"] == "held":
            continue                                  # the step above says it
        if not o["reason"]:
            steps.append({"time": o["held_at"] or "", "who": "Sophos Email", "kind": "sophos", "raw": None, "text":
                          f"Sophos Email {'most likely ' if o['state'] == 'likely' else ''}put the message for {o['recipient']} in "
                          "quarantine. " + SO.explain_reason(o)})
        if o["at"] or o["back"]:
            steps.append({"time": o["at"] or o["back"], "who": o["who"] or "Sophos Email", "kind": "sophos", "raw": None,
                          "text": SO.explain_state(o, fmt_time)})
        if o["allowed_with_release"]:
            steps.append({"time": o["allowed_with_release"]["at"], "who": o["allowed_with_release"]["who"], "kind": "sophos", "raw": None,
                          "text": f"{sender} was added to the Sophos allow list" + (f" for {o['recipient']} only." if o["allowed_with_release"]["own"] else ".")})
    # 4. audit log records that name this message
    t0 = (center or utcnow() - dt.timedelta(days=KEEP_DAYS)) - dt.timedelta(days=2)
    evs = conn.execute("SELECT id, creation_time, operation, user_id, client_ip, raw FROM events WHERE tenant_id=? AND creation_time>=? "
                       "AND raw LIKE ? ORDER BY creation_time", (tid, iso(t0), f"%{mid}%")).fetchall()
    opened = {}
    for ev in evs:
        rec = json.loads(ev["raw"])
        op, who, ip = ev["operation"], ev["user_id"] or "someone", ev["client_ip"] or rec.get("ClientIPAddress") or ""
        cl = client_name(rec.get("ClientInfoString"))
        where = f" using {cl}" + (f" from IP address {ip}" if ip else "")
        mbx = rec.get("MailboxOwnerUPN") or ""
        other = f" in {mbx}'s mailbox" if mbx and mbx.lower() != (who or "").lower() else ""
        item = rec.get("Item") or {}
        aff = [x for x in rec.get("AffectedItems") or [] if x.get("InternetMessageId") == mid]
        src = ((aff[0] if aff else item).get("ParentFolder") or {}).get("Path", "").strip("\\") or "a folder"
        link = f"/t/{tid}/event/{ev['id']}"
        if not subject:
            subject = item.get("Subject") or (aff[0].get("Subject") if aff else "") or rec.get("Subject") or ""
        if op == "MailItemsAccessed":
            key = (who, cl, ip, ev["creation_time"][:13])
            if key in opened:
                opened[key]["count"] += 1
                continue
            s = {"time": ev["creation_time"], "who": who, "kind": "opened", "count": 1, "link": link,
                 "text": f"{who} opened or read the message{other}{where}.", "raw": None}
            opened[key] = s
            steps.append(s)
        elif op == "Send":
            steps.append({"time": ev["creation_time"], "who": who, "kind": "sent", "link": link,
                          "text": f"{who} sent the message{other}{where}" + (" (as a delegate)" if str(rec.get("LogonType")) == "2" else "")
                                  + ".", "raw": None})
        elif op in ("SendAs", "SendOnBehalf"):
            steps.append({"time": ev["creation_time"], "who": who, "kind": "sent", "link": link,
                          "text": f"{who} sent the message as another mailbox ({op}){where}.", "raw": None})
        elif op == "Create":
            steps.append({"time": ev["creation_time"], "who": who, "kind": "created", "link": link,
                          "text": f"{who} created the message (for example a draft) in {src}{where}.", "raw": None})
        elif op == "MoveToDeletedItems":
            steps.append({"time": ev["creation_time"], "who": who, "kind": "deleted", "link": link,
                          "text": f"{who} deleted the message{other}: it moved from {src} to Deleted Items{where}. "
                                  "It can still be restored from Deleted Items.", "raw": None})
        elif op == "SoftDelete":
            steps.append({"time": ev["creation_time"], "who": who, "kind": "deleted", "link": link,
                          "text": f"{who} deleted the message from {src}{other}{where}. It is no longer visible in the mailbox but "
                                  "went to Recoverable Items, where the user can bring it back with Recover deleted items "
                                  "(normally for 14 days).", "raw": None})
        elif op == "HardDelete":
            steps.append({"time": ev["creation_time"], "who": who, "kind": "purged", "link": link,
                          "text": f"{who} permanently deleted (purged) the message from {src}{other}{where}. Only a hold or "
                                  "retention policy keeps a copy after this.", "raw": None})
        elif op == "Move":
            dst = (rec.get("DestFolder") or {}).get("Path", "").strip("\\") or "another folder"
            steps.append({"time": ev["creation_time"], "who": who, "kind": "moved", "link": link,
                          "text": f"{who} moved the message from {src} to {dst}{other}{where}.", "raw": None})
        elif op == "Update":
            steps.append({"time": ev["creation_time"], "who": who, "kind": "changed", "link": link,
                          "text": f"{who} changed the message (for example flagged or edited it){other}{where}.", "raw": None})
        elif op == "AttachmentAccess":
            steps.append({"time": ev["creation_time"], "who": who, "kind": "opened", "link": link,
                          "text": f"{who} opened an attachment of the message{where}.", "raw": None})
        elif op == "TIMailData":
            auth = {a_.get("Name"): a_.get("Value") for a_ in _pylist(rec.get("AuthDetails"))}
            authtxt = ", ".join(f"{k} {v}" for k, v in auth.items() if k in ("SPF", "DKIM", "DMARC", "CompAuth"))
            tech = "; ".join(_pylist(rec.get("ThreatsAndDetectionTech")))
            steps.append({"time": rec.get("MessageTime") or ev["creation_time"], "who": "Microsoft Defender", "kind": "verdict",
                          "link": rec.get("EventDeepLink"), "link_text": "Open in Microsoft Defender",
                          "text": f"Microsoft Defender judged the message: {rec.get('Verdict') or 'no verdict'}"
                                  + (f" ({tech})" if tech else "")
                                  + (f". Sender checks: {authtxt}" if authtxt else "")
                                  + (f". Came from IP address {rec['SenderIp']}" if rec.get("SenderIp") else "")
                                  + (f". Action: {rec['DeliveryAction']}" if rec.get("DeliveryAction") else "")
                                  + (f", first delivered to {rec['OriginalDeliveryLocation']}" if rec.get("OriginalDeliveryLocation") else "")
                                  + (f", now in {rec['LatestDeliveryLocation']}" if rec.get("LatestDeliveryLocation") and
                                     rec.get("LatestDeliveryLocation") != rec.get("OriginalDeliveryLocation") else "") + ".",
                          "raw": None})
        else:
            steps.append({"time": ev["creation_time"], "who": who, "kind": "other", "link": link,
                          "text": f"{who}: {op}{other}{where}.", "raw": None})
    for s in opened.values():
        if s["count"] > 1:
            s["text"] = s["text"][:-1] + f" ({s['count']} times within that hour)."
    oldest = conn.execute("SELECT MIN(creation_time) FROM events WHERE tenant_id=?", (tid,)).fetchone()[0]
    if center and oldest and iso(center) < oldest:
        notes.append(f"The audit log copy starts {fmt_time(oldest)}: opens, moves and deletions before then are not known here. "
                     "Microsoft's own audit search in Purview keeps 180 days.")
    # 5. where is it now (Graph)
    perms = mail_perms(tid)
    check = sorted({x for x in recipients + ([sender] if sender else []) if internal(x)})
    if not can_locate(perms):
        notes.append("Where the message is now (folder and a link to open it) needs the Mail.ReadBasic.All or Mail.Read "
                     "permission on the read-only app (see Settings).")
    else:
        for upn in check:
            found = locate(tid, upn, mid)
            copies += found or [{"mailbox": upn, "folder": None}]
    rank = {"created": 0, "sent": 1, "transport": 2, "verdict": 3, "quarantine": 4, "sophos": 4, "outside": 5}
    steps.sort(key=lambda s: ((s["time"] or "").rstrip("Z")[:19], rank.get(s["kind"], 9)))
    conn.close()
    return {"mid": mid, "sender": sender, "subject": subject, "recipients": recipients, "rows": rows, "steps": steps,
            "copies": copies, "quarantine": quarantine, "sophos": sophos_recs, "sophos_out": sophos_out, "sender_dns": sender_dns, "notes": notes, "internal_sender": internal(sender),
            "checked": iso(utcnow()), "perms": sorted(perms)}


def _pylist(v):
    """Audit fields that hold Python-style list text, e.g. "[{'Name': 'SPF', 'Value': 'Pass'}]"."""
    if isinstance(v, list):
        return v
    if not v:
        return []
    try:
        import ast
        x = ast.literal_eval(v)
        return x if isinstance(x, list) else [x]
    except Exception:
        return [v]


def summary(h):
    """One plain paragraph: who sent it, where it went, where it is now."""
    if not h["rows"] and not h["steps"]:
        return "Nothing was found for this message in message trace, the audit log or either quarantine."
    parts = []
    first = h["rows"][0]["received"] if h["rows"] else h["steps"][0]["time"]
    parts.append(f"{h['sender'] or 'Someone'} sent “{h['subject'] or '(no subject)'}” on {fmt_time(first)}"
                 + (f" to {', '.join(h['recipients'][:6])}" + (f" and {len(h['recipients']) - 6} more" if len(h['recipients']) > 6 else "")
                    if h["recipients"] else "") + ".")
    final = {}
    for r in sorted(h["rows"], key=lambda r: r["received"] or ""):
        final[r["recipient"]] = r          # a recipient can appear twice, e.g. out to a filtering service and back
    held_at = {o["recipient"] for o in h.get("sophos_out") or [] if o["state"] == "held"}
    st = {}
    for rc, r in final.items():
        k = r["status"] or "unknown"
        if k == "Delivered" and r.get("to_ip") and rc.lower() in held_at:
            k = "HeldBySophos"              # Microsoft handed it to Sophos, and Sophos kept it
        st.setdefault(k, []).append(rc)
    meaning = {"Delivered": "delivered", "Failed": "NOT delivered (failed)", "Quarantined": "held in quarantine",
               "FilteredAsSpam": "delivered to Junk (filtered as spam)", "Pending": "still being delivered",
               "Expanded": "sent to a group, which was expanded to its members", "GettingStatus": "still being checked",
               "Resolved": "passed on to another address (an alias or forwarding)",
               "HeldBySophos": "handed to Sophos Email for scanning, which kept it"}
    for k, v in st.items():
        txt = meaning.get(k, k)
        parts.append(f"{txt[:1].upper()}{txt[1:]}: {', '.join(v[:6])}" + (f" and {len(v) - 6} more" if len(v) > 6 else "") + ".")
    sq = h.get("sophos") or []
    pulled = sorted({x["for_recipient"] or x["recipients"] for x in sq if x["kind"] == "post-delivery"})
    said = {"held": "Sophos Email still has it in quarantine for", "released": "Sophos Email put it in quarantine and it was later released for",
            "deleted": "It was deleted from Sophos quarantine, never delivered, for", "expired": "It expired in Sophos quarantine, never delivered, for",
            "left": "It was in Sophos quarantine and is no longer listed there for", "likely": "Sophos Email probably quarantined it before it was delivered to"}
    for k, txt in said.items():
        who = [o["recipient"] for o in h.get("sophos_out") or [] if o["state"] == k]
        if who:
            parts.append(f"{txt} {', '.join(who[:6])}" + (f" and {len(who) - 6} more" if len(who) > 6 else "") + ".")
    if pulled:
        parts.append(f"Sophos Email removed it after delivery from: {', '.join(pulled[:6])}.")
    now = [c for c in h["copies"] if c.get("folder")]
    gone = [c["mailbox"] for c in h["copies"] if c.get("folder") is None and not c.get("error")]
    if now:
        parts.append("Right now: " + "; ".join(f"{c['mailbox']} has it in {c['folder']}" for c in now) + ".")
    if gone:
        parts.append("No copy is left in: " + ", ".join(gone) + ".")
    return " ".join(parts)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stdout)
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    t = load_tenants()[0]["tenant_id"]
    if cmd == "collect":
        c = db()
        print("stored", collect(c, t))
    elif cmd == "search":
        res = search(t, dict(a.split("=", 1) for a in sys.argv[2:]))
        print(len(res["rows"]), "rows;", res["notes"])
        for r in res["rows"][:10]:
            print(show(r["received"]), r["sender"], "->", r["recipient"], r["status"], r["subject"][:50])
    elif cmd == "history":
        h = history(t, sys.argv[2])
        print(summary(h))
        for s in h["steps"]:
            print(show(s["time"]), "|", s["text"])
        print(h["notes"])
    stop_all()
