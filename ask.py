"""Questions in plain English: Claude picks the search, this server runs it.

Privacy. The question is taken apart into words here. A word leaves only if it is in the fixed vocabulary below
(ordinary English, Microsoft 365 terms, countries, short numbers and dates). Every other word, known name or not, is
replaced with name-1, name-2... So a name nobody has heard of, a misspelled one or a word in another language is hidden
without having to be recognized. unsafe() checks the finished text again, separately, and stops the call if anything
else is in it. Only the question is sent: never a record, a search result or a count. The AI answers with the name of
a search and its boxes, which are filled in with the real names here.

Each question, the exact text sent and the answer are kept in `asks` (console.db, encrypted disk).
Limit: AI_ASK_DAILY_MAX in config/ai.env (default 100 a day), apart from the limit for finding analyses.
"""
import collections, datetime as dt, difflib, json, re
import analyst as AN, auth, search as S
from m365lib import ai_allowed, db as collector_db, day_range, iso, local_day, local_today, utcnow

SCHEMA_SQL = """CREATE TABLE IF NOT EXISTS asks (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, user_id INTEGER, tenant_id TEXT,
    question TEXT, sent TEXT, mapping TEXT, output TEXT, status TEXT, error TEXT, model TEXT, input_tokens INTEGER,
    output_tokens INTEGER, cost_usd REAL);"""
MAX_LEN = 400

# Microsoft 365 words: kept even when a mailbox or group happens to be called this.
TERMS = set("""
mailbox mailboxes shared inbox mail email emails e-mail message messages calendar contact contacts folder folders file files document documents
spreadsheet pdf excel word powerpoint outlook teams team channel sharepoint onedrive exchange entra azure intune defender office microsoft windows 365
m365 o365 sophos quarantine quarantined held release released spam phishing malware junk blocked block unblocked unblock
group groups member members membership owner owners distribution list lists security site sites library
admin admins administrator administrators administration global role roles privileged helpdesk reader billing compliance conditional access
authentication application applications cloud user users account accounts guest guests external internal outside people person employee
employees staff customer customers tenant tenants client clients company companies mfa multi-factor multifactor 2fa password passwords
sign signed signin sign-in signins sign-ins signing login logins logon log logs logged logging failed failure failures successful success
location locations country countries city address addresses ip device devices computer computers phone phones laptop mobile iphone android
license licenses licence licences licensed unlicensed subscription premium basic standard business enterprise e1 e3 e5 p1 p2 f3
forward forwards forwarding forwarded redirect redirected rule rules autoreply auto-reply out-of-office automatic automatically
permission permissions delegate delegates delegated full send-as sendas behalf consent consented approve approved app apps
setting settings policy policies configuration audit record records event events activity history report reports alert alerts
download downloads downloaded upload uploads uploaded share shares sharing link links anonymous attachment attachments subject sender
recipient recipients sent received delivered delivery bounced rejected imap pop smtp powershell legacy protocol protocols
domain domains dkim spf dmarc enrolled registered compliant noncompliant sync synced synchronized directory
""".split())
MONTHS = set("""january february march april may june july august september october november december jan feb mar apr jun jul aug sep sept oct nov dec
monday tuesday wednesday thursday friday saturday sunday mon tue tues wed thu thur thurs fri sat sun""".split())
COUNTRIES = set("""afghanistan albania algeria argentina armenia australia austria azerbaijan bahrain bangladesh belarus belgium bolivia bosnia brazil
bulgaria cambodia cameroon canada chile china colombia croatia cuba cyprus czechia denmark ecuador egypt estonia ethiopia finland france
georgia germany ghana greece guatemala haiti honduras hungary iceland india indonesia iran iraq ireland israel italy jamaica japan jordan
kazakhstan kenya korea kuwait laos latvia lebanon libya lithuania luxembourg malaysia malta mexico moldova mongolia morocco myanmar nepal
netherlands nicaragua nigeria norway oman pakistan panama paraguay peru philippines poland portugal qatar romania russia rwanda senegal serbia
singapore slovakia slovenia somalia spain sudan sweden switzerland syria taiwan tanzania thailand tunisia turkey uganda ukraine uruguay
uzbekistan venezuela vietnam yemen zambia zimbabwe usa us uk uae america american england britain british scotland europe european asia africa
african chinese russian german french foreign overseas abroad""".split())
# Ordinary words. Left out on purpose because they are also names: will, mark, bill, grant, rob, sue, pat, drew, grace, hope, faith, joy, rose,
# dean, art, frank, chase, page, young, king, long, price, white, black, green, brown, gray, bishop, hunter, summer, dawn, miles, major, earl.
COMMON = set("""
a an the this that these those it its i me my we us our you your he him his she her hers they them their theirs who whom whose what which when where
why how is are was were be been being am do does did done doing have has had having can could should would shall might must not no nor none never
ever always yes and or but if then else than so as at by for from in into of off on onto out over per since through to toward under until till up
upon via with within without about above across after again against all almost already also although among another any anybody anyone anything
anywhere around away back because before behind below beside besides between beyond both down during each either enough even every everybody everyone
everything everywhere except few first last latest least less lot lots many maybe more most much near nearly neither new newest next nobody nothing
now old older oldest once one ones only other others otherwise own past people's perhaps possible possibly quite rather really recent recently same
second several some somebody someone something somewhere soon still such there here third together too two three four five six seven eight nine ten
twice until usually very well whatever whenever whether while whole yet today yesterday tomorrow tonight morning afternoon evening night noon
midnight day days daily week weeks weekly weekend month months monthly quarter year years yearly hour hours hourly minute minutes second seconds ago
time times date dates earlier later early late current currently previous previously former formerly ago following start started starting begin began
beginning end ended ending between
add added adding remove removed removing give gave given giving take took taken taking get gets got getting make made making change changes changed
changing create created creating delete deleted deleting restore restored restoring open opened opening close closed read reading write written see
saw seen seeing look looked looking find found finding search searched show shows showed shown list listed tell told know knew known want wanted
need needed use used uses using try tried trying happen happened happening occur occurred turn turned turning switch switched enable enabled
disable disabled reset resets resetting set sets setup update updated updating move moved moving rename renamed renaming copy copied edit edited
modify modified modifies view viewed viewing visit visited come came coming go goes went gone going leave left leaving join joined joining
allow allowed allows deny denied grants granted revoke revoked assign assigned assigning unassigned keep kept lose lost work worked working works
belong belongs belonged become became connect connected connecting connection disconnect disconnected install installed expire expired expires
register contain contains contained include includes included including exclude excluded match matched matches help please check checked checking
count number total amount most big bigger biggest large larger largest small smaller smallest top bottom high higher highest low lower lowest
great good bad wrong right strange odd unusual suspicious risky safe dangerous weird normal unknown known missing empty inactive active unused stale
temporary permanent different similar specific certain particular actual exactly able unable anymore instead
hacked hacker attack attacks attacked attacker compromised compromise breach breached stolen steal spoofed fake brute force threat threats
name names named called thing things kind kinds type types way reason reasons result results detail details information info data item items
part place problem problems issue issues question answer case fact state status level version
public private personal direct manual manually original
don't didn't doesn't wasn't weren't isn't aren't hasn't haven't hadn't can't couldn't won't wouldn't shouldn't who's what's that's there's it's i'd i'm
i've we've he's she's they're they've let's let
org organization organizations office's somebody's someone's everyone's user's mailbox's zero and/or
ins christmas thanksgiving halloween holiday holidays firewall antivirus server servers backup backups network wifi vpn printer website virus browser chrome
""".split())
# Without the apostrophe too: hiding "dont" would turn a question round.
COMMON |= {w.replace("'", "") for w in COMMON if w.endswith("n't")} | {"cannot", "whos", "whats", "thats", "ive", "hes", "shes", "theyre", "wasn", "didn"}
VOCAB = TERMS | MONTHS | COUNTRIES | COMMON
FIX = sorted(w for w in TERMS if len(w) >= 6)

TOKEN = re.compile(r'''"[^"]{1,120}"|[“][^”]{1,120}[”]|(?:https?|hxxps?)://\S+|[^\s"“”,;<>()?!]+@[^\s"“”,;<>()?!]*[^\W_]|[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*|'''
                   r'''\d{1,4}[/-]\d{1,2}(?:[/-]\d{1,4})?(?![\w-])|[^\W_]+(?:[.'’_&/\\-][^\W_]+)*|\S''')
NUMBER = re.compile(r"\d{1,4}(?:st|nd|rd|th|am|pm|d|h)?|\d{1,4}[/-]\d{1,2}(?:[/-]\d{1,4})?")
PLACE = re.compile(r"\bname-(\d{1,2})\b", re.I)
BEFORE_DATE_OR_PLACE = {"in", "since", "from", "until", "till", "to", "before", "after", "during", "of", "last", "this", "early", "late", "and", "or", "outside"}
PUNCT = set(".,?!:;()-/")
UNSURE = "not recognized here: a name, a misspelled word or part of a file name"


class Refused(RuntimeError):
    """Nothing was sent. The text is shown to the person asking."""


def common(w):
    """True when a word is in the vocabulary: as it is, or each part of a hyphenated one."""
    w = w.lower().replace("’", "'")
    base = w[:-2] if w.endswith("'s") else w
    if base in VOCAB or w in VOCAB or NUMBER.fullmatch(w):
        return True
    parts = re.split(r"[-/]", base)
    return len(parts) > 1 and all(p in VOCAB or NUMBER.fullmatch(p) for p in parts)


def plain_words(s):
    return [w for w in re.split(r"[^\w]+|_", (s or "").lower()) if w]


class Known:
    """Names on this server. They only make the hint better ("a person", "a group") and pick the customer; hiding does not depend on them."""

    def __init__(self, conn, tid):
        self.phrases, self.parts, self.customers = collections.defaultdict(dict), {}, {}
        hint = {"user": "person or mailbox", "mailbox": "person or mailbox", "group": "group or team", "app": "app"}
        tenants = conn.execute("SELECT tenant_id, name FROM tenants").fetchall()
        nick = collections.defaultdict(set)
        for t, name in tenants:
            ws = plain_words(name)
            self.add(name, "customer", t)
            strong = [w for w in ws if len(w) >= 3 and not common(w) and w not in ("inc", "llc", "ltd", "corp", "sons")]
            for w in strong + ["".join(x[0] for x in ws if x not in ("inc", "llc", "ltd"))]:
                nick[w].add(t)
            for d in self.domains(conn, t):
                nick[d.lower()].add(t)
                nick[d.split(".")[0].lower()].add(t)
        for w, ts in nick.items():
            if len(ts) == 1 and len(w) >= 3 and not common(w):
                self.customers[w] = next(iter(ts))
        sql = "SELECT tenant_id, upn, name, kind FROM names" + (" WHERE tenant_id=?" if tid else "")
        for t, upn, name, kind in conn.execute(sql, (tid,) if tid else ()) if conn.execute("SELECT 1 FROM sqlite_master WHERE name='names'").fetchone() else []:
            h = hint.get(kind)
            if not h:
                continue
            for n in (name, upn, (upn or "").split("@")[0]):
                self.add(n, h, t)
            if h.startswith("person"):
                for w in plain_words(name):
                    if len(w) >= 2:
                        self.parts.setdefault(w, set()).add(t)

    @staticmethod
    def domains(conn, t):
        r = conn.execute("SELECT data FROM snapshots WHERE tenant_id=? AND kind='organization' AND ok=1", (t,)).fetchone()
        try:
            return [d["name"] for d in (json.loads(r[0]) or [{}])[0].get("verifiedDomains") or [] if d.get("name")] if r else []
        except (ValueError, AttributeError, IndexError):
            return []

    def add(self, name, hint, tid):
        ws = tuple(plain_words(name))
        if ws and len("".join(ws)) >= 2:
            hints, tids = self.phrases[ws[0]].setdefault(ws, (set(), set()))
            hints.add(hint)
            tids.add(tid)

    def longest(self, ws):
        """The longest known name that starts here, as (number of words, hints, customers)."""
        best = None
        for p, (hints, tids) in self.phrases.get(ws[0], {}).items() if ws else []:
            if tuple(ws[:len(p)]) == p and (not best or len(p) > best[0]):
                best = (len(p), hints, tids)
        return best


class Masked:
    def __init__(self):
        self.out, self.map, self.hint, self.tenants, self.fixed, self.customer = [], {}, {}, {}, [], {}

    def swap(self, real, hint, tids=(), customer=None):
        real = real.strip()
        for k, v in self.map.items():
            if v.lower() == real.lower():
                break
        else:
            k = f"name-{len(self.map) + 1}"
            self.map[k], self.hint[k], self.tenants[k] = real, hint, set(tids)
            if customer:
                self.customer[k] = customer
        self.out.append(k)

    @property
    def question(self):
        return re.sub(r" ([.,?!:;)])", r"\1", " ".join(self.out)).replace("( ", "(")


def mask(question, known):
    """The question with everything outside the vocabulary replaced. See the top of this file."""
    found = list(TOKEN.finditer(question))
    toks = [x.group(0) for x in found]
    original = lambda a, b: strip(question[found[a].start():found[b - 1].end()])       # the words as they were typed
    m, i = Masked(), 0
    strip = lambda t: re.sub(r"['’]s$", "", t)
    while i < len(toks):
        t = toks[i]
        low = strip(t).lower()
        if t[0] in '"“':
            m.swap(t[1:-1], "text the person put in quotes")
            i += 1
            continue
        if not re.match(r"\w", t) and len(t) == 1:
            if t in PUNCT:
                m.out.append(t)
            i += 1
            continue
        # a known name of one or more words; a name made only of ordinary words ("All Users") hides nothing and stays
        ws, ends = [], []
        for j in range(i, min(i + 12, len(toks))):
            if not re.match(r"\w", toks[j]):
                if toks[j] in "&-.,'’/":
                    continue
                break
            for w in plain_words(strip(toks[j])):
                ws.append(w)
                ends.append(j)
        hit = known.longest(ws)
        n = ends[hit[0] - 1] + 1 - i if hit else 0
        whole = hit and (hit[0] == len(ends) or ends[hit[0]] != ends[hit[0] - 1])
        # a first name that is also an ordinary word, a month or a country: hidden when written or placed like a name
        named = low in known.parts and low not in TERMS and (
            (i == 0 or toks[i - 1].lower() not in BEFORE_DATE_OR_PLACE) if low in MONTHS | COUNTRIES else i > 0 and t[:1].isupper())
        if whole and (named or not all(common(x) for x in toks[i:i + n] if re.match(r"\w", x))):
            cust = next(iter(hit[2])) if "customer" in hit[1] and len(hit[2]) == 1 else None
            m.swap(original(i, i + n), "customer" if cust else " or ".join(sorted(hit[1])), hit[2], cust)
            i += n
            continue
        if low in known.customers and not common(t):
            m.swap(strip(t), "customer", {known.customers[low]}, known.customers[low])
            i += 1
            continue
        if common(t) and not named:
            m.out.append(strip(t) if low + "'s" not in VOCAB and t.lower() not in VOCAB and low in VOCAB else t)
            i += 1
            continue
        if re.fullmatch(r"[A-Za-z]{5,}", t) and low not in known.parts:
            near = difflib.get_close_matches(low, FIX, 1, 0.83)
            if near:
                m.fixed.append((t, near[0]))
                m.out.append(near[0])
                i += 1
                continue
        # anything else. Words side by side belong together ("Jane Dough"), unless the next one starts a known name of its own
        j, part = i + 1, low in known.parts
        if re.fullmatch(r"[^\W\d_]+(?:[-'’][^\W\d_]+)*", t):
            while j < len(toks) and re.fullmatch(r"[^\W\d_]+(?:[-'’][^\W\d_]+)*", toks[j]) and not common(toks[j]) and toks[j - 1] == strip(toks[j - 1]) \
                    and strip(toks[j]).lower() not in known.customers and j - i < 4:
                h = known.longest(plain_words(strip(toks[j])))
                if h and "customer" in h[1]:
                    break
                part = part or strip(toks[j]).lower() in known.parts
                j += 1
        real = original(i, j)
        tids = set.intersection(*[known.parts.get(w, set()) for w in plain_words(real)] or [set()])
        m.swap(real, "email address or web address" if "@" in t or "://" in t else "person or mailbox" if part else
               "IP address" if AN.Redactor._is_ip(t) else UNSURE, tids)
        i = j
    return m


def unsafe(text):
    """Every word of the finished question that is neither ours, a placeholder nor in the vocabulary. Must be empty."""
    left = PLACE.sub(" ", text)
    return [t for t in re.split(r"[\s,?!:;()]+", left) if t and not re.fullmatch(r"[./-]+", t) and not common(t.rstrip("."))]


# ---------------------------------------------------------------- what the AI is told and may answer
FIELDS = ("find", "who", "obj", "by")
OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "can_answer": {"type": "boolean"},
        "kind": {"type": "string", "enum": ["report", *S.KIND]},
        "report": {"type": "string", "description": "The report id when kind is report, else empty."},
        **{k: {"type": "string"} for k in FIELDS},
        "customer": {"type": "string", "description": "A placeholder that is a customer, or empty."},
        "start": {"type": "string", "description": "YYYY-MM-DD or empty."},
        "end": {"type": "string", "description": "YYYY-MM-DD or empty. The day itself is included."},
        "order": {"type": "string", "enum": ["newest", "oldest"]},
        "reading": {"type": "string", "description": "One short sentence: what will be looked up. When it cannot be answered, what this tool cannot see."},
    },
    "required": ["can_answer", "kind", "report", *FIELDS, "customer", "start", "end", "order", "reading"],
    "additionalProperties": False,
}


def system():
    import reports as RP
    kinds = "\n".join(f"- {k}: {label}. {what}" for k, label, _, what, _ in S.KINDS)
    reps = "; ".join(f"{r['id']} = {r['title']}" for r in RP.R)
    return f"""You turn a technician's question into ONE search in an MSP's Microsoft 365 monitoring tool. You only choose the \
search; the tool runs it on its own server and you never see the result, so do not answer the question itself.

Names are replaced with placeholders such as name-1. The list after the question says what the tool knows about each. Copy \
placeholders exactly, and never invent one. A placeholder that is not recognized may be a name, or just a misspelled word: \
leave it out when the question makes sense without it. If it could change the meaning (a "not", a date), say so in reading.

Searches over the past (what was done, when, by whom). Records begin about a week before each customer was connected. The tool does not \
know who has access to a mailbox at this moment, only what was given and taken away: for such a question search the changes and say that in reading.
{kinds}

Boxes. Put at most one placeholder in a box and leave boxes empty unless the question fills them.
- who: the person it was done to. mailbox: who got or lost access. group, role, license, account, device: the person concerned. \
forward: the mailbox whose mail is forwarded or whose rule it is. sharing: the person it was shared with. signins: the person signing in.
- obj: the thing: the mailbox that was opened up, the group, role, license, file, folder, app, policy, device or forwarding address.
- by: who did it. file: the person who opened, downloaded or deleted the file. sharing: the person who shared. audit: the acting user.
- find: matches any of these. Use it when the direction is unclear ("anything about name-1"). It is the only box for email, held and \
people, and the one for an IP address, app or country in signins (countries as two-letter codes, such as RU).
- For mailbox questions that name one mailbox or person without saying which it is, use find.
Boxes match exact text, so never put describing words there ("mailbox", "deleted", "suspicious"). An admin role goes in obj by its \
Microsoft name, such as Global Administrator. Questions about everything one person did: kind all, by. \
For one kind of act within a kind ("who deleted", "password resets"), one word of it may go in find: deleted, downloaded, password, blocked, \
created, MFA, or for signins Failed or Success, which can stand next to a country code ("Failed RU").

Reports over the present state or a fixed theme (who has no MFA, inactive users, who is an admin now, unused licenses). They take no \
boxes and no dates. A question with a period, or about who did something or when, is a search. Use kind report only when one fits the whole question and no particular person is named:
{reps}

Dates: set start and end only when the question gives a period. Weeks start on Monday. "customer" is only for a placeholder listed as a customer. \
When neither a search nor a report can help, set can_answer to false, kind all, and say in reading what the tool cannot see. \
"reading" is for the technician: plain words, no box names, placeholders kept."""


def build_text(m):
    today = local_today()
    legend = "\n".join(f"{k}: {h}" for k, h in m.hint.items()) or "none"
    return f"Today is {today:%A} {today.isoformat()}.\n\nQuestion: {m.question}\n\nPlaceholders:\n{legend}"


def back(s, mapping):
    low = {k.lower(): v for k, v in mapping.items()}
    return PLACE.sub(lambda x: low.get(x.group(0).lower(), ""), s or "").strip()


def to_search(out, m, tid):
    """The AI's answer as the address of a search. Nothing in it is trusted: each part is checked or dropped."""
    import reports as RP
    get = lambda k: str(out.get(k) or "").strip()[:200]
    tenant = m["customer"].get(get("customer").lower()) or tid or ""
    if not out.get("can_answer"):
        return None
    if get("kind") == "report":
        if get("report") not in RP.BY_ID:
            return None
        return {"kind": "report", "report": get("report"), "tenant": tenant}
    if get("kind") not in S.KIND:
        return None
    f = {"kind": get("kind"), "tenant": tenant}
    src = S.source(f["kind"])
    for k in FIELDS:
        f[k] = back(get(k), m["map"])
    usable = {"changes": FIELDS, "signins": ("find", "who"), "audit": ("find", "by")}.get(src, ("find",))
    for k in FIELDS:                          # a box this kind of search does not have: look for it anywhere instead
        if f[k] and k not in usable:
            f["find"], f[k] = (f["find"] + " " + f[k]).strip(), ""
    for k in ("start", "end"):
        try:
            f[k] = dt.date.fromisoformat(get(k)).isoformat()
        except ValueError:
            f[k] = ""
    if f["start"] and f["end"] and f["start"] > f["end"]:
        f["start"], f["end"] = f["end"], f["start"]
    if get("order") == "oldest" and src != "people":
        f["sort"], f["dir"] = "0", "asc"
    return {k: v for k, v in f.items() if v}


# ---------------------------------------------------------------- one question
def prepare():
    c = auth.db()
    c.executescript(SCHEMA_SQL)
    return c


def asked_today(c):
    return c.execute("SELECT COUNT(*) FROM asks WHERE at>=? AND status IN ('ok','error')", (day_range(local_today().isoformat())[0],)).fetchone()[0]


def ready():
    c = AN.conf()
    return c.get("AI_ENABLED") == "1" and bool(c.get("ANTHROPIC_API_KEY") or AN.CLIENT)


def ask(question, tid, user_id, preview=False):
    """Returns the id of the stored question. Raises Refused when nothing may be sent."""
    question = re.sub(r"\s+", " ", question or "").strip()
    if not question:
        raise Refused("Type a question first.")
    if len(question) > MAX_LEN:
        raise Refused(f"That is too long. Keep the question under {MAX_LEN} characters.")
    conf = AN.conf()
    if not preview and not ready():
        raise Refused("The AI is switched off in config/ai.env. Use the search boxes instead.")
    if tid and not ai_allowed(tid):
        raise Refused("AI is off for this customer, so nothing was sent. Use the search boxes instead, or an admin can turn it on under Settings > Tenants.")
    conn = collector_db(readonly=True)
    try:
        m = mask(question, Known(conn, tid))
    finally:
        conn.close()
    for k, tids in m.tenants.items():
        if tids and not any(ai_allowed(t) for t in tids):
            raise Refused(f"“{m.map[k]}” belongs to a customer whose AI is off, so nothing was sent. Use the search boxes instead.")
    left = unsafe(m.question)
    if left:
        raise Refused("Nothing was sent: the question still held a word that should have been hidden. Use the search boxes instead.")
    text, c = build_text(m), prepare()
    mapping = {"map": m.map, "customer": m.customer, "fixed": m.fixed}
    row = dict(at=iso(utcnow()), user_id=user_id, tenant_id=tid or "", question=question, sent=text, mapping=json.dumps(mapping), status="preview")
    if not preview:
        if asked_today(c) >= int(conf.get("AI_ASK_DAILY_MAX") or 100):
            raise Refused("The daily limit for questions has been reached. Use the search boxes instead.")
        try:
            out, tin, tout, cost, model = AN.call_claude({**conf, "AI_EFFORT": "low"}, text, system=system(), schema=OUTPUT_SCHEMA, max_tokens=4000)
            row.update(status="ok", output=json.dumps(out), input_tokens=tin, output_tokens=tout, cost_usd=cost, model=model)
        except Exception as ex:
            row.update(status="error", error=str(ex)[:500], model=conf["AI_MODEL"])
    cur = c.execute(f"INSERT INTO asks ({','.join(row)}) VALUES ({','.join('?' * len(row))})", tuple(row.values()))
    c.commit()
    return cur.lastrowid


def load(aid, user):
    """A stored question, for the person who asked it or an admin."""
    if not str(aid or "").isdigit() or len(str(aid)) > 9 or not user:
        return None
    r = prepare().execute("SELECT * FROM asks WHERE id=?", (int(aid),)).fetchone()
    if not r or (r["user_id"] != user["id"] and user["role"] != "admin"):
        return None
    d = dict(r)
    d["mapping"] = json.loads(d["mapping"] or "{}")
    if d["status"] == "ok":
        d["out"] = json.loads(d["output"])
        d["search"] = to_search(d["out"], d["mapping"], d["tenant_id"])
        d["reading"] = PLACE.sub(lambda x: d["mapping"]["map"].get(x.group(0).lower(), x.group(0)), d["out"].get("reading") or "")
    return d
