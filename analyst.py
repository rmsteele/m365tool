#!/usr/bin/env python3
"""AI analyst: explains a finding and drafts the fix, using Claude.

Privacy: before anything leaves the VM, identities are replaced with placeholders (user-1, ip-1, domain-1,
"the tenant"), and so is every name or text somebody at the customer typed: policies, rules, folders, files, sites,
groups, apps that are not Microsoft's own. Audit record values are masked unless they are known to be harmless, so a
new kind of value is hidden, not leaked. leaks() checks the finished text and stops the call if an identity is left.
What does leave: times, countries, counts, results, roles, licenses, MFA methods, settings. The answer is mapped back
here. The exact text sent is stored with each analysis so it can be audited.

Config (config/ai.env on the encrypted disk):
  ANTHROPIC_API_KEY   a Claude Console API key (the service runs headless, so it needs a key)
  AI_ENABLED=1        master switch (default off)
  AI_MODEL            default claude-opus-5-5
  AI_EFFORT           default medium (low | medium | high | xhigh | max)
  AI_MIN_SEVERITY     alerts at or above this get an automatic analysis (default Medium)
  AI_DAILY_MAX_CALLS  hard cap on API calls per day (default 25)

  analyst.py preview <tenant> <finding-key>   show exactly what would be sent; sends nothing
  analyst.py run <tenant> <finding-key>       analyze one finding now
  analyst.py open [<tenant>]                  analyze every open finding that has no current analysis
"""
import collections, datetime as dt, hashlib, ipaddress, json, logging, os, re, sys
import findings as F
from m365lib import ROOT, ai_allowed, day_range, db, for_storage, iso, load_tenants, local_today, localize, utcnow

log = logging.getLogger("analyst")
CONF_FILE = f"{ROOT}/config/ai.env"
PRICE = {"claude-opus-5-5": (4.0, 20.0), "claude-sonnet-5-5": (2.0, 10.0), "claude-haiku-5-5": (0.10, 0.50)}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ai_analyses (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT, key TEXT,
    fingerprint TEXT, created TEXT, model TEXT, status TEXT, sent TEXT, output TEXT, mapping TEXT,
    input_tokens INTEGER, output_tokens INTEGER, cost_usd REAL, error TEXT);
CREATE INDEX IF NOT EXISTS ai_t_key ON ai_analyses(tenant_id, key, id);
"""

OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "headline": {"type": "string", "description": "One sentence: what is happening, in plain English."},
        "assessment": {"type": "string", "enum": ["Active attack", "Likely attack", "Misconfiguration",
                                                   "Risky but expected", "Benign", "Unclear"]},
        "severity": {"type": "string", "enum": ["Critical", "High", "Medium", "Low", "Info"]},
        "confidence": {"type": "string", "enum": ["High", "Medium", "Low"]},
        "explanation": {"type": "string", "description": "3-6 sentences for an MSP technician."},
        "evidence": {"type": "array", "items": {"type": "string"}},
        "actions": {"type": "array", "items": {
            "type": "object",
            "properties": {"step": {"type": "string"}, "why": {"type": "string"},
                           "where": {"type": "string", "description": "Admin center and path, or PowerShell."},
                           "user_impact": {"type": "string"}, "urgency": {"type": "string", "enum": ["Now", "Today", "This week", "When convenient"]}},
            "required": ["step", "why", "where", "user_impact", "urgency"], "additionalProperties": False}},
        "check_first": {"type": "array", "items": {"type": "string"},
                        "description": "What to confirm before acting, to rule out a false positive or avoid breaking something."},
    },
    "required": ["headline", "assessment", "severity", "confidence", "explanation", "evidence", "actions", "check_first"],
    "additionalProperties": False,
}

SYSTEM = """You are the security analyst inside an MSP's Microsoft 365 monitoring tool. You receive one finding \
from a small-business tenant plus the evidence the tool collected (Entra ID sign-ins, unified audit log records, \
posture data). Identities and names the customer chose are replaced with placeholders such as user-1, ip-3, domain-1, policy-2, \
rule-1, folder-1, app-1, text-4 and "the tenant" (you cannot see the real value, so say when it matters); use the \
placeholders exactly as given so they can be mapped back.

Judge the evidence, not the finding's title: say whether this is an attack, a misconfiguration, or expected \
behaviour, and how sure you are. Base every claim on the evidence given; when the evidence cannot settle a point, \
say what would. Recommend concrete steps an MSP technician can take today in the Microsoft 365, Entra or Exchange \
admin centers or PowerShell, in order, with the effect on users. Prefer the least disruptive fix that closes the \
risk. The tool is read-only, so the technician carries out every step.

Write every time in full, with its date and zone, exactly like 2026-12-28 20:05 UTC, also at both ends of a range and in \
lists; never a time alone. The tool converts times in that form to the reader's time zone."""


def conf():
    c = {"AI_ENABLED": "0", "AI_MODEL": "claude-opus-5-5", "AI_EFFORT": "medium", "AI_MIN_SEVERITY": "Medium",
         "AI_DAILY_MAX_CALLS": "25"}
    if os.path.exists(CONF_FILE):
        for line in open(CONF_FILE, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                c[k.strip()] = v.strip().strip('"')
    return c


def prepare(conn):
    conn.executescript(SCHEMA_SQL)
    conn.commit()


# ---------------------------------------------------------------- pseudonymization
EMAIL = re.compile(r"[A-Za-z0-9._%+'#&-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6 = re.compile(r"(?<![\w:.])[0-9a-fA-F]{0,4}:[0-9a-fA-F:]*:[0-9a-fA-F:.]*[0-9a-fA-F:](?![\w:])")     # a candidate; _is_ip() decides
GUID = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9a-fA-F])")


PUID = re.compile(r"(?<![0-9A-Za-z])[0-9A-F]{16}(?![0-9A-Za-z])")       # Microsoft's internal user number


class Custom(str):
    """Text somebody typed (a policy, rule, file or app name...): always sent as a placeholder of this kind."""
    kind = "text"

    def __new__(cls, value, kind="text"):
        s = super().__new__(cls, value)
        s.kind = kind
        return s


KNOWN_APPS = {a.lower() for a in (
    "Office 365 Exchange Online", "Office365 Shell WCSS-Client", "Windows Sign In", "Azure Active Directory PowerShell",
    "One Outlook Web", "Azure Portal", "Microsoft 365 Copilot extension", "Office Online Core SSO", "Office 365 SharePoint Online",
    "OfficeHome", "Microsoft Teams Web Client", "SharePoint Online Web Client Extensibility", "Outlook Mobile", "My Signins",
    "Microsoft Exchange REST API Based Powershell", "Microsoft Account Controls V2", "M365ChatClient", "Office 365 Management",
    "SharePoint Framework Azure AD Helper", "My Profile", "Microsoft Partner Center", "Microsoft Device Registration Client",
    "Microsoft Authentication Broker", "Microsoft 365 Admin portal", "App Home Pages", "Microsoft Office", "Microsoft Teams",
    "Microsoft Azure CLI", "Microsoft Azure PowerShell", "Microsoft Graph Command Line Tools", "Microsoft Graph PowerShell",
    "Microsoft Edge", "OneDrive SyncEngine", "OneDrive", "SharePoint", "Microsoft Outlook", "Microsoft App Access Panel",
    "Microsoft Intune Company Portal", "Microsoft Graph", "Azure ESTS Service", "Office 365 Management APIs",
    "Microsoft Exchange Online Protection", "Windows Azure Active Directory", "Microsoft Office 365 Portal", "Graph Explorer")}
KNOWN_ROLES = {r.lower() for r in (
    "Global Administrator", "Global Reader", "Exchange Administrator", "SharePoint Administrator", "Teams Administrator",
    "User Administrator", "Helpdesk Administrator", "Security Administrator", "Security Reader", "Security Operator",
    "Compliance Administrator", "Conditional Access Administrator", "Privileged Role Administrator", "Billing Administrator",
    "Privileged Authentication Administrator", "Authentication Administrator", "Password Administrator", "Reports Reader",
    "Application Administrator", "Cloud Application Administrator", "Groups Administrator", "License Administrator",
    "Intune Administrator", "Service Support Administrator", "Directory Readers", "Directory Writers", "Guest Inviter",
    "Hybrid Identity Administrator", "Domain Name Administrator", "Cloud Device Administrator", "Message Center Reader",
    "TenantAdmins", "CompanyAdministrator")}
KNOWN_WORDS = {"serviceprincipal", "user", "group", "application", "role", "device", "notagentic", "agentic", "other", "member",
               "guest", "none", "null", "all", "success", "failure", "succeeded", "failed", "partiallysucceeded", "allprincipals",
               "principal", "windowsazureactivedirectoryintegratedapp", "enabled", "disabled", "internal", "external"}
KNOWN_FOLDERS = {"inbox", "deleted items", "junk email", "archive", "sent items", "drafts", "outbox", "rss feeds", "rss subscriptions",
                 "conversation history", "notes", "journal", "sync issues", "recoverable items"}
PLAIN = re.compile(r"(?i)(?:true|false|\d{1,6}|\$?null|\d{4}-\d\d-\d\d[T ][\d:.]+Z?)?")
IDENTITY = re.compile(r"(?i)(?:smtp:)?(?:%s)|(?:[A-Za-z]{4,20}_)?(?:%s)" % (EMAIL.pattern, GUID.pattern))


def person(v):
    """An account as an address or ID (masked by the redactor); anything else is a name."""
    v = v or ""
    return v if not v or IDENTITY.fullmatch(v) else Custom(v, "user")


def app(v):
    return v if (v or "?").lower() in KNOWN_APPS | {"?"} else Custom(v, "app")


def policy(v):
    return v if re.fullmatch(r"Microsoft-managed: [A-Za-z0-9 ,-]{3,100}", v or "") else Custom(v or "", "policy")


def folder(v):
    v = re.split(r"[\\/:]", v or "")[-1].strip()
    return v if v.lower() in KNOWN_FOLDERS else Custom(v, "folder")


def rule_shape(name):
    """What is odd about a rule's name, without the name."""
    n = (name or "").strip()
    return "empty" if not n else f"{len(n)} character(s), " + ("has letters" if re.search(r"[A-Za-z]", n) else
                                                               "digits only" if n.isdigit() else "no letters")


def safe(v, kind="text"):
    """A value from an audit record: kept if harmless or an identity the redactor knows how to mask, else a placeholder."""
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, dict):
        return {(k if re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", str(k)) else Custom(str(k))): safe(x, kind) for k, x in v.items()}
    if isinstance(v, list):
        return [safe(x, kind) for x in v[:20]]
    s = str(v).strip()
    if s[:1] in "[{" and s:
        try:
            return safe(json.loads(s), kind)
        except ValueError:
            pass
    s = s.strip('"')
    if PLAIN.fullmatch(s) or IDENTITY.fullmatch(s) or Redactor._is_ip(s) or s.lower() in KNOWN_WORDS | KNOWN_ROLES | KNOWN_APPS:
        return s
    if PUID.fullmatch(s):
        return Custom(s, "id")
    parts = [p.strip() for p in re.split(r"[;,]", s) if p.strip()]
    if len(parts) > 1 and all(IDENTITY.fullmatch(p) for p in parts):
        return parts
    return Custom(s, kind)


def safe_prop(name, v):
    """One named setting from an audit record."""
    low = str(name or "").lower()
    if low == "consentaction.permissions":            # "[[Id: .., ClientId: .., ConsentType: AllPrincipals, Scope: a b, ..]] => [..]"
        return [[{"consent_type": t.strip(), "scope": s.strip()} for t, s in
                 re.findall(r"ConsentType: ([A-Za-z]*), Scope: ([A-Za-z0-9_. :/-]*?)(?=,|\]|$)", side)
                 if not EMAIL.search(s) and "://" not in s] for side in str(v or "").split("=>")]
    if low == "movetofolder":
        return folder(str(v or ""))
    if low.endswith("containswords"):
        import mailrules
        words = str(v or "").lower()
        return {"known_lure_words": [w for w in mailrules.LURE_WORDS if re.search(r"\b" + re.escape(w), words)], "other_text": Custom(str(v or ""))}
    if low == "name":
        return {"name": Custom(str(v or ""), "rule"), "name_shape": rule_shape(str(v or ""))}
    if low in ("identity", "mailbox") and "\\" in str(v):
        owner, _, rest = str(v).rpartition("\\")
        return [person(owner.split("\\")[-1]), Custom(rest, "rule")]
    return safe(v)


def safe_sentence(s):
    """Our own wording from mailrules.py, with the customer's names in it masked (they are quoted, or follow a verb)."""
    s = re.sub(r"[\r\n]+", " ", s)
    m = re.match(r"(forwards all mail to|forwards as attachment to|forwards to|redirects to|BCCs|adds recipient|copies to) (.*)$", s)
    if m:
        return [m[1]] + [person(p.strip()) for p in m[2].split(",") if p.strip()]
    m = re.match(r'([^"]*)"(.*)"([^"]*)$', s)
    if not m:
        return s
    kind = "rule" if "rule name" in m[1] else "folder"
    return [m[1].strip(), folder(m[2]) if kind == "folder" else Custom(m[2], "rule"), m[3].strip()]


class Redactor:
    """Replaces names, addresses, domains, IPs and object IDs with stable placeholders; reverses them afterwards."""

    def __init__(self, tenant_name, domains, people):
        self.fwd, self.n = {}, collections.Counter()
        self.domains = sorted({d.lower() for d in domains if d}, key=len, reverse=True)
        for d in self.domains:
            self._ph("domain", d)
        self.tenant_name = tenant_name if tenant_name and len(tenant_name) >= 3 else None
        self.labels = sorted({d.split(".")[0] for d in self.domains if d.endswith(".onmicrosoft.com")}
                             | {d.split(".")[0] for d in self.domains if len(d.split(".")[0]) >= 4}, key=len, reverse=True)
        # people: (upn, mail, display name); names are replaced whole, longest first
        self.names = {}
        for upn, mail, name in people:
            ph = self._ph("user", (upn or mail or name or "").lower())
            for alias in (upn, mail):
                if alias:
                    self.fwd[alias.lower()] = f"{ph}@" + self._domain_ph(alias)
            if name and len(name) >= 3:
                self.names[name] = ph.replace("user-", "User ")

    def _ph(self, kind, value):
        key = (kind, value)
        if key not in self.fwd:
            self.n[kind] += 1
            self.fwd[key] = f"{kind}-{self.n[kind]}"
        return self.fwd[key]

    def custom(self, c):
        s = str(c).strip()
        return self._ph(c.kind, s) if s else ""

    def _domain_ph(self, addr):
        d = addr.split("@", 1)[1].lower() if "@" in addr else addr.lower()
        return self._ph("domain", d)

    def text(self, s):
        if isinstance(s, Custom):
            return self.custom(s)
        if not isinstance(s, str) or not s:
            return s
        def email(m):
            a = m.group(0).lower()
            return self.fwd.get(a) or f'{self._ph("user", a)}@{self._domain_ph(a)}'
        s = EMAIL.sub(email, s)
        for name, ph in sorted(self.names.items(), key=lambda x: -len(x[0])):
            s = re.sub(r"(?<!\w)" + re.escape(name) + r"(?!\w)", ph, s, flags=re.I)
        s = IPV4.sub(lambda m: self._ph("ip", m.group(0)) if self._is_ip(m.group(0)) else m.group(0), s)
        s = IPV6.sub(lambda m: self._ph("ip", m.group(0).lower()) if self._is_ip(m.group(0)) else m.group(0), s)
        s = GUID.sub(lambda m: self._ph("id", m.group(0).lower()), s)
        s = PUID.sub(lambda m: self._ph("id", m.group(0)), s)
        for d in self.domains:
            s = re.sub(r"(?<![\w-])" + re.escape(d) + r"(?![\w-])", self._ph("domain", d), s, flags=re.I)
        for label in self.labels:        # tenant prefix, e.g. contoso in contoso.sharepoint.com
            s = re.sub(r"(?<![\w-])" + re.escape(label) + r"(?![\w])", "tenantname", s, flags=re.I)
        if self.tenant_name:
            s = re.sub(re.escape(self.tenant_name), "the tenant", s, flags=re.I)
        return s

    @staticmethod
    def _is_ip(v):
        try:
            ipaddress.ip_address(v)
            return True
        except ValueError:
            return False

    def obj(self, o):
        if isinstance(o, dict):
            return {self.text(k) if isinstance(k, str) else k: self.obj(v) for k, v in o.items()}
        if isinstance(o, list):
            return [self.obj(v) for v in o]
        return self.text(o)

    def reverse_map(self):
        out = {}
        for k, v in self.fwd.items():
            if isinstance(k, tuple):
                out[v] = k[1]
        for name, ph in self.names.items():
            out[ph] = name
        for k, v in self.fwd.items():
            if isinstance(k, str):
                out[v] = k              # full alias "user-1@domain-1" -> real address
        if self.tenant_name:
            out["the tenant"] = out["The tenant"] = self.tenant_name
        return out


def unredact(o, mapping):
    keys = sorted(mapping, key=len, reverse=True)
    rx = re.compile(r"(?<![A-Za-z])(?:" + "|".join(re.escape(k) + r"(?![\d])" for k in keys) + ")", re.I) if keys else None     # "Policy-1" at the start of a sentence too
    low = {k.lower(): v for k, v in mapping.items()}

    def t(s):
        return rx.sub(lambda m: low[m.group(0).lower()], s) if rx and isinstance(s, str) else s
    if isinstance(o, dict):
        return {k: unredact(v, mapping) for k, v in o.items()}
    if isinstance(o, list):
        return [unredact(v, mapping) for v in o]
    return t(o)


# ---------------------------------------------------------------- evidence packs
def q(conn, sql, *a):
    return conn.execute(sql, a).fetchall()


def trim_event(raw):
    """Keep the fields an analyst needs from an audit record. Values are masked unless known to be harmless (safe())."""
    r = json.loads(raw)
    out = {k: r[k] for k in ("CreationTime", "Workload", "Operation") if k in r}
    for k in ("ResultStatus", "LogonType", "ExternalAccess", "ClientIP", "ObjectId", "AppId"):
        if k in r:
            out[k] = safe(r[k])
    if "UserId" in r:
        out["UserId"] = person(r["UserId"])
    for k, kind in (("SourceFileName", "file"), ("SiteUrl", "site"), ("TargetUserOrGroupName", "group")):
        if r.get(k):
            out[k] = safe(r[k], kind)
    if r.get("ClientInfoString"):
        m = re.match(r"Client=[A-Za-z.]{1,30}", str(r["ClientInfoString"]))
        out["ClientInfoString"] = m[0] if m else Custom(str(r["ClientInfoString"]))
    for k in ("Parameters", "ModifiedProperties", "ExtendedProperties"):
        if isinstance(r.get(k), list):
            out[k] = [{"Name": safe(p.get("Name")) if not re.fullmatch(r"[A-Za-z0-9_. -]{1,60}", str(p.get("Name"))) else p["Name"],
                       **{f: safe_prop(p.get("Name"), p[f]) for f in ("Value", "NewValue", "OldValue") if f in p}}
                      for p in r[k] if isinstance(p, dict)]
    for k in ("Target", "Actor"):
        if isinstance(r.get(k), list):
            out[k] = [{"ID": safe(p.get("ID"), "name"), "Type": safe(p.get("Type"))} for p in r[k] if isinstance(p, dict)]
    return out


def signin_summary(conn, tid, where, args, since):
    rows = q(conn, f"SELECT upn, country, ip, app, client_app, error_code, failure_reason, ca_status, risk_level, created "
                   f"FROM signins WHERE tenant_id=? AND created>=? AND {where} ORDER BY created DESC", tid, since, *args)
    by_user = collections.defaultdict(lambda: {"total": 0, "failed": 0, "succeeded": 0, "countries": collections.Counter(),
                                                "ips": set(), "client_apps": collections.Counter(), "apps": collections.Counter(),
                                                "failure_reasons": collections.Counter(), "first": None, "last": None})
    for r in rows:
        u = by_user[r["upn"]]
        u["total"] += 1
        u["failed" if r["error_code"] else "succeeded"] += 1
        u["countries"][r["country"] or "?"] += 1
        u["ips"].add(r["ip"])
        u["client_apps"][r["client_app"] or "?"] += 1
        u["apps"][app(r["app"])] += 1
        if r["error_code"]:
            u["failure_reasons"][r["failure_reason"] or str(r["error_code"])] += 1
        u["first"] = r["created"]
        u["last"] = u["last"] or r["created"]
    out = []
    for upn, u in sorted(by_user.items(), key=lambda x: -x[1]["total"])[:10]:
        out.append({"account": person(upn), "sign_ins": u["total"], "failed": u["failed"], "succeeded": u["succeeded"],
                    "distinct_ips": len(u["ips"]), "countries": dict(u["countries"].most_common(10)),
                    "client_apps": dict(u["client_apps"]), "apps": dict(u["apps"].most_common(5)),
                    "failure_reasons": dict(u["failure_reasons"].most_common(5)), "first": u["first"], "last": u["last"]})
    successes = [{**dict(r), "upn": person(r["upn"]), "app": app(r["app"])} for r in rows if not r["error_code"]][:15]
    return {"per_account": out, "recent_successful_sign_ins": successes}


def account_context(p, upns):
    users = {(u.get("userPrincipalName") or "").lower(): u for u in p["users"]}
    out = []
    for upn in upns:
        u = users.get((upn or "").lower())
        if not u:
            out.append({"account": person(upn), "note": "not a user in the directory snapshot"})
            continue
        out.append({"account": person(upn), "enabled": u.get("accountEnabled"), "type": u.get("userType"),
                    "licensed": u["_licensed"], "licenses": u["_skus"], "admin_roles": u["_roles"],
                    "mfa_registered": u["_mfa_ok"], "mfa_methods": u["_mfa"].get("methodsRegistered"),
                    "last_successful_sign_in": u["_last"]})
    return out


def evidence_pack(conn, tid, f):
    """Collect what the analyst needs for this finding. Returns a dict (not yet redacted)."""
    p = F.posture(tid)
    since7 = (utcnow() - dt.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S")
    since24 = (utcnow() - dt.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%S")
    def applies(x):
        w = (x.get("conditions") or {}).get("users") or {}
        return ("all users" if "All" in (w.get("includeUsers") or []) else f'{len(w["includeRoles"])} admin role(s)' if w.get("includeRoles")
                else "some users or groups") + (", with exclusions" if any(w.get(k) for k in ("excludeUsers", "excludeGroups", "excludeRoles")) else "")
    ca = [{"name": policy(x.get("displayName")), "applies_to": applies(x), "state": x.get("state"),
           "grant": (x.get("grantControls") or {}).get("builtInControls"),
           "client_app_types": ((x.get("conditions") or {}).get("clientAppTypes"))} for x in p["ca"]]
    sd = p["security_defaults"]
    # some details list rule names, Sophos wording or error text line by line: only our own first line goes along
    detail = "" if f["key"] == "sophos_copy" else f["detail"].split("\n")[0]
    base = {"finding": {"rule": f["key"], "title": f["title"], "detail": detail, "tool_severity": f["sev"]},
            "tenant_context": {"active_licensed_users": len(F.user_filter(p, "active")),
                               "conditional_access_policies": ca,
                               "security_defaults_on": bool(sd.get("isEnabled")) if isinstance(sd, dict) else None,
                               "secure_score_pct": F.pct(p["score"]["currentScore"], p["score"]["maxScore"]) if p["score"] else None},
            "evidence_window": "last 7 days; every time here is UTC"}
    k = f["key"]
    if k in ("fail_spike", "legacy", "foreign"):
        if k == "fail_spike":
            where, args, since = "upn IN (%s)" % ",".join("?" * len(f["evidence"])), f["evidence"], since7
        elif k == "legacy":
            where, args, since = "client_app IN (%s)" % ",".join("?" * len(f["evidence"])), f["evidence"], since7
        else:
            where, args, since = "error_code=0 AND country IN (%s)" % ",".join("?" * len(f["evidence"])), f["evidence"], since7
        s = signin_summary(conn, tid, where, args, since)
        base["sign_ins"] = s
        base["accounts"] = account_context(p, [a["account"] for a in s["per_account"]])
        if k == "fail_spike":
            base["last_24h_failures_per_account"] = {r["upn"]: r["n"] for r in q(conn,
                "SELECT upn, COUNT(*) n FROM signins WHERE tenant_id=? AND created>=? AND error_code<>0 GROUP BY 1 ORDER BY 2 DESC LIMIT 10",
                tid, since24)}
    elif k in F.EVENT_RULES:
        ev = q(conn, f"SELECT raw FROM events WHERE tenant_id=? AND creation_time>=? AND {F.EVENT_RULES[k]} "
                     f"ORDER BY creation_time DESC LIMIT 20", tid, since7)
        base["audit_records"] = [trim_event(r["raw"]) for r in ev]
        actors = {json.loads(r["raw"]).get("UserId") for r in ev}
        base["accounts"] = account_context(p, [a for a in actors if a])
    elif k in ("nomfa", "admins_nomfa", "stale"):
        base["accounts"] = account_context(p, f["evidence"][:25])
    elif k == "mail_threats":
        rows = conn.execute("SELECT * FROM mail_threats WHERE tenant_id=? AND status='open' ORDER BY id LIMIT 20", (tid,)).fetchall()
        base["mail_threats"] = [{"type": r["kind"], "mailbox": "(all mailboxes)" if r["mailbox"] == "(all mailboxes)" else person(r["mailbox"]),
                                 "rule_name": Custom(r["rule_name"] or "", "rule"), "rule_name_shape": rule_shape(r["rule_name"]),
                                 "why_flagged": [safe_sentence(x) for x in json.loads(r["reasons"] or "[]")],
                                 "actions": [safe_sentence(x) for x in json.loads(r["actions"] or "[]")],
                                 "outside_addresses": [person(x) for x in json.loads(r["external"] or "[]")], "changed_by": person(r["actor"]),
                                 "client_ip": r["client_ip"], "first_seen": r["first_seen"], "last_change": r["last_seen"]}
                                for r in rows]
        base["accounts"] = account_context(p, sorted({r["mailbox"] for r in rows} | {r["actor"] for r in rows if r["actor"]}))
    elif k == "score":
        prof = {c["id"]: c for c in F.snap(tid, "score_controls")[0]}
        gaps = []
        for cs in (p["score"] or {}).get("controlScores") or []:
            pr = prof.get(cs["controlName"], {})
            if pr.get("deprecated"):
                continue
            gap = (pr.get("maxScore") or 0) - (cs.get("score") or 0)
            if gap > 0:
                gaps.append({"control": pr.get("title") or cs["controlName"], "category": cs.get("controlCategory"),
                             "points_open": round(gap, 1), "user_impact": pr.get("userImpact"),
                             "cost": pr.get("implementationCost")})
        base["top_open_controls"] = sorted(gaps, key=lambda g: -g["points_open"])[:15]
    elif k in ("ga_many", "ga_one"):
        base["accounts"] = account_context(p, [u.get("userPrincipalName") for u in p["users"] if "Global Administrator" in u["_roles"]])
    return base


def build_redactor(conn, tid):
    p = F.posture(tid)
    org = (F.snap(tid, "organization")[0] or [{}])[0]
    domains = [d.get("name") for d in org.get("verifiedDomains") or []]
    people = [(u.get("userPrincipalName"), u.get("mail"), u.get("displayName")) for u in p["users"]]
    name = org.get("displayName")
    return Redactor(name, domains, people)


def leaks(text, red):
    """Last check before sending: the kinds of identity still readable in the text. Anything found stops the call."""
    low, found = text.lower(), []
    if any(not re.fullmatch(r"(?:smtp:|sip:|mailto:)?user-\d+@domain-\d+", m) for m in re.findall(r"[^\s\"',;<>()\[\]]+@[^\s\"',;<>()\[\]]+", low)):
        found.append("email address")
    if GUID.search(text) or PUID.search(text):
        found.append("ID")
    if any(red._is_ip(m) for m in IPV4.findall(text) + IPV6.findall(text)):
        found.append("IP address")
    if any(re.search(r"(?<![\w-])" + re.escape(d) + r"(?![\w-])", low) for d in red.domains):
        found.append("domain")
    if any(" " in n and n.lower() in low for n in red.names) or (red.tenant_name and red.tenant_name.lower() in low):
        found.append("name")
    return found


def fingerprint(f):
    return hashlib.sha256(json.dumps([f["key"], f["sev"], f["evidence"]], sort_keys=True).encode()).hexdigest()[:16]


def compose(conn, tid, key, bind=True):
    if bind:                      # the dashboard binds findings to its own per-thread connection
        F.use(lambda: conn)
    with for_storage():           # always "2026-12-28 20:05:41 UTC", so the finding page can convert what the AI repeats
        f = next((x for x in F.findings(tid) if x["key"] == key), None)
        if not f:
            return None, None, None
        red = build_redactor(conn, tid)
        sent = red.obj(localize(evidence_pack(conn, tid, f)))
    text = ("Analyze this finding. Evidence (JSON):\n\n" + json.dumps(sent, indent=1, default=str))
    return f, text, red


# ---------------------------------------------------------------- calling Claude
def calls_today(conn):
    return conn.execute("SELECT COUNT(*) FROM ai_analyses WHERE created>=? AND status IN ('ok','error')",
                        (day_range(local_today().isoformat())[0],)).fetchone()[0]


CLIENT = None   # tests can inject a stand-in client here


def get_client(c):
    global CLIENT
    if CLIENT is None:
        import anthropic        # official SDK; imported only when an analysis actually runs
        CLIENT = anthropic.Anthropic(api_key=c.get("ANTHROPIC_API_KEY") or None)
    return CLIENT


def call_claude(c, text, system=SYSTEM, schema=OUTPUT_SCHEMA, max_tokens=16000):
    client = get_client(c)
    model = c["AI_MODEL"]
    req = dict(model=model, max_tokens=max_tokens, system=system,
               messages=[{"role": "user", "content": text}],
               output_config={"effort": c["AI_EFFORT"], "format": {"type": "json_schema", "schema": schema}})
    if model in ("claude-opus-5-5", "claude-sonnet-5-5", "claude-opus-5", "claude-fable-5-2", "claude-fable-5-1"):
        # Server-side fallback: if a safety classifier declines, the API retries on a suitable model.
        resp = client.beta.messages.create(betas=["server-side-fallback-2026-07-01"], fallbacks="default", **req)
    else:
        resp = client.messages.create(**req)
    if resp.stop_reason == "refusal":
        det = getattr(resp, "stop_details", None)
        raise RuntimeError(f"model declined ({getattr(det, 'category', None)})")
    if resp.stop_reason == "max_tokens":
        raise RuntimeError("answer was cut off at max_tokens")
    out = json.loads(next(b.text for b in resp.content if b.type == "text"))
    u = resp.usage
    pin, pout = PRICE.get(model, (4.0, 20.0))
    cost = (u.input_tokens * pin + u.output_tokens * pout) / 1_000_000
    return out, u.input_tokens, u.output_tokens, round(cost, 4), getattr(resp, "model", model)


def analyze(conn, tid, key, force=False):
    """Analyze one open finding. Returns the stored row id, or None if skipped."""
    prepare(conn)
    c = conf()
    f, text, red = compose(conn, tid, key)
    if not f:
        log.info("%s: no open finding", key)
        return None
    fp = fingerprint(f)
    if not force and conn.execute("SELECT 1 FROM ai_analyses WHERE tenant_id=? AND key=? AND fingerprint=? AND status='ok'",
                                  (tid, key, fp)).fetchone():
        log.info("%s: already analyzed (unchanged)", key)
        return None
    now = iso(utcnow())
    mapping = json.dumps(red.reverse_map())
    if c.get("AI_ENABLED") != "1":
        log.info("%s: AI is turned off (AI_ENABLED in %s)", key, CONF_FILE)
        return None
    if not ai_allowed(tid):                # a customer that has not agreed: nothing about it leaves this server
        log.info("%s: AI is not turned on for tenant %s", key, tid[:8])
        return None
    if calls_today(conn) >= int(c.get("AI_DAILY_MAX_CALLS") or 25):
        log.warning("%s: daily AI call cap reached", key)
        return None
    try:
        left = leaks(text, red)
        if left:
            raise RuntimeError("Not sent: the text still held a real " + ", ".join(left) + ". This is a bug in the masking; nothing left this server.")
        out, tin, tout, cost, model = call_claude(c, text)
        cur = conn.execute("INSERT INTO ai_analyses (tenant_id, key, fingerprint, created, model, status, sent, output, mapping, "
                           "input_tokens, output_tokens, cost_usd) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                           (tid, key, fp, now, model, "ok", text, json.dumps(out), mapping, tin, tout, cost))
        log.info("%s: analyzed (%s in / %s out tokens, $%.4f)", key, tin, tout, cost)
    except ImportError:
        cur = conn.execute("INSERT INTO ai_analyses (tenant_id, key, fingerprint, created, model, status, sent, mapping, error) "
                           "VALUES (?,?,?,?,?,?,?,?,?)", (tid, key, fp, now, c["AI_MODEL"], "error", text, mapping,
                                                         "The anthropic Python package is not installed on this VM."))
        log.error("%s: anthropic SDK not installed", key)
    except Exception as ex:
        cur = conn.execute("INSERT INTO ai_analyses (tenant_id, key, fingerprint, created, model, status, sent, mapping, error) "
                           "VALUES (?,?,?,?,?,?,?,?,?)", (tid, key, fp, now, c["AI_MODEL"], "error", text, mapping, str(ex)[:500]))
        log.error("%s: analysis failed: %s", key, ex)
    conn.commit()
    return cur.lastrowid


def latest(conn, tid, key):
    """Latest analysis for display, with placeholders mapped back to real names."""
    try:
        r = conn.execute("SELECT * FROM ai_analyses WHERE tenant_id=? AND key=? ORDER BY id DESC LIMIT 1", (tid, key)).fetchone()
    except Exception:
        return None
    if not r:
        return None
    d = dict(r)
    if d.get("output"):
        d["result"] = unredact(json.loads(d["output"]), json.loads(d["mapping"] or "{}"))
    return d


def auto_for_alerts(conn, made):
    """Called by the alert engine: analyze findings behind new or escalated alerts at or above AI_MIN_SEVERITY."""
    c = conf()
    if c.get("AI_ENABLED") != "1":
        return
    limit = F.SEV_ORDER.get(c.get("AI_MIN_SEVERITY", "Medium"), 2)
    seen = set()
    for tid, a in made:
        if a["kind"] in ("new", "escalated", "evidence") and F.SEV_ORDER.get(a["sev"], 9) <= limit and (tid, a["key"]) not in seen:
            seen.add((tid, a["key"]))
            analyze(conn, tid, a["key"])


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stdout)
    args = sys.argv[1:]
    conn = db()
    prepare(conn)
    if args and args[0] == "preview" and len(args) == 3:
        f, text, red = compose(conn, args[1], args[2])
        print(text if f else "No open finding with that key.")
    elif args and args[0] == "run" and len(args) == 3:
        analyze(conn, args[1], args[2], force=True)
    elif args and args[0] == "open":
        for t in load_tenants():
            if len(args) > 1 and t["tenant_id"] != args[1]:
                continue
            F.use(lambda: conn)
            for f in F.findings(t["tenant_id"]):
                if f["key"] not in ("collector", "collector_err", "spare_licenses"):
                    analyze(conn, t["tenant_id"], f["key"])
    else:
        print(__doc__)
