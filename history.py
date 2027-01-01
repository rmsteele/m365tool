#!/usr/bin/env python3
"""Change history: who was given, lost or changed what, in plain words, searchable across customers.

The audit log names things in many ways: a mailbox by its GUID, a person by display name, a group only inside a list of
changed properties. index() reads each new audit record once and writes what it means to the small "changes" table, with
the names filled in while they are still known. The "names" table remembers every sign-in name and display name an
object ever had here, so a search still finds somebody who was renamed or deleted.

Nothing here talks to Microsoft or to an AI: it only reads what the collector stored.

  history.py index      read new audit records (the collector does this after every pass)
  history.py rebuild    start over from the stored audit records
"""
import json, re, sys
from m365lib import db, iso, utcnow

VERSION = "1"          # raise when the rules below change: the next pass rebuilds the table from the stored records

SCHEMA = """
CREATE TABLE IF NOT EXISTS changes (event_id TEXT, n INTEGER, tenant_id TEXT, at TEXT, cat TEXT, act TEXT, sign INTEGER,
    who TEXT, obj TEXT, actor TEXT, detail TEXT, ok INTEGER, sys INTEGER, PRIMARY KEY (event_id, n));
CREATE INDEX IF NOT EXISTS ch_t_cat ON changes(tenant_id, cat, at);
CREATE INDEX IF NOT EXISTS ch_cat ON changes(cat, at);
CREATE INDEX IF NOT EXISTS ch_at ON changes(at);
CREATE TABLE IF NOT EXISTS names (tenant_id TEXT, id TEXT, upn TEXT, name TEXT, kind TEXT, first TEXT, last TEXT,
    PRIMARY KEY (tenant_id, id, upn, name));
CREATE TABLE IF NOT EXISTS history_state (k TEXT PRIMARY KEY, v TEXT);
"""

GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def prepare(conn):
    conn.executescript(SCHEMA)


# ---------------------------------------------------------------- names
class Names:
    """What one tenant calls its people and groups, now and earlier."""

    def __init__(self, conn, tid):
        self.conn, self.tid, self.by_id, self.by_name = conn, tid, {}, {}
        self.now = iso(utcnow())
        self.have = set()
        for r in conn.execute("SELECT id, upn, name, kind FROM names WHERE tenant_id=? ORDER BY last", (tid,)):
            self.have.add((r["id"], r["upn"], r["name"]))
            self._use(r["id"], r["upn"], r["name"])

    def _use(self, id_, upn, name):
        self.by_id[id_] = upn or name
        if name:
            self.by_name.setdefault(name.lower(), set()).add(id_)

    def learn(self, id_, upn, name, kind, current=False):
        id_, upn, name = (id_ or "").lower(), upn or "", name or ""
        if not GUID.fullmatch(id_) or not (upn or name):
            return
        if (id_, upn, name) not in self.have:
            self.conn.execute("INSERT OR IGNORE INTO names VALUES (?,?,?,?,?,?,?)", (self.tid, id_, upn, name, kind, self.now, self.now))
            self.have.add((id_, upn, name))
            if current or id_ not in self.by_id:
                self._use(id_, upn, name)
            elif name:
                self.by_name.setdefault(name.lower(), set()).add(id_)

    def from_directory(self):
        """Today's users, mailboxes and groups. "last" moves only once a day, so a quiet directory writes almost nothing."""
        ids = []
        for kind, data in self.conn.execute("SELECT kind, data FROM snapshots WHERE tenant_id=? AND kind IN ('exo','groups','users') "
                                            "AND ok=1 ORDER BY kind", (self.tid,)).fetchall():
            d = json.loads(data)
            if kind == "exo":
                for m in (d.get("mailboxes") or []) if isinstance(d, dict) else []:
                    if m.get("smtp") and (m.get("smtp") or "").lower() != (m.get("upn") or "").lower():
                        self.learn(m.get("id"), m["smtp"], "", "mailbox")
            else:
                for x in d if isinstance(d, list) else []:
                    self.learn(x.get("id"), x.get("userPrincipalName"), x.get("displayName"), kind[:-1], True)
                    ids.append(((x.get("id") or "").lower(), x.get("userPrincipalName") or "", x.get("displayName") or ""))
        for i, u, n in ids:
            if i in self.by_id:
                self.by_id[i] = u or n
        self.conn.executemany("UPDATE names SET last=? WHERE tenant_id=? AND id=? AND upn=? AND name=? AND substr(last,1,10)<>?",
                              [(self.now, self.tid, *x, self.now[:10]) for x in ids])

    def res(self, v):
        """The best readable name for whatever the audit log wrote."""
        v = str(v or "").strip()
        if not v:
            return ""
        if "/" in v and not v.lower().startswith("http"):
            v = v.rsplit("/", 1)[1]
        elif "\\" in v and not v.upper().startswith("NT "):
            v = v.rsplit("\\", 1)[1]
        if "@" in v:
            return v
        m = GUID.search(v)
        if m and m[0].lower() in self.by_id:
            return self.by_id[m[0].lower()]
        ids = self.by_name.get(v.lower(), ())
        if len(ids) == 1:
            return self.by_id.get(next(iter(ids)), v)
        return v


# ---------------------------------------------------------------- reading one audit record
def norm(op):
    return re.sub(r"[\s.]+$", "", (op or "").replace("\u2013", "-").strip()).lower()


def plain(v):
    """Entra wraps values as '[\\r\\n  "x"\\r\\n]'."""
    if not isinstance(v, str):
        return "" if v is None else str(v)
    try:
        d = json.loads(v)
        if isinstance(d, list):
            return ", ".join(str(x) for x in d)
        return str(d)
    except ValueError:
        return v.strip()


class Rec:
    def __init__(self, r, names):
        self.r, self.N = r, names
        self.params = {str(p.get("Name")): p.get("Value") for p in r.get("Parameters") or [] if isinstance(p, dict)} \
            if isinstance(r.get("Parameters"), list) else {}
        self.mods = {str(p.get("Name")): (plain(p.get("NewValue")), plain(p.get("OldValue")))
                     for p in r.get("ModifiedProperties") or [] if isinstance(p, dict)}
        tg = [t for t in r.get("Target") or [] if isinstance(t, dict)]
        upn = next((t["ID"] for t in tg if t.get("Type") == 5 and t.get("ID")), "")
        obj_id = next((t["ID"][5:] for t in tg if str(t.get("ID", "")).startswith("User_")), "")
        if upn and obj_id:
            names.learn(obj_id, upn, "", "user")
        self.upn = upn or (names.res(obj_id) if obj_id else "")
        self.target = next((t["ID"] for t in tg if t.get("Type") == 1 and t.get("ID")), "")
        sp = next((t["ID"][17:] for t in tg if str(t.get("ID", "")).startswith("ServicePrincipal_")), "")
        if sp and self.target:
            names.learn(sp, "", self.target, "app")

    def p(self, *keys):
        return next((str(self.params[k]) for k in keys if self.params.get(k) not in (None, "")), "")

    def mod(self, key):
        new, old = self.mods.get(key, ("", ""))
        return new or old

    def actor(self):
        u = self.r.get("UserId") or ""
        if u.startswith("ServicePrincipal_") or GUID.fullmatch(u):
            app = next((a["ID"] for a in self.r.get("Actor") or [] if isinstance(a, dict) and a.get("Type") == 1 and a.get("ID")), "")
            return app or self.N.res(u)
        if app_sync(u, self.r):
            return "Directory sync"
        if u.upper().startswith("NT "):
            return "Microsoft 365 (automatic)"
        return u

    def system(self, who, obj):
        u = (self.r.get("UserId") or "").lower()
        return int(u.startswith(("nt service", "nt authority", "microsoft teams sync", "app@sharepoint", "sharepoint\\system", "system@")) or
                   any(str(x).lower().startswith(("healthmailbox", "discoverysearchmailbox", "spo_arbitration", "systemmailbox",
                                                  "federatedemail", "migration.")) for x in (who, obj)))


def app_sync(u, r):
    return u.startswith("ServicePrincipal_") and any(str(a.get("ID", "")).startswith("ConnectSyncProvisioning") for a in r.get("Actor") or [] if isinstance(a, dict)) \
        or u.lower().startswith("sync_")


def short_params(R, skip=("Identity", "DomainController", "Force", "Confirm", "ErrorAction", "WarningAction")):
    out = []
    for k, v in R.params.items():
        if k not in skip and v not in (None, ""):
            v = re.sub(r"\s+", " ", re.sub(r"<[^>]{0,2000}>", " ", str(v))).strip()
            out.append(f"{k}: {v[:120]}")
    return "; ".join(out)[:400]


def rights(R, default="access"):
    v = R.p("AccessRights").strip("{}")
    return {"fullaccess": "Full Access", "sendas": "Send As", "readpermission": "Read permission"}.get(v.lower(), v) or default


def people(v):
    return [x.strip() for x in re.split(r"[;,]\s*", str(v or "").strip("{}[]")) if x.strip()]


def user_update(R):
    """"Update user." covers everything from a directory sync heartbeat to blocking an account."""
    out, rest = [], []
    for k, (new, old) in R.mods.items():
        if k in ("Included Updated Properties", "Action Client Name", "SPN", "LastDirSyncTime", "MethodExecutionResult.") or \
                k.startswith(("ActorId.", "TargetId.", "User.")) or new == old:
            continue
        if k == "AccountEnabled":
            on = new.lower() == "true"
            out.append(("account", "Sign-in allowed again" if on else "Sign-in blocked", 0, R.upn, "", ""))
        elif k.startswith("StrongAuthentication"):
            what = {"StrongAuthenticationMethod": "MFA methods changed", "StrongAuthenticationPhoneAppDetail": "MFA app details updated",
                    "StrongAuthenticationUserDetails": "MFA phone or email changed",
                    "StrongAuthenticationRequirement": "Per-user MFA setting changed"}.get(k, "MFA details changed")
            out.append(("account", what, 0, R.upn, "", ""))
        elif k == "UserPrincipalName":
            out.append(("account", "Sign-in name changed", 0, R.upn, "", f"{old} → {new}"))
        elif k == "DisplayName":
            out.append(("account", "Display name changed", 0, R.upn, "", f"{old} → {new}"))
        elif k.startswith("StsRefreshToken"):
            out.append(("account", "Signed out everywhere", 0, R.upn, "", ""))
        elif k in ("AssignedLicense", "AssignedPlan"):
            if k == "AssignedLicense":
                out += licenses(R)
        else:
            rest.append(k)
    if rest:
        out.append(("account", "Account details changed", 0, R.upn, "", ", ".join(rest)[:300]))
    return out


def licenses(R):
    new, old = (set(re.findall(r"SkuName=([^,\]]+)", x)) for x in R.mods.get("AssignedLicense", ("", "")))
    return [("license", "License given", 1, R.upn, s, "") for s in sorted(new - old)] + \
           [("license", "License removed", -1, R.upn, s, "") for s in sorted(old - new)]


def member(cat, sign, label):
    """Entra group and role membership: the group is among the changed properties, the person is the target."""
    key = {"group": "Group", "role": "Role"}[cat]

    def f(R):
        where = R.mod(f"{key}.DisplayName") or R.N.res(R.mod(f"{key}.ObjectID"))
        who = R.upn or R.target or R.N.res(R.r.get("ObjectId"))
        return [(cat, label, sign, who, where, "")]
    return f


def account(act):
    return lambda R: [("account", act, 0, R.upn or R.target or R.N.res(R.r.get("ObjectId")), "", "")]


def device(act):
    return lambda R: [("device", act, 0, R.upn, R.mod("Device.DisplayName") or R.target, "")]


def app(act):
    def f(R):
        name = R.mod("ServicePrincipal.DisplayName") or R.target or R.r.get("ObjectId") or ""
        what = R.mod("AppRole.Value") or R.mod("DelegatedPermissionGrant.Scope") or R.mod("ConsentAction.Permissions")
        scopes = re.findall(r"Scope:\s*([^,\]]+)", what)
        what = " ".join(dict.fromkeys(" ".join(scopes).split())) if scopes else what.strip()
        api = f" on {R.target}" if R.mod("AppRole.Value") and R.target and R.target != name else ""
        return [("app", act, 0, R.upn, name[:200], (what + api)[:400])]
    return f


def exo_members(sign, label, cat="group"):
    return lambda R: [(cat, label, sign, R.N.res(R.p("Member", "User")), R.N.res(R.p("Identity")), "")]


def mailbox_perm(sign, word):
    return lambda R: [("mailbox", f"{rights(R)} {word}", sign, R.N.res(R.p("User", "Trustee")), R.N.res(R.p("Identity")), "")]


def folder_perm(sign, word):
    def f(R):
        box, _, folder = R.p("Identity").partition(":")
        return [("mailbox", f"Folder access {word}", sign, R.N.res(R.p("User")), R.N.res(box), f"{folder.strip(chr(92)) or 'Mailbox'}: {rights(R)}")]
    return f


def folder_perm_item(sign, word):
    def f(R):
        pf = (R.r.get("Item") or {}).get("ParentFolder") or {}
        return [("mailbox", f"Folder access {word}", sign, pf.get("MemberUpn") or R.N.res(pf.get("MemberSid")), R.r.get("MailboxOwnerUPN") or "",
                 f"{(pf.get('Path') or pf.get('Name') or '').strip(chr(92))}: {pf.get('MemberRights') or ''}")]
    return f


def set_mailbox(R):
    box, out = R.N.res(R.p("Identity")), []
    fwd = [k for k in R.params if k in ("ForwardingSmtpAddress", "ForwardingAddress")]
    for k in fwd:
        to = re.sub(r"(?i)^smtp:", "", str(R.params[k] or ""))
        keep = "a copy stays in the mailbox" if R.p("DeliverToMailboxAndForward").lower() == "true" else ""
        out.append(("forward", "Mailbox forwarding set" if to else "Mailbox forwarding removed", 1 if to else -1, box,
                    R.N.res(to) if k == "ForwardingAddress" else to, keep if to else ""))
    if "GrantSendOnBehalfTo" in R.params:
        out.append(("mailbox", "Send on Behalf list changed", 0, ", ".join(R.N.res(x) for x in people(R.params["GrantSendOnBehalfTo"])) or "(nobody)", box, ""))
    rest = [k for k in R.params if k not in fwd + ["GrantSendOnBehalfTo", "DeliverToMailboxAndForward", "Identity", "DomainController", "Force"]]
    if rest:
        out.append(("settings", "Mailbox settings changed", 0, box, "", short_params(R)))
    return out


def inbox_rule(act, sign):
    def f(R):
        box = R.N.res(R.p("Mailbox")) or (R.N.res(R.p("Identity")) if "\\" not in R.p("Identity") else R.N.res(R.p("Identity").split("\\")[0]))
        if "@" not in box:
            box = R.r.get("UserId") or box
        name = R.p("Name") or R.p("Identity").rsplit("\\", 1)[-1]
        return [("forward", act, sign, box, name, short_params(R, ("Identity", "Name", "Mailbox", "Force", "Confirm", "AlwaysDeleteOutlookRulesBlob")))]
    return f


def outlook_rules(R):
    pr = {p.get("Name"): p.get("Value") for p in R.r.get("OperationProperties") or [] if isinstance(p, dict)}
    act, sign = {"AddMailboxRule": ("Inbox rule created", 1), "ModifyMailboxRule": ("Inbox rule changed", 0),
                 "RemoveMailboxRule": ("Inbox rule removed", -1)}.get(pr.get("RuleOperation"), ("Inbox rule changed", 0))
    acts = ", ".join(dict.fromkeys(re.findall(r'"ActionType":"([^"]+)"', str(pr.get("RuleActions") or ""))))
    cond = re.sub(r"[{}()]", "", str(pr.get("RuleCondition") or ""))[:200]
    return [("forward", act, sign, R.r.get("MailboxOwnerUPN") or R.r.get("UserId") or "", pr.get("RuleName") or "(rule without a name)",
             "; ".join(x for x in (f"does: {acts}" if acts else "", f"when: {cond}" if cond else "") if x))]


def send_as(key, act):
    return lambda R: [("mailbox", act, 0, R.r.get("UserId") or "", R.r.get(key) or "",
                       ("Subject: " + str((R.r.get("Item") or {}).get("Subject"))[:200]) if (R.r.get("Item") or {}).get("Subject") else "")]


def teams_members(act, sign):
    return lambda R: [("group", act, sign, m.get("UPN") or m.get("DisplayName") or "", R.r.get("TeamName") or R.r.get("ChatName") or "a chat", "Microsoft Teams")
                      for m in R.r.get("Members") or [] if isinstance(m, dict)]


def group(act):
    return lambda R: [("group", act, 0, "", R.target or R.r.get("TeamName") or R.N.res(R.p("Name", "Identity")) or "", "")]


def file_path(r):
    u = r.get("ObjectId") or ""
    return re.sub(r"^https?://[^/]+/(?:personal/|sites/|teams/)?", "", u) or "/".join(
        x for x in (r.get("SourceRelativeUrl"), r.get("SourceFileName")) if x)


def files(act, cat="file"):
    def f(R):
        r = R.r
        d = ""
        if r.get("DestinationFileName") or r.get("DestinationRelativeUrl"):
            d = "to " + "/".join(x for x in (r.get("DestinationRelativeUrl"), r.get("DestinationFileName")) if x)
        return [(cat, act, 0, "", file_path(r), d)]
    return f


def sharing(act, sign=0):
    def f(R):
        r = R.r
        t, ev = r.get("TargetUserOrGroupName") or "", r.get("EventData") or ""
        if t.startswith("SharingLinks.") or t.startswith("Limited Access System"):
            return []                       # SharePoint's own bookkeeping behind a sharing link
        g = re.search(r"<Group>([^<]*)</Group>", ev)
        perm = re.search(r"<(?:PermissionsGranted|Type)>([^<]*)</", ev)
        det = [perm[1]] if perm else []
        if g:
            det.append("through a sharing link" if g[1].startswith("SharingLinks.") else f"SharePoint group {g[1]}")
        if r.get("TargetUserOrGroupType") == "Guest":
            det.append("guest from outside")
        return [("sharing", act, sign, t, file_path(r), ", ".join(det))]
    return f


def setting(act):
    return lambda R: [("settings", act, 0, "", R.target or R.N.res(R.p("Identity", "Name")) or R.N.res(R.r.get("ObjectId")), short_params(R))]


def entra_policy(act):
    def f(R):
        new, old = R.mods.get("PolicyDetail", ("", ""))
        if "SecurityDefaults" in new + old:
            on = [re.search(r'IsEnabled\W+(true|false)', x) for x in (new, old)]
            word = lambda m: {"true": "on", "false": "off"}[m[1]] if m else "not set"
            return [("settings", "Security defaults changed", 0, "", "Security defaults", f"{word(on[1])} → {word(on[0])}")]
        return setting(act)(R)
    return f


def role_assignment(act, sign):
    return lambda R: [("role", act, sign, R.N.res(R.p("User", "SecurityGroup", "App", "Policy")), R.p("Role") or R.N.res(R.p("Identity")), "Exchange admin role")]


OPS = {
    # who can open a mailbox
    "add-mailboxpermission": mailbox_perm(1, "given"), "remove-mailboxpermission": mailbox_perm(-1, "removed"),
    "add-recipientpermission": mailbox_perm(1, "given"), "remove-recipientpermission": mailbox_perm(-1, "removed"),
    "add-mailboxfolderpermission": folder_perm(1, "given"), "set-mailboxfolderpermission": folder_perm(0, "changed"),
    "remove-mailboxfolderpermission": folder_perm(-1, "removed"),
    "addfolderpermissions": folder_perm_item(1, "given"), "modifyfolderpermissions": folder_perm_item(0, "changed"),
    "removefolderpermissions": folder_perm_item(-1, "removed"),
    "sendas": send_as("SendAsUserSmtp", "Sent an email as this mailbox"),
    "sendonbehalf": send_as("SendOnBehalfOfUserSmtp", "Sent an email on behalf of this mailbox"),
    "set-mailbox": set_mailbox,
    # groups and teams
    "add member to group": member("group", 1, "Added to group"), "remove member from group": member("group", -1, "Removed from group"),
    "add owner to group": member("group", 0, "Made a group owner"), "remove owner from group": member("group", 0, "No longer a group owner"),
    "add-distributiongroupmember": exo_members(1, "Added to group"), "remove-distributiongroupmember": exo_members(-1, "Removed from group"),
    "update-distributiongroupmember": lambda R: [("group", "Group member list replaced", 0, ", ".join(R.N.res(x) for x in people(R.p("Members")))[:600],
                                                  R.N.res(R.p("Identity")), "")],
    "add-unifiedgrouplinks": lambda R: [("group", "Added to group", 1, R.N.res(x), R.N.res(R.p("Identity")), R.p("LinkType")) for x in people(R.p("Links"))],
    "remove-unifiedgrouplinks": lambda R: [("group", "Removed from group", -1, R.N.res(x), R.N.res(R.p("Identity")), R.p("LinkType")) for x in people(R.p("Links"))],
    "memberadded": teams_members("Added to team", 1), "memberremoved": teams_members("Removed from team", -1),
    "memberrolechanged": teams_members("Team role changed", 0),
    "add group": group("Group created"), "delete group": group("Group deleted"), "hard delete group": group("Group deleted for good"),
    "restore group": group("Group restored"), "teamcreated": group("Team created"), "teamdeleted": group("Team deleted"),
    "new-distributiongroup": group("Group created"), "remove-distributiongroup": group("Group deleted"),
    # admin roles
    "add member to role": member("role", 1, "Given admin role"), "remove member from role": member("role", -1, "Admin role removed"),
    "add eligible member to role": member("role", 1, "Made eligible for admin role"),
    "remove eligible member from role": member("role", -1, "No longer eligible for admin role"),
    "add scoped member to role": member("role", 1, "Given admin role (limited scope)"),
    "remove scoped member from role": member("role", -1, "Admin role removed (limited scope)"),
    "add-rolegroupmember": exo_members(1, "Added to Exchange admin role group", "role"),
    "remove-rolegroupmember": exo_members(-1, "Removed from Exchange admin role group", "role"),
    "new-managementroleassignment": role_assignment("Exchange role given", 1),
    "remove-managementroleassignment": role_assignment("Exchange role removed", -1),
    # accounts
    "add user": account("Account created"), "delete user": account("Account deleted"), "hard delete user": account("Account deleted for good"),
    "restore user": account("Account restored"), "disable account": account("Sign-in blocked"), "enable account": account("Sign-in allowed again"),
    "invite external user": account("Guest invited"), "redeem external user invite": account("Guest accepted the invitation"),
    "reset user password": account("Password reset by an admin"), "change user password": account("Password changed"),
    "reset password (by admin)": account("Password reset by an admin"), "reset password (self-service)": account("Password reset by the user"),
    "change password (self-service)": account("Password changed by the user"),
    "disable strong authentication": account("Per-user MFA switched off"), "enable strong authentication": account("Per-user MFA switched on"),
    "user registered security info": account("MFA method added"), "user deleted security info": account("MFA method removed"),
    "user changed default security info": account("Default MFA method changed"), "admin registered security info": account("MFA method added by an admin"),
    "admin deleted security info": account("MFA method removed by an admin"), "update user": user_update,
    "new-mailbox": lambda R: [("account", "Mailbox created", 0, R.N.res(R.p("MicrosoftOnlineServicesID", "UserPrincipalName", "Name")), "",
                               "shared mailbox" if R.p("Shared").lower() == "true" else "")],
    "remove-mailbox": lambda R: [("account", "Mailbox deleted", 0, R.N.res(R.p("Identity")), "", "")],
    # licenses
    "change user license": lambda R: licenses(R) or [("license", "Licenses changed", 0, R.upn, "", "")],
    # forwarding and rules
    "new-inboxrule": inbox_rule("Inbox rule created", 1), "set-inboxrule": inbox_rule("Inbox rule changed", 0),
    "remove-inboxrule": inbox_rule("Inbox rule removed", -1), "enable-inboxrule": inbox_rule("Inbox rule switched on", 1),
    "disable-inboxrule": inbox_rule("Inbox rule switched off", -1), "updateinboxrules": outlook_rules,
    **{f"{v}-transportrule": (lambda R, a=a, s=s: [("forward", a, s, "", R.p("Name") or R.N.res(R.p("Identity")), short_params(R, ("Identity", "Name", "Force", "Confirm")))])
       for v, a, s in (("new", "Mail flow rule created", 1), ("set", "Mail flow rule changed", 0), ("remove", "Mail flow rule removed", -1),
                       ("enable", "Mail flow rule switched on", 1), ("disable", "Mail flow rule switched off", -1))},
    # apps
    "consent to application": app("App approved (consent)"), "add app role assignment to service principal": app("App given a permission"),
    "remove app role assignment from service principal": app("App permission removed"),
    "add delegated permission grant": app("App may act for users"), "remove delegated permission grant": app("App may no longer act for users"),
    "add app role assignment grant to user": app("User given access to an app"), "remove app role assignment from user": app("User's access to an app removed"),
    "add service principal": app("App added"), "remove service principal": app("App removed"),
    "add service principal credentials": app("App secret or certificate added"), "remove service principal credentials": app("App secret or certificate removed"),
    "add application": app("App registration created"), "delete application": app("App registration deleted"),
    "update application - certificates and secrets management": app("App secret or certificate changed"),
    # devices
    "add device": device("Device added"), "delete device": device("Device deleted"), "disable device": device("Device blocked"),
    "enable device": device("Device allowed again"), "add registered owner to device": device("Made owner of a device"),
    "remove registered owner from device": device("No longer owner of a device"), "device no longer compliant": device("Device no longer meets policy"),
    # settings and policies
    "add policy": entra_policy("Policy created"), "update policy": entra_policy("Policy changed"), "delete policy": entra_policy("Policy deleted"),
    "set-casmailbox": setting("Mailbox connection settings changed (Outlook, phone, IMAP, POP)"),
    "set-mailboxautoreplyconfiguration": setting("Out-of-office reply changed"),
    "add conditional access policy": setting("Conditional Access policy created"), "update conditional access policy": setting("Conditional Access policy changed"),
    "delete conditional access policy": setting("Conditional Access policy deleted"),
    # sharing
    "sharingset": sharing("Shared", 1), "sharingrevoked": sharing("Sharing removed", -1), "addedtogroup": sharing("Given access", 1),
    "removedfromgroup": sharing("Access removed", -1), "sharinginvitationcreated": sharing("Sharing invitation sent", 1),
    "sharinginvitationaccepted": sharing("Sharing invitation accepted"), "anonymouslinkcreated": sharing("Link for anyone created", 1),
    "anonymouslinkremoved": sharing("Link for anyone removed", -1), "anonymouslinkupdated": sharing("Link for anyone changed"),
    "anonymouslinkused": sharing("Link for anyone used"), "securelinkcreated": sharing("Link for named people created", 1),
    "securelinkdeleted": sharing("Link for named people removed", -1), "addedtosecurelink": sharing("Added to a link for named people", 1),
    "removedfromsecurelink": sharing("Removed from a link for named people", -1), "companylinkcreated": sharing("Link for the whole company created", 1),
    "companylinkremoved": sharing("Link for the whole company removed", -1),
    # files
    "fileaccessed": files("Opened"), "filepreviewed": files("Previewed"), "filedownloaded": files("Downloaded"), "fileuploaded": files("Uploaded"),
    "filemodified": files("Changed"), "filerenamed": files("Renamed"), "filemoved": files("Moved"), "filecopied": files("Copied"),
    "filerecycled": files("Deleted (recycle bin)"), "filedeleted": files("Deleted"), "filerestored": files("Restored"),
    "filedeletedfirststagerecyclebin": files("Deleted from the recycle bin"), "filedeletedsecondstagerecyclebin": files("Deleted for good"),
    "filesyncdownloadedfull": files("Synced to a computer"), "filesyncuploadedfull": files("Uploaded by sync"), "fileuploadedpartial": files("Changed by sync"),
    "fileversionsalldeleted": files("Old versions deleted"), "foldercreated": files("Folder created"), "folderrenamed": files("Folder renamed"),
    "foldermoved": files("Folder moved"), "folderrecycled": files("Folder deleted (recycle bin)"), "folderdeleted": files("Folder deleted"),
    "folderrestored": files("Folder restored"),
}
# Exchange commands without their own line above are settings changes. Left out: role entries (thousands when a role is
# copied), Microsoft's own copies of Entra policies, and personal settings such as calendar working hours.
EXO_CMD = re.compile(r"(new|set|remove|add|enable|disable|update)-[a-z0-9]+")
EXO_SKIP = re.compile(r"-(managementroleentry|conditionalaccesspolicy|offlineaddressbook|mailboxplan|mailboxcalendarconfiguration|mailboxjunkemail"
                      r"configuration|mailboxregionalconfiguration|mailboxmessageconfiguration|storemailbox|tenantobjectversion|"
                      r"recipientenforcementprovisioningpolicy|addresslistpaging|exchangeassistanceconfig|user|mailuser|syncmailuser)$")


def handler(op):
    n = norm(op)
    if n in OPS:
        return OPS[n]
    if EXO_CMD.fullmatch(n) and not EXO_SKIP.search(n):
        verb, _, noun = (op or "").strip().partition("-")
        words = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", noun).lower()
        return setting(f"{words[:1].upper()}{words[1:]} " + {"new": "created", "add": "added", "remove": "removed", "enable": "switched on",
                                                             "disable": "switched off"}.get(verb.lower(), "changed"))
    return None


def read(r, names):
    """One audit record -> rows (cat, act, sign, who, obj, actor, detail, ok, sys)."""
    fn = handler(r.get("Operation"))
    if not fn:
        return []
    R = Rec(r, names)
    ok = int(str(r.get("ResultStatus") or "").lower() not in ("failure", "failed", "false"))
    actor, out = R.actor(), []
    for cat, act, sign, who, obj, detail in fn(R):
        who, obj = str(who or ""), str(obj or "")
        sys_ = R.system(who, obj)
        if sys_ and cat in ("settings", "account") and actor.startswith("Microsoft 365"):
            continue                          # Microsoft maintaining its own service: thousands of rows, no answer to anything
        out.append((cat, act, sign, who, obj, actor, str(detail or ""), ok, sys_))
    return out


# ---------------------------------------------------------------- the index
def _get(conn, k):
    r = conn.execute("SELECT v FROM history_state WHERE k=?", (k,)).fetchone()
    return r[0] if r else None


def _set(conn, k, v):
    conn.execute("INSERT OR REPLACE INTO history_state VALUES (?,?)", (k, str(v)))


def index(conn, rebuild=False, batch=4000):
    """Read audit records stored since the last call. Returns how many changes were added."""
    prepare(conn)
    top = conn.execute("SELECT MAX(rowid) FROM events").fetchone()[0] or 0
    last = int(_get(conn, "rowid") or 0)
    if rebuild or _get(conn, "version") != VERSION or top < last:
        conn.execute("DELETE FROM changes")
        last = 0
        _set(conn, "version", VERSION)
        _set(conn, "rowid", 0)
    names = {}
    for (tid,) in conn.execute("SELECT tenant_id FROM tenants").fetchall():
        names[tid] = Names(conn, tid)
        names[tid].from_directory()
    conn.commit()
    made = 0
    while last < top:
        end = min(last + batch, top)
        ops = [o for (o,) in conn.execute("SELECT DISTINCT operation FROM events WHERE rowid>? AND rowid<=?", (last, end)) if handler(o)]
        out = []
        if ops:
            for eid, tid, at, raw in conn.execute(
                    f"SELECT id, tenant_id, creation_time, raw FROM events WHERE rowid>? AND rowid<=? AND operation IN ({','.join('?' * len(ops))}) "
                    "ORDER BY rowid", (last, end, *ops)).fetchall():
                if tid not in names:
                    names[tid] = Names(conn, tid)
                try:
                    rows = read(json.loads(raw), names[tid])
                except Exception as ex:             # one odd record must not stop the rest; it stays in the audit log
                    print(f"history: skipped record {eid}: {ex!r}", file=sys.stderr)
                    continue
                out += [(eid, n, tid, at, *x) for n, x in enumerate(rows)]
        conn.executemany("INSERT OR REPLACE INTO changes (event_id, n, tenant_id, at, cat, act, sign, who, obj, actor, detail, ok, sys) "
                         "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", out)
        last = end
        _set(conn, "rowid", last)
        conn.commit()                               # short writes: the collector and Exchange reader share the database
        made += len(out)
    return made


def also_known_as(conn, tid, term, most=12):
    """Other sign-in names of whoever this search term means: renamed people, or a mailbox address that is not the sign-in name."""
    term = term.strip()
    if len(term) < 3:
        return []
    like = "%" + re.sub(r"([\\%_])", r"\\\1", term) + "%"
    rows = conn.execute("SELECT DISTINCT b.upn FROM names a JOIN names b ON b.tenant_id=a.tenant_id AND b.id=a.id "
                        "WHERE (a.upn LIKE ? ESCAPE '\\' OR a.name LIKE ? ESCAPE '\\') AND b.upn<>''" + (" AND a.tenant_id=?" if tid else "") +
                        f" LIMIT {most + 1}", (like, like, *([tid] if tid else []))).fetchall()
    return [r[0] for r in rows] if len(rows) <= most else []


if __name__ == "__main__":
    c = db()
    print(index(c, rebuild=sys.argv[1:] == ["rebuild"]), "changes added;",
          c.execute("SELECT COUNT(*) FROM changes").fetchone()[0], "in all")
