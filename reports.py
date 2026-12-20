"""Report catalog. Each report is declared once here; the dashboard renders it as a page (every cell a link
where there is somewhere to go) and as CSV.

Kinds
  events   audit-log records matching operations (and optionally a workload / extra SQL)
  signins  Entra sign-ins matching an SQL condition
  users    directory users matching a filter over the posture snapshot
  custom   a function returning (columns, rows)

A cell is either plain text or (text, href). Reports read only; nothing here changes the tenant.
"""
import collections, datetime as dt, json, threading, time
import findings as F
from findings import MODERN_CLIENTS, snap, url
from m365lib import parse, utcnow

_PC, _PL = {}, threading.Lock()


def posture(tid):
    """findings.posture, cached for 30 s per thread: the catalog page runs dozens of directory reports at once."""
    key = (tid, threading.get_ident())
    with _PL:
        hit = _PC.get(key)
        if hit and time.time() - hit[0] < 30:
            return hit[1]
    p = F.posture(tid)
    with _PL:
        _PC[key] = (time.time(), p)
    return p


WINDOWS = {"1": 1, "7": 7, "30": 30, "90": 90, "all": None}
DEFAULT_WINDOW = "30"


def since(window):
    d = WINDOWS.get(window, 30)
    return "0000" if d is None else (utcnow() - dt.timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%S")


def ops_sql(ops):
    return "operation IN (%s)" % ",".join("'" + o.replace("'", "''") + "'" for o in ops)


# ---------------------------------------------------------------- catalog
CATEGORIES = [
    ("users", "Users"), ("mfa", "MFA and authentication methods"), ("admins", "Admins and roles"),
    ("licenses", "Licenses and subscriptions"), ("groups", "Groups"), ("signins", "Sign-ins"),
    ("ca", "Conditional Access"), ("entra_audit", "Entra ID changes"), ("exchange", "Exchange Online"),
    ("mail_audit", "Mailbox activity"), ("sharepoint", "SharePoint and OneDrive"), ("sharing", "Sharing and external access"),
    ("teams", "Teams"), ("compliance", "Security and compliance"), ("score", "Secure Score"), ("tenant", "Tenant"),
]

R = []


def rep(id, cat, title, desc, kind, **kw):
    R.append(dict(id=id, cat=cat, title=title, desc=desc, kind=kind, **kw))


def ev(id, cat, title, desc, ops=None, where=None, workload=None):
    cond = []
    if ops:
        cond.append(ops_sql(ops))
    if workload:
        cond.append("workload='%s'" % workload)
    if where:
        cond.append(where)
    rep(id, cat, title, desc, "events", where=" AND ".join(cond) or "1=1")


def si(id, cat, title, desc, where, args=()):
    rep(id, cat, title, desc, "signins", where=where, args=tuple(args))


def us(id, cat, title, desc, test, extra=()):
    rep(id, cat, title, desc, "users", test=test, extra=extra)


def days_since(s):
    try:
        return (utcnow() - parse(s)).days
    except Exception:
        return None


# ---- users (directory snapshot)
member = lambda u: u.get("userType") != "Guest"
us("all_users", "users", "All users", "Every account in the directory.", lambda u: True, ("department", "jobTitle"))
us("members", "users", "Member users", "Accounts of type Member.", member)
us("guests", "users", "Guest users", "External accounts invited into the tenant.", lambda u: not member(u), ("externalUserState",))
us("licensed", "users", "Licensed users", "Accounts with at least one license.", lambda u: u["_licensed"])
us("unlicensed", "users", "Unlicensed members", "Enabled member accounts with no license (shared mailboxes, service accounts).",
   lambda u: member(u) and u.get("accountEnabled") and not u["_licensed"])
us("disabled", "users", "Disabled users", "Accounts that cannot sign in.", lambda u: not u.get("accountEnabled"))
us("disabled_licensed", "users", "Disabled but still licensed", "Paid licenses on accounts nobody can use.",
   lambda u: not u.get("accountEnabled") and u["_licensed"])
us("never_signed_in", "users", "Never signed in", "Enabled accounts with no recorded sign-in.",
   lambda u: u.get("accountEnabled") and not u["_last"], ("createdDateTime",))
for n in (30, 60, 90, 180):
    us(f"inactive_{n}", "users", f"No sign-in for {n}+ days", f"Enabled accounts whose last sign-in is over {n} days ago.",
       (lambda n: lambda u: u.get("accountEnabled") and u["_last"] and (days_since(u["_last"]) or 0) >= n)(n))
us("new_30", "users", "Created in the last 30 days", "Recently created accounts. Check each was expected.",
   lambda u: (days_since(u.get("createdDateTime")) or 9999) <= 30, ("createdDateTime",))
us("pw_never_expires", "users", "Password never expires", "Accounts with the DisablePasswordExpiration policy.",
   lambda u: "DisablePasswordExpiration" in (u.get("passwordPolicies") or ""), ("passwordPolicies",))
us("pw_old", "users", "Password unchanged for a year", "Enabled accounts whose password was last changed over 365 days ago.",
   lambda u: u.get("accountEnabled") and (days_since(u.get("lastPasswordChangeDateTime")) or 0) >= 365, ("lastPasswordChangeDateTime",))
us("synced", "users", "Synced from on-premises AD", "Accounts managed by Entra Connect / Cloud Sync.",
   lambda u: u.get("onPremisesSyncEnabled"), ("onPremisesSyncEnabled",))
us("cloud_only", "users", "Cloud-only accounts", "Accounts created in Entra ID, not synced.",
   lambda u: not u.get("onPremisesSyncEnabled"))
us("no_usage_location", "users", "Licensed without a usage location", "Some licenses cannot be assigned without one.",
   lambda u: u["_licensed"] and not u.get("usageLocation"), ("usageLocation",))
us("by_department", "users", "Users with department", "Department and job title as recorded in Entra ID.",
   lambda u: True, ("department", "jobTitle", "officeLocation", "companyName"))

# ---- MFA
mf = lambda u, k: bool(u["_mfa"].get(k))
us("mfa_not_registered", "mfa", "Active users without MFA", "Enabled, licensed members with no MFA method registered.",
   lambda u: u.get("accountEnabled") and member(u) and u["_licensed"] and not u["_mfa_ok"])
us("mfa_registered", "mfa", "MFA registered", "Accounts with at least one MFA method.", lambda u: u["_mfa_ok"], ("_methods",))
us("mfa_capable", "mfa", "MFA capable", "Registered with a method allowed by policy.", lambda u: mf(u, "isMfaCapable"), ("_methods",))
us("passwordless", "mfa", "Passwordless capable", "Can sign in without a password (FIDO2, Windows Hello, Authenticator passwordless).",
   lambda u: mf(u, "isPasswordlessCapable"), ("_methods",))
us("sspr_registered", "mfa", "Self-service password reset registered", "Can reset their own password.",
   lambda u: mf(u, "isSsprRegistered"), ("_methods",))
us("sspr_not_registered", "mfa", "Self-service password reset not registered", "Enabled members who would need the help desk to reset.",
   lambda u: u.get("accountEnabled") and member(u) and not mf(u, "isSsprRegistered"))
us("sms_only", "mfa", "Phone or SMS as the only MFA method", "Phone methods can be SIM-swapped; move these to the Authenticator app.",
   lambda u: u["_mfa_ok"] and set(u["_mfa"].get("methodsRegistered") or []) <= {"mobilePhone", "alternateMobilePhone", "officePhone"},
   ("_methods",))
us("authenticator", "mfa", "Microsoft Authenticator registered", "Accounts with the Authenticator app.",
   lambda u: any("microsoftAuthenticator" in m for m in u["_mfa"].get("methodsRegistered") or []), ("_methods",))
us("fido2", "mfa", "FIDO2 security key or passkey", "Accounts with a phishing-resistant key.",
   lambda u: any(m in ("fido2", "passKeyDeviceBound", "passKeyDeviceBoundAuthenticator") for m in u["_mfa"].get("methodsRegistered") or []),
   ("_methods",))
rep("mfa_methods", "mfa", "MFA methods in use", "How many accounts have each method registered.", "custom", fn="mfa_methods")
ev("auth_method_changes", "mfa", "Security info changes", "Users or admins adding or removing authentication methods.",
   where="(operation LIKE '%security info%' OR operation LIKE '%StrongAuthentication%' OR operation LIKE '%authentication method%')")

# ---- admins
us("admins", "admins", "Users with admin roles", "Every account holding a directory role.", lambda u: u["_roles"], ("_roles",))
us("global_admins", "admins", "Global Administrators", "Full control of the tenant. Keep 2-4.",
   lambda u: "Global Administrator" in u["_roles"], ("_roles",))
us("admins_no_mfa", "admins", "Admins without MFA", "The highest-risk accounts in the tenant.",
   lambda u: u["_roles"] and not u["_mfa_ok"], ("_roles",))
us("admins_licensed", "admins", "Admins with mailbox licenses", "Admin accounts that also read mail are easier to phish. Consider separate admin accounts.",
   lambda u: u["_roles"] and u["_licensed"], ("_roles",))
us("admins_inactive", "admins", "Admins with no sign-in for 30 days", "Unused admin accounts should lose their role.",
   lambda u: u["_roles"] and (not u["_last"] or (days_since(u["_last"]) or 0) >= 30), ("_roles",))
rep("role_members", "admins", "Role assignments", "Every directory role and who holds it.", "custom", fn="role_members")
ev("role_added", "admins", "Role assignments added", "Accounts given an admin role.",
   ["Add member to role.", "Add eligible member to role.", "Add scoped member to role."])
ev("role_removed", "admins", "Role assignments removed", "Accounts that lost an admin role.",
   ["Remove member from role.", "Remove eligible member from role.", "Remove scoped member from role."])
si("admin_signins", "admins", "Admin sign-ins", "Sign-ins by accounts holding a directory role.", "upn IN (SELECT 1 WHERE 0)")   # filled at run time

# ---- licenses
rep("subscriptions", "licenses", "Subscriptions", "Every subscribed SKU with purchased, assigned and spare counts.", "custom", fn="subscriptions")
rep("license_users", "licenses", "Licenses by user", "One row per user and license.", "custom", fn="license_users")
ev("license_changes", "licenses", "License assignment changes", "Licenses added to or removed from users.",
   where="(operation='Change user license.' OR raw LIKE '%AssignedLicense%')")

# ---- groups
rep("groups_all", "groups", "All groups", "Every group with its type.", "custom", fn="groups", test=lambda g: True)
rep("groups_m365", "groups", "Microsoft 365 groups", "Groups behind Teams, shared mailboxes and SharePoint sites.", "custom", fn="groups",
    test=lambda g: "Unified" in (g.get("groupTypes") or []))
rep("groups_security", "groups", "Security groups", "Security-enabled groups that are not mail-enabled.", "custom", fn="groups",
    test=lambda g: g.get("securityEnabled") and not g.get("mailEnabled"))
rep("groups_dl", "groups", "Distribution lists", "Mail-enabled, not security-enabled, not Microsoft 365.", "custom", fn="groups",
    test=lambda g: g.get("mailEnabled") and not g.get("securityEnabled") and "Unified" not in (g.get("groupTypes") or []))
rep("groups_mail_security", "groups", "Mail-enabled security groups", "Groups used both for mail and permissions.", "custom", fn="groups",
    test=lambda g: g.get("mailEnabled") and g.get("securityEnabled"))
rep("groups_dynamic", "groups", "Dynamic groups", "Membership set by a rule.", "custom", fn="groups",
    test=lambda g: "DynamicMembership" in (g.get("groupTypes") or []))
rep("groups_new", "groups", "Groups created in the last 30 days", "Recently created groups.", "custom", fn="groups",
    test=lambda g: (days_since(g.get("createdDateTime")) or 9999) <= 30)
ev("group_changes", "groups", "Group created, changed or deleted", "Group lifecycle in Entra ID.",
   ["Add group.", "Update group.", "Delete group.", "Hard Delete group.", "Restore Group."])
ev("group_members", "groups", "Group membership changes", "Members and owners added or removed.",
   ["Add member to group.", "Remove member from group.", "Add owner to group.", "Remove owner from group."])

# ---- sign-ins
si("signins_all", "signins", "All sign-ins", "Every interactive and non-interactive sign-in collected.", "1=1")
si("signins_failed", "signins", "Failed sign-ins", "Any sign-in that did not succeed.", "error_code<>0")
si("signins_ok", "signins", "Successful sign-ins", "Sign-ins that got in.", "error_code=0")
si("signins_legacy", "signins", "Legacy-authentication sign-ins", "Protocols that cannot do MFA (SMTP, IMAP, POP, EAS, older Office).",
   "COALESCE(client_app,'') NOT IN (%s)" % ",".join("'%s'" % c for c in MODERN_CLIENTS))
si("signins_smtp", "signins", "SMTP AUTH sign-ins", "Authenticated SMTP: printers, scanners and apps sending mail, or password-spray.",
   "client_app='Authenticated SMTP'")
si("signins_lockout", "signins", "Account lockouts", "Smart lockout: too many wrong passwords (error 50053).",
   "error_code=50053 AND COALESCE(failure_reason,'') NOT LIKE '%malicious%'")
si("signins_bad_password", "signins", "Wrong password", "Invalid username or password (error 50126).", "error_code=50126")
si("signins_malicious_ip", "signins", "Blocked: malicious IP", "Microsoft blocked the IP as malicious.", "failure_reason LIKE '%malicious%'")
si("signins_mfa_failed", "signins", "MFA not completed", "Password was right but MFA was denied or not finished (500121, 50074, 50076).",
   "error_code IN (500121, 50074, 50076)")
si("signins_ca_blocked", "signins", "Blocked by Conditional Access", "A policy stopped the sign-in.", "ca_status='failure'")
si("signins_ca_none", "signins", "No Conditional Access policy applied", "Successful sign-ins no policy evaluated.",
   "error_code=0 AND ca_status='notApplied'")
si("signins_risky", "signins", "Risky sign-ins", "Entra ID Protection flagged a risk level.", "COALESCE(risk_level,'none') NOT IN ('none','','hidden')")
si("signins_noninteractive", "signins", "Non-interactive sign-ins", "Token refreshes and background sign-ins.", "interactive=0")
si("signins_guests", "signins", "Guest sign-ins", "Sign-ins by external (#EXT#) accounts.", "upn LIKE '%#EXT#%'")
rep("signins_by_country", "signins", "Sign-ins by country", "Successes and failures per country.", "custom", fn="group_signins", col="country")
rep("signins_by_user", "signins", "Sign-ins by user", "Successes and failures per account.", "custom", fn="group_signins", col="upn")
rep("signins_by_app", "signins", "Sign-ins by application", "Which apps people sign in to.", "custom", fn="group_signins", col="app")
rep("signins_by_client", "signins", "Sign-ins by client type", "Browser, desktop, mobile and legacy protocols.", "custom", fn="group_signins", col="client_app")
rep("signins_by_ip", "signins", "Sign-ins by IP address", "Busiest source addresses.", "custom", fn="group_signins", col="ip")
rep("signins_by_reason", "signins", "Failures by reason", "Why sign-ins fail.", "custom", fn="group_signins", col="failure_reason", fail=True)
rep("signins_by_os", "signins", "Sign-ins by operating system", "From the device details of each sign-in.", "custom", fn="signins_device", field="operatingSystem")
rep("signins_by_browser", "signins", "Sign-ins by browser", "From the device details of each sign-in.", "custom", fn="signins_device", field="browser")
rep("signins_new_country", "signins", "First sign-in from a new country", "The first successful sign-in per account per country.", "custom", fn="new_country")

# ---- Conditional Access
rep("ca_policies", "ca", "Conditional Access policies", "Every policy, its state and what it requires.", "custom", fn="ca_policies", test=lambda p: True)
rep("ca_enabled", "ca", "Enforced policies", "Policies that are on.", "custom", fn="ca_policies", test=lambda p: p.get("state") == "enabled")
rep("ca_report_only", "ca", "Report-only policies", "Policies that log but block nothing.", "custom", fn="ca_policies",
    test=lambda p: p.get("state") == "enabledForReportingButNotEnforced")
rep("ca_disabled", "ca", "Disabled policies", "Policies that are off.", "custom", fn="ca_policies", test=lambda p: p.get("state") == "disabled")
rep("ca_exclusions", "ca", "Policy exclusions", "Users, groups and roles excluded from each policy. Exclusions are where attacks get through.",
    "custom", fn="ca_exclusions")
ev("ca_changes", "ca", "Conditional Access changes", "Policies added, changed or deleted.",
   where="(operation LIKE '%conditional access policy%' OR operation LIKE '%policy.' AND raw LIKE '%ConditionalAccess%')")

# ---- Entra ID audit
ev("users_added", "entra_audit", "Users created", "New accounts.", ["Add user."])
ev("users_deleted", "entra_audit", "Users deleted", "Accounts removed (soft or hard).", ["Delete user.", "Hard Delete user."])
ev("users_restored", "entra_audit", "Users restored", "Deleted accounts brought back.", ["Restore user."])
ev("users_updated", "entra_audit", "User properties changed", "Any change to a user object.", ["Update user."])
ev("pw_resets", "entra_audit", "Password resets by admins", "An admin set a user's password.", ["Reset user password."])
ev("pw_changes", "entra_audit", "Password changes by users", "Users changing their own password.", ["Change user password.", "Change password (self-service)"])
ev("sspr_events", "entra_audit", "Self-service password reset activity", "SSPR attempts and results.",
   where="(operation LIKE '%self-service password reset%' OR operation LIKE '%(self-service)%')")
ev("session_revoked", "entra_audit", "Sessions revoked", "Refresh tokens invalidated (sign-out everywhere).",
   ["Update StsRefreshTokenValidFrom Timestamp.", "Revoke user sessions"])
ev("apps_added", "entra_audit", "App registrations created", "New applications in the tenant.", ["Add application."])
ev("apps_changed", "entra_audit", "App registrations changed", "Updates, including secrets and certificates.",
   where="operation LIKE 'Update application%'")
ev("app_secrets", "entra_audit", "App secrets and certificates", "Credentials added to applications: a persistence technique.",
   where="(operation LIKE '%Certificates and secrets%' OR operation='Add service principal credentials.')")
ev("sp_changes", "entra_audit", "Enterprise apps (service principals)", "Service principals added, changed or removed.",
   ["Add service principal.", "Update service principal.", "Remove service principal.", "Delete service principal."])
ev("consents", "entra_audit", "App consent grants", "Users or admins granting an app access to data.", ["Consent to application."])
ev("app_role_grants", "entra_audit", "App permission grants", "Application permissions and delegated grants added.",
   ["Add app role assignment to service principal.", "Add app role assignment grant to user.", "Add delegated permission grant.",
    "Add OAuth2PermissionGrant."])
ev("devices", "entra_audit", "Device changes", "Devices registered, joined, updated or deleted.",
   ["Add device.", "Update device.", "Delete device.", "Add registered owner to device.", "Add registered users to device."])
ev("domains", "entra_audit", "Domain changes", "Domains added, verified or removed.",
   ["Add domain to company.", "Verify domain.", "Remove domain from company.", "Set domain authentication.", "Update domain."])
ev("company_settings", "entra_audit", "Tenant settings changed", "Company-wide directory settings.",
   ["Set Company Information.", "Update company.", "Set DirSyncEnabled flag.", "Set company contact information.",
    "Set password policy.", "Update policy.", "Add policy.", "Delete policy."])
ev("partners", "entra_audit", "Partner relationships", "Delegated admin (GDAP/DAP) partners added or removed.",
   where="(operation LIKE '%partner%')")
ev("aad_logins_failed", "entra_audit", "Failed logins (audit log)", "UserLoginFailed records from the unified audit log.", ["UserLoginFailed"])
ev("aad_logins_ok", "entra_audit", "Logins (audit log)", "UserLoggedIn records from the unified audit log.", ["UserLoggedIn"])
ev("aad_all", "entra_audit", "All Entra ID audit records", "Everything from the Entra ID workload.", workload="AzureActiveDirectory")

# ---- Exchange admin
ev("mbx_created", "exchange", "Mailboxes created", "New mailboxes of any type.", ["New-Mailbox", "Enable-Mailbox"])
ev("mbx_removed", "exchange", "Mailboxes removed", "Mailboxes deleted or disabled.", ["Remove-Mailbox", "Disable-Mailbox", "Remove-StoreMailbox"])
ev("mbx_changed", "exchange", "Mailbox settings changed", "Set-Mailbox changes, including forwarding, hold and quotas.", ["Set-Mailbox"])
ev("forwarding", "exchange", "Mail forwarding set", "Forwarding to another address: a common data-theft step.",
   where=F.EVENT_RULES["forwarding"])
ev("mbx_perms", "exchange", "Mailbox permissions added", "Full Access granted on someone else's mailbox.", ["Add-MailboxPermission"])
ev("mbx_perms_removed", "exchange", "Mailbox permissions removed", "Full Access taken away.", ["Remove-MailboxPermission"])
ev("sendas", "exchange", "Send As and Send on Behalf granted", "Permission to send as another mailbox.",
   where="(operation LIKE '%RecipientPermission' OR (operation='Set-Mailbox' AND raw LIKE '%GrantSendOnBehalfTo%'))")
ev("folder_perms", "exchange", "Mailbox folder permissions", "Calendar and folder sharing changed.",
   ["Add-MailboxFolderPermission", "Set-MailboxFolderPermission", "Remove-MailboxFolderPermission"])
ev("inbox_rules", "exchange", "Inbox rules created or changed", "Attackers hide replies with inbox rules.", where=F.EVENT_RULES["inbox_rules"])
# current rules, from the hourly Exchange inventory (exo.py)
for _id, _title, _desc, _kind in (
        ("mail_rules_all", "All mail rules (current)", "Every inbox rule in every mailbox (hidden ones too), mailbox forwarding and "
         "mail flow rules, as Exchange has them now.", "all"),
        ("mail_rules_inbox", "Inbox rules (current)", "Every inbox rule in every mailbox, hidden ones included.", "inbox"),
        ("mail_rules_hidden", "Hidden inbox rules", "Rules that do not show in Outlook or Outlook on the web. Rarely legitimate.", "hidden"),
        ("mail_rules_legacy", "Legacy and client-only rules", "Rules Exchange cannot fully manage: made by older Outlook versions, "
         "with Outlook-only conditions or actions, or in error.", "legacy"),
        ("mail_rules_forwarding", "Mailbox forwarding (current)", "Mailboxes forwarding all their mail somewhere.", "forwarding"),
        ("mail_rules_transport", "Mail flow rules (current)", "Organization-wide rules on all mail.", "transport"),
        ("mail_rules_flagged", "Suspicious mail rules", "Rules and forwards m365tool flags as threats, open or resolved.", "flagged"),
        ("mail_rules_policy", "Auto-forwarding policy", "Whether the organization lets mail be forwarded outside automatically.", "policy")):
    rep(_id, "exchange", _title, _desc, "custom", fn="mail_rules", which=_kind)
ev("mail_rule_changes", "exchange", "All mail rule changes (audit log)", "Every change to inbox rules (Outlook and web), "
   "mail flow rules and forwarding, from the audit log.",
   ["New-InboxRule", "Set-InboxRule", "Enable-InboxRule", "Disable-InboxRule", "Remove-InboxRule", "UpdateInboxRules",
    "New-TransportRule", "Set-TransportRule", "Remove-TransportRule", "Enable-TransportRule", "Disable-TransportRule"])
ev("transport_rules", "exchange", "Mail flow (transport) rules", "Tenant-wide rules on all mail.",
   ["New-TransportRule", "Set-TransportRule", "Remove-TransportRule", "Enable-TransportRule", "Disable-TransportRule"])
ev("connectors", "exchange", "Mail connectors", "Inbound and outbound connectors added or changed.",
   ["New-InboundConnector", "Set-InboundConnector", "Remove-InboundConnector", "New-OutboundConnector", "Set-OutboundConnector",
    "Remove-OutboundConnector"])
ev("accepted_domains", "exchange", "Accepted and remote domains", "Domain settings in Exchange.",
   ["New-AcceptedDomain", "Set-AcceptedDomain", "Remove-AcceptedDomain", "New-RemoteDomain", "Set-RemoteDomain", "Remove-RemoteDomain"])
ev("protection_policies", "exchange", "Anti-spam, anti-phish and malware policy changes", "Email protection settings.",
   where="(operation LIKE '%HostedContentFilter%' OR operation LIKE '%AntiPhish%' OR operation LIKE '%MalwareFilter%' "
         "OR operation LIKE '%SafeLinks%' OR operation LIKE '%SafeAttachment%' OR operation LIKE '%HostedOutboundSpam%' "
         "OR operation LIKE '%HostedConnectionFilter%')")
ev("cas_changes", "exchange", "Mail protocol settings (CAS)", "POP, IMAP, ActiveSync, OWA and SMTP AUTH per mailbox.", ["Set-CASMailbox"])
ev("org_config", "exchange", "Organization settings", "Org-wide Exchange configuration.",
   ["Set-OrganizationConfig", "Set-TransportConfig", "Set-AdminAuditLogConfig", "Set-OwaMailboxPolicy", "Set-SharingPolicy"])
ev("audit_bypass", "exchange", "Mailbox audit bypass", "Accounts excluded from mailbox auditing.", ["Set-MailboxAuditBypassAssociation"])
ev("ex_role_changes", "exchange", "Exchange role changes", "Exchange RBAC role groups and assignments.",
   where="(operation LIKE '%RoleGroupMember' OR operation LIKE 'New-ManagementRoleAssignment' OR operation LIKE 'Remove-ManagementRoleAssignment')")
ev("ex_admin_all", "exchange", "All Exchange admin commands", "Every cmdlet run against Exchange Online.",
   where="workload='Exchange' AND operation LIKE '%-%'")

# ---- mailbox activity
ev("mail_accessed", "mail_audit", "Mail items accessed", "MailItemsAccessed records: who read mail, from where.", ["MailItemsAccessed"])
ev("mail_sent", "mail_audit", "Mail sent", "Send, Send As and Send on Behalf.", ["Send", "SendAs", "SendOnBehalf"])
ev("mail_sendas", "mail_audit", "Sent as another mailbox", "Send As and Send on Behalf use.", ["SendAs", "SendOnBehalf"])
ev("mail_deleted", "mail_audit", "Mail deleted", "Moved to Deleted Items, soft- and hard-deleted.", ["MoveToDeletedItems", "SoftDelete", "HardDelete"])
ev("mail_hard_deleted", "mail_audit", "Mail permanently deleted", "Hard deletes: cannot be recovered by the user.", ["HardDelete"])
ev("mailbox_logins", "mail_audit", "Mailbox logins", "MailboxLogin records.", ["MailboxLogin"])
ev("mail_moved", "mail_audit", "Mail moved", "Items moved between folders.", ["Move"])
ev("mail_created", "mail_audit", "Items created", "Items created in mailboxes (including calendar).", ["Create"])
ev("attachments", "mail_audit", "Attachments opened", "AttachmentAccess records.", ["AttachmentAccess"])
ev("mail_updates", "mail_audit", "Items changed", "Items updated in mailboxes.", ["Update"])
ev("nonowner_access", "mail_audit", "Access by someone other than the owner", "Mailbox actions where the actor is not the mailbox owner.",
   where="workload='Exchange' AND (raw LIKE '%,\"LogonType\":1,%' OR raw LIKE '%,\"LogonType\":2,%')")

# ---- SharePoint and OneDrive
ev("files_accessed", "sharepoint", "Files accessed", "Files viewed.", ["FileAccessed", "FileAccessedExtended", "FilePreviewed"])
ev("files_downloaded", "sharepoint", "Files downloaded", "Files downloaded or synced down.", ["FileDownloaded", "FileSyncDownloadedFull", "FileSyncDownloadedPartial"])
ev("files_uploaded", "sharepoint", "Files uploaded", "Files uploaded or synced up.", ["FileUploaded", "FileSyncUploadedFull", "FileSyncUploadedPartial"])
ev("files_modified", "sharepoint", "Files modified", "Files edited.", ["FileModified", "FileModifiedExtended"])
ev("files_deleted", "sharepoint", "Files deleted", "Files deleted, recycled or emptied from the recycle bin.",
   ["FileDeleted", "FileRecycled", "FileDeletedFirstStageRecycleBin", "FileDeletedSecondStageRecycleBin", "FileVersionsAllDeleted",
    "FolderDeleted", "FolderRecycled"])
ev("files_moved", "sharepoint", "Files moved, copied or renamed", "Files relocated.", ["FileMoved", "FileCopied", "FileRenamed", "FolderMoved", "FolderRenamed"])
ev("files_restored", "sharepoint", "Files restored", "Files restored from the recycle bin or a version.", ["FileRestored", "FileVersionRestored"])
ev("sites_created", "sharepoint", "Sites created", "New site collections.", ["SiteCollectionCreated"])
ev("sites_deleted", "sharepoint", "Sites deleted", "Site collections deleted.", ["SiteDeleted", "SiteCollectionDeleted"])
ev("site_admins", "sharepoint", "Site collection admins added", "Full control of a site.", ["SiteCollectionAdminAdded", "SiteCollectionAdminRemoved"])
ev("site_perms", "sharepoint", "Site permission changes", "Permission levels and groups changed.",
   ["PermissionLevelAdded", "PermissionLevelModified", "PermissionLevelRemoved", "AddedToGroup", "RemovedFromGroup", "SiteGroupCreated"])
ev("sp_settings", "sharepoint", "SharePoint tenant settings", "Tenant-wide SharePoint and OneDrive settings.",
   where="workload='SharePoint' AND (operation LIKE '%Setting%' OR operation LIKE 'BaselineSecurityMode%')")
ev("sp_all", "sharepoint", "All SharePoint records", "Everything from SharePoint.", workload="SharePoint")
ev("od_all", "sharepoint", "All OneDrive records", "Everything from OneDrive.", workload="OneDrive")

# ---- sharing
ev("anon_links", "sharing", "Anyone links created", "Links that work without signing in.", ["AnonymousLinkCreated", "AnonymousLinkUpdated"])
ev("anon_used", "sharing", "Anyone links used", "Files opened through an anyone link.", ["AnonymousLinkUsed"])
ev("company_links", "sharing", "Organization-wide links", "Links anyone in the company can use.", ["CompanyLinkCreated", "CompanyLinkUsed"])
ev("sharing_invites", "sharing", "Sharing invitations", "Files or sites shared with named people.",
   ["SharingInvitationCreated", "SharingInvitationAccepted", "SharingSet", "AddedToSecureLink", "SecureLinkCreated", "SecureLinkUsed"])
ev("sharing_revoked", "sharing", "Sharing removed", "Links and shares removed.", ["SharingRevoked", "SharingInvitationRevoked", "RemovedFromSecureLink", "AnonymousLinkRemoved"])
ev("external_activity", "sharing", "Activity by external users", "File and site actions by guests (#ext#).",
   where="workload IN ('SharePoint','OneDrive') AND user_id LIKE '%#ext#%'")
ev("guests_invited", "sharing", "Guests invited", "External users added to the directory.",
   where="(operation='Invite external user.' OR (operation='Add user.' AND raw LIKE '%Guest%'))")

# ---- Teams
ev("teams_created", "teams", "Teams created", "New teams.", ["TeamCreated"])
ev("teams_deleted", "teams", "Teams deleted", "Teams removed.", ["TeamDeleted"])
ev("teams_members", "teams", "Team membership changes", "Members and owners added or removed.", ["MemberAdded", "MemberRemoved", "MemberRoleChanged"])
ev("teams_channels", "teams", "Channels", "Channels added or removed.", ["ChannelAdded", "ChannelDeleted"])
ev("teams_settings", "teams", "Team settings changed", "Team and org Teams settings.", ["TeamSettingChanged", "TeamsTenantSettingChanged", "TeamsAdminAction"])
ev("teams_apps", "teams", "Teams apps installed", "Apps and bots added to teams.", ["AppInstalled", "AppUpgraded", "AppUninstalled", "BotAddedToTeam"])
ev("teams_meetings", "teams", "Meetings", "Meeting participant and detail records.", ["MeetingParticipantDetail", "MeetingDetail"])
ev("teams_all", "teams", "All Teams records", "Everything from Teams.", workload="MicrosoftTeams")

# ---- compliance and security
ev("alerts", "compliance", "Microsoft security alerts", "Alerts raised by Microsoft 365 alert policies.",
   ["AlertTriggered", "AlertEntityGenerated", "AlertUpdated"])
ev("threat_mail", "compliance", "Malicious mail detected", "Defender for Office 365 detections.", workload="ThreatIntelligence")
ev("ediscovery", "compliance", "Content searches and eDiscovery", "Content searches, exports and holds in Purview: someone looking through mail and files.",
   where="(operation LIKE 'Search%' OR operation LIKE '%Compliance%Search%' OR operation LIKE 'Case%' OR operation LIKE '%Hold%')")
ev("dlp", "compliance", "Data loss prevention matches", "DLP rule matches.", ["DLPRuleMatch", "DLPRuleUndo", "DlpRuleMatch"])
ev("labels", "compliance", "Sensitivity and retention labels", "Labels applied, changed or removed.",
   where="(operation LIKE '%SensitivityLabel%' OR operation LIKE '%RetentionLabel%' OR operation LIKE 'TagApplied' OR operation LIKE 'TagRemoved')")
ev("scc_all", "compliance", "All Security & Compliance records", "Everything from the Security & Compliance workload.", workload="SecurityComplianceCenter")
ev("copilot", "compliance", "Copilot activity", "Microsoft 365 Copilot interactions.", workload="Copilot")
ev("power_platform", "compliance", "Power Platform activity", "Power Automate and Power Apps activity.", workload="PowerPlatform")

# ---- Secure Score
rep("score_gaps", "score", "Open Secure Score controls", "Controls with points still to gain, largest first.", "custom", fn="score_gaps")
rep("score_history", "score", "Secure Score history", "Daily score over the last 30 days.", "custom", fn="score_history")

# ---- tenant
rep("domains_list", "tenant", "Verified domains", "Domains in the tenant and their type.", "custom", fn="domains_list")
rep("tenant_info", "tenant", "Tenant details", "Organization profile as recorded by Microsoft.", "custom", fn="tenant_info")
rep("audit_volume", "tenant", "Audit records by workload and operation", "What the audit log is recording, and how much.", "custom", fn="audit_volume")

BY_ID = {r["id"]: r for r in R}


# ---------------------------------------------------------------- runners
def methods(u):
    return ", ".join(u["_mfa"].get("methodsRegistered") or []) or "—"


USER_EXTRA_LABEL = {"department": "Department", "jobTitle": "Job title", "externalUserState": "Invite state",
                    "createdDateTime": "Created", "passwordPolicies": "Password policy",
                    "lastPasswordChangeDateTime": "Password changed", "onPremisesSyncEnabled": "Synced",
                    "usageLocation": "Usage location", "officeLocation": "Office", "companyName": "Company",
                    "_roles": "Roles", "_methods": "MFA methods"}


def count(tid, rid, q, window=DEFAULT_WINDOW):
    """Row count only (the catalog page)."""
    r = BY_ID[rid]
    if r["kind"] == "events":
        return q(f"SELECT COUNT(*) n FROM events WHERE tenant_id=? AND creation_time>=? AND ({r['where']})", tid, since(window))[0]["n"]
    return run(tid, rid, q, window, limit=1)[2]


def run(tid, rid, q, window=DEFAULT_WINDOW, limit=None, offset=0):
    """Returns (columns, rows, total). `q(sql, *args)` is the caller's query function."""
    r = BY_ID[rid]
    T = f"/t/{tid}"
    if r["kind"] == "events":
        w = f"tenant_id=? AND creation_time>=? AND ({r['where']})"
        total = q(f"SELECT COUNT(*) n FROM events WHERE {w}", tid, since(window))[0]["n"]
        lim = f" LIMIT {int(limit)} OFFSET {int(offset)}" if limit else ""
        rows = q(f"SELECT id, creation_time, workload, operation, user_id, client_ip, result_status, raw FROM events "
                 f"WHERE {w} ORDER BY creation_time DESC{lim}", tid, since(window))
        cols = ["Time", "User", "Operation", "Object", "Detail", "IP", "Result"]
        out = []
        for x in rows:
            obj, det = describe(json.loads(x["raw"]))
            out.append([((x["creation_time"] or "").replace("T", " ")[:19], f"{T}/event/{x['id']}"),
                        (x["user_id"], url(f"{T}/events", user=x["user_id"])) if x["user_id"] else "—",
                        (x["operation"], url(f"{T}/events", workload=x["workload"], op=x["operation"])),
                        obj, det,
                        (x["client_ip"], url(f"{T}/events", ip=x["client_ip"])) if x["client_ip"] else "—",
                        x["result_status"] or "—"])
        return cols, out, total
    if r["kind"] == "signins":
        where, args = r["where"], list(r["args"])
        if rid == "admin_signins":
            admins = [u.get("userPrincipalName") for u in posture(tid)["users"] if u["_roles"]]
            where, args = "upn IN (%s)" % ",".join("?" * len(admins)) if admins else "0", admins
        w = f"tenant_id=? AND created>=? AND ({where})"
        total = q(f"SELECT COUNT(*) n FROM signins WHERE {w}", tid, since(window), *args)[0]["n"]
        lim = f" LIMIT {int(limit)} OFFSET {int(offset)}" if limit else ""
        rows = q(f"SELECT id, created, upn, app, client_app, city, country, ip, error_code, failure_reason, ca_status FROM signins "
                 f"WHERE {w} ORDER BY created DESC{lim}", tid, since(window), *args)
        cols = ["Time", "User", "App", "Client", "Location", "IP", "Result", "Failure reason", "CA"]
        out = [[((x["created"] or "").replace("T", " ")[:19], f"{T}/signin/{x['id']}"),
                (x["upn"], url(f"{T}/signins", user=x["upn"])), (x["app"], url(f"{T}/signins", app=x["app"])),
                (x["client_app"], url(f"{T}/signins", client=x["client_app"])),
                (", ".join(v for v in (x["city"], x["country"]) if v), url(f"{T}/signins", country=x["country"])) if x["country"] else "—",
                (x["ip"], url(f"{T}/signins", ip=x["ip"])),
                ("Success", url(f"{T}/signins", status="ok")) if x["error_code"] == 0 else
                ("Failed", url(f"{T}/signins", status="fail", user=x["upn"])),
                x["failure_reason"] or "", x["ca_status"] or ""] for x in rows]
        return cols, out, total
    if r["kind"] == "users":
        p = posture(tid)
        us_ = [u for u in p["users"] if r["test"](u)]
        us_.sort(key=lambda u: (u.get("displayName") or "").lower())
        cols = ["Name", "Sign-in name", "Enabled", "Type", "Licenses", "MFA", "Last sign-in"] + [USER_EXTRA_LABEL[k] for k in r["extra"]]
        out = []
        for u in us_:
            link = f"{T}/user/{u['id']}"
            row = [(u.get("displayName") or "—", link), (u.get("userPrincipalName"), link),
                   "Yes" if u.get("accountEnabled") else "No", u.get("userType") or "",
                   (", ".join(u["_skus"]), f"{T}/licenses") if u["_skus"] else "—",
                   ("Registered", url(f"{T}/users", f="all")) if u["_mfa_ok"] else ("None", url(f"{T}/users", f="nomfa")),
                   (u["_last"] or "Never")[:16].replace("T", " ")]
            for k in r["extra"]:
                if k == "_roles":
                    row.append(", ".join(u["_roles"]) or "—")
                elif k == "_methods":
                    row.append(methods(u))
                else:
                    v = u.get(k)
                    row.append("—" if v in (None, "") else str(v)[:19].replace("T", " ") if "DateTime" in k else str(v))
            out.append(row)
        total = len(out)
        return cols, (out[offset:offset + limit] if limit else out), total
    cols, out = CUSTOM[r["fn"]](tid, r, q, window)
    return cols, (out[offset:offset + limit] if limit else out), len(out)


def describe(r):
    """Object and a short detail string for an audit record."""
    obj = r.get("ObjectId") or ""
    params = {p.get("Name"): p.get("Value") for p in r.get("Parameters") or [] if isinstance(p, dict)}
    if not obj and params.get("Identity"):
        obj = params["Identity"]
    if not obj:
        for t in r.get("Target") or []:
            if isinstance(t, dict) and t.get("Type") in (1, 5) and t.get("ID"):
                obj = t["ID"]
                break
    if r.get("SourceFileName"):
        obj = r.get("SourceFileName")
    if params:
        det = "; ".join(f"{k}={v}" for k, v in params.items() if k != "Identity")
    elif r.get("ModifiedProperties"):
        det = "; ".join(f'{m.get("Name")}: {str(m.get("NewValue"))[:60]}' for m in r["ModifiedProperties"][:4] if isinstance(m, dict))
    elif r.get("SiteUrl"):
        det = r["SiteUrl"]
    else:
        det = r.get("ClientInfoString") or ""
    return str(obj)[:120], str(det)[:240]


# ---- custom report functions
def c_mfa_methods(tid, r, q, window):
    p = posture(tid)
    cnt = collections.Counter()
    for u in p["users"]:
        for m in u["_mfa"].get("methodsRegistered") or []:
            cnt[m] += 1
    act = len(F.user_filter(p, "active"))
    return ["Method", "Accounts", "Share of active users"], \
        [[(m, f"/t/{tid}/report/all_users"), n, f"{F.pct(n, act)}%"] for m, n in cnt.most_common()]


def c_role_members(tid, r, q, window):
    rows = []
    for role in snap(tid, "roles")[0]:
        for m in role.get("members") or []:
            link = f"/t/{tid}/user/{m['id']}" if m.get("userPrincipalName") else None
            rows.append([(role["displayName"], url(f"/t/{tid}/role", name=role["displayName"])),
                         (m.get("displayName") or m["id"], link) if link else (m.get("displayName") or m["id"]),
                         m.get("userPrincipalName") or "(service principal or group)"])
    rows.sort(key=lambda x: (x[0][0], str(x[1])))
    return ["Role", "Member", "Sign-in name"], rows


def c_subscriptions(tid, r, q, window):
    rows = []
    for s in snap(tid, "skus")[0]:
        pre = s.get("prepaidUnits") or {}
        rows.append([(s.get("skuPartNumber"), f"/t/{tid}/license/{s['skuId']}"), pre.get("enabled", 0), s.get("consumedUnits", 0),
                     pre.get("enabled", 0) - s.get("consumedUnits", 0), pre.get("warning", 0), pre.get("suspended", 0),
                     s.get("capabilityStatus")])
    return ["License", "Purchased", "Assigned", "Spare", "In warning", "Suspended", "Status"], rows


def c_license_users(tid, r, q, window):
    p = posture(tid)
    rows = []
    for u in p["users"]:
        for l in u.get("assignedLicenses") or []:
            s = p["skus"].get(l["skuId"], {})
            rows.append([(u.get("displayName"), f"/t/{tid}/user/{u['id']}"), u.get("userPrincipalName"),
                         (s.get("skuPartNumber", l["skuId"]), f"/t/{tid}/license/{l['skuId']}"),
                         "Yes" if u.get("accountEnabled") else "No", (u["_last"] or "Never")[:16].replace("T", " ")])
    rows.sort(key=lambda x: (str(x[0][0]).lower(), x[2][0]))
    return ["User", "Sign-in name", "License", "Enabled", "Last sign-in"], rows


def c_groups(tid, r, q, window):
    rows = []
    for g in snap(tid, "groups")[0]:
        if not r["test"](g):
            continue
        t = "Microsoft 365" if "Unified" in (g.get("groupTypes") or []) else \
            "Mail-enabled security" if g.get("mailEnabled") and g.get("securityEnabled") else \
            "Distribution list" if g.get("mailEnabled") else "Security"
        rows.append([g.get("displayName"), t, "Dynamic" if "DynamicMembership" in (g.get("groupTypes") or []) else "Assigned",
                     (g.get("createdDateTime") or "")[:10], g["id"]])
    rows.sort(key=lambda x: (x[0] or "").lower())
    return ["Group", "Type", "Membership", "Created", "Object ID"], rows


def c_group_signins(tid, r, q, window):
    col = r["col"]
    cond = " AND error_code<>0" if r.get("fail") else ""
    rows = q(f"SELECT {col} k, COUNT(*) n, SUM(error_code=0) ok, SUM(error_code<>0) bad, COUNT(DISTINCT upn) users, "
             f"COUNT(DISTINCT ip) ips, MAX(created) last FROM signins WHERE tenant_id=? AND created>=?{cond} "
             f"GROUP BY 1 ORDER BY 2 DESC", tid, since(window))
    key = {"country": "country", "upn": "user", "app": "app", "client_app": "client", "ip": "ip", "failure_reason": None}[col]
    T = f"/t/{tid}"
    out = []
    for x in rows:
        k = x["k"] or "(none)"
        link = url(f"{T}/signins", **{key: x["k"]}) if key and x["k"] else url(f"{T}/signins", status="fail")
        out.append([(k, link), x["n"], (x["ok"], url(f"{T}/signins", status="ok", **({key: x["k"]} if key and x["k"] else {}))),
                    (x["bad"], url(f"{T}/signins", status="fail", **({key: x["k"]} if key and x["k"] else {}))),
                    x["users"], x["ips"], (x["last"] or "")[:16].replace("T", " ")])
    return [{"country": "Country", "upn": "User", "app": "Application", "client_app": "Client type", "ip": "IP address",
             "failure_reason": "Failure reason"}[col], "Sign-ins", "Succeeded", "Failed", "Accounts", "IP addresses", "Last"], out


def c_signins_device(tid, r, q, window):
    cnt, ok = collections.Counter(), collections.Counter()
    for x in q("SELECT raw, error_code FROM signins WHERE tenant_id=? AND created>=?", tid, since(window)):
        v = (json.loads(x["raw"]).get("deviceDetail") or {}).get(r["field"]) or "(unknown)"
        cnt[v] += 1
        ok[v] += x["error_code"] == 0
    return [r["field"] == "browser" and "Browser" or "Operating system", "Sign-ins", "Succeeded", "Failed"], \
        [[k, n, ok[k], n - ok[k]] for k, n in cnt.most_common()]


def c_new_country(tid, r, q, window):
    rows = q("SELECT upn, country, MIN(created) first, COUNT(*) n FROM signins WHERE tenant_id=? AND error_code=0 AND country<>'' "
             "GROUP BY 1,2 ORDER BY 3 DESC", tid)
    s = since(window)
    T = f"/t/{tid}"
    return ["User", "Country", "First successful sign-in", "Sign-ins since"], \
        [[(x["upn"], url(f"{T}/signins", user=x["upn"])), (x["country"], url(f"{T}/signins", user=x["upn"], country=x["country"])),
          x["first"][:16].replace("T", " "), x["n"]] for x in rows if x["first"] >= s]


def names_for(tid, ids):
    p = posture(tid)
    by = {u["id"]: u.get("userPrincipalName") or u.get("displayName") for u in p["users"]}
    roles = {r.get("roleTemplateId"): r.get("displayName") for r in p["roles"]}
    return [by.get(i) or roles.get(i) or i for i in ids]


def c_ca_policies(tid, r, q, window):
    rows = []
    for x in snap(tid, "ca_policies")[0]:
        if not r["test"](x):
            continue
        c = x.get("conditions") or {}
        u = c.get("users") or {}
        g = x.get("grantControls") or {}
        rows.append([(x.get("displayName"), f"/t/{tid}/ca/{x['id']}"), x.get("state"),
                     ", ".join(u.get("includeUsers") or []) + (" + groups/roles" if u.get("includeGroups") or u.get("includeRoles") else ""),
                     ", ".join((c.get("applications") or {}).get("includeApplications") or []),
                     ", ".join(c.get("clientAppTypes") or []),
                     ", ".join(g.get("builtInControls") or []) + (" (" + g.get("operator", "") + ")" if len(g.get("builtInControls") or []) > 1 else ""),
                     (x.get("modifiedDateTime") or x.get("createdDateTime") or "")[:10]])
    return ["Policy", "State", "Users", "Apps", "Client types", "Grant", "Changed"], rows


def c_ca_exclusions(tid, r, q, window):
    rows = []
    for x in snap(tid, "ca_policies")[0]:
        u = (x.get("conditions") or {}).get("users") or {}
        for kind, key in (("User", "excludeUsers"), ("Group", "excludeGroups"), ("Role", "excludeRoles")):
            for name in names_for(tid, u.get(key) or []):
                rows.append([(x.get("displayName"), f"/t/{tid}/ca/{x['id']}"), x.get("state"), kind, name])
    return ["Policy", "State", "Excluded", "Who"], rows


def c_score_gaps(tid, r, q, window):
    p = posture(tid)
    prof = {c["id"]: c for c in snap(tid, "score_controls")[0]}
    rows = []
    for cs in (p["score"] or {}).get("controlScores") or []:
        pr = prof.get(cs["controlName"], {})
        if pr.get("deprecated"):
            continue
        gap = (pr.get("maxScore") or 0) - (cs.get("score") or 0)
        if gap > 0:
            rows.append([(pr.get("title") or cs["controlName"], f"/t/{tid}/score/{cs['controlName']}"), cs.get("controlCategory"),
                         round(cs.get("score") or 0, 1), pr.get("maxScore"), round(gap, 1), pr.get("userImpact"), pr.get("implementationCost")])
    rows.sort(key=lambda x: -x[4])
    return ["Control", "Category", "Score", "Max", "Points open", "User impact", "Effort"], rows


def c_score_history(tid, r, q, window):
    rows = []
    for s in snap(tid, "secure_scores")[0]:
        rows.append([(s.get("createdDateTime") or "")[:10], round(s.get("currentScore") or 0, 1), s.get("maxScore"),
                     f'{F.pct(s.get("currentScore") or 0, s.get("maxScore") or 0)}%', s.get("activeUserCount"), s.get("licensedUserCount")])
    return ["Date", "Score", "Max", "Percent", "Active users", "Licensed users"], rows


def _yn(v):
    return "Yes" if str(v).lower() in ("true", "1") else "No" if str(v).lower() in ("false", "0") else (v or "—")


def _list(v):
    return ", ".join(v) if isinstance(v, list) else (v or "")


def c_mail_rules(tid, r, search, window):
    """Current mail rules from the Exchange inventory snapshot."""
    row = F.q("SELECT ok, data FROM snapshots WHERE tenant_id=? AND kind='exo'", tid)
    data = json.loads(row[0]["data"]) if row else None
    T = f"/t/{tid}"
    which = r["which"]
    if which == "flagged":
        rows = []
        for t in F.q("SELECT * FROM mail_threats WHERE tenant_id=? ORDER BY status='open' DESC, last_seen DESC", tid) \
                if F.q("SELECT 1 FROM sqlite_master WHERE name='mail_threats'") else []:
            link = f"{T}/mail-threat/{t['id']}"
            rows.append([(t["status"], link), t["sev"], t["mailbox"], ((t["rule_name"] or t["kind"].replace("_", " ")), link),
                         "; ".join(json.loads(t["reasons"] or "[]")), (t["last_seen"] or "")[:16].replace("T", " ")])
        return ["Status", "Severity", "Mailbox", "Rule", "Why flagged", "Last change"], rows
    if not data or not isinstance(data, dict) or not data.get("mailboxes"):
        msg = (data or {}).get("last_error") if isinstance(data, dict) else None
        return ["Exchange inventory"], [[("Not available yet" + (f": {msg[:200]}" if msg else ". Set it up under Settings > "
                                          "Exchange rule inventory."), "/settings")]]
    users = {(u.get("userPrincipalName") or "").lower(): u["id"] for u in F.posture(tid)["users"]}
    smtp_upn = {(m.get("smtp") or "").lower(): (m.get("upn") or "").lower() for m in data["mailboxes"]}
    def who(addr):
        uid = users.get(smtp_upn.get((addr or "").lower(), (addr or "").lower()))
        return (addr, f"{T}/user/{uid}") if uid else addr
    threats = {}
    if F.q("SELECT 1 FROM sqlite_master WHERE name='mail_threats'"):
        threats = {t["rule_key"]: t for t in F.q("SELECT id, rule_key, sev FROM mail_threats WHERE tenant_id=? AND status='open'", tid)}
    def flag(key):
        t = threats.get(key)
        return (f"{t['sev']} threat #{t['id']}", f"{T}/mail-threat/{t['id']}") if t else ""
    rows = []
    if which == "policy":
        for p in data.get("outbound_policies") or []:
            mode = p.get("AutoForwardingMode")
            rows.append(["Outbound spam policy", p.get("Name"), mode, "Automatic (Microsoft blocks outside forwarding by default)"
                         if mode == "Automatic" else "Outside forwarding allowed" if mode == "On" else "Outside forwarding blocked" if mode == "Off" else ""])
        for d in data.get("remote_domains") or []:
            rows.append(["Remote domain", f'{d.get("Name")} ({d.get("DomainName")})', "Auto-forward " + ("allowed" if d.get("AutoForwardEnabled") else "blocked"), ""])
        return ["Setting", "Name", "Value", "Meaning"], rows
    if which in ("all", "inbox", "hidden", "legacy"):
        for x in data.get("inbox_rules") or []:
            legacy = str(x.get("SupportedByTask")).lower() == "false" or str(x.get("InError")).lower() == "true" or \
                str(x.get("IsValid")).lower() == "false"
            if which == "hidden" and not x.get("hidden") or which == "legacy" and not legacy:
                continue
            kind = "Inbox rule" + (" (hidden)" if x.get("hidden") else "") + (" (legacy / client-only)" if legacy else "")
            acts = [f"{lab} {_list(x.get(k))}" for k, lab in (("ForwardTo", "forward to"), ("RedirectTo", "redirect to"),
                    ("ForwardAsAttachmentTo", "forward as attachment to"), ("MoveToFolder", "move to"), ("CopyToFolder", "copy to"))
                    if x.get(k)]
            acts += [lab for k, lab in (("DeleteMessage", "delete"), ("SoftDeleteMessage", "delete"), ("MarkAsRead", "mark read"),
                                        ("StopProcessingRules", "stop processing more rules")) if str(x.get(k)).lower() == "true"]
            key = f"inbox|{(x.get('mailbox') or '').lower()}|{(x.get('Name') or '').strip().lower()}"
            rows.append([kind, who(x.get("mailbox")), x.get("Name") or "(no name)", _yn(x.get("Enabled")), x.get("Priority") or "",
                         " ".join((x.get("Description") or "").split())[:400], "; ".join(acts) or "—", flag(key)])
    if which in ("all", "forwarding"):
        for m in data.get("mailboxes") or []:
            if m.get("forwarding_smtp") or m.get("forwarding_address"):
                tgt = m.get("forwarding_smtp") or m.get("forwarding_address")
                rows.append(["Mailbox forwarding", who(m.get("smtp")), "", "Yes", "", "All mail",
                             f"forward to {tgt}" + ("; keep a copy" if m.get("deliver_and_forward") else ""),
                             flag(f"forward|{(m.get('smtp') or '').lower()}")])
    if which in ("all", "transport"):
        for t in data.get("transport_rules") or []:
            rows.append(["Mail flow rule", "(all mailboxes)", t.get("Name"), "Yes" if t.get("State") == "Enabled" else "No",
                         t.get("Priority") or "", " ".join((t.get("Description") or "").split())[:400],
                         "; ".join(f"{lab} {_list(t.get(k))}" for k, lab in (("RedirectMessageTo", "redirect to"),
                                   ("BlindCopyTo", "BCC"), ("AddToRecipients", "add recipient"), ("CopyTo", "copy to")) if t.get(k))
                         or "see description", flag(f"transport|{(t.get('Name') or '').strip().lower()}")])
    if search:
        ql = search.lower()
        rows = [x for x in rows if ql in json.dumps(x, default=str).lower()]
    return ["Type", "Mailbox", "Rule", "Enabled", "Priority", "Conditions and actions (Exchange's description)", "Actions",
            "Flagged"], rows


def c_domains_list(tid, r, q, window):
    org = (snap(tid, "organization")[0] or [{}])[0]
    return ["Domain", "Type", "Default", "Initial", "Capabilities"], \
        [[d.get("name"), d.get("type"), "Yes" if d.get("isDefault") else "", "Yes" if d.get("isInitial") else "", d.get("capabilities")]
         for d in org.get("verifiedDomains") or []]


def c_tenant_info(tid, r, q, window):
    org = (snap(tid, "organization")[0] or [{}])[0]
    keys = ["displayName", "id", "countryLetterCode", "city", "state", "preferredLanguage", "createdDateTime", "tenantType",
            "onPremisesSyncEnabled", "onPremisesLastSyncDateTime", "technicalNotificationMails", "securityComplianceNotificationMails"]
    return ["Setting", "Value"], [[k, json.dumps(org.get(k)) if isinstance(org.get(k), (list, dict)) else str(org.get(k))]
                                  for k in keys if k in org]


def c_audit_volume(tid, r, q, window):
    T = f"/t/{tid}"
    return ["Workload", "Operation", "Records", "Accounts", "Last"], \
        [[(x["workload"], url(f"{T}/activity", workload=x["workload"])), (x["operation"], url(f"{T}/events", workload=x["workload"], op=x["operation"])),
          x["n"], x["u"], (x["last"] or "")[:16].replace("T", " ")]
         for x in q("SELECT workload, operation, COUNT(*) n, COUNT(DISTINCT user_id) u, MAX(creation_time) last FROM events "
                    "WHERE tenant_id=? AND creation_time>=? GROUP BY 1,2 ORDER BY 3 DESC", tid, since(window))]


CUSTOM = {k[2:]: v for k, v in globals().items() if k.startswith("c_")}
TIMED = {"events", "signins"}
TIMED_CUSTOM = {"group_signins", "signins_device", "new_country", "audit_volume"}


def is_timed(r):
    return r["kind"] in TIMED or r.get("fn") in TIMED_CUSTOM
