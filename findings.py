"""Posture model and rule checks, shared by the dashboard and the alert engine. Read-only."""
import collections, datetime as dt, json, urllib.parse
from m365lib import customer_tenants, parse, utcnow

MODERN_CLIENTS = {"Browser", "Mobile Apps and Desktop clients", ""}
SOPHOS_SEV = {"high": "High", "medium": "Medium", "low": "Low"}
_conn = None


def use(getconn):
    """Tell this module how to get a database connection (a function returning a sqlite3 connection)."""
    global _conn
    _conn = getconn


def q(sql, *a):
    return _conn().execute(sql, a).fetchall()


def q1(sql, *a):
    r = _conn().execute(sql, a).fetchone()
    return r[0] if r else None


def url(path, **params):
    p = {k: v for k, v in params.items() if v not in (None, "")}
    return path + ("?" + urllib.parse.urlencode(p) if p else "")


def pct(n, d):
    return round(100 * n / d) if d else 0

_cache = {}


def snap(tid, kind):
    row = q("SELECT taken, ok, data FROM snapshots WHERE tenant_id=? AND kind=?", tid, kind)
    if not row:
        return [], None, False
    taken, ok, data = row[0]
    key = (tid, kind)
    if _cache.get(key, (None,))[0] != taken:
        _cache[key] = (taken, json.loads(data))
    d = _cache[key][1]
    return (d if ok else []), taken, bool(ok)


def mfa_report(tid):
    """The MFA registration report: the last good copy, or None when this tenant has never given one."""
    good = snap(tid, "mfa")
    d = good[0] if good[2] else (_cache.get((tid, "mfa")) or (None, None))[1]
    return d if isinstance(d, list) and (good[2] or d) else None


def posture(tid):
    users, _, _ = snap(tid, "users")
    report = mfa_report(tid)
    mfa = {m["id"]: m for m in report or []}
    dated = any("signInActivity" in u for u in users)      # no dates at all: the tenant has no Entra ID P1
    roles = snap(tid, "roles")[0]
    skus = {s["skuId"]: s for s in snap(tid, "skus")[0]}
    ca = snap(tid, "ca_policies")[0]
    scores = snap(tid, "secure_scores")[0]
    sd = snap(tid, "security_defaults")[0]
    admin_roles = collections.defaultdict(list)
    for r in roles:
        for m in r.get("members", []):
            admin_roles[m["id"]].append(r["displayName"])
    now = utcnow()
    for u in users:
        u["_mfa"] = mfa.get(u["id"], {})
        u["_roles"] = sorted(admin_roles.get(u["id"], []))
        u["_licensed"] = bool(u.get("assignedLicenses"))
        u["_skus"] = [skus.get(l["skuId"], {}).get("skuPartNumber", l["skuId"]) for l in u.get("assignedLicenses", [])]
        last = (u.get("signInActivity") or {}).get("lastSuccessfulSignInDateTime") or \
               (u.get("signInActivity") or {}).get("lastSignInDateTime")
        u["_last"] = last
        u["_stale"] = dated and ((not last) or (now - parse(last)).days >= 90)
        u["_member"] = u.get("userType") == "Member"
        u["_mfa_ok"] = bool(u["_mfa"].get("isMfaRegistered")) if report is not None else None    # None: not known
    return {"mfa_known": report is not None, "users": users, "roles": roles, "skus": skus, "ca": ca, "score": scores[0] if scores else None,
            "scores": scores, "security_defaults": sd, "admin_roles": admin_roles}


def user_filter(p, f):
    us = p["users"]
    return {
        "all": lambda: us,
        "active": lambda: [u for u in us if u.get("accountEnabled") and u["_member"] and u["_licensed"]],
        "nomfa": lambda: [u for u in us if u.get("accountEnabled") and u["_member"] and u["_licensed"] and u["_mfa_ok"] is False],
        "admins": lambda: [u for u in us if u["_roles"]],
        "admins_nomfa": lambda: [u for u in us if u["_roles"] and u["_mfa_ok"] is False and u.get("accountEnabled")],
        "disabled": lambda: [u for u in us if not u.get("accountEnabled")],
        "guests": lambda: [u for u in us if u.get("userType") == "Guest"],
        "stale": lambda: [u for u in us if u.get("accountEnabled") and u["_licensed"] and u["_stale"]],
        "unlicensed": lambda: [u for u in us if u.get("accountEnabled") and u["_member"] and not u["_licensed"]],
    }.get(f, lambda: us)()


USER_FILTERS = [("active", "Active licensed"), ("nomfa", "No MFA"), ("admins", "Admins"),
                ("admins_nomfa", "Admins without MFA"), ("stale", "No sign-in 90 days"), ("guests", "Guests"),
                ("unlicensed", "Unlicensed members"), ("disabled", "Disabled"), ("all", "All")]

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


# Audit-log conditions behind the event rules; the dashboard's evidence pages use the same ones.
EVENT_RULES = {
    "inbox_rules": "operation IN ('New-InboxRule','Set-InboxRule','UpdateInboxRules')",
    "forwarding": "operation='Set-Mailbox' AND (raw LIKE '%ForwardingSmtpAddress%' OR raw LIKE '%DeliverToMailboxAndForward%')",
    "consent": "operation LIKE 'Consent to application%'",
    "role_changes": "operation IN ('Add member to role.','Add eligible member to role.','Add scoped member to role.')",
}
EVENT_LABELS = {"inbox_rules": "Inbox rule changes", "forwarding": "Mailbox forwarding changes",
                "consent": "App consent grants", "role_changes": "Admin role assignments"}


def findings(tid):
    """Rule checks. Each: key, severity, title, detail, link to the evidence, and `evidence`: the set of
    things currently flagged (user IDs, event IDs, countries...). The alert engine re-alerts only when that
    set gains a new member, so a finding that keeps counting up does not repeat itself."""
    p = posture(tid)
    out = []
    T = f"/t/{tid}"
    since7 = (utcnow() - dt.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S")
    since24 = (utcnow() - dt.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%S")

    def add(key, sev, title, detail, link, evidence=()):
        out.append({"key": key, "sev": sev, "title": title, "detail": detail, "link": link,
                    "evidence": sorted({str(x) for x in evidence})})

    def event_ids(cond, *args):
        return [r["id"] for r in q(f"SELECT id FROM events WHERE tenant_id=? AND creation_time>=? AND {cond}", tid, since7, *args)]

    if p["users"] and not p["mfa_known"]:
        add("mfa_unknown", "Info", "MFA registration cannot be read for this tenant",
            "Microsoft gives this report, the sign-in log and last sign-in dates only to tenants with Entra ID P1 (part of "
            "Business Premium). Check MFA by hand: Entra admin center > Users > Per-user MFA.", f"{T}/users")
    anm = user_filter(p, "admins_nomfa")
    if anm:
        add("admins_nomfa", "Critical", f"{len(anm)} admin account(s) without MFA registered",
            "Admin accounts are the first target in a breach. Register MFA or remove the role.",
            url(f"{T}/users", f="admins_nomfa"), [u.get("userPrincipalName") or u["id"] for u in anm])
    act, nomfa = user_filter(p, "active"), user_filter(p, "nomfa")
    if nomfa:
        add("nomfa", "High", f"{len(nomfa)} of {len(act)} active licensed users have no MFA registered",
            "Accounts without MFA can be taken over with a stolen password.", url(f"{T}/users", f="nomfa"),
            [u.get("userPrincipalName") or u["id"] for u in nomfa])
    enabled_ca = [x for x in p["ca"] if x.get("state") == "enabled"]
    sd_on = bool((p["security_defaults"] or {}).get("isEnabled")) if isinstance(p["security_defaults"], dict) else False
    if not enabled_ca and not sd_on:
        add("no_ca", "High", "No Conditional Access policy is enforced and security defaults are off",
            "Nothing forces MFA at sign-in.", f"{T}/ca")
    ro = [x for x in p["ca"] if x.get("state") == "enabledForReportingButNotEnforced"]
    if ro:
        add("ca_report_only", "Low", f"{len(ro)} Conditional Access policy(ies) in report-only mode",
            "Report-only policies log what they would do but block nothing.", url(f"{T}/ca", state="report"))
    ga = [u for u in p["users"] if "Global Administrator" in u["_roles"]]
    if len(ga) > 4:
        add("ga_many", "Medium", f"{len(ga)} Global Administrators",
            "Microsoft recommends fewer than 5. Use narrower roles where possible.", url(f"{T}/role", name="Global Administrator"))
    elif len(ga) == 1:
        add("ga_one", "Low", "Only 1 Global Administrator", "Keep a second admin or a break-glass account.",
            url(f"{T}/role", name="Global Administrator"))
    legacy = q("SELECT client_app, COUNT(*) n FROM signins WHERE tenant_id=? AND created>=? GROUP BY 1",
               tid, since7)
    legacy = [r for r in legacy if (r["client_app"] or "") not in MODERN_CLIENTS]
    if legacy:
        tot = sum(r["n"] for r in legacy)
        add("legacy", "Medium", f"{tot} legacy-authentication sign-in(s) in 7 days",
            "Legacy protocols skip MFA: " + ", ".join(f'{r["client_app"]} ({r["n"]})' for r in legacy),
            url(f"{T}/signins", legacy=1), [r["client_app"] for r in legacy])
    noisy = q("SELECT upn, COUNT(*) n FROM signins WHERE tenant_id=? AND created>=? AND error_code<>0 "
              "GROUP BY upn HAVING n>=10 ORDER BY n DESC", tid, since24)
    if noisy:
        # 25+ failures in a day on one account is an active attack, not a typo.
        add("fail_spike", "High" if noisy[0]["n"] >= 25 else "Medium",
            f"{len(noisy)} account(s) with 10+ failed sign-ins in 24 hours",
            ", ".join(f'{r["upn"]} ({r["n"]})' for r in noisy[:5]), url(f"{T}/signins", status="fail", hours=24),
            [r["upn"] for r in noisy])
    countries = q("SELECT country, COUNT(*) n FROM signins WHERE tenant_id=? AND created>=? AND error_code=0 "
                  "AND country<>'' GROUP BY 1 ORDER BY 2 DESC", tid, since7)
    if len(countries) > 1:
        home = countries[0]["country"]
        other = countries[1:]
        add("foreign", "Medium", f"Successful sign-ins from {len(other)} country(ies) besides {home}",
            ", ".join(f'{r["country"]} ({r["n"]})' for r in other[:8]), url(f"{T}/signins", status="ok", notcountry=home),
            [r["country"] for r in other])
    rules = event_ids(EVENT_RULES["inbox_rules"])
    if rules:
        add("inbox_rules", "Medium", f"{len(rules)} inbox rule change(s) in 7 days",
            "Attackers hide mail with inbox rules. Check each one.", url(f"{T}/events", ops="inbox_rules"), rules)
    fwd = event_ids(EVENT_RULES["forwarding"])
    if fwd:
        add("forwarding", "High", f"{len(fwd)} mailbox forwarding change(s) in 7 days",
            "Mail forwarding to outside addresses is a common data-theft step.", url(f"{T}/events", ops="forwarding"), fwd)
    try:                                   # kept by mailrules.py; open until removed, not limited to 7 days
        mt = [dict(r) for r in q("SELECT * FROM mail_threats WHERE tenant_id=? AND status='open' "
                                 "ORDER BY CASE sev WHEN 'Critical' THEN 0 ELSE 1 END, last_seen DESC", tid)]
    except Exception:
        mt = []
    if mt:
        import mailrules
        lines = []
        for t in mt[:10]:
            acts = "; ".join(json.loads(t["actions"] or "[]"))
            lines.append(f'- {mailrules.describe(t)}{" (" + acts + ")" if acts else ""}, changed by {t["actor"] or "unknown"}'
                         f'{" from " + t["client_ip"] if t["client_ip"] else ""} at {(t["last_seen"] or "")[:16].replace("T", " ")} UTC.')
        if len(mt) > 10:
            lines.append(f"- and {len(mt) - 10} more.")
        add("mail_threats", "Critical" if any(t["sev"] == "Critical" for t in mt) else "High",
            f"{len(mt)} suspicious mailbox rule(s) or forward(s) open",
            "Rules and forwards like these are how attackers read, steal or hide a user's mail after a break-in. "
            "Each stays flagged until it is removed.\n" + "\n".join(lines),
            f"{T}/mail-threats", [mailrules.describe(t) for t in mt])
    consent = event_ids(EVENT_RULES["consent"])
    if consent:
        rid = customer_tenants().get(tid, {}).get("client_id")       # still counted: a change to our own app matters too
        ours = len(event_ids(EVENT_RULES["consent"] + " AND raw LIKE ?", f"%{rid}%")) if rid else 0
        add("consent", "Medium", f"{len(consent)} app consent grant(s) in 7 days",
            "Check that each app is one you expect." + (f" {ours} of them: this tool's own reader app." if ours else ""),
            url(f"{T}/events", ops="consent"), consent)
    roles = event_ids(EVENT_RULES["role_changes"])
    if roles:
        add("role_changes", "High", f"{len(roles)} admin role assignment(s) in 7 days",
            "Someone was given an admin role. Confirm each one was intended.", url(f"{T}/events", ops="role_changes"), roles)
    stale = user_filter(p, "stale")
    if stale:
        add("stale", "Low", f"{len(stale)} enabled licensed account(s) with no sign-in for 90 days",
            "Disable or unlicense unused accounts.", url(f"{T}/users", f="stale"), [u.get("userPrincipalName") or u["id"] for u in stale])
    sc = p["score"]
    if sc and sc.get("maxScore") and pct(sc["currentScore"], sc["maxScore"]) < 50:
        add("score", "Medium", f"Secure Score is {pct(sc['currentScore'], sc['maxScore'])}%",
            f"{sc['currentScore']:.1f} of {sc['maxScore']:.1f}. The biggest gains are listed on the Secure Score page.",
            f"{T}/score")
    spare = [(s["skuPartNumber"], (s.get("prepaidUnits") or {}).get("enabled", 0) - s.get("consumedUnits", 0))
             for s in p["skus"].values()]
    # free products come in blocks of 10,000 or more; nobody pays for those
    free = {"FLOW_FREE", "WINDOWS_STORE", "POWER_BI_STANDARD", "NONPROFIT_PORTAL"} | {
        s["skuPartNumber"] for s in p["skus"].values() if (s.get("prepaidUnits") or {}).get("enabled", 0) >= 10000}
    spare = [(k, v) for k, v in spare if v > 0 and k not in free and not (k or "").upper().endswith("_VIRAL")]
    if spare:
        add("spare_licenses", "Info", f"{sum(v for _, v in spare)} paid license(s) unassigned",
            ", ".join(f"{k} ({v})" for k, v in spare), f"{T}/licenses")
    # Sophos Central (only when a Sophos credential is saved and this tenant is linked to a Sophos customer)
    if q("SELECT 1 FROM sqlite_master WHERE name='sophos_alerts'"):
        sa = q("SELECT id, severity, description, product, raised FROM sophos_alerts WHERE tenant_id=? AND seen IS NOT NULL "
               "ORDER BY raised DESC", tid)
        if sa:
            sev = min((SOPHOS_SEV.get(x["severity"], "Low") for x in sa), key=lambda v: SEV_ORDER[v])
            lines = [f'- {(x["raised"] or "")[:16].replace("T", " ")} UTC, {x["severity"] or "?"}: {x["description"] or x["product"]}'
                     for x in sa[:10]] + ([f"- and {len(sa) - 10} more."] if len(sa) > 10 else [])
            add("sophos_alerts", sev, f"{len(sa)} open Sophos Central alert(s)",
                "Alerts Sophos Central has raised and nobody has cleared yet. Review and clear them in Sophos Central.\n"
                + "\n".join(lines), f"{T}/report/so_alerts", [x["id"] for x in sa])
        pdq = q("SELECT id, for_recipient, subject FROM sophos_quarantine WHERE tenant_id=? AND kind='post-delivery' "
                "AND quarantined>=?", tid, since7)
        if pdq:
            add("sophos_post_delivery", "Medium", f"{len(pdq)} message(s) pulled out of mailboxes by Sophos after delivery (7 days)",
                "Sophos Email decided these were dangerous only after they reached the mailbox. The user may have opened "
                "them or clicked a link first: check with " + ", ".join(sorted({x["for_recipient"] for x in pdq})[:6]) + ".",
                f"{T}/report/so_post_delivery", [x["id"] for x in pdq])
        lc = q("SELECT ok, data FROM snapshots WHERE tenant_id=? AND kind='sophos'", tid)
        if lc and not lc[0]["ok"]:
            d = json.loads(lc[0]["data"])
            if d.get("linked"):
                add("sophos_copy", "Medium", "Copying from Sophos Central is failing",
                    f"The last attempt said: {d.get('error')}. Check the Sophos credential on the Settings page.", "/settings")
    last_run = q("SELECT finished, ok FROM runs WHERE tenant_id=? ORDER BY started DESC LIMIT 1", tid)
    if customer_tenants().get(tid, {}).get("state") == "off":
        add("disconnected", "Info", "Disconnected: this data is no longer updated", "Reconnect it under Settings > Tenants.", f"/settings/tenants/{tid}")
    elif not last_run or utcnow() - parse(last_run[0]["finished"]) > dt.timedelta(hours=1):
        add("collector", "High", "Collector has not reported in over an hour",
            "Audit data older than 7 days is lost if collection stops.", "/health")
    elif not last_run[0]["ok"]:
        add("collector_err", "Medium", "Last collector run had errors", "See the health page.", "/health")
    out.sort(key=lambda f: SEV_ORDER[f["sev"]])
    return out
