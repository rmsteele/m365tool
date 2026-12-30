#!/usr/bin/env python3
"""Email gateway coverage check (Sophos Email, or any filtering service in front of Exchange Online). Read-only.

Answers: does every outside message pass through the gateway, or can mail reach a mailbox without it? Uses only
data m365tool already reads: the hourly Exchange inventory (connectors, mail flow rules, accepted domains, the
connection filter allow list), the copied message trace, Defender detections from the audit log, and public DNS (MX).

Two ways a gateway is usually set up:
  - MX first: the domain's MX record points at the gateway, which relays clean mail on to Microsoft.
  - Microsoft first (Sophos Email's Microsoft 365 integration): MX points at Microsoft; mail flow rules route each
    outside message to the gateway, which sends it back through a Partner inbound connector, where a "prefilter"
    rule usually sets SCL -1 so Microsoft accepts the gateway's decision.

  gateway.py check     print the result for every tenant
"""
import collections, datetime as dt, ipaddress, json, re, subprocess, sys
from m365lib import db, load_tenants, localize, utcnow

VENDORS = (("sophos", "Sophos"), ("mimecast", "Mimecast"), ("pphosted", "Proofpoint"), ("proofpoint", "Proofpoint"),
           ("barracuda", "Barracuda"), ("ess.barracudanetworks", "Barracuda"), ("trendmicro", "Trend Micro"),
           ("tmes", "Trend Micro"), ("messagelabs", "Broadcom"), ("spamtitan", "SpamTitan"), ("mailguard", "MailGuard"))
MS_MX = ".mail.protection.outlook.com"
DAYS = 90
DEF_DAYS = 30


def vendor_of(*texts):
    t = " ".join(str(x or "") for x in texts).lower()
    for k, v in VENDORS:
        if k in t:
            return v
    return None


def as_list(v):
    if v is None:
        return []
    return [str(x) for x in v] if isinstance(v, list) else [str(v)]


def networks(items):
    out = []
    for x in items:
        x = x.strip()
        try:
            out.append(ipaddress.ip_network(x, strict=False))
        except ValueError:
            m = re.match(r"^([\d.]+)-([\d.]+)$", x)
            if m:
                try:
                    out.extend(ipaddress.summarize_address_range(ipaddress.ip_address(m[1]), ipaddress.ip_address(m[2])))
                except ValueError:
                    pass
    return out


def in_nets(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in nets)


def mx(domain):
    try:
        p = subprocess.run(["dig", "+short", "+time=3", "+tries=2", "MX", domain], capture_output=True, text=True, timeout=15)
        hosts = []
        for line in p.stdout.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0].isdigit():
                hosts.append((int(parts[0]), parts[1].rstrip(".").lower()))
        return [h for _, h in sorted(hosts)]
    except Exception:
        return None


def check(conn, tid):
    row = conn.execute("SELECT taken, data FROM snapshots WHERE tenant_id=? AND kind='exo'", (tid,)).fetchone()
    if not row:
        return {"ok": False, "error": "The Exchange inventory has not run for this tenant yet."}
    d = json.loads(row["data"] if hasattr(row, "keys") else row[1])
    taken = row["taken"] if hasattr(row, "keys") else row[0]
    if "inbound_connectors" not in d:
        return {"ok": False, "error": "The next hourly Exchange inventory adds the connector details this check needs."}
    res = {"ok": True, "taken": taken, "checks": [], "vendor": None}
    add = lambda status, title, text, items=None, links=None: res["checks"].append(
        {"status": status, "title": title, "text": text, "items": items or [], "links": links or []})

    ins = d.get("inbound_connectors") or []
    outs = d.get("outbound_connectors") or []
    rules = sorted(d.get("transport_rules") or [], key=lambda r: int(r.get("Priority") or 0))
    doms = d.get("accepted_domains") or []

    # the gateway: vendor and the addresses it sends from
    gw_in = [c for c in ins if c.get("Enabled") in ("True", True) and (c.get("ConnectorType") == "Partner"
             or vendor_of(c.get("Name"), c.get("Comment")))]
    gw_out = [c for c in outs if c.get("Enabled") in ("True", True) and vendor_of(c.get("Name"), c.get("Comment"), c.get("SmartHosts"))]
    gw_ips = set()
    for c in gw_in:
        gw_ips.update(as_list(c.get("SenderIPAddresses")))
    for r in rules:
        if as_list(r.get("SetSCL")) == ["-1"]:
            gw_ips.update(as_list(r.get("SenderIpRanges")))
        if r.get("RouteMessageOutboundConnector"):
            gw_ips.update(as_list(r.get("ExceptIfSenderIpRanges")))
    nets = networks(gw_ips)
    vendor = vendor_of(*[c.get("Name") for c in gw_in + gw_out], *[c.get("Comment") for c in gw_in + gw_out],
                       *[" ".join(as_list(c.get("SmartHosts"))) for c in gw_out])
    route_rules = [r for r in rules if r.get("RouteMessageOutboundConnector")
                   and any(r["RouteMessageOutboundConnector"] == c.get("Name") for c in gw_out)
                   and (r.get("FromScope") == "NotInOrganization" or "Outside the organization" in (r.get("Description") or "")
                        and "Is received from 'Outside" in (r.get("Description") or ""))]
    res["vendor"] = vendor or ("an email gateway" if gw_in else None)
    G = vendor or "the gateway"
    res["gateway_ips"] = sorted(gw_ips)

    # domains: MX and whether a rule sends their mail to the gateway
    internal = {x["DomainName"].lower() for x in doms}
    covered = set()
    for r in route_rules:
        if r.get("State") == "Enabled":
            covered.update(x.lower() for x in as_list(r.get("RecipientDomainIs")))
    dom_rows, mode = [], None
    for x in doms:
        name = x["DomainName"].lower()
        is_ms = name.endswith(".onmicrosoft.com")
        is_gw_service = bool(vendor_of(name)) or "xgeconnector" in name
        if is_gw_service:
            continue
        m = [] if is_ms else (mx(name) or [])
        if m and any(vendor_of(h) for h in m):
            how, st = f"MX points to {vendor_of(*m)}: outside mail reaches {vendor_of(*m)} first.", "ok"
            mode = mode or "mx"
        elif name in covered:
            how, st = f"MX points to Microsoft; a mail flow rule sends outside mail for it to {G}.", "ok"
            mode = mode or "rules"
        elif is_ms:
            how = (f"Microsoft's built-in address for this tenant. No rule names it, so mail addressed to name@{name} "
                   f"may be filtered by Microsoft only." if res["vendor"] else "Microsoft's built-in address.")
            st = "warn" if res["vendor"] else "ok"
        elif m and any(h.endswith(MS_MX) for h in m):
            how, st = (f"MX points to Microsoft and no mail flow rule sends its mail to {G}." if res["vendor"]
                       else "MX points to Microsoft."), ("bad" if res["vendor"] else "ok")
        elif not m:
            how, st = "No MX record: this domain does not receive outside mail.", "ok"
        else:
            how, st = f"MX points to {', '.join(m[:2])}.", "warn"
        dom_rows.append({"domain": name, "mx": m, "how": how, "status": st, "initial": bool(x.get("InitialDomain"))})
    res["domains"] = dom_rows
    res["mode"] = mode

    if not res["vendor"]:
        add("info", "No email gateway found",
            "No partner connector or gateway mail flow rule was found, so Microsoft is the only filter for this tenant.")
        res["summary"] = "No email gateway: Microsoft filters this tenant's mail on its own."
        return res

    # 1 routing set-up
    if mode == "rules":
        add("ok", f"Outside mail is routed to {G} by mail flow rules",
            f"Your MX record points to Microsoft, which is normal for {G}'s Microsoft 365 integration. Mail flow rules "
            f"send every outside message to {G} and {G} sends the clean ones back.")
    elif mode == "mx":
        add("ok", f"MX points to {G}", f"Outside mail reaches {G} first and is then relayed to Microsoft.")
    bad_doms = [x for x in dom_rows if x["status"] == "bad"]
    warn_doms = [x for x in dom_rows if x["status"] == "warn"]
    if bad_doms:
        add("bad", f"{len(bad_doms)} domain(s) skip {G}",
            f"Outside mail to these domains is delivered without passing through {G}.", [x["domain"] for x in bad_doms])

    # 2 the routing rules themselves
    disabled = [r for r in route_rules if r.get("State") != "Enabled"]
    if disabled:
        add("bad", f"{len(disabled)} rule(s) that send mail to {G} are turned off", "Mail these rules cover skips the gateway.",
            [r["Name"] for r in disabled], [("Mail flow rules", "report/mail_rules_transport")])
    first = min((int(r.get("Priority") or 0) for r in route_rules if r.get("State") == "Enabled"), default=None)
    ahead = [r for r in rules if first is not None and int(r.get("Priority") or 0) < first and r.get("State") == "Enabled"
             and r not in route_rules and not (as_list(r.get("SetSCL")) == ["-1"] and in_any(r, nets))]
    if ahead:
        add("warn", f"{len(ahead)} other mail flow rule(s) run before the {G} rules",
            f"Rules higher in the list run first. Check that none of them stops processing or delivers mail before it "
            f"reaches {G}.", [r["Name"] for r in ahead], [("Mail flow rules", "report/mail_rules_transport")])
    elif route_rules:
        add("ok", f"The {G} rules are first in the list and turned on",
            f"{len(route_rules)} rule(s) send mail to {G}; no other rule runs before them.",
            [r["Name"] for r in route_rules], [("Mail flow rules", "report/mail_rules_transport")])

    # 3 inbound connector: Enhanced Filtering
    for c in [c for c in gw_in if c.get("ConnectorType") == "Partner"]:     # the one outside mail comes back through
        on = c.get("EFSkipLastIP") in ("True", True) or bool(as_list(c.get("EFSkipIPs")))
        test = c.get("EFTestMode") in ("True", True)
        users = as_list(c.get("EFUsers"))
        if on and not test and not users:
            add("ok", "Enhanced Filtering for Connectors is on",
                f"On the connector that receives mail back from {G}, Microsoft looks past {G}'s servers to the real "
                f"sender, so SPF, DKIM and DMARC are checked against the original sender.", [c["Name"]])
        else:
            why = "in test mode" if on and test else ("only for some users" if on and users else "off")
            add("warn", f"Enhanced Filtering for Connectors is {why}",
                f"Microsoft sees {G}'s servers as the sender, so its own sender checks (SPF, DMARC) and IP reputation are "
                f"weaker.", [c["Name"]])

    # 4 connection filter allow list
    allow = [ip for p in d.get("connection_filter") or [] for ip in as_list(p.get("IPAllowList"))]
    other = [ip for ip in allow if not any(n.overlaps(m) for n in networks([ip]) for m in nets)]
    if other:
        add("warn", f"{len(other)} address(es) on Microsoft's connection allow list",
            "Mail from these addresses skips Microsoft's spam filtering.", other)

    # 5 evidence: outside messages in the last 90 days
    since = (utcnow() - dt.timedelta(days=DAYS)).strftime("%Y-%m-%dT%H:%M:%S")
    msgs = collections.defaultdict(list)
    for r in conn.execute("SELECT received, sender, recipient, subject, status, from_ip, to_ip, message_id FROM mail_trace "
                          "WHERE tenant_id=? AND received>=?", (tid, since)):
        r = dict(r) if hasattr(r, "keys") else dict(zip(("received", "sender", "recipient", "subject", "status",
                                                          "from_ip", "to_ip", "message_id"), r))
        sdom = (r["sender"] or "").rsplit("@", 1)[-1].lower()
        if not sdom or sdom in internal or vendor_of(sdom) or "xgeconnector" in sdom:
            continue
        msgs[r["message_id"] or r["received"] + r["sender"]].append(r)
    cnt = collections.Counter()
    direct = []
    to_ms_domain = 0
    for mid, rs in msgs.items():
        back = any(in_nets(r["from_ip"] or "", nets) for r in rs)
        sent = any(r["to_ip"] for r in rs)
        delivered = [r for r in rs if r["status"] == "Delivered" and not r["to_ip"] and not in_nets(r["from_ip"] or "", nets)]
        if any((r["recipient"] or "").lower().endswith(".onmicrosoft.com") for r in rs):
            to_ms_domain += 1
        if back:
            cnt["back"] += 1
        elif delivered:
            cnt["direct"] += 1
            if len(direct) < 50:
                direct.append(delivered[0])
        elif sent:
            cnt["held"] += 1
        else:
            cnt["stopped"] += 1
    res["evidence"] = {"messages": len(msgs), "back": cnt["back"], "held": cnt["held"], "stopped": cnt["stopped"],
                       "direct": cnt["direct"], "direct_list": direct, "to_ms_domain": to_ms_domain, "days": DAYS}
    if cnt["direct"]:
        add("bad", f"{cnt['direct']:,} outside message(s) reached a mailbox without {G} in the last {DAYS} days",
            f"These were delivered by Microsoft and never went through {G}. Open each one for its history.")
    elif msgs:
        add("ok", f"No outside mail skipped {G} in the last {DAYS} days",
            f"All {len(msgs):,} outside messages were either sent to {G} or stopped before delivery.")
    msd = [x["domain"] for x in warn_doms if x["domain"].endswith(".onmicrosoft.com")]
    if msd:
        add("warn", f"Mail to the tenant's onmicrosoft.com addresses may skip {G}",
            f"Every mailbox also has an address at {msd[0]}. The {G} rules name only your own domains, so a sender who "
            f"knows that address may reach the mailbox with Microsoft's filtering only. {to_ms_domain:,} outside "
            f"message(s) used such an address in the last {DAYS} days. {G} or your reseller can add this domain to the "
            f"rules.", msd)

    # 6 Defender's verdicts the gateway overrode
    since30 = (utcnow() - dt.timedelta(days=DEF_DAYS)).strftime("%Y-%m-%dT%H:%M:%S")
    over, total = 0, 0
    for (raw,) in conn.execute("SELECT raw FROM events WHERE tenant_id=? AND operation='TIMailData' AND creation_time>=?",
                               (tid, since30)):
        x = json.loads(raw)
        if x.get("Verdict") not in ("Phish", "Malware"):
            continue
        total += 1
        loc = f'{x.get("LatestDeliveryLocation") or ""} {x.get("OriginalDeliveryLocation") or ""}'.lower()
        if "inbox" in loc and "transport rule" in json.dumps(x.get("SystemOverrides") or "").lower():
            over += 1
    res["defender"] = {"total": total, "overridden": over, "days": DEF_DAYS}
    if over:
        add("warn", f"{over:,} of {total:,} messages Defender called phishing or malware were delivered anyway",
            f"In the last {DEF_DAYS} days. When {G} sends a message back, a mail flow rule tells Microsoft to trust it "
            f"(spam confidence level -1), so Microsoft delivers it to the Inbox even when Defender judged it harmful. "
            f"{G} alone decides. Review these in {G}; ask {G} or your reseller whether their rule can still let "
            f"Microsoft act on high-confidence phishing.", links=[("Threats that reached the inbox", "report/th_inbox")])

    worst = "bad" if any(c["status"] == "bad" for c in res["checks"]) else (
        "warn" if any(c["status"] == "warn" for c in res["checks"]) else "ok")
    res["status"] = worst
    res["summary"] = {"ok": f"All outside mail goes through {G}.",
                      "warn": f"Outside mail goes through {G}, with points to review.",
                      "bad": f"Some outside mail can skip {G}."}[worst]
    return res


def in_any(rule, nets):
    return any(n.overlaps(m) for n in networks(as_list(rule.get("SenderIpRanges"))) for m in nets)


if __name__ == "__main__":
    c = db(readonly=True)
    for t in load_tenants():
        r = check(c, t["tenant_id"])
        print(json.dumps(localize({k: v for k, v in r.items() if k != "evidence"}), indent=1, default=str)[:6000])
        ev = r.get("evidence") or {}
        print({k: v for k, v in ev.items() if k != "direct_list"})
    sys.exit(0)
