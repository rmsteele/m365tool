#!/usr/bin/env python3
"""Customer onboarding: connect another Microsoft 365 tenant, read-only.

One multi-tenant app registration ("m365tool reader") lives in our own tenant. A customer's Global Administrator
approves it once from a link; that gives it exactly the read permissions in APIS, in that tenant. m365tool never asks
for, holds or uses a write permission: check() reads the permissions out of the tokens Microsoft actually issues and
refuses the tenant if there is anything beyond those, or if the app was given an admin role.

The wizard (Settings > Tenants) keeps its state in config/tenants.json (mode 600):
  pending   added, not collected       active   collected every 15 minutes       off   disconnected, data kept
Exchange reading and AI analysis start off for every customer; each is a separate choice.

  onboard.py make-cert    make secrets/reader-app.{key,crt} if missing (the dashboard has no write access there)
  onboard.py list         connected tenants
"""
import json, os, re, secrets, subprocess, sys, threading, time, urllib.error, urllib.parse, urllib.request
import auth as AUTH
from m365lib import ROOT, TENANTS_FILE, Token, customer_tenants, iso, primary_env, utcnow

READER_ENV = f"{ROOT}/config/reader.env"
KEY, CRT = f"{ROOT}/secrets/reader-app.key", f"{ROOT}/secrets/reader-app.crt"
REDIRECT_URI = "http://localhost:8443/settings/tenants/callback"
GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")
FEEDS = ("Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.SharePoint", "Audit.General")
G = "https://graph.microsoft.com/v1.0"

# API -> (token scope, app ID, {permission: ID}). The IDs are Microsoft's, the same in every tenant.
APIS = {
    "Microsoft Graph": ("https://graph.microsoft.com/.default", "00000003-0000-0000-c000-000000000000", {
        "Directory.Read.All": "7ab1d382-f21e-4acd-a863-ba3e13f7da61",
        "AuditLog.Read.All": "b0afded3-3588-46d8-8b3d-9842eff778da",
        "Policy.Read.All": "246dd0d5-5bd0-4def-940b-0421030a5b68",
        "Reports.Read.All": "230c1aed-a721-4c5d-9cb4-a90514e508ef",
        "SecurityEvents.Read.All": "bf394140-e372-4bf9-a898-299cfc7564e5"}),
    "Office 365 Management APIs": ("https://manage.office.com/.default", "c5393580-f805-4401-95e8-94b7a6ef2fc2", {
        "ActivityFeed.Read": "594c1fb6-4f81-4475-ae41-0c394909246c"}),
    "Office 365 Exchange Online": ("https://outlook.office365.com/.default", "00000002-0000-0ff1-ce00-000000000000", {
        "Exchange.ManageAsApp": "dc50a0fb-09a3-484d-be87-e023b12c6440"}),
}
MEANING = {
    "Directory.Read.All": "Users, groups, admin roles and licenses", "AuditLog.Read.All": "Sign-in log",
    "Policy.Read.All": "Conditional Access and security defaults", "Reports.Read.All": "MFA registration report",
    "SecurityEvents.Read.All": "Secure Score", "ActivityFeed.Read": "Audit log (who did what)",
    "Exchange.ManageAsApp": "Lets the app sign in to Exchange. It can do nothing there until the customer also gives it "
                            "read-only Exchange roles (step 4)",
}
OPTIONAL = {"Mail.ReadBasic.All"}      # added by hand for "where is this message now"; still read-only
HARMLESS_ROLES = {"Global Reader"}     # an admin role that cannot change anything
_lock = threading.Lock()


class Problem(Exception):
    """Something the admin has to fix. The message is safe to show."""


# ---------- state ----------

def save(tid, **changes):
    """Merge changes into one tenant's entry. A value of None removes that field."""
    with _lock:
        all_ = customer_tenants()
        t = all_.setdefault(tid, {})
        t.update(changes)
        for k in [k for k, v in t.items() if v is None]:
            del t[k]
        _write(all_)
        return dict(t)


def org_facts(org, tid):
    domains = [d["name"] for d in org.get("verifiedDomains") or [] if DOMAIN.fullmatch(d["name"].lower())]
    return {"name": org.get("displayName") or tid, "domains": domains[:20]}


def refresh_names(conn):
    """A customer can be renamed or get new domains after it was connected: take both from the collector's hourly read,
    when that is newer than our own last check."""
    for tid, t in customer_tenants().items():
        row = conn.execute("SELECT taken, data FROM snapshots WHERE tenant_id=? AND kind='organization' AND ok=1", (tid,)).fetchone()
        org = (json.loads(row[1]) or [{}])[0] if row and row[0] > (t.get("checked") or "") else {}
        if org.get("displayName"):
            new = org_facts(org, tid)
            if any(t.get(k) != v for k, v in new.items()):
                save(tid, **new)


def forget(tid):
    """Drop a tenant that was never started."""
    with _lock:
        all_ = customer_tenants()
        if all_.get(tid, {}).get("state") != "pending":
            raise Problem("Only a tenant that has not been started can be removed. Use Disconnect.")
        del all_[tid]
        _write(all_)


def _write(all_):
    tmp = TENANTS_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(all_, f, indent=1)
    os.replace(tmp, TENANTS_FILE)


def reader_id():
    try:
        with open(READER_ENV, encoding="utf-8") as f:
            return next((l.split("=", 1)[1].strip() for l in f if l.startswith("CLIENT_ID=")), "")
    except FileNotFoundError:
        pass
    return ""


def save_reader(client_id):
    client_id = client_id.strip().lower()
    if not GUID.fullmatch(client_id):
        raise Problem("The application (client) ID should look like 00000000-0000-0000-0000-000000000000.")
    if client_id in (primary_env().get("CLIENT_ID", "").lower(), AUTH.conf().get("CLIENT_ID", "").lower()):
        raise Problem("That is one of the existing apps. Customers need the new \"m365tool reader\" app.")
    if reader_id() not in ("", client_id) and any(t["state"] != "pending" for t in customer_tenants().values()):
        raise Problem("Customers are already connected through the current app, so its ID cannot be changed here.")
    fd = os.open(READER_ENV, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(f"# \"m365tool reader\", the multi-tenant read-only app. Not secret; its key file is.\nCLIENT_ID={client_id}\n")
    return client_id


def ready():
    return bool(reader_id()) and os.path.exists(KEY)


def manifest():
    """The requiredResourceAccess block for the app registration's manifest."""
    return json.dumps([{"resourceAppId": app, "resourceAccess": [{"id": i, "type": "Role"} for i in perms.values()]}
                       for _, app, perms in APIS.values()], indent=2)


def make_cert(key=KEY, crt=CRT, cn="m365tool reader"):
    if os.path.exists(key) or os.path.exists(crt):
        return False
    old = os.umask(0o077)
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "730",
                        "-subj", f"/CN={cn}", "-keyout", key, "-out", crt], check=True, capture_output=True)
    finally:
        os.umask(old)
    return True


# ---------- wizard steps ----------

def resolve(text):
    """A domain or tenant ID -> tenant ID, from Microsoft's public sign-in metadata."""
    v = (text or "").strip().lower()
    if "@" in v:
        v = v.split("@")[-1]
    if not (GUID.fullmatch(v) or DOMAIN.fullmatch(v)):
        raise Problem("Type the customer's domain, such as contoso.com, or their tenant ID.")
    try:
        with urllib.request.urlopen(f"https://login.microsoftonline.com/{v}/v2.0/.well-known/openid-configuration", timeout=20) as r:
            issuer = json.load(r).get("issuer", "")
    except urllib.error.HTTPError:
        raise Problem(f"Microsoft knows no tenant called {v}. Check the spelling.")
    except (urllib.error.URLError, TimeoutError):
        raise Problem("Could not reach Microsoft to look that up. Try again.")
    m = GUID.search(issuer)
    if not m:
        raise Problem(f"{v} is not a Microsoft 365 work tenant.")
    return m[0], v


def add(text, who):
    if not ready():
        raise Problem("Set up the reader app first.")
    tid, typed = resolve(text)
    if tid == primary_env().get("TENANT_ID", "").lower():
        raise Problem("That is your own tenant. It is already connected.")
    if tid not in customer_tenants():
        save(tid, state="pending", client_id=reader_id(), typed=typed, added=iso(utcnow()), added_by=who,
             nonce=secrets.token_urlsafe(24), exchange=False, ai=False)
    return tid


def consent_url(tid):
    t = customer_tenants()[tid]
    return f"https://login.microsoftonline.com/{tid}/adminconsent?" + urllib.parse.urlencode(
        {"client_id": t["client_id"], "redirect_uri": REDIRECT_URI, "state": f"{tid}.{t['nonce']}"})


def consent_return(params):
    """Microsoft sent the browser back. Proves nothing by itself: check() asks Microsoft. Returns (tenant ID, error)."""
    tid, _, nonce = params.get("state", "").partition(".")
    t = customer_tenants().get(tid)
    if not t or not nonce or not secrets.compare_digest(nonce.encode(), t.get("nonce", "").encode()):
        raise Problem("That approval did not start here. Open the tenant and use its own link.")
    if params.get("error"):
        return tid, f"Microsoft reported: {params.get('error_description', params['error'])[:300]}"
    if params.get("tenant", "").lower() != tid:
        return tid, "The approval was given in a different tenant. Sign in with an admin of this customer."
    return tid, None


def _creds(tid):
    return {"tenant_id": tid, "client_id": customer_tenants()[tid]["client_id"], "key": KEY, "crt": CRT}


def _token(tid, scope):
    """(Token, permissions in it). Raises Problem in plain words."""
    tok = Token(_creds(tid), scope)
    try:
        return tok, set(AUTH._claims(tok.get()).get("roles") or [])
    except urllib.error.HTTPError as ex:
        try:
            d = json.loads(ex.read()).get("error_description", "")
        except ValueError:
            d = ""
        if any(c in d for c in ("AADSTS700016", "AADSTS7000229", "AADSTS650052", "AADSTS500011")):
            raise Problem("Not approved yet. The customer's admin has to open the link and accept. If they just did, wait a minute and check again.")
        if "AADSTS700027" in d or "AADSTS700030" in d:
            raise Problem("Microsoft does not accept the certificate. Upload the current .cer file to the m365tool reader app.")
        raise Problem(f"Microsoft refused the connection: {(d.splitlines() or [str(ex.code)])[0][:300]}")
    except (urllib.error.URLError, TimeoutError):
        raise Problem("Could not reach Microsoft. Try again.")


def _get(tok, url):
    """One GET, no retries: (HTTP status, JSON)."""
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {tok.get()}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as ex:
        try:
            return ex.code, json.loads(ex.read())
        except ValueError:
            return ex.code, {}


def judge(granted):
    """granted: {API: set of permissions}. Returns (missing, excess): excess is anything not known to be read-only."""
    missing, excess = [], []
    for api, (_, _, perms) in APIS.items():
        have = granted.get(api, set())
        missing += sorted(set(perms) - have)
        excess += sorted(have - set(perms) - OPTIONAL)
    return missing, excess


def _unsafe(tid, why):
    """The app could change something in this tenant: stop reading it, now, until that is fixed."""
    was = customer_tenants()[tid]["state"]
    save(tid, checked=None, **({"state": "off", "ended": iso(utcnow()), "exchange": False, "ai": False} if was == "active" else {}))
    raise Problem("Stopped: " + why)


def check(tid):
    """Test the connection with reads only and save the result. Raises Problem if it cannot be tested or is unsafe."""
    granted, graph = {}, None
    for api, (scope, _, _) in APIS.items():
        tok, granted[api] = _token(tid, scope)
        graph = graph or tok
    missing, excess = judge(granted)
    if excess:
        _unsafe(tid, "the app holds permissions m365tool must not have (" + ", ".join(excess) +
                "). Remove them from the app registration and have the customer approve again.")
    if missing:
        save(tid, checked=None)
        raise Problem("Approved, but these permissions are missing: " + ", ".join(missing) + ". Microsoft can take a few "
                      "minutes; if it stays this way, add them to the app and have the customer approve again.")
    st, org = _get(graph, f"{G}/organization")
    org = (org.get("value") or [{}])[0] if st == 200 else {}
    if (org.get("id") or "").lower() != tid:
        raise Problem("Connected, but the tenant's name could not be read yet. Wait a minute and check again.")
    app = customer_tenants()[tid]["client_id"]
    st, sp = _get(graph, f"{G}/servicePrincipals(appId='{app}')?$select=id")
    if st != 200 or not sp.get("id"):
        raise Problem("Connected, but the app's own entry could not be read yet. Wait a minute and check again.")
    st, member = _get(graph, f"{G}/servicePrincipals/{sp['id']}/transitiveMemberOf")
    if st != 200:
        raise Problem("Could not confirm that the app holds no admin role. Check again in a minute.")
    roles = {m.get("displayName") or "unnamed role" for m in member.get("value", []) if m.get("@odata.type") == "#microsoft.graph.directoryRole"}
    if roles - HARMLESS_ROLES:
        _unsafe(tid, "the app was given an admin role in this tenant (" + ", ".join(sorted(roles - HARMLESS_ROLES)) +
                "). m365tool must stay read-only. Have the customer remove that role.")
    st, si = _get(graph, f"{G}/auditLogs/signIns?$top=1")
    code = (si.get("error") or {}).get("code", "")
    if st == 200:
        premium = True
    elif "premium" in json.dumps(si).lower():
        premium = False
    else:
        raise Problem(f"The sign-in log could not be read (HTTP {st} {code}). Wait a minute and check again.")
    facts = org_facts(org, tid)
    domains = facts["domains"]
    return save(tid, checked=iso(utcnow()), **facts, premium=premium,
                sp_id=sp["id"] if GUID.fullmatch(sp["id"]) else "",
                initial=next((d["name"] for d in org.get("verifiedDomains") or [] if d.get("isInitial") and d["name"] in domains), ""))


def start_feeds(tid):
    """Ask Microsoft to start keeping the audit feeds for us. The one call here that is not a read; it changes no
    customer data or setting, only our own subscription."""
    tok, _ = _token(tid, APIS["Office 365 Management APIs"][0])
    base = f"https://manage.office.com/api/v1.0/{tid}/activity/feed/subscriptions"
    failed = []
    for ct in FEEDS:
        req = urllib.request.Request(f"{base}/start?contentType={ct}&PublisherIdentifier={tid}", data=b"", method="POST",
                                     headers={"Authorization": f"Bearer {tok.get()}"})
        try:
            with urllib.request.urlopen(req, timeout=30):
                pass
        except urllib.error.HTTPError as ex:
            body = ex.read().decode(errors="replace")
            if "AF20024" not in body:       # already started
                failed.append(f"{ct}: {body[:200]}")
        except (urllib.error.URLError, TimeoutError) as ex:
            failed.append(f"{ct}: {ex}")
    if failed:
        if any("AF20023" in f or "AF20022" in f or "does not exist" in f or "not enabled" in f for f in failed):
            raise Problem("Auditing is not on in this tenant yet. The customer's admin turns it on at "
                          "purview.microsoft.com > Audit (it can take a few hours), then start again. " + failed[0])
        raise Problem("The audit feeds did not start. " + failed[0])


def start(tid):
    """Re-check, start the feeds, then let the collector pick the tenant up on its next run."""
    t = customer_tenants()[tid]
    if not t.get("checked"):
        raise Problem("Check the connection first.")
    t = check(tid)
    start_feeds(tid)
    return save(tid, state="active", started=iso(utcnow()), ended=None)


def disconnect(tid):
    if customer_tenants()[tid]["state"] != "active":
        raise Problem("That tenant is not connected.")
    return save(tid, state="off", ended=iso(utcnow()), checked=None, exchange=False, ai=False)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "help"
    if cmd == "make-cert":
        print("Made" if make_cert() else "Already there:", CRT)
    elif cmd == "list":
        for tid, t in customer_tenants().items():
            print(f"{t['state']:<8} {t.get('name') or t.get('typed'):<40} {tid}  exchange={t.get('exchange')} ai={t.get('ai')}")
    else:
        print(__doc__)
