#!/usr/bin/env python3
"""One-time Exchange setup for a customer, from the onboarding wizard. The ONLY place m365tool changes something in a tenant.

A customer's admin signs in once through a separate multi-tenant app ("m365tool setup", delegated Exchange.Manage).
With that sign-in, tools/exo_grant_readonly.ps1 gives the read-only reader app its read-only Exchange roles, and stops
if the sign-in is in the wrong tenant or the admin lacks the rights.

What keeps it narrow:
  - it runs only when an m365tool admin clicks the button, for one tenant; the sign-in must finish in the same session
  - no offline_access is asked for, so Microsoft issues no refresh token; the access token (about an hour) is handed to
    the script on its standard input and never written to disk, a log, or a command line
  - the script is the same fixed one an admin can run by hand; nothing from a web form reaches it except the choice
    of tenant
  - check mode (used on the MSP's own tenant to prove the sign-in works) only reads
The app registration: multi-tenant, platform "Mobile and desktop applications" with REDIRECT_URI, delegated permission
Office 365 Exchange Online > Exchange.Manage. A public client: PKCE, no secret, no certificate.
"""
import base64, hashlib, json, logging, os, re, secrets, signal, subprocess, threading, time, urllib.parse
import auth as AUTH
import mailsend, onboard as OB
import settings as ST
from m365lib import ROOT, b64u, customer_tenants, iso, primary_env, utcnow

log = logging.getLogger("exosetup")
ENV = f"{ROOT}/config/setup.env"
SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools", "exo_grant_readonly.ps1")
REDIRECT_URI = "http://localhost:8443/settings/tenants/setup-callback"
RESOURCE = "00000002-0000-0ff1-ce00-000000000000"             # Office 365 Exchange Online
PERMISSION = "ab4f2b77-0b06-4fc1-a9de-02113fc2ab7c"           # Exchange.Manage, delegated
# .default = the permissions in the app's registration. Asking for ".../Exchange.Manage" by name fails with AADSTS650053:
# Entra looks for it on Microsoft Graph instead of on Exchange.
SCOPE = "openid profile https://outlook.office365.com/.default"
TIMEOUT = 20 * 60
_pending, _jobs, _lock = {}, {}, threading.Lock()             # sign-ins in progress and runs: memory only


def app_id():
    try:
        with open(ENV, encoding="utf-8") as f:
            return next((l.split("=", 1)[1].strip() for l in f if l.startswith("CLIENT_ID=")), "")
    except FileNotFoundError:
        return ""


def save_app(client_id):
    client_id = client_id.strip().lower()
    if not OB.GUID.fullmatch(client_id):
        raise OB.Problem("The application (client) ID should look like 00000000-0000-0000-0000-000000000000.")
    others = {OB.reader_id(), primary_env().get("CLIENT_ID", ""), AUTH.conf().get("CLIENT_ID", ""), ST.load().get("OAUTH_CLIENT_ID", "")}
    if client_id in {(x or "").lower() for x in others}:
        raise OB.Problem("That is one of the existing apps. This needs its own app, so the others stay as they are.")
    fd = os.open(ENV, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(f"# \"m365tool setup\", used once per customer to create the read-only Exchange roles. Not secret.\nCLIENT_ID={client_id}\n")
    return client_id


def manifest():
    return json.dumps([{"resourceAppId": RESOURCE, "resourceAccess": [{"id": PERMISSION, "type": "Scope"}]}], indent=2)


def target(tid):
    """What the script needs for this tenant. Own tenant: check only."""
    own = primary_env()
    if tid == own.get("TENANT_ID", "").lower():
        return {"name": "your own tenant", "app": own["CLIENT_ID"], "sp": "", "org": None, "check": True}
    t = customer_tenants().get(tid)
    if not t or t["state"] != "active":
        raise OB.Problem("Start the tenant first.")
    if not (OB.GUID.fullmatch(t.get("sp_id") or "") and OB.DOMAIN.fullmatch(t.get("initial") or "")):
        raise OB.Problem("Click Check the connection again first, then try once more.")
    return {"name": t.get("name") or tid, "app": t["client_id"], "sp": t["sp_id"], "org": t["initial"], "check": False}


def begin(tid, sess, own_domain=None):
    """The Microsoft sign-in address for one setup run."""
    cid = app_id()
    if not cid:
        raise OB.Problem("Make the setup app first (Settings > Tenants).")
    tg = target(tid)
    tg["org"] = tg["org"] or own_domain
    if not OB.DOMAIN.fullmatch(tg["org"] or ""):
        raise OB.Problem("The tenant's onmicrosoft.com name is not known yet. Try again after the next collection.")
    verifier, state, nonce = b64u(secrets.token_bytes(48)), secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    with _lock:
        if (_jobs.get(tid) or {}).get("state") == "running":
            raise OB.Problem("Setup is already running for this tenant.")
        now = time.time()
        for k in [k for k, p in _pending.items() if now - p["t"] > 600]:
            del _pending[k]
        _pending[state] = {"tid": tid, "verifier": verifier, "nonce": nonce, "user": sess["id"], "t": now, "target": tg, "cid": cid}
    return f"https://login.microsoftonline.com/{tid}/oauth2/v2.0/authorize?" + urllib.parse.urlencode(
        {"client_id": cid, "response_type": "code", "redirect_uri": REDIRECT_URI, "response_mode": "query", "scope": SCOPE,
         "state": state, "nonce": nonce, "prompt": "select_account",
         "code_challenge": b64u(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"})


def finish(params, sess, ip=None):
    """The browser came back: get the token, check whose it is, start the run. Returns (tenant ID, error or None)."""
    with _lock:
        p = _pending.pop(params.get("state", ""), None)
    if not p or p["user"] != sess["id"] or time.time() - p["t"] > 600:
        raise OB.Problem("That sign-in expired or did not start here. Click the setup button again.")
    tid = p["tid"]
    if params.get("error"):
        d = (params.get("error_description") or params["error"]).splitlines()[0]
        return tid, ("The sign-in was cancelled. Nothing was changed." if "AADSTS65004" in d else
                     f"Microsoft reported: {d[:300]}")
    code, j = mailsend._post(f"https://login.microsoftonline.com/{tid}/oauth2/v2.0/token",
                             {"client_id": p["cid"], "grant_type": "authorization_code", "code": params.get("code", ""),
                              "redirect_uri": REDIRECT_URI, "code_verifier": p["verifier"], "scope": SCOPE})
    token = j.get("access_token") if code == 200 else None
    if not token:
        return tid, "Microsoft refused the sign-in: " + mailsend._err(j)
    cl, idc = mailsend._claims(token), mailsend._claims(j.get("id_token", ""))
    if idc.get("nonce") != p["nonce"] or idc.get("aud") != p["cid"]:
        return tid, "That sign-in does not belong to this request. Nothing was changed; try again."
    if (cl.get("tid") or "").lower() != tid or (idc.get("tid") or "").lower() != tid:
        return tid, "That account is in a different tenant. Sign in with an admin account of this customer. Nothing was changed."
    if "Exchange.Manage" not in (cl.get("scp") or "").split():
        return tid, "The setup app does not have the Exchange.Manage permission. Check step 3 of the setup app's steps."
    upn = cl.get("upn") or idc.get("preferred_username") or ""
    if not re.fullmatch(r"[^\s@\"'`$;|&<>]{1,64}@[A-Za-z0-9.-]{3,190}", upn):
        return tid, "Microsoft did not say which account signed in. Nothing was changed."
    with _lock:
        if (_jobs.get(tid) or {}).get("state") == "running":
            return tid, "Setup is already running for this tenant."
        _jobs[tid] = {"state": "running", "started": time.time(), "at": iso(utcnow()), "by": upn, "check": p["target"]["check"],
                      "lines": [], "error": None}
    who = {"user": dict(sess), "ip": ip}
    AUTH.audit("tenant.exosetup", f"{p['target']['name']} ({tid}): {'check only' if p['target']['check'] else 'started'}, signed in as {upn}", **who)
    threading.Thread(target=_run, args=(tid, p["target"], token, upn, who), daemon=True).start()
    return tid, None


def job(tid):
    return _jobs.get(tid)


ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
WORDS = (("NOTADMIN", "The account that signed in may not manage Exchange roles. Use a Global Administrator of this customer (an Exchange "
          "Administrator also works in most tenants)."),
         ("Enable-OrganizationCustomization", "Exchange does not allow custom roles in this tenant until an admin runs Enable-OrganizationCustomization "
          "once in Exchange Online PowerShell. That is a normal, one-time step for newer tenants; m365tool does not run it. Then try again."),
         ("wrong tenant", "The sign-in was in another tenant."),
         ("UnAuthorized", "Exchange refused the sign-in. The account may lack admin rights, or the setup app lacks Exchange.Manage."))


def plain_error(text):
    for k, v in WORDS:
        if k.lower() in text.lower():
            return v
    lines = [l.strip(" |~") for l in text.splitlines() if l.strip(" |~")]
    return (lines[-1] if lines else "The setup script stopped without saying why.")[:400]


def _run(tid, tg, token, upn, who):
    j, err, out = _jobs[tid], None, []
    cmd = ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", SCRIPT, "-AppId", tg["app"], "-Organization", tg["org"],
           "-Admin", upn, "-TokenFromStdin"] + (["-CheckOnly"] if tg["check"] else ["-ServicePrincipalId", tg["sp"]])
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True,
                             env={**os.environ, "NO_COLOR": "1", "POWERSHELL_TELEMETRY_OPTOUT": "1", "TZ": "UTC"})
        killer = threading.Timer(TIMEOUT, lambda: os.killpg(p.pid, signal.SIGKILL))
        killer.start()
        try:
            p.stdin.write(token + "\n")
            p.stdin.close()
            for line in p.stdout:
                line = ANSI.sub("", line).rstrip().replace(token, "(hidden)")
                if line:
                    out.append(line)
                    if line.startswith("> "):
                        j["lines"].append(line[2:])
            rc = p.wait()
        finally:
            killer.cancel()
            p.stdout.close()
        if rc or not any(l == "> OK" for l in out):
            err = plain_error("\n".join(out)) if rc != -signal.SIGKILL else "Stopped after 20 minutes without finishing. It is safe to run it again."
    except Exception as ex:
        err = f"The setup script could not run: {ex}".replace(token, "(hidden)")
    del token
    try:
        if not err and not tg["check"]:
            t = customer_tenants().get(tid) or {}
            if t.get("state") == "active":            # it may have been disconnected meanwhile
                OB.save(tid, exchange=True, exo_setup=iso(utcnow()), exo_setup_by=upn)
        AUTH.audit("tenant.exosetup", f"{tg['name']} ({tid}): {'failed: ' + err if err else 'finished'}", **who)
    except Exception as ex:
        err = err or f"The roles were created, but m365tool could not save that: {ex}"
    if err:
        log.warning("exchange setup %s failed: %s", tid[:8], " / ".join(out[-12:])[:1500])
    j["lines"] = [l for l in j["lines"] if l != "OK"]
    j["error"], j["state"] = err, "done"
