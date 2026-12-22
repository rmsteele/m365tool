"""Sending alert email through Microsoft 365 with OAuth (Microsoft Graph sendMail, delegated Mail.Send).

The operator connects one mailbox once from the dashboard: "Sign in with Microsoft" opens Microsoft's own sign-in and
consent page; nothing else is set up in the tenant. m365tool keeps only that mailbox's refresh token
(config/email-oauth.json, encrypted disk, mode 600) and can send only as that mailbox. Disconnect deletes the token;
the operator can also revoke it in Entra (Enterprise applications > the app > Permissions or Users and groups).

The app registration (made once, by the MSP): multi-tenant ("accounts in any organizational directory"), platform
"Mobile and desktop applications" with redirect URI http://localhost:8443/settings/oauth/callback, delegated Graph
permissions Mail.Send, User.Read, offline_access. It is a public client: PKCE, no secret, no certificate.
"""
import base64, hashlib, json, os, secrets, tempfile, threading, time, urllib.error, urllib.parse, urllib.request
from m365lib import ROOT, b64u

TOKEN_FILE = f"{ROOT}/config/email-oauth.json"
SCOPES = "openid profile offline_access https://graph.microsoft.com/Mail.Send https://graph.microsoft.com/User.Read"
_pending = {}          # state -> (verifier, created); sign-ins in progress, kept in memory for 10 minutes
_lock = threading.Lock()


def _post(url, data, headers=None, as_json=False):
    body = json.dumps(data).encode() if as_json else urllib.parse.urlencode(data).encode()
    hdr = {"Content-Type": "application/json" if as_json else "application/x-www-form-urlencoded", **(headers or {})}
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=hdr, method="POST"), timeout=30) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw.strip()[:1] == b"{" else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            j = json.loads(raw)
        except ValueError:
            j = {"error": raw.decode(errors="replace")[:300]}
        return e.code, j


def _err(j):
    e = j.get("error")
    if isinstance(e, dict):
        return f'{e.get("code")}: {e.get("message")}'
    return f'{e}: {(j.get("error_description") or "").splitlines()[0][:300]}'


def _authority(c):
    return (c.get("OAUTH_AUTHORITY") or "organizations").strip() or "organizations"


def redirect_uri(c):
    return "http://localhost:8443/settings/oauth/callback"


def start(c):
    """Returns the Microsoft sign-in URL for connecting a mailbox."""
    if not c.get("OAUTH_CLIENT_ID"):
        raise ValueError("Enter the app (client) ID first.")
    verifier = b64u(secrets.token_bytes(48))
    state = secrets.token_urlsafe(24)
    with _lock:
        now = time.time()
        for k in [k for k, (_, t) in _pending.items() if now - t > 600]:
            del _pending[k]
        _pending[state] = (verifier, now)
    q = {"client_id": c["OAUTH_CLIENT_ID"], "response_type": "code", "redirect_uri": redirect_uri(c),
         "response_mode": "query", "scope": SCOPES, "state": state, "prompt": "select_account",
         "code_challenge": b64u(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"}
    return f"https://login.microsoftonline.com/{_authority(c)}/oauth2/v2.0/authorize?" + urllib.parse.urlencode(q)


def _claims(id_token):
    try:
        part = id_token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except Exception:
        return {}


def _store(j, account=None, tenant=None):
    old = status()
    data = {"refresh_token": j["refresh_token"], "account": account or old.get("account"),
            "tenant_id": tenant or old.get("tenant_id"), "connected_at": old.get("connected_at") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "refreshed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(TOKEN_FILE), prefix=".email-oauth.")
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, TOKEN_FILE)


def finish(c, params):
    """The callback: swap the code for tokens. Returns the connected account."""
    if params.get("error"):
        raise ValueError(f'{params.get("error")}: {params.get("error_description", "")[:300]}')
    with _lock:
        pend = _pending.pop(params.get("state", ""), None)
    if not pend:
        raise ValueError("This sign-in link has expired or was already used. Start again from Settings.")
    code, j = _post(f"https://login.microsoftonline.com/{_authority(c)}/oauth2/v2.0/token",
                    {"client_id": c["OAUTH_CLIENT_ID"], "grant_type": "authorization_code", "code": params.get("code", ""),
                     "redirect_uri": redirect_uri(c), "code_verifier": pend[0], "scope": SCOPES})
    if code != 200 or "refresh_token" not in j:
        raise ValueError("Microsoft refused the sign-in: " + _err(j))
    cl = _claims(j.get("id_token", ""))
    acct = cl.get("preferred_username") or cl.get("upn") or cl.get("email")
    try:                                    # the mailbox address, not only the sign-in name
        req = urllib.request.Request("https://graph.microsoft.com/v1.0/me?$select=mail,userPrincipalName",
                                     headers={"Authorization": f'Bearer {j["access_token"]}'})
        with urllib.request.urlopen(req, timeout=30) as r:
            me = json.load(r)
        acct = me.get("mail") or me.get("userPrincipalName") or acct
    except Exception:
        pass
    _store(j, acct, cl.get("tid"))
    return acct


def status():
    try:
        return json.load(open(TOKEN_FILE))
    except (OSError, ValueError):
        return {}


def disconnect():
    try:
        os.remove(TOKEN_FILE)
    except FileNotFoundError:
        pass


DRAFT_SCOPES = "offline_access https://graph.microsoft.com/Mail.ReadWrite"


def access_token(c, scopes=SCOPES):
    s = status()
    if not s.get("refresh_token"):
        raise RuntimeError("No Microsoft 365 mailbox is connected (Settings > Email alerts).")
    authority = s.get("tenant_id") or _authority(c)
    code, j = _post(f"https://login.microsoftonline.com/{authority}/oauth2/v2.0/token",
                    {"client_id": c["OAUTH_CLIENT_ID"], "grant_type": "refresh_token", "refresh_token": s["refresh_token"],
                     "scope": scopes})
    if code != 200:
        if scopes == DRAFT_SCOPES and any(x in json.dumps(j) for x in ("AADSTS65001", "consent", "invalid_grant", "AADSTS70000")):
            raise RuntimeError("Outlook drafts need the delegated Mail.ReadWrite permission on the m365tool mail app, with admin "
                               "consent (see Settings > Email check). Microsoft said: " + _err(j))
        raise RuntimeError("Microsoft 365 sign-in for alert email failed, reconnect the mailbox in Settings: " + _err(j))
    if j.get("refresh_token"):
        _store(j)
    return j["access_token"]


def send(c, subject, body, to, high):
    """Send one plain-text message from the connected mailbox. High importance when asked."""
    msg = {"subject": subject, "body": {"contentType": "Text", "content": body},
           "toRecipients": [{"emailAddress": {"address": a}} for a in to],
           "importance": "high" if high else "normal"}
    code, j = _post("https://graph.microsoft.com/v1.0/me/sendMail", {"message": msg, "saveToSentItems": True},
                    {"Authorization": f"Bearer {access_token(c)}"}, as_json=True)
    if code != 202:
        raise RuntimeError(f"Graph sendMail HTTP {code}: {_err(j)}")


def _graph(method, path, token, data=None):
    req = urllib.request.Request("https://graph.microsoft.com/v1.0" + path, method=method,
                                 data=json.dumps(data).encode() if data is not None else None,
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw.strip()[:1] == b"{" else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"error": raw.decode(errors="replace")[:300]}


def text_html(s):
    import html as _h
    return "<div style=\"font-family:Calibri,Arial,sans-serif;font-size:11pt\">" + \
        "<br>".join(_h.escape(line) for line in s.split("\n")) + "</div>"


def create_draft(c, subject, body, to, attachments=(), reply_to_message_id=None, signature_html="", inline=()):
    """Create a draft in the connected mailbox (never sends). Needs delegated Mail.ReadWrite.
    reply_to_message_id: the Internet Message-ID of a message in that mailbox; the draft then becomes a reply to it
    (same conversation, original quoted underneath). attachments: [(name, content_type, bytes)], 3 MB each at most.
    signature_html: HTML added under the text (already sanitized). inline: [(name, type, bytes, content_id)] images the
    signature shows as cid:content_id (embedded, so they display without "download pictures").
    Returns {"id", "webLink", "as_reply"}."""
    tok = access_token(c, DRAFT_SCOPES)
    draft, as_reply = None, False
    sig = ('<div style="font-family:Calibri,Arial,sans-serif;font-size:11pt"><br>' + signature_html + "</div>") if signature_html else ""
    if reply_to_message_id:
        flt = urllib.parse.quote(f"internetMessageId eq '{reply_to_message_id}'")
        code, j = _graph("GET", f"/me/messages?$filter={flt}&$select=id", tok)
        if code == 200 and j.get("value"):
            code, j = _graph("POST", f'/me/messages/{j["value"][0]["id"]}/createReply', tok, {})
            if code == 201:
                draft, as_reply = j, True
                quoted = (j.get("body") or {}).get("content") or ""
                code, j = _graph("PATCH", f'/me/messages/{draft["id"]}', tok,
                                 {"subject": subject, "toRecipients": [{"emailAddress": {"address": a}} for a in to],
                                  "body": {"contentType": "HTML", "content": text_html(body) + sig + "<br>" + quoted}})
                if code != 200:
                    raise RuntimeError(f"Graph could not fill in the reply draft (HTTP {code}): {_err(j)}")
                draft = j
    if not draft:
        code, j = _graph("POST", "/me/messages", tok,
                         {"subject": subject, "body": {"contentType": "HTML", "content": text_html(body) + sig},
                          "toRecipients": [{"emailAddress": {"address": a}} for a in to if a]})
        if code != 201:
            raise RuntimeError(f"Graph could not create the draft (HTTP {code}): {_err(j)}")
        draft = j
    for name, ctype, data in attachments:
        if len(data) > 3_000_000:
            continue
        code, j = _graph("POST", f'/me/messages/{draft["id"]}/attachments', tok,
                         {"@odata.type": "#microsoft.graph.fileAttachment", "name": name, "contentType": ctype,
                          "contentBytes": base64.b64encode(data).decode()})
        if code != 201:
            raise RuntimeError(f"Draft made, but attaching {name} failed (HTTP {code}): {_err(j)}")
    for name, ctype, data, cid in inline:
        code, j = _graph("POST", f'/me/messages/{draft["id"]}/attachments', tok,
                         {"@odata.type": "#microsoft.graph.fileAttachment", "name": name, "contentType": ctype, "isInline": True,
                          "contentId": cid, "contentBytes": base64.b64encode(data).decode()})
        if code != 201:
            raise RuntimeError(f"Draft made, but the signature logo could not be embedded (HTTP {code}): {_err(j)}")
    return {"id": draft["id"], "webLink": draft.get("webLink"), "as_reply": as_reply}
