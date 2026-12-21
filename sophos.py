#!/usr/bin/env python3
"""Sophos Central API client. READ-ONLY by construction: apart from the sign-in itself (a POST to Sophos's token
service, which changes nothing), the only request this module can send is GET.

Uses one API credential (client ID + secret) created in Sophos Central with the role "Service Principal ReadOnly".
A partner (MSP) credential reaches every customer the partner manages; a customer credential reaches one.
The secret lives in config/alerts.env (encrypted disk, mode 600) like the other secrets and is never shown again.

  sophos.py test      sign in and list what the credential can see
"""
import json, os, sys, time, urllib.error, urllib.parse, urllib.request
import settings as ST
from m365lib import ROOT, iso, utcnow

TOKEN_URL = "https://id.sophos.com/api/v2/oauth2/token"
GLOBAL = "https://api.central.sophos.com"
STATUS_FILE = f"{ROOT}/state/sophos_status.json"
_tok = {"value": None, "exp": 0, "cid": None}


class SophosError(Exception):
    pass


def creds(c=None):
    c = c or ST.load()
    return (c.get("SOPHOS_CLIENT_ID") or "").strip(), (c.get("SOPHOS_CLIENT_SECRET") or "").strip()


def configured(c=None):
    cid, sec = creds(c)
    return bool(cid and sec)


def _read(req, timeout=30):
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as ex:
        body = ex.read().decode("utf-8", "replace")[:400]
        try:
            j = json.loads(body)
            body = j.get("message") or j.get("error_description") or j.get("error") or body
        except ValueError:
            pass
        raise SophosError(f"Sophos answered {ex.code}: {body}") from None
    except urllib.error.URLError as ex:
        raise SophosError(f"Could not reach Sophos: {ex.reason}") from None


def token(c=None):
    cid, sec = creds(c)
    if not (cid and sec):
        raise SophosError("No Sophos API credential saved yet.")
    if _tok["value"] and _tok["cid"] == cid and time.time() < _tok["exp"] - 120:
        return _tok["value"]
    data = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": cid, "client_secret": sec,
                                   "scope": "token"}).encode()
    j = _read(urllib.request.Request(TOKEN_URL, data=data, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"}))
    if not j.get("access_token"):
        raise SophosError("Sophos did not return a token: " + str(j.get("errorCode") or j.get("message") or "no reason given"))
    _tok.update(value=j["access_token"], exp=time.time() + int(j.get("expires_in") or 3600), cid=cid)
    return _tok["value"]


def get(url, params=None, headers=None, c=None):
    """The only data call: GET. There is deliberately no post/put/patch/delete here."""
    if params:
        url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
    h = {"Authorization": "Bearer " + token(c), "Accept": "application/json"}
    h.update(headers or {})
    return _read(urllib.request.Request(url, headers=h, method="GET"))


def whoami(c=None):
    return get(GLOBAL + "/whoami/v1", c=c)


def partner_tenants(pid, c=None):
    out, page = [], 1
    while True:
        j = get(GLOBAL + "/partner/v1/tenants", {"page": page, "pageSize": 100, "pageTotal": "true"},
                {"X-Partner-ID": pid}, c=c)
        out += j.get("items") or []
        total = (j.get("pages") or {}).get("total") or 1
        if page >= total or page >= 50:
            return out
        page += 1


def test(c=None):
    """Sign in, see who the credential is and what it reaches. Saves the result (no secrets) for the Settings page."""
    st = {"tested": iso(utcnow()), "ok": False}
    try:
        w = whoami(c)
        st.update(kind=w.get("idType"), id=w.get("id"))
        if w.get("idType") == "partner":
            ts = partner_tenants(w["id"], c)
            st["tenants"] = sorted(({"id": t.get("id"), "name": t.get("name"), "region": t.get("dataRegion"),
                                     "api": t.get("apiHost"), "status": t.get("status")} for t in ts),
                                   key=lambda t: (t["name"] or "").lower())
        elif w.get("idType") == "tenant":
            st["tenants"] = [{"id": w.get("id"), "name": "(this customer)", "api": (w.get("apiHosts") or {}).get("dataRegion")}]
        st["ok"] = True
    except SophosError as ex:
        st["error"] = str(ex)
    save_status(st)
    return st


def save_status(st):
    tmp = STATUS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATUS_FILE)


def status():
    try:
        return json.load(open(STATUS_FILE, encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def forget():
    _tok.update(value=None, exp=0, cid=None)
    try:
        os.remove(STATUS_FILE)
    except OSError:
        pass


if __name__ == "__main__":
    r = test()
    print(json.dumps({k: v for k, v in r.items() if k != "tenants"}, indent=1),
          f'\n{len(r.get("tenants") or [])} customer(s):', ", ".join(t["name"] or "?" for t in (r.get("tenants") or [])[:50]))
    sys.exit(0 if r["ok"] else 1)
