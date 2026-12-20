#!/usr/bin/env python3
"""Read-only test pull: cert sign-in, then GET-only calls. Prints counts, not personal data."""
import base64, hashlib, json, subprocess, time, uuid, urllib.request, urllib.parse, urllib.error

env = dict(l.strip().split("=", 1) for l in open("/srv/m365tool/config/tenant.env") if "=" in l)
TID, CID, KEY, CRT = env["TENANT_ID"], env["CLIENT_ID"], env["CERT_KEY"], env["CERT_CRT"]

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

der = subprocess.run(["openssl", "x509", "-in", CRT, "-outform", "DER"], capture_output=True, check=True).stdout
x5t = b64u(hashlib.sha1(der).digest())
TOKEN_URL = f"https://login.microsoftonline.com/{TID}/oauth2/v2.0/token"

def assertion():
    now = int(time.time())
    h = b64u(json.dumps({"alg": "RS256", "typ": "JWT", "x5t": x5t}).encode())
    p = b64u(json.dumps({"aud": TOKEN_URL, "iss": CID, "sub": CID, "jti": str(uuid.uuid4()),
                         "nbf": now - 60, "exp": now + 600}).encode())
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", KEY], input=f"{h}.{p}".encode(),
                         capture_output=True, check=True).stdout
    return f"{h}.{p}.{b64u(sig)}"

def token(scope):
    data = urllib.parse.urlencode({"client_id": CID, "scope": scope, "grant_type": "client_credentials",
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": assertion()}).encode()
    with urllib.request.urlopen(urllib.request.Request(TOKEN_URL, data=data), timeout=30) as r:
        t = json.load(r)["access_token"]
    claims = json.loads(base64.urlsafe_b64decode(t.split(".")[1] + "=="))
    return t, claims.get("roles", [])

def get(tok, url):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {tok}", "ConsistencyLevel": "eventual"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")
        try: msg = json.loads(body).get("error", {})
        except Exception: msg = body[:200]
        if isinstance(msg, dict): msg = f'{msg.get("code")}: {str(msg.get("message"))[:160]}'
        return e.code, msg

G = "https://graph.microsoft.com/v1.0"
tok, roles = token("https://graph.microsoft.com/.default")
print("GRAPH TOKEN OK; roles granted:", ", ".join(sorted(roles)))

checks = [
    ("Organization", f"{G}/organization?$select=displayName,verifiedDomains", lambda d: f'name={d["value"][0]["displayName"]}, domains={len(d["value"][0]["verifiedDomains"])}'),
    ("Users", f"{G}/users/$count", None),
    ("Groups", f"{G}/groups/$count", None),
    ("Licenses (SKUs)", f"{G}/subscribedSkus?$select=skuPartNumber,consumedUnits", lambda d: ", ".join(f'{s["skuPartNumber"]}({s["consumedUnits"]})' for s in d["value"])),
    ("Directory roles active", f"{G}/directoryRoles?$select=displayName", lambda d: str(len(d["value"]))),
    ("Conditional Access policies", f"{G}/identity/conditionalAccess/policies?$select=displayName,state", lambda d: f'{len(d["value"])} ({", ".join(sorted(set(p["state"] for p in d["value"]))) or "none"})'),
    ("Directory audit (last 1)", f"{G}/auditLogs/directoryAudits?$top=1&$select=activityDateTime,activityDisplayName", lambda d: d["value"][0]["activityDateTime"] if d["value"] else "none"),
    ("Sign-ins (last 1)", f"{G}/auditLogs/signIns?$top=1&$select=createdDateTime", lambda d: d["value"][0]["createdDateTime"] if d["value"] else "none"),
    ("MFA registration report", f"{G}/reports/authenticationMethods/userRegistrationDetails?$top=999&$select=isMfaRegistered", lambda d: f'{sum(1 for u in d["value"] if u["isMfaRegistered"])}/{len(d["value"])} MFA registered'),
    ("Secure Score", f"{G}/security/secureScores?$top=1&$select=currentScore,maxScore,createdDateTime", lambda d: f'{d["value"][0]["currentScore"]:.1f}/{d["value"][0]["maxScore"]:.1f} on {d["value"][0]["createdDateTime"][:10]}' if d["value"] else "none"),
    ("Security alerts (v2)", f"{G}/security/alerts_v2?$top=50&$select=severity,status", lambda d: f'{len(d["value"])} returned'),
]
for name, url, fmt in checks:
    st, d = get(tok, url)
    if st == 200:
        out = str(d) if fmt is None else fmt(d)
        print(f"PASS  {name}: {out}")
    else:
        print(f"FAIL  {name}: HTTP {st} {d}")

mtok, mroles = token("https://manage.office.com/.default")
print("MGMT API TOKEN OK; roles granted:", ", ".join(sorted(mroles)))
st, d = get(mtok, f"https://manage.office.com/api/v1.0/{TID}/activity/feed/subscriptions/list")
print(("PASS" if st == 200 else "FAIL") + "  Audit feed subscriptions:", d if st != 200 else (", ".join(f'{s["contentType"]}={s["status"]}' for s in d) or "none started yet"))
