#!/usr/bin/env python3
"""Sign-in, first-run setup, users, tenant onboarding. Runs against a throwaway folder and a fake Microsoft: never
touches the real config, database or any tenant.   ../venv/bin/python tests/test_access.py"""
import base64, html, http.client, io, json, os, sys, tempfile, threading, time, unittest, urllib.error, urllib.parse
from http.server import ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TMP = tempfile.mkdtemp(prefix="m365tool-test-")
for d in ("config", "state", "secrets", "raw"):
    os.makedirs(f"{TMP}/{d}")
import m365lib
m365lib.ROOT = TMP
m365lib.ENV_FILE, m365lib.DB_PATH = f"{TMP}/config/tenant.env", f"{TMP}/state/collector.db"
m365lib.RAW_DIR, m365lib.TENANTS_FILE = f"{TMP}/raw/audit", f"{TMP}/config/tenants.json"
import auth as A, onboard as O, users as U, dashboard as D, analyst, findings as F

OWN, CUST = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
CID, RID = "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
OID = lambda n: f"{n:08d}-0000-4000-8000-000000000000"
GOOD = {api: set(p) for api, (_, _, p) in O.APIS.items()}


def jwt(claims):
    return "x." + base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode() + ".x"


class Resp(io.BytesIO):
    status = 200
    headers = {}


class Web:
    """A browser: keeps the session cookie, never follows redirects."""
    def __init__(self):
        self.cookie, self.csrf = None, None

    def req(self, method, path, form=None, origin="http://localhost:8443", host="localhost:8443", csrf=True):
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
        h, body = {"Host": host}, None
        if self.cookie:
            h["Cookie"] = self.cookie
        if method == "POST":
            f = dict(form or {})
            if csrf and self.csrf:
                f["csrf"] = self.csrf
            body = urllib.parse.urlencode(f)
            h["Content-Type"] = "application/x-www-form-urlencoded"
            if origin:
                h["Origin"] = origin
        c.request(method, path, body, h)
        r = c.getresponse()
        text = r.read().decode("utf-8", "replace")
        for k, v in r.getheaders():
            if k.lower() == "set-cookie":
                self.cookie = v.split(";")[0]
        return r.status, r.getheader("Location") or "", text

    def get(self, p, **k):
        return self.req("GET", p, **k)

    def post(self, p, form=None, **k):
        return self.req("POST", p, form, **k)

    def follow(self, r):
        return self.get(r[1])[2] if r[0] == 303 else r[2]


def signed_in(uid):
    w = Web()
    sid = A.new_session({"id": uid}, "test")
    w.cookie, w.csrf = f"{A.COOKIE}={sid}", A.lookup(sid)["csrf"]
    return w


def person(n, name, role=None, **kw):
    PEOPLE[OID(n)] = {"id": OID(n), "displayName": name, "userPrincipalName": f"{name.lower()}@own.test", "accountEnabled": True, "userType": "Member", **kw}
    if role:
        return A.db().execute("INSERT INTO users (tenant_id, object_id, email, name, role) VALUES (?,?,?,?,?)",
                              (OWN, OID(n), f"{name.lower()}@own.test", name, role)).lastrowid, A.db().commit()


PEOPLE = {}


def fake_graph(path, headers=None):
    if path.startswith("/users/"):
        return PEOPLE.get(path[7:].split("?")[0])
    q = urllib.parse.unquote(path).lower()
    return {"value": [u for u in PEOPLE.values() if f"'{u['userPrincipalName']}'" in q]}


class Base(unittest.TestCase):
    def setUp(self):
        c = A.db()
        c.executescript("DELETE FROM users; DELETE FROM sessions; DELETE FROM setup; DELETE FROM emergency;")
        c.commit()
        PEOPLE.clear()
        for f in ("tenants.json", "reader.env"):
            if os.path.exists(f"{TMP}/config/{f}"):
                os.remove(f"{TMP}/config/{f}")
        p = mock.patch.object(U, "_graph", fake_graph)
        p.start()
        self.addCleanup(p.stop)

    def last_audit(self):
        r = A.db().execute("SELECT action, detail FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        return r["action"], r["detail"]


class Setup(Base):
    def sign_in(self, w, where, oid=OID(1), tid=OWN, **over):
        """Play Microsoft's part for the sign-in address the server produced."""
        q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(where).query).items()}
        cl = {"iss": f"https://login.microsoftonline.com/{tid}/v2.0", "aud": q["client_id"], "tid": tid, "nonce": q["nonce"], "oid": oid,
              "exp": time.time() + 600, "iat": time.time(), "preferred_username": "first@own.test", "name": "First", **over}
        with mock.patch.object(A, "_assertion", lambda c, a: "x"), \
                mock.patch("auth.urllib.request.urlopen", lambda *a, **k: Resp(json.dumps({"id_token": jwt(cl)}).encode())):
            return w.get("/auth/callback?" + urllib.parse.urlencode({"code": "c", "state": q["state"]}))

    def form(self, code, **k):
        return {"code": code, "tenant": OWN, "cid": CID, **k}

    def post(self, w, f, **k):
        with mock.patch.object(O, "resolve", lambda t: (OWN, t)):
            return w.post("/setup", f, **k)

    def test_whole_first_run(self):
        w = Web()
        self.assertEqual(w.get("/")[0:2], (303, "/login?next=%2F"))
        self.assertEqual(w.get("/login")[1], "/setup")
        self.assertIn("Set up m365tool", w.get("/setup")[2])
        code = A.new_setup_code()
        st, where, _ = self.post(w, self.form(code.lower().replace("-", " ")))
        self.assertEqual(st, 303)
        self.assertTrue(where.startswith(f"https://login.microsoftonline.com/{OWN}/oauth2/v2.0/authorize?"))
        self.assertTrue(A.needs_setup(), "a code alone must not create an admin")
        self.assertEqual(self.sign_in(w, where)[0:2], (303, "/settings/users"))
        self.assertEqual(w.get("/settings/users")[0], 200)
        self.assertFalse(A.needs_setup())
        # closed for good: page, form and new codes
        self.assertEqual(Web().get("/setup")[1], "/login")
        self.assertEqual(self.post(Web(), self.form(code))[1], "/login")
        self.assertEqual(Web().get("/setup/cert")[1], "/login")
        with self.assertRaises(ValueError):
            A.new_setup_code()

    def test_bad_codes(self):
        st, _, t = self.post(Web(), self.form("AAAA-BBBB-CCCC-DDDD"))
        self.assertEqual(st, 403)
        code = A.new_setup_code()
        for _ in range(A.SETUP_TRIES):
            self.assertIn("not right", self.post(Web(), self.form("AAAA-BBBB-CCCC-DDDD"))[2])
        self.assertEqual(self.post(Web(), self.form(code))[0], 403, "ten wrong tries void the right code too")
        code = A.new_setup_code()
        A.db().execute("UPDATE setup SET expires=1")
        A.db().commit()
        self.assertEqual(self.post(Web(), self.form(code))[0], 403)

    def test_other_site_and_old_code(self):
        code = A.new_setup_code()
        self.assertEqual(self.post(Web(), self.form(code), origin="https://evil.example")[0], 403)
        self.assertEqual(self.post(Web(), self.form(code), origin=None)[0], 403)
        new = A.new_setup_code()
        self.assertEqual(self.post(Web(), self.form(code))[0], 403)
        self.assertEqual(self.post(Web(), self.form(new))[0], 303)

    def test_two_people_race(self):
        code, a, b = A.new_setup_code(), Web(), Web()
        wa, wb = self.post(a, self.form(code))[1], self.post(b, self.form(code))[1]
        self.assertEqual(self.sign_in(a, wa)[0], 303)
        self.assertEqual(self.sign_in(b, wb, oid=OID(2))[0], 403)
        self.assertEqual(A.db().execute("SELECT COUNT(*) FROM users").fetchone()[0], 1)

    def test_wrong_tenant_token(self):
        w = Web()
        where = self.post(w, self.form(A.new_setup_code()))[1]
        self.assertEqual(self.sign_in(w, where, iss=f"https://login.microsoftonline.com/{CUST}/v2.0")[0], 403)
        self.assertTrue(A.needs_setup())

    def test_normal_sign_in_still_needs_the_list(self):
        person(9, "Boss", "admin")
        A.save_conf({"TENANT_ID": OWN, "CLIENT_ID": CID})
        w = Web()
        self.assertEqual(self.sign_in(w, A.start("/"), oid=OID(5))[0], 403)
        self.assertEqual(self.sign_in(w, A.start("/findings"), oid=OID(9))[1], "/findings")


class Users(Base):
    def setUp(self):
        super().setUp()
        self.boss, self.tech = person(1, "Boss", "admin")[0], person(2, "Tech", "tech")[0]
        self.w, self.t = signed_in(self.boss), signed_in(self.tech)
        A.save_conf({"TENANT_ID": OWN, "CLIENT_ID": CID})

    def role(self, uid):
        r = A.db().execute("SELECT role FROM users WHERE id=?", (uid,)).fetchone()
        return r and r[0]

    def test_tech_and_strangers_are_kept_out(self):
        tid = CUST
        O.save(CUST, state="pending", client_id=RID, nonce="n", typed="c.test")
        gets = ["/settings", "/settings/users", f"/settings/users/{self.boss}/remove", "/settings/tenants", f"/settings/tenants/{tid}",
                "/settings/tenants/callback?state=x", "/settings/tenants/cert", "/settings/oauth/callback", "/settings/emailcheck/logo-image"]
        posts = ["/settings/users/add"] + [f"/settings/users/{self.boss}/{x}" for x in ("role", "remove", "end")] + \
                ["/settings/tenants/app", "/settings/tenants/add", "/settings/email", "/settings/sophos"] + \
                [f"/settings/tenants/{tid}/{x}" for x in ("check", "start", "option", "disconnect", "forget")]
        for p in gets:
            self.assertEqual(self.t.get(p)[0], 403, p)
            self.assertIn("/login", Web().get(p)[1], p)
        for p in posts:
            self.assertEqual(self.t.post(p, {"role": "admin"})[0], 403, p)
            self.assertEqual(Web().post(p, {"role": "admin"})[0], 403, p)
        self.assertEqual((self.role(self.boss), self.role(self.tech)), ("admin", "tech"))
        self.assertIn(CUST, m365lib.customer_tenants())

    def test_every_page_needs_a_session(self):
        for rx, _ in D.ROUTES:
            p = rx.pattern.rstrip("$").replace("([0-9a-f-]{36})", CUST)
            p = p.split("(")[0] + ("1" if "(" in p else "")
            st, loc, _ = Web().get(p)
            self.assertEqual((st, loc.startswith("/login")), (303, True), p)

    def test_forged_forms(self):
        f = {"role": "admin"}
        P = f"/settings/users/{self.tech}/role"
        self.assertEqual(self.w.post(P, f, origin="https://evil.example")[0], 403)
        self.w.post(P, f, csrf=False)
        self.w.post(P, {**f, "csrf": self.t.csrf}, csrf=False)
        self.assertEqual(self.role(self.tech), "tech")
        self.w.post(P, f)
        self.assertEqual(self.role(self.tech), "admin")

    def test_add(self):
        person(3, "Newbie")
        person(4, "Off", accountEnabled=False)
        person(5, "Visitor", userType="Guest")
        P = "/settings/users/add"
        self.assertIn("Add</button>", self.w.get("/settings/users?q=newbie@own.test")[2])
        self.assertIn("is now Tech", self.w.follow(self.w.post(P, {"oid": OID(3), "role": "tech"})))
        self.assertEqual(self.last_audit()[0], "user.add")
        for oid, role in ((OID(3), "admin"), (OID(4), "tech"), (OID(5), "tech"), (OID(77), "tech"), ("x' or 1", "tech"), (OID(1), "viewer")):
            self.assertIn("msg bad", self.w.follow(self.w.post(P, {"oid": oid, "role": role})), (oid, role))
        self.assertEqual(A.db().execute("SELECT COUNT(*) FROM users").fetchone()[0], 3)

    def test_names_are_escaped(self):
        person(3, "<script>x</script>")
        self.assertNotIn("<script>x", self.w.get("/settings/users?q=" + urllib.parse.quote("<script>x</script>@own.test"))[2])

    def test_demote_and_remove_take_effect_at_once(self):
        two = person(3, "Second", "admin")[0]
        w2 = signed_in(two)
        self.assertEqual(w2.get("/settings/users")[0], 200)
        self.w.post(f"/settings/users/{two}/role", {"role": "tech"})
        self.assertEqual(w2.get("/settings/users")[0], 403)
        self.w.post(f"/settings/users/{two}/remove")
        self.assertIn("/login", w2.get("/about")[1])
        again = person(4, "Later", "admin")[0]
        self.assertIn("/login", w2.get("/about")[1], f"old cookie must not work for the new user (row {again}, was {two})")

    def test_not_yourself_and_not_the_last_admin(self):
        for x in ("role", "remove", "end"):
            self.assertIn("own access", self.w.follow(self.w.post(f"/settings/users/{self.boss}/{x}", {"role": "tech"})))
        with self.assertRaises(U.Problem):
            U.remove(self.boss, email="shell")
        with self.assertRaises(U.Problem):
            U.set_role(self.boss, "tech", email="shell")
        self.assertEqual(self.role(self.boss), "admin")
        self.assertEqual(self.w.get("/settings/users")[0], 200, "a refused removal must not sign anyone out")


class FakeMs:
    """Microsoft for the onboarding calls."""
    def __init__(self, granted=None, roles=(), premium=True, consented=True, feeds="ok", org=CUST):
        self.g, self.roles, self.premium, self.consented, self.feeds, self.org, self.posts = granted or GOOD, roles, premium, consented, feeds, org, []

    def err(self, url, code, body):
        raise urllib.error.HTTPError(url, code, "x", {}, io.BytesIO(json.dumps(body).encode()))

    def urlopen(self, req, timeout=None):
        url, method = (req, "GET") if isinstance(req, str) else (req.full_url, req.get_method())
        if "/oauth2/v2.0/token" in url:
            if not self.consented:
                self.err(url, 400, {"error_description": "AADSTS700016: Application was not found in the directory"})
            scope = urllib.parse.parse_qs(req.data.decode())["scope"][0]
            api = next(a for a, v in O.APIS.items() if v[0] == scope)
            return Resp(json.dumps({"access_token": jwt({"roles": sorted(self.g.get(api, ()))}), "expires_in": 3599}).encode())
        if method != "GET":
            self.posts.append(url)
            if self.feeds != "ok":
                self.err(url, 400, {"error": {"code": self.feeds}})
            return Resp(b"{}")
        if url.endswith("/organization"):
            return Resp(json.dumps({"value": [{"id": self.org, "displayName": "Cust & Co", "verifiedDomains": [{"name": "cust.onmicrosoft.com", "isInitial": True}]}]}).encode())
        if "transitiveMemberOf" in url:
            return Resp(json.dumps({"value": [{"@odata.type": "#microsoft.graph.directoryRole", "displayName": r} for r in self.roles]}).encode())
        if "servicePrincipals(" in url:
            return Resp(json.dumps({"id": OID(8)}).encode())
        if "signIns" in url:
            if not self.premium:
                self.err(url, 403, {"error": {"code": "Authentication_RequestFromNonPremiumTenantOrB2CTenant", "message": "no premium license"}})
            return Resp(b'{"value":[]}')
        raise AssertionError("unexpected call " + url)


class Tenants(Base):
    def setUp(self):
        super().setUp()
        self.boss = person(1, "Boss", "admin")[0]
        self.w = signed_in(self.boss)
        O.make_cert()

    def ms(self, **k):
        m = FakeMs(**k)
        for p in (mock.patch("urllib.request.urlopen", m.urlopen),):
            p.start()
            self.addCleanup(p.stop)
        return m

    def add(self):
        self.assertIn("connect customers now", self.w.follow(self.w.post("/settings/tenants/app", {"cid": RID})))
        with mock.patch.object(O, "resolve", lambda t: (CUST, t)):
            st, loc, _ = self.w.post("/settings/tenants/add", {"who": "cust.test"})
        self.assertEqual(loc, f"/settings/tenants/{CUST}")
        return loc

    def state(self):
        return m365lib.customer_tenants()[CUST]

    def test_whole_wizard(self):
        T, ms = self.add(), self.ms()
        self.assertEqual(m365lib.load_tenants(), [])
        page = self.w.get(T)[2]
        self.assertIn("Check the connection first", page)
        self.assertIn(f"login.microsoftonline.com/{CUST}/adminconsent", page)
        self.assertIn("Check the connection first", self.w.follow(self.w.post(T + "/start", {"agree": "1"})))
        self.assertIn("no write permission", self.w.follow(self.w.post(T + "/check")))
        self.assertIn("Cust &amp; Co", self.w.get(T)[2])
        self.assertEqual(ms.posts, [], "checking must only read")
        self.assertIn("Tick the box", self.w.follow(self.w.post(T + "/start")))
        self.assertEqual(self.state()["state"], "pending")
        self.assertIn("is connected", self.w.follow(self.w.post(T + "/start", {"agree": "1"})))
        self.assertEqual(len(ms.posts), 4)
        self.assertTrue(all("/activity/feed/subscriptions/start?" in p for p in ms.posts))
        t, = m365lib.load_tenants()
        self.assertEqual((t["tenant_id"], t["client_id"], t["exchange"], t["ai"], t["premium"]), (CUST, RID, False, False, True))
        self.assertFalse(m365lib.ai_allowed(CUST))
        self.w.post(T + "/option", {"name": "ai", "value": "1"})
        self.w.post(T + "/option", {"name": "state", "value": "1"})
        self.assertTrue(m365lib.ai_allowed(CUST))
        self.w.post(T + "/disconnect")
        self.assertEqual((m365lib.load_tenants(), self.state()["ai"]), ([], False))
        self.assertIn("msg bad", self.w.follow(self.w.post(T + "/forget")))
        self.assertEqual(oct(os.stat(m365lib.TENANTS_FILE).st_mode & 0o777), "0o600")

    def test_renamed_later(self):
        self.ms()
        self.add()
        O.save(CUST, state="active", name="Old Name", domains=["cust.test"], checked="2026-01-01T10:00:00")
        c = m365lib.db()
        def snap(at, name, ok=1):
            c.execute("INSERT OR REPLACE INTO snapshots VALUES (?,?,?,?,?)", (CUST, "organization", at, ok, json.dumps(
                [{"displayName": name, "verifiedDomains": [{"name": "cust.test"}, {"name": "new.test"}]}])))
            c.commit()
        try:
            for at, name, ok, want in (("2026-01-01T09:00:00", "Older read", 1, "Old Name"), ("2026-01-01T11:00:00", "Failed", 0, "Old Name"),
                                       ("2026-01-01T11:00:00", "New <Name>", 1, "New <Name>")):
                snap(at, name, ok)
                page = self.w.get("/settings/tenants")[2]
                self.assertIn(html.escape(want), page)
                self.assertEqual(self.state()["name"], want)
            self.assertNotIn("Old Name", page)
            self.assertIn("new.test", page)
            self.assertEqual(self.state()["checked"], "2026-01-01T10:00:00")
        finally:
            c.execute("DELETE FROM snapshots WHERE tenant_id=? AND kind='organization'", (CUST,))
            c.commit()

    def refused(self, words, **k):
        T = self.add()
        ms = self.ms(**k)
        self.assertIn(words, self.w.follow(self.w.post(T + "/check")))
        self.w.post(T + "/start", {"agree": "1"})
        self.assertEqual((self.state()["state"], m365lib.load_tenants(), ms.posts), ("pending", [], []))

    def test_write_permission_is_refused(self):
        self.refused("Mail.ReadWrite", granted={**GOOD, "Microsoft Graph": GOOD["Microsoft Graph"] | {"Mail.ReadWrite"}})

    def test_admin_role_is_refused(self):
        self.refused("Exchange Administrator", roles=("Exchange Administrator",))

    def test_missing_permission(self):
        self.refused("ActivityFeed.Read", granted={**GOOD, "Office 365 Management APIs": set()})

    def test_not_approved(self):
        self.refused("Not approved yet", consented=False)

    def test_wrong_organization(self):
        self.refused("could not be read yet", org=OWN)

    def test_permission_added_after_the_check(self):
        T = self.add()
        self.ms()
        self.w.post(T + "/check")
        self.ms(granted={**GOOD, "Microsoft Graph": GOOD["Microsoft Graph"] | {"User.ReadWrite.All"}})
        self.w.post(T + "/start", {"agree": "1"})
        self.assertEqual(self.state()["state"], "pending")

    def test_unsafe_later_stops_collection(self):
        T = self.add()
        self.ms()
        self.w.post(T + "/check")
        self.w.post(T + "/start", {"agree": "1"})
        self.assertEqual(len(m365lib.load_tenants()), 1)
        self.ms(roles=("Global Administrator",))
        self.w.post(T + "/check")
        self.assertEqual((m365lib.load_tenants(), self.state()["state"]), ([], "off"))

    def test_audit_off_does_not_start(self):
        T = self.add()
        self.ms(feeds="AF20023")
        self.w.post(T + "/check")
        self.assertIn("Auditing is not on", self.w.follow(self.w.post(T + "/start", {"agree": "1"})))
        self.assertEqual(self.state()["state"], "pending")

    def test_callback(self):
        T = self.add()
        self.ms()
        st = f"{CUST}.{self.state()['nonce']}"
        cb = lambda **q: self.w.follow(self.w.get("/settings/tenants/callback?" + urllib.parse.urlencode(q)))
        self.assertIn("did not start here", cb(state=f"{CUST}.wrong", tenant=CUST, admin_consent="True"))
        self.assertIn("did not start here", cb(state="", tenant=CUST))
        self.assertIn("different tenant", cb(state=st, tenant=OWN, admin_consent="True"))
        self.assertIn("denied it", cb(state=st, error="access_denied", error_description="denied it"))
        self.assertNotIn("checked", self.state())
        self.assertIn("no write permission", cb(state=st, tenant=CUST, admin_consent="True"))

    def test_bad_input(self):
        for v in ("", "nodot", "../x.com", "a.com/x", "a b.com", "http://x.com", "x.com?y"):
            with self.assertRaises(O.Problem, msg=v):
                O.resolve(v)
        with self.assertRaises(O.Problem):
            O.save_reader("nope")

    def test_no_ai_call_without_agreement(self):
        O.save(CUST, state="active", client_id=RID, exchange=False, ai=False, premium=True)
        f = {"key": "k", "sev": "High", "evidence": []}
        with mock.patch.object(analyst, "compose", lambda *a, **k: (f, "text", mock.Mock(reverse_map=lambda: {}))), \
                mock.patch.object(analyst, "conf", lambda: {"AI_ENABLED": "1", "AI_DAILY_MAX_CALLS": "25"}), \
                mock.patch.object(analyst, "call_claude", side_effect=AssertionError("sent")) as call:
            c = m365lib.db()
            self.assertIsNone(analyst.analyze(c, CUST, "k", force=True))
            call.assert_not_called()

    def test_no_p1_gives_no_false_mfa_alarm(self):
        c = m365lib.db()
        now = m365lib.iso(m365lib.utcnow())
        u = [{"id": OID(1), "displayName": "A", "userPrincipalName": "a@c.test", "accountEnabled": True, "userType": "Member", "assignedLicenses": [{"skuId": "s"}]}]
        r = [{"displayName": "Global Administrator", "members": [{"id": OID(1)}]}]
        put = lambda k, d, ok=1: c.execute("INSERT OR REPLACE INTO snapshots VALUES (?,?,?,?,?)", (CUST, k, now + str(time.time()), ok, json.dumps(d)))
        put("users", u), put("roles", r), put("mfa", "not available", 0)
        c.execute("INSERT OR REPLACE INTO tenants VALUES (?,?,?)", (CUST, "Cust", now))
        c.commit()
        F.use(lambda: c)
        keys = {f["key"] for f in F.findings(CUST)}
        self.assertTrue("mfa_unknown" in keys and not keys & {"admins_nomfa", "nomfa", "stale"}, keys)
        F.use(D.con)
        self.assertTrue(">Unknown<" in self.w.get(f"/t/{CUST}/users")[2])
        F.use(lambda: c)
        put("mfa", [{"id": OID(1), "isMfaRegistered": False}])
        c.commit()
        self.assertIn("admins_nomfa", {f["key"] for f in F.findings(CUST)})
        c.execute("UPDATE snapshots SET ok=0 WHERE kind='mfa'")      # one failed read keeps the last good report
        c.commit()
        self.assertIn("admins_nomfa", {f["key"] for f in F.findings(CUST)})
        F.use(D.con)


def main():
    """Start the dashboard on a free port, run the calling file's tests, remove the throwaway folder."""
    global PORT
    m365lib.db().close()
    A.save_conf({"TENANT_ID": OWN, "CLIENT_ID": CID})
    O.make_cert(f"{TMP}/secrets/console-app.key", f"{TMP}/secrets/console-app.crt", "test")
    D.Handler.log_message = lambda *a: None
    srv = ThreadingHTTPServer(("127.0.0.1", 0), D.Handler)
    PORT = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = unittest.main(module="__main__", verbosity=1, exit=False).result
    finally:
        import shutil
        shutil.rmtree(TMP, ignore_errors=True)
    sys.exit(not r.wasSuccessful())


if __name__ == "__main__":
    main()
