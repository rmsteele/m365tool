#!/usr/bin/env python3
"""Questions in plain English: what leaves, what comes back. No real AI call.   ../venv/bin/python tests/test_ask.py"""
import html, json, os, re, sys, unittest, urllib.parse
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_access as TA
import test_history as TH
import m365lib as M, analyst as AN, ask as Q, search as S
D, A, ONE, TWO = TA.D, TA.A, TH.ONE, TH.TWO
ANSWER = dict(can_answer=True, kind="mailbox", report="", find="", who="", obj="", by="", customer="", start="", end="", order="newest", reading="Looking.")


class FakeAI:
    """Stands in for the Anthropic client: records each request and gives the next answer."""
    def __init__(self):
        self.sent, self.answer = [], dict(ANSWER)
        self.messages = NS(create=self.create)
        self.beta = NS(messages=NS(create=self.create))

    def create(self, **k):
        self.sent.append(k)
        if isinstance(self.answer, Exception):
            raise self.answer
        return NS(stop_reason="end_turn", content=[NS(type="text", text=json.dumps(self.answer))], usage=NS(input_tokens=10, output_tokens=5), model="m")


class Base(TH.Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.allowed = {ONE, TWO}
        cls.keep = (AN.CLIENT, AN.conf, Q.ai_allowed, D.ai_allowed)
        Q.ai_allowed = D.ai_allowed = lambda t: t in cls.allowed
        AN.conf = lambda: {"AI_ENABLED": "1", "AI_MODEL": "claude-opus-5-5", "AI_EFFORT": "medium", "ANTHROPIC_API_KEY": "", "AI_ASK_DAILY_MAX": cls.cap}
        cls.cap = "100"
        c = A.db()
        c.execute("INSERT OR IGNORE INTO users (id, tenant_id, object_id, email, name, role, added) VALUES (901,'x','ask901','t@one.test','T','admin','2026-12-01')")
        c.execute("INSERT OR IGNORE INTO users (id, tenant_id, object_id, email, name, role, added) VALUES (902,'x','ask902','u@one.test','U','tech','2026-12-01')")
        c.commit()

    @classmethod
    def tearDownClass(cls):
        AN.CLIENT, AN.conf, Q.ai_allowed, D.ai_allowed = cls.keep
        super().tearDownClass()

    def setUp(self):
        AN.CLIENT = self.ai = FakeAI()
        type(self).allowed, type(self).cap = {ONE, TWO}, "100"

    def mask(self, q, tid=None):
        m = Q.mask(q, Q.Known(self.c, tid))
        self.assertEqual(Q.unsafe(m.question), [], (q, m.question))
        return m

    def say(self, **k):
        self.ai.answer = {**ANSWER, **k}

    def text(self):
        return json.dumps(self.ai.sent[-1]["messages"])


class Masking(Base):
    def test_known_names(self):
        m = self.mask("Was Jane Doe ever in billing@one.test's mailbox at One & Co?")
        self.assertEqual(m.question, "Was name-1 ever in name-2 mailbox at name-3?")
        self.assertEqual(list(m.map.values()), ["Jane Doe", "billing@one.test", "One & Co"])
        self.assertEqual(m.customer, {"name-3": ONE})

    def test_names_nobody_knows(self):
        for q, secret in (("did Zbigniew Kowalczyk sign in from 203.0.113.9", "zbigniew kowalczyk 203"), ("who opened Project Falcon budget.xlsx", "falcon budget"),
                          ("mail from evil-site.example to josé.núñez@x.test", "evil example josé núñez x.test"), ('files called "the secret plan"', "secret plan"),
                          ("何 did 山田太郎 do", "山田太郎"), ("account 5551234567", "5551234567"), ("https://one.sharepoint.com/sites/Merger", "merger sharepoint.com"),
                          ("is jane_doe-smith@one.test blocked", "jane smith one.test"), ("2001:db8::1 sign ins", "2001 db8"), ("O'Brien's password", "brien"),
                          ("user a1b2c3d4-0000-4000-8000-00000000beef", "a1b2c3d4 beef"), ("what about K. Mueller-Lüdenscheidt", "mueller lüdenscheidt"),
                          ("did ZBIGNIEW delete it", "zbigniew"), ("name-9 Zorro name-1", "zorro")):
            out = self.mask(q).question.lower()
            for w in secret.split():
                self.assertNotIn(w, out, q)

    def test_first_names_that_are_words(self):
        TH.people(self.c, TWO, [("d0000000-0000-4000-8000-000000000000", "april@two.test", "April Jordan"), ("e0000000-0000-4000-8000-000000000000", "help@two.test", "Help")])
        TH.H.index(self.c)
        self.assertNotIn("april", self.mask("did april sign in").question.lower())
        self.assertNotIn("jordan", self.mask("remove jordan today").question.lower())
        self.assertEqual(self.mask("sign ins from Jordan since April").question, "sign ins from Jordan since April")
        self.assertEqual(self.mask("can you help me").question, "can you help me")

    def test_meaning_survives(self):
        for q in ("which users dont have mfa", "who hasnt signed in since christmas", "Who isn't licensed?", "failed sign ins from Russia on 12/24", "deleted files in the last 30 days"):
            self.assertEqual(self.mask(q).question, q)
        m = self.mask("any emials about forwading")
        self.assertEqual((m.question, m.map), ("any emails about forwarding", {}))

    def test_second_check(self):
        for bad in ("was Jane here", "name-1 x@y.z", "10.0.0.1", "name-123456 zed", "12345678"):
            self.assertTrue(Q.unsafe(bad), bad)


class Asking(Base):
    def ask(self, q, tid=None, user=901):
        D.LOCAL.sess = {"id": user, "role": "admin" if user == 901 else "tech"}
        try:
            return S.ask_post({"q": q, "tenant": tid or ""})
        finally:
            self.sess, D.LOCAL.sess = D.LOCAL.sess, None

    def params(self, where):
        u = urllib.parse.urlsplit(where)
        return u.path, dict(urllib.parse.parse_qsl(u.query))

    def test_round_trip(self):
        self.say(who="name-1", obj="name-2", reading="When name-1 lost name-2.")
        path, p = self.params(self.ask("Was Jane Doe ever in the billing@one.test mailbox?"))
        self.assertEqual((path, p["kind"], p["who"], p["obj"]), ("/search", "mailbox", "Jane Doe", "billing@one.test"))
        for s in ("jane", "one.test"):
            self.assertNotIn(s, self.text().lower())
        self.assertNotIn("jane", json.dumps(self.ai.sent[-1]["system"]).lower())
        out = self.shown(None, p)
        self.assertIn("had Full Access on billing@one.test until", out)
        self.assertIn("Looked up: When Jane Doe lost billing@one.test.", out)

    def shown(self, tid, p):
        D.LOCAL.sess = {**self.sess, "email": "t", "name": "T", "csrf": "c"}
        try:
            return self.page(tid, **p)
        finally:
            D.LOCAL.sess = None

    def test_customer_and_dates(self):
        self.say(kind="group", customer="name-1", start="2026-12-25", end="2026-12-24", order="oldest")
        path, p = self.params(self.ask("who joined groups at One & Co"))
        self.assertEqual((path, p["start"], p["end"], p["dir"]), (f"/t/{ONE}/search", "2026-12-24", "2026-12-25", "asc"))

    def test_answer_is_not_trusted(self):
        for bad in (dict(kind="drop table"), dict(kind="report", report="nope"), dict(can_answer=False)):
            self.say(**bad)
            path, p = self.params(self.ask("who did it"))
            self.assertEqual((path, set(p)), ("/search", {"ask"}), bad)
        self.say(find="name-7 <script>", customer="name-9", start="soon")
        path, p = self.params(self.ask("who did it"))
        self.assertEqual((path, p["find"], "start" in p), ("/search", "<script>", False))
        self.assertNotIn("<script>", S.p_search(None, {k: v for k, v in p.items()}).split("<main>")[1])
        self.say(kind="email", who="name-1", by="")                      # email has one box only
        self.assertEqual(self.params(self.ask("mail from zorro"))[1]["find"], "zorro")

    def test_report(self):
        self.say(kind="report", report="all_users", customer="name-1")
        self.assertTrue(self.ask("users at One & Co").startswith(f"/t/{ONE}/report/all_users?ask="))
        self.say(kind="report", report="all_users")
        path, p = self.params(self.ask("all users"))
        self.assertEqual(path, "/search")
        self.assertIn("Pick one", self.shown(None, p))

    def test_customers_who_said_no(self):
        type(self).allowed = {TWO}
        for q, t in (("who did it", ONE), ("what did jane doe do", None), ("what happened at One & Co", None), ("did Jane leave", None)):
            self.assertIn("?m=", self.ask(q, t), q)
        self.assertEqual(self.ai.sent, [])
        self.assertIn("off for this customer", S.ask_box(ONE))

    def test_preview_limit_and_errors(self):
        D.LOCAL.sess = {"id": 901, "role": "admin"}
        where = S.ask_post({"q": "was jane doe here", "preview": "1"})
        D.LOCAL.sess = None
        self.assertRegex(where, r"^/ask/\d+$")
        self.assertEqual(self.ai.sent, [])
        self.ai.answer = RuntimeError("no network")
        self.assertIn("no network", self.shown(None, self.params(self.ask("who did it"))[1]))
        type(self).cap = "1"
        n = len(self.ai.sent)
        self.assertIn("?m=", self.ask("who did it"))
        self.assertEqual(len(self.ai.sent), n)
        for q in ("", "  ", "x" * 500):
            self.assertIn("?m=", self.ask(q))

    def test_only_mine(self):
        aid = self.params(self.ask("was jane doe here"))[1]["ask"]
        self.assertIsNone(Q.load(aid, {"id": 902, "role": "tech"}))
        self.assertTrue(Q.load(aid, {"id": 903, "role": "admin"}))
        self.assertIsNone(Q.load(aid, None))
        self.assertIsNone(Q.load("1 or 1=1", {"id": 901, "role": "admin"}))

    def test_over_the_web(self):
        self.assertEqual(TA.Web().post("/ask", {"q": "who did it"})[0], 403)
        self.assertEqual(self.ai.sent, [])
        w = TA.signed_in(901)
        self.assertEqual(w.post("/ask", {"q": "who did it"}, origin="http://evil.test")[0], 403)
        self.assertEqual(self.ai.sent, [])
        self.assertIn("Ask in plain English", w.get("/search")[2])
        code, where, _ = w.post("/ask", {"q": "was jane doe here"})
        self.assertEqual(code, 303)
        self.assertIn("You asked", w.get(where)[2])
        code, where, _ = w.post("/ask", {"q": "was jane doe here", "preview": "1"})
        t = html.unescape(w.get(where)[2])
        self.assertTrue("was name-1 here" in t and "Nothing has been sent yet" in t, t[-1500:])


if __name__ == "__main__":
    TA.main()
