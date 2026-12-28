"""Mark as expected: an approved mail rule stays silent only while it is the rule that was approved.
Throwaway folder, no tenant.   ../venv/bin/python tests/test_mailrules.py"""
import copy, json, os, re, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_access as TA
from test_access import CUST, RID, Base, m365lib, person, signed_in
import alerts as AL, dashboard as D, mailrules as M, onboard as O

RULE = {"mailbox": "Bo@cust.test", "Name": "Orders", "Enabled": "True", "Priority": "3", "RuleIdentity": "1", "hidden": False,
        "Description": "If the message:\r\n\tcame from 'shop'\r\nTake the following actions:\r\n\tforward to 'x'", "From": "shop",
        "ForwardTo": ['"x" [SMTP:x@gmail.com]', '"a" [SMTP:a@cust.test]'], "StopProcessingRules": "False"}


class Expected(Base):
    def setUp(self):
        super().setUp()
        self.c = m365lib.db()
        self.addCleanup(self.c.close)
        M.prepare(self.c), AL.prepare(self.c)
        for t in ("mail_threats", "snapshots", "alerts", "finding_state"):
            self.c.execute(f"DELETE FROM {t}")
        self.c.execute("INSERT INTO snapshots (tenant_id, kind, taken, ok, data) VALUES (?,'organization','x',1,?)",
                       (CUST, json.dumps([{"verifiedDomains": [{"name": "cust.test"}]}])))
        self.c.execute("INSERT OR REPLACE INTO tenants (tenant_id, name) VALUES (?, 'Cust')", (CUST,))
        self.c.commit()
        O.save(CUST, state="active", client_id=RID, name="Cust", nonce="n", exchange=True, ai=False)
        self.boss = signed_in(person(1, "Boss", "admin")[0])
        self.h = 10
        self.inv([RULE])
        self.id = self.row()["id"]
        self.P = f"/t/{CUST}/mail-threat/{self.id}"

    def inv(self, rules, **kw):
        self.h += 1
        d = {"ok": True, "errors": [], "taken": f"2026-01-01T{self.h}:00:00Z", "inbox_rules": copy.deepcopy(rules), "mailboxes": [], "transport_rules": [], **kw}
        self.c.execute("INSERT OR REPLACE INTO snapshots (tenant_id, kind, taken, ok, data) VALUES (?,'exo',?,1,?)", (CUST, d["taken"], json.dumps(d)))
        return M.inventory(self.c, CUST, d)

    def row(self):
        return dict(self.c.execute("SELECT * FROM mail_threats ORDER BY id LIMIT 1").fetchone())

    def event(self, op, at, **pr):
        rec = {"UserId": "evil@cust.test", "Parameters": [{"Name": k, "Value": v} for k, v in {"Mailbox": "bo@cust.test", "Identity": "Orders", **pr}.items()]}
        st = dict.fromkeys(("new", "updated", "reopened", "resolved", "stale", "expected"), 0)
        M.handle(self.c, CUST, {"raw": json.dumps(rec), "operation": op, "creation_time": at, "id": "ev-" + at}, {"cust.test"}, st)
        self.c.commit()

    def approve(self, w=None, note="Jessica confirmed", **f):
        w = w or self.boss
        seen = re.search(r'name="seen" value="(\w+)"', self.boss.get(self.P)[2])
        return w.follow(w.post(self.P + "/expect", {"note": note, "seen": seen[1] if seen else "", **f}))

    def alerts(self):
        try:
            return [(a["key"], a["kind"]) for a in AL.evaluate(self.c, CUST, "High") if a["key"] == "mail_threats"]
        finally:
            D.F.use(D.con)                 # evaluate() lends its own connection to the finding checks

    def test_silent_until_it_changes(self):
        self.assertEqual(self.alerts(), [("mail_threats", "new")])
        self.assertIn('data-count="1"', self.boss.get("/")[2])
        self.assertIn("came from &#x27;shop&#x27;", self.boss.get(self.P)[2])
        self.assertIn("Marked as expected", self.approve())
        self.assertEqual(self.last_audit()[0], "mailrule.expected")
        self.assertIn('data-count="0"', self.boss.get("/")[2])
        self.assertEqual(self.alerts(), [("mail_threats", "resolved")])
        same = {**RULE, "Priority": "9", "RuleIdentity": "7", "ForwardTo": RULE["ForwardTo"][::-1]}
        for _ in range(3):
            self.inv([same])
            self.assertEqual(self.row()["status"], "expected")
        self.assertEqual(self.alerts(), [])
        self.inv([{**RULE, "Description": "Take the following actions:\r\n\tforward to 'x'", "From": None}])      # now takes all mail
        self.assertEqual(self.row()["status"], "open")
        self.assertEqual(self.alerts(), [("mail_threats", "new")])
        page = self.boss.get(self.P)[2]
        self.assertIn("Changed after it was marked as expected", page)
        self.assertIn("Jessica confirmed", page)
        self.approve(note="new shape is fine")
        self.assertEqual((self.row()["status"], self.row()["ex_ended"]), ("expected", None))

    def test_each_kind_of_change_reopens(self):
        for rules in ([{**RULE, "ForwardTo": ["[SMTP:evil@gmail.com]"]}], [{**RULE, "hidden": True}], [{**RULE, "DeleteMessage": "True"}],
                      [RULE, {**RULE, "RuleIdentity": "2", "ForwardTo": ["[SMTP:evil@gmail.com]"]}]):
            self.inv([RULE])
            self.approve()
            self.assertEqual(self.row()["status"], "expected")
            self.inv(rules)
            self.assertEqual(self.row()["status"], "open", rules)

    def test_audit_records(self):
        self.approve()                                                            # approved as read at 11:00
        self.event("Set-InboxRule", "2026-01-01T10:30:00", ForwardTo="old@gmail.com")
        self.event("Remove-InboxRule", "2026-01-01T10:40:00")
        self.assertEqual(self.row()["status"], "expected")                        # older than the approved state
        self.inv([RULE])
        self.event("Set-InboxRule", "2026-01-01T11:30:00", ForwardTo="evil@gmail.com")
        self.assertEqual(self.row()["status"], "open")                            # edited and put back between two reads
        self.assertIn("evil@gmail.com", self.row()["targets"])

    def test_gone_and_back_needs_a_new_approval(self):
        self.approve()
        self.inv([])
        self.assertEqual(self.row()["status"], "resolved")
        self.inv([RULE])
        self.assertEqual(self.row()["status"], "open")
        self.approve()
        self.inv([], errors=["Get-InboxRule bo@cust.test: timeout"])
        self.assertEqual(self.row()["status"], "expected")                        # unreadable is not gone

    def test_forwards_and_mail_flow_rules(self):
        box = {"smtp": "all@cust.test", "forwarding_smtp": "smtp:p@cust.test", "deliver_and_forward": True}
        flow = {"Name": "Bcc", "State": "Enabled", "Priority": 1, "WhenChanged": "a", "BlindCopyTo": ["z@cust.test"], "Description": "all"}
        one = lambda k: self.c.execute("SELECT id, status FROM mail_threats WHERE kind=?", (k,)).fetchone()
        self.inv([RULE], mailboxes=[box], transport_rules=[flow])
        for k in ("mailbox_forward", "transport_rule"):
            M.expect(self.c, CUST, one(k)[0], "x", "fine")
        self.inv([RULE], mailboxes=[box], transport_rules=[{**flow, "Priority": 2, "WhenChanged": "b"}])
        self.assertEqual([one(k)[1] for k in ("mailbox_forward", "transport_rule")], ["expected"] * 2)
        self.inv([RULE], mailboxes=[{**box, "deliver_and_forward": False}], transport_rules=[{**flow, "Description": "sales only"}])
        self.assertEqual([one(k)[1] for k in ("mailbox_forward", "transport_rule")], ["open"] * 2)

    def test_refusals_and_undo(self):
        tech = signed_in(person(2, "Tess", "tech")[0])
        self.assertIn("Only an m365tool admin", self.approve(w=tech))
        self.assertNotIn("/expect", tech.get(self.P)[2])
        self.assertIn("short note", self.approve(note=" "))
        self.assertIn("changed while", self.approve(seen="0" * 24))
        self.assertIn("out of date", self.boss.follow(self.boss.post(self.P + "/expect", {"note": "fine", "seen": M.version(self.row())}, csrf=False)))
        self.assertEqual(self.row()["status"], "open")
        self.approve(note="<script>x</script>")
        self.assertNotIn("<script>x", self.boss.get(self.P)[2])
        self.assertIn("&lt;script&gt;x", self.boss.get(self.P)[2])
        self.assertIn("Orders", self.boss.get("/mail-threats?status=expected")[2])
        self.assertIn("alerts again", self.boss.follow(self.boss.post(self.P + "/unexpect")))
        self.assertEqual(self.row()["status"], "open")


if __name__ == "__main__":
    TA.main()
