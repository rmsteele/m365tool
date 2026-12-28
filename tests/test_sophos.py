"""What Sophos did with a message: held, released, deleted, allow list. Made-up data; no network."""
import json, os, sqlite3, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import sophos as S

ME, HIM = "ann@customer.test", "bob@sender.test"
FMT = lambda s: s


def leg(at, to_ip="", rc=ME, status="Delivered"):
    return {"recipient": rc, "received": "2026-01-05T" + at, "to_ip": to_ip, "status": status}


def rec(at, reason="dmarc", gone=None, rc=ME):
    return {"kind": "quarantine", "for_recipient": rc, "recipients": rc, "reason": reason, "reason_detail": "", "received": "",
            "quarantined": "2026-01-05T" + at, "gone": gone}


class Outcomes(unittest.TestCase):
    def setUp(self):
        self.c = sqlite3.connect(":memory:")
        self.c.row_factory = sqlite3.Row
        S.prepare(self.c)
        self.n = 0

    def log(self, at, action, detail, who=ME, kind="SELF_SERVICE"):
        self.n += 1
        self.c.execute("INSERT INTO sophos_audit VALUES ('t',?,?,?,?,?,'',?)", (str(self.n), "2026-01-05T" + at, action, who, kind, detail))

    def release(self, at, subject="Hello", **k):
        self.log(at, "RELEASE_QUARANTINED_MESSAGES", json.dumps([{"Subject": subject, "Recipients": ME}]), **k)

    def run_(self, rows, recs=(), others=(), subject="Hello"):
        return S.outcomes(S.audit_events(self.c, "t"), HIM, subject, rows, list(recs), list(others))

    def test_still_held(self):
        o, = self.run_([leg("10:00:00", "1.1.1.1")], [rec("10:00:10")])
        self.assertEqual((o["state"], o["reason"]), ("held", "dmarc"))

    def test_released_without_a_record(self):
        self.release("10:30:00")
        self.log("10:30:01", "CREATE_ALLOW_BLOCK_ENTRY_FOR_USER", HIM)
        o, = self.run_([leg("10:00:00", "1.1.1.1"), leg("10:30:02")], others=[rec("11:00:00")])
        self.assertEqual((o["state"], o["who"], o["minutes"]), ("released", ME, 30))
        self.assertTrue(o["allowed_with_release"])
        self.assertIn("not on file", S.explain_reason(o))
        self.assertIn("DMARC", S.explain_reason(o))
        self.assertIn("did not stop", S.explain_allow(o, FMT))

    def test_held_although_allowed(self):
        self.release("10:30:00")
        self.log("10:30:01", "CREATE_ALLOW_BLOCK_ENTRY_FOR_USER", HIM)
        o, = self.run_([leg("11:00:00", "1.1.1.1")], [rec("11:00:05")])
        self.assertEqual(o["state"], "held")          # the earlier release of the same subject is not this message
        self.assertIn("already on the allow list", S.explain_allow(o, FMT))

    def test_same_subject_that_was_never_held(self):
        self.release("11:00:00")
        self.assertEqual(self.run_([leg("10:00:00", "1.1.1.1"), leg("10:00:04")]), [])

    def test_deleted_and_blocked(self):
        self.log("10:20:00", "DELETE_MESSAGES", json.dumps([{"Subject": "Hello", "Recipients": ME}]))
        self.log("10:20:00", "CREATE_ALLOW_BLOCK_ENTRY_FOR_USER", f"x@y.test; {HIM}")
        o, = self.run_([leg("10:00:00", "1.1.1.1")], [rec("10:00:10", gone="2026-01-05T11:00:00")])
        self.assertEqual(o["state"], "deleted")
        self.assertIn("block list", S.explain_allow(o, FMT))

    def test_someone_elses_entry_does_not_count(self):
        self.release("10:30:00")
        self.log("10:30:01", "CREATE_ALLOW_BLOCK_ENTRY_FOR_USER", HIM, who="carl@customer.test")
        o, = self.run_([leg("10:00:00", "1.1.1.1"), leg("10:30:02")])
        self.assertIn("No.", S.explain_allow(o, FMT))

    def test_slow_without_any_record_is_only_probable(self):
        o, = self.run_([leg("10:00:00", "1.1.1.1"), leg("10:40:00")])
        self.assertEqual(o["state"], "likely")
        self.assertIn("could also", S.explain_state(o, FMT))

    def test_normal_mail_and_mail_without_sophos(self):
        self.assertEqual(self.run_([leg("10:00:00", "1.1.1.1"), leg("10:01:00")]), [])
        self.assertEqual(self.run_([leg("10:00:00")]), [])

    def test_subject_folded_over_two_lines(self):
        self.log("10:30:00", "RELEASE_QUARANTINED_MESSAGES", '[{"Subject":"A long\n subject","Recipients":"%s"}]' % ME)
        o, = self.run_([leg("10:00:00", "1.1.1.1"), leg("10:30:01")], subject="A long subject")
        self.assertEqual(o["state"], "released")


class Copy(unittest.TestCase):
    def test_record_sophos_no_longer_lists_is_marked_gone(self):
        c = sqlite3.connect(":memory:")
        c.row_factory = sqlite3.Row
        S.prepare(c)
        now = S.utcnow().replace(microsecond=0)
        item = lambda i: {"id": i, "mimeMessageId": f"<{i}>", "from": {"name": "Bob", "localAddress": "bob", "domainAddress": "sender.test"}, "quarantinedAt": S.zt(now - S.dt.timedelta(hours=1))}
        old, answers = S.search, [[item("a"), item("b")], [item("b")]]
        S.search = lambda *a, **k: {"items": answers.pop(0), "pages": {}}
        try:
            for _ in range(2):
                S.copy_quarantine(c, "t", {"api": "", "id": ""}, "quarantine", now - S.dt.timedelta(days=1), now)
        finally:
            S.search = old
        self.assertEqual({r["id"]: bool(r["gone"]) for r in c.execute("SELECT * FROM sophos_quarantine")}, {"a": True, "b": False})
        self.assertEqual(c.execute("SELECT DISTINCT sender FROM sophos_quarantine").fetchone()[0], HIM)


if __name__ == "__main__":
    unittest.main()
