#!/usr/bin/env python3
"""Change history, search and sorting.   ../venv/bin/python tests/test_history.py"""
import csv, html, io, json, os, re, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_access as TA
import m365lib as M
import history as H, reports as RP, search as S
D, A = TA.D, TA.A
ONE, TWO = TA.CUST, "55555555-5555-4555-8555-555555555555"
BOX, JANE, BOB = (f"{n}0000000-0000-4000-8000-000000000000" for n in "abc")
EX = "NAMPR15A005.PROD.OUTLOOK.COM/Microsoft Exchange Hosted Organizations/one.onmicrosoft.com/"


def rec(op, at, by="admin@one.test", **k):
    return {"Operation": op, "CreationTime": at, "UserId": by, "ResultStatus": k.pop("result", "True"), "Workload": k.pop("wl", "Exchange"), **k}


def params(**k):
    return [{"Name": n, "Value": v} for n, v in k.items()]


def entra(op, at, upn, mods, **k):
    return rec(op, at, wl="AzureActiveDirectory", Target=[{"ID": f"User_{JANE}", "Type": 2}, {"ID": upn, "Type": 5}],
               ModifiedProperties=[{"Name": n, "NewValue": a, "OldValue": b} for n, (a, b) in mods.items()], **k)


RECORDS = [
    (ONE, rec("Add-MailboxPermission", "2026-12-01T15:00:00", Parameters=params(Identity=EX + BOX, User=EX + "Jane Doe", AccessRights="FullAccess"))),
    (ONE, rec("Remove-MailboxPermission", "2026-12-20T16:00:00", Parameters=params(Identity=EX + BOX, User=EX + "Jane Doe", AccessRights="FullAccess"))),
    (ONE, rec("Remove-RecipientPermission", "2026-12-20T16:01:00", Parameters=params(Identity=EX + BOX, Trustee=EX + "Jane Doe", AccessRights="SendAs"))),
    (ONE, rec("Add-MailboxPermission", "2026-12-21T16:00:00", "NT SERVICE\\X", Parameters=params(Identity="DiscoverySearchMailbox{1}", User="Discovery Management"))),
    (ONE, entra("Remove member from group.", "2026-12-21T10:00:00", "jane@one.test", {"Group.DisplayName": ("", "Staff")}, result="Success")),
    (ONE, entra("Add member to role.", "2026-12-22T10:00:00", "jane@one.test", {"Role.DisplayName": ("Global Administrator", "")}, result="Success")),
    (ONE, entra("Add member to role.", "2026-12-22T11:00:00", "jane@one.test", {"Role.DisplayName": ("User Administrator", "")}, result="Failure")),
    (ONE, entra("Update user.", "2026-12-23T10:00:00", "jane@one.test", {"AccountEnabled": ('[\r\n  false\r\n]', '[\r\n  true\r\n]')})),
    (ONE, entra("Update user.", "2026-12-23T10:05:00", "jane@one.test", {"LastDirSyncTime": ('["b"]', '["a"]')})),
    (ONE, entra("Change user license.", "2026-12-23T11:00:00", "jane@one.test", {"AssignedLicense": ("[]", '["[SkuName=O365_E3, AccountId=x]"]')})),
    (ONE, rec("Set-Mailbox", "2026-12-24T10:00:00", Parameters=params(Identity=EX + BOX, ForwardingSmtpAddress="smtp:thief@evil.test", DeliverToMailboxAndForward="True"))),
    (ONE, rec("FileDownloaded", "2026-12-24T11:00:00", "bob@one.test", wl="OneDrive", ObjectId="https://one-my.sharepoint.com/personal/bob_one_test/Documents/=Pay & <b>.xlsx")),
    (ONE, rec("SharingSet", "2026-12-24T12:00:00", "bob@one.test", wl="OneDrive", TargetUserOrGroupName="guest@out.test", TargetUserOrGroupType="Guest",
              EventData="<PermissionsGranted>Contribute</PermissionsGranted>", ObjectId="https://x/personal/bob/a.docx")),
    (ONE, rec("SharingSet", "2026-12-24T12:00:01", "bob@one.test", wl="OneDrive", TargetUserOrGroupName="SharingLinks.1.Anon.2", ObjectId="https://x/personal/bob/a.docx")),
    (ONE, rec("MailItemsAccessed", "2026-12-24T13:00:00", "bob@one.test")),
    (TWO, entra("Add member to group.", "2026-12-25T10:00:00", "zed@two.test", {"Group.DisplayName": ("Staff", "")}, by="admin@two.test", result="Success")),
    (TWO, rec("New-InboxRule", "2026-12-25T11:00:00", "zed@two.test", Parameters="not a list")),       # odd record: must not stop the rest
]


TAKEN = iter(range(10, 60))


def people(conn, tid, users):
    conn.execute("INSERT OR REPLACE INTO snapshots VALUES (?,?,?,?,?)", (tid, "users", f"2026-12-30T10:{next(TAKEN)}:00", 1, json.dumps(
        [{"id": i, "userPrincipalName": u, "displayName": n, "accountEnabled": True, "userType": "Member"} for i, u, n in users])))


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        c = cls.c = M.db()
        for t, n in ((ONE, "One & Co"), (TWO, "Two")):
            c.execute("INSERT OR REPLACE INTO tenants VALUES (?,?,?)", (t, n, "2026-12-01"))
        c.execute("DELETE FROM events")
        people(c, ONE, [(BOX, "billing@one.test", "Billing"), (JANE, "jane@one.test", "Jane Doe"), (BOB, "bob@one.test", "Bob")])
        for n, (tid, r) in enumerate(RECORDS):
            c.execute("INSERT INTO events (id, tenant_id, creation_time, workload, operation, user_id, result_status, raw) VALUES (?,?,?,?,?,?,?,?)",
                      (f"h-{n}", tid, r["CreationTime"], r["Workload"], r["Operation"], r["UserId"], r["ResultStatus"], json.dumps(r)))
        c.commit()
        cls.made = H.index(c)
        M.set_zone("America/Chicago")
        D.LOCAL.sess = None

    @classmethod
    def tearDownClass(cls):
        M.set_zone(None)

    def rows(self, **w):
        return [dict(r) for r in self.c.execute("SELECT * FROM changes WHERE " + " AND ".join(f"{k}=?" for k in w) + " ORDER BY at", tuple(w.values()))]

    def page(self, tid=None, **p):
        out = S.p_search(tid, p)
        return out if isinstance(out, tuple) else re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", out[out.index("<main>"):out.index("</main>")])))


class Reading(Base):
    def test_mailbox_by_guid_and_display_name(self):
        r = self.rows(cat="mailbox", sys=0)
        self.assertEqual([(x["act"], x["sign"], x["who"], x["obj"], x["actor"]) for x in r],
                         [("Full Access given", 1, "jane@one.test", "billing@one.test", "admin@one.test"),
                          ("Full Access removed", -1, "jane@one.test", "billing@one.test", "admin@one.test"),
                          ("Send As removed", -1, "jane@one.test", "billing@one.test", "admin@one.test")])

    def test_entra(self):
        self.assertEqual([(x["obj"], x["sign"], x["who"]) for x in self.rows(cat="group", tenant_id=ONE)], [("Staff", -1, "jane@one.test")])
        self.assertEqual([(x["obj"], x["ok"]) for x in self.rows(cat="role")], [("Global Administrator", 1), ("User Administrator", 0)])
        self.assertEqual([x["act"] for x in self.rows(cat="account")], ["Sign-in blocked"])        # not the sync heartbeat
        self.assertEqual([(x["act"], x["obj"]) for x in self.rows(cat="license")], [("License removed", "O365_E3")])

    def test_rest(self):
        f = self.rows(cat="forward", tenant_id=ONE)[0]
        self.assertEqual((f["act"], f["who"], f["obj"]), ("Mailbox forwarding set", "billing@one.test", "thief@evil.test"))
        self.assertEqual([(x["who"], x["detail"]) for x in self.rows(cat="sharing")], [("guest@out.test", "Contribute, guest from outside")])
        self.assertEqual(len(self.rows(cat="file")), 1)

    def test_second_pass_and_rebuild(self):
        n = self.c.execute("SELECT COUNT(*) FROM changes").fetchone()[0]
        self.assertEqual((self.made, H.index(self.c)), (n, 0))
        self.assertEqual(H.index(self.c, rebuild=True), n)


class Searching(Base):
    def test_was_jane_ever_a_member(self):
        t = self.page(find="jane", kind="mailbox")
        self.assertRegex(t, r"jane@one\.test had Full Access on billing@one\.test until 2026-12-20 10:00 AM , when admin@one\.test removed it\. "
                            r"It was given on 2026-12-01 9:00 AM by admin@one\.test\.")
        self.assertRegex(t, r"Send As on billing@one\.test until .* When it was given is not on record: records for this customer begin 2026-12-01")
        self.assertIn("3 found", t)
        self.assertIn("No removal since then is on record", self.page(find="jane", kind="role"))
        self.assertNotIn("User Administrator on", self.page(find="jane", kind="role"))             # that one failed

    def test_all_customers_and_one(self):
        t = self.page(find="staff", kind="group")
        self.assertTrue("One & Co" in t and "Two" in t and "2 found" in t, t)
        t = self.page(TWO, find="staff", kind="group")
        self.assertTrue("1 found" in t and "jane" not in t, t)
        self.assertIn("0 found", self.page(TWO, find="jane", tenant=ONE))                          # the address cannot widen one customer's page
        self.assertIn("1 found", self.page(tenant=TWO, kind="group"))

    def test_nothing_is_not_never(self):
        self.assertIn("Nothing on record is not the same as never", self.page(find="nobody", kind="mailbox"))

    def test_dates_are_local_days(self):
        self.assertIn("2 found", self.page(ONE, kind="mailbox", start="2026-12-20", end="2026-12-20"))
        self.assertIn("0 found", self.page(ONE, kind="mailbox", start="2026-12-21", end="2026-12-21"))
        self.assertIn("1 found", self.page(ONE, kind="mailbox", start="2026-12-21", auto="1"))

    def test_odd_input(self):
        for bad in ("'", '"', "%", "_", "\\", "x' OR '1'='1", "<script>", "(", "a b c d e f g h i j"):
            for k in S.KIND:
                self.assertIn("found", self.page(find=bad, kind=k), (bad, k))
        self.assertIn("0 found", self.page(find="%", kind="group"))
        raw = S.p_search(None, {"find": '"><script>x', "kind": "all"})
        self.assertNotIn("<script>x", raw)
        for s, d in (("99", "asc"), ("-1", "x"), ("1;drop", "desc")):
            self.assertIn("found", self.page(kind="group", sort=s, dir=d, page="0"))
        self.assertIn("Or pick what you want to know", self.page(kind="nonsense"))

    def test_sort_any_column(self):
        for kind, (cols, _) in ((k, S.LIST_COLS[S.source(k)]) for k in S.KIND):
            for i in range(len(cols)):
                got = {}
                for d in ("asc", "desc"):
                    rows = list(csv.reader(io.StringIO(self.page(kind=kind, sort=str(i), dir=d, format="csv")[2])))[1:]
                    full = [RP.sort_key(r[i].replace(" (did not go through)", "")) for r in rows if not RP.empty(r[i])]
                    if kind != "held":
                        self.assertEqual(full, sorted(full, reverse=d == "desc"), (kind, cols[i], d))
                    got[d] = sorted(map(tuple, rows))
                self.assertEqual(got["asc"], got["desc"])

    def test_country_and_result(self):
        c = self.c
        cols = "id, tenant_id, created, upn, app, ip, city, country, error_code, failure_reason"
        for n, (u, land, code) in enumerate((("bruce@one.test", "US", 0), ("jane@one.test", "RU", 50126), ("jane@one.test", "RU", 0))):
            c.execute(f"INSERT OR REPLACE INTO signins ({cols}) VALUES (?,?,?,?,?,?,?,?,?,?)", (f"s{n}", ONE, "2026-12-24T10:00:00", u, "Office", "203.0.113.5", "X", land, code, "Bad password" if code else ""))
        c.commit()
        try:
            for find, n in (("RU", 2), ("Failed RU", 1), ("bru", 1), ("Success", 2), ("US RU", 3)):
                self.assertIn(f"{n} found", self.page(kind="signins", find=find), find)
        finally:
            c.execute("DELETE FROM signins")
            c.commit()

    def test_csv_cannot_carry_a_formula(self):
        self.assertEqual([S.safe(x) for x in ("=cmd()", "@x", "-5", "+1.5", "-x", "ok", None)], ["'=cmd()", "'@x", "-5", "+1.5", "'-x", "ok", ""])

    def test_renamed_and_gone(self):
        try:
            people(self.c, ONE, [(BOX, "billing@one.test", "Billing"), (JANE, "jane.smith@one.test", "Jane Smith")])
            H.index(self.c)
            self.assertIn("3 found", self.page(find="jane smith", kind="mailbox"))                 # the records still say jane@one.test
            t = self.page(find="bob", kind="people")
            self.assertIn("Not in the directory", t)
            self.assertIn("1 found", t)
        finally:
            people(self.c, ONE, [(BOX, "billing@one.test", "Billing"), (JANE, "jane@one.test", "Jane Doe"), (BOB, "bob@one.test", "Bob")])
            self.c.commit()

    def test_sign_in_needed(self):
        for p in ("/search", f"/t/{ONE}/search?kind=all"):
            self.assertEqual(TA.Web().get(p)[0], 303)


class Keys(unittest.TestCase):
    def test_order(self):
        rows = [["2026-12-30 1:05 PM"], ["Never"], ["2026-12-30 11:59 AM"], ["2026-12-30 12:01 AM"], ["2026-12-29 11:00 PM"]]
        self.assertEqual([r[0] for r in RP.sort_rows(rows, 0, False)], ["2026-12-29 11:00 PM", "2026-12-30 12:01 AM", "2026-12-30 11:59 AM", "2026-12-30 1:05 PM", "Never"])
        self.assertEqual(RP.sort_rows(rows, 0, True)[-1][0], "Never")
        self.assertEqual([r[0] for r in RP.sort_rows([["1,200"], [9], ["30%"], ["—"]], 0, False)], [9, "30%", "1,200", "—"])


if __name__ == "__main__":
    TA.main()
