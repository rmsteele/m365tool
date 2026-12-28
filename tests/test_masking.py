#!/usr/bin/env python3
"""What may reach the AI. Secrets are planted everywhere a customer can type something; none may be in the text sent.
Throwaway folder, no network, no AI call.   ../venv/bin/python tests/test_masking.py"""
import json, os, sys, tempfile, unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TMP = tempfile.mkdtemp(prefix="m365tool-test-")
for d in ("config", "state", "secrets", "raw"):
    os.makedirs(f"{TMP}/{d}")
import m365lib
m365lib.ROOT = TMP
m365lib.ENV_FILE, m365lib.DB_PATH = f"{TMP}/config/tenant.env", f"{TMP}/state/collector.db"
m365lib.RAW_DIR, m365lib.TENANTS_FILE = f"{TMP}/raw/audit", f"{TMP}/config/tenants.json"
import analyst as N, findings as F, mailrules, onboard as O
import emailcheck as EC
EC.STORE = f"{TMP}/state/email-checks"

OWN, CUST = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
OBJ, PUID = "aaaaaaaa-1111-4111-8111-bbbbbbbbbbbb", "10032000CF2BE7B2"
NOW = m365lib.iso(m365lib.utcnow())
# every one of these is planted below; none may ever appear in what is sent
SECRETS = ["zelda", "quimby", "zq.guest", "contoso", "203.0.113.77", "2001:db8:77::5", OBJ, PUID.lower(), "jc3e2tvy", "merger", "layoffs",
           "severance", "projectx", "secretsite", "hrgroup", "payrollbot", "qxthief", "evil.test", "springfield", "bluefolder", "+1555"]


def rec(op, **kw):
    return {"CreationTime": NOW[:19], "Workload": "Exchange", "Operation": op, "UserId": "zelda@contoso.test", "ClientIP": "203.0.113.77",
            "ResultStatus": "Success", **kw}


P = lambda **kw: [{"Name": k, "Value": v} for k, v in kw.items()]
EVENTS = [
    rec("New-InboxRule", ObjectId="Zelda Quimby\\MergerRule", Parameters=P(
        Name="Merger rule", ForwardTo="qxthief@evil.test;zelda@contoso.test", SubjectContainsWords="invoice;layoffs", MoveToFolder="zelda@contoso.test:\\BlueFolder",
        MarkAsRead="True", Identity="Zelda Quimby\\99", FromAddressContainsWords="severance", Odd='{"Zelda Quimby": ["ProjectX", {"a": "Merger"}]}')),
    rec("Set-InboxRule", Parameters=P(Name=".", MoveToFolder="RSS Feeds", DeleteMessage="True")),
    rec("Set-Mailbox", ObjectId="Zelda Quimby", Parameters=P(ForwardingSmtpAddress="smtp:qxthief@evil.test", DeliverToMailboxAndForward="True",
        CustomAttribute1="Severance list", Office="Springfield")),
    rec("Consent to application.", ObjectId=OBJ,
        ModifiedProperties=[{"Name": "ConsentAction.Permissions", "OldValue": "", "NewValue": f"[] => [[Id: jC3E2tvY0E67, ClientId: {OBJ}, PrincipalId: , "
                             f"ResourceId: {OBJ}, ConsentType: AllPrincipals, Scope: Mail.Read User.Read, CreatedDateTime: , LastModifiedDateTime ]]; "},
                            {"Name": "ConsentContext.IsAdminConsent", "NewValue": "True", "OldValue": ""}],
        Target=[{"ID": f"ServicePrincipal_{OBJ}", "Type": 2}, {"ID": "PayrollBot for Contoso", "Type": 1}, {"ID": "https://contoso.test/ProjectX", "Type": 4}],
        Actor=[{"ID": "zelda@contoso.test", "Type": 5}, {"ID": PUID, "Type": 3}, {"ID": "Azure ESTS Service", "Type": 1}],
        ExtendedProperties=P(additionalDetails=json.dumps({"User-Agent": "ProjectX/1.0", "AppId": OBJ}))),
    rec("Add member to role.", ObjectId="zq.guest_gmail.test#EXT#@contoso.test",
        ModifiedProperties=[{"Name": "Role.DisplayName", "NewValue": '"Global Administrator"', "OldValue": ""},
                            {"Name": "Role.DisplayName", "NewValue": '"Layoffs approver"', "OldValue": ""}],
        Target=[{"ID": "HRGroup", "Type": 1}]),
]
FILES = rec("FileAccessed", SourceFileName="Quimby severance.docx", SiteUrl="https://contoso.sharepoint.com/sites/SecretSite/", TargetUserOrGroupName="HRGroup",
            ClientInfoString="Client=OWA;Action=ProjectX")


class Findings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        c = cls.c = m365lib.db()
        mailrules.prepare(c)
        put = lambda k, d: c.execute("INSERT OR REPLACE INTO snapshots VALUES (?,?,?,?,?)", (CUST, k, NOW, 1, json.dumps(d)))
        user = lambda n, upn, name: {"id": f"{n:08d}-0000-4000-8000-000000000000", "displayName": name, "userPrincipalName": upn, "mail": upn, "accountEnabled": True,
                                     "userType": "Member", "assignedLicenses": [{"skuId": "s"}], "createdDateTime": "2020-01-01T00:00:00Z",
                                     "signInActivity": {"lastSuccessfulSignInDateTime": "2020-01-01T00:00:00Z"}}
        users = [user(1, "zelda@contoso.test", "Zelda Quimby"), user(2, "zq.guest_gmail.test#EXT#@contoso.test", "ZQ Guest")]
        put("users", users)
        put("roles", [{"displayName": "Global Administrator", "members": [{"id": users[0]["id"]}, {"id": users[1]["id"]}]}])
        put("mfa", [{"id": u["id"], "userPrincipalName": u["userPrincipalName"], "isMfaRegistered": False, "methodsRegistered": []} for u in users])
        put("organization", [{"id": CUST, "displayName": "Contoso Springfield", "verifiedDomains": [{"name": "contoso.test", "isInitial": True}]}])
        put("skus", [{"skuId": "s", "skuPartNumber": "SPB", "prepaidUnits": {"enabled": 9}, "consumedUnits": 2}])
        put("ca_policies", [{"displayName": "Zelda and Merger team", "state": "enabledForReportingButNotEnforced", "conditions": {"users": {"includeUsers": [OBJ]}}},
                            {"displayName": "Microsoft-managed: Block device code flow", "state": "enabled", "conditions": {"users": {"includeUsers": ["All"], "excludeUsers": [OBJ]}}}])
        put("security_defaults", {"isEnabled": False})
        put("secure_scores", [{"currentScore": 1, "maxScore": 100, "controlScores": []}]), put("score_controls", [])
        c.execute("INSERT OR REPLACE INTO tenants VALUES (?,?,?)", (CUST, "Contoso Springfield", NOW))
        cols = [r[1] for r in c.execute("PRAGMA table_info(events)")]
        for i, r in enumerate(EVENTS):
            d = {"id": f"e{i}", "tenant_id": CUST, "content_type": "Audit.General", "creation_time": NOW[:19], "workload": r["Workload"],
                 "operation": r["Operation"], "user_id": r["UserId"], "client_ip": r["ClientIP"], "result_status": "", "record_type": 1, "raw": json.dumps(r)}
            c.execute(f"INSERT INTO events ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", [d[k] for k in cols])
        cols = [r[1] for r in c.execute("PRAGMA table_info(signins)")]
        for i in range(40):
            d = {"id": f"s{i}", "tenant_id": CUST, "created": NOW, "upn": ["zelda@contoso.test", "Zelda Quimby"][i % 2], "user_id": OBJ, "app": ["PayrollBot", "Azure Portal"][i % 2],
                 "ip": ["203.0.113.77", "2001:db8:77::5"][i % 2], "city": "Springfield", "country": ["US", "NL"][i // 4 % 2], "error_code": 0 if i < 8 else 50126,
                 "failure_reason": "Error validating credentials due to invalid username or password.", "client_app": "IMAP4", "ca_status": "none", "risk_level": "none",
                 "interactive": 1, "raw": "{}"}
            c.execute(f"INSERT INTO signins ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", [d[k] for k in cols])
        for n, (kind, mbx, name, reasons, actions) in enumerate([
                ("inbox_rule", "zelda@contoso.test", "Merger rule", ['moves mail to "RSS Feeds", a folder people rarely check', 'the rule name "ZQx" looks random',
                 "sends mail out of the mailbox to an outside address (qxthief@evil.test)"], ["forwards to qxthief@evil.test", 'moves to "BlueFolder"', "deletes"]),
                ("transport_rule", "(all mailboxes)", 'Say "Layoffs" loudly', ["an organization-wide mail flow rule copies or redirects mail"], ["BCCs HRGroup, qxthief@evil.test"]),
                ("mailbox_forward", "Zelda Quimby", "", ["all mail is forwarded"], ["forwards all mail to HRGroup"])]):
            mailrules.upsert(c, CUST, f"k{n}", kind, mbx, name, "High", reasons, actions, ["qxthief@evil.test"], ["qxthief@evil.test"], EVENTS[0], f"e{n}", NOW)
        c.commit()
        F.use(lambda: c)

    def clean(self, text, where):
        low = text.lower()
        self.assertEqual([s for s in SECRETS if s in low], [], f"{where}: {text[:3000]}")

    def test_every_finding(self):
        keys = {f["key"] for f in F.findings(CUST)}
        self.assertTrue(keys >= {"admins_nomfa", "nomfa", "stale", "ca_report_only", "fail_spike", "legacy", "foreign", "inbox_rules", "forwarding", "consent",
                                 "role_changes", "mail_threats", "score", "spare_licenses"}, keys)
        for k in keys:
            _, text, red = N.compose(self.c, CUST, k)
            self.clean(text, k)
            self.assertEqual(N.leaks(text, red), [], k)

    def test_file_records(self):
        red = N.build_redactor(self.c, CUST)
        self.clean(json.dumps(red.obj(N.trim_event(json.dumps(FILES)))), "files")

    def test_still_useful(self):
        t = {k: N.compose(self.c, CUST, k)[1] for k in ("consent", "role_changes", "mail_threats", "inbox_rules", "admins_nomfa")}
        for k, words in {"consent": ["Mail.Read User.Read", "AllPrincipals", "Azure ESTS Service"], "role_changes": ["Global Administrator"], "mail_threats": ["RSS Feeds", "BCCs"],
                         "inbox_rules": ["invoice", "RSS Feeds", "1 character(s), no letters"], "admins_nomfa": ["Microsoft-managed: Block device code flow", "all users, with exclusions"]}.items():
            for w in words:
                self.assertIn(w, t[k], k)

    def test_answer_gets_real_names_back(self):
        _, text, red = N.compose(self.c, CUST, "mail_threats")
        ph = next(v for k, v in red.fwd.items() if k == ("rule", "Merger rule"))
        self.assertEqual(N.unredact({"a": f"Delete {ph}; profile-1 stays."}, red.reverse_map())["a"], "Delete Merger rule; profile-1 stays.")

    def test_capital_placeholder_and_free_licenses(self):
        self.assertEqual(N.unredact("Policy-1 and policy-10", {"policy-1": "Mover"}), "Mover and policy-10")
        put = lambda skus: self.c.execute("UPDATE snapshots SET data=?, taken=? WHERE tenant_id=? AND kind='skus'", (json.dumps(skus), NOW + str(len(skus)), CUST))
        sku = lambda n, have, used: {"skuId": n, "skuPartNumber": n, "prepaidUnits": {"enabled": have}, "consumedUnits": used}
        before = self.c.execute("SELECT data FROM snapshots WHERE tenant_id=? AND kind='skus'", (CUST,)).fetchone()[0]
        self.addCleanup(put, json.loads(before))
        put([sku("SPB", 52, 50), sku("POWERAPPS_VIRAL", 10000, 0), sku("NONPROFIT_PORTAL", 25, 12), sku("SOMETHING_FREE", 1000000, 0)])
        self.assertEqual([f["title"] for f in F.findings(CUST) if f["key"] == "spare_licenses"], ["2 paid license(s) unassigned"])

    def test_own_reader_app_is_named(self):
        O.save(CUST, state="active", client_id=OBJ, ai=False, premium=True)
        self.addCleanup(lambda: O.save(CUST, client_id="x"))
        self.assertIn("1 of them", next(f["detail"] for f in F.findings(CUST) if f["key"] == "consent"))

    def test_a_leak_stops_the_call(self):
        O.save(CUST, state="active", client_id=OBJ, ai=True, premium=True)
        red = N.build_redactor(self.c, CUST)
        f = {"key": "k", "sev": "High", "evidence": []}
        for bad in ("zelda@contoso.test", OBJ, PUID, "203.0.113.77", "2001:db8:77::5", "see contoso.test", "Zelda Quimby"):
            with mock.patch.object(N, "compose", lambda *a, **k: (f, "text " + bad, red)), mock.patch.object(N, "conf", lambda: {"AI_ENABLED": "1", "AI_MODEL": "m", "AI_DAILY_MAX_CALLS": "99"}), \
                    mock.patch.object(N, "call_claude", side_effect=AssertionError("sent")) as call:
                N.analyze(self.c, CUST, "k", force=True)
                call.assert_not_called()
            self.assertIn("Not sent", self.c.execute("SELECT error FROM ai_analyses ORDER BY id DESC LIMIT 1").fetchone()[0], bad)


class EmailCheck(unittest.TestCase):
    """setUpClass of Findings made the customer's data; this class only needs its domains."""
    @classmethod
    def setUpClass(cls):
        if not hasattr(Findings, "c"):
            Findings.setUpClass()

    def setUp(self):
        O.save(CUST, state="active", client_id=OBJ, ai=False, premium=True, name="Contoso Springfield", domains=["contoso.test"])

    def check(self, to, body="Pay the invoice now.", reply_to="", ai=False, sender="x@evil.test"):
        O.save(CUST, ai=ai)
        raw = (f"From: X <{sender}>\r\n" + (f"To: {to}\r\n" if to else "") + f"Subject: Hello\r\nDate: Mon, 28 Dec 2026 01:00:00 +0000\r\n"
               f"Message-ID: <1@evil.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\n{body}\r\n").encode()
        with mock.patch.object(EC, "lookups", lambda r, c: r["lookups"].update(services={})), \
                mock.patch.object(EC, "call_ai", side_effect=RuntimeError("reached the AI")) as call, \
                mock.patch.object(EC, "clamd_scan", lambda d: {"status": "clean", "detail": ""}), mock.patch.object(EC, "clamd_version", lambda: "test"):
            cid = EC.run(EC.new_check(raw, "t.eml", reply_to))
        row = m365lib.db().execute("SELECT status, error, result, ai_sent FROM email_checks WHERE id=?", (cid,)).fetchone()
        self.assertEqual(row[0], "done", row[1])
        r = json.loads(row[2])
        self.assertEqual(bool(r.get("ai_off")), not call.called)
        if r.get("ai_off"):
            self.assertIsNone(row[3])
            self.assertTrue(r["prelim"]["verdict"])
        return call.called

    def test_off_means_not_sent(self):
        self.assertFalse(self.check("zelda@contoso.test"))
        self.assertFalse(self.check("me@other.test", reply_to="zelda@contoso.test"))
        self.assertFalse(self.check("me@other.test", body="Fwd: To: zelda@contoso.test"))
        self.assertFalse(self.check("me@other.test", body="https://evil.test/?u=zelda%40contoso.test"))
        self.assertFalse(self.check("me@other.test", body="Dear Contoso Springfield,"))
        self.assertFalse(self.check("me@other.test", sender="zelda@contoso.test"))

    def test_unknown_owner_is_not_sent(self):
        self.assertFalse(self.check(""))

    def test_others_and_agreed_customers_still_work(self):
        self.assertTrue(self.check("me@other.test"))
        self.assertTrue(self.check("zelda@contoso.test", ai=True))
        self.assertTrue(self.check("", ai=True))

    def test_disconnected_customer_is_not_sent(self):
        O.save(CUST, state="off")
        self.assertFalse(self.check("zelda@contoso.test", ai=True))


if __name__ == "__main__":
    unittest.main(verbosity=1)
