"""The one-time Exchange setup: sign-in, wizard, and the real PowerShell script against a stand-in Exchange module.
No tenant is touched.   ../venv/bin/python tests/test_exosetup.py [Wizard|Script]"""
import os, re, shutil, stat, subprocess, sys, tempfile, time, unittest, urllib.parse
from concurrent.futures import ThreadPoolExecutor
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_access as TA
from test_access import A, CUST, OWN, RID, TMP, OID, Base, jwt, m365lib, person, signed_in
import dashboard as D, exosetup as X, onboard as O

SID = "55555555-5555-4555-8555-555555555555"
APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKE = """#!/bin/bash
read -r tok
printf '%s\\n' "$*" > "{d}/args"
[ -n "$tok" ] && echo got > "{d}/token"
if [ -f "{d}/fail" ]; then cat "{d}/fail"; echo "$tok"; exit 1; fi
echo "> Signed in to Exchange as x"; echo "> OK"
"""


class Wizard(Base):
    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp(dir=TMP)
        with open(f"{self.d}/pwsh", "w") as f:
            f.write(FAKE.format(d=self.d))
        os.chmod(f"{self.d}/pwsh", stat.S_IRWXU)
        for p in (mock.patch.dict(os.environ, {"PATH": f"{self.d}:{os.environ['PATH']}"}), mock.patch.object(X.mailsend, "_post", self.ms_token)):
            p.start()
            self.addCleanup(p.stop)
        X._jobs.clear(), X._pending.clear()
        if os.path.exists(X.ENV):
            os.remove(X.ENV)
        self.w = signed_in(person(1, "Boss", "admin")[0])
        self.over, self.idover, self.posted = {}, {}, None
        O.save(CUST, state="active", client_id=RID, name="Cust", sp_id=OID(8), initial="cust.onmicrosoft.com", nonce="n", exchange=False, ai=False)
        self.T = f"/settings/tenants/{CUST}"

    def ms_token(self, url, data, *a, **k):
        self.posted = (url, data)
        nonce = self.q["nonce"]
        return 200, {"access_token": jwt({"tid": CUST, "scp": "Exchange.Manage", "upn": "admin@cust.test", **self.over}),
                     "id_token": jwt({"tid": CUST, "aud": SID, "nonce": nonce, **self.idover})}

    def go(self, w=None):
        w = w or self.w
        self.assertIn("Saved", self.w.follow(self.w.post("/settings/tenants/setup-app", {"cid": SID})))
        st, loc, _ = w.post(self.T + "/exo-setup")
        self.assertTrue(loc.startswith(f"https://login.microsoftonline.com/{CUST}/oauth2/v2.0/authorize?"), loc)
        self.q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query).items()}
        return self.q

    def back(self, w=None, **q):
        w = w or self.w
        text = w.follow(w.get("/settings/tenants/setup-callback?" + urllib.parse.urlencode({"state": self.q["state"], "code": "c", **q})))
        for _ in range(100):
            if (X.job(CUST) or {}).get("state") != "running":
                break
            time.sleep(.05)
        return text

    def ran(self):
        return os.path.exists(f"{self.d}/args")

    def on(self):
        return m365lib.customer_tenants()[CUST]["exchange"]

    def test_success(self):
        q = self.go()
        self.assertEqual(q["scope"], "openid profile https://outlook.office365.com/.default")     # no offline_access
        self.assertEqual(q["code_challenge_method"], "S256")
        self.back()
        self.assertTrue(self.ran() and self.on())
        args = open(f"{self.d}/args").read()
        self.assertIn(f"-ServicePrincipalId {OID(8)}", args)
        self.assertNotIn("-CheckOnly", args)
        self.assertNotIn("x.", args.split("-Admin")[0].split("exo_grant")[0][-3:])
        self.assertNotIn(jwt({"tid": CUST, "scp": "Exchange.Manage", "upn": "admin@cust.test"}), args)
        self.assertTrue(os.path.exists(f"{self.d}/token"))
        self.assertIn("is set up and on", self.w.get(self.T)[2])
        self.assertEqual(self.last_audit()[0], "tenant.exosetup")
        self.assertIn("did not start here", self.back())          # the same answer cannot be used twice

    def test_refused_sign_ins_run_nothing(self):
        for over, idover, words in (({"tid": OWN}, {}, "different tenant"), ({"scp": "User.Read"}, {}, "Exchange.Manage"),
                                    ({"upn": "a b; rm@x"}, {}, "which account"), ({}, {"nonce": "other"}, "does not belong"),
                                    ({}, {"aud": RID}, "does not belong")):
            self.over, self.idover = over, idover
            self.go()
            self.assertIn(words, self.back())
        self.go()
        self.assertIn("cancelled", self.back(error="access_denied", error_description="AADSTS65004: User declined"))
        self.go()
        self.assertIn("53003", self.back(error="access_denied", error_description="AADSTS53003: blocked"))
        self.assertFalse(self.ran() or self.on())

    def test_another_admin_cannot_finish_it(self):
        other = signed_in(person(2, "Other", "admin")[0])
        self.go()
        self.assertIn("did not start here", self.back(w=other))
        self.assertFalse(self.ran())

    def test_script_failure_is_explained_and_hides_the_token(self):
        with open(f"{self.d}/fail", "w") as f:
            f.write("Exception: NOTADMIN: this account may not use New-ManagementRole\n")
        self.go()
        self.back()
        page = self.w.get(self.T)[2]
        self.assertIn("may not manage Exchange roles", page)
        self.assertNotIn(jwt({"tid": CUST, "scp": "Exchange.Manage", "upn": "admin@cust.test"}), page + str(X.job(CUST)))
        self.assertFalse(self.on())

    def test_needs_app_active_tenant_and_admin(self):
        self.assertIn("Make the setup app first", self.w.follow(self.w.post(self.T + "/exo-setup")))
        self.assertIn("existing apps", self.w.follow(self.w.post("/settings/tenants/setup-app", {"cid": self.reader()})))
        tech = signed_in(person(3, "Tess", "tech")[0])
        self.assertEqual(tech.post(self.T + "/exo-setup")[0], 403)
        self.w.post("/settings/tenants/setup-app", {"cid": SID})
        O.save(CUST, state="pending")
        self.assertIn("Start the tenant first", self.w.follow(self.w.post(self.T + "/exo-setup")))
        self.assertIn("m365tool setup", self.w.get("/settings/tenants")[2])

    def reader(self):
        with open(O.READER_ENV, "w") as f:
            f.write(f"CLIENT_ID={RID}\n")
        return RID


STUB = r"""
$log = $env:STUB_LOG; $s = $env:STUB_CASE
function Did($t) { Add-Content $log $t }
function Connect-ExchangeOnline { param($AccessToken, $Organization, $UserPrincipalName, [switch]$Device, $ShowBanner, [switch]$DisableWAM)
  Did 'stand-in module'
  if ($AccessToken -ne 'TOKEN') { throw 'UnAuthorized' }; if ($s -eq 'upn' -and $Organization) { throw 'UnAuthorized' } ; Did 'connect' }
function Disconnect-ExchangeOnline { param($Confirm) Did 'disconnect' }
function Get-AcceptedDomain { [pscustomobject]@{ DomainName = $(if ($s -eq 'wrong') { 'other.onmicrosoft.com' } else { 'cust.onmicrosoft.com' }) } }
$script:sp = $false; $script:role = $false; $script:entries = 'Get-InboxRule', 'Set-Mailbox', 'New-InboxRule'; $script:asg = @()
if ($s -eq 'again') { $script:sp = $true; $script:role = $true; $script:entries = @('Get-InboxRule'); $script:asg = 'm365tool Inbox Rule Reader', 'View-Only Recipients', 'View-Only Configuration' }
if ($s -eq 'toomuch') { $script:asg = @('Mail Recipients') }
function Get-ServicePrincipal { [CmdletBinding()] param($Identity) if ($script:sp) { [pscustomobject]@{ AppId = 'APP' } } }
function New-ServicePrincipal { param($AppId, $ObjectId, $DisplayName) $script:sp = $true; Did "WRITE sp $ObjectId" }
function Get-ManagementRole { [CmdletBinding()] param($Identity) if ($script:role) { 1 } }
if ($s -ne 'notadmin') { function New-ManagementRole { param($Name, $Parent, $Description) $script:role = $true; Did "WRITE role $Name" } }
function Get-ManagementRoleEntry { param($Identity) $script:entries | ForEach-Object { [pscustomobject]@{ Name = $_ } } }
function Remove-ManagementRoleEntry { param($Identity, $Confirm) $n = $Identity.Split('\')[-1]; $script:entries = @($script:entries | Where-Object { $_ -ne $n }); Did "WRITE trim $n" }
function Get-ManagementRoleAssignment { [CmdletBinding()] param($RoleAssignee) $script:asg | ForEach-Object { [pscustomobject]@{ Role = $_; RoleAssigneeName = 'x'; Enabled = $true } } }
function New-ManagementRoleAssignment { param($App, $Role) $script:asg += $Role; Did "WRITE assign $Role" }
Export-ModuleMember -Function *
"""


@unittest.skipUnless(shutil.which("pwsh"), "PowerShell is not installed")
class Script(unittest.TestCase):
    CASES = {"new": [], "again": [], "upn": [], "wrong": [], "notadmin": [], "toomuch": [], "check": ["-CheckOnly"]}

    @classmethod
    def setUpClass(cls):
        root = tempfile.mkdtemp(dir=TMP)
        mod = f"{root}/mods/ExchangeOnlineManagement"
        os.makedirs(mod)
        open(f"{mod}/ExchangeOnlineManagement.psm1", "w").write(STUB)

        def run(case):
            log = f"{root}/{case}.log"
            open(log, "w").close()
            extra = cls.CASES[case] or ["-ServicePrincipalId", "SP"]
            p = subprocess.run(["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", f"{APP}/tools/exo_grant_readonly.ps1", "-AppId", "APP",
                                "-Organization", "cust.onmicrosoft.com", "-Admin", "a@cust.test", "-TokenFromStdin", *extra],
                               input="TOKEN\n", capture_output=True, text=True, timeout=100,
                               env={**os.environ, "PSModulePath": f"{root}/mods", "HOME": root, "XDG_DATA_HOME": root, "STUB_LOG": log, "STUB_CASE": case, "NO_COLOR": "1"})
            return case, (p.returncode, p.stdout + p.stderr, open(log).read())
        with ThreadPoolExecutor(3) as ex:
            cls.r = dict(ex.map(run, cls.CASES))

    def test_new_tenant(self):
        for case in ("new", "upn"):
            rc, out, log = self.r[case]
            self.assertEqual(rc, 0, out)
            self.assertIn("> OK", out)
            self.assertEqual(re.findall("WRITE (.*)", log), ["sp SP", "role m365tool Inbox Rule Reader", "trim Set-Mailbox", "trim New-InboxRule",
                             "assign m365tool Inbox Rule Reader", "assign View-Only Recipients", "assign View-Only Configuration"])

    def test_running_it_twice_changes_nothing(self):
        rc, out, log = self.r["again"]
        self.assertEqual((rc, "WRITE" in log, "> OK" in out), (0, False, True), out)

    def test_wrong_tenant_and_missing_rights_change_nothing(self):
        for case, words in (("wrong", "wrong tenant"), ("notadmin", "NOTADMIN")):
            rc, out, log = self.r[case]
            self.assertIn("stand-in module", log)
            self.assertNotEqual(rc, 0)
            self.assertIn(words, out)
            self.assertNotIn("WRITE", log)
            self.assertNotIn("> OK", out)

    def test_other_exchange_roles_are_refused(self):
        rc, out, _ = self.r["toomuch"]
        self.assertNotEqual(rc, 0)
        self.assertIn("must stay read-only", " ".join(out.replace("|", " ").split()))

    def test_check_only_reads(self):
        rc, out, log = self.r["check"]
        self.assertEqual((rc, "WRITE" in log, "> OK" in out), (0, False, True), out)


if __name__ == "__main__":
    TA.main()
