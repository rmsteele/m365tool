"""A stalled Exchange read is stopped, tried once more, and does not hold up the run.   ../venv/bin/python tests/test_exo.py"""
import json, os, sqlite3, stat, sys, tempfile, time, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import exo

T = {"tenant_id": "22222222-2222-4222-8222-222222222222", "client_id": "app", "crt": "c", "key": "k"}
PWSH = '#!/bin/bash\necho x >> "{d}/runs"\n[ $(wc -l < "{d}/runs") -le {stalls} ] && exec sleep 30\n{end}\n'


class Stall(unittest.TestCase):
    def go(self, stalls, end="echo '{\"ok\": true}'"):
        d = tempfile.mkdtemp()
        with open(f"{d}/pwsh", "w") as f:
            f.write(PWSH.replace("{d}", d).replace("{stalls}", str(stalls)).replace("{end}", end))
        os.chmod(f"{d}/pwsh", stat.S_IRWXU)
        c = sqlite3.connect(":memory:")
        c.execute("CREATE TABLE snapshots (tenant_id, kind, taken, ok, data, PRIMARY KEY (tenant_id, kind))")
        start = time.time()
        try:
            with mock.patch.object(exo, "READ_LIMIT", 1), mock.patch.object(exo, "initial_domain", lambda *a: "x.onmicrosoft.com"), \
                    mock.patch.dict(os.environ, {"PATH": f"{d}:{os.environ['PATH']}"}):
                exo.inventory(c, T)
            err = None
        except RuntimeError as ex:
            err = str(ex)
        self.assertLess(time.time() - start, 6)
        with open(f"{d}/runs") as f:
            return err, len(f.readlines()), c.execute("SELECT ok FROM snapshots").fetchall()

    def test_normal(self):
        self.assertEqual(self.go(0), (None, 1, [(1,)]))

    def test_one_stall_recovers(self):
        self.assertEqual(self.go(1), (None, 2, [(1,)]))

    def test_two_stalls_give_up_in_plain_words(self):
        err, runs, saved = self.go(9)
        self.assertEqual((runs, saved), (2, []))
        self.assertIn("did not answer", err)

    def test_a_real_error_is_not_retried(self):
        err, runs, _ = self.go(0, "echo 'Access denied' >&2; exit 1")
        self.assertEqual(runs, 1)
        self.assertIn("denied", err)


if __name__ == "__main__":
    unittest.main()
