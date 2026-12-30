#!/usr/bin/env python3
"""Times are stored in UTC and shown in the viewer's time zone.   ../venv/bin/python tests/test_times.py"""
import datetime as dt, json, os, sys, time, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["TZ"] = "America/Chicago"      # stands in for the server's own zone
time.tzset()
import test_access as TA
import m365lib as M
import alerts, analyst, mailtrace as MT, reports as RP
D, A, CUST = TA.D, TA.A, TA.CUST


class Zones(unittest.TestCase):
    def tearDown(self):
        M.set_zone(None)

    def test_winter_summer_and_day(self):
        M.set_zone("America/Chicago")
        self.assertEqual(M.show("2026-12-30T05:30:00Z"), "2026-12-29 11:30:00 PM")
        self.assertEqual(M.show("2026-07-01T05:30:00", 16, True), "2026-07-01 12:30 AM CDT")
        self.assertEqual(M.show("2026-12-30T18:05:00", 16), "2026-12-30 12:05 PM")
        self.assertEqual(M.show("2026-12-30T21:05:00", 13), "2026-12-30 3 PM")
        self.assertEqual(M.show("2026-12-30T05:30:00", 10), "2026-12-29")
        self.assertEqual(M.local_day("2026-12-30T05:59:59"), "2026-12-29")
        self.assertEqual(M.day_range("2026-12-29"), ("2026-12-29T06:00:00", "2026-12-30T06:00:00"))
        self.assertEqual(M.day_range("2026-03-08"), ("2026-03-08T06:00:00", "2026-03-09T05:00:00"))   # 23-hour day
        self.assertEqual(M.day_range("2026-11-01"), ("2026-11-01T05:00:00", "2026-11-02T06:00:00"))   # 25-hour day
        self.assertEqual(M.day_range("2026-13-45"), ("9999", "9999"))

    def test_other_zones(self):
        for z, want in (("America/New_York", "2026-12-30 12:30 AM EST"), ("America/Indianapolis", "2026-12-30 12:30 AM EST"),
                        ("Asia/Calcutta", "2026-12-30 11:00 AM IST"), ("UTC", "2026-12-30 5:30 AM UTC"),
                        ("../../etc/passwd", "2026-12-29 11:30 PM CST"), ("Nope/Zone", "2026-12-29 11:30 PM CST"), (None, "2026-12-29 11:30 PM CST")):
            M.set_zone(z)
            self.assertEqual(M.show("2026-12-30T05:30:00Z", 16, True), want, z)

    def test_not_times(self):
        self.assertEqual(M.show(None), "")
        self.assertEqual(M.show("2026-12-30"), "2026-12-30")
        self.assertEqual(M.show("0001-01-01T00:00:00Z"), "0001-01-01 00:00:00Z"[:19])
        self.assertEqual(M.show_mail_date("rubbish"), "rubbish")
        self.assertEqual(M.show_mail_date("Tue, 29 Dec 2026 21:00:00 -0800"), "2026-12-29 11:00:00 PM CST")

    def test_text_and_raw(self):
        self.assertEqual(M.localize("changed at 2026-12-28 21:00 UTC."), "changed at 2026-12-28 3:00 PM CST.")
        self.assertEqual(M.localize("rule 2026-12-28 21:00 stays"), "rule 2026-12-28 21:00 stays")
        self.assertEqual(M.localize({"CreationTime": "2026-12-28T21:00:00", "n": 5, "l": ["2026-07-01T00:00:00.1234567Z"]}, True),
                         {"CreationTime": "2026-12-28 3:00:00 PM CST", "n": 5, "l": ["2026-06-30 7:00:00.1234567 PM CDT"]})
        self.assertEqual(MT.fmt_time("2026-12-30T05:30:00"), "Tue Dec 29 2026, 11:30:00 PM CST")

    def test_storage_form(self):
        M.set_zone("America/Chicago")
        with M.for_storage():
            kept = M.show("2026-12-30T21:05:00", 16, True)
        self.assertEqual(kept, "2026-12-30 21:05 UTC")
        self.assertEqual(M.localize(kept), "2026-12-30 3:05 PM CST")
        self.assertEqual(M.zone_name(), "America/Chicago")

    def test_alert_delivery(self):
        a = {"kind": "new", "sev": "High", "title": "T", "key": "x", "detail": "at 2026-12-28 21:00 UTC.", "link": "/", "new_items": "[]",
             "created": "2026-12-30T05:30:00"}
        c = {"DASHBOARD_BASE": "http://x"}
        for text in (alerts.compose_email(c, a, "Cust")[1], json.dumps(alerts.teams_payload(c, a, "Cust"))):
            self.assertIn("2026-12-28 3:00 PM CST", text)
            self.assertIn("2026-12-29 11:30 PM CST", text)
            self.assertNotIn("UTC", text)


class Pages(unittest.TestCase):
    """The same data asked for by two browsers in different zones."""
    @classmethod
    def setUpClass(cls):
        c = M.db()
        c.execute("INSERT OR REPLACE INTO tenants VALUES (?,?,?)", (CUST, "Cust", "2026-01-01T00:00:00"))
        today = M.utcnow().date()
        cls.at = f"{today}T04:30:00"                  # yesterday evening in Chicago, today in London
        raw = {"CreationTime": cls.at, "Operation": "Op", "Workload": "Exchange", "UserId": "a@cust.test"}
        cols = [r[1] for r in c.execute("PRAGMA table_info(events)")]
        v = {"id": "ev-1", "tenant_id": CUST, "creation_time": cls.at, "workload": "Exchange", "operation": "Op", "user_id": "a@cust.test",
             "raw": json.dumps(raw)}
        c.execute(f"INSERT INTO events ({','.join(v)}) VALUES ({','.join('?' * len(v))})", tuple(v.values()))
        c.commit()
        cls.today, cls.yday = str(today), str(today - dt.timedelta(days=1))
        A.db().execute("INSERT INTO users (tenant_id, object_id, email, name, role, scope, added, added_by) VALUES (?,?,?,?,?,?,?,?)",
                       (TA.OWN, TA.OID(77), "tz@own.test", "Tz", "admin", "*", "2026-01-01T00:00:00", "test"))
        A.db().commit()
        u = A.db().execute("SELECT * FROM users WHERE email='tz@own.test'").fetchone()
        cls.sid = A.new_session(dict(u), "127.0.0.1", "t", "test")

    def get(self, path, zone):
        w = TA.Web()
        w.cookie = f"{A.COOKIE}={self.sid}" + (f"; m365tool_tz={zone}" if zone else "")
        return w.get(path)

    def test_day_filter_matches_shown_time(self):
        P = f"/t/{CUST}/events"
        for zone, day, other, shown in (("America/Chicago", self.yday, self.today, None), ("Europe/London", self.today, self.yday, None),
                                        (None, self.yday, self.today, None)):
            hit, miss = self.get(f"{P}?day={day}", zone)[2], self.get(f"{P}?day={other}", zone)[2]
            self.assertIn("/event/ev-1", hit, zone)
            self.assertNotIn("/event/ev-1", miss, zone)
            M.set_zone(zone)
            want = M.show(self.at)
            M.set_zone(None)
            self.assertIn(want, hit)
            self.assertIn(f"day={day}", self.get(P, zone)[2])          # the "By day" bar links to that same day

    def test_header_record_and_csv(self):
        self.assertRegex(self.get("/", "Europe/London")[2], r"times (GMT|BST) ")
        self.assertRegex(self.get("/", "bad'zone<x>")[2], r"times C[SD]T ")
        rec = self.get(f"/t/{CUST}/event/ev-1", "America/Chicago")[2]
        self.assertRegex(rec, rf"{self.yday} 1[01]:30:00 PM C[SD]T")
        rid = next(r["id"] for r in RP.R if r["kind"] == "events" and r["where"] == "1=1") if any(
            r["kind"] == "events" and r["where"] == "1=1" for r in RP.R) else None
        if rid:
            self.assertIn(self.yday, self.get(f"/t/{CUST}/report/{rid}?format=csv", "America/Chicago")[2])

    def test_job_keeps_zone(self):
        out = {}
        for z in ("America/New_York", "Asia/Tokyo"):
            M.set_zone(z)
            j = D.job(("tz-test",), lambda: MT.fmt_time("2026-12-30T05:30:00"))
            while j["state"] != "done":
                time.sleep(0.01)
            out[z] = j["result"]
        M.set_zone(None)
        self.assertTrue(out["America/New_York"].endswith(" 12:30:00 AM EST") and out["Asia/Tokyo"].endswith(" 2:30:00 PM JST"), out)


if __name__ == "__main__":
    TA.main()
