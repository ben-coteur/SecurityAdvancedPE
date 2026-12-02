"""Tests voor validatie en deduplicatie (zonder netwerk of FastAPI).

Uitvoeren vanuit de projectmap:
    python3 -m unittest discover -s tests -v
"""
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))

from pydantic import ValidationError  # noqa: E402

import store  # noqa: E402
from models import parse_alert  # noqa: E402

FIX = ROOT / "fixtures"


def load(name):
    return json.loads((FIX / name).read_text())


class ModelTests(unittest.TestCase):
    def test_fixture_a_parses(self):
        alert, _, wrapped = parse_alert(load("01_ssh_failed_a.json"))
        self.assertFalse(wrapped)
        self.assertEqual(alert.rule.id, "5760")
        self.assertEqual(alert.rule.level, 5)
        self.assertEqual(alert.data.srcip, "10.10.20.50")
        self.assertEqual(alert.srcip_scope, "private")
        self.assertEqual(alert.rule.mitre_ids, ["T1110.001", "T1021.004"])
        self.assertEqual(alert.timestamp.utcoffset().total_seconds(), 0)

    def test_dashboard_export_unwrapped(self):
        alert, d, wrapped = parse_alert(load("04_dashboard_export_source.json"))
        self.assertTrue(wrapped)
        self.assertNotIn("_source", d)
        self.assertEqual(alert.agent.name, "ubuntu-server")

    def test_invalid_level_rejected(self):
        with self.assertRaises(ValidationError):
            parse_alert(load("05_ongeldig_level.json"))

    def test_missing_rule_rejected(self):
        p = load("01_ssh_failed_a.json")
        del p["rule"]
        with self.assertRaises(ValidationError):
            parse_alert(p)

    def test_bad_alert_id_rejected(self):
        p = load("01_ssh_failed_a.json")
        p["id"] = "abc; DROP TABLE alerts"
        with self.assertRaises(ValidationError):
            parse_alert(p)

    def test_invalid_srcip_becomes_none(self):
        p = load("01_ssh_failed_a.json")
        p["data"]["srcip"] = "not-an-ip"
        alert, _, _ = parse_alert(p)
        self.assertIsNone(alert.data.srcip)
        self.assertEqual(alert.srcip_scope, "none")

    def test_public_ip_scope(self):
        p = load("01_ssh_failed_a.json")
        p["data"]["srcip"] = "8.8.8.8"
        alert, _, _ = parse_alert(p)
        self.assertEqual(alert.srcip_scope, "public")


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "t.db")
        store.init_db(self.db)
        self.conn = store.connect(self.db)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def ingest(self, name, origin="fixture", window=600):
        alert, d, w = parse_alert(load(name))
        return store.ingest(self.conn, origin, alert, d, w, window)

    def test_exact_duplicate(self):
        r1 = self.ingest("01_ssh_failed_a.json")
        r2 = self.ingest("01_ssh_failed_a.json")
        self.assertEqual(r1["result"], "created")
        self.assertEqual(r2["result"], "duplicate")
        self.assertEqual(r2["case_id"], r1["case_id"])
        n = self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        self.assertEqual(n, 1)

    def test_same_case_within_window(self):
        r1 = self.ingest("01_ssh_failed_a.json")
        r2 = self.ingest("02_ssh_failed_b_zelfde_case.json")
        self.assertTrue(r1["case_new"])
        self.assertFalse(r2["case_new"])
        self.assertEqual(r1["case_id"], r2["case_id"])
        self.assertEqual(r2["case_alert_count"], 2)

    def test_new_case_outside_window(self):
        r1 = self.ingest("01_ssh_failed_a.json")
        r3 = self.ingest("03_ssh_failed_c_buiten_venster.json")
        self.assertNotEqual(r1["case_id"], r3["case_id"])

    def test_out_of_order_alert_updates_first_seen(self):
        self.ingest("02_ssh_failed_b_zelfde_case.json")
        r = self.ingest("01_ssh_failed_a.json")
        case = store.get_case(self.conn, r["case_id"])
        self.assertTrue(case["first_seen"].startswith("2026-11-09T14:23:11"))
        self.assertTrue(case["last_seen"].startswith("2026-11-09T14:24:02"))

    def test_late_alert_finds_older_case(self):
        # Volgorde zoals in de handmatige test: a, c (nieuwe case), dan export (14:25)
        r1 = self.ingest("01_ssh_failed_a.json")
        r3 = self.ingest("03_ssh_failed_c_buiten_venster.json")
        r4 = self.ingest("04_dashboard_export_source.json")
        self.assertNotEqual(r1["case_id"], r3["case_id"])
        self.assertEqual(r4["case_id"], r1["case_id"])
        self.assertEqual(r4["case_alert_count"], 2)

    def test_origins_never_mix(self):
        rf = self.ingest("01_ssh_failed_a.json", origin="fixture")
        rw = self.ingest("01_ssh_failed_a.json", origin="wazuh")
        self.assertEqual(rw["result"], "created")
        self.assertNotEqual(rf["case_id"], rw["case_id"])
        self.assertEqual(len(store.list_cases(self.conn, "fixture", 10)), 1)
        self.assertEqual(len(store.list_cases(self.conn, "wazuh", 10)), 1)

    def test_invalid_origin_blocked_by_db(self):
        alert, d, w = parse_alert(load("01_ssh_failed_a.json"))
        with self.assertRaises(sqlite3.IntegrityError):
            store.ingest(self.conn, "iets-anders", alert, d, w, 600)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0], 0)

    def test_list_alerts_newest_first_and_filtered(self):
        self.ingest("01_ssh_failed_a.json")
        self.ingest("03_ssh_failed_c_buiten_venster.json")
        self.ingest("02_ssh_failed_b_zelfde_case.json", origin="wazuh")
        alle = store.list_alerts(self.conn, None, 10)
        self.assertEqual(len(alle), 3)
        self.assertTrue(alle[0]["alert_ts"] > alle[-1]["alert_ts"])
        self.assertNotIn("raw_json", alle[0])
        self.assertEqual({a["origin"] for a in store.list_alerts(self.conn, "fixture", 10)}, {"fixture"})
        self.assertEqual(len(store.list_alerts(self.conn, None, 1)), 1)

    def test_case_detail_has_alerts_without_raw(self):
        r = self.ingest("01_ssh_failed_a.json")
        self.ingest("02_ssh_failed_b_zelfde_case.json")
        case = store.get_case(self.conn, r["case_id"])
        self.assertEqual(len(case["alerts"]), 2)
        self.assertNotIn("raw_json", case["alerts"][0])
        self.assertEqual(case["alerts"][0]["mitre_ids"], ["T1110.001", "T1021.004"])


if __name__ == "__main__":
    unittest.main()
