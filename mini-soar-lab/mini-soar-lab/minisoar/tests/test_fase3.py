"""Tests voor fase 3: risicoscore, correlatie, CTI-cache en migratie."""
import copy
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))

import cti  # noqa: E402
import risk  # noqa: E402
import scoring  # noqa: E402
import store  # noqa: E402
from models import parse_alert  # noqa: E402

FIX = ROOT / "fixtures"
CFG = risk.load_config(None)


def fixture(name, **changes):
    d = json.loads((FIX / name).read_text())
    for path, value in changes.items():
        obj = d
        keys = path.split("__")
        for k in keys[:-1]:
            obj = obj[k]
        obj[keys[-1]] = value
    return d


def wazuh(name="01_ssh_failed_a.json", **changes):
    d = fixture(name, **changes)
    d.pop("minisoar_fixture", None)
    return d


class RiskModelTests(unittest.TestCase):
    def base_case(self, **kw):
        c = {"max_level": 5, "alert_count": 3, "agent_name": "ubuntu-server",
             "srcip": "10.10.20.50", "srcip_scope": "private", "origin": "wazuh"}
        c.update(kw)
        return c

    def test_lab_scenario_three_failures_is_low(self):
        r = risk.compute(self.base_case(), ["timo"], [], None, CFG)
        parts = {p["key"]: p["points"] for p in r["parts"]}
        self.assertEqual(parts, {"ernst": 13, "volume": 10, "doelaccount": 0, "asset": 5,
                                 "correlatie": 0, "cti": 0})
        self.assertEqual((r["score"], r["level"]), (28, "laag"))

    def test_correlation_with_2502_makes_medium(self):
        r = risk.compute(self.base_case(), ["timo"], ["2502"], None, CFG)
        self.assertEqual((r["score"], r["level"]), (38, "middel"))
        corr = next(p for p in r["parts"] if p["key"] == "correlatie")
        self.assertIn("2502", corr["detail"])

    def test_brute_force_on_root_is_high(self):
        r = risk.compute(self.base_case(max_level=10, alert_count=12), ["root"], ["5760"], None, CFG)
        self.assertEqual(r["level"], "hoog")
        self.assertEqual(r["score"], 25 + 30 + 10 + 5 + 10)

    def test_private_ip_cti_not_applicable(self):
        part = risk.cti_part(self.base_case(), None, CFG)
        self.assertEqual(part["points"], 0)
        self.assertIn("privé", part["detail"])

    def test_fixture_never_uses_cti(self):
        part = risk.cti_part(self.base_case(srcip="8.8.8.8", srcip_scope="public", origin="fixture"),
                             {"status": "ok", "abuse_score": 100}, CFG)
        self.assertEqual(part["points"], 0)
        self.assertIn("testfixture", part["detail"])

    def test_public_ip_cti_points(self):
        part = risk.cti_part(self.base_case(srcip="8.8.8.8", srcip_scope="public"),
                             {"status": "ok", "abuse_score": 75, "total_reports": 12, "country_code": "CN"}, CFG)
        self.assertEqual(part["points"], 15)
        self.assertIn("75/100", part["detail"])

    def test_score_capped_at_100(self):
        r = risk.compute(self.base_case(max_level=16, alert_count=50, srcip="8.8.8.8", srcip_scope="public"),
                         ["root"], ["2502"], {"status": "ok", "abuse_score": 100}, CFG)
        self.assertEqual(r["score"], 100)

    def test_config_override(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"asset": {"agents": {"ubuntu-server": "hoog"}}, "thresholds": {"middel": 20}}, f)
        try:
            cfg = risk.load_config(f.name)
            self.assertEqual(cfg["asset"]["agents"]["ubuntu-server"], "hoog")
            self.assertEqual(cfg["thresholds"]["hoog"], 60)  # niet overschreven blijft standaard
            r = risk.compute(self.base_case(), ["timo"], [], None, cfg)
            self.assertEqual((r["score"], r["level"]), (33, "middel"))
        finally:
            os.unlink(f.name)


class StoreScoringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "t.db")
        store.init_db(self.db)
        self.conn = store.connect(self.db)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def ingest(self, payload, origin="wazuh"):
        a, d, w = parse_alert(payload)
        res = store.ingest(self.conn, origin, a, d, w, 600)
        scoring.rescore(self.conn, res["case_id"], CFG)
        return res

    def case(self, cid):
        return store.get_case(self.conn, cid)

    def test_risk_saved_and_returned(self):
        r = self.ingest(wazuh())
        self.ingest(wazuh("02_ssh_failed_b_zelfde_case.json"))
        c = self.case(r["case_id"])
        self.assertEqual(c["risk_level"], "laag")
        self.assertEqual(c["risk_score"], 13 + 5 + 0 + 5)  # 2 alerts -> volume 5
        self.assertIsInstance(c["risk_breakdown"], list)
        self.assertEqual(store.list_cases(self.conn, None, 10)[0]["risk_score"], c["risk_score"])

    def test_2502_correlates_both_cases(self):
        r1 = self.ingest(wazuh())
        r2 = self.ingest(wazuh(**{"id": "1794234200.200001", "rule__id": "2502", "rule__level": 10,
                                  "rule__description": "syslog: User missed the password more than one time"}))
        self.assertNotEqual(r1["case_id"], r2["case_id"])
        c1, c2 = self.case(r1["case_id"]), self.case(r2["case_id"])
        corr1 = next(p for p in c1["risk_breakdown"] if p["key"] == "correlatie")
        corr2 = next(p for p in c2["risk_breakdown"] if p["key"] == "correlatie")
        self.assertEqual((corr1["points"], corr2["points"]), (10, 10))
        self.assertIn("2502", corr1["detail"])
        self.assertIn("5760", corr2["detail"])

    def test_correlation_ignores_other_origin_and_ip(self):
        r1 = self.ingest(wazuh())
        self.ingest(fixture("01_ssh_failed_a.json", id="1794234200.300001", rule__id="2502"), origin="fixture")
        self.ingest(wazuh(**{"id": "1794234200.300002", "rule__id": "5710", "data__srcip": "10.10.20.99"}))
        corr = next(p for p in self.case(r1["case_id"])["risk_breakdown"] if p["key"] == "correlatie")
        self.assertEqual(corr["points"], 0)

    def test_migration_from_v1_database(self):
        old = os.path.join(self.tmp.name, "oud.db")
        conn = sqlite3.connect(old)
        schema_v1 = store.SCHEMA.split("CREATE TABLE IF NOT EXISTS cti_cache")[0]
        conn.executescript(schema_v1)
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
        conn.close()
        store.init_db(old)
        c = store.connect(old)
        cols = {r["name"] for r in c.execute("PRAGMA table_info(cases)")}
        self.assertTrue(set(store.CASE_RISK_COLUMNS) <= cols)
        self.assertEqual(c.execute("PRAGMA user_version").fetchone()[0], store.SCHEMA_VERSION)
        for table in ("cti_cache", "actions", "action_events"):
            self.assertIsNotNone(c.execute("SELECT 1 FROM sqlite_master WHERE name=?", (table,)).fetchone(), table)
        c.close()
        store.init_db(old)  # tweede keer: geen fout

    def test_needs_cti_only_wazuh_public(self):
        self.assertTrue(scoring.needs_cti("wazuh", "8.8.8.8"))
        self.assertFalse(scoring.needs_cti("wazuh", "10.10.20.50"))
        self.assertFalse(scoring.needs_cti("fixture", "8.8.8.8"))
        self.assertFalse(scoring.needs_cti("wazuh", None))

    def test_enrich_uses_cache_and_keeps_good_value_on_error(self):
        calls = []

        def ok(ip, key, days):
            calls.append(ip)
            return {"ip": ip, "provider": "abuseipdb", "status": "ok", "abuse_score": 90,
                    "total_reports": 5, "fetched_at": "2026-11-23T10:00:00+00:00"}

        def fail(ip, key, days):
            calls.append(ip)
            return {"ip": ip, "provider": "abuseipdb", "status": "error", "error": "x",
                    "fetched_at": "2026-11-23T11:00:00+00:00"}

        rec = scoring.enrich_ip(self.conn, "8.8.8.8", "k", CFG, check=ok)
        self.assertEqual(rec["abuse_score"], 90)
        # Verse cache: geen tweede opvraging. (fetched_at in het verleden -> forceer)
        scoring.enrich_ip(self.conn, "8.8.8.8", "k", CFG, check=fail, force=True)
        self.assertEqual(store.cti_get(self.conn, "8.8.8.8")["abuse_score"], 90)
        self.assertEqual(len(calls), 2)

    def test_public_ip_case_gets_cti_points(self):
        r = self.ingest(wazuh(**{"data__srcip": "8.8.8.8"}))
        store.cti_put(self.conn, {"ip": "8.8.8.8", "provider": "abuseipdb", "status": "ok",
                                  "abuse_score": 100, "fetched_at": "2026-11-23T10:00:00+00:00"})
        scoring.rescore(self.conn, r["case_id"], CFG)
        part = next(p for p in self.case(r["case_id"])["risk_breakdown"] if p["key"] == "cti")
        self.assertEqual(part["points"], 20)


class AbuseIPDBClientTests(unittest.TestCase):
    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.close()

    def test_parses_response_and_sends_headers(self):
        seen = {}

        def opener(req, timeout):
            seen["url"], seen["headers"] = req.full_url, dict(req.header_items())
            body = {"data": {"ipAddress": "118.25.6.39", "abuseConfidenceScore": 100, "totalReports": 42,
                             "countryCode": "CN", "isp": "Tencent", "usageType": "Data Center",
                             "isWhitelisted": False, "lastReportedAt": "2026-11-20T10:00:00+00:00"}}
            return self.Resp(json.dumps(body).encode())

        rec = cti.abuseipdb_check("118.25.6.39", "geheim", 90, opener=opener)
        self.assertEqual((rec["status"], rec["abuse_score"], rec["total_reports"]), ("ok", 100, 42))
        self.assertIn("ipAddress=118.25.6.39", seen["url"])
        self.assertIn("maxAgeInDays=90", seen["url"])
        self.assertEqual(seen["headers"].get("Key"), "geheim")
        self.assertEqual(seen["headers"].get("Accept"), "application/json")

    def test_rate_limit_and_errors(self):
        def limited(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", {}, io.BytesIO(b""))

        def down(req, timeout):
            raise urllib.error.URLError("timeout")

        self.assertEqual(cti.abuseipdb_check("8.8.8.8", "k", opener=limited)["status"], "rate_limited")
        self.assertEqual(cti.abuseipdb_check("8.8.8.8", "k", opener=down)["status"], "error")
        self.assertEqual(cti.abuseipdb_check("8.8.8.8", "")["status"], "not_configured")

    def test_private_ip_never_sent(self):
        def opener(req, timeout):
            raise AssertionError("privé-IP mag niet naar buiten")

        self.assertEqual(cti.abuseipdb_check("10.10.20.50", "k", opener=opener)["status"], "error")


if __name__ == "__main__":
    unittest.main()
