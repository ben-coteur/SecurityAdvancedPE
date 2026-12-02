"""Tests voor persoonlijke accounts (versie 0.5): rollen, noodtoegang, vier-ogenprincipe, audittrail."""
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import accounts  # noqa: E402
import response  # noqa: E402
import store  # noqa: E402
import scoring  # noqa: E402
from models import parse_alert  # noqa: E402
from test_fase4 import CFG, RC, FakeBlocker, alert  # noqa: E402

TOK_TIMO = "a1" * 32
TOK_BEN = "b2" * 32
TOK_DOCENT = "c3" * 32
SHARED = "d4" * 32


def accounts_doc():
    return {"accounts": [
        {"naam": "timo", "rol": "admin", "token_sha256": accounts.token_hash(TOK_TIMO)},
        {"naam": "ben", "rol": "analist", "token_sha256": accounts.token_hash(TOK_BEN)},
        {"naam": "docent", "rol": "lezer", "token_sha256": accounts.token_hash(TOK_DOCENT)},
    ]}


class AccountTests(unittest.TestCase):
    def setUp(self):
        self.acc = accounts.parse_accounts(accounts_doc())

    def test_token_identifies_person_and_role(self):
        a = accounts.authenticate(TOK_BEN, self.acc, SHARED, "10.10.40.10")
        self.assertEqual((a.name, a.role), ("ben", "analist"))
        self.assertIsNone(accounts.authenticate("x" * 64, self.acc, SHARED, "10.10.40.10"))
        self.assertIsNone(accounts.authenticate("", self.acc, SHARED, "10.10.40.10"))

    def test_role_permissions(self):
        lezer = accounts.Account("docent", "lezer")
        analist = accounts.Account("ben", "analist")
        admin = accounts.Account("timo", "admin")
        self.assertTrue(lezer.can("lezen"))
        self.assertFalse(lezer.can("respons"))
        self.assertFalse(lezer.can("cti"))
        self.assertTrue(analist.can("respons") and analist.can("cti"))
        self.assertFalse(analist.can("vier-ogen-overschrijven"))
        self.assertTrue(admin.can("vier-ogen-overschrijven"))

    def test_shared_token_only_local_once_accounts_exist(self):
        local = accounts.authenticate(SHARED, self.acc, SHARED, "127.0.0.1")
        self.assertEqual((local.name, local.role), ("gedeeld-admin", "admin"))
        self.assertIsNone(accounts.authenticate(SHARED, self.acc, SHARED, "10.10.40.10"))
        # Zonder persoonlijke accounts werkt het gedeelde token zoals in versie 0.4.
        self.assertIsNotNone(accounts.authenticate(SHARED, [], SHARED, "10.10.40.10"))

    def test_invalid_files_refused(self):
        bad = [
            {},
            {"accounts": [{"naam": "Timo", "rol": "admin", "token_sha256": "0" * 64}]},       # hoofdletter
            {"accounts": [{"naam": "systeem", "rol": "admin", "token_sha256": "0" * 64}]},    # gereserveerd
            {"accounts": [{"naam": "timo", "rol": "root", "token_sha256": "0" * 64}]},        # rol
            {"accounts": [{"naam": "timo", "rol": "admin", "token_sha256": "geen-hash"}]},    # hash
        ]
        for doc in bad:
            with self.assertRaises(accounts.AccountError, msg=doc):
                accounts.parse_accounts(doc)
        dup = accounts_doc()
        dup["accounts"].append({"naam": "timo", "rol": "lezer", "token_sha256": "e" * 64})
        with self.assertRaises(accounts.AccountError):
            accounts.parse_accounts(dup)

    def test_missing_file_means_no_accounts(self):
        self.assertEqual(accounts.load_accounts("/bestaat/niet.json"), [])
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "accounts.json")
            Path(p).write_text(json.dumps(accounts_doc()))
            self.assertEqual([a.name for a, _ in accounts.load_accounts(p)], ["timo", "ben", "docent"])
            self.assertNotIn(TOK_TIMO, Path(p).read_text())  # alleen hashes in het bestand


class FourEyesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "t.db")
        store.init_db(self.db)
        self.conn = store.connect(self.db)
        self.b = FakeBlocker()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def ingest(self, payload):
        a, d, w = parse_alert(payload)
        res = store.ingest(self.conn, "wazuh", a, d, w, 600)
        for sc in scoring.rescore(self.conn, res["case_id"], CFG):
            response.maybe_auto_propose(self.conn, sc["case_id"], RC)
        return res["case_id"]

    def actions(self):
        return response.list_actions(self.conn)

    def brute_force(self):
        for i in range(12):
            cid = self.ingest(alert(i, user="root"))
        self.ingest(alert(50, user="root", rule="5763", level=10))
        return cid

    def medium_case(self):
        for i in range(3):
            cid = self.ingest(alert(i))
        self.ingest(alert(10, rule="2502", level=10))
        return cid

    def test_analyst_cannot_approve_own_proposal(self):
        a = response.propose(self.conn, self.medium_case(), RC, by="ben")
        with self.assertRaises(response.ResponseError) as ctx:
            response.approve(self.conn, a["id"], self.b, RC, by="ben", role="analist")
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(self.b.calls, [])
        self.assertEqual(self.actions()[0]["status"], "voorgesteld")

    def test_other_analyst_approves_and_is_recorded(self):
        a = response.propose(self.conn, self.medium_case(), RC, by="ben")
        r = response.approve(self.conn, a["id"], self.b, RC, by="anna", role="analist")
        self.assertEqual((r["status"], r["decided_by"]), ("actief", "anna"))
        events = self.actions()[0]["events"]
        self.assertIn("door anna (analist)", [e["detail"] for e in events if e["event"] == "goedgekeurd"][0])

    def test_admin_override_is_visible_in_audit(self):
        a = response.propose(self.conn, self.medium_case(), RC, by="timo")
        r = response.approve(self.conn, a["id"], self.b, RC, by="timo", role="admin")
        self.assertEqual(r["status"], "actief")
        detail = [e["detail"] for e in self.actions()[0]["events"] if e["event"] == "goedgekeurd"][0]
        self.assertIn("vier-ogenprincipe overschreven", detail)

    def test_system_proposal_any_analyst(self):
        cid = self.brute_force()
        aid = self.actions()[0]["id"]
        r = response.approve(self.conn, aid, self.b, RC, by="ben", role="analist")
        self.assertEqual((r["status"], r["decided_by"], r["proposed_by"]), ("actief", "ben", "systeem"))
        self.assertTrue(cid)

    def test_reject_records_person(self):
        a = response.propose(self.conn, self.medium_case(), RC, by="ben")
        r = response.reject(self.conn, a["id"], by="timo")
        self.assertEqual((r["status"], r["decided_by"], r["ended_by"]), ("geweigerd", "timo", "timo"))

    def test_release_records_person(self):
        self.brute_force()
        aid = self.actions()[0]["id"]
        response.approve(self.conn, aid, self.b, RC, by="ben", role="analist")
        r = response.release(self.conn, aid, self.b, RC, by="timo")
        self.assertEqual((r["status"], r["ended_by"]), ("opgeheven", "timo"))


class MigrationV4Tests(unittest.TestCase):
    def test_v3_database_gets_actor_columns(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "v3.db")
            conn = sqlite3.connect(path)
            schema_v3 = store.SCHEMA.replace(",\n    decided_by       TEXT,\n    ended_by         TEXT\n", "\n")
            self.assertNotIn("decided_by", schema_v3)
            conn.executescript(schema_v3)
            conn.execute("PRAGMA user_version = 3")
            conn.commit()
            conn.close()
            store.init_db(path)
            c = store.connect(path)
            cols = {r["name"] for r in c.execute("PRAGMA table_info(actions)")}
            self.assertTrue(set(store.ACTION_ACTOR_COLUMNS) <= cols)
            self.assertEqual(c.execute("PRAGMA user_version").fetchone()[0], 4)
            c.close()


if __name__ == "__main__":
    unittest.main()
