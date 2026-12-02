"""Tests voor fase 4: voorstel, goedkeuring, verval, herstel en weigeringen."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))

import response  # noqa: E402
import risk  # noqa: E402
import scoring  # noqa: E402
import store  # noqa: E402
from models import parse_alert  # noqa: E402

CFG = risk.load_config(None)
RC = response.ResponseConfig(enabled=True)


class FakeBlocker:
    def __init__(self):
        self.table = set()
        self.calls = []
        self.fail = False

    def add(self, ip):
        self.calls.append(("add", ip))
        if self.fail:
            raise response.ResponseError("pfSense niet bereikbaar", 502)
        self.table.add(ip)

    def delete(self, ip):
        self.calls.append(("del", ip))
        if self.fail:
            raise response.ResponseError("pfSense niet bereikbaar", 502)
        self.table.discard(ip)

    def list(self):
        if self.fail:
            raise response.ResponseError("pfSense niet bereikbaar", 502)
        return set(self.table)


def alert(i, user="timo", ip="10.10.20.50", rule="5760", level=5, fixture=False):
    d = json.loads((ROOT / "fixtures" / "01_ssh_failed_a.json").read_text())
    if not fixture:
        d.pop("minisoar_fixture")
    d["id"] = f"1795400000.{700000 + i}"
    d["timestamp"] = f"2026-11-23T14:{10 + i // 60:02d}:{i % 60:02d}.000+0000"
    d["rule"].update({"id": rule, "level": level})
    d["data"].update({"srcip": ip, "dstuser": user})
    return d


class ResponseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "t.db")
        store.init_db(self.db)
        self.conn = store.connect(self.db)
        self.b = FakeBlocker()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def ingest(self, payload, origin="wazuh"):
        a, d, w = parse_alert(payload)
        res = store.ingest(self.conn, origin, a, d, w, 600)
        for sc in scoring.rescore(self.conn, res["case_id"], CFG):
            response.maybe_auto_propose(self.conn, sc["case_id"], RC)
        return res["case_id"]

    def actions(self):
        return response.list_actions(self.conn)

    def brute_force(self, ip="10.10.20.50", fixture=False):
        """12 foute wachtwoorden voor root plus regel 5763 (brute force), zoals Wazuh dat
        bij zoveel pogingen meldt. Geeft de id van de 5760-case terug."""
        origin = "fixture" if fixture else "wazuh"
        for i in range(12):
            cid = self.ingest(alert(i, user="root", ip=ip, fixture=fixture), origin=origin)
        self.ingest(alert(50, user="root", ip=ip, rule="5763", level=10, fixture=fixture), origin=origin)
        return cid

    # --- voorstellen ---
    def test_high_risk_gets_auto_proposal(self):
        cid = self.brute_force()
        case = store.get_case(self.conn, cid)
        self.assertEqual((case["risk_level"], case["risk_score"]), ("hoog", 68))
        acts = self.actions()
        self.assertEqual(len(acts), 1)
        self.assertEqual((acts[0]["status"], acts[0]["proposed_by"], acts[0]["ip"]),
                         ("voorgesteld", "systeem", "10.10.20.50"))
        self.assertEqual(self.b.calls, [])  # niets op pfSense zonder goedkeuring

    def test_medium_no_auto_but_manual_allowed(self):
        for i in range(3):
            cid = self.ingest(alert(i))
        self.ingest(alert(10, rule="2502", level=10))
        self.assertEqual(store.get_case(self.conn, cid)["risk_level"], "middel")
        self.assertEqual(self.actions(), [])
        a = response.propose(self.conn, cid, RC, by="analist")
        self.assertEqual((a["status"], a["proposed_by"]), ("voorgesteld", "analist"))

    def test_low_risk_manual_refused(self):
        cid = self.ingest(alert(0))
        with self.assertRaises(response.ResponseError) as ctx:
            response.propose(self.conn, cid, RC, by="analist")
        self.assertIn("laag", str(ctx.exception))

    def test_fixture_never_proposed(self):
        cid = self.brute_force(fixture=True)
        self.assertEqual(store.get_case(self.conn, cid)["risk_level"], "hoog")
        self.assertEqual(self.actions(), [])
        with self.assertRaises(response.ResponseError):
            response.propose(self.conn, cid, RC, by="analist")

    def test_management_ip_never_blockable(self):
        cid = self.brute_force(ip="10.10.40.10")
        self.assertEqual(store.get_case(self.conn, cid)["risk_level"], "hoog")
        self.assertEqual(self.actions(), [])
        with self.assertRaises(response.ResponseError) as ctx:
            response.propose(self.conn, cid, RC, by="analist")
        self.assertIn("beschermd", str(ctx.exception))

    def test_is_blockable_rules(self):
        self.assertTrue(response.is_blockable("10.10.20.50", RC)[0])
        for ip in ["10.10.20.1", "10.10.20.0", "10.10.20.255", "10.10.30.10", "10.10.40.20", "8.8.8.8", None, "x"]:
            self.assertFalse(response.is_blockable(ip, RC)[0], ip)

    def test_one_open_action_per_ip(self):
        cid = self.brute_force()
        with self.assertRaises(response.ResponseError):
            response.propose(self.conn, cid, RC, by="analist")
        self.assertEqual(len(self.actions()), 1)

    # --- goedkeuren, verval, opheffen ---
    def approved(self):
        self.brute_force()
        aid = self.actions()[0]["id"]
        return response.approve(self.conn, aid, self.b, RC)

    def test_approve_blocks_with_expiry(self):
        a = self.approved()
        self.assertEqual(a["status"], "actief")
        self.assertIn("10.10.20.50", self.b.table)
        self.assertIsNotNone(a["expires_at"])
        events = [e["event"] for e in self.actions()[0]["events"]]
        self.assertEqual(events, ["voorgesteld", "goedgekeurd", "actief"])

    def test_double_approve_refused(self):
        a = self.approved()
        with self.assertRaises(response.ResponseError):
            response.approve(self.conn, a["id"], self.b, RC)
        self.assertEqual(self.b.calls.count(("add", "10.10.20.50")), 1)

    def test_expiry_removes_block(self):
        a = self.approved()
        self.conn.execute("UPDATE actions SET expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (a["id"],))
        stats = response.tick(self.conn, self.b, RC)
        self.assertEqual(stats["verlopen"], 1)
        self.assertNotIn("10.10.20.50", self.b.table)
        self.assertEqual(self.actions()[0]["status"], "verlopen")

    def test_tick_restores_after_table_reload(self):
        self.approved()
        self.b.table.clear()  # pfSense heeft de tabellen herladen
        stats = response.tick(self.conn, self.b, RC)
        self.assertEqual(stats["hersteld"], 1)
        self.assertIn("10.10.20.50", self.b.table)

    def test_expiry_failure_retries_next_tick(self):
        a = self.approved()
        self.conn.execute("UPDATE actions SET expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (a["id"],))
        self.b.fail = True
        self.assertEqual(response.tick(self.conn, self.b, RC)["fouten"], 1)
        self.assertEqual(self.actions()[0]["status"], "actief")
        self.b.fail = False
        self.assertEqual(response.tick(self.conn, self.b, RC)["verlopen"], 1)

    def test_release_early(self):
        a = self.approved()
        r = response.release(self.conn, a["id"], self.b, RC)
        self.assertEqual(r["status"], "opgeheven")
        self.assertNotIn("10.10.20.50", self.b.table)

    def test_reject(self):
        self.brute_force()
        aid = self.actions()[0]["id"]
        self.assertEqual(response.reject(self.conn, aid)["status"], "geweigerd")
        self.assertEqual(self.b.calls, [])
        with self.assertRaises(response.ResponseError):
            response.approve(self.conn, aid, self.b, RC)

    def test_failed_block_marked_and_new_proposal_possible(self):
        cid = self.brute_force()
        aid = self.actions()[0]["id"]
        self.b.fail = True
        with self.assertRaises(response.ResponseError):
            response.approve(self.conn, aid, self.b, RC)
        self.assertEqual(self.actions()[0]["status"], "mislukt")
        self.b.fail = False
        new = response.propose(self.conn, cid, RC, by="analist")
        self.assertEqual(new["status"], "voorgesteld")

    def test_disabled_response_refuses_approve(self):
        self.brute_force()
        aid = self.actions()[0]["id"]
        with self.assertRaises(response.ResponseError) as ctx:
            response.approve(self.conn, aid, None, response.ResponseConfig(enabled=False))
        self.assertEqual(ctx.exception.status, 503)
        self.assertEqual(self.actions()[0]["status"], "voorgesteld")


class SSHBlockerTests(unittest.TestCase):
    def runner(self, out, code=0, err=""):
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, code, stdout=out, stderr=err)
        return run, calls

    def test_ssh_connection_error_is_unreachable(self):
        # Waargenomen in L16: pfSense gepauzeerd, ssh geeft exitcode 255.
        run, _ = self.runner("", code=255, err="ssh: connect to host 10.10.40.1 port 22: Connection timed out\n")
        b = response.SSHBlocker("10.10.40.1", "admin", "/k", "/kh", runner=run)
        with self.assertRaises(response.ResponseError) as ctx:
            b.add("10.10.20.50")
        self.assertTrue(str(ctx.exception).startswith("pfSense niet bereikbaar"))
        self.assertIn("timed out", str(ctx.exception))

    def test_command_line_is_strict(self):
        run, calls = self.runner("OK add 10.10.20.50\n")
        b = response.SSHBlocker("10.10.40.1", "admin", "/k", "/kh", runner=run)
        b.add("10.10.20.50")
        cmd = calls[0]
        self.assertEqual(cmd[-2:], ["admin@10.10.40.1", "add 10.10.20.50"])
        for opt in ["BatchMode=yes", "StrictHostKeyChecking=yes", "UserKnownHostsFile=/kh", "IdentitiesOnly=yes"]:
            self.assertIn(opt, cmd)
        self.assertIn("/dev/null", cmd)  # geen ssh_config van het systeem

    def test_list_parses_table(self):
        run, _ = self.runner("Could not create directory '/x/.ssh'.\n192.0.2.1\n10.10.20.50\nOK list\n")
        b = response.SSHBlocker("h", "u", "/k", "/kh", runner=run)
        self.assertEqual(b.list(), {"192.0.2.1", "10.10.20.50"})

    def test_error_reply_raises(self):
        run, _ = self.runner("ERROR IP niet toegestaan\n", code=2)
        b = response.SSHBlocker("h", "u", "/k", "/kh", runner=run)
        with self.assertRaises(response.ResponseError) as ctx:
            b.add("10.10.20.50")
        self.assertIn("niet toegestaan", str(ctx.exception))


class PfSenseScriptTests(unittest.TestCase):
    """Het forced-command script met een nagebootste pfctl."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        (d / "bin").mkdir()
        (d / "pfctl").write_text(f'#!/bin/sh\necho "$@" >> {d}/calls\n'
                                 'case "$*" in *"-T show"*) echo "   10.10.20.50";; esac\n')
        (d / "bin" / "logger").write_text("#!/bin/sh\nexit 0\n")
        for f in [d / "pfctl", d / "bin" / "logger"]:
            f.chmod(0o755)
        src = (ROOT / "deploy" / "pfsense" / "soar-blocklist").read_text()
        (d / "s.sh").write_text(src.replace("PFCTL=/sbin/pfctl", f"PFCTL={d}/pfctl"))
        self.d = d

    def tearDown(self):
        self.tmp.cleanup()

    def run_cmd(self, original):
        env = {"PATH": f"{self.d}/bin:/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": original}
        r = subprocess.run(["sh", str(self.d / "s.sh")], env=env, capture_output=True, text=True)
        return r.returncode, r.stdout.strip()

    def test_allowed(self):
        self.assertEqual(self.run_cmd("add 10.10.20.50"), (0, "OK add 10.10.20.50"))
        self.assertEqual(self.run_cmd("del 10.10.20.50"), (0, "OK del 10.10.20.50"))
        self.assertEqual(self.run_cmd("list"), (0, "10.10.20.50\nOK list"))

    def test_refused(self):
        for cmd in ["id", "", "add 10.10.40.10", "add 10.10.20.1", "add 10.10.20.255", "add 10.10.20.5;id",
                    "add $(id)", "add *", "add 10.10.20.50 x", "list x", "add 10.10.20.050"]:
            code, out = self.run_cmd(cmd)
            self.assertNotEqual(code, 0, cmd)
            self.assertTrue(out.startswith("ERROR"), cmd)
        calls = (self.d / "calls").read_text() if (self.d / "calls").exists() else ""
        self.assertEqual(calls, "")


if __name__ == "__main__":
    unittest.main()
