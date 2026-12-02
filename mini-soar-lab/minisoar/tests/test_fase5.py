"""Tests voor deel 15: HTTPS. Integrator met certificaatcontrole en vastgepinde lab-CA, API-documentatie uit."""
import http.server
import importlib
import importlib.machinery
import importlib.util
import json
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))
TOKEN = "t" * 40


def load_integrator(log_file: Path, ca_file: Path):
    loader = importlib.machinery.SourceFileLoader("custom_minisoar", str(ROOT / "integrations" / "custom-minisoar"))
    spec = importlib.util.spec_from_loader("custom_minisoar", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    mod.LOG_FILE = str(log_file)
    mod.CA_FILE = str(ca_file)
    return mod


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def make_ca(d: Path, name: str, net: str = "127.0.0.0/255.255.255.0"):
    openssl("req", "-x509", "-new", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-days", "2", "-subj", f"/CN={name}", "-keyout", f"{name}.key", "-out", f"{name}.crt",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", f"nameConstraints=critical,permitted;IP:{net},permitted;DNS:soar", cwd=d)


def make_server(d: Path, ca: str, san: str):
    openssl("req", "-new", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-subj", "/CN=soar", "-keyout", "server.key", "-out", "server.csr", cwd=d)
    (d / "ext.cnf").write_text(f"basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName={san}\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", f"{ca}.crt", "-CAkey", f"{ca}.key", "-set_serial", "7",
            "-days", "2", "-extfile", "ext.cnf", "-out", "server.crt", cwd=d)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = json.dumps({"result": "created"}).encode()
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@unittest.skipUnless(shutil.which("openssl"), "openssl niet beschikbaar")
class IntegratorTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.d = Path(cls.tmp.name)
        make_ca(d, "labca")
        make_ca(d, "andereca")
        make_server(d, "labca", "IP:127.0.0.1,DNS:soar")
        cls.httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(d / "server.crt", d / "server.key")
        cls.httpd.socket = ctx.wrap_socket(cls.httpd.socket, server_side=True)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        (d / "alert.json").write_text(json.dumps({"id": "1.2", "rule": {"id": "5760", "level": 5}}))

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.tmp.cleanup()

    def run_integrator(self, ca: str, url: str, alert: str = "alert.json"):
        log = self.d / f"log-{self.id().rsplit('.', 1)[-1]}.txt"
        mod = load_integrator(log, self.d / ca)
        rc = mod.main(["custom-minisoar", str(self.d / alert), TOKEN, url])
        return rc, log.read_text() if log.exists() else ""

    def test_lab_ca_accepted(self):
        rc, log = self.run_integrator("labca.crt", f"https://127.0.0.1:{self.port}/api/v1/alerts")
        self.assertEqual(rc, 0, log)
        self.assertIn("HTTP 201", log)
        self.assertNotIn(TOKEN, log)

    def test_other_ca_refused(self):
        rc, log = self.run_integrator("andereca.crt", f"https://127.0.0.1:{self.port}/api/v1/alerts")
        self.assertEqual(rc, 1)
        self.assertIn("TLS-fout, niets verstuurd", log)

    def test_hostname_mismatch_refused(self):
        rc, log = self.run_integrator("labca.crt", f"https://localhost:{self.port}/api/v1/alerts")
        self.assertEqual(rc, 1)
        self.assertIn("TLS-fout", log)

    def test_name_constraints_block_foreign_address(self):
        # Zelfs met de CA-sleutel kan de lab-CA geen geldig certificaat buiten het lab-netwerk maken.
        d = self.d / "nc"
        d.mkdir()
        for f in ("labca.crt", "labca.key"):
            shutil.copy(self.d / f, d / f)
        make_server(d, "labca", "IP:192.0.2.10")
        res = subprocess.run(["openssl", "verify", "-CAfile", "labca.crt", "server.crt"], cwd=d,
                             capture_output=True, text=True)
        self.assertNotEqual(res.returncode, 0)

    def test_other_scheme_refused(self):
        rc, log = self.run_integrator("labca.crt", "file:///etc/passwd")
        self.assertEqual(rc, 2)
        self.assertIn("http:// of https://", log)

    def test_non_object_json_refused(self):
        (self.d / "lijst.json").write_text("[1, 2]")
        rc, log = self.run_integrator("labca.crt", f"https://127.0.0.1:{self.port}/api/v1/alerts", "lijst.json")
        self.assertEqual(rc, 1)
        self.assertIn("geen JSON-object", log)


class ApiDocsTests(unittest.TestCase):
    def test_docs_disabled_by_default(self):
        try:
            main = importlib.import_module("main")
        except ModuleNotFoundError as exc:
            self.skipTest(f"FastAPI niet geïnstalleerd: {exc}")
        self.assertIsNone(main.app.docs_url)
        self.assertIsNone(main.app.redoc_url)
        self.assertIsNone(main.app.openapi_url)


if __name__ == "__main__":
    unittest.main()
