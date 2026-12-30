import io
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from iris.generator import build_cleanroom_bundle
from iris.ingestor import ingest_artifact
from iris.ir_engine import synthesize_ir
from iris.samples import make_sample_pe
from iris.security import scan_artifact_security
from iris.server import IRisServer


class TestPipelineAndAPI(unittest.TestCase):
    def test_end_to_end_bundle_generation(self):
        name, data = make_sample_pe()
        ing = ingest_artifact(data, name)
        sec = scan_artifact_security(ing)
        ir = synthesize_ir(ing, sec, {"app_name": "CyberCleanApp", "targets": ["windows", "android"]})
        bundle = build_cleanroom_bundle(ir, ing, sec)

        with zipfile.ZipFile(io.BytesIO(bundle), "r") as zf:
            names = set(zf.namelist())
            self.assertIn("cybercleanapp/ir.json", names)
            self.assertIn("cybercleanapp/sbom.cdx.json", names)
            self.assertIn("cybercleanapp/core-rust/src/lib.rs", names)
            self.assertIn("cybercleanapp/android/AndroidManifest.xml", names)
            self.assertIn("cybercleanapp/AUDIT_REPORT.md", names)

    def test_live_http_api_and_security_controls(self):
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as td:
            srv = IRisServer(("127.0.0.1", 0), web_root=root / "web", log_path=Path(td) / "audit.jsonl")
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                # 1. Health & security headers
                with urllib.request.urlopen(f"{base}/api/health") as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
                    self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                    body = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(body["status"], "ok")
                    self.assertTrue(body["audit_chain_valid"])

                # 2. CSRF protection rejects POST without X-IRis-Request
                req_no_csrf = urllib.request.Request(
                    f"{base}/api/analyze",
                    data=json.dumps({"sample": "pe"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_no_csrf)
                self.assertEqual(ctx.exception.code, 403)

                # 3. Valid POST /api/analyze
                req_ok = urllib.request.Request(
                    f"{base}/api/analyze",
                    data=json.dumps({"sample": "apk", "brief": {"app_name": "UniversalApp"}}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-IRis-Request": "1"},
                    method="POST",
                )
                with urllib.request.urlopen(req_ok) as resp:
                    self.assertEqual(resp.status, 200)
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(data["ir"]["app_name"], "UniversalApp")
                    self.assertEqual(data["ingestion"]["metadata"]["format"], "APK")
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
