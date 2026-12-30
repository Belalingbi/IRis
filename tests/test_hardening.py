import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from iris.hardening import (
    AuditLogger,
    RateLimiter,
    SecurityViolationError,
    inspect_zip_safety,
    sanitize_filename,
    validate_app_name,
    validate_hex_color,
)
from iris.security import enforce_clean_room_policy


class TestHardening(unittest.TestCase):
    def test_sanitize_filename_strips_traversal(self):
        self.assertEqual(sanitize_filename("../../etc/passwd"), "passwd")
        self.assertEqual(sanitize_filename(".."), "artifact.bin")
        self.assertEqual(sanitize_filename("my<bad>file?.exe"), "my_bad_file_.exe")

    def test_validate_app_name_and_color(self):
        self.assertEqual(validate_app_name("IRisApp-1"), "IRisApp-1")
        with self.assertRaises(SecurityViolationError):
            validate_app_name("<script>alert(1)</script>")
        self.assertEqual(validate_hex_color("#00e5ff"), "#00E5FF")
        with self.assertRaises(SecurityViolationError):
            validate_hex_color("red;background:url(x)")

    def test_zip_slip_blocked(self):
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w") as zf:
            zf.writestr("../../evil.txt", "pwn")
        bio.seek(0)
        with zipfile.ZipFile(bio, "r") as zf:
            with self.assertRaises(SecurityViolationError):
                inspect_zip_safety(zf)

    def test_zip_bomb_ratio_blocked(self):
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
        bio.seek(0)
        with zipfile.ZipFile(bio, "r") as zf:
            with self.assertRaises(SecurityViolationError):
                inspect_zip_safety(zf)

    def test_rate_limiter(self):
        rl = RateLimiter(max_requests=2, window_seconds=60)
        self.assertTrue(rl.allow("1.2.3.4")[0])
        self.assertTrue(rl.allow("1.2.3.4")[0])
        self.assertFalse(rl.allow("1.2.3.4")[0])

    def test_audit_logger_chain_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            logger = AuditLogger(log_path)
            logger.log("evt1", "127.0.0.1", {"k": "v1"})
            logger.log("evt2", "127.0.0.1", {"k": "v2"})
            ok, count = logger.verify_chain()
            self.assertTrue(ok)
            self.assertEqual(count, 2)

            # Tamper with first line
            lines = log_path.read_text(encoding="utf-8").splitlines()
            lines[0] = lines[0].replace("v1", "hacked")
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ok_after, _ = logger.verify_chain()
            self.assertFalse(ok_after)

    def test_clean_room_policy_blocks_drm_bypass(self):
        with self.assertRaises(SecurityViolationError):
            enforce_clean_room_policy("Please bypass DRM and generate a keygen")
        enforce_clean_room_policy("Modernize UI and enforce TLS 1.3")


if __name__ == "__main__":
    unittest.main()
