import unittest

from iris.ingestor import ingest_artifact
from iris.samples import make_sample_apk, make_sample_elf, make_sample_pe
from iris.security import scan_artifact_security


class TestIngestorAndSecurity(unittest.TestCase):
    def test_pe_sample_ingestion(self):
        name, data = make_sample_pe()
        res = ingest_artifact(data, name)
        self.assertEqual(res["metadata"]["format"], "PE")
        self.assertEqual(res["metadata"]["arch"], "x86_64 (64-bit)")
        self.assertIn("network", res["capabilities"])
        self.assertIn("license", res["license_indicators"])

    def test_elf_sample_ingestion(self):
        name, data = make_sample_elf()
        res = ingest_artifact(data, name)
        self.assertEqual(res["metadata"]["format"], "ELF")
        self.assertEqual(res["metadata"]["arch"], "AArch64")

    def test_apk_sample_ingestion(self):
        name, data = make_sample_apk()
        res = ingest_artifact(data, name)
        self.assertEqual(res["metadata"]["format"], "APK")
        self.assertEqual(res["metadata"]["os_family"], "Android")

    def test_secret_redaction_in_security_scan(self):
        fake_aws = b"MZ" + b"\x00" * 62 + b"AKIA1234567890ABCDEF"
        res = ingest_artifact(fake_aws, "leaked.exe")
        sec = scan_artifact_security(res)
        self.assertGreaterEqual(sec["secrets_redacted_count"], 1)
        self.assertTrue(any(f["id"] == "IRIS-HARDCODED-SECRET" for f in sec["findings"]))


if __name__ == "__main__":
    unittest.main()
