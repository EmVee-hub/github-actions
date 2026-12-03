"""Defender for Cloud single-image collector (offline + fake Resource Graph)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import defender_image_findings as dif
import registry_assess as ra

FIX = ROOT / "tests/fixtures/registry"
DIGEST = "sha256:" + "0" * 63 + "1"  # obviously fake test digest
IMAGE = "example.azurecr.io/test-image@" + DIGEST
SUB = "11111111-1111-1111-1111-111111111111"


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class DefenderImageFindingsTests(unittest.TestCase):
    def offline(self, **kwargs):
        return dif.run(IMAGE, None, FIX / "defender-arg-response.json", 0, 60, False, **kwargs)

    def test_offline_normalizes_only_this_digest(self):
        result = self.offline()
        self.assertEqual(result["scan"]["state"], "COMPLETE")
        self.assertEqual(result["stats"], {"rows": 4, "other_digest": 1, "unhealthy": 3,
                                           "inactive": 1, "missing_cves": 0})
        ids = sorted(f["vulnerability_id"] for f in result["findings"])
        self.assertEqual(ids, ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1002",
                               "CVE-2026-1003", "CVE-2026-1004"])
        self.assertNotIn("CVE-2026-1005", ids)

    def test_cves_details_as_json_string_and_cvss_vector(self):
        findings = {}
        for item in self.offline()["findings"]:
            findings.setdefault(item["vulnerability_id"], item)  # first row per CVE
        self.assertEqual(findings["CVE-2026-1003"]["package"], "zlib")
        self.assertEqual(findings["CVE-2026-1002"]["cvss_vectors"],
                         ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"])
        self.assertFalse(findings["CVE-2026-1004"]["active"])
        self.assertEqual(findings["CVE-2026-1001"]["package_version"], "3.0.11-1")
        self.assertEqual(findings["CVE-2026-1002"]["severity"], "Medium")
        self.assertEqual(findings["CVE-2026-1003"]["severity"], "High")

    def test_missing_cve_details_is_kept_for_review(self):
        rows = json.loads((FIX / "defender-arg-response.json").read_text())["data"][:1]
        del rows[0]["properties"]["additionalData"]["CvesDetails"]
        findings, stats = dif.normalize(rows, DIGEST)
        self.assertEqual(stats["missing_cves"], 1)
        self.assertIsNone(findings[0]["vulnerability_id"])

    def test_query_is_digest_scoped_and_injection_safe(self):
        self.assertIn("contains '" + DIGEST + "'", dif.build_query(DIGEST))
        self.assertIn("SoftwareUpdate", dif.build_query(DIGEST))
        with self.assertRaises(ValueError):
            dif.build_query("sha256:abc' or 1==1")

    def test_live_polls_until_rows_appear(self):
        rows = json.loads((FIX / "defender-arg-response.json").read_text())["data"]
        calls, clock = [], Clock()

        def send(body):
            calls.append(body)
            data = rows if len(calls) >= 3 else []
            return {"count": len(data), "data": data}

        result = dif.run(IMAGE, [SUB], None, 10, 60, False, send=send, sleep=clock.sleep, clock=clock)
        self.assertEqual(len(calls), 3)
        self.assertEqual(result["scan"]["state"], "COMPLETE")
        self.assertIn(DIGEST, calls[0]["query"])
        self.assertEqual(calls[0]["subscriptions"], [SUB])

    def test_live_no_rows_is_not_clean(self):
        clock = Clock()
        send = lambda body: {"count": 0, "data": []}
        result = dif.run(IMAGE, [SUB], None, 2, 60, False, send=send, sleep=clock.sleep, clock=clock)
        self.assertEqual(result["scan"]["state"], "NO_RESULTS")
        self.assertEqual(result["attempts"], 3)
        allowed = dif.run(IMAGE, [SUB], None, 0, 60, True, send=send, sleep=clock.sleep, clock=clock)
        self.assertEqual(allowed["scan"]["state"], "COMPLETE")

    def test_subscription_parsing(self):
        self.assertEqual(dif.parse_subscriptions(SUB + ", " + SUB), [SUB])
        self.assertEqual(dif.parse_subscriptions(json.dumps([SUB])), [SUB])
        with self.assertRaises(ValueError):
            dif.parse_subscriptions("")
        with self.assertRaises(ValueError):
            dif.parse_subscriptions("not-a-uuid")

    def test_end_to_end_fixture_blocks_with_vex_and_dedup(self):
        intel = json.loads((FIX / "intel.json").read_text())
        vex = json.loads((FIX / "test-image.openvex.json").read_text())
        report = ra.evaluate(self.offline(), IMAGE, "public", intel, vex, ROOT / "policy")
        self.assertEqual(report["admission"], "BLOCK")
        self.assertEqual(report["vex_suppressed_count"], 1)
        self.assertEqual(report["duplicate_count"], 1)
        self.assertEqual(report["provider_inactive_count"], 1)
        self.assertEqual({r["cve"]: r["admission"] for r in report["findings"]},
                         {"CVE-2026-1001": "BLOCK", "CVE-2026-1002": "ALLOW"})


if __name__ == "__main__":
    unittest.main()
