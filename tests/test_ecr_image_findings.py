"""ECR single-image scan collector: basic + enhanced, paging, waiting, gate."""
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ecr_image_findings as eif
import registry_assess as ra

FIX = ROOT / "tests/fixtures/registry"
DIGEST = "sha256:" + "0" * 63 + "1"  # obviously fake test digest
IMAGE = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/test-image@" + DIGEST
INTEL = json.loads((FIX / "intel.json").read_text())


def load(name):
    return json.loads((FIX / name).read_text())


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class FakeAws:
    """Replays describe-image-scan-findings pages; records every call."""

    def __init__(self, responses):
        self.responses, self.calls = list(responses), []

    def __call__(self, region, *args):
        self.calls.append((region, args))
        response = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(response, Exception):
            raise response
        if args[0] == "start-image-scan":
            return {}
        return response


def assess(doc, exposure="public", vex=None):
    return ra.evaluate(doc, IMAGE, exposure, INTEL, vex, ROOT / "policy")


class EcrImageFindingsTests(unittest.TestCase):
    def offline(self, name):
        return eif.run(IMAGE, None, FIX / name, 0, 15, False)

    def test_parse_image(self):
        self.assertEqual(eif.parse_image(IMAGE), {"account": "123456789012", "region": "eu-west-1",
                                                  "repository": "test-image", "digest": DIGEST})
        nested = "123456789012.dkr.ecr.us-gov-west-1.amazonaws.com/team/app@" + DIGEST
        self.assertEqual(eif.parse_image(nested)["repository"], "team/app")
        for bad in ("123456789012.dkr.ecr.eu-west-1.amazonaws.com/test-image:latest",
                    "myacr.azurecr.io/test-image@" + DIGEST, "test-image@" + DIGEST):
            with self.assertRaises(ValueError):
                eif.parse_image(bad)

    def test_basic_scan_normalizes_and_needs_review_for_non_cve(self):
        doc = self.offline("ecr-basic-complete.json")
        self.assertEqual((doc["scan_type"], doc["scan"]["state"], doc["source"]), ("BASIC", "COMPLETE", "AWS_ECR_BASIC"))
        curl = next(f for f in doc["findings"] if f["vulnerability_id"] == "CVE-2026-2001")
        self.assertEqual((curl["package"], curl["package_version"]), ("curl", "8.5.0-2"))
        zlib = next(f for f in doc["findings"] if f["vulnerability_id"] == "CVE-2026-2002")
        self.assertEqual(zlib["cvss_vectors"], ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"])
        report = assess(doc)
        rows = {r["vulnerability_id"]: r for r in report["findings"]}
        self.assertEqual(rows["CVE-2026-2001"]["final_outcome"], "14D")  # KEV guard keeps BOD 14D
        self.assertEqual(rows["CVE-2026-2002"]["final_outcome"], "60D")
        self.assertEqual(rows["ALAS2-2026-9999"]["reason"], "NO_CVE_MAPPING")
        self.assertEqual(report["admission"], "REVIEW_REQUIRED")

    def test_enhanced_pages_merge_and_block(self):
        doc = self.offline("ecr-enhanced-pages.json")
        self.assertEqual((doc["scan_type"], doc["scan"]["state"], doc["stats"]["pages"]), ("ENHANCED", "COMPLETE", 2))
        rows = {f["vulnerability_id"]: f for f in doc["findings"]}
        self.assertEqual(rows["CVE-2026-1001"]["package_version"], "3.0.11-1.amzn2023")
        self.assertFalse(rows["CVE-2026-1003"]["active"])
        self.assertTrue(rows["CVE-2026-2002"]["active"])  # Inspector SUPPRESSED is not project VEX
        report = assess(doc)
        self.assertEqual(report["admission"], "BLOCK")
        self.assertEqual(report["provider_inactive_count"], 1)
        by_cve = {r["cve"]: r for r in report["findings"]}
        self.assertEqual(by_cve["CVE-2026-1002"]["vulnerability_id"], "GHSA-synt-heti-c001")
        self.assertEqual(by_cve["CVE-2026-1001"]["admission"], "BLOCK")

    def test_in_progress_scan_is_never_clean(self):
        doc = self.offline("ecr-in-progress.json")
        self.assertEqual(doc["scan"]["state"], "INCOMPLETE")
        self.assertEqual(assess(doc)["admission"], "REVIEW_REQUIRED")

    def test_clean_complete_scan_allows(self):
        page = load("ecr-basic-complete.json")
        page["imageScanFindings"]["findings"] = []
        fake = FakeAws([page])
        self.assertEqual(assess(eif.run(IMAGE, None, None, 0, 15, False, call=fake))["admission"], "ALLOW")

    def test_live_waits_for_scan_then_reads_all_pages(self):
        pages = load("ecr-enhanced-pages.json")
        fake, clock = FakeAws([eif.AwsError("ScanNotFoundException"), load("ecr-in-progress.json"), *pages]), Clock()
        doc = eif.run(IMAGE, None, None, 5, 15, False, call=fake, sleep=clock.sleep, clock=clock)
        self.assertEqual(doc["attempts"], 3)
        self.assertEqual(doc["scan"]["provider_status"], "ACTIVE")
        self.assertEqual(len(fake.calls), 4)
        region, args = fake.calls[-1]
        self.assertEqual(region, "eu-west-1")
        self.assertIn("synthetic-page-2", args)
        self.assertIn("imageDigest=" + DIGEST, args)
        self.assertIn("123456789012", args)

    def test_live_timeout_reports_waiting_status(self):
        fake, clock = FakeAws([eif.AwsError("ScanNotFoundException")]), Clock()
        doc = eif.run(IMAGE, None, None, 1, 15, False, call=fake, sleep=clock.sleep, clock=clock)
        self.assertEqual((doc["scan"]["state"], doc["scan"]["provider_status"]), ("INCOMPLETE", "SCAN_NOT_FOUND"))
        self.assertEqual(doc["attempts"], 5)

    def test_other_aws_errors_fail(self):
        with self.assertRaises(eif.AwsError):
            eif.run(IMAGE, None, None, 0, 15, False, call=FakeAws([eif.AwsError("AccessDeniedException")]))

    def test_start_scan_errors_do_not_decide(self):
        page = load("ecr-basic-complete.json")
        fake = FakeAws([eif.AwsError("LimitExceededException"), page])
        doc = eif.run(IMAGE, "eu-central-1", None, 0, 15, True, call=fake)
        self.assertEqual(doc["start_scan"], "LimitExceededException")
        self.assertEqual(fake.calls[0][1][0], "start-image-scan")
        self.assertEqual(fake.calls[0][0], "eu-central-1")

    def test_failed_or_unsupported_scan_needs_review(self):
        for status in ("FAILED", "UNSUPPORTED_IMAGE", "SCAN_ELIGIBILITY_EXPIRED", "FINDINGS_UNAVAILABLE"):
            page = load("ecr-in-progress.json")
            page["imageScanStatus"]["status"] = status
            doc = eif.run(IMAGE, None, None, 0, 15, False, call=FakeAws([page]))
            self.assertEqual(assess(doc)["admission"], "REVIEW_REQUIRED", status)

    def test_mismatched_digest_and_partial_offline_input_rejected(self):
        page = load("ecr-basic-complete.json")
        page["imageId"]["imageDigest"] = "sha256:" + "0" * 64
        with self.assertRaises(ValueError):
            eif.run(IMAGE, None, None, 0, 15, False, call=FakeAws([page]))
        pages = load("ecr-enhanced-pages.json")
        with self.assertRaises(ValueError):
            partial = FIX / "ecr-partial.tmp.json"
            partial.write_text(json.dumps(pages[:1]))
            try:
                eif.run(IMAGE, None, partial, 0, 15, False)
            finally:
                partial.unlink()

    def test_aws_error_code_is_extracted_without_details(self):
        self.assertEqual(eif.ERROR_CODE.search(
            "An error occurred (ScanNotFoundException) when calling the DescribeImageScanFindings "
            "operation: Image scan does not exist for the image with '{imageDigest:sha256:..}'").group(1),
            "ScanNotFoundException")


if __name__ == "__main__":
    unittest.main()
