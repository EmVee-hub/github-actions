"""ECR running images: Inspector list-findings collector and per-image set evaluation."""
import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ecr_running_findings as erf
import registry_assess as ra

FIX = ROOT / "tests/fixtures/registry"
TEST_IMAGE_DIGEST = "sha256:" + "0" * 63 + "1"   # obviously fake test digests
TEST_WORKER_DIGEST = "sha256:" + "0" * 63 + "2"
REGISTRY = "123456789012.dkr.ecr.eu-west-1.amazonaws.com"
TEST_IMAGE = f"{REGISTRY}/test-image@{TEST_IMAGE_DIGEST}"
TEST_WORKER = f"{REGISTRY}/test-worker@{TEST_WORKER_DIGEST}"
INTEL = json.loads((FIX / "intel.json").read_text())
VEX = json.loads((FIX / "test-image.openvex.json").read_text())
POLICY = ROOT / "policy"


def load(name):
    return json.loads((FIX / name).read_text())


class FakeAws:
    """Answers batch-get-account-status and replays list-findings pages."""

    def __init__(self, pages, ecr_status="ENABLED"):
        self.pages, self.ecr_status, self.calls = list(pages), ecr_status, []

    def __call__(self, region, *args):
        self.calls.append((region, *args))
        if args[0] == "batch-get-account-status":
            return {"accounts": [{"accountId": "123456789012",
                                  "resourceState": {"ecr": {"status": self.ecr_status}}}]}
        return self.pages.pop(0)


class FilterCriteriaTests(unittest.TestCase):
    def test_running_ecr_images_only_without_severity_filter(self):
        criteria = erf.filter_criteria(None)
        self.assertEqual(criteria["ecrImageInUseCount"], [{"lowerInclusive": 1}])
        self.assertEqual(criteria["resourceType"][0]["value"], "AWS_ECR_CONTAINER_IMAGE")
        self.assertEqual(criteria["findingStatus"], [{"comparison": "NOT_EQUALS", "value": "CLOSED"}])
        self.assertNotIn("severity", criteria)  # the policy decides, not scanner severity

    def test_repository_narrows_the_query(self):
        criteria = erf.filter_criteria("test-image")
        self.assertEqual(criteria["ecrImageRepositoryName"], [{"comparison": "EQUALS", "value": "test-image"}])
        with self.assertRaises(ValueError):
            erf.filter_criteria("Bad Repo")


class PagingAndStatusTests(unittest.TestCase):
    def test_follows_every_page(self):
        fake = FakeAws(load("inspector-running-findings.json"))
        pages = erf.list_finding_pages("eu-west-1", erf.filter_criteria(None), fake)
        self.assertEqual(len(pages), 2)
        self.assertIn("--next-token", fake.calls[1])
        sent = json.loads(fake.calls[0][fake.calls[0].index("--filter-criteria") + 1])
        self.assertEqual(sent["ecrImageInUseCount"], [{"lowerInclusive": 1}])

    def test_repeated_token_and_missing_array_fail(self):
        with self.assertRaisesRegex(ValueError, "repeated"):
            erf.list_finding_pages("eu-west-1", {}, FakeAws([{"findings": [], "nextToken": "t"}] * 2))
        with self.assertRaisesRegex(ValueError, "no findings array"):
            erf.list_finding_pages("eu-west-1", {}, FakeAws([{}]))

    def test_ecr_scanning_status(self):
        self.assertEqual(erf.ecr_scanning_status("eu-west-1", FakeAws([])), "ENABLED")
        self.assertEqual(erf.ecr_scanning_status("eu-west-1", FakeAws([], "DISABLED")), "DISABLED")
        self.assertEqual(erf.ecr_scanning_status("eu-west-1", lambda *a: {"accounts": []}), "UNKNOWN")

    def test_aws_error_reports_only_the_error_code(self):
        failed = subprocess.CompletedProcess([], 254, "", "An error occurred (AccessDeniedException) "
                                             "when calling ListFindings: User arn:aws:iam::123456789012:x")
        with mock.patch.object(erf.subprocess, "run", return_value=failed):
            with self.assertRaises(erf.AwsError) as caught:
                erf.aws("eu-west-1", "list-findings")
        self.assertEqual(caught.exception.code, "AccessDeniedException")
        self.assertNotIn("123456789012", str(caught.exception))


class GroupingTests(unittest.TestCase):
    def setUp(self):
        pages = load("inspector-running-findings.json")
        self.images = erf.group_by_image([f for p in pages for f in p["findings"]], "eu-west-1")

    def test_one_document_per_running_digest(self):
        self.assertEqual([d["image"] for d in self.images], [TEST_IMAGE, TEST_WORKER])
        for doc in self.images:
            ra.validate_document(doc)
        self.assertEqual(self.images[0]["in_use_count"], 3)
        self.assertEqual(len(self.images[0]["findings"]), 4)
        self.assertEqual(len(self.images[1]["findings"]), 1)

    def test_package_details_and_provider_status(self):
        rows = {r["vulnerability_id"]: r for r in self.images[0]["findings"]}
        self.assertEqual(rows["CVE-2026-1001"]["package_version"], "3.0.11-1.amzn2023")
        self.assertEqual(rows["GHSA-synt-heti-c001"]["related_ids"], ["CVE-2026-1002"])
        suppressed = rows["CVE-2026-2002"]
        self.assertEqual(suppressed["provider_status"], "SUPPRESSED")
        self.assertTrue(suppressed["active"])  # Inspector suppression is not project VEX

    def test_closed_findings_are_inactive(self):
        finding = copy.deepcopy(load("inspector-running-findings.json")[0]["findings"][0])
        finding["status"] = "CLOSED"
        self.assertFalse(erf.normalize(finding)[0]["active"])

    def test_image_without_digest_is_rejected(self):
        finding = copy.deepcopy(load("inspector-running-findings.json")[0]["findings"][0])
        finding["resources"][0]["details"]["awsEcrContainerImage"]["imageHash"] = "latest"
        with self.assertRaisesRegex(ValueError, "digest"):
            erf.group_by_image([finding], "eu-west-1")


class RunTests(unittest.TestCase):
    def test_live_run_with_ecr_scanning_enabled_is_complete(self):
        result = erf.run("eu-west-1", None, None, FakeAws(load("inspector-running-findings.json")))
        ra.validate_finding_set(result)
        self.assertEqual(result["scan"]["state"], "COMPLETE")
        self.assertEqual(result["stats"], {"pages": 2, "findings": 5, "images": 2})

    def test_ecr_scanning_disabled_is_incomplete(self):
        result = erf.run("eu-west-1", None, None, FakeAws([{"findings": []}], "DISABLED"))
        self.assertEqual(result["scan"]["state"], "INCOMPLETE")
        report = ra.evaluate_set(result, "public", INTEL, None, POLICY)
        self.assertEqual(report["admission"], "REVIEW_REQUIRED")

    def test_offline_input_must_hold_every_page(self):
        with self.assertRaisesRegex(ValueError, "nextToken"):
            erf.run("eu-west-1", None, FIX / "inspector-running-truncated.json")


class SetEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.doc = erf.run("eu-west-1", None, FIX / "inspector-running-findings.json")

    def test_worst_image_decides_and_vex_is_digest_scoped(self):
        report = ra.evaluate_set(self.doc, "public", INTEL, VEX, POLICY)
        self.assertEqual(report["admission"], "BLOCK")
        by_image = {r["image"]: r for r in report["images"]}
        # The VEX statement names test-image's digest only.
        self.assertEqual([r["cve"] for r in by_image[TEST_IMAGE]["vex_suppressed"]], ["CVE-2026-1003"])
        self.assertEqual(by_image[TEST_WORKER]["vex_suppressed"], [])
        self.assertEqual(by_image[TEST_WORKER]["findings"][0]["cve"], "CVE-2026-1003")

    def test_no_running_images_with_findings(self):
        empty = erf.run("eu-west-1", None, FIX / "inspector-running-empty.json")
        report = ra.evaluate_set(empty, "public", INTEL, None, POLICY)
        self.assertEqual((report["admission"], report["image_count"]), ("ALLOW", 0))
        self.assertIn("No running images with findings", ra.markdown_set_report(report, "t"))

    def test_duplicate_digest_is_rejected(self):
        doc = copy.deepcopy(self.doc)
        doc["images"].append(copy.deepcopy(doc["images"][0]))
        with self.assertRaisesRegex(ValueError, "twice"):
            ra.validate_finding_set(doc)

    def test_one_intelligence_snapshot_for_all_images(self):
        with mock.patch("fetch_runtime_intel.fetch_snapshot", return_value=INTEL) as fetch:
            ra.fetch_intel(self.doc)
        self.assertEqual(fetch.call_args.args[0],
                         ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-2002"])

    def test_markdown_lists_every_image(self):
        report = ra.evaluate_set(self.doc, "public", INTEL, VEX, POLICY)
        markdown = ra.markdown_set_report(report, "ECR running images")
        self.assertIn("`" + TEST_IMAGE + "` — BLOCK", markdown)
        self.assertIn("`" + TEST_WORKER + "` — BLOCK", markdown)


if __name__ == "__main__":
    unittest.main()
