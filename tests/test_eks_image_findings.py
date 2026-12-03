"""EKS running images: kubectl inventory + Inspector findings/coverage per image."""
import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import eks_image_findings as eif
import registry_assess as ra

FIX = ROOT / "tests/fixtures/registry"
BUNDLE = FIX / "eks-running-bundle.json"
ECR = "123456789012.dkr.ecr.eu-west-1.amazonaws.com"
INTEL = json.loads((FIX / "intel.json").read_text())
VEX = json.loads((FIX / "test-image.openvex.json").read_text())
POLICY = ROOT / "policy"


def digest(n):
    """Obviously fake test digests: sha256:000...0<n>."""
    return "sha256:" + str(n).rjust(64, "0")


TEST_IMAGE = f"{ECR}/test-image@{digest(1)}"
TEST_WORKER = f"{ECR}/test-worker@{digest(2)}"
TEST_API = f"{ECR}/test-api@{digest(3)}"
TEST_SIDECAR = f"docker.io/library/test-sidecar@{digest(4)}"
TEST_LEGACY = f"{ECR}/test-legacy@{digest(5)}"
TEST_BATCH = f"{ECR}/test-batch@{digest(6)}"
AWS_CNI = f"602401143452.dkr.ecr.eu-west-1.amazonaws.com/amazon-k8s-cni@{digest(7)}"


def collect(excluded=frozenset()):
    return eif.run("test-cluster", "eu-west-1", set(excluded), BUNDLE)


def by_image(doc):
    return {d["image"]: d for d in doc["images"]}


class RecordingInspector:
    """Live-mode stand-in: records filter criteria, answers from the bundle."""

    def __init__(self):
        bundle = json.loads(BUNDLE.read_text())
        self.pods, self.data, self.calls = bundle["pods"], bundle["inspector"], []

    def __call__(self, region, operation, *args):
        criteria = json.loads(args[args.index("--filter-criteria") + 1])
        self.calls.append((region, operation, criteria))
        return eif.offline_call(self.data)(region, operation)


class InventoryTests(unittest.TestCase):
    def test_every_running_image_is_listed_once(self):
        images = by_image(collect())
        self.assertEqual(set(images), {TEST_IMAGE, TEST_WORKER, TEST_API, TEST_SIDECAR,
                                       TEST_LEGACY, TEST_BATCH, AWS_CNI})
        self.assertEqual(images[TEST_IMAGE]["workloads"],
                         ["shop/test-image-7d9f-a/app", "shop/test-image-7d9f-b/app"])

    def test_finished_pods_are_skipped_and_missing_digests_are_listed(self):
        doc = collect()
        self.assertNotIn("test-migrate", json.dumps(doc["images"]))
        self.assertEqual([u["workload"] for u in doc["unresolved_containers"]], ["tools/test-debug-1/shell"])

    def test_excluded_namespaces(self):
        doc = collect({"kube-system", "tools"})
        self.assertNotIn(AWS_CNI, by_image(doc))
        self.assertEqual(doc["unresolved_containers"], [])
        self.assertIn("excluding namespaces kube-system, tools", doc["scope"])


class ScanStateTests(unittest.TestCase):
    def setUp(self):
        self.images = by_image(collect())

    def state(self, image):
        scan = self.images[image]["scan"]
        return scan["state"], scan["provider_status"]

    def test_scanned_ecr_images_are_complete_even_without_findings(self):
        self.assertEqual(self.state(TEST_IMAGE), ("COMPLETE", "INSPECTOR_ACTIVE"))
        self.assertEqual(self.state(TEST_API), ("COMPLETE", "INSPECTOR_ACTIVE"))
        self.assertEqual(self.images[TEST_API]["findings"], [])

    def test_unscanned_images_are_incomplete(self):
        self.assertEqual(self.state(TEST_LEGACY), ("INCOMPLETE", "INSPECTOR_INACTIVE"))
        self.assertEqual(self.images[TEST_LEGACY]["scan"]["detail"], "SCAN_ELIGIBILITY_EXPIRED")
        self.assertEqual(self.state(TEST_BATCH), ("INCOMPLETE", "NOT_IN_INSPECTOR_COVERAGE"))
        self.assertEqual(self.state(AWS_CNI), ("INCOMPLETE", "NOT_IN_INSPECTOR_COVERAGE"))
        self.assertEqual(self.state(TEST_SIDECAR), ("INCOMPLETE", "NOT_IN_ECR"))

    def test_findings_are_matched_by_digest_only(self):
        self.assertEqual(len(self.images[TEST_IMAGE]["findings"]), 4)
        self.assertEqual([f["vulnerability_id"] for f in self.images[TEST_WORKER]["findings"]], ["CVE-2026-1003"])
        self.assertNotIn("test-old", json.dumps(collect()))  # finding for an image that is not running

    def test_suppressed_stays_active_and_closed_is_inactive(self):
        rows = {r["vulnerability_id"]: r for r in self.images[TEST_IMAGE]["findings"]}
        self.assertTrue(rows["CVE-2026-2002"]["active"])
        finding = copy.deepcopy(json.loads(BUNDLE.read_text())["inspector"]["eu-west-1"]["findings"][0])
        finding["status"] = "CLOSED"
        self.assertFalse(eif.normalize(finding)[0]["active"])


class LiveQueryTests(unittest.TestCase):
    def test_queries_only_running_digests_and_repositories(self):
        fake = RecordingInspector()
        doc = eif.run("test-cluster", "eu-west-1", set(), None, call=fake, read_pods=lambda c, r: fake.pods)
        self.assertEqual(len(doc["images"]), 7)
        findings_calls = [c for c in fake.calls if c[1] == "list-findings"]
        coverage_calls = [c for c in fake.calls if c[1] == "list-coverage"]
        self.assertEqual({c[0] for c in fake.calls}, {"eu-west-1"})
        asked = [f["value"] for c in findings_calls for f in c[2]["ecrImageHash"]]
        self.assertEqual(sorted(asked), [digest(1), digest(2), digest(3), digest(5), digest(6), digest(7)])
        repositories = [f["value"] for c in coverage_calls for f in c[2]["ecrRepositoryName"]]
        self.assertIn("amazon-k8s-cni", repositories)
        self.assertNotIn("test-sidecar", repositories)  # not in ECR: nothing to ask Inspector
        self.assertNotIn("severity", findings_calls[0][2])

    def test_filters_are_split_into_groups_of_ten(self):
        self.assertEqual([len(c) for c in eif.chunks([str(i) for i in range(23)])], [10, 10, 3])

    def test_paging_and_repeated_token(self):
        pages = [{"findings": [1], "nextToken": "a"}, {"findings": [2]}]
        self.assertEqual(eif.all_pages(lambda *a: pages.pop(0), "eu-west-1", "list-findings", "findings", {}), [1, 2])
        with self.assertRaisesRegex(ValueError, "repeated"):
            eif.all_pages(lambda *a: {"findings": [], "nextToken": "t"}, "eu-west-1", "list-findings", "findings", {})

    def test_command_errors_report_only_the_error_code(self):
        failed = subprocess.CompletedProcess([], 254, "", "An error occurred (AccessDeniedException): "
                                             "arn:aws:iam::123456789012:role/x is not authorized on cluster prod")
        with mock.patch.object(eif.subprocess, "run", return_value=failed):
            with self.assertRaises(eif.CommandError) as caught:
                eif.read_cluster_pods("prod", "eu-west-1")
        self.assertEqual(caught.exception.code, "AccessDeniedException")
        self.assertNotIn("123456789012", str(caught.exception))
        self.assertNotIn("prod", str(caught.exception))


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.report = ra.evaluate_set(collect(), "public", INTEL, VEX, POLICY)
        self.images = {r["image"]: r for r in self.report["images"]}

    def test_admissions_per_image(self):
        admissions = {image: r["admission"] for image, r in self.images.items()}
        self.assertEqual(admissions, {TEST_IMAGE: "BLOCK", TEST_WORKER: "BLOCK", TEST_API: "ALLOW",
                                      TEST_SIDECAR: "REVIEW_REQUIRED", TEST_LEGACY: "REVIEW_REQUIRED",
                                      TEST_BATCH: "REVIEW_REQUIRED", AWS_CNI: "REVIEW_REQUIRED"})
        self.assertEqual(self.report["admission"], "BLOCK")

    def test_vex_applies_only_to_the_digest_it_names(self):
        self.assertEqual([r["cve"] for r in self.images[TEST_IMAGE]["vex_suppressed"]], ["CVE-2026-1003"])
        self.assertEqual(self.images[TEST_WORKER]["vex_suppressed"], [])

    def test_unresolved_container_alone_needs_review(self):
        doc = collect()
        doc["images"] = [d for d in doc["images"] if d["image"] == TEST_API]
        report = ra.evaluate_set(doc, "public", INTEL, None, POLICY)
        self.assertEqual(report["admission"], "REVIEW_REQUIRED")
        self.assertIn("1 running container(s) without a registry image digest", report["admission_reasons"])

    def test_clean_cluster_is_allow(self):
        clean = eif.run("test-cluster", "eu-west-1", set(), FIX / "eks-clean-bundle.json")
        report = ra.evaluate_set(clean, "public", INTEL, None, POLICY)
        self.assertEqual((report["admission"], report["image_count"]), ("ALLOW", 1))

    def test_one_intelligence_snapshot_for_all_images(self):
        with mock.patch("fetch_runtime_intel.fetch_snapshot", return_value=INTEL) as fetch:
            ra.fetch_intel(collect())
        self.assertEqual(fetch.call_args.args[0],
                         ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-2002"])

    def test_markdown_shows_where_each_image_runs(self):
        markdown = ra.markdown_set_report(self.report, "EKS running images")
        self.assertIn("Running in: `shop/test-image-7d9f-a/app`, `shop/test-image-7d9f-b/app`", markdown)
        self.assertIn("| `" + TEST_SIDECAR + "` | **REVIEW_REQUIRED** | NOT_IN_ECR | 1 |", markdown)
        self.assertIn("tools/test-debug-1/shell", markdown)

    def test_duplicate_digest_is_rejected(self):
        doc = collect()
        doc["images"].append(copy.deepcopy(doc["images"][0]))
        with self.assertRaisesRegex(ValueError, "twice"):
            ra.validate_finding_set(doc)


if __name__ == "__main__":
    unittest.main()
