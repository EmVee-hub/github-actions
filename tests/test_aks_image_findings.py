"""AKS running images: kubectl inventory + Defender for Cloud rows per image."""
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import aks_image_findings as aif
import registry_assess as ra

FIX = ROOT / "tests/fixtures/registry"
BUNDLE = FIX / "aks-running-bundle.json"
SUBSCRIPTION = "11111111-1111-1111-1111-111111111111"
ACR = "example.azurecr.io"
INTEL = json.loads((FIX / "intel.json").read_text())
VEX = json.loads((FIX / "test-image.openvex.json").read_text())
POLICY = ROOT / "policy"


def digest(n):
    """Obviously fake test digests: sha256:000...0<n>."""
    return "sha256:" + str(n).rjust(64, "0")


TEST_IMAGE = f"{ACR}/test-image@{digest(1)}"
TEST_WORKER = f"{ACR}/test-worker@{digest(2)}"
TEST_API = f"{ACR}/test-api@{digest(3)}"
TEST_SIDECAR = f"docker.io/library/test-sidecar@{digest(4)}"
AZURE_CNS = f"mcr.microsoft.com/containernetworking/azure-cns@{digest(7)}"


def collect(excluded=frozenset(), allow_empty=False, bundle=BUNDLE):
    return aif.run("test-cluster", "rg-test", SUBSCRIPTION, [SUBSCRIPTION], set(excluded), allow_empty, bundle)


def by_image(doc):
    return {d["image"]: d for d in doc["images"]}


class FakeResourceGraph:
    """Records every query; answers with the bundle rows that match its digests."""

    def __init__(self):
        self.rows, self.bodies = json.loads(BUNDLE.read_text())["defender"]["data"], []

    def __call__(self, body):
        self.bodies.append(body)
        wanted = [d for d in (digest(n) for n in range(1, 10)) if d in body["query"]]
        data = [r for r in self.rows if r["subscriptionId"] == body["subscriptions"][0]
                and any(d in json.dumps(r["properties"]) for d in wanted)]
        return {"data": data, "count": len(data)}


class InventoryTests(unittest.TestCase):
    def test_every_running_image_is_listed_once(self):
        images = by_image(collect())
        self.assertEqual(set(images), {TEST_IMAGE, TEST_WORKER, TEST_API, TEST_SIDECAR, AZURE_CNS})
        self.assertEqual(images[TEST_IMAGE]["workloads"],
                         ["shop/test-image-7d9f-a/app", "shop/test-image-7d9f-b/app"])

    def test_finished_pods_are_skipped_and_missing_digests_are_listed(self):
        doc = collect()
        self.assertNotIn("test-migrate", json.dumps(doc["images"]))
        self.assertEqual([u["workload"] for u in doc["unresolved_containers"]], ["tools/test-debug-1/shell"])

    def test_excluded_namespaces(self):
        doc = collect({"kube-system", "tools"})
        self.assertNotIn(AZURE_CNS, by_image(doc))
        self.assertEqual(doc["unresolved_containers"], [])


class DefenderMatchingTests(unittest.TestCase):
    def setUp(self):
        self.images = by_image(collect())

    def test_images_with_defender_rows_are_complete(self):
        self.assertEqual(self.images[TEST_IMAGE]["scan"]["state"], "COMPLETE")
        self.assertEqual(self.images[TEST_WORKER]["scan"]["state"], "COMPLETE")
        self.assertEqual([f["vulnerability_id"] for f in self.images[TEST_WORKER]["findings"]], ["CVE-2026-2001"])

    def test_images_without_rows_are_no_results_whatever_the_registry(self):
        for image in (TEST_API, TEST_SIDECAR, AZURE_CNS):
            self.assertEqual(self.images[image]["scan"]["state"], "NO_RESULTS", image)
            self.assertEqual(self.images[image]["findings"], [])

    def test_allow_empty_result_treats_no_rows_as_clean(self):
        images = by_image(collect(allow_empty=True))
        self.assertEqual(images[TEST_API]["scan"]["state"], "COMPLETE")
        self.assertEqual(images[TEST_API]["scan"]["provider_status"], "NO_ROWS_ACCEPTED_BY_INPUT")

    def test_rows_for_images_that_are_not_running_are_ignored(self):
        self.assertNotIn("synthetic-not-running", json.dumps(collect()["images"]))

    def test_healthy_rows_are_inactive(self):
        rows = {f["vulnerability_id"]: f for f in self.images[TEST_IMAGE]["findings"]}
        self.assertFalse(rows["CVE-2026-1004"]["active"])
        self.assertTrue(rows["CVE-2026-1001"]["active"])


class QueryTests(unittest.TestCase):
    def test_one_query_names_several_digests(self):
        query = aif.build_query([digest(1), digest(2)])
        self.assertIn(f"propertiesText contains '{digest(1)}' or propertiesText contains '{digest(2)}'", query)
        self.assertIn("SoftwareUpdate", query)

    def test_query_rejects_anything_but_a_digest(self):
        with self.assertRaises(ValueError):
            aif.build_query([digest(1), "sha256:x' or 1==1 //"])

    def test_digests_are_queried_in_groups_per_subscription(self):
        fake = FakeResourceGraph()
        other = "22222222-2222-2222-2222-222222222222"
        aif.defender_rows([digest(n) for n in range(1, 46)], [SUBSCRIPTION, other], send=fake)
        self.assertEqual(len(fake.bodies), 6)  # 45 digests -> 3 queries, for 2 subscriptions
        self.assertEqual({b["subscriptions"][0] for b in fake.bodies}, {SUBSCRIPTION, other})

    def test_live_run_queries_only_running_digests(self):
        fake = FakeResourceGraph()
        pods = json.loads(BUNDLE.read_text())["pods"]
        doc = aif.run("test-cluster", "rg-test", SUBSCRIPTION, [SUBSCRIPTION], set(), False, None,
                      read_pods=lambda *args: pods, send=fake)
        self.assertEqual(len(fake.bodies), 1)
        query = fake.bodies[0]["query"]
        for n in (1, 2, 3, 4, 7):
            self.assertIn(digest(n), query)
        self.assertNotIn(digest(8), query)  # containerd config ID: never used as a registry digest
        self.assertEqual(by_image(doc)[TEST_IMAGE]["scan"]["state"], "COMPLETE")

    def test_subscription_ids_are_validated(self):
        self.assertEqual(aif.parse_subscriptions(f"{SUBSCRIPTION}, {SUBSCRIPTION}"), [SUBSCRIPTION])
        with self.assertRaises(ValueError):
            aif.parse_subscriptions("not-a-uuid")

    def test_command_errors_hide_stderr(self):
        failed = subprocess.CompletedProcess([], 1, "", f"ERROR: cluster prod in /subscriptions/{SUBSCRIPTION} denied")
        with mock.patch.object(aif.subprocess, "run", return_value=failed):
            with self.assertRaises(aif.CommandError) as caught:
                aif.read_cluster_pods("prod", "rg-prod", SUBSCRIPTION)
        self.assertIn("get AKS credentials", str(caught.exception))
        self.assertNotIn(SUBSCRIPTION, str(caught.exception))


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.report = ra.evaluate_set(collect(), "public", INTEL, VEX, POLICY)
        self.images = {r["image"]: r for r in self.report["images"]}

    def test_admissions_per_image(self):
        admissions = {image: r["admission"] for image, r in self.images.items()}
        self.assertEqual(admissions, {TEST_IMAGE: "BLOCK", TEST_WORKER: "ALLOW", TEST_API: "REVIEW_REQUIRED",
                                      TEST_SIDECAR: "REVIEW_REQUIRED", AZURE_CNS: "REVIEW_REQUIRED"})
        self.assertEqual(self.report["admission"], "BLOCK")

    def test_vex_applies_only_to_the_digest_it_names(self):
        self.assertEqual([r["cve"] for r in self.images[TEST_IMAGE]["vex_suppressed"]], ["CVE-2026-1003"])

    def test_no_findings_needs_review_unless_allowed(self):
        bundle = FIX / "aks-no-findings-bundle.json"
        strict = ra.evaluate_set(collect(bundle=bundle), "public", INTEL, None, POLICY)
        relaxed = ra.evaluate_set(collect(allow_empty=True, bundle=bundle), "public", INTEL, None, POLICY)
        self.assertEqual((strict["admission"], relaxed["admission"]), ("REVIEW_REQUIRED", "ALLOW"))

    def test_markdown_shows_where_each_image_runs(self):
        markdown = ra.markdown_set_report(self.report, "AKS running images")
        self.assertIn("Running in: `shop/test-image-7d9f-a/app`, `shop/test-image-7d9f-b/app`", markdown)
        self.assertIn("| `" + TEST_SIDECAR + "` | **REVIEW_REQUIRED** | NO_DEFENDER_ROWS_FOR_DIGEST | 1 |", markdown)


if __name__ == "__main__":
    unittest.main()
