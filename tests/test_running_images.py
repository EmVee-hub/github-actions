"""Running image scan: list images from kubectl, combine Grype decisions per image."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import running_images as ri

FIX = ROOT / "tests/fixtures/running-images"
SUBSCRIPTION = "11111111-1111-1111-1111-111111111111"
ACR = "example.azurecr.io"
ECR = "123456789012.dkr.ecr.eu-west-1.amazonaws.com"


def digest(n):
    """Obviously fake test digests: sha256:000...0<n>."""
    return "sha256:" + str(n).rjust(64, "0")


TEST_IMAGE = f"{ACR}/test-image@{digest(1)}"
TEST_WORKER = f"{ACR}/test-worker@{digest(2)}"
TEST_API = f"{ACR}/test-api@{digest(3)}"


def aks_images(excluded=frozenset()):
    pods = json.loads((FIX / "aks-pods.json").read_text())
    return ri.list_images(pods, "AKS", "test-cluster", None, set(excluded))


def write_decision(scans_dir, number, admission, counts):
    folder = scans_dir / number
    folder.mkdir(parents=True)
    (folder / "decision.json").write_text(json.dumps(
        {"admission": admission, "admission_counts": counts, "vex_ignored_count": 0}))
    (folder / "report.md").write_text(f"# Grype report {number}\n")


class ListTests(unittest.TestCase):
    def test_every_running_aks_image_is_listed_once(self):
        doc = aks_images()
        images = {image["image"]: image for image in doc["images"]}
        self.assertEqual(len(images), 5)
        self.assertEqual(images[TEST_IMAGE]["workloads"],
                         ["shop/test-image-7d9f-a/app", "shop/test-image-7d9f-b/app"])
        self.assertNotIn("test-migrate", json.dumps(doc))  # Succeeded pod

    def test_pod_exposure_label_most_exposed_wins(self):
        images = {image["image"]: image for image in aks_images()["images"]}
        self.assertEqual(images[TEST_IMAGE]["pod_exposure"], "public")    # one pod internal, one public
        self.assertEqual(images[TEST_API]["pod_exposure"], "internal")
        self.assertEqual(images[TEST_WORKER]["pod_exposure"], "unknown")  # no label
        self.assertIn(f"{TEST_IMAGE}\tpublic", "\n".join(ri.image_refs(aks_images())))

    def test_unlabelled_pod_is_not_covered_by_another_pods_internal(self):
        pods = json.loads((FIX / "aks-pods.json").read_text())
        for pod in pods["items"]:
            if pod["metadata"]["name"] == "test-image-7d9f-b":
                del pod["metadata"]["labels"]  # now: one pod internal, one unlabelled
        doc = ri.list_images(pods, "AKS", "test-cluster", None, set())
        images = {image["image"]: image for image in doc["images"]}
        self.assertEqual(images[TEST_IMAGE]["pod_exposure"], "unknown")  # scored as public

    def test_container_without_digest_is_listed_separately(self):
        self.assertEqual([u["workload"] for u in aks_images()["unresolved_containers"]],
                         ["tools/test-debug-1/shell"])

    def test_eks_images_include_every_registry(self):
        pods = json.loads((FIX / "eks-pods.json").read_text())
        doc = ri.list_images(pods, "EKS", "test-cluster", "eu-west-1", set())
        self.assertEqual(len(doc["images"]), 7)
        self.assertIn(f"docker.io/library/test-sidecar@{digest(4)}", [i["image"] for i in doc["images"]])

    def test_short_image_name_uses_the_full_name_from_image_id(self):
        def pod(name, image, image_id):
            return {"metadata": {"namespace": "shop", "name": name},
                    "spec": {"containers": [{"name": "app", "image": image}]},
                    "status": {"phase": "Running", "containerStatuses": [
                        {"name": "app", "image": image, "imageID": image_id,
                         "state": {"running": {"startedAt": "2026-12-01T00:00:00Z"}}}]}}
        pods = {"items": [
            pod("test-sidecar-1", "test-sidecar:1.0", f"docker.io/library/test-sidecar@{digest(4)}"),
            pod("test-debug-1", "test-debug:1.0", f"containerd://{digest(8)}"),
        ]}
        doc = ri.list_images(pods, "EKS", "test-cluster", "eu-west-1", set())
        self.assertEqual([i["image"] for i in doc["images"]],
                         [f"docker.io/library/test-sidecar@{digest(4)}"])
        self.assertEqual([u["workload"] for u in doc["unresolved_containers"]],
                         ["shop/test-debug-1/app"])

    def test_excluded_namespaces(self):
        doc = aks_images({"kube-system", "tools"})
        self.assertEqual(len(doc["images"]), 4)
        self.assertEqual(doc["unresolved_containers"], [])
        self.assertIn("excluding namespaces kube-system, tools", doc["scope"])

    def test_namespace_list_is_validated(self):
        self.assertEqual(ri.parse_namespaces("kube-system, tools,"), {"kube-system", "tools"})
        with self.assertRaises(ValueError):
            ri.parse_namespaces("kube-system; rm -rf /")

    def test_refs_and_registries_for_the_bash_loops(self):
        doc = aks_images()
        self.assertEqual(ri.image_refs(doc)[0], "001\t" + doc["images"][0]["image"] + "\tunknown")
        self.assertEqual(ri.registries(doc), ["docker.io", ACR, "mcr.microsoft.com"])
        self.assertEqual(ri.image_refs({"images": []}), [])


class ClusterAccessTests(unittest.TestCase):
    def test_command_errors_hide_stderr(self):
        failed = subprocess.CompletedProcess([], 1, "", f"ERROR: cluster prod in /subscriptions/{SUBSCRIPTION} denied")
        with mock.patch.object(ri.subprocess, "run", return_value=failed):
            with self.assertRaises(ri.CommandError) as caught:
                ri.read_aks_pods("prod", "rg-prod", SUBSCRIPTION)
        self.assertEqual(str(caught.exception), "az failed: get AKS credentials (exit 1)")

    def test_eks_uses_a_temporary_kubeconfig(self):
        calls = []

        def fake_run(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, '{"items": []}', "")

        with mock.patch.object(ri.subprocess, "run", side_effect=fake_run):
            self.assertEqual(ri.read_eks_pods("test-cluster", "eu-west-1"), {"items": []})
        kubeconfig = calls[0][calls[0].index("--kubeconfig") + 1]
        self.assertEqual(calls[1][:3], ("kubectl", "--kubeconfig", kubeconfig))
        self.assertFalse(Path(kubeconfig).exists())


class MergeTests(unittest.TestCase):
    def test_matches_of_every_image_are_merged(self):
        with tempfile.TemporaryDirectory() as folder:
            scans = Path(folder)
            for number, cve in (("001", "CVE-2026-1001"), ("002", "CVE-2026-1002")):
                (scans / number).mkdir()
                (scans / number / "grype.json").write_text(json.dumps({"matches": [{"vulnerability": {"id": cve}}]}))
            (scans / "003").mkdir()  # scan failed: no grype.json
            merged = ri.merge_matches(scans)
        self.assertEqual([m["vulnerability"]["id"] for m in merged["matches"]], ["CVE-2026-1001", "CVE-2026-1002"])


class SummarizeTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.scans = Path(self.folder.name) / "images"
        self.doc = aks_images({"kube-system", "tools", "monitoring", "jobs"})  # test-api, test-image

    def tearDown(self):
        self.folder.cleanup()

    def test_worst_image_wins(self):
        write_decision(self.scans, "001", "ALLOW", {"ALLOW": 1})
        write_decision(self.scans, "002", "BLOCK", {"BLOCK": 1})
        report = ri.summarize(self.doc, self.scans)
        self.assertEqual(report["admission"], "BLOCK")
        self.assertEqual(report["image_admission_counts"], {"ALLOW": 1, "BLOCK": 1})

    def test_clean_images_allow(self):
        write_decision(self.scans, "001", "ALLOW", {})
        write_decision(self.scans, "002", "ALLOW", {"ALLOW": 3})
        self.assertEqual(ri.summarize(self.doc, self.scans)["admission"], "ALLOW")

    def test_image_that_could_not_be_scanned_needs_review(self):
        write_decision(self.scans, "001", "ALLOW", {})
        report = ri.summarize(self.doc, self.scans)
        self.assertEqual(report["admission"], "REVIEW_REQUIRED")
        self.assertEqual(report["images"][1]["scan"], "SCAN_FAILED")
        self.assertIn("1 image(s) could not be scanned", report["admission_reasons"])

    def test_container_without_digest_needs_review(self):
        doc = aks_images({"kube-system", "monitoring", "jobs"})
        write_decision(self.scans, "001", "ALLOW", {})
        write_decision(self.scans, "002", "ALLOW", {})
        report = ri.summarize(doc, self.scans)
        self.assertEqual(report["admission"], "REVIEW_REQUIRED")

    def test_empty_cluster_needs_review(self):
        doc = {**self.doc, "images": [], "unresolved_containers": []}
        self.assertEqual(ri.summarize(doc, self.scans)["admission_reasons"], ["no running images found"])

    def test_report_shows_where_each_image_runs(self):
        write_decision(self.scans, "001", "ALLOW", {})
        write_decision(self.scans, "002", "BLOCK", {"BLOCK": 2})
        report = ri.summarize(self.doc, self.scans)
        summary = ri.summary_markdown(report)
        full = ri.full_markdown(report, self.scans)
        self.assertIn(f"| `{TEST_IMAGE}` | **BLOCK** | — | 2 container(s) | 2 |", summary)
        self.assertLess(summary.index(TEST_IMAGE), summary.index(TEST_API))  # worst first
        self.assertIn("Running in: `shop/test-image-7d9f-a/app`, `shop/test-image-7d9f-b/app`", full)
        self.assertIn("# Grype report 002", full)


if __name__ == "__main__":
    unittest.main()
