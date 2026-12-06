import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
from ssvc_test_db import make_grype_db, ssvc_row
spec = importlib.util.spec_from_file_location("evaluate_scan", ROOT / "scripts/evaluate_scan.py")
evaluate_scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluate_scan)

GRYPE_SAMPLE = ROOT / "tests/fixtures/grype-sample.json"
EMPTY_VEX = ROOT / "tests/fixtures/running-images/openvex.json"


class EvaluateScanTests(unittest.TestCase):
    def setUp(self):
        self.report_dir = Path(tempfile.mkdtemp())
        # Grype's database with no CISA assessment for the sample CVEs.
        self.grype_db = make_grype_db(Path(tempfile.mkdtemp()), [ssvc_row("CVE-2000-0001")])
        self.env = {
            "INPUT_IMAGE": "test-image:latest",
            "VEX_FILE": str(EMPTY_VEX),
            "REPORT_DIR": str(self.report_dir),
            "GITHUB_OUTPUT": str(self.report_dir / "github-output"),
            "GITHUB_STEP_SUMMARY": str(self.report_dir / "step-summary.md"),
        }

    def write_grype_report(self, version="0.122.1", matches=True, labels=None):
        report = json.loads(GRYPE_SAMPLE.read_text())
        if not matches:
            report["matches"] = []
        if labels is not None:
            report["source"] = {"type": "image", "target": {"labels": labels}}
        report["descriptor"] = {"name": "grype", "version": version}
        (self.report_dir / "grype.json").write_text(json.dumps(report))

    def run_step(self, **env):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = evaluate_scan.run({**self.env, **env}, grype_db=self.grype_db)
        return code, stdout.getvalue(), stderr.getvalue()

    def outputs(self):
        lines = (self.report_dir / "github-output").read_text().splitlines()
        return dict(line.split("=", 1) for line in lines)

    def test_vulnerable_image_blocks_in_enforce(self):
        self.write_grype_report()
        code, stdout, stderr = self.run_step(INPUT_MODE="enforce")
        self.assertEqual(code, evaluate_scan.EXIT_NOT_ALLOWED)
        self.assertIn("Admission decision: BLOCK (mode=enforce)", stdout)
        self.assertIn("release not permitted by policy: BLOCK", stderr)
        self.assertEqual(self.outputs()["admission"], "BLOCK")

    def test_vulnerable_image_only_reports_in_shadow(self):
        self.write_grype_report()
        code, _, _ = self.run_step()
        self.assertEqual(code, evaluate_scan.EXIT_OK)
        self.assertEqual(self.outputs()["admission"], "BLOCK")

    def test_clean_image_allows_in_enforce(self):
        self.write_grype_report(matches=False)
        code, _, _ = self.run_step(INPUT_MODE="enforce")
        self.assertEqual(code, evaluate_scan.EXIT_OK)
        self.assertEqual(self.outputs()["admission"], "ALLOW")

    def test_reports_outputs_and_summary_are_written(self):
        self.write_grype_report()
        self.run_step()
        for name in ("vulnrichment.json", "decision.json", "report.md", "step-summary.md"):
            self.assertTrue((self.report_dir / name).is_file(), name)
        self.assertEqual(self.outputs()["report_json"], str(self.report_dir / "decision.json"))
        self.assertEqual(self.outputs()["report_markdown"], str(self.report_dir / "report.md"))
        decision = json.loads((self.report_dir / "decision.json").read_text())
        self.assertEqual(decision["image"], "test-image:latest")

    def test_wrong_grype_version_fails_before_scoring(self):
        self.write_grype_report(version="0.110.0")
        code, _, stderr = self.run_step(INPUT_MODE="enforce")
        self.assertEqual(code, evaluate_scan.EXIT_INPUT_ERROR)
        self.assertIn("Grype 0.110.0 wrote the report, but this action requires 0.122.1", stderr)
        self.assertFalse((self.report_dir / "decision.json").exists())

    def test_grype_version_with_v_prefix(self):
        self.write_grype_report(version="v0.122.1")
        code, _, _ = self.run_step(INPUT_GRYPE_VERSION="v0.122.1")
        self.assertEqual(code, evaluate_scan.EXIT_OK)

    def test_missing_report_and_missing_descriptor(self):
        code, _, stderr = self.run_step()
        self.assertEqual(code, evaluate_scan.EXIT_INPUT_ERROR)
        self.assertIn("Grype report missing or empty", stderr)

        (self.report_dir / "grype.json").write_text(GRYPE_SAMPLE.read_text())
        code, _, stderr = self.run_step()
        self.assertEqual(code, evaluate_scan.EXIT_INPUT_ERROR)
        self.assertIn("no descriptor.version", stderr)

    def test_missing_grype_database_is_an_error(self):
        self.write_grype_report()
        env = {**self.env, "GRYPE_DB_CACHE_DIR": str(self.report_dir / "no-cache")}
        stderr = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            code = evaluate_scan.run(env)
        self.assertEqual(code, evaluate_scan.EXIT_INPUT_ERROR)
        self.assertIn("Grype database not found", stderr.getvalue())

    def test_cisa_values_from_grype_db_are_used(self):
        self.write_grype_report()
        self.grype_db = make_grype_db(Path(tempfile.mkdtemp()), [ssvc_row("CVE-2025-00001")])
        self.run_step()
        ssvc = json.loads((self.report_dir / "vulnrichment.json").read_text())
        self.assertEqual(ssvc["cves"]["CVE-2025-00001"]["status"], "FOUND")
        decision = json.loads((self.report_dir / "decision.json").read_text())
        sources = {f["automatable_source"] for f in decision["findings"]}
        self.assertIn("CISA_SSVC_GRYPE_DB", sources)

    def test_exposure_comes_from_the_image_label(self):
        self.write_grype_report(labels={"security.emvee.io/exposure": "internal"})
        code, stdout, _ = self.run_step()
        self.assertEqual(code, evaluate_scan.EXIT_OK)
        self.assertIn("Exposure: internal (IMAGE_LABEL", stdout)
        decision = json.loads((self.report_dir / "decision.json").read_text())
        self.assertEqual(decision["publicly_exposed"], "N")

    def test_no_label_is_scored_as_public(self):
        self.write_grype_report()
        _, stdout, _ = self.run_step()
        self.assertIn("Exposure: unknown (NO_LABEL_DEFAULT_PUBLIC", stdout)
        decision = json.loads((self.report_dir / "decision.json").read_text())
        self.assertEqual(decision["publicly_exposed"], "Y")

    def test_missing_input_is_an_error(self):
        self.write_grype_report()
        code, _, stderr = self.run_step(INPUT_IMAGE="")
        self.assertEqual(code, evaluate_scan.EXIT_INPUT_ERROR)
        self.assertIn("INPUT_IMAGE must be set", stderr)


if __name__ == "__main__":
    unittest.main()
