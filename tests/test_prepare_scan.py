import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("prepare_scan", ROOT / "scripts/prepare_scan.py")
prepare_scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare_scan)

TEST_VEX = "tests/fixtures/running-images/openvex.json"


class PrepareScanTests(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(tempfile.mkdtemp())
        vex_dir = self.workspace / "vex"
        vex_dir.mkdir()
        (vex_dir / "openvex.json").write_text((ROOT / TEST_VEX).read_text())
        self.env = {"GITHUB_WORKSPACE": str(self.workspace), "INPUT_VEX_PATH": "vex/openvex.json"}

    def test_defaults_resolve_paths_in_workspace(self):
        outputs = prepare_scan.prepare(self.env)
        self.assertEqual(outputs, {
            "vex_file": str(self.workspace / "vex/openvex.json"),
            "report_dir": str(self.workspace / "security-reports"),
            "grype_tag": "v0.122.1",
        })
        self.assertTrue((self.workspace / "security-reports").is_dir())

    def test_absolute_report_dir_is_kept(self):
        report_dir = self.workspace / "elsewhere/reports"
        outputs = prepare_scan.prepare({**self.env, "REPORT_DIR": str(report_dir)})
        self.assertEqual(outputs["report_dir"], str(report_dir))

    def test_grype_version_with_or_without_v(self):
        for version in ("0.122.1", "v0.122.1"):
            outputs = prepare_scan.prepare({**self.env, "INPUT_GRYPE_VERSION": version})
            self.assertEqual(outputs["grype_tag"], "v0.122.1")

    def test_empty_inputs_use_defaults(self):
        env = {**self.env, "INPUT_MODE": "", "INPUT_EXPOSURE": "", "INPUT_GRYPE_VERSION": ""}
        self.assertEqual(prepare_scan.prepare(env)["grype_tag"], "v0.122.1")

    def test_invalid_mode_and_exposure(self):
        for name, value in (("INPUT_MODE", "audit"), ("INPUT_EXPOSURE", "private")):
            with self.subTest(name=name), self.assertRaises(prepare_scan.InputError):
                prepare_scan.prepare({**self.env, name: value})

    def test_missing_vex_path_is_an_input_error(self):
        with self.assertRaises(prepare_scan.InputError):
            prepare_scan.prepare({**self.env, "INPUT_VEX_PATH": ""})

    def test_invalid_vex_fails_before_report_dir_exists(self):
        (self.workspace / "vex/openvex.json").write_text(json.dumps({"statements": "none"}))
        with self.assertRaises(ValueError):
            prepare_scan.prepare(self.env)
        self.assertFalse((self.workspace / "security-reports").exists())

    def test_outputs_are_appended_to_github_output(self):
        github_output = self.workspace / "github-output"
        prepare_scan.write_outputs({"grype_tag": "v0.122.1", "vex_file": "/x"}, str(github_output))
        self.assertEqual(github_output.read_text(), "grype_tag=v0.122.1\nvex_file=/x\n")


if __name__ == "__main__":
    unittest.main()
