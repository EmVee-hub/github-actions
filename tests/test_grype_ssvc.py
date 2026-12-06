"""grype_ssvc.py: CISA SSVC values read from (a test copy of) Grype's database."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import grype_ssvc
from ssvc_test_db import make_grype_db, ssvc_row

CVE = "CVE-2026-51669"
OTHER_CVE = "CVE-2026-51670"


def grype_report(*cves):
    return {"matches": [{"vulnerability": {"id": cve}, "artifact": {"name": "test-pkg"}}
                        for cve in cves]}


class GrypeSsvcTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())

    def collect(self, rows, *cves):
        db_path = make_grype_db(self.folder, rows)
        return grype_ssvc.collect(grype_report(*cves), db_path)

    def test_cisa_row_is_found(self):
        result = self.collect([ssvc_row(CVE, automatable="yes", technical_impact="total")], CVE)
        self.assertEqual(result["cves"][CVE], {
            "status": "FOUND",
            "automatable": "Y",
            "technical_impact": "T",
            "ssvc_version": "2.0.3",
            "ssvc_timestamp": "2026-09-01 12:43:52.000000+00:00",
        })
        self.assertEqual(result["counts"], {"FOUND": 1})
        self.assertEqual(result["source"], "GRYPE_DB_CISA_SSVC")

    def test_no_and_partial(self):
        result = self.collect([ssvc_row(CVE, automatable="no", technical_impact="partial")], CVE)
        self.assertEqual(result["cves"][CVE]["automatable"], "N")
        self.assertEqual(result["cves"][CVE]["technical_impact"], "P")

    def test_newest_cisa_row_wins(self):
        rows = [
            ssvc_row(CVE, automatable="no", timestamp="2025-04-25 17:58:52.842478+00:00"),
            ssvc_row(CVE, automatable="yes", timestamp="2025-04-30 03:56:24.936967+00:00"),
        ]
        result = self.collect(rows, CVE)
        self.assertEqual(result["cves"][CVE]["automatable"], "Y")

    def test_other_sources_and_roles_are_ignored(self):
        rows = [
            ssvc_row(CVE, source="ics-cert@hq.dhs.gov", role="CNA"),
            ssvc_row(CVE, source="5a6e4751-2f3f-4070-9419-94fb35b644e8", role="Supplier"),
            ssvc_row(CVE, role="CNA"),
        ]
        result = self.collect(rows, CVE)
        self.assertEqual(result["cves"][CVE]["status"], "NO_SSVC")

    def test_cve_without_assessment(self):
        result = self.collect([ssvc_row(CVE)], CVE, OTHER_CVE)
        self.assertEqual(result["cves"][OTHER_CVE]["status"], "NO_SSVC")
        self.assertEqual(result["counts"], {"FOUND": 1, "NO_SSVC": 1})

    def test_unexpected_value_is_invalid_not_default(self):
        result = self.collect([ssvc_row(CVE, automatable="maybe")], CVE)
        self.assertEqual(result["cves"][CVE]["status"], "INVALID_SSVC")
        self.assertIn("maybe", result["cves"][CVE]["reason"])

    def test_each_cve_looked_up_once_and_ghsa_only_skipped(self):
        report = grype_report(CVE, CVE)
        report["matches"].append({"vulnerability": {"id": "GHSA-xxxx-yyyy-zzzz"}})
        db_path = make_grype_db(self.folder, [ssvc_row(CVE)])
        result = grype_ssvc.collect(report, db_path)
        self.assertEqual(list(result["cves"]), [CVE])

    def test_many_cves_are_queried_in_batches(self):
        cves = [f"CVE-2026-{number}" for number in range(10000, 11200)]
        rows = [ssvc_row(cve) for cve in cves[::2]]
        result = self.collect(rows, *cves)
        self.assertEqual(result["counts"], {"FOUND": 600, "NO_SSVC": 600})

    def test_missing_table_fails_closed(self):
        db_path = make_grype_db(self.folder, [], with_table=False)
        with self.assertRaises(grype_ssvc.GrypeDbError):
            grype_ssvc.collect(grype_report(CVE), db_path)

    def test_database_is_opened_read_only(self):
        db_path = make_grype_db(self.folder, [ssvc_row(CVE)])
        modified_before = db_path.stat().st_mtime_ns
        grype_ssvc.collect(grype_report(CVE), db_path)
        self.assertEqual(db_path.stat().st_mtime_ns, modified_before)

    def test_db_path_from_grype_cache_settings(self):
        db_folder = self.folder / "cache" / "6"
        db_folder.mkdir(parents=True)
        make_grype_db(db_folder, [])
        found = grype_ssvc.grype_db_path({"GRYPE_DB_CACHE_DIR": str(self.folder / "cache")})
        self.assertEqual(found, db_folder / "vulnerability.db")

        xdg_folder = self.folder / "xdg" / "grype" / "db" / "6"
        xdg_folder.mkdir(parents=True)
        make_grype_db(xdg_folder, [])
        found = grype_ssvc.grype_db_path({"XDG_CACHE_HOME": str(self.folder / "xdg")})
        self.assertEqual(found, xdg_folder / "vulnerability.db")

    def test_missing_database_fails_closed(self):
        with self.assertRaises(grype_ssvc.GrypeDbError):
            grype_ssvc.grype_db_path({"GRYPE_DB_CACHE_DIR": str(self.folder / "empty")})

    def test_command_line(self):
        db_path = make_grype_db(self.folder, [ssvc_row(CVE)])
        report_path = self.folder / "grype.json"
        report_path.write_text(json.dumps(grype_report(CVE)))
        output_path = self.folder / "vulnrichment.json"
        argv = ["grype_ssvc.py", "--input", str(report_path), "--output", str(output_path),
                "--db", str(db_path)]
        original_argv = sys.argv
        sys.argv = argv
        try:
            exit_code = grype_ssvc.main()
        finally:
            sys.argv = original_argv
        self.assertEqual(exit_code, grype_ssvc.EXIT_OK)
        self.assertEqual(json.loads(output_path.read_text())["counts"], {"FOUND": 1})


if __name__ == "__main__":
    unittest.main()
