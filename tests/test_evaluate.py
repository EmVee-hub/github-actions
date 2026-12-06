import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bod_policy
import evaluate as ev
import report_markdown
BASE, AMP, MAPPING = bod_policy.load_policy(ROOT / "policy")


class PolicyTests(unittest.TestCase):
    def test_all_16_base_combinations(self):
        self.assertEqual(len(MAPPING), 16)
        # Independent expected rows, not derived from the policy file being tested.
        expected = {
            ("N", "N", "N", "P"): "FSU", ("N", "N", "N", "T"): "FSU",
            ("N", "Y", "N", "P"): "60D", ("N", "N", "Y", "P"): "60D",
            ("N", "N", "Y", "T"): "60D", ("N", "Y", "Y", "P"): "14D",
            ("N", "Y", "N", "T"): "14D", ("N", "Y", "Y", "T"): "3D",
            ("Y", "N", "N", "P"): "14D", ("Y", "Y", "N", "P"): "14D",
            ("Y", "N", "Y", "P"): "14D", ("Y", "N", "N", "T"): "14D",
            ("Y", "Y", "Y", "P"): "3D", ("Y", "Y", "N", "T"): "3DF",
            ("Y", "N", "Y", "T"): "3DF", ("Y", "Y", "Y", "T"): "3DF",
        }
        self.assertEqual(MAPPING, expected)

    def test_all_20_amplifier_cells(self):
        expected = {
            "FSU": ["FSU", "FSU", "60D", "14D"],
            "60D": ["FSU", "60D", "14D", "3D"],
            "14D": ["60D", "14D", "3D", "3D"],
            "3D": ["3D", "3D", "3D", "3D"],
            "3DF": ["3DF", "3DF", "3DF", "3DF"],
        }
        for base, finals in expected.items():
            self.assertEqual([AMP["table"][base][q] for q in ("Q1", "Q2", "Q3", "Q4")], finals)

    def test_quartile_boundaries(self):
        for percentile, bin_name in [(0, "Q1"), (.2499, "Q1"), (.25, "Q2"),
                                     (.499, "Q2"), (.5, "Q3"), (.749, "Q3"),
                                     (.75, "Q4"), (1.0, "Q4"), (None, "Q2")]:
            self.assertEqual(bod_policy.epss_bin(percentile), bin_name)
        with self.assertRaises(ValueError):
            bod_policy.epss_bin(1.5)

    def test_kev_and_urgent_guards(self):
        for base in ("FSU", "60D", "14D", "3D", "3DF"):
            for percentile in [0.1, 0.3, 0.6, 0.95, None]:
                self.assertEqual(bod_policy.apply_amp(base, "Y", percentile, AMP)[0], base)
        for base in ("3D", "3DF"):
            for percentile in [0.01, 0.99, None]:
                self.assertEqual(bod_policy.apply_amp(base, "N", percentile, AMP)[0], base)

    def test_fixture_and_vex_exclusion(self):
        data = json.loads((ROOT / "tests/fixtures/grype-sample.json").read_text())
        report = ev.evaluate(data, "public", "demo:sha", BASE, AMP, MAPPING)
        self.assertEqual(report["admission"], "BLOCK")
        self.assertEqual(report["vex_ignored_count"], 1)
        self.assertEqual(len(report["findings"]), 2)
        self.assertEqual(report["findings"][0]["base_outcome"], "14D")
        self.assertEqual(report["findings"][0]["final_outcome"], "3D")
        self.assertEqual(report["findings"][1]["final_outcome"], "3DF")

    def test_internal_and_missing_epss(self):
        data = {"matches": [{"vulnerability": {"id": "CVE-2025-99999", "cvss": []},
                             "artifact": {"name": "pkg", "version": "v"}}]}
        report = ev.evaluate(data, "internal", "demo", BASE, AMP, MAPPING)
        self.assertEqual(report["admission"], "ALLOW")
        self.assertEqual(report["findings"][0]["base_outcome"], "60D")
        self.assertEqual(report["findings"][0]["epss_bin"], "Q2")
        self.assertEqual(report["findings"][0]["rule"], "EPSS_UNAVAILABLE_NEUTRAL")

    def test_unmapped_ghsa_requires_review(self):
        data = {"matches": [{"vulnerability": {"id": "GHSA-aaaa-bbbb-cccc"},
                             "artifact": {"name": "pkg"}}]}
        result = ev.evaluate(data, "public", "test", BASE, AMP, MAPPING)
        self.assertEqual(result["admission"], "REVIEW_REQUIRED")
        self.assertEqual(result["findings"][0]["status"], "INCOMPLETE")

    def test_missing_exposure_defaults_to_public_and_is_auditable(self):
        data = {"matches": [{"vulnerability": {"id": "CVE-2026-99999", "cvss": []},
                             "artifact": {"name": "nginx-demo", "version": "1.0"}}]}
        absent = ev.evaluate(data, "unknown", "cae-live:ci", BASE, AMP, MAPPING)
        pod_public = ev.evaluate(data, "public", "cae-live:ci", BASE, AMP, MAPPING)
        self.assertEqual(absent["exposure"], "unknown")
        self.assertEqual(absent["publicly_exposed"], "Y")
        self.assertEqual(absent["exposure_source"], "NO_LABEL_DEFAULT_PUBLIC")
        self.assertEqual(pod_public["exposure"], "public")
        self.assertEqual(pod_public["publicly_exposed"], "Y")
        self.assertEqual(pod_public["exposure_source"], "POD_LABEL")
        for report in (absent, pod_public):
            self.assertEqual(report["findings"][0]["publicly_exposed"], "Y")
            self.assertEqual(report["admission"], "BLOCK")
        self.assertEqual(absent["counts"], pod_public["counts"])
        self.assertIn("NO_LABEL_DEFAULT_PUBLIC", report_markdown.markdown_report(absent))
        self.assertIn("POD_LABEL", report_markdown.markdown_report(pod_public))

    def test_image_label_from_grype_report_sets_exposure(self):
        data = {"matches": [{"vulnerability": {"id": "CVE-2026-99999", "cvss": []},
                             "artifact": {"name": "nginx-demo", "version": "1.0"}}],
                "source": {"type": "image", "target": {
                    "labels": {"security.emvee.io/exposure": "internal"}}}}
        internal = ev.evaluate(data, "unknown", "test-image", BASE, AMP, MAPPING)
        self.assertEqual(internal["exposure"], "internal")
        self.assertEqual(internal["publicly_exposed"], "N")
        self.assertEqual(internal["exposure_source"], "IMAGE_LABEL")
        self.assertEqual(internal["findings"][0]["publicly_exposed"], "N")
        # A pod labelled public overrides the image's "internal".
        overridden = ev.evaluate(data, "public", "test-image", BASE, AMP, MAPPING)
        self.assertEqual(overridden["publicly_exposed"], "Y")
        self.assertEqual(overridden["exposure_source"], "POD_LABEL")

    def test_bad_report_fails_closed(self):
        with self.assertRaises(ValueError):
            ev.evaluate({}, "unknown", "test", BASE, AMP, MAPPING)

    def test_markdown_report_contains_central_legend(self):
        data = json.loads((ROOT / "tests/fixtures/grype-sample.json").read_text())
        report = ev.evaluate(data, "public", "demo:sha", BASE, AMP, MAPPING)
        md = report_markdown.markdown_report(report)
        self.assertTrue(md.startswith("# CI Vulnerability Assessment\n\n## Scan results"))
        self.assertNotIn("## 1. Legend", md)
        self.assertIn("## How to read and use this report", md)
        self.assertLess(md.index("## Scan results"), md.index("## VEX-suppressed findings"))
        self.assertLess(md.index("## How to read and use this report"), md.index("## VEX-suppressed findings"))
        self.assertIn("| 60D | FSU | 60D | 14D | 3D |", md)  # amplifier table filled into the guide
        self.assertNotIn("{amplifier_table}", md)
        self.assertNotIn("## Known PoC limits", md)  # limits are in the README
        for column in ("| KEV |", "| PE |", "| Automatable |", "| TI |", "| EPSS bin |", "| Base |", "| Final |", "| Decision rule |"):
            self.assertIn(column, md)
        self.assertIn("VEX-suppressed", md)



SSVC_CVE = "CVE-2026-51669"


def one_match_report():
    return {"matches": [{"vulnerability": {"id": SSVC_CVE, "cvss": []},
                         "artifact": {"name": "test-pkg"}}]}


class CisaSsvcPolicyTests(unittest.TestCase):
    """How CISA SSVC results (from grype_ssvc.py) feed the BOD 26-04 decision."""

    def first_finding(self, ssvc_result):
        enrichment = {"cves": {SSVC_CVE: ssvc_result}}
        report = ev.evaluate(one_match_report(), "public", "test", BASE, AMP, MAPPING, enrichment)
        return report["findings"][0]

    def test_cisa_values_preferred_over_defaults(self):
        finding = self.first_finding({"status": "FOUND", "automatable": "N", "technical_impact": "T"})
        self.assertEqual(finding["automatable"], "N")
        self.assertEqual(finding["technical_impact"], "T")
        self.assertEqual(finding["base_outcome"], "14D")
        self.assertEqual(finding["automatable_source"], "CISA_SSVC_GRYPE_DB")

    def test_no_assessment_uses_default(self):
        finding = self.first_finding({"status": "NO_SSVC"})
        self.assertEqual(finding["automatable"], "Y")
        self.assertEqual(finding["technical_impact_source"], "LOCAL_CONSERVATIVE_DEFAULT")

    def test_unreadable_values_require_review(self):
        for status in ("INVALID_SSVC", "FETCH_ERROR"):
            with self.subTest(status=status):
                enrichment = {"cves": {SSVC_CVE: {"status": status}}}
                decision = ev.evaluate(one_match_report(), "public", "test", BASE, AMP, MAPPING, enrichment)
                self.assertEqual(decision["admission"], "REVIEW_REQUIRED")

    def test_markdown_decision_rule_column_and_vex_evidence(self):
        """Per-scan reports retain rule fields and VEX evidence without repeating the legend."""
        sample = json.loads((ROOT / "tests/fixtures/grype-sample.json").read_text())
        report = report_markdown.markdown_report(ev.evaluate(sample, "public", "demo", BASE, AMP, MAPPING))
        self.assertNotIn("Decision rule legend", report)
        self.assertIn("## Scan results", report)
        self.assertIn("VEX-suppressed findings", report)
        self.assertIn("CVE-2024-00003", report)
        self.assertIn("Decision rule |", report)

    def test_report_without_vex_has_explicit_empty_message(self):
        report = ev.evaluate({"matches": []}, "internal", "demo", BASE, AMP, MAPPING)
        self.assertIn("No findings suppressed", report_markdown.markdown_report(report))


if __name__ == "__main__":
    unittest.main()
