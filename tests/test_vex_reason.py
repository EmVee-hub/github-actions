import copy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bod_policy
import evaluate as ev
import grype_match
import report_markdown

class ReasonTests(unittest.TestCase):
    def setUp(self):
        self.match = {"vulnerability": {"id": "CVE-2021-44228"},
                      "relatedVulnerabilities": [{"id": "GHSA-example"}],
                      "artifact": {"name": "log4j-core", "purl": "pkg:maven/log4j-core@2.14.1"},
                      "appliedIgnoreRules": [{"namespace": "vex"}]}
        self.statement = {"vulnerability": {"name": "GHSA-example"},
                          "status": "not_affected",
                          "products": [{"@id": "demo:123", "subcomponents": [{"@id": "pkg:maven/log4j-core@2.14.1"}]}],
                          "impact_statement": "Not in use by application - Showcase"}
        self.vex = {"statements": [self.statement]}

    def test_reason_in_json_and_markdown_without_gate_change(self):
        base, amp, mapping = bod_policy.load_policy(ROOT / "policy")
        data = {"matches": [], "ignoredMatches": [self.match]}
        before = ev.evaluate(data, "public", "demo:123", base, amp, mapping)
        after = ev.evaluate(data, "public", "demo:123", base, amp, mapping, vex=self.vex)
        self.assertEqual(before["admission"], after["admission"])
        self.assertEqual(after["ignored_matches"][0]["reason"], self.statement["impact_statement"])
        self.assertIn("| Ignore evidence | Reason |", report_markdown.markdown_report(after))
        self.assertIn("| vex | Not in use by application - Showcase |", report_markdown.markdown_report(after))

    def test_other_vulnerability_or_status_does_not_lend_its_reason(self):
        self.statement["vulnerability"] = {"name": "CVE-2099-9999"}
        self.assertEqual(grype_match.suppression_reason(self.match, self.vex), "Not provided")
        self.statement["vulnerability"] = {"name": "GHSA-example"}
        self.statement["status"] = "affected"
        self.assertEqual(grype_match.suppression_reason(self.match, self.vex), "Not provided")

    def test_found_by_cve_or_related_ghsa_id(self):
        # Grype decided the VEX applies; the reason is looked up by id only.
        for name in ("CVE-2021-44228", "GHSA-example"):
            self.statement["vulnerability"] = {"name": name}
            self.assertEqual(grype_match.suppression_reason(self.match, self.vex), self.statement["impact_statement"])

    def test_missing_reason_and_non_vex_ignore(self):
        self.assertEqual(grype_match.suppression_reason(self.match, None), "Not provided")
        self.match["appliedIgnoreRules"] = [{"namespace": "manual"}]
        self.assertEqual(grype_match.suppression_reason(self.match, self.vex), "Not provided")

    def test_ambiguous_reason_is_explicit(self):
        other = copy.deepcopy(self.statement)
        other["impact_statement"] = "Different assessment"
        self.vex["statements"].append(other)
        self.assertIn("Multiple", grype_match.suppression_reason(self.match, self.vex))

    def test_package_scoped_cae_live_reason_displays_both_fields(self):
        purl = "pkg:apk/alpine/libxslt@1.1.43-r3?arch=x86_64&distro=alpine-3.24.4"
        self.match["artifact"]["purl"] = purl
        self.statement["products"] = [{"@id": purl}]
        self.statement["justification"] = "vulnerable_code_not_in_execute_path"
        base, amp, mapping = bod_policy.load_policy(ROOT / "policy")
        data = {"matches": [], "ignoredMatches": [self.match]}
        before = ev.evaluate(data, "public", "cae-live:ci-123", base, amp, mapping)
        after = ev.evaluate(data, "public", "cae-live:ci-123", base, amp, mapping, vex=self.vex)
        self.assertEqual(before["admission"], after["admission"])
        self.assertEqual(before["vex_ignored_count"], after["vex_ignored_count"])
        for text in (self.statement["justification"], self.statement["impact_statement"]):
            self.assertIn(text, after["ignored_matches"][0]["reason"])
            self.assertIn(text, report_markdown.markdown_report(after))

    def test_package_reason_requires_matching_vulnerability_and_vex_ignore(self):
        self.statement["products"] = [{"@id": self.match["artifact"]["purl"]}]
        self.match["appliedIgnoreRules"] = [{"namespace": "manual"}]
        self.assertEqual(grype_match.suppression_reason(self.match, self.vex), "Not provided")
        self.match["appliedIgnoreRules"] = [{"namespace": "vex"}]
        self.statement["vulnerability"] = {"name": "CVE-2099-9999"}
        self.assertEqual(grype_match.suppression_reason(self.match, self.vex), "Not provided")

    def test_markdown_escapes_reason(self):
        self.statement["impact_statement"] = "example | reason\nnext line"
        base, amp, mapping = bod_policy.load_policy(ROOT / "policy")
        report = ev.evaluate({"matches": [], "ignoredMatches": [self.match]}, "public", "demo:123", base, amp, mapping, vex=self.vex)
        self.assertIn("example \\| reason next line", report_markdown.markdown_report(report))

if __name__ == "__main__":
    unittest.main()

