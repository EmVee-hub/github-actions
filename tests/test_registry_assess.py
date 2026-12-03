"""Provider-neutral registry evaluator: policy, gate, VEX and fail-closed paths."""
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import registry_assess as ra

FIX = ROOT / "tests/fixtures/registry"
DIGEST = "sha256:" + "0" * 63 + "1"  # obviously fake test digest
IMAGE = "example.azurecr.io/test-image@" + DIGEST
INTEL = json.loads((FIX / "intel.json").read_text())
VEX = json.loads((FIX / "test-image.openvex.json").read_text())


def finding(vid, package="openssl", version="3.0.11-1", active=True, **extra):
    return {"finding_id": vid, "vulnerability_id": vid, "related_ids": [], "cvss_vectors": [],
            "package": package, "package_version": version, "severity": "Low",
            "provider_status": "ACTIVE", "active": active, **extra}


def doc(*findings, state="COMPLETE"):
    return {"schema_version": ra.SCHEMA, "source": "TEST", "image_digest": DIGEST,
            "scan": {"state": state}, "findings": list(findings)}


def run(document, intel=INTEL, vex=None, exposure="public"):
    return ra.evaluate(document, IMAGE, exposure, intel, vex, ROOT / "policy")


class RegistryAssessTests(unittest.TestCase):
    def test_kev_total_impact_blocks(self):
        report = run(doc(finding("CVE-2026-1001")))
        self.assertEqual(report["admission"], "BLOCK")
        row = report["findings"][0]
        self.assertEqual((row["kev"], row["base_outcome"], row["final_outcome"]), ("Y", "3DF", "3DF"))
        self.assertEqual(row["kev_source"], "CISA_KEV_CATALOG")

    def test_low_epss_non_kev_allows(self):
        f = finding("CVE-2026-1002", cvss_vectors=["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"])
        report = run(doc(f))
        self.assertEqual(report["admission"], "ALLOW")
        row = report["findings"][0]
        self.assertEqual((row["technical_impact"], row["base_outcome"], row["epss_bin"], row["final_outcome"]),
                         ("P", "14D", "Q1", "60D"))

    def test_scanner_severity_is_ignored(self):
        f = finding("CVE-2026-1002", cvss_vectors=["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"])
        f["severity"] = "CRITICAL"
        self.assertEqual(run(doc(f))["admission"], "ALLOW")

    def test_internal_exposure_lowers_outcome(self):
        report = run(doc(finding("CVE-2026-2001")), exposure="internal")
        self.assertEqual(report["findings"][0]["publicly_exposed"], "N")
        self.assertEqual(report["findings"][0]["base_outcome"], "14D")

    def test_unknown_exposure_is_public(self):
        report = run(doc(finding("CVE-2026-1002")), exposure="unknown")
        self.assertEqual(report["publicly_exposed"], "Y")
        self.assertEqual(report["exposure_source"], "UNKNOWN_DEFAULT_PUBLIC")

    def test_non_cve_needs_review_but_related_cve_is_used(self):
        self.assertEqual(run(doc(finding("GHSA-xxxx-yyyy-zzzz")))["admission"], "REVIEW_REQUIRED")
        related = finding("GHSA-xxxx-yyyy-zzzz", related_ids=["CVE-2026-1002"])
        self.assertEqual(run(doc(related))["findings"][0]["cve"], "CVE-2026-1002")

    def test_lookup_failures_need_review(self):
        intel = copy.deepcopy(INTEL)
        intel["cisa"]["CVE-2026-1002"] = {"status": "FETCH_ERROR"}
        self.assertEqual(run(doc(finding("CVE-2026-1002")), intel)["admission"], "REVIEW_REQUIRED")
        intel = copy.deepcopy(INTEL)
        del intel["epss"]["CVE-2026-1002"]
        report = run(doc(finding("CVE-2026-1002")), intel)
        self.assertEqual(report["findings"][0]["reason"], "INTELLIGENCE_RECORD_MISSING")

    def test_incomplete_kev_catalog_is_rejected(self):
        intel = copy.deepcopy(INTEL)
        intel["complete"] = False
        with self.assertRaises(ValueError):
            run(doc(finding("CVE-2026-1002")), intel)

    def test_unfinished_or_empty_scan_never_allows(self):
        for state in ("NO_RESULTS", "INCOMPLETE"):
            report = run(doc(state=state))
            self.assertEqual(report["admission"], "REVIEW_REQUIRED", state)
            self.assertTrue(report["admission_reasons"][0].startswith("SCAN_" + state))
        self.assertEqual(run(doc())["admission"], "ALLOW")

    def test_block_outranks_unfinished_scan(self):
        self.assertEqual(run(doc(finding("CVE-2026-1001"), state="INCOMPLETE"))["admission"], "BLOCK")

    def test_inactive_provider_findings_are_excluded(self):
        report = run(doc(finding("CVE-2026-1001", active=False)))
        self.assertEqual(report["admission"], "ALLOW")
        self.assertEqual(report["provider_inactive_count"], 1)

    def test_duplicates_fold_on_cve_package_version(self):
        report = run(doc(finding("CVE-2026-1002"), finding("CVE-2026-1002"),
                         finding("CVE-2026-1002", package="libssl3")))
        self.assertEqual(len(report["findings"]), 2)
        self.assertEqual(report["duplicate_count"], 1)

    def test_vex_by_url_encoded_oci_purl_suppresses(self):
        report = run(doc(finding("CVE-2026-1003", package="zlib", version="1.2.13")), vex=VEX)
        self.assertEqual(report["vex_suppressed_count"], 1)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["vex_suppressed"][0]["vex_reason"], "VEX_NOT_AFFECTED")

    def test_vex_for_other_digest_does_not_suppress(self):
        vex = copy.deepcopy(VEX)
        vex["statements"][0]["products"] = [{"@id": "pkg:oci/test-image@sha256%3A" + "0" * 64}]
        report = run(doc(finding("CVE-2026-1003", package="zlib")), vex=vex)
        self.assertEqual(report["vex_suppressed_count"], 0)

    def test_vex_subcomponent_must_match_package(self):
        vex = copy.deepcopy(VEX)
        vex["statements"][0]["products"][0]["subcomponents"] = [{"@id": "pkg:deb/debian/zlib@1.2.13"}]
        self.assertEqual(run(doc(finding("CVE-2026-1003", package="zlib", version="1.2.13")), vex=vex)["vex_suppressed_count"], 1)
        self.assertEqual(run(doc(finding("CVE-2026-1003", package="zlib", version="1.3.0")), vex=vex)["vex_suppressed_count"], 0)
        no_package = run(doc(finding("CVE-2026-1003", package=None)), vex=vex)
        self.assertEqual(no_package["findings"][0]["vex_reason"], "VEX_SUBCOMPONENT_UNVERIFIABLE_NO_PACKAGE_IDENTITY")

    def test_conflicting_vex_needs_review(self):
        vex = copy.deepcopy(VEX)
        affected = copy.deepcopy(vex["statements"][0])
        affected["status"] = "affected"
        vex["statements"].append(affected)
        report = run(doc(finding("CVE-2026-1003", package="zlib")), vex=vex)
        self.assertEqual(report["admission"], "REVIEW_REQUIRED")

    def test_document_and_image_validation(self):
        with self.assertRaises(ValueError):
            ra.image_digest("example.azurecr.io/test-image:latest")
        with self.assertRaises(ValueError):
            run({**doc(), "image_digest": "sha256:" + "0" * 64})
        with self.assertRaises(ValueError):
            run({**doc(), "scan": {"state": "DONE"}})
        with self.assertRaises(ValueError):
            run(doc({"vulnerability_id": "CVE-2026-1002"}))

    def test_markdown_lists_block_first(self):
        report = run(doc(finding("CVE-2026-1002"), finding("CVE-2026-1001")))
        text = ra.markdown_report(report, "Title")
        self.assertLess(text.index("CVE-2026-1001"), text.index("CVE-2026-1002"))
        self.assertIn("Admission: **BLOCK**", text)


if __name__ == "__main__":
    unittest.main()
