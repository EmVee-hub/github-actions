"""The policy: CISA BOD 26-04 outcome, then our EPSS amplifier, for one finding.

1. BOD 26-04 decision table (policy/cisa_bod_26_04_1_0_0.json, CERT/CC's
   official file): KEV, public exposure, automatable, technical impact ->
   base outcome FSU / 60D / 14D / 3D / 3DF.
2. EPSS amplifier (policy/epss-amplifier.json, ours): base outcome and EPSS
   quartile -> final outcome. KEV and base 3D/3DF are never changed, and
   EPSS never creates a 3DF.
3. CI gate per finding: final 3D/3DF -> BLOCK, missing data -> REVIEW_REQUIRED.

Values come from grype_match.py (the Grype report) and grype_ssvc.py (CISA
SSVC from Grype's database). Used by evaluate.py.
"""
from __future__ import annotations

import json
from pathlib import Path

from grype_match import epss_percentile, kev_status, select_cve, technical_impact

# The official CISA BOD 26-04 decision table, copied unchanged from CERT/CC's
# SSVC project (data/json/decision_tables/cisa/, commit bf3213b). Each mapping
# row gives the outcome for one combination of these four decision points.
BOD_TABLE_FILE = "cisa_bod_26_04_1_0_0.json"
BOD_DECISION_POINTS = ("cisa:KEV:1.0.0", "cisa:PE:1.0.0", "ssvc:A:2.0.0", "ssvc:TI:1.0.0")
BOD_OUTCOME = "cisa:BOD2604:1.0.0"
EPSS_AMPLIFIER_FILE = "epss-amplifier.json"


def load_policy(policy_dir: Path) -> tuple[dict, dict, dict]:
    """The BOD table, our EPSS amplifier, and the BOD lookup
    {(kev, pe, automatable, technical_impact): outcome}.
    Both files are checked by tests/test_policy_files.py."""
    bod_table = json.loads((policy_dir / BOD_TABLE_FILE).read_text(encoding="utf-8"))
    amp = json.loads((policy_dir / EPSS_AMPLIFIER_FILE).read_text(encoding="utf-8"))
    mapping = {}
    for row in bod_table["mapping"]:
        decision_point_values = tuple(row[point] for point in BOD_DECISION_POINTS)
        mapping[decision_point_values] = row[BOD_OUTCOME]
    base = {"id": f"{bod_table['namespace']}:{bod_table['key']}:{bod_table['version']}"}
    return base, amp, mapping


def epss_bin(percentile: float | None) -> str:
    if percentile is None:
        return "Q2"  # explicit local neutral policy, record missing flag separately
    if not 0 <= percentile <= 1:
        raise ValueError(f"Invalid EPSS percentile: {percentile}")
    if percentile < .25:
        return "Q1"
    if percentile < .50:
        return "Q2"
    if percentile < .75:
        return "Q3"
    return "Q4"


def apply_amp(base: str, kev: str, percentile: float | None, amp: dict) -> tuple[str, str, str]:
    """(final outcome, EPSS bin, rule) after the EPSS amplifier and its guards."""
    bin_name = epss_bin(percentile)
    if kev == "Y":
        return base, bin_name, "KEV_GUARD"
    if base in ("3D", "3DF"):
        return base, bin_name, "URGENT_BASE_GUARD"
    final = amp["table"][base][bin_name]
    if final == "3DF":
        raise ValueError("EPSS must not create 3DF")
    if percentile is None:
        return final, bin_name, "EPSS_UNAVAILABLE_NEUTRAL"
    return final, bin_name, "AMPLIFIED"


def exposure_values(exposure: str) -> tuple[str, str]:
    """BOD 26-04 "publicly exposed" (Y/N) and where it came from.
    Only a declared "internal" is N; "unknown" is treated as public."""
    publicly_exposed = "N" if exposure == "internal" else "Y"
    if exposure in ("public", "internal"):
        return publicly_exposed, "PROJECT_DECLARATION"
    return publicly_exposed, "UNKNOWN_DEFAULT_PUBLIC"


def finding_admission(finding: dict) -> str:
    """CI gate per finding: incomplete -> review, final 3D/3DF -> block."""
    if finding["status"] == "INCOMPLETE":
        return "REVIEW_REQUIRED"
    if finding["final_outcome"] in ("3D", "3DF"):
        return "BLOCK"
    return "ALLOW"


def cisa_values(cve: str | None, enrichment: dict | None) -> dict:
    """This CVE's CISA SSVC result from grype_ssvc.py's output."""
    if not cve:
        return {"status": "NO_CVE"}
    if enrichment is None:
        return {"status": "NOT_QUERIED"}
    return (enrichment.get("cves") or {}).get(cve, {
        "status": "FETCH_ERROR", "reason": "CVE missing from enrichment batch"
    })


def make_decision(match: dict, exposure: str, mapping: dict, amp: dict,
                  enrichment: dict | None = None) -> dict:
    """One decision.json finding: the inputs, where each came from, the BOD
    base outcome, the final outcome and the rule that chose it."""
    vuln = match.get("vulnerability") or {}
    artifact = match.get("artifact") or {}
    kev, kev_source = kev_status(match)
    percentile, probability, epss_date = epss_percentile(match)
    ti, ti_source = technical_impact(match)
    cve = select_cve(match)
    cisa = cisa_values(cve, enrichment)
    cisa_status = cisa.get("status")
    automatable, automatable_source = "Y", "SSVC_DEFAULT_MISSING_VULNRICHMENT"
    if cisa_status == "FOUND":
        automatable, automatable_source = cisa["automatable"], "CISA_SSVC_GRYPE_DB"
        ti, ti_source = cisa["technical_impact"], "CISA_SSVC_GRYPE_DB"
    pe, _ = exposure_values(exposure)
    row = {
        "vulnerability_id": vuln.get("id"),
        "cve": cve,
        "package": artifact.get("name"),
        "installed_version": artifact.get("version"),
        "severity": vuln.get("severity"),
        "kev": kev,
        "kev_source": kev_source,
        "publicly_exposed": pe,
        "automatable": automatable,
        "automatable_source": automatable_source,
        "vulnrichment_status": cisa_status,
        "vulnrichment_version": cisa.get("ssvc_version"),
        "vulnrichment_timestamp": cisa.get("ssvc_timestamp"),
        "vulnrichment_error": cisa.get("reason") if cisa_status in ("FETCH_ERROR", "INVALID_SSVC") else None,
        "technical_impact": ti,
        "technical_impact_source": ti_source,
        "epss_percentile": percentile,
        "epss_probability": probability,
        "epss_date": epss_date,
        "epss_source": "GRYPE_DATABASE" if percentile is not None else "UNAVAILABLE_NEUTRAL_Q2"
    }
    if kev == "UNKNOWN" or cisa_status in ("FETCH_ERROR", "INVALID_SSVC"):
        reason = "KEV_UNKNOWN" if kev == "UNKNOWN" else "VULNRICHMENT_LOOKUP_FAILED"
        row.update({"base_outcome": None, "final_outcome": None,
                    "epss_bin": epss_bin(percentile), "rule": reason, "status": "INCOMPLETE"})
        return row
    base = mapping[(kev, pe, automatable, ti)]
    final, bin_name, rule = apply_amp(base, kev, percentile, amp)
    row.update({"base_outcome": base, "final_outcome": final,
                "epss_bin": bin_name, "rule": rule, "status": "EVALUATED"})
    return row
