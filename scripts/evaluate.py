#!/usr/bin/env python3
"""Grype JSON + CISA SSVC (from Grype's database) -> BOD 26-04 -> EPSS evaluator.

No network access: every input comes from files, so the result is deterministic.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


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
    bin_name = epss_bin(percentile)
    if kev == "Y":
        return base, bin_name, "KEV_GUARD"
    if base in ("3D", "3DF"):
        return base, bin_name, "URGENT_BASE_GUARD"
    final = amp["table"][base][bin_name]
    if final == "3DF":
        raise ValueError("EPSS must not create 3DF")
    return final, bin_name, "EPSS_UNAVAILABLE_NEUTRAL" if percentile is None else "AMPLIFIED"


def select_cve(match: dict) -> str | None:
    vuln = match.get("vulnerability") or {}
    candidates = [vuln.get("id", "")]
    for item in match.get("relatedVulnerabilities") or []:
        candidates.append(item.get("id", ""))
    for item in (vuln.get("knownExploited") or []):
        candidates.append(item.get("cve", ""))
    for item in (vuln.get("epss") or []):
        candidates.append(item.get("cve", ""))
    return next((v.upper() for v in candidates if isinstance(v, str) and CVE_PATTERN.match(v)), None)


def kev_status(match: dict) -> tuple[str, str]:
    vuln = match.get("vulnerability") or {}
    all_vulns = [vuln] + (match.get("relatedVulnerabilities") or [])
    if any(v.get("knownExploited") for v in all_vulns):
        return "Y", "GRYPE_KEV_ANNOTATION"
    if select_cve(match):
        # A completed Grype scan with updated DB is assumed for negative lookup.
        # Absence from Grype enrichment alone is not a separate fresh CISA check.
        return "N", "GRYPE_DB_ABSENCE_PROVISIONAL"
    return "UNKNOWN", "NO_CVE_MAPPING"


def epss_percentile(match: dict) -> tuple[float | None, str | None, str | None]:
    vuln = match.get("vulnerability") or {}
    all_vulns = [vuln] + (match.get("relatedVulnerabilities") or [])
    candidates = [e for v in all_vulns for e in (v.get("epss") or []) if isinstance(e, dict)]
    if not candidates:
        return None, None, None
    # Prefer most recently dated EPSS row. The percentile is a 0..1 fraction.
    item = sorted(candidates, key=lambda e: str(e.get("date") or ""), reverse=True)[0]
    p = item.get("percentile")
    probability = item.get("epss")
    return (float(p) if p is not None else None,
            str(probability) if probability is not None else None,
            str(item.get("date") or ""))


def technical_impact(match: dict) -> tuple[str, str]:
    vuln = match.get("vulnerability") or {}
    vectors = [v.get("vector", "") for v in (vuln.get("cvss") or []) if isinstance(v, dict)]
    # The local heuristic is intentionally CVSS v3-only; v4 is not mapped here.
    for vector in vectors:
        if not (vector.startswith("CVSS:3.0/") or vector.startswith("CVSS:3.1/")):
            continue
        metrics = dict(piece.split(":", 1) for piece in vector.split("/")[1:] if ":" in piece)
        if "C" in metrics and "I" in metrics:
            return ("T" if metrics["C"] == "H" and metrics["I"] == "H" else "P"), "LOCAL_CVSS3_HEURISTIC"
    return "T", "LOCAL_CONSERVATIVE_DEFAULT"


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
    if not cve:
        return {"status": "NO_CVE"}
    if enrichment is None:
        return {"status": "NOT_QUERIED"}
    return (enrichment.get("cves") or {}).get(cve, {
        "status": "FETCH_ERROR", "reason": "CVE missing from enrichment batch"
    })


def make_decision(match: dict, exposure: str, mapping: dict, amp: dict,
                  enrichment: dict | None = None) -> dict:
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


def suppression_reason(match: dict, vex: dict | None) -> str:
    """Why VEX suppressed a match, for the report only.

    Grype has already decided that a VEX statement applies; its report only
    says "vex" and the status. Here we show that statement's justification
    and impact statement, found by the match's vulnerability ids (CVE / GHSA).
    """
    rules = match.get("appliedIgnoreRules") or []
    suppressed_by_vex = any(isinstance(rule, dict) and rule.get("namespace") == "vex" for rule in rules)
    if not suppressed_by_vex:
        return "Not provided"

    match_ids = {(match.get("vulnerability") or {}).get("id")}
    for related in match.get("relatedVulnerabilities") or []:
        match_ids.add(related.get("id"))

    reasons = set()
    for statement in (vex or {}).get("statements", []):
        if statement.get("status") not in ("not_affected", "fixed"):
            continue
        vulnerability = statement.get("vulnerability") or {}
        if vulnerability.get("name") not in match_ids and vulnerability.get("@id") not in match_ids:
            continue
        justification = str(statement.get("justification") or "").strip()
        impact = str(statement.get("impact_statement") or "").strip()
        if justification and impact:
            reasons.add(f"Justification: {justification}; Impact: {impact}")
        elif justification or impact:
            reasons.add(justification or impact)

    if len(reasons) == 1:
        return reasons.pop()
    if reasons:
        return "Multiple VEX reasons; review source document"
    return "Not provided"


def evaluate(data: dict, exposure: str, image: str, base: dict, amp: dict,
             mapping: dict, enrichment: dict | None = None, vex: dict | None = None,
) -> dict:
    if not isinstance(data, dict) or not isinstance(data.get("matches"), list):
        raise ValueError("Invalid Grype report: expected 'matches' array")
    if exposure not in ("public", "internal", "unknown"):
        raise ValueError(f"Invalid exposure: {exposure}")
    findings = [make_decision(m, exposure, mapping, amp, enrichment) for m in data["matches"]]
    ignored = []
    for match in (data.get("ignoredMatches") or []):
        v = match.get("vulnerability") or {}
        a = match.get("artifact") or {}
        ignored.append({"vulnerability_id": v.get("id"), "package": a.get("name"),
                        "applied_ignore_rules": match.get("appliedIgnoreRules", []),
                        "reason": suppression_reason(match, vex)})
    counts = Counter(f.get("final_outcome") or "INCOMPLETE" for f in findings)
    admission_counts = Counter(finding_admission(f) for f in findings)
    if admission_counts["BLOCK"]:
        decision = "BLOCK"
    elif admission_counts["REVIEW_REQUIRED"]:
        decision = "REVIEW_REQUIRED"
    else:
        decision = "ALLOW"
    publicly_exposed, exposure_source = exposure_values(exposure)
    return {
        "image": image,
        "exposure_input": exposure,
        "publicly_exposed": publicly_exposed,
        "exposure_source": exposure_source,
        "assessed_at": datetime.now(timezone.utc).isoformat(),
        "model": base["id"],
        "amplifier": amp["id"],
        "admission": decision,
        "amplifier_table": amp["table"],
        "admission_policy": "LOCAL:BOD2604_EPSS_QUARTILE_CI:1.0.0",
        "admission_counts": dict(admission_counts),
        "counts": dict(counts),
        "vex_ignored_count": len(ignored),
        "vulnrichment_counts": dict(Counter(f["vulnrichment_status"] for f in findings)),
        "findings": findings,
        "ignored_matches": ignored,
        "warnings": [
            "CISA BOD 26-04 drives decisions; the configured EPSS quartile amplifier applies only after BOD.",
            "Missing EPSS uses the declared neutral Q2 bin; KEV and BOD urgent guards remain unchanged.",
            "Only final 3D/3DF outcomes block CI (incomplete decisions require review).",
            "CISA SSVC values from Grype's database are preferred; missing SSVC uses local defaults. Unreadable values require review.",
            "KEV=N is provisional based on absence from completed Grype DB enrichment; direct CISA catalog freshness is not separately verified.",
            "VEX ignore results must be reviewed for precise product/component scope before enforcement."
        ]
    }


def report_legend(report: dict) -> list[str]:
    lines = ["", "## How to read and use this report", "",
             "1. Check Admission. ALLOW permits the image under the selected policy. BLOCK requires remediation or a reviewed, correctly scoped disposition. REVIEW_REQUIRED means assessment data is incomplete.",
             "2. Use Final for the local remediation target and Base for the original BOD result. Group repeated CVEs across packages when reviewing.",
             "3. Review the VEX-suppressed section for applicability evidence. FSU findings stay visible and are reassessed on subsequent scans.",
             "",
             "| Field | Meaning |", "|---|---|",
             "| KEV | Y = listed as known exploited in the available intelligence; N = absent from the scan database enrichment, subject to its freshness. |",
             "| PE | Public exposure. Y = public or conservatively assumed public when unknown; N = declared internal. |",
             "| Automatable | Y/N = exploitation can/cannot be automated according to SSVC or the recorded fallback. |",
             "| TI | P = Partial technical impact; T = Total. |",
             "| SSVC lookup | FOUND = CISA values available; NO_SSVC / NO_RECORD = defaults used; lookup failures require review. |",
             "| Severity | Scanner/vendor severity. The BOD 26-04 decision table uses KEV, exposure, automatable and technical impact. |",
             "| EPSS bin | Q1–Q4 are FIRST EPSS percentile quartiles; missing EPSS uses neutral Q2. |",
             "| Base / Final | CISA BOD 26-04 outcome / EPSS-amplified final outcome; 3DF includes forensic follow-up. |",
             "| FSU | Address at a future scheduled upgrade/rebuild; no separate fixed-day deadline. Reevaluate each scan. |",
             "| Decision rule | KEV_GUARD and URGENT_BASE_GUARD preserve BOD outcomes; AMPLIFIED applies the local EPSS table. |",
             "",
             "In enforce mode, BLOCK and REVIEW_REQUIRED fail the scan step. Shadow mode reports those decisions while allowing the step to complete.",
             "Download the security-* artifact: report.md is this summary; decision.json includes EPSS probability, input sources and decisions; grype.json and vulnrichment.json contain the scan and enrichment evidence."]
    table = report["amplifier_table"]
    lines += ["", "### Active BOD + EPSS quartile policy", "",
              "CISA BOD 26-04 is evaluated first. The local EPSS amplifier is",
              "configured in policy/epss-amplifier.json. KEV and base 3D/3DF outcomes",
              "cannot be downgraded; EPSS cannot create a 3DF investigation.", "",
              "| BOD base | Q1 | Q2 | Q3 | Q4 |",
              "|---|---|---|---|---|"]
    for base in ("FSU", "60D", "14D", "3D", "3DF"):
        cells = [table[base][q] for q in ("Q1", "Q2", "Q3", "Q4")]
        lines.append("| " + " | ".join([base, *cells]) + " |")
    lines += ["", "The table is only applied where guards permit it.",
              "Final 3D/3DF → BLOCK in enforce mode; FSU/60D/14D → ALLOW.",
              "Incomplete assessment → REVIEW_REQUIRED; VEX-ignored matches remain visible."]

    return lines


def markdown_report(report: dict) -> str:
    esc = lambda x: str(x or "").replace("|", "\\|").replace("\n", " ")
    lines = ["# CI Vulnerability Assessment", ""]
    lines += ["## Scan results", "",
              "- Image: `" + esc(report["image"]) + "`",
              "- Exposure: `" + esc(report["exposure_input"]) + "` → PE=`"
                  + esc(report["publicly_exposed"]) + "` (`" + esc(report["exposure_source"]) + "`)",
              "- Admission: **" + esc(report["admission"]) + "**",
              "- Admission policy: `" + esc(report["admission_policy"]) + "`",
              "- Base model: `" + esc(report["model"]) + "`",
              "- EPSS amplifier: `" + esc(report["amplifier"]) + "`",
              "- VEX-suppressed findings: " + str(report["vex_ignored_count"]), ""]
    lines += ["| CVE/advisory | Package | Severity | KEV | PE | Automatable | TI | SSVC lookup | EPSS bin | Base | Final | Decision rule |","|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for finding in report["findings"]:
        cells = [finding.get("cve") or finding.get("vulnerability_id"),
                 finding.get("package"), finding.get("severity"), finding.get("kev"),
                 finding.get("publicly_exposed"), finding.get("automatable"),
                 finding.get("technical_impact"), finding.get("vulnrichment_status"),
                 finding.get("epss_bin"), finding.get("base_outcome"),
                 finding.get("final_outcome"), finding.get("rule")]
        lines.append("| " + " | ".join(esc(c) for c in cells) + " |")
    if not report["findings"]:
        lines.append("| No active findings | — | — | — | — | — | — | — | — | — | — | — |")
    lines += report_legend(report)
    lines += ["","## VEX-suppressed findings","","VEX can change **applicability**, not the CVE severity. Only findings accepted by Grype's VEX matching are excluded from the active gate; the original records remain below.",""]
    if report["ignored_matches"]:
        lines += ["| Vulnerability | Package | Ignore evidence | Reason |","|---|---|---|---|"]
        for item in report["ignored_matches"]:
            reasons = "; ".join(str(x.get("namespace") or x.get("reason") or x)
                                for x in item.get("applied_ignore_rules", []))
            lines.append("| " + " | ".join(esc(x) for x in
                [item.get("vulnerability_id"), item.get("package"), reasons or "unknown", item.get("reason") or "Not provided"]) + " |")
    else:
        lines.append("_No findings suppressed. Having a VEX document alone does not prove a statement matched._")
    lines += ["", "## Known PoC limits", ""] + ["- " + str(w) for w in report["warnings"]]
    return "\n".join(lines) + "\n"


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--input", required=True)
    p.add_argument("--policy-dir", required=True)
    p.add_argument("--image", required=True)
    p.add_argument("--vulnrichment", help="CISA SSVC JSON from grype_ssvc.py")
    p.add_argument("--exposure", choices=("public", "internal", "unknown"), default="unknown")
    p.add_argument("--vex", help="OpenVEX document for display-only suppression reasons")
    p.add_argument("--output", required=True)
    p.add_argument("--markdown", required=True)
    a = p.parse_args()
    base, amp, mapping = load_policy(Path(a.policy_dir))
    data = json.loads(Path(a.input).read_text(encoding="utf-8"))
    enrichment = json.loads(Path(a.vulnrichment).read_text(encoding="utf-8")) if a.vulnrichment else None
    vex = json.loads(Path(a.vex).read_text(encoding="utf-8")) if a.vex else None
    report = evaluate(data, a.exposure, a.image, base, amp, mapping, enrichment, vex)
    Path(a.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    Path(a.markdown).write_text(markdown_report(report), encoding="utf-8")
    print(report["admission"])


if __name__ == "__main__":
    main()
