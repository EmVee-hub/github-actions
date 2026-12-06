"""What one Grype match says: its CVE, KEV, EPSS, technical impact, VEX reason.

Every function here reads one match from Grype's JSON report ("matches" or
"ignoredMatches") and returns plain values. No policy is decided here;
bod_policy.py turns these values into a BOD 26-04 outcome.

Used by bod_policy.py, evaluate.py and grype_ssvc.py.
"""
from __future__ import annotations

import re

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def all_vulnerabilities(match: dict) -> list[dict]:
    """The match's own vulnerability record, then its related ones (e.g. the
    CVE behind a GHSA)."""
    vulnerability = match.get("vulnerability") or {}
    related = match.get("relatedVulnerabilities") or []
    return [vulnerability] + related


def select_cve(match: dict) -> str | None:
    """The match's CVE id (upper case), or None if it has none (e.g. GHSA only)."""
    vulnerability = match.get("vulnerability") or {}
    candidates = [vulnerability.get("id", "")]
    for item in match.get("relatedVulnerabilities") or []:
        candidates.append(item.get("id", ""))
    for item in vulnerability.get("knownExploited") or []:
        candidates.append(item.get("cve", ""))
    for item in vulnerability.get("epss") or []:
        candidates.append(item.get("cve", ""))

    for candidate in candidates:
        if isinstance(candidate, str) and CVE_PATTERN.match(candidate):
            return candidate.upper()
    return None


def kev_status(match: dict) -> tuple[str, str]:
    """BOD 26-04 KEV value (Y / N / UNKNOWN) and where it came from."""
    for vulnerability in all_vulnerabilities(match):
        if vulnerability.get("knownExploited"):
            return "Y", "GRYPE_KEV_ANNOTATION"
    if select_cve(match):
        # A completed Grype scan with updated DB is assumed for negative lookup.
        # Absence from Grype enrichment alone is not a separate fresh CISA check.
        return "N", "GRYPE_DB_ABSENCE_PROVISIONAL"
    return "UNKNOWN", "NO_CVE_MAPPING"


def epss_percentile(match: dict) -> tuple[float | None, str | None, str | None]:
    """(percentile 0..1, probability, date) of the newest EPSS row, or Nones."""
    candidates = []
    for vulnerability in all_vulnerabilities(match):
        for item in vulnerability.get("epss") or []:
            if isinstance(item, dict):
                candidates.append(item)
    if not candidates:
        return None, None, None

    newest = sorted(candidates, key=lambda item: str(item.get("date") or ""), reverse=True)[0]

    percentile = newest.get("percentile")
    if percentile is not None:
        percentile = float(percentile)
    probability = newest.get("epss")
    if probability is not None:
        probability = str(probability)
    date = str(newest.get("date") or "")
    return percentile, probability, date


def technical_impact(match: dict) -> tuple[str, str]:
    """Local guess of SSVC technical impact (T / P) from CVSS v3, used only
    when CISA has no SSVC assessment. T when C:H and I:H, else P; T if unknown."""
    vulnerability = match.get("vulnerability") or {}
    vectors = []
    for cvss in vulnerability.get("cvss") or []:
        if isinstance(cvss, dict):
            vectors.append(cvss.get("vector", ""))

    # The local heuristic is intentionally CVSS v3-only; v4 is not mapped here.
    for vector in vectors:
        if not (vector.startswith("CVSS:3.0/") or vector.startswith("CVSS:3.1/")):
            continue
        metrics = {}
        for piece in vector.split("/")[1:]:
            if ":" in piece:
                name, value = piece.split(":", 1)
                metrics[name] = value
        if "C" in metrics and "I" in metrics:
            if metrics["C"] == "H" and metrics["I"] == "H":
                return "T", "LOCAL_CVSS3_HEURISTIC"
            return "P", "LOCAL_CVSS3_HEURISTIC"
    return "T", "LOCAL_CONSERVATIVE_DEFAULT"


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
