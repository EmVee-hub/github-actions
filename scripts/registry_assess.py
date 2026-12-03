#!/usr/bin/env python3
"""Registry scanner findings -> BOD 26-04 + EPSS -> admission.

Provider-neutral evaluator shared by the Defender for Cloud and ECR actions.
Collectors write a ``registry-findings/1.0`` document for one image digest, or
a ``registry-findings-set/1.0`` document holding one such document per image
(every image running in an EKS cluster). This script enriches
each CVE from the complete CISA KEV catalog, FIRST EPSS and CISA-ADP SSVC,
then applies the same policy files and CI gate as the Grype action:

* final 3D/3DF -> BLOCK
* incomplete evidence (no CVE, failed lookup, unfinished scan) -> REVIEW_REQUIRED
* otherwise ALLOW

Scanner severity is reported for context only; it never changes a decision.
"""
from __future__ import annotations

import argparse
import json
import re
import urllib.parse
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from evaluate import apply_amp, load_policy, technical_impact
from validate_vex import validate as validate_vex

SCHEMA = "registry-findings/1.0"
SET_SCHEMA = "registry-findings-set/1.0"
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
SCAN_STATES = ("COMPLETE", "NO_RESULTS", "INCOMPLETE")
URGENT = ("3D", "3DF")
ADMISSION_POLICY = "LOCAL:BOD2604_EPSS_QUARTILE_CI:1.0.0"


def image_digest(image: str) -> str:
    """Return the sha256 digest of a digest-pinned image reference."""
    if not isinstance(image, str) or "@" not in image:
        raise ValueError("Image must be pinned by digest: <registry>/<repository>@sha256:<64 hex>")
    digest = image.rsplit("@", 1)[1]
    if not DIGEST.fullmatch(digest):
        raise ValueError("Image digest must be sha256:<64 lowercase hex>")
    return digest


def validate_document(doc: dict) -> dict:
    if not isinstance(doc, dict) or doc.get("schema_version") != SCHEMA:
        raise ValueError(f"Expected a {SCHEMA} document")
    if not DIGEST.fullmatch(str(doc.get("image_digest") or "")):
        raise ValueError("Findings document needs a sha256 image_digest")
    scan = doc.get("scan")
    if not isinstance(scan, dict) or scan.get("state") not in SCAN_STATES:
        raise ValueError("Findings document needs scan.state COMPLETE, NO_RESULTS or INCOMPLETE")
    findings = doc.get("findings")
    if not isinstance(findings, list) or any(not isinstance(f, dict) for f in findings):
        raise ValueError("Findings document needs a findings array of objects")
    for finding in findings:
        if not isinstance(finding.get("active"), bool):
            raise ValueError("Every finding needs a boolean 'active' provider state")
        if not isinstance(finding.get("related_ids", []), list) or not isinstance(finding.get("cvss_vectors", []), list):
            raise ValueError("related_ids and cvss_vectors must be arrays")
    return doc


def validate_finding_set(doc: dict) -> dict:
    """A set of per-image registry-findings documents plus one overall scan state."""
    if not isinstance(doc, dict) or doc.get("schema_version") != SET_SCHEMA:
        raise ValueError(f"Expected a {SET_SCHEMA} document")
    scan = doc.get("scan")
    if not isinstance(scan, dict) or scan.get("state") not in SCAN_STATES:
        raise ValueError("Findings set needs scan.state COMPLETE, NO_RESULTS or INCOMPLETE")
    images = doc.get("images")
    if not isinstance(images, list):
        raise ValueError("Findings set needs an images array")
    if not isinstance(doc.get("unresolved_containers", []), list):
        raise ValueError("unresolved_containers must be an array")
    digests = set()
    for image_doc in images:
        validate_document(image_doc)
        image_digest(str(image_doc.get("image")))
        if image_doc["image_digest"] in digests:
            raise ValueError("Findings set lists the same image digest twice")
        digests.add(image_doc["image_digest"])
    return doc


def select_cve(finding: dict) -> str | None:
    candidates = [finding.get("vulnerability_id"), *(finding.get("related_ids") or [])]
    return next((c.upper() for c in candidates if isinstance(c, str) and CVE.fullmatch(c)), None)


def validate_intel(intel: dict) -> dict:
    if not isinstance(intel, dict) or intel.get("complete") is not True:
        raise ValueError("Intelligence snapshot is missing or incomplete")
    for key in ("kev", "epss", "cisa"):
        if not isinstance(intel.get(key), dict):
            raise ValueError(f"Intelligence snapshot missing {key}")
    return intel


# --- OpenVEX ---------------------------------------------------------------

def purl_name_version(purl: str) -> tuple[str | None, str | None]:
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None, None
    core = purl[4:].split("#", 1)[0].split("?", 1)[0]
    version = None
    if "@" in core:
        core, version = core.rsplit("@", 1)
        version = urllib.parse.unquote(version)
    name = urllib.parse.unquote(core.rstrip("/").rsplit("/", 1)[-1])
    return (name or None), version


def product_ids(item: dict) -> list[str]:
    ids = [item.get("@id"), (item.get("identifiers") or {}).get("purl")]
    return [urllib.parse.unquote(i) for i in ids if isinstance(i, str)]


def component_matches(component: dict, finding: dict) -> bool:
    package = finding.get("package")
    if not package:
        return False
    for identifier in product_ids(component):
        name, version = purl_name_version(identifier)
        if name is None:
            name = identifier  # a plain package name is accepted as-is
        if name.lower() != str(package).lower():
            continue
        if version is not None and version != finding.get("package_version"):
            continue
        return True
    return False


def vex_status(finding: dict, cve: str | None, digest: str, vex: dict | None) -> tuple[str, str]:
    """Image-scoped OpenVEX matching. Product must name this exact digest."""
    if not vex:
        return "ACTIVE", "NO_VEX_DOCUMENT"
    ids = {i.upper() for i in [cve, finding.get("vulnerability_id"), *(finding.get("related_ids") or [])]
           if isinstance(i, str)}
    statuses, unverifiable = set(), False
    for statement in vex.get("statements") or []:
        vulnerability = statement.get("vulnerability") or {}
        names = {str(v).upper() for v in [vulnerability.get("name"), vulnerability.get("@id"),
                                          *(vulnerability.get("aliases") or [])] if v}
        if not names & ids:
            continue
        for product in statement.get("products") or []:
            if not any(digest in identifier for identifier in product_ids(product)):
                continue
            components = product.get("subcomponents") or []
            if components and not any(component_matches(c, finding) for c in components):
                unverifiable = unverifiable or not finding.get("package")
                continue
            statuses.add(statement.get("status"))
    if len(statuses) > 1:
        return "REVIEW_REQUIRED", "CONFLICTING_VEX_STATEMENTS"
    if statuses:
        status = statuses.pop()
        if status in ("not_affected", "fixed"):
            return "SUPPRESSED", "VEX_" + status.upper()
        return "ACTIVE", "VEX_" + str(status).upper()
    if unverifiable:
        return "ACTIVE", "VEX_SUBCOMPONENT_UNVERIFIABLE_NO_PACKAGE_IDENTITY"
    return "ACTIVE", "NO_EXACT_VEX_MATCH"


# --- Decisions -------------------------------------------------------------

def decide(finding: dict, publicly_exposed: str, intel: dict, kev_set: set,
           mapping: dict, amp: dict) -> dict:
    cve = select_cve(finding)
    row = {
        "finding_id": finding.get("finding_id"),
        "vulnerability_id": finding.get("vulnerability_id"),
        "cve": cve,
        "package": finding.get("package"),
        "package_version": finding.get("package_version"),
        "fixed_version": finding.get("fixed_version"),
        "provider_severity": finding.get("severity"),
        "provider_status": finding.get("provider_status"),
        "publicly_exposed": publicly_exposed,
        "kev": None, "automatable": None, "technical_impact": None,
        "epss_percentile": None, "epss_probability": None, "epss_bin": None,
        "base_outcome": None, "final_outcome": None, "rule": None,
        "status": "INCOMPLETE", "reason": None,
    }
    if not cve:
        row["reason"] = "NO_CVE_MAPPING"
        return row
    epss, cisa = intel["epss"].get(cve), intel["cisa"].get(cve)
    if epss is None or cisa is None:
        row["reason"] = "INTELLIGENCE_RECORD_MISSING"
        return row
    if epss.get("status") == "FETCH_ERROR" or cisa.get("status") in ("FETCH_ERROR", "INVALID_SSVC"):
        row["reason"] = "INTELLIGENCE_LOOKUP_FAILED"
        return row
    if epss.get("status") not in ("FOUND", "NOT_FOUND") or cisa.get("status") not in ("FOUND", "NO_SSVC", "NO_RECORD"):
        row["reason"] = "INTELLIGENCE_STATUS_UNSUPPORTED"
        return row
    kev = "Y" if cve in kev_set else "N"
    ti, ti_source = technical_impact({"vulnerability": {"cvss": [
        {"vector": v} for v in finding.get("cvss_vectors") or [] if isinstance(v, str)]}})
    automatable, automatable_source = "Y", "SSVC_DEFAULT_MISSING_VULNRICHMENT"
    if cisa["status"] == "FOUND":
        automatable, ti = cisa.get("automatable"), cisa.get("technical_impact")
        automatable_source = ti_source = "CISA_VULNRICHMENT_ADP"
    if automatable not in ("Y", "N") or ti not in ("P", "T"):
        row["reason"] = "SSVC_VALUES_INVALID"
        return row
    try:
        percentile = float(epss["percentile"]) if epss["status"] == "FOUND" else None
        base = mapping[(kev, publicly_exposed, automatable, ti)]
        final, bin_name, rule = apply_amp(base, kev, percentile, amp)
    except (KeyError, TypeError, ValueError):
        row["reason"] = "DECISION_INPUT_INVALID"
        return row
    row.update(kev=kev, kev_source="CISA_KEV_CATALOG",
               automatable=automatable, automatable_source=automatable_source,
               technical_impact=ti, technical_impact_source=ti_source,
               vulnrichment_status=cisa["status"],
               epss_percentile=percentile, epss_probability=epss.get("probability"),
               epss_bin=bin_name,
               epss_source="FIRST_EPSS" if percentile is not None else "UNAVAILABLE_NEUTRAL_Q2",
               base_outcome=base, final_outcome=final, rule=rule, status="EVALUATED")
    return row


def dedupe(findings: list[dict]) -> tuple[list[dict], int]:
    seen, unique = set(), []
    for finding in findings:
        key = ((select_cve(finding) or str(finding.get("vulnerability_id"))).upper(),
               str(finding.get("package") or "").lower(), str(finding.get("package_version") or ""))
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique, len(findings) - len(unique)


def evaluate(doc: dict, image: str, exposure: str, intel: dict, vex: dict | None,
             policy_dir: Path) -> dict:
    validate_document(doc)
    validate_intel(intel)
    if exposure not in ("public", "internal", "unknown"):
        raise ValueError(f"Invalid exposure: {exposure}")
    digest = image_digest(image)
    if doc["image_digest"] != digest:
        raise ValueError("Findings document is for a different image digest")
    base_policy, amp, mapping = load_policy(policy_dir)
    publicly_exposed = "N" if exposure == "internal" else "Y"
    kev_set = {c.upper() for c in intel["kev"].get("cves") or []}

    active = [f for f in doc["findings"] if f["active"]]
    inactive = [f for f in doc["findings"] if not f["active"]]
    unique, duplicates = dedupe(active)

    findings, suppressed = [], []
    for finding in unique:
        row = decide(finding, publicly_exposed, intel, kev_set, mapping, amp)
        row["vex_status"], row["vex_reason"] = vex_status(finding, row["cve"], digest, vex)
        if row["vex_status"] == "SUPPRESSED":
            row["admission"] = "SUPPRESSED"
            suppressed.append(row)
            continue
        if row["vex_status"] == "REVIEW_REQUIRED" or row["status"] == "INCOMPLETE":
            row["admission"] = "REVIEW_REQUIRED"
        else:
            row["admission"] = "BLOCK" if row["final_outcome"] in URGENT else "ALLOW"
        findings.append(row)

    admission_counts = Counter(r["admission"] for r in findings)
    scan = doc["scan"]
    if admission_counts["BLOCK"]:
        admission = "BLOCK"
    elif admission_counts["REVIEW_REQUIRED"] or scan["state"] != "COMPLETE":
        admission = "REVIEW_REQUIRED"
    else:
        admission = "ALLOW"
    reasons = []
    if scan["state"] != "COMPLETE":
        reasons.append("SCAN_" + scan["state"] + (": " + str(scan.get("detail")) if scan.get("detail") else ""))
    return {
        "schema_version": "registry-assessment/1.0",
        "source": doc.get("source"),
        "image": image,
        "image_digest": digest,
        "exposure_input": exposure,
        "publicly_exposed": publicly_exposed,
        "exposure_source": ("PROJECT_DECLARATION" if exposure in ("public", "internal")
                            else "UNKNOWN_DEFAULT_PUBLIC"),
        "assessed_at": datetime.now(timezone.utc).isoformat(),
        "scan": scan,
        "model": base_policy["id"],
        "amplifier": amp["id"],
        "amplifier_table": amp["table"],
        "admission_policy": ADMISSION_POLICY,
        "admission": admission,
        "admission_reasons": reasons,
        "admission_counts": dict(admission_counts),
        "counts": dict(Counter(r["final_outcome"] or "INCOMPLETE" for r in findings)),
        "intelligence": {"fetched_at": intel.get("fetched_at"),
                         "kev_catalog_version": intel["kev"].get("catalog_version")},
        "provider_inactive_count": len(inactive),
        "duplicate_count": duplicates,
        "vex_suppressed_count": len(suppressed),
        "findings": findings,
        "vex_suppressed": suppressed,
        "warnings": [
            "Provider severity is shown for context only; BOD 26-04 + EPSS decide.",
            "KEV comes from the complete CISA catalog snapshot fetched for this run.",
            "A scan state other than COMPLETE never allows an image: absence of findings is not proof of a clean image.",
            "Provider-side suppression is not project VEX; only the supplied OpenVEX document suppresses findings.",
        ],
    }


def evaluate_set(doc: dict, exposure: str, intel: dict, vex: dict | None, policy_dir: Path) -> dict:
    """Evaluate every image in a findings set; the worst admission wins."""
    validate_finding_set(doc)
    reports = []
    for image_doc in doc["images"]:
        report = evaluate(image_doc, image_doc["image"], exposure, intel, vex, policy_dir)
        report["workloads"] = image_doc.get("workloads") or []
        reports.append(report)
    unresolved = doc.get("unresolved_containers") or []
    admissions = Counter(r["admission"] for r in reports)
    scan = doc["scan"]
    if admissions["BLOCK"]:
        admission = "BLOCK"
    elif admissions["REVIEW_REQUIRED"] or unresolved or scan["state"] != "COMPLETE":
        admission = "REVIEW_REQUIRED"
    else:
        admission = "ALLOW"
    reasons = []
    if scan["state"] != "COMPLETE":
        reasons.append("SCAN_" + scan["state"] + (": " + str(scan.get("detail")) if scan.get("detail") else ""))
    if unresolved:
        reasons.append(f"{len(unresolved)} running container(s) without a registry image digest")
    return {
        "schema_version": "registry-assessment-set/1.0",
        "source": doc.get("source"),
        "scope": doc.get("scope"),
        "assessed_at": datetime.now(timezone.utc).isoformat(),
        "scan": scan,
        "exposure_input": exposure,
        "admission_policy": ADMISSION_POLICY,
        "admission": admission,
        "admission_reasons": reasons,
        "image_count": len(reports),
        "image_admission_counts": dict(admissions),
        "images": reports,
        "unresolved_containers": unresolved,
        "warnings": [
            "An image that is not fully scanned (not in ECR, no Inspector coverage, inactive scan) "
            "is REVIEW_REQUIRED, never ALLOW.",
            *(reports[0]["warnings"] if reports else []),
        ],
    }


def _esc(value) -> str:
    return str(value if value not in (None, "") else "—").replace("|", "\\|").replace("\n", " ")


def findings_table(report: dict) -> list[str]:
    """Markdown table of one image's active findings, worst first."""
    esc = _esc
    scan = report["scan"]
    lines = ["| CVE/advisory | Package | Installed | Fixed | Scanner severity | KEV | PE | Automatable | TI | EPSS bin | Base | Final | Admission / reason |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    order = {"BLOCK": 0, "REVIEW_REQUIRED": 1, "ALLOW": 2}
    for row in sorted(report["findings"], key=lambda r: (order.get(r["admission"], 3), str(r.get("cve")))):
        cells = [row.get("cve") or row.get("vulnerability_id"), row.get("package"), row.get("package_version"),
                 row.get("fixed_version"), row.get("provider_severity"), row.get("kev"),
                 row.get("publicly_exposed"), row.get("automatable"), row.get("technical_impact"),
                 row.get("epss_bin"), row.get("base_outcome"), row.get("final_outcome"),
                 row["admission"] + (" / " + row["reason"] if row.get("reason") else "")]
        lines.append("| " + " | ".join(esc(c) for c in cells) + " |")
    if not report["findings"]:
        lines.append("| No active findings | — | — | — | — | — | — | — | — | — | — | — | "
                     + ("scan " + esc(scan.get("state")) if scan.get("state") != "COMPLETE" else "—") + " |")
    return lines


def vex_table(report: dict) -> list[str]:
    """Markdown table of one image's VEX-suppressed findings."""
    if not report["vex_suppressed"]:
        return ["_None._"]
    lines = ["| CVE | Package | VEX | Base | Final |", "|---|---|---|---|---|"]
    for row in report["vex_suppressed"]:
        lines.append("| " + " | ".join(_esc(c) for c in [row.get("cve") or row.get("vulnerability_id"),
                     row.get("package"), row.get("vex_reason"), row.get("base_outcome"),
                     row.get("final_outcome")]) + " |")
    return lines


HOW_TO_READ = ("Final 3D/3DF → BLOCK. FSU/60D/14D → ALLOW. Missing CVE mapping, failed intelligence lookups "
               "or an unfinished scan → REVIEW_REQUIRED. In `enforce` mode BLOCK and REVIEW_REQUIRED fail the step.")


def markdown_set_report(report: dict, title: str) -> str:
    esc = _esc
    scan = report["scan"]
    lines = [f"# {title}", "",
             "- Scope: " + esc(report.get("scope")),
             "- Scanner: `" + esc(report["source"]) + "` — scan state **" + esc(scan.get("state")) + "**"
                 + (" (`" + esc(scan.get("provider_status")) + "`)" if scan.get("provider_status") else ""),
             "- Running images: " + str(report["image_count"]),
             "- Admission (worst image): **" + esc(report["admission"]) + "**"
                 + ("; " + "; ".join(report["admission_reasons"]) if report["admission_reasons"] else ""), "",
             "| Image | Admission | Scan | Containers | BLOCK | REVIEW_REQUIRED | ALLOW | VEX-suppressed |",
             "|---|---|---|---|---|---|---|---|"]
    order = {"BLOCK": 0, "REVIEW_REQUIRED": 1, "ALLOW": 2}
    images = sorted(report["images"], key=lambda r: (order.get(r["admission"], 3), r["image"]))
    for image in images:
        counts = image["admission_counts"]
        lines.append("| `" + esc(image["image"]) + "` | **" + image["admission"] + "** | "
                     + esc(image["scan"].get("provider_status") or image["scan"].get("state")) + " | "
                     + str(len(image.get("workloads") or [])) + " | "
                     + " | ".join(str(counts.get(k, 0)) for k in ("BLOCK", "REVIEW_REQUIRED", "ALLOW"))
                     + " | " + str(image["vex_suppressed_count"]) + " |")
    if not images:
        lines.append("| No running images | — | — | — | — | — | — | — |")
    unresolved = report.get("unresolved_containers") or []
    if unresolved:
        lines += ["", "## Running containers without an image digest (REVIEW_REQUIRED)", "",
                  "| Container (namespace/pod/container) | Image | Reason |", "|---|---|---|"]
        lines += ["| " + " | ".join(esc(u.get(k)) for k in ("workload", "image", "reason")) + " |"
                  for u in unresolved]
    for image in images:
        lines += ["", "## `" + esc(image["image"]) + "` — " + image["admission"], ""]
        workloads = image.get("workloads") or []
        if workloads:
            shown = ", ".join("`" + esc(w) + "`" for w in workloads[:10])
            lines += ["Running in: " + shown + (f" and {len(workloads) - 10} more" if len(workloads) > 10 else ""), ""]
        if image["admission_reasons"]:
            lines += ["Reason: " + esc("; ".join(image["admission_reasons"])), ""]
        lines += findings_table(image)
        lines += ["", "VEX-suppressed:", ""] + vex_table(image)
    lines += ["", "## How to read this report", "", HOW_TO_READ, "", "## Limits", ""]
    lines += ["- " + w for w in report["warnings"]]
    return "\n".join(lines) + "\n"


def markdown_report(report: dict, title: str) -> str:
    esc = _esc
    scan = report["scan"]
    lines = [f"# {title}", "",
             "- Image: `" + esc(report["image"]) + "`",
             "- Scanner: `" + esc(report["source"]) + "` — scan state **" + esc(scan.get("state")) + "**"
                 + (" (`" + esc(scan.get("provider_status")) + "`)" if scan.get("provider_status") else ""),
             "- Exposure: `" + esc(report["exposure_input"]) + "` → PE=`" + esc(report["publicly_exposed"]) + "`",
             "- Admission: **" + esc(report["admission"]) + "**"
                 + ("; " + "; ".join(report["admission_reasons"]) if report["admission_reasons"] else ""),
             "- Base model: `" + esc(report["model"]) + "`, EPSS amplifier: `" + esc(report["amplifier"]) + "`",
             "- VEX-suppressed: " + str(report["vex_suppressed_count"])
                 + ", provider-inactive (resolved/closed): " + str(report["provider_inactive_count"])
                 + ", duplicates folded: " + str(report["duplicate_count"]), ""]
    lines += findings_table(report)
    lines += ["", "## VEX-suppressed findings", ""] + vex_table(report)
    lines += ["", "## How to read this report", "", HOW_TO_READ, "", "## Limits", ""]
    lines += ["- " + w for w in report["warnings"]]
    return "\n".join(lines) + "\n"


def fetch_intel(doc: dict) -> dict:
    """One KEV/EPSS/SSVC snapshot for every active CVE (all images of a set)."""
    from fetch_runtime_intel import fetch_snapshot  # network access only when needed
    image_docs = doc["images"] if doc.get("schema_version") == SET_SCHEMA else [doc]
    cves = sorted({c for image_doc in image_docs for f in image_doc["findings"]
                   if f["active"] and (c := select_cve(f))})
    return fetch_snapshot(cves)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--findings", type=Path, required=True,
                        help="registry-findings/1.0 or registry-findings-set/1.0 JSON")
    parser.add_argument("--image", help="Digest-pinned image reference (single-image documents only)")
    parser.add_argument("--exposure", choices=("public", "internal", "unknown"), default="unknown")
    parser.add_argument("--vex", type=Path, help="Optional OpenVEX document")
    parser.add_argument("--policy-dir", type=Path, default=Path(__file__).resolve().parents[1] / "policy")
    parser.add_argument("--intel", type=Path, help="Offline intelligence snapshot; default fetches CISA KEV/FIRST EPSS/CISA SSVC")
    parser.add_argument("--intel-output", type=Path, help="Write the intelligence snapshot used")
    parser.add_argument("--title", default="Registry Vulnerability Assessment")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--markdown", type=Path, required=True)
    args = parser.parse_args()
    doc = json.loads(args.findings.read_text(encoding="utf-8"))
    is_set = isinstance(doc, dict) and doc.get("schema_version") == SET_SCHEMA
    if is_set:
        validate_finding_set(doc)
    else:
        validate_document(doc)
        if not args.image:
            parser.error("--image is required for a single-image registry-findings document")
    vex = None
    if args.vex:
        validate_vex(args.vex)
        vex = json.loads(args.vex.read_text(encoding="utf-8"))
    intel = json.loads(args.intel.read_text(encoding="utf-8")) if args.intel else fetch_intel(doc)
    if args.intel_output:
        args.intel_output.write_text(json.dumps(intel, indent=2) + "\n", encoding="utf-8")
    if is_set:
        report = evaluate_set(doc, args.exposure, intel, vex, args.policy_dir)
        markdown = markdown_set_report(report, args.title)
    else:
        report = evaluate(doc, args.image, args.exposure, intel, vex, args.policy_dir)
        markdown = markdown_report(report, args.title)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    args.markdown.write_text(markdown, encoding="utf-8")
    print(report["admission"])


if __name__ == "__main__":
    main()
