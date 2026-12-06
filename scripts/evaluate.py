#!/usr/bin/env python3
"""Score one Grype report: decision.json and report.md for one image.

No network access: every input comes from files, so the result is deterministic.

Where the work happens
----------------------
  grype_match.py      reads values from each Grype match (CVE, KEV, EPSS, ...)
  bod_policy.py       BOD 26-04 outcome, EPSS amplifier, CI gate per finding
  report_markdown.py  report.md
  evaluate.py         (this file) puts the findings together into one report

How this file runs
------------------
evaluate_scan.py (grype-policy-scan) imports it and calls evaluate().
running-image-scan runs it once per image as a command:

    python3 scripts/evaluate.py --input grype.json --policy-dir policy \\
        --image NAME --output decision.json --markdown report.md \\
        [--exposure internal] [--vulnrichment vulnrichment.json] [--vex openvex.json]

It prints the admission (ALLOW / BLOCK / REVIEW_REQUIRED). The calling
script decides whether that fails the step.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from bod_policy import exposure_values, finding_admission, load_policy, make_decision
from grype_match import suppression_reason
from report_markdown import markdown_report

EXIT_OK = 0


def evaluate(data: dict, exposure: str, image: str, base: dict, amp: dict,
             mapping: dict, enrichment: dict | None = None, vex: dict | None = None,
) -> dict:
    """decision.json for one image: every finding, the VEX-suppressed
    matches and the image's admission (the worst finding wins)."""
    if not isinstance(data, dict) or not isinstance(data.get("matches"), list):
        raise ValueError("Invalid Grype report: expected 'matches' array")
    if exposure not in ("public", "internal", "unknown"):
        raise ValueError(f"Invalid exposure: {exposure}")

    findings = []
    for match in data["matches"]:
        findings.append(make_decision(match, exposure, mapping, amp, enrichment))

    ignored = []
    for match in data.get("ignoredMatches") or []:
        vulnerability = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        ignored.append({
            "vulnerability_id": vulnerability.get("id"),
            "package": artifact.get("name"),
            "applied_ignore_rules": match.get("appliedIgnoreRules", []),
            "reason": suppression_reason(match, vex),
        })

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
    }


def read_json(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main() -> int:
    """Entry point for: python3 scripts/evaluate.py --input ... (see above)."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", required=True, help="Grype JSON report")
    parser.add_argument("--policy-dir", required=True, help="Folder with the BOD table and EPSS amplifier")
    parser.add_argument("--image", required=True, help="Image name shown in the report")
    parser.add_argument("--vulnrichment", help="CISA SSVC JSON from grype_ssvc.py")
    parser.add_argument("--exposure", choices=("public", "internal", "unknown"), default="unknown")
    parser.add_argument("--vex", help="OpenVEX document for display-only suppression reasons")
    parser.add_argument("--output", required=True, help="Where to write decision.json")
    parser.add_argument("--markdown", required=True, help="Where to write report.md")
    arguments = parser.parse_args()

    base, amp, mapping = load_policy(Path(arguments.policy_dir))
    grype_report = read_json(arguments.input)
    enrichment = None
    if arguments.vulnrichment:
        enrichment = read_json(arguments.vulnrichment)
    vex = None
    if arguments.vex:
        vex = read_json(arguments.vex)

    report = evaluate(grype_report, arguments.exposure, arguments.image,
                      base, amp, mapping, enrichment, vex)
    Path(arguments.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    Path(arguments.markdown).write_text(markdown_report(report), encoding="utf-8")
    print(report["admission"])
    return EXIT_OK


# True only when started with python3, not when another file imports this one.
if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)
