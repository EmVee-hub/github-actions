#!/usr/bin/env python3
"""Grype policy scan, step 3: score the Grype report and apply the gate.

anchore/scan-action has already scanned the image with the project VEX and
written grype.json (step 2). This step:

  1. checks the report was written by the required Grype version,
  2. looks up CISA-ADP SSVC values for each unsuppressed CVE,
  3. scores every finding with the CISA BOD 26-04 decision table and the
     local EPSS amplifier (scripts/evaluate.py),
  4. writes decision.json, report.md, the step outputs and the job summary,
  5. fails in enforce mode unless the admission is ALLOW.

Inputs arrive as environment variables from action.yml. VEX_FILE and
REPORT_DIR are the absolute paths scripts/prepare_scan.py resolved (step 1).

Exit codes: 0 finished, 1 evaluator error, 2 missing input or unexpected
Grype report, 3 enforce mode and the admission is not ALLOW.
"""
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

import evaluate
import fetch_vulnrichment

POLICY_DIR = Path(__file__).resolve().parent.parent / "policy"
DEFAULT_GRYPE_VERSION = "0.122.1"

EXIT_OK = 0
EXIT_INPUT_ERROR = 2
EXIT_NOT_ALLOWED = 3


class StepError(ValueError):
    """A missing input or a Grype report this action cannot trust."""


@dataclass(frozen=True)
class StepInputs:
    image: str
    vex_file: Path
    report_dir: Path
    exposure: str
    mode: str
    grype_version: str


def read_inputs(env: dict) -> StepInputs:
    """Step inputs from the environment; empty values fall back to defaults."""
    for name in ("INPUT_IMAGE", "VEX_FILE", "REPORT_DIR"):
        if not env.get(name):
            raise StepError(f"{name} must be set")
    return StepInputs(
        image=env["INPUT_IMAGE"],
        vex_file=Path(env["VEX_FILE"]),
        report_dir=Path(env["REPORT_DIR"]),
        exposure=env.get("INPUT_EXPOSURE") or "unknown",
        mode=env.get("INPUT_MODE") or "shadow",
        grype_version=(env.get("INPUT_GRYPE_VERSION") or DEFAULT_GRYPE_VERSION).removeprefix("v"),
    )


def load_grype_report(path: Path) -> dict:
    if not path.is_file() or path.stat().st_size == 0:
        raise StepError(f"Grype report missing or empty: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise StepError(f"Grype report is not valid JSON: {path}: {exc}") from exc


def check_grype_version(grype_report: dict, required_version: str) -> None:
    """Fail closed on an unexpected Grype version: the JSON report shape and
    matching behaviour are only validated against the pinned release."""
    descriptor = grype_report.get("descriptor")
    report_version = descriptor.get("version") if isinstance(descriptor, dict) else None
    if not report_version:
        raise StepError("Grype report has no descriptor.version")
    report_version = report_version.removeprefix("v")
    print(f"Grype report written by Grype {report_version}")
    if report_version != required_version:
        raise StepError(
            f"Grype {report_version} wrote the report, but this action requires {required_version}"
        )


def fetch_ssvc_data(grype_report: dict, output: Path, ssvc_getter) -> dict:
    """CISA-published SSVC values for distinct unsuppressed CVEs."""
    enrichment = fetch_vulnrichment.collect(grype_report, getter=ssvc_getter)
    output.write_text(json.dumps(enrichment, indent=2) + "\n", encoding="utf-8")
    print("CISA Vulnrichment:", enrichment["counts"])
    return enrichment


def score_findings(grype_report: dict, enrichment: dict, inputs: StepInputs) -> dict:
    """BOD 26-04 + EPSS decision; writes decision.json and report.md."""
    base, amp, mapping = evaluate.load_policy(POLICY_DIR)
    vex = json.loads(inputs.vex_file.read_text(encoding="utf-8"))
    decision = evaluate.evaluate(
        grype_report, inputs.exposure, inputs.image, base, amp, mapping, enrichment, vex
    )
    (inputs.report_dir / "decision.json").write_text(
        json.dumps(decision, indent=2) + "\n", encoding="utf-8"
    )
    (inputs.report_dir / "report.md").write_text(evaluate.markdown_report(decision), encoding="utf-8")
    return decision


def publish_results(admission: str, report_dir: Path, env: dict) -> None:
    """Step outputs and the job summary."""
    report_markdown = report_dir / "report.md"
    github_output = env.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as output_file:
            output_file.write(f"admission={admission}\n")
            output_file.write(f"report_json={report_dir / 'decision.json'}\n")
            output_file.write(f"report_markdown={report_markdown}\n")
    step_summary = env.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as summary_file:
            summary_file.write(report_markdown.read_text(encoding="utf-8"))


def run(env: dict, ssvc_getter=fetch_vulnrichment.fetch_one) -> int:
    try:
        inputs = read_inputs(env)
        grype_report_path = inputs.report_dir / "grype.json"
        grype_report = load_grype_report(grype_report_path)
        check_grype_version(grype_report, inputs.grype_version)
    except StepError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    enrichment = fetch_ssvc_data(grype_report, inputs.report_dir / "vulnrichment.json", ssvc_getter)
    decision = score_findings(grype_report, enrichment, inputs)
    admission = decision["admission"]
    print(f"Admission decision: {admission} (mode={inputs.mode})")

    publish_results(admission, inputs.report_dir, env)
    if inputs.mode == "enforce" and admission != "ALLOW":
        print(f"ERROR: release not permitted by policy: {admission}", file=sys.stderr)
        return EXIT_NOT_ALLOWED
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(run(dict(os.environ)))
