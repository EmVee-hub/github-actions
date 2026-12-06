#!/usr/bin/env python3
"""Grype policy scan, step 3 of 3: score the Grype report and apply the gate.

anchore/scan-action has already scanned the image with the project VEX and
written grype.json (step 2). This step:

  1. checks the report was written by the required Grype version,
  2. reads CISA's SSVC values for each unsuppressed CVE from Grype's own
     database (scripts/grype_ssvc.py), which scan-action downloaded,
  3. scores every finding with the CISA BOD 26-04 decision table and the
     local EPSS amplifier (scripts/evaluate.py, bod_policy.py),
  4. writes decision.json, report.md, the step outputs and the job summary,
  5. fails in enforce mode unless the admission is ALLOW.

How this file runs
------------------
action.yml starts it with `python3 scripts/evaluate_scan.py`. Python first
reads the whole file: the imports, constants and `def`s below only define
things. The `if __name__ == "__main__":` block at the bottom then calls
main(), main() calls run(), and run() calls the functions in order. The unit
tests load this file without running main() and call run() themselves, with
a small test database instead of Grype's.

Inputs: environment variables set by action.yml (INPUT_IMAGE, INPUT_MODE,
INPUT_GRYPE_VERSION, and VEX_FILE / REPORT_DIR, the absolute
paths prepare_scan.py resolved) and by GitHub (GITHUB_OUTPUT,
GITHUB_STEP_SUMMARY).
"""
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

import bod_policy            # scripts/bod_policy.py: BOD 26-04 table + EPSS amplifier
import exposure              # scripts/exposure.py: image exposure label
import evaluate              # scripts/evaluate.py: scores every finding into decision.json
import grype_ssvc            # scripts/grype_ssvc.py: CISA SSVC from Grype's database
import report_markdown       # scripts/report_markdown.py: report.md

# Exit codes: GitHub marks the step green for 0 and red for anything else.
EXIT_OK = 0
EXIT_INPUT_ERROR = 2     # missing input, a Grype report we cannot trust,
                         # or no Grype database / SSVC table
EXIT_NOT_ALLOWED = 3     # enforce mode and the admission is not ALLOW
# An unexpected Python error (a bug in the evaluator) exits 1.

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_DIR = REPO_ROOT / "policy"
NO_PODS = exposure.UNKNOWN
DEFAULT_MODE = "shadow"
DEFAULT_GRYPE_VERSION = "0.122.1"


class StepError(ValueError):
    """A missing input or a Grype report this action cannot trust."""


@dataclass(frozen=True)
class StepInputs:
    """The inputs this step needs, read once from the environment."""
    image: str
    vex_file: Path
    report_dir: Path
    mode: str
    grype_version: str


def env_or_default(env: dict, name: str, default: str) -> str:
    """The variable's value, or the default when it is unset or empty.
    Same as `${NAME:-default}` in bash."""
    value = env.get(name, "")
    if value == "":
        return default
    return value


def read_inputs(env: dict) -> StepInputs:
    for required_name in ("INPUT_IMAGE", "VEX_FILE", "REPORT_DIR"):
        if env.get(required_name, "") == "":
            raise StepError(f"{required_name} must be set")

    grype_version = env_or_default(env, "INPUT_GRYPE_VERSION", DEFAULT_GRYPE_VERSION)
    grype_version = grype_version.removeprefix("v")  # accept v0.122.1 or 0.122.1

    return StepInputs(
        image=env["INPUT_IMAGE"],
        vex_file=Path(env["VEX_FILE"]),
        report_dir=Path(env["REPORT_DIR"]),
        mode=env_or_default(env, "INPUT_MODE", DEFAULT_MODE),
        grype_version=grype_version,
    )


def read_json(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    return json.loads(text)


def write_json(path: Path, data: dict) -> None:
    text = json.dumps(data, indent=2) + "\n"
    path.write_text(text, encoding="utf-8")


def load_grype_report(path: Path) -> dict:
    if not path.is_file() or path.stat().st_size == 0:
        raise StepError(f"Grype report missing or empty: {path}")
    try:
        return read_json(path)
    except json.JSONDecodeError as exc:
        raise StepError(f"Grype report is not valid JSON: {path}: {exc}") from exc


def check_grype_version(grype_report: dict, required_version: str) -> None:
    """Fail closed on an unexpected Grype version: the JSON report shape and
    matching behaviour are only validated against the pinned release."""
    descriptor = grype_report.get("descriptor")
    if not isinstance(descriptor, dict) or not descriptor.get("version"):
        raise StepError("Grype report has no descriptor.version")

    report_version = descriptor["version"].removeprefix("v")
    print(f"Grype report written by Grype {report_version}")
    if report_version != required_version:
        raise StepError(
            f"Grype {report_version} wrote the report, but this action requires {required_version}"
        )


def read_ssvc_data(grype_report: dict, output_path: Path, grype_db: Path) -> dict:
    """CISA SSVC values for each distinct unsuppressed CVE, from Grype's database."""
    enrichment = grype_ssvc.collect(grype_report, grype_db)
    write_json(output_path, enrichment)
    print("CISA SSVC (Grype DB):", enrichment["counts"])
    return enrichment


def score_findings(grype_report: dict, enrichment: dict, inputs: StepInputs) -> dict:
    """BOD 26-04 + EPSS decision; writes decision.json and report.md."""
    base_table, epss_amplifier, mapping = bod_policy.load_policy(POLICY_DIR)
    vex = read_json(inputs.vex_file)  # used for the suppression reasons in the report

    decision = evaluate.evaluate(
        grype_report,
        NO_PODS,  # CI scans a built image: only its own exposure label counts
        inputs.image,
        base_table,
        epss_amplifier,
        mapping,
        enrichment,
        vex,
    )

    write_json(inputs.report_dir / "decision.json", decision)
    markdown = report_markdown.markdown_report(decision)
    (inputs.report_dir / "report.md").write_text(markdown, encoding="utf-8")
    return decision


def publish_results(admission: str, report_dir: Path, env: dict) -> None:
    """Step outputs (admission, report paths) and the job summary."""
    decision_json = report_dir / "decision.json"
    report_markdown = report_dir / "report.md"

    github_output = env.get("GITHUB_OUTPUT", "")
    if github_output != "":
        with open(github_output, "a", encoding="utf-8") as output_file:
            output_file.write(f"admission={admission}\n")
            output_file.write(f"report_json={decision_json}\n")
            output_file.write(f"report_markdown={report_markdown}\n")

    step_summary = env.get("GITHUB_STEP_SUMMARY", "")
    if step_summary != "":
        with open(step_summary, "a", encoding="utf-8") as summary_file:
            summary_file.write(report_markdown.read_text(encoding="utf-8"))


def run(env: dict, grype_db: Path | None = None) -> int:
    """The whole step; returns the exit code.
    grype_db: the Grype database file; by default the one scan-action
    downloaded into Grype's cache folder. Tests pass a small test database."""
    try:
        inputs = read_inputs(env)
        grype_report = load_grype_report(inputs.report_dir / "grype.json")
        check_grype_version(grype_report, inputs.grype_version)
        if grype_db is None:
            grype_db = grype_ssvc.grype_db_path(env)
        enrichment = read_ssvc_data(grype_report, inputs.report_dir / "vulnrichment.json", grype_db)
    except (StepError, grype_ssvc.GrypeDbError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    decision = score_findings(grype_report, enrichment, inputs)
    admission = decision["admission"]  # ALLOW, BLOCK or REVIEW_REQUIRED
    print(f"Exposure: {decision['exposure']} ({decision['exposure_source']}, "
          f"label {exposure.EXPOSURE_LABEL}={decision['image_exposure_label']})")
    print(f"Admission decision: {admission} (mode={inputs.mode})")

    publish_results(admission, inputs.report_dir, env)

    if inputs.mode == "enforce" and admission != "ALLOW":
        print(f"ERROR: release not permitted by policy: {admission}", file=sys.stderr)
        return EXIT_NOT_ALLOWED
    return EXIT_OK


def main() -> int:
    """Entry point when the action runs: python3 scripts/evaluate_scan.py"""
    environment = dict(os.environ)  # INPUT_IMAGE, REPORT_DIR, ... from action.yml
    exit_code = run(environment)    # all the work happens here
    return exit_code


# True only when started with python3, not when the unit tests load this file.
if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)  # 0 = pass, 2 = bad input or report, 3 = blocked
