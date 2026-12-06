#!/usr/bin/env python3
"""Grype policy scan, step 1 of 3: check the inputs and the project VEX.

Runs before anchore/scan-action scans the image (step 2) and evaluate_scan.py
scores the findings (step 3). Inputs arrive as environment variables from
action.yml. Writes these step outputs to GITHUB_OUTPUT:

  vex_file    absolute path of the OpenVEX file
  report_dir  absolute path of the report folder (created here)
  grype_tag   Grype release tag for scan-action, e.g. v0.122.1

Exit codes: 0 ready to scan, 1 invalid VEX, 2 invalid input.
"""
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from validate_vex import validate as validate_vex

MODES = ("shadow", "enforce")
EXPOSURES = ("public", "internal", "unknown")
DEFAULT_GRYPE_VERSION = "0.122.1"
DEFAULT_REPORT_DIR = "security-reports"


class InputError(ValueError):
    """An action input has an invalid value."""


@dataclass(frozen=True)
class ScanInputs:
    vex_path: str
    exposure: str
    mode: str
    grype_version: str
    report_dir: str
    workspace: Path


def read_inputs(env: dict) -> ScanInputs:
    """Action inputs from the environment; empty values fall back to defaults."""
    vex_path = env.get("INPUT_VEX_PATH", "")
    if not vex_path:
        raise InputError("vex-path must be specified")
    return ScanInputs(
        vex_path=vex_path,
        exposure=env.get("INPUT_EXPOSURE") or "unknown",
        mode=env.get("INPUT_MODE") or "shadow",
        grype_version=env.get("INPUT_GRYPE_VERSION") or DEFAULT_GRYPE_VERSION,
        report_dir=env.get("REPORT_DIR") or DEFAULT_REPORT_DIR,
        workspace=Path(env.get("GITHUB_WORKSPACE") or os.getcwd()),
    )


def validate_inputs(inputs: ScanInputs) -> None:
    if inputs.mode not in MODES:
        raise InputError("mode must be shadow or enforce")
    if inputs.exposure not in EXPOSURES:
        raise InputError("exposure must be public, internal, or unknown")


def path_in_workspace(input_path: str, workspace: Path) -> Path:
    """Action inputs are paths in the caller's checkout unless they are absolute."""
    path = Path(input_path)
    if path.is_absolute():
        return path
    return workspace / path


def grype_tag(version: str) -> str:
    """Accept 0.122.1 or v0.122.1; scan-action wants the release tag v0.122.1."""
    return "v" + version.removeprefix("v")


def write_outputs(outputs: dict, github_output: str) -> None:
    if not github_output:
        return
    with open(github_output, "a", encoding="utf-8") as output_file:
        for name, value in outputs.items():
            output_file.write(f"{name}={value}\n")


def prepare(env: dict) -> dict:
    """Validate everything and return the step outputs; creates the report folder."""
    inputs = read_inputs(env)
    validate_inputs(inputs)
    vex_file = path_in_workspace(inputs.vex_path, inputs.workspace)
    report_dir = path_in_workspace(inputs.report_dir, inputs.workspace)
    # Fail closed on invalid/missing VEX. This is a minimum sanity check, not
    # full schema or security approval of VEX statements.
    validate_vex(vex_file)
    report_dir.mkdir(parents=True, exist_ok=True)
    return {
        "vex_file": str(vex_file),
        "report_dir": str(report_dir),
        "grype_tag": grype_tag(inputs.grype_version),
    }


def main() -> int:
    try:
        outputs = prepare(dict(os.environ))
    except InputError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"VEX validation failed: {exc}", file=sys.stderr)
        return 1
    write_outputs(outputs, os.environ.get("GITHUB_OUTPUT", ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
