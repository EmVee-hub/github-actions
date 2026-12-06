#!/usr/bin/env python3
"""Grype policy scan, step 1 of 3: check the inputs and the project VEX.

Runs before anchore/scan-action scans the image (step 2) and evaluate_scan.py
scores the findings (step 3).

How this file runs
------------------
action.yml starts it with `python3 scripts/prepare_scan.py`. Python first
reads the whole file: the imports, constants and `def`s below only define
things. The `if __name__ == "__main__":` block at the bottom then calls
main(), and main() calls the functions in order. The unit tests load this
file without running main() and call prepare() themselves.

Inputs: environment variables set by action.yml (INPUT_VEX_PATH, INPUT_MODE,
INPUT_EXPOSURE, INPUT_GRYPE_VERSION, REPORT_DIR) and by GitHub
(GITHUB_WORKSPACE, GITHUB_OUTPUT).

Step outputs, written to GITHUB_OUTPUT for the next steps:
  vex_file    absolute path of the OpenVEX file
  report_dir  absolute path of the report folder (created here)
  grype_tag   Grype release tag for scan-action, e.g. v0.122.1
"""
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from validate_vex import validate as validate_vex

# Exit codes: GitHub marks the step green for 0 and red for anything else.
EXIT_OK = 0
EXIT_INVALID_VEX = 1
EXIT_INVALID_INPUT = 2

MODES = ("shadow", "enforce")
EXPOSURES = ("public", "internal", "unknown")
DEFAULT_EXPOSURE = "unknown"
DEFAULT_MODE = "shadow"
DEFAULT_GRYPE_VERSION = "0.122.1"
DEFAULT_REPORT_DIR = "security-reports"


class InputError(ValueError):
    """An action input has an invalid value."""


@dataclass(frozen=True)
class ScanInputs:
    """The action inputs this step needs, read once from the environment."""
    vex_path: str
    exposure: str
    mode: str
    grype_version: str
    report_dir: str
    workspace: Path


def env_or_default(env: dict, name: str, default: str) -> str:
    """The variable's value, or the default when it is unset or empty.
    Same as `${NAME:-default}` in bash."""
    value = env.get(name, "")
    if value == "":
        return default
    return value


def read_inputs(env: dict) -> ScanInputs:
    vex_path = env.get("INPUT_VEX_PATH", "")
    if vex_path == "":
        raise InputError("vex-path must be specified")

    # GITHUB_WORKSPACE is the caller's checkout; fall back to the current
    # folder when run outside GitHub Actions.
    workspace = env_or_default(env, "GITHUB_WORKSPACE", os.getcwd())

    return ScanInputs(
        vex_path=vex_path,
        exposure=env_or_default(env, "INPUT_EXPOSURE", DEFAULT_EXPOSURE),
        mode=env_or_default(env, "INPUT_MODE", DEFAULT_MODE),
        grype_version=env_or_default(env, "INPUT_GRYPE_VERSION", DEFAULT_GRYPE_VERSION),
        report_dir=env_or_default(env, "REPORT_DIR", DEFAULT_REPORT_DIR),
        workspace=Path(workspace),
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
    version_number = version.removeprefix("v")
    return f"v{version_number}"


def prepare(env: dict) -> dict:
    """Check everything, create the report folder, return the step outputs."""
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


def write_outputs(outputs: dict, github_output: str) -> None:
    """Append name=value lines to the file GitHub reads step outputs from."""
    if github_output == "":
        return
    with open(github_output, "a", encoding="utf-8") as output_file:
        for name, value in outputs.items():
            output_file.write(f"{name}={value}\n")


def main() -> int:
    """Entry point when the action runs: python3 scripts/prepare_scan.py"""
    environment = dict(os.environ)  # INPUT_VEX_PATH, INPUT_MODE, ... from action.yml

    try:
        outputs = prepare(environment)
    except InputError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_INVALID_INPUT
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"VEX validation failed: {exc}", file=sys.stderr)
        return EXIT_INVALID_VEX

    github_output = environment.get("GITHUB_OUTPUT", "")
    write_outputs(outputs, github_output)
    return EXIT_OK


# True only when started with python3, not when the unit tests load this file.
if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)  # 0 = ready to scan, 1 = invalid VEX, 2 = invalid input
