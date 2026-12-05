#!/usr/bin/env bash
# Grype policy scan, step 1 of 3: check the inputs and the project VEX before
# anchore/scan-action runs Grype (step 2) and evaluate.sh scores the findings
# with the BOD 26-04 + EPSS policy (step 3).
# Inputs arrive as INPUT_* environment variables from action.yml.
# Outputs: vex_file and report_dir (absolute paths) and grype_tag (vX.Y.Z).
# Exit codes: 0 ready to scan, 1 invalid VEX, 2 invalid input.
set -euo pipefail

# This repository's root (the action lives in actions/grype-policy-scan/).
ACTION_REPO_ROOT="$(cd "${GITHUB_ACTION_PATH}/../.." && pwd)"
# The caller's checkout; relative paths in inputs are resolved against it.
CALLER_WORKSPACE="${GITHUB_WORKSPACE:-$PWD}"

VEX_PATH="${INPUT_VEX_PATH:?VEX path must be specified}"
EXPOSURE="${INPUT_EXPOSURE:-unknown}"
MODE="${INPUT_MODE:-shadow}"
GRYPE_VERSION="${INPUT_GRYPE_VERSION:-0.122.1}"
GRYPE_VERSION="${GRYPE_VERSION#v}"  # accept v0.122.1 or 0.122.1
REPORT_DIR="${REPORT_DIR:-security-reports}"

fail_input() {
  local message="$1"
  echo "ERROR: $message" >&2
  exit 2
}

# Action inputs are paths in the caller's checkout unless they are absolute.
path_in_caller_workspace() {
  local input_path="$1"
  if [[ "$input_path" == /* ]]; then
    echo "$input_path"
  else
    echo "$CALLER_WORKSPACE/$input_path"
  fi
}

validate_inputs() {
  if [[ "$MODE" != shadow && "$MODE" != enforce ]]; then
    fail_input "mode must be shadow or enforce"
  fi
  if [[ "$EXPOSURE" != public && "$EXPOSURE" != internal && "$EXPOSURE" != unknown ]]; then
    fail_input "exposure must be public, internal, or unknown"
  fi
}

# Paths and the Grype release tag for the scan-action and evaluate steps.
publish_paths() {
  local vex_file="$1"
  local report_dir="$2"
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    {
      echo "vex_file=$vex_file"
      echo "report_dir=$report_dir"
      echo "grype_tag=v$GRYPE_VERSION"
    } >> "$GITHUB_OUTPUT"
  fi
}

main() {
  validate_inputs
  local vex_file
  local report_dir
  vex_file="$(path_in_caller_workspace "$VEX_PATH")"
  report_dir="$(path_in_caller_workspace "$REPORT_DIR")"
  mkdir -p "$report_dir"

  # Fail closed on invalid/missing VEX. This is a minimum sanity check, not
  # full schema or security approval of VEX statements.
  python3 "$ACTION_REPO_ROOT/scripts/validate_vex.py" "$vex_file"

  publish_paths "$vex_file" "$report_dir"
}

main "$@"
