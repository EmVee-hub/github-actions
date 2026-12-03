#!/usr/bin/env bash
# Grype policy scan: scan one image with the pinned Grype release, apply the
# project VEX, then score the findings with the BOD 26-04 policy.
# Inputs arrive as INPUT_* environment variables from action.yml.
# Exit codes: 0 finished, 1 scan/evaluator error, 2 invalid input,
# 3 enforce mode and the admission is not ALLOW.
set -euo pipefail

# This repository's root (the action lives in actions/grype-policy-scan/).
ACTION_REPO_ROOT="$(cd "${GITHUB_ACTION_PATH}/../.." && pwd)"
# The caller's checkout; relative paths in inputs are resolved against it.
CALLER_WORKSPACE="${GITHUB_WORKSPACE:-$PWD}"

IMAGE="${INPUT_IMAGE:?Image must be specified}"
VEX_PATH="${INPUT_VEX_PATH:?VEX path must be specified}"
EXPOSURE="${INPUT_EXPOSURE:-unknown}"
MODE="${INPUT_MODE:-shadow}"
GRYPE_BIN="${GRYPE_BIN:-grype}"
REQUIRED_GRYPE_VERSION="${INPUT_GRYPE_VERSION:-0.122.1}"
REQUIRED_GRYPE_VERSION="${REQUIRED_GRYPE_VERSION#v}"  # accept v0.122.1 or 0.122.1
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

# Fail closed on an unexpected Grype version: the JSON report shape and
# matching behaviour are only validated against the pinned release.
check_grype_version() {
  if ! command -v "$GRYPE_BIN" >/dev/null 2>&1 && [[ ! -x "$GRYPE_BIN" ]]; then
    fail_input "Grype executable missing: $GRYPE_BIN"
  fi
  "$GRYPE_BIN" version
  local installed_version
  installed_version=$("$GRYPE_BIN" version -o json \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
  installed_version="${installed_version#v}"
  if [[ "$installed_version" != "$REQUIRED_GRYPE_VERSION" ]]; then
    echo "ERROR: Grype ${installed_version} installed, but this action requires ${REQUIRED_GRYPE_VERSION}." >&2
    echo "Install it with anchore/scan-action/download-grype and 'grype-version: v${REQUIRED_GRYPE_VERSION}'." >&2
    exit 2
  fi
}

scan_image() {
  local vex_file="$1"
  # Updating the vulnerability DB is required before computing KEV-negative
  # values. A DB update/network failure fails this action even in shadow mode.
  "$GRYPE_BIN" db update
  # Use the explicit action config so project-level Grype ignore rules cannot
  # silently suppress findings. Only the explicit project VEX may suppress.
  "$GRYPE_BIN" "$IMAGE" \
    --config "$GITHUB_ACTION_PATH/grype.yaml" \
    --by-cve \
    --vex "$vex_file" \
    --output json > "$REPORT_DIR/grype.json"
}

# Fetch CISA-published SSVC data for distinct unsuppressed CVEs.
fetch_ssvc_data() {
  python3 "$ACTION_REPO_ROOT/scripts/fetch_vulnrichment.py" \
    --input "$REPORT_DIR/grype.json" \
    --output "$REPORT_DIR/vulnrichment.json"
}

# Score the findings; prints the admission (ALLOW, REVIEW_REQUIRED or BLOCK).
# Called inside $(...), where set -e is off, so keep it to one command.
evaluate_findings() {
  local vex_file="$1"
  python3 "$ACTION_REPO_ROOT/scripts/evaluate.py" \
    --vulnrichment "$REPORT_DIR/vulnrichment.json" \
    --input "$REPORT_DIR/grype.json" \
    --vex "$vex_file" \
    --policy-dir "$ACTION_REPO_ROOT/policy" \
    --image "$IMAGE" \
    --exposure "$EXPOSURE" \
    --output "$REPORT_DIR/decision.json" \
    --markdown "$REPORT_DIR/report.md"
}

# Job outputs, job summary, and exit 3 when enforce mode does not ALLOW.
publish_results() {
  local admission="$1"
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    {
      echo "admission=$admission"
      echo "report_json=$REPORT_DIR/decision.json"
      echo "report_markdown=$REPORT_DIR/report.md"
    } >> "$GITHUB_OUTPUT"
  fi
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    cat "$REPORT_DIR/report.md" >> "$GITHUB_STEP_SUMMARY"
  fi
  if [[ "$MODE" == enforce && "$admission" != ALLOW ]]; then
    echo "ERROR: release not permitted by policy: $admission" >&2
    exit 3
  fi
}

main() {
  validate_inputs
  local vex_file
  vex_file="$(path_in_caller_workspace "$VEX_PATH")"
  REPORT_DIR="$(path_in_caller_workspace "$REPORT_DIR")"
  mkdir -p "$REPORT_DIR"

  # Fail closed on invalid/missing VEX. This is a minimum sanity check, not
  # full schema or security approval of VEX statements.
  python3 "$ACTION_REPO_ROOT/scripts/validate_vex.py" "$vex_file"

  check_grype_version
  scan_image "$vex_file"
  fetch_ssvc_data
  local admission
  admission=$(evaluate_findings "$vex_file")
  echo "Admission decision: $admission (mode=$MODE)"

  publish_results "$admission"
}

main "$@"
