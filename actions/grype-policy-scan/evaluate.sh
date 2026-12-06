#!/usr/bin/env bash
# Grype policy scan, step 3 of 3: score the Grype report that
# anchore/scan-action wrote (step 2, with the project VEX) with the CISA
# BOD 26-04 decision table and the local EPSS amplifier.
# Inputs arrive as environment variables from action.yml; VEX_FILE and
# REPORT_DIR are the absolute paths scripts/prepare_scan.py resolved (step 1).
# Exit codes: 0 finished, 1 evaluator error, 2 unexpected Grype report,
# 3 enforce mode and the admission is not ALLOW.
set -euo pipefail

# This repository's root (the action lives in actions/grype-policy-scan/).
ACTION_REPO_ROOT="$(cd "${GITHUB_ACTION_PATH}/../.." && pwd)"

IMAGE="${INPUT_IMAGE:?Image must be specified}"
VEX_FILE="${VEX_FILE:?VEX file must be resolved by prepare_scan.py}"
REPORT_DIR="${REPORT_DIR:?Report directory must be resolved by prepare_scan.py}"
EXPOSURE="${INPUT_EXPOSURE:-unknown}"
MODE="${INPUT_MODE:-shadow}"
REQUIRED_GRYPE_VERSION="${INPUT_GRYPE_VERSION:-0.122.1}"
REQUIRED_GRYPE_VERSION="${REQUIRED_GRYPE_VERSION#v}"  # accept v0.122.1 or 0.122.1
GRYPE_REPORT="$REPORT_DIR/grype.json"

fail_report() {
  local message="$1"
  echo "ERROR: $message" >&2
  exit 2
}

# The Grype version that wrote the report, from its descriptor.
# Called inside $(...), where set -e is off, so keep it to one command.
read_grype_version() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["descriptor"]["version"])' \
    "$GRYPE_REPORT"
}

# Fail closed on an unexpected Grype version: the JSON report shape and
# matching behaviour are only validated against the pinned release.
check_grype_report() {
  if [[ ! -s "$GRYPE_REPORT" ]]; then
    fail_report "Grype report missing or empty: $GRYPE_REPORT"
  fi
  local report_version
  if ! report_version="$(read_grype_version)"; then
    fail_report "Grype report has no descriptor.version: $GRYPE_REPORT"
  fi
  report_version="${report_version#v}"
  echo "Grype report written by Grype $report_version"
  if [[ "$report_version" != "$REQUIRED_GRYPE_VERSION" ]]; then
    fail_report "Grype ${report_version} wrote the report, but this action requires ${REQUIRED_GRYPE_VERSION}"
  fi
}

# Fetch CISA-published SSVC data for distinct unsuppressed CVEs.
fetch_ssvc_data() {
  python3 "$ACTION_REPO_ROOT/scripts/fetch_vulnrichment.py" \
    --input "$GRYPE_REPORT" \
    --output "$REPORT_DIR/vulnrichment.json"
}

# Score the findings; prints the admission (ALLOW, REVIEW_REQUIRED or BLOCK).
# Called inside $(...), where set -e is off, so keep it to one command.
evaluate_findings() {
  python3 "$ACTION_REPO_ROOT/scripts/evaluate.py" \
    --vulnrichment "$REPORT_DIR/vulnrichment.json" \
    --input "$GRYPE_REPORT" \
    --vex "$VEX_FILE" \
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
  check_grype_report
  fetch_ssvc_data
  local admission
  admission=$(evaluate_findings)
  echo "Admission decision: $admission (mode=$MODE)"

  publish_results "$admission"
}

main "$@"
