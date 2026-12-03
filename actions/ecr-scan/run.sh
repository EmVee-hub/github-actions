#!/usr/bin/env bash
# Amazon ECR image scan: read ECR scan findings for one image digest,
# then score them with the shared registry evaluator.
# Inputs arrive as INPUT_* environment variables from action.yml.
# Exit codes: 0 finished, 1 collector/evaluator error, 2 invalid input,
# 3 enforce mode and the admission is not ALLOW.
set -euo pipefail

# This repository's root (the action lives in actions/ecr-scan/).
ACTION_REPO_ROOT="$(cd "${GITHUB_ACTION_PATH}/../.." && pwd)"
# The caller's checkout; relative paths in inputs are resolved against it.
CALLER_WORKSPACE="${GITHUB_WORKSPACE:-$PWD}"

IMAGE="${INPUT_IMAGE:?Image must be specified}"
REGION="${INPUT_REGION:-}"
VEX_PATH="${INPUT_VEX_PATH:-}"
EXPOSURE="${INPUT_EXPOSURE:-unknown}"
MODE="${INPUT_MODE:-shadow}"
WAIT_MINUTES="${INPUT_WAIT_MINUTES:-10}"
START_SCAN="${INPUT_START_SCAN:-false}"
OFFLINE_FINDINGS_FILE="${INPUT_FILE:-}"
INTEL_FILE="${INPUT_INTEL_FILE:-}"
REPORT_DIR="${REPORT_DIR:-security-reports/ecr}"

ECR_IMAGE_PATTERN='^[0-9]{12}\.dkr\.ecr(-fips)?\.[a-z0-9-]+\.amazonaws\.com(\.cn)?/.+@sha256:[0-9a-f]{64}$'

# Set by build_collect_args / build_assess_args.
COLLECT_ARGS=()
ASSESS_ARGS=()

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
  if [[ "$START_SCAN" != true && "$START_SCAN" != false ]]; then
    fail_input "start-scan must be true or false"
  fi
  if [[ ! "$WAIT_MINUTES" =~ ^[0-9]+$ ]] || (( WAIT_MINUTES > 120 )); then
    fail_input "wait-minutes must be a whole number from 0 to 120"
  fi
  if [[ ! "$IMAGE" =~ $ECR_IMAGE_PATTERN ]]; then
    fail_input "image must be <account>.dkr.ecr.<region>.amazonaws.com/<repository>@sha256:<64 hex>"
  fi
  if [[ -n "$REGION" && ! "$REGION" =~ ^[a-z0-9-]+$ ]]; then
    fail_input "region is not a valid AWS region name"
  fi
}

# Arguments for ecr_image_findings.py: saved test data, or live ECR.
build_collect_args() {
  local findings_json="$1"
  COLLECT_ARGS=(--image "$IMAGE" --wait-minutes "$WAIT_MINUTES" --output "$findings_json")
  if [[ -n "$REGION" ]]; then
    COLLECT_ARGS+=(--region "$REGION")
  fi
  if [[ -n "$OFFLINE_FINDINGS_FILE" ]]; then
    COLLECT_ARGS+=(--input "$(path_in_caller_workspace "$OFFLINE_FINDINGS_FILE")")
  else
    if ! command -v aws >/dev/null; then
      fail_input "AWS CLI (aws) not found on the runner"
    fi
    if [[ "$START_SCAN" == true ]]; then
      COLLECT_ARGS+=(--start-scan)
    fi
  fi
}

# Arguments for registry_assess.py (enrich, score and decide).
build_assess_args() {
  local findings_json="$1"
  ASSESS_ARGS=(
    --findings "$findings_json"
    --image "$IMAGE"
    --exposure "$EXPOSURE"
    --policy-dir "$ACTION_REPO_ROOT/policy"
    --title "Amazon ECR Image Assessment"
    --intel-output "$REPORT_DIR/intelligence.json"
    --output "$REPORT_DIR/decision.json"
    --markdown "$REPORT_DIR/report.md"
  )
  if [[ -n "$VEX_PATH" ]]; then
    # Invalid VEX fails the action (sanity check only, not a security approval).
    ASSESS_ARGS+=(--vex "$(path_in_caller_workspace "$VEX_PATH")")
  fi
  if [[ -n "$INTEL_FILE" ]]; then
    ASSESS_ARGS+=(--intel "$(path_in_caller_workspace "$INTEL_FILE")")
  fi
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
  REPORT_DIR="$(path_in_caller_workspace "$REPORT_DIR")"
  mkdir -p "$REPORT_DIR"
  local findings_json="$REPORT_DIR/ecr-findings.json"
  build_collect_args "$findings_json"
  build_assess_args "$findings_json"

  # An ECR API, KEV or VEX failure fails this action even in shadow mode.
  python3 "$ACTION_REPO_ROOT/scripts/ecr_image_findings.py" "${COLLECT_ARGS[@]}"
  local admission
  admission=$(python3 "$ACTION_REPO_ROOT/scripts/registry_assess.py" "${ASSESS_ARGS[@]}")
  echo "Admission decision: $admission (mode=$MODE)"

  publish_results "$admission"
}

main "$@"
