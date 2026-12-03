#!/usr/bin/env bash
# EKS running images scan: list every image running in the cluster, read its
# Inspector findings and coverage, then score each image with the shared
# registry evaluator.
# Inputs arrive as INPUT_* environment variables from action.yml.
# Exit codes: 0 finished, 1 collector/evaluator error, 2 invalid input,
# 3 enforce mode and the worst admission is not ALLOW.
set -euo pipefail

# This repository's root (the action lives in actions/eks-image-scan/).
ACTION_REPO_ROOT="$(cd "${GITHUB_ACTION_PATH}/../.." && pwd)"
# The caller's checkout; relative paths in inputs are resolved against it.
CALLER_WORKSPACE="${GITHUB_WORKSPACE:-$PWD}"

CLUSTER="${INPUT_CLUSTER:-}"
REGION="${INPUT_REGION:-}"
EXCLUDE_NAMESPACES="${INPUT_EXCLUDE_NAMESPACES:-}"
VEX_PATH="${INPUT_VEX_PATH:-}"
EXPOSURE="${INPUT_EXPOSURE:-unknown}"
MODE="${INPUT_MODE:-shadow}"
OFFLINE_FINDINGS_FILE="${INPUT_FILE:-}"
INTEL_FILE="${INPUT_INTEL_FILE:-}"
REPORT_DIR="${REPORT_DIR:-security-reports/eks}"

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
  if [[ ! "$REGION" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]+$ ]]; then
    fail_input "region must be an AWS region name, e.g. eu-west-1"
  fi
  # EKS cluster names: letters, digits, hyphens and underscores, up to 100.
  if [[ ! "$CLUSTER" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$ ]]; then
    fail_input "cluster must be an EKS cluster name"
  fi
  if [[ -n "$EXCLUDE_NAMESPACES" && ! "$EXCLUDE_NAMESPACES" =~ ^[a-z0-9-]+(,[a-z0-9-]+)*$ ]]; then
    fail_input "exclude-namespaces must be comma-separated namespace names"
  fi
}

# Arguments for eks_image_findings.py: saved test data, or the live cluster.
build_collect_args() {
  local findings_json="$1"
  COLLECT_ARGS=(--cluster "$CLUSTER" --region "$REGION" --output "$findings_json")
  if [[ -n "$EXCLUDE_NAMESPACES" ]]; then
    COLLECT_ARGS+=(--exclude-namespaces "$EXCLUDE_NAMESPACES")
  fi
  if [[ -n "$OFFLINE_FINDINGS_FILE" ]]; then
    COLLECT_ARGS+=(--input "$(path_in_caller_workspace "$OFFLINE_FINDINGS_FILE")")
    return
  fi
  if ! command -v aws >/dev/null; then
    fail_input "AWS CLI (aws) not found on the runner"
  fi
  if ! command -v kubectl >/dev/null; then
    fail_input "kubectl not found on the runner"
  fi
}

# Arguments for registry_assess.py (enrich, score and decide per image).
build_assess_args() {
  local findings_json="$1"
  ASSESS_ARGS=(
    --findings "$findings_json"
    --exposure "$EXPOSURE"
    --policy-dir "$ACTION_REPO_ROOT/policy"
    --title "EKS Running Images Assessment"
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
  local image_count
  image_count=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["image_count"])' \
    "$REPORT_DIR/decision.json")
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    {
      echo "admission=$admission"
      echo "image_count=$image_count"
      echo "report_json=$REPORT_DIR/decision.json"
      echo "report_markdown=$REPORT_DIR/report.md"
    } >> "$GITHUB_OUTPUT"
  fi
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    cat "$REPORT_DIR/report.md" >> "$GITHUB_STEP_SUMMARY"
  fi
  if [[ "$MODE" == enforce && "$admission" != ALLOW ]]; then
    echo "ERROR: running images not permitted by policy: $admission" >&2
    exit 3
  fi
}

main() {
  validate_inputs
  REPORT_DIR="$(path_in_caller_workspace "$REPORT_DIR")"
  mkdir -p "$REPORT_DIR"
  local findings_json="$REPORT_DIR/eks-image-findings.json"
  build_collect_args "$findings_json"
  build_assess_args "$findings_json"

  # A kubectl, Inspector API, KEV or VEX failure fails this action even in shadow mode.
  python3 "$ACTION_REPO_ROOT/scripts/eks_image_findings.py" "${COLLECT_ARGS[@]}"
  local admission
  admission=$(python3 "$ACTION_REPO_ROOT/scripts/registry_assess.py" "${ASSESS_ARGS[@]}")
  echo "Admission decision (worst running image): $admission (mode=$MODE)"

  publish_results "$admission"
}

main "$@"
