#!/usr/bin/env bash
# AKS running images scan: list every image running in the cluster, read its
# Defender for Cloud findings, then score each image with the shared
# registry evaluator.
# Inputs arrive as INPUT_* environment variables from action.yml.
# Exit codes: 0 finished, 1 collector/evaluator error, 2 invalid input,
# 3 enforce mode and the worst admission is not ALLOW.
set -euo pipefail

# This repository's root (the action lives in actions/aks-image-scan/).
ACTION_REPO_ROOT="$(cd "${GITHUB_ACTION_PATH}/../.." && pwd)"
# The caller's checkout; relative paths in inputs are resolved against it.
CALLER_WORKSPACE="${GITHUB_WORKSPACE:-$PWD}"

CLUSTER="${INPUT_CLUSTER:-}"
RESOURCE_GROUP="${INPUT_RESOURCE_GROUP:-}"
SUBSCRIPTION_ID="${INPUT_SUBSCRIPTION_ID:-}"
DEFENDER_SUBSCRIPTION_IDS="${INPUT_DEFENDER_SUBSCRIPTION_IDS:-}"
EXCLUDE_NAMESPACES="${INPUT_EXCLUDE_NAMESPACES:-}"
ALLOW_EMPTY_RESULT="${INPUT_ALLOW_EMPTY:-false}"
VEX_PATH="${INPUT_VEX_PATH:-}"
EXPOSURE="${INPUT_EXPOSURE:-unknown}"
MODE="${INPUT_MODE:-shadow}"
OFFLINE_FINDINGS_FILE="${INPUT_FILE:-}"
INTEL_FILE="${INPUT_INTEL_FILE:-}"
REPORT_DIR="${REPORT_DIR:-security-reports/aks}"

UUID_PATTERN='[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'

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
  if [[ "$ALLOW_EMPTY_RESULT" != true && "$ALLOW_EMPTY_RESULT" != false ]]; then
    fail_input "allow-empty-result must be true or false"
  fi
  # AKS names: letters, digits, hyphens and underscores, up to 63.
  if [[ ! "$CLUSTER" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$ ]]; then
    fail_input "cluster must be an AKS cluster name"
  fi
  if [[ ! "$RESOURCE_GROUP" =~ ^[-A-Za-z0-9_.()]{1,90}$ ]]; then
    fail_input "resource-group must be an Azure resource group name"
  fi
  if [[ ! "$SUBSCRIPTION_ID" =~ ^${UUID_PATTERN}$ ]]; then
    fail_input "subscription-id must be a subscription UUID"
  fi
  if [[ -n "$DEFENDER_SUBSCRIPTION_IDS" && ! "$DEFENDER_SUBSCRIPTION_IDS" =~ ^${UUID_PATTERN}(,${UUID_PATTERN})*$ ]]; then
    fail_input "defender-subscription-ids must be comma-separated subscription UUIDs"
  fi
  if [[ -n "$EXCLUDE_NAMESPACES" && ! "$EXCLUDE_NAMESPACES" =~ ^[a-z0-9-]+(,[a-z0-9-]+)*$ ]]; then
    fail_input "exclude-namespaces must be comma-separated namespace names"
  fi
}

# Arguments for aks_image_findings.py: saved test data, or the live cluster.
build_collect_args() {
  local findings_json="$1"
  COLLECT_ARGS=(--cluster "$CLUSTER" --resource-group "$RESOURCE_GROUP"
    --subscription "$SUBSCRIPTION_ID" --output "$findings_json")
  if [[ -n "$DEFENDER_SUBSCRIPTION_IDS" ]]; then
    COLLECT_ARGS+=(--defender-subscriptions "$DEFENDER_SUBSCRIPTION_IDS")
  fi
  if [[ -n "$EXCLUDE_NAMESPACES" ]]; then
    COLLECT_ARGS+=(--exclude-namespaces "$EXCLUDE_NAMESPACES")
  fi
  if [[ "$ALLOW_EMPTY_RESULT" == true ]]; then
    COLLECT_ARGS+=(--allow-empty)
  fi
  if [[ -n "$OFFLINE_FINDINGS_FILE" ]]; then
    COLLECT_ARGS+=(--input "$(path_in_caller_workspace "$OFFLINE_FINDINGS_FILE")")
    return
  fi
  local tool
  for tool in az kubectl kubelogin; do
    if ! command -v "$tool" >/dev/null; then
      fail_input "$tool not found on the runner (kubelogin: use azure/use-kubelogin or 'az aks install-cli')"
    fi
  done
}

# Arguments for registry_assess.py (enrich, score and decide per image).
build_assess_args() {
  local findings_json="$1"
  ASSESS_ARGS=(
    --findings "$findings_json"
    --exposure "$EXPOSURE"
    --policy-dir "$ACTION_REPO_ROOT/policy"
    --title "AKS Running Images Assessment (Defender for Cloud)"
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
  local findings_json="$REPORT_DIR/aks-image-findings.json"
  build_collect_args "$findings_json"
  build_assess_args "$findings_json"

  # A kubectl, Resource Graph, KEV or VEX failure fails this action even in shadow mode.
  python3 "$ACTION_REPO_ROOT/scripts/aks_image_findings.py" "${COLLECT_ARGS[@]}"
  local admission
  admission=$(python3 "$ACTION_REPO_ROOT/scripts/registry_assess.py" "${ASSESS_ARGS[@]}")
  echo "Admission decision (worst running image): $admission (mode=$MODE)"

  publish_results "$admission"
}

main "$@"
