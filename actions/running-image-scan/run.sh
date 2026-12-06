#!/usr/bin/env bash
# Running image scan: list every image running in an AKS or EKS cluster, scan
# each one with Grype and the project VEX, and score it with the same
# BOD 26-04 + EPSS policy as grype-policy-scan. The worst image decides.
# Inputs arrive as INPUT_* environment variables from action.yml.
# Exit codes: 0 finished, 1 cluster/scan error, 2 invalid input,
# 3 enforce mode and the admission is not ALLOW.
set -euo pipefail

# This repository's root (the action lives in actions/running-image-scan/).
ACTION_REPO_ROOT="$(cd "${GITHUB_ACTION_PATH}/../.." && pwd)"
RUNNING_IMAGES="$ACTION_REPO_ROOT/scripts/running_images.py"
GRYPE_CONFIG="$ACTION_REPO_ROOT/actions/grype-policy-scan/grype.yaml"
# The caller's checkout; relative paths in inputs are resolved against it.
CALLER_WORKSPACE="${GITHUB_WORKSPACE:-$PWD}"

PLATFORM="${INPUT_PLATFORM:-}"
CLUSTER="${INPUT_CLUSTER:-}"
RESOURCE_GROUP="${INPUT_RESOURCE_GROUP:-}"
SUBSCRIPTION_ID="${INPUT_SUBSCRIPTION_ID:-}"
REGION="${INPUT_REGION:-}"
EXCLUDE_NAMESPACES="${INPUT_EXCLUDE_NAMESPACES:-}"
VEX_PATH="${INPUT_VEX_PATH:-}"
EXPOSURE="${INPUT_EXPOSURE:-unknown}"
MODE="${INPUT_MODE:-shadow}"
GRYPE_BIN="${GRYPE_BIN:-grype}"
REQUIRED_GRYPE_VERSION="${INPUT_GRYPE_VERSION:-0.122.1}"
REQUIRED_GRYPE_VERSION="${REQUIRED_GRYPE_VERSION#v}"  # accept v0.122.1 or 0.122.1
REPORT_DIR="${REPORT_DIR:-security-reports/running-images}"
PODS_FILE="${INPUT_PODS_FILE:-}"
VULNRICHMENT_FILE="${INPUT_VULNRICHMENT_FILE:-}"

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

require_tool() {
  local tool="$1"
  if ! command -v "$tool" >/dev/null 2>&1; then
    fail_input "$tool not found on the runner"
  fi
}

validate_inputs() {
  PLATFORM="${PLATFORM^^}"  # aks / eks → AKS / EKS
  if [[ "$PLATFORM" != AKS && "$PLATFORM" != EKS ]]; then
    fail_input "platform must be aks or eks"
  fi
  if [[ ! "$CLUSTER" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$ ]]; then
    fail_input "cluster must be a cluster name"
  fi
  if [[ "$MODE" != shadow && "$MODE" != enforce ]]; then
    fail_input "mode must be shadow or enforce"
  fi
  if [[ "$EXPOSURE" != public && "$EXPOSURE" != internal && "$EXPOSURE" != unknown ]]; then
    fail_input "exposure must be public, internal, or unknown"
  fi
  if [[ -z "$VEX_PATH" ]]; then
    fail_input "vex-path is required (a VEX file with no statements suppresses nothing)"
  fi
  if [[ "$PLATFORM" == AKS ]]; then
    if [[ ! "$RESOURCE_GROUP" =~ ^[-A-Za-z0-9._()]{1,90}$ ]]; then
      fail_input "resource-group is required for aks"
    fi
    if [[ ! "$SUBSCRIPTION_ID" =~ ^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$ ]]; then
      fail_input "subscription-id must be a subscription UUID for aks"
    fi
  elif [[ ! "$REGION" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]]; then
    fail_input "region is required for eks, e.g. eu-west-1"
  fi
}

# Live runs need the cloud CLI, kubectl and docker (for registry login).
check_tools() {
  if [[ -n "$PODS_FILE" ]]; then
    return
  fi
  if [[ "$PLATFORM" == AKS ]]; then
    require_tool az
    require_tool kubelogin
  else
    require_tool aws
  fi
  require_tool kubectl
  require_tool docker
}

# Fail closed on an unexpected Grype version: the JSON report shape and
# matching behaviour are only validated against the pinned release.
check_grype_version() {
  if ! command -v "$GRYPE_BIN" >/dev/null 2>&1 && [[ ! -x "$GRYPE_BIN" ]]; then
    fail_input "Grype executable missing: $GRYPE_BIN"
  fi
  local installed_version
  installed_version=$("$GRYPE_BIN" version -o json \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
  installed_version="${installed_version#v}"
  if [[ "$installed_version" != "$REQUIRED_GRYPE_VERSION" ]]; then
    fail_input "Grype ${installed_version} installed, but this action requires ${REQUIRED_GRYPE_VERSION}. Leave grype-binary empty and the action installs it itself"
  fi
}

# images.json: every running image digest and the containers that use it.
list_running_images() {
  local list_args=(list --platform "$PLATFORM" --cluster "$CLUSTER"
                   --exclude-namespaces "$EXCLUDE_NAMESPACES" --output "$REPORT_DIR/images.json")
  if [[ "$PLATFORM" == AKS ]]; then
    list_args+=(--resource-group "$RESOURCE_GROUP" --subscription "$SUBSCRIPTION_ID")
  else
    list_args+=(--region "$REGION")
  fi
  if [[ -n "$PODS_FILE" ]]; then
    list_args+=(--pods-file "$(path_in_caller_workspace "$PODS_FILE")")
  fi
  python3 "$RUNNING_IMAGES" "${list_args[@]}"
}

# Grype pulls images with the docker credentials, so log in to every ACR / ECR
# that has a running image. Other registries are pulled anonymously.
# A failed login isn't fatal: those images fail to scan and need review.
login_to_registry() {
  local registry="$1"
  if [[ "$registry" =~ ^([a-z0-9]+)\.azurecr\.io$ ]]; then
    local acr_name="${BASH_REMATCH[1]}"
    if ! command -v az >/dev/null 2>&1 || ! az acr login --name "$acr_name" --only-show-errors >/dev/null 2>&1; then
      echo "WARNING: could not log in to $registry; its images will need review" >&2
    fi
  elif [[ "$registry" =~ ^[0-9]{12}\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com$ ]]; then
    local ecr_region="${BASH_REMATCH[1]}"
    if ! command -v aws >/dev/null 2>&1 \
      || ! aws ecr get-login-password --region "$ecr_region" 2>/dev/null \
        | docker login --username AWS --password-stdin "$registry" >/dev/null 2>&1; then
      echo "WARNING: could not log in to $registry; its images will need review" >&2
    fi
  fi
}

login_to_registries() {
  if [[ -n "$PODS_FILE" ]]; then
    echo "Offline run (pods-file): skipping registry login"
    return
  fi
  local registry
  while read -r registry; do
    login_to_registry "$registry"
  done < <(python3 "$RUNNING_IMAGES" registries --images "$REPORT_DIR/images.json")
}

# One Grype report per image in images/<number>/. An image Grype can't pull
# or scan gets no grype.json, so the summary marks it SCAN_FAILED.
scan_images() {
  # One database update for the whole run; a failure fails the action.
  "$GRYPE_BIN" db update
  local image_number image_ref scan_dir
  while IFS=$'\t' read -r image_number image_ref; do
    scan_dir="$REPORT_DIR/images/$image_number"
    mkdir -p "$scan_dir"
    echo "Scanning $image_ref"
    if ! GRYPE_DB_AUTO_UPDATE=false "$GRYPE_BIN" "registry:$image_ref" \
        --config "$GRYPE_CONFIG" \
        --by-cve \
        --vex "$VEX_FILE" \
        --output json > "$scan_dir/grype.json" 2> "$scan_dir/grype.log" < /dev/null; then
      echo "WARNING: Grype could not scan $image_ref (see $scan_dir/grype.log); it will need review" >&2
      rm -f "$scan_dir/grype.json"
    fi
  done < <(python3 "$RUNNING_IMAGES" refs --images "$REPORT_DIR/images.json")
}

# The database file Grype updated in scan_images, as Grype reports it.
# Called inside $(...), where set -e is off, so keep it to one command.
grype_db_file() {
  "$GRYPE_BIN" db status -o json \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["path"])'
}

# CISA SSVC for every CVE of every image, read once from Grype's database.
fetch_ssvc_data() {
  if [[ -n "$VULNRICHMENT_FILE" ]]; then
    cp "$(path_in_caller_workspace "$VULNRICHMENT_FILE")" "$REPORT_DIR/vulnrichment.json"
    return
  fi
  python3 "$RUNNING_IMAGES" merge --scans-dir "$REPORT_DIR/images" --output "$REPORT_DIR/all-matches.json"
  local grype_db
  grype_db="$(grype_db_file)"
  python3 "$ACTION_REPO_ROOT/scripts/grype_ssvc.py" \
    --input "$REPORT_DIR/all-matches.json" \
    --output "$REPORT_DIR/vulnrichment.json" \
    --db "$grype_db"
}

# The same evaluator as grype-policy-scan, once per scanned image.
evaluate_images() {
  local image_number image_ref scan_dir
  while IFS=$'\t' read -r image_number image_ref; do
    scan_dir="$REPORT_DIR/images/$image_number"
    if [[ ! -f "$scan_dir/grype.json" ]]; then
      continue
    fi
    python3 "$ACTION_REPO_ROOT/scripts/evaluate.py" \
      --vulnrichment "$REPORT_DIR/vulnrichment.json" \
      --input "$scan_dir/grype.json" \
      --vex "$VEX_FILE" \
      --policy-dir "$ACTION_REPO_ROOT/policy" \
      --image "$image_ref" \
      --exposure "$EXPOSURE" \
      --output "$scan_dir/decision.json" \
      --markdown "$scan_dir/report.md" > /dev/null
  done < <(python3 "$RUNNING_IMAGES" refs --images "$REPORT_DIR/images.json")
}

# Prints the overall admission. Called inside $(...), where set -e is off,
# so keep it to one command.
summarize_results() {
  python3 "$RUNNING_IMAGES" summarize \
    --images "$REPORT_DIR/images.json" \
    --scans-dir "$REPORT_DIR/images" \
    --exposure "$EXPOSURE" \
    --output "$REPORT_DIR/decision.json" \
    --summary "$REPORT_DIR/summary.md" \
    --markdown "$REPORT_DIR/report.md"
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
    # The short table only: the full report can exceed the summary size limit.
    cat "$REPORT_DIR/summary.md" >> "$GITHUB_STEP_SUMMARY"
  fi
  if [[ "$MODE" == enforce && "$admission" != ALLOW ]]; then
    echo "ERROR: running images not permitted by policy: $admission" >&2
    exit 3
  fi
}

main() {
  validate_inputs
  check_tools
  VEX_FILE="$(path_in_caller_workspace "$VEX_PATH")"
  REPORT_DIR="$(path_in_caller_workspace "$REPORT_DIR")"
  mkdir -p "$REPORT_DIR/images"

  # Fail closed on invalid/missing VEX. This is a minimum sanity check, not
  # full schema or security approval of VEX statements.
  python3 "$ACTION_REPO_ROOT/scripts/validate_vex.py" "$VEX_FILE"

  check_grype_version
  list_running_images
  login_to_registries
  scan_images
  fetch_ssvc_data
  evaluate_images
  local admission
  admission=$(summarize_results)
  echo "Running images decision: $admission (mode=$MODE)"

  publish_results "$admission"
}

main "$@"
