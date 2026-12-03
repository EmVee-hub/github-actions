#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "${GITHUB_ACTION_PATH}/../.." && pwd)"
: "${INPUT_IMAGE:?Image must be specified}"
: "${GITHUB_WORKSPACE:=$PWD}"
: "${INPUT_SUBSCRIPTIONS:=}"
: "${INPUT_VEX_PATH:=}"
: "${INPUT_EXPOSURE:=unknown}"
: "${INPUT_MODE:=shadow}"
: "${INPUT_WAIT_MINUTES:=10}"
: "${INPUT_ALLOW_EMPTY:=false}"
: "${INPUT_FILE:=}"
: "${INPUT_INTEL_FILE:=}"
: "${REPORT_DIR:=security-reports/defender}"

if [[ "$INPUT_MODE" != shadow && "$INPUT_MODE" != enforce ]]; then
  echo "ERROR: mode must be shadow or enforce" >&2; exit 2
fi
if [[ "$INPUT_EXPOSURE" != public && "$INPUT_EXPOSURE" != internal && "$INPUT_EXPOSURE" != unknown ]]; then
  echo "ERROR: exposure must be public, internal, or unknown" >&2; exit 2
fi
if [[ "$INPUT_ALLOW_EMPTY" != true && "$INPUT_ALLOW_EMPTY" != false ]]; then
  echo "ERROR: allow-empty-result must be true or false" >&2; exit 2
fi
if ! [[ "$INPUT_WAIT_MINUTES" =~ ^[0-9]+$ ]] || (( INPUT_WAIT_MINUTES > 120 )); then
  echo "ERROR: wait-minutes must be a whole number from 0 to 120" >&2; exit 2
fi
if [[ ! "$INPUT_IMAGE" =~ @sha256:[0-9a-f]{64}$ ]]; then
  echo "ERROR: image must be pinned by digest (<registry>/<repository>@sha256:<64 hex>)" >&2; exit 2
fi

abs() { if [[ "$1" = /* ]]; then echo "$1"; else echo "$GITHUB_WORKSPACE/$1"; fi; }
REPORT_DIR="$(abs "$REPORT_DIR")"
mkdir -p "$REPORT_DIR"

COLLECT_ARGS=(--image "$INPUT_IMAGE" --wait-minutes "$INPUT_WAIT_MINUTES" --output "$REPORT_DIR/defender-findings.json")
if [[ -n "$INPUT_FILE" ]]; then
  COLLECT_ARGS+=(--input "$(abs "$INPUT_FILE")")
else
  if [[ -z "$INPUT_SUBSCRIPTIONS" ]]; then
    echo "ERROR: subscription-ids is required unless input-file is set" >&2; exit 2
  fi
  command -v az >/dev/null || { echo "ERROR: Azure CLI (az) not found on the runner" >&2; exit 2; }
  COLLECT_ARGS+=(--subscriptions "$INPUT_SUBSCRIPTIONS")
fi
[[ "$INPUT_ALLOW_EMPTY" == true ]] && COLLECT_ARGS+=(--allow-empty)

ASSESS_ARGS=(--findings "$REPORT_DIR/defender-findings.json" --image "$INPUT_IMAGE"
  --exposure "$INPUT_EXPOSURE" --policy-dir "$ROOT/policy"
  --title "Defender for Cloud Image Assessment"
  --intel-output "$REPORT_DIR/intelligence.json"
  --output "$REPORT_DIR/decision.json" --markdown "$REPORT_DIR/report.md")
if [[ -n "$INPUT_VEX_PATH" ]]; then
  # Fail closed on invalid VEX (sanity check only, not a security approval).
  ASSESS_ARGS+=(--vex "$(abs "$INPUT_VEX_PATH")")
fi
[[ -n "$INPUT_INTEL_FILE" ]] && ASSESS_ARGS+=(--intel "$(abs "$INPUT_INTEL_FILE")")

# A Resource Graph, KEV or VEX failure fails this action even in shadow mode.
python3 "$ROOT/scripts/defender_image_findings.py" "${COLLECT_ARGS[@]}"
DECISION=$(python3 "$ROOT/scripts/registry_assess.py" "${ASSESS_ARGS[@]}")
echo "Admission decision: $DECISION (mode=$INPUT_MODE)"

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  {
    echo "admission=$DECISION"
    echo "report_json=$REPORT_DIR/decision.json"
    echo "report_markdown=$REPORT_DIR/report.md"
  } >> "$GITHUB_OUTPUT"
fi
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  cat "$REPORT_DIR/report.md" >> "$GITHUB_STEP_SUMMARY"
fi
if [[ "$INPUT_MODE" == enforce && "$DECISION" != ALLOW ]]; then
  echo "ERROR: release not permitted by policy: $DECISION" >&2
  exit 3
fi
