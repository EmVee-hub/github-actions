#!/usr/bin/env bash
# Stand-in for Grype in the offline CI job: no network, no registry.
#   */test-image@*   → tests/fixtures/grype-sample.json (scores BLOCK)
#   */test-worker@*  → exit 1, like a pull that was denied
#   anything else    → no vulnerabilities
# It fails unless the action passes a registry: source and --vex.
set -euo pipefail

FIXTURES_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FAKE_GRYPE_VERSION="0.122.1"

print_version() {
  local output_format="${1:-text}"
  if [[ "$output_format" == json ]]; then
    echo "{\"version\": \"${FAKE_GRYPE_VERSION}\"}"
  else
    echo "Version: ${FAKE_GRYPE_VERSION} (fake)"
  fi
}

scan_image() {
  local image_source="$1"
  shift
  local remaining_args="$*"
  if [[ "$image_source" != registry:* ]]; then
    echo "fake grype: expected a registry: source, got $image_source" >&2
    exit 9
  fi
  if [[ "$remaining_args" != *"--vex "* ]]; then
    echo "fake grype: --vex was not passed" >&2
    exit 9
  fi
  case "$image_source" in
    */test-image@*) cat "$FIXTURES_DIR/grype-sample.json" ;;
    */test-worker@*) echo "fake grype: pull denied" >&2; exit 1 ;;
    *) echo '{"matches": [], "ignoredMatches": []}' ;;
  esac
}

main() {
  local subcommand="${1:-}"
  case "$subcommand" in
    version)
      local output_format=text
      if [[ "${2:-}" == -o ]]; then
        output_format="${3:-text}"
      fi
      print_version "$output_format"
      ;;
    db)
      echo "fake grype: database up to date"
      ;;
    *)
      scan_image "$@"
      ;;
  esac
}

main "$@"
