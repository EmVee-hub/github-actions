"""Is an image publicly exposed? The BOD 26-04 decision point "PE".

Teams declare it with one label, value "public" or "internal":

  on the image, in its Dockerfile:
      LABEL security.emvee.io/exposure="public"
  Grype copies image labels into its report (source.target.labels), so both
  grype-policy-scan (CI) and running-image-scan read it from there.

  on the pods, in the Kubernetes manifests (running-image-scan only):
      metadata:
        labels:
          security.emvee.io/exposure: public

Rule: the most exposed declaration wins. Any "public" -> public. "internal"
only when something says internal and nothing says public. No label (or a
value other than public / internal) -> unknown, which is scored as public.

Used by evaluate.py (one image) and runtime_workloads.py (pod labels).
"""
from __future__ import annotations

EXPOSURE_LABEL = "security.emvee.io/exposure"

PUBLIC = "public"
INTERNAL = "internal"
UNKNOWN = "unknown"
EXPOSURES = (PUBLIC, INTERNAL, UNKNOWN)

# Where the final value came from, as shown in decision.json and report.md.
SOURCE_IMAGE_LABEL = "IMAGE_LABEL"
SOURCE_POD_LABEL = "POD_LABEL"
SOURCE_NO_LABEL = "NO_LABEL_DEFAULT_PUBLIC"


def label_value(labels: dict | None) -> str:
    """public / internal from a label set, or unknown if missing or invalid."""
    value = (labels or {}).get(EXPOSURE_LABEL)
    if value in (PUBLIC, INTERNAL):
        return value
    return UNKNOWN


def image_label(grype_report: dict) -> str:
    """The exposure label of the scanned image, from Grype's report."""
    source = grype_report.get("source") or {}
    target = source.get("target")
    if not isinstance(target, dict):
        return UNKNOWN  # e.g. a directory scan: no image labels
    return label_value(target.get("labels"))


def most_exposed(first: str, second: str) -> str:
    """Combine two declarations: public > internal > unknown (not declared)."""
    if PUBLIC in (first, second):
        return PUBLIC
    if INTERNAL in (first, second):
        return INTERNAL
    return UNKNOWN


def decide(image_exposure: str, pod_exposure: str) -> tuple[str, str]:
    """(exposure, source) from the image label and the pods' label."""
    exposure = most_exposed(image_exposure, pod_exposure)
    if exposure == UNKNOWN:
        return UNKNOWN, SOURCE_NO_LABEL
    if image_exposure == exposure:
        return exposure, SOURCE_IMAGE_LABEL
    return exposure, SOURCE_POD_LABEL


def publicly_exposed(exposure: str) -> str:
    """BOD 26-04 PE value: only a declared "internal" is N."""
    if exposure == INTERNAL:
        return "N"
    return "Y"
