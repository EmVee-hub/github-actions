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

Rule, worst case first:
  - any "public" (image or any pod) -> public
  - each pod without a label falls back to the image's label; with no image
    label either, that pod is unknown, which is scored as public
  - "internal" only when the image label, or every pod's label, says so and
    nothing says public
  - no label at all, or a value other than public / internal -> unknown,
    scored as public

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


def combine_pod_labels(pod_labels: list[str]) -> str:
    """One value for all pods running an image, worst case:
    public if any pod says public; unknown if any pod has no label (it then
    falls back to the image label in decide()); internal only if all say so."""
    if PUBLIC in pod_labels:
        return PUBLIC
    if UNKNOWN in pod_labels or not pod_labels:
        return UNKNOWN
    return INTERNAL


def decide(image_exposure: str, pod_exposure: str) -> tuple[str, str]:
    """(exposure, source) from the image label and the pods' combined label
    (combine_pod_labels; "unknown" in CI, where there are no pods)."""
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
