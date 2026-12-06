"""exposure.py: is an image public? Image label, pod label, most exposed wins."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import exposure

LABEL = "security.emvee.io/exposure"


def grype_report(labels):
    return {"source": {"type": "image", "target": {"labels": labels}}, "matches": []}


class ExposureTests(unittest.TestCase):
    def test_image_label_is_read_from_grype_report(self):
        self.assertEqual(exposure.image_label(grype_report({LABEL: "public"})), "public")
        self.assertEqual(exposure.image_label(grype_report({LABEL: "internal"})), "internal")

    def test_missing_or_invalid_label_is_unknown(self):
        self.assertEqual(exposure.image_label(grype_report({"maintainer": "someone"})), "unknown")
        self.assertEqual(exposure.image_label(grype_report(None)), "unknown")
        self.assertEqual(exposure.image_label({"matches": []}), "unknown")  # no source
        self.assertEqual(exposure.image_label({"source": {"type": "directory", "target": "/src"}}), "unknown")
        for value in ("Public", "private", "", "yes"):
            with self.subTest(value=value):
                self.assertEqual(exposure.label_value({LABEL: value}), "unknown")

    def test_most_exposed_declaration_wins(self):
        cases = [
            # image label, pod label -> exposure, source
            ("unknown", "unknown", "unknown", "NO_LABEL_DEFAULT_PUBLIC"),
            ("internal", "unknown", "internal", "IMAGE_LABEL"),
            ("unknown", "internal", "internal", "POD_LABEL"),
            ("public", "internal", "public", "IMAGE_LABEL"),
            ("internal", "public", "public", "POD_LABEL"),
            ("public", "public", "public", "IMAGE_LABEL"),
        ]
        for image_label, pod_label, expected, source in cases:
            with self.subTest(image=image_label, pod=pod_label):
                self.assertEqual(exposure.decide(image_label, pod_label), (expected, source))

    def test_pods_combine_worst_case(self):
        self.assertEqual(exposure.combine_pod_labels(["internal", "public"]), "public")
        self.assertEqual(exposure.combine_pod_labels(["internal", "internal"]), "internal")
        # An unlabelled pod could be anything: it is not covered by the other pod's "internal".
        self.assertEqual(exposure.combine_pod_labels(["internal", "unknown"]), "unknown")
        self.assertEqual(exposure.combine_pod_labels([]), "unknown")

    def test_unlabelled_pod_falls_back_to_image_label_then_public(self):
        pods = exposure.combine_pod_labels(["internal", "unknown"])
        self.assertEqual(exposure.decide("unknown", pods), ("unknown", "NO_LABEL_DEFAULT_PUBLIC"))
        self.assertEqual(exposure.publicly_exposed(exposure.decide("unknown", pods)[0]), "Y")
        # The image's own label covers its unlabelled pods.
        self.assertEqual(exposure.decide("internal", pods), ("internal", "IMAGE_LABEL"))

    def test_only_internal_is_not_publicly_exposed(self):
        self.assertEqual(exposure.publicly_exposed("internal"), "N")
        self.assertEqual(exposure.publicly_exposed("public"), "Y")
        self.assertEqual(exposure.publicly_exposed("unknown"), "Y")


if __name__ == "__main__":
    unittest.main()
