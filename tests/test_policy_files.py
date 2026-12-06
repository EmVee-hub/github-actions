"""The two policy files: the official BOD 26-04 table and our EPSS amplifier.

These checks used to run inside evaluate.py on every scan. The files only
change through pull requests, so CI checks them here instead.
"""
import hashlib
import itertools
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
POLICY_DIR = ROOT / "policy"
BOD_FILE = POLICY_DIR / "cisa_bod_26_04_1_0_0.json"
AMP_FILE = POLICY_DIR / "epss-amplifier.json"

# sha256 of CERT/CC SSVC data/json/decision_tables/cisa/cisa_bod_26_04_1_0_0.json
# at commit bf3213bc0bd2bf3cf1329c9b48f72d7163a682b1. The file must stay an
# unchanged copy; to update it, copy the new upstream file and this hash.
OFFICIAL_BOD_SHA256 = "7ca1bcf951d6dba92ed1ff72a5eff2de8aa666939a0bea9c7ca506b973b474ea"

OUTCOMES = ("FSU", "60D", "14D", "3D", "3DF")
QUARTILES = ("Q1", "Q2", "Q3", "Q4")


class PolicyFileTests(unittest.TestCase):
    def test_bod_table_is_the_unchanged_official_copy(self):
        file_hash = hashlib.sha256(BOD_FILE.read_bytes()).hexdigest()
        self.assertEqual(file_hash, OFFICIAL_BOD_SHA256)

    def test_bod_table_covers_all_16_combinations_once(self):
        table = json.loads(BOD_FILE.read_text())
        self.assertEqual((table["namespace"], table["key"], table["version"]),
                         ("cisa", "DT_BOD2604", "1.0.0"))
        combinations = [(row["cisa:KEV:1.0.0"], row["cisa:PE:1.0.0"],
                         row["ssvc:A:2.0.0"], row["ssvc:TI:1.0.0"]) for row in table["mapping"]]
        expected = set(itertools.product("YN", "YN", "YN", "PT"))
        self.assertEqual(len(combinations), 16)
        self.assertEqual(set(combinations), expected)
        for row in table["mapping"]:
            self.assertIn(row["cisa:BOD2604:1.0.0"], OUTCOMES)

    def test_amplifier_covers_every_outcome_and_quartile(self):
        amp = json.loads(AMP_FILE.read_text())
        self.assertEqual(set(amp["table"]), set(OUTCOMES))
        for base_outcome, per_quartile in amp["table"].items():
            with self.subTest(base_outcome=base_outcome):
                self.assertEqual(set(per_quartile), set(QUARTILES))
                for final_outcome in per_quartile.values():
                    self.assertIn(final_outcome, OUTCOMES)

    def test_amplifier_never_creates_3df(self):
        amp = json.loads(AMP_FILE.read_text())
        for base_outcome, per_quartile in amp["table"].items():
            if base_outcome != "3DF":
                self.assertNotIn("3DF", per_quartile.values(), base_outcome)


if __name__ == "__main__":
    unittest.main()
