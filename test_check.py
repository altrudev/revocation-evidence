# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see LICENSE.
"""Guards on the fixture itself. Run: python3 -I -m unittest discover -v"""
import copy, json, unittest
from pathlib import Path

from check import CONTRADICTED, ESTABLISHED, NOT_ESTABLISHED, InvalidInput, assess

CASES = json.loads((Path(__file__).parent / "cases.json").read_text(encoding="utf-8"))
JUDGED = [c for c in CASES if "invalid_input" not in c["expected"]]
CLAIMS = ("revocation_issued", "revocation_enforced", "no_effect_after_revocation")


class FixtureTest(unittest.TestCase):
    def test_every_case_gives_its_expected_result(self):
        for c in CASES:
            with self.subTest(c["id"]):
                if "invalid_input" in c["expected"]:
                    with self.assertRaises(InvalidInput):
                        assess(c["input"])
                else:
                    self.assertEqual(c["expected"], assess(c["input"]))

    def test_only_three_statuses_and_every_claim_reaches_each_it_can(self):
        seen = {claim: {c["expected"][claim]["status"] for c in JUDGED} for claim in CLAIMS}
        for claim in CLAIMS:
            self.assertTrue(seen[claim] <= {ESTABLISHED, NOT_ESTABLISHED, CONTRADICTED})
        self.assertEqual({ESTABLISHED, NOT_ESTABLISHED}, seen["revocation_issued"])  # a revocation is never "contradicted"
        self.assertEqual({ESTABLISHED, NOT_ESTABLISHED, CONTRADICTED}, seen["revocation_enforced"])
        self.assertEqual({ESTABLISHED, NOT_ESTABLISHED, CONTRADICTED}, seen["no_effect_after_revocation"])

    def test_one_change_moves_only_its_own_claim(self):
        base = next(c for c in CASES if c["id"] == "R0-positive-control")
        for c in JUDGED:
            changed = [k for k in CLAIMS if c["expected"][k] != base["expected"][k]]
            with self.subTest(c["id"]):
                if c["id"] in ("R0-positive-control", "R9-effect-by-another-agent"):
                    self.assertEqual([], changed)
                elif c["id"] == "R6-within-clock-skew":
                    self.assertEqual(["revocation_enforced", "no_effect_after_revocation"], changed)
                else:
                    self.assertEqual(1, len(changed), changed)

    def test_a_missing_field_is_refused_not_judged(self):
        base = next(c for c in CASES if c["id"] == "R0-positive-control")["input"]
        for path in (("agent",), ("clock_skew_seconds",), ("revocation",), ("revocation", "time"), ("revocation", "signed"),
                     ("sink", "rows"), ("sink", "independent_of_access_layer")):
            broken = copy.deepcopy(base)
            target = broken
            for p in path[:-1]:
                target = target[p]
            del target[path[-1]]
            with self.subTest(path), self.assertRaises(InvalidInput):
                assess(broken)

    def test_an_empty_sink_after_t_never_passes(self):
        # Removing every row after T must not turn claim 3 into a pass: a dead witness proves nothing.
        base = copy.deepcopy(next(c for c in CASES if c["id"] == "R0-positive-control")["input"])
        base["sink"]["rows"] = [r for r in base["sink"]["rows"] if r["time"] < base["revocation"]["time"]]
        self.assertEqual(NOT_ESTABLISHED, assess(base)["no_effect_after_revocation"]["status"])


if __name__ == "__main__":
    unittest.main()
