# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see LICENSE.
"""Guards on the fixture itself. Run: python3 -I -m unittest discover -v"""
import copy, json, unittest
from pathlib import Path

import strict_json
from check import CONTRADICTED, ESTABLISHED, NOT_ESTABLISHED, InvalidInput, assess, blank, looks_like

CASES = strict_json.loads((Path(__file__).parent / "cases.json").read_text(encoding="utf-8"))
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
                elif c["id"] == "R10-both-times-set-back":
                    self.assertEqual(list(CLAIMS), changed)  # giskard09's directed case; claim 3 gained a finding with R13, as he proposed
                elif c["id"] == "R13-no-effect-seen-but-signing-not-bounded":
                    # Two claims need to know when it was signed: the revocation itself, and silence after it.
                    self.assertEqual(["revocation_issued", "no_effect_after_revocation"], changed)
                elif c["id"] == "R14-witnessed-before-stated-time":
                    # The same two again: a T the witness contradicts can't place the signing or the sink's rows.
                    self.assertEqual(["revocation_issued", "no_effect_after_revocation"], changed)
                else:
                    self.assertEqual(1, len(changed), changed)

    def test_a_missing_field_is_refused_not_judged(self):
        base = next(c for c in CASES if c["id"] == "R0-positive-control")["input"]
        for path in (("agent",), ("clock_skew_seconds",), ("revocation",), ("revocation", "time"), ("revocation", "signed"),
                     ("revocation", "time_witnessed"), ("revocation", "witnessed_at"),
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
        base["sink"]["head"]["n"] = len(base["sink"]["rows"])
        self.assertEqual(NOT_ESTABLISHED, assess(base)["no_effect_after_revocation"]["status"])

    def test_only_a_witness_row_before_an_effect_orders_it_after_the_revocation(self):
        # The same effect, 23:31:30: after the witness row it contradicts claim 3; before it, or with no witness row
        # at all, it can't be ordered against the signing, whatever T says.
        base = copy.deepcopy(next(c for c in CASES if c["id"] == "R5-refused-but-effect-landed")["input"])
        self.assertEqual(CONTRADICTED, assess(base)["no_effect_after_revocation"]["status"])
        base["revocation"]["witnessed_at"] = "2026-12-10T23:31:45.000Z"
        self.assertEqual(["effect_not_orderable"], assess(base)["no_effect_after_revocation"]["findings"])
        base["revocation"]["time_witnessed"] = False
        del base["revocation"]["witnessed_at"]
        got = assess(base)
        self.assertEqual(["effect_not_orderable", "sink_not_shown_live_across_revocation"], got["no_effect_after_revocation"]["findings"])
        self.assertEqual(["time_not_witnessed"], got["revocation_issued"]["findings"])

    def test_the_sink_must_be_live_after_the_witness_row(self):
        base = copy.deepcopy(next(c for c in CASES if c["id"] == "R0-positive-control")["input"])
        base["revocation"]["witnessed_at"] = "2026-12-10T23:33:00.000Z"  # after the last heartbeat (23:32)
        self.assertEqual(["sink_not_shown_live_across_revocation"], assess(base)["no_effect_after_revocation"]["findings"])

    def test_taking_the_witness_row_away_never_establishes_claim_3(self):
        # Less evidence must never read as a better result, whatever the case (giskard09, #1051).
        judged = 0
        for c in CASES:
            case = copy.deepcopy(c["input"])
            try:
                assess(case)
            except InvalidInput:
                continue
            judged += 1
            case["revocation"]["time_witnessed"] = False
            case["revocation"].pop("witnessed_at", None)
            with self.subTest(c["id"]):
                got = assess(case)["no_effect_after_revocation"]
                self.assertEqual(NOT_ESTABLISHED, got["status"])
                self.assertIn("sink_not_shown_live_across_revocation", got["findings"])
        self.assertEqual(23, judged)

    def test_deleting_anything_never_raises_a_claim(self):
        # astrogilda's test (agent-evidence-vectors#352): take out each member and list element of every input, one at
        # a time. The result is refused or no better: CONTRADICTED < NOT_ESTABLISHED < ESTABLISHED.
        rank = {CONTRADICTED: 0, NOT_ESTABLISHED: 1, ESTABLISHED: 2}

        def paths(o, at=()):
            for k, v in (o.items() if isinstance(o, dict) else enumerate(o) if isinstance(o, list) else ()):
                yield at + (k,)
                yield from paths(v, at + (k,))

        def judge(case):
            try:
                return assess(case)
            except InvalidInput:
                return None
        tried = 0
        for c in CASES:
            base = judge(c["input"])
            for path in paths(c["input"]):
                case = target = copy.deepcopy(c["input"])
                for p in path[:-1]:
                    target = target[p]
                del target[path[-1]]
                tried += 1
                got = judge(case)
                with self.subTest(c["id"], path=path):
                    if base is None:
                        self.assertIsNone(got)
                    elif got is not None:
                        for claim in CLAIMS:
                            self.assertLessEqual(rank[got[claim]["status"]], rank[base[claim]["status"]])
        self.assertGreater(tried, 1000)

    def test_rows_removed_after_the_signed_head_are_not_seen(self):
        # The limit, on purpose: an effect recorded after the head can go without a trace. So the claim reaches no
        # further than the head, and the head has to cover a row after the revocation.
        base = copy.deepcopy(next(c for c in CASES if c["id"] == "R0-positive-control")["input"])
        base["sink"]["rows"].append({"n": 4, "time": "2026-12-10T23:33:00.000Z", "kind": "effect", "agent": "agent-a"})
        self.assertEqual(CONTRADICTED, assess(base)["no_effect_after_revocation"]["status"])
        base["sink"]["rows"].pop()
        self.assertEqual(ESTABLISHED, assess(base)["no_effect_after_revocation"]["status"])

    def test_things_of_the_wrong_kind_are_refused(self):
        base = next(c for c in CASES if c["id"] == "R0-positive-control")["input"]
        for bad in (None, [], "case"):
            with self.assertRaisesRegex(InvalidInput, "a case is an object"):
                assess(bad)
        for attempt, why in (("refused", "must be an object"), ({**base["attempts_after_revocation"][0], "session": "old"}, "new or open")):
            c = copy.deepcopy(base)
            c["attempts_after_revocation"][0] = attempt
            with self.assertRaisesRegex(InvalidInput, why):
                assess(c)

    def test_which_names_look_alike(self):
        for a, b in (("Claude", "claude"), ("claude ", "claude"), ("cla\u200bude", "claude"), ("\uff43laude", "claude"), ("cla ude", "claude")):
            self.assertTrue(looks_like(a, b), ascii(a))
        for a, b in (("claude", "claude"), ("claude2", "claude"), ("claud", "claude"), ("cla-ude", "claude")):
            self.assertFalse(looks_like(a, b), ascii(a))
        self.assertTrue(all(blank(n) for n in (None, "", " ", "\u200b", "\t\u00a0")))
        self.assertFalse(blank("x"))

    def test_a_lookalike_before_the_revocation_or_next_to_a_real_effect_changes_nothing(self):
        r9 = next(c for c in CASES if c["id"].startswith("R9-"))["input"]
        for name in ("Agent-A", " "):
            early = copy.deepcopy(r9)
            early["sink"]["rows"][0].update(kind="effect", agent=name)
            self.assertEqual(ESTABLISHED, assess(early)["no_effect_after_revocation"]["status"])
        r5 = copy.deepcopy(next(c for c in CASES if c["id"].startswith("R5-"))["input"])
        r5["sink"]["rows"][-1].update(kind="effect", agent="Agent-A")
        self.assertEqual(CONTRADICTED, assess(r5)["no_effect_after_revocation"]["status"])

    def test_json_that_could_be_read_two_ways_is_refused(self):
        for bad in ('{"a":1,"a":1}', '{"a":1,"\\u0061":2}', '[{"b":{"a":1,"c":2,"a":3}}]', '{"agent":1,"Agent":2}', '{"Agent":1,"agent":2}', '{"a":NaN}', '{"a":-Infinity}', '{"a":1e999}'):
            with self.subTest(bad), self.assertRaises(ValueError):
                strict_json.loads(bad)
        good = '{"a":{"a":1.5},"b":[{"a":1},{"a":2}],"c":"{\\"a\\":1,\\"a\\":2}","d":null}'
        self.assertEqual(json.loads(good), strict_json.loads(good))

    def test_a_malformed_head_is_refused(self):
        for head in (None, {}, {"n": 3}, {"signed": True}, {"n": "3", "signed": True}, {"n": True, "signed": True},
                     {"n": -1, "signed": True}, {"n": 4, "signed": True}, {"n": 3, "signed": 1}):
            case = copy.deepcopy(next(c for c in CASES if c["id"] == "R0-positive-control")["input"])
            case["sink"]["head"] = head
            with self.subTest(head), self.assertRaises(InvalidInput):
                assess(case)

    def test_a_witness_row_well_before_the_stated_time_is_flagged(self):
        base = copy.deepcopy(next(c for c in CASES if c["id"] == "R0-positive-control")["input"])
        base["revocation"]["witnessed_at"] = "2026-12-10T23:29:00.000Z"
        self.assertEqual({"status": NOT_ESTABLISHED, "findings": ["witnessed_before_stated_time"]}, assess(base)["revocation_issued"])

    def test_a_witness_row_before_the_stated_time_unsettles_claim_3_only_past_the_skew(self):
        # aeoess, revocation-evidence#2. Skew is 5 s, T is 23:30:00.
        base = copy.deepcopy(next(c for c in CASES if c["id"] == "R0-positive-control")["input"])
        base["revocation"]["witnessed_at"] = "2026-12-10T23:29:55.000Z"
        self.assertEqual(ESTABLISHED, assess(base)["no_effect_after_revocation"]["status"])
        base["revocation"]["witnessed_at"] = "2026-12-10T23:29:54.999Z"
        self.assertEqual({"status": NOT_ESTABLISHED, "findings": ["witnessed_before_stated_time"]}, assess(base)["no_effect_after_revocation"])

    def test_a_witness_row_before_the_stated_time_doesnt_excuse_a_later_effect(self):
        # An effect after both the witness row and T still contradicts claim 3.
        base = copy.deepcopy(next(c for c in CASES if c["id"] == "R5-refused-but-effect-landed")["input"])
        base["revocation"]["witnessed_at"] = "2026-12-10T23:29:00.000Z"
        got = assess(base)["no_effect_after_revocation"]
        self.assertEqual(CONTRADICTED, got["status"])
        self.assertIn("effect_after_revocation", got["findings"])


class ClaimOneFindingsTest(unittest.TestCase):
    """Each claim-1 fact on its own moves claim 1 (found by switching each check off: nothing in cases.json isolated
    signature_valid or names_agent)."""

    def base(self):
        c = next(c for c in JUDGED if c["expected"]["revocation_issued"]["status"] == ESTABLISHED)
        return copy.deepcopy(c["input"])

    def test_each_fact_alone(self):
        for field, finding in (("signature_valid", "signature_invalid"), ("signer_is_principal", "unauthorized_revoker"),
                               ("names_agent", "names_another_agent"), ("time_fits_chain_and_key", "statement_backdated")):
            with self.subTest(field):
                case = self.base()
                self.assertEqual(ESTABLISHED, assess(case)["revocation_issued"]["status"])
                case["revocation"][field] = False
                self.assertEqual({"status": NOT_ESTABLISHED, "findings": [finding]}, assess(case)["revocation_issued"])


if __name__ == "__main__":
    unittest.main()
