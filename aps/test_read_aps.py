# Copyright (c) 2026 Tymofii Pidlisnyi. MIT licence: see ../LICENSE.
"""The APS reader against the published APS vectors. Run: cd aps && python3 -I -m unittest discover -v"""
import copy, subprocess, sys, tempfile, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import read_aps  # noqa: E402
import strict_json  # noqa: E402
from check import ESTABLISHED, NOT_ESTABLISHED, assess  # noqa: E402

V = strict_json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))
CASES = {c["name"]: c for c in V["cases"]}
KEYS = V["principal_key"], V["agent_key"]
TIME = ["time_fit_unresolved", "time_not_witnessed"]


def read(name):
    return read_aps.read(CASES[name], *KEYS)


class ReadApsTest(unittest.TestCase):
    def test_who_revoked_what_agrees_with_the_published_outcomes(self):
        # APS says REVOKED when a valid record by the delegator names the delegation. It doesn't judge the time.
        for name, c in CASES.items():
            authorized = any(f["signature_valid"] and f["signer_is_principal"] and f["names_delegation"] for f in read(name)["facts"])
            with self.subTest(name):
                self.assertEqual(c["outcome"] == "REVOKED", authorized)
        self.assertEqual(19, len(CASES))

    def test_aps_records_alone_never_establish_claim_1(self):
        for name in CASES:
            with self.subTest(name):
                self.assertEqual(NOT_ESTABLISHED, read(name)["revocation_issued"]["status"])

    def test_findings(self):
        for name, want in (("V01", ["no_revocation_record"]), ("V02", TIME), ("V03", ["names_another_delegation"] + TIME),
                           ("V04", ["unauthorized_revoker"] + TIME), ("V05", ["signature_invalid"] + TIME),
                           ("V13", TIME + ["other_record_unauthorized_revoker"] + ["other_record_" + f for f in TIME])):
            with self.subTest(name):
                self.assertEqual(want, read(name)["revocation_issued"]["findings"])

    def test_the_time_is_what_is_missing(self):
        # The facts of V13 in a case where a witness and the key's window settle the time: claim 1 holds.
        base = strict_json.loads((HERE.parent / "cases.json").read_text(encoding="utf-8"))[0]["input"]
        facts = read("V13")["facts"]
        for f in facts:
            f.update(time=base["revocation"]["time"], time_fits_chain_and_key=True, time_witnessed=True, witnessed_at=base["revocation"]["witnessed_at"])
        case = copy.deepcopy(base)
        del case["revocation"]
        case.update(delegation="d", revocations=facts, revocations_count=2)
        for x in case["attempts_after_revocation"] + [r for r in case["sink"]["rows"] if r["kind"] == "effect"]:
            x["delegation"] = "d"
        self.assertEqual({"status": ESTABLISHED, "findings": ["other_record_unauthorized_revoker"]}, assess(case)["revocation_issued"])

    def test_other_artifacts_are_listed_not_judged(self):
        self.assertEqual([{"artifact": 0, "why": "not a delegation revocation record"}], read("V06")["not_read"])
        self.assertEqual((1, 1), (len(read("V16")["facts"]), len(read("V16")["not_read"])))

    def test_a_changed_record_doesnt_verify(self):
        c = copy.deepcopy(CASES["V02"])
        c["artifacts"][0]["reason"] = "changed"
        self.assertFalse(read_aps.read(c, *KEYS)["facts"][0]["signature_valid"])

    def test_a_revocation_from_before_the_delegation_is_backdated(self):
        c = copy.deepcopy(CASES["V02"])
        c["artifacts"][0]["revokedAt"] = "2025-12-31T23:59:59.999Z"
        self.assertIn("statement_backdated", read_aps.read(c, *KEYS)["revocation_issued"]["findings"])

    def test_a_delegation_that_isnt_the_one_asked_about_is_refused(self):
        with self.assertRaisesRegex(read_aps.Refused, "principal's key"):
            read_aps.read(CASES["V02"], KEYS[1], KEYS[1])
        with self.assertRaisesRegex(read_aps.Refused, "agent's key"):
            read_aps.read(CASES["V02"], KEYS[0], KEYS[0])
        c = copy.deepcopy(CASES["V02"])
        c["delegation"]["scope"] = ["data:write"]
        with self.assertRaisesRegex(read_aps.Refused, "signature doesn't verify"):
            read_aps.read(c, *KEYS)

    def test_malformed_input_is_refused(self):
        for bad in (None, [], {}, {"delegation": CASES["V02"]["delegation"]}, {"delegation": {}, "artifacts": []}):
            with self.subTest(bad), self.assertRaises(read_aps.Refused):
                read_aps.read(bad, *KEYS)
        for bad_key in ("", "00", KEYS[0].upper(), None):
            with self.subTest(bad_key), self.assertRaises(read_aps.Refused):
                read_aps.read(CASES["V02"], bad_key, KEYS[1])
        for value in (1.5, 2 ** 53, {"\u00e9": 1}):
            c = copy.deepcopy(CASES["V02"])
            c["artifacts"][0]["reason"] = value
            self.assertEqual("a record holds a value this reader can't put in canonical form", read_aps.read(c, *KEYS)["not_read"][0]["why"])

    def test_the_command_exits_2_when_it_refuses(self):
        for text, code in ((__import__("json").dumps(CASES["V02"]), 0), ('{"delegation":{},"delegation":{}}', 2), ("[", 2)):
            with tempfile.TemporaryDirectory() as d:
                (Path(d) / "in.json").write_text(text, encoding="utf-8")
                got = subprocess.run([sys.executable, "-I", str(HERE / "read_aps.py"), str(Path(d) / "in.json"), "--principal-key", KEYS[0], "--agent-key", KEYS[1]],
                                     capture_output=True, text=True)
            self.assertEqual(code, got.returncode, got.stderr)


if __name__ == "__main__":
    unittest.main()
