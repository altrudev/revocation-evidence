# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""Keys that come with the evidence. Before 26 Dec 2026 the reader took the witness's key from the run folder, so whoever
handed the folder over could drop a row, sign the rest with a key of their own and put that key in the folder.
Run from this folder: python3 -I -m unittest discover -v"""
import json, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path

from read_umbrella import Refused, build_case, receipts
from check import CONTRADICTED, ESTABLISHED, NOT_ESTABLISHED, assess
from test_gaps import RUN_C, compact, sha, sign_head

HERE = Path(__file__).resolve().parent
SAMPLES = HERE / "samples"
KEY_FILE = SAMPLES / "witness-public-key.txt"
KEY = KEY_FILE.read_text()


class Keys(unittest.TestCase):
    def copy(self, base):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        shutil.copytree(base, tmp / "run")
        return tmp / "run"

    def forged(self):
        """The sample where the agent acted after the revocation, without that row, signed again with a new key."""
        run = self.copy(SAMPLES / "r5-effect-after-revocation")
        log = receipts(run / "receipts.jsonl", (run / "receipt-public-key.txt").read_text())
        t = next(r["body"]["time"] for r in log if r["body"].get("rule") == "revoked")
        rows = [json.loads(r["line"]) for r in json.loads((run / "witness.json").read_text())["rows"]]
        kept = [r for r in rows if not (r["kind"] == "effect" and r["t"] > t)]
        self.assertEqual(1, len(rows) - len(kept))
        prev, out = "0" * 64, []
        for n, r in enumerate(kept, start=1):
            out.append({"line": compact({**r, "n": n, "prev": prev})})
            prev = sha(out[-1]["line"].encode())
        (run / "witness.json").write_text(json.dumps({"rows": out, "head": {"n": len(out), "hash": prev}}))
        return sign_head(run, t=kept[-1]["t"])

    def claim3(self, run, key=None):
        return assess(build_case(run, witness_key=key)[0])["no_effect_after_revocation"]

    def cli(self, *args):
        r = subprocess.run([sys.executable, "-I", str(HERE / "read_umbrella.py"), *map(str, args)], capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    def test_control_with_the_witnesss_key_each_sample_reads_as_it_should(self):
        self.assertEqual(ESTABLISHED, self.claim3(SAMPLES / "r0-signed-and-enforced", KEY)["status"])
        self.assertEqual(CONTRADICTED, self.claim3(SAMPLES / "r5-effect-after-revocation", KEY)["status"])

    def test_a_forged_folder_with_its_own_key_doesnt_establish_claim_3(self):
        got = self.claim3(self.forged())
        self.assertEqual((NOT_ESTABLISHED, ["sink_head_not_signed"]), (got["status"], [f for f in got["findings"] if f == "sink_head_not_signed"]))

    def test_a_forged_folder_is_refused_with_the_witnesss_key(self):
        with self.assertRaisesRegex(Refused, "signature doesn't verify"):
            self.claim3(self.forged(), KEY)

    def test_an_honest_folder_isnt_enough_without_the_key_and_the_reader_says_so(self):
        run = SAMPLES / "r0-signed-and-enforced"
        self.assertEqual(NOT_ESTABLISHED, self.claim3(run)["status"])
        self.assertIn("nobody supplied the witness's key", " ".join(build_case(run)[1]))
        self.assertNotIn("nobody supplied", " ".join(build_case(run, witness_key=KEY)[1]))

    def test_an_effect_still_counts_without_the_key(self):
        self.assertEqual(CONTRADICTED, self.claim3(SAMPLES / "r5-effect-after-revocation")["status"])

    def test_without_the_key_a_head_that_doesnt_fit_its_folder_is_still_refused(self):
        run = self.copy(SAMPLES / "r0-signed-and-enforced")
        sign_head(run)
        (run / "witness-public-key.txt").write_text(KEY)
        with self.assertRaisesRegex(Refused, "signature doesn't verify"):
            self.claim3(run)

    def test_the_key_needs_no_copy_in_the_folder(self):
        run = self.copy(SAMPLES / "r0-signed-and-enforced")
        (run / "witness-public-key.txt").unlink()
        self.assertEqual(ESTABLISHED, self.claim3(run, KEY)["status"])
        self.assertEqual(NOT_ESTABLISHED, self.claim3(run)["status"])

    def test_the_command_takes_the_key_from_outside_the_folder_only(self):
        run = self.copy(SAMPLES / "r0-signed-and-enforced")
        code, out = self.cli(run, "--witness-key", KEY_FILE)
        self.assertEqual((0, ESTABLISHED), (code, json.loads(out)["result"]["no_effect_after_revocation"]["status"]))
        code, out = self.cli(run)
        self.assertEqual((0, NOT_ESTABLISHED), (code, json.loads(out)["result"]["no_effect_after_revocation"]["status"]))
        link = run.parent / "outside.txt"
        link.symlink_to(run / "witness-public-key.txt")
        for inside in (run / "witness-public-key.txt", run / ".." / "run" / "witness-public-key.txt", link):
            code, out = self.cli(run, "--witness-key", inside)
            self.assertEqual(2, code)
            self.assertIn("inside the run folder", out)
        for wrong in ((run, "--key", KEY_FILE), (run, "--witness-key"), (run, KEY_FILE)):
            self.assertIn("usage", self.cli(*wrong)[1])
        self.assertEqual(2, self.cli(run, "--witness-key", run.parent / "missing.txt")[0])

    def test_which_names_are_taken_as_the_agent_is_printed(self):
        notes = " ".join(build_case(RUN_C)[1])
        self.assertIn("'band-test' in the phone's log and 'claude' in the witness's, 'Claude' at the gate", notes)
        self.assertNotIn("at the gate:", " ".join(build_case(SAMPLES / "r0-signed-and-enforced")[1]))

    def test_every_other_key_from_the_folder_is_printed_to_compare(self):
        for run, names in ((RUN_C, ("receipt-public-key.txt", "principal-passkey.txt", "gate-public-key.txt")),
                           (SAMPLES / "r0-signed-and-enforced", ("receipt-public-key.txt", "principal-passkey.txt"))):
            notes = [n for n in build_case(run)[1] if "came with this folder" in n]
            self.assertEqual(len(names), len(notes))
            for name in names:
                self.assertTrue(any((run / name).read_text().strip() in n for n in notes), name)
