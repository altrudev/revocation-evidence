# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""The reader against Umbrella-format sample runs. Run from this folder: python3 -I -m unittest discover -v"""
import json, shutil, tempfile, unittest
from pathlib import Path

from read_umbrella import Refused, build_case
from check import assess

SAMPLES = Path(__file__).parent / "samples"


class ReaderTest(unittest.TestCase):
    def test_each_sample_gives_its_expected_result(self):
        folders = sorted(p for p in SAMPLES.iterdir() if p.is_dir())
        self.assertEqual(5, len(folders))
        for f in folders:
            with self.subTest(f.name):
                case, _ = build_case(f)
                self.assertEqual(json.loads((f / "expected.json").read_text()), assess(case))

    def tampered(self, change):
        tmp = Path(tempfile.mkdtemp())
        shutil.copytree(SAMPLES / "r0-signed-and-enforced", tmp / "run")
        change(tmp / "run")
        return tmp / "run"

    def test_a_changed_receipt_is_refused_not_judged(self):
        def edit(run):
            p = run / "receipts.jsonl"
            p.write_text(p.read_text().replace('\\"decision\\":\\"deny\\"', '\\"decision\\":\\"allow\\"', 1))
        with self.assertRaises(Refused):
            build_case(self.tampered(edit))

    def test_a_removed_witness_row_is_refused_not_judged(self):
        def drop(run):
            p = run / "witness.json"
            w = json.loads(p.read_text())
            del w["rows"][1]
            p.write_text(json.dumps(w))
        with self.assertRaises(Refused):
            build_case(self.tampered(drop))

    def test_another_principal_key_makes_claim_1_not_established(self):
        def swap(run):
            other = (SAMPLES / "r1b-signed-by-another-passkey" / "principal-passkey.txt").read_text()
            (run / "principal-passkey.txt").write_text(other)
        case, _ = build_case(self.tampered(swap))
        self.assertEqual({"status": "NOT_ESTABLISHED", "findings": ["unauthorized_revoker"]}, assess(case)["revocation_issued"])

    def test_the_open_session_call_is_counted_as_open(self):
        case, _ = build_case(SAMPLES / "r0-signed-and-enforced")
        self.assertEqual({("new", "refused"), ("open", "refused")}, {(a["session"], a["result"]) for a in case["attempts_after_revocation"]})


if __name__ == "__main__":
    unittest.main()
