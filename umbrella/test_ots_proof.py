# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""ots_proof.py and the reader's bitcoin_bound, against run c's real proofs. Run from this folder: python3 -I -m unittest discover -v"""
import hashlib, json, shutil, tempfile, unittest
from pathlib import Path
from unittest import mock

import ots_proof, read_umbrella
from ots_proof import MAGIC, PENDING, BadProof, read
from test_gaps import sign_head
from read_umbrella import Refused, bitcoin_bound, build_case

RUN_C = Path(__file__).resolve().parent.parent / "runs" / "2026-12-17-c"
OTS = RUN_C / "ots"
HEADERS = json.loads((OTS / "bitcoin-headers.json").read_text())
BLOCK_HASH = "000000000000000000005f2224a91ff4e790955da9c1582414e4445bd0e15c69"


class ProofTest(unittest.TestCase):
    def proof(self, name="row-906.json"):
        return (OTS / (name + ".ots")).read_bytes(), (OTS / name).read_bytes()

    def test_both_real_proofs_reach_block_980615(self):
        for name in ("row-906.json", "receipt-7.jsonl"):
            with self.subTest(name):
                res = read(*self.proof(name), HEADERS)
                self.assertEqual([980615], [b["height"] for b in res["bitcoin"]])
                self.assertEqual(BLOCK_HASH, res["bitcoin"][0]["block_hash"])

    def test_other_bytes_are_refused(self):
        p, f = self.proof()
        with self.assertRaisesRegex(BadProof, "other bytes"):
            read(p, f + b" ", HEADERS)

    def test_a_different_header_is_refused(self):
        p, f = self.proof()
        h = bytearray(bytes.fromhex(HEADERS["980615"]))
        h[40] ^= 1  # inside the merkle root
        with self.assertRaisesRegex(BadProof, "merkle root"):
            read(p, f, {"980615": h.hex()})

    def test_without_the_pinned_header_it_is_refused(self):
        with self.assertRaisesRegex(BadProof, "no pinned header"):
            read(*self.proof(), {})

    def test_a_changed_or_cut_proof_is_refused(self):
        p, f = self.proof()
        with self.assertRaises(BadProof):
            read(p[:-5], f, HEADERS)
        bad = bytearray(p)
        bad[-40] ^= 0x55  # somewhere in the path: either malformed or no longer reaches the root
        with self.assertRaises(BadProof):
            read(bytes(bad), f, HEADERS)

    def commitment(self):
        import hashlib, ots_proof
        p, f = self.proof()
        found = []
        ots_proof._walk(ots_proof._Reader(p[len(ots_proof.MAGIC) + 2 + 32:]), hashlib.sha256(f).digest(), found)
        return [m for k, _, m in found if k == ots_proof.BITCOIN][0]

    def test_a_made_up_header_without_work_is_refused(self):
        # the proof's own merkle root, a chosen time, mainnet-like difficulty bits, but no mining
        fake = bytes(36) + self.commitment() + (1700000000).to_bytes(4, "little") + bytes.fromhex("2d1c0217") + bytes(4)
        with self.assertRaisesRegex(BadProof, "proof of work"):
            read(*self.proof(), {"980615": fake.hex()})

    def test_a_header_with_a_trivial_target_is_refused(self):
        # a target so easy that almost any hash meets it: it "has" proof of work, but far too little
        fake = bytes(36) + self.commitment() + (1700000000).to_bytes(4, "little") + bytes.fromhex("ffff7f20") + bytes(4)
        with self.assertRaisesRegex(BadProof, "too little work"):
            read(*self.proof(), {"980615": fake.hex()})

    def test_a_header_that_isnt_80_bytes_or_has_no_valid_target_is_refused(self):
        real = bytes.fromhex(HEADERS["980615"])
        with self.assertRaisesRegex(BadProof, "80 bytes"):
            read(*self.proof(), {"980615": real.hex() + "00"})
        for bits in ("ffff8020", "00000020", "ffff7f21", "01000001", "ffff7f22"):  # negative, zero, too large twice, shifted to zero
            with self.subTest(bits), self.assertRaisesRegex(BadProof, "target is invalid"):
                read(*self.proof(), {"980615": (real[:72] + bytes.fromhex(bits) + real[76:]).hex()})

    def test_a_proof_built_to_exhaust_the_reader_is_refused(self):
        start = MAGIC + b"\x01\x08" + hashlib.sha256(b"x").digest()
        end = b"\x00" + PENDING + b"\x00"
        for ops, why in ((b"\x08" * 257, "nests too deep"), (b"\xf0" + b"\xff" * 10 + b"\x01", "number in the proof is too long"),
                         (b"\xf0\xff\xff\x7f", "field in the proof is too long"), (b"\xf3" * 8, "grows too long")):
            with self.subTest(why), self.assertRaisesRegex(BadProof, why):
                read(start + ops + end, b"x", {})
        self.assertEqual(1, read(start + b"\x08" * 200 + end, b"x", {})["pending"])

    def test_not_a_proof(self):
        with self.assertRaisesRegex(BadProof, "not an OpenTimestamps proof"):
            read(b"hello", b"", HEADERS)


class ReaderBoundTest(unittest.TestCase):
    def copy(self):
        tmp = Path(tempfile.mkdtemp())
        shutil.copytree(RUN_C, tmp / "run")
        return tmp / "run"

    def bound(self, run):
        facts = {}
        build_case(run, facts)
        return bitcoin_bound(run, facts["anchored"], facts["t"])

    def test_run_c_bound(self):
        b = self.bound(RUN_C)
        self.assertEqual((980615, "2026-12-18T02:09:04Z", 23538), (b["block"], b["header_time"], b["after_t_seconds"]))
        self.assertEqual({"signed revocation receipt", "witness anchor row 906"}, {p["covers"] for p in b["proofs"]})

    def test_no_ots_folder_means_no_bound(self):
        run = self.copy()
        shutil.rmtree(run / "ots")
        self.assertIsNone(self.bound(run))

    def test_a_proof_of_unrelated_bytes_is_refused(self):
        run = self.copy()
        shutil.copy(OTS / "row-906.json.ots", run / "ots" / "other.json.ots")
        (run / "ots" / "other.json").write_bytes((OTS / "row-906.json").read_bytes())
        (run / "ots" / "row-906.json").write_bytes(b"{}")  # the original pair now covers other bytes
        with self.assertRaises(Refused):
            self.bound(run)

    def test_a_proof_of_the_signed_head_is_reported_apart(self):
        # A pending proof of witness-head.json (built here), then the same with a block, as an upgraded one would give.
        run = sign_head(self.copy())
        data = (run / "witness-head.json").read_bytes()
        uri = b"https://calendar.example"
        field = bytes([len(uri)]) + uri
        proof = MAGIC + b"\x01\x08" + hashlib.sha256(data).digest() + b"\x00" + PENDING + bytes([len(field)]) + field
        (run / "ots" / "witness-head.json").write_bytes(data)
        (run / "ots" / "witness-head.json.ots").write_bytes(proof)
        b = self.bound(run)
        self.assertIn("signed witness head", [p["covers"] for p in b["proofs"]])
        self.assertNotIn("head", b)
        real = read_umbrella.read_ots

        def upgraded(p, f, h):
            res = real(p, f, h)
            return {**res, "bitcoin": [{"height": 1, "block_hash": "ab", "header_time": 1}]} if f == data else res
        with mock.patch.object(read_umbrella, "read_ots", upgraded):
            b = self.bound(run)
        self.assertEqual(1, b["head"]["block"])
        self.assertEqual(980615, b["block"])  # the head's block never bounds the revocation

    def test_a_proof_of_another_head_is_refused(self):
        run = sign_head(self.copy())
        data = (run / "witness-head.json").read_bytes()
        sign_head(run)  # signed again, with another key
        (run / "ots" / "witness-head.json").write_bytes(data)
        (run / "ots" / "witness-head.json.ots").write_bytes(MAGIC + b"\x01\x08" + hashlib.sha256(data).digest() + b"\x00" + PENDING + b"\x02\x01a")
        with self.assertRaisesRegex(Refused, "neither"):
            self.bound(run)

    def test_a_proof_without_its_file_is_refused(self):
        run = self.copy()
        (run / "ots" / "receipt-7.jsonl").unlink()
        with self.assertRaisesRegex(Refused, "missing"):
            self.bound(run)


if __name__ == "__main__":
    unittest.main()
