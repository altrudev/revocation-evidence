# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""One test per safety guard that no other test isolates (found by switching each guard off in turn and seeing no
test fail). Logs are built here with fresh keys, so a fork or edit can be made that every other check accepts.
Run from this folder: python3 -I -m unittest discover -v"""
import base64, hashlib, json, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from ots_proof import BadProof, read
from read_umbrella import Refused, bitcoin_bound, build_case, gate_receipts, receipts, signed_revocation, witness_rows

HERE = Path(__file__).resolve().parent
RUN_C = HERE.parent / "runs" / "2026-12-17-c"
SAMPLE = HERE / "samples" / "r0-signed-and-enforced"
ZERO = "0" * 64


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def tmpdir():
    return Path(tempfile.mkdtemp())


class PhoneLog:
    def __init__(self):
        self.priv = ec.generate_private_key(ec.SECP256R1())
        der = self.priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.pub = b64(der)
        self.key_id = hashlib.sha256(der).hexdigest()[:32]

    def line(self, seq, prev, note):
        body = json.dumps({"v": 1, "alg": "ecdsa-p256-sha256", "key": self.key_id, "seq": seq, "prev": prev, "note": note})
        sig = self.priv.sign(body.encode(), ec.ECDSA(hashes.SHA256()))
        return json.dumps({"body": body, "sig": b64(sig)}).encode()

    def chain(self, notes):
        out, prev = [], ZERO
        for i, n in enumerate(notes, start=1):
            out.append(self.line(i, prev, n))
            prev = hashlib.sha256(out[-1]).hexdigest()
        return out


class GateLog:
    def __init__(self):
        self.priv = ed25519.Ed25519PrivateKey.generate()
        self.pub = b64(self.priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))

    def chain(self, notes):
        out, prev = [], ""
        for i, n in enumerate(notes, start=1):
            unsigned = json.dumps({"seq": i, "prev": prev, "alg": "ed25519", "note": n}, separators=(",", ":")).encode()
            sig = b64(self.priv.sign(unsigned))
            out.append(unsigned[:-1] + b',"sig":"' + sig.encode() + b'"}')
            prev = hashlib.sha256(out[-1]).hexdigest()
        return out


def write(lines):
    p = tmpdir() / "log.jsonl"
    p.write_bytes(b"\n".join(lines) + b"\n")
    return p


class Guards(unittest.TestCase):
    # Told apart by their message: without them another check would refuse the same input for another reason
    def test_a_key_on_another_curve_is_refused(self):
        der = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaisesRegex(Refused, "not a P-256 public key"):
            receipts(write([]), b64(der))
        known = bytes.fromhex("06082a8648ce3d030107")  # P-256's identifier; changed, it names no curve at all
        p256 = base64.urlsafe_b64decode(PhoneLog().pub + "==")
        self.assertIn(known, p256)
        with self.assertRaisesRegex(Refused, "not a P-256 public key"):
            receipts(write([]), b64(p256.replace(known, known[:-1] + b"\x7f")))

    def test_a_gate_line_with_anything_after_its_signature_is_refused(self):
        k = GateLog()
        with self.assertRaisesRegex(Refused, "own form"):
            gate_receipts(write([k.chain(["a"])[0] + b" "]), k.pub)

    def test_a_witness_file_without_a_list_of_rows_is_refused(self):
        for bad in ([], {}, {"rows": {}}):
            p = tmpdir() / "witness.json"
            p.write_text(json.dumps(bad))
            with self.assertRaisesRegex(Refused, "rows must be a list"):
                witness_rows(p)

    def test_a_log_without_a_revocation_of_the_agent_is_refused(self):
        run = tmpdir() / "run"
        shutil.copytree(RUN_C, run)
        config = json.loads((run / "run.json").read_text())
        (run / "run.json").write_text(json.dumps({**config, "agent": "nobody"}))
        with self.assertRaisesRegex(Refused, "no revocation of nobody"):
            build_case(run)

    # Phone receipts (P-256)
    def test_phone_log_controls_pass(self):
        k = PhoneLog()
        self.assertEqual(3, len(receipts(write(k.chain(["a", "b", "c"])), k.pub)))

    def test_phone_log_fork_spliced_from_a_second_log_with_the_same_key_is_refused(self):
        k = PhoneLog()
        a, b = k.chain(["a", "b", "c"]), k.chain(["a", "B", "c"])  # e.g. a closed log and its restart
        with self.assertRaisesRegex(Refused, "chain or key"):
            receipts(write([a[0], b[1], a[2]]), k.pub)  # every signature valid, every seq right; only prev differs

    def test_phone_log_last_receipt_edited_is_refused(self):
        k = PhoneLog()
        lines = k.chain(["a", "b", "c"])
        outer = json.loads(lines[-1])
        outer["body"] = outer["body"].replace('"note": "c"', '"note": "C"')
        lines[-1] = json.dumps(outer).encode()  # no later receipt's prev to break: only the signature shows it
        with self.assertRaisesRegex(Refused, "signature"):
            receipts(write(lines), k.pub)

    # Gate receipts (Ed25519)
    def test_gate_log_controls_pass(self):
        g = GateLog()
        self.assertEqual(3, len(gate_receipts(write(g.chain(["a", "b", "c"])), g.pub)))

    def test_gate_log_fork_is_refused(self):
        g = GateLog()
        a, b = g.chain(["a", "b", "c"]), g.chain(["a", "B", "c"])
        with self.assertRaisesRegex(Refused, "chain"):
            gate_receipts(write([a[0], b[1], a[2]]), g.pub)

    # Witness
    def test_witness_middle_row_edited_is_refused(self):
        p = tmpdir() / "witness.json"
        w = json.loads((SAMPLE / "witness.json").read_text())
        self.assertGreater(len(w["rows"]), 2)
        w["rows"][1]["line"] = w["rows"][1]["line"][:-1] + ',"x":1}'  # row 2 changed: its own n and prev still fit
        p.write_text(json.dumps(w))
        with self.assertRaisesRegex(Refused, "chain"):
            witness_rows(p)

    def test_witness_snapshot_cut_short_is_refused(self):
        p = tmpdir() / "witness.json"
        w = json.loads((RUN_C / "witness.json").read_text())
        w["rows"] = w["rows"][:905]  # the anchor row and the heartbeat after it dropped; head still says 907
        p.write_text(json.dumps(w))
        with self.assertRaisesRegex(Refused, "head"):
            witness_rows(p)

    # Passkey signature on the revocation statement
    def signed_and_rev(self):
        run = json.loads((RUN_C / "run.json").read_text())
        log = receipts(RUN_C / "receipts.jsonl", (RUN_C / "receipt-public-key.txt").read_text())
        signed = [r for r in log if r["body"].get("rule") == "revocation-signed"][-1]
        rev = [r for r in log if r["body"]["seq"] == signed["body"]["ref"]][0]
        return signed, rev, run, (RUN_C / "principal-passkey.txt").read_text()

    def test_passkey_signature_control_is_valid(self):
        self.assertTrue(signed_revocation(*self.signed_and_rev())["signature_valid"])

    def test_passkey_signature_changed_is_invalid(self):
        signed, rev, run, principal = self.signed_and_rev()
        sig = bytearray(base64.urlsafe_b64decode(signed["body"]["signature"] + "=" * (-len(signed["body"]["signature"]) % 4)))
        sig[-1] ^= 1
        signed = {"body": dict(signed["body"], signature=b64(bytes(sig))), "hash": signed["hash"]}
        self.assertFalse(signed_revocation(signed, rev, run, principal)["signature_valid"])

    # OpenTimestamps
    def test_proofs_that_cover_another_revocation_are_refused(self):
        facts = {}
        build_case(RUN_C, facts)
        with self.assertRaisesRegex(Refused, "neither"):
            bitcoin_bound(RUN_C, "00" * 32, facts["t"])  # valid proofs, but not of this run's anchor

    def test_bytes_after_the_end_of_a_proof_are_refused(self):
        ots = RUN_C / "ots"
        h = json.loads((ots / "bitcoin-headers.json").read_text())
        with self.assertRaisesRegex(BadProof, "after the end"):
            read((ots / "row-906.json.ots").read_bytes() + b"\x00", (ots / "row-906.json").read_bytes(), h)

    # The command line refuses malformed input instead of crashing
    def test_cli_refuses_malformed_input(self):
        run = tmpdir() / "run"
        shutil.copytree(RUN_C, run)
        (run / "gate-public-key.txt").write_text("AAAA")
        r = subprocess.run([sys.executable, "-I", str(HERE / "read_umbrella.py"), str(run)], capture_output=True, text=True)
        self.assertEqual(2, r.returncode)
        self.assertIn("malformed input", json.loads(r.stdout)["refused"])


if __name__ == "__main__":
    unittest.main()
