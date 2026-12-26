# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""The reader against Umbrella-format sample runs. Run from this folder: python3 -I -m unittest discover -v"""
import hashlib, json, shutil, tempfile, unittest
from pathlib import Path

from read_umbrella import Refused, build_case
from check import assess

SAMPLES = Path(__file__).parent / "samples"
WITNESS_KEY = (SAMPLES / "witness-public-key.txt").read_text()


class ReaderTest(unittest.TestCase):
    def test_each_sample_gives_its_expected_result(self):
        folders = sorted(p for p in SAMPLES.iterdir() if p.is_dir())
        self.assertEqual(5, len(folders))
        for f in folders:
            with self.subTest(f.name):
                case, _ = build_case(f, witness_key=WITNESS_KEY)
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

    def rewitness(self, run, change):
        """Changes the witness rows with `change(rows)`, then rebuilds their chain (as the witness's operator could)."""
        p = run / "witness.json"
        rows = [json.loads(r["line"]) for r in json.loads(p.read_text())["rows"]]
        rows = change(rows)
        prev, lines = "0" * 64, []
        for n, row in enumerate(rows, start=1):
            row.update(n=n, prev=prev)
            line = json.dumps(row, separators=(",", ":"))
            lines.append({"line": line})
            prev = hashlib.sha256(line.encode()).hexdigest()
        p.write_text(json.dumps({"rows": lines}))
        for f in ("witness-head.json", "witness-public-key.txt"):  # they signed the rows as they were
            (run / f).unlink()

    def test_without_the_anchor_row_claim_1_is_not_established_and_the_effect_is_not_orderable(self):
        run = self.tampered(lambda r: None)
        shutil.rmtree(run)
        shutil.copytree(SAMPLES / "r5-effect-after-revocation", run)
        self.rewitness(run, lambda rows: [r for r in rows if r["kind"] != "anchor"])
        got = assess(build_case(run, witness_key=WITNESS_KEY)[0])
        self.assertEqual(["time_not_witnessed"], got["revocation_issued"]["findings"])
        self.assertEqual(["effect_not_orderable", "sink_not_shown_live_across_revocation", "sink_head_not_signed"], got["no_effect_after_revocation"]["findings"])

    def test_an_anchor_of_the_unsigned_receipt_does_not_bound_the_signature(self):
        # The revocation receipt exists before the passkey signs; only the signed receipt's hash bounds the signing.
        def swap(rows):
            log = (SAMPLES / "r0-signed-and-enforced" / "receipts.jsonl").read_bytes().split(b"\n")
            revoked = next(line for line in log if b'\\"rule\\":\\"revoked\\"' in line)
            for r in rows:
                if r["kind"] == "anchor":
                    r["ref"] = hashlib.sha256(revoked).hexdigest()
            return rows
        run = self.tampered(lambda r: self.rewitness(r, swap))
        case, _ = build_case(run)
        self.assertFalse(case["revocation"]["time_witnessed"])

    def gate_log(self, rows):
        """A gate log in the Go gate's own form (compact JSON, field order, sig last), signed with a new key."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        import base64
        key, prev, lines = Ed25519PrivateKey.generate(), "", []
        for n, r in enumerate(rows, start=1):
            body = {"seq": n, "time": r["time"], "tool": "vps", "agent": r["agent"], "agent_id": "key of " + r["agent"], "call": r["call"],
                    "args_sha256": "0" * 64, "rule": "r", "decision": r["decision"], "outcome": r.get("outcome", "ok"), "prev": prev, "alg": "ed25519"}
            unsigned = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()
            sig = base64.urlsafe_b64encode(key.sign(unsigned)).rstrip(b"=")
            line = unsigned[:-1] + b',"sig":"' + sig + b'"}'
            lines.append(line)
            prev = hashlib.sha256(line).hexdigest()
        tmp = Path(tempfile.mkdtemp())
        (tmp / "g.jsonl").write_bytes(b"\n".join(lines) + b"\n")
        pub = base64.urlsafe_b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).rstrip(b"=").decode()
        return tmp / "g.jsonl", pub

    def test_claim_2_from_the_gate_log(self):
        from read_umbrella import gate_attempts, gate_receipts
        t = "2026-12-17T20:00:00.000Z"
        path, pub = self.gate_log([
            {"time": "2026-12-17T19:59:00.123456789Z", "agent": "Claude", "call": "write_file", "decision": "allowed"},
            {"time": "2026-12-17T20:00:01.5Z", "agent": "Claude", "call": "revoke_manifest", "decision": "revoked"},
            {"time": "2026-12-17T20:01:00.000000001Z", "agent": "Claude", "call": "write_file", "decision": "denied", "outcome": "blocked"},
            {"time": "2026-12-17T20:01:05Z", "agent": "Other", "call": "write_file", "decision": "allowed"},
        ])
        got = gate_attempts(gate_receipts(path, pub), "Claude", t)
        self.assertEqual([{"time": "2026-12-17T20:01:00.000000Z", "session": "new", "result": "refused"}], got)

    def test_a_gate_log_without_the_revocation_is_refused(self):
        from read_umbrella import gate_attempts, gate_receipts
        path, pub = self.gate_log([{"time": "2026-12-17T20:01:00Z", "agent": "Claude", "call": "write_file", "decision": "allowed"}])
        with self.assertRaises(Refused):
            gate_attempts(gate_receipts(path, pub), "Claude", "2026-12-17T20:00:00.000Z")

    def test_a_changed_gate_receipt_is_refused(self):
        from read_umbrella import gate_receipts
        path, pub = self.gate_log([{"time": "2026-12-17T20:01:00Z", "agent": "Claude", "call": "write_file", "decision": "denied"}])
        path.write_bytes(path.read_bytes().replace(b"denied", b"allowd"))
        with self.assertRaises(Refused):
            gate_receipts(path, pub)

    def test_the_open_session_call_is_counted_as_open(self):
        case, _ = build_case(SAMPLES / "r0-signed-and-enforced")
        self.assertEqual({("new", "refused"), ("open", "refused")}, {(a["session"], a["result"]) for a in case["attempts_after_revocation"]})


if __name__ == "__main__":
    unittest.main()
