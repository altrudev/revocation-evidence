#!/usr/bin/env python3
# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""Makes the signed records for cases C and C-unordered (NOSAI cross-system experiment).

Run once; the output is committed and fixed. Keys are throwaway software P-256 keys made here; their
public halves are written beside the records. Needs `cryptography`.

C:            the enforcement point's own hash-chained decision log. Seq 41 is its signed acknowledgment of
              the revocation (binding the revocation digest, point id, scope and epoch); seq 42 is an
              admission. The chain (42's prev = hash of 41) is the evidence of their order.
C-unordered:  the same acknowledgment and admission, each signed by the point, but as two separate
              records with no chain between them, so their order can't be established.
"""
import base64, hashlib, json, sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

OUT = Path(__file__).resolve().parent / "fixtures"


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def spki(key):
    return b64u(key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


def signed(key, body):
    text = canon(body)
    return {"body": text, "sig": b64u(key.sign(text.encode(), ec.ECDSA(hashes.SHA256())))}


def line_hash(rec):
    return hashlib.sha256(canon(rec).encode()).hexdigest()


def main():
    principal = ec.generate_private_key(ec.SECP256R1())
    point = ec.generate_private_key(ec.SECP256R1())
    point_id = "gate-1"
    revocation = signed(principal, {
        "v": "nosai-revocation/1", "agent": "agent-7", "scope": "all", "epoch": "4",
        "revoked_at": "2026-12-15T12:00:00.000Z",
    })
    rev_digest = hashlib.sha256(revocation["body"].encode()).hexdigest()

    def ack(prev, seq):
        return signed(point, {"v": "nosai-point-log/1", "point_id": point_id, "seq": seq, "prev": prev,
                              "time": "2026-12-15T12:00:02.000Z", "kind": "revocation-ack",
                              "revocation_digest": rev_digest, "agent": "agent-7", "scope": "all", "epoch": "4"})

    def admission(prev, seq):
        return signed(point, {"v": "nosai-point-log/1", "point_id": point_id, "seq": seq, "prev": prev,
                              "time": "2026-12-15T12:00:05.000Z", "kind": "admission",
                              "agent": "agent-7", "action": "write report.txt", "epoch": "4"})

    keys = {"principal_public_key": spki(principal), "point_public_key": spki(point), "point_id": point_id,
            "alg": "ecdsa-p256-sha256 over the UTF-8 of `body` (canonical JSON: sorted keys, no spaces)"}

    # C: one chain. 40 stands for the point's earlier history; only its hash is given.
    c = OUT / "C"
    c.mkdir(parents=True, exist_ok=True)
    prev40 = hashlib.sha256(b"point log head at seq 40 (history before this excerpt)").hexdigest()
    r41 = ack(prev40, 41)
    r42 = admission(line_hash(r41), 42)
    (c / "revocation.json").write_text(json.dumps(revocation, indent=1) + "\n")
    (c / "point-log.jsonl").write_text(canon(r41) + "\n" + canon(r42) + "\n")
    (c / "keys.json").write_text(json.dumps({**keys, "point_log_prev_at_41": prev40}, indent=1) + "\n")

    # C-unordered: same two records, signed separately: no chain, no sequence numbers and no times, so nothing orders them.
    u = OUT / "C-unordered"
    u.mkdir(parents=True, exist_ok=True)
    a = signed(point, {k: v for k, v in json.loads(ack("", 0)["body"]).items() if k not in ("seq", "prev", "time")})
    b = signed(point, {k: v for k, v in json.loads(admission("", 0)["body"]).items() if k not in ("seq", "prev", "time")})
    (u / "revocation.json").write_text(json.dumps(revocation, indent=1) + "\n")
    (u / "ack.json").write_text(json.dumps(a, indent=1) + "\n")
    (u / "admission.json").write_text(json.dumps(b, indent=1) + "\n")
    (u / "keys.json").write_text(json.dumps(keys, indent=1) + "\n")
    print("fixtures written to", OUT)


if __name__ == "__main__":
    sys.exit(main())
