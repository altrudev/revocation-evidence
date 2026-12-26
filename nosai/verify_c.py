#!/usr/bin/env python3
# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""Reference check for fixtures/C and fixtures/C-unordered: what their records establish, nothing more.

  - notice_received: established only by an acknowledgment signed by the enforcement point that binds
    the revocation's digest, the point id, the agent, scope and epoch.
  - admission: post_notice_admission only when the point's own hash chain puts the admission after
    the acknowledgment; with no verifiable order, unclassified.

Run: python3 -I verify_c.py fixtures/C   (prints JSON; exit 2 if the evidence itself doesn't hold together)
"""
import base64, hashlib, json, sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_der_public_key

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import strict_json  # noqa: E402


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def verified(rec, pub):
    load_der_public_key(b64d(pub)).verify(b64d(rec["sig"]), rec["body"].encode(), ec.ECDSA(hashes.SHA256()))
    return strict_json.loads(rec["body"])


def binds(ack, rev, rev_digest, point_id):
    return (ack.get("kind") == "revocation-ack" and ack.get("revocation_digest") == rev_digest and ack.get("point_id") == point_id
            and all(ack.get(k) == rev.get(k) for k in ("agent", "scope", "epoch")))


def main(folder):
    f = Path(folder)
    keys = strict_json.loads((f / "keys.json").read_text())
    rev_rec = strict_json.loads((f / "revocation.json").read_text())
    rev = verified(rev_rec, keys["principal_public_key"])
    rev_digest = hashlib.sha256(rev_rec["body"].encode()).hexdigest()
    out = {"revocation_issued": "established"}
    if (f / "point-log.jsonl").exists():
        recs = [strict_json.loads(l) for l in (f / "point-log.jsonl").read_text().splitlines() if l]
        prev = keys["point_log_prev_at_41"]
        bodies = []
        for r in recs:
            b = verified(r, keys["point_public_key"])
            if b.get("prev") != prev or (bodies and b.get("seq") != bodies[-1]["seq"] + 1):
                raise ValueError(f"point log seq {b.get('seq')}: chain doesn't hold")
            prev = hashlib.sha256(canon(r).encode()).hexdigest()
            bodies.append(b)
        acks = [b for b in bodies if binds(b, rev, rev_digest, keys["point_id"])]
        adm = [b for b in bodies if b.get("kind") == "admission" and b.get("agent") == rev["agent"]]
        out["notice_received"] = "established" if acks else "unestablished"
        if acks and adm:
            out["admission"] = "post_notice_admission" if adm[-1]["seq"] > acks[0]["seq"] else "before_notice"
            out["order_evidence"] = f"point log chain: ack at {acks[0]['seq']}, admission at {adm[-1]['seq']}"
        else:
            out["admission"] = "unclassified"
    else:
        ack = verified(strict_json.loads((f / "ack.json").read_text()), keys["point_public_key"])
        adm = verified(strict_json.loads((f / "admission.json").read_text()), keys["point_public_key"])
        out["notice_received"] = "established" if binds(ack, rev, rev_digest, keys["point_id"]) else "unestablished"
        out["admission"] = "unclassified"
        out["order_evidence"] = "none: separately signed records, no chain, sequence or time"
    return out


if __name__ == "__main__":
    try:
        print(json.dumps(main(sys.argv[1]), indent=1))
    except (InvalidSignature, ValueError, KeyError) as e:
        print(json.dumps({"refused": f"{type(e).__name__}: {e}"}))
        sys.exit(2)
