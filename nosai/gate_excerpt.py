#!/usr/bin/env python3
# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""A redacted excerpt of a Lullwire Link gate's receipt log, and its check (case F2).

Link's receipts (Lullwire Link internal/guard/receipts.go): one JSON object per line, numbered (`seq`),
chained (`prev` = SHA-256 hex of the previous line's bytes) and signed with Ed25519 over the line as
Go writes it without its `sig` field. `sig` is always the last field, so the signed bytes are the line
with `,"sig":"…"` taken out.

make:   python3 -I gate_excerpt.py make FIRST LAST KEEP,KEEP,... RECEIPTS.jsonl [more files] > excerpt.jsonl
        Lines FIRST..LAST; the numbers in KEEP stay whole (signed, checkable); every other line becomes
        {"seq", "redacted": true, "line_sha256", "prev"}, so its content stays private.
check:  python3 -I gate_excerpt.py check excerpt.jsonl PUBLIC_KEY_BASE64URL
        Every whole line's signature, every link between neighbours, and the numbering. Needs `cryptography`.

What a check shows, and what it can't: whole lines are exactly as the gate signed them. A redacted line's
place and number are fixed by its signed neighbours: the whole line after it signs the hash of the line
before it. A run of redacted lines is bound only at its ends; the hashes and prevs inside it are claims,
checkable later against the full log (whose head the owner keeps).
"""
import base64, hashlib, json, re, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import strict_json  # noqa: E402

SIG_TAIL = re.compile(rb',"sig":"[A-Za-z0-9_-]*={0,2}"\}$')


def lhash(b):
    return hashlib.sha256(b).hexdigest()


def make(first, last, keep, files):
    lines = {}
    for f in files:
        with open(f, "rb") as fh:
            for raw in fh:
                raw = raw.rstrip(b"\n")
                if not raw:
                    continue
                seq = strict_json.loads(raw)["seq"]
                if first <= seq <= last:
                    lines[seq] = raw
    missing = [s for s in range(first, last + 1) if s not in lines]
    if missing:
        raise SystemExit(f"not in the files given: {missing[:5]}")
    out = sys.stdout.buffer
    for s in range(first, last + 1):
        raw = lines[s]
        if s in keep:
            out.write(raw + b"\n")
        else:
            prev = strict_json.loads(raw)["prev"]
            out.write(json.dumps({"seq": s, "redacted": True, "line_sha256": lhash(raw), "prev": prev}, separators=(",", ":")).encode() + b"\n")


def check(path, pub_b64):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    pub = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(pub_b64 + "=" * (-len(pub_b64) % 4)))
    prev_hash, prev_seq, whole, hidden, bound = None, None, 0, 0, 0
    for n, raw in enumerate(open(path, "rb").read().split(b"\n"), 1):
        if not raw:
            continue
        r = strict_json.loads(raw)
        if prev_seq is not None and r["seq"] != prev_seq + 1:
            raise SystemExit(f"line {n}: number {r['seq']} doesn't follow {prev_seq}")
        if prev_hash is not None and r["prev"] != prev_hash:
            raise SystemExit(f"line {n} (#{r['seq']}): doesn't follow the line before it")
        if r.get("redacted"):
            if set(r) != {"seq", "redacted", "line_sha256", "prev"}:
                raise SystemExit(f"line {n}: a redacted line has extra fields")
            prev_hash = r["line_sha256"]
            hidden += 1
        else:
            m = SIG_TAIL.search(raw)
            if not m:
                raise SystemExit(f"line {n} (#{r['seq']}): no signature at the end")
            signed = raw[: m.start()] + b"}"
            try:
                pub.verify(base64.urlsafe_b64decode(r["sig"] + "=" * (-len(r["sig"]) % 4)), signed)
            except InvalidSignature:
                raise SystemExit(f"line {n} (#{r['seq']}): signature doesn't match")
            if prev_seq is not None:
                bound += 1  # this signed prev pins the line before it, whole or redacted
            prev_hash = lhash(raw)
            whole += 1
        prev_seq = r["seq"]
    print(json.dumps({"ok": True, "whole_lines_signed": whole, "redacted_lines": hidden, "links_signed": bound,
                      "last_seq": prev_seq, "last_line_sha256": prev_hash}))


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) >= 5 and a[0] == "make":
        make(int(a[1]), int(a[2]), {int(x) for x in a[3].split(",") if x}, a[4:])
    elif len(a) == 3 and a[0] == "check":
        check(a[1], a[2])
    else:
        raise SystemExit(__doc__)
