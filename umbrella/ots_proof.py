# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""Reads OpenTimestamps proofs (.ots) offline, Python stdlib only.

A proof starts from a file's SHA-256 and lists operations (append, prepend, hash...) that lead to a commitment
in a Bitcoin block's merkle root. This module replays them and checks the result against a block header pinned
next to the proof (bitcoin-headers.json: {"<height>": "<80-byte header, hex>"}). The header must carry real
proof of work: its hash meets its own target, and that target is hard enough (MIN_WORK_BITS). That keeps a
made-up header with a chosen time from being cheap to produce, but it does not show the header is in the
Bitcoin chain at that height: the reader reports the block hash, which anyone can compare on any explorer.

Format: github.com/opentimestamps/python-opentimestamps (core/serialize.py, core/op.py, core/notary.py).
"""
import hashlib

MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
BITCOIN = bytes.fromhex("0588960d73d71901")
PENDING = bytes.fromhex("83dfe30d2ef90c8e")
MAX_MSG = 4096
# Bitcoin mainnet blocks in late 2026 carry about 2^79 hashes of work. 2^76 refuses any header much cheaper than
# a real block (a made-up one at the easiest target, difficulty 1, has 2^32) while leaving room for older blocks.
MIN_WORK_BITS = 76


class BadProof(Exception):
    pass


class _Reader:
    def __init__(self, data):
        self.d, self.i = data, 0

    def bytes(self, n):
        if self.i + n > len(self.d):
            raise BadProof("the proof ends early")
        b = self.d[self.i:self.i + n]
        self.i += n
        return b

    def byte(self):
        return self.bytes(1)[0]

    def varuint(self):
        v, shift = 0, 0
        while True:
            b = self.byte()
            v |= (b & 0x7f) << shift
            if not b & 0x80:
                return v
            shift += 7
            if shift > 63:
                raise BadProof("a number in the proof is too long")

    def varbytes(self, limit):
        n = self.varuint()
        if n > limit:
            raise BadProof("a field in the proof is too long")
        return self.bytes(n)


def _ripemd160(m):
    try:
        return hashlib.new("ripemd160", m).digest()
    except ValueError:  # missing from some OpenSSL builds
        raise BadProof("this Python can't compute ripemd160")


def _unary(tag):
    if tag == 0x08:
        return lambda m: hashlib.sha256(m).digest()
    if tag == 0x02:
        return lambda m: hashlib.sha1(m).digest()
    if tag == 0x03:
        return _ripemd160
    if tag == 0xf2:
        return lambda m: m[::-1]
    if tag == 0xf3:
        return lambda m: m.hex().encode()
    raise BadProof(f"unknown operation 0x{tag:02x}")


def _walk(r, msg, out, depth=0):
    """Replays one timestamp from msg; appends (kind, payload, msg) for every attestation reached."""
    if depth > 256:
        raise BadProof("the proof nests too deep")

    def item(tag):
        if tag == 0x00:
            kind = r.bytes(8)
            payload = r.varbytes(8192)
            out.append((kind, payload, msg))
            return
        if tag in (0xf0, 0xf1):
            arg = r.varbytes(MAX_MSG)
            nxt = msg + arg if tag == 0xf0 else arg + msg
        else:
            nxt = _unary(tag)(msg)
        if len(nxt) > MAX_MSG:
            raise BadProof("a message in the proof grows too long")
        _walk(r, nxt, out, depth + 1)

    tag = r.byte()
    while tag == 0xff:
        item(r.byte())
        tag = r.byte()
    item(tag)


def header_work(h):
    """The header's proof of work in hashes (2^256 / (target + 1)) when its hash meets its own target; else BadProof."""
    bits = int.from_bytes(h[72:76], "little")
    exp, mant = bits >> 24, bits & 0x007fffff
    if bits & 0x00800000 or mant == 0 or exp > 32:
        raise BadProof("the header's target is invalid")
    target = mant >> (8 * (3 - exp)) if exp <= 3 else mant << (8 * (exp - 3))
    if target == 0 or target >= 1 << 256:
        raise BadProof("the header's target is invalid")
    if int.from_bytes(hashlib.sha256(hashlib.sha256(h).digest()).digest(), "little") > target:
        raise BadProof("the header's hash doesn't meet its own target: no proof of work")
    return (1 << 256) // (target + 1)


def _header(headers, height):
    hx = headers.get(str(height)) if isinstance(headers, dict) else None
    if hx is None:
        raise BadProof(f"no pinned header for Bitcoin block {height}")
    try:
        h = bytes.fromhex(hx)
    except (TypeError, ValueError):
        raise BadProof(f"the pinned header for block {height} isn't hex")
    if len(h) != 80:
        raise BadProof(f"the pinned header for block {height} isn't 80 bytes")
    return h


def read(proof_bytes, file_bytes, headers):
    """Checks one .ots against the file it covers. Returns {"sha256", "bitcoin": [...], "pending": n}.
    Raises BadProof when the proof is malformed, is for other bytes, or names a header that doesn't match."""
    if not proof_bytes.startswith(MAGIC):
        raise BadProof("not an OpenTimestamps proof")
    r = _Reader(proof_bytes)
    r.bytes(len(MAGIC))
    if r.varuint() != 1:
        raise BadProof("unknown proof version")
    if r.byte() != 0x08:
        raise BadProof("only SHA-256 file proofs are read")
    digest = r.bytes(32)
    if digest != hashlib.sha256(file_bytes).digest():
        raise BadProof("the proof is for other bytes")
    found = []
    _walk(r, digest, found)
    if r.i != len(proof_bytes):
        raise BadProof("bytes after the end of the proof")
    blocks, pending = [], 0
    for kind, payload, msg in found:
        if kind == PENDING:
            pending += 1
        elif kind == BITCOIN:
            height = _Reader(payload).varuint()
            h = _header(headers, height)
            if msg != h[36:68]:
                raise BadProof(f"the proof doesn't lead to block {height}'s merkle root")
            work = header_work(h)
            if work < 1 << MIN_WORK_BITS:
                raise BadProof(f"block {height}'s header carries too little work (2^{work.bit_length() - 1} hashes, needs 2^{MIN_WORK_BITS})")
            blocks.append({
                "height": height,
                "block_hash": hashlib.sha256(hashlib.sha256(h).digest()).digest()[::-1].hex(),
                "header_time": int.from_bytes(h[68:72], "little"),
                "work_bits": work.bit_length() - 1,
            })
    return {"sha256": digest.hex(), "bitcoin": blocks, "pending": pending}
