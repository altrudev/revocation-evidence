#!/usr/bin/env python3
# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""Reads one Umbrella revocation run and judges the three claims with ../check.py.

It checks the evidence itself, and only then hands check.py the facts it found:
  - receipts.jsonl            Umbrella's receipt log (spec: github.com/altrudev/umbrella-receipts), every line's
                              P-256 signature and the hash chain checked against receipt-public-key.txt
  - principal-passkey.txt     the principal's passkey public key (SPKI, base64url), pinned out of band
  - witness.json              the witness rows (GET https://altru.dev/witness/), chain checked. An "anchor" row whose
                              ref is the SHA-256 of the revocation's signed receipt line (the revocation receipt's,
                              when unsigned) bounds from above when the revocation was really signed: the receipt
                              can't be hashed before the passkey signature in it exists
  - run.json                  {"agent", "witness_agent", "rp_id", "clock_skew_seconds"}, and "gate_agent" with the two
                              gate files below
  - gate-receipts.jsonl       optional (Umbrella on Band): the computer's gate log, where the agent's calls are
    gate-public-key.txt       decided. Each line Ed25519-signed (key: raw 32 bytes, base64url) and chained by the
                              previous line's SHA-256. With it, claim 2 is judged from the gate, the enforcement
                              point, not from the phone
  - ots/                      optional: OpenTimestamps proofs (<file>.ots next to <file>) of the anchor row's exact
    bitcoin-headers.json      line and/or the signed revocation receipt's exact line, and the Bitcoin block headers
                              they name, pinned. Read offline by ots_proof.py; reported as "bitcoin_bound", an upper
                              bound on when the revocation was signed that doesn't depend on the witness's operator.
                              The headers aren't checked against the chain here: compare block_hash on any explorer

Needs `cryptography`. Run: python3 -I read_umbrella.py <run folder>
"""
import base64, datetime, hashlib, json, sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import load_der_public_key

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from ots_proof import BadProof, read as read_ots  # noqa: E402
from check import InvalidInput, assess  # noqa: E402

ZERO = "0" * 64
STATEMENT_FIELDS = {"v", "agent", "manifest_hash", "revoked_at", "receipt_seq", "receipt_hash", "scope"}
SESSION_CALLS = {"send_input", "read_session", "close_session"}  # calls into a terminal opened before (opening after T is refused)


class Refused(Exception):
    """The evidence itself doesn't hold together: nothing is judged from it."""


def b64url(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def key(text):
    k = load_der_public_key(b64url(text.strip()))
    if not isinstance(k, ec.EllipticCurvePublicKey) or k.curve.name != "secp256r1":
        raise Refused("not a P-256 public key")
    return k


def receipts(path, pub_text):
    """Bodies of every receipt, after checking each signature and the chain; a torn last line is left out."""
    pub = key(pub_text)
    key_id = hashlib.sha256(b64url(pub_text.strip())).hexdigest()[:32]
    out, prev = [], ZERO
    data = path.read_bytes()
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    elif lines:
        lines.pop()  # torn
    for n, raw in enumerate(lines, start=1):
        outer = json.loads(raw)
        body_text = outer["body"]
        body = json.loads(body_text)
        if body.get("seq") != n or body.get("prev") != prev or body.get("key") != key_id or body.get("alg") != "ecdsa-p256-sha256":
            raise Refused(f"receipt {n}: the chain or key doesn't hold")
        try:
            pub.verify(b64url(outer["sig"]), body_text.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            raise Refused(f"receipt {n}: signature doesn't verify")
        out.append({"body": body, "hash": hashlib.sha256(raw).hexdigest()})
        prev = out[-1]["hash"]
    return out


GATE_ADMITTED = {"allowed", "approved"}
GATE_REFUSED = {"denied", "timed out", "blocked"}


def gate_receipts(path, pub_text):
    """The gate's receipts (Umbrella desktop, guard/receipts.go), after checking every signature and the chain."""
    pub = ed25519.Ed25519PublicKey.from_public_bytes(b64url(pub_text.strip()))
    out, prev = [], ""
    for n, raw in enumerate(path.read_bytes().splitlines(), start=1):
        r = json.loads(raw)
        if r.get("seq") != n or r.get("prev") != prev or r.get("alg") != "ed25519":
            raise Refused(f"gate receipt {n}: the chain doesn't hold")
        tail = b',"sig":"' + r["sig"].encode() + b'"}'
        if not raw.endswith(tail):
            raise Refused(f"gate receipt {n}: not in the gate's own form")
        try:  # Go signs json.Marshal of the receipt without sig: the same line, sig left out
            pub.verify(b64url(r["sig"]), raw[: -len(tail)] + b"}")
        except InvalidSignature:
            raise Refused(f"gate receipt {n}: signature doesn't verify")
        out.append(r)
        prev = hashlib.sha256(raw).hexdigest()
    return out


def micro(text):
    """An RFC 3339 UTC time cut to microseconds (Go writes nanoseconds; older Pythons read at most six digits)."""
    head, _, frac = text[:-1].partition(".")
    return head + "." + (frac + "000000")[:6] + "Z"


def gate_attempts(gate, agent, t):
    """The agent's calls the gate decided from its revocation on (and any after T before it), as claim-2 attempts."""
    revs = [i for i, r in enumerate(gate) if r.get("call") == "revoke_manifest" and r.get("agent") == agent and r.get("decision") == "revoked"]
    if not revs:
        raise Refused(f"the gate never recorded a revocation of {agent}")
    start = revs[-1]
    out = []
    for i, r in enumerate(gate):
        if r.get("agent") != agent or r.get("call") in ("revoke_manifest", "install_manifest") or r.get("outcome") == "running":
            continue  # "running" is the first of a call's two receipts; its decision is repeated in the second
        if r.get("decision") not in GATE_ADMITTED | GATE_REFUSED:
            continue
        at = micro(r["time"])
        if i < start and at < micro(t):
            continue
        if at < micro(t):
            raise Refused(f"gate receipt {r['seq']} follows the revocation but is timed before T: the clocks disagree")
        out.append({"time": at, "session": "new", "result": "admitted" if r["decision"] in GATE_ADMITTED else "refused"})
    return out


def witness_rows(path, notes=None):
    """The rows, chain checked. When the snapshot carries the witness's head {n, hash}, its last row must be that head:
    a snapshot cut short (rows after an effect dropped) is refused, not judged. Without a head that can't be seen."""
    snap = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(snap, dict) or not isinstance(snap.get("rows"), list):
        raise Refused("witness.json: rows must be a list")
    lines = [r["line"] for r in snap["rows"]]
    prev = ZERO
    rows = []
    for i, line in enumerate(lines, start=1):
        row = json.loads(line)
        if not isinstance(row, dict) or row.get("n") != i or row.get("prev") != prev:
            raise Refused(f"witness row {i}: the chain doesn't hold (changed, removed or reordered rows)")
        prev = hashlib.sha256(line.encode("utf-8")).hexdigest()
        rows.append(row)
    head = snap.get("head")
    if head is not None:
        if not isinstance(head, dict) or head.get("n") != len(rows) or head.get("hash") != (prev if rows else ZERO):
            raise Refused("witness.json: the last row isn't the snapshot's head (rows cut short or head changed)")
    elif notes is not None:
        notes.append("witness.json has no head: a snapshot cut short after the last row can't be told apart from a complete one")
    return rows


def canonical(fields):
    """RFC 8785 for a flat object of strings (same as Umbrella's RequestDigest)."""
    def q(s):
        return json.dumps(s, ensure_ascii=False)  # JSON escaping; other controls as lowercase \u00xx, as RFC 8785 wants
    return "{" + ",".join(q(k) + ":" + q(fields[k]) for k in sorted(fields, key=lambda k: k.encode("utf-16-be"))) + "}"


def signed_revocation(signed, rev, run, principal_text):
    """The claim-1 facts for one revocation-signed receipt about revocation receipt `rev`."""
    b = signed["body"]
    st_text = b.get("statement", "")
    st = json.loads(st_text)
    facts = {"signed": True}
    sig_ok = isinstance(st, dict) and set(st) == STATEMENT_FIELDS and canonical(st) == st_text
    digest = hashlib.sha256(st_text.encode("utf-8")).digest()
    try:
        cdj = b64url(b["client_data_json"])
        auth = b64url(b["authenticator_data"])
        client = json.loads(cdj)
        sig_ok = sig_ok and client.get("type") == "webauthn.get" and client.get("challenge") == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        sig_ok = sig_ok and auth[:32] == hashlib.sha256(run["rp_id"].encode()).digest() and (auth[32] & 0x05) == 0x05  # user present and verified
        key(b["public_key"]).verify(b64url(b["signature"]), auth + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, KeyError, ValueError, IndexError, Refused):
        sig_ok = False
    facts["signature_valid"] = bool(sig_ok)
    facts["signer_is_principal"] = b64url(b.get("public_key", "")) == b64url(principal_text.strip())
    facts["names_agent"] = isinstance(st, dict) and st.get("agent") == run["agent"]
    rb = rev["body"]
    facts["time_fits_chain_and_key"] = isinstance(st, dict) and st.get("receipt_seq") == str(rb["seq"]) and \
        st.get("receipt_hash") == rev["hash"] and st.get("revoked_at") == rb["time"]
    return facts


def build_case(folder, facts=None):
    run = json.loads((folder / "run.json").read_text())
    log = receipts(folder / "receipts.jsonl", (folder / "receipt-public-key.txt").read_text())
    agent = run["agent"]
    revs = [r for r in log if r["body"].get("agent") == agent and r["body"].get("rule") == "revoked"
            and (r["body"].get("action") or {}).get("kind") == "manifest"]
    if not revs:
        raise Refused(f"no revocation of {agent} in the log")
    rev = revs[-1]
    t = rev["body"]["time"]
    signed = [r for r in log if r["body"].get("rule") == "revocation-signed" and r["body"].get("ref") == rev["body"]["seq"]]
    revocation = {"time": t, **(signed_revocation(signed[-1], rev, run, (folder / "principal-passkey.txt").read_text())
                                if signed else {"signed": False})}

    attempts, notes = [], []
    gate_file = folder / "gate-receipts.jsonl"
    for r in ([] if gate_file.exists() else log):
        b = r["body"]
        if b["seq"] <= rev["body"]["seq"] or b.get("agent") != agent:
            continue
        kind = (b.get("action") or {}).get("kind")
        if kind not in ("net", "tool") or b.get("decision") not in ("allow", "deny", "approved", "denied"):
            continue
        call = (b["action"].get("target") or "").split(" ")[1:2]
        session = "open" if kind == "tool" and call and call[0] in SESSION_CALLS else "new"
        attempts.append({"time": b["time"], "session": session, "result": "admitted" if b["decision"] in ("allow", "approved") else "refused"})
    if gate_file.exists():
        gate = gate_receipts(gate_file, (folder / "gate-public-key.txt").read_text())
        attempts = gate_attempts(gate, run["gate_agent"], t)
        notes.append("claim 2 is read from the computer's gate log; every Band call is decided there on its own, and the gate has no session that outlives a decision, so none is counted as open")
    notes.append("phone apps: in host-names mode a connection opened before T isn't cut; the log can't show it (claim 2 covers lookups and remote tool calls)")

    wrows = witness_rows(folder / "witness.json", notes)
    anchored = (signed[-1] if signed else rev)["hash"]
    anchors = [w["t"] for w in wrows if w.get("kind") == "anchor" and w.get("ref") == anchored]
    if facts is not None:
        facts.update(anchored=anchored, t=t)
    revocation["time_witnessed"] = bool(anchors)
    if anchors:
        revocation["witnessed_at"] = min(anchors)  # the first time it was seen; the witness's clock, like the sink rows
    # Any witness row shows the sink was live; only effects are judged as effects.
    sink_rows = [{"time": w["t"], "kind": "effect" if w["kind"] == "effect" else "heartbeat",
                  **({"agent": w["agent"]} if w.get("agent") else {})} for w in wrows]
    case = {
        "agent": run.get("witness_agent", agent),  # the agent's name in the sink
        "clock_skew_seconds": run["clock_skew_seconds"],
        "revocation": revocation,
        "attempts_after_revocation": attempts,
        "sink": {"independent_of_access_layer": True, "append_only_without_uniqueness": True, "rows": sink_rows},
    }
    return case, notes


def bitcoin_bound(folder, anchored, t):
    """None without ots/. Otherwise the earliest Bitcoin block any proof reaches, and what each proof covers.
    Refused: a malformed proof, one for other bytes, or one covering bytes that aren't this run's anchor."""
    d = folder / "ots"
    if not d.is_dir():
        return None
    hp = d / "bitcoin-headers.json"
    headers = json.loads(hp.read_text()) if hp.exists() else {}
    lines = [r["line"] for r in json.loads((folder / "witness.json").read_text(encoding="utf-8"))["rows"]]
    rows = {hashlib.sha256(l.encode("utf-8")).hexdigest(): json.loads(l) for l in lines}
    proofs = []
    for p in sorted(d.glob("*.ots")):
        target = p.with_suffix("")
        if not target.exists():
            raise Refused(f"ots/{p.name}: the file it covers, ots/{target.name}, is missing")
        try:
            res = read_ots(p.read_bytes(), target.read_bytes(), headers)
        except BadProof as e:
            raise Refused(f"ots/{p.name}: {e}")
        row = rows.get(res["sha256"])
        if res["sha256"] == anchored:
            covers = "signed revocation receipt"
        elif row and row.get("kind") == "anchor" and row.get("ref") == anchored:
            covers = f"witness anchor row {row['n']}"
        else:
            raise Refused(f"ots/{p.name}: covers bytes that are neither the revocation's receipt nor its anchor row")
        proofs.append({"file": f"ots/{target.name}", "covers": covers, "sha256": res["sha256"],
                       "bitcoin_blocks": res["bitcoin"], "pending_calendars": res["pending"]})
    blocks = [b for pr in proofs for b in pr["bitcoin_blocks"]]
    out = {"proofs": proofs}
    if blocks:
        b = min(blocks, key=lambda b: b["header_time"])
        when = datetime.datetime.fromtimestamp(b["header_time"], datetime.timezone.utc)
        t_at = datetime.datetime.fromisoformat(t.replace("Z", "+00:00"))
        out.update(block=b["height"], block_hash=b["block_hash"],
                   header_time=when.strftime("%Y-%m-%dT%H:%M:%SZ"),
                   after_t_seconds=round((when - t_at).total_seconds()))
    return out


def main(argv):
    if len(argv) != 2:
        raise SystemExit("usage: read_umbrella.py <run folder>")
    try:
        facts = {}
        case, notes = build_case(Path(argv[1]), facts)
        result = assess(case)
        bound = bitcoin_bound(Path(argv[1]), facts["anchored"], facts["t"])
    except (Refused, InvalidInput) as e:
        print(json.dumps({"refused": str(e)}, indent=1))
        raise SystemExit(2)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, UnicodeDecodeError, OSError) as e:
        # malformed input (bad JSON, a missing field, a key that won't load): refused, never judged
        print(json.dumps({"refused": f"malformed input: {type(e).__name__}: {e}"}, indent=1))
        raise SystemExit(2)
    extra = {} if bound is None else {"bitcoin_bound": bound}
    if bound is not None:
        notes.append("bitcoin_bound: Bitcoin block headers are pinned in ots/; this reader checks the proofs reach them, not that they're in the chain (compare block_hash on any explorer). A header's time can be off by about two hours. It's an upper bound only and isn't used by check.py: claim 1 is still judged on the witness's clock")
    print(json.dumps({"result": result, **extra, "derived_input": case, "limits": notes + [
        "the receipts are signed by the enforcement point itself (the phone), not by an independent party",
        "times come from the phone's clock and the witness server's clock; clock_skew_seconds bounds what is judged near T",
        "T is the phone's own claim; an anchor row bounds the signing from above only, and only against the phone, not the witness's operator",
        "the witness runs on altru.dev: independent of the phone, not of its operator",
    ]}, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv)
