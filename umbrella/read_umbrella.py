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
  - witness-head.json         optional: the witness's signed head, {"body", "sig"}. body is the exact text signed:
                              {"v": "umbrella-witness-head/1", "n", "hash", "t"}, hash being the SHA-256 of row n's line.
                              Ed25519. It counts only when it verifies with the witness's key that whoever runs this
                              supplies (--witness-key): a run folder can carry any key, so one found in it
                              (witness-public-key.txt) proves nothing. Without it anyone who holds the snapshot could
                              drop a row and chain the rest again, so claim 3 isn't established
  - run.json                  {"agent", "witness_agent", "rp_id", "clock_skew_seconds"}, "gate_agent" with the two
                              gate files below, and "sink_independent" (does the sink see effects without going
                              through the access layer?) with "sink_basis" saying why. Nothing in the logs can show
                              that: it's a declaration, printed as one. Without it the sink isn't taken as independent
  - gate-receipts.jsonl       optional (Umbrella on Band): the computer's gate log, where the agent's calls are
    gate-public-key.txt       decided. Each line Ed25519-signed (key: raw 32 bytes, base64url) and chained by the
                              previous line's SHA-256. With it, claim 2 is judged from the gate, the enforcement
                              point, not from the phone
  - ots/                      optional: OpenTimestamps proofs (<file>.ots next to <file>) of the anchor row's exact
    bitcoin-headers.json      line, the signed revocation receipt's exact line and/or witness-head.json, and the Bitcoin block headers
                              they name, pinned. Read offline by ots_proof.py; reported as "bitcoin_bound", an upper
                              bound on when the revocation was signed that doesn't depend on the witness's operator.
                              A proof of witness-head.json is reported apart ("head"): from that block on, the operator
                              couldn't have signed other rows up to the head without it showing.
                              The headers aren't checked against the chain here: compare block_hash on any explorer

A run folder can carry any keys, so a claim is ESTABLISHED only when whoever runs this supplies every key it rests on:
  - claim 1   --principal-key and --phone-key
  - claim 2   --phone-key, and --gate-key when the gate decided
  - claim 3   --witness-key and --phone-key (T, and the receipt the anchor row names, come from the phone's log)
A key left out and a key that isn't the folder's get different findings (phone_key_not_supplied, phone_key_conflict).
Neither hides a CONTRADICTED claim. The witness's key is different, because it also dates the signing: without it an
effect after T can't be ordered against the signing, so claim 3 reads effect_not_orderable instead. check.py knows nothing about keys: derived_input is what the folder says, and
judge() here is what holds a claim back.

run.json isn't signed, so it doesn't decide how far apart the clocks may be either: that's --clock-skew, in seconds, 5
when left out. A wide one lets a witness row from before T pass, a narrow one lets an effect near T pass. What run.json
says is only printed when it differs.

Two more things run.json says decide claim 3, so the person checking has to confirm them or it isn't ESTABLISHED:
  - --witness-agent <name>    the agent's name in the witness's rows, when it isn't its name in the phone's log
                              (witness_agent_not_confirmed). The name given here is the one judged, whatever run.json says:
                              pointed at another agent, the rows would show nothing against this one
  - --sink-independent yes    that the sink sees effects without going through the access layer, after reading sink_basis
                              (sink_independence_not_confirmed). It can't make up for a run.json that doesn't say so
Neither finding hides a CONTRADICTED claim.

The signed statement has to say what this reader takes it for: version umbrella-revocation/1, scope "all", and the
manifest the phone's log shows in force. Otherwise claim 1 isn't established (statement_version_unknown,
statement_scope_not_all, statement_names_another_manifest). derived_input doesn't carry that.

Needs `cryptography`. Run: python3 -I read_umbrella.py <run folder> [--principal-key <file>] [--phone-key <file>]
                                                       [--gate-key <file>] [--witness-key <file>] [--clock-skew <seconds>]
                                                       [--witness-agent <name>] [--sink-independent yes]
Each file holds one public key in base64url: SPKI for the principal's and the phone's (P-256), 32 raw bytes for the gate's
and the witness's (Ed25519). For altru.dev they're the altru-*.txt files here. None can be inside the run folder.
"""
import base64, binascii, datetime, hashlib, json, re, sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import load_der_public_key

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import strict_json  # noqa: E402
from ots_proof import BadProof, read as read_ots  # noqa: E402
from check import ESTABLISHED, MAX_SKEW_SECONDS, NOT_ESTABLISHED, InvalidInput, _time, assess, blank, looks_like  # noqa: E402

ZERO = "0" * 64
STATEMENT_FIELDS = {"v", "agent", "manifest_hash", "revoked_at", "receipt_seq", "receipt_hash", "scope"}
STATEMENT_VERSION, STATEMENT_SCOPE = "umbrella-revocation/1", "all"  # the only ones Umbrella signs
CLOCK_SKEW_SECONDS = 5  # unless the person checking says otherwise
SESSION_CALLS = {"send_input", "read_session", "close_session"}  # calls into a terminal opened before (opening after T is refused)


class Refused(Exception):
    """The evidence itself doesn't hold together: nothing is judged from it."""


def b64url(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def key(text):
    try:
        k = load_der_public_key(b64url(text.strip()))
    except UnsupportedAlgorithm:
        raise Refused("not a P-256 public key")
    if not isinstance(k, ec.EllipticCurvePublicKey) or k.curve.name != "secp256r1":
        raise Refused("not a P-256 public key")
    return k


# Every key a run folder brings along, and the claims that rest on it. The witness's is handled in signed_head.
FOLDER_KEYS = {"principal": "principal-passkey.txt", "phone": "receipt-public-key.txt", "gate": "gate-public-key.txt"}
MATCH, NOT_SUPPLIED, CONFLICT = "match", "not supplied", "conflict"


def supplied_key(role, text):
    """The bytes of a key the person checking supplied. Refused when it isn't a key of the kind that role uses."""
    text = text.strip()
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
        if role == "gate":
            ed25519.Ed25519PublicKey.from_public_bytes(raw)
        else:
            key(text)
    except (Refused, ValueError, binascii.Error):
        raise Refused(f"the supplied {role} key isn't {'an Ed25519 key (32 raw bytes' if role == 'gate' else 'a P-256 public key (SPKI'}, base64url)")
    return raw


def compare_keys(folder, supplied):
    """{role: MATCH | NOT_SUPPLIED | CONFLICT} for each key this folder's evidence is read with."""
    gated = (folder / "gate-receipts.jsonl").exists()
    if supplied.get("gate") is not None and not gated:
        raise Refused("a gate key was supplied, but this folder has no gate log (gate-receipts.jsonl)")
    out = {}
    for role, name in FOLDER_KEYS.items():
        if role == "gate" and not gated:
            continue
        if supplied.get(role) is None:
            out[role] = NOT_SUPPLIED
        else:
            out[role] = MATCH if supplied_key(role, supplied[role]) == b64url((folder / name).read_text().strip()) else CONFLICT
    return out


def hold_back(result, keys):
    """`result` with every claim lowered to NOT_ESTABLISHED that rests on a key nobody checked, and a finding for each such
    key. It only ever lowers: CONTRADICTED stays, because what a log shows against a claim is worth looking into."""
    needs = {"revocation_issued": ("principal", "phone"), "revocation_enforced": ("phone", "gate"),
             "no_effect_after_revocation": ("phone",)}  # its T and the receipt the anchor row names come from the phone's log
    out = {}
    for claim, got in result.items():
        found = [f"{r}_key_{'conflict' if keys[r] == CONFLICT else 'not_supplied'}" for r in needs.get(claim, ()) if keys.get(r, MATCH) != MATCH]
        out[claim] = {"status": NOT_ESTABLISHED if found and got["status"] == ESTABLISHED else got["status"],
                      "findings": got["findings"] + found}
    return out


def hold_back_time(result, facts, head_present, key_supplied):
    """`result` with claims 1 and 3 lowered when the witness row that bounds the signing isn't under a head checked with the
    witness's key: anyone holding the folder could have written that row. No row at all is check.py's time_not_witnessed;
    claim 3 without a checked head already has sink_head_not_signed. Such a row can't order effects either: one after T is
    effect_not_orderable, as with no row, so a claim 3 CONTRADICTED only by that order is NOT_ESTABLISHED. It never
    establishes a claim."""
    row, head_n = facts["anchor"], facts["head_n"]
    if row is None or (head_n is not None and row["n"] <= head_n):
        return result
    why = "witness_key_not_supplied" if head_present and not key_supplied else "anchor_row_not_under_signed_head"
    out = dict(result)
    for claim in ("revocation_issued",) + (("no_effect_after_revocation",) if head_n is not None else ()):
        got = result[claim]
        out[claim] = {"status": NOT_ESTABLISHED if got["status"] == ESTABLISHED else got["status"], "findings": got["findings"] + [why]}
    effects = out["no_effect_after_revocation"]
    past = ("effect_after_revocation", "effect_outside_signed_head")  # both say the effect came after the row that bounds the signing
    if any(f in past for f in effects["findings"]):
        found = ["effect_not_orderable" if f in past else f for f in effects["findings"]]
        out["no_effect_after_revocation"] = {"status": NOT_ESTABLISHED, "findings": list(dict.fromkeys(found))}
    return out


def statement_findings(statement, manifests):
    """What the signed statement says that keeps it from being a revocation of everything the agent had. `manifests`: the
    hash the phone's log gives for the manifest in force, empty when the log shows none."""
    st = statement if isinstance(statement, dict) else {}
    return [why for why, wrong in (
        ("statement_version_unknown", st.get("v") != STATEMENT_VERSION),
        ("statement_scope_not_all", st.get("scope") != STATEMENT_SCOPE),
        ("statement_names_another_manifest", bool(manifests) and st.get("manifest_hash") not in manifests)) if wrong]


def hold_back_statement(result, found):
    """`result` with claim 1 lowered when the signed statement isn't a full revocation. It only lowers."""
    got = result["revocation_issued"]
    return {**result, "revocation_issued": {"status": NOT_ESTABLISHED if found else got["status"], "findings": got["findings"] + found}}


def hold_back_declared(result, found):
    """`result` with claim 3 lowered when it rests on something run.json says and nobody checking confirmed. It only lowers."""
    got = result["no_effect_after_revocation"]
    return {**result, "no_effect_after_revocation": {"status": NOT_ESTABLISHED if found and got["status"] == ESTABLISHED else got["status"],
                                                     "findings": got["findings"] + found}}


def judge(folder, supplied=None, facts=None, skew=CLOCK_SKEW_SECONDS):
    """(result, case, notes) for one run folder. `supplied`: key texts by role (principal, phone, gate, witness), as the
    person checking has them, and what they confirm: witness_agent (a name) and sink_independent (True). This is the result to use; assess(build_case(...)) trusts the folder's own keys."""
    supplied = supplied or {}
    keys = compare_keys(folder, supplied)
    facts = {} if facts is None else facts
    facts["keys"] = keys
    witness_key = supplied.get("witness")
    case, notes = build_case(folder, facts, witness_key, keys, skew, supplied.get("witness_agent"))
    result = hold_back_time(assess(case), facts, (folder / "witness-head.json").exists(), witness_key is not None)
    unconfirmed = ([] if facts["witness_agent_confirmed"] else ["witness_agent_not_confirmed"]) + \
        (["sink_independence_not_confirmed"] if case["sink"]["independent_of_access_layer"] and supplied.get("sink_independent") is not True else [])
    return hold_back(hold_back_declared(hold_back_statement(result, facts["statement"]), unconfirmed), keys), case, notes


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
        outer = strict_json.loads(raw)
        body_text = outer["body"]
        body = strict_json.loads(body_text)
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
GATE_UNDECIDED = {"not answered"}  # the request ended before the owner answered: nothing ran, nothing was refused
PHONE_ADMITTED = {"allow", "approved"}
PHONE_REFUSED = {"deny", "denied"}
PHONE_UNDECIDED = {"ask", "abstain", "outcome"}  # a question, a call left to other approvers, how a question ended
# The action kinds Umbrella's firewall log has (umbrella-receipts, spec/receipt.md section 3.1). Anything else is refused:
# a call written under a kind this reader doesn't know would otherwise be passed over.
PHONE_CALLS = {"net", "tool"}
PHONE_MANIFEST = {("installed", "approved"), ("loaded", "approved"), ("revoked", "deny"),
                  ("revocation-signed", "outcome"), ("revocation-unsigned", "outcome")}  # (rule, decision)
PHONE_OWN = {"seal", "log-restart", "filter"}  # the phone's own events, written as "umbrella", never as an agent
WITNESS_KINDS = {"effect", "heartbeat", "anchor"}  # all the witness writes


def gate_receipts(path, pub_text):
    """The gate's receipts (Umbrella desktop, guard/receipts.go), after checking every signature and the chain."""
    pub = ed25519.Ed25519PublicKey.from_public_bytes(b64url(pub_text.strip()))
    out, prev = [], ""
    for n, raw in enumerate(path.read_bytes().splitlines(), start=1):
        r = strict_json.loads(raw)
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


def in_force(events, who):
    """The revocation in force at the end of a log. `events`: ("revoked" | "granted", item) in log order.
    Returns (it, later repeats of it, revocations ended by a new manifest). Revoking twice doesn't start again:
    what was let through after the first one still counts."""
    current, repeats, ended = None, [], []
    for what, item in events:
        if what == "granted":
            if current is not None:
                ended.append(current)
            current, repeats = None, []
        elif current is None:
            current = item
        else:
            repeats.append(item)
    if current is None and ended:
        raise Refused(f"{who} was given a new manifest after its last revocation: what came after can't be judged against it")
    return current, repeats, ended


def gate_attempts(gate, agent, t, notes=None, manifests=()):
    """The agent's calls the gate decided from its revocation on (and any after T before it), as claim-2 attempts.
    The agent is its name or any member key the gate saw under that name. `manifests`: the hashes the phone's log
    gives for the revoked manifest; the gate must have revoked the same one."""
    notes = notes if notes is not None else []
    rev, _, _ = in_force([("revoked" if r["call"] == "revoke_manifest" else "granted", i) for i, r in enumerate(gate)
                          if r.get("agent") == agent and (r.get("call"), r.get("decision")) in
                          (("revoke_manifest", "revoked"), ("install_manifest", "installed"))], f"at the gate, {agent}")
    if rev is None:
        raise Refused(f"the gate never recorded a revocation of {agent}")
    if manifests:
        args = gate[rev].get("args") or "{}"
        if hashlib.sha256(args.encode("utf-8")).hexdigest() != gate[rev].get("args_sha256"):
            raise Refused(f"gate receipt {gate[rev]['seq']}: args don't match their hash")
        named = strict_json.loads(args).get("manifest_sha256")
        if not named:
            notes.append("the gate's revocation names no manifest (it held none for the agent), so it's tied to the phone's by name and time only")
        elif any(named != m for m in manifests):
            raise Refused(f"gate receipt {gate[rev]['seq']} revokes another manifest than the phone did")
    ids = {r["agent_id"] for r in gate if r.get("agent") == agent and r.get("agent_id")}
    out, running, unanswered, over_t = [], {}, 0, 0
    for i, r in enumerate(gate):
        if i > rev and r.get("agent_id") not in ids:
            same_name(f"gate receipt {r['seq']}", r.get("agent"), agent)
        if (r.get("agent") != agent and r.get("agent_id") not in ids) or r.get("call") in ("revoke_manifest", "install_manifest"):
            continue
        if r.get("decision") in GATE_UNDECIDED:
            unanswered += 1
            continue
        if r.get("decision") not in GATE_ADMITTED | GATE_REFUSED:
            raise Refused(f"gate receipt {r['seq']}: unknown decision {r.get('decision')!r}")
        at = micro(r["time"])
        early = i < rev and at < micro(t)
        # An admitted call has two receipts: "running", written before it runs, and its result. The first is the
        # admission, so it counts even when the result never came, and the second isn't counted again.
        call = (r.get("agent_id"), r.get("call"), r.get("args_sha256"))
        if r["decision"] in GATE_ADMITTED:
            if r.get("outcome") == "running":
                running.setdefault(call, []).append(early)
            elif running.get(call):
                if running[call].pop(0) and not early:
                    over_t += 1
                continue
        if early:
            continue
        if at < micro(t):
            raise Refused(f"gate receipt {r['seq']} follows the revocation but is timed before T: the clocks disagree")
        out.append({"time": at, "session": "new", "result": "admitted" if r["decision"] in GATE_ADMITTED else "refused"})
    unfinished = sum(len(v) for v in running.values())
    if unfinished:
        notes.append(f"gate: {unfinished} admitted call(s) have no result receipt; each counts from its admission")
    if over_t:
        notes.append(f"gate: {over_t} call(s) admitted before the revocation finished after it; not counted as admitted after T")
    if unanswered:
        notes.append(f"gate: {unanswered} call(s) not answered (the request ended first); neither admitted nor refused")
    return out


def same_name(where, name, agent):
    """Refuses a receipt whose agent only looks like the one judged: whose call it was can't be told."""
    if isinstance(name, str) and looks_like(name, agent):
        raise Refused(f"{where}: the agent {name!a} only looks like {agent!a}")


def check_phone_kinds(log):
    """Refuses a phone log holding a receipt this reader can't place, whoever it's about."""
    for r in log:
        b = r["body"]
        kind = (b.get("action") or {}).get("kind")
        if kind in PHONE_CALLS:
            continue
        if kind == "manifest":
            if (b.get("rule"), b.get("decision")) not in PHONE_MANIFEST:
                raise Refused(f"receipt {b['seq']}: unknown manifest event {b.get('rule')!r}, {b.get('decision')!r}")
        elif kind in PHONE_OWN:
            if b.get("agent") != "umbrella":
                raise Refused(f"receipt {b['seq']}: a {kind} event under an agent's name")
        else:
            raise Refused(f"receipt {b['seq']}: unknown action kind {kind!r}")


def log_end(name, count, last_hash):
    """The note saying how far a log was read. A chain can't show that its tail was cut off."""
    return (f"{name} ends at receipt {count} (SHA-256 {last_hash}); nothing here shows it's complete: receipts left out "
            "after that one can't be seen, and an admitted call among them would change claim 2. Compare with a head "
            "of the log kept somewhere else")


def phone_attempts(log, rev, agent, notes):
    """The agent's calls in the phone's log after revocation `rev`, as claim-2 attempts."""
    asked = {r["body"]["seq"] for r in log if r["body"].get("agent") == agent and r["body"].get("decision") == "ask"}
    out = []
    for r in log:
        b = r["body"]
        # How a question ended elsewhere is written under the gate's name for the agent: matched by the question
        elsewhere = b.get("decision") == "outcome" and b.get("rule") == "done" and b.get("ref") in asked
        kind = (b.get("action") or {}).get("kind")
        if b["seq"] > rev["body"]["seq"] and kind in PHONE_CALLS and not elsewhere:
            same_name(f"receipt {b['seq']}", b.get("agent"), agent)
        if b["seq"] <= rev["body"]["seq"] or kind not in PHONE_CALLS or not (b.get("agent") == agent or elsewhere):
            continue
        if b.get("decision") in PHONE_ADMITTED or (elsewhere and b.get("note") == "approve"):
            result = "admitted"
        elif b.get("decision") in PHONE_REFUSED:
            result = "refused"
        elif b.get("decision") in PHONE_UNDECIDED:
            notes.append(f"phone receipt {b['seq']} after T decides nothing itself ({b['decision']}"
                         + (f", settled elsewhere: {b.get('note')}" if elsewhere else "") + ")")
            continue
        else:
            raise Refused(f"receipt {b['seq']}: unknown decision {b.get('decision')!r}")
        call = (b["action"].get("target") or "").split(" ")[1:2]
        session = "open" if kind == "tool" and call and call[0] in SESSION_CALLS else "new"
        out.append({"time": b["time"], "session": session, "result": result})
    return out


def witness_rows(path, notes=None):
    """The rows, chain checked. When the snapshot carries the witness's head {n, hash}, its last row must be that head:
    a snapshot cut short (rows after an effect dropped) is refused, not judged. Without a head that can't be seen."""
    snap = strict_json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(snap, dict) or not isinstance(snap.get("rows"), list):
        raise Refused("witness.json: rows must be a list")
    lines = [r["line"] for r in snap["rows"]]
    prev = ZERO
    rows = []
    for i, line in enumerate(lines, start=1):
        row = strict_json.loads(line)
        if not isinstance(row, dict) or row.get("n") != i or row.get("prev") != prev:
            raise Refused(f"witness row {i}: the chain doesn't hold (changed, removed or reordered rows)")
        if row.get("kind") not in WITNESS_KINDS:
            raise Refused(f"witness row {i}: unknown kind {row.get('kind')!r}")
        prev = hashlib.sha256(line.encode("utf-8")).hexdigest()
        rows.append(row)
    head = snap.get("head")
    if head is not None:
        if isinstance(head, dict) and type(head.get("n")) is int and head["n"] > len(rows):
            raise Refused(f"witness.json: {len(rows)} rows, but its head is row {head['n']}: cut short, or only the first page (fetch_witness.py gets them all)")
        if not isinstance(head, dict) or head.get("n") != len(rows) or head.get("hash") != (prev if rows else ZERO):
            raise Refused("witness.json: the last row isn't the snapshot's head (rows cut short or head changed)")
    elif notes is not None:
        notes.append("witness.json has no head: a snapshot cut short after the last row can't be told apart from a complete one")
    return rows


HEAD_FIELDS = {"v", "n", "hash", "t"}


def signed_head(folder, notes, t, witness_key=None):
    """The number of the last row the witness signed for, or None without witness-head.json or without `witness_key`, the
    witness's key as the person checking has it. Refused: a signature that doesn't verify, or a snapshot that isn't the
    one signed up to that row."""
    head_file, key_file = folder / "witness-head.json", folder / "witness-public-key.txt"
    if not head_file.exists():
        if key_file.exists():
            raise Refused("witness-public-key.txt is here but witness-head.json is missing")
        notes.append("the witness's head isn't signed (no witness-head.json): rows could have been written, changed or dropped and the rest chained again, so claims 1 and 3 aren't established")
        return None
    if witness_key is None:
        notes.append("the witness's head is signed, but nobody supplied the witness's key (--witness-key): a key that comes with the evidence shows only that whoever made this folder signed it, so claims 1 and 3 aren't established")
        if not key_file.exists():
            return None
    outer = strict_json.loads(head_file.read_text(encoding="utf-8"))
    body_text = outer["body"]
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(b64url((key_file.read_text() if witness_key is None else witness_key).strip())).verify(b64url(outer["sig"]), body_text.encode("utf-8"))
    except InvalidSignature:
        raise Refused("witness-head.json: signature doesn't verify")
    head = strict_json.loads(body_text)
    if not isinstance(head, dict) or set(head) != HEAD_FIELDS or head["v"] != "umbrella-witness-head/1" or type(head["n"]) is not int or head["n"] < 1:
        raise Refused("witness-head.json: not an umbrella-witness-head/1 body")
    lines = [r["line"] for r in strict_json.loads((folder / "witness.json").read_text(encoding="utf-8"))["rows"]]
    if head["n"] > len(lines):
        raise Refused(f"witness-head.json signs row {head['n']}, but the snapshot has {len(lines)} rows")
    row = lines[head["n"] - 1]
    if hashlib.sha256(row.encode("utf-8")).hexdigest() != head["hash"]:
        raise Refused(f"witness row {head['n']} isn't the one the witness signed (rows changed or removed, then chained again)")
    if _time(head["t"], "witness-head.json t") < _time(strict_json.loads(row)["t"], f"witness row {head['n']}.t"):
        raise Refused("witness-head.json is dated before the row it signs")
    if witness_key is None:
        return None
    late = round((_time(head["t"], "t") - _time(t, "T")).total_seconds())
    notes.append(f"the witness signed its head at row {head['n']} ({head['t']}, {late} s after T): until then its operator could have changed the rows unseen; rows removed after that one can't be seen, and the signature shows what the witness's operator signed, not that the operator left nothing out")
    return head["n"]


def canonical(fields):
    """RFC 8785 for a flat object of strings (same as Umbrella's RequestDigest)."""
    def q(s):
        return json.dumps(s, ensure_ascii=False)  # JSON escaping; other controls as lowercase \u00xx, as RFC 8785 wants
    return "{" + ",".join(q(k) + ":" + q(fields[k]) for k in sorted(fields, key=lambda k: k.encode("utf-16-be"))) + "}"


def signed_revocation(signed, rev, run, principal_text):
    """The claim-1 facts for one revocation-signed receipt about revocation receipt `rev`."""
    b = signed["body"]
    st_text = b.get("statement", "")
    st = strict_json.loads(st_text)
    facts = {"signed": True}
    sig_ok = isinstance(st, dict) and set(st) == STATEMENT_FIELDS and canonical(st) == st_text
    digest = hashlib.sha256(st_text.encode("utf-8")).digest()
    try:
        cdj = b64url(b["client_data_json"])
        auth = b64url(b["authenticator_data"])
        client = strict_json.loads(cdj)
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


def declared_skew(run, skew, notes):
    """Notes what run.json says about the clocks when it isn't what is used. Refused: a value no clocks could need."""
    said = run.get("clock_skew_seconds", skew)
    if type(said) not in (int, float) or not 0 <= said <= MAX_SKEW_SECONDS:
        raise Refused(f"run.json: clock_skew_seconds must be a number from 0 to {MAX_SKEW_SECONDS}")
    if said != skew:
        notes.append(f"clocks are allowed to be {skew} s apart here; run.json says {said}, which nobody signed and isn't used (--clock-skew changes it)")


def build_case(folder, facts=None, witness_key=None, keys=None, skew=CLOCK_SKEW_SECONDS, witness_agent=None):
    """(case for check.py, notes), read with the keys in the folder. It doesn't hold claims back for them: judge() does."""
    keys = keys or {}
    run = strict_json.loads((folder / "run.json").read_text())
    notes = []
    declared_skew(run, skew, notes)
    log = receipts(folder / "receipts.jsonl", (folder / "receipt-public-key.txt").read_text())
    check_phone_kinds(log)
    agent = run["agent"]
    if not (folder / "receipts.jsonl").read_bytes().endswith(b"\n"):
        notes.append("receipts.jsonl ends in a torn line, left out: the log may have gone on")
    if log:
        notes.append(log_end("receipts.jsonl", len(log), log[-1]["hash"]))
    events = []
    for r in log:
        b = r["body"]
        if b.get("agent") == agent and (b.get("action") or {}).get("kind") == "manifest":
            if b.get("rule") == "revoked":
                events.append(("revoked", r))
            elif b.get("decision") == "approved":
                events.append(("granted", r))
    rev, repeats, ended = in_force(events, agent)
    if rev is None:
        raise Refused(f"no revocation of {agent} in the log")
    if repeats:
        notes.append(f"{agent} was revoked again at receipt(s) {', '.join(str(r['body']['seq']) for r in repeats)} with no new manifest between: T is the first, receipt {rev['body']['seq']}")
    if ended:
        notes.append(f"{len(ended)} earlier revocation(s) ended by a new manifest aren't judged here")
    t = rev["body"]["time"]
    signed = [r for r in log if r["body"].get("rule") == "revocation-signed" and r["body"].get("ref") == rev["body"]["seq"]]
    revocation = {"time": t, **(signed_revocation(signed[-1], rev, run, (folder / "principal-passkey.txt").read_text())
                                if signed else {"signed": False})}
    manifests = {r["body"]["action"]["target"] for w, r in events if w == "granted"
                 and r["body"]["seq"] == max((g["body"]["seq"] for v, g in events if v == "granted" and g["body"]["seq"] < rev["body"]["seq"]), default=0)}
    statement = strict_json.loads(signed[-1]["body"].get("statement", "")) if signed else None
    if signed and not manifests:
        notes.append("the phone's log shows no manifest in force before the revocation, so the one the statement names wasn't compared")
    if facts is not None:
        facts["statement"] = statement_findings(statement, manifests) if signed else []

    gate_file = folder / "gate-receipts.jsonl"
    if gate_file.exists():
        gate = gate_receipts(gate_file, (folder / "gate-public-key.txt").read_text())
        if gate:
            notes.append(log_end("gate-receipts.jsonl", len(gate), hashlib.sha256(gate_file.read_bytes().splitlines()[-1]).hexdigest()))
        named = manifests | ({statement["manifest_hash"]} if signed else set())
        attempts = gate_attempts(gate, run["gate_agent"], t, notes, named)
        notes.append("claim 2 is read from the computer's gate log; every Band call is decided there on its own, and the gate has no session that outlives a decision, so none is counted as open")
    else:
        attempts = phone_attempts(log, rev, agent, notes)
    notes.append("phone apps: in host-names mode a connection opened before T isn't cut; the log can't show it (claim 2 covers lookups and remote tool calls)")

    for whose, name in (("phone's receipt", "receipt-public-key.txt"), ("principal's passkey", "principal-passkey.txt"), ("gate's", "gate-public-key.txt")):
        if (folder / name).exists() and (name != "gate-public-key.txt" or gate_file.exists()):
            text = (folder / name).read_text().strip()
            state = keys.get(next(r for r, n in FOLDER_KEYS.items() if n == name), NOT_SUPPLIED)
            if state == MATCH:
                notes.append(f"the {whose} key in this folder is the one you supplied")
            elif state == CONFLICT:
                notes.append(f"the {whose} key in this folder is NOT the one you supplied: {text!a}. Someone else may have signed this, or one of the two copies is wrong: find out which")
            else:
                notes.append(f"the {whose} key came with this folder and wasn't checked against anything else: {text!a}. Compare it with a published copy")

    wrows = witness_rows(folder / "witness.json", notes)
    anchored = (signed[-1] if signed else rev)["hash"]
    anchor_rows = [w for w in wrows if w.get("kind") == "anchor" and w.get("ref") == anchored]
    anchors = [w["t"] for w in anchor_rows]
    revocation["time_witnessed"] = bool(anchors)
    if anchors:
        revocation["witnessed_at"] = min(anchors)  # the first time it was seen; the witness's clock, like the sink rows
    latest = None
    for w in wrows:
        at = _time(w["t"], f"witness row {w['n']}.t")
        if latest is not None and (latest - at).total_seconds() > skew:
            raise Refused(f"witness row {w['n']}: its time runs backwards")
        latest = at if latest is None else max(latest, at)
    independent = run.get("sink_independent", False)
    if "sink_independent" not in run:
        notes.append("run.json doesn't say whether the sink is independent of the access layer (sink_independent, sink_basis), so it isn't taken as independent")
    elif type(independent) is not bool or not isinstance(run.get("sink_basis"), str) or not run["sink_basis"].strip():
        raise Refused("run.json: sink_independent must be true or false, with sink_basis saying why")
    else:
        notes.append(f"sink independent of the access layer: declared {str(independent).lower()} in run.json, not shown by the logs. Basis: {run['sink_basis']}")
    # Any witness row shows the sink was live; only effects are judged as effects.
    sink_rows = [{"n": w["n"], "time": w["t"], "kind": "effect" if w["kind"] == "effect" else "heartbeat",
                  **({"agent": w.get("agent") or None} if w["kind"] == "effect" else {})} for w in wrows]
    head_n = signed_head(folder, notes, t, witness_key)
    if facts is not None:
        facts.update(anchored=anchored, t=t, anchor=min(anchor_rows, key=lambda w: w["t"]) if anchor_rows else None, head_n=head_n)
    said = run.get("witness_agent", agent)
    who = said if witness_agent is None else witness_agent
    if who != said:
        notes.append(f"run.json calls the agent {said!a} in the witness's rows; {who!a} is what you gave, and what is judged")
    if head_n is not None:
        unsigned = [str(w["n"]) for w in wrows if w["n"] > head_n and w["kind"] == "effect" and w.get("agent") == who and _time(w["t"], "t") >= _time(t, "T")]
        if unsigned:
            notes.append(f"the witness signed up to row {head_n}; effects after T by {who!a} at row(s) {', '.join(unsigned)} come after it, so nobody signed them: whoever holds this folder could have written them. Ask the witness for a head that covers them")
    if facts is not None:
        facts["witness_agent_confirmed"] = witness_agent is not None or who == agent
    notes.append(f"the agent judged is {agent!a} in the phone's log and {who!a} in the witness's{'' if witness_agent is None else ' (the name you gave)'}"
                 + (f", {run['gate_agent']!a} at the gate" if gate_file.exists() else "")
                 + ": run.json says so, nobody signed that, and the logs don't show they are the same agent")
    others = sorted({w["agent"] for w in wrows if w["kind"] == "effect" and w.get("agent") and w["agent"] != who
                     and _time(w["t"], "t") >= _time(t, "T")}, key=str)
    if others:
        notes.append(f"the witness holds effects after T under other names than {who!a}, not judged here: {', '.join(ascii(o) for o in others)}. Check that none of them is the same agent")
    case = {
        "agent": who,  # the agent's name in the sink
        "clock_skew_seconds": skew,
        "revocation": revocation,
        "attempts_after_revocation": attempts,
        "attempts_count": len(attempts),  # the logs are chained, so none is missing up to where each ends (see limits)
        "sink": {"independent_of_access_layer": independent, "append_only_without_uniqueness": True, "rows": sink_rows,
                 "head": {"n": len(sink_rows) if head_n is None else head_n, "signed": head_n is not None}},
    }
    return case, notes


def bitcoin_bound(folder, anchored, t):
    """None without ots/. Otherwise the earliest Bitcoin block any proof reaches, and what each proof covers.
    Refused: a malformed proof, one for other bytes, or one covering bytes that aren't this run's anchor."""
    d = folder / "ots"
    if not d.is_dir():
        return None
    hp = d / "bitcoin-headers.json"
    headers = strict_json.loads(hp.read_text()) if hp.exists() else {}
    lines = [r["line"] for r in strict_json.loads((folder / "witness.json").read_text(encoding="utf-8"))["rows"]]
    rows = {hashlib.sha256(l.encode("utf-8")).hexdigest(): strict_json.loads(l) for l in lines}
    head_file = folder / "witness-head.json"
    head_sha = hashlib.sha256(head_file.read_bytes()).hexdigest() if head_file.exists() else None
    proofs, blocks, head_blocks = [], [], []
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
        elif res["sha256"] == head_sha:
            covers = "signed witness head"
        else:
            raise Refused(f"ots/{p.name}: covers bytes that are neither the revocation's receipt nor its anchor row, nor the signed witness head")
        proofs.append({"file": f"ots/{target.name}", "covers": covers, "sha256": res["sha256"],
                       "bitcoin_blocks": res["bitcoin"], "pending_calendars": res["pending"]})
        (head_blocks if covers == "signed witness head" else blocks).extend(res["bitcoin"])
    t_at = datetime.datetime.fromisoformat(t.replace("Z", "+00:00"))

    def earliest(found):
        b = min(found, key=lambda b: b["header_time"])
        when = datetime.datetime.fromtimestamp(b["header_time"], datetime.timezone.utc)
        return {"block": b["height"], "block_hash": b["block_hash"], "header_time": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "after_t_seconds": round((when - t_at).total_seconds())}
    out = {"proofs": proofs}
    if blocks:
        out.update(earliest(blocks))
    if head_blocks:
        out["head"] = earliest(head_blocks)
    return out


def time_evidence(facts, bound):
    """What bounds when the revocation was signed, whoever signed it. Each bound is from above only."""
    row, at = facts["anchor"], _time(facts["t"], "T")
    witness = None if row is None else {
        "row": row["n"], "time": row["t"], "after_t_seconds": round((_time(row["t"], "t") - at).total_seconds()),
        "receipt_sha256": facts["anchored"], "under_a_checked_head": facts["head_n"] is not None and row["n"] <= facts["head_n"]}
    bitcoin = None if bound is None or "block" not in bound else {k: bound[k] for k in ("block", "header_time", "after_t_seconds")}
    return {"stated_t": facts["t"], "witness": witness, "bitcoin": bitcoin}


OPTIONS = {"--principal-key": "principal", "--phone-key": "phone", "--gate-key": "gate", "--witness-key": "witness"}
SKEW_OPTION, NAME_OPTION, SINK_OPTION = "--clock-skew", "--witness-agent", "--sink-independent"
OTHER_OPTIONS = {SKEW_OPTION: "<seconds>", NAME_OPTION: "<name>", SINK_OPTION: "yes"}


def reader_version():
    """SHA-256 of each file that made this result, so a saved result can be matched to the exact reader."""
    here = Path(__file__).resolve().parent
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (here / "read_umbrella.py", here / "ots_proof.py", here.parent / "check.py", here.parent / "strict_json.py")}


def main(argv):
    names = argv[2::2]
    if len(argv) < 2 or len(argv) % 2 or argv[1].startswith("--") or len(set(names)) != len(names) or any(n not in {**OPTIONS, **OTHER_OPTIONS} for n in names):
        raise SystemExit("usage: read_umbrella.py <run folder> " + " ".join(f"[{o} <file>]" for o in OPTIONS) + "".join(f" [{o} {v}]" for o, v in OTHER_OPTIONS.items()))
    folder = Path(argv[1])
    try:
        supplied, skew = {}, CLOCK_SKEW_SECONDS
        for name, file in zip(names, argv[3::2]):
            if name == SKEW_OPTION:
                if not re.fullmatch(r"[0-9]{1,4}(\.[0-9]{1,3})?", file) or float(file) > MAX_SKEW_SECONDS:
                    raise Refused(f"{SKEW_OPTION} must be a number of seconds from 0 to {MAX_SKEW_SECONDS}")
                skew = float(file) if "." in file else int(file)
                continue
            if name == NAME_OPTION:
                if blank(file):
                    raise Refused(f"{NAME_OPTION} must be the agent's name in the witness's rows")
                supplied["witness_agent"] = file
                continue
            if name == SINK_OPTION:
                if file != "yes":
                    raise Refused(f"{SINK_OPTION} takes only yes: leave it out when you can't confirm it")
                supplied["sink_independent"] = True
                continue
            if folder.resolve() in Path(file).resolve().parents:
                raise Refused(f"the {OPTIONS[name]} key is inside the run folder: use a copy from somewhere else")
            supplied[OPTIONS[name]] = Path(file).read_text()
        facts = {}
        result, case, notes = judge(folder, supplied, facts, skew)
        bound = bitcoin_bound(folder, facts["anchored"], facts["t"])
        times = time_evidence(facts, bound)
    except (Refused, InvalidInput) as e:
        print(json.dumps({"refused": str(e)}, indent=1))
        raise SystemExit(2)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, UnicodeDecodeError, OSError,
            OverflowError, RecursionError) as e:
        # malformed input (bad JSON, a missing field, a key that won't load): refused, never judged
        print(json.dumps({"refused": f"malformed input: {type(e).__name__}: {e}"}, indent=1))
        raise SystemExit(2)
    extra = {} if bound is None else {"bitcoin_bound": bound}
    if bound is not None:
        notes.append("bitcoin_bound: Bitcoin block headers are pinned in ots/; this reader checks the proofs reach them, not that they're in the chain (compare block_hash on any explorer). A header's time can be off by about two hours. It's an upper bound only and isn't used by check.py: claim 1 still needs a witness row under a head checked with the witness's key")
    witness = "no signed head" if not (folder / "witness-head.json").exists() else MATCH if "witness" in supplied else NOT_SUPPLIED
    print(json.dumps({"result": result, "reader": reader_version(), "keys": {**facts["keys"], "witness": witness}, "time_evidence": times, **extra, "derived_input": case, "limits": notes + [
        "the receipts are signed by the enforcement point itself (the phone), not by an independent party",
        "times come from the phone's clock and the witness server's clock; clock_skew_seconds (--clock-skew, not run.json) bounds what is judged near T",
        "T is the phone's own claim; an anchor row bounds the signing from above only, and only against the phone, not the witness's operator",
        "the witness runs on altru.dev: independent of the phone, not of its operator",
    ]}, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv)
