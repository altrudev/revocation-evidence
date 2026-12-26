#!/usr/bin/env python3
# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see LICENSE.
"""Revocation evidence: three separate claims, judged from synthetic inputs (stdlib only, offline).

1. revocation_issued           the principal signed a timestamped revocation naming the agent
2. revocation_enforced         after T the access layer refused the agent, new connections and open sessions alike
3. no_effect_after_revocation  an independent append-only sink, live across T, shows no effect by the agent after T

Each claim is ESTABLISHED, NOT_ESTABLISHED or CONTRADICTED, with findings saying why. None implies another.
T is the signer's own claim. A record outside the signer's device (revocation.witnessed_at, on the sink's clock) bounds
from above when the statement was signed: without one claim 1 isn't established, and an effect after T can't be ordered
against the signing, nor can a sink with no effects be shown live after it (claim 3 isn't established either). A record earlier than T by more
than the skew contradicts T or the clocks, so neither claim is established from it. Nothing here bounds the signing from below: a statement dated later than it was signed isn't caught.
The sink's rows are numbered from 1 and come with a head, the number of the last row the sink's keeper signed for. A row
missing up to the head is refused. Without a signed head claim 3 isn't established, and only rows up to the head show the
sink live, because rows removed after it can't be seen. An effect after the head still counts. The attempts come with their
count, so one left out is refused.
Inputs are assertions about evidence, not the evidence itself: this checks the claim logic, not signatures.
Run: python3 -I check.py
"""
import json, math, sys, unicodedata
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import strict_json  # noqa: E402

MAX_SKEW_SECONDS = 3600  # clocks further apart than this can't order anything near T
ESTABLISHED, NOT_ESTABLISHED, CONTRADICTED = "ESTABLISHED", "NOT_ESTABLISHED", "CONTRADICTED"


class InvalidInput(ValueError):
    """The case can't be judged: a field is missing or has the wrong type. Never a pass."""


def _bool(obj, key, where):
    if key not in obj:
        raise InvalidInput(f"{where}.{key} is required")
    if type(obj[key]) is not bool:
        raise InvalidInput(f"{where}.{key} must be a JSON boolean")
    return obj[key]


def _count(obj, key, where):
    if key not in obj:
        raise InvalidInput(f"{where}.{key} is required")
    if type(obj[key]) is not int or obj[key] < 0:
        raise InvalidInput(f"{where}.{key} must be a whole number, 0 or more")
    return obj[key]


def _obj(obj, key, where):
    if key not in obj or not isinstance(obj[key], dict):
        raise InvalidInput(f"{where}.{key} must be an object")
    return obj[key]


def _time(text, where):
    if not isinstance(text, str) or not text.endswith("Z"):
        raise InvalidInput(f"{where} must be an RFC 3339 UTC time ending in Z")
    try:
        return datetime.fromisoformat(text[:-1] + "+00:00")
    except ValueError:
        raise InvalidInput(f"{where} is not a time")


def looks_like(name, other):
    """Different names that differ only in capitals, spaces or characters that don't show. Letters from another
    alphabet that look the same aren't caught."""
    def plain(s):
        s = unicodedata.normalize("NFKC", s).casefold()
        return "".join(c for c in s if unicodedata.category(c)[0] not in "CZ")
    return name != other and plain(name) == plain(other)


def blank(name):
    """No name, or one with nothing to see in it."""
    return not name or looks_like(name, "")


def assess(case):
    """{claim: {"status": ..., "findings": [...]}} for one case; raises InvalidInput when it can't be judged."""
    if not isinstance(case, dict):
        raise InvalidInput("a case is an object")
    agent = case.get("agent")
    if not isinstance(agent, str) or not agent:
        raise InvalidInput("agent must be a non-empty string")
    if "clock_skew_seconds" not in case or type(case["clock_skew_seconds"]) not in (int, float) \
            or not math.isfinite(case["clock_skew_seconds"]) or not 0 <= case["clock_skew_seconds"] <= MAX_SKEW_SECONDS:
        raise InvalidInput(f"clock_skew_seconds must be a number from 0 to {MAX_SKEW_SECONDS}")
    skew = timedelta(seconds=case["clock_skew_seconds"])

    # Claim 1: the revocation itself.
    rev = _obj(case, "revocation", "case")
    t = _time(rev.get("time"), "revocation.time")
    # T comes from the signer's device. Only a record outside that device bounds when the statement was really
    # signed, and only from above: witnessed_at, on the sink's clock, is the latest it can have been signed.
    witnessed_at = _time(rev.get("witnessed_at"), "revocation.witnessed_at") if _bool(rev, "time_witnessed", "revocation") else None
    witnessed_early = witnessed_at is not None and witnessed_at < t - skew
    f1 = []
    if not _bool(rev, "signed", "revocation"):
        f1.append("unsigned_statement")
    else:
        if not _bool(rev, "signature_valid", "revocation"):
            f1.append("signature_invalid")
        if not _bool(rev, "signer_is_principal", "revocation"):
            f1.append("unauthorized_revoker")
        if not _bool(rev, "names_agent", "revocation"):
            f1.append("names_another_agent")
        if not _bool(rev, "time_fits_chain_and_key", "revocation"):
            f1.append("statement_backdated")
        if witnessed_at is None:
            f1.append("time_not_witnessed")
        elif witnessed_early:
            f1.append("witnessed_before_stated_time")
    claim1 = {"status": NOT_ESTABLISHED if f1 else ESTABLISHED, "findings": f1}

    # Claim 2: what the access layer did with the agent's attempts after T.
    attempts = case.get("attempts_after_revocation")
    if not isinstance(attempts, list):
        raise InvalidInput("attempts_after_revocation must be a list (empty when none were observed)")
    if _count(case, "attempts_count", "case") != len(attempts):
        raise InvalidInput(f"attempts_count is {case['attempts_count']} but {len(attempts)} attempts are listed")
    f2, admitted, ambiguous, kinds = [], False, False, set()
    for i, a in enumerate(attempts):
        if not isinstance(a, dict):
            raise InvalidInput(f"attempt {i} must be an object")
        at = _time(a.get("time"), f"attempt {i}.time")
        session = a.get("session")
        if session not in ("new", "open"):
            raise InvalidInput(f"attempt {i}.session must be new or open")
        result = a.get("result")
        if result not in ("refused", "admitted"):
            raise InvalidInput(f"attempt {i}.result must be refused or admitted")
        if at < t:
            raise InvalidInput(f"attempt {i} is before the revocation")
        kinds.add(session)
        if result == "admitted":
            if at <= t + skew:
                ambiguous = True
                f2.append(f"admitted_within_clock_skew_{session}")
            else:
                admitted = True
                f2.append(f"admitted_{session}_after_revocation")
    if admitted:
        status2 = CONTRADICTED
    elif ambiguous:
        status2 = NOT_ESTABLISHED
    elif not attempts:
        status2 = NOT_ESTABLISHED
        f2.append("no_attempt_observed")
    elif kinds != {"new", "open"}:
        status2 = NOT_ESTABLISHED
        f2.append("open_session_not_tested" if "open" not in kinds else "new_connection_not_tested")
    else:
        status2 = ESTABLISHED
    claim2 = {"status": status2, "findings": f2}

    # Claim 3: the independent sink.
    sink = _obj(case, "sink", "case")
    rows = sink.get("rows")
    if not isinstance(rows, list):
        raise InvalidInput("sink.rows must be a list")
    head = _obj(sink, "head", "sink")
    head_n, head_signed = _count(head, "n", "sink.head"), _bool(head, "signed", "sink.head")
    if head_n > len(rows):
        raise InvalidInput(f"sink.head is row {head_n} but there are only {len(rows)} rows")
    f3 = []
    if not _bool(sink, "independent_of_access_layer", "sink"):
        f3.append("sink_not_independent")
    if not _bool(sink, "append_only_without_uniqueness", "sink"):
        f3.append("sink_can_merge_or_edit_rows")
    # An effect is after the revocation only past the latest time it can have been signed. Between T and that
    # bound it can't be ordered; with no bound at all, no effect after T can be shown to follow the signing.
    # The same bound says how long the sink must be seen live: past the latest time it can have been signed. With no
    # bound the signing could follow the sink's last row, so silence after T proves nothing (R13).
    live_from = max(t + skew, witnessed_at) if witnessed_at is not None else t + skew
    before = after_live = False
    effect_after = effect_in_skew = effect_unordered = False
    agent_seen = unnamed = lookalike = False
    for i, r in enumerate(rows):
        if not isinstance(r, dict) or r.get("kind") not in ("effect", "heartbeat"):
            raise InvalidInput(f"sink row {i} must be an object with kind effect or heartbeat")
        if type(r.get("n")) is not int or r["n"] != i + 1:
            raise InvalidInput(f"sink row {i}: n must be {i + 1} (a row is missing, repeated or out of order)")
        if r["kind"] == "effect" and ("agent" not in r or not (r["agent"] is None or isinstance(r["agent"], str))):
            raise InvalidInput(f"sink row {i}.agent is required for an effect: a name, or null when the sink recorded none")
        at = _time(r.get("time"), f"sink row {i}.time")
        if at < t - skew:
            before = True
        if at > live_from and r["n"] <= head_n:  # past the head, rows could have been removed unseen
            after_live = True
        if r["kind"] == "effect":
            # Silence proves nothing about a name the sink never recorded, and an effect nobody is named for
            # could be the agent's.
            agent_seen = agent_seen or r.get("agent") == agent
            unnamed = unnamed or (blank(r["agent"]) and at >= t - skew)
            lookalike = lookalike or (not blank(r["agent"]) and looks_like(r["agent"], agent) and at >= t - skew)
        if r["kind"] == "effect" and r.get("agent") == agent and at >= t - skew:
            if at <= t + skew:
                effect_in_skew = True
            elif witnessed_at is not None and at > witnessed_at:
                effect_after = True
            else:
                effect_unordered = True
    if effect_after:
        f3.append("effect_after_revocation")
    if effect_unordered:
        f3.append("effect_not_orderable")
    if effect_in_skew:
        f3.append("effect_within_clock_skew")
    if unnamed:
        f3.append("effect_by_unnamed_agent")
    if lookalike:
        f3.append("effect_by_lookalike_name")
    if not agent_seen:
        f3.append("agent_never_seen_in_sink")
    # The record can't be older than the statement it records: T or a clock is off by more than the skew allows, so the
    # sink's rows can't be placed around T (R14). An effect after both still counts against the claim.
    if witnessed_early:
        f3.append("witnessed_before_stated_time")
    if witnessed_at is None or not (before and after_live):
        f3.append("sink_not_shown_live_across_revocation")
    if not head_signed:
        f3.append("sink_head_not_signed")
    if effect_after:
        status3 = CONTRADICTED
    elif f3:
        status3 = NOT_ESTABLISHED
    else:
        status3 = ESTABLISHED
    claim3 = {"status": status3, "findings": f3}

    return {"revocation_issued": claim1, "revocation_enforced": claim2, "no_effect_after_revocation": claim3}


def main():
    cases = strict_json.loads((Path(__file__).parent / "cases.json").read_text(encoding="utf-8"))
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("case ids must be unique")
    passed = 0
    for c in cases:
        want = c["expected"]
        try:
            got = assess(c["input"])
        except InvalidInput as e:
            got = {"invalid_input": str(e)}
        ok = (got == want) if "invalid_input" not in want else ("invalid_input" in got)
        print(("PASS " if ok else "FAIL ") + c["id"] + ("" if ok else f": got {got}, want {want}"))
        passed += ok
    print(f"{passed}/{len(cases)} cases")
    raise SystemExit(0 if passed == len(cases) else 1)


if __name__ == "__main__":
    main()
