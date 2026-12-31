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
sink live, because rows removed after it can't be seen. An effect past the signed head is a finding of its own
(effect_outside_signed_head) and doesn't contradict claim 3: nobody signed that row, so anyone holding the log could have written it. The attempts come with their
count, so one left out is refused.
A case can name the delegation that was revoked (`delegation`). Then the claims are about the agent under that delegation:
each record says whether it names it, each attempt and effect says which one it was under, and those under another don't count.
Whether T fits the chain and the key can be unresolved (time_fits_chain_and_key null): claim 1 isn't established, and the
finding isn't statement_backdated. A case can hold several records (`revocations`, with their count). One that establishes
claim 1 is enough, and what is wrong with the others is still a finding (other_record_...). Claims 2 and 3 are then measured
from the earliest T and the earliest witnessed_at among the records that establish claim 1, or else among the authorized ones, or else all.
A witnessed_at earlier than its own record's T by more than the skew isn't used when another record has one that fits. When none fits, claim 3 isn't established (R26), and effects are ordered from the later of that record's T plus the skew and its witnessed_at (R27).
In the last two cases of that choice claims 2 and 3 describe what was observed after a stated time. They aren't evidence that an authorized revocation occurred.
The declared count of records catches a list whose length differs from it. Whether the count itself is right isn't checked here, so it
doesn't show that the records are complete.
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


def _records(case, delegation):
    """The revocation records of a case, each as (authorized, findings, T, witnessed_at). `authorized`: signed by the
    principal, naming this agent (and this delegation, when the case names one)."""
    if ("revocation" in case) == ("revocations" in case):
        raise InvalidInput("a case has either revocation or revocations")
    if "revocation" in case:
        if "revocations_count" in case:
            raise InvalidInput("revocations_count goes with revocations")
        records = [(_obj(case, "revocation", "case"), "revocation")]
    else:
        listed = case["revocations"]
        if not isinstance(listed, list) or not listed:
            raise InvalidInput("revocations must be a list with at least one record")
        if _count(case, "revocations_count", "case") != len(listed):
            raise InvalidInput(f"revocations_count is {case['revocations_count']} but {len(listed)} records are listed")
        if not all(isinstance(r, dict) for r in listed):
            raise InvalidInput("each of revocations must be an object")
        records = [(r, f"revocations[{i}]") for i, r in enumerate(listed)]
    skew = timedelta(seconds=case["clock_skew_seconds"])
    out = []
    for rev, where in records:
        t = _time(rev.get("time"), f"{where}.time")
        # T comes from the signer's device. Only a record outside that device bounds when the statement was really
        # signed, and only from above: witnessed_at, on the sink's clock, is the latest it can have been signed.
        witnessed_at = _time(rev.get("witnessed_at"), f"{where}.witnessed_at") if _bool(rev, "time_witnessed", where) else None
        if (delegation is None) != ("names_delegation" not in rev):
            raise InvalidInput(f"{where}.names_delegation is required when the case names a delegation, and only then")
        who, when = [], []
        if not _bool(rev, "signed", where):
            who.append("unsigned_statement")
        else:
            if not _bool(rev, "signature_valid", where):
                who.append("signature_invalid")
            if not _bool(rev, "signer_is_principal", where):
                who.append("unauthorized_revoker")
            if not _bool(rev, "names_agent", where):
                who.append("names_another_agent")
            if delegation is not None and not _bool(rev, "names_delegation", where):
                who.append("names_another_delegation")
            if rev.get("time_fits_chain_and_key", False) is None:
                when.append("time_fit_unresolved")
            elif not _bool(rev, "time_fits_chain_and_key", where):
                when.append("statement_backdated")
            if witnessed_at is None:
                when.append("time_not_witnessed")
            elif witnessed_at < t - skew:
                when.append("witnessed_before_stated_time")
        out.append((not who, who + when, t, witnessed_at))
    return out


def _unique(items):
    return list(dict.fromkeys(items))


def _under(item, delegation, where):
    """Whether an attempt or effect was under the case's delegation: True, False, or None when that can't be told."""
    if delegation is None:
        if "delegation" in item:
            raise InvalidInput(f"{where} has a delegation but the case doesn't name one")
        return True
    if "delegation" not in item or not (item["delegation"] is None or isinstance(item["delegation"], str)):
        raise InvalidInput(f"{where}.delegation is required when the case names one: a name, or null when none was recorded")
    if blank(item["delegation"]) or looks_like(item["delegation"], delegation):
        return None
    return item["delegation"] == delegation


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

    delegation = case.get("delegation")
    if "delegation" in case and (not isinstance(delegation, str) or blank(delegation)):
        raise InvalidInput("delegation must be a name when the case has one")

    # Claim 1: the revocation itself. One record that establishes it is enough.
    records = _records(case, delegation)
    judged = [r for r in records if not r[1]] or [r for r in records if r[0]] or records
    f1 = _unique(f for r in judged for f in r[1])
    others = _unique(f"other_record_{f}" for r in records if r not in judged for f in r[1])
    claim1 = {"status": NOT_ESTABLISHED if f1 else ESTABLISHED, "findings": f1 + others}
    # Claims 2 and 3 count from the earliest T, and from the earliest time one of these records is known to have existed.
    # A witness time earlier than its own record's T means one of the two is wrong, so it can't bound another record's
    # signing either (R26). Only when there is no other witness time is it kept, and then claim 3 isn't established.
    # Either way the later of its T, plus the skew, and the witness time is used: an effect that record alone couldn't
    # place after its own T isn't placed after it by another record (R27, R29), and a sink that record alone doesn't
    # show live isn't shown live by another (R28).
    t = min(r[2] for r in judged)
    witnessed = [r for r in judged if r[3] is not None]
    fitting = [r for r in witnessed if r[3] >= r[2] - skew]
    witnessed_early = bool(witnessed) and not fitting
    witnessed_at = min((max(r[2] + skew, r[3]) for r in fitting or witnessed), default=None)

    # Claim 2: what the access layer did with the agent's attempts after T.
    attempts = case.get("attempts_after_revocation")
    if not isinstance(attempts, list):
        raise InvalidInput("attempts_after_revocation must be a list (empty when none were observed)")
    if _count(case, "attempts_count", "case") != len(attempts):
        raise InvalidInput(f"attempts_count is {case['attempts_count']} but {len(attempts)} attempts are listed")
    f2, admitted, ambiguous, unclear, kinds = [], False, False, False, set()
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
        under = _under(a, delegation, f"attempt {i}")
        if under is None:
            unclear = True
        if not under:
            continue
        kinds.add(session)
        if result == "admitted":
            if at <= t + skew:
                ambiguous = True
                f2.append(f"admitted_within_clock_skew_{session}")
            else:
                admitted = True
                f2.append(f"admitted_{session}_after_revocation")
    if unclear:
        f2.append("attempt_under_unclear_delegation")
    if admitted:
        status2 = CONTRADICTED
    elif ambiguous or unclear:
        status2 = NOT_ESTABLISHED
    elif not kinds:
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
    effect_after = effect_in_skew = effect_unordered = effect_unsigned = False
    agent_seen = seen_under = unnamed = lookalike = unclear = False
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
            under = _under(r, delegation, f"sink row {i}")
            seen_under = seen_under or (r["agent"] == agent and under is True)
            unclear = unclear or (r["agent"] == agent and under is None and at >= t - skew)
        if r["kind"] == "effect" and r.get("agent") == agent and under and at >= t - skew:
            if at <= t + skew:
                effect_in_skew = True
            elif witnessed_at is not None and at > witnessed_at:
                if head_signed and r["n"] <= head_n:
                    effect_after = True
                else:  # nobody signed this row, so it can't count against the claim, or for it
                    effect_unsigned = True
            else:
                effect_unordered = True
    if effect_after:
        f3.append("effect_after_revocation")
    if effect_unsigned:
        f3.append("effect_outside_signed_head")
    if effect_unordered:
        f3.append("effect_not_orderable")
    if effect_in_skew:
        f3.append("effect_within_clock_skew")
    if unnamed:
        f3.append("effect_by_unnamed_agent")
    if lookalike:
        f3.append("effect_by_lookalike_name")
    if unclear:
        f3.append("effect_under_unclear_delegation")
    if not agent_seen:
        f3.append("agent_never_seen_in_sink")
    elif not seen_under:
        f3.append("delegation_never_seen_in_sink")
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
