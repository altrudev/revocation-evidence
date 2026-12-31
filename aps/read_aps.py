#!/usr/bin/env python3
# Copyright (c) 2026 Tymofii Pidlisnyi. MIT licence: see ../LICENSE.
"""Reads Agent Passport System (APS) delegation revocations into the claim 1 facts check.py judges.

An APS revocation names one delegation, not an agent, so the case names the delegation too. The input is a JSON object:
  delegation   the signed delegation record
  artifacts    the revocation records found for it, in any order
The two public keys (Ed25519, hex) come from the person checking, never from the input: the principal who signed the
delegation, and the agent it was given to. A delegation with a bad signature, or one between other keys, is refused.

What APS records settle: who signed, whether that was the delegator, and which delegation is named. They carry no log
position, no validity window for the key and no outside record of when they were signed. So the reader never reports the
time as fitting (null, or false when revokedAt is before the delegation existed) and never as witnessed, and claim 1
isn't established from APS records alone. They say nothing about claims 2 and 3 either: neither is printed.

An artifact that isn't a delegation revocation is listed under not_read with the reason, never judged.
Needs `cryptography`. Run: python3 -I read_aps.py <input.json> --principal-key <hex> --agent-key <hex>
Exit 0 when the input could be read, whatever the result, and 2 when it is refused.
"""
import argparse, json, sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import strict_json  # noqa: E402
from check import NOT_ESTABLISHED, InvalidInput, _time, assess  # noqa: E402

REVOCATION_FIELDS = ("revocationId", "delegationId", "revokedBy", "revokedAt", "signature")
DELEGATION_FIELDS = ("delegationId", "delegatedBy", "delegatedTo", "createdAt", "signature")


class Refused(ValueError):
    """The input can't be read as APS evidence. Never a pass."""


def canonical(value):
    """RFC 8785 for the values these records hold. Numbers other than whole ones and names outside ASCII are refused,
    because Python writes or sorts them differently."""
    def plain(v):
        if isinstance(v, dict):
            return all(k.isascii() and plain(x) for k, x in v.items())
        if isinstance(v, list):
            return all(map(plain, v))
        return v is None or type(v) in (str, bool) or (type(v) is int and abs(v) < 2 ** 53)
    if not plain(value):
        raise Refused("a record holds a value this reader can't put in canonical form")
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        raise Refused("a record holds text that isn't valid Unicode")


def key(text, whose):
    try:
        raw = bytes.fromhex(text)
        if len(raw) != 32 or raw.hex() != text:
            raise ValueError
        return Ed25519PublicKey.from_public_bytes(raw)
    except (ValueError, TypeError):
        raise Refused(f"the {whose} key must be 32 bytes in lowercase hex")


def signed_by(record, key_text):
    """Whether the record, without its signature, was signed with this key."""
    body = canonical({k: v for k, v in record.items() if k != "signature"})
    try:
        key(key_text, "signer's").verify(bytes.fromhex(record["signature"]), body)
        return True
    except (InvalidSignature, ValueError):
        return False


def fields(record, names):
    return isinstance(record, dict) and all(isinstance(record.get(n), str) for n in names)


def read(source, principal_key, agent_key):
    """{"facts": [...], "not_read": [...], "revocation_issued": ...} for one delegation."""
    key(principal_key, "principal's"), key(agent_key, "agent's")
    if not isinstance(source, dict) or not isinstance(source.get("artifacts"), list) or not fields(source.get("delegation"), DELEGATION_FIELDS):
        raise Refused("the input needs a delegation record and a list of artifacts")
    delegation = source["delegation"]
    if delegation["delegatedBy"] != principal_key:
        raise Refused("the delegation isn't from the principal's key")
    if delegation["delegatedTo"] != agent_key:
        raise Refused("the delegation isn't to the agent's key")
    if not signed_by(delegation, principal_key):
        raise Refused("the delegation's signature doesn't verify")
    try:
        created = _time(delegation["createdAt"], "delegation.createdAt")
    except InvalidInput as e:
        raise Refused(str(e))

    facts, not_read = [], []
    for i, a in enumerate(source["artifacts"]):
        if not fields(a, REVOCATION_FIELDS):
            not_read.append({"artifact": i, "why": "not a delegation revocation record"})
            continue
        try:
            revoked = _time(a["revokedAt"], "revokedAt")
            valid = signed_by(a, a["revokedBy"])
        except (InvalidInput, Refused) as e:
            not_read.append({"artifact": i, "why": str(e)})
            continue
        named = a["delegationId"] == delegation["delegationId"]
        facts.append({"time": a["revokedAt"], "signed": True, "signature_valid": valid,
                      "signer_is_principal": a["revokedBy"] == principal_key,
                      # The record names only a delegation, and this one was given to the agent. Who another one was
                      # given to isn't known here: names_delegation keeps such a record from counting.
                      "names_agent": True, "names_delegation": named,
                      "time_fits_chain_and_key": False if named and revoked < created else None, "time_witnessed": False})
    if facts:
        case = {"agent": agent_key, "delegation": delegation["delegationId"], "clock_skew_seconds": 0,
                "revocations": facts, "revocations_count": len(facts), "attempts_after_revocation": [], "attempts_count": 0,
                "sink": {"independent_of_access_layer": False, "append_only_without_uniqueness": False, "rows": [],
                         "head": {"n": 0, "signed": False}}}
        claim = assess(case)["revocation_issued"]
    else:
        claim = {"status": NOT_ESTABLISHED, "findings": ["no_revocation_record"]}
    return {"delegation": delegation["delegationId"], "facts": facts, "not_read": not_read, "revocation_issued": claim}


def main():
    p = argparse.ArgumentParser(description="Read APS delegation revocations into claim 1 of check.py.")
    p.add_argument("input", type=Path)
    p.add_argument("--principal-key", required=True)
    p.add_argument("--agent-key", required=True)
    a = p.parse_args()
    try:
        print(json.dumps(read(strict_json.loads(a.input.read_text(encoding="utf-8")), a.principal_key, a.agent_key), indent=1))
    except (OSError, ValueError, RecursionError) as e:
        print(f"refused: {e}", file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
