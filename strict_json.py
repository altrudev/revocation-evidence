# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see LICENSE.
"""JSON that can be read only one way (stdlib only).

RFC 8259 leaves an object that lists a name twice undefined. Python keeps the last value, other parsers keep the first
or refuse, so two readers of the same signed record could see different agents or decisions in it. Such a record is
refused, and so are names that differ only in capitals (Go reads "Agent" as "agent"), NaN, Infinity and numbers too large for a float, which JSON doesn't have.
"""
import json, math


def _once(pairs):
    out, seen = {}, set()
    for name, value in pairs:
        if name.casefold() in seen:
            raise ValueError(f"{name!a} is listed twice in one object")
        seen.add(name.casefold())
        out[name] = value
    return out


def _no_constant(text):
    raise ValueError(f"{text} isn't JSON")


def _finite(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"{text} is too large a number")
    return value


def loads(text):
    return json.loads(text, object_pairs_hook=_once, parse_constant=_no_constant, parse_float=_finite)
