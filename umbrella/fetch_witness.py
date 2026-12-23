#!/usr/bin/env python3
# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""Downloads every row of the witness into one snapshot for a run folder. Stdlib only.

The witness serves at most 1,000 rows a request, so one download is only its first page; `?after=N` gives the
rows after row N. This joins the pages. It judges nothing: read_umbrella.py checks the chain and the head.

Run: python3 -I fetch_witness.py <out witness.json> [witness URL]
"""
import json, sys, urllib.request
from pathlib import Path

WITNESS = "https://altru.dev/witness/"


def fetch(get):
    """All rows up to the first page's head. `get(after)` returns one page: {"rows": [...], "head": {...}}."""
    rows, page = [], get(0)
    head = page["head"]
    while len(rows) < head["n"]:
        if not page["rows"]:
            raise ValueError(f"the witness stopped at row {len(rows)} of {head['n']}")
        rows += page["rows"]
        if len(rows) < head["n"]:
            page = get(len(rows))
    return {"rows": rows[:head["n"]], "head": head}  # rows added while downloading come after the head: left out


def main(argv):
    if len(argv) not in (2, 3):
        raise SystemExit(__doc__)
    url = argv[2] if len(argv) == 3 else WITNESS

    def get(after):
        with urllib.request.urlopen(f"{url}?after={after}", timeout=30) as r:
            return json.load(r)

    snap = fetch(get)
    Path(argv[1]).write_text(json.dumps(snap, ensure_ascii=False), encoding="utf-8")
    print(f"{len(snap['rows'])} rows written: {argv[1]}")


if __name__ == "__main__":
    main(sys.argv)
