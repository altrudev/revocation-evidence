#!/usr/bin/env python3
# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""Downloads every row of the witness into one snapshot for a run folder. Stdlib only.

The witness serves at most 1,000 rows a request, so one download is only its first page; `?after=N` gives the
rows after row N. This joins the pages. When the witness signs its head, the signature that came with
the first page is written next to the snapshot as witness-head.json. Its public key isn't fetched: get it from
somewhere other than the witness and give it to read_umbrella.py with --witness-key. It judges nothing: read_umbrella.py checks the chain and the head.

Run: python3 -I fetch_witness.py <out witness.json> [witness URL]
"""
import json, sys, urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import strict_json  # noqa: E402

WITNESS = "https://altru.dev/witness/"


def fetch(get):
    """All rows up to the first page's head. `get(after)` returns one page: {"rows": [...], "head": {...}}."""
    rows, page = [], get(0)
    first = page
    head = page["head"]
    while len(rows) < head["n"]:
        if not page["rows"]:
            raise ValueError(f"the witness stopped at row {len(rows)} of {head['n']}")
        rows += page["rows"]
        if len(rows) < head["n"]:
            page = get(len(rows))
    signed = {"signed_head": first["signed_head"]} if first.get("signed_head") else {}
    return {"rows": rows[:head["n"]], "head": head, **signed}  # rows added while downloading come after the head: left out


def main(argv):
    if len(argv) not in (2, 3):
        raise SystemExit(__doc__)
    url = argv[2] if len(argv) == 3 else WITNESS

    def get(after):
        with urllib.request.urlopen(f"{url}?after={after}", timeout=30) as r:
            return strict_json.loads(r.read())

    snap = fetch(get)
    signed = snap.pop("signed_head", None)
    head_file = Path(argv[1]).with_name("witness-head.json")
    if signed is not None:
        head_file.write_text(json.dumps({"body": signed["body"], "sig": signed["sig"]}), encoding="utf-8")
        print(f"signed head written: {head_file} (read it with --witness-key, using a key you got somewhere else)")
    elif head_file.exists():
        raise SystemExit(f"{head_file} is from another download, and the witness gave no signed head now; nothing written")
    Path(argv[1]).write_text(json.dumps(snap, ensure_ascii=False), encoding="utf-8")
    print(f"{len(snap['rows'])} rows written: {argv[1]}")


if __name__ == "__main__":
    main(sys.argv)
