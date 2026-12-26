#!/usr/bin/env python3
# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""Turns an Umbrella evidence file (umbrella-evidence/1, "Export evidence" in the app) and a copy of the witness
rows into a run folder for read_umbrella.py. Stdlib only, offline.

Run: python3 -I unpack.py <umbrella-evidence-....json> <witness.json> <agent> <out folder> [witness agent name]
"""
import json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import strict_json  # noqa: E402


def main(argv):
    if len(argv) not in (5, 6):
        raise SystemExit(__doc__)
    bundle = strict_json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    if bundle.get("v") != "umbrella-evidence/1":
        raise SystemExit("not an umbrella-evidence/1 file")
    if not bundle.get("principal_passkey"):
        print("note: no passkey on the phone, so claim 1 can't be established", file=sys.stderr)
    out = Path(argv[4])
    out.mkdir(parents=True, exist_ok=False)
    (out / "receipts.jsonl").write_text(bundle["receipts"], encoding="utf-8")
    (out / "receipt-public-key.txt").write_text(bundle["receipt_public_key"] + "\n")
    (out / "principal-passkey.txt").write_text((bundle.get("principal_passkey") or "") + "\n")
    (out / "witness.json").write_text(Path(argv[2]).read_text(encoding="utf-8"), encoding="utf-8")
    (out / "run.json").write_text(json.dumps({
        "agent": argv[3], "witness_agent": argv[5] if len(argv) == 6 else argv[3], "rp_id": bundle.get("passkey_rp_id", "altru.dev"),
        "clock_skew_seconds": 5, "sink_independent": False,
        "sink_basis": "not stated yet: set sink_independent to true only if the sink sees effects without going through the access layer, and say how here",
        "note": f"exported from Umbrella {bundle.get('app_version')} at {bundle.get('exported_at')}",
    }, indent=1) + "\n")
    print(f"run folder written: {out}\nnow set sink_independent and sink_basis in {out / 'run.json'}: until then claim 3 isn't established")


if __name__ == "__main__":
    main(sys.argv)
