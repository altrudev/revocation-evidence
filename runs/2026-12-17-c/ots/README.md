# OpenTimestamps proofs for run c

Two files, each with an `.ots` proof that it existed no later than Bitcoin block **980615**
(header time 2026-12-18 02:09:04 UTC, about 6 h 32 min after T = 2026-12-17 19:36:45.766Z).

- `row-906.json`: the witness's anchor row, byte for byte (SHA-256 `92f5a9db695e4bcb5fe363f9e41ee8e019fd7c80722087332d8d8bede989ca5e`, row 906 in `../witness.json`). It holds the hash of receipt #7 as its `ref`.
- `receipt-7.jsonl`: the phone's signed revocation receipt #7, byte for byte (SHA-256 `907012f04e7e633c9de68dd081873914730af0c99aa54c8c87f72990ba7785a5`, line 7 of `../receipts.jsonl`).

Both were submitted to the public OpenTimestamps calendars on 2026-12-18 at 00:42 UTC, about 5 hours after T.
They were stamped late by hand; from now on my witness's anchor rows are stamped within minutes.

Check: `ots verify row-906.json.ots` (needs a Bitcoin node), or `ots --no-bitcoin verify row-906.json.ots` and compare
the merkle root it prints (`8c2bdbde58f3a0e60bfb5b355e9ac11844c26dccfb5fca8d06d284400b3f329a`) with block 980615 on any explorer.
Or drop both files on https://opentimestamps.org.

Or run the reader: `cd umbrella && python3 -I read_umbrella.py ../runs/2026-12-17-c` replays both proofs offline
(stdlib, `ots_proof.py`) against the block header pinned in `bitcoin-headers.json`, checks the header's proof of work
(this one carries about 2^78 hashes; at least 2^76 is required) and reports `bitcoin_bound`. It doesn't check that the
header is in the chain at that height: compare its `block_hash` with block 980615 on any explorer.

What this adds: the bound on when the revocation was signed no longer depends on me as the witness's operator,
only on Bitcoin. It's an upper bound only, and a loose one here (hours, not seconds); a block's header time
can itself be off by up to about two hours. `check.py` doesn't use it: claim 1 is still judged on the witness's clock.
