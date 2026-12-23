# Raw reader output for runs a, b and c

The complete stdout of `umbrella/read_umbrella.py` for the two runs of 15 December 2026, unedited, regenerated on 23 December 2026 (UTC) with Python 3.14.4 and cryptography 46.0.5 on Linux x86_64. Every command exited 0 and printed nothing on stderr.

- `*.reader-48666e4.json`: the reader as first published, reading the runs as first published (commit 48666e4, 15 Dec).
- `*.reader-f57f0d4.json`: the reader after the 17 December re-read (R10: T was never witnessed), at commit f57f0d4.
- `*.reader-323969c.json`: the reader after the 23 December re-read (R13: claim 3 needs a bound on the signing too), at commit 323969c.
- `*.reader-92d1260.json`: the reader after aeoess's review (pull request #2), at commit 92d1260. Same results as 323969c; the limits also say where the log ends.

The run evidence (receipts, keys, witness snapshot, `run.json`) is byte-identical at the first two commits; only the reader and `expected.json` changed. At 323969c `run.json` also declares whether the sink is independent; the other evidence files are the same. To reproduce one:

    git checkout f57f0d4 && cd umbrella
    python3 -I read_umbrella.py ../runs/2026-12-15-a

Run c (17 December 2026), regenerated the same way:

- `2026-12-17-c.reader-d86e423.json`: the reader as published with the run.
- `2026-12-17-c.reader-92d1260.json`: the reader after aeoess's review. Same results; it also reads the OpenTimestamps proofs and says where the logs end. `run.json` declares the sink's independence since 87e3d8a, and `ots/` was added after the run; the other evidence files are unchanged.

All three runs, the current result:

- `*.reader-2de417b.json`: the reader after astrogilda's deletion test, at commit 2de417b. Claim 3 now needs a signed witness head, which none of the runs has.
