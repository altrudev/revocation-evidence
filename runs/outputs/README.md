# Raw reader output for runs a and b

The complete stdout of `umbrella/read_umbrella.py` for the two runs of 15 December 2026, unedited, regenerated on 23 December 2026 (UTC) with Python 3.14.4 and cryptography 46.0.5 on Linux x86_64. Every command exited 0 and printed nothing on stderr.

- `*.reader-48666e4.json`: the reader as first published, reading the runs as first published (commit 48666e4, 15 Dec).
- `*.reader-f57f0d4.json`: the reader after the 17 December re-read (R10: T was never witnessed), at commit f57f0d4.

The run evidence (receipts, keys, witness snapshot, `run.json`) is byte-identical at both commits; only the reader and `expected.json` changed. To reproduce one:

    git checkout f57f0d4 && cd umbrella
    python3 -I read_umbrella.py ../runs/2026-12-15-a
