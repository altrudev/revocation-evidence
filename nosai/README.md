# NOSAI cross-system revocation experiment

My contribution to the revocation and completeness experiment in the NOSAI Federation thread, with Pavlo Tvardovskyi (ReceiptOS), Poke-nushi (VATE) and the APS reader. Use it from a fixed commit.

## What's here
- `expected/`: one `<case>.expected.json` per case. Each one separates what a reader may say about the supplied excerpt (`reader`) from a coverage assessment (`coverage`: the numbering rule, what the reviewer kept independently, what it covers, and which paths to the resource the evidence covers). Then come the verdict per claim (`expected`) and the conclusions a verifier must not reach (`must_not`).
- `fixtures/C`, `fixtures/C-unordered`: signed records made by `make_c_fixtures.py` with throwaway software P-256 keys; the public keys are in `keys.json`.
  - **C** is the enforcement point's own hash-chained log. Seq 41 is its signed acknowledgment of the revocation, binding the revocation digest, point id, agent, scope and epoch. Seq 42 is an admission. The chain is the order evidence.
  - **C-unordered** has the same two records signed separately, with no chain, sequence number or time between them.
- `fixtures/F2`, `gate_excerpt.py`: a redacted excerpt of the gate's (Lullwire Link's) own signed receipt log for run a and run b. The run's calls are whole lines; the rest are number, hash and prev only. `python3 -I gate_excerpt.py check fixtures/F2/gate-excerpt.jsonl $(cat fixtures/F2/gate-public-key.txt)` checks every whole line's Ed25519 signature, every link and the numbering. Needs `cryptography`.
- `verify_c.py`: a reference check for those two fixtures. `python3 -I verify_c.py fixtures/C` gives `post_notice_admission`; `fixtures/C-unordered` gives `unclassified`. Needs `cryptography`.
- **C-control** and **F** are real runs, kept in `../runs/` (see `../REAL-RUN.md`):
  - C-control is run b: the point recorded the revocation at seq 8 and refused at 12 and 13.
  - F is run a: the point's log is complete, but two effects landed after T through another approver.

The fixtures for A, B, D and E1–E3 come from VATE's and ReceiptOS's examples. Only their expected results are here.

## Notes agreed in the thread
- E3: both runs get the same supplied notices (1, 2′, 3) and a manifest whose hashes match them, so the reader reports `none_observed` for the excerpt in both. Only in E3-manifest-retained does the reviewer also hold the original manifest, and they compare it separately.
- F: the effects contradict `no_effect_after_revocation`, but their timing doesn't show when the work was admitted. F2 settles that with the gate's own receipts: both calls were admitted after T by an approver that never received the revocation.
