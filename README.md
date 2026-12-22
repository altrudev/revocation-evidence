# Revocation evidence: three claims, kept apart

A case for the Open Evidence Lab (probityai/agent-evidence-vectors#352): what evidence shows that an AI agent's access was really revoked. Three claims, none implying another:

1. **revocation_issued**: the principal signed a timestamped revocation naming the agent.
2. **revocation_enforced**: after the revocation time T, the access layer refused the agent, for new connections and for a session already open.
3. **no_effect_after_revocation**: an independent, append-only sink with no uniqueness constraint, shown live across T, records no effect by the agent after T.

Each is `ESTABLISHED`, `NOT_ESTABLISHED` or `CONTRADICTED`, with findings saying why. Input that can't be judged is refused, never passed.

## Files
- `cases.json`: 16 synthetic cases (R0 to R12) and 6 invalid inputs (X1 to X6), reader-neutral, with expected results. R10 is giskard09's directed case from #352.
- `check.py`: the claim logic, Python stdlib only. `python3 -I check.py` gives 22/22.
- `test_check.py`: guards on the fixture: each change moves only its own claim, an empty sink after T never passes, missing fields are refused. `python3 -I -m unittest discover -v`.
- `umbrella/`: one implementation's evidence read into the same claims. `read_umbrella.py` checks Umbrella's signed receipt log (P-256, hash chain), the principal's passkey signature on the revocation statement (WebAuthn, ES256) and the witness log's chain, looks for the witness's anchor row (the hash of the signed revocation receipt), then hands the facts to `check.py`. For Umbrella on Band it also reads the computer's gate log (`gate-receipts.jsonl`, Ed25519, hash chain) and judges claim 2 from there, where calls are decided. A witness snapshot whose `head` isn't its last row (rows cut short) is refused, and malformed input of any kind is refused (exit 2), never judged. So is a decision word the reader doesn't know, a gate that revoked another manifest than the phone did, and a log where the agent got a new manifest after its last revocation. If the run folder has `ots/`, it also reads OpenTimestamps proofs of the anchor row or the signed receipt offline (`ots_proof.py`, stdlib) against pinned Bitcoin block headers, which must carry real proof of work (at least 2^76 hashes), and reports `bitcoin_bound`, an upper bound on the signing that doesn't depend on the witness's operator; it doesn't change any claim. Needs `cryptography`. `fetch_witness.py` downloads the witness's rows (it serves at most 1,000 a request; `?after=N` gives the next ones). `unpack.py` turns the app's "Export evidence" file plus a copy of the witness rows into a run folder. `samples/` holds five runs made by Umbrella's real code with software keys in place of the phone's (`expected.json` in each); `cd umbrella && python3 -I -m unittest discover -v`.
- `runs/` and `REAL-RUN.md`: three real runs on my phone: run c (17 Dec 2026, Umbrella on Band, the first with a witnessed T) and two earlier ones (15 Dec 2026), each with its signed receipt log (run c: receipts 1–7 of the export, see REAL-RUN.md), keys, witness snapshot and `expected.json`. Run a failed (the calls went around the logged enforcement point) and run b passed when first published; neither has an anchor row, so both now read `time_not_witnessed` on claim 1 (see REAL-RUN.md). Check one with `cd umbrella && python3 -I read_umbrella.py ../runs/2026-12-15-b`.

## Limits
- `cases.json` is synthetic: its inputs are assertions about evidence. It tests claim logic, not signatures.
- The Umbrella samples are made by the author's code with software keys; they show the format and the reader, not a deployment.
- Whether the sink is independent of the access layer can't be read from the logs. Each `run.json` declares it (`sink_independent`) and says why (`sink_basis`); the reader prints it as a declaration, and without one claim 3 isn't established. In run c the watcher ran on the gate's own computer: independent of the gate's decisions, not of that computer.
- In Umbrella, the enforcement receipts are signed by the enforcement point itself (the phone). Times come from the phone's and the witness server's clocks; `clock_skew_seconds` bounds what is judged near T.
- T is the signer's own claim. Claim 1 needs a record outside the signer's device of when the statement existed (`time_witnessed`, `witnessed_at`); an effect after T counts as after the revocation only past that record, and between T and it is `effect_not_orderable`. The record bounds the signing from above only, and since I run the witness, only against a phone that backdates, not against the witness's operator. A third-party anchor covers the operator: run c has OpenTimestamps proofs (Bitcoin block 980615, about 6.5 h after T, reported as `bitcoin_bound`), which `check.py` doesn't use yet. Claim 2 isn't changed: the reader orders attempts by the receipt chain, not by time.
- Umbrella's phone filter works on host names: a connection opened before T isn't cut. Its claim 2 covers lookups and remote tool calls (decided per call).
- This says nothing about what any bank or regulator accepts as evidence, and it isn't legal advice.

MIT licence (LICENSE). Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev).
