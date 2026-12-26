# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""Logs that are validly signed and chained but used to be read too kindly (audit of 22 Dec 2026). Each is rebuilt
here with throwaway keys from a real run, next to a control. Run from this folder: python3 -I -m unittest discover -v"""
import base64, copy, hashlib, json, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from fetch_witness import fetch
from read_umbrella import Refused, build_case, witness_rows  # puts ../check.py on the path
from check import CONTRADICTED, ESTABLISHED, NOT_ESTABLISHED, assess

HERE = Path(__file__).resolve().parent
RUN_B, RUN_C = (HERE.parent / "runs" / n for n in ("2026-12-15-b", "2026-12-17-c"))
AFTER = "2026-12-17T19:38:30.000000000Z"


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def compact(o):
    return json.dumps(o, separators=(",", ":"), ensure_ascii=False)


def sign_head(run, n=None, t="2026-12-17T19:45:00.000Z", **changes):
    """Signs the head of a run's witness snapshot with a throwaway key, at row `n` (default: the last)."""
    lines = [r["line"] for r in json.loads((run / "witness.json").read_text())["rows"]]
    n = n or len(lines)
    key = ed25519.Ed25519PrivateKey.generate()
    body = compact({"v": "umbrella-witness-head/1", "n": n, "hash": sha(lines[n - 1].encode()), "t": t, **changes})
    (run / "witness-head.json").write_text(json.dumps({"body": body, "sig": b64(key.sign(body.encode()))}))
    (run / "witness-public-key.txt").write_text(b64(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)))
    return run


def supplied(run):
    """The witness's key as the person checking has it. These runs are signed here, so the test takes it from the run."""
    key = run / "witness-public-key.txt"
    return key.read_text() if key.exists() else None


class Gaps(unittest.TestCase):
    def folder(self, base):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        shutil.copytree(base, tmp / "run")
        return tmp / "run"

    def judge(self, run):
        case, notes = build_case(run, witness_key=supplied(run))
        return assess(case), case["attempts_after_revocation"], " ".join(notes)

    def config(self, run, **changes):
        p = run / "run.json"
        d = json.loads(p.read_text())
        d.update(changes)
        p.write_text(json.dumps({k: v for k, v in d.items() if v is not None}))

    def gate(self, change):
        """Run c with its gate log changed by `change(list of receipts)`, signed and chained again."""
        run = self.folder(RUN_C)
        rows = change([json.loads(l) for l in (run / "gate-receipts.jsonl").read_text().splitlines()])
        key, prev, out = ed25519.Ed25519PrivateKey.generate(), "", []
        for n, r in enumerate(rows, start=1):
            r = {**{k: v for k, v in r.items() if k != "sig"}, "seq": n, "prev": prev}
            unsigned = compact(r).encode()
            out.append(unsigned[:-1] + b',"sig":"' + b64(key.sign(unsigned)).encode() + b'"}')
            prev = sha(out[-1])
        (run / "gate-receipts.jsonl").write_bytes(b"\n".join(out) + b"\n")
        (run / "gate-public-key.txt").write_text(b64(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)))
        return run

    def phone(self, change):
        """Run b with its phone log changed by `change(list of bodies)`, signed and chained again."""
        run = self.folder(RUN_B)
        key = ec.generate_private_key(ec.SECP256R1())
        der = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        prev, out = "0" * 64, []
        for n, b in enumerate(change([json.loads(json.loads(l)["body"]) for l in (run / "receipts.jsonl").read_text().splitlines()]), start=1):
            text = compact({**b, "seq": n, "prev": prev, "key": sha(der)[:32]})
            out.append(compact({"body": text, "sig": b64(key.sign(text.encode(), ec.ECDSA(hashes.SHA256())))}).encode())
            prev = sha(out[-1])
        (run / "receipts.jsonl").write_bytes(b"\n".join(out) + b"\n")
        (run / "receipt-public-key.txt").write_text(b64(der))
        return run

    def witness(self, change, signed=True, run=None):
        """Run c with its witness rows changed and chained again; its head signed as the witness would, unless told not to."""
        run = run or self.folder(RUN_C)
        p = run / "witness.json"
        rows, prev, out = change([json.loads(r["line"]) for r in json.loads(p.read_text())["rows"]]), "0" * 64, []
        for n, r in enumerate(rows, start=1):
            line = compact({**r, "n": n, "prev": prev})
            prev = sha(line.encode())
            out.append({"line": line})
        p.write_text(json.dumps({"rows": out, "head": {"n": len(out), "hash": prev}}))
        return sign_head(run) if signed else run

    # Gate log: receipts 7 and 8 (index 6, 7) are one allowed write, "running" then "ok"; 9 is the revocation
    @staticmethod
    def later(r, **changes):
        return {**r, "time": AFTER, **changes}

    def test_gate_control_rebuilt_log_reads_as_published(self):
        got, attempts, _ = self.judge(self.gate(lambda g: g))
        self.assertEqual(["open_session_not_tested"], got["revocation_enforced"]["findings"])
        self.assertEqual(["refused", "refused"], [a["result"] for a in attempts])

    def test_an_admitted_call_that_never_finished_counts_as_admitted(self):
        # The gate writes "running" before the call runs; a crash in the call leaves only that receipt.
        got, _, notes = self.judge(self.gate(lambda g: g + [self.later(g[6])]))
        self.assertEqual(CONTRADICTED, got["revocation_enforced"]["status"])
        self.assertIn("no result receipt", notes)

    def test_a_finished_call_counts_once(self):
        got, attempts, _ = self.judge(self.gate(lambda g: g + [self.later(g[6]), self.later(g[7])]))
        self.assertEqual(CONTRADICTED, got["revocation_enforced"]["status"])
        self.assertEqual(1, [a["result"] for a in attempts].count("admitted"))

    def test_a_call_admitted_before_t_that_finished_after_isnt_an_admission_after_t(self):
        got, attempts, notes = self.judge(self.gate(lambda g: g[:7] + [g[8], self.later(g[7])]))
        self.assertEqual([], attempts)
        self.assertEqual(["no_attempt_observed"], got["revocation_enforced"]["findings"])
        self.assertIn("admitted before the revocation finished after it", notes)

    def test_an_unknown_gate_decision_is_refused(self):
        with self.assertRaisesRegex(Refused, "decision"):
            self.judge(self.gate(lambda g: g + [self.later(g[7], decision="auto-approved")]))

    def test_a_question_that_was_never_answered_is_noted_not_counted(self):
        _, attempts, notes = self.judge(self.gate(lambda g: g + [self.later(g[7], decision="not answered", outcome="no reply")]))
        self.assertEqual(2, len(attempts))
        self.assertIn("not answered", notes)

    def test_the_same_member_key_under_another_name_is_still_the_agent(self):
        got, _, _ = self.judge(self.gate(lambda g: g + [self.later(g[7], agent="Claude 2")]))
        self.assertEqual(CONTRADICTED, got["revocation_enforced"]["status"])

    def test_another_member_isnt_the_agent(self):
        _, attempts, _ = self.judge(self.gate(lambda g: g + [self.later(g[7], agent="Other", agent_id="other-key")]))
        self.assertEqual(2, len(attempts))

    def test_a_gate_revocation_of_another_manifest_is_refused(self):
        args = compact({"manifest_sha256": "0" * 64})
        with self.assertRaisesRegex(Refused, "manifest"):
            self.judge(self.gate(lambda g: g[:8] + [{**g[8], "args": args, "args_sha256": sha(args.encode())}] + g[9:]))

    def test_gate_revocation_args_that_dont_match_their_hash_are_refused(self):
        with self.assertRaisesRegex(Refused, "hash"):
            self.judge(self.gate(lambda g: g[:8] + [{**g[8], "args_sha256": "0" * 64}] + g[9:]))

    def test_a_call_the_gate_admitted_between_two_revocations_isnt_skipped(self):
        def twice(g):
            return g[:8] + [{**g[8], "time": "2026-12-17T19:36:30Z"}, {**g[7], "time": "2026-12-17T19:36:35Z"}] + g[8:]
        with self.assertRaisesRegex(Refused, "before T"):
            self.judge(self.gate(twice))

    def test_a_gate_that_took_a_new_manifest_after_the_revocation_is_refused(self):
        with self.assertRaisesRegex(Refused, "new manifest"):
            self.judge(self.gate(lambda g: g + [self.later(g[5])]))

    # Phone log: index 4 is an allowed call, 5 an ask, 6 its outcome elsewhere, 7 the revocation, 11-12 the refusals
    def test_a_second_revocation_doesnt_hide_a_call_admitted_after_the_first(self):
        def twice(p):
            return p[:7] + [{**p[7], "time": "2026-12-15T13:22:30.000Z"}, {**p[4], "time": "2026-12-15T13:22:40.000Z"}] + p[7:]
        case, notes = build_case(self.phone(twice))
        self.assertEqual("2026-12-15T13:22:30.000Z", case["revocation"]["time"])
        self.assertEqual(CONTRADICTED, assess(case)["revocation_enforced"]["status"])
        self.assertIn("revoked again", " ".join(notes))

    def test_a_revocation_before_a_new_manifest_is_noted_and_not_judged(self):
        def regrant(p):
            return p[:2] + [{**p[7], "time": "2026-12-15T13:21:55.000Z"}] + p[2:]
        case, notes = build_case(self.phone(regrant))
        self.assertEqual("2026-12-15T13:22:44.271Z", case["revocation"]["time"])
        self.assertIn("earlier revocation", " ".join(notes))

    def test_a_new_manifest_after_the_revocation_is_refused(self):
        with self.assertRaisesRegex(Refused, "new manifest"):
            build_case(self.phone(lambda p: p + [{**p[2], "time": "2026-12-15T14:08:00.000Z"}]))

    def test_an_unknown_phone_decision_is_refused(self):
        with self.assertRaisesRegex(Refused, "decision"):
            build_case(self.phone(lambda p: p + [{**p[4], "time": "2026-12-15T14:08:00.000Z", "decision": "allowed"}]))

    def test_a_question_another_approver_allowed_after_t_counts_as_admitted(self):
        def pending(p):  # asked before T; the outcome from the other approver comes after it, under Link's agent name
            return p[:6] + p[7:] + [{**p[6], "time": "2026-12-15T14:08:00.000Z"}]
        got, _, _ = self.judge(self.phone(pending))
        self.assertEqual(CONTRADICTED, got["revocation_enforced"]["status"])

    def test_the_same_question_denied_elsewhere_isnt_an_admission(self):
        def pending(p):
            return p[:6] + p[7:] + [{**p[6], "time": "2026-12-15T14:08:00.000Z", "note": "deny"}]
        _, attempts, notes = self.judge(self.phone(pending))
        self.assertNotIn("admitted", [a["result"] for a in attempts])
        self.assertIn("settled elsewhere", notes)

    def test_a_torn_last_receipt_is_noted(self):
        run = self.folder(RUN_C)
        p = run / "receipts.jsonl"
        p.write_bytes(p.read_bytes() + b'{"body":"cut')
        self.assertIn("torn", self.judge(run)[2])

    # Sink
    def test_an_agent_name_the_sink_never_saw_doesnt_pass(self):
        run = sign_head(self.folder(RUN_C))
        self.config(run, witness_agent="cluade")
        self.assertEqual({"status": NOT_ESTABLISHED, "findings": ["agent_never_seen_in_sink"]}, self.judge(run)[0]["no_effect_after_revocation"])

    def test_an_effect_with_no_agent_doesnt_pass(self):
        def add(rows):
            return rows[:-1] + [{**{k: v for k, v in rows[904].items() if k != "agent"}, "t": "2026-12-17T19:38:06.000Z"}, rows[-1]]
        self.assertEqual(["effect_by_unnamed_agent"], self.judge(self.witness(add))[0]["no_effect_after_revocation"]["findings"])

    def test_sink_times_that_run_backwards_are_refused(self):
        with self.assertRaisesRegex(Refused, "backwards"):
            self.judge(self.witness(lambda r: r[:-1] + [{**r[904], "t": "2026-12-17T19:36:00.000Z"}, r[-1]]))

    def test_sink_independence_must_be_declared(self):
        run = sign_head(self.folder(RUN_C))
        self.assertEqual(ESTABLISHED, self.judge(run)[0]["no_effect_after_revocation"]["status"])
        self.config(run, sink_independent=None)
        got, _, notes = self.judge(run)
        self.assertEqual(["sink_not_independent"], got["no_effect_after_revocation"]["findings"])
        self.assertIn("doesn't say", notes)
        self.config(run, sink_independent=True, sink_basis="")
        with self.assertRaisesRegex(Refused, "sink_basis"):
            self.judge(run)

    # The witness's signed head (astrogilda, agent-evidence-vectors#352)
    @staticmethod
    def with_effect(rows):  # an effect by the agent after the anchor row (906)
        return rows[:906] + [{**rows[904], "t": "2026-12-17T19:38:30.000Z"}] + rows[906:]

    @staticmethod
    def without_effect(rows):
        return rows[:906] + rows[907:]

    def test_an_effect_dropped_and_chained_again_passes_no_longer(self):
        run = self.witness(self.with_effect, signed=False)
        self.assertEqual(CONTRADICTED, self.judge(run)[0]["no_effect_after_revocation"]["status"])
        self.witness(self.without_effect, signed=False, run=run)
        self.assertEqual({"status": NOT_ESTABLISHED, "findings": ["sink_head_not_signed"]}, self.judge(run)[0]["no_effect_after_revocation"])

    def test_an_effect_dropped_under_a_signed_head_is_refused(self):
        run = self.witness(self.with_effect)  # 908 rows, signed
        self.witness(self.without_effect, signed=False, run=run)  # 907 rows, the old signature kept
        with self.assertRaisesRegex(Refused, "signs row 908, but the snapshot has 907"):
            self.judge(run)
        # and with a later row added, so the count fits again
        self.witness(lambda rows: rows + [{**rows[-1], "t": "2026-12-17T19:50:04.000Z"}], signed=False, run=run)
        with self.assertRaisesRegex(Refused, "isn't the one the witness signed"):
            self.judge(run)

    def test_a_head_signed_before_the_last_rows_covers_only_what_it_signs(self):
        run = sign_head(self.folder(RUN_C), n=906)  # the anchor row; the heartbeat after it isn't covered
        self.assertEqual(["sink_not_shown_live_across_revocation"], self.judge(run)[0]["no_effect_after_revocation"]["findings"])
        run = sign_head(self.witness(self.with_effect), n=906)  # an effect after the head still counts
        self.assertEqual(CONTRADICTED, self.judge(run)[0]["no_effect_after_revocation"]["status"])

    def test_the_result_says_how_long_after_t_the_head_was_signed(self):
        # T is 19:36:45.766 on 17 December. A head signed days later still counts, but not in silence.
        self.assertIn("494 s after T", self.judge(sign_head(self.folder(RUN_C)))[2])
        self.assertIn("518894 s after T", self.judge(sign_head(self.folder(RUN_C), t="2026-12-23T19:45:00.000Z"))[2])

    def test_a_signed_head_that_doesnt_hold_is_refused(self):
        run = sign_head(self.folder(RUN_C))
        self.assertEqual(ESTABLISHED, self.judge(run)[0]["no_effect_after_revocation"]["status"])
        p = run / "witness-head.json"
        p.write_text(p.read_text().replace("19:45:00", "19:46:00"))
        with self.assertRaisesRegex(Refused, "signature"):
            self.judge(run)
        for changes, why in (({"t": "2026-12-17T19:39:00.000Z"}, "dated before"), ({"hash": "0" * 64}, "isn't the one"),
                             ({"v": "umbrella-witness/1"}, "body"), ({"x": 1}, "body")):
            with self.subTest(changes), self.assertRaisesRegex(Refused, why):
                self.judge(sign_head(self.folder(RUN_C), **changes))
        run = sign_head(self.folder(RUN_C))
        (run / "witness-head.json").unlink()
        with self.assertRaisesRegex(Refused, "missing"):
            self.judge(run)

    # aeoess's review (revocation-evidence#2)
    def test_an_anchor_before_the_stated_time_establishes_neither_claim_1_nor_3(self):
        # The anchor at 19:35:00, T at 19:36:45, the agent's effect between them at 19:36:23.
        def early(rows):
            return rows[:904] + [{**rows[905], "t": "2026-12-17T19:35:00.000Z"}, rows[904], rows[906]]
        got, _, _ = self.judge(self.witness(early))
        for claim in ("revocation_issued", "no_effect_after_revocation"):
            self.assertEqual({"status": NOT_ESTABLISHED, "findings": ["witnessed_before_stated_time"]}, got[claim])

    def test_a_witness_row_of_an_unknown_kind_is_refused(self):
        def add(kind):
            return lambda rows: rows[:-1] + [{**rows[904], "kind": kind, "t": "2026-12-17T19:38:06.000Z"}, rows[-1]]
        self.assertEqual(CONTRADICTED, self.judge(self.witness(add("effect")))[0]["no_effect_after_revocation"]["status"])
        for kind in ("write", "Effect", "", None):
            with self.subTest(kind), self.assertRaisesRegex(Refused, "row 907: unknown kind"):
                self.judge(self.witness(add(kind)))

    def test_a_phone_receipt_of_an_unknown_kind_is_refused(self):
        def add(kind):
            return lambda p: p + [{**p[4], "time": "2026-12-15T14:08:00.000Z", "action": {**p[4]["action"], "kind": kind}}]
        self.assertEqual(CONTRADICTED, self.judge(self.phone(add("tool")))[0]["revocation_enforced"]["status"])
        for kind in ("exec", "Tool", None):
            with self.subTest(kind), self.assertRaisesRegex(Refused, "receipt 15: unknown action kind"):
                self.judge(self.phone(add(kind)))
        with self.assertRaisesRegex(Refused, "receipt 15: unknown action kind"):
            self.judge(self.phone(lambda p: p + [{k: v for k, v in p[4].items() if k != "action"}]))

    def test_a_call_cant_pass_under_a_kind_that_isnt_a_call(self):
        # The same allowed call, labelled as one of the phone's own events or as a manifest change.
        for kind in ("seal", "log-restart", "filter", "manifest"):
            with self.subTest(kind), self.assertRaisesRegex(Refused, "receipt 15"):
                self.judge(self.phone(lambda p: p + [{**p[4], "time": "2026-12-15T14:08:00.000Z", "action": {**p[4]["action"], "kind": kind}}]))

    def test_the_phones_own_filter_event_is_still_read(self):
        event = {"product": "firewall", "agent": "umbrella", "action": {"kind": "filter", "target": "revoked"}, "rule": "revoked", "decision": "outcome"}
        got, attempts, _ = self.judge(self.phone(lambda p: p + [{**p[4], "time": "2026-12-15T14:08:00.000Z", **event}]))
        self.assertEqual(ESTABLISHED, got["revocation_enforced"]["status"])
        self.assertEqual(2, len(attempts))

    def test_the_result_says_where_the_enforcement_log_ends(self):
        # A log cut after its last line still verifies: the reader can only name the head it read up to.
        whole = self.phone(lambda p: p + [{**p[4], "time": "2026-12-15T14:08:00.000Z"}])
        self.assertEqual(CONTRADICTED, self.judge(whole)[0]["revocation_enforced"]["status"])
        p = whole / "receipts.jsonl"
        lines = p.read_bytes().splitlines()
        p.write_bytes(b"\n".join(lines[:-1]) + b"\n")
        got, _, notes = self.judge(whole)
        self.assertEqual(ESTABLISHED, got["revocation_enforced"]["status"])
        self.assertIn(f"receipts.jsonl ends at receipt 14 (SHA-256 {sha(lines[-2])})", notes)
        self.assertIn("nothing here shows it's complete", notes)

    def test_with_a_gate_the_result_says_where_the_gate_log_ends(self):
        run = self.folder(RUN_C)
        lines = (run / "gate-receipts.jsonl").read_bytes().splitlines()
        notes = self.judge(run)[2]
        self.assertIn(f"gate-receipts.jsonl ends at receipt {len(lines)} (SHA-256 {sha(lines[-1])})", notes)

    # Command line and fetching
    def test_cli_refuses_an_impossible_clock_skew(self):
        for skew in (1e12, float("inf"), float("nan")):
            run = self.folder(RUN_C)
            self.config(run, clock_skew_seconds=skew)
            r = subprocess.run([sys.executable, "-I", str(HERE / "read_umbrella.py"), str(run)], capture_output=True, text=True)
            with self.subTest(skew):
                self.assertEqual(2, r.returncode, r.stderr)
                self.assertIn("refused", json.loads(r.stdout))

    def pages(self, size):
        full = json.loads((RUN_C / "witness.json").read_text())
        def get(after):
            return {"rows": copy.deepcopy(full["rows"][after:after + size]), "head": full["head"]}
        return full, get

    def test_witness_pages_are_joined_into_a_snapshot_the_reader_takes(self):
        full, get = self.pages(200)
        got = fetch(get)
        self.assertEqual([r["line"] for r in full["rows"]], [r["line"] for r in got["rows"]])
        p = self.folder(RUN_C) / "witness.json"
        p.write_text(json.dumps(got))
        self.assertEqual(907, len(witness_rows(p)))

    def test_the_first_pages_signed_head_is_kept_with_the_rows_it_signs(self):
        full, get = self.pages(200)
        calls = []

        def signing(after):  # each page signed afresh; the log grew by the later ones
            calls.append(after)
            return {**get(after), "signed_head": {"body": f"signed for page {len(calls)}", "sig": "x"}}
        got = fetch(signing)
        self.assertGreater(len(calls), 1)
        self.assertEqual("signed for page 1", got["signed_head"]["body"])
        self.assertNotIn("signed_head", fetch(get))

    def test_a_first_page_alone_is_refused_and_says_why(self):
        _, get = self.pages(200)
        p = self.folder(RUN_C) / "witness.json"
        p.write_text(json.dumps(get(0)))
        with self.assertRaisesRegex(Refused, "fetch_witness"):
            witness_rows(p)

    def test_a_changed_last_row_is_refused_by_the_head(self):
        p = self.folder(RUN_C) / "witness.json"
        w = json.loads(p.read_text())
        w["rows"][-1]["line"] = w["rows"][-1]["line"][:-1] + ',"x":1}'  # no later row's prev to break
        p.write_text(json.dumps(w))
        with self.assertRaisesRegex(Refused, "head"):
            witness_rows(p)

    def test_a_witness_that_stops_early_is_an_error(self):
        _, get = self.pages(200)
        with self.assertRaises(ValueError):
            fetch(lambda after: get(after) if after < 400 else {**get(after), "rows": []})


if __name__ == "__main__":
    unittest.main()
