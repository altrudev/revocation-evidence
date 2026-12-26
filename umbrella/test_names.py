# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""Records that say two things at once, or name an agent that only looks like the one judged. Each is validly signed and
chained with throwaway keys, next to a control. Before 26 Dec 2026 the reader kept the last of two values, so an effect
or an allowed call after the revocation could disappear. Run from this folder: python3 -I -m unittest discover -v"""
import contextlib, io, json, subprocess, sys, tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import fetch_witness, test_gaps
from read_umbrella import Refused
from check import CONTRADICTED, ESTABLISHED, NOT_ESTABLISHED
from test_gaps import RUN_B, RUN_C, b64, compact, sha, sign_head

NOSAI = Path(__file__).resolve().parent.parent / "nosai"
TWICE = "listed twice"


def same(text):
    return text


class Names(test_gaps.Gaps):
    def witness_text(self, edit=same, **changes):
        """Run c with one effect by the agent after T; that row's text goes through `edit` before it's chained and signed."""
        run = self.folder(RUN_C)
        p = run / "witness.json"
        rows = [json.loads(r["line"]) for r in json.loads(p.read_text())["rows"]]
        at = next(i for i, r in enumerate(rows) if r["t"] > "2026-12-17T19:38:20")
        effect = next(r for r in rows if r["kind"] == "effect" and r["agent"] == "claude")
        rows.insert(at, {**effect, "t": rows[at]["t"], **changes})
        prev, out = "0" * 64, []
        for i, r in enumerate(rows):
            line = compact({**r, "n": i + 1, "prev": prev})
            line = edit(line) if i == at else line
            prev = sha(line.encode())
            out.append({"line": line})
        p.write_text(json.dumps({"rows": out, "head": {"n": len(out), "hash": prev}}))
        return sign_head(run)

    def gate_text(self, edit=same, **changes):
        """Run c with one more call by the agent, allowed after T; its receipt's text goes through `edit` before signing."""
        run = self.folder(RUN_C)
        rows = [json.loads(l) for l in (run / "gate-receipts.jsonl").read_text().splitlines()]
        rows.append(self.later(rows[7], **changes))
        key, prev, out = ed25519.Ed25519PrivateKey.generate(), "", []
        for n, r in enumerate(rows, start=1):
            text = compact({**{k: v for k, v in r.items() if k != "sig"}, "seq": n, "prev": prev})
            text = (edit(text) if n == len(rows) else text).encode()
            out.append(text[:-1] + b',"sig":"' + b64(key.sign(text)).encode() + b'"}')
            prev = sha(out[-1])
        (run / "gate-receipts.jsonl").write_bytes(b"\n".join(out) + b"\n")
        (run / "gate-public-key.txt").write_text(b64(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)))
        return run

    def refused(self, run, why=TWICE):
        with self.assertRaisesRegex((Refused, ValueError), why):
            self.judge(run)

    def test_control_a_late_effect_contradicts_claim_3(self):
        self.assertEqual(CONTRADICTED, self.judge(self.witness_text())[0]["no_effect_after_revocation"]["status"])

    def test_control_a_late_allowed_call_contradicts_claim_2(self):
        self.assertEqual(CONTRADICTED, self.judge(self.gate_text())[0]["revocation_enforced"]["status"])

    def test_a_witness_row_that_says_two_things_is_refused(self):
        for a, b in (('"agent":"claude"', '"agent":"claude","agent":"someone-else"'), ('"agent":"claude"', '"\\u0061gent":"claude","agent":"someone-else"'),
                     ('"kind":"effect"', '"kind":"effect","kind":"heartbeat"'), ('"agent":"claude"', '"agent":"someone-else","Agent":"claude"')):
            with self.subTest(b):
                self.refused(self.witness_text(lambda l: l.replace(a, b)))

    def test_a_gate_receipt_that_says_two_things_is_refused(self):
        for a, b in (('"decision":"allowed"', '"decision":"allowed","decision":"denied"'), ('"agent":"Claude"', '"agent":"Claude","agent":"someone-else"')):
            with self.subTest(b):
                self.refused(self.gate_text(lambda t: t.replace(a, b)))

    def test_a_phone_receipt_that_says_two_things_is_refused(self):
        run = self.folder(RUN_B)
        key = ec.generate_private_key(ec.SECP256R1())
        der = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        for twice in (False, True):
            prev, out = "0" * 64, []
            for n, line in enumerate((RUN_B / "receipts.jsonl").read_text().splitlines(), start=1):
                text = compact({**json.loads(json.loads(line)["body"]), "seq": n, "prev": prev, "key": sha(der)[:32]})
                if twice and n == 12:
                    text = text[:-1] + ',"decision":"allow"}'
                out.append(compact({"body": text, "sig": b64(key.sign(text.encode(), ec.ECDSA(hashes.SHA256())))}).encode())
                prev = sha(out[-1])
            (run / "receipts.jsonl").write_bytes(b"\n".join(out) + b"\n")
            (run / "receipt-public-key.txt").write_text(b64(der))
            if twice:
                self.refused(run)
            else:
                self.judge(run)

    def test_no_file_of_a_run_may_list_any_name_twice(self):
        """Every object in every JSON file of run c, each name in turn: written a second time, the run is refused."""
        run = sign_head(self.folder(RUN_C))
        self.judge(run)
        done = 0

        def doubled(o):
            """Every text of `o` in which one object (not inside a string) lists one name twice."""
            if isinstance(o, dict):
                for k, v in o.items():
                    yield json.dumps(o)[:-1] + f", {json.dumps(k)}: {json.dumps(v)}}}"
                    for t in doubled(v):
                        yield json.dumps({**o, k: "@@"}).replace('"@@"', t, 1)
            elif isinstance(o, list) and o:
                for t in doubled(o[0]):
                    yield json.dumps(["@@"] + o[1:]).replace('"@@"', t, 1)
        for name in ("run.json", "witness.json", "witness-head.json", "receipts.jsonl", "gate-receipts.jsonl"):
            p = run / name
            before = p.read_text()
            first, rest = (before.split("\n", 1) if name.endswith("l") else (before, ""))
            for text in doubled(json.loads(first)):
                p.write_text(text + ("\n" + rest if name.endswith("l") else ""))
                with self.subTest(file=name, text=text[:60]):
                    self.refused(run)
                done += 1
            p.write_text(before)
        self.assertGreater(done, 30)
        self.judge(run)

    def test_an_effect_under_a_lookalike_or_blank_name_unsettles_claim_3(self):
        for name, finding in (("Claude", "effect_by_lookalike_name"), ("claude ", "effect_by_lookalike_name"),
                              ("cla\u200bude", "effect_by_lookalike_name"), (" ", "effect_by_unnamed_agent")):
            with self.subTest(ascii(name)):
                got = self.judge(self.witness_text(agent=name))[0]["no_effect_after_revocation"]
                self.assertEqual((NOT_ESTABLISHED, [finding]), (got["status"], got["findings"]))

    def test_effects_after_t_under_other_names_are_listed(self):
        got, _, notes = self.judge(self.witness_text(agent="\u0441laude"))  # a Cyrillic letter: not caught, so it's shown
        self.assertEqual(ESTABLISHED, got["no_effect_after_revocation"]["status"])
        self.assertIn("'\\u0441laude'", notes)
        for run in (sign_head(self.folder(RUN_C)), self.witness_text()):  # nothing after T; the agent's own effect after T
            self.assertNotIn("under other names", self.judge(run)[2])

    def test_a_call_after_the_revocation_under_a_lookalike_name_is_refused(self):
        self.refused(self.gate_text(agent="claude", agent_id="another-key"), "only looks like")
        self.refused(self.phone(lambda p: p + [{**p[11], "agent": "Claude-Remote"}]), "only looks like")

    def test_control_how_a_question_ended_may_name_the_agent_the_gates_way(self):
        # Index 6 is the outcome of the agent's own question (index 5), written under the gate's name for it
        got, attempts, _ = self.judge(self.phone(lambda p: p[:6] + p[7:] + [{**p[6], "time": "2026-12-15T14:08:00.000Z", "agent": "Claude-Remote", "note": "approve"}]))
        self.assertIn("admitted", [a["result"] for a in attempts])
        self.assertEqual(CONTRADICTED, got["revocation_enforced"]["status"])

    def test_control_another_agents_call_and_the_same_key_under_another_spelling(self):
        self.assertEqual(["open_session_not_tested"], self.judge(self.gate_text(agent="other", agent_id="another-key"))[0]["revocation_enforced"]["findings"])
        self.assertEqual(CONTRADICTED, self.judge(self.gate_text(agent="claude"))[0]["revocation_enforced"]["status"])  # same member key

    def test_no_script_reads_json_any_other_way(self):
        root = NOSAI.parent
        found = [f"{p.relative_to(root)}:{n}" for p in sorted(root.rglob("*.py"))
                 if not p.name.startswith(("test_", "make_")) and p.name != "strict_json.py"
                 for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1)
                 if "json.load" in line.replace("strict_json.loads(", "")]
        self.assertEqual([], found)

    def test_the_other_scripts_refuse_it_too(self):
        class Page(io.BytesIO):
            pass
        real = fetch_witness.urllib.request.urlopen
        fetch_witness.urllib.request.urlopen = lambda *a, **k: Page(b'{"rows":[],"head":{"n":1,"n":0}}')
        try:
            with tempfile.TemporaryDirectory() as d, self.assertRaisesRegex(ValueError, TWICE), contextlib.redirect_stdout(io.StringIO()):
                fetch_witness.main(["", str(Path(d) / "witness.json")])
        finally:
            fetch_witness.urllib.request.urlopen = real
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            for f in (NOSAI / "fixtures" / "C").iterdir():
                (d / f.name).write_bytes(f.read_bytes())
            (d / "keys.json").write_text((d / "keys.json").read_text().replace("{", '{"point_id":"x",', 1))
            (d / "bundle.json").write_text('{"v":"umbrella-evidence/1","v":"umbrella-evidence/1"}')
            excerpt = (NOSAI / "fixtures" / "F2" / "gate-excerpt.jsonl").read_text()
            (d / "excerpt.jsonl").write_text(excerpt.replace("{", '{"seq":1,', 1))
            pub = (NOSAI / "fixtures" / "F2" / "gate-public-key.txt").read_text().strip()
            for args in ([NOSAI / "verify_c.py", d], [NOSAI / "gate_excerpt.py", "check", d / "excerpt.jsonl", pub],
                         [Path(__file__).with_name("unpack.py"), d / "bundle.json", d / "keys.json", "a", d / "out"]):
                r = subprocess.run([sys.executable, "-I", *map(str, args)], capture_output=True, text=True)
                self.assertNotEqual(0, r.returncode, args[0])
                self.assertIn(TWICE, r.stdout + r.stderr, args[0])


# The inherited tests already run in test_gaps.py.
for _name in [n for n in vars(test_gaps.Gaps) if n.startswith("test_")]:
    setattr(Names, _name, None)
