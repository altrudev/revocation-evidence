#!/usr/bin/env python3
# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""A saved result says exactly which reader made it."""
import hashlib, json, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUN = sorted(p for p in (HERE / "samples").iterdir() if p.is_dir())[0]


def reader(folder):
    r = subprocess.run([sys.executable, "-I", str(folder / "umbrella/read_umbrella.py"), str(RUN)], capture_output=True, text=True)
    return json.loads(r.stdout)["reader"]


class ReaderVersion(unittest.TestCase):
    def test_the_result_names_every_file_of_the_reader(self):
        with tempfile.TemporaryDirectory() as t:
            copy = Path(t)
            (copy / "umbrella").mkdir()
            files = ("umbrella/read_umbrella.py", "umbrella/ots_proof.py", "check.py", "strict_json.py")
            for f in files:
                shutil.copy(HERE.parent / f, copy / f)
            first = reader(copy)
            self.assertEqual(first, {Path(f).name: hashlib.sha256((copy / f).read_bytes()).hexdigest() for f in files})
            for f in files:
                with open(copy / f, "a", encoding="utf-8") as h:
                    h.write("# changed\n")
                self.assertNotEqual(reader(copy)[Path(f).name], first[Path(f).name], f)


if __name__ == "__main__":
    unittest.main()
