#!/usr/bin/env python3
"""Writes the made-up sample: a facts file and the findings the tool must give for it.

Run: python3 -I release/make_example.py            write both files again (developer use)
     python3 -I release/make_example.py --check    judge the kept facts file and compare with the kept findings

Everything in the sample is invented by the tests' own world builder (tests/_worlds.py). No capture, no real
machine and no Volatility are involved. The check is what a user can do by hand with
`python3 -m tpwaits judge examples/made-up-facts.jsonl --out mine.jsonl` and a file compare: a release must not
carry a sample that the tool in it does not reproduce byte for byte.
"""
import contextlib
import io
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, ROOT)

from _worlds import LAYOUTS, as_format_4, big_world, read   # noqa: E402
from tpwaits import cli                                     # noqa: E402

FACTS = os.path.join(ROOT, "examples", "made-up-facts.jsonl")
FINDINGS = os.path.join(ROOT, "examples", "expected-findings.jsonl")


def judge(facts_path, folder):
    """The findings the tool writes for a facts file, as text."""
    findings_path = os.path.join(folder, "findings.jsonl")
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["judge", facts_path, "--out", findings_path, "--quiet"])
    if code != 0:
        raise SystemExit("the tool did not judge the made-up sample (exit %d)" % code)
    with open(findings_path, encoding="utf-8") as stream:
        return stream.read()


def build(folder):
    """The sample's two files as text: the facts, and the findings the tool writes for them."""
    world = big_world(LAYOUTS["lab_shape"], programs=4, waits=12, seed=7)
    source, _ = world.write(folder, "sample")
    facts_text = "".join(json.dumps(record, sort_keys=True) + "\n" for record in as_format_4(read(source)))
    facts_path = os.path.join(folder, "facts.jsonl")
    with open(facts_path, "w", encoding="utf-8") as stream:
        stream.write(facts_text)
    return facts_text, judge(facts_path, folder)


def main(argv):
    with tempfile.TemporaryDirectory() as folder:
        if "--check" in argv:
            try:
                with open(FINDINGS, encoding="utf-8") as stream:
                    kept = stream.read()
                same = judge(FACTS, folder) == kept
            except OSError:
                same = False
            print("sample: %s" % ("the tool reproduces the kept findings byte for byte" if same
                                  else "DIFFERS from the kept findings, or a sample file is missing"))
            return 0 if same else 1
        facts_text, findings_text = build(folder)
    os.makedirs(os.path.dirname(FACTS), exist_ok=True)
    for path, text in ((FACTS, facts_text), (FINDINGS, findings_text)):
        with open(path, "w", encoding="utf-8") as stream:
            stream.write(text)
        print("wrote %s (%d lines)" % (os.path.relpath(path, ROOT), text.count("\n")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
