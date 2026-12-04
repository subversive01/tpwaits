#!/usr/bin/env python3
"""The direct synthetic source reproduces every current golden facts fixture."""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GOLDEN = os.path.join(ROOT, "tests", "golden")
CHECK = os.path.join(GOLDEN, "make_golden.py")
sys.path.insert(0, ROOT)
sys.path.insert(0, GOLDEN)

import make_golden as golden                                # noqa: E402


STANDALONE_FORMAT_KINDS = {
    "meta", "proc", "handle_error", "handle_page_unreadable", "handle_untyped", "handle", "inventory",
    "object", "packet", "packet_not_read", "reader_note", "umem_error", "umem", "window_not_read", "behind",
    "state", "timer_heap", "timer", "timer_not_read", "vad", "vad_error", "export", "exports_not_read",
    "exports_none", "end",
}


def records_of(name):
    with open(golden.path_of(name), "rb") as stream:
        return golden.records_from_bytes(stream.read())


class GoldenFacts(unittest.TestCase):
    def test_every_current_scenario_matches_without_writing(self):
        done = subprocess.run([sys.executable, "-I", "-B", CHECK, "--check"], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr or done.stdout)
        lines = done.stdout.splitlines()
        self.assertGreater(len(lines), 50)
        self.assertTrue(all(line.endswith(": SAME") for line in lines), done.stdout)

    def test_files_are_owned_by_a_scenario_or_named_as_historical(self):
        files = {name[:-len(golden.SUFFIX)] for name in os.listdir(GOLDEN) if name.endswith(golden.SUFFIX)}
        self.assertEqual(files, set(golden.SCENARIOS) | golden.HISTORICAL_FILES)

    def test_every_current_fixture_carries_fallback_values_or_a_named_exception(self):
        for name in golden.SCENARIOS:
            with self.subTest(scenario=name):
                self.assertEqual(golden.what_is_missing(records_of(name)),
                                 list(golden.ALLOWED_EMPTY.get(name, {})))

    def test_scenarios_cover_every_standalone_facts_kind_but_the_named_exceptions(self):
        written = {record["kind"] for name in golden.SCENARIOS for record in records_of(name)}
        self.assertGreaterEqual(len(golden.SCENARIOS), 50)
        self.assertEqual(written, STANDALONE_FORMAT_KINDS - golden.KINDS_NOT_MADE)


if __name__ == "__main__":
    unittest.main()
