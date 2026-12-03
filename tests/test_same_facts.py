#!/usr/bin/env python3
"""The lab's general "same facts apart from what is new" check. Run: python3 -I tests/test_same_facts.py

Two readings of the reader test's made-up capture: "old" has the timer lines but not the lines that name
functions; "new" has both. That is kit v6 against the kit after it.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT, with_end
import test_plugin as made                                  # noqa: E402

sys.path.insert(0, os.path.join(ROOT, "lab"))
import same_facts as check                                  # noqa: E402

NEW_KINDS = ("export", "exports_not_read")


def readings():
    kernel, user, proc = made.capture(timer=True)
    made.timer_queue(kernel, user, proc)
    made.map_image(user, made.K32, made.module_image((("FirstFunction", 0x1000),)))
    new = made.run_reader(kernel, user, [proc])[1]
    old = with_end([dict(r, reader="tpwaits 0.4.0") if r["kind"] == "meta" else r for r in new if r["kind"] not in NEW_KINDS])
    return old, new


class Same(unittest.TestCase):
    def setUp(self):
        self.old, self.new = readings()

    def test_the_new_kinds_are_set_aside_and_the_rest_must_be_equal(self):
        self.assertTrue(any(r["kind"] == "export" for r in self.new))
        verdict, lines = check.compare(self.old, self.new, only_new=NEW_KINDS)
        self.assertTrue(verdict, lines)
        self.assertTrue(lines[-1].startswith("SAME"))
        verdict, lines = check.compare(self.old, self.new)                      # not told what is new: different
        self.assertFalse(verdict)

    def test_a_changed_a_missing_and_an_added_line_are_each_caught(self):
        changed = [dict(r, type="Mutant") if r["kind"] == "handle" and r["h"] == "0x4" else r for r in self.new]
        verdict, lines = check.compare(self.old, changed, only_new=NEW_KINDS)
        self.assertFalse(verdict)
        self.assertIn('"handle": 1', lines[-1])
        missing = [r for r in self.new if not (r["kind"] == "handle" and r["h"] == "0x4")]
        self.assertFalse(check.compare(self.old, missing, only_new=NEW_KINDS)[0])
        added = self.new[:5] + [self.new[4]] + self.new[5:]
        self.assertFalse(check.compare(self.old, added, only_new=NEW_KINDS)[0])

    def test_a_changed_timer_line_is_caught_when_timers_are_not_new(self):
        changed = [dict(r, rings_open=3) if r["kind"] == "timer_heap" else r for r in self.new]
        self.assertFalse(check.compare(self.old, changed, only_new=NEW_KINDS)[0])

    def test_only_the_named_fields_of_the_first_line_may_differ(self):
        new = [dict(self.new[0], brand_new=1)] + self.new[1:]
        self.assertFalse(check.compare(self.old, new, only_new=NEW_KINDS)[0])
        self.assertTrue(check.compare(self.old, new, only_new=NEW_KINDS, new_meta=("brand_new",))[0])
        other = [dict(self.new[0], capture_taken="running")] + self.new[1:]
        self.assertFalse(check.compare(self.old, other, only_new=NEW_KINDS, new_meta=("brand_new",))[0])

    def test_a_kind_that_may_grow_must_keep_every_old_line(self):
        grown = self.new[:-1] + [{"kind": "behind", "pid": made.PID, "addr": "0x1f000000100", "hex": "11" * 8}]
        grown = with_end(grown)
        self.assertFalse(check.compare(self.old, grown, only_new=NEW_KINDS)[0])            # not allowed to grow
        self.assertTrue(check.compare(self.old, grown, only_new=NEW_KINDS, may_grow=("behind",))[0])
        had_one = with_end(self.old[:-1] + [{"kind": "behind", "pid": made.PID, "addr": "0x1f000000100", "hex": "11" * 8}])
        verdict, lines = check.compare(had_one, self.new, only_new=NEW_KINDS, may_grow=("behind",))
        self.assertFalse(verdict)                                                           # an old line is gone
        self.assertIn("old lines of a kind that may grow are gone: 1", lines[-1])

    def test_a_kind_written_differently_on_purpose_is_left_out_of_both_and_counted(self):
        fewer = with_end([r for r in self.new if not (r["kind"] == "export" and r["rva"] == "0x1000")])
        verdict, lines = check.compare(fewer, self.new, changed=NEW_KINDS)
        self.assertTrue(verdict, lines)
        self.assertTrue(any("'export', written differently on purpose" in line for line in lines))
        changed = [dict(r, type="Mutant") if r["kind"] == "handle" and r["h"] == "0x4" else r for r in self.new]
        self.assertFalse(check.compare(fewer, changed, changed=NEW_KINDS)[0])              # the rest still counts

    def test_an_old_file_that_already_has_the_new_kinds_is_refused(self):
        verdict, lines = check.compare(self.new, self.new, only_new=NEW_KINDS)
        self.assertIsNone(verdict)
        self.assertIn("REFUSED", lines[-1])

    def test_the_script_and_its_exit_codes(self):
        with tempfile.TemporaryDirectory() as folder:
            def write(name, records):
                path = os.path.join(folder, name)
                with open(path, "w") as stream:
                    stream.write("".join(json.dumps(r) + "\n" for r in records))
                return path
            old, new = write("old", self.old), write("new", self.new)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(check.main([old, new, "--only-new", "export,exports_not_read"]), 0)
            self.assertIn("SAME", out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(check.main([old, new]), 1)
                self.assertEqual(check.main([new, new, "--only-new", "export"]), 2)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(check.main([old, os.path.join(folder, "none")]), 2)


if __name__ == "__main__":
    unittest.main()
