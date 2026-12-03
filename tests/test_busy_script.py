#!/usr/bin/env python3
"""guest/busy/busy.ps1 cannot be run on this Mac: there is no Windows here. These are the checks that can be made
without running it. Run: python3 -I tests/test_busy_script.py

The second check is here because the first version failed it, and the Studio's reader found that, not this
session: a function assigned `$counts`, PowerShell names are not case-sensitive, and a function called
afterwards looks names up through its callers, so it got that value where it meant the script's `$Counts`.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT

FOLDER = os.path.join(ROOT, "guest", "busy")
NAME = r"\$([A-Za-z_][A-Za-z0-9_]*)"


def script():
    with open(os.path.join(FOLDER, "busy.ps1"), "rb") as stream:
        return stream.read()


def names_set(text):
    """Every name a piece of the script gives a value to, in lower case: `$x =`, `$x +=`, `$x++`, `foreach ($x in`."""
    found = set(re.findall(NAME + r"\s*(?:=(?!=)|\+=|\+\+)", text)) | set(re.findall(r"foreach \(" + NAME + r" in", text))
    return {name.lower() for name in found}


def split(text):
    """(the lines outside every function, {function name: its lines}). Functions here start at column 0 and
    end with a closing brace at column 0."""
    outside, functions, current = [], {}, None
    for line in text.splitlines():
        start = re.match(r"function ([A-Za-z-]+)", line)
        if start:
            current = start.group(1)
            functions[current] = []
        if current:
            functions[current].append(line)
            if line == "}":
                current = None
        else:
            outside.append(line)
    return "\n".join(outside), {name: "\n".join(lines) for name, lines in functions.items()}


class BusyScript(unittest.TestCase):
    def test_plain_text_with_windows_line_ends(self):
        for name in ("busy.ps1", "run.cmd", "busy.html", "busy.aspx"):
            with open(os.path.join(FOLDER, name), "rb") as stream:
                raw = stream.read()
            self.assertTrue(all(byte < 128 for byte in raw), name)
            self.assertEqual(raw.count(b"\r\n"), raw.count(b"\n"), name)

    def test_no_function_gives_a_value_to_a_name_the_script_itself_holds(self):
        outside, functions = split(script().decode("ascii"))
        held = names_set(outside) | {name.lower() for name in re.findall(NAME, outside.split("param(")[1].split(")")[0])}
        self.assertLessEqual({"root", "counts", "work", "jobs", "job"}, held)
        self.assertGreaterEqual(len(functions), 9)
        for name, text in functions.items():
            self.assertEqual(names_set(text) & held, set(), "function %s hides a name of the script" % name)

    def test_that_check_would_have_caught_the_first_version(self):
        outside, functions = split("$Counts = 1\r\nfunction Main {\r\n  $counts = Job-Counts\r\n}\r\n".replace("\r\n", "\n"))
        self.assertEqual(names_set(functions["Main"]) & names_set(outside), {"counts"})
        self.assertEqual(names_set("if ($a -eq 1) { $b++ }; $c += 2; foreach ($d in 1..3) {}; $e == 1"), {"b", "c", "d"})

    def test_it_uses_no_address_but_this_machines_own(self):
        text = script().decode("ascii")
        self.assertEqual(set(re.findall(r"https?://([^/'\"]+)", text)), {"127.0.0.1"})
        self.assertEqual(set(re.findall(r"-Server (\S+)", text)), {"127.0.0.1"})

    def test_the_lines_the_order_waits_for_are_in_it(self):
        text = script().decode("ascii")
        for line in ("'WDT-BUSY-SETUP-DONE'", "'WDT-READY BUSY'", "'WDT-BUSY scan started'", "'WDT-BUSY scan NOT started: '",
                     '"WDT-BUSY minute $minute counts: ', '"WDT-FAIL busy $Job "'):
            self.assertEqual(text.count(line), 1, line)


if __name__ == "__main__":
    unittest.main()
