#!/usr/bin/env python3
"""The command, on made-up facts files. Run: python3 -I tests/test_cli.py"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import LAYOUTS, ROOT, as_format_4, big_world, frozen, made_up, read, with_end

sys.path.insert(0, os.path.join(ROOT, "lab"))
import score_rules                                        # noqa: E402

from tpwaits import cli, report                           # noqa: E402

L = LAYOUTS["lab_shape"]


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Judge(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def facts4(self, world, name="facts4.jsonl"):
        source, _ = world.write(self.tmp.name, "w")
        with open(self.path(name), "w") as stream:
            for record in as_format_4(read(source)):
                stream.write(json.dumps(record) + "\n")
        return self.path(name)

    def test_a_settled_capture_exits_0_and_writes_findings(self):
        code, out, _ = run("judge", self.facts4(big_world(L)), "--out", self.path("findings.jsonl"))
        self.assertEqual(code, 0, out)
        self.assertIn("layout: confirmed_on_this_capture", out)
        self.assertIn("armed_verified", out)
        findings = read(self.path("findings.jsonl"))
        self.assertEqual(findings[0]["record"], "header")

    def test_an_unconfirmed_layout_exits_3_and_says_so(self):
        code, out, _ = run("judge", self.facts4(made_up.world_b(L)))
        self.assertEqual(code, 3)
        self.assertIn("could not be confirmed", out)

    def test_the_research_format_is_refused_without_the_lab_switch(self):
        source, _ = made_up.world_a(L).write(self.tmp.name, "three")
        code, _, err = run("judge", source)
        self.assertEqual(code, 2)
        self.assertIn("format 3", err)

    def test_lab_path_the_edges_are_byte_for_byte_what_the_frozen_tool_writes(self):
        cal, truth = made_up.world_a(L).write(self.tmp.name, "cal")
        profile = frozen.calibrate(frozen.Facts(cal), frozen.load_truth(truth))
        with open(self.path("profile.json"), "w") as stream:
            json.dump(profile, stream)
        for name, world in (("a", made_up.world_a(L)), ("b", made_up.world_b(L))):
            source, key = world.write(self.tmp.name, name)
            expected_hash = frozen.write_json_lines(self.path("old.jsonl"), frozen.extract(frozen.Facts(source), profile))
            code, out, _ = run("judge", source, "--layout", self.path("profile.json"), "--lab-format-3",
                               "--lab-edges", self.path("new.jsonl"), "--quiet")
            self.assertEqual(code, 3)                       # the research format never counts as fully read
            with open(self.path("old.jsonl"), "rb") as old, open(self.path("new.jsonl"), "rb") as new:
                self.assertEqual(old.read(), new.read(), name)
            self.assertIn(expected_hash, out)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(score_rules.main(["--edges", self.path("new.jsonl"), "--truth", key,
                                                   "--out", self.path("score.json")]), 0)

    def test_the_blind_run_chain_passes_on_a_made_up_run_with_no_layout_handed_over(self):
        """The chain of lab/V0-ORDER.md, step 6: judge with the tool's own choice of layout, then grade.

        The test program's two processes have an answer key. The ordinary programs around them have none;
        they give the capture enough waits for the layout to be confirmed.
        """
        world = big_world(L, world=made_up.world_b(L))
        source, key = world.write(self.tmp.name, "run")
        with open(self.path("facts.jsonl"), "w") as stream:
            for record in as_format_4(read(source)):
                stream.write(json.dumps(record) + "\n")
        code, _, err = run("judge", self.path("facts.jsonl"), "--quiet",
                           "--out", self.path("findings.jsonl"), "--lab-edges", self.path("edges.jsonl"))
        self.assertIn(code, (0, 3), err)
        header = read(self.path("findings.jsonl"))[0]
        self.assertEqual(header["layout"]["evidence"], "confirmed_on_this_capture")
        with contextlib.redirect_stdout(io.StringIO()):
            graded = score_rules.main(["--edges", self.path("edges.jsonl"), "--truth", key,
                                       "--out", self.path("grade.json")])
        with open(self.path("grade.json")) as stream:
            grade = json.load(stream)
        self.assertEqual(graded, 0, grade)
        self.assertEqual(grade["verdict"], "PASS")
        self.assertEqual(grade["frozen_scorer"]["armed_waits_expected"], 5)
        self.assertEqual(grade["frozen_scorer"]["armed_waits_recovered"], 5)
        self.assertEqual(grade["frozen_scorer"]["idle_waits_reported_armed_but_unverified"], [])

    def test_the_blind_run_chain_fails_a_run_whose_layout_could_not_be_confirmed(self):
        """Too few waits to confirm a layout: the tool shows no callback, so the run is a FAIL, not a crash."""
        source, key = made_up.world_b(L).write(self.tmp.name, "small")
        with open(self.path("facts.jsonl"), "w") as stream:
            for record in as_format_4(read(source)):
                stream.write(json.dumps(record) + "\n")
        code, _, _ = run("judge", self.path("facts.jsonl"), "--quiet", "--lab-edges", self.path("edges.jsonl"))
        self.assertEqual(code, 3)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(score_rules.main(["--edges", self.path("edges.jsonl"), "--truth", key,
                                               "--out", self.path("grade.json")]), 1)

    def test_a_layout_file_from_another_build_is_refused(self):
        cal, truth = made_up.world_a(L).write(self.tmp.name, "cal")
        profile = dict(frozen.calibrate(frozen.Facts(cal), frozen.load_truth(truth)), build_key="another|1|build")
        with open(self.path("profile.json"), "w") as stream:
            json.dump(profile, stream)
        code, _, err = run("judge", cal, "--layout", self.path("profile.json"), "--lab-format-3")
        self.assertEqual(code, 2)
        self.assertIn("another Windows build", err)


    def test_summary_prints_only_the_header_lines(self):
        code, out, _ = run("judge", self.facts4(big_world(L)), "--summary")
        self.assertEqual(code, 0)
        self.assertIn("layout numbers", out)
        self.assertIn("callback position: assumed_from_known_layout", out)
        self.assertNotIn("armed_verified", out)

    def test_the_header_tells_what_was_not_read_from_waiters_no_program_accounts_for(self):
        """Two different things. The lab has the second in every capture (step 12b), and nothing unread."""
        world = big_world(L)
        target = made_up.ev(world, 200, 99, truth=False)
        world.wait_lists[target[0]].append({"block": made_up.short(0xFFFFA00000F00000), "wait_type": 2, "block_state": 4,
                                            "wait_key": 0, "queue": made_up.short(0xFFFFA00000EEE000),
                                            "object": made_up.short(target[0])})
        code, out, _ = run("judge", self.facts4(world), "--summary")
        self.assertEqual(code, 3)
        self.assertIn("NO PROGRAM: 1 kernel waiters are tied to no program that was read (waiting on: Event 1)", out)
        self.assertNotIn("NOT READ", out)
        # Something that really was not read is still printed as such.
        records = [record for record in read(self.path("facts4.jsonl")) if record["kind"] != "end"]
        records.append({"kind": "handle_error", "pid": None, "eprocess": "0x1", "error": "process not read"})
        with open(self.path("lost.jsonl"), "w") as stream:
            stream.writelines(json.dumps(record) + "\n" for record in with_end(records))
        code, out, _ = run("judge", self.path("lost.jsonl"), "--summary")
        self.assertIn("NOT READ: 1 programs could not be read at all", out)
        self.assertIn("NO PROGRAM: 1 kernel waiters", out)

    def test_a_missing_or_damaged_file_is_refused_in_one_line(self):
        """Review finding L3: no Python error on the screen."""
        for argv in (("judge", self.path("no-such-file.jsonl")),
                     ("judge", self.facts4(big_world(L)), "--layout", self.path("no-such-layout.json"))):
            code, _, err = run(*argv)
            self.assertEqual((code, len(err.strip().splitlines())), (2, 1), err)
            self.assertTrue(err.startswith("refused:"))
        with open(self.path("junk.jsonl"), "w") as stream:
            stream.write("this is not JSON\n")
        code, _, err = run("judge", self.path("junk.jsonl"))
        self.assertEqual(code, 2)
        self.assertIn("line 1", err)

    def test_the_shipped_layout_is_checked_against_a_lab_profile(self):
        """lab/STEP12-ORDER.md uses this to compare the typed-in numbers with the lab's real profile."""
        cal, truth = made_up.world_a(L).write(self.tmp.name, "cal")
        profile = frozen.calibrate(frozen.Facts(cal), frozen.load_truth(truth))
        with open(self.path("same.json"), "w") as stream:
            json.dump(profile, stream)
        code, out, _ = run("layouts", "--check", self.path("same.json"))
        self.assertEqual(code, 0)
        self.assertIn("SAME numbers", out)
        profile["tp_wait"]["callback_off"] += 8
        with open(self.path("other.json"), "w") as stream:
            json.dump(profile, stream)
        code, out, _ = run("layouts", "--check", self.path("other.json"))
        self.assertEqual(code, 1)
        self.assertIn("DIFFERENT numbers", out)


class TheNamedFunctionsLine(unittest.TestCase):
    """The screen's NAMED FUNCTIONS line names the six functions most often called, however the first line's
    list is ordered when it reaches the screen."""

    def test_the_six_most_often_are_shown_whatever_order_the_list_comes_in(self):
        # A findings file is written with its keys sorted by name, so a list read back from one is in the
        # order of the names, not of the counts. The plugin's way prints after reading the file back; the own
        # reader's way prints what the judge handed it. Lab round L4 saw the two screens differ on six
        # captures for this reason alone: the plugin's way showed the first six by name and left out
        # functions called more often. Both ways must show the same six: most often first, a tie by name.
        counts = {"a.dll!One": 1, "b.dll!Two": 1, "c.dll!Three": 5, "d.dll!Four": 1, "e.dll!Five": 1,
                  "f.dll!Six": 1, "g.dll!Seven": 2, "h.dll!Eight": 2}
        wanted = "most often: c.dll!Three (5), g.dll!Seven (2), h.dll!Eight (2), a.dll!One (1), b.dll!Two (1), " \
                 "d.dll!Four (1)"
        by_count = dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))
        by_name = dict(sorted(counts.items()))
        self.assertNotEqual(list(by_count), list(by_name))
        lines = []
        for listed in (by_count, by_name):
            header = dict(self.header(), functions_named={"rows": sum(counts.values()), "by_function": listed})
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                cli.print_header([header])
            line = [text for text in out.getvalue().splitlines() if "NAMED FUNCTIONS" in text]
            self.assertEqual(len(line), 1, out.getvalue())
            self.assertTrue(line[0].endswith(wanted), line[0])
            lines.append(line[0])
        self.assertEqual(lines[0], lines[1])

    def header(self):
        """The first line of findings the judge makes from a made-up capture."""
        with tempfile.TemporaryDirectory() as folder:
            source, _ = big_world(L).write(folder, "w")
            facts = os.path.join(folder, "facts4.jsonl")
            with open(facts, "w") as stream:
                for record in as_format_4(read(source)):
                    stream.write(json.dumps(record) + "\n")
            findings = os.path.join(folder, "findings.jsonl")
            code, out, _ = run("judge", facts, "--out", findings)
            self.assertEqual(code, 0, out)
            return read(findings)[0]


class TheEndedLine(unittest.TestCase):
    """Rule A110: the screen says how many programs show the signs of having ended, next to the HANDLES line,
    only when it is not 0. It says what was seen (three fields of each kernel record), and that there was no
    handle table to read; not that the programs "had ended" or "hold no handles" (the review, 2026-12-01)."""

    def lines(self, header):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.print_header([header])
        return out.getvalue().splitlines()

    def test_the_line_is_printed_when_programs_had_ended(self):
        header = TheNamedFunctionsLine.header(self)
        header["handle_inventory"] = dict(header["handle_inventory"], programs_ended=4321)
        header["handle_walk"] = "one handle walk, no second walk to check it against"
        lines = self.lines(header)
        ended = [line for line in lines if line.startswith("  ENDED: ")]
        self.assertEqual(ended, [cli.ENDED_LINE % 4321])
        self.assertIn("4321 programs show the signs of having ended", ended[0])
        # What was seen (a null pointer, not the absence of a table), that the programs were NOT EXAMINED, and
        # why the run is not settled: the header must say it by itself (the adversarial reviewer of rule A116).
        for words in ("a null handle-table pointer", "an exit time", "no threads left",
                      "the tool read no handle table of theirs", "did not examine them", "not_analysed",
                      "the run is not settled"):
            self.assertIn(words, ended[0])
        for words in ("had ended", "hold no handles", "there was no handle table"):
            self.assertNotIn(words, ended[0])
        # Next to the HANDLES line: right after it.
        self.assertEqual(lines.index(ended[0]) - 1, [index for index, line in enumerate(lines)
                                                      if line.startswith("  HANDLES: ")][0])

    def test_one_program(self):
        header = TheNamedFunctionsLine.header(self)
        header["handle_inventory"] = dict(header["handle_inventory"], programs_ended=1)
        self.assertIn(cli.ENDED_LINE_ONE, self.lines(header))
        self.assertIn("1 program shows the signs of having ended", cli.ENDED_LINE_ONE)
        for words in ("a null handle-table pointer", "the tool read no handle table of it", "did not examine it",
                      "not_analysed", "the run is not settled"):
            self.assertIn(words, cli.ENDED_LINE_ONE)
        for words in ("holds no handles", "there was no handle table"):
            self.assertNotIn(words, cli.ENDED_LINE_ONE)

    def test_no_line_and_no_stop_when_the_count_was_not_believed(self):
        # The judge did not believe the file's count (rule A113): the capture's gaps say so. The screen then
        # prints no ENDED line: it would say a number the findings do not stand behind. And a count that is
        # not a number (a file made by hand) must not stop the screen with a traceback.
        def doubt(counted, **more):
            return report.ended_doubt_text(dict({"marked": 1, "counted": counted, "repeated": 0, "with_handles": 0},
                                                **more))
        for count, gap in ((2, doubt(2)), ("1", doubt("not a whole number")), ([1], doubt("not a whole number")),
                           (1, doubt(1, repeated=1)), (1, doubt(1, with_handles=1))):
            with self.subTest(count=count):
                header = TheNamedFunctionsLine.header(self)
                header["handle_inventory"] = dict(header["handle_inventory"], programs_ended=count)
                header["capture_gaps"] = list(header["capture_gaps"]) + [gap]
                lines = self.lines(header)
                self.assertFalse([line for line in lines if line.startswith("  ENDED: ")])
                self.assertIn("  NOT READ: " + gap, lines)

    def test_a_count_that_is_not_a_number_never_stops_the_screen(self):
        # Even with no gap beside it (a findings file made by hand): no line, no traceback.
        for count in ("1", [1], {"n": 1}, 1.5, True, -3):
            with self.subTest(count=count):
                header = TheNamedFunctionsLine.header(self)
                header["handle_inventory"] = dict(header["handle_inventory"], programs_ended=count)
                self.assertFalse([line for line in self.lines(header) if line.startswith("  ENDED: ")])

    def test_no_line_when_none_had_ended(self):
        header = TheNamedFunctionsLine.header(self)
        self.assertNotIn("programs_ended", header["handle_inventory"])
        for inventory in (header["handle_inventory"], dict(header["handle_inventory"], programs_ended=0)):
            with self.subTest(inventory=inventory.get("programs_ended")):
                header["handle_inventory"] = inventory
                self.assertFalse([line for line in self.lines(header) if "ENDED" in line])


class TheLayoutLabel(unittest.TestCase):
    """The screen's first line names the known layout whose numbers this capture's equal. On a capture of
    Windows 11 it read "layout: confirmed_on_this_capture (Windows Server 2022, build 20348 (...))", as if the
    capture were that Windows. The name is now said to be the known layout's. The findings file is not changed."""

    NAME = "Windows Server 2022, build 20348 (the lab's evaluation image)"

    def first_line(self, evidence, source):
        header = TheNamedFunctionsLine.header(self)
        header["layout"] = dict(header["layout"], evidence=evidence, source=source)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.print_header([header])
        return out.getvalue().splitlines()[0]

    def test_a_confirmed_layout_is_named_as_the_known_layout(self):
        line = self.first_line("confirmed_on_this_capture", self.NAME)
        self.assertTrue(line.endswith('| layout: confirmed_on_this_capture (the numbers of the known layout "%s")'
                                      % self.NAME), line)

    def test_every_other_form_of_the_line_is_as_it_was(self):
        for evidence, source, words in (
                ("not_confirmed", None, "layout: not_confirmed (kernel side only)"),
                ("lab_tested", self.NAME, "layout: lab_tested (%s)" % self.NAME),
                ("derived_from_this_capture", "worked out from this capture",
                 "layout: derived_from_this_capture (worked out from this capture)"),
                ("given", "a layout file", "layout: given (a layout file)")):
            with self.subTest(evidence=evidence):
                self.assertTrue(self.first_line(evidence, source).endswith("| " + words))

    def test_the_findings_file_keeps_the_name_as_it_was(self):
        header = TheNamedFunctionsLine.header(self)
        self.assertEqual(header["layout"]["evidence"], "confirmed_on_this_capture")
        self.assertNotIn("known layout", header["layout"]["source"])


class Run(unittest.TestCase):
    def test_the_volatility_command_line(self):
        """Volatility's own options before the plugin's name, the plugin's options after it."""
        import argparse
        args = argparse.Namespace(offline=True, capture="mem.raw", out_dir="out", taken="paused", dump_facts=True)
        command = cli.volatility_command("vol", args)
        name = command.index(cli.PLUGIN_NAME)
        self.assertEqual(command[:name], ["vol", "--offline", "-q", "-p", cli.PLUGIN_DIR, "-f", "mem.raw", "-o", "out"])
        self.assertEqual(command[name + 1:], ["--taken", "paused", "--dump-facts"])
        args.offline, args.dump_facts = False, False
        self.assertEqual(cli.volatility_command("vol", args)[1], "-q")

    def test_a_folder_that_is_not_empty_is_refused(self):
        """Volatility never overwrites: into a used folder it writes a second file, and we would read the first."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        open(os.path.join(tmp.name, "something"), "w").close()
        code, _, err = run("run", "capture.raw", "--reader", "volatility", "--vol", sys.executable, "--out-dir", tmp.name)
        self.assertEqual(code, 2)
        self.assertIn("not empty", err)

    def test_without_volatility_it_says_so_in_one_line(self):
        code, _, err = run("run", "capture.raw", "--reader", "volatility", "--vol", "no-such-volatility-command")
        self.assertEqual(code, 2)
        self.assertEqual(len(err.strip().splitlines()), 1)
        self.assertIn("Volatility 3 was not found", err)

    def test_the_known_layouts_are_listed(self):
        code, out, _ = run("layouts")
        self.assertEqual(code, 0)
        self.assertIn("20348", out)
        self.assertIn("kernel identity: recorded | ntdll identity: recorded", out)


class VersionAndHelp(unittest.TestCase):
    """C1-7: "tpwaits --version" names the version, and the top help says what the tool lists."""

    def test_version_prints_the_tool_and_its_version(self):
        from tpwaits import __version__
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as stop:
            cli.main(["--version"])
        self.assertEqual(stop.exception.code, 0)
        self.assertEqual(out.getvalue(), "tpwaits %s\n" % __version__)
        self.assertEqual(__version__, "0.10.0")

    def test_the_top_help_names_waits_and_timers(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["-h"])
        text = " ".join(out.getvalue().split())
        self.assertIn("Lists armed Windows thread-pool waits and timers from a memory capture.", text)
        self.assertIn("--version", text)


class NoKnownLayouts(unittest.TestCase):
    """C1-8: the lab flag --no-known-layouts, through the command line: the layout is then worked out from the
    facts alone, where without it the same facts match a known layout."""

    def test_the_flag_makes_the_layout_come_from_the_facts_alone(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        source, _ = big_world(L).write(tmp.name, "w")
        facts = os.path.join(tmp.name, "facts4.jsonl")
        with open(facts, "w") as stream:
            for record in as_format_4(read(source)):
                stream.write(json.dumps(record) + "\n")
        evidence = {}
        for flags in ((), ("--no-known-layouts",)):
            findings = os.path.join(tmp.name, "findings-%d.jsonl" % len(flags))
            code, _, err = run("judge", facts, "--quiet", "--out", findings, *flags)
            self.assertIn(code, (0, 3), err)
            evidence[flags] = read(findings)[0]["layout"]["evidence"]
        self.assertEqual(evidence[()], "confirmed_on_this_capture")
        self.assertEqual(evidence[("--no-known-layouts",)], "derived_from_this_capture")


class BaselineCommand(unittest.TestCase):
    """F2: "tpwaits baseline <make|check|show|diff|compare>" runs tpwaits.baseline.main with the rest of the
    arguments, "-h" included, and returns its exit code. "python3 -m tpwaits.baseline" keeps working."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def findings(self):
        """A findings file judged from a golden facts file by the command itself."""
        path = os.path.join(self.tmp.name, "findings.jsonl")
        code, out, _ = run("judge", os.path.join(ROOT, "tests", "golden", "default.jsonl"), "--out", path,
                           "--quiet")
        # 3, not settled: the file's kernel32.dll list of functions was not in that made-up capture, so its
        # armed rows could not be named, and the capture's gaps say so (tests/test_not_checked.py).
        self.assertEqual(code, 3, out)
        return path

    def test_it_is_listed_in_the_help_with_one_line(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as stop:
            cli.main(["-h"])
        self.assertEqual(stop.exception.code, 0)
        lines = [line for line in out.getvalue().splitlines() if line.strip().startswith("baseline ")]
        self.assertEqual(len(lines), 1, out.getvalue())
        self.assertIn("{run,judge,layouts,note,baseline}", out.getvalue())

    def test_it_runs_make_check_show_and_compare(self):
        findings = self.findings()
        made = os.path.join(self.tmp.name, "baseline.jsonl")
        code, out, err = run("baseline", "make", findings, "--out", made, "--says", "Made-up data for a test")
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.splitlines()[-1].startswith("Baseline written to "))
        code, out, err = run("baseline", "check", made)
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("WHOLE: "))
        code, out, _ = run("baseline", "show", made, "--programs")
        self.assertEqual(code, 0)
        compared = os.path.join(self.tmp.name, "compared.jsonl")
        code, out, _ = run("baseline", "compare", findings, "--baseline", made, "--out", compared)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(compared))
        code, out, _ = run("baseline", "diff", made, made)
        self.assertEqual(code, 0)

    def test_it_passes_help_through_with_its_own_name(self):
        for argv in (["baseline", "-h"], ["baseline", "compare", "-h"]):
            with self.subTest(argv=argv):
                code, out, err = run(*argv)
                self.assertEqual((code, err), (0, ""))
                self.assertTrue(out.startswith("usage: tpwaits baseline"), out)
                self.assertNotIn("tpwaits.baseline", out)
        self.assertIn("--baseline", run("baseline", "compare", "-h")[1])

    def test_a_refused_input_gives_2_and_one_line(self):
        missing = os.path.join(self.tmp.name, "no-such-findings.jsonl")
        for argv in (["baseline"], ["baseline", "nothing"],
                     ["baseline", "make", missing, "--out", os.path.join(self.tmp.name, "b.jsonl")],
                     ["baseline", "make", missing, "--out", os.path.join(self.tmp.name, "b.jsonl"), "--says", "x"],
                     ["baseline", "compare", missing, "--out", "y.jsonl", "--top", "many"]):
            with self.subTest(argv=argv):
                code, out, err = run(*argv)
                self.assertEqual((code, out), (2, ""))
                self.assertEqual(len(err.splitlines()), 1, err)
                self.assertTrue(err.startswith("Refused: "), err)

    def test_the_command_line_runs_both_ways(self):
        import subprocess
        made = os.path.join(self.tmp.name, "baseline.jsonl")
        findings = self.findings()
        for module, out in (("tpwaits", made), ("tpwaits.baseline", made + "2")):
            argv = ([sys.executable, "-B", "-m", module] + (["baseline"] if module == "tpwaits" else [])
                    + ["make", findings, "--out", out, "--says", "Made-up data for a test"])
            with self.subTest(module=module):
                done = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, done.stderr)
        with open(made, "rb") as one, open(made + "2", "rb") as two:
            self.assertEqual(one.read(), two.read())
        done = subprocess.run([sys.executable, "-B", "-m", "tpwaits", "baseline", "check", "no-such-file"], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)
