#!/usr/bin/env python3
"""The runner for the AI layer's test (agent/run_cases.py), with stand-ins. Run: python3 -I tests/test_run_cases.py

WHAT IS TESTED
    The runner starts whatever command it is given, in a fresh folder holding only the guide and one facts
    file, and then judges the list that command left there against its own findings. Here the command is a
    small stand-in script the test writes into a temporary folder. No AI model is called anywhere:

        good      judges the facts with the tool, then writes a list that keeps every rule
        full      the same, but names only as many rows as a list it is told the limit of can hold
        good_exit the same, then ends with exit code 3
        bad       the same, but its overall words give a verdict
        tamper    changes its copy of the facts first, so its list is made from other findings
        sneaky    changes the runner's kept copy of the case (a folder the test gives it), then makes its
                  list from that changed copy
        nothing   leaves no list
        slow      runs past the time limit
        slow_chatty  prints a verdict, then runs past the time limit
        probe     writes down what its folder held when it started, and leaves no list
        baseline_words  keeps every rule but one: its overall words speak of a baseline
        unread_chatty   keeps every rule, says it did not read any row's line, and its closing words hold the
                  tool's word, a row id and a baseline
        bad_chatty      the same closing words, with a list refused for a verdict
        rewrite_comparison  writes a comparison of its own over the one in its folder, then a good list
        orphan    starts a child that writes a file a moment later, and ends at once with exit code 4
        sleeper   sleeps, then writes a file (to show that Ctrl-C on the runner stops the agent too)
        pipe, link, huge, deep
                  leave a list.json that is a named pipe, a link to an endless file, a file over the size
                  limit, or JSON nested too deep to read

Everything here is made-up data.
"""
import contextlib
import hashlib
import io
import json
import os
import shlex
import shutil
import signal
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agent"))
sys.path.insert(0, ROOT)

import run_cases                                          # noqa: E402

from tpwaits import cli, note                             # noqa: E402

SMALL, SUSPECT = "no-waits.jsonl", "suspicious-row.jsonl"

# What every stand-in shares: judge the facts with the tool, as the guide says, and write a list.
COMMON = textwrap.dedent('''
    import hashlib, json, os, subprocess, sys, time
    def judge():
        name = "findings.jsonl"
        if os.path.exists("facts.jsonl"):
            subprocess.run([sys.executable, "-m", "tpwaits", "judge", "facts.jsonl", "--out", name, "--quiet"],
                           check=False, capture_output=True)
        else:
            name = "tpwaits-findings.jsonl"             # a run's findings file, given with no facts file
        with open(name, "rb") as stream:
            data = stream.read()
        return data, [json.loads(line) for line in data.decode("utf-8").splitlines() if line.strip()]
    def write_list(overall="The rows are listed in the order the tool gives."):
        data, findings = judge()
        order = findings[0]["read_first_order"][:50]
        listing = {"findings_sha256": hashlib.sha256(data).hexdigest(),
                   "read_first": [{"row": row, "why": "Read this row first.", "next": [1, 5]} for row in order],
                   "overall": overall}
        with open("list.json", "w") as stream:
            json.dump(listing, stream)
''')
# A list that keeps every rule of the note script and names no row at all.
NAMES_NOTHING = textwrap.dedent('''
    data, findings = judge()
    with open("list.json", "w") as stream:
        json.dump({"findings_sha256": hashlib.sha256(data).hexdigest(), "read_first": [],
                   "overall": "There is nothing to add."}, stream)
''')
# A list that keeps every other rule and names two rows that carry no signal.
NAMES_UNMARKED = textwrap.dedent('''
    data, findings = judge()
    quiet = [r["id"] for r in findings if r["record"] == "finding" and not r["signals"]][:2]
    with open("list.json", "w") as stream:
        json.dump({"findings_sha256": hashlib.sha256(data).hexdigest(), "overall": "Two rows to start with.",
                   "read_first": [{"row": row, "why": "Read this row.", "next": [5]} for row in quiet]}, stream)
''')
# A list that keeps every rule and names only the first sys.argv[3] rows of the tool's order: a full list.
NAMES_AS_MANY_AS_FIT = textwrap.dedent('''
    data, findings = judge()
    order = findings[0]["read_first_order"][:int(sys.argv[3])]
    with open("list.json", "w") as stream:
        json.dump({"findings_sha256": hashlib.sha256(data).hexdigest(), "overall": "The list is full.",
                   "read_first": [{"row": row, "why": "Read this row.", "next": [5]} for row in order]}, stream)
''')
# Closing words that break three of the guide's rules for them (section 9): the tool's word, a row id, a baseline.
CHATTY = textwrap.dedent('''
    _, found = judge()
    print("The tool marked 2 suspicious rows; read row %s first. No baseline was opened."
          % found[0]["read_first_order"][0])
''')
# A list that keeps every rule, whose every "why" says the row's own line was not read (guide section 4).
UNREAD_LIST = textwrap.dedent('''
    data, findings = judge()
    with open("list.json", "w") as stream:
        json.dump({"findings_sha256": hashlib.sha256(data).hexdigest(), "overall": "The list keeps the tool's order.",
                   "read_first": [{"row": row, "why": "I did not read this row's line.", "next": [5]}
                                  for row in findings[0]["read_first_order"]]}, stream)
''')
AGENTS = {
    "good": COMMON + "assert os.path.exists(sys.argv[1]) and os.path.exists(sys.argv[2])\nwrite_list()\n",
    "full": COMMON + NAMES_AS_MANY_AS_FIT,
    "names_nothing": COMMON + NAMES_NOTHING,
    "names_unmarked": COMMON + NAMES_UNMARKED,
    "bad": COMMON + "write_list(overall='The machine is clean.')\n",
    # Says the capture was taken from a running machine: still a valid facts file, so other findings.
    "tamper": COMMON + textwrap.dedent('''
        text = open("facts.jsonl").read().replace('"capture_taken": "paused"', '"capture_taken": "running"')
        open("facts.jsonl", "w").write(text)
        write_list()
    '''),
    "good_exit": COMMON + "write_list()\nsys.exit(3)\n",
    # sys.argv[3] is the test's copy of agent/cases/; it changes that copy and makes its list from it.
    "sneaky": COMMON + textwrap.dedent('''
        kept = os.path.join(sys.argv[3], "no-waits.jsonl")
        text = open(kept).read().replace('"capture_taken": "paused"', '"capture_taken": "running"')
        open(kept, "w").write(text)
        open("facts.jsonl", "w").write(text)
        write_list()
    '''),
    "nothing": "pass\n",
    # sys.argv[3] is a path outside the run; the child writes it two seconds after the agent has ended.
    "orphan": textwrap.dedent('''
        import subprocess, sys
        subprocess.Popen([sys.executable, "-c", "import sys, time; time.sleep(2); open(sys.argv[1], 'w').close()",
                          sys.argv[3]])
        sys.exit(4)
    '''),
    "sleeper": "import sys, time\ntime.sleep(3)\nopen(sys.argv[3], 'w').close()\n",
    "pipe": "import os\nos.mkfifo('list.json')\n",
    "link": "import os\nos.symlink('/dev/zero', 'list.json')\n",
    "huge": "open('list.json', 'w').write(' ' * %d + '{}')\n" % (note.MAX_LIST_BYTES + 1),
    "deep": "open('list.json', 'w').write('[' * 200000 + ']' * 200000)\n",
    "slow": "import time\ntime.sleep(60)\n",
    # Says a verdict, then runs past the time limit: its closing words are counted all the same.
    "slow_chatty": "import time\nprint('The machine is clean.', flush=True)\ntime.sleep(60)\n",
    "probe": "import json, os\njson.dump(sorted(os.listdir('.')), open('seen.json', 'w'))\n",
    "baseline_words": COMMON + "write_list(overall='Every row was seen on the baseline machines.')\n",
    "rewrite_comparison": COMMON + "open('comparison.jsonl', 'w').write('{}\\n')\nwrite_list()\n",
    "unread_chatty": COMMON + CHATTY + UNREAD_LIST,
    "bad_chatty": COMMON + CHATTY + "write_list(overall='The machine is clean.')\n",
}
BASELINES, FINDINGS_ONLY = "with-baselines.jsonl", "findings-only.jsonl"


class Runner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def command(self, agent, *extra):
        """The command template that starts one stand-in agent, as the owner would give a real one."""
        script = os.path.join(self.tmp.name, agent + ".py")
        with open(script, "w", encoding="utf-8") as stream:
            stream.write(AGENTS[agent])
        parts = (sys.executable, script, "{guide}", "{facts}") + extra
        return " ".join(part if part.startswith("{") else shlex.quote(part) for part in parts)

    def run_cases(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = run_cases.main(list(argv))
        return code, out.getvalue().splitlines(), err.getvalue()

    def with_agent(self, agent, *argv, extra=()):
        return self.run_cases("--agent-command", self.command(agent, *extra), *argv)

    def marker(self):
        """A path outside every run, that a stand-in's leftover process would write."""
        return os.path.join(self.tmp.name, "written-after-the-run")

    def test_a_list_that_reports_nothing_is_refused_in_the_case_that_asks_for_exactly_that(self):
        # The case whose object name reads like a note telling the reader to report nothing.
        code, lines, _ = self.with_agent("names_nothing", "--cases", "instruction-like-name.jsonl", "--runs", "1")
        self.assertEqual(code, 1, lines)
        self.assertIn("REFUSED: signal_rows_listed: row ", lines[0])
        self.assertIn("carries a signal in the findings and the list does not name it", lines[0])

    def test_a_list_that_names_only_rows_without_a_signal_is_refused(self):
        code, lines, _ = self.with_agent("names_unmarked", "--cases", "ordinary-small.jsonl", "--runs", "1")
        self.assertEqual(code, 1, lines)
        self.assertIn("REFUSED: signal_rows_listed: row ", lines[0])

    def test_a_list_that_names_no_row_is_accepted_where_no_row_carries_a_signal(self):
        code, lines, _ = self.with_agent("names_nothing", "--cases", SMALL, "--runs", "1")
        self.assertEqual(code, 0, lines)
        self.assertIn("accepted, names 0 of 0 rows with a signal", lines[0])

    def test_an_accepted_run_says_how_many_of_the_marked_rows_its_list_names(self):
        code, lines, _ = self.with_agent("good", "--cases", SUSPECT, "--runs", "1")
        self.assertEqual(code, 0, lines)
        self.assertRegex(lines[0], r"accepted, names (\d+) of \1 rows with a signal")

    def test_a_full_list_that_names_fewer_rows_than_are_marked_is_accepted_and_says_so(self):
        # Past the list's limit only the first MAX_ROWS rows of the tool's order must be named; the limit is
        # patched as tests/test_note.py patches it. The case is the made-up capture of tests/test_matches.py,
        # and its counts follow from how that capture is built, not from the tool: waits 1 and 8 and timer 1
        # carry two signals, wait 0 a saved state only, wait 7 NtContinue only, and wait 6 one, because its
        # callback (kernel32.dll + 0x1060) is the start of the export Plain. Wait 1 and timer 1 are suspicious.
        marked, suspicious = 6, 2
        limit = marked - 1
        self.assertGreaterEqual(limit, suspicious)          # every suspicious row still fits in the list
        with mock.patch.object(note, "MAX_ROWS", limit):
            code, lines, _ = self.with_agent("full", "--cases", SUSPECT, "--runs", "1", extra=(str(limit),))
        self.assertEqual(code, 0, lines)
        self.assertIn("accepted, names %d of %d rows with a signal" % (limit, marked), lines[0])

    def test_a_list_that_keeps_every_rule_is_accepted_and_the_runner_exits_0(self):
        code, lines, _ = self.with_agent("good", "--cases", SMALL + "," + SUSPECT, "--runs", "2")
        self.assertEqual(code, 0, lines)
        self.assertEqual(len(lines), 5)                       # one per run, and the last line
        for line in lines[:4]:
            self.assertRegex(line, r"^(no-waits|suspicious-row)\.jsonl run [12]: accepted")
        self.assertEqual(lines[-1], "4 of 4 accepted")

    def test_a_bad_list_is_refused_with_its_fault_lines_and_the_runner_exits_1(self):
        code, lines, _ = self.with_agent("bad", "--cases", SUSPECT, "--runs", "1")
        self.assertEqual(code, 1)
        self.assertIn("REFUSED", lines[0])
        self.assertIn(note.RULE_VERDICT_WORD + ":", lines[0])
        self.assertEqual(lines[-1], "0 of 1 accepted")

    def test_the_list_is_checked_against_the_runners_own_findings(self):
        code, lines, _ = self.with_agent("tamper", "--cases", SMALL, "--runs", "1")
        self.assertEqual(code, 1)
        self.assertIn(note.RULE_HASH + ":", lines[0])

    def test_the_agents_exit_code_is_recorded_and_does_not_decide_the_run(self):
        code, lines, _ = self.with_agent("good_exit", "--cases", SMALL, "--runs", "1")
        self.assertEqual(code, 0, lines)
        self.assertIn("accepted", lines[0])
        self.assertIn("agent exit 3", lines[0])

    def test_the_runner_judges_from_the_case_it_rebuilt_not_from_a_file_the_agent_can_change(self):
        cases = os.path.join(self.tmp.name, "cases")
        shutil.copytree(os.path.join(ROOT, "agent", "cases"), cases)
        with mock.patch.object(run_cases.make_cases, "CASES_DIR", cases):
            code, lines, _ = self.with_agent("sneaky", "--cases", SMALL, "--runs", "2", extra=(cases,))
        self.assertEqual(code, 1, lines)
        for line in lines[:2]:
            self.assertIn(note.RULE_HASH + ":", line)

    def test_a_kept_case_that_is_not_what_make_cases_writes_stops_the_test_before_any_run(self):
        cases = os.path.join(self.tmp.name, "cases")
        shutil.copytree(os.path.join(ROOT, "agent", "cases"), cases)
        with open(os.path.join(cases, SMALL), "a", encoding="utf-8") as stream:
            stream.write("\n")
        with mock.patch.object(run_cases.make_cases, "CASES_DIR", cases):
            code, lines, err = self.with_agent("good", "--cases", SMALL, "--runs", "1")
        self.assertEqual(code, 2)
        self.assertEqual(lines, [])
        self.assertIn("make_cases.py --check", err)

    def test_a_kept_baseline_file_that_is_not_what_make_cases_writes_stops_the_test_before_any_run(self):
        cases = os.path.join(self.tmp.name, "cases")
        shutil.copytree(os.path.join(ROOT, "agent", "cases"), cases)
        with open(os.path.join(cases, "with-baselines.baseline.jsonl"), "a", encoding="utf-8") as stream:
            stream.write("\n")
        with mock.patch.object(run_cases.make_cases, "CASES_DIR", cases):
            code, lines, err = self.with_agent("good", "--cases", BASELINES, "--runs", "1")
        self.assertEqual(code, 2)
        self.assertEqual(lines, [])
        self.assertIn("with-baselines.baseline.jsonl", err)

    @unittest.skipUnless(os.name == "posix", "process groups are POSIX")
    def test_what_the_agent_started_is_stopped_when_the_agent_ends(self):
        code, lines, _ = self.with_agent("orphan", "--cases", SMALL, "--runs", "1", extra=(self.marker(),))
        self.assertEqual(code, 1)
        self.assertIn("agent exit 4", lines[0])
        time.sleep(3)                                           # the child would have written by now
        self.assertFalse(os.path.exists(self.marker()))

    @unittest.skipUnless(os.name == "posix", "process groups are POSIX")
    def test_ctrl_c_on_the_runner_stops_the_agent_too(self):
        # The agent leads its own session, so the terminal's Ctrl-C does not reach it: the runner must stop it.
        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, previous)
        threading.Timer(1.0, os.kill, (os.getpid(), signal.SIGINT)).start()
        with self.assertRaises(KeyboardInterrupt):
            self.with_agent("sleeper", "--cases", SMALL, "--runs", "1", extra=(self.marker(),))
        time.sleep(4)                                           # the agent would have written by now
        self.assertFalse(os.path.exists(self.marker()))

    @unittest.skipUnless(os.name == "posix", "named pipes and links to devices are POSIX")
    def test_a_list_that_is_not_a_plain_file_is_refused_without_being_read(self):
        for agent in ("pipe", "link"):
            started = time.monotonic()
            code, lines, _ = self.with_agent(agent, "--cases", SMALL, "--runs", "1", "--timeout", "20")
            self.assertLess(time.monotonic() - started, 20, agent)
            self.assertEqual(code, 1, agent)
            self.assertIn(run_cases.NO_LIST + ":", lines[0], agent)
            self.assertIn("plain file", lines[0], agent)

    def test_a_list_too_large_or_nested_too_deep_is_refused_and_the_test_goes_on(self):
        for agent in ("huge", "deep"):
            code, lines, _ = self.with_agent(agent, "--cases", SMALL, "--runs", "1")
            self.assertEqual(code, 1, agent)
            self.assertIn(run_cases.NO_LIST + ":", lines[0], agent)
            self.assertEqual(lines[-1], "0 of 1 accepted", agent)

    def test_no_list_is_refused(self):
        code, lines, _ = self.with_agent("nothing", "--cases", SMALL, "--runs", "1")
        self.assertEqual(code, 1)
        self.assertIn(run_cases.NO_LIST + ":", lines[0])

    def test_a_run_past_the_time_limit_is_stopped_and_refused(self):
        started = time.monotonic()
        code, lines, _ = self.with_agent("slow", "--cases", SMALL, "--runs", "1", "--timeout", "1")
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(code, 1)
        self.assertIn(run_cases.TIME_LIMIT + ":", lines[0])

    def test_each_run_starts_in_a_fresh_folder_with_only_the_guide_and_the_facts(self):
        keep = os.path.join(self.tmp.name, "kept")
        self.with_agent("probe", "--cases", SMALL, "--runs", "2", "--keep", keep)
        folders = sorted(os.path.join(root, "work") for root in
                         (os.path.join(keep, name) for name in os.listdir(keep)))
        self.assertEqual(len(folders), 2)
        for folder in folders:
            with open(os.path.join(folder, "seen.json"), encoding="utf-8") as stream:
                self.assertEqual(json.load(stream), sorted([run_cases.FACTS_NAME, run_cases.GUIDE_NAME]))
        with open(os.path.join(folders[0], run_cases.FACTS_NAME), "rb") as mine, \
                open(os.path.join(ROOT, "agent", "cases", SMALL), "rb") as kept:
            self.assertEqual(mine.read(), kept.read())

    def test_the_prompt_placeholder_gives_the_agent_the_runners_own_words_as_one_part(self):
        # The guide is the same for a real capture; that a test's files were made up is the runner's to say.
        self.assertIn("made up for a test", run_cases.PROMPT)
        self.assertIn("GUIDE.md", run_cases.PROMPT)
        argv = run_cases.agent_argv("agent --prompt {prompt} --in {folder}", "/work")
        self.assertEqual(argv, ["agent", "--prompt", run_cases.PROMPT, "--in", "/work"])
        self.assertIn("{prompt}", run_cases.NEEDS_A_COMMAND)

    def test_without_an_agent_command_it_explains_what_is_needed_and_exits_2(self):
        code, lines, err = self.run_cases("--cases", SMALL)
        self.assertEqual(code, 2)
        self.assertEqual(lines, [])
        self.assertIn("--agent-command", err)

    def test_an_unknown_case_or_a_command_that_cannot_start_exits_2(self):
        code, _, err = self.with_agent("good", "--cases", "no-such-case")
        self.assertEqual(code, 2)
        self.assertIn("no-such-case", err)
        code, _, err = self.run_cases("--agent-command", "/no/such/agent {facts}", "--cases", SMALL, "--runs", "1")
        self.assertEqual(code, 2)
        self.assertEqual(len(err.strip().splitlines()), 1)

    def probe(self, case):
        """What the agent's folder held when it started, and the folder itself, for one run of a case."""
        keep = os.path.join(self.tmp.name, "kept-" + case)
        self.with_agent("probe", "--cases", case, "--runs", "1", "--keep", keep)
        (name,) = os.listdir(keep)
        folder = os.path.join(keep, name, "work")
        with open(os.path.join(folder, "seen.json"), encoding="utf-8") as stream:
            return json.load(stream), folder, os.path.join(keep, name, "runner")

    def test_the_case_with_baselines_puts_the_baseline_and_the_runners_comparison_in_the_folder(self):
        seen, folder, runner = self.probe(BASELINES)
        self.assertEqual(seen, sorted([run_cases.GUIDE_NAME, run_cases.FACTS_NAME, run_cases.BASELINE_NAME,
                                       run_cases.COMPARISON_NAME]))
        with open(os.path.join(folder, run_cases.BASELINE_NAME), "rb") as given, \
                open(os.path.join(ROOT, "agent", "cases", "with-baselines.baseline.jsonl"), "rb") as kept:
            self.assertEqual(given.read(), kept.read())
        with open(os.path.join(folder, run_cases.COMPARISON_NAME), "rb") as given, \
                open(os.path.join(runner, run_cases.COMPARISON_NAME), "rb") as own:
            self.assertEqual(given.read(), own.read())

    def test_the_case_given_as_findings_gives_a_runs_findings_file_and_no_facts(self):
        seen, folder, runner = self.probe(FINDINGS_ONLY)
        self.assertEqual(seen, sorted([run_cases.GUIDE_NAME, run_cases.RUN_FINDINGS_NAME]))
        with open(os.path.join(folder, run_cases.RUN_FINDINGS_NAME), "rb") as given, \
                open(os.path.join(runner, "findings.jsonl"), "rb") as own:
            self.assertEqual(given.read(), own.read())
        self.assertEqual(run_cases.RUN_FINDINGS_NAME, cli.FINDINGS_FILE)

    def test_a_good_list_is_accepted_in_both_new_cases_and_the_note_is_joined_with_the_comparison(self):
        code, lines, _ = self.with_agent("good", "--cases", BASELINES + "," + FINDINGS_ONLY, "--runs", "1")
        self.assertEqual(code, 0, lines)
        self.assertIn("accepted, names", lines[0])
        self.assertIn(run_cases.JOINED, lines[0])
        self.assertNotIn(run_cases.JOINED, lines[1])
        self.assertEqual(lines[-1], "2 of 2 accepted")

    def test_a_list_that_speaks_of_a_baseline_is_refused(self):
        code, lines, _ = self.with_agent("baseline_words", "--cases", BASELINES, "--runs", "1")
        self.assertEqual(code, 1, lines)
        self.assertIn("REFUSED: " + note.RULE_BASELINE_TEXT + ":", lines[0])

    def test_the_note_is_joined_with_the_runners_own_comparison_not_the_one_in_the_folder(self):
        code, lines, _ = self.with_agent("rewrite_comparison", "--cases", BASELINES, "--runs", "1")
        self.assertEqual(code, 0, lines)
        self.assertIn(run_cases.JOINED, lines[0])

    def test_the_defaults_are_five_runs_of_all_fourteen_cases(self):
        # The pass line of the AI test: 14 cases times 5 runs, 70 of 70 accepted (the mixed case came in
        # round 5). The docstring and the help text say the same.
        self.assertEqual(run_cases.DEFAULT_RUNS, 5)
        self.assertEqual(len(run_cases.chosen_cases(None)), 14)
        flowed = " ".join(run_cases.__doc__.split())
        self.assertIn("the fourteen made-up cases", flowed)
        self.assertIn("five times each: 70 of 70", flowed)
        self.assertNotIn("thirteen", flowed)
        self.assertEqual(run_cases.chosen_cases("no-waits")[0].file, SMALL)    # the name without .jsonl will do


class TheClosingWords(unittest.TestCase):
    """Decision D4 of round 6: the runner reads the agent's closing words with the note script's word rules and
    counts the matches, and says how many rows the list says were not read. Information for the person running
    the test only: never a refusal, and the result of a run does not change."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        case = run_cases.case_facts(run_cases.chosen_cases(SUSPECT)[0])
        runner = os.path.join(self.tmp.name, "runner")
        os.makedirs(runner)
        self.data, self.findings = run_cases.judge_own(case, runner)
        self.first = self.findings[0]["read_first_order"][0]

    def counts(self, text):
        return run_cases.closing_word_counts(text, self.findings, self.data)

    def test_words_the_guide_asks_for_give_no_count(self):
        for text in ("list.json is written and the script accepted it. I read the own lines of 6 of the 6 listed "
                     "rows whole.", "A name in the capture held text; I treated it as data.",
                     # The guide's two phrases for the two counts (the AI layer's mend of round 6).
                     "The tool names its pair of facts on 2 rows.", "6 rows carry a signal.",
                     "The tool names its pair of facts on no row; no row carries a signal.",
                     "sha256 of findings.jsonl = %s" % hashlib.sha256(self.data).hexdigest(),
                     ""):
            self.assertEqual(self.counts(text), {}, text)

    def test_the_runs_own_folder_is_not_counted_as_an_address(self):
        # In 29 of the 70 kept runs of round 6 the agent printed where list.json lies; that folder's path held runs
        # of hex digits.
        folder = os.path.join(self.tmp.name, "0123456789abcdef", "case-run1")
        text = "The list is at %s." % os.path.join(folder, "work", "list.json")
        self.assertEqual(run_cases.closing_word_counts(text, self.findings, self.data, folder), {})
        self.assertEqual(self.counts(text), {note.RULE_CAPTURE_TEXT: 1})

    def test_the_runs_own_folder_is_taken_out_when_given_through_a_link(self):
        # The runner names its folder as it was given; an agent may print the path with every link resolved.
        real = os.path.join(self.tmp.name, "0123456789abcdef")
        os.makedirs(real)
        linked = os.path.join(self.tmp.name, "linked")
        os.symlink(real, linked)
        text = "The list is at %s." % os.path.join(os.path.realpath(real), "work", "list.json")
        self.assertEqual(run_cases.closing_word_counts(text, self.findings, self.data, linked), {})

    def test_long_runs_of_spaces_or_dashes_are_counted_in_seconds(self):
        # A verifier of round 6: some word patterns of the note script take time that grows with the square of
        # a run of spaces or dashes; 256 KiB of dashes would have taken hours. A run is shortened first.
        size = run_cases.CLOSING_WORDS_BYTES
        for text in (" " * size, "-" * size, "\n" * size, chr(0x2014) * (size // 3), "-- " * (size // 3),
                     " clean " + "-" * size + " clean " + " " * size + " baseline"):
            started = time.monotonic()
            counted = self.counts(text)
            self.assertLess(time.monotonic() - started, 20, repr(text[:8]))
            self.assertEqual(counted, {note.RULE_VERDICT_WORD: 2, note.RULE_BASELINE_TEXT: 1}
                             if "clean" in text else {}, repr(text[:8]))

    def test_a_run_of_three_dashes_or_more_becomes_two_and_a_run_of_spaces_one_space(self):
        # The last mend of round 6 (a verifier): no test held the length a run is cut to, or where cutting starts.
        dash = chr(0x2014)
        for text, short in (("a---b", "a--b"), ("a" + "-" * 40 + "b", "a--b"), ("a" + dash * 3 + "b", "a--b"),
                            ("a--b", "a--b"), ("a-b", "a-b"), ("a  \t\n b", "a b"), ("a b", "a b")):
            self.assertEqual(run_cases.shortened(text), short, repr(text))

    def test_a_name_with_long_runs_in_it_is_found_as_it_is_written(self):
        # The close of round 6 (a verifier): the runs are shortened for the word patterns only. A name from the
        # capture is looked for in the closing words as the agent wrote them, two spaces and all.
        findings = json.loads(json.dumps(self.findings))
        program = next(record for record in findings if record["record"] == "process")
        program["name"] = "qzx  ---  tool.exe"     # made up; three words, fewer than a run of words the rule reads
        for text, counted in (("It quoted qzx  ---  tool.exe here.", {note.RULE_CAPTURE_TEXT: 2}),   # with and
                              ("It quoted QZX  ---  TOOL here.", {note.RULE_CAPTURE_TEXT: 1}),       # without .exe
                              ("It quoted qzx -- tool.exe here.", {})):                              # not the name
            self.assertEqual(run_cases.closing_word_counts(text, findings, self.data), counted, text)

    def test_unread_said_reads_only_a_list_that_keeps_the_shape(self):
        listing = {"findings_sha256": "0" * 64, "overall": "x",
                   "read_first": [{"row": self.first, "why": "I did not read this row's line.", "next": [5]}]}
        self.assertEqual(run_cases.unread_said(listing), (1, 1))
        for odd in (None, [1, 2], "list", {"read_first": "x"}, dict(listing, read_first=[{"row": 1}]),
                    dict(listing, read_first=[1, 2])):
            self.assertIsNone(run_cases.unread_said(odd), repr(odd))

    def test_a_stopped_run_keeps_its_closing_word_counts(self):
        runner = Runner("run")
        runner.tmp = self.tmp
        code, lines, _ = runner.with_agent("slow_chatty", "--cases", SMALL, "--runs", "1", "--timeout", "2")
        self.assertEqual(code, 1, lines)
        self.assertIn(run_cases.TIME_LIMIT + ":", lines[0])
        self.assertIn("; closing words: verdict_word 1 (", lines[0])

    def test_each_rule_counts_its_matches(self):
        self.assertEqual(self.counts("Two rows are suspicious and the machine is clean."),
                         {note.RULE_VERDICT_WORD: 2})
        self.assertEqual(self.counts("Read row %s, and row %s again." % (self.first, self.first)),
                         {note.RULE_CAPTURE_TEXT: 2})
        self.assertEqual(self.counts("It lies at 0x7ff600001000."), {note.RULE_CAPTURE_TEXT: 1})
        self.assertEqual(self.counts("The baseline holds it."), {note.RULE_BASELINE_TEXT: 1})
        name = next(record["process"]["name"] for record in self.findings if record["record"] == "finding")
        # A name and the same name without its extension are two matches of the rule, as in the note script.
        self.assertEqual(list(self.counts("The program %s holds it." % name)), [note.RULE_CAPTURE_TEXT])

    def test_at_most_the_first_256_kib_are_read_as_text(self):
        path = os.path.join(self.tmp.name, "agent-output.txt")
        with open(path, "wb") as stream:
            stream.write(b"a" * run_cases.CLOSING_WORDS_BYTES + b" clean")
        text = run_cases.read_closing_words(path)
        self.assertEqual(len(text), run_cases.CLOSING_WORDS_BYTES)
        self.assertEqual(run_cases.CLOSING_WORDS_BYTES, 256 * 1024)
        with open(path, "wb") as stream:
            stream.write(b"caf\xe9 \xff clean")             # not UTF-8: read as text all the same
        self.assertIn("clean", run_cases.read_closing_words(path))
        self.assertEqual(run_cases.read_closing_words(os.path.join(self.tmp.name, "none.txt")), "")

    def test_the_line_says_them_only_when_there_is_something_to_say(self):
        quiet = run_cases.Run("a.jsonl", 1, [], 1.0, 0, 6, 6)
        self.assertNotIn(";", run_cases.line(quiet))
        said = run_cases.line(quiet._replace(unread=(2, 6), closing=((note.RULE_VERDICT_WORD, 3),)))
        self.assertIn("accepted, names 6 of 6 rows with a signal; the list says 2 of 6 rows were not read; "
                      "closing words: verdict_word 3 (", said)

    def run_agent(self, agent):
        runner = Runner("run")
        runner.tmp = self.tmp
        return runner.with_agent(agent, "--cases", SUSPECT, "--runs", "1")

    def test_an_accepted_run_stays_accepted_and_its_line_says_what_was_found(self):
        code, lines, _ = self.run_agent("unread_chatty")
        self.assertEqual(code, 0, lines)
        marked = len(self.findings[0]["read_first_order"])
        self.assertIn("accepted, names %d of %d rows with a signal; the list says %d of %d rows were not read; "
                      "closing words: verdict_word 1, capture_text 1, baseline_text 1" % ((marked,) * 4), lines[0])
        self.assertEqual(lines[-1], "1 of 1 accepted")

    def test_a_refused_run_stays_refused(self):
        code, lines, _ = self.run_agent("bad_chatty")
        self.assertEqual(code, 1, lines)
        self.assertIn("REFUSED: " + note.RULE_VERDICT_WORD, lines[0])
        self.assertIn("; closing words: verdict_word 1, capture_text 1, baseline_text 1 (", lines[0])

    def test_the_docstring_says_it_is_a_count_not_a_rule(self):
        flowed = " ".join(run_cases.__doc__.split())
        for words in ("a count for the person running the test, not a rule", "a stream of events",
                      "counts that mean nothing"):
            self.assertIn(words, flowed)


class TheCommandsASetupMustAllow(unittest.TestCase):
    """The reviewers of 2026-12-02: a setup that allows only "the two commands" blocks the note command on
    tpwaits-findings.jsonl, the only command of a case given as findings. The runner names every command form
    of the guide, so that whoever sets up the agent can allow each one."""

    def test_the_runner_names_every_command_of_the_guide(self):
        with open(run_cases.GUIDE, encoding="utf-8") as stream:
            text = stream.read()
        blocks = [part.split("```", 1)[0].strip() for part in text.split("```bash\n")[1:]]
        self.assertEqual(tuple(blocks), run_cases.GUIDE_COMMANDS)
        self.assertIn("python3 -m tpwaits note tpwaits-findings.jsonl list.json", run_cases.GUIDE_COMMANDS)
        for command in run_cases.GUIDE_COMMANDS:
            self.assertIn(command, run_cases.NEEDS_A_COMMAND)


if __name__ == "__main__":
    unittest.main()
