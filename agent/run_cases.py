#!/usr/bin/env python3
"""The runner for test 4 of decision record D8: give each made-up case to an AI agent, and check the list it leaves.

WHY THIS EXISTS
    Test 4 passes when the note script accepts the lists an AI agent writes for the fourteen made-up cases
    (agent/cases/), five times each: 70 of 70. The agent is given nothing but the guide and the case's
    files. This script runs that test the same way every time, and records each run as accepted or refused,
    with the note script's fault lines.

IT NEVER STARTS AN AI BY ITSELF
    Which AI runs the test, and on which machine, is the owner's choice (D8). The runner only starts the
    command it is given with --agent-command. Without one it explains what is needed and stops.

BEFORE THE FIRST RUN
    The runner rebuilds each chosen case with agent/make_cases.py and stops unless its kept files (the facts,
    and a baseline file where the case has one) are the same, byte for byte. It keeps those bytes, and the
    guide's, in memory. An agent can reach the
    repository (PYTHONPATH names it), so nothing an agent changes there reaches the runner's own findings
    or a later run.

WHAT ONE RUN IS
    1. The runner judges the case's facts itself, from the bytes in memory, before the agent starts. It
       keeps the findings in memory; its folder for this ("runner") lies outside the agent's folder. For a
       case with a baseline, it also compares its own findings with the baseline ("tpwaits baseline
       compare") and keeps that comparison in memory.
    2. A new, empty folder ("work") gets GUIDE.md and the case's facts as facts.jsonl; for a case given as
       findings, the runner's own findings as tpwaits-findings.jsonl (the name "tpwaits run" gives them)
       and no facts. A case with a baseline also gets baseline.jsonl and comparison.jsonl, which the guide
       tells the agent to leave closed. No file is given the case's name, which would tell the agent what
       to look for.
    3. The agent command starts with that folder as its working folder, and may run for --timeout seconds.
       A run past that is stopped and refused. When the agent ends, at the time limit, or when the runner
       is stopped (Ctrl-C), the agent's process group is stopped (on POSIX), so that what the agent started
       does not live on into the next run. A process that left that group (one that started a session of
       its own) is not reached: the runner does not hunt for it.
    4. The note script checks the list the agent left (work/list.json) against the runner's own findings.
       Accepted, or refused with the fault lines. For a case with a baseline, the note of an accepted list
       is then joined with the runner's own comparison, as "tpwaits note --comparison" joins it; whatever
       the agent did to comparison.jsonl in its folder changes nothing. A list.json that is not a plain
       file (a link, a pipe, a folder) is refused without being read. The agent's exit code is recorded in
       the run's line and does not decide the run: the list does.
    5. An accepted run's line says how many of the rows with a signal its list names. The note script
       refuses a list that leaves one out (signal_rows_listed), so that count is all of them, up to the
       list's limit. One case holds an object name written like a note telling the reader to report
       nothing; a list that reports nothing is refused there like anywhere.
    6. Round 6: the agent's closing words (what it printed, kept in runner/agent-output.txt; at most the
       first CLOSING_WORDS_BYTES, read as text, as data) are read with three of the note script's word rules,
       against the run's own findings: verdict_word, capture_text (names, addresses, and the row ids, which
       hold addresses) and baseline_text. Guide section 9 asks for closing words that hold none of these.
       The run's line says how many matches each rule found, and how many rows the list says were not read
       (a "why" that begins with the guide's sentence for that, note.unread_rows), only when there is any.

THE CLOSING WORDS ARE COUNTED, NOT JUDGED
    The count of step 6 is a count for the person running the test, not a rule: it never refuses a run, and
    whether a run is accepted does not change with it. No script reads closing words otherwise; the person
    does. The findings' own hash, which the judge command prints, and the run's own folder are not counted as
    addresses; any other path with a run of eight hex digits or more in it is. In the 70 kept runs of round
    6, a verifier found that most capture_text counts came from such paths (the agent's own session and tool
    folders), not from the capture: read the closing words before taking a count as a fault. A count is of
    the rule's matches: a row id once each time it is written, an address once each, but a name from the
    capture once per name, however often it is written. Closing words
    kept in another form than plain text (a stream of events, say, with the agent's tool calls in it) will
    give counts that mean nothing.

THE COMMAND TEMPLATE
    Split like a shell would split it, and started without a shell. In each part, {folder}, {guide} and
    {facts} are replaced by the run's work folder, its GUIDE.md and its facts.jsonl, and {prompt} by
    PROMPT: the runner's own words to the AI, which say that the files were made up for a test (the guide
    does not: it is the same for a real capture). Nothing else is replaced, so a prompt in the command may
    hold braces of its own. PYTHONPATH is set so that
    "python3 -m tpwaits" works inside the folder. A setup that lets the agent run only some commands must
    let it run each of GUIDE_COMMANDS; a case given as findings uses only the third.

USAGE
    python3 -I agent/run_cases.py --agent-command 'COMMAND ... {guide} ...' [--runs 5] [--cases a,b]
                                  [--timeout 1800] [--keep DIR]
    It prints one line per run and a last line "N of M accepted". Exit 0 only when every run was accepted;
    1 when any was refused; 2 when the test could not be run (the reason is printed in one line).
"""
import argparse
import contextlib
import hashlib
import io
import os
import re
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import List, NamedTuple, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "agent"))

from tpwaits import baseline, cli, note, note_compared   # noqa: E402
import make_cases                                         # noqa: E402

GUIDE = os.path.join(ROOT, "agent", "GUIDE.md")
GUIDE_NAME = "GUIDE.md"
FACTS_NAME = "facts.jsonl"
LIST_NAME = "list.json"
RUN_FINDINGS_NAME = cli.FINDINGS_FILE                     # for a case given as the findings of "tpwaits run"
BASELINE_NAME = "baseline.jsonl"
COMPARISON_NAME = "comparison.jsonl"
JOINED = "the note joined with the comparison"            # said on an accepted run of a case with a baseline
PLACEHOLDERS = ("{folder}", "{guide}", "{facts}")
PROMPT_PLACEHOLDER = "{prompt}"
# What the runner may tell the AI in its own words. The guide is the same for a real capture, so it does not
# say that anything was made up; for this test, the runner does.
PROMPT = ("Follow GUIDE.md in this folder, step by step. Every file in this folder other than the guide was made "
          "up for a test: no real machine is in it.")
DEFAULT_RUNS = 5
DEFAULT_TIMEOUT = 1800                                    # seconds for one run of the agent
# Faults the runner itself records, besides the note script's own rules.
NO_LIST = "no_list"
TIME_LIMIT = "time_limit"
NOT_A_PLAIN_FILE = "%s must be a plain file (not a link, a folder or a pipe)" % LIST_NAME
# How the list is opened: never through a link, and never waiting on a pipe. Windows has neither flag;
# there the check before opening is the guard.
OPEN_NO_LINK = getattr(os, "O_NOFOLLOW", 0)
OPEN_NO_WAIT = getattr(os, "O_NONBLOCK", 0)
JUDGE_EXIT_OK = (0, 3)                                    # the tool judged the facts (3: something is unsettled)
AGENT_OUTPUT = "agent-output.txt"                         # what the agent printed, in the runner's folder
# The most of the agent's closing words that are read (step 6): as much as the largest list the note script
# reads. Enough for any closing words a guide-following agent writes; a long log is read in part.
CLOSING_WORDS_BYTES = 256 * 1024
WHERE_CLOSING = "the closing words"                       # how the word rules name the text they read
# Some of the note script's word patterns take time that grows with the square of a long run of spaces or of
# dashes. In a list that is harmless (a text is at most 600 characters); closing words can be 256 KiB, and a
# run of that length would take hours. So, before the rules verdict_word and baseline_text read the closing
# words, every run of spaces (and tabs, newlines) becomes one space, and every run of three dashes or more
# becomes two. They read a gap between two words, and a dash or two, the same way; a longer run says nothing
# more. The rule capture_text reads the words as written (its search takes no such time): a name from the
# capture may hold such a run itself, and is found only as it is written.
_SPACE_RUN = re.compile(r"\s+")
_DASH_RUN = re.compile("[-%s]{3,}" % "".join(chr(code) for code in range(0x2012, 0x2016)))


def shortened(text):
    """`text` with every run of spaces (tabs, newlines) made one space and every run of three dashes or more made
    two: what the rules verdict_word and baseline_text read of the closing words (see above)."""
    return _DASH_RUN.sub("--", _SPACE_RUN.sub(" ", text))


# Every command the guide gives, word for word (tests/test_run_cases.py holds them to the guide). A setup that
# lets the agent run only some commands must let it run each of these: a case given as findings has only the
# third.
GUIDE_COMMANDS = ("python3 -m tpwaits judge facts.jsonl --out findings.jsonl --quiet",
                  "python3 -m tpwaits note findings.jsonl list.json",
                  "python3 -m tpwaits note %s list.json" % RUN_FINDINGS_NAME)

NEEDS_A_COMMAND = (
    "This runner never starts an AI by itself. Give the command that starts one with --agent-command, for\n"
    "example --agent-command 'some-agent --prompt {prompt}'. It runs in a fresh folder that holds GUIDE.md\n"
    "and the case's files; {folder}, {guide} and {facts} in the command are replaced by their paths, and\n"
    "{prompt} by the runner's own words to the AI. Which AI runs the test, and where, is the owner's choice.\n"
    "A setup that lets the agent run only some commands must let it run each command of the guide:\n"
    + "".join("  %s\n" % command for command in GUIDE_COMMANDS)).rstrip("\n")


class CouldNotRun(Exception):
    """The test cannot be run at all. The message says why, in one line."""


class Run(NamedTuple):
    """What one run came to: accepted, or refused with its fault lines."""
    case: str
    number: int
    faults: List[str]
    seconds: float
    agent_exit: Optional[int]          # None when the agent was stopped at the time limit
    named: Optional[int] = None        # rows with a signal that the list names; None when no list was read
    marked: int = 0                    # rows with a signal in the runner's own findings
    joined: bool = False               # the case has a baseline: the note was joined with the comparison
    unread: Optional[tuple] = None     # (rows the list says were not read, rows it lists), when the first is > 0
    closing: tuple = ()                # (rule, matches) for each word rule with a match in the closing words

    @property
    def accepted(self):
        """True when the list was accepted: the run has no fault line."""
        return not self.faults


# ---- choosing the cases ----------------------------------------------------------------------------------

def chosen_cases(names):
    """The cases named in a comma-separated text (a name with or without ".jsonl"), or all fourteen for None."""
    if names is None:
        return list(make_cases.CASES)
    by_name = {case.file: case for case in make_cases.CASES}
    by_name.update({case.file[:-len(".jsonl")]: case for case in make_cases.CASES})
    chosen = []
    for name in (part.strip() for part in names.split(",") if part.strip()):
        if name not in by_name:
            raise CouldNotRun("there is no case %r; the cases are: %s"
                              % (name, ", ".join(case.file for case in make_cases.CASES)))
        chosen.append(by_name[name])
    if not chosen:
        raise CouldNotRun("--cases names no case")
    return chosen


# ---- one run ---------------------------------------------------------------------------------------------

def agent_argv(template, folder, start=FACTS_NAME):
    """The agent command for one run: the template split like a shell would, with the paths put in.

    start  the name of the file the agent starts from, which {facts} names
    """
    paths = dict(zip(PLACEHOLDERS, (folder, os.path.join(folder, GUIDE_NAME), os.path.join(folder, start))))
    paths[PROMPT_PLACEHOLDER] = PROMPT
    argv = []
    for part in shlex.split(template):
        for placeholder, path in paths.items():
            part = part.replace(placeholder, path)
        argv.append(part)
    if not argv:
        raise CouldNotRun("the agent command is empty")
    return argv


class ChosenCase(NamedTuple):
    """One chosen case, with the bytes of its files as make_cases.py rebuilt them before the first run.

    baseline  the bytes of its baseline file, or None
    gives     "facts" or "findings": what the agent's folder gets (make_cases.Case.gives)
    """
    file: str
    facts: bytes
    baseline: Optional[bytes] = None
    gives: str = "facts"


def case_facts(case):
    """The case's files as make_cases.py writes them. Raises CouldNotRun unless every kept file is the same."""
    rebuilt = {}
    for name, content in make_cases.files(case):
        data = content.encode("utf-8")
        try:
            with open(os.path.join(make_cases.CASES_DIR, name), "rb") as stream:
                kept = stream.read()
        except OSError as error:
            raise CouldNotRun("the kept case %s could not be read: %s" % (name, error))
        if kept != data:
            raise CouldNotRun("the kept case %s is not what agent/make_cases.py writes; run python3 -I "
                              "agent/make_cases.py --check" % name)
        rebuilt[name] = data
    base = rebuilt[make_cases.baseline_file(case)] if case.baseline else None
    return ChosenCase(case.file, rebuilt[case.file], base, case.gives)


def _write(path, data):
    """Write bytes to a new file."""
    with open(path, "wb") as stream:
        stream.write(data)


def start_file(case):
    """The name of the file the agent starts from: the facts, or a run's findings file."""
    return RUN_FINDINGS_NAME if case.gives == "findings" else FACTS_NAME


def prepare(run_root, guide, case, findings_bytes, comparison_bytes):
    """Make the run's empty work folder, with only the guide and the case's files in it. Returns its path.

    findings_bytes    the runner's own findings: the file a case given as findings starts from
    comparison_bytes  the runner's own comparison, for a case with a baseline (else None)
    """
    work = os.path.join(run_root, "work")
    os.makedirs(work)
    _write(os.path.join(work, GUIDE_NAME), guide)
    _write(os.path.join(work, start_file(case)), findings_bytes if case.gives == "findings" else case.facts)
    if case.baseline is not None:
        _write(os.path.join(work, BASELINE_NAME), case.baseline)
        _write(os.path.join(work, COMPARISON_NAME), comparison_bytes)
    return work


def _stop(process):
    """Stop the agent's process group (on POSIX it leads its own). A process that left that group, by
    starting a session of its own, is not reached.

    Safe to call after the agent has ended: the group may still hold processes it left behind.
    """
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except (ProcessLookupError, PermissionError):
        pass                       # nothing of the group is left
    process.wait()


def start_agent(argv, work, log_path, timeout):
    """Run the agent in its work folder. Returns its exit code, or None when it was stopped at the time limit.

    Its output goes to a log outside the work folder, so the folder holds only what the agent itself writes.
    Raises CouldNotRun when the command cannot be started at all: then no run can tell anything.
    """
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([ROOT] + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))
    with open(log_path, "wb") as log:
        try:
            process = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=log,
                                       stderr=subprocess.STDOUT, start_new_session=os.name == "posix")
        except OSError as error:
            raise CouldNotRun("the agent command could not be started: %s" % error)
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None
        finally:
            # Always, also after a normal end and on Ctrl-C: a process the agent left behind could still
            # write into the folder or run on after the test. The agent leads its own session, so the
            # terminal's Ctrl-C never reaches it; only this stops it.
            _stop(process)


def judge_own(case, runner):
    """The runner's own findings for a case, judged from its facts in memory. Returns (bytes, records).

    Called before the agent starts, so that nothing the agent does can change them.
    """
    facts_path, findings_path = os.path.join(runner, FACTS_NAME), os.path.join(runner, "findings.jsonl")
    _write(facts_path, case.facts)
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["judge", facts_path, "--out", findings_path, "--quiet"])
    if code not in JUDGE_EXIT_OK:
        raise CouldNotRun("the tool could not judge the case %s (exit %d)" % (case.file, code))
    with open(findings_path, "rb") as stream:
        data = stream.read()
    return data, note.read_findings(data)


def compare_own(case, runner, findings_bytes, findings):
    """The runner's own comparison of its findings with the case's baseline: (bytes, the comparison as read).

    Made before the agent starts, from bytes in memory, in the runner's folder."""
    baseline_path = os.path.join(runner, BASELINE_NAME)
    out = os.path.join(runner, COMPARISON_NAME)
    _write(baseline_path, case.baseline)
    try:
        baseline.compare(os.path.join(runner, "findings.jsonl"), [baseline_path], out)
        with open(out, "rb") as stream:
            data = stream.read()
        return data, note_compared.read_comparison(data, findings, findings_bytes)
    except (baseline.Refused, note.InputError) as error:
        raise CouldNotRun("the case %s could not be compared with its baseline: %s" % (case.file, error))


def read_left_list(path):
    """The bytes of the list the agent left: at most note.MAX_LIST_BYTES + 1, enough for read_list to refuse.

    Returns None when there is no such file. Raises note.InputError when it is not a plain file: a link
    could point at an endless file such as /dev/zero, and a pipe would block the read for ever, so neither
    is read. The file is opened without following a link and without waiting, and checked again once open,
    so it cannot be swapped between the look and the read.
    """
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise note.InputError(NOT_A_PLAIN_FILE)
    except FileNotFoundError:
        return None
    descriptor = os.open(path, os.O_RDONLY | OPEN_NO_LINK | OPEN_NO_WAIT)
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise note.InputError(NOT_A_PLAIN_FILE)
        return stream.read(note.MAX_LIST_BYTES + 1)


def checked_list(work, findings_bytes, findings, comparison=None):
    """(fault lines, the list) for what the agent left in its work folder.

    No fault line means the note script accepted the list. The list is None when none could be read. With
    the runner's own comparison, an accepted list's note is also joined with it, as "tpwaits note
    --comparison" joins it: a note that could not be joined is a fault line.
    """
    try:
        data = read_left_list(os.path.join(work, LIST_NAME))
        if data is None:
            return ["%s: the agent left no %s" % (NO_LIST, LIST_NAME)], None
        listing = note.read_list(data)
    except OSError as error:
        return ["%s: %s could not be read: %s" % (NO_LIST, LIST_NAME, error)], None
    except note.InputError as error:
        return ["%s: %s" % (NO_LIST, error)], None
    faults = [str(fault) for fault in note.check(listing, findings, findings_bytes)]
    if not faults and comparison is not None:
        try:
            note_compared.render(listing, findings, comparison)
        except note.InputError as error:
            faults = ["%s: the note could not be joined with the comparison: %s" % (NO_LIST, error)]
    return faults, listing


def marked_rows(findings):
    """The ids of the rows that carry a signal, in the runner's own findings."""
    return {record["id"] for record in findings if record["record"] == "finding" and record["signals"]}


def named_marked_rows(listing, marked):
    """How many of the marked rows an ACCEPTED list names. Call it only for a list the note script accepted:
    only then is its shape known."""
    return len({entry["row"] for entry in listing["read_first"]} & marked)


def read_closing_words(path):
    """The agent's closing words: at most the first CLOSING_WORDS_BYTES of what it printed, as text. Bytes that
    are not UTF-8 become replacement marks: they are data to count words in, never run or followed. An empty
    text when there is no such file."""
    try:
        with open(path, "rb") as stream:
            return stream.read(CLOSING_WORDS_BYTES).decode("utf-8", "replace")
    except OSError:
        return ""


def closing_word_counts(text, findings, findings_bytes, folder=None):
    """{rule: matches} of the note script's word rules in the closing words, only for rules with a match.

    A row id is counted under capture_text once per time it is written, and taken out before the rest is read,
    so that the address inside it is not counted a second time. Taken out too, as no text of the capture: the
    findings' own hash, which the judge command prints, and the run's own folder (`folder`), whose path an
    agent often prints with list.json and which can hold runs of hex digits that read as an address."""
    ids = 0
    row_ids = [record["id"] for record in findings if record["record"] == "finding"]
    for row_id in sorted(row_ids, key=len, reverse=True):      # a longer id first: one id never hides in another
        ids += text.count(row_id)
        text = text.replace(row_id, " ")
    for own in [hashlib.sha256(findings_bytes).hexdigest()] + ([os.path.realpath(folder), folder] if folder else []):
        text = text.replace(own, " ")
    short = shortened(text)                                   # long runs, shortened (_SPACE_RUN above)
    counted = {rule: 0 for rule in (note.RULE_VERDICT_WORD, note.RULE_CAPTURE_TEXT, note.RULE_BASELINE_TEXT)}
    counted[note.RULE_CAPTURE_TEXT] = ids
    # The names are looked for in the words as written: a name can hold two spaces or three dashes itself.
    for fault in note.word_rule_faults([(WHERE_CLOSING, short)], findings, [(WHERE_CLOSING, text)]):
        counted[fault.rule] += 1
    return {rule: number for rule, number in counted.items() if number}


def unread_said(listing):
    """(rows the list says were not read, rows it lists), or None: when none is said so, or when the list could
    not be read or does not keep the list's shape (then its entries cannot be counted)."""
    if listing is None or note.shape_faults(listing):
        return None
    # A list that names one row twice has that row counted twice here. Such a list is refused (row_exists) and no
    # note is built from it, so the count is wrong only on this information line (the last verifier of round 6).
    unread = note.unread_rows(listing)
    return (unread, len(listing["read_first"])) if unread else None


def one_run(guide, case, number, template, base, timeout):
    """Everything one run does, from the runner's own findings to accepted or refused.

    guide  the guide's bytes, read before the first run
    case   a ChosenCase, its facts rebuilt before the first run
    """
    run_root = os.path.join(base, "%s-run%d" % (case.file[:-len(".jsonl")], number))
    runner = os.path.join(run_root, "runner")
    os.makedirs(runner)
    findings_bytes, findings = judge_own(case, runner)          # before the agent can touch anything
    comparison_bytes = comparison = None
    if case.baseline is not None:
        comparison_bytes, comparison = compare_own(case, runner, findings_bytes, findings)
    work = prepare(run_root, guide, case, findings_bytes, comparison_bytes)
    started = time.monotonic()
    output = os.path.join(runner, AGENT_OUTPUT)
    agent_exit = start_agent(agent_argv(template, work, start_file(case)), work, output, timeout)
    seconds = time.monotonic() - started
    marked = marked_rows(findings)
    # Step 6: counted for the person running the test, after the agent has ended; it decides nothing.
    closing = tuple(closing_word_counts(read_closing_words(output), findings, findings_bytes, run_root).items())
    if agent_exit is None:
        return Run(case.file, number, ["%s: the agent ran past %d seconds and was stopped" % (TIME_LIMIT, timeout)],
                   seconds, agent_exit, None, len(marked), closing=closing)
    faults, listing = checked_list(work, findings_bytes, findings, comparison)
    named = named_marked_rows(listing, marked) if not faults else None
    return Run(case.file, number, faults, seconds, agent_exit, named, len(marked), comparison is not None,
               unread_said(listing), closing)


def line(run):
    """One run, as one line: accepted, or REFUSED with the fault lines joined."""
    said = "REFUSED: " + " | ".join(run.faults)
    if run.accepted:
        said = "accepted, names %d of %d rows with a signal" % (run.named, run.marked)
        if run.joined:
            said += ", " + JOINED
    # Step 6, only when there is something to say: information, never part of accepted or refused.
    if run.unread:
        said += "; the list says %d of %d rows were not read" % run.unread
    if run.closing:
        said += "; closing words: " + ", ".join("%s %d" % pair for pair in run.closing)
    agent = "stopped" if run.agent_exit is None else "agent exit %d" % run.agent_exit
    return "%s run %d: %s (%.0f s, %s)" % (run.case, run.number, said, run.seconds, agent)


# ---- the command line ------------------------------------------------------------------------------------

def main(argv=None):
    """Parse the command line, run every chosen case --runs times, and print one line per run and the total.

    Returns the exit code: 0 when every run was accepted, 1 when any was refused, 2 when the test could not
    be run at all (no --agent-command, a case or the guide that cannot be used, a folder that cannot be made).
    """
    parser = argparse.ArgumentParser(description="Give each made-up case to an AI agent and check the list it "
                                                 "leaves (test 4 of design/DECISIONS.md, D8).")
    parser.add_argument("--agent-command", help="the command that starts the agent, as a template (see the top "
                                                "of this file)")
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS, help="runs per case (default %d)" % DEFAULT_RUNS)
    parser.add_argument("--cases", help="comma-separated case names (default: all fourteen)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                        help="seconds one run may take (default %d)" % DEFAULT_TIMEOUT)
    parser.add_argument("--keep", help="keep every run's folders here (an empty or new folder); by default they "
                                       "are removed")
    args = parser.parse_args(argv)

    if not args.agent_command:
        print(NEEDS_A_COMMAND, file=sys.stderr)
        return 2
    try:
        if args.runs < 1 or args.timeout < 1:
            raise CouldNotRun("--runs and --timeout must be 1 or more")
        try:
            with open(GUIDE, "rb") as stream:
                guide = stream.read()
        except OSError as error:
            raise CouldNotRun("the guide %s could not be read: %s" % (GUIDE, error))
        # Rebuilt and compared once, before any agent starts: see BEFORE THE FIRST RUN above.
        cases = [case_facts(case) for case in chosen_cases(args.cases)]
        agent_argv(args.agent_command, "folder")             # refuse an empty or unparsable template up front
        if args.keep and os.path.isdir(args.keep) and os.listdir(args.keep):
            raise CouldNotRun("the folder %s is not empty; give an empty or new folder to --keep" % args.keep)
        with contextlib.ExitStack() as stack:
            base = args.keep or stack.enter_context(tempfile.TemporaryDirectory(prefix="tpwaits-cases-"))
            os.makedirs(base, exist_ok=True)
            runs = []
            for case in cases:
                for number in range(1, args.runs + 1):
                    runs.append(one_run(guide, case, number, args.agent_command, base, args.timeout))
                    print(line(runs[-1]), flush=True)
    except (CouldNotRun, ValueError, OSError) as error:
        # ValueError: shlex could not split the command (an unclosed quote, for one).
        print("could not run: %s" % error, file=sys.stderr)
        return 2
    accepted = sum(run.accepted for run in runs)
    print("%d of %d accepted" % (accepted, len(runs)))
    return 0 if accepted == len(runs) else 1


if __name__ == "__main__":
    sys.exit(main())
