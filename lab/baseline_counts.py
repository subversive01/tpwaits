#!/usr/bin/env python3
"""lab/baseline_counts.py -- counts of baseline and comparison files, and a leave-one-out measure. Lab use only.

WHY THIS EXISTS
    The lab makes baselines from captures of its throwaway machines, and once from the findings of a real
    capture. It posts COUNTS ONLY to the developers: no row, no path, no function name, no address and no line
    of a findings, baseline or comparison file may leave the lab, and from a real capture not even a program
    name. The screen of "tpwaits baseline compare" prints rows, so a count must not hang on lines picked from
    it by hand. This script reads the files themselves, with the tool's own strict readers, and prints counts.

    It also measures one thing: how much does a baseline made from N-1 captures of one kind of machine leave
    unseen in the N-th capture ("leave one out")? That says whether N captures are enough.

WHAT IT PRINTS, AND NOTHING ELSE
    Numbers; the tool's own closed-list words (answers, reasons, capture_taken words, exit codes); Windows
    build numbers; the SHA-256 of files it read or wrote; and the file names the operator gave, passed through
    report.clean. Nothing read from memory: no row id, no address, no path out of a capture, no function name,
    no object name, no maker's words, and no program name unless --names is given.

    A refusal is one line on standard error that starts "refused: ", with exit code 2. A refusal of the tool's
    own (a damaged file, findings of two Windows builds) is passed on in that line as the tool words it. An
    error the script does not foresee is refused too, by its Python type name only, never with a traceback.

USAGE
    python3 -I lab/baseline_counts.py counts FILE [FILE ...] [--findings FINDINGS ...] [--names]
    python3 -I lab/baseline_counts.py leave-one-out --work DIR --says WORDS FINDINGS FINDINGS [...] [--names]
    Exit code 0 when the counts were printed, 2 on a refusal.

counts FILE [FILE ...]
    Each FILE is a baseline file or a comparison file. The script tells them apart by what the file says it
    is (the "record" of its first line: "baseline" or "compared"); any other file is refused.

    A baseline file is read with baseline.parse_baseline, the check that baseline.read_baseline (the reader of
    "tpwaits baseline check") makes; only the words of a refusal for a file over the size limit differ.

    A comparison file is read with note_compared.read_comparison, the reader of "tpwaits note --comparison".
    That reader checks a comparison against the findings it was made from, so the findings file of every
    comparison file must be given with --findings (once each; the script finds it by the SHA-256 the
    comparison names). A comparison file whose findings are not given is refused. Every --findings file is read
    strictly before anything is counted, so a damaged one refuses the run even when no comparison names it.

    Per FILE, a heading line "file {i} of {n}: {name}", then these lines, each indented by two spaces.

    For a comparison file:
      what the file says it is: comparison file
      sha256: {the SHA-256 of the comparison file itself}
      windows build: {the build of the findings, as compare worked it out}
      baselines: named {n}, used {u}, not_compared {c}
          How many baselines compare was given, how many were of the capture's Windows build and were used,
          and how many were not. compare leaves a baseline out for one reason only: its Windows build is not
          the capture's. Its answers for rows then say not_compared.
      rows: {all rows} | {answer} {n}, ...
          Every row line, and the rows by their answer, in the tool's order from the least matched to the most
          (baseline.WEAKEST_FIRST): not_compared, name_changed_for_showing, not_keyed, program_not_seen,
          program_seen, seen_same_shape, seen_same_place. Every answer is given, 0 included.
      rows with a signal: {n} | {answer} {n}, ...
          The same, for the rows whose findings line carries at least one signal.
      rows with the findings' named match: {n} | {answer} {n}, ...
          The same, for the rows the findings mark with their named match (the findings' own field).
      rows of the read-first list: {n} | {answer} {n}, ...
          The same, for the rows of ranks 1 to 3: every row with a signal or the findings' named match. These
          are the rows compare's screen lists under READ FIRST.
      rows seen_same_shape by shape_reason: other_place {n}, not_compared {n}, not_in_files {n},
      no_callback_shown {n}
          (one line.) The seen_same_shape rows by the comparison file's word for why their place was not
          matched. not_in_files: the row shows a function, and not every function it shows lies in a file.
          no_callback_shown: the row shows no function at all (no callback, nothing behind Windows' helper).
          Before version 0.9.0 the second kind was counted under not_in_files; the fourth count was added after it.
      rows with no key: {n} | name_changed_for_showing {n}, {no_key_reason} {n}, ...
          The rows that have no key: those whose answer is name_changed_for_showing, and those whose answer is
          not_keyed by their no_key_reason word (baseline.NO_KEY_REASONS, in that order).
      program lines: {n} | {answer} {n}, ...
          Every program line, by its answer, in the order the comparison file's first line counts them
          (baseline.PROGRAM_ANSWERS): program_seen, program_not_seen, name_changed_for_showing, not_keyed,
          not_compared, not_examined.
      program lines with no key: {n} | name_changed_for_showing {n}, {no_key_reason} {n}, ...
          The same split as for rows, for program lines.

    For a baseline file:
      what the file says it is: baseline file
      sha256: {the SHA-256 of the baseline file itself}
      windows build: {the build its first line names}
      source captures: {n}
      sources by exit_code: 0 {n}, 3 {n}
          The exit code of "tpwaits run" each source's findings give (baseline.EXIT_CODES).
      sources by capture_taken: paused {n}, running {n}, not_known {n}
          How each source capture was taken, by the tool's words (report.CAPTURE_TAKEN).
      row shapes: {n} | held by one source only {n}, held by all sources {n}
          The key lines (row shapes at the place level); how many of them one source capture only holds, and
          how many every source capture holds. With one source both are all of them.
      row shapes at the shape level: {n}
          The key lines with function names and offsets set aside, as compare's shape level counts them.
      program names: {n} | held by one source only {n}, held by all sources {n}
          The program lines of the baseline, split the same way.
      rows of the sources: {n} | kept {n}, left out by name {n}
          The rows of the source findings: those kept in the baseline, and those left out with --leave-out.
      rows kept: {n} | with no key {n}, with a signal {n}, with the findings' named match {n}
          Of the rows kept: how many got no key (the baseline file keeps no reason word for them, only the
          count), how many carry a signal, and how many the findings mark with their named match.
      program lines of the sources: counted {n}, not examined {n}
          Program lines counted as a program name, and program lines with the statement not_analysed, which a
          baseline never counts. Program lines not counted because their name could not be keyed are in
          neither: the baseline file does not count them.
      names left out by its maker: {n}
          How many names --leave-out gave. The names themselves are never printed.

leave-one-out --work DIR --says WORDS FINDINGS FINDINGS [FINDINGS ...]
    Needs two or more findings files, all of one Windows build. DIR must not exist yet (it is made, inside a
    folder that does exist) or must be an empty folder. The script writes into DIR only, deletes nothing it did
    not write, and leaves every file it wrote there, so the lab can hash and keep them. WORDS are the maker's
    words of every baseline it makes; they are never printed.

    The baselines and comparison files are made by baseline.make and baseline.compare, the very functions
    "tpwaits baseline make" and "tpwaits baseline compare" run; their screens are not printed. The script reads
    every findings file once, strictly, before it writes anything (a damaged findings file is refused then).
    The one baseline of all the files is made first, so that a refusal of make (files of two builds, the same
    findings twice) comes before any other file is written.

    make and compare read the findings files again. A file that changed while the run went on is refused,
    naming it: every baseline made must name the SHA-256 of each source as the script read it, and every
    comparison file the SHA-256 of its findings. The files written before such a refusal are left in DIR.

    It prints:
      leave-one-out: {n} findings files of Windows build {b}; the files below were written to {DIR}
      Then, for each findings file i in the order given:
      leave-out {i} of {n}: {name}
        baseline of the other {n-1} captures: leave-out-{i}.baseline.jsonl, sha256 {hex}
        comparison file: leave-out-{i}.compared.jsonl
        {the lines of counts for that comparison file, as above, each indented by two spaces}
      baseline of all {n} captures: all.baseline.jsonl, sha256 {hex}
      self-check: each file held against the baseline of all {n} captures
        {i} of {n}: {name}
          comparison file: all-{i}.compared.jsonl, sha256 {hex}
          rows with a key: {k} | weaker than seen_same_place {w}: seen_same_shape with shape_reason
          not_in_files {a}, seen_same_shape with shape_reason not_compared where offsets were not compared {b},
          seen_same_shape with shape_reason no_callback_shown {d}, any other answer {c}
              (one line.) A row "with a key" is one whose answer is program_not_seen, program_seen,
              seen_same_shape or seen_same_place. A row can only be seen at the same place when it shows a
              callback and every function on it lies in a file, and a place with an offset only when a
              baseline capture has this capture's kernel and ntdll.dll (else offsets not_compared). The named
              parts: {a} rows that show a function and not every function shown lies in a file; {b} rows in
              files whose offsets were not compared; {d} rows that show no function at all (no callback, and
              nothing behind Windows' helper). Before version 0.9.0 the rows of {d} were counted in {a}; {d} was
              added after {b}, so the old parts keep their places. The last count is every other row weaker
              than seen_same_place: a file held against a baseline that holds it should give 0 there, and the
              line gives the number either way. In a self-check a shape_reason not_compared comes only with
              offsets not_compared (the capture's own source is in the baseline); the script still asks for
              both, as a guard, so that the middle count never takes a row it should not.
      closing: over the {n} leave-one-out comparisons, the share of the rows with a key that got each answer
        comparisons with no row with a key, left out of the shares: {n}
        {answer}: smallest {count} of {rows} ({p}%), middle {count} of {rows} ({p}%), largest {count} of {rows}
        ({p}%)
              (one line per answer of a row with a key, from the least matched to the most.) The shares are
              sorted; "middle" is the one in the middle, the lower of the two middle ones when the number of
              comparisons is even, so that it is always one comparison's own whole counts. When shares are
              equal, the comparison given first is taken. Percent is rounded to a whole number, half up.

--names (both modes; LAB MACHINES ONLY)
    NEVER USE --names ON A CAPTURE OF A REAL MACHINE: it prints program names read from memory.
    It adds one block at the end: every program name whose program line answers program_not_seen (the
    weakest answer a program line with a name can get) in a comparison of this run, with A to Z lower-cased
    and passed through report.clean, and in how many captures of the run it came up so:
      program_not_seen names (lab machines only), over the {n} captures compared in this run:
        in {k} of {n} captures: "{name}"
    A capture is one findings file, told by its SHA-256. In counts the captures of the run are the findings
    of the comparison files given: a comparison file given twice, or two comparisons of one capture, count
    one capture, and a name counts once for it when any of its comparisons gives it. In leave-one-out they
    are the leave-one-out comparisons. The count comes first and the name last in double quotes (report.clean
    turns a double quote in a name into a single one), so a name cannot pass for the script's own words. A
    program line with no name shows "with no name", without quotes. The names are taken from the program
    lines of the findings, by program number. Without --names no program name is printed at all.

Standard library only. It reads files and writes only into DIR.
"""
import argparse
import hashlib
import json
import os
import sys
from fractions import Fraction

# A lab script runs alone, with python3 -I from the repo root, and -I leaves the repo root off the import path.
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
from tpwaits import baseline, note, note_compared, report       # noqa: E402

# Answers a row with a key can get, from the least matched to the most (the closing block's lines).
KEYED_ANSWERS = (baseline.PROGRAM_NOT_SEEN, baseline.PROGRAM_SEEN, baseline.SEEN_SHAPE, baseline.SEEN_PLACE)
NO_KEY_ANSWERS = (baseline.NAME_CHANGED, baseline.NOT_KEYED)
# The four words of a seen_same_shape row's shape_reason, in the order the line prints them (the fourth added
# on 2026-12-02, last, so that the old three keep their places).
SHAPE_REASONS = ("other_place", "not_compared", "not_in_files", "no_callback_shown")
READ_FIRST_RANKS = (1, 2, 3)
ALL_BASELINE = "all.baseline.jsonl"
NAME_CAP = 300                  # the most characters of a file name or a program name printed


class Refused(Exception):
    """An input this script will not use; the message says why, in one line."""


def shown(text):
    """Text given by the operator (or, with --names, a program name), fit to print on one line."""
    return report.clean(str(text), NAME_CAP)


def sha256_of(data):
    return hashlib.sha256(data).hexdigest()


def by_word(counts, words):
    """"word n, word n, ..." in the order of words, 0 included."""
    return ", ".join("%s %d" % (word, counts.get(word, 0)) for word in words)


def tally(values):
    counts = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return counts


# ---- reading files ---------------------------------------------------------------------------------------------

def read_bytes(path, limit, what):
    """The bytes of a file, through the tool's own bounded read. Raises Refused in one line."""
    try:
        return baseline._read_bounded(path, limit, what)
    except baseline.Refused as refused:
        raise Refused(str(refused))


class FindingsFile:
    """A findings file as the comparison reader takes it: its bytes, its records and its SHA-256."""

    def __init__(self, path):
        self.path = path
        self.data = read_bytes(path, baseline.MAX_FINDINGS_BYTES, "findings file")
        try:
            # No list is involved: findings with more suspicious rows than an AI's list may name are read.
            self.records = note.read_findings(self.data, for_a_list=False)
        except note.InputError as error:
            raise Refused("%s: %s" % (shown(path), error))
        self.sha256 = sha256_of(self.data)

    def names_by_pid(self):
        """{program number: the name its program line shows} for this findings file's program lines."""
        return {record.get("pid"): record.get("name") for record in self.records if record["record"] == "process"}


def what_file(data):
    """"baseline" or "compared": what a file's first line says it is. Raises Refused for any other file."""
    first = data.split(b"\n", 1)[0]
    try:
        record = json.loads(first.decode("utf-8"))
    except ValueError:
        record = None
    kind = record.get("record") if isinstance(record, dict) else None
    if kind not in ("baseline", "compared"):
        raise Refused("is neither a baseline file nor a comparison file: its first line does not say it is one")
    return kind


def read_comparison(data, findings):
    """A comparison file's bytes, read strictly against its findings (a FindingsFile). Raises Refused."""
    try:
        return note_compared.read_comparison(data, findings.records, findings.data)
    except note.InputError as error:
        raise Refused(str(error))


def read_baseline_bytes(data):
    try:
        return baseline.parse_baseline(data)
    except baseline.Fault as fault:
        raise Refused("the baseline file is not whole or not in order: %s" % fault)


# ---- counts of a comparison file -------------------------------------------------------------------------------

def comparison_counts(comparison):
    """The counts of one comparison file (a note_compared.Comparison), as a dictionary."""
    header, rows, programs = comparison.header, list(comparison.rows.values()), comparison.programs
    named = header["baselines"]
    used = sum(1 for one in named if one["used"])

    def answers(chosen):
        return len(chosen), tally(row["answer"] for row in chosen)

    no_key_rows = [row for row in rows if row["answer"] in NO_KEY_ANSWERS]
    no_key_programs = [one for one in programs if one["answer"] in NO_KEY_ANSWERS]
    return {
        "sha256": comparison.sha256, "build": header["build"],
        "baselines": (len(named), used, len(named) - used),
        "rows": answers(rows),
        "signal": answers([row for row in rows if row["signals"]]),
        "named_match": answers([row for row in rows if row["suspicious"]]),
        "read_first": answers([row for row in rows if row["rank"] in READ_FIRST_RANKS]),
        "shape_reasons": tally(row["shape_reason"] for row in rows if row["answer"] == baseline.SEEN_SHAPE),
        "no_key": (len(no_key_rows), tally(no_key_word(row) for row in no_key_rows)),
        "programs": answers(programs),
        "programs_no_key": (len(no_key_programs), tally(no_key_word(one) for one in no_key_programs)),
    }


def no_key_word(record):
    """Why a row or program line has no key: name_changed_for_showing, or its no_key_reason word."""
    return record["answer"] if record["answer"] == baseline.NAME_CHANGED else record["no_key_reason"]


def comparison_lines(counted):
    """The lines of counts for one comparison file (see the module's docstring), not indented."""
    no_key_words = (baseline.NAME_CHANGED,) + baseline.NO_KEY_REASONS

    def split(label, pair, words):
        return "%s: %d | %s" % (label, pair[0], by_word(pair[1], words))

    named, used, unused = counted["baselines"]
    return [
        "what the file says it is: comparison file",
        "sha256: %s" % counted["sha256"],
        "windows build: %d" % counted["build"],
        "baselines: named %d, used %d, %s %d" % (named, used, baseline.NOT_COMPARED, unused),
        split("rows", counted["rows"], baseline.WEAKEST_FIRST),
        split("rows with a signal", counted["signal"], baseline.WEAKEST_FIRST),
        split("rows with the findings' named match", counted["named_match"], baseline.WEAKEST_FIRST),
        split("rows of the read-first list", counted["read_first"], baseline.WEAKEST_FIRST),
        "rows %s by shape_reason: %s" % (baseline.SEEN_SHAPE, by_word(counted["shape_reasons"], SHAPE_REASONS)),
        split("rows with no key", counted["no_key"], no_key_words),
        split("program lines", counted["programs"], baseline.PROGRAM_ANSWERS),
        split("program lines with no key", counted["programs_no_key"], no_key_words),
    ]


# ---- counts of a baseline file ---------------------------------------------------------------------------------

def baseline_counts(found):
    """The counts of one baseline file (a baseline.Baseline), as a dictionary."""
    sources = found.sources
    everyone = len(sources)

    def held(lines):
        return (len(lines), sum(1 for _, counts in lines if len(counts) == 1),
                sum(1 for _, counts in lines if len(counts) == everyone))

    def summed(field):
        return sum(source[field] for source in sources)

    return {
        "sha256": found.sha256, "build": found.build, "sources": everyone,
        "exit_codes": tally(source["exit_code"] for source in sources),
        "capture_taken": tally(source["capture_taken"] for source in sources),
        "keys": held(list(found.keys.values())),
        "shapes": len({baseline.key_text(baseline.shape_of(key)) for key, _ in found.keys.values()}),
        "programs": held(list(found.programs.values())),
        "rows": summed("rows"), "rows_left_out": summed("rows_left_out"),
        "rows_with_no_key": summed("rows_with_no_key"), "signal_rows": summed("signal_rows"),
        "named_match_rows": summed("named_match_rows"),
        "programs_counted": summed("programs"), "programs_not_examined": summed("programs_not_examined"),
        "names_left_out": len(found.header["left_out"]),
    }


def baseline_lines(counted):
    """The lines of counts for one baseline file (see the module's docstring), not indented."""
    exit_codes = ", ".join("%d %d" % (code, counted["exit_codes"].get(code, 0)) for code in baseline.EXIT_CODES)
    return [
        "what the file says it is: baseline file",
        "sha256: %s" % counted["sha256"],
        "windows build: %d" % counted["build"],
        "source captures: %d" % counted["sources"],
        "sources by exit_code: %s" % exit_codes,
        "sources by capture_taken: %s" % by_word(counted["capture_taken"], report.CAPTURE_TAKEN),
        "row shapes: %d | held by one source only %d, held by all sources %d" % counted["keys"],
        "row shapes at the shape level: %d" % counted["shapes"],
        "program names: %d | held by one source only %d, held by all sources %d" % counted["programs"],
        "rows of the sources: %d | kept %d, left out by name %d" % (
            counted["rows"] + counted["rows_left_out"], counted["rows"], counted["rows_left_out"]),
        "rows kept: %d | with no key %d, with a signal %d, with the findings' named match %d" % (
            counted["rows"], counted["rows_with_no_key"], counted["signal_rows"], counted["named_match_rows"]),
        "program lines of the sources: counted %d, not examined %d" % (
            counted["programs_counted"], counted["programs_not_examined"]),
        "names left out by its maker: %d" % counted["names_left_out"],
    ]


# ---- program names, with --names only --------------------------------------------------------------------------

def not_seen_names(comparison, findings):
    """The set of program names (A to Z lower-cased) whose program line answers program_not_seen."""
    names = findings.names_by_pid()
    return {baseline.fold_case(names[one["pid"]]) if isinstance(names.get(one["pid"]), str) else None
            for one in comparison.programs if one["answer"] == baseline.PROGRAM_NOT_SEEN}


def add_names(per_capture, findings, names):
    """Put a comparison's program_not_seen names with those of its capture. A capture is one findings file (one
    SHA-256): however many of its comparisons the run holds, it counts once, with every name any of them gave."""
    per_capture.setdefault(findings.sha256, set()).update(names)


def names_lines(per_capture):
    """The --names block: per_capture is {findings SHA-256: the set of names} for each capture of the run.
    The count comes first and the name last, in double quotes: report.clean turns a double quote inside a name
    into a single one, so a name can neither close its quotes nor pass for the script's own words."""
    captures = len(per_capture)
    counts = tally(name for names in per_capture.values() for name in names)
    lines = ["program_not_seen names (lab machines only), over the %s compared in this run:"
             % baseline.counted(captures, "capture")]
    for name in sorted(counts, key=lambda one: (one is None, one or "")):
        label = baseline.SHOW_NO_NAME if name is None else '"%s"' % shown(name)
        lines.append("  in %d of %d captures: %s" % (counts[name], captures, label))
    return lines if counts else lines + ["  none"]


# ---- counts mode -------------------------------------------------------------------------------------------------

def counts_mode(paths, findings_paths, names):
    """The lines of "counts". Raises Refused in one line."""
    findings_by_sha = {}
    for path in findings_paths:
        one = FindingsFile(path)
        findings_by_sha.setdefault(one.sha256, one)
    lines, per_capture = [], {}
    for number, path in enumerate(paths, 1):
        data = read_bytes(path, note_compared.MAX_COMPARISON_BYTES, "comparison or baseline file")
        try:
            kind = what_file(data)
            if kind == "baseline":
                block = baseline_lines(baseline_counts(read_baseline_bytes(data)))
            else:
                findings = findings_by_sha.get(comparison_findings_sha(data))
                if findings is None:
                    raise Refused("is a comparison file, and the findings file it was made from was not given with "
                                  "--findings")
                comparison = read_comparison(data, findings)
                block = comparison_lines(comparison_counts(comparison))
                add_names(per_capture, findings, not_seen_names(comparison, findings))
        except Refused as refused:
            raise Refused("%s: %s" % (shown(path), refused))
        lines.append("file %d of %d: %s" % (number, len(paths), shown(path)))
        lines += ["  " + line for line in block]
    return lines + (names_lines(per_capture) if names else [])


def comparison_findings_sha(data):
    """The findings_sha256 a comparison file's first line names, or None."""
    try:
        value = json.loads(data.split(b"\n", 1)[0].decode("utf-8")).get("findings_sha256")
    except (ValueError, AttributeError):
        return None
    return value if isinstance(value, str) else None


# ---- leave-one-out ------------------------------------------------------------------------------------------------

def prepare_work(work):
    """Make DIR, or take an empty one. Returns True when this script made it. Raises Refused."""
    if os.path.lexists(work):
        if not os.path.isdir(work) or os.path.islink(work):
            raise Refused("--work %s is not a folder" % shown(work))
        if os.listdir(work):
            raise Refused("--work %s is not empty; give a folder that does not exist yet or is empty" % shown(work))
        return False
    try:
        os.mkdir(work)
    except OSError as error:
        raise Refused("--work %s could not be made (%s)" % (shown(work), shown(error.strerror or error)))
    return True


def changed(findings):
    """The refusal for a findings file whose bytes are no longer those the script read at the start."""
    return Refused("%s: changed while the run went on: the tool read other bytes than the script read at the "
                   "start" % shown(findings.path))


def make_baseline(sources, out, says):
    """A baseline of the findings files (FindingsFile objects), written by the tool's own make, which reads the
    files again. Each source the baseline names must be the bytes the script read, or the run is refused.
    Returns the baseline file's SHA-256."""
    try:
        baseline.make([one.path for one in sources], out, says)
    except baseline.Refused as refused:
        raise Refused(str(refused))
    made = baseline.read_baseline(out)
    held = {source["findings_sha256"] for source in made.sources}
    for one in sources:
        if one.sha256 not in held:
            raise changed(one)
    return made.sha256


def compare_one(findings, baseline_path, out):
    """Hold one findings file against one baseline with the tool's own compare, which reads the findings file
    again, and read the comparison file back with the tool's strict reader. A comparison made from other bytes
    than the script read is refused, naming the file. Returns (the Comparison, the comparison file's SHA-256)."""
    try:
        baseline.compare(findings.path, [baseline_path], out)
    except baseline.Refused as refused:
        raise Refused("%s: %s" % (shown(findings.path), refused))
    with open(out, "rb") as stream:
        data = stream.read()
    if comparison_findings_sha(data) != findings.sha256:
        raise changed(findings)
    try:
        return read_comparison(data, findings), sha256_of(data)
    except Refused as refused:
        raise Refused("%s: %s" % (shown(findings.path), refused))


def self_check(comparison):
    """(rows with a key, weaker than seen_same_place, of them not_in_files, of them offsets not compared, of
    them no_callback_shown, any other answer) for a comparison against a baseline that holds the capture
    itself."""
    keyed = [row for row in comparison.rows.values() if row["answer"] in KEYED_ANSWERS]
    weaker = [row for row in keyed if row["answer"] != baseline.SEEN_PLACE]
    shape = [row for row in weaker if row["answer"] == baseline.SEEN_SHAPE]
    not_in_files = sum(1 for row in shape if row["shape_reason"] == "not_in_files")
    no_offsets = sum(1 for row in shape if row["shape_reason"] == "not_compared" and row["offsets"] == "not_compared")
    no_callback = sum(1 for row in shape if row["shape_reason"] == "no_callback_shown")
    return (len(keyed), len(weaker), not_in_files, no_offsets, no_callback,
            len(weaker) - not_in_files - no_offsets - no_callback)


def self_check_line(checked):
    return ("rows with a key: %d | weaker than seen_same_place %d: seen_same_shape with shape_reason not_in_files "
            "%d, seen_same_shape with shape_reason not_compared where offsets were not compared %d, "
            "seen_same_shape with shape_reason no_callback_shown %d, any other answer %d" % checked)


def percent(count, rows):
    """count / rows as a whole percent, rounded half up."""
    return (200 * count + rows) // (2 * rows)


def closing_lines(comparisons):
    """The closing block over the leave-one-out comparisons."""
    shares = []
    for comparison in comparisons:
        answers = tally(row["answer"] for row in comparison.rows.values() if row["answer"] in KEYED_ANSWERS)
        rows = sum(answers.values())
        if rows:
            shares.append((answers, rows))
    lines = ["closing: over the %s, the share of the rows with a key that got each answer"
             % baseline.counted(len(comparisons), "leave-one-out comparison"),
             "  comparisons with no row with a key, left out of the shares: %d" % (len(comparisons) - len(shares))]
    if not shares:
        return lines
    for answer in KEYED_ANSWERS:
        ranked = sorted(((Fraction(answers.get(answer, 0), rows), position, answers.get(answer, 0), rows)
                         for position, (answers, rows) in enumerate(shares)))
        picks = (("smallest", ranked[0]), ("middle", ranked[(len(ranked) - 1) // 2]), ("largest", ranked[-1]))
        lines.append("  %s: %s" % (answer, ", ".join("%s %d of %d (%d%%)" % (word, count, rows, percent(count, rows))
                                                      for word, (_, _, count, rows) in picks)))
    return lines


def leave_one_out(paths, work, says, names):
    """The lines of "leave-one-out". Raises Refused in one line. Writes into work only."""
    if len(paths) < 2:
        raise Refused("leave-one-out needs at least two findings files")
    findings = [FindingsFile(path) for path in paths]      # read once; what the tool reads later is held to it
    made = prepare_work(work)
    total = len(paths)
    try:
        all_sha = make_baseline(findings, os.path.join(work, ALL_BASELINE), says)
    except Refused:
        if made and not os.listdir(work):
            os.rmdir(work)                      # the folder this run made, still empty: nothing of it is left
        raise
    build = baseline.read_baseline(os.path.join(work, ALL_BASELINE)).build
    lines = ["leave-one-out: %d findings files of Windows build %d; the files below were written to %s"
             % (total, build, shown(work))]
    comparisons, per_capture = [], {}
    for number, (path, one) in enumerate(zip(paths, findings), 1):
        base_name = "leave-out-%d.baseline.jsonl" % number
        compared_name = "leave-out-%d.compared.jsonl" % number
        others = [other for index, other in enumerate(findings) if index != number - 1]
        sha = make_baseline(others, os.path.join(work, base_name), says)
        comparison, _ = compare_one(one, os.path.join(work, base_name), os.path.join(work, compared_name))
        comparisons.append(comparison)
        add_names(per_capture, one, not_seen_names(comparison, one))
        lines += ["leave-out %d of %d: %s" % (number, total, shown(path)),
                  "  baseline of the other %d captures: %s, sha256 %s" % (total - 1, base_name, sha),
                  "  comparison file: %s" % compared_name]
        lines += ["  " + line for line in comparison_lines(comparison_counts(comparison))]
    lines += ["baseline of all %d captures: %s, sha256 %s" % (total, ALL_BASELINE, all_sha),
              "self-check: each file held against the baseline of all %d captures" % total]
    for number, (path, one) in enumerate(zip(paths, findings), 1):
        compared_name = "all-%d.compared.jsonl" % number
        comparison, sha = compare_one(one, os.path.join(work, ALL_BASELINE), os.path.join(work, compared_name))
        lines += ["  %d of %d: %s" % (number, total, shown(path)),
                  "    comparison file: %s, sha256 %s" % (compared_name, sha),
                  "    " + self_check_line(self_check(comparison))]
    lines += closing_lines(comparisons)
    return lines + (names_lines(per_capture) if names else [])


# ---- the command ---------------------------------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    """An argument parser that refuses in one line, with exit code 2."""

    def error(self, message):
        raise Refused(message)


def build_parser():
    parser = _Parser(prog="python3 -I lab/baseline_counts.py",
                     description="Counts of baseline and comparison files, and a leave-one-out measure. Lab use "
                                 "only. Never give --names on a capture of a real machine.")
    sub = parser.add_subparsers(dest="mode", parser_class=_Parser)
    sub.required = True
    one = sub.add_parser("counts", help="counts of baseline and comparison files")
    one.add_argument("files", nargs="+", help="baseline files and comparison files")
    one.add_argument("--findings", action="append", default=[], metavar="FINDINGS",
                     help="the findings file a comparison file was made from; once per comparison file")
    one.add_argument("--names", action="store_true",
                     help="LAB MACHINES ONLY: also list program names that were not seen")
    two = sub.add_parser("leave-one-out", help="hold each findings file against a baseline of all the others")
    two.add_argument("findings", nargs="+", help="two or more findings files of one Windows build")
    two.add_argument("--work", required=True, help="the folder to write into: new, or empty")
    two.add_argument("--says", required=True, help="the maker's words of every baseline made")
    two.add_argument("--names", action="store_true",
                     help="LAB MACHINES ONLY: also list program names that were not seen")
    return parser


def main(argv=None):
    """Run one mode. Returns the exit code: 0 the counts were printed, 2 a refusal (one line on stderr)."""
    argv = sys.argv[1:] if argv is None else argv
    try:
        args = build_parser().parse_args(argv)
        if args.mode == "counts":
            lines = counts_mode(args.files, args.findings, args.names)
        else:
            lines = leave_one_out(args.findings, args.work, args.says, args.names)
    except SystemExit as stop:                  # -h prints its help and stops
        return stop.code if isinstance(stop.code, int) else 2
    except Refused as refused:
        print("refused: %s" % report.clean(str(refused), 2000), file=sys.stderr)
        return 2
    except Exception as error:                  # never a traceback, whatever went wrong
        print("refused: the script stopped on an error it does not foresee (%s)" % type(error).__name__,
              file=sys.stderr)
        return 2
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
