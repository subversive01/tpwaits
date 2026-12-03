#!/usr/bin/env python3
"""lab/suspicious_check.py -- version 0.8.0 on a capture that kit v11 has read: are the rows the same apart from
what 0.8.0 adds, is any row called suspicious, and is the order to read in right? Lab use only.

WHY THIS EXISTS
    Version 0.8.0 adds one named match (tpwaits/matches.py): a row is called suspicious when its function is one
    that restores a saved processor state and its argument is such a state. It also writes the order to read
    the marked rows in. Nothing else may change. No capture the lab has kept should hold a suspicious row: no
    test program ever used such a function. This script shows both, with no boot.

WHAT A FINDINGS FILE MUST BE TO BE CHECKED AT ALL
    A plain file of a sensible size, in plain JSON, one object a line: the first line, then nothing but
    programs' lines and rows, each row with a text id of its own, a program told by a number and a name, and
    a list of signals where it has one, and a first line whose "handle_walk", where it has one, is the one
    fixed text (see load). Anything else is refused in one fixed line, with exit code 2, and nothing is
    checked: the parts below then never meet a shape they were not written for.

WHAT COUNTS AS THE SAME
    The two files hold the same lines in the same order: the first line, then each program's line and its
    rows, told by their kind and their id. Every row of the old findings is in the new ones and the other way
    round, and each is the same once the new row's "suspicious" list is taken off. A row whose list is empty
    must have its old sentence, whole: the fixed words on such a row are a difference. A row whose list is
    NOT empty must have the old row's whole sentence, followed by words that begin with the fixed start; it
    is then compared as if it had the old sentence. The sentence is never searched for the fixed start:
    the fixed words hold text from the capture (the file's full path, the place a state resumes), and a path
    that looks like the fixed start would move a cut found by searching. Every program's line must be the
    same. The header must be the same apart from "schema", "tool", "suspicious" and "read_first_order".
    The first line of findings made from the own reader's facts has one more key, "handle_walk", with one
    fixed text (see load). It is compared like every other key: a file with it against one without it
    differs in the header, by that key's name.
    Values are the same only when they are written the same: a yes is not the number 1, and 1234 is not
    1234.0, though Python calls each pair equal.
    One known difference is said apart, not taken off: since 0.8.0 the file a row's function lies in is named
    from its whole path, where kit v11 named it from the path as cut to the length limit. On a row whose
    path was cut ("...[N more]" at its end) the file's name, its known use and so the match can differ, and
    with them the first line's "functions_named" and "signals" parts, which count such names.

WHAT THE FIRST LINE AND THE MARKED ROWS MUST AGREE WITH
    The first line's "suspicious" part gives a count, the rows' ids and their programs. All three must be what
    the rows themselves say. Every marked row (one whose list is not empty) must carry the fixed words, and
    every entry of its list must name its function and its file. The fixed words are held by the three parts
    of them this script can write out itself from the row's first entry (fixed_parts): their beginning, with
    the function and the file; their middle, with the file again and the place the state would go on at; and
    their END, " Source: " and the entry's first source (a web address, which ends in no full stop). The
    three must stand in the sentence in that order, the last at its very end. What lies between them (the
    file's path, where the place lies, a word on the row's own checks) comes from the tool's own logic and
    is not written out again here; the comparison with the old row covers what stands before them, when old
    findings are given.

WHAT COUNTS AS THE RIGHT ORDER
    "read_first_order" names exactly the rows that carry a signal, each once: suspicious rows first, then rows
    by their number of signals, most first, and rows with the same number by their id.

WHAT COUNTS AS THE RIGHT ROWS BEING MARKED
    The match is one exact pair of facts on one row, not any two signals. This script works the pair out
    again, from the rows' signals and its own copy of the tool's short list (RESTORING): the row's function
    is the very start of a listed function that restores a saved processor state, in a file of the listed
    name; and the row's argument is a saved processor state. The rows that carry both must be exactly the
    rows the tool marked. Each fact is also counted on its own, so a count of no suspicious row can be read:
    it shows whether rows came close (one fact, not the other) or neither fact was there at all.

NOTHING FROM A FINDINGS FILE IS PRINTED UNCHECKED
    The output goes back from the lab as text, and a findings file is not trusted to hold only what the tool
    wrote. So a value of the file's own is printed only when it passes a fixed check: a count when it is a
    whole number no larger than the number of rows in the file, or below the lowest address a program can
    have; the schema when it is a whole number below 100; the tool's version when it has the form of the
    tool's own versions ("tpwaits 0." and two short numbers); a key, a signal's name or a kind of memory
    when it is on this script's copy of the tool's own lists; and, for a row the tool marked, its program's
    name when it is plain printable text with nothing in it that looks like an address, and its file and
    function when they are the listed ones the tool marks rows for. Anything else is shown as "?" or
    counted. A test puts a marker in each such place. A refusal names a line's number and fixed words,
    never the line.

WHAT IT PRINTS (program names, file names with function names, counts; never an address)
    1. rows: SAME-ROWS or DIFFERENT.
    2. suspicious rows: how many, and for each its program, file and function, and the KIND of memory its
       saved state would resume in (one of the tool's fixed words; never the name of what lies there).
    3. rows by their number of signals, and by the signals they carry (the tool's own names for them).
    4. the two facts of the match, counted apart and together; the saved states the reader found and set
       aside (the first line's own counts); MATCH-OK or MATCH-WRONG.
    5. order: ORDER-OK or ORDER-WRONG.

USAGE
    python3 -I lab/suspicious_check.py --old-findings A --new-findings B
    python3 -I lab/suspicious_check.py --new-findings B            (no earlier kit read this capture: parts 2 to 5)
    Exit code 0 when the rows are the same (or were not compared), the first line and the marked rows agree
    with the rows, the marked rows are the rows with both facts and the order is right; 1 when not; 2 when a
    file could not be read or is not a findings file in the tool's shape (see load), or (the new findings
    only) has a first line whose "suspicious" part is not an object. Exit code 2 says nothing was checked:
    a fault of this script's own is caught and said the same way, so that it is never read as "they differ".
"""
import argparse
import copy
import json
import os
import re
import stat
import sys
from collections import Counter

HEADER_MAY_DIFFER = ("schema", "tool", "suspicious", "read_first_order")
# The one key the first line may hold only when the findings were made from the own reader's facts, and the
# one text it then holds: that reader has a single handle walk. tpwaits/report.py writes the key and
# tpwaits/source.py owns the text (ONE_HANDLE_WALK); they are written out here, not imported, because a lab
# script runs alone. tests/test_suspicious_check.py ties these copies to both
# (test_the_lab_copies_are_the_key_report_writes_and_the_text_source_owns).
HANDLE_WALK_KEY = "handle_walk"
HANDLE_WALK_TEXT = "one handle walk, no second walk to check it against"
# How the fixed words of tpwaits/matches.py begin. Written out here, not imported: a lab script runs alone.
FIXED_START = " Suspicious: this row shows the two facts"
# How the fixed words end: this, then the first source of the row's first match entry (tpwaits/matches.py).
FIXED_END = " Source: "
# The rest of their beginning, and their middle, as tpwaits/matches.py WORDS has them (a test holds these
# copies against it). Filled in with a match entry's own function, file and place to go on at.
FIXED_START_REST = " a public write-up of a hostile technique describes. Its function is %s in a file named %s"
FIXED_MIDDLE = ("; in Windows' own %s, the function of that name restores a saved processor state. Its argument "
                "is a saved processor state, which would make the thread go on at %s, which lies ")
# How tpwaits/report.py's clean() ends capture text it cut to its length limit.
CUT_TEXT = re.compile(r"\.\.\.\[\d+ more\]$")
# The functions that restore a saved processor state, by the name of their file: the entries of
# tpwaits/signals.py KNOWN_USES that are flagged so. Written out here, not imported (a lab script runs alone);
# a test holds this copy against the tool's list.
RESTORING = {"ntdll.dll": ("NtContinue", "ZwContinue")}
NAMED_SIGNAL = "named_function_as_callback"
STATE_SIGNAL = "argument_is_a_saved_processor_state"
# The keys the tool writes on a first line and on a row (tpwaits/report.py), and the kinds of memory a place
# can lie in (tpwaits/facts.py, region_detail). Copies: a test holds each against the tool. A key that differs
# is named only when it is on its list; any other is counted, not named.
HEADER_KEYS = ("behind_helper", "build", "capture_clocks", "capture_gaps", "capture_taken", "coverage_recorded",
               "facts_format", "functions_named", "handle_inventory", HANDLE_WALK_KEY, "layout", "read_first",
               "read_first_order", "record", "schema", "signals", "suspicious", "timers", "tool",
               "waiters_with_no_program")
ROW_KEYS = ("action", "checks", "evidence", "id", "kind", "not_read", "process", "raw_text", "reason", "record",
            "sentence", "signals", "status", "suspicious", "trigger")
REGION_KINDS = ("file", "private_no_file", "mapped_no_file_name", "not_listed", "not_read")
# The form of the tool's version text, as the first line gives it. The tool's versions so far are 0.x.y,
# and no more is let through: longer runs of digits could spell an address in decimal ("140.737.488.355"),
# a word could be anything. A test holds the tool's current version against this form, so a version it no
# longer fits is noticed here and not in the lab.
TOOL_FORM = re.compile(r"tpwaits 0\.[0-9]{1,2}\.[0-9]{1,2}\Z")
# A name from a marked row is printed when it is plain printable text of a sensible length...
PLAIN_NAME = re.compile(r"[\x20-\x7e]{1,128}\Z")
# ...and holds nothing that looks like an address: "0x" and a hex digit, or eight hex digits in a row.
LOOKS_LIKE_AN_ADDRESS = re.compile(r"0[xX][0-9A-Fa-f]|[0-9A-Fa-f]{8}")
# The names of the tool's signals (the keys of tpwaits/signals.py WORDS; a test holds this copy against
# them). Only these are ever printed. Any other value in a signal's place is printed as "?", however plain
# it looks: a findings file is not trusted to hold only what the tool wrote.
SIGNAL_NAMES = ("function_in_no_file", NAMED_SIGNAL, STATE_SIGNAL)


# What a findings file may hold, at most. These are this script's own bounds, far above anything the tool
# writes (a findings file of a busy server is a few megabytes; its lines are a few thousand bytes and nest
# five levels; its longest numbers have 20 digits). They are there so that a file that is not the tool's is
# refused in plain words, quickly, on every Python: left alone, one Python spends minutes on a number of a
# million digits where another refuses it, and each stops with an error of its own on deep nesting.
MAX_FILE = 64 * 1024 * 1024
LINE_CAP = 16 * 1024 * 1024             # of a line counted with its line end
MAX_DEPTH = 32
INT_DIGITS = 32
# The schema is a small whole number (5 and 6 so far). One at or above this is not printed.
SCHEMA_LIMIT = 100
# The lowest address a program can have on Windows (tpwaits/collect.py, USER_MIN; a test holds this copy
# against it). A whole number below it cannot be a program's or Windows' own virtual address on 64-bit
# Windows, which are the addresses a findings file holds.
LOWEST_ADDRESS = 0x10000
# A run of decimal digits, looked for in a name: one that is LOWEST_ADDRESS or more could be an address
# written in decimal.
DIGITS = re.compile(r"[0-9]+")
# The three kinds of line a findings file holds (tpwaits/report.py, build): the first line, then each
# program's line and its rows.
FIRST_LINE, PROGRAM_LINE, ROW = "header", "process", "finding"
# Opened without waiting (a pipe with no writer is refused, not waited on) and, on Windows, as bytes.
OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)


class NoFirstLine(ValueError):
    """A findings file that holds no first line (record "header"): empty, or not a findings file."""


class NotTheToolsShape(ValueError):
    """A file that is not a findings file the tool wrote: not a plain file, too large, a line that is not
    one JSON object of the three kinds, or a row the parts below cannot read. The message is fixed words and
    a line number, never anything from the file."""


class NotNewFindings(ValueError):
    """New findings whose first line has no "suspicious" part that is an object: not version 0.8.0's."""


class _NumberTooLong(ValueError):
    """A whole number with more digits than the tool ever writes. Raised while a line is parsed."""


def _short_whole_number(digits):
    """What json.loads is told to make of a whole number's text: the number, unless it is too long to be the
    tool's (the limit counts digits; a minus sign is not one)."""
    if len(digits.lstrip("-")) > INT_DIGITS:
        raise _NumberTooLong()
    return int(digits)


def _no_constant(name):
    """json.loads would take NaN and Infinity; the tool never writes them, and NaN is not even equal to itself."""
    raise ValueError("not a JSON number")


def _no_key_twice(pairs):
    """json.loads keeps the last of two equal keys without a word; the tool never repeats one."""
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("a key is given twice")
    return record


def _depth(value):
    """How many levels of objects and lists `value` nests (a plain value is 0). Worked out without
    recursion, so that a line nested past Python's own limit is measured, not crashed on."""
    deepest, waiting = 0, [(value, 0)]
    while waiting:
        value, above = waiting.pop()
        if isinstance(value, dict):
            value = list(value.values())
        if isinstance(value, list):
            deepest = max(deepest, above + 1)
            waiting.extend((item, above + 1) for item in value)
    return deepest


def _record(line, number):
    """The JSON object of one line (bytes). Raises NotTheToolsShape, naming the line's number only."""
    if len(line) > LINE_CAP:
        raise NotTheToolsShape("line %d is longer than any line the tool writes" % number)
    if not line.strip():
        # The tool writes no blank line. Refusing one keeps a line's number in every refusal the same as
        # its number in the file.
        raise NotTheToolsShape("line %d is empty" % number)
    try:
        record = json.loads(line.decode("utf-8"), parse_int=_short_whole_number, parse_constant=_no_constant,
                            object_pairs_hook=_no_key_twice)
    except UnicodeDecodeError:
        raise NotTheToolsShape("line %d is not UTF-8 text" % number)
    except _NumberTooLong:
        raise NotTheToolsShape("line %d holds a number longer than any the tool writes" % number)
    except (ValueError, RecursionError) as error:
        # The decoder's own message can quote the line; only fixed words and the line's number are given.
        twice = str(error) == "a key is given twice"
        raise NotTheToolsShape("line %d %s" % (number, "gives a key twice" if twice else "is not JSON"))
    if not isinstance(record, dict):
        raise NotTheToolsShape("line %d is not an object" % number)
    if _depth(record) > MAX_DEPTH:
        raise NotTheToolsShape("line %d is nested deeper than any line the tool writes" % number)
    return record


def _whole_or_nothing(value):
    """True for a whole number (not a yes or no) and for nothing at all."""
    return value is None or type(value) is int


def _is_a_row_the_tool_writes(record):
    """True when a row has what every version of the tool writes on it and the parts below read: an id that
    is text, a program told by a whole number (nothing for a row under no program) and a name that is text
    (or nothing), and a "signals" part that, where present, is a list."""
    program = record.get("process")
    return (isinstance(record.get("id"), str) and isinstance(program, dict)
            and _whole_or_nothing(program.get("pid"))
            and (program.get("name") is None or isinstance(program.get("name"), str))
            and isinstance(record.get("signals", []), list))


def _records_of(path):
    """The records of the plain file at `path`, each line parsed as it is read (see _record). So a file
    that is not the tool's is refused at its first bad line, not read whole first.

    Raises OSError when it cannot be opened, and NotTheToolsShape when it is not a plain file (a folder, a
    pipe and a device are refused without being read), is larger than MAX_FILE, or holds a line _record
    refuses."""
    descriptor = os.open(path, OPEN_FLAGS)
    try:
        status = os.fstat(descriptor)                # of the open descriptor: what was opened is what is checked
        if not stat.S_ISREG(status.st_mode):
            raise NotTheToolsShape("it is not a plain file")
        if status.st_size > MAX_FILE:
            raise NotTheToolsShape("it is larger than any findings file the tool writes")
    except BaseException:
        os.close(descriptor)                         # nothing has taken the descriptor over yet
        raise
    with os.fdopen(descriptor, "rb") as stream:      # from here on the stream owns and closes it
        lines = iter(lambda: stream.readline(LINE_CAP + 1), b"")
        return [_record(line, number) for number, line in enumerate(lines, 1)]


def load(path):
    """The records of the findings file at `path`, checked once, here, so that the parts below can rely on
    their shape.

    Raises OSError when the file cannot be opened; NoFirstLine when it does not begin with a first line; and
    NotTheToolsShape when it is not a plain file of a sensible size, when a line is not one JSON object in
    plain JSON (see _record), when the first line has a handle_walk key whose value is not HANDLE_WALK_TEXT
    (the key itself is optional: only findings made from the own reader's facts have it), when a line after
    the first is not a program's line or a row (a second first line too), or when a row lacks what the tool
    always writes on it (see _is_a_row_the_tool_writes). Two rows with one id are refused the same way:
    every part below tells rows by their id, so one of the two would never be looked at. No message shows
    anything from the file: an id holds addresses, and a name can be anything."""
    records = _records_of(path)
    if not records or records[0].get("record") != FIRST_LINE:
        raise NoFirstLine("it holds no first line: it is empty, or not a findings file")
    # Optional, and then only with its one text. A value of any other type is never equal to a text.
    if records[0].get(HANDLE_WALK_KEY, HANDLE_WALK_TEXT) != HANDLE_WALK_TEXT:
        raise NotTheToolsShape("line 1 has a %s that is not the tool's text" % HANDLE_WALK_KEY)
    for number, record in enumerate(records[1:], 2):
        kind = record.get("record")
        if not isinstance(kind, str) or kind not in (PROGRAM_LINE, ROW):
            raise NotTheToolsShape("line %d is neither a program's line nor a row" % number)
        if kind == ROW and not _is_a_row_the_tool_writes(record):
            raise NotTheToolsShape("the row on line %d lacks a text id, a program told by a number and a name, "
                                   "or a list of signals" % number)
    ids = Counter(record["id"] for record in records if record["record"] == ROW)
    if any(count > 1 for count in ids.values()):
        raise NotTheToolsShape("two rows share one id (%d ids are used more than once)"
                               % sum(1 for count in ids.values() if count > 1))
    return records


def load_new(path):
    """The records of the new findings. Raises what load() raises, and NotNewFindings when the first line's
    "suspicious" part is not an object: the parts below read it as one."""
    records = load(path)
    if not isinstance(records[0].get("suspicious"), dict):
        raise NotNewFindings("its first line has no suspicious part that is an object: not version 0.8.0's")
    return records


def without_the_match(row, old_row):
    """(the new row as the earlier version would have written it, its sentence is as 0.8.0 may write it?).

    The new list is taken off. A row whose list is empty keeps its sentence, which must then be the old one.
    On a row whose list is not empty, the sentence must be old_row's whole sentence followed by words that
    begin with FIXED_START; it then becomes the old one. Anything else on such a row is a difference in its
    sentence, even a sentence equal to the old one, and the second value says so. The sentence is not
    searched for FIXED_START: the fixed words hold capture text that may look like it."""
    row = copy.deepcopy(row)
    if not row.pop("suspicious", None):
        return row, True
    sentence, before = row.get("sentence"), old_row.get("sentence")
    if isinstance(sentence, str) and isinstance(before, str) \
            and sentence.startswith(before) and sentence[len(before):].startswith(FIXED_START):
        row["sentence"] = before
        return row, True
    return row, False


def shown_count(value, most):
    """A count from the file as text, when it can be one and cannot be an address: a whole number (not a
    yes or no) from 0 up to `most`, the number of rows in that file, or below LOWEST_ADDRESS. Else "?".

    A count of rows cannot be larger than the rows. The count of saved states the reader found can be: the
    reader also looks at what lies behind a record, so one row can bring several. That is why a number above
    `most` is still printed while it is too small to be an address written as a number."""
    return str(value) if type(value) is int and 0 <= value <= max(most, LOWEST_ADDRESS - 1) else "?"


def shown_schema(value):
    """The schema as text when it is a whole number from 0 up to SCHEMA_LIMIT, else "?"."""
    return str(value) if type(value) is int and 0 <= value < SCHEMA_LIMIT else "?"


def _written(value):
    """A value as the text it is written as, so that two values are the same only when they are written the
    same: Python calls a yes equal to 1 and 1234 equal to 1234.0, and a findings file tells them apart."""
    return json.dumps(value, sort_keys=True)


def _shown(path):
    """A path the operator gave, in a form every screen can print on one line: whatever is not a plain
    printable ASCII character (a line end too) is written as an escape."""
    return path.encode("unicode_escape").decode("ascii")


def _tool(value):
    """The tool's version text when it has the tool's form, else "?"."""
    return value if isinstance(value, str) and TOOL_FORM.match(value) else "?"


def shown_name(value):
    """A program, file or function name as this script may print it: plain printable text with nothing in it
    that looks like an address, in hex or as a decimal number of LOWEST_ADDRESS or more. Anything else
    (other characters, a line end, an address, no text) is "?". A name with a date or a long number in it
    is hidden too: that is the price of never printing an address."""
    if isinstance(value, str) and PLAIN_NAME.match(value) and not LOOKS_LIKE_AN_ADDRESS.search(value) \
            and not any(int(digits) >= LOWEST_ADDRESS for digits in DIGITS.findall(value)):
        return value
    return "?"


def _keys_named(keys, known):
    """The keys that are on the tool's list, by name, and how many are not."""
    named = sorted(key for key in keys if key in known)
    others = len(keys) - len(named)
    if others:
        named.append("%s%d key%s that %s the tool's" % ("and " if named else "", others, "" if others == 1 else "s",
                                                     "is not one of" if others == 1 else "are not"))
    return ", ".join(named)


def _path_was_cut(row):
    """True when the file path of the row's function (behind Windows' helper where shown) was cut."""
    action = row.get("action") if isinstance(row.get("action"), dict) else {}
    shown = action.get("behind") if isinstance(action.get("behind"), dict) else action
    region = shown.get("callback_region")
    return isinstance(region, dict) and isinstance(region.get("file"), str) and bool(CUT_TEXT.search(region["file"]))


def same_rows(old, new):
    """(same?, lines). Rows are matched by their id. Both are records from load()."""
    problems = []
    old_header = {k: v for k, v in old[0].items() if k not in HEADER_MAY_DIFFER}
    new_header = {k: v for k, v in new[0].items() if k not in HEADER_MAY_DIFFER}
    keys = [k for k in set(old_header) | set(new_header)
            if k not in old_header or k not in new_header or _written(old_header[k]) != _written(new_header[k])]
    if keys:
        problems.append("the header differs in: %s" % _keys_named(keys, HEADER_KEYS))
    old_programs, new_programs = ([r for r in records if r["record"] == PROGRAM_LINE] for records in (old, new))
    if _written(old_programs) != _written(new_programs):
        problems.append("the programs' lines differ")
    # Rows are matched by their id below, which says nothing of where they stand. The tool moves no row
    # (tpwaits/matches.py), so the two files must hold the same lines in the same order: told here by each
    # line's kind and, for a row, its id.
    if [(r["record"], r.get("id")) for r in old] != [(r["record"], r.get("id")) for r in new]:
        problems.append("the lines are not the same ones in the same order")
    old_rows = {r["id"]: r for r in old if r.get("record") == "finding"}
    new_rows = {r["id"]: r for r in new if r.get("record") == "finding"}
    only_old, only_new = sorted(set(old_rows) - set(new_rows)), sorted(set(new_rows) - set(old_rows))
    if only_old or only_new:
        problems.append("rows only in the old findings: %d | only in the new: %d" % (len(only_old), len(only_new)))
    differ = Counter()
    for row_id in set(old_rows) & set(new_rows):
        before = old_rows[row_id]
        after, sentence_as_written = without_the_match(new_rows[row_id], before)
        parts = {part for part in set(before) | set(after)
                 if part not in before or part not in after or _written(before[part]) != _written(after[part])}
        if not sentence_as_written:
            parts.add("sentence")
        for part in parts:
            differ[part if part in ROW_KEYS else "?"] += 1      # a part that is not the tool's is not named
    if differ:
        problems.append("rows that differ, by the part that differs: %s" % json.dumps(dict(sorted(differ.items()))))
    no_list = sum(1 for row in new_rows.values() if not isinstance(row.get("suspicious"), list))
    if no_list:
        problems.append("new rows with no suspicious list: %d" % no_list)
    lines = ["rows: %d old, %d new | schema %s -> %s | tool %s -> %s"
             % (len(old_rows), len(new_rows), shown_schema(old[0].get("schema")),
                shown_schema(new[0].get("schema")), _tool(old[0].get("tool")), _tool(new[0].get("tool")))]
    cut = sum(1 for row in new_rows.values() if _path_was_cut(row))
    # Said, not counted as a problem: such rows may differ for a known reason, and whether they do is shown
    # by the lines above. The reader judges the two together.
    known = ["rows whose file path was cut at the length limit: %d (named from the whole path since 0.8.0, "
             "from the cut one by kit v11: they, and the first line's functions_named and signals parts, may "
             "differ)" % cut] if cut else []
    return not problems, lines + problems + known + ["SAME-ROWS" if not problems else "DIFFERENT"]


def _named(entry):
    """True for a match entry that names its function and its file, as text."""
    return isinstance(entry, dict) and isinstance(entry.get("function"), str) and isinstance(entry.get("file"), str)


def fixed_parts(found):
    """The three parts of the fixed words that can be written out from a match entry alone, in the order
    they stand in a marked row's sentence: the beginning, the middle, the end (see the constants). None when
    the entry does not give what they need as text: its function, its file, the place to go on at, a source."""
    sources = found.get("sources") if isinstance(found, dict) else None
    if not (_named(found) and isinstance(found.get("resumes_at"), str)
            and isinstance(sources, list) and sources and isinstance(sources[0], str)):
        return None
    return (FIXED_START + FIXED_START_REST % (found["function"], found["file"]),
            FIXED_MIDDLE % (found["file"], found["resumes_at"]),
            FIXED_END + sources[0])


def _carries_the_fixed_words(row):
    """True when a marked row's sentence holds the three fixed parts of its own first match entry, in order,
    the last one at its very end (see WHAT THE FIRST LINE ... above). An entry that does not give what the
    parts need gives False: its words cannot be told."""
    sentence, parts = row.get("sentence"), fixed_parts(row["suspicious"][0])
    if not isinstance(sentence, str) or parts is None:
        return False
    beginning, middle, ending = parts
    at = sentence.find(beginning)
    then = sentence.find(middle, at + len(beginning)) if at >= 0 else -1
    return then >= 0 and sentence.endswith(ending) and len(sentence) - len(ending) >= then + len(middle)


def _place_to_resume(found):
    """The kind of memory a match entry's state would resume in, as one of the tool's fixed words; "?" when
    the entry does not say, or says another word. The name of the function there is NOT shown: what may come
    back from the lab for a marked row is its program, its file and its function, and this would be a
    fourth name from the capture."""
    resumes_in = found.get("resumes_in")
    kind = resumes_in.get("kind") if isinstance(resumes_in, dict) else None
    return kind if isinstance(kind, str) and kind in REGION_KINDS else "?"


def _listed_names(found):
    """(function, file) of a match entry as this script prints them: each only when it is the tool's own.

    The tool marks a row only for a listed function in a file of a listed name (RESTORING). So the file is
    printed when its name, in lower case, is on that list, and the function when it is listed for that file.
    Anything else in their place is not what the tool wrote, and is shown as "?"."""
    listed = RESTORING.get(found["file"].lower())
    if listed is None:
        return "?", "?"
    return (found["function"] if found["function"] in listed else "?"), shown_name(found["file"])


def _who(entry):
    """(number, name) of a program as the first line lists it, or None when it is not told that way."""
    if isinstance(entry, dict) and _whole_or_nothing(entry.get("pid")) \
            and (entry.get("name") is None or isinstance(entry.get("name"), str)):
        return entry.get("pid"), entry.get("name")
    return None


def suspicious_rows(new):
    """(the first line and the marked rows agree with the rows?, lines about the rows called suspicious: names only).

    new  records from load_new(): the first line's "suspicious" part is an object.
    A row whose "suspicious" part is not empty but is not a list counts as marked, and as a disagreement."""
    rows = [r for r in new if r.get("record") == "finding" and r.get("suspicious")]
    first = new[0]["suspicious"]
    said = first.get("count")
    most = sum(1 for r in new if r["record"] == ROW)
    lines = ["suspicious rows: %d (the first line says %s)" % (len(rows), shown_count(said, most))]
    agrees = type(said) is int and said == len(rows)         # a yes is not the number 1
    not_a_list = sum(1 for r in rows if not isinstance(r["suspicious"], list))
    if not_a_list:
        agrees = False
        lines.append("rows whose suspicious part is not a list: %d" % not_a_list)
    listed = [r for r in rows if isinstance(r["suspicious"], list)]
    without_words = sum(1 for r in listed if not _carries_the_fixed_words(r))
    if without_words:
        agrees = False
        lines.append("marked rows without the fixed words: %d" % without_words)
    unnamed = sum(1 for r in listed for found in r["suspicious"] if not _named(found))
    if unnamed:
        agrees = False
        lines.append("match entries without their function or file: %d" % unnamed)
    if first.get("rows") != sorted(r["id"] for r in rows):
        agrees = False
        lines.append("the first line's rows do not agree with the rows")
    programs = {(r["process"].get("pid"), r["process"].get("name")) for r in rows}
    named = first.get("programs")
    listed_programs = [_who(entry) for entry in named] if isinstance(named, list) else [None]
    if None in listed_programs or set(listed_programs) != programs or len(listed_programs) != len(programs):
        agrees = False
        lines.append("the first line's programs do not agree with the rows")
    for row in sorted(listed, key=lambda r: r["id"]):
        name = row["process"].get("name")
        for found in filter(_named, row["suspicious"]):
            lines.append("  program %s: %s in %s; its state would resume in memory of the kind: %s"
                         % ((shown_name(name),) + _listed_names(found) + (_place_to_resume(found),)))
    return agrees, lines


def by_signals(new):
    """One line: how many rows carry how many signals, most signals first."""
    counted = Counter(len(r.get("signals") or []) for r in new if r.get("record") == "finding")
    if not counted:
        return "rows by their number of signals: no rows"
    return "rows by their number of signals: %s" % ", ".join(
        "%d with %d" % (counted[number], number) for number in sorted(counted, reverse=True))


def _signals(row):
    """The row's signals, as a list; an empty one when the row has none."""
    return row.get("signals") or []


def _signal_name(signal):
    """A signal's name when it is one of the tool's own (SIGNAL_NAMES), else "?"."""
    name = signal.get("signal") if isinstance(signal, dict) else None
    return name if isinstance(name, str) and name in SIGNAL_NAMES else "?"


def by_signal_names(new):
    """One line: how many rows carry which signals, the most common set first."""
    counted = Counter(" + ".join(sorted(_signal_name(signal) for signal in _signals(row)))
                      for row in new if row.get("record") == "finding" and _signals(row))
    if not counted:
        return "rows by the signals they carry: no row carries a signal"
    return "rows by the signals they carry: %s" % ", ".join(
        "%s %d" % (names, count) for names, count in sorted(counted.items(), key=lambda item: (-item[1], item[0])))


def restores(signal):
    """True when a signal says the row's function is a listed function that restores a saved state.

    As tpwaits/matches.py asks it: the signal is the named-function one, its file's name (the last part of
    the path, in lower case) is on the list, and the function's name or one of its other names is listed
    for that file. A signal that is not in the tool's shape is not one."""
    if not isinstance(signal, dict) or signal.get("signal") != NAMED_SIGNAL \
            or not isinstance(signal.get("file"), str):
        return False
    listed = RESTORING.get(signal["file"].replace("/", "\\").split("\\")[-1].lower(), ())
    also = signal.get("function_also")
    names = [signal.get("function")] + (also if isinstance(also, list) else [])
    return any(isinstance(name, str) and name in listed for name in names)


def two_facts(new):
    """(the marked rows are exactly the rows with both facts?, lines). Counts only."""
    rows = [row for row in new if row.get("record") == "finding"]
    restoring = {row["id"] for row in rows if any(restores(signal) for signal in _signals(row))}
    state = {row["id"] for row in rows
             if any(isinstance(signal, dict) and signal.get("signal") == STATE_SIGNAL for signal in _signals(row))}
    both, marked = restoring & state, {row["id"] for row in rows if row.get("suspicious")}
    first = new[0].get("signals") if isinstance(new[0].get("signals"), dict) else {}
    lines = ["the two facts of the match: the function is one listed as restoring a saved state on %d rows | "
             "the argument is a saved state on %d rows | both on %d rows" % (len(restoring), len(state), len(both)),
             "saved states the reader found: %s | set aside, so on no row: %s"
             % (shown_count(first.get("saved_states_found_by_the_reader"), len(rows)),
                shown_count(first.get("saved_states_set_aside"), len(rows)))]
    if both == marked:
        return True, lines + ["MATCH-OK: the rows called suspicious are exactly the rows that carry both facts"]
    return False, lines + ["MATCH-WRONG: %d rows carry both facts, %d are called suspicious; %d carry both and are "
                           "not marked, %d are marked and do not carry both"
                           % (len(both), len(marked), len(both - marked), len(marked - both))]


def right_order(new):
    """(right?, line)."""
    rows = {r["id"]: r for r in new if r.get("record") == "finding"}
    marked = [r for r in rows.values() if r.get("signals")]
    expected = [r["id"] for r in sorted(marked, key=lambda r: (not r.get("suspicious"), -len(r["signals"]), r["id"]))]
    given = new[0].get("read_first_order")
    if given == expected:
        return True, "ORDER-OK: %d rows to read first, in the order the first line gives" % len(expected)
    return False, "ORDER-WRONG: the first line names %s rows, %d carry a signal" % (
        len(given) if isinstance(given, list) else "no", len(expected))


def report(old, new):
    """(every check held?, the lines to print). old is None when no earlier findings are compared."""
    lines, ok = [], True
    if old is not None:
        same, said = same_rows(old, new)
        ok, lines = same, lines + said
    counted_right, said = suspicious_rows(new)
    lines += said + [by_signals(new), by_signal_names(new)]
    matched_right, said = two_facts(new)
    lines += said
    right, line = right_order(new)
    return ok and counted_right and matched_right and right, lines + [line]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Version 0.8.0 against kit v11 on one capture: the same rows, "
                                                 "the suspicious rows, the order.")
    parser.add_argument("--old-findings")
    parser.add_argument("--new-findings", required=True)
    args = parser.parse_args(argv)
    loaded = []
    for path, loader in ((args.new_findings, load_new), (args.old_findings, load)):
        if path is None:
            loaded.append(None)
            continue
        try:
            loaded.append(loader(path))
        except OSError as error:
            reason = error.strerror or type(error).__name__        # the system's own words, never the file's
        except ValueError as error:                                # the three refusals above; a path with a NUL
            reason = str(error) if isinstance(error, (NoFirstLine, NotTheToolsShape, NotNewFindings)) \
                else "the path cannot be used"
        except (MemoryError, RecursionError):
            reason = "it is too large or too deep to read"
        else:
            continue
        print("could not read %s: %s" % (_shown(path), reason), file=sys.stderr)
        return 2
    new, old = loaded
    try:
        ok, lines = report(old, new)
    except Exception:
        # A file in a shape nobody foresaw, or a fault of this script's own. Said in fixed words, with
        # nothing of the report printed: a traceback would end with exit code 1, which means "they differ".
        print("could not check: a file is not in a shape this script foresaw", file=sys.stderr)
        return 2
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
