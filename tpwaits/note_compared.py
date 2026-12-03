"""tpwaits/note_compared.py -- join a comparison file to the reading note, in the tool's own words.

WHY THIS EXISTS
    "tpwaits baseline compare" holds a capture's rows against baselines someone named, and writes a
    comparison file. The AI that writes the list is told to leave that file closed, and its list may not
    speak of baselines (the note script refuses such words: rule baseline_text). The script joins the
    comparison instead: "tpwaits note FINDINGS LIST --comparison FILE" checks the list exactly as without it
    (note.check, unchanged), and only then adds one part at the end of the note. Every fixed sentence of that
    part is the tool's own: built from tpwaits/baseline.py's constants and functions, so that each row's
    words are the very words compare's screen prints for that row. The answers, counts and builds in them are
    what the file says, and the part says that the script cannot check who wrote the file (NOT_CHECKED, below).

    Decided on 2026-12-02: "tpwaits note" does not take the baseline files and does not run compare again.
    A comparison file is trusted the way a findings file is: the script checks that it is whole, in order
    and bound to these findings by findings_sha256, and NOT_CHECKED says what it cannot check.

WHAT IT CHECKS OF THE COMPARISON FILE
    It is read strictly, as the tool writes it: JSON lines; the first line "compared", one "row" line per
    row of these findings, one "program" line per program line, an end line whose count and SHA-256 agree.
    The fields of each line are a closed set, every answer is one compare can give, and what compare works
    out from the findings themselves (rank, signals, armed, folds, which programs were not examined, which
    rows and programs have no key and why) must agree with these findings. A row's shape_reason must be one
    its answer, key and offsets allow, and its own answer that of the baseline compare picks; the maker's
    words must be as compare's screen prints them. A comparison whose findings_sha256 is not the SHA-256 of
    these findings is refused: it was not made from them.

WHAT IT CANNOT CHECK
    That the comparison came from a run of compare on the baselines it names: the file names their hashes,
    and the end line is a hash anyone can work out again. Whoever can write the file can write its answers.
    It prints each baseline maker's words as the file gives them, in the line compare's screen prints them in,
    which says they are the maker's own and not checked by the tool.

It reads files and writes none. note.py must not import this module: baseline.py imports note.
Standard library only.
"""
import hashlib
import json

from . import baseline, note, report

# ---- what is read ------------------------------------------------------------------------------------------

# The largest comparison file read. A row line is a few hundred bytes, so this holds far more rows than any
# findings file the tool reads; anything larger is refused before it is parsed.
MAX_COMPARISON_BYTES = 256 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024
HEADER_FIELDS = ("answers", "baselines", "build", "findings_sha256", "format", "program_answers", "ranks", "record",
                 "tool", "what")
BASELINE_FIELDS = ("build", "n", "same_files", "says_sha256", "says_shown", "sha256", "sources", "used")
ROW_FIELDS = ("answer", "armed", "by_baseline", "folded", "here", "id", "in", "more_than_seen", "most",
              "no_key_reason", "of", "offsets", "rank", "record", "shape_reason", "signals", "suspicious")
BY_BASELINE_FIELDS = ("answer", "in", "of", "offsets")
PROGRAM_FIELDS = ("answer", "in", "more_than_seen", "no_key_reason", "of", "pid", "record")
END_FIELDS = ("lines", "record", "sha256_of_lines_before")
OFFSETS = ("compared", "not_compared", "no_offset")
RANKS = tuple(range(1, 7))
NO_KEY_ANSWERS = (baseline.NAME_CHANGED, baseline.NOT_KEYED)
SEEN = (baseline.SEEN_PLACE, baseline.SEEN_SHAPE)
# The next step for a comparison file this version does not read: it can always be made again from its
# findings. A file another version wrote, or of another format, is refused by its first line (_check_header), so
# those refusals say it.
MAKE_AGAIN = "make the comparison again from the findings with tpwaits baseline compare"
# Added to the refusal of a row that says not_in_files where it shows no callback: what compare wrote before
# version 0.9.0 (it still did on the morning of 2026-12-02). A file of that time names its version too and is
# stopped at its first line; this is reached by a file whose first line names this version and whose rows are
# of the older kind.
OLDER_SHAPE_REASON = ("; a comparison file made before version 0.9.0 says not_in_files on rows that show no "
                      "callback: " + MAKE_AGAIN)

# ---- the part of the note ----------------------------------------------------------------------------------

HEADING = "## Baselines: what the comparison file says"
# Only what the script knows. It cannot know what the AI read, and the comparison file can be rewritten and
# resealed by anyone who can write it: the end line is a hash anyone can work out again.
ABOUT = ("The script put in every line of this part, from the comparison file. Its sentences are the tool's fixed "
         "words. The answers, counts and builds in them are what the comparison file says.")
NOT_CHECKED = ("The script cannot check that this comparison file was written by tpwaits baseline compare, or that "
               "it was not changed since. It checks that the file is whole, in order, and agrees with these "
               "findings.")
LIST_RULE = ("The AI's list passed the rule baseline_text, which refuses listed words on baselines. The script "
             "cannot tell whether the AI read the comparison file.")
COMPARISON_FILE = "Comparison file SHA-256: %s. Its findings_sha256 is the SHA-256 of these findings."
NAMED = "Baselines named: %d."
# What the part says of a baseline is what the file gives: the script reads no baseline file (see the module's
# docstring), so each line about a baseline says whose words its numbers are.
NAMED_BASELINE = ("Baseline {n}, as the comparison file gives it: SHA-256 {sha}. Made from {sources} of Windows "
                  "build {build}.")
COMPARED_BUILD = "Compared: the comparison file says it is of this capture's build, {build}."
NOT_COMPARED_BUILD = baseline.NOT_COMPARED_BUILD.replace("Not compared: this",
                                                         "NOT COMPARED: the comparison file says this", 1)
# When no baseline named is of the capture's build. Said plainly, so that it never reads as "nothing found".
NOTHING_COMPARED = ("Not compared means that no row was held against any baseline. It does not mean that nothing "
                    "was found.")
HEADING_ROWS = "### What the comparison file says of each row the list names"
ROW = "- `%s`: %s"
NO_ROW = "The list names no row."


class _Rows:
    """The one part of a baseline.Findings that baseline.NameReadings reads: the rows."""

    def __init__(self, rows):
        self.rows = list(rows)


class Comparison:
    """A comparison file as read: its first line, its row lines by id, its program lines, and its SHA-256."""

    def __init__(self, header, rows, programs, sha256):
        self.header, self.rows, self.programs, self.sha256 = header, rows, programs, sha256

    @property
    def used(self):
        """True when a baseline named is of the capture's build: then rows were compared."""
        return any(one["used"] for one in self.header["baselines"])


# ---- reading -----------------------------------------------------------------------------------------------

def _need(condition, message):
    """Raise note.InputError, in one line about the comparison file, unless `condition` holds."""
    if not condition:
        raise note.InputError("the comparison file " + message)


def _whole(value, low, high):
    return type(value) is int and low <= value <= high


def _fields(record, fields, what):
    _need(isinstance(record, dict) and tuple(sorted(record)) == tuple(sorted(fields)),
          "has a %s line whose fields are not exactly %s" % (what, ", ".join(sorted(fields))))


def _lines_for(findings):
    """How many lines a comparison made from these findings has: one per row and per program line, a first
    line and an end line."""
    return sum(1 for record in findings if record["record"] in ("finding", "process")) + 2


def most_bytes(findings):
    """The most bytes a comparison made from these findings is read to: no line is longer than MAX_LINE_BYTES,
    so a file of more is refused before it is parsed. Never more than MAX_COMPARISON_BYTES."""
    return min(_lines_for(findings) * MAX_LINE_BYTES, MAX_COMPARISON_BYTES)


def _lines(data, findings):
    """The records of the file, and the bytes before its last line. Raises note.InputError.

    The size and the number of lines are checked on the bytes, before anything is decoded or parsed, so that
    a large file costs no more than one made from these findings could."""
    limit = most_bytes(findings)
    _need(len(data) <= limit, "is larger than %d bytes, the most read for these findings" % limit)
    _need(data.count(b"\n") <= _lines_for(findings), "has more lines than one for each row and program line of "
                                                     "these findings, with a first and an end line")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise note.InputError("the comparison file is not UTF-8 text")
    lines = text.split("\n")
    _need(len(lines) >= 3 and lines[-1] == "", "is not whole: it must end with its end line and a line break")
    records = []
    for number, line in enumerate(lines[:-1], 1):
        _need(len(line.encode("utf-8")) <= MAX_LINE_BYTES, "has a line %d longer than %d bytes" % (number,
                                                                                                 MAX_LINE_BYTES))
        try:
            record = note._parse_json(line, note.MAX_DEPTH)
        except note._RepeatedKey as error:
            raise note.InputError("the comparison file gives the key %s twice on line %d"
                                  % (json.dumps(error.key), number))
        except note._TooDeep:
            raise note.InputError("the comparison file's line %d is nested too deeply (more than %d levels)"
                                  % (number, note.MAX_DEPTH))
        except ValueError:
            raise note.InputError("the comparison file's line %d is not JSON" % number)
        _need(isinstance(record, dict) and isinstance(record.get("record"), str),
              "has a line %d that is not a record" % number)
        records.append(record)
    before = "".join(line + "\n" for line in lines[:-2]).encode("utf-8")
    return records, before


def _check_end(records, before):
    end = records[-1]
    _need(end.get("record") == "end", "has no end line; it may have been cut short")
    _fields(end, END_FIELDS, "end")
    _need(type(end["lines"]) is int and end["lines"] == len(records), "has an end line that does not count its lines")
    _need(end["sha256_of_lines_before"] == hashlib.sha256(before).hexdigest(),
          "has an end line whose SHA-256 does not agree with the lines before it")


def _check_header(header, findings, findings_bytes):
    _need(header.get("record") == "compared", "does not start with its first line (record \"compared\")")
    _fields(header, HEADER_FIELDS, "first")
    _need(type(header["format"]) is int and header["format"] == baseline.FORMAT,
          "is format %s; this version reads format %d: %s"
          % (_number_or_not(header["format"]), baseline.FORMAT, MAKE_AGAIN))
    _need(header["tool"] == baseline.TOOL, "was written by another version of the tool; this one reads those of "
                                           "%s: %s" % (baseline.TOOL, MAKE_AGAIN))
    _need(header["what"] == baseline.WHAT_COMPARED, "has a first line whose words are not the tool's own")
    theirs = hashlib.sha256(findings_bytes).hexdigest()
    if header["findings_sha256"] != theirs:
        raise note.InputError("this comparison was not made from these findings: its findings_sha256 is %s, these "
                              "findings have %s" % (_hex_or_not(header["findings_sha256"]), theirs))
    try:
        build = baseline.build_of(findings[0])[0]
    except baseline.Refused as refused:
        raise note.InputError("the comparison file was made from findings that give no Windows build: %s" % refused)
    _need(type(header["build"]) is int and header["build"] == build, "gives build %s; these findings are build %d"
          % (_number_or_not(header["build"]), build))
    named = header["baselines"]
    _need(isinstance(named, list) and 1 <= len(named) <= baseline.MAX_BASELINES,
          "names no baseline, or more than %d" % baseline.MAX_BASELINES)
    for number, one in enumerate(named, 1):
        _fields(one, BASELINE_FIELDS, "baseline")
        # By type too: true equals 1 and 1.0 equals 1 in Python, and a row's answers are keyed by str(n).
        _need(type(one["n"]) is int and one["n"] == number, "numbers its baselines out of order")
        _need(all(isinstance(one[part], str) and baseline.SHA256.fullmatch(one[part])
                  for part in ("sha256", "says_sha256")), "gives a baseline hash that is not 64 hex digits")
        _need(_whole(one["build"], 1, baseline.MAX_BUILD), "gives a baseline build that is not a whole number")
        _need(_whole(one["sources"], 1, baseline.MAX_SOURCES), "gives a baseline's captures out of range")
        _need(_whole(one["same_files"], 0, one["sources"]), "gives a baseline's same-files captures out of range")
        _need(one["used"] is (one["build"] == build), "says a baseline was used where its build says otherwise")
        # The maker's words are printed in the note as the screen prints them: words a baseline may hold
        # (baseline.says_fits), already cleaned (report.clean changes nothing more). Never repeated in a fault.
        _need(baseline.says_fits(one["says_shown"])
              and report.clean(one["says_shown"], baseline.MAX_SAYS) == one["says_shown"],
              "gives a baseline's maker's words that are not as compare's screen prints them")
    _need(len({one["sha256"] for one in named}) == len(named), "names one baseline twice")


def _number_or_not(value):
    """A number from the file, as a fault line may show it: only a whole number of at most MAX_BUILD, never
    a text, which could be long or shaped like an address."""
    return str(value) if _whole(value, 0, baseline.MAX_BUILD) else "a value that is not a whole number in range"


def _hex_or_not(value):
    """A hash from the file, as a fault line may show it: only when it is one."""
    return value if isinstance(value, str) and baseline.SHA256.fullmatch(value) else "not a SHA-256"


def _offsets_of(key):
    """What compare can write as a row's offsets for a key, in a baseline that was or was not used."""
    if key is None:
        return ("not_compared",)
    return ("no_offset",) if not baseline._has_offset(key) else ("compared", "not_compared")


def _shape_reasons(answer, key, offsets):
    """The shape_reason values compare can write for a row (baseline._Index._row works out its why): None
    unless the answer is seen_same_shape; then "no_callback_shown" when the row shows no function at all
    (baseline._shows_no_callback), "not_in_files" when it shows a function and not every function on it lies
    in a file, "other_place" when none has an offset, "not_compared" when the offsets were not compared, and
    either of the last two when they were (whether the very place was held by a capture of another kernel
    or ntdll.dll is not in the file: compare says which)."""
    if answer != baseline.SEEN_SHAPE:
        return (None,)
    if baseline._shows_no_callback(key):
        return ("no_callback_shown",)
    if not baseline._in_files(key):
        return ("not_in_files",)
    if not baseline._has_offset(key):
        return ("other_place",)
    if offsets == "not_compared":
        return ("not_compared",)
    return ("other_place", "not_compared")


def _no_key_answer(no_key):
    """The answer a used baseline gives a row or a program with no key, for the reason the findings give."""
    return baseline.NAME_CHANGED if no_key == baseline.NAME_CHANGED else baseline.NOT_KEYED


def _need_no_key_answer(answer, key, no_key):
    """baseline.keyed says whether a row has a key and, if not, why: a used baseline gives a row with no key
    the one answer for that reason, and a row with a key never gets an answer of a row with no key."""
    if key is None:
        _need(answer in (baseline.NOT_COMPARED, _no_key_answer(no_key)),
              "gives a row with no key an answer its findings do not give")
    else:
        _need(answer not in NO_KEY_ANSWERS, "gives a row with a key an answer only a row with no key can get")


def _check_row(record, row, named):
    """One row line against its finding, and against the baselines the first line names."""
    _fields(record, ROW_FIELDS, "row")
    key, _, no_key = baseline.keyed(row)
    answer = record["answer"]
    _need(answer in baseline.WEAKEST_FIRST, "gives a row an answer this version does not know")
    _need(record["no_key_reason"] == (no_key if answer == baseline.NOT_KEYED else None),
          "gives a row a no_key_reason its findings do not give")
    _need_no_key_answer(answer, key, no_key)
    _need(record["offsets"] in _offsets_of(key), "gives a row offsets that its key cannot have")
    allowed = _shape_reasons(answer, key, record["offsets"])
    # Before version 0.9.0 compare wrote not_in_files on a row that shows no callback. Such a file is refused,
    # never read as new; the words say what to do. "format" stayed 1: the comparison files this project knows
    # of are in tests and in the lab's trial folders, and each can be made again from its findings.
    _need(record["shape_reason"] in allowed, "gives a row a shape_reason that its answer, key and offsets do not "
          "allow" + (OLDER_SHAPE_REASON if (record["shape_reason"], allowed) == ("not_in_files",
                                                                                ("no_callback_shown",)) else ""))
    for part in ("in", "of", "here", "most"):
        _need(_whole(record[part], 0, baseline.MAX_COUNT), "gives a row a count out of range")
    _need(record["in"] <= record["of"] and record["here"] >= 1, "gives a row counts that do not agree")
    for part in ("more_than_seen", "suspicious", "armed"):
        _need(isinstance(record[part], bool), "gives a row a %s that is not true or false" % part)
    seen = answer in SEEN
    _need(record["more_than_seen"] is (seen and record["here"] > record["most"]) and (seen or record["most"] == 0),
          "says a row was seen more often than a baseline held where its counts say otherwise")
    _need(record["suspicious"] is bool(row["suspicious"]), "and these findings disagree on whether a row has the "
                                                            "findings' named match")
    _need(record["signals"] == sorted({item.get("signal") for item in row["signals"]}),
          "and these findings disagree on a row's signals")
    _need(record["armed"] is (row["status"] in baseline.ARMED), "and these findings disagree on a row's status")
    _need(record["folded"] == baseline.folds_of(row), "and these findings disagree on a row's folded folders")
    _need(type(record["rank"]) is int and record["rank"] in RANKS
          and record["rank"] == baseline._rank(row, answer, record["more_than_seen"]),
          "gives a row a rank that its answer and these findings do not give")
    _check_by_baseline(record, key, no_key, named)


def _check_by_baseline(record, key, no_key, named):
    """Each baseline's answer for a row; the row's own answer is the one of the baseline that matched most."""
    by = record["by_baseline"]
    _need(isinstance(by, dict) and sorted(by) == sorted(str(one["n"]) for one in named),
          "gives a row answers of baselines it does not name")
    for one in named:
        given = by[str(one["n"])]
        _fields(given, BY_BASELINE_FIELDS, "row's baseline")
        _need(given["answer"] in baseline.WEAKEST_FIRST, "gives a row an answer this version does not know")
        _need((given["answer"] == baseline.NOT_COMPARED) is (not one["used"]),
              "gives a baseline's answer that its build does not allow")
        _need_no_key_answer(given["answer"], key, no_key)
        _need(_whole(given["in"], 0, baseline.MAX_COUNT) and _whole(given["of"], 0, one["sources"])
              and given["in"] <= given["of"], "gives a baseline's counts for a row out of range")
        _need(given["offsets"] in _offsets_of(key), "gives a row offsets that its key cannot have")
        _need(given["offsets"] != "compared" or (one["used"] and one["same_files"]),
              "says offsets were compared in a baseline that compared none")
    given = by[str(answering_baseline(by))]
    _need((record["answer"], record["in"], record["of"], record["offsets"])
          == (given["answer"], given["in"], given["of"], given["offsets"]),
          "gives a row an answer other than that of the baseline that matched it most")


def answering_baseline(by_baseline):
    """The number of the baseline whose answer a row takes, as compare picks it (baseline._Looked.rank): the
    most matched answer, then the larger count, then the lower number."""
    return max((int(n) for n in by_baseline),
               key=lambda n: (baseline.WEAKEST_FIRST.index(by_baseline[str(n)]["answer"]),
                              by_baseline[str(n)]["in"], -n))


def _check_program(record, program, used, readings):
    """One program line against its program line in the findings. readings: baseline.NameReadings of them."""
    _fields(record, PROGRAM_FIELDS, "program")
    answer = record["answer"]
    not_examined = program["statement"] == baseline.NOT_ANALYSED
    _need((answer == baseline.NOT_EXAMINED) is not_examined,
          "and these findings disagree on which programs the tool did not examine")
    _need(answer in baseline.PROGRAM_ANSWERS, "gives a program an answer this version does not know")
    _need(not_examined or (answer == baseline.NOT_COMPARED) is (not used),
          "gives a program an answer that the baselines' builds do not allow")
    fault = None if not_examined else readings.fault(program)
    if used and not not_examined:
        # The findings say whether a program's name can be counted (baseline.NameReadings), as compare does.
        _need((answer == _no_key_answer(fault)) if fault else answer not in NO_KEY_ANSWERS,
              "gives a program an answer its findings do not give")
    _need(record["no_key_reason"] == (fault if answer == baseline.NOT_KEYED else None),
          "gives a program a no_key_reason its findings do not give")
    _need(_whole(record["in"], 0, baseline.MAX_COUNT) and _whole(record["of"], 0, baseline.MAX_COUNT)
          and record["in"] <= record["of"], "gives a program counts out of range")
    _need(isinstance(record["more_than_seen"], bool), "gives a program a more_than_seen that is not true or false")


def _check_counts(header, rows, programs):
    answers = {answer: sum(1 for row in rows if row["answer"] == answer) for answer in baseline.WEAKEST_FIRST}
    ranks = {str(rank): sum(1 for row in rows if row["rank"] == rank) for rank in RANKS}
    program_answers = {answer: sum(1 for one in programs if one["answer"] == answer)
                       for answer in baseline.PROGRAM_ANSWERS}
    # Every count is a whole number by type: dict equality takes true for 1 and 1.0 for 1, and the note
    # prints these counts in the tool's own sentences.
    given = (header["answers"], header["ranks"], header["program_answers"])
    _need(all(isinstance(counts, dict) and all(type(count) is int for count in counts.values()) for counts in given)
          and given == (answers, ranks, program_answers), "has a first line whose counts do not agree with its lines")


def read_comparison(data, findings, findings_bytes):
    """Read a comparison file's bytes strictly, against the findings it must have been made from.

    findings        the records note.read_findings() returned for findings_bytes
    findings_bytes  the findings file's bytes: the comparison must name their SHA-256
    Returns a Comparison. Raises note.InputError, in one line, for anything else.
    """
    records, before = _lines(data, findings)
    _check_end(records, before)
    header, body = records[0], records[1:-1]
    _check_header(header, findings, findings_bytes)
    kinds = [record["record"] for record in body]
    _need(set(kinds) <= {"row", "program"}, "holds a line of a kind it should not")
    _need(kinds == sorted(kinds, key=("row", "program").index), "does not give all its rows before its programs")
    rows = [record for record in body if record["record"] == "row"]
    programs = [record for record in body if record["record"] == "program"]
    findings_rows = {record["id"]: record for record in findings if record["record"] == "finding"}
    ids = [record.get("id") for record in rows]
    # Before the sets below: a list or an object cannot go in a set, and would end in a traceback.
    _need(all(isinstance(one, str) for one in ids), "gives a row id that is not text")
    _need(len(ids) == len(set(ids)) == len(findings_rows) and set(ids) == set(findings_rows),
          "does not hold exactly one row line for each row of these findings")
    for record in rows:
        try:
            _check_row(record, findings_rows[record["id"]], header["baselines"])
        except baseline.Refused as refused:
            raise note.InputError("the comparison file was made from findings this version cannot key: %s" % refused)
    findings_programs = {record.get("pid"): record for record in findings if record["record"] == "process"}
    pids = [record.get("pid") for record in programs]
    _need(all(type(one) is int for one in pids), "gives a program pid that is not a whole number")
    _need(len(pids) == len(set(pids)) == len(findings_programs) and set(pids) == set(findings_programs),
          "does not hold exactly one program line for each program line of these findings")
    used = any(one["used"] for one in header["baselines"])
    readings = baseline.NameReadings(_Rows(findings_rows.values()))
    for record in programs:
        _check_program(record, findings_programs[record["pid"]], used, readings)
    _check_counts(header, rows, programs)
    return Comparison(header, {record["id"]: record for record in rows}, programs, hashlib.sha256(data).hexdigest())


# ---- the words -----------------------------------------------------------------------------------------------

def row_words(record):
    """The words compare's screen prints beside a row (baseline.match_words), from the row's line as read: its
    answer and counts, the wording its shape_reason or no_key_reason names, and, when more than one baseline
    is named and one was compared, the number of the baseline whose answer it took."""
    answer = record["answer"]
    why = record["no_key_reason"] if answer == baseline.NOT_KEYED else record["shape_reason"]
    named = len(record["by_baseline"]) > 1 and answer != baseline.NOT_COMPARED
    number = answering_baseline(record["by_baseline"]) if named else None
    return baseline.match_words(answer, record["in"], record["of"], why, record["here"], record["most"],
                                record["more_than_seen"], number)


def _baseline_lines(one, build):
    """What the part says of one baseline: the file's words for it, in the order of compare's screen."""
    lines = [NAMED_BASELINE.format(n=one["n"], sha=one["sha256"], sources=baseline.counted(one["sources"], "capture"),
                                   build=one["build"]),
             baseline.MAKER_SAYS.format(says=one["says_shown"])]
    if one["used"]:
        lines.append(COMPARED_BUILD.format(build=build))
    else:
        lines.append(NOT_COMPARED_BUILD.format(baseline=one["build"], capture=build))
    return lines + [""]


def _counts_line(comparison):
    answers, rows = comparison.header["answers"], len(comparison.rows)
    if not comparison.used:
        return [baseline.NONE_COMPARED.format(rows=baseline.counted(rows, "row")), "", NOTHING_COMPARED]
    return [baseline.OF_ROWS.format(rows=baseline.counted(rows, "row"), place=answers[baseline.SEEN_PLACE],
                                    shape=answers[baseline.SEEN_SHAPE], program=answers[baseline.PROGRAM_SEEN],
                                    no_program=answers[baseline.PROGRAM_NOT_SEEN],
                                    changed=answers[baseline.NAME_CHANGED], not_keyed=answers[baseline.NOT_KEYED])]


def part(listing, findings, comparison):
    """The lines this module adds after the note: what was compared, and compare's words for each listed row."""
    header = comparison.header
    lines = ["", HEADING, "", ABOUT, "", NOT_CHECKED, "", LIST_RULE, "", COMPARISON_FILE % comparison.sha256, "",
             NAMED % len(header["baselines"]), ""]
    for one in header["baselines"]:
        lines += _baseline_lines(one, header["build"])
    lines += [baseline.CANNOT_CHECK, ""] + _counts_line(comparison) + ["", HEADING_ROWS, ""]
    entries = listing["read_first"]
    lines += [ROW % (entry["row"], row_words(comparison.rows[entry["row"]]))
              for entry in entries] or [NO_ROW]
    not_examined = sum(1 for one in comparison.programs if one["answer"] == baseline.NOT_EXAMINED)
    lines += ["", baseline.not_examined_line(not_examined), "", baseline.SEEN_MEANS, ""]
    return lines + ["- " + risk for risk in baseline.RISKS]


def render(listing, findings, comparison):
    """The note for an accepted list (note.render, unchanged), with the comparison's part after all of it.

    Call note.check first, as for note.render. The comparison is what read_comparison() returned for these
    findings; render reads nothing again.
    """
    text = note.render(listing, findings)
    return text + "\n".join(part(listing, findings, comparison)) + "\n"
