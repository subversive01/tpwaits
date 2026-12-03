"""Made-up findings and small helpers for tests/test_baseline.py (it would pass 900 lines with them).

Findings are made the way the tool makes them: the facts files under tests/golden/ are judged with the
repository's own judge (report.build) into a temporary folder. A variant (another build, another ntdll.dll, a
renamed program, a file in another folder) is made by editing the FACTS before judging, never by editing
findings: the findings reader checks that the counts in the first line agree with the rows.

Everything here is made-up data. No capture is read. This file holds no test; tests/run.py runs only test_*.py.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tpwaits import baseline, report                     # noqa: E402
from tpwaits.facts import Facts                          # noqa: E402

GOLDEN = os.path.join(ROOT, "tests", "golden")

# ---- made-up findings, judged from the golden facts ---------------------------------------------------------

def facts_lines(name):
    """The lines of one golden facts file, as dicts."""
    with open(os.path.join(GOLDEN, name + ".jsonl"), encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def judged(name, edit=None):
    """Judge a golden facts file, after `edit(lines)` changed its facts. Returns (records, bytes)."""
    lines = facts_lines(name)
    if edit:
        edit(lines)
    with tempfile.TemporaryDirectory() as scratch:
        path = os.path.join(scratch, "facts.jsonl")
        with open(path, "w", encoding="utf-8") as stream:
            stream.write("".join(json.dumps(line, sort_keys=True) + "\n" for line in lines))
        findings = report.build(Facts(path))["findings"]
    return findings, report.to_bytes(findings)


def rows_of(findings):
    return [record for record in findings if record["record"] == "finding"]


def first_row(findings, test):
    return next(row for row in rows_of(findings) if test(row))


def set_text(row, field, value):
    """Give a row's capture text field a value, and its raw text the same original bytes, as the tool would."""
    parts = field.split(".")
    holder = row
    for part in parts[:-1]:
        holder = holder[part]
    holder[parts[-1]] = value
    row["raw_text"][field] = report.raw(value)


# ---- the findings files the commands are run on --------------------------------------------------------------

SOURCES = ("default", "behind", "timer_queue", "signals_world", "a13_world")
OTHERS = ("matches_world", "a18_memory_fails_at_ntdll", "exports_second_view", "exited_and_unreadable_table",
          "exports_named")
SCRATCH = None
FILES = {}
SAYS = "Made-up captures for the tests, judged from the golden facts"


def edit_meta(dotted, value):
    """An edit of the facts' meta line: set one dotted field."""
    def edit(lines):
        holder = next(line for line in lines if line["kind"] == "meta")
        parts = dotted.split(".")
        for part in parts[:-1]:
            holder = holder[part]
        holder[parts[-1]] = value
    return edit


def rename_program(old, new):
    def edit(lines):
        for line in lines:
            if line["kind"] == "proc" and line["name"] == old:
                line["name"] = new
    return edit


def move_file(old, new):
    def edit(lines):
        for line in lines:
            if line.get("file") == old:
                line["file"] = new
    return edit


def add_ended(name, count, first_pid=5000):
    """An edit that adds `count` programs named `name` whose kernel record shows the signs of a program that has
    ended, as a reader writes them (rule A109): a proc line marked exited, no handle line and no handle_error
    line, and the inventory's programs_ended count. The judge then writes each one's program line with the
    statement "not_analysed": the tool did not examine it."""
    def edit(lines):
        procs = [{"eprocess": "0xd88100f1%04x" % (number * 0x10), "exited": True, "kind": "proc", "name": name,
                  "pid": first_pid + 4 * number, "wow64": False} for number in range(count)]
        lines[1:1] = procs
        inventory = next(line for line in lines if line["kind"] == "inventory")
        inventory["programs_ended"] = inventory.get("programs_ended", 0) + count
        lines[-1]["records"]["proc"] += count
    return edit


def add_program(name, pid=2000):
    """An edit that adds one program the tool examines but that holds no handle, so the findings give it a
    program line and no row: its name is then shown on no row, with no bytes kept of it."""
    def edit(lines):
        lines[1:1] = [{"eprocess": "0xd88100f0ffd0", "exited": False, "kind": "proc", "name": name, "pid": pid,
                       "wow64": False}]
        lines[-1]["records"]["proc"] += 1
    return edit


def program_copies(count, pid=1234, first_pid=3000):
    """An edit that adds `count` copies of the program `pid`: every line of the facts that carries that pid,
    given a new pid (and, on its proc line, a new record address), so that each copy gets rows of its own.
    The kernel objects its handles point to are shared, as two programs may share one. The end line's counts
    are made to agree; the inventory line is left as it is (the judge takes these facts as they are).

    Copies of a program with suspicious rows give findings with more suspicious rows than an AI's list may
    name (note.MAX_ROWS): "signals_world" has 1 such row, so 50 copies give 51; "matches_world" has 2, so 150
    copies give 302."""
    def edit(lines):
        added = []
        for number in range(count):
            for line in lines:
                if line.get("pid") == pid:
                    one = dict(line, pid=first_pid + 4 * number)
                    if one["kind"] == "proc":
                        one["eprocess"] = "0xd88101%06x" % (number * 0x10)
                    added.append(one)
        lines[-1:-1] = added
        for line in added:
            lines[-1]["records"][line["kind"]] += 1
    return edit


# Findings with more suspicious rows than an AI's list may name: (golden facts, copies of its program, the
# suspicious rows the findings then hold).
MANY_SUSPICIOUS = {"suspicious_51": ("signals_world", 50, 51), "suspicious_302": ("matches_world", 150, 302)}


def write_many_suspicious():
    """Judge the findings of MANY_SUSPICIOUS into the scratch folder (start() must have run), and name them in
    FILES. They are made only by the tests that use them: judging them takes about a second.

    The names stay in FILES. A test class that runs later in the same file and loops over FILES therefore
    reads these findings too; the same class run alone does not. No test may rely on either."""
    for name, (base, count, _) in MANY_SUSPICIOUS.items():
        FILES[name] = write_findings(name, judged(base, program_copies(count))[1])


def both(*edits):
    def edit(lines):
        for one in edits:
            one(lines)
    return edit


VARIANTS = {
    "renamed": ("default", rename_program("service.exe", "testprog.exe")),
    "build10001": ("default", edit_meta("build.nt_build_number", 10001)),
    "no_number": ("default", edit_meta("build.nt_build_number", None)),
    "no_build": ("default", both(edit_meta("build.nt_build_number", None), edit_meta("build.nt_build_lab", None))),
    "other_ntdll": ("default", edit_meta("ntdll.pdb_guid", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")),
    "temp_file": ("default", move_file("\\Windows\\System32\\kernel32.dll", "\\Windows\\Temp\\kernel32.dll")),
    "zero_width": ("default", rename_program("service.exe", "serv\u200bice.exe")),
    "signals_other_ntdll": ("signals_world", edit_meta("ntdll.pdb_guid", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")),
    "second_program": ("default", rename_program("service.exe", "other.exe")),
    "matches_build10001": ("matches_world", edit_meta("build.nt_build_number", 10001)),
    # Look-alike names: U+212A (the Kelvin sign) lower-cases to "k" in Python; U+0130 to "i" and a dot.
    "taskhost": ("default", rename_program("service.exe", "taskhost.exe")),
    "kelvin": ("default", rename_program("service.exe", "tas\u212ahost.exe")),
    "kelvin_file": ("default", move_file("\\Windows\\System32\\kernel32.dll",
                                         "\\Windows\\System32\\\u212aernel32.dll")),
    "dotted_i": ("default", rename_program("service.exe", "serv\u0130ce.exe")),
    "cafe": ("default", rename_program("service.exe", "caf\u00e9.exe")),
    "cafe_upper": ("default", rename_program("service.exe", "CAF\u00c9.EXE")),
    # Programs the tool did not examine (their program lines say "not_analysed"): three of a name no other
    # findings file holds, and forty of the name of the one program the golden "default" facts hold.
    "ended": ("default", add_ended("gone.exe", 3)),
    "ended_service": ("default", add_ended("service.exe", 40)),
    # A program name that reads as an address, shown exactly as it was read: its rows get no key, but no name
    # on them was changed for showing.
    "hexname": ("default", rename_program("service.exe", "7ff800003010")),
    # Rows whose callbacks lie at an exported function's name, on a capture with another ntdll.dll.
    "exports_named_other_ntdll": ("exports_named", edit_meta("ntdll.pdb_guid", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")),
    # A program whose name is the empty text, and the same with one file moved to another folder.
    "nameless": ("default", rename_program("service.exe", "")),
    "nameless_temp": ("default", both(rename_program("service.exe", ""),
                                      move_file("\\Windows\\System32\\kernel32.dll", "\\Windows\\Temp\\kernel32.dll"))),
    # A program with no row: its program line shows a name, and no row keeps the bytes it was read as. One
    # whose name was read with a zero-width character (shown as service.exe), and one with a plain name.
    "no_rows_zero_width": ("default", add_program("serv\u200bice.exe")),
    "no_rows_plain": ("default", add_program("idle.exe")),
    # The program renamed, on a capture with another ntdll.dll: with "second_program" it gives two baselines
    # whose answer for a service.exe row is the same, with the same count, but whose offsets differ.
    "second_program_other_ntdll": ("default", both(rename_program("service.exe", "other.exe"),
                                                   edit_meta("ntdll.pdb_guid", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))),
    # A name that reads as an address on rows that are not of rank 4: rows that carry a signal (and one the
    # findings mark with their named match), and, in the second, a row that is not armed. None has a key.
    "hexname_signals": ("signals_world", rename_program("service.exe", "7ff800003010")),
    "hexname_not_armed": ("spare_mid_page", rename_program("service.exe", "7ff800003010")),
}


def start():
    """Judge every findings file the tests use, into a new scratch folder."""
    global SCRATCH
    SCRATCH = tempfile.TemporaryDirectory()
    for name in SOURCES + OTHERS:
        FILES[name] = write_findings(name, judged(name)[1])
    for name, (base, edit) in VARIANTS.items():
        FILES[name] = write_findings(name, judged(base, edit)[1])


def stop():
    SCRATCH.cleanup()


def without_paths(text):
    """`text` with every path under the scratch folder taken out, for the tests that hold what a command prints
    against a list of words. A path the test gave is not a word of the tool's, and a temporary folder's name is
    random: now and then it holds a listed word between two digits ("tmpmj2ok42n"), and the test failed by
    chance. A path a message cut short ("[76 more]...its end") goes too."""
    roots = sorted({SCRATCH.name, os.path.realpath(SCRATCH.name)}, key=len, reverse=True)
    under_scratch = "(?:%s)" % "|".join(re.escape(root) for root in roots)
    return re.sub(r"(?:%s|\[\d+ more\]\.\.\.)[^\s,:]*" % under_scratch, "<path>", text)


def write_findings(name, data):
    folder = os.path.join(SCRATCH.name, name)
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "findings.jsonl")
    with open(path, "wb") as stream:
        stream.write(data)
    return path


def out_path(name):
    """A path in the scratch folder that does not exist yet."""
    folder = tempfile.mkdtemp(dir=SCRATCH.name)
    return os.path.join(folder, name)


def run(*argv):
    """Run the command in-process. Returns (exit code, screen text, error text)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = baseline.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def make(*names, leave_out=(), says=SAYS):
    """Make a baseline of the named findings files. Returns (path, exit code, screen text, error text)."""
    path = out_path("baseline.jsonl")
    argv = ["make"] + [FILES[name] for name in names] + ["--out", path, "--says", says]
    for name in leave_out:
        argv += ["--leave-out", name]
    code, out, err = run(*argv)
    return path, code, out, err


def read_lines(path):
    with open(path, "rb") as stream:
        return [json.loads(line) for line in stream.read().splitlines()]


def write_records(records, end=True):
    """Write records as a baseline file would hold them. end: True writes a new end line that agrees with the
    lines before it; False writes no end line; "original" writes the end line found in `records`, unchanged.
    Returns the path."""
    path = out_path("edited.jsonl")
    body = [record for record in records if record.get("record") != "end"]
    if end == "original":
        body = body + [record for record in records if record.get("record") == "end"]
    elif end:
        body = baseline.with_end(body)
    with open(path, "wb") as stream:
        stream.write(baseline.to_bytes(body))
    return path


def write_findings_edited(name, edit):
    """A copy of a findings file with `edit(records)` applied to its records. Returns the path."""
    records = report_records(name)
    edit(records)
    path = out_path("findings.jsonl")
    with open(path, "wb") as stream:
        stream.write(report.to_bytes(records))
    return path


def _mark_with_signal(records, row):
    """Give a row the signal function_in_no_file and make the first line's count and order agree with it."""
    row["signals"] = [{"signal": "function_in_no_file"}]
    records[0]["signals"]["count"] += 1
    records[0]["read_first_order"].append(row["id"])


def places_of_every_kind(records):
    """An edit of the findings of "signals_world", so that one findings file holds a row of each place a key
    can hold, each on compare's READ FIRST list (it lists only rows with a signal or the named match):

    - the row that shows no callback (a timer_packet row; its key's callback is "none");
    - a row in private memory with no file (the findings hold it already, with its signal);
    - a row moved to mapped memory with no file name read, and one moved to a region not listed;
    - the rows in a file, as they are.

    The judge never writes a signal on a row that shows no callback: a findings file can be written by anyone,
    and the signal only puts the row on the screen. Made-up data; no capture is read."""
    rows = [record for record in records if record["record"] == "finding"]
    _mark_with_signal(records, next(row for row in rows if row["action"].get("callback") is None))
    plain = [row for row in rows if not row["signals"] and row["action"].get("callback")
             and row["action"]["callback_region"]["kind"] == "file" and not row["action"].get("behind")]
    for row, kind in zip(plain, ("mapped_no_file_name", "not_listed")):
        row["action"]["callback_region"] = {"kind": kind}
        del row["raw_text"]["action.callback_region.file"]
        _mark_with_signal(records, row)


def no_callback_with_a_function_behind(records):
    """An edit of the findings of "timer_queue": the row that shows no callback gets a function behind Windows'
    helper, in private memory. The judge never writes such a row (it looks behind a helper only where a
    callback is shown), but a key can hold one. Made-up data."""
    rows = [record for record in records if record["record"] == "finding"]
    row = next(row for row in rows if row["action"].get("callback") is None)
    row["action"]["behind"] = {"made_with": "older_wait_call", "callback": "0x1f000000040",
                               "callback_region": {"kind": "private_no_file"}, "context": "0x7001",
                               "position": "assumed_from_known_layout"}


def plant(path, keys, source=1):
    """A copy of a baseline with more key lines, each held once by one source, and its counts made to agree
    again: what anyone can do to a baseline file. Returns the path of the copy."""
    records = read_lines(path)
    held = {baseline.key_text(record["k"]) for record in records if record["record"] == "key"}
    for key in keys:
        if baseline.key_text(key) not in held:
            held.add(baseline.key_text(key))
            records.append({"record": "key", "k": key, "in": [[source, 1]]})
            records[0]["keys"] += 1
            records[source]["rows"] += 1
    lines = sorted((r for r in records if r["record"] == "key"), key=lambda r: baseline.key_text(r["k"]))
    return write_records([r for r in records if r["record"] not in ("key", "end")] + lines)


class Limits:
    """Lower one limit of the module for one test."""

    def __init__(self, **limits):
        self.limits, self.kept = limits, {}

    def __enter__(self):
        for name, value in self.limits.items():
            self.kept[name] = getattr(baseline, name)
            setattr(baseline, name, value)

    def __exit__(self, *_):
        for name, value in self.kept.items():
            setattr(baseline, name, value)


def sha_of(name):
    with open(FILES[name], "rb") as stream:
        return hashlib.sha256(stream.read()).hexdigest()


def report_records(name):
    with open(FILES[name], "rb") as stream:
        return [json.loads(line) for line in stream.read().splitlines()]


def compare(findings, *baselines, top=None):
    """Run compare. Returns (exit code, screen, errors, records of the comparison file or None, its path)."""
    path = out_path("compared.jsonl")
    argv = ["compare", FILES[findings], "--out", path]
    for one in baselines:
        argv += ["--baseline", one]
    if top is not None:
        argv += ["--top", str(top)]
    code, out, err = run(*argv)
    return code, out, err, (read_lines(path) if os.path.exists(path) else None), path


def by_id(records):
    return {record["id"]: record for record in records if record["record"] == "row"}


def offset_key(key):
    return any(place and place.get("where") == "file" and place.get("offset") for place in (key["callback"],
                                                                                             key["behind"]))
