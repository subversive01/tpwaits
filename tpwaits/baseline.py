"""tpwaits/baseline.py -- hold the rows of a capture against rows seen on captures someone chose.

WHAT A BASELINE IS
    A file made from the findings of captures of machines their maker believes are as installed. It holds,
    for one Windows build, the shape of every row seen (its "key"), the program names seen, and how many of
    each every capture held. It holds no address, no process number, no row id and no object name.
    The design page, design/BASELINE.md in the working repository (the copy of the code made for the private
    repository holds no design/ folder), says it all in plain words: the key, the file, the commands and their
    sentences, the limits, how to audit a baseline and how to make your own. No message of this module sends
    a user there.

WHAT IT IS NOT
    Not a verdict. "Seen" says that a row of the same shape was in a capture its maker chose. It does not
    say what a row will do. The tool cannot check what a baseline's maker says about the machines.

THE COMMANDS (python3 -m tpwaits.baseline <command>)
    make     findings files -> a baseline file
    check    is a baseline file whole and in order (and, with --sha256, the very file published)
    show     what a baseline holds and what it was made from
    diff     two baselines side by side: the audit
    compare  a capture's findings against named baselines

This module reads findings and baselines and writes files of its own. It changes no findings, no facts and
no output of the other commands. Standard library only.
"""
import argparse
import hashlib
import json
import os
import re
import sys

from . import __version__, note, report, signals, timers
from .facts import SYSTEM_PID

# ---- what a key may hold -------------------------------------------------------------------------------------

KEY_RULES = 1               # the version of the rules below; a baseline names the rules it was made with
MAX_TEXT = 300              # the longest text a key, a program line or a source line may hold
KINDS = ("wait", "timer_packet", "waiter_without_packet", "timer")
STATUSES = ("armed_verified", "armed_unverified", "not_armed", "unknown", timers.STATUS)
ARMED = ("armed_verified", "armed_unverified", timers.STATUS)
REASONS = tuple(sorted(set(report.SENTENCES) | set(timers.HOW)))
REGION_KINDS = tuple(report.WHERE)          # file, private_no_file, mapped_no_file_name, not_listed, not_read
NO_CALLBACK = "none"                        # the place of a row that shows no callback
MADE_WITH = ("older_wait_call", "timer_queue_timer")
SIGNAL_NAMES = tuple(sorted(signals.WORDS))
# The three capture texts the findings keep the original bytes of (report.py writes raw_text for them).
RAW_FIELDS = ("process.name", "action.callback_region.file", "action.behind.callback_region.file")
# A text that note.ADDRESS matches as a whole reads as an address: 0x and hex digits, or a run of 8 or more
# hex digits that holds a digit. A key may hold an address only as the offset inside a file. The whole text
# is matched, not searched: Windows' own side-by-side folder names hold long runs of hex digits.
ADDRESS_SHAPED = note.ADDRESS
OFFSET = re.compile(r"0x[0-9a-f]{1,16}")

# ---- path folding --------------------------------------------------------------------------------------------
# Only folders are folded, never the file name. Anything else is kept as it is, WinSxS folders included: a
# path that is not folded can only give "not seen" more often, never "seen" where it should not.
FOLD_USER, FOLD_VERSION, FOLD_GUID = "user_folder", "version_folder", "guid_folder"
FOLDED_PARTS = ("<user>", "<version>", "<guid>")    # what a folded folder becomes
USER_KEPT = ("public", "default")           # these folders under \users\ are Windows' own, not a person's
VERSION_FOLDER = re.compile(r"[0-9]+(\.[0-9]+)+([-_][0-9a-z.]+)?")    # ASCII digits only, as everywhere here
GUID_FOLDER = re.compile(r"(\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}"
                         r"|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")


# Case is folded for the letters A to Z only. Python's str.lower() folds more: it turns U+212A (the Kelvin
# sign) into a plain "k", so "tas\u212ahost.exe" would key as "taskhost.exe". Every other character stays
# exactly as it was read. Windows itself compares more letters than A to Z without regard to case, so a pair
# such as "CAF\u00c9.EXE" and "caf\u00e9.exe" keys as two names: the side that says less ("not seen").
_A_TO_Z_FOLDED = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_A_TO_Z = re.compile(r"[A-Z]")


def fold_case(text):
    """Text with the letters A to Z made lower case, and nothing else changed. The one case fold of this module:
    program names, paths, --leave-out names and --sha256 all go through it."""
    return text.translate(_A_TO_Z_FOLDED)


def holds_a_to_z(text):
    """True when text holds a capital letter A to Z: then it was not folded by fold_case."""
    return bool(_A_TO_Z.search(text))


class Refused(Exception):
    """An input this module will not use. The message says why, in one line. rule, when given, names the rule
    for check: "size" for a file over a limit, "read" for a file that could not be read."""

    def __init__(self, message, rule=None):
        super().__init__(message)
        self.rule = rule


def _one_line(value, cap=80):
    """Text from a file, made safe to put inside a message: cleaned and short."""
    return report.clean(str(value), cap)


def counted(number, noun, plural=None):
    """A count with its noun: "1 row", "2 rows". Every count the module prints with a noun goes through it, so
    that no line says "1 rows". plural is given where adding an "s" is not right."""
    return "%d %s" % (number, noun if number == 1 else plural or noun + "s")


def _verb(number, one, many):
    """The form of a verb (or pronoun) that agrees with a count: _verb(1, "carries", "carry")."""
    return one if number == 1 else many


def _was(number):
    return _verb(number, "was", "were")


def _file_words(path, cap=80):
    """A file's path, made safe to put inside a message. A long path keeps its END, where the file's own name
    is, and says how many characters before it were left out."""
    text = report.clean(str(path), len(str(path)))
    return text if len(text) <= cap else "[%d more]...%s" % (len(text) - cap, text[-cap:])


def fold_path(path):
    """A file path as a key holds it, and the names of the folds that fired, sorted.

    The letters A to Z lower-cased (fold_case); "/" becomes "\\"; a leading "\\" is added. The folder after
    "\\users\\" becomes <user> (but not "public" or "default"); a folder that is wholly a version number
    becomes <version>; a GUID folder, braced or bare, becomes <guid>. The file name is never folded.
    """
    text = fold_case(path).replace("/", "\\")
    if not text.startswith("\\"):
        text = "\\" + text
    parts = text.split("\\")
    fired = set()
    for index in range(1, len(parts) - 1):          # parts[0] is "" (the leading "\"); the last is the file
        part, fold = parts[index], None
        if parts[index - 1] == "users" and part and part not in USER_KEPT:
            fold, parts[index] = FOLD_USER, "<user>"
        elif VERSION_FOLDER.fullmatch(part):
            fold, parts[index] = FOLD_VERSION, "<version>"
        elif GUID_FOLDER.fullmatch(part):
            fold, parts[index] = FOLD_GUID, "<guid>"
        if fold:
            fired.add(fold)
    return "\\".join(parts), sorted(fired)


# ---- the key of a row ----------------------------------------------------------------------------------------

def _field(row, dotted):
    """The value at a dotted path of a row, or None where any part is missing."""
    value = row
    for part in dotted.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


# Why a row gets no key. NAME_CHANGED is said only when a shown name differs from the bytes the findings kept
# of it: that the tool saw. Every other reason is one word of NO_KEY_REASONS, and its answer is "not_keyed".
NAME_CHANGED = "name_changed_for_showing"
RAW_TEXT_MISSING = "raw_text_missing"           # a name is shown, but the findings keep no bytes of it
RAW_TEXT_UNREADABLE = "raw_text_unreadable"     # the bytes kept are not hex of UTF-8 text, or the name not text
TEXT_TOO_LONG = "text_too_long"                 # a text of the key would be longer than MAX_TEXT characters
TEXT_NOT_PLAIN = "text_not_plain"               # report.clean would change a text of the key
ADDRESS_LIKE_TEXT = "address_like_text"         # note.ADDRESS matches a text of the key as a whole
ANGLE_BRACKET_IN_PATH = "angle_bracket_in_path"  # a path holds < or >, so it could read as a folded folder
MALFORMED_PLACE = "malformed_place"             # a file place with no file name, or an offset not 0x and hex
NO_KEY_REASONS = (ADDRESS_LIKE_TEXT, ANGLE_BRACKET_IN_PATH, MALFORMED_PLACE, RAW_TEXT_MISSING, RAW_TEXT_UNREADABLE,
                  TEXT_NOT_PLAIN, TEXT_TOO_LONG)


def _name_reading(row, field):
    """How one shown capture text of a row stands to the bytes the findings kept of it: None when it is shown
    exactly as read (or shows nothing), else NAME_CHANGED, RAW_TEXT_MISSING or RAW_TEXT_UNREADABLE."""
    shown = _field(row, field)
    if shown is None or shown == "":
        return None
    raw_text = row.get("raw_text")
    original = raw_text.get(field) if isinstance(raw_text, dict) else None
    if original is None:
        return RAW_TEXT_MISSING
    if not isinstance(shown, str) or not isinstance(original, str):
        return RAW_TEXT_UNREADABLE
    try:
        read = bytes.fromhex(original).decode("utf-8", "surrogatepass")
    except ValueError:                           # not hex, or not UTF-8
        return RAW_TEXT_UNREADABLE
    return None if read == shown else NAME_CHANGED


def _reading(row):
    """None when each capture text the findings keep the bytes of is shown exactly as it was read; else why not.

    A name the tool changed for showing (a character removed or replaced, a quote turned, a long name cut)
    could clean into a Windows name. Such a row gets no key, so it can never match. A changed name is said
    first: when one name was changed and another has no bytes kept, the tool did see the change.
    """
    found = [_name_reading(row, field) for field in RAW_FIELDS]
    if NAME_CHANGED in found:
        return NAME_CHANGED
    return next((why for why in found if why is not None), None)


def _text_fault(value):
    """None for text a key may hold (at most MAX_TEXT characters, unchanged by report.clean, not an address);
    else the reason word it may not."""
    if not isinstance(value, str):
        return TEXT_NOT_PLAIN
    if len(value) > MAX_TEXT:
        return TEXT_TOO_LONG
    if report.clean(value, MAX_TEXT) != value:
        return TEXT_NOT_PLAIN
    if ADDRESS_SHAPED.fullmatch(value):
        return ADDRESS_LIKE_TEXT
    return None


def _text_fits(value):
    """True for text a key may hold (see _text_fault)."""
    return _text_fault(value) is None


def _program_name(name):
    """A program's name as a key and a program line hold it: A to Z lower-cased; None when it is not text or is
    the empty text (the same rule as program_key, so a row and its program line agree)."""
    return fold_case(name) if isinstance(name, str) and name else None


def _need_known(value, known, what):
    """Refuse findings that hold a value this version does not know, in one line."""
    if value not in known:
        raise Refused("a row of the findings has a %s this version does not know (%s)" % (what, _one_line(value)))


def _place(region, shown):
    """Where a function lies, as a key holds it. Returns (place, folds, why); place is None when it cannot be
    keyed, and why is then the reason word.

    shown   False when the row shows no callback: the place is then "none".
    """
    if not shown:
        return {"where": NO_CALLBACK}, [], None
    if not isinstance(region, dict):
        raise Refused("a row of the findings shows a callback with no callback_region")
    _need_known(region.get("kind"), REGION_KINDS, "callback_region kind")
    if region["kind"] != "file":
        return {"where": region["kind"]}, [], None
    path, function, offset = region.get("file"), region.get("function"), region.get("offset")
    if not isinstance(path, str) or not path:
        return None, [], MALFORMED_PLACE
    if "<" in path or ">" in path:              # it could read as a folded folder, such as <version>
        return None, [], ANGLE_BRACKET_IN_PATH
    folded, folds = fold_path(path)
    if function is not None and _text_fault(function):
        return None, folds, _text_fault(function)
    if function is None and offset is not None and not (isinstance(offset, str) and OFFSET.fullmatch(offset)):
        return None, folds, MALFORMED_PLACE
    if _text_fault(folded):
        return None, folds, _text_fault(folded)
    return {"where": "file", "file": folded, "function": function,
            "offset": offset if function is None else None}, folds, None


def keyed(row):
    """(key, folds, why) for one finding. key is None when the row cannot be keyed, and why then says why:
    NAME_CHANGED, or one word of NO_KEY_REASONS. Raises Refused for a row that is not in the shape the tool
    writes."""
    return _key_and_folds(row)


def _key_and_folds(row):
    """(key, folds, why) for one finding: see keyed."""
    if not isinstance(row, dict):
        raise Refused("a row of the findings is not a JSON object")
    _need_known(row.get("kind"), KINDS, "kind")
    _need_known(row.get("status"), STATUSES, "status")
    _need_known(row.get("reason"), REASONS, "reason")
    process, trigger = row.get("process"), row.get("trigger")
    action = row.get("action")
    if not isinstance(process, dict) or not isinstance(trigger, dict) or not isinstance(action, dict):
        raise Refused("a row of the findings has no process, trigger or action object")
    names = row.get("signals")
    if not isinstance(names, list) or not all(isinstance(item, dict) for item in names):
        raise Refused("a row of the findings has no list of signals")
    for item in names:
        _need_known(item.get("signal"), SIGNAL_NAMES, "signal")
    behind = action.get("behind")
    if behind is not None:
        if not isinstance(behind, dict):
            raise Refused("a row of the findings has a behind that is not an object")
        _need_known(behind.get("made_with"), MADE_WITH, "made_with")

    pid = process.get("pid")
    if pid is not None and type(pid) is not int:
        raise Refused("a row of the findings has a program number that is not a whole number")
    why = _reading(row)
    if why:
        return None, [], why
    program = _program_name(process.get("name")) if pid is not None else None
    object_type = trigger.get("type")
    callback, folds, why = _place(action.get("callback_region"), action.get("callback") is not None)
    behind_place, behind_folds, behind_why = ((None, [], None) if behind is None
                                              else _place(behind.get("callback_region"), True))
    folds = sorted(set(folds) | set(behind_folds))
    why = why or behind_why or (program is not None and _text_fault(program)) or (
        object_type is not None and _text_fault(object_type))
    if why:
        return None, folds, why
    key = {"program": program, "kernel_program": pid == SYSTEM_PID, "kind": row["kind"], "status": row["status"],
           "reason": row["reason"], "object": object_type, "made_with": behind["made_with"] if behind else None,
           "callback": callback, "behind": behind_place,
           "signals": sorted({item["signal"] for item in names})}
    return key, folds, None


def key_of(row):
    """The key of one finding (a dict), or None when the row cannot be keyed: a capture text on it was changed
    for showing, or could not be put in a key. Raises Refused for a row not in the shape the tool writes."""
    return _key_and_folds(row)[0]


def folds_of(row):
    """The names of the path folds that fired on a row's callback and behind, sorted."""
    return _key_and_folds(row)[1]


def key_text(key):
    """A key as compact JSON with sorted keys: equal keys are equal text."""
    return json.dumps(key, sort_keys=True, separators=(",", ":"))


def _shape_place(place):
    if place is None or place.get("where") != "file":
        return place
    return dict(place, function=None, offset=None)


def shape_of(key):
    """The shape level of a key: the key with function and offset set to null in callback and behind."""
    return dict(key, callback=_shape_place(key["callback"]), behind=_shape_place(key["behind"]))


# ==== the baseline file ==========================================================================================

FORMAT = 1                  # the version of the baseline file's format
TOOL = "tpwaits " + __version__
# Limits. Each is refused with one line naming it. The four lab baselines under baselines/ pass "check" under
# these limits; the largest is 535,160 bytes with 1,384 row shapes, and no line of the four is over 889
# bytes. Whether the limits fit baselines of machines in daily use is not known.
MAX_FILE_BYTES = 64 * 1024 * 1024           # one baseline file
MAX_LINE_BYTES = 64 * 1024                  # one line of it
MAX_SOURCES = 1000                          # findings files in one baseline
MAX_PROGRAMS = 100000                       # program lines
MAX_KEYS = 1000000                          # key lines
MAX_IN_ENTRIES = 20000000                   # [source, count] pairs in all
MAX_COUNT = 10 ** 7                         # one count
MAX_SAYS = 600                              # the maker's words
MAX_LEFT_OUT = 1000                         # names left out
MAX_BUILD = 10 ** 7                         # a Windows build number
MAX_PDB_AGE = 2 ** 32 - 1
MAX_FINDINGS_BYTES = 512 * 1024 * 1024      # one findings file read
SHA256 = re.compile(r"[0-9a-f]{64}")
PDB_GUID = re.compile(r"[0-9A-Z-]{1,64}")
LEADING_DIGITS = re.compile(r"[0-9]{1,8}")
LAYOUT_EVIDENCE = ("lab_tested", "confirmed_on_this_capture", "derived_from_this_capture", "not_confirmed", "given")
CALLBACK_POSITIONS = ("lab_tested", "assumed_from_known_layout", "not_established", "given", None)
EXIT_CODES = (0, 3)                         # what report.exit_code can give

HEADER_FIELDS = ("record", "format", "key_rules", "tool", "build", "sources", "programs", "keys", "says",
                 "left_out", "what")
SOURCE_FIELDS = ("record", "n", "findings_sha256", "schema", "tool", "nt_build_lab", "nt_build_number", "kernel",
                 "ntdll", "capture_taken", "layout_evidence", "callback_position", "exit_code", "rows",
                 "rows_left_out", "programs", "programs_not_examined", "rows_with_no_key", "signal_rows",
                 "named_match_rows")
SOURCE_COUNTS = ("rows", "rows_left_out", "programs", "programs_not_examined", "rows_with_no_key", "signal_rows",
                 "named_match_rows")
# The statement of a program line the tool did not examine: one whose kernel record shows the signs of a
# program that has ended, or whose handle table could not be read (tpwaits/report.py, _process). Such a
# program is never counted as a program name of a baseline, and compare says nothing of it but how many.
NOT_ANALYSED = "not_analysed"
PROGRAM_FIELDS = ("record", "program", "kernel_program", "in")
KEY_LINE_FIELDS = ("record", "k", "in")
KEY_FIELDS = ("program", "kernel_program", "kind", "status", "reason", "object", "made_with", "callback", "behind",
              "signals")
FILE_PLACE_FIELDS = ("where", "file", "function", "offset")
END_FIELDS = ("record", "lines", "sha256_of_lines_before")
IDENTITY_FIELDS = ("pdb_guid", "pdb_age")

# ---- the fixed words of the file and of make and check ---------------------------------------------------------
WHAT_BASELINE = ("rows seen on the captures named below, as their maker took them; the tool cannot check what its "
                 "maker says about those machines")
MADE_LEFT_OUT = "Left out: {rows} of programs named {name} in {captures}."
MADE_SOURCE = ("Source {n}: {path}: build {build} (nt_build_number {number}, nt_build_lab {lab}), kernel {kernel}, "
               "ntdll.dll {ntdll}; {rows} kept, {left} left out; programs counted: {programs}; programs the tool "
               "did not examine: {not_examined}.")
MADE_SIGNALS = ("Rows in these captures that carry a signal: {rows}. They are in the baseline like every other "
                "row. Read them in each source's findings before you use this baseline.")
MADE_NOT_KEYED = ("Rows with no key: {rows}. On each, a name was changed before it was shown, or a text could not be "
                  "put in a key. They are counted in each source line, and nothing will ever match them.")
MADE_WRITTEN = ("Baseline written to {path}: {sources} of build {build}, {programs}, {keys}. SHA-256 {sha}.")
NOT_GIVEN = "not given"
NO_WHOLE_NUMBER = "none given as a whole number"     # nt_build_number, when absent or not a whole number
CHECK_WHOLE = ("WHOLE: {path}: {sources} of Windows build {build}, {programs}, {keys}. Every line is in order, "
               "and the end line agrees with every line before it. SHA-256 {sha}.")
CHECK_WHOLE_SHA = "WHOLE: its SHA-256 is the one given."
CHECK_NOT_WHOLE = "NOT WHOLE: {rule}: line {line}: {message}"
CHECK_LIMIT = ("This check can show only that a file is whole and in order. It cannot show that its rows were ever "
               "seen on a machine.")
REFUSED = "Refused: {message}"


class Fault(Refused):
    """A baseline file that is not whole or not in order: the rule it breaks and the line, counted from 1."""

    def __init__(self, rule, line, message):
        super().__init__("%s: line %d: %s" % (rule, line, message))
        self.rule, self.line, self.message = rule, line, message


def to_bytes(records):
    """Records as the tool writes JSON lines (report.to_bytes): sorted keys, one line each."""
    return report.to_bytes(records)


def with_end(records):
    """The records and an end line: how many lines in all, and the SHA-256 of every byte before the end line."""
    before = to_bytes(records)
    return list(records) + [{"record": "end", "lines": len(records) + 1,
                             "sha256_of_lines_before": hashlib.sha256(before).hexdigest()}]


def _write_new(path, data):
    """Write bytes to a file that must not exist yet. Raises Refused in one line. A write that fails partway
    (a full disk, say) removes the file it made, so no half-written file is left for the next run to refuse."""
    try:
        stream = open(path, "xb")
    except FileExistsError:
        raise Refused("%s already exists; give a file that does not exist yet" % _file_words(path))
    except OSError as error:
        raise Refused("%s could not be written (%s)" % (_file_words(path), _one_line(error.strerror or error)))
    try:
        with stream:
            stream.write(data)
    except OSError as error:
        try:
            os.remove(path)                     # the file this call made, and nothing else: "xb" made it new
        except OSError:
            pass
        raise Refused("%s could not be written (%s)" % (_file_words(path), _one_line(error.strerror or error)))


def _read_bounded(path, limit, what):
    """The bytes of a file, refused in one line when it is larger than `limit`."""
    try:
        if os.stat(path).st_size > limit:
            raise Refused("%s is larger than %d bytes, the most a %s may be (limit)" % (_file_words(path), limit,
                                                                                         what), "size")
        with open(path, "rb") as stream:
            data = stream.read(limit + 1)
    except OSError as error:
        raise Refused("%s could not be read (%s)" % (_file_words(path), _one_line(error.strerror or error)), "read")
    if len(data) > limit:
        raise Refused("%s is larger than %d bytes, the most a %s may be (limit)" % (_file_words(path), limit, what),
                      "size")
    return data


# ---- reading findings ------------------------------------------------------------------------------------------

def _whole_number(value, low, high):
    return type(value) is int and low <= value <= high


def build_of(header):
    """(build, nt_build_number, nt_build_lab) of a findings header. Raises Refused when it gives no build.

    The build is nt_build_number when the findings give it as a whole number; else the leading digits of
    nt_build_lab. Both values are kept as the findings give them (the number as null when it is not a whole
    number). The lab's Windows 10 findings give 19045 as the number and a lab string that starts with 19041:
    so both are shown everywhere, and nothing more is claimed.
    """
    build = header.get("build") if isinstance(header.get("build"), dict) else {}
    number, lab = build.get("nt_build_number"), build.get("nt_build_lab")
    number = number if _whole_number(number, 1, MAX_BUILD) else None
    if lab is not None and not (isinstance(lab, str) and len(lab) <= MAX_TEXT and report.clean(lab, MAX_TEXT) == lab):
        raise Refused("the findings' nt_build_lab is not one line of plain text of at most %d characters" % MAX_TEXT)
    if number is not None:
        return number, number, lab
    digits = LEADING_DIGITS.match(lab or "")
    if digits and 1 <= int(digits.group(0)) <= MAX_BUILD:
        return int(digits.group(0)), None, lab
    raise Refused("the findings give no Windows build: nt_build_number is not a whole number and nt_build_lab does "
                  "not start with one")


def _identity_part(part):
    """One symbol identity ({pdb_guid, pdb_age}) as a baseline keeps it, or None when it is not given or not in
    that shape. None never matches anything."""
    if not isinstance(part, dict) or set(part) != set(IDENTITY_FIELDS):
        return None
    guid, age = part.get("pdb_guid"), part.get("pdb_age")
    if not isinstance(guid, str) or not _whole_number(age, 0, MAX_PDB_AGE):
        return None
    if not guid.isascii():                  # str.upper() too turns some other letters into A to Z
        return None
    guid = guid.upper()
    if not PDB_GUID.fullmatch(guid):        # upper-case hex and dashes: plain text, never cleaned
        return None
    return {"pdb_guid": guid, "pdb_age": age}


def identity_of(header):
    """(kernel, ntdll) identities of a findings header, each {pdb_guid, pdb_age} or None."""
    layout = header.get("layout") if isinstance(header.get("layout"), dict) else {}
    identity = layout.get("identity") if isinstance(layout.get("identity"), dict) else {}
    return _identity_part(identity.get("kernel")), _identity_part(identity.get("ntdll"))


class Findings:
    """One findings file as read: its records, its SHA-256, its build and its identities."""

    def __init__(self, path):
        data = _read_bounded(path, MAX_FINDINGS_BYTES, "findings file")
        try:
            # No list is involved: findings with more suspicious rows than an AI's list may name are read.
            self.records = note.read_findings(data, for_a_list=False)
        except note.InputError as error:
            raise Refused("%s: %s" % (_file_words(path), _one_line(error, MAX_TEXT)))
        self.path, self.sha256 = path, hashlib.sha256(data).hexdigest()
        self.header = self.records[0]
        self.rows = [record for record in self.records if record["record"] == "finding"]
        self.programs = [record for record in self.records if record["record"] == "process"]
        self.build, self.nt_build_number, self.nt_build_lab = build_of(self.header)
        self.kernel, self.ntdll = identity_of(self.header)
        layout = self.header["layout"]
        for value, known, what in ((self.header.get("capture_taken"), report.CAPTURE_TAKEN, "capture_taken"),
                                   (layout.get("evidence"), LAYOUT_EVIDENCE, "layout evidence"),
                                   (layout["callback"].get("position"), CALLBACK_POSITIONS, "callback position")):
            if value not in known:
                raise Refused("%s: the first line has a %s this version does not know (%s)"
                              % (_file_words(path), what, _one_line(value)))
        if not _text_fits(self.header.get("tool")):
            raise Refused("%s: the first line's tool is not one line of plain text" % _file_words(path))
        try:
            self.exit_code = report.exit_code(self.records)
        except (KeyError, TypeError, AttributeError, IndexError):
            raise Refused("%s: the findings lack a field their exit code is worked out from" % _file_words(path))
        for program in self.programs:
            if type(program.get("pid")) is not int:
                raise Refused("%s: a program line has no program number" % _file_words(path))
            if program.get("name") is not None and not isinstance(program.get("name"), str):
                raise Refused("%s: a program line has a name that is not text" % _file_words(path))
        for row in self.rows:
            key_of(row)                             # refuses, in one line, a row not in the shape the tool writes


def program_key(name, pid):
    """The key of a program line: its name with A to Z lower-cased (None when it has none), and whether it is
    pid 4."""
    return {"program": _program_name(name), "kernel_program": pid == SYSTEM_PID}


class NameReadings:
    """What the rows of one findings file show of their programs' names. A program line keeps no raw text, so
    its rows are the only way to tell whether its name is shown exactly as it was read.

    not_as_read   {program number: why} for the programs with a row whose program name is not shown exactly
                  as read: why is NAME_CHANGED when any row shows it changed for showing (that the tool saw,
                  so it is said first), else RAW_TEXT_MISSING or RAW_TEXT_UNREADABLE
    as_read       {program number: the names its rows show exactly as read}
    """

    def __init__(self, findings):
        self.not_as_read, self.as_read = {}, {}
        for row in findings.rows:
            pid, shown = row["process"].get("pid"), _field(row, "process.name")
            why = _name_reading(row, "process.name")
            if why and self.not_as_read.get(pid) != NAME_CHANGED:
                self.not_as_read[pid] = why
            elif why is None and shown:
                self.as_read.setdefault(pid, set()).add(shown)

    def fault(self, program):
        """None when a program line can be counted by its name; else why not (NAME_CHANGED or a NO_KEY_REASONS
        word). A line that shows a name no row of its program shows as read is not counted: the findings keep
        no bytes of that name, so a change for showing could not be seen (RAW_TEXT_MISSING). A program with no
        row is such a line. The caller has already set aside the programs the tool did not examine."""
        pid, shown = program["pid"], program.get("name")
        if pid in self.not_as_read:
            return self.not_as_read[pid]
        name = program_key(shown, pid)["program"]
        if name is None:                            # the line shows no name: nothing to check
            return None
        if shown not in self.as_read.get(pid, ()):
            return RAW_TEXT_MISSING
        return _text_fault(name)


def _lower_name(value):
    return fold_case(value) if isinstance(value, str) else None


# ---- make -------------------------------------------------------------------------------------------------------

def says_fits(says):
    """True for maker's words a baseline may hold: one line of printable ASCII of 1 to MAX_SAYS characters, with
    no space at either end and no run of two or more spaces.

    What this rule does: it keeps the words to one line of plain characters and refuses runs of spaces. What it
    does not do: it does not stop words that read like a line of the screen. Single spaces and filler words can
    still place a sentence at the column where a terminal wraps. So every line that prints the words says, on
    that same line, that they are the maker's own and that the tool has not checked them (MAKER_SAYS)."""
    return (isinstance(says, str) and 0 < len(says) <= MAX_SAYS and says.isascii() and says.isprintable()
            and says == says.strip(" ") and "  " not in says)


SAYS_RULE = ("one line of printable ASCII of 1 to %d characters, with no space at either end and no run of two or "
             "more spaces" % MAX_SAYS)


def _check_says(says):
    if says is None:
        raise Refused("give the maker's words with --says: what the machines were and how they were captured")
    if not says_fits(says):
        raise Refused("--says must be " + SAYS_RULE)


def _check_leave_out(names):
    folded = []
    for name in names:
        if not name or not _text_fits(name):
            raise Refused("--leave-out takes a program name of one line of at most %d characters" % MAX_TEXT)
        if fold_case(name) in folded:
            raise Refused("--leave-out names %s twice" % _one_line(name))
        folded.append(fold_case(name))
    return folded


def _count_one(findings, leave_out, met):
    """What one findings file gives a baseline: its source line (without n) and its counts by key text."""
    readings = NameReadings(findings)
    keys, programs = {}, {}
    rows = left = not_keyed = signal_rows = named_match_rows = 0
    for row in findings.rows:
        name = _lower_name(_field(row, "process.name"))
        if name in leave_out:
            left += 1
            met.setdefault(name, [0, set()])[0] += 1
            met[name][1].add(findings.sha256)
            continue
        rows += 1
        signal_rows += bool(row["signals"])
        named_match_rows += bool(row["suspicious"])
        key = key_of(row)
        if key is None:
            not_keyed += 1
            continue
        text = key_text(key)
        keys[text] = keys.get(text, 0) + 1
    kept_programs = not_examined = 0
    for program in findings.programs:
        name = _lower_name(program.get("name"))
        if name in leave_out:
            met.setdefault(name, [0, set()])[1].add(findings.sha256)
            continue
        if program["statement"] == NOT_ANALYSED:
            not_examined += 1               # the tool did not examine it: a baseline holds no name of it
            continue
        if readings.fault(program):
            continue                        # no name a key could hold: not counted, as its rows are not
        kept_programs += 1
        text = key_text(program_key(program.get("name"), program["pid"]))
        programs[text] = programs.get(text, 0) + 1
    source = {"record": "source", "findings_sha256": findings.sha256, "schema": findings.header["schema"],
              "tool": findings.header["tool"], "nt_build_lab": findings.nt_build_lab,
              "nt_build_number": findings.nt_build_number, "kernel": findings.kernel, "ntdll": findings.ntdll,
              "capture_taken": findings.header["capture_taken"],
              "layout_evidence": findings.header["layout"]["evidence"],
              "callback_position": findings.header["layout"]["callback"].get("position"),
              "exit_code": findings.exit_code, "rows": rows, "rows_left_out": left, "programs": kept_programs,
              "programs_not_examined": not_examined, "rows_with_no_key": not_keyed,
              "signal_rows": signal_rows, "named_match_rows": named_match_rows}
    return source, keys, programs


def _identity_words(identity):
    return NOT_GIVEN if identity is None else "%s/%d" % (identity["pdb_guid"], identity["pdb_age"])


def make(paths, out, says, leave_out=()):
    """Make a baseline file of findings files. Returns the screen lines. Raises Refused in one line."""
    _check_says(says)
    leave_out = _check_leave_out(leave_out)
    if not paths:
        raise Refused("name at least one findings file")
    if len(paths) > MAX_SOURCES:
        raise Refused("a baseline holds at most %d findings files (limit)" % MAX_SOURCES)
    if os.path.lexists(out):
        raise Refused("%s already exists; give a file that does not exist yet" % _file_words(out))
    per_file, met, builds, seen = [], {}, {}, {}
    for path in paths:
        findings = Findings(path)
        if findings.sha256 in seen:
            raise Refused("the same findings are given twice: %s and %s" % (_file_words(seen[findings.sha256]),
                                                                            _file_words(path)))
        seen[findings.sha256] = path
        builds.setdefault(findings.build, path)
        if len(builds) > 1:
            raise Refused("the findings are of more than one Windows build (%s); a baseline holds one build"
                          % ", ".join(str(build) for build in sorted(builds)))
        per_file.append((path, findings.build) + _count_one(findings, leave_out, met))
    missing = [name for name in leave_out if name not in met]
    if missing:
        raise Refused("--leave-out %s: no program of that name is in any of the findings given"
                      % _one_line(missing[0]))

    per_file.sort(key=lambda item: item[2]["findings_sha256"])
    sources, all_keys, all_programs = [], {}, {}
    for number, (_, _, source, keys, programs) in enumerate(per_file, 1):
        sources.append(dict(source, n=number))
        for text, count in keys.items():
            all_keys.setdefault(text, []).append([number, count])
        for text, count in programs.items():
            all_programs.setdefault(text, []).append([number, count])
    build = per_file[0][1]
    header = {"record": "baseline", "format": FORMAT, "key_rules": KEY_RULES, "tool": TOOL, "build": build,
              "sources": len(sources), "programs": len(all_programs), "keys": len(all_keys), "says": says,
              "left_out": [{"name": name, "rows": met[name][0]} for name in sorted(leave_out)],
              "what": WHAT_BASELINE}
    records = [header] + sources
    records += [dict(json.loads(text), record="program", **{"in": all_programs[text]})
                for text in sorted(all_programs)]
    records += [{"record": "key", "k": json.loads(text), "in": all_keys[text]} for text in sorted(all_keys)]
    data = to_bytes(with_end(records))
    try:
        parse_baseline(data)                        # make never writes a file that check would refuse
    except Fault as fault:
        raise Refused("the baseline would break its own rules (%s: %s)" % (fault.rule, fault.message))
    _write_new(out, data)

    lines = [MADE_LEFT_OUT.format(rows=counted(met[name][0], "row"), name=_one_line(name),
                                  captures=counted(len(met[name][1]), "capture"))
             for name in sorted(leave_out)]
    for (path, _, _, _, _), source in zip(per_file, sources):
        lines.append(MADE_SOURCE.format(
            n=source["n"], path=_file_words(path, MAX_TEXT), build=build,
            number=source["nt_build_number"] if source["nt_build_number"] is not None else NO_WHOLE_NUMBER,
            lab=json.dumps(source["nt_build_lab"]) if source["nt_build_lab"] is not None else NOT_GIVEN,
            kernel=_identity_words(source["kernel"]), ntdll=_identity_words(source["ntdll"]),
            rows=counted(source["rows"], "row"), left=source["rows_left_out"], programs=source["programs"],
            not_examined=source["programs_not_examined"]))
    signal_rows = sum(source["signal_rows"] for source in sources)
    if signal_rows:
        lines.append(MADE_SIGNALS.format(rows=signal_rows))
    not_keyed = sum(source["rows_with_no_key"] for source in sources)
    if not_keyed:
        lines.append(MADE_NOT_KEYED.format(rows=not_keyed))
    lines.append(MADE_WRITTEN.format(path=_file_words(out, MAX_TEXT), sources=counted(len(sources), "capture"),
                                     build=build, programs=counted(len(all_programs), "program name"),
                                     keys=counted(len(all_keys), "row shape"),
                                     sha=hashlib.sha256(data).hexdigest()))
    return lines


# ---- the strict reader --------------------------------------------------------------------------------------------

class Baseline:
    """A baseline file as read: its header, its sources, and its program and key counts by key text.

    programs and keys map key text -> (key, {source number: count})."""

    def __init__(self, header, sources, programs, keys, sha256):
        self.header, self.sources, self.programs, self.keys, self.sha256 = header, sources, programs, keys, sha256
        self.build = header["build"]


class _Reader:
    """Checks one baseline file line by line. Every fault raises Fault with its rule and line."""

    PHASES = ("baseline", "source", "program", "key", "end")

    def __init__(self):
        self.line, self.header, self.sources = 0, None, []
        self.programs, self.keys = {}, {}
        self.in_entries, self.phase, self.last_text = 0, -1, None
        self.per_source_keys, self.per_source_programs = {}, {}

    def fault(self, rule, message):
        raise Fault(rule, self.line, message)

    def need(self, condition, rule, message):
        if not condition:
            self.fault(rule, message)

    def fields(self, record, names, what):
        missing, extra = sorted(set(names) - set(record)), sorted(set(record) - set(names))
        if missing or extra:
            parts = (["missing: " + ", ".join(missing)] if missing else []) + (
                ["not allowed: " + ", ".join(_one_line(name, 40) for name in extra[:5])] if extra else [])
            self.fault("fields", "a %s must have exactly the fields %s (%s)" % (what, ", ".join(names),
                                                                                 "; ".join(parts)))

    def text(self, value, what, nullable=False):
        if value is None and nullable:
            return
        self.need(_text_fits(value), "text", "%s is not one line of plain text of at most %d characters, with "
                                             "nothing removed or replaced for showing, and not an address"
                  % (what, MAX_TEXT))

    def number(self, value, low, high, what, rule="value"):
        self.need(_whole_number(value, low, high), rule, "%s must be a whole number from %d to %d"
                  % (what, low, high))

    def known(self, value, known, what):
        self.need(value in known, "value", "%s holds a value this version does not know" % what)

    def enter(self, kind):
        """Lines come in one order: baseline, sources, programs, keys, end."""
        phase = self.PHASES.index(kind)
        self.need(phase >= self.phase, "order", "a %s line stands after lines that must follow it" % kind)
        if phase != self.phase:
            self.last_text = None
        self.phase = phase

    def in_list(self, value, what):
        """[[source, count], ...]: sources from 1 to N, each once, in order; counts from 1 to MAX_COUNT."""
        self.need(isinstance(value, list) and value, "fields", "the %s line's in-list is empty or not a list" % what)
        last = 0
        for entry in value:
            self.need(isinstance(entry, list) and len(entry) == 2, "fields",
                      "an in-list entry is not [source, count]")
            number, count = entry
            self.need(_whole_number(number, 1, len(self.sources)) and number > last, "source_number",
                      "an in-list names a source number out of range, twice, or out of order")
            self.need(_whole_number(count, 1, MAX_COUNT), "count", "a count must be a whole number from 1 to %d"
                      % MAX_COUNT)
            last = number
        self.in_entries += len(value)
        self.need(self.in_entries <= MAX_IN_ENTRIES, "limit", "the file holds more than %d in-list entries"
                  % MAX_IN_ENTRIES)
        return {number: count for number, count in value}

    def sorted_text(self, text, what):
        self.need(self.last_text is None or text != self.last_text, "duplicate", "a %s line is given twice" % what)
        self.need(self.last_text is None or text > self.last_text, "order", "%s lines are not in order" % what)
        self.last_text = text

    def take_header(self, record):
        self.fields(record, HEADER_FIELDS, "first line")
        self.need(type(record["format"]) is int and record["format"] == FORMAT, "value",
                  "the file is format %s; this version reads format %d" % (_one_line(record["format"]), FORMAT))
        self.need(type(record["key_rules"]) is int and record["key_rules"] == KEY_RULES, "value",
                  "the file's key rules are %s; this version reads %d" % (_one_line(record["key_rules"]), KEY_RULES))
        self.text(record["tool"], "the tool")
        self.number(record["build"], 1, MAX_BUILD, "build")
        for field, limit in (("sources", MAX_SOURCES), ("programs", MAX_PROGRAMS), ("keys", MAX_KEYS)):
            self.number(record[field], 1 if field == "sources" else 0, 10 ** 9, field)
            self.need(record[field] <= limit, "limit", "the file holds %d %s; at most %d"
                      % (record[field], field, limit))
        says = record["says"]
        self.need(says_fits(says), "says", "the maker's words must be " + SAYS_RULE)
        left = record["left_out"]
        self.need(isinstance(left, list) and len(left) <= MAX_LEFT_OUT, "fields", "left_out is not a short list")
        last = None
        for entry in left:
            self.need(isinstance(entry, dict), "fields", "a left_out entry is not an object")
            self.fields(entry, ("name", "rows"), "left_out entry")
            self.text(entry["name"], "a name left out")
            self.need(not holds_a_to_z(entry["name"]) and (last is None or entry["name"] > last), "order",
                      "left_out names must hold no letter A to Z, each once, in order")
            self.number(entry["rows"], 0, MAX_COUNT, "rows left out", "count")
            last = entry["name"]
        self.need(record["what"] == WHAT_BASELINE, "value", "the file's own words (what) are not this tool's")
        self.header = record

    def take_source(self, record):
        self.fields(record, SOURCE_FIELDS, "source line")
        self.need(type(record["n"]) is int and record["n"] == len(self.sources) + 1, "order",
                  "source lines must be numbered 1, 2, 3, ... in order")
        self.need(len(self.sources) < self.header["sources"], "counts",
                  "the file holds more source lines than its first line says")
        sha = record["findings_sha256"]
        self.need(isinstance(sha, str) and SHA256.fullmatch(sha), "value",
                  "findings_sha256 is not 64 lower-case hex digits")
        self.need(not self.sources or sha > self.sources[-1]["findings_sha256"], "order",
                  "sources must be numbered in the order of their findings_sha256, each once")
        self.known(record["schema"], note.SCHEMAS_READ, "schema")
        self.text(record["tool"], "a source's tool")
        self.text(record["nt_build_lab"], "nt_build_lab", nullable=True)
        number = record["nt_build_number"]
        self.need(number is None or _whole_number(number, 1, MAX_BUILD), "value",
                  "nt_build_number is not a whole number or null")
        try:
            build = build_of({"build": {"nt_build_number": number, "nt_build_lab": record["nt_build_lab"]}})[0]
        except Refused:
            build = None
        self.need(build == self.header["build"], "value", "source %d is not of the build the first line names"
                  % record["n"])
        for part in ("kernel", "ntdll"):
            self.need(record[part] is None or _identity_part(record[part]) == record[part], "value",
                      "a source's %s identity is not {pdb_guid, pdb_age} in upper case, or null" % part)
        self.known(record["capture_taken"], report.CAPTURE_TAKEN, "capture_taken")
        self.known(record["layout_evidence"], LAYOUT_EVIDENCE, "layout_evidence")
        self.known(record["callback_position"], CALLBACK_POSITIONS, "callback_position")
        self.need(type(record["exit_code"]) is int and record["exit_code"] in EXIT_CODES, "value",
                  "exit_code must be 0 or 3")
        for field in SOURCE_COUNTS:
            self.number(record[field], 0, MAX_COUNT, field, "count")
        self.sources.append(record)

    def take_program(self, record):
        self.fields(record, PROGRAM_FIELDS, "program line")
        self.text(record["program"], "a program name", nullable=True)
        self.need(record["program"] is None or not holds_a_to_z(record["program"]), "value",
                  "a program name must hold no letter A to Z")
        self.need(type(record["kernel_program"]) is bool, "value", "kernel_program must be true or false")
        pkey = {"program": record["program"], "kernel_program": record["kernel_program"]}
        text = key_text(pkey)
        self.sorted_text(text, "program")
        counts = self.in_list(record["in"], "program")
        self.programs[text] = (pkey, counts)
        self.need(len(self.programs) <= MAX_PROGRAMS, "limit", "the file holds more than %d program lines"
                  % MAX_PROGRAMS)
        for number, count in counts.items():
            self.per_source_programs[number] = self.per_source_programs.get(number, 0) + count

    def place(self, place, what, may_be_none):
        self.need(isinstance(place, dict), "fields", "%s is not an object" % what)
        where = place.get("where")
        self.known(where, REGION_KINDS + ((NO_CALLBACK,) if may_be_none else ()), what + ".where")
        if where != "file":
            self.fields(place, ("where",), what)
            return
        self.fields(place, FILE_PLACE_FIELDS, what)
        self.text(place["file"], what + ".file")
        self.need(place["file"].startswith("\\") and not holds_a_to_z(place["file"]), "value",
                  "%s.file is not a folded path" % what)
        parts = place["file"].split("\\")
        self.need(all(part in FOLDED_PARTS for part in parts[1:-1] if "<" in part or ">" in part)
                  and "<" not in parts[-1] and ">" not in parts[-1], "value",
                  "%s.file holds < or > other than in a folded folder" % what)
        self.text(place["function"], what + ".function", nullable=True)
        offset = place["offset"]
        self.need(offset is None or (place["function"] is None and isinstance(offset, str)
                                     and OFFSET.fullmatch(offset)), "value",
                  "%s.offset must be 0x and 1 to 16 lower-case hex digits, and null where a function is named"
                  % what)

    def take_key(self, record):
        self.fields(record, KEY_LINE_FIELDS, "key line")
        key = record["k"]
        self.need(isinstance(key, dict), "fields", "a key is not an object")
        self.fields(key, KEY_FIELDS, "key's k")
        self.text(key["program"], "k.program", nullable=True)
        self.need(key["program"] is None or not holds_a_to_z(key["program"]), "value",
                  "k.program must hold no letter A to Z")
        self.need(type(key["kernel_program"]) is bool, "value", "k.kernel_program must be true or false")
        self.known(key["kind"], KINDS, "k.kind")
        self.known(key["status"], STATUSES, "k.status")
        self.known(key["reason"], REASONS, "k.reason")
        self.text(key["object"], "k.object", nullable=True)
        self.need(key["made_with"] is None or key["made_with"] in MADE_WITH, "value",
                  "k.made_with holds a value this version does not know")
        self.place(key["callback"], "k.callback", True)
        if key["behind"] is not None:
            self.place(key["behind"], "k.behind", False)
        self.need((key["made_with"] is None) == (key["behind"] is None), "value",
                  "k.made_with and k.behind must be both null or both given")
        names = key["signals"]
        self.need(isinstance(names, list) and all(name in SIGNAL_NAMES for name in names), "value",
                  "k.signals holds a value this version does not know")
        self.need(names == sorted(set(names)), "value", "k.signals must be sorted, each once")
        text = key_text(key)
        self.sorted_text(text, "key")
        counts = self.in_list(record["in"], "key")
        self.keys[text] = (key, counts)
        self.need(len(self.keys) <= MAX_KEYS, "limit", "the file holds more than %d key lines" % MAX_KEYS)
        for number, count in counts.items():
            self.per_source_keys[number] = self.per_source_keys.get(number, 0) + count

    def take_end(self, record, before, total_lines):
        self.fields(record, END_FIELDS, "end line")
        self.need(type(record["lines"]) is int and record["lines"] == total_lines, "end",
                  "the end line counts %s lines; the file has %d" % (_one_line(record["lines"]), total_lines))
        self.need(record["sha256_of_lines_before"] == hashlib.sha256(before).hexdigest(), "end",
                  "the SHA-256 in the end line does not agree with the lines before it")
        header = self.header
        for field, have in (("sources", len(self.sources)), ("programs", len(self.programs)),
                            ("keys", len(self.keys))):
            self.need(header[field] == have, "counts", "the first line says %d %s; the file holds %d"
                      % (header[field], field, have))
        for source in self.sources:
            number = source["n"]
            self.need(self.per_source_keys.get(number, 0) == source["rows"] - source["rows_with_no_key"],
                      "counts", "source %d's rows do not agree with its counts in the key lines" % number)
            self.need(self.per_source_programs.get(number, 0) == source["programs"], "counts",
                      "source %d's programs do not agree with its counts in the program lines" % number)


def parse_baseline(data):
    """Check the bytes of a baseline file strictly and read them. Returns a Baseline; raises Fault."""
    reader = _Reader()
    if len(data) > MAX_FILE_BYTES:
        raise Fault("size", 0, "the file is larger than %d bytes" % MAX_FILE_BYTES)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Fault("text", 0, "the file is not UTF-8 text")
    lines = text.split("\n")
    if lines[-1] != "":
        raise Fault("end", len(lines), "the last line does not end with a line break: the file was cut")
    lines.pop()
    offset, ended = 0, False
    for reader.line, line in enumerate(lines, 1):
        size = len(line.encode("utf-8"))
        reader.need(size <= MAX_LINE_BYTES, "line_size", "the line is longer than %d bytes" % MAX_LINE_BYTES)
        reader.need(not ended, "end", "a line follows the end line")
        try:
            record = note._parse_json(line)
        except note._RepeatedKey as error:
            reader.fault("json", "the line gives the key %s twice" % _one_line(json.dumps(error.key), 60))
        except ValueError:
            reader.fault("json", "the line is not JSON")
        reader.need(isinstance(record, dict) and record.get("record") in _Reader.PHASES, "fields",
                    "the line is not a baseline record")
        reader.need(json.dumps(record, sort_keys=True) == line, "form",
                    "the line is not written in the one form the tool writes (sorted keys, the tool's spacing)")
        kind = record["record"]
        reader.need((kind == "baseline") == (reader.line == 1), "order",
                    "the first line, and only the first line, is the baseline's own line")
        reader.enter(kind)
        if kind == "baseline":
            reader.take_header(record)
        elif kind == "source":
            reader.take_source(record)
        elif kind == "program":
            reader.take_program(record)
        elif kind == "key":
            reader.take_key(record)
        else:
            reader.take_end(record, data[:offset], len(lines))
            ended = True
        offset += size + 1
    reader.need(ended, "end", "the file has no end line: it was cut, or it is not a baseline")
    return Baseline(reader.header, reader.sources, reader.programs, reader.keys, hashlib.sha256(data).hexdigest())


def read_baseline(path):
    """Read a baseline file strictly. Raises Fault (a Refused) with the rule and line, or Refused."""
    return parse_baseline(_read_bounded(path, MAX_FILE_BYTES, "baseline file"))


# ---- check --------------------------------------------------------------------------------------------------------

def _given_sha(value):
    if value is None:
        return None
    value = fold_case(value)
    if not SHA256.fullmatch(value):
        raise Refused("--sha256 takes 64 hex digits")
    return value


def check(path, sha=None):
    """(exit code, screen lines) for check FILE [--sha256 HEX]."""
    return _check(path, sha)[:2]


def _check(path, sha=None):
    """(exit code, screen lines, the Baseline read or None). show uses what check parsed, so that a file is
    parsed once."""
    sha = _given_sha(sha)
    try:
        found = read_baseline(path)
    except Fault as fault:
        return 2, [CHECK_NOT_WHOLE.format(rule=fault.rule, line=fault.line, message=fault.message), CHECK_LIMIT], None
    except Refused as refused:
        return 2, [CHECK_NOT_WHOLE.format(rule=refused.rule or "read", line=0, message=str(refused)),
                   CHECK_LIMIT], None
    head = found.header
    lines = [CHECK_WHOLE.format(path=_file_words(path, MAX_TEXT), sources=counted(head["sources"], "capture"),
                                build=head["build"], programs=counted(head["programs"], "program name"),
                                keys=counted(head["keys"], "row shape"), sha=found.sha256)]
    if sha is not None:
        if sha != found.sha256:
            return 2, [CHECK_NOT_WHOLE.format(rule="whole_file_sha256", line=0, message="the file's SHA-256 is %s, "
                                              "and the one given is %s" % (found.sha256, sha)), CHECK_LIMIT], None
        lines.append(CHECK_WHOLE_SHA)
    return 0, lines + [CHECK_LIMIT], found


# ==== compare ======================================================================================================

MAX_BASELINES = 8           # baselines named in one compare
# The bytes of all baselines named in one compare. Reading a baseline file takes many times its size in
# memory (design/BASELINE.md section 10 gives what was measured), so the sum is limited, not only each file.
MAX_COMPARE_BYTES = 128 * 1024 * 1024
TOP = 50                    # READ FIRST rows printed on the screen unless --top says otherwise
MAX_TOP = 100000
MAX_PIDS_SHOWN = 20
# A row id as the tool writes it: program number (or None), packet address (or "timer"), handle (or None or
# "via-port"). An id in another shape is refused, so that no capture text can ride into the comparison file.
ROW_ID = re.compile(r"([0-9]{1,10}|None):(0x[0-9a-f]{1,16}|timer):(0x[0-9a-f]{1,16}|None|via-port)")

SEEN_PLACE, SEEN_SHAPE = "seen_same_place", "seen_same_shape"
PROGRAM_SEEN, PROGRAM_NOT_SEEN = "program_seen", "program_not_seen"
NOT_KEYED, NOT_COMPARED = "not_keyed", "not_compared"
NOT_EXAMINED = "not_examined"           # a program line only: the tool did not examine the program
# The answers a program line can get, in the order the comparison file's first line counts them.
PROGRAM_ANSWERS = (PROGRAM_SEEN, PROGRAM_NOT_SEEN, NAME_CHANGED, NOT_KEYED, NOT_COMPARED, NOT_EXAMINED)
# The answers from the least matched to the most. Rows of one rank are read in this order, and with several
# baselines a row takes the last (the most matched) of their answers.
WEAKEST_FIRST = (NOT_COMPARED, NAME_CHANGED, NOT_KEYED, PROGRAM_NOT_SEEN, PROGRAM_SEEN, SEEN_SHAPE, SEEN_PLACE)

WHAT_COMPARED = ("where the like of each row was seen in the baselines named here; seen and not seen are not "
                 "judgements of a row, and the tool cannot check what a baseline's maker says")
BASELINE_LINE = "Baseline {n}: {path}, SHA-256 {sha}. Made from {sources} of Windows build {build}."
MAKER_SAYS = 'Its maker says, in words of its own that the tool has not checked: "{says}"'
CANNOT_CHECK = ("The tool cannot check what a baseline's maker says. A baseline made from a machine that already "
                "held unwanted code shows that code as seen.")
NOT_COMPARED_BUILD = ("Not compared: this baseline was made from Windows build {baseline}, and this capture is build "
                      "{capture}.")
CAPTURE_BUILD = "This capture's findings give {number} and {lab}."
CAPTURE_NUMBER, CAPTURE_NO_NUMBER = "nt_build_number {number}", "no nt_build_number that is a whole number"
CAPTURE_LAB, CAPTURE_NO_LAB = "nt_build_lab {lab}", "no nt_build_lab"
OFFSETS_COMPARED = ("Offsets were compared with {compared} of its {sources}: those whose kernel and "
                    "ntdll.dll are the ones in this capture. The findings give no version for other files, so even "
                    "there an offset can match in another version of a file.")
# A row that shows an offset is looked up by its place only in captures with this capture's kernel and ntdll.dll
# (_Index._row); with none, it is compared by its shape. The strict mend of round 6 said so, as N4 did in RISKS.
OFFSETS_NONE_SAME = ("Offsets were not compared: none of its captures has this capture's kernel and ntdll.dll. "
                     "A row that shows an offset was compared by its shape only; on the other rows, places inside "
                     "files were compared by file and by exported function name.")
OFFSETS_NO_IDENTITY = "Offsets were not compared: this capture's findings do not give the identity of {what}."
OF_ROWS = ("Of {rows}: {place} seen at the same place, {shape} seen with the same shape, {program} with a program "
           "of their name counted in a baseline capture but no row like them, {no_program} with a program of "
           "their name counted in no baseline capture, {changed} not matched because a name was changed before it "
           "was shown, {not_keyed} not matched because they have no key for a reason the comparison file names.")
NONE_COMPARED = "Of {rows}, none was compared: no baseline named here is of this capture's build."
# READ FIRST lists every row of ranks 1 to 3, whatever any baseline holds. Its heading is put together by
# read_first_heading from these parts, so that it reads right for no row, one row and many.
READ_FIRST = "READ FIRST: {rows} {carry} a signal or the findings' named match."
READ_FIRST_NONE = "READ FIRST: no row carries a signal or the findings' named match."
READ_FIRST_SPLIT = "{place} of them {was} seen at the same place in a baseline capture and {other} {were} not."
READ_FIRST_ONE_SEEN = "It was seen at the same place in a baseline capture."
READ_FIRST_ONE_NOT_SEEN = "It was not seen at the same place in any baseline capture."
READ_FIRST_ONE_NOT_COMPARED = "It was not compared: no baseline named here is of this capture's build."
READ_FIRST_NOT_COMPARED = "None was compared: no baseline named here is of this capture's build."
READ_FIRST_KEPT = "A baseline takes no row off this list."
READ_FIRST_ROW = "  {id}  {words}"
READ_FIRST_MORE = "  ... and {rows} more; every row is in the comparison file."
NOT_SEEN = ("NOT SEEN: {rows} {carry} no signal and {their} program had no row like {them} in any baseline "
            "capture.")
PROGRAM_NOT_SEEN_LINE = ("PROGRAM NOT SEEN: {programs} here {have} a name of which no program was counted in any "
                         "baseline capture{pids}.")
PIDS = ": {pids} {numbers}"
# Printed when any armed row with no signal, or any program, has no key (name_changed_for_showing or
# not_keyed): such rows are in neither NOT SEEN nor PROGRAM NOT SEEN, so they get a line of their own.
NO_KEY_LINE = ("NO KEY: {rows} {carry} no signal and {have} no key, so no baseline can match {them}. {programs} "
               "here {programs_have} no name that a baseline can match{pids}. The comparison file gives the reason "
               "for each.")
# One line per program: its rows that this capture holds more of, at the level of each row's answer, than any
# baseline capture held. The comparison file gives each row's here and most.
MORE = ("MORE: {program}: {rows} {are} at a place or of a shape that this capture holds more often than any "
        "baseline capture held: {place} counted at the place level, {shape} at the shape level. The comparison file "
        "gives each row's counts.")
PROGRAM_MORE = ("PROGRAM MORE: {here} here are named {program}; no baseline capture held more than {most} of that "
                "name that the tool counted.")
# Printed by compare every time, with the count of program lines that say "not_analysed".
NOT_EXAMINED_LINE = ("NOT EXAMINED: the tool did not examine {programs} here; {their} {lines} in the findings {say} "
                     "why. A baseline says nothing of {them}.")
NO_PROGRAM = "no program"
EVERY_ROW = "Every row is in {path}, in the order to read them. Nothing is left out."
SEEN_MEANS = ("Seen means a row of the same shape was in a capture its maker chose. It does not say what a row will "
              "do. A row placed on purpose can call a function that is also in a baseline.")
NO_BASELINE = "name a baseline with --baseline; none is used unless you name it."
# The words for one row's answer.
MATCH_WORDS = {
    SEEN_PLACE: "seen at the same place in {k} of {n}",
    "seen_same_shape_other_place": "seen with the same shape in {k} of {n}, at another place in the same file",
    "seen_same_shape_not_compared": "seen with the same shape in {k} of {n}; the place inside the file was not "
                                    "compared",
    "seen_same_shape_not_in_files": "seen with the same shape in {k} of {n}; not every function on this row lies "
                                    "in a file, so its place inside a file was not compared",
    # A row that shows no function at all: no callback, and nothing behind Windows' helper (_shows_no_callback).
    "seen_same_shape_no_callback_shown": "seen with the same shape in {k} of {n}; this row shows no callback, so "
                                         "there is no place inside a file to compare",
    PROGRAM_SEEN: "a program of its name was counted in {k} of {n}, with no row like this one",
    PROGRAM_NOT_SEEN: "no program of its name was counted in any baseline capture",
    NAME_CHANGED: "not matched: a name on this row was changed before it was shown",
    NOT_KEYED: "not matched: it has no key, because {reason}",
    NOT_COMPARED: "not compared: no baseline named here is of this capture's build",
}
# The words for each reason a row has no key (answer not_keyed). Each says only what the tool saw.
NO_KEY_WORDS = {
    ADDRESS_LIKE_TEXT: "a text on it reads as an address",
    ANGLE_BRACKET_IN_PATH: "a file path on it holds < or >",
    MALFORMED_PLACE: "a place on it is not in the form a key holds",
    RAW_TEXT_MISSING: "the findings keep no bytes as read for a name shown on it",
    RAW_TEXT_UNREADABLE: "the bytes the findings keep for a name shown on it do not read as text",
    TEXT_NOT_PLAIN: "a text on it is not one line of plain text",
    TEXT_TOO_LONG: "a text on it is longer than %d characters" % MAX_TEXT,
}
MORE_SUFFIX = "; this capture holds {here} like it, and no baseline capture held more than {most}"
# Ends a row's words whenever more than one baseline is named and one of them gave the answer: the number the
# screen's own list gives it. A row that was not compared names no baseline.
FROM_BASELINE = "; this answer is from baseline {n}"
# Printed when some, not all, of the baselines named are of the capture's build (compare then exits 0).
PART_COMPARED = "Compared with {used} of the {named} baselines named. {unused}"
ONE_NOT_COMPARED = ("Baseline {numbers} was not compared: its Windows build is not this capture's, and no answer "
                    "here is from it.")
SOME_NOT_COMPARED = ("Baselines {numbers} were not compared: their Windows builds are not this capture's, and no "
                     "answer here is from them.")
NOT_EXAMINED_RISK = ("A program the tool did not examine is in no baseline, and a baseline says nothing of such a "
                     "program in a capture.")
# Printed at the end of compare and by show. What a baseline cannot do, said every time.
RISKS = (
    "A baseline holds what was seen on the machines its maker chose. The tool cannot check what its maker says "
    "about them.",
    "Seen does not say what a row will do. A row placed on purpose can call a function that is also in a baseline, "
    "from a program with a Windows name.",
    "Not seen says only that no baseline capture of this build had a row of that shape. Software the baseline "
    "machines did not run, and anything that starts later, shows as not seen.",
    "A baseline fits one Windows build: nt_build_number where the findings give it, else the leading digits of "
    "nt_build_lab. Both values are shown; nothing more is said about which Windows release a number stands for.",
    "Offsets are compared only when the kernel and ntdll.dll are the same. The findings give no version for other "
    "files, so even then an offset can match in another version of a file. Where the kernel or ntdll.dll of a "
    "capture is not that of a baseline capture, a place with an offset is compared by its shape only; a place at "
    "an exported function's name is still compared by that name, but a row that also shows a place with an "
    "offset is compared by its shape only.",
    "A program is matched by its name only. A file replaced at Windows' own path matches by path and offset.",
    NOT_EXAMINED_RISK,
    # True of all three kinds of signals.NO_FILE: for mapped_no_file_name and not_listed no file name was read,
    # which is not the same as no file.
    "Where a function lies in memory for which no file name was read, a baseline cannot say where it lies: such a "
    "row is compared by its shape only.",
    "A row with no key is never matched: one with a name changed before it was shown, and one with a text that "
    "could not be put in a key.",
    "How well this works on machines in daily use has not been measured.",
)


def read_first_heading(rows, place, used):
    """The heading of READ FIRST: how many rows carry a signal or the findings' named match, how many of them a
    baseline capture held at the same place, and that no baseline takes a row off the list.

    rows    the rows of ranks 1 to 3
    place   how many of them were seen at the same place
    used    False when no baseline named is of the capture's build
    """
    if rows == 0:
        return READ_FIRST_NONE + " " + READ_FIRST_KEPT
    parts = [READ_FIRST.format(rows=counted(rows, "row"), carry="carries" if rows == 1 else "carry")]
    if not used:
        parts.append(READ_FIRST_ONE_NOT_COMPARED if rows == 1 else READ_FIRST_NOT_COMPARED)
    elif rows == 1:
        parts.append(READ_FIRST_ONE_SEEN if place else READ_FIRST_ONE_NOT_SEEN)
    else:
        parts.append(READ_FIRST_SPLIT.format(place=place, was=_was(place), other=rows - place,
                                             were=_was(rows - place)))
    return " ".join(parts + [READ_FIRST_KEPT])


def not_examined_line(programs):
    """The line compare prints every time: how many programs the tool did not examine, and that a baseline says
    nothing of them."""
    return NOT_EXAMINED_LINE.format(programs=counted(programs, "program"), their=_verb(programs, "its", "their"),
                                    lines=_verb(programs, "line", "lines"), say=_verb(programs, "says", "say"),
                                    them=_verb(programs, "it", "them"))


def _pids_words(pids):
    """": pid 7" or ": pids 7, 9" for at most MAX_PIDS_SHOWN program numbers; the empty text for none."""
    if not pids:
        return ""
    shown = pids[:MAX_PIDS_SHOWN]
    return PIDS.format(pids=_verb(len(shown), "pid", "pids"), numbers=", ".join(str(pid) for pid in shown))


def no_key_line(rows, programs, pids):
    """The NO KEY line: how many armed rows with no signal, and how many programs, have no key.

    rows      armed rows of rank 4 whose answer is name_changed_for_showing or not_keyed
    programs  program lines with one of those two answers
    pids      their program numbers, in order (at most MAX_PIDS_SHOWN are printed)
    """
    return NO_KEY_LINE.format(rows=counted(rows, "armed row"), carry=_verb(rows, "carries", "carry"),
                              have=_verb(rows, "has", "have"), them=_verb(rows, "it", "them"),
                              programs=counted(programs, "program"), programs_have=_verb(programs, "has", "have"),
                              pids=_pids_words(pids))


def match_words(answer, k, n, why=None, here=0, most=0, more=False, baseline_n=None):
    """The words for one row's answer on the screen.

    baseline_n  the number of the baseline that gave the answer, given when more than one baseline is named

    why   for seen_same_shape, which of four it is: "other_place" (the place inside the file was
          compared, and the row's place was in no capture it was compared with), "not_compared" (no capture
          with this capture's kernel and ntdll.dll held the row's place, or there was none to compare with),
          "not_in_files" (the row shows a function, and not every function it shows lies in a file), or
          "no_callback_shown" (the row shows no function at all: _shows_no_callback); for not_keyed, the
          reason word (NO_KEY_REASONS)
    """
    if answer == SEEN_SHAPE:
        answer = "seen_same_shape_" + why
    if answer == NOT_KEYED:
        words = MATCH_WORDS[NOT_KEYED].format(reason=NO_KEY_WORDS[why])
    else:
        words = MATCH_WORDS[answer].format(k=k, n=counted(n, "baseline capture"))
    words += MORE_SUFFIX.format(here=counted(here, "row"), most=most) if more else ""
    return words + (FROM_BASELINE.format(n=baseline_n) if baseline_n is not None else "")


def _numbers_words(numbers):
    """Baseline numbers as words: "2", "1 and 3", "1, 2 and 4"."""
    numbers = [str(number) for number in numbers]
    return numbers[0] if len(numbers) == 1 else ", ".join(numbers[:-1]) + " and " + numbers[-1]


def part_compared_line(indexes):
    """The line said when some, not all, baselines named are of the capture's build; None otherwise."""
    unused = [index.n for index in indexes if not index.used]
    if not unused or len(unused) == len(indexes):
        return None
    words = (ONE_NOT_COMPARED if len(unused) == 1 else SOME_NOT_COMPARED).format(numbers=_numbers_words(unused))
    return PART_COMPARED.format(used=len(indexes) - len(unused), named=len(indexes), unused=words)


def _has_offset(key):
    return any(place is not None and place.get("offset") is not None for place in (key["callback"], key["behind"]))


def _in_files(key):
    """True when the key shows a callback and every function it shows lies in a file. Only then can a row be
    seen at the same place. False for a row that shows no callback."""
    return key["callback"]["where"] == "file" and (key["behind"] is None or key["behind"]["where"] == "file")


def _shows_no_callback(key):
    """True when the row shows no function at all: its callback is NO_CALLBACK and nothing is behind Windows'
    helper. The judge writes a function behind the helper only on a row that shows a callback, but a key can
    hold callback "none" with a function behind (anyone can write a findings file): that row shows a function,
    so it is not one of these, and its shape_reason stays not_in_files.

    Measured in the lab on 2026-12-02 (orders a47 and a48, lab machines only): on 24 quiet boots of four
    Windows builds, 16,274 of 34,582 rows were such rows, and only 13 showed a function outside a file."""
    return key["callback"]["where"] == NO_CALLBACK and key["behind"] is None


def _program_part(key):
    return key_text({"program": key["program"], "kernel_program": key["kernel_program"]})


class _Looked:
    """One baseline's answer for one row or program."""

    def __init__(self, n, answer, k=0, of=0, most=0, why=None, offsets=None):
        self.n, self.answer, self.k, self.of, self.most, self.why = n, answer, k, of, most, why
        self.offsets = offsets              # for a row: compared, not_compared or no_offset, in this baseline

    def rank(self):
        return WEAKEST_FIRST.index(self.answer), self.k, -self.n


class _Index:
    """One baseline, ready for rows to be looked up in it."""

    def __init__(self, n, path, found, capture):
        self.n, self.path, self.found = n, path, found
        self.used = found.build == capture.build
        self.numbers = [source["n"] for source in found.sources]
        both = capture.kernel is not None and capture.ntdll is not None
        self.same_files = {source["n"] for source in found.sources
                           if both and source["kernel"] == capture.kernel and source["ntdll"] == capture.ntdll}
        self.shapes = {}
        for key, counts in found.keys.values():
            into = self.shapes.setdefault(key_text(shape_of(key)), {})
            for number, count in counts.items():
                into[number] = into.get(number, 0) + count

    def offsets(self, key):
        """Whether this baseline compared the offsets of a row: compared, not_compared or no_offset."""
        if key is None:
            return "not_compared"
        if not _has_offset(key):
            return "no_offset"
        return "compared" if self.used and self.same_files else "not_compared"

    def row(self, key, text, shape, no_key=None):
        """This baseline's answer for one row, with whether it compared the row's offsets. no_key is why the
        row has no key (NAME_CHANGED or a NO_KEY_REASONS word) when key is None."""
        looked = self._row(key, text, shape, no_key)
        looked.offsets = self.offsets(key)
        return looked

    def _row(self, key, text, shape, no_key):
        everyone = len(self.numbers)
        if not self.used:
            return _Looked(self.n, NOT_COMPARED)
        if key is None:
            return _Looked(self.n, NAME_CHANGED if no_key == NAME_CHANGED else NOT_KEYED, 0, everyone, why=no_key)
        has_offset, in_files = _has_offset(key), _in_files(key)
        # A place with an offset is looked up only in captures with this capture's kernel and ntdll.dll.
        eligible = self.same_files if has_offset else set(self.numbers)
        if in_files:
            counts = [count for number, count in self.found.keys.get(text, (None, {}))[1].items()
                      if number in eligible]
            if counts:
                return _Looked(self.n, SEEN_PLACE, len(counts), len(eligible), max(counts))
        counts = self.shapes.get(shape)
        if counts:
            # "at another place" only when the place was compared and no capture at all held it. A row that
            # shows no function has no place to compare: it is told apart from one with a function in no file.
            why = ("no_callback_shown" if _shows_no_callback(key) else
                   "not_in_files" if not in_files else
                   "not_compared" if has_offset and (not self.same_files or text in self.found.keys) else
                   "other_place")
            return _Looked(self.n, SEEN_SHAPE, len(counts), everyone, max(counts.values()), why)
        return self.program(_program_part(key))

    def program(self, text):
        if not self.used:
            return _Looked(self.n, NOT_COMPARED)
        counts = self.found.programs.get(text, (None, {}))[1]
        if counts:
            return _Looked(self.n, PROGRAM_SEEN, len(counts), len(self.numbers), max(counts.values()))
        return _Looked(self.n, PROGRAM_NOT_SEEN, 0, len(self.numbers), 0)


def _best(looked):
    """The most matched answer over all baselines, and the largest count any baseline capture held at that level."""
    best = max(looked, key=_Looked.rank)
    most = max(one.most for one in looked if one.answer == best.answer)
    return best, most


def _rank(row, answer, more):
    """1 the findings call it suspicious; 2 it has a signal and was not seen at the same place; 3 it has a signal
    and was; 4 armed, no signal, no row like it seen; 5 armed, no signal, seen with the same shape or more often
    than seen; 6 every other row. Ranks 1 to 3 are exactly the rows with a signal or marked suspicious."""
    if row["suspicious"]:
        return 1
    if row["signals"]:
        return 3 if answer == SEEN_PLACE else 2
    if row["status"] in ARMED and answer in (PROGRAM_SEEN, PROGRAM_NOT_SEEN, NAME_CHANGED, NOT_KEYED, NOT_COMPARED):
        return 4
    if row["status"] in ARMED and (answer == SEEN_SHAPE or more):
        return 5
    return 6


def _row_order(rank, place, answer, k, row_id):
    """Where a row stands in the comparison file: by rank; then by its place in the findings' read_first_order
    (rows not in it after those that are); then by answer, the least matched first; then fewer captures; then
    id."""
    return rank, place, WEAKEST_FIRST.index(answer), k, row_id


def says_shown(found):
    """A baseline's maker's words as the screen prints them, cleaned and bounded: the comparison file holds
    these very words, so that "tpwaits note --comparison" prints the screen's line."""
    return report.clean(found.header["says"], MAX_SAYS)


def _baseline_lines(index, capture):
    """What the screen says about one baseline before the rows: what it is, and what could be compared."""
    found = index.found
    lines = [BASELINE_LINE.format(n=index.n, path=_file_words(index.path, MAX_TEXT), sha=found.sha256,
                                  sources=counted(len(found.sources), "capture"), build=found.build),
             MAKER_SAYS.format(says=says_shown(found))]
    if not index.used:
        number = (CAPTURE_NO_NUMBER if capture.nt_build_number is None
                  else CAPTURE_NUMBER.format(number=capture.nt_build_number))
        lab = (CAPTURE_NO_LAB if capture.nt_build_lab is None
               else CAPTURE_LAB.format(lab=json.dumps(capture.nt_build_lab)))
        return lines + [NOT_COMPARED_BUILD.format(baseline=found.build, capture=capture.build),
                        CAPTURE_BUILD.format(number=number, lab=lab)]
    missing = [what for what, part in (("kernel", capture.kernel), ("ntdll.dll", capture.ntdll)) if part is None]
    if missing:
        return lines + [OFFSETS_NO_IDENTITY.format(what=" and ".join(missing))]
    if index.same_files:
        return lines + [OFFSETS_COMPARED.format(compared=len(index.same_files),
                                                sources=counted(len(found.sources), "capture"))]
    return lines + [OFFSETS_NONE_SAME]


def _need_room(total):
    if total > MAX_COMPARE_BYTES:
        raise Refused("the baselines named hold more than %d bytes in all, the most one compare reads (limit)"
                      % MAX_COMPARE_BYTES)


def compare(findings_path, baseline_paths, out, top=TOP):
    """(exit code, screen lines) for compare. Raises Refused in one line."""
    if not baseline_paths:
        raise Refused(NO_BASELINE)
    if len(baseline_paths) > MAX_BASELINES:
        raise Refused("at most %d baselines are compared at once (limit)" % MAX_BASELINES)
    if not _whole_number(top, 0, MAX_TOP):
        raise Refused("--top takes a whole number from 0 to %d" % MAX_TOP)
    if os.path.lexists(out):
        raise Refused("%s already exists; give a file that does not exist yet" % _file_words(out))
    capture = Findings(findings_path)
    for row in capture.rows:
        if not (isinstance(row.get("id"), str) and ROW_ID.fullmatch(row["id"])):
            raise Refused("%s: a row id is not in the shape the tool writes" % _file_words(findings_path))
    total = 0
    for path in baseline_paths:                 # sizes first, so nothing is read when the sum is too large
        try:
            total += os.stat(path).st_size
        except OSError:
            pass                                # reading it below says why, with its number
    _need_room(total)
    indexes, seen, total = [], {}, 0
    for number, path in enumerate(baseline_paths, 1):
        try:
            data = _read_bounded(path, MAX_FILE_BYTES, "baseline file")
            total += len(data)
            _need_room(total)
            found = parse_baseline(data)
        except Fault as fault:
            raise Refused("baseline %d (%s) is not whole or not in order: %s" % (number, _file_words(path), fault))
        except Refused as refused:
            raise Refused("baseline %d: %s" % (number, refused))
        del data
        if found.sha256 in seen:
            raise Refused("baseline %d (%s) is the same file as baseline %d; name each baseline once"
                          % (number, _file_words(path), seen[found.sha256]))
        seen[found.sha256] = number
        indexes.append(_Index(number, path, found, capture))
    used = any(index.used for index in indexes)

    # Each row, keyed once; how many rows of this capture share its key and its shape.
    rows_keyed, here_place, here_shape = [], {}, {}
    for row in capture.rows:
        key, folds, no_key = keyed(row)
        text = key_text(key) if key else None
        shape = key_text(shape_of(key)) if key else None
        rows_keyed.append((row, key, folds, text, shape, no_key))
        if key:
            here_place[text] = here_place.get(text, 0) + 1
            here_shape[shape] = here_shape.get(shape, 0) + 1
    order = {row_id: place for place, row_id in enumerate(capture.header["read_first_order"])}

    answered = []
    for row, key, folds, text, shape, no_key in rows_keyed:
        looked = [index.row(key, text, shape, no_key) for index in indexes]
        best, most = _best(looked)
        here = (here_shape[shape] if best.answer == SEEN_SHAPE else here_place[text] if key else 1)
        seen_row = best.answer in (SEEN_PLACE, SEEN_SHAPE)
        more = seen_row and here > most
        offsets = best.offsets                  # those of the baseline that gave the row its answer
        rank = _rank(row, best.answer, more)
        record = {"record": "row", "id": row["id"], "rank": rank, "answer": best.answer, "offsets": offsets,
                  "no_key_reason": no_key if best.answer == NOT_KEYED else None,
                  # Which of compare's four wordings of seen_same_shape the row got (match_words' why).
                  "shape_reason": best.why if best.answer == SEEN_SHAPE else None, "folded": folds, "in": best.k,
                  "of": best.of,
                  "by_baseline": {str(one.n): {"answer": one.answer, "in": one.k, "of": one.of,
                                               "offsets": one.offsets} for one in looked},
                  "here": here, "most": most if seen_row else 0, "more_than_seen": more,
                  "signals": sorted({item["signal"] for item in row["signals"]}),
                  "suspicious": bool(row["suspicious"]), "armed": row["status"] in ARMED}
        # A not_compared answer comes from no baseline (none named is of this build), so it names none.
        named = len(indexes) > 1 and best.answer != NOT_COMPARED
        words = match_words(best.answer, best.k, best.of, best.why, here, most, more, best.n if named else None)
        sort = _row_order(rank, order.get(row["id"], len(order)), best.answer, best.k, row["id"])
        answered.append((sort, record, words, row))
    answered.sort(key=lambda item: item[0])

    # Programs the tool did not examine (statement "not_analysed") get their own answer, and are left out of
    # every count of names here: a baseline holds no such program, so it can say nothing of them.
    readings = NameReadings(capture)
    program_texts, programs_here = [], {}
    for program in capture.programs:
        fault = None if program["statement"] == NOT_ANALYSED else readings.fault(program)
        if program["statement"] == NOT_ANALYSED:
            text = NOT_EXAMINED
        elif not fault:
            text = key_text(program_key(program.get("name"), program["pid"]))
            programs_here[text] = programs_here.get(text, 0) + 1
        else:
            text = None
        program_texts.append((text, fault))
    program_records, program_more = [], {}
    for program, (text, fault) in sorted(zip(capture.programs, program_texts), key=lambda item: item[0]["pid"]):
        if text == NOT_EXAMINED:
            best, most = _Looked(0, NOT_EXAMINED), 0
        elif text is None:
            answer = NOT_COMPARED if not used else NAME_CHANGED if fault == NAME_CHANGED else NOT_KEYED
            best, most = _Looked(0, answer), 0
        else:
            best, most = _best([index.program(text) for index in indexes])
        more = best.answer == PROGRAM_SEEN and programs_here[text] > most
        if more:
            program_more.setdefault(text, (programs_here[text], most, program.get("name")))
        program_records.append({"record": "program", "pid": program["pid"], "answer": best.answer, "in": best.k,
                                "of": best.of, "more_than_seen": more,
                                "no_key_reason": fault if best.answer == NOT_KEYED else None})

    rows = [item[1] for item in answered]
    counts = {answer: sum(1 for row in rows if row["answer"] == answer) for answer in WEAKEST_FIRST}
    header = {"record": "compared", "format": FORMAT, "tool": TOOL, "findings_sha256": capture.sha256,
              "build": capture.build,
              "baselines": [{"n": index.n, "sha256": index.found.sha256,
                             "says_sha256": hashlib.sha256(index.found.header["says"].encode("ascii")).hexdigest(),
                             "says_shown": says_shown(index.found),
                             "build": index.found.build, "sources": len(index.found.sources),
                             "same_files": len(index.same_files), "used": index.used} for index in indexes],
              "answers": counts, "ranks": {str(rank): sum(1 for row in rows if row["rank"] == rank)
                                           for rank in range(1, 7)},
              "program_answers": {answer: sum(1 for one in program_records if one["answer"] == answer)
                                  for answer in PROGRAM_ANSWERS},
              "what": WHAT_COMPARED}
    _write_new(out, to_bytes(with_end([header] + rows + program_records)))
    return (0 if used else 3), _compare_screen(capture, indexes, answered, program_records, program_more, counts,
                                               used, out, top)


def _more_lines(answered):
    """The MORE lines: one per program, in the order its first such row is read, counting its rows whose
    more_than_seen is set at the place level and at the shape level apart."""
    by_program = {}
    for _, record, _, row in answered:
        if record["more_than_seen"]:
            program = key_text(program_key(_field(row, "process.name"), _field(row, "process.pid")))
            name = _field(row, "process.name")
            counts = by_program.setdefault(program, {"name": name, SEEN_PLACE: 0, SEEN_SHAPE: 0})
            counts[record["answer"]] += 1
    lines = []
    for counts in by_program.values():
        rows = counts[SEEN_PLACE] + counts[SEEN_SHAPE]
        lines.append(MORE.format(program=_one_line(counts["name"]) if counts["name"] else NO_PROGRAM,
                                 rows=counted(rows, "row"), are=_verb(rows, "is", "are"), place=counts[SEEN_PLACE],
                                 shape=counts[SEEN_SHAPE]))
    return lines


def _compare_screen(capture, indexes, answered, program_records, program_more, counts, used, out, top):
    """The screen of compare, in the order design/BASELINE.md gives."""
    lines = []
    for index in indexes:
        lines += _baseline_lines(index, capture)
    part = part_compared_line(indexes)
    lines += [part] if part else []
    lines.append(CANNOT_CHECK)
    rows = len(answered)
    if not used:
        lines.append(NONE_COMPARED.format(rows=counted(rows, "row")))
    else:
        lines.append(OF_ROWS.format(rows=counted(rows, "row"), place=counts[SEEN_PLACE], shape=counts[SEEN_SHAPE],
                                    program=counts[PROGRAM_SEEN], no_program=counts[PROGRAM_NOT_SEEN],
                                    changed=counts[NAME_CHANGED], not_keyed=counts[NOT_KEYED]))
    # Every row of ranks 1 to 3, in the findings' own read_first_order and then by row id: nothing a baseline
    # says decides which rows are printed before "... and N more", or their order. A baseline changes only the
    # words beside a row. (In the comparison file a baseline can move a row between ranks 2 and 3.)
    order = {row_id: place for place, row_id in enumerate(capture.header["read_first_order"])}
    first = sorted(((record, words) for _, record, words, _ in answered if record["rank"] <= 3),
                   key=lambda item: (order.get(item[0]["id"], len(order)), item[0]["id"]))
    place = sum(1 for record, _ in first if record["answer"] == SEEN_PLACE)
    lines.append(read_first_heading(len(first), place, used))
    lines += [READ_FIRST_ROW.format(id=record["id"], words=words) for record, words in first[:top]]
    if len(first) > top:
        lines.append(READ_FIRST_MORE.format(rows=len(first) - top))
    if used:
        not_seen = sum(1 for _, record, _, _ in answered if record["rank"] == 4
                       and record["answer"] in (PROGRAM_SEEN, PROGRAM_NOT_SEEN))
        lines.append(NOT_SEEN.format(rows=counted(not_seen, "armed row"), carry=_verb(not_seen, "carries", "carry"),
                                     their=_verb(not_seen, "its", "their"), them=_verb(not_seen, "it", "them")))
        absent = [record["pid"] for record in program_records if record["answer"] == PROGRAM_NOT_SEEN]
        lines.append(PROGRAM_NOT_SEEN_LINE.format(programs=counted(len(absent), "program"),
                                                  have=_verb(len(absent), "has", "have"), pids=_pids_words(absent)))
        no_key = (NAME_CHANGED, NOT_KEYED)
        rows_no_key = sum(1 for _, record, _, _ in answered if record["rank"] == 4 and record["answer"] in no_key)
        programs_no_key = [record["pid"] for record in program_records if record["answer"] in no_key]
        if rows_no_key or programs_no_key:
            lines.append(no_key_line(rows_no_key, len(programs_no_key), programs_no_key))
        lines += _more_lines(answered)
        for text in sorted(program_more):
            here, most, name = program_more[text]
            lines.append(PROGRAM_MORE.format(here=counted(here, "program"), most=counted(most, "program"),
                                             program=_one_line(name) if name else NO_PROGRAM))
    lines.append(not_examined_line(sum(1 for one in program_records if one["answer"] == NOT_EXAMINED)))
    lines.append(EVERY_ROW.format(path=_file_words(out, MAX_TEXT)))
    lines.append(SEEN_MEANS)
    return lines + list(RISKS)


# ==== show and diff: the audit =====================================================================================

SHOW_HEAD = ("Baseline {path}, SHA-256 {sha}: {sources} of Windows build {build}, made by {tool}, key rules "
             "{rules}, file format {format}.")
SHOW_SOURCES = ("Its captures, as their findings give them. The findings files are not in the baseline, only their "
                "SHA-256:")
SHOW_SOURCE = ("  {n}  findings {sha}  nt_build_number {number}  nt_build_lab {lab}  kernel {kernel}  ntdll.dll "
               "{ntdll}  taken {taken}  layout {evidence}  callback position {position}  exit {exit}  rows {rows}  "
               "left out {left}  programs {programs}  programs not examined {not_examined}  rows with no key "
               "{no_key}  signal rows {signals}  rows with the findings' named match {matched}")
SHOW_BUILD_NOTE = ("The build of each capture is its nt_build_number where the findings give one, else the leading "
                   "digits of its nt_build_lab. Both are shown above, and nothing more is said about them.")
SHOW_LEFT_OUT = "Left out by its maker: {rows} of programs named {name}."
SHOW_NOTHING_LEFT_OUT = "Nothing was left out by name."
LEAVE_OUT_LIMIT = ("Leaving out works by program name only: it takes every program of that name with it, Windows' "
                   "own included, and rows that a left-out program caused in other programs stay in.")
SHOW_SIGNALS = ("Rows of its captures that carry a signal: {rows}. The list above gives the count per capture. "
                "Read such rows in each capture's findings.")
SHOW_LEVELS = "It holds {places} at the place level, {shapes} at the shape level, and {programs}."
SHOW_PROGRAMS = "PROGRAMS:"
SHOW_PROGRAM = "  program {name}{kernel}: in {k} of {n}"
SHOW_KERNEL_PROGRAM = " (program 4, Windows' own kernel program)"
SHOW_NO_NAME = "with no name"
SHOW_PATHS = "PATHS:"
SHOW_PATH = "  path {path}: in {k} of {n}"
SHOW_FUNCTIONS = "FUNCTIONS:"
SHOW_FUNCTION = "  function {function} in {path}: in {k} of {n}"
SHOW_RARE = "IN ONE CAPTURE ONLY: {keys} {were} in one of its {sources} and in no other."
SHOW_RARE_KEY = "  in 1 of {n}: {key}"
MAX_KEY_SHOWN = 2000        # the longest key text show and diff print on one line


def _key_shown(key):
    """A key as show and diff print it: the JSON the file holds it as (sorted keys, the tool's spacing, every
    character outside printable ASCII written as an escape), so a reader can find it in the file. A key longer
    than MAX_KEY_SHOWN is cut, and says how many characters were left out."""
    text = json.dumps(key, sort_keys=True)
    return text if len(text) <= MAX_KEY_SHOWN else "%s... [%d more]" % (text[:MAX_KEY_SHOWN], len(text) - MAX_KEY_SHOWN)

DIFF_OTHER_BUILD = "Not compared: baseline A was made from Windows build {a}, and baseline B from build {b}."
DIFF_OFFSETS_COMPARED = ("Offsets were compared between the {a} of A and the {b} of B that share a kernel and "
                         "ntdll.dll. A row shape with an offset that its side holds in one of those captures was "
                         "compared at the place level over those captures only. One that its side holds only in "
                         "other captures is listed under PLACE NOT COMPARED, and its shape was compared over all "
                         "captures. Every other row shape was compared over all captures.")
DIFF_OFFSETS_NOT_COMPARED = ("Offsets were not compared: no capture of A shares its kernel and ntdll.dll with a "
                             "capture of B. Every row shape with an offset is listed under PLACE NOT COMPARED, and "
                             "its shape was compared over all captures. Every other row shape was compared over all "
                             "captures.")
ONLY_IN = "ONLY IN {side}: {keys}."
COUNTS_DIFFER = "COUNTS DIFFER: {keys} {are} in both, with counts per capture outside the other's range."
DIFF_ITEM = ("  {level} {key}  in {ak} of {an} in A; in {bk} of {bn} in B; per capture {aleast} to {amost} in A, "
             "{bleast} to {bmost} in B")
DIFF_MORE = "  ... and {keys} more; give --out to keep every one."
DIFF_PLACE_NOT_COMPARED = ("PLACE NOT COMPARED: {a} of A and {b} of B, with an offset that their side holds only in "
                           "captures whose kernel and ntdll.dll no capture of the other side has. The shape of each "
                           "was compared above; its place inside the file could not be.")
DIFF_PLACE_ITEM = "  {side} {key}  in {k} of {captures} of {side}"
DIFF_WRITTEN = "Every row shape that differs is in {path}."
DIFF_LIMIT = ("This diff shows only whether two baselines hold the same row shapes. It cannot show that the machines "
              "behind either were as their makers say.")
SIDES = ("only_in_a", "only_in_b", "counts_differ")
NOT_COMPARED_SIDES = ("place_not_compared_a", "place_not_compared_b")


def _show_number(value):
    return NOT_GIVEN if value is None else value


def show(path, sha=None, programs=False, paths=False, functions=False, rare=False):
    """(exit code, screen lines) for show: check first, then what the baseline holds and what it came from."""
    code, lines, found = _check(path, sha)
    if code:
        return code, lines
    head, everyone = found.header, len(found.sources)
    captures = counted(everyone, "capture")
    lines = lines + [SHOW_HEAD.format(path=_file_words(path, MAX_TEXT), sha=found.sha256, sources=captures,
                                           build=found.build, tool=_one_line(head["tool"], MAX_TEXT),
                                           rules=head["key_rules"], format=head["format"]),
                          MAKER_SAYS.format(says=report.clean(head["says"], MAX_SAYS)), SHOW_SOURCES]
    for source in found.sources:
        lab = source["nt_build_lab"]
        lines.append(SHOW_SOURCE.format(
            n=source["n"], sha=source["findings_sha256"],
            number=NO_WHOLE_NUMBER if source["nt_build_number"] is None else source["nt_build_number"],
            lab=NOT_GIVEN if lab is None else json.dumps(report.clean(lab, MAX_TEXT)),
            kernel=_identity_words(source["kernel"]), ntdll=_identity_words(source["ntdll"]),
            taken=source["capture_taken"], evidence=source["layout_evidence"],
            position=_show_number(source["callback_position"]), exit=source["exit_code"], rows=source["rows"],
            left=source["rows_left_out"], programs=source["programs"],
            not_examined=source["programs_not_examined"], no_key=source["rows_with_no_key"],
            signals=source["signal_rows"], matched=source["named_match_rows"]))
    lines.append(SHOW_BUILD_NOTE)
    lines += [SHOW_LEFT_OUT.format(rows=counted(entry["rows"], "row"), name=report.clean(entry["name"], MAX_TEXT))
              for entry in head["left_out"]] or [SHOW_NOTHING_LEFT_OUT]
    lines.append(LEAVE_OUT_LIMIT)
    signal_rows = sum(source["signal_rows"] for source in found.sources)
    if signal_rows:
        lines.append(SHOW_SIGNALS.format(rows=signal_rows))
    shapes = {key_text(shape_of(key)) for key, _ in found.keys.values()}
    lines.append(SHOW_LEVELS.format(places=counted(len(found.keys), "row shape"), shapes=len(shapes),
                                    programs=counted(len(found.programs), "program name")))
    if programs:
        lines.append(SHOW_PROGRAMS)
        for pkey, counts in found.programs.values():
            name = SHOW_NO_NAME if pkey["program"] is None else report.clean(pkey["program"], MAX_TEXT)
            lines.append(SHOW_PROGRAM.format(name=name, kernel=SHOW_KERNEL_PROGRAM if pkey["kernel_program"] else "",
                                             k=len(counts), n=captures))
    if paths or functions:
        by_path, by_function = {}, {}
        for key, counts in found.keys.values():
            for place in (key["callback"], key["behind"]):
                if place is None or place["where"] != "file":
                    continue
                by_path.setdefault(place["file"], set()).update(counts)
                if place["function"] is not None:
                    by_function.setdefault((place["function"], place["file"]), set()).update(counts)
        if paths:
            lines.append(SHOW_PATHS)
            lines += [SHOW_PATH.format(path=report.clean(name, MAX_TEXT), k=len(held), n=captures)
                      for name, held in sorted(by_path.items())]
        if functions:
            lines.append(SHOW_FUNCTIONS)
            lines += [SHOW_FUNCTION.format(function=report.clean(function, MAX_TEXT),
                                           path=report.clean(name, MAX_TEXT), k=len(held), n=captures)
                      for (function, name), held in sorted(by_function.items())]
    if rare:
        once = [text for text, (_, counts) in found.keys.items() if len(counts) == 1]
        lines.append(SHOW_RARE.format(keys=counted(len(once), "row shape"), were=_was(len(once)), sources=captures))
        lines += [SHOW_RARE_KEY.format(n=captures, key=_key_shown(found.keys[text][0])) for text in sorted(once)]
    return 0, lines + list(RISKS)


def _identities(found):
    """The (kernel, ntdll) identity text of each source with both given, by source number."""
    return {source["n"]: key_text([source["kernel"], source["ntdll"]]) for source in found.sources
            if source["kernel"] is not None and source["ntdll"] is not None}


def _side(found, numbers, texts):
    """Counts per source of one item over the given sources: {source: count}. texts are the key texts it covers:
    one key at the place level, every key of that shape at the shape level."""
    counts = {}
    for text in texts:
        for number, count in found.keys[text][1].items():
            if number in numbers:
                counts[number] = counts.get(number, 0) + count
    return counts


def _range(counts, numbers):
    """in, of, least and most of a row shape's counts over the given sources (least is 0 when one lacks it)."""
    held = len(counts)
    return {"in": held, "of": len(numbers), "least": min(counts.values()) if held == len(numbers) and held else 0,
            "most": max(counts.values()) if held else 0}


def diff(path_a, path_b, out=None, top=TOP):
    """(exit code, screen lines) for diff A B: the row shapes only in A, only in B, and in both with counts per
    capture outside the other's range."""
    if not _whole_number(top, 0, MAX_TOP):
        raise Refused("--top takes a whole number from 0 to %d" % MAX_TOP)
    if out is not None and os.path.lexists(out):
        raise Refused("%s already exists; give a file that does not exist yet" % _file_words(out))
    found = []
    for side, path in (("A", path_a), ("B", path_b)):
        data = _read_bounded(path, MAX_FILE_BYTES, "baseline file")
        if found and hashlib.sha256(data).hexdigest() == found[0].sha256:
            found.append(found[0])              # the same bytes as A: parsed once
            continue
        try:
            found.append(parse_baseline(data))
        except Fault as fault:
            raise Refused("baseline %s (%s) is not whole or not in order: %s" % (side, _file_words(path), fault))
        del data
    a, b = found
    lines = []
    for side, path, one in (("A", path_a, a), ("B", path_b, b)):
        lines += [BASELINE_LINE.format(n=side, path=_file_words(path, MAX_TEXT), sha=one.sha256,
                                       sources=counted(len(one.sources), "capture"), build=one.build),
                  MAKER_SAYS.format(says=report.clean(one.header["says"], MAX_SAYS))]
    if a.build != b.build:
        return 3, lines + [DIFF_OTHER_BUILD.format(a=a.build, b=b.build), DIFF_LIMIT]

    ids_a, ids_b = _identities(a), _identities(b)
    # A capture is shared when its kernel and ntdll.dll are those of some capture of the other side.
    common_a = {number for number, text in ids_a.items() if text in set(ids_b.values())}
    common_b = {number for number, text in ids_b.items() if text in set(ids_a.values())}
    all_a, all_b = {s["n"] for s in a.sources}, {s["n"] for s in b.sources}
    lines.append(DIFF_OFFSETS_COMPARED.format(a=counted(len(common_a), "capture"),
                                              b=counted(len(common_b), "capture"))
                 if common_a else DIFF_OFFSETS_NOT_COMPARED)
    # Every key of either side lands somewhere:
    #  - a key with no offset: one item at the place level, over all captures of both sides;
    #  - a key with an offset that a shared capture of its own side holds: one item at the place level, over
    #    the shared captures of both sides;
    #  - a key with an offset that its side holds only in captures that are not shared: its place cannot be
    #    compared, so it is listed under PLACE NOT COMPARED, and its shape becomes one item at the shape level,
    #    over all captures of both sides.
    items, shapes = {}, ({}, {})
    not_compared = {side: [] for side in NOT_COMPARED_SIDES}
    for one, by_shape, common, all_numbers, side in ((a, shapes[0], common_a, all_a, NOT_COMPARED_SIDES[0]),
                                                     (b, shapes[1], common_b, all_b, NOT_COMPARED_SIDES[1])):
        for text, (key, counts) in one.keys.items():
            by_shape.setdefault(key_text(shape_of(key)), []).append(text)
            if _has_offset(key) and not common.intersection(counts):
                not_compared[side].append((text, key, _range(counts, all_numbers)))
                items.setdefault(("shape", key_text(shape_of(key))), shape_of(key))
            else:
                items.setdefault(("place", text), key)
    found_items = {side: [] for side in SIDES}
    for (level, text), key in sorted(items.items(), key=lambda item: (item[0][1], item[0][0])):
        numbers_a, numbers_b = ((common_a, common_b) if level == "place" and _has_offset(key) else (all_a, all_b))
        ranges = []
        for one, numbers, by_shape in ((a, numbers_a, shapes[0]), (b, numbers_b, shapes[1])):
            texts = by_shape.get(text, []) if level == "shape" else ([text] if text in one.keys else [])
            ranges.append(_range(_side(one, numbers, texts), numbers))
        side = ("only_in_a" if ranges[0]["in"] and not ranges[1]["in"] else
                "only_in_b" if ranges[1]["in"] and not ranges[0]["in"] else
                "counts_differ" if ranges[0]["in"] and (ranges[0]["least"], ranges[0]["most"]) !=
                (ranges[1]["least"], ranges[1]["most"]) else None)
        if side:
            found_items[side].append({"record": "item", "side": side, "level": level, "k": key,
                                      "a": ranges[0], "b": ranges[1]})
    differ = len(found_items["counts_differ"])
    for side, heading in (("only_in_a", ONLY_IN.format(side="A", keys=counted(len(found_items["only_in_a"]),
                                                                              "row shape"))),
                          ("only_in_b", ONLY_IN.format(side="B", keys=counted(len(found_items["only_in_b"]),
                                                                              "row shape"))),
                          ("counts_differ", COUNTS_DIFFER.format(keys=counted(differ, "row shape"),
                                                                 are=_verb(differ, "is", "are")))):
        lines.append(heading)
        for item in found_items[side][:top]:
            lines.append(DIFF_ITEM.format(level=item["level"], key=_key_shown(item["k"]),
                                          ak=item["a"]["in"], an=item["a"]["of"], aleast=item["a"]["least"],
                                          amost=item["a"]["most"], bk=item["b"]["in"], bn=item["b"]["of"],
                                          bleast=item["b"]["least"], bmost=item["b"]["most"]))
        if len(found_items[side]) > top:
            lines.append(DIFF_MORE.format(keys=len(found_items[side]) - top))
    # The keys whose place could not be compared, A's first, each with "in k of n" of its own side.
    place_items = []
    for side, letter in zip(NOT_COMPARED_SIDES, "ab"):
        for text, key, held in sorted(not_compared[side], key=lambda entry: entry[0]):
            place_items.append({"record": "item", "side": side, "level": "place", "k": key,
                                "a": held if letter == "a" else None, "b": held if letter == "b" else None})
    lines.append(DIFF_PLACE_NOT_COMPARED.format(a=counted(len(not_compared[NOT_COMPARED_SIDES[0]]), "row shape"),
                                                b=len(not_compared[NOT_COMPARED_SIDES[1]])))
    for item in place_items[:top]:
        held = item["a"] or item["b"]
        letter = "A" if item["a"] else "B"
        lines.append(DIFF_PLACE_ITEM.format(side=letter, key=_key_shown(item["k"]),
                                            k=held["in"], captures=counted(held["of"], "capture")))
    if len(place_items) > top:
        lines.append(DIFF_MORE.format(keys=len(place_items) - top))
    if out is not None:
        header = {"record": "diff", "format": FORMAT, "tool": TOOL, "a_sha256": a.sha256, "b_sha256": b.sha256,
                  "build": a.build, "offsets_compared": bool(common_a),
                  "only_in_a": len(found_items["only_in_a"]), "only_in_b": len(found_items["only_in_b"]),
                  "counts_differ": len(found_items["counts_differ"]),
                  "place_not_compared_a": len(not_compared[NOT_COMPARED_SIDES[0]]),
                  "place_not_compared_b": len(not_compared[NOT_COMPARED_SIDES[1]])}
        _write_new(out, to_bytes(with_end([header] + [item for side in SIDES for item in found_items[side]]
                                          + place_items)))
        lines.append(DIFF_WRITTEN.format(path=_file_words(out, MAX_TEXT)))
    return 0, lines + [DIFF_LIMIT]


# ---- the command --------------------------------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    """An argument parser that refuses in one line, with exit code 2."""

    def error(self, message):
        print(REFUSED.format(message=_one_line(message, MAX_TEXT)), file=sys.stderr)
        sys.exit(2)


def build_parser(prog="python3 -m tpwaits.baseline"):
    """The parser of the commands. prog is the name its messages give: "tpwaits baseline" when run through
    tpwaits/cli.py, "python3 -m tpwaits.baseline" when run as a module."""
    parser = _Parser(prog=prog,
                     description="Hold the rows of a capture against baselines: rows seen on captures their "
                                 "maker chose. No baseline is used unless you name it.")
    sub = parser.add_subparsers(dest="command", parser_class=_Parser)
    sub.required = True
    p = sub.add_parser("make", help="make a baseline file from findings files of one Windows build")
    p.add_argument("findings", nargs="+", help="findings files, as tpwaits wrote them")
    p.add_argument("--out", required=True, help="the baseline file to write; it must not exist yet")
    p.add_argument("--says", help="your own words: what the machines were and how they were captured "
                                  "(one line of printable ASCII, at most %d characters)" % MAX_SAYS)
    p.add_argument("--leave-out", action="append", default=[], metavar="NAME",
                   help="leave out the rows and program lines of programs of this name (any case)")
    p = sub.add_parser("check", help="check that a baseline file is whole and in order")
    p.add_argument("baseline")
    p.add_argument("--sha256", help="also check that the whole file has this SHA-256")
    p = sub.add_parser("compare", help="hold the rows of a capture's findings against the baselines you name")
    p.add_argument("findings", help="the findings file, as tpwaits wrote it")
    p.add_argument("--baseline", action="append", default=[], help="a baseline file; give it once per baseline "
                                                                   "(at most %d); none is used unless named"
                                                                   % MAX_BASELINES)
    p.add_argument("--out", required=True, help="the comparison file to write; it must not exist yet")
    p.add_argument("--top", type=int, default=TOP, help="how many READ FIRST rows to print (default %d)" % TOP)
    p = sub.add_parser("show", help="check a baseline, then say what it holds and what it was made from")
    p.add_argument("baseline")
    p.add_argument("--sha256", help="also check that the whole file has this SHA-256")
    p.add_argument("--programs", action="store_true", help="list every program name, with in how many captures")
    p.add_argument("--paths", action="store_true", help="list every file path, with in how many captures")
    p.add_argument("--functions", action="store_true", help="list every function name, with in how many captures")
    p.add_argument("--rare", action="store_true", help="list every row shape held by one capture only")
    p = sub.add_parser("diff", help="the audit: hold one baseline against another, such as your own rebuild")
    p.add_argument("a", help="baseline A, such as the one you were given")
    p.add_argument("b", help="baseline B, such as one you made yourself")
    p.add_argument("--out", help="write every row shape that differs to this file; it must not exist yet")
    p.add_argument("--top", type=int, default=TOP, help="how many row shapes of each part to print (default %d)"
                   % TOP)
    return parser


def main(argv=None, prog="python3 -m tpwaits.baseline"):
    """Run one command. Returns the exit code: 0 done; 3 written, but something could not be compared;
    2 an input was refused, or could not be read or written. 1 is left to errors nobody planned for."""
    try:
        args = build_parser(prog).parse_args(argv)
    except SystemExit as stop:
        return stop.code if isinstance(stop.code, int) else 2
    try:
        if args.command == "make":
            for line in make(args.findings, args.out, args.says, args.leave_out):
                print(line)
            return 0
        if args.command == "compare":
            code, lines = compare(args.findings, args.baseline, args.out, args.top)
        elif args.command == "show":
            code, lines = show(args.baseline, args.sha256, args.programs, args.paths, args.functions, args.rare)
        elif args.command == "diff":
            code, lines = diff(args.a, args.b, args.out, args.top)
        else:
            code, lines = check(args.baseline, args.sha256)
        for line in lines:
            print(line)
        return code
    except Refused as refused:
        print(REFUSED.format(message=str(refused)), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
