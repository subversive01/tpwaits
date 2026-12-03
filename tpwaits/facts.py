"""tpwaits.facts -- read and check a facts file. Standard library only.

WHAT A FACTS FILE IS
    The reader (the Volatility plugin) looks at a memory capture and writes down raw facts: which program
    holds which handle, which wait blocks sit on which object's wait list, the bytes of each wait packet,
    and small windows of program memory. It decides nothing. The judge then works from this file alone and
    never touches the capture. The file is "JSON lines": one JSON object per line, each with a "kind".

        {"kind": "handle", "pid": 1234, "h": "0x58", "type": "Event", "obj": "0xd8812a000030"}
        {"kind": "packet", "obj": "0xd8812b000030", "body": "<hex bytes of the wait packet>"}
        {"kind": "umem",   "pid": 1234, "addr": "0x1f000000d00", "hex": "<hex bytes>", "holes": []}

TWO FORMATS
    Format 3 is what the frozen research reader ("r3") wrote. It is accepted for lab use only, because it
    did not record what the reader failed to read.
    Format 4 is what the current reader writes. Whatever it asked for and did not get leaves a line
    (design/FACTS.md), and the file ends with an "end" line holding the count of every kind of line, so a
    file with lines missing is refused instead of quietly believed.

WHY SOME METHODS LOOK OLD-FASHIONED
    The judge in judge.py is the frozen research logic, kept line for line. It calls kp, kwords, uread,
    uword, region, listed_blocks and build_key. Those keep r3's exact behaviour here, so the frozen logic
    gives the same answers on either format. tests/test_differential.py holds them to the frozen tool.
"""
import bisect
import heapq
import json
import re
import struct
from collections import Counter, defaultdict

# A 64-bit value at or above this is a kernel pointer as memory holds it, with its top 16 bits set
# (0xffffd881...). Volatility reports object addresses without those bits (0xd881...). Comparing the two
# spellings was the first bug the research tool ever had, so every kernel pointer is brought to the short
# form before it is compared.
KERNEL_FLOOR = 0xFFFF800000000000

SYSTEM_PID = 4          # Windows' own kernel program is always program number 4

# Lines whose "kind" is one of these say that the reader could not read something. They matter for the
# "what was not read" side of every answer.
NOT_READ_KINDS = ("handle_page_unreadable", "window_not_read", "packet_not_read")


# The kinds of line that only a walk of a program's handle table gives. A program the reader marked as ended
# (a null handle-table pointer, rule A107) has none of them; a facts file that holds one for a marked program
# does not agree with itself (rule A117, Facts._settle_the_ended).
HANDLE_TABLE_KINDS = ("handle", "handle_untyped", "handle_page_unreadable", "handle_crosscheck")


class FactsError(Exception):
    """The facts file cannot be used. The message says why, in one line."""


def hx(value):
    """A number as the hex text the facts file uses; None stays None."""
    return None if value is None else "0x%x" % value


def unhx(text):
    """Hex text from the facts file as a number; None stays None."""
    return None if text is None else int(text, 16)


def words(data):
    """The 8-byte little-endian words of a piece of memory, as {offset: value}."""
    return {offset: struct.unpack_from("<Q", data, offset)[0] for offset in range(0, len(data) - 7, 8)}


# How much of a file's first line is read at a time. A capture may hold no line end for gigabytes, so the first
# line is looked at a piece at a time for bytes no facts file holds before more of it is read.
SNIFF_CHARS = 1 << 16
# No facts line nests deeper than a few levels (the meta line's offsets are the deepest, at three). A line that
# nests deeper than this is refused on every Python: from 3.13 on, the JSON decoder reads 10,000 levels where
# the older ones stop, and a findings file that carries such a value could not be read back by them.
MAX_DEPTH = 32
# The most digits a whole number may have. From 3.11 on, Python refuses to read a longer one (its own limit,
# 4,300 digits); the older ones read it. The tool refuses it by its own count, so every Python says the same.
MAX_DIGITS = 4300
WHAT_JUDGE_TAKES = "judge takes the facts file that run --dump-facts writes"
NOT_FACTS_BUT_BINARY = ("this is not a facts file: it holds binary data, as a memory capture does. %s; to read a "
                        "capture use run" % WHAT_JUDGE_TAKES)
NOT_FACTS_BUT_FINDINGS = "this is a findings file; " + WHAT_JUDGE_TAKES
# A facts file is UTF-8 JSON text, and JSON writes a zero byte as \u0000. Past a first line that is whole, such
# bytes mean a damaged file (a copy or a power cut can leave zero bytes; an editor can save another encoding).
NOT_TEXT_ON_LINE = ("line %d holds bytes that a facts file never holds (a zero byte, or bytes that are not UTF-8 "
                    "text): the file looks damaged; judge a whole copy of it")
# Bytes that are not UTF-8 are read as these stand-ins (errors="surrogateescape"); UTF-8 text never holds them.
_NOT_UTF8 = re.compile("[\udc80-\udcff]")
# Said of a first line that is plainly a facts line (a JSON object with a "kind" once its bytes that are not UTF-8
# are set aside), but holds such bytes: a facts line saved in another encoding, not a capture (round 4, R3a).
NOT_UTF8_ON_LINE = ("line %d holds bytes that are not UTF-8 text; a facts file is UTF-8 text, as run --dump-facts "
                    "writes it")
# Said of a first line that starts like JSON text saved as UTF-16 (Windows PowerShell 5.1 writes it with ">" and
# Out-File; Notepad calls it "Unicode"): a zero byte beside each letter, so not a capture's binary data.
UTF16_ON_LINE = ("line %d looks like UTF-16 text (a zero byte beside each letter); a facts file is UTF-8 text, as run "
                 "--dump-facts writes it")
# Said of a first line that begins with the UTF-8 byte-order mark (Notepad, and Windows PowerShell 5.1 with
# -Encoding utf8, write it): the rest may be a whole facts line, but the tool reads only what --dump-facts writes.
BYTE_ORDER_MARK_ON_LINE = ("line %d begins with a byte-order mark (the bytes EF BB BF); a facts file is UTF-8 text "
                           "with no such mark, as run --dump-facts writes it")
# How many bytes of a first line are looked at to tell UTF-16 text (_looks_like_utf16).
UTF16_SNIFF_BYTES = 128


class _TooLong(Exception):
    """A whole number longer than MAX_DIGITS, met while a line is decoded."""


def read_lines(path):
    """Yield (line number, record) for every non-empty line of a facts file.

    The file is opened once and read once, as it comes: a pipe or a process substitution cannot be read twice.
    Every refusal is a FactsError of one line in the tool's own words: no text of the file and no Python
    error is shown, since a facts file holds text from a capture."""
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as stream:
            yield from _records(stream)
    except OSError as error:
        raise FactsError("the facts file could not be opened (%s)" % (error.strerror or "the system refused it"))


def _records(stream):
    """(line number, record) for each line with something on it.

    Bytes no facts file holds in the first such line mean the file is not a facts file at all (most often a
    capture given to "judge"); further on, they mean a facts file that is damaged, and the line is named."""
    number, first = 0, True
    while True:
        line = stream.readline(SNIFF_CHARS if first else -1)
        if not line:
            return
        number += 1
        if first and "\0" in line:
            raise FactsError(UTF16_ON_LINE % number if _looks_like_utf16(line) else NOT_FACTS_BUT_BINARY)
        if first and len(line) == SNIFF_CHARS and not line.endswith("\n"):
            if not _only_text(line):
                # Only part of the line is read, and reading on could mean gigabytes of a capture that holds no
                # line end. A piece that begins a JSON object (and holds no zero byte, see above) is most likely
                # a facts line saved in another encoding; the line says only what is true of its bytes.
                raise FactsError(NOT_UTF8_ON_LINE % number if _begins_an_object(line) else NOT_FACTS_BUT_BINARY)
            line += stream.readline()                # the rest of a long first line
        if not _only_text(line):
            raise FactsError(_not_text(number, line, first))
        if first and line.startswith("\ufeff"):
            raise FactsError(BYTE_ORDER_MARK_ON_LINE % number)
        if not line.strip():
            continue
        yield number, _parse(number, line, first)
        first = False


def _not_text(number, line, first):
    """The refusal of line `number`, which holds bytes no facts line holds. Further on than the first line, the
    file is damaged. The first line is a facts line saved in another encoding when it holds no zero byte and,
    with its bytes that are not UTF-8 set aside, reads as a JSON object with a "kind": then it is said to be
    not UTF-8 text. Any other first line is not a facts line at all, most often a capture given to "judge"."""
    if not first:
        return NOT_TEXT_ON_LINE % number
    if "\0" not in line and _a_facts_line(_NOT_UTF8.sub("?", line)):
        return NOT_UTF8_ON_LINE % number
    return NOT_FACTS_BUT_BINARY


def _a_facts_line(text):
    """True when `text` is a JSON object with a "kind" (what every facts line is), whatever else it holds. Its
    whole numbers are not made numbers (each is read as 0): only the shape is wanted, and Python 3.9 takes time
    that grows with the square of a number's digits, where 3.14 refuses one past 4,300 of them."""
    try:
        record = json.loads(text, parse_int=lambda digits: 0)
    except (ValueError, RecursionError):
        return False
    return isinstance(record, dict) and "kind" in record


def _begins_an_object(line):
    """True when a line read begins, past JSON white space, with the "{" every facts line begins with."""
    return line.lstrip(" \t\r\n").startswith("{")


def _looks_like_utf16(line):
    """True when the start of a first line read (as UTF-8, errors="surrogateescape") is JSON text saved as
    UTF-16, little- or big-endian, with a byte-order mark or without: its first UTF16_SNIFF_BYTES bytes, past
    a mark, read in one of the two orders as plain ASCII text with no zero in it that begins a JSON object."""
    data = line.encode("utf-8", "surrogateescape")
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        data = data[2:]
    sample = data[:UTF16_SNIFF_BYTES]
    sample = sample[:len(sample) // 2 * 2]
    for order in ("utf-16-le", "utf-16-be"):
        text = sample.decode(order, errors="replace")
        if text.isascii() and "\0" not in text and _begins_an_object(text):
            return True
    return False


def _only_text(line):
    """True when a line read holds no zero byte and no bytes that were not UTF-8."""
    return "\0" not in line and (line.isascii() or _NOT_UTF8.search(line) is None)


def _whole_number(text):
    """json's reading of a whole number, with the tool's own limit on its length (see MAX_DIGITS)."""
    if len(text) - text.startswith("-") > MAX_DIGITS:
        raise _TooLong()
    return int(text)


def _parse(number, line, first=False):
    """One line as JSON. A last line with no line end that is not JSON is a file cut short (a copy or a
    --dump-facts that was stopped), unless it is the first line and does not begin a JSON object; any other line
    that is not JSON is said to be so, by its number only. When it is the file's first line, the refusal also
    says what judge takes."""
    too_deep = FactsError("line %d is not a usable facts line: it is nested too deeply" % number)
    try:
        record = json.loads(line, parse_int=_whole_number)
    except RecursionError:
        # Python 3.9 to 3.12 stop the decoder this way on JSON nested very deep.
        raise too_deep from None
    except _TooLong:
        raise FactsError("line %d holds a number too long to read (over %d digits)" % (number, MAX_DIGITS)) from None
    except ValueError:
        # A first line that does not even begin a JSON object is not a facts file, line end or not ("hello").
        begun = not first or line.lstrip().startswith("{")
        if not line.endswith("\n") and begun:
            raise FactsError("the last line is not whole: the file looks cut short") from None
        raise FactsError("line %d is not JSON text%s" % (number, _hint(first))) from None
    if deeper_than(record, MAX_DEPTH):
        raise too_deep
    return record


def _hint(first):
    """What judge takes, added to a refusal of the first line of a file: the file is likely of another kind."""
    return "; " + WHAT_JUDGE_TAKES if first else ""


def deeper_than(value, limit):
    """True when lists and objects nest more than `limit` levels inside `value`. Walked with a list of its own,
    not by recursion, so a value nested 10,000 deep is measured without exhausting Python's stack."""
    waiting = [(value, 0)]
    while waiting:
        item, depth = waiting.pop()
        if isinstance(item, (list, dict)):
            if depth >= limit:
                return True
            waiting.extend((inner, depth + 1) for inner in (item.values() if isinstance(item, dict) else item))
    return False


def _name(text):
    """A function name from a capture, made safe to show: printable ASCII only, no double quote, capped."""
    return "".join(char if "!" <= char <= "~" and char != '"' else "?" for char in str(text))[:128]


# ---- the shape of a line, checked as it is loaded ---------------------------------------------------------
#
# A facts file can be damaged or made by hand. A value of the wrong type that passed loading used to fail
# later, inside the judge, as a traceback (review of 2026-12-01: a meta "ntdll" of 1, a null address, program
# numbers of mixed types on timer lines). So each field the loader, the judge, the report and the timer rows go
# on to use is checked here, line by line, before it is filed; a broad catch around the judge would also hide
# a fault of ours on valid input. Fields no part of the tool reads are not checked. Each check is a test of the
# value and the words that say what the field must be.

_HEX_TEXT = re.compile(r"\A(0[xX])?[0-9a-fA-F]+\Z")


def _is_number(value):
    return type(value) is int                       # not True, not 1.0, not "1"


def _is_hex(value):
    return isinstance(value, str) and _HEX_TEXT.match(value) is not None


def _or_null(test):
    return lambda value: value is None or test(value)


def _list_of(test):
    return lambda value: isinstance(value, list) and all(test(item) for item in value)


def _pair(first, second):
    return lambda value: isinstance(value, list) and len(value) == 2 and first(value[0]) and second(value[1])


def _wait_block(value):
    """One block of an object's wait list: the fields the judge and the layout engine read."""
    return (isinstance(value, dict) and _is_hex(value.get("block")) and _is_number(value.get("wait_type"))
            and _is_number(value.get("block_state")))


def _owner(value):
    return isinstance(value, dict) and _is_number(value.get("pid")) and _is_hex(value.get("h"))


def _is_text(value):
    return isinstance(value, str)


def _hashable(value):
    """A value that can key a table: not a list and not an object."""
    return not isinstance(value, (list, dict))


HEX = (_is_hex, "hex text")
HEX_OR_NULL = (_or_null(_is_hex), "hex text or null")
NUMBER = (_is_number, "a whole number")
NUMBER_OR_NULL = (_or_null(_is_number), "a whole number or null")
TEXT = (_is_text, "text")
TEXT_OR_NULL = (_or_null(_is_text), "text or null")
OBJECT_OR_NULL = (_or_null(lambda value: isinstance(value, dict)), "a JSON object or null")
ANY_KEY = (_hashable, "a single value, not a list or an object")
LIST_OR_NULL = (_or_null(lambda value: isinstance(value, list)), "a list or null")
HEX_LIST_OR_NULL = (_or_null(_list_of(_is_hex)), "a list of hex text or null")
HOLES = (_or_null(_list_of(_pair(_is_number, _is_number))), "a list of [offset, size] pairs of whole numbers")
MEMBERS = (_or_null(_list_of(_pair(_is_hex, _is_number))), "a list of [hex text, whole number] pairs")
BEFORE = (_or_null(_pair(_is_text, lambda value: isinstance(value, (str, int)) and not isinstance(value, bool))),
          "null or a [name, offset] pair")
WAIT_LIST = (_or_null(_list_of(_wait_block)),
             "null or a list of wait blocks, each with \"block\" as hex text and \"wait_type\" and \"block_state\" "
             "as whole numbers")
OWNERS = (_or_null(_list_of(_owner)), "a list of owners, each with \"pid\" as a whole number and \"h\" as hex text")


def required(rule):
    """A field that must be there; any other field may be left out, and is checked only when it is there."""
    return rule + (True,)


# For each kind of line: {field: (test, words)}, or required((test, words)).
LINE_SHAPES = {
    "meta": {"address_mask": HEX_OR_NULL, "build": OBJECT_OR_NULL, "ntdll": OBJECT_OR_NULL},
    "proc": {"pid": required(NUMBER), "name": required(ANY_KEY)},
    "handle": {"pid": required(NUMBER), "h": required(HEX), "obj": required(HEX), "type": required(TEXT),
               "name": TEXT_OR_NULL},
    "object": {"obj": required(HEX), "wait_list": WAIT_LIST, "signal_state": NUMBER_OR_NULL},
    "packet": {"obj": required(HEX), "body": required(TEXT)},
    "umem": {"pid": required(NUMBER), "addr": required(HEX), "hex": required(TEXT), "holes": HOLES},
    "behind": {"pid": required(NUMBER), "addr": required(HEX), "hex": required(TEXT)},
    "timer": {"pid": required(NUMBER), "addr": required(HEX), "hex": required(TEXT)},
    "state": {"pid": required(NUMBER), "addr": required(HEX), "flags": required(HEX),
              "resume": required(HEX), "stack": required(HEX), "arguments": HEX_LIST_OR_NULL, "cs": HEX_OR_NULL},
    "export": {"file": required(TEXT), "base": required(HEX), "rva": required(HEX), "exact": LIST_OR_NULL,
               "before": BEFORE},
    "exports_not_read": {"file": required(TEXT), "base": required(HEX)},
    "exports_none": {"file": required(TEXT), "base": required(HEX)},
    "timer_heap": {"pid": required(NUMBER), "place": required(HEX), "block": required(HEX),
                   "root": required(HEX), "members": MEMBERS, "rings_open": NUMBER_OR_NULL,
                   "not_pointing_back": NUMBER_OR_NULL, "not_read": NUMBER_OR_NULL},
    "vad": {"pid": required(NUMBER), "start": required(HEX), "end": required(HEX), "file": TEXT_OR_NULL},
    "handle_untyped": {"pid": NUMBER_OR_NULL},
    "handle_crosscheck": {"pid": NUMBER_OR_NULL},
    "handle_page_unreadable": {"pid": NUMBER_OR_NULL},
    "window_not_read": {"pid": required(NUMBER)},
    "packet_not_read": {"obj": required(HEX), "owners": OWNERS},
    "handle_error": {"pid": NUMBER_OR_NULL},
    "vad_error": {"pid": required(NUMBER)},
    "packet_error": {"obj": required(HEX)},
}
# The parts of the meta line's "build" and "ntdll" that are read as numbers (Facts.identity, with int()). The
# Volatility-side readers keep such a part as text when it comes to them as text, so its digits are taken too.
IDENTITY_NUMBERS = ("pdb_age",)
_DIGITS = re.compile(r"\A[0-9]+\Z")
# The wait block's fields the judge reads: 8-byte words, and single bytes (judge.block_at).
WAIT_BLOCK_WORDS = ("WaitListEntry", "NotificationQueue", "Object")
WAIT_BLOCK_BYTES = ("WaitType", "BlockState")


def check_line(number, record, first=False):
    """Refuse a line whose shape the tool cannot use, in one line that names the line and the field. `first`
    is true for the first line of a file judge was given: a refusal of it also says what judge takes.

    The words name only kinds and fields of LINE_SHAPES, never text of the file."""
    if not isinstance(record, dict):
        raise FactsError("line %d is not a facts line: it is not a JSON object%s" % (number, _hint(first)))
    kind = record.get("kind")
    if not isinstance(kind, str):
        if record.get("record") == "header":
            raise FactsError(NOT_FACTS_BUT_FINDINGS)
        raise FactsError("line %d is not a facts line: it has no kind%s" % (number, _hint(first)))
    for field, rule in LINE_SHAPES.get(kind, {}).items():
        test, words, needed = rule[0], rule[1], len(rule) > 2
        if (field in record and not test(record[field])) or (field not in record and needed):
            raise FactsError('line %d is not a usable facts line: %s line needs "%s" as %s'
                             % (number, _a_kind(kind), field, words))
    if kind == "meta":
        for part in ("build", "ntdll"):
            for field in IDENTITY_NUMBERS:
                value = (record.get(part) or {}).get(field)
                if value is not None and not _is_number(value) and not (_is_text(value) and _DIGITS.match(value)):
                    raise FactsError('line %d is not a usable facts line: the meta line needs "%s" in "%s" as a '
                                     'whole number, or text of its digits' % (number, field, part))


def _bytes(record, field, number):
    """The bytes a line gives as hex text, or a FactsError that names the line and the field."""
    try:
        return bytes.fromhex(record[field])
    except ValueError:
        raise FactsError('line %d is not a usable facts line: %s line needs "%s" as hex bytes'
                         % (number, _a_kind(record["kind"]), field)) from None


def _a_kind(kind):
    """A kind of line with its article, as the refusals say it: "a vad", "an object"."""
    return ("an " if kind[0] in "aeio" else "a ") + kind


def wait_block_fits(kwb):
    """True when the wait block's layout gives its size, and each field the judge reads as a whole number that
    lies inside the block (judge.block_at reads 8-byte words and single bytes there, each of these fields)."""
    size = kwb.get("size")
    if not _is_number(size) or size < 0:
        return False
    for fields, width in ((WAIT_BLOCK_WORDS, 8), (WAIT_BLOCK_BYTES, 1)):
        for field in fields:
            place = kwb.get(field)
            # WaitListEntry is two words: its second is read too.
            reach = width * (2 if field == "WaitListEntry" else 1)
            if not _is_number(place) or place < 0 or place + reach > size:
                return False
    return True


class Facts:
    """Everything a facts file says, indexed for the judge.

    Give it a path, or records already in memory (the plugin does that: it runs reader and judge in one
    command). Format 3 is refused unless allow_format_3 is set, which only the lab does.
    """

    def __init__(self, path=None, records=None, allow_format_3=False):
        # ---- what the frozen judge reads (same names as in r3) ----
        self.meta = None                        # the first line: format, Windows identity, structure offsets
        self.fmt = None                         # 3 or 4
        self.procs = {}                         # pid -> program name
        self.handles = defaultdict(dict)        # pid -> handle number -> (object type, object address)
        self.obj_handles = defaultdict(list)    # object address -> [(pid, handle number)] of everyone holding it
        self.obj_type = {}                      # object address -> type, as some handle says
        self.obj_name = {}                      # object address -> name, for objects that have one
        self.objects = {}                       # object address -> its "object" line (the walked wait list)
        self.packets = {}                       # packet address -> the bytes that were read from it
        self.umem = defaultdict(list)           # pid -> [(start, bytes, holes)] windows of program memory
        self.behind = defaultdict(list)         # pid -> [(start, bytes)] memory at the context of a record
        self.timers = defaultdict(dict)         # pid -> {record address: bytes} records on a timer queue's heap
        self.timer_heaps = defaultdict(list)    # pid -> [the reader's account of one walk from a queue's root]
        self.timers_not_read = 0                # records on a heap whose own memory is not in the capture
        self.states = defaultdict(dict)         # pid -> {address: a saved processor state the reader found there}
        self.exports = defaultdict(dict)        # (file name, base) -> {place: (functions that start there, nearest before)}
        self.exports_unread = {}                # (file name, base) -> why that file's list of functions was not read
        self.exports_none = set()               # (file name, base) of program files that offer no function by name
        self.vads = defaultdict(list)           # pid -> [(start, end, file, private)] as r3 kept them
        self.errors = []                        # every "..._error" line
        self.inventory = None                   # the reader's handle count, with its "complete" flag
        self.untyped = []                       # handles whose type could not be read
        self.mask = (1 << 48) - 1               # how many address bits the short form keeps

        # ---- what format 4 adds: flags, and a record of everything that was not read ----
        # pid -> {"wow64": 32-bit program?, "exited": the reader marked it so}. Since rule A107 (design/OWN-READER.md)
        # the reader marks a program exited only when its record shows the three signs of a program that has
        # ended (a null handle-table pointer, an exit time, no threads left), and then writes no handle_error
        # line for it; a file written before the
        # rule marks a null pointer alone, with a handle_error line. _finish() tells the two apart (rule A113).
        self.proc_flags = {}
        # The programs taken as ended; and, when the file's own count of them does not agree with its lines,
        # the two numbers (counted, marked) and the programs marked so, none of which is then taken as ended.
        self.ended = set()
        self.ended_doubt = None                 # what does not agree, as four numbers (_settle_the_ended)
        self.ended_not_believed = set()
        self.pids_repeated = set()              # program numbers that more than one proc line holds
        self.pids_with_handles = set()          # program numbers named by a line of HANDLE_TABLE_KINDS
        self.pids_marked = set()                # program numbers of every proc line marked exited, whichever
                                                # line of a number came last (proc_flags keeps the last only)
        self.regions = defaultdict(list)        # pid -> [region dict] with the extra detail of format 4
        self.region_errors = set()              # pids whose list of memory regions was cut short
        self.pages_unreadable = defaultdict(int)    # pid -> handle-table pages that could not be read
        self.tables_unread = set()              # pids whose handle table was not read at all
        self.windows_not_read = defaultdict(int)    # pid -> memory windows asked for and not obtained
        self.packets_not_read = {}              # packet address -> {"why": ..., "owners": [(pid, handle)]}
        self.programs_unreadable = 0            # programs the reader could not even identify
        self.end = None                         # the last line of a format-4 file

        self._allow_format_3 = allow_format_3
        self._seen = Counter()                  # how many lines of each kind were read
        self._listed = None                     # cache for listed_blocks()
        self._windows = {}                      # cache for the sorted memory windows of each program
        self._region_indexes = {}               # cache for region_holding(): pid -> (points, answers)

        self._from_file = records is None       # judge's own file: its refusals say what judge takes
        source = enumerate(records, 1) if records is not None else read_lines(path)
        for count, (number, record) in enumerate(source):
            check_line(number, record, first=self._from_file and count == 0)
            try:
                self._take(record, number)
            except FactsError:
                raise
            except (KeyError, TypeError, ValueError, AttributeError):
                # A facts file can be damaged or hand-made. check_line refuses what the tool knows to check;
                # this is the last guard. Refuse it with the line number; never crash, never guess, and never
                # show the file's text or Python's own words.
                raise FactsError("line %d is not a usable facts line: one of its values is not of a kind this "
                                 "tool reads" % number) from None
        self._finish()

    # ---- loading -----------------------------------------------------------------------------------

    def _take(self, r, number=0):
        """File one line under the right index. check_line has checked its shape; `number` is its line number,
        for the words of a refusal."""
        kind = r["kind"]
        if kind != "end":
            self._seen[kind] += 1
        if kind in HANDLE_TABLE_KINDS:
            self.pids_with_handles.add(r.get("pid"))

        if kind == "meta":
            self.meta, self.fmt = r, r.get("format")
            if type(self.fmt) is not int:
                # Not shown as it is: it is the file's own value, and need not be a number at all.
                raise FactsError("this facts file does not give its format as 3 or 4, the formats this tool reads")
            if not 0 <= self.fmt < 1000:
                # Too long to be worth showing, and no format there has ever been.
                raise FactsError("this facts file does not give its format as 3 or 4, the formats this tool reads")
            if self.fmt not in (3, 4):
                raise FactsError("this facts file is format %d; this tool reads formats 3 and 4" % self.fmt)
            if self.fmt == 3 and not self._allow_format_3:
                raise FactsError("this facts file is format 3 (the research reader), which did not record what "
                                 "it failed to read. It is accepted for lab use only.")
            self.mask = unhx(r.get("address_mask")) or self.mask
        elif kind == "proc":
            if r["pid"] in self.procs:
                self.pids_repeated.add(r["pid"])
            if r.get("exited"):
                self.pids_marked.add(r["pid"])
            self.procs[r["pid"]] = r["name"]
            self.proc_flags[r["pid"]] = {"wow64": r.get("wow64"), "exited": bool(r.get("exited"))}
        elif kind == "handle":
            if not isinstance(r["h"], str) or not isinstance(r["obj"], str):
                # A missing handle number would compare equal to a word that was not read (None == None)
                # and let unread memory pass a check.
                raise FactsError("a handle line without a handle number or an object address")
            obj, handle = self.kp(unhx(r["obj"])), unhx(r["h"])
            self.handles[r["pid"]][handle] = (r["type"], obj)
            self.obj_handles[obj].append((r["pid"], handle))
            self.obj_type[obj] = r["type"]
            if r.get("name"):
                self.obj_name[obj] = r["name"]
        elif kind == "object":
            self.objects[self.kp(unhx(r["obj"]))] = r
        elif kind == "packet":
            self.packets[self.kp(unhx(r["obj"]))] = _bytes(r, "body", number)
        elif kind == "umem":
            self.umem[r["pid"]].append((unhx(r["addr"]), _bytes(r, "hex", number), r.get("holes") or []))
        elif kind == "behind":
            # Memory at the place a program record's context points at. The judge never reads it; only
            # the look behind Windows' helper does (report.py), so it cannot change a verdict.
            self.behind[r["pid"]].append((unhx(r["addr"]), _bytes(r, "hex", number)))
        elif kind == "timer":
            # A record the reader reached by following a timer queue's heap from its root (see timers.py).
            # The judge of waits never reads these, so they cannot change a verdict about a wait.
            self.timers[r["pid"]][unhx(r["addr"])] = _bytes(r, "hex", number)
        elif kind == "state":
            # Memory behind a record's argument that is laid out like a saved processor state (signals.py).
            # Neither the judge of waits nor the timer rows read it, so it cannot change a status.
            self.states[r["pid"]][unhx(r["addr"])] = {
                "flags": unhx(r["flags"]), "resume": unhx(r["resume"]), "stack": unhx(r["stack"]),
                "arguments": [unhx(value) for value in r.get("arguments") or []], "cs": unhx(r.get("cs"))}
        elif kind == "export":
            # What the reader looked up in a mapped file's own list of exported functions, for one place in it.
            before = r.get("before")
            self.exports[(str(r["file"]).lower(), unhx(r["base"]))][unhx(r["rva"])] = (
                sorted(_name(name) for name in r.get("exact") or []),
                (_name(before[0]), str(before[1])) if before else None)
        elif kind == "exports_not_read":
            self.exports_unread[(str(r["file"]).lower(), unhx(r["base"]))] = str(r.get("why") or "")
        elif kind == "exports_none":
            self.exports_none.add((str(r["file"]).lower(), unhx(r["base"])))
        elif kind == "timer_not_read":
            self.timers_not_read += 1
        elif kind == "timer_heap":
            self.timer_heaps[r["pid"]].append({
                "place": unhx(r["place"]), "block": unhx(r["block"]), "root": unhx(r["root"]),
                "members": [(unhx(address), depth) for address, depth in r.get("members") or []],
                "rings_open": r.get("rings_open") or 0, "not_pointing_back": r.get("not_pointing_back") or 0,
                "not_read": r.get("not_read") or 0, "cut_short": bool(r.get("cut_short"))})
        elif kind == "vad":
            start, end = unhx(r["start"]), unhx(r["end"])
            self.vads[r["pid"]].append((start, end, r.get("file"), r.get("private")))
            self.regions[r["pid"]].append({"start": start, "end": end, "file": r.get("file"),
                                           "private": r.get("private"), "code": r.get("code")})
        elif kind == "inventory":
            self.inventory = {key: value for key, value in r.items() if key != "kind"}
        elif kind == "handle_untyped":
            self.untyped.append(r)
        elif kind == "handle_page_unreadable":
            self.pages_unreadable[r.get("pid")] += 1
        elif kind == "window_not_read":
            self.windows_not_read[r["pid"]] += 1
        elif kind == "packet_not_read":
            owners = [(owner["pid"], unhx(owner["h"])) for owner in r.get("owners") or []]
            self.packets_not_read[self.kp(unhx(r["obj"]))] = {"why": r.get("why"), "owners": owners}
        elif kind == "end":
            self.end = r
        elif kind.endswith("_error"):
            self.errors.append(r)
            if kind == "handle_error":
                if r.get("pid") is None:
                    self.programs_unreadable += 1       # the program itself could not be read
                else:
                    self.tables_unread.add(r["pid"])
            elif kind == "vad_error":
                self.region_errors.add(r["pid"])
            elif kind == "packet_error":
                # Format 3 only: the packet could not be read, and no owner was written with it.
                self.packets_not_read[self.kp(unhx(r["obj"]))] = {"why": r.get("error"), "owners": None}
        # Any other kind (for example "reader_note", or r3's "nblock") carries nothing the judge needs.

    def _finish(self):
        """The checks that can only be made once every line is in."""
        if self.meta is None:
            raise FactsError("the facts file has no meta line%s" % _hint(self._from_file))
        if self.inventory is None:
            raise FactsError("the facts file has no inventory line: the reader did not finish its handle walk")
        try:
            self.kwb = self.meta["offsets"]["kwait_block"]      # where the fields of a kernel wait block sit
            self.kwb["size"], self.kwb["Object"]
        except (KeyError, TypeError):
            raise FactsError("the meta line does not give the layout of the kernel's wait block")
        if not wait_block_fits(self.kwb):
            raise FactsError("the meta line's layout of the kernel's wait block does not give each field as a whole "
                             "number inside the block")
        if self.fmt == 4:
            if self.end is None:
                raise FactsError("the facts file has no end line: it was cut short")
            # The end line holds how many lines of each kind the reader wrote. If lines went missing in
            # between, a program could look as if it had no waits at all.
            written = self.end.get("records")
            if not isinstance(written, dict) or dict(self._seen) != written:
                raise FactsError("the facts file does not hold the lines its end line counts: lines are missing "
                                 "or were added")
            self._settle_the_ended()

    def _settle_the_ended(self):
        """Which programs are taken as ended (design/OWN-READER.md, rules A109, A110, A113 and A117).

        A reader writes "exited": true with NO handle_error line and no handle line for exactly the programs
        it counts in the inventory under programs_ended. The judge's side takes a program as ended only when
        the file's lines about such programs agree with each other in every way it can check:
          - the inventory holds a count, and it is a whole number (not true, not 1.0, not "1");
          - the count is the number of programs marked so;
          - no marked program shares its number (pid) with another program line: the judge's side keeps
            programs by number, so the two lines could not be told apart, and a program that runs must not
            be given the reason of one that shows the signs. Whether Windows' list can hold two records
            with one number is not known here; a reader would write both lines;
          - no marked program has a line that only a walk of its handle table can give (HANDLE_TABLE_KINDS: a
            handle, a handle of no known type, a page of the table that was not read, a line of the second
            walk): a program marked for a null handle-table pointer whose table was walked is not one thing.
        A file that fails one of these was not written so by a reader (made or changed by hand, or damaged
        in a way the end line's counts do not show). None of its programs is taken as ended: report.py
        gives all four numbers in ONE gap of the capture and judges each marked program as not analysed
        (one that has rows, by its rows; believed or not, a mark blocks "complete": rule A119).
        The run is not stopped: a capture's facts that disagree for a reason not thought of here must still
        give findings. A file with no such mark and no count is every file from before rule A109 and most
        since: nothing is done. (A reader before rule A107 marked a program on the null pointer alone, WITH
        a handle_error line; such a program is not "marked" here, and is judged as it was then.)
        The marked programs are taken from every proc line (pids_marked), not from the flags kept for each
        number, which are the last line's: so the answer does not depend on the order of two lines with one
        number."""
        counted = self.inventory.get("programs_ended")
        marked = {pid for pid in self.pids_marked if pid not in self.tables_unread}
        if counted is None and not marked:
            return
        whole = type(counted) is int                # not True, not 1.0, not "1": the number a reader writes
        repeated = len(self.pids_marked & self.pids_repeated)
        with_handles = len(marked & self.pids_with_handles)
        if whole and counted == len(marked) and not repeated and not with_handles:
            self.ended = marked
        else:
            said = counted if whole else ("none" if counted is None else "not a whole number")
            self.ended_doubt = {"marked": len(marked), "counted": said, "repeated": repeated,
                                "with_handles": with_handles}
            self.ended_not_believed = marked

    # ---- the frozen judge's view (r3's behaviour, kept exactly) ----------------------------------------

    def kp(self, value):
        """A kernel pointer in the short form Volatility uses for object addresses; anything else unchanged."""
        return value & self.mask if value is not None and value >= KERNEL_FLOOR else value

    def kwords(self, data):
        """The 8-byte words of a piece of kernel memory, kernel pointers in the short form."""
        return {offset: self.kp(value) for offset, value in words(data).items()}

    def build_key(self):
        """r3's one-line identity of the Windows kernel. Kept only so the lab-edge output matches r3's."""
        build = self.meta.get("build") or {}
        return "|".join(str(build.get(key)) for key in ("pdb_guid", "pdb_age", "nt_build_lab"))

    def uread(self, pid, address, length):
        """`length` bytes of a program's memory at `address`, or None if they were not captured.

        The bytes must lie inside one captured window and touch none of its holes (a hole is a page that
        was not in the capture). r3 searched the windows one by one; this looks the window up in a sorted
        list, which gives the same bytes and stays fast on a large capture.
        """
        if address is None:
            return None
        windows, starts, longest = self._sorted_windows(pid)
        at = bisect.bisect_right(starts, address) - 1
        while at >= 0 and starts[at] >= address - longest:      # a window that starts this far back can still reach
            start, data, holes = windows[at]
            offset = address - start
            if address + length <= start + len(data) and not any(
                    hole < offset + length and offset < hole + size for hole, size in holes):
                return data[offset:offset + length]
            at -= 1
        return None

    def uword(self, pid, address):
        """One 8-byte word of a program's memory, or None if it was not captured."""
        raw = self.uread(pid, address, 8)
        return None if raw is None else struct.unpack("<Q", raw)[0]

    def behind_word(self, pid, address):
        """One 8-byte word of the memory behind a record's context, or None if it was not captured."""
        for start, data in self.behind.get(pid, ()):
            if start <= address and address + 8 <= start + len(data):
                return struct.unpack_from("<Q", data, address - start)[0]
        return self.uword(pid, address)          # it may lie inside a window that was captured anyway

    def region(self, pid, address):
        """Where an address lies, in r3's words. Kept only so the lab-edge output matches r3's."""
        if address is None:
            return {"kind": "unknown"}
        for start, end, file_name, _private in self.vads.get(pid, ()):
            if start <= address <= end:
                return {"kind": "file", "file": file_name} if file_name else {"kind": "private"}
        return {"kind": "unknown"}

    def listed_blocks(self):
        """Every wait block the reader found on a wait list: block address -> (object it is listed on, block).

        Worked out once and kept: it is asked for again and again.
        """
        if self._listed is None:
            self._listed = {}
            for obj, record in self.objects.items():
                for block in record.get("wait_list") or []:
                    self._listed[self.kp(unhx(block["block"]))] = (obj, block)
        return self._listed

    # ---- added for the findings and for the layout engine -----------------------------------------------

    def _sorted_windows(self, pid):
        """A program's memory windows sorted by start address, their starts, and the longest window."""
        cached = self._windows.get(pid)
        if cached is None:
            windows = sorted(self.umem.get(pid, ()), key=lambda window: window[0])
            cached = (windows, [window[0] for window in windows], max((len(w[1]) for w in windows), default=0))
            self._windows[pid] = cached
        return cached

    def region_detail(self, pid, address):
        """Where an address lies, in the words of design/OUTPUT.md section 7.

        "file"                 inside a mapped file; the path is given, and how far into the file's
                               mapping the address lies ("offset")
        "private_no_file"      inside private memory with no file behind it
        "mapped_no_file_name"  inside a shared mapping for which no file name was obtained. Volatility
                               gives the same answer for "there is no file" and "the name could not be
                               read", so the tool does not claim to know which
        "not_listed"           inside no region the reader listed
        "not_read"             the program's regions were not read, or their list was cut short
        """
        regions = self.regions.get(pid)
        if address is None or not regions:
            return {"kind": "not_read"}
        region = self.region_holding(pid, address)
        if region is not None:
            if region["file"]:
                # The offset says WHICH function of the file, to anyone who has the file. It is the
                # same on every machine with that file; the address is not.
                detail = {"kind": "file", "file": region["file"], "offset": hx(address - region["start"])}
                # WHICH function, by name, where the file's own list of exported functions says so.
                key = (str(region["file"]).lower(), region["start"])
                looked_up = self.exports.get(key, {}).get(address - region["start"])
                exact, before = looked_up or ((), None)
                if exact:
                    detail["function"] = exact[0]
                    if len(exact) > 1:
                        detail["function_also"] = list(exact[1:])
                elif before:
                    # Past the start of an exported function. Most often this place belongs to a function
                    # of the file's own that has no public name, so it is given as data and never as a name.
                    detail["nearest_function_before"] = {"name": before[0], "offset": before[1]}
                elif looked_up is not None:
                    detail["functions_list"] = "nothing_at_or_before"    # read; nothing starts at or before it
                elif key in self.exports_none:
                    detail["functions_list"] = "file_offers_none"        # a program file with no public names
                elif key in self.exports_unread:
                    not_a_program = self.exports_unread[key].startswith("not a program file")
                    detail["functions_list"] = "not_a_program_file" if not_a_program else "not_read"
                return detail
            return {"kind": "private_no_file" if region["private"] else "mapped_no_file_name"}
        # Not found. If the list of regions was cut short, the missing region may be the one we want.
        return {"kind": "not_read" if pid in self.region_errors else "not_listed"}

    def code_hint(self, pid, address):
        """A hint whether an address can hold code: "code", "unknown" or "outside".

        "code"     inside a mapped file, or inside a region the reader flagged as executable
        "unknown"  inside a listed region that is not flagged. This is NOT "no": Windows records the
                   protection a region was first reserved with, and memory made executable later (the
                   thunks of managed code, for one) still shows its first protection
        "outside"  inside no listed region at all, with the region list read in full
        """
        regions = self.regions.get(pid)
        if not regions:
            return "unknown"
        region = self.region_holding(pid, address)
        if region is not None:
            return "code" if region["file"] or region["code"] else "unknown"
        return "unknown" if pid in self.region_errors else "outside"

    def region_holding(self, pid, address):
        """The region line of a program that holds an address, or None when no line does.

        When several lines hold it, the NARROWEST answers (the smallest end minus start), and a tie goes to the
        line listed first. With lines that do not overlap, which is all a healthy capture gives, that is the
        one line that holds it, as before. Why: a facts file made on a running machine (by the plugin, or by
        the own reader before it set damaged records aside) can hold a bogus giant line listed before the true
        lines inside it; the first line that holds an address would then be the giant one. That happened on
        the first real capture of a running machine the own reader read: one line far longer than the whole
        user half held many true regions.

        A lookup is a search in a sorted list, worked out once per program (_region_index), so a capture with
        thousands of rows over programs with thousands of regions is never searched line by line."""
        points, answers = self._region_index(pid)
        at = bisect.bisect_right(points, address) - 1
        return None if at < 0 or answers[at] is None else self.regions[pid][answers[at]]

    def _region_index(self, pid):
        """(points, answers) for a program: `points` are the addresses where the answer may change (each line's
        start and the address after its end), sorted; answers[i] is the place in the program's list of the line
        that answers for every address from points[i] up to the next point, or None.

        Made by one pass over the points with a heap of the lines open there, narrowest (then first listed) on
        top; a line that ended before the point is dropped when it comes to the top. So it takes n log n steps
        for n lines, once, and each lookup log n. A line that ends before it starts never holds an address and
        is dropped at once. The facts are not changed after loading, so the index is kept."""
        cached = self._region_indexes.get(pid)
        if cached is None:
            regions = self.regions.get(pid) or []
            by_start = sorted(range(len(regions)), key=lambda index: regions[index]["start"])
            points = sorted({region["start"] for region in regions} | {region["end"] + 1 for region in regions})
            open_lines, answers, next_line = [], [], 0
            for point in points:
                while next_line < len(by_start) and regions[by_start[next_line]]["start"] <= point:
                    index = by_start[next_line]
                    heapq.heappush(open_lines, (regions[index]["end"] - regions[index]["start"], index))
                    next_line += 1
                while open_lines and regions[open_lines[0][1]]["end"] < point:
                    heapq.heappop(open_lines)
                answers.append(open_lines[0][1] if open_lines else None)
            cached = self._region_indexes[pid] = (points, answers)
        return cached

    def is_ordinary(self, pid):
        """An ordinary 64-bit program: not Windows' own kernel program and not a 32-bit program."""
        return pid != SYSTEM_PID and not (self.proc_flags.get(pid) or {}).get("wow64")

    def table_complete(self, pid):
        """True if this program's handle table was read in full, with every handle typed."""
        return (pid not in self.tables_unread and not self.pages_unreadable.get(pid)
                and not any(record.get("pid") == pid for record in self.untyped))

    def identity(self):
        """The two identities a layout can be tied to, kept apart: the kernel's and ntdll.dll's.

        ntdll.dll is the system library that owns the program-side record, so its identity matters as
        much as the kernel's. A part that the facts do not give is None, and None never matches anything.
        """
        def part(raw):
            raw = raw or {}
            if raw.get("pdb_guid") and raw.get("pdb_age") is not None:
                return {"pdb_guid": str(raw["pdb_guid"]).upper(), "pdb_age": int(raw["pdb_age"])}
            return None
        return {"kernel": part(self.meta.get("build")), "ntdll": part(self.meta.get("ntdll"))}
