#!/usr/bin/env python3
"""lab/facts_survey.py -- what the facts files the lab keeps say about the questions this repo cannot answer.
Lab use only.

WHY THIS EXISTS
    The own reader (design/OWN-READER.md) must write what the Volatility plugin writes. Some of what the plugin
    writes comes from Volatility itself, not from this repo's code: the form of the symbol file's identity,
    the order of programs and regions, the address form of a program's kernel record, the second handle walk.
    This repo may not read Volatility's source to learn those choices, and it holds no capture. So lab round
    L0 runs this script on fresh facts files from the plugin and sends the text back. The script needs no
    capture and no reader code: it reads facts files only.

WHAT IT PRINTS, PER FILE (one block)
    The answer to each question of the build plan (section 3, lab/facts_survey.py, and section 9: A2, A3, A13,
    A16), or "not present". Every answer is a count, a yes or no, a number the reader itself chose (an offset,
    a mask, an age), a fixed word the facts format defines, or the FORM of a text: its length, its case, its
    dashes. Never memory contents (names, bytes, file names, error texts) and never an address: a facts file
    holds small pieces of memory from every program, and this output is sent back from the lab as text.
    A value that is shown by a hash (short_hash) is hashed under a key drawn at random for each run and
    never printed: two hashes in one run's output match when the values do, but a guessable value (a
    common program name, a small number) cannot be found again by hashing guesses.

WHAT IT CANNOT ANSWER
    A13 asks for the table from a region's protection value to its "code" answer. A vad line of format 4
    holds the answer but not the protection value, so only the answers are counted here.

THE ORDER OF A PROGRAM'S REGIONS (A11)
    Windows keeps a program's regions in a search tree: every region in the left part of a region starts
    below it, every region in the right part above it. The facts list a program's regions in the order the
    plugin was given them, and that order is one way of walking the tree. The candidates are named (VAD_ORDERS):
    by start address, parent before its two parts (left part first, or right part first), or level by level
    (from the left, or from the right). A list of starts either can or cannot come from such a walk of SOME
    search tree, and that is all this script tests: it never sees the tree. A short or one-sided list fits
    several orders at once, so the answer is read across all programs: the order that fits every one.

USAGE
    python3 -I lab/facts_survey.py FACTS [FACTS ...]
    Exit code 0 when every file could be read, 2 when any file was refused (the others are still surveyed).
"""
import argparse
import hashlib
import hmac
import json
import re
import secrets
import sys
from collections import Counter, deque

FORMAT = 4
# A kind is a plain name (design/FACTS.md). Anything else is refused, so a kind can be printed safely.
PLAIN_KIND = re.compile(r"[a-z_]{1,64}\Z")
# A kernel object type name, such as "WaitCompletionPacket". Only such a name is printed; any other is hashed.
PLAIN_NAME = re.compile(r"[A-Za-z0-9_]{1,64}\Z")
# What meta.reader holds: "tpwaits " + the tool's version (tpwaits/collect.py writes it). Printed only in this form.
READER_FORM = re.compile(r"tpwaits [0-9][0-9A-Za-z.+-]{0,31}\Z")
# A number as the facts write it: "0x" and lower-case hex digits (report.to_bytes over "%x"), at most 64 bits.
HEX_NUMBER = re.compile(r"0x[0-9a-f]{1,16}\Z")
HEX_DIGITS = re.compile(r"[0-9A-Fa-f]+\Z")
HASH_DIGITS = 12                    # a short hash: enough to tell two values apart within one output
RUN_KEY_BYTES = 32                  # the size of the hash key, the same as SHA-256's output
# The key of short_hash, new in each run and never printed. Without it a hash of a guessable value could be
# looked up by hashing guesses; with it a hash only says "same" or "not the same" within one run's output.
RUN_KEY = secrets.token_bytes(RUN_KEY_BYTES)
# The facts nest at most three levels below a line (meta.offsets.<record>.<member>, object.wait_list and its
# entries). A line nested deeper is refused: comparing such a line with == could overflow Python's stack.
MAX_DEPTH = 16
TOP_16_BITS = 0xFFFF << 48          # set in the sign-extended form of a kernel address, clear in the 48-bit form
PAGE_LAST_BYTE = 0xFFF              # a region's last byte (vad "end" is inclusive) is the last of a 4 KB page
# The record members meta.offsets holds, by the name the facts give the record (tpwaits/collect.py
# KERNEL_STRUCTURES, design/OWN-READER-MAPS.md map B, "meta"). Written out here, not imported: a lab script
# runs alone. Only these names are printed.
OFFSET_MEMBERS = {
    "kwait_block": ("WaitListEntry", "WaitType", "BlockState", "WaitKey", "NotificationQueue", "Object"),
    "dispatcher_header": ("SignalState", "WaitListHead"),
    "object_header": ("TypeIndex", "Body"),
}
OFFSET_SOURCE = "symbols"
NTDLL_STATES = ("read", "not_read")
NTDLL_PDB = "ntdll.pdb"
HANDLE_SOURCES = ("raw", "volatility")
CROSSCHECK_CHECKS = ("not_yielded", "yielded_untyped", "differs", "volatility_only")
COUNTED_KINDS = ("crosscheck_error", "handle_error", "umem_error", "vad_error", "reader_note")
# The named orders a program's regions may be listed in (plan A11), in the order they are printed.
VAD_ORDERS = ("ascending", "descending", "parent then left then right", "parent then right then left",
              "level by level from the left", "level by level from the right")
# A program with fewer regions than this fits nearly every order. It is counted in each order it fits, like
# any program, and once more on its own, so that a reader can tell how much of a count such programs are.
FEW_REGIONS = 3
# inventory.complete is false when any of these is not zero, or when crosscheck_volatility_only or
# crosscheck_differs is not zero (tpwaits/collect.py, step 1). These four come from the plugin's own table
# walk; the two cross-check keys come from its second walk, which only Volatility gives, so they are left out.
COMPLETE_KEYS = ("pages_unreadable", "untyped", "tables_not_read", "processes_unreadable")


class FactsRefused(ValueError):
    """A file that is not a whole facts file of format 4. The text says what is wrong and where, never what
    the line holds."""


# ---- reading a facts file, strictly ---------------------------------------------------------------------

def _no_constant(name):
    """json.loads accepts NaN and Infinity; the facts never hold them."""
    raise ValueError("not a JSON number: %s" % name)


def _no_repeated_key(pairs):
    """json.loads keeps the last of two equal keys; the facts never repeat one, so a repeat is refused."""
    record = {}
    for key, value in pairs:
        if key in record:
            raise ValueError("a key is given twice")
        record[key] = value
    return record


def load_facts(path):
    """The records of the facts file at `path`, checked by check_facts().

    Raises FactsRefused when the file cannot be opened, is not UTF-8, has an empty or non-JSON line, or is
    not a whole facts file of format 4. One line per record; a final newline is allowed, a blank line is not.
    """
    try:
        with open(path, "rb") as stream:
            raw = stream.read()
    except OSError as error:
        raise FactsRefused("the file could not be opened (%s)" % (error.strerror or type(error).__name__))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise FactsRefused("the file is not UTF-8 text")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    records = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            raise FactsRefused("line %d is empty" % number)
        try:
            records.append(json.loads(line, parse_constant=_no_constant, object_pairs_hook=_no_repeated_key))
        except (ValueError, RecursionError):
            # The decoder's own message can quote the line; only the line number is given. A line nested
            # past the decoder's own limit raises RecursionError, and is just as much not a facts line.
            raise FactsRefused("line %d is not JSON" % number)
    return check_facts(records)


def _depth(value):
    """How many levels of objects and lists `value` nests (a plain value is 0). Worked out without
    recursion, so a line nested past Python's stack is measured, not crashed on."""
    deepest, waiting = 0, [(value, 0)]
    while waiting:
        value, above = waiting.pop()
        if isinstance(value, dict):
            value = list(value.values())
        if isinstance(value, list):
            deepest = max(deepest, above + 1)
            waiting.extend((item, above + 1) for item in value)
    return deepest


def _whole_number(value):
    """True for a JSON whole number; not for true or false, which Python counts as 1 and 0."""
    return type(value) is int


def check_facts(records):
    """The same list, if it is a whole facts file of format 4; else raises FactsRefused.

    Whole means: every line is a JSON object with a plain lower-case kind, nested at most MAX_DEPTH levels
    (the line itself is one); the first line is the only "meta" line and says format 4 as a whole number;
    the last line is the only "end" line, and its counts are whole numbers equal to the lines before it.
    """
    if not records:
        raise FactsRefused("the file is empty")
    for number, record in enumerate(records, 1):
        if not isinstance(record, dict):
            raise FactsRefused("line %d is not a JSON object" % number)
        if _depth(record) > MAX_DEPTH:
            raise FactsRefused("line %d is nested too deeply (more than %d levels)" % (number, MAX_DEPTH))
        kind = record.get("kind")
        if not isinstance(kind, str) or not PLAIN_KIND.match(kind):
            raise FactsRefused("line %d has no kind of plain lower-case letters" % number)
        if kind == "meta" and number != 1:
            raise FactsRefused("line %d is a second first line (kind meta)" % number)
        if kind == "end" and number != len(records):
            raise FactsRefused("line %d is an end line before the last line" % number)
    if records[0]["kind"] != "meta":
        raise FactsRefused("line 1 is not the first line (kind meta)")
    written = records[0].get("format")
    if not _whole_number(written) or written != FORMAT:        # not 4.0 or true: the reader writes the number
        raise FactsRefused("the first line says format %s, not %d" % (_number_or_form(written), FORMAT))
    if records[-1]["kind"] != "end":
        raise FactsRefused("the last line is not the end line")
    counts = records[-1].get("records")
    if not isinstance(counts, dict) or not all(_whole_number(count) for count in counts.values()):
        raise FactsRefused("the end line's counts are not whole numbers")
    if counts != dict(Counter(record["kind"] for record in records[:-1])):
        raise FactsRefused("the end line's counts do not agree with the lines before it")
    return records


# ---- forms: how a value looks, without what it says --------------------------------------------------------

def short_hash(value):
    """HASH_DIGITS hex digits of HMAC-SHA256 under RUN_KEY, over a text's UTF-8 bytes or, for any other
    value, over its JSON text with sorted keys. Two equal values give the same hash within one run; across
    runs the key differs, so a hash cannot be matched to a guessed value.

    A text from the facts can hold lone surrogates (JSON allows them), so it is encoded with surrogatepass."""
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True)
    data = value.encode("utf-8", "surrogatepass")
    return hmac.new(RUN_KEY, data, hashlib.sha256).hexdigest()[:HASH_DIGITS]


def _case(text):
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return "none"
    if all(c.isupper() for c in letters):
        return "upper"
    return "lower" if all(c.islower() for c in letters) else "mixed"


def text_form(text):
    """The form of a text: its length, whether it is hex digits only, its case, its dashes and braces."""
    return "text, length %d, hex digits only: %s, case: %s, dashes %d, braces: %s" % (
        len(text), _yes(HEX_DIGITS.match(text)), _case(text), text.count("-"), _yes("{" in text or "}" in text))


def value_form(value):
    """The form of any JSON value. Only a whole number or a yes/no is shown as itself: no other value says
    anything here that is not already its form."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return "number %d" % value
    if isinstance(value, float):
        return "a fractional number"
    if isinstance(value, str):
        return text_form(value)
    if isinstance(value, list):
        return "a list of %d" % len(value)
    return "an object of %d keys" % len(value)


def _number_or_form(value):
    return str(value) if isinstance(value, int) and not isinstance(value, bool) else value_form(value)


def _yes(flag):
    return "yes" if flag else "no"


def _hex_number(value):
    """The number a facts hex text holds, or None when the value is not in that form."""
    if isinstance(value, str) and HEX_NUMBER.match(value):
        return int(value, 16)
    return None


def _plain_name(name):
    return name if isinstance(name, str) and PLAIN_NAME.match(name) else "<odd name, hash %s>" % short_hash(name)


def _by_name(names):
    """'Event 2, WaitCompletionPacket 2' from the names found, in any JSON form. A name that is not plain
    (a list or an object included) is counted by its hash, so no value can stop the count."""
    shown = Counter(_plain_name(name) for name in names)
    return ", ".join("%s %d" % (name, shown[name]) for name in sorted(shown))


def json_key(value):
    """A value as its JSON text with sorted keys: a key any value can be counted or matched by, a list or an
    object included (Python cannot count those as they are). 1 and true give different keys."""
    return json.dumps(value, sort_keys=True)


def _count_words(values, words):
    """(count of each of `words`, count of the other values) among `values`. A value is matched by its JSON
    text, so a list or an object is counted as other rather than stopping the count."""
    found = Counter(json_key(value) for value in values)
    known = {word: found[json_key(word)] for word in words}
    return known, sum(found.values()) - sum(known.values())


# ---- the questions ------------------------------------------------------------------------------------------

def _of_kind(records, kind):
    return [record for record in records if record["kind"] == kind]


def _field(name, holder, key, form=value_form):
    """'name: <form>' for holder[key], or 'name: not present'."""
    if not isinstance(holder, dict) or key not in holder:
        return "%s: not present" % name
    return "%s: %s" % (name, form(holder[key]))


def reader_line(meta):
    """Which reader wrote the file. A19: every comparison is between fresh runs, so this says which version."""
    reader = meta.get("reader")
    return "reader: " + (reader if isinstance(reader, str) and READER_FORM.match(reader) else value_form(reader))


def build_lines(meta):
    """The form of the kernel's symbol identity as the plugin writes it (pdb_guid, pdb_age, pe_version_string)."""
    build = meta.get("build")
    return [_field("build.pdb_guid", build, "pdb_guid"), _field("build.pdb_age", build, "pdb_age"),
            _field("build.pe_version_string", build, "pe_version_string")]


def layer_mask_line(meta):
    """The kernel layer's address mask: a number Volatility chooses, printed only in the facts' hex form."""
    def form(value):
        return value if _hex_number(value) is not None else value_form(value)
    return _field("layer_address_mask", meta, "layer_address_mask", form)


def offsets_lines(meta):
    """The record offsets the symbols gave, as numbers. Only the members the plugin asks for are named."""
    offsets = meta.get("offsets") if isinstance(meta.get("offsets"), dict) else {}
    lines = []
    for record, members in OFFSET_MEMBERS.items():
        found = offsets.get(record)
        if not isinstance(found, dict):
            lines.append(_field("offsets." + record, offsets, record))
            continue
        known = set(members) | {"size"}
        parts = []
        for key in sorted(k for k in found if k in known or k == "source"):
            if key == "source":
                parts.append("source " + (OFFSET_SOURCE if found[key] == OFFSET_SOURCE else value_form(found[key])))
            else:
                parts.append("%s %s" % (key, _number_or_form(found[key])))
        missing = len(known - set(found))
        other = len([k for k in found if k not in known and k != "source"])
        parts += ["missing members %d" % missing] if missing else []
        parts += ["other keys %d" % other] if other else []
        lines.append("offsets.%s: %s" % (record, ", ".join(parts)))
    return lines


def ntdll_lines(meta):
    """ntdll.dll's identity: its state, and the form of its pdb_guid and pdb_name."""
    ntdll = meta.get("ntdll")

    def state(value):
        return value if value in NTDLL_STATES else value_form(value)

    def name(value):
        if not isinstance(value, str):
            return value_form(value)
        return "length %d, is %s ignoring case: %s" % (len(value), NTDLL_PDB, _yes(value.lower() == NTDLL_PDB))
    return [_field("ntdll.state", ntdll, "state", state), _field("ntdll.pdb_guid", ntdll, "pdb_guid"),
            _field("ntdll.pdb_name", ntdll, "pdb_name", name)]


def eprocess_line(records):
    """How many proc lines give the program's kernel record in the sign-extended form (top 16 bits set)."""
    procs = _of_kind(records, "proc")
    numbers = [_hex_number(record.get("eprocess")) for record in procs]
    high = sum(1 for n in numbers if n is not None and n & TOP_16_BITS == TOP_16_BITS)
    low = sum(1 for n in numbers if n is not None and n & TOP_16_BITS == 0)
    # A value that is not a hex number, or has only some of the top bits set, is in neither form. It is
    # counted apart, so that nothing is called one form or the other by a guess.
    return ("eprocess on proc lines: %d in all, %d with the top 16 bits set, %d with them clear, %d in neither form"
            % (len(procs), high, low, len(procs) - high - low))


def _ascends(values):
    """'yes', 'no', or 'not told' when a value is missing."""
    if any(value is None for value in values):
        return "not told"
    return _yes(all(a < b for a, b in zip(values, values[1:])))


def proc_order_line(records):
    """Whether the programs come in ascending pid order, ascending eprocess order, both or neither."""
    procs = _of_kind(records, "proc")
    pids = [r.get("pid") if isinstance(r.get("pid"), int) and not isinstance(r.get("pid"), bool) else None for r in procs]
    places = [_hex_number(r.get("eprocess")) for r in procs]
    return "proc order: ascending by pid: %s, ascending by eprocess: %s" % (_ascends(pids), _ascends(places))


def vad_end_line(records):
    """How many regions end somewhere other than the last byte of a page (end is inclusive)."""
    ends = [_hex_number(record.get("end")) for record in _of_kind(records, "vad")]
    odd = sum(1 for end in ends if end is not None and end & PAGE_LAST_BYTE != PAGE_LAST_BYTE)
    return ("vad ends: %d in all, %d whose low 12 bits are not 0xfff, %d not a hex number"
            % (len(ends), odd, sum(1 for end in ends if end is None)))


def vad_order_line(records):
    """In how many programs the region starts ascend, in the order the file lists them."""
    starts = {}
    for record in _of_kind(records, "vad"):
        starts.setdefault(json_key(record.get("pid")), []).append(_hex_number(record.get("start")))
    told = Counter(_ascends(values) for values in starts.values())
    return ("vad starts ascend within a program: yes in %d programs, no in %d, not told in %d"
            % (told["yes"], told["no"], told["not told"]))


def _parent_first(starts):
    """True when the starts can be a walk of a search tree that visits a region, then all of its left part,
    then all of its right part.

    The check keeps the regions whose right part may still come (the stack) and the start of the last region
    whose left part is closed (low). A start below `low` would lie in a part that is already closed."""
    low, open_regions = None, []
    for start in starts:
        if low is not None and start < low:
            return False
        while open_regions and start > open_regions[-1]:
            low = open_regions.pop()
        open_regions.append(start)
    return True


def _level_by_level(starts):
    """True when the starts can be a walk of a search tree that visits it level by level, each level from the
    left: a region's left part's top, then its right part's top, in the order the regions were met.

    Each region met is kept with the range its part may hold (below, above). The parts of the regions waiting
    never overlap, so a start that fits the next waiting region's left or right range can only be that part's
    top: nothing is guessed."""
    if not starts:
        return True
    waiting, at = deque([(starts[0], None, None)]), 1
    while waiting and at < len(starts):
        start, below, above = waiting.popleft()
        if at < len(starts) and starts[at] < start and (below is None or starts[at] > below):
            waiting.append((starts[at], below, start))
            at += 1
        if at < len(starts) and starts[at] > start and (above is None or starts[at] < above):
            waiting.append((starts[at], start, above))
            at += 1
    return at == len(starts)


def orders_that_fit(starts):
    """The names of VAD_ORDERS a list of region starts fits. None of them when a start is there twice: a
    search tree holds each start once.

    A walk that takes the right part first is the left-first walk of the tree's mirror image, and the mirror
    image of a search tree is the search tree of the starts with their signs turned."""
    if len(set(starts)) != len(starts):
        return []
    mirrored = [-start for start in starts]
    fits = {"ascending": all(a < b for a, b in zip(starts, starts[1:])),
            "descending": all(a > b for a, b in zip(starts, starts[1:])),
            "parent then left then right": _parent_first(starts),
            "parent then right then left": _parent_first(mirrored),
            "level by level from the left": _level_by_level(starts),
            "level by level from the right": _level_by_level(mirrored)}
    return [name for name in VAD_ORDERS if fits[name]]


def vad_walk_line(records):
    """A11: how many programs' regions fit each named order, as the file lists them."""
    starts = {}
    for record in _of_kind(records, "vad"):
        starts.setdefault(json_key(record.get("pid")), []).append(_hex_number(record.get("start")))
    fitting, none, not_told, few = Counter(), 0, 0, 0
    for values in starts.values():
        if any(value is None for value in values):
            not_told += 1
            continue
        if len(values) < FEW_REGIONS:
            few += 1
        names = orders_that_fit(values)
        fitting.update(names)
        none += not names
    return ("vad order, programs it fits (a program can fit several): %s | fits none %d, not told %d, "
            "fewer than %d regions %d" % (", ".join("%s %d" % (name, fitting[name]) for name in VAD_ORDERS),
                                          none, not_told, FEW_REGIONS, few))


def vad_code_line(records):
    """A13, as far as the facts go: how many regions are answered true, false or null for "may hold code"."""
    answers = Counter(json_key(record.get("code")) for record in _of_kind(records, "vad"))
    other = sum(answers.values()) - answers["true"] - answers["false"] - answers["null"]
    return ("vad code answers (the facts hold no protection value): true %d, false %d, null %d%s"
            % (answers["true"], answers["false"], answers["null"], ", other %d" % other if other else ""))


def handle_lines(records):
    """The handle lines by source and with a name; the cross-check notes by check; the error lines by kind."""
    handles = _of_kind(records, "handle")
    sources, other = _count_words((record.get("source") for record in handles), HANDLE_SOURCES)
    checks, unknown = _count_words((record.get("check") for record in _of_kind(records, "handle_crosscheck")),
                                   CROSSCHECK_CHECKS)
    shown = ["%s %d" % (check, checks[check]) for check in CROSSCHECK_CHECKS if checks[check]]
    shown += ["other %d" % unknown] if unknown else []
    kinds = Counter(record["kind"] for record in records)
    return ["handle lines: %d in all, source raw %d, source volatility %d%s, with a name %d"
            % (len(handles), sources["raw"], sources["volatility"], ", other source %d" % other if other else "",
               sum(1 for record in handles if "name" in record)),
            "handle_crosscheck by check: " + (", ".join(shown) or "none"),
            "lines of kind: " + ", ".join("%s %d" % (kind, kinds[kind]) for kind in COUNTED_KINDS)]


def types_line(meta):
    """How many object types Volatility's type map held, and whether it found the per-boot cookie."""
    return "types_known: %s, cookie_found: %s" % (_number_or_form(meta.get("types_known")),
                                                  value_form(meta.get("cookie_found")))


def volatility_only_lines(records):
    """A2. The handles that only Volatility's own walk supplied, by type, and the object and packet lines
    reached only through them: no handle of the plugin's own walk holds the same object."""
    handles = _of_kind(records, "handle")
    theirs = [record for record in handles if record.get("source") == "volatility"]
    raw_objects = {json_key(record.get("obj")) for record in handles if record.get("source") != "volatility"}
    only = {json_key(record.get("obj")) for record in theirs} - raw_objects
    first = "handles only Volatility's walk supplied: %d" % len(theirs)
    if theirs:
        first += ", by type: " + _by_name(record.get("type") for record in theirs)
    objects = [record for record in _of_kind(records, "object") if json_key(record.get("obj")) in only]
    by_type = " (%s)" % _by_name(record.get("type") for record in objects) if objects else ""

    def reached(kind):
        return sum(1 for record in _of_kind(records, kind) if json_key(record.get("obj")) in only)
    return [first, "reached only through them: objects %d%s, packets %d, packets not read %d"
            % (len(objects), by_type, reached("packet"), reached("packet_not_read"))]


def complete_line(records):
    """A3. inventory.complete as written, and what it would be without the two cross-check counts."""
    inventory = _of_kind(records, "inventory")
    if not inventory:
        return "inventory.complete: not present"
    totals = inventory[0]
    without = not any(totals.get(key) for key in COMPLETE_KEYS)
    return "inventory.complete: %s, without the cross-check counts: %s" % (
        value_form(totals.get("complete")), value_form(without))


def exited_line(records):
    """A16. Programs marked exited, and whether a handle_error line for the same pid comes after them."""
    exited = 0
    waiting = Counter()             # pid -> exited programs of that pid not yet followed by a handle_error line
    followed = 0
    for record in records:
        pid = json_key(record.get("pid"))
        if record["kind"] == "proc" and record.get("exited") is True:
            exited += 1
            waiting[pid] += 1
        elif record["kind"] == "handle_error" and waiting[pid]:
            followed += waiting.pop(pid)
    return "programs marked exited: %d, with a handle_error line %d, without %d" % (exited, followed, exited - followed)


def survey(records):
    """The answers for one checked facts file, one line each, in the order of the build plan's questions."""
    meta = records[0]
    return ([reader_line(meta)] + build_lines(meta) + [layer_mask_line(meta)] + offsets_lines(meta)
            + ntdll_lines(meta) + [eprocess_line(records), proc_order_line(records), vad_end_line(records),
                                   vad_order_line(records), vad_walk_line(records), vad_code_line(records)]
            + handle_lines(records) + [types_line(meta)] + volatility_only_lines(records)
            + [complete_line(records), exited_line(records)])


def main(argv=None):
    parser = argparse.ArgumentParser(description="Forms, counts and yes/no answers from facts files; never contents.")
    parser.add_argument("facts", nargs="+")
    args = parser.parse_args(argv)
    status = 0
    for path in args.facts:
        print("== facts file: %s" % path)
        try:
            records = load_facts(path)
        except FactsRefused as refused:
            print("refused: %s" % refused)
            status = 2
            continue
        print("\n".join(survey(records)))
    return status


if __name__ == "__main__":
    sys.exit(main())
