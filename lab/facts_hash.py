#!/usr/bin/env python3
"""lab/facts_hash.py -- one hash per facts file, leaving out only the reader's version text. Lab use only.

WHY THIS EXISTS
    The reader's logic moved out of the Volatility plugin into tpwaits/collect.py (slice S1 of
    design/OWN-READER.md). The move must not change the plugin's facts by one byte. On this machine the
    golden files show that for made-up captures; in the lab, round L1 shows it for real ones: the plugin
    of the kit before the move and of the kit after it read the same capture, and their facts must be the
    same. The first line of a facts file names the reader's version ("reader"), which differs between two
    kits for no reason of the logic. So the lab compares this hash, which leaves that one text out.

WHAT IS HASHED, AND WHY THE HASH STANDS FOR THE BYTES
    The file's own bytes, line by line. Only the first line, the meta line, is written again without its
    "reader" key before it is hashed. So that "the same hash" means "the same bytes but for that text", every
    line must be exactly what the tool writes for its record (JSON with sorted keys, one record per line,
    as tpwaits/report.py to_bytes writes it). A line that only reads the same (other spacing, another key
    order, a key given twice, another line ending) is refused, not hashed.

WHAT IS REFUSED
    Anything that is not a plain file. A file that is empty, not UTF-8, or whose last line does not end. A
    line that is not one JSON object in the tool's own form, or whose kind is not a short plain word. A
    first line that is not the meta line, or whose reader text is missing or does not name this tool; a
    second meta line. A file that does not close with its "end" line, that holds an "end" line before the
    last, or whose "end" line does not count the lines before it: such a file was cut short, lost a line,
    or is two files in one.
    And four things the tool never writes, refused so that the answer does not depend on which Python runs
    this script (one Python takes minutes over a very long number where another refuses it; they differ on
    how deep a line may nest) and so that the script's own memory stays small: a line longer than LINE_CAP,
    a whole number of more than INT_DIGITS digits, a line nested deeper than MAX_DEPTH levels, and more than
    MAX_KINDS kinds of line in one file. Whether a file is refused is the same on every Python; the reason
    given for a line nested a thousand levels deep is not (one says it is nested too deep, another that it
    is not JSON).

WHAT THIS DOES NOT SHOW
    That the facts are right, or that the file is what a reader wrote: anyone can write a file these rules
    accept. It shows that two files hold the same bytes but for the reader's version text.

WHAT IT PRINTS
    One line per file: the SHA-256, the number of lines, the path. Nothing from inside a file, ever: a facts
    file holds small pieces of memory. A refusal names a line's number and a fixed reason, never its text.

USAGE
    python3 -I lab/facts_hash.py FACTS [FACTS ...]
    Exit code 0 when every file was hashed, 2 when one could not be used (the others are still hashed).
"""
import hashlib
import json
import os
import re
import stat
import sys
from collections import Counter

READER_FIELD = "reader"                 # the first line's text that names the reader's version
READER_PREFIX = "tpwaits "              # how that text begins; anything else is not a reader's version
META_KIND = "meta"                      # the kind of a facts file's first line, and of no other
END_KIND = "end"                        # the kind of its last line, and of no other: it counts the others
# A kind is a short word of lower-case letters and underscores: every kind the tool writes is. The kinds met
# are kept while a file is read (to check the end line). So that this table stays small whatever the file
# holds, a kind has a longest length and a file a largest number of kinds: format 4 has about thirty.
PLAIN_KIND = re.compile(r"[a-z_]{1,64}\Z")
MAX_KINDS = 64
# No line the tool writes comes near this (the longest are a few thousand bytes). A longer one is refused
# before it is read whole, so one endless line is never taken into memory. What a line needs once it is
# parsed is bounded by this too. A file's size is not bounded, and need not be: it is read a line at a time,
# and what is kept from one line to the next is the hash, one record and the table of kinds (MAX_KINDS).
LINE_CAP = 16 * 1024 * 1024
INT_DIGITS = 32                         # the tool's longest whole numbers have 20 digits (64-bit values)
MAX_DEPTH = 16                          # a line of facts nests a few levels; the line itself is one
# Opened without waiting, so that a pipe with no writer is refused at once and not waited on for ever.
OPEN_NO_WAIT = getattr(os, "O_NONBLOCK", 0)
# On Windows a file opened this way would otherwise be read as text: a CR LF line end would arrive as LF, and
# the hash would no longer stand for the bytes. Other systems have no such flag and need none.
OPEN_AS_BYTES = getattr(os, "O_BINARY", 0)


class NotFacts(ValueError):
    """The file is not a whole facts file in the tool's own form. The message says why, in one line."""


def _as_the_tool_writes(record):
    """One record as bytes, the way the tool writes a line of facts (tpwaits/report.py, to_bytes)."""
    return (json.dumps(record, sort_keys=True) + "\n").encode("utf-8")


class _NumberTooLong(ValueError):
    """A whole number with more digits than the tool ever writes. Raised while a line is parsed."""


def _whole_number(digits):
    """What json.loads is told to make of a whole number's text: the number, unless it is too long to be the
    tool's. (Left to itself, Python would spend minutes on a number of a million digits, or refuse it,
    depending on its version.)"""
    if len(digits.lstrip("-")) > INT_DIGITS:            # the limit counts digits; a minus sign is not one
        raise _NumberTooLong()
    return int(digits)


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
    """The JSON object of one line of the file (bytes, with its line end).

    Raises NotFacts, naming the line's number and never its text, when the line is longer than LINE_CAP,
    does not end, is not UTF-8, is not one JSON object, holds a number or a nesting the tool never writes,
    does not name its kind, or is not byte for byte what the tool writes for that object. That last rule
    also refuses a key given twice: the object holds the key once, so what the tool would write for it can
    never be the line.
    """
    if len(line) > LINE_CAP:
        raise NotFacts("line %d is longer than any line the tool writes" % number)
    if not line.endswith(b"\n"):
        raise NotFacts("line %d does not end: the file may be cut short" % number)
    try:
        record = json.loads(line.decode("utf-8"), parse_int=_whole_number)
    except UnicodeDecodeError:
        raise NotFacts("line %d is not UTF-8 text" % number)
    except _NumberTooLong:
        raise NotFacts("line %d holds a number longer than any the tool writes" % number)
    except (ValueError, RecursionError):        # RecursionError: nested deeper than this Python reads at all
        raise NotFacts("line %d is not JSON" % number)
    if not isinstance(record, dict):
        raise NotFacts("line %d is not a JSON object" % number)
    if _depth(record) > MAX_DEPTH:              # before the line is written again, which would not go that deep
        raise NotFacts("line %d is nested deeper than any line the tool writes" % number)
    if not isinstance(record.get("kind"), str) or not PLAIN_KIND.match(record["kind"]):
        raise NotFacts("line %d does not name its kind" % number)
    if _as_the_tool_writes(record) != line:
        raise NotFacts("line %d is not written the way the tool writes facts" % number)
    return record


def _meta_without_reader(meta):
    """The meta line's bytes with the reader's version text taken out. Raises NotFacts when it has none.

    A missing or odd reader text is refused, not skipped: leaving out "whatever is there" could hide a real
    difference between two files.
    """
    if meta["kind"] != META_KIND:
        raise NotFacts("the first line is not the meta line")
    reader = meta.get(READER_FIELD)
    if not isinstance(reader, str) or not reader.startswith(READER_PREFIX):
        raise NotFacts("the meta line has no reader's version text")
    return _as_the_tool_writes({key: value for key, value in meta.items() if key != READER_FIELD})


def _lines(stream):
    """The lines of an open file, one at a time, none read further than LINE_CAP + 1 bytes."""
    return iter(lambda: stream.readline(LINE_CAP + 1), b"")


def _counts_as_text(counts):
    """A table of counts as text, so that 1, 1.0 and true are told apart when two tables are compared."""
    return json.dumps(counts, sort_keys=True)


def _hash_lines(stream):
    """(SHA-256 as hex, number of lines) of an open facts file, read a line at a time.

    Raises NotFacts for a line _record or _meta_without_reader refuses, for a file with no line, for a meta
    line after the first or an end line before the last, for more than MAX_KINDS kinds of line, and for a
    file whose last line is not the "end" line with the count of every kind of line before it.
    """
    digest, kinds, last, number = hashlib.sha256(), Counter(), None, 0
    for number, line in enumerate(_lines(stream), 1):
        record = _record(line, number)
        digest.update(_meta_without_reader(record) if number == 1 else line)
        if number > 1 and record["kind"] == META_KIND:
            raise NotFacts("line %d is a second meta line" % number)
        if last is not None:
            if last["kind"] == END_KIND:            # an end line with a line after it
                raise NotFacts("line %d is an end line before the last line" % (number - 1))
            kinds[last["kind"]] += 1                # every line but the last, which must be the "end" line
            if len(kinds) > MAX_KINDS:
                raise NotFacts("line %d brings more kinds of line than the tool writes" % (number - 1))
        last = record
    if last is None:
        raise NotFacts("the file is empty")
    if last["kind"] != END_KIND or _counts_as_text(last.get("records")) != _counts_as_text(dict(kinds)):
        raise NotFacts("the file does not close with an end line that counts its lines: it may be cut short")
    return digest.hexdigest(), number


def hash_file(path):
    """(SHA-256 as hex, number of lines) of the facts file at `path`, the reader's version text left out.

    Raises NotFacts for anything this script refuses (see WHAT IS REFUSED), OSError when the file cannot be
    opened or read, ValueError when the path is one the system does not take at all, and MemoryError when
    the machine has too little memory for one line. Only a plain file is read: a folder, a pipe or a device
    is refused without reading it.
    """
    descriptor = os.open(path, os.O_RDONLY | OPEN_NO_WAIT | OPEN_AS_BYTES)
    try:
        # Asked of the open descriptor, not of the path: what was opened is what is checked. A folder is
        # refused here, before Python is asked to read it as a file (which it would turn down its own way).
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise NotFacts("not a plain file")
    except BaseException:
        os.close(descriptor)                                    # nothing has taken the descriptor over yet
        raise
    with os.fdopen(descriptor, "rb") as stream:                 # from here on the stream owns and closes it
        return _hash_lines(stream)


def _shown(path):
    """A path in a form every screen can print, on one line: whatever is not a plain printable ASCII
    character (a line end and other control characters too) is written as an escape."""
    return path.encode("unicode_escape").decode("ascii")


def main(argv=None):
    """Hash every file named on the command line. Returns the exit code (see USAGE)."""
    paths = sys.argv[1:] if argv is None else list(argv)
    if not paths:
        print("usage: python3 -I lab/facts_hash.py FACTS [FACTS ...]", file=sys.stderr)
        return 2
    code = 0
    for path in paths:
        try:
            digest, lines = hash_file(path)
        except NotFacts as error:
            reason = str(error)
        except OSError as error:
            reason = error.strerror or type(error).__name__    # the system's own words, never the file's
        except ValueError:
            reason = "the path cannot be used"                 # a path the system does not take at all
        except MemoryError:
            reason = "not enough memory to read it"
        else:
            print("%s  %d lines  %s" % (digest, lines, _shown(path)))
            continue
        print("could not use %s: %s" % (_shown(path), reason), file=sys.stderr)
        code = 2
    return code


if __name__ == "__main__":
    sys.exit(main())
