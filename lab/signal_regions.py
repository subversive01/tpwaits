#!/usr/bin/env python3
"""lab/signal_regions.py -- for each row with the signal function_in_no_file: what is the region its function
lies in like? From a facts file and the findings file judged from it. Lab use only.

FOR CAPTURES OF THE LAB'S THROWAWAY MACHINES ONLY
    The script prints no address as a number. But it prints sizes and distances, and those are differences
    between two addresses of one program: in some cases a reader can work an address of that program out from
    them (NO ADDRESS THROUGH A DISTANCE OR A SIZE says which were found). On a lab machine that is made for a
    test and thrown away, such an address is of no account. NEVER POST THIS SCRIPT'S OUTPUT FOR A CAPTURE OF A
    REAL MACHINE.

WHY THIS EXISTS
    In lab order a46 two captures of Windows 10 with a user logged on had 4 and 7 rows with the signal
    function_in_no_file, all verified waits in svchost.exe and RuntimeBroker: seven in private memory and four
    in a mapping for which no file name was read. The other captures of that order had none. What
    these rows are is not known. The capture files are gone; their facts and findings files are kept. A
    findings row says only the KIND of place its function lies in. The facts file holds every region line of
    the program (start, end, file name, "private", "code"). This script reads the two files together and says,
    for each such row, what its region line is like, so the question can be narrowed without a capture.

WHAT IT DOES NOT DO
    It gives no verdict. A row whose function lies in a region marked code is not thereby explained. A row
    whose function lies in a region not marked code is not thereby a fault of the reader. A row in no region
    line is not thereby either. The script lists what the two files hold, and where they cannot say a thing it
    says that they cannot.

WHAT THE "private" AND "code" ANSWERS OF A REGION LINE ARE (from the readers' code and the design pages)
    Each region line ("vad" line) of a facts file is one record of the kernel's tree of a program's memory
    regions, as the reader found it in the capture (tpwaits/collect.py writes one line per region).
    "private"   The own reader (tpwaits/own/regions.py, OwnRegion.private) gives true when the bit
                u.VadFlags.PrivateMemory of the region's record is 1. The Volatility plugin
                (tpwaits/volplugin/tpwaits_plugin.py, VolRegion.private) gives Volatility's
                get_private_memory() of the record. tpwaits/source.py says what it stands for: the program's
                private memory, which no file can be behind. A region that is not private and has no file name
                is a mapping whose file name was not read: Volatility gives the same answer for "there is no
                file" and "the name could not be read", so the files cannot say which (design/FACTS.md).
    "code"      The own reader reads the 5-bit protection index u.VadFlags.Protection of the region's record and
                looks it up in CODE_BY_PROTECTION (tpwaits/own/regions.py): true where the index's low three
                bits are 2, 3, 6 or 7, the executable protections in the public description of that index.
                Microsoft does not document this index: the table is the tool's reading of public write-ups, and
                it agreed with the plugin's answer on the lab's captures it was compared on; an index none of
                their regions held was not tested (tpwaits/own/regions.py). The plugin gives true when the
                name of the protection Volatility reads for the record holds EXECUTE (tpwaits_plugin.py,
                code_reader). The answer is null where the reader could not give one.
    What they can NOT say. Both are read from the region's record, not from its pages. design/FACTS.md,
    tpwaits/facts.py (code_hint) and tpwaits_plugin.py (protection_reader) say that the protection in the record
    is the one the region was first reserved with, and that memory made executable later still shows its first
    protection. So, by those pages, "code" describes the region as it was made, not the protection of its
    pages at the moment of the capture; "code no" does not say that no page of the region could run, and
    "code yes" does not say that a page of it could. This script does not check that claim of the design pages:
    it only repeats it. For "private" the code and the pages say no such thing: whether the bit describes the
    region as it was made or as it is at the moment of the capture, the reader does not record which. Neither
    answer says what the memory holds, who wrote it, or when.

WHAT THE FINDINGS HOLD ABOUT THEIR FACTS FILE
    No hash and no name of the facts file they were judged from (their first line was looked at for one). So
    the two files are held against each other on what both hold, before anything is printed (THE PAIR CHECK).

WHICH FUNCTION, WHICH REGION
    "Its function" is the one tpwaits/signals.py means: behind Windows' helper where the row shows one, else the
    record's own. The rows that show a function are the armed, verified waits and the armed timers
    (signals.ARMED, with a function given). The region line that holds a function is the one the tool takes
    (tpwaits/facts.py, Facts.region_holding): where several lines hold it, the narrowest, and on a tie the one
    listed first. A region line's last byte is its "end": its size is end - start + 1 bytes.

THE PAIR CHECK
    Nothing is printed unless all of these hold; else one line on standard error says how many differ of how
    many (no address, no name) and the exit code is 2:
      - for every row that shows a function, the kind of place the facts give for it (Facts.region_detail) is
        the kind the row gives, and for a place in a file the distance into the file's mapping is the same;
      - the program lines of the findings are the programs of the facts, by number and by name as the tool
        shows it, in the same order;
      - the Windows build, the facts format, the capture_taken word, the handle count and the capture's clocks
        in the findings' first line are the ones in the facts.
    Two arguments given in the wrong order are refused with words of their own.
    What the check cannot see. The findings keep no bounds of a region that is not a file. So a facts file whose
    region lines differ from the true ones only in ways that leave every row's kind of place the same (a line
    moved, widened or narrowed, or its "private" or "code" answer changed) passes this check, and the sizes,
    answers and distances printed are then those of the facts file given. The two SHA-256 lines of block 1 are
    how an operator can confirm that the facts file is the one the lab kept beside these findings.

THE FINDINGS ON THEIR OWN
    The findings file is refused, in one line, where the tool would not have written it so: a row with no
    program number; a row that shows a function in a shape this script cannot read; and a row that carries the
    signal function_in_no_file while its kind of place is not one of signals.NO_FILE, or lacks it while it is
    (tpwaits/signals.py puts it on exactly those rows). The refusals of the tool's readers are passed on in
    one line (scrubbed, then passed through the tool's own function for capture text and cut to 300
    characters), with two kinds of text put out of sight ("(not shown)", see scrubbed()):
      - each word (a run with no space and no parenthesis) that holds "0x", a digit followed by a colon and
        more text, a run of 8 or more hex digits, a slash or a backslash: so every row id (it holds a process
        number and an address), every address written so, and every path with a slash or a backslash;
      - each value the reader quotes in single or double quotes, unless it is one plain word of the letters a
        to z and underscores.
    Everything else in the reader's words is shown. That includes a quoted value that is one such plain word,
    and a value a reader gives in parentheses without quotes: the baseline reader (baseline.key_of) names so
    the unknown value of a row's kind, status or reason, of a signal's name, of a made_with word or of a
    region's kind ("... this version does not know (VALUE)", cut by that reader to 80 characters). A reviewer
    showed that for findings damaged by hand such a value still shows, unless one of its words falls under
    the first rule above.

WHAT IT PRINTS
    The line numbers below are the blocks' own; each block starts with its number.

    1. the pair
       facts sha256: ...          the SHA-256 of the bytes of the facts file
       findings sha256: ...       the SHA-256 of the bytes of the findings file
       windows build: number N | lab TEXT      the findings' nt_build_number and nt_build_lab ("not given"
                                  where absent); the facts hold the same, by the pair check
       capture_taken: WORD        the findings' word: paused, running or not_known
       layout evidence: WORD | callback position: WORD      the findings' words for the layout
       program lines: N | rows: N | rows that show a function: N
       rows with the signal function_in_no_file: N | private_no_file: N | mapped_no_file_name: N |
           not_listed: N          those rows, by the kind of place the findings give (one line)

    2. the rows with that signal, numbered, in the order of the findings, at most ROWS_SHOWN (and a line
       "and N more rows with the signal, not shown"). Each line holds, parted by " | ":
       - the program's name as the tool shows it, and which process of that name it is: this script's own count
         in the order of the findings' program lines ("svchost.exe, the 3rd of 22"), never the process number;
         "not on a program line" for a row whose process has none;
       - the row's kind and status, then "other signals: ..." (the names of its other signals, or "none");
       - "waits on: TYPE": the type of the object the row waits on, where the row gives it, else "not given"
         (the type only, never the object's name). It is shown only when it is a plain word: letters, digits,
         spaces and underscores, starting with a letter, at most 40 characters; anything else, such as "0x0" or
         text shaped like a row id in findings edited by hand, is "(not shown)". The other words this block
         takes from the findings (the row's kind and status, the names of its signals, the made_with word, the
         kind of place) are each refused unless they are on the tool's own list (baseline.key_of, report.WHERE);
         so are the words of block 1 (report.CAPTURE_TAKEN, baseline.LAYOUT_EVIDENCE and CALLBACK_POSITIONS);
       - "function: from the record itself", or "function: from behind Windows' helper (WORD)" where WORD is
         the findings' made_with word;
       - "findings: KIND": the kind of place the findings give;
       - for a function in a region line: "region A: N pages, private yes, code no, file name no, function at
         +0x..." (or "function at: distance not shown (WHY)", see NO ADDRESS THROUGH A DISTANCE OR A SIZE). The
         label (A, B, ...) is this script's own: the same on every row of this process whose
         function lies in the same region line, so rows that share a region can be seen. The size is in pages
         of 4096 bytes ("N bytes, not whole pages" when it is not a whole number of pages; "over 262144 pages"
         for a line larger than 1 GiB; "size not shown (...)" for one that starts low). "private" and
         "code" are the line's answers ("not given" where the line has none). "file name" says only whether a
         name stands on the line. "+0x..." is how far into the region the function lies, from the region's
         start: a distance, not an address;
       - for a function in no region line: "in no region line: the process has N region lines | below: N
         pages to the nearest line | above: N pages to the nearest line" ("1 page" for one; "no line" where
         there is none on that side; whole pages of 4096 bytes strictly between the function and the line's last
         byte below or first byte above, rounded down; a line that ends before it starts is left out here),
         then "region list: no gap recorded" when the facts hold no vad_error line for the process and the
         findings' program line names no gap in its list of memory regions, or "region list: a gap recorded"
         when either does. (A row whose region list has a gap gets the kind not_read and
         carries no such signal, so the second is not met on findings the tool wrote.) "No gap recorded" says
         only what the files record: a reader can lose a branch of the tree without a line (see
         tpwaits/own/regions.py).

    3. for each process that has such a row, in the order of the findings' program lines:
       - "NAME, the Nth of M";
       - "rows that show a function, by kind of place: file N | private_no_file N | ...";
       - "region lines: N", then one line per (private, code, file name) that occurs, with its count;
       - "labelled regions: region A: N rows | ...": how many rows with the signal share each region line;
       - with --files only: "file names of region lines marked code: a.dll, b.exe" (the last part of each
         file name, in lower case, passed through the tool's own function for capture text, sorted, each once,
         at most FILES_SHOWN, then "and N more").
       FILE NAMES ARE PRINTED WITH --files ONLY, AND --files IS FOR CAPTURES OF THE LAB'S THROWAWAY MACHINES
       ONLY. NEVER USE --files ON A CAPTURE OF A REAL MACHINE. Without --files no file name of any kind is
       printed.

    4. the capture as a whole, to hold the rows against:
       - "processes with a region line that is private and marked code: N of M with region lines";
       - "  those lines by size: 1 page: N | ...": the SIZES_SHOWN most frequent sizes, then "other sizes: N
         lines";
       - the same two lines for region lines that are not private, have no file name and are marked code.

    5. shapes, for holding two captures against each other with diff: one line per distinct (program name,
       kind of place, size, private, code, distance into the region) with how many rows have it, sorted. A
       row in no region line has "no region line" for the last four. The block holds no hash, no count of
       processes and no label, so two captures whose rows have the same shapes give the same lines. The sizes
       and distances are those of each capture: for private memory they can differ between two captures of the
       same program.

    6. the last line, always:
       ROWS WITH A FUNCTION IN NO FILE: N | in a region marked code: A | in a region not marked code: B | in
       no region line: C
       B also counts a region line whose "code" answer is not given.

NO ADDRESS THROUGH A DISTANCE OR A SIZE
    What a number could give away. A distance is the function's address less its line's start; a size is the
    line's end less its start, plus one. Neither is an address, but each gives one as soon as the other end is
    known or taken for granted. A distance into a line that starts at 0 is the function's address. The size of
    a line that starts at 0, or at 64 KiB (the lowest a line of a program can start), is its end, give or take
    the start. The size of a giant line that runs to the top of user space gives its start to anyone who takes
    its end to be that top. A bogus giant line, such as tpwaits/facts.py says a capture of a running machine
    gave, can start low or end at the top.
    The three distance rules. A "+0x..." distance is shown only when all three hold; else the words are
    "function at: distance not shown (WHY)", and block 5 has "distance not shown (WHY)":
      - the line starts at or above 64 KiB (else WHY is "the line starts in the first 64 KiB");
      - the distance is less than 1 GiB (else "it is 1 GiB or more");
      - the distance is less than the line's start (else "it is not less than the line's start"), so a distance
        is never the larger part of the address.
    The two size rules, in blocks 2, 4 and 5 alike (block 3 prints no size):
      - a line that starts in the first 64 KiB has no size shown: "size not shown (the line starts in the first
        64 KiB)";
      - a line larger than 1 GiB (more than 262144 pages) never has its exact size shown: it is "over 262144
        pages", the same words for every such line. Block 4 counts all such lines under that one entry, and in
        block 5 two rows of one program whose giant lines differ only in size have one shape.
    A line of at most 1 GiB that starts at or above 64 KiB has its exact size shown. Block 4 counts lines whose
    size is not shown under the words above.
    What is NOT claimed. Every number printed about a place is a difference between two addresses of one
    program: a size, a distance, or (for a function in no region line) a count of pages to the nearest line.
    None is an address on its own, but any of them gives one when joined to a start or an end that the reader
    knows from elsewhere or takes for granted: whoever assumes that a line of N pages starts at 64 KiB, or ends
    at the top of user space, learns its other end; whoever knows a line's start learns the function's address
    from its distance. The script cannot stop that. The rules above take away two such guesses: that a line
    starting below 64 KiB starts at 0, and that a line over 1 GiB is a giant reaching an edge of user space.
    THEY DO NOT MAKE AN ADDRESS IMPOSSIBLE TO WORK OUT. Cases a reviewer showed on made-up data:
      - The words of a rule say something too. "the line starts in the first 64 KiB" gives a bound on the
        line's start. A size S shown beside "distance not shown (it is not less than the line's start)" says
        that the line starts at or above 64 KiB and below S: for a line of 17 pages that is its exact start,
        if lines start on a page. A second row in that line with a shown distance then has its exact address.
      - A row in no region line with "below: no line", in a program one of whose lines prints the 64 KiB
        words, lies below 64 KiB, and "above: N pages" then bounds it further.
      - A distance d and a size S shown together say that the line starts above d and at or above 64 KiB, and
        ends at or below the top of the program's user space. In a 64-bit program's user space (about 128 TiB)
        that leaves nearly all of it. In a small one it can leave one place: in the 2 GiB of a 32-bit program,
        a size just under 1 GiB with a distance of one byte less fixes the line's start and the function's
        address. The script does not know whether a program is 32-bit.
      - The counts of pages to the nearest lines have no cap: a gap of more than 1 GiB is printed exactly.
    Each of these needs a line that lies very low, or is as large as its own start, or a small user space. The
    region lines of ordinary 64-bit programs are none of these. That is a statement about what is likely, not
    a rule the script keeps: hence the limit at the top of this text.

WHAT IT NEVER PRINTS
    No address as a number (the only "0x" runs are "+0x" distances inside a region, under the rules above;
    what a reader can work out from the numbers is told in the part above), no process
    number, no handle number, no object name, no row id, no folder path, no function name. Text taken from a
    capture is shown only through the tool's own function for capture text (tpwaits/report.py): program names,
    the type of an object, the Windows build words, and with --files the last parts of file names. A "|" in
    such text is shown as "?", so that it cannot look like the mark between parts; a program with no name or an
    empty one is shown as "(no name)".

USAGE
    python3 -I lab/signal_regions.py FACTS FINDINGS [--files]
    For captures of the lab's throwaway machines only, never a real machine's; the usage line it prints on a
    wrong call says so too.
    Exit code 0 when it printed, 2 on a refusal: one line on standard error that starts "refused: ".
"""
import bisect
import hashlib
import os
import re
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tpwaits import baseline, note, report, signals     # noqa: E402
from tpwaits.facts import Facts, FactsError, NOT_FACTS_BUT_FINDINGS, unhx      # noqa: E402

SIGNAL = "function_in_no_file"
PAGE = 4096
ROWS_SHOWN = 200            # rows of block 2
FILES_SHOWN = 150           # file names of one process with --files
SIZES_SHOWN = 12            # sizes of block 4
NAME_CAP = 80               # the longest program name, type word or build word shown
# When a distance or a size is shown: the rules, and what they do not prevent, are in NO ADDRESS THROUGH A
# DISTANCE OR A SIZE in the docstring.
LOW = 0x10000               # 64 KiB: a line that starts below this has neither its size nor a distance shown
FAR = 1 << 30               # 1 GiB: a distance this large or larger is not shown
GIANT = 1 << 30             # 1 GiB: a line larger than this has no exact size shown, only OVER_GIANT
OVER_GIANT = "over %d pages" % (GIANT // PAGE)    # "over 262144 pages": one fixed word group for all of them
NOT_SHOWN = "(not shown)"   # what stands in a reader's refusal where a row id, an address or a quoted value was
KINDS = tuple(report.WHERE)     # file, private_no_file, mapped_no_file_name, not_listed, not_read
HEX_TEXT = re.compile(r"\A0x[0-9a-f]{1,16}\Z")
# A plain word: an ASCII letter, then at most 39 ASCII letters, digits, spaces or underscores (plain_word).
PLAIN = re.compile(r"\A[A-Za-z][A-Za-z0-9 _]{0,39}\Z")
# The gap a findings program line names when its list of memory regions was cut short (tpwaits/report.py).
REGION_GAP = "part of its list of memory regions"
USAGE = ("usage: python3 -I lab/signal_regions.py FACTS FINDINGS [--files] -- for captures of the lab's throwaway "
         "machines only, never a real machine's")
FACTS_AS_FINDINGS = "the second file is a facts file, not a findings file; give the findings file second"
SWAPPED = ("the two files are given in the wrong order: the first is a findings file and the second a facts "
           "file; give the facts file first")


class Refused(Exception):
    """An input this script will not use. The message says why, in one line, with no text of the file."""


# ---- reading the two files ----------------------------------------------------------------------------------

def sha256_of(path):
    """The SHA-256 of a file's bytes, read a piece at a time."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as stream:
            for piece in iter(lambda: stream.read(1 << 20), b""):
                digest.update(piece)
    except OSError as error:
        raise Refused("the facts file could not be read again (%s)" % report.clean(error.strerror or "", 60))
    return digest.hexdigest()


def read_findings_bytes(path):
    """The bytes of the findings file, refused when it cannot be read or is larger than the tool reads."""
    try:
        if os.stat(path).st_size > baseline.MAX_FINDINGS_BYTES:
            raise Refused("the findings file is larger than %d bytes, the most the tool reads"
                          % baseline.MAX_FINDINGS_BYTES)
        with open(path, "rb") as stream:
            return stream.read(baseline.MAX_FINDINGS_BYTES + 1)
    except OSError as error:
        raise Refused("the findings file could not be read (%s)" % report.clean(error.strerror or "", 60))


# A token of a reader's words that may hold a row id, an address or a path: it holds "0x", a digit followed by a
# colon and more text, a run of 8 or more hex digits (note.ADDRESS) or a slash; and a quoted value other than one
# plain word.
ID_OR_ADDRESS = re.compile(r"[^\s()]*(?:0x|\d:\S|[0-9a-fA-F]{8}|\\|/)[^\s()]*")
QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")
PLAIN_WORD = re.compile(r"\A['\"][a-z_]+['\"]\Z")


def scrubbed(words):
    """A reader's refusal with every row id, address and quoted value put out of sight: the tool's readers name
    a row by its id (a process number and a record address) and quote the value they could not use."""
    words = QUOTED.sub(lambda match: match.group(0) if PLAIN_WORD.match(match.group(0)) else NOT_SHOWN, words)
    return ID_OR_ADDRESS.sub(NOT_SHOWN, words)


def reader_words(file_words, error):
    """One line for a reader's refusal: the reader's words, scrubbed and passed through the tool's own function
    for capture text, after the file's name unless the words name the file already."""
    words = report.clean(scrubbed(str(error)), 300)
    return words if file_words[len("the "):] in words else "%s: %s" % (file_words, words)


def read_facts(facts_path, findings_path):
    """The facts, or Refused with the facts reader's own one-line words."""
    try:
        return Facts(facts_path)
    except FactsError as error:
        if str(error) == NOT_FACTS_BUT_FINDINGS:
            if is_facts(findings_path):
                raise Refused(SWAPPED)
            raise Refused("the first file is a findings file, not a facts file; give the facts file first")
        raise Refused(reader_words("the facts file", error))


def is_facts(path):
    """True when the facts reader takes this file: used only to name two files given in the wrong order."""
    try:
        Facts(path)
        return True
    except FactsError:
        return False


def read_findings(path):
    """(records, sha256) of the findings file, read by the tool's strict findings reader (note.read_findings),
    with every row held to the shape the tool writes (baseline.key_of) and the closed-list words this script
    prints held to the tool's own lists."""
    data = read_findings_bytes(path)
    try:
        # No list is involved: findings with more suspicious rows than an AI's list may name are read.
        records = note.read_findings(data, for_a_list=False)
    except note.InputError as error:
        if str(error) == note.FACTS_GIVEN:
            raise Refused(FACTS_AS_FINDINGS)
        raise Refused(reader_words("the findings file", error))
    header = records[0]
    layout = header["layout"]
    for value, known, what in ((header.get("capture_taken"), report.CAPTURE_TAKEN, "capture_taken"),
                               (layout.get("evidence"), baseline.LAYOUT_EVIDENCE, "layout evidence"),
                               (layout["callback"].get("position"), baseline.CALLBACK_POSITIONS,
                                "callback position")):
        if value not in known:
            raise Refused("the findings file: the first line has a %s this tool does not know" % what)
    for record in records[1:]:
        if record["record"] == "process":
            if type(record.get("pid")) is not int:
                raise Refused("the findings file: a program line has no program number")
            if record.get("name") is not None and not isinstance(record.get("name"), str):
                raise Refused("the findings file: a program line has a name that is not text")
            coverage = record.get("coverage")
            gaps = coverage.get("gaps") if isinstance(coverage, dict) else None
            if (coverage is not None and not isinstance(coverage, dict)) or not (
                    gaps is None or (isinstance(gaps, list) and all(isinstance(gap, str) for gap in gaps))):
                raise Refused("the findings file: a program line's coverage is not an object with a list of gaps "
                              "in words")
            continue
        try:
            baseline.key_of(record)
        except baseline.Refused as error:
            raise Refused(reader_words("the findings file", error))
        if "pid" not in record["process"]:
            raise Refused("the findings file: a row has no program number")
        check_shown(record)
    check_signals([record for record in records if record["record"] == "finding"])
    return records, hashlib.sha256(data).hexdigest()


def check_signals(rows):
    """Refuse findings whose signal function_in_no_file does not go with the kinds of place: the tool puts it on
    exactly the rows that show a function in one of signals.NO_FILE (tpwaits/signals.py, build)."""
    def calls_for_it(row):
        shown = shown_part(row)
        return shown is not None and shown["callback_region"]["kind"] in signals.NO_FILE
    differ = sum(1 for row in rows if has_signal(row) != calls_for_it(row))
    if differ:
        raise Refused("the findings file: %d of %d rows carry the signal %s where their kind of place does not call "
                      "for it, or lack it where it does" % (differ, len(rows), SIGNAL))


def check_shown(row):
    """Refuse a row that shows a function in a shape this script cannot read: the function must be hex text and
    its place one of the tool's kinds."""
    shown = shown_part(row)
    if shown is None:
        return
    callback, region = shown.get("callback"), shown.get("callback_region")
    if not (isinstance(callback, str) and HEX_TEXT.match(callback)):
        raise Refused("the findings file: a row's function is not hex text")
    if not isinstance(region, dict) or region.get("kind") not in KINDS:
        raise Refused("the findings file: a row's function has no kind of place the tool gives")
    # A made_with word the tool does not know is refused before this, by baseline.key_of.


# ---- the rows -----------------------------------------------------------------------------------------------

def shown_part(row):
    """The part of a row's action that gives "its function" (signals.py): behind Windows' helper where the row
    shows one, else the record's own. None for a row that shows no function."""
    action = row.get("action") or {}
    if row.get("status") not in signals.ARMED or not action.get("callback"):
        return None
    return action.get("behind") or action


def has_signal(row):
    return any(item.get("signal") == SIGNAL for item in row.get("signals") or [])


def ordinal(number):
    """1st, 2nd, 3rd, 4th, ..., 11th, 12th, 13th, 21st."""
    if 10 <= number % 100 <= 20:
        return "%dth" % number
    return "%d%s" % (number, {1: "st", 2: "nd", 3: "rd"}.get(number % 10, "th"))


def label(number):
    """The script's own region labels: A to Z, then AA, AB, ..."""
    text = ""
    number += 1
    while number:
        number, rest = divmod(number - 1, 26)
        text = chr(ord("A") + rest) + text
    return text


def yes_no(value):
    return "yes" if value is True else "no" if value is False else "not given"


def size_words(line):
    """A region line's size in pages of 4096 bytes. Not shown for a line that starts in the first 64 KiB: its
    size would be its end, give or take less than 64 KiB. Not shown exactly for a line larger than 1 GiB: "over
    262144 pages" (see NO ADDRESS THROUGH A DISTANCE OR A SIZE)."""
    size = line["end"] - line["start"] + 1
    if size <= 0:
        return "no size (it ends before it starts)"
    if line["start"] < LOW:
        return "size not shown (the line starts in the first 64 KiB)"
    if size > GIANT:
        return OVER_GIANT
    if size % PAGE:
        return "%d byte%s, not whole pages" % (size, "" if size == 1 else "s")
    return pages_words(size // PAGE)


def distance_why_not(line, address):
    """Why the distance from a line's start to an address it holds is not shown, or None when it is shown. The
    distance is the address less the line's start, so it comes near to giving the address where the start is
    small beside it: a line that starts in the first 64 KiB, a distance as large as the start or larger, and a
    distance of 1 GiB or more (a giant line, such as tpwaits/facts.py says a running capture gave)."""
    distance = address - line["start"]
    if line["start"] < LOW:
        return "the line starts in the first 64 KiB"
    if distance >= FAR:
        return "it is 1 GiB or more"
    if distance >= line["start"]:
        return "it is not less than the line's start"
    return None


def distance_words(line, address):
    """ "function at +0x..." or why the distance is not shown."""
    why = distance_why_not(line, address)
    return "function at: distance not shown (%s)" % why if why else "function at +0x%x" % (address - line["start"])


def distance_shape(line, address):
    """The distance as block 5 holds it."""
    why = distance_why_not(line, address)
    return "distance not shown (%s)" % why if why else "+0x%x" % (address - line["start"])


def pages_words(pages):
    """A count of pages with its noun: "1 page", "2 pages"."""
    return "%d page%s" % (pages, "" if pages == 1 else "s")


def size_key(line):
    """For sorting sizes: whole pages first, by pages, then "over 262144 pages", then the rest by bytes; sizes
    not shown last. A line over 1 GiB counts here as whole pages whatever its size, so every such line sorts
    after every exact size of whole pages and before the rest: which of them sizes_words meets last does not
    matter."""
    size = line["end"] - line["start"] + 1
    return (line["start"] < LOW, size <= 0 or (size <= GIANT and size % PAGE != 0), size)


def answers(line):
    """private, code and file name of a region line, as words."""
    return "private %s, code %s, file name %s" % (yes_no(line.get("private")), yes_no(line.get("code")),
                                                  "yes" if line.get("file") else "no")


def base_name(path):
    """The last part of a file name, in lower case, passed through the tool's own function for capture text."""
    return report.clean(str(path).replace("/", "\\").rstrip("\\").split("\\")[-1].lower(), NAME_CAP)


def shown_name(name):
    """A program's name as this script shows it (shown_text): a "|" becomes "?", so no name can look like the
    script's mark between parts; "(no name)" for none or an empty one."""
    return shown_text(name) or "(no name)"


def shown_text(text):
    """Text from the capture through the tool's own function for capture text, with "|" as "?"."""
    return report.clean("" if text is None else str(text), NAME_CAP).replace("|", "?")


def plain_word(value):
    """A word from the findings that the script holds to no closed list of its own (the type of the object a
    row waits on), shown only when it is a plain word (PLAIN): letters, digits, spaces and underscores, starting
    with a letter, at most 40 characters. The tool writes an object-type name there; findings edited by hand can
    hold anything that passes the tool's function for capture text, such as "0x0" or a row id. "not given" for
    no word, "(not shown)" for anything else. A plain word still goes through shown_text, which leaves it as it
    is."""
    if value is None or value == "":
        return "not given"
    if not (isinstance(value, str) and PLAIN.match(value)):
        return NOT_SHOWN
    return shown_text(value)


def by_label(counted):
    """(label, count) pairs in the order of the labels: A to Z, then AA, AB, ..."""
    return sorted(counted.items(), key=lambda item: (len(item[0]), item[0]))


class Pair:
    """The two files, read and held against each other."""

    def __init__(self, facts_path, findings_path):
        self.facts = read_facts(facts_path, findings_path)
        self.records, self.findings_sha256 = read_findings(findings_path)
        self.facts_sha256 = sha256_of(facts_path)
        self.header = self.records[0]
        self.programs = [r for r in self.records if r["record"] == "process"]
        self.rows = [r for r in self.records if r["record"] == "finding"]
        self.with_function = [r for r in self.rows if shown_part(r) is not None]
        self.marked = [r for r in self.with_function if has_signal(r)]
        self.check()
        self.order = self._order_of_programs()
        self._places, self._indexes = {}, {}

    # -- the pair check --

    def check(self):
        """Refuse two files that are not of one capture, in one line (see THE PAIR CHECK)."""
        facts, header = self.facts, self.header
        rows_differ = sum(1 for row in self.with_function if not self._row_agrees(row))
        from_facts = [(pid, report.clean(facts.procs.get(pid))) for pid in sorted(facts.procs)]
        given = [(p["pid"], p.get("name")) for p in self.programs]
        programs_differ = sum(1 for one, other in zip(from_facts, given) if one != other)
        programs_differ += abs(len(from_facts) - len(given))
        meta = facts.meta
        taken = meta.get("capture_taken")
        first_line = (("the Windows build", header.get("build") == meta.get("build")),
                      ("the facts format", header.get("facts_format") == facts.fmt),
                      ("the capture_taken word", header.get("capture_taken")
                       == (taken if taken in report.CAPTURE_TAKEN else "not_known")),
                      ("the handle count", header.get("handle_inventory") == facts.inventory),
                      ("the capture's clocks", header.get("capture_clocks")
                       == {"since_start": meta.get("interrupt_time"), "wall_clock": meta.get("system_time")}))
        differ = [what for what, same in first_line if not same]
        if rows_differ or programs_differ or differ:
            words = ["%d of %d rows that show a function give another place in the facts"
                     % (rows_differ, len(self.with_function)),
                     "%d of %d program lines differ from the facts' programs"
                     % (programs_differ, max(len(from_facts), len(given)))]
            words.append(("the first line differs in " + ", ".join(differ)) if differ
                         else "the first lines agree")
            raise Refused("the two files are not of one capture: " + "; ".join(words))

    def _row_agrees(self, row):
        shown = shown_part(row)
        detail = self.facts.region_detail(row["process"]["pid"], unhx(shown["callback"]))
        region = shown["callback_region"]
        if detail["kind"] != region.get("kind"):
            return False
        return detail["kind"] != "file" or detail.get("offset") == region.get("offset")

    # -- what the rows are --

    def _order_of_programs(self):
        """pid -> (shown name, its place among program lines of that name, how many there are)."""
        names = [shown_name(p.get("name")) for p in self.programs]
        totals, seen, order = Counter(names), Counter(), {}
        for program, name in zip(self.programs, names):
            seen[name] += 1
            order[program["pid"]] = (name, seen[name], totals[name])
        return order

    def who(self, pid):
        if pid not in self.order:
            return "not on a program line"
        name, place, total = self.order[pid]
        return "%s, the %s of %d" % (name, ordinal(place), total)

    def program_line(self, pid):
        return next((p for p in self.programs if p["pid"] == pid), None)

    def line_of(self, row):
        """The region line that holds the row's function, or None."""
        return self.facts.region_holding(row["process"]["pid"], unhx(shown_part(row)["callback"]))

    def place_of(self, row):
        """(line, index of that line among the process's lines) or (None, None). Worked out once per row, with
        the place of each line in its process's list worked out once per process, so the time grows with the
        rows plus the lines, not with the rows times the lines."""
        key = id(row)
        if key not in self._places:
            line = self.line_of(row)
            if line is None:
                self._places[key] = None, None
            else:
                pid = row["process"]["pid"]
                if pid not in self._indexes:
                    self._indexes[pid] = {id(other): index for index, other in enumerate(self.facts.regions[pid])}
                self._places[key] = line, self._indexes[pid][id(line)]
        return self._places[key]


# ---- the blocks ---------------------------------------------------------------------------------------------

def block_pair(pair):
    header, layout = pair.header, pair.header["layout"]
    build = header.get("build") if isinstance(header.get("build"), dict) else {}
    number = build.get("nt_build_number")
    lab = build.get("nt_build_lab")
    by_kind = Counter(shown_part(row)["callback_region"]["kind"] for row in pair.marked)
    return ["1. the pair",
            "   facts sha256: %s" % pair.facts_sha256,
            "   findings sha256: %s" % pair.findings_sha256,
            "   windows build: number %s | lab %s" % (number if type(number) is int else "not given",
                                                      shown_text(lab) or "not given"),
            "   capture_taken: %s" % header["capture_taken"],
            "   layout evidence: %s | callback position: %s" % (layout["evidence"],
                                                                layout["callback"].get("position") or "not given"),
            "   program lines: %d | rows: %d | rows that show a function: %d"
            % (len(pair.programs), len(pair.rows), len(pair.with_function)),
            "   rows with the signal %s: %d | %s" % (SIGNAL, len(pair.marked),
                                                    " | ".join("%s: %d" % (kind, by_kind[kind])
                                                               for kind in signals.NO_FILE))]


def labels_of(pair):
    """(pid, index of region line) -> the script's label, in the order the rows with the signal meet them."""
    labels, per_process = {}, Counter()
    for row in pair.marked:
        pid = row["process"]["pid"]
        _, index = pair.place_of(row)
        if index is not None and (pid, index) not in labels:
            labels[(pid, index)] = label(per_process[pid])
            per_process[pid] += 1
    return labels


def nowhere_words(pair, row):
    """For a function in no region line: the lines around it and what the files record about the list."""
    pid = row["process"]["pid"]
    address = unhx(shown_part(row)["callback"])
    ends, starts = line_bounds(pair, pid)
    # The nearest line below ends before the address; the nearest above starts after it. No line holds it.
    at = bisect.bisect_left(ends, address)
    below = ends[at - 1] if at else None
    at = bisect.bisect_right(starts, address)
    above = starts[at] if at < len(starts) else None
    program = pair.program_line(pid) or {}
    gaps = (program.get("coverage") or {}).get("gaps") or []
    recorded = pid in pair.facts.region_errors or REGION_GAP in gaps
    count = len(pair.facts.regions.get(pid, []))
    return ["in no region line: the process has %d region line%s" % (count, "" if count == 1 else "s"),
            # Whole pages strictly between the function and the line's last byte (below) or first byte (above).
            "below: %s" % (pages_words((address - below - 1) // PAGE) + " to the nearest line" if below is not None
                           else "no line"),
            "above: %s" % (pages_words((above - address - 1) // PAGE) + " to the nearest line" if above is not None
                           else "no line"),
            "region list: %s" % ("a gap recorded" if recorded else "no gap recorded")]


def line_bounds(pair, pid):
    """(sorted ends, sorted starts) of a process's region lines, leaving out a line that ends before it starts
    (it holds no address and is not near one); worked out once per process."""
    cache = pair.__dict__.setdefault("_bounds", {})
    if pid not in cache:
        lines = [line for line in pair.facts.regions.get(pid, []) if line["end"] >= line["start"]]
        cache[pid] = sorted(line["end"] for line in lines), sorted(line["start"] for line in lines)
    return cache[pid]


def row_words(pair, row, labels):
    shown = shown_part(row)
    others = sorted({item.get("signal") for item in row["signals"]} - {SIGNAL})
    behind = (row.get("action") or {}).get("behind")
    object_type = (row.get("trigger") or {}).get("type")
    parts = [pair.who(row["process"]["pid"]),
             "%s, %s" % (row["kind"], row["status"]),
             "other signals: %s" % (", ".join(others) if others else "none"),
             "waits on: %s" % plain_word(object_type),
             "function: %s" % ("from behind Windows' helper (%s)" % behind["made_with"] if behind
                               else "from the record itself"),
             "findings: %s" % shown["callback_region"]["kind"]]
    line, index = pair.place_of(row)
    if line is None:
        parts += nowhere_words(pair, row)
    else:
        parts.append("region %s: %s, %s, %s"
                     % (labels[(row["process"]["pid"], index)], size_words(line), answers(line),
                        distance_words(line, unhx(shown["callback"]))))
    return " | ".join(parts)


def block_rows(pair, labels):
    out = ["2. the rows with the signal %s" % SIGNAL]
    for number, row in enumerate(pair.marked[:ROWS_SHOWN], 1):
        out.append("   %d. %s" % (number, row_words(pair, row, labels)))
    if len(pair.marked) > ROWS_SHOWN:
        out.append("   and %d more rows with the signal, not shown" % (len(pair.marked) - ROWS_SHOWN))
    return out


def block_processes(pair, labels, files):
    out = ["3. the processes with such a row"]
    pids = {row["process"]["pid"] for row in pair.marked}
    order = [p["pid"] for p in pair.programs if p["pid"] in pids]
    order += sorted((pid for pid in pids if pid not in pair.order), key=lambda pid: (pid is None, pid or 0))
    for pid in order:
        kinds = Counter(shown_part(row)["callback_region"]["kind"] for row in pair.with_function
                        if row["process"]["pid"] == pid)
        lines = pair.facts.regions.get(pid, [])
        combos = Counter(answers(line) for line in lines)
        shared = Counter(labels[(row["process"]["pid"], pair.place_of(row)[1])] for row in pair.marked
                         if row["process"]["pid"] == pid and pair.place_of(row)[1] is not None)
        out += ["   %s" % pair.who(pid),
                "     rows that show a function, by kind of place: %s"
                % " | ".join("%s %d" % (kind, kinds[kind]) for kind in KINDS),
                "     region lines: %d" % len(lines)]
        out += ["       %s: %d" % (combo, count) for combo, count in sorted(combos.items())]
        out.append("     labelled regions: %s" % (" | ".join(
            "region %s: %d row%s" % (name, count, "" if count == 1 else "s")
            for name, count in by_label(shared)) or "none"))
        if files:
            names = sorted({base_name(line["file"]) for line in lines
                            if line.get("code") is True and line.get("file")})
            more = len(names) - FILES_SHOWN
            out.append("     file names of region lines marked code: %s%s"
                       % (", ".join(names[:FILES_SHOWN]) or "none", " and %d more" % more if more > 0 else ""))
    return out


def sizes_words(lines):
    counted = Counter(size_words(line) for line in lines)
    keys = {size_words(line): size_key(line) for line in lines}
    most = sorted(counted.items(), key=lambda item: (-item[1], keys[item[0]]))
    words = " | ".join("%s: %d" % item for item in most[:SIZES_SHOWN]) or "none"
    rest = sum(count for _, count in most[SIZES_SHOWN:])
    return words + (" | other sizes: %d lines" % rest if rest else "")


def block_capture(pair):
    regions = {pid: lines for pid, lines in pair.facts.regions.items() if lines}
    out = ["4. the capture as a whole"]
    for words, test in (("private and marked code",
                         lambda line: line.get("private") is True and line.get("code") is True),
                        ("not private, has no file name and is marked code",
                         lambda line: line.get("private") is False and not line.get("file")
                         and line.get("code") is True)):
        chosen = {pid: [line for line in lines if test(line)] for pid, lines in regions.items()}
        having = [pid for pid, lines in chosen.items() if lines]
        out += ["   processes with a region line that is %s: %d of %d with region lines"
                % (words, len(having), len(regions)),
                "     those lines by size: %s" % sizes_words([line for lines in chosen.values() for line in lines])]
    return out


def shape_of(pair, row):
    name = pair.order.get(row["process"]["pid"], ("not on a program line",))[0]
    kind = shown_part(row)["callback_region"]["kind"]
    line, _ = pair.place_of(row)
    if line is None:
        return "%s | %s | no region line" % (name, kind)
    return "%s | %s | %s | private %s | code %s | %s" % (
        name, kind, size_words(line), yes_no(line.get("private")), yes_no(line.get("code")),
        distance_shape(line, unhx(shown_part(row)["callback"])))


def block_shapes(pair):
    counted = Counter(shape_of(pair, row) for row in pair.marked)
    return ["5. shapes"] + ["   %s: %d" % item for item in sorted(counted.items())]


def last_line(pair):
    marked_code = not_marked = nowhere = 0
    for row in pair.marked:
        line, _ = pair.place_of(row)
        if line is None:
            nowhere += 1
        elif line.get("code") is True:
            marked_code += 1
        else:
            not_marked += 1
    return ("ROWS WITH A FUNCTION IN NO FILE: %d | in a region marked code: %d | in a region not marked code: %d "
            "| in no region line: %d" % (len(pair.marked), marked_code, not_marked, nowhere))


def lines(pair, files=False):
    labels = labels_of(pair)
    return (block_pair(pair) + block_rows(pair, labels) + block_processes(pair, labels, files)
            + block_capture(pair) + block_shapes(pair) + [last_line(pair)])


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    files = "--files" in argv
    paths = [arg for arg in argv if arg != "--files"]
    try:
        if len(paths) != 2 or argv.count("--files") > 1 or any(path.startswith("--") for path in paths):
            raise Refused(USAGE)
        text = lines(Pair(paths[0], paths[1]), files)
    except Refused as error:
        print("refused: %s" % error, file=sys.stderr)
        return 2
    print("\n".join(text))
    return 0


if __name__ == "__main__":
    sys.exit(main())
