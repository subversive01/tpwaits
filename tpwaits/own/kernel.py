"""tpwaits.own.kernel -- finds the running kernel in a capture: its page tables, its load base, its symbol file.

WHAT IT IS
    find_kernel() takes a capture's physical memory and the folder of symbol files the user gives, and
    answers three questions:
    1. the page-table base (CR3) of an address space that maps the kernel;
    2. the kernel's load base: the virtual address where its program file (ntoskrnl.exe) starts;
    3. the symbol file that belongs to that program file, opened and checked.
    A kernel is taken only when the three hold together (CONFIRMED, below). Kernel.how says, in plain lines,
    how each part was found and what was set aside on the way.

WHY IT EXISTS
    The own reader reads captures without Volatility (design/OWN-READER.md). A capture has no header that
    says where the kernel is, so the reader must find it. It never guesses: every way that does not hold
    ends in KernelNotFound with one plain reason, and nothing is read from a kernel that is not confirmed.

THE ORDER OF THE SEARCH (the build owner's decision for slice S5)
    Page-table bases are tried one at a time, each to the end, and the first through which a kernel is
    found and confirmed is taken; nothing after it is looked at.
    1. The hints, from the processor's own state: first the CR3 values in the QEMU notes of an ELF core
       file (tpwaits/own/capture.py), then the processor start block in the first megabyte of physical
       memory (a page whose first 8 bytes, with bits 8-15 masked off, are START_BLOCK_VALUE holds the
       kernel's CR3 at START_BLOCK_CR3_AT). They are the page tables the processor ran on, so they come
       first, and the scan is not run at all when one of them gives a confirmed kernel.
    2. Only when no hint gives one: the self-reference scan. It goes through the capture in rising
       physical address for top tables (PML4) with a self-referencing entry: Windows makes one kernel-half
       entry of a top table point back at the table itself (since Windows 10 1607 at a random index). The
       entry must be present, writable, closed to user mode and not a large page, and the table must have at
       least one other kernel-half entry that leads into the capture, because the kernel itself is mapped
       through one. Each table is tried as soon as the scan meets it, and the scan stops at the first that
       gives a confirmed kernel. A base already tried as a hint is not tried again.
    Through each base, the load base is looked for two ways, in this order (rule A14):
    a. the 2 MB steps over KERNEL_RANGE, the range Windows 10 and later load the kernel into: a page that
       starts with MZ and whose debug record names the kernel's symbol file;
    b. only when the steps find none: a walk of every page the kernel half of that base's page tables maps,
       for a page that starts such a program file. It is slower, and does not rest on the range or the step.
    Kernel.how says which base was taken, where it came from, and which way found the image. Lab round L2
    (order a27) saw both ways at work on its captures: where the kernel's image did not start on a 2 MB
    step, the walk found it (a run then took about 22 seconds); where it did, the steps found it (about one
    second).

CONFIRMED
    A kernel image found through a base is taken only when (1) its debug record names KERNEL_PDB_NAME, (2)
    the symbol file found for that record holds the same GUID and the same DBI age (rule A9;
    tpwaits/own/symstore.py checks it, and a mismatch names both ages), and (3) read THROUGH THE SAME BASE
    with those symbols, the kernel's list of programs holds up: the head at PsActiveProcessHead (load base
    plus its offset) reads as two pointers (its forward and its back link), the list is not empty, and the
    first entry's back link is the head. A base whose kernel fails any of these is set aside with one plain
    line in Kernel.how, and the search goes on with the next base. This is the guard against a stale top
    table left in memory by an earlier start: it is expected not to lead to a live list. It is a weak guard
    against a forged table: 16 bytes at the head and 8 at the first entry are enough to pass it, so when the
    scan gives the base, Kernel.how says that the scan took the first table that held up and looked at none
    above it. When a base that was set aside showed another kernel (another load base or another identity)
    than the one taken, Kernel.how says so in one more line; that does not stop the reader.

MORE THAN ONE TOP TABLE IS THE ORDINARY CASE
    Every program has its own top table. Their kernel halves are EXPECTED to differ from one program to the
    next: memory that belongs to a session, and memory that belongs to the program, lie in the kernel half.
    So the scan is expected to meet about one table per program, and that is not a reason to stop: the
    tables are not grouped or compared, the first that gives a confirmed kernel is taken. Kernel.dtb is
    therefore the top table of whichever program the processor or the scan gave, not always the System
    process's. In lab round L2 (order a27; core files of two Windows Server builds) the kernel was found
    through the emulator's note on each capture for which the round reports how it was found. The scan was
    seen on a real capture only going on past a hinted table whose symbol file was missing (69 tables,
    which led to rule A60). How the scan alone finds a kernel on a real capture is not known.

THE LIMITS, so that no capture can keep the search running without end
    - The hints are few (one per QEMU note, one per start block in the first megabyte).
    - The scan reads every page of the capture once, and tries each table it takes once.
    - Through each table, the steps look at a fixed number of addresses (KERNEL_RANGE / KERNEL_STEP). Their
      result rests on one entry of the top table only (STEPS_TOP_ENTRY), so it is kept and not worked out
      again for a table with the same entry; and the steps are run for at most MAX_STEP_RUNS different
      entries in one search, so forged top tables by the million cannot keep the search running for days.
    - The walk is made through at most MAX_BASES_WALKED bases in all (a top table that leads to no table
      below it is not counted); each walk proposes at most MAX_WALK_PAGES pages and reads at most
      MAX_WALK_TABLES page tables, so a damaged table cannot keep it running for hours.
    - A symbol file is opened at most once per identity (GUID and age), however many bases show it.
    - What the search keeps grows with none of these: counts, the first few names, and at most
      SET_ASIDE_LINES lines in Kernel.how for the bases set aside.
    A stop message names every limit that held. Past these limits, a base is set aside, not stopped at, and
    the search goes on: what is left for each base is a few reads.

PAGE POLICY (rule A5)
    Kernel memory is read under its own page policy, paging.KERNEL_POLICY unless the caller gives another;
    program memory has a policy of its own. The policy is recorded in Kernel.how.

WHAT IS NOT CHECKED
    - Five-level paging (CR4.LA57): a capture does not give CR4 here, so it cannot be told. A kernel built
      for it names another symbol file (ntkrla57.pdb), which this module does not take as the kernel, so such
      a capture stops with "no kernel image" rather than being read wrongly.
    - KERNEL_RANGE and the 2 MB step are what public write-ups and the lab captures show, not a documented
      promise; that is why the walk exists. The start block's layout comes from public write-ups only, not
      from Microsoft; it is used as a hint and confirmed like every other base.
    - The scan does not prefer the System process's top table, and does not check a table's user half, as
      design/OWN-READER-MAPS.md item D7 suggests: the confirmation through the process list stands in for
      both. Lab round L2 (order a27) found the kernel side's lines the plugin's on its 29 captures with the
      table as it was found, so nothing so far has asked for the System process's.
    - When the kernel found through a HINT has no symbol file in the folder, the search stops at once
      (rule A60), with SymbolFileMissing: one short line that names the file wanted and the folder. The
      lab measured 161 seconds before the stop when the search went on through the scan instead (order
      a27). The kernel the processor ran on is the one wanted, so a scan for another is no help. This stop
      is one of the two places where the command's --fetch-symbols steps in (it fetches that file and calls
      find_kernel again). A hinted kernel whose file is there but wrong or unusable is set aside like any
      other base, and the search goes on. A table found by the SCAN whose kernel has no symbol file is set
      aside too. When the search then ends with no confirmed kernel, the stop carries the identities set
      aside only for a missing file (KernelNotFound.missing, rule A78), and its line names them: that is the
      other place, and the command fetches that file only when there is exactly one and no hint led to a
      kernel image in this search (rule A81). The stop carries where such a hint came from
      (KernelNotFound.hinted_image): the capture points to that kernel, so the file of another kernel the
      scan found is not fetched, nor offered. A hint that led to no kernel image holds nothing back.

SOURCES
    Intel SDM Vol. 3A, 4.5 (four-level paging, CR3, Present, R/W, U/S, PS); Microsoft's "PE Format" (through
    tpwaits/own/pe.py); design/OWN-READER-MAPS.md, item D7 (self-reference, start block, kernel range).
"""
import collections
import dataclasses
import ntpath
import os
import struct

from ..source import NotInCapture
from . import pe, symstore
from .paging import (CR3_ADDRESS_MASK, DEFAULT_BITS, INDEX_MASK, KERNEL_POLICY, LEVEL_SHIFTS, PAGE_2M, PAGE_4K,
                     PAGE_SHIFT, AddressSpace, PteBits, full_form)
from .pdb import PdbError


class KernelNotFound(Exception):
    """The kernel cannot be found, or what was found does not hold together. str() is one plain reason.

    When find_kernel's search ends with no confirmed kernel, the stop also carries what the command needs to
    decide on a fetch (rule A78), and the command says the rest:
    missing       the kernel images set aside ONLY because their symbol file is not in the folder, one
                  SymbolFileMissing per distinct identity (file name, GUID, age), in the order the search met
                  them. A file that is there but wrong or unusable is not missing, and is not in it.
    images_found  True when the search found at least one kernel image (and set it aside), False when it
                  found none at all.
    hinted_image  where the first hint came from (in words, as Kernel.how says it) through which a kernel
                  image was found and set aside; None when no hint led to a kernel image. The command then
                  fetches no file for a kernel only the scan found (rule A81): the capture points to that one.
    Every other KernelNotFound has none of these: (), False and None.
    kind          what the search had in fact found when it stopped, one of KINDS (below); the command
                  (tpwaits/own/main.py) words the start of its stop line from it, never from the reason's
                  words. None only for a stop raised by code other than this module's.
    reads_past_the_end  how many reads through the page-table bases tried lay past the end of a raw image
                  (the capture's own counter, tpwaits/own/capture.py), for the stop of a search that found
                  bases and no kernel image; the probes of the first megabyte for a processor start block go
                  through no base and are not in it. 0 for every other stop.

    The build plan names ReaderStop for this. ReaderStop lives in the Volatility plugin today, which this
    package must not import (the plugin imports Volatility), and it moves out in another slice. A later
    slice ties the two together, by making this a ReaderStop or by catching both."""

    def __init__(self, reason, missing=(), images_found=False, hinted_image=None, kind=None,
                 reads_past_the_end=0):
        super().__init__(reason)
        self.reason = reason
        self.missing, self.images_found, self.hinted_image = tuple(missing), images_found, hinted_image
        self.kind, self.reads_past_the_end = kind, reads_past_the_end


class SymbolFileMissing(KernelNotFound):
    """A kernel image was found, but its symbol file is not in the folder (or no folder was given).

    Raised by find_kernel when the kernel found through a hint lacks it (rule A60): then str() is one short
    line naming the file wanted and the folder. Inside the search, for a base the scan gave, it is only the
    reason that base is set aside, and it is kept in the search's stop (KernelNotFound.missing). It carries
    what a fetch needs: the folder (None when none was given), the file's name, and the GUID and age of the
    kernel's debug record."""

    def __init__(self, reason, folder, pdb_name, guid, age):
        super().__init__(reason, kind=NO_SYMBOL_FILE)
        self.folder, self.pdb_name, self.guid, self.age = folder, pdb_name, guid, age

    def at_once(self, source):
        """The stop for a kernel found through the hint `source` (in words): one short line, not the list of
        every table tried, and the same identity to fetch by. It says nothing of --fetch-symbols: whether the
        flag was given, and whether a file was fetched already this run, only the command knows
        (tpwaits/own/main.py), so the command adds those words."""
        wanted = "%s/%s/%s" % (self.pdb_name, symstore.folder_name(self.guid, self.age), self.pdb_name)
        where = ("which is not in the folder %s" % self.folder if self.folder is not None
                 else "and no symbol folder was given")
        return SymbolFileMissing("the kernel found through %s (GUID %s age %d) needs the symbol file %s, %s"
                                 % (source, self.guid, self.age, wanted, where),
                                 self.folder, self.pdb_name, self.guid, self.age)


@dataclasses.dataclass(frozen=True)
class Kernel:
    """The kernel, found and confirmed.

    space    the kernel's address space (an AddressSpace under the page policy given, with the page-table
             entry bits the symbol file gives)
    dtb      the page-table base, as a physical address with its low 12 bits clear. It is the top table of
             whichever program the processor or the scan gave, not always the System process's. Its kernel
             half mapped this kernel and its live process list; other programs' kernel halves are expected
             to differ in their session and program parts. Read only kernel memory through `space`.
    base     the kernel's load base, a full 64-bit virtual address
    symbols  its symbol file (tpwaits/own/pdb.py's Symbols, or what open_symbols gave)
    how      lines of plain text saying how each part was found, and what was tried and set aside"""
    space: AddressSpace
    dtb: int
    base: int
    symbols: object
    how: tuple


# What a search that stopped had in fact found (KernelNotFound.kind). Each is told apart where the stop is
# made, never by the words of its reason:
NO_BASE = "no page-table base"          # nothing of a kernel: no hint and no table the scan takes
NO_IMAGE = "no kernel image"            # page-table bases were tried, and no kernel image was found through any
NO_SYMBOL_FILE = "no usable symbol file"  # a kernel image was found; its symbol file is missing, wrong, unusable
                                        # ... or lacks a name the check of the kernel reads
SET_ASIDE = "set aside"                 # a kernel image was found and set aside for another reason: its list
                                        # ... of programs did not hold up, or the reader does not pick one of
                                        # ... several
KINDS = (NO_BASE, NO_IMAGE, NO_SYMBOL_FILE, SET_ASIDE)

# The symbol file a 64-bit Windows kernel's debug record names (ntoskrnl.exe is built as ntkrnlmp).
KERNEL_PDB_NAME = "ntkrnlmp.pdb"

# The range Windows 10 and later load the kernel into, and the step its base is aligned to (public
# write-ups and the lab captures; not a documented promise, see the module comment).
KERNEL_RANGE = (0xFFFFF80000000000, 0xFFFFF80800000000)
KERNEL_STEP = PAGE_2M

# The processor start block (public write-ups): the first 8 bytes, with bits 8-15 masked off, and where the
# kernel's CR3 lies in it. It sits in a page below LOW_MEMORY_END.
START_BLOCK_MASK = 0xFFFFFFFFFFFF00FF
START_BLOCK_VALUE = 0x00000001000600E9
START_BLOCK_CR3_AT = 0xA0
LOW_MEMORY_END = 0x100000
U64 = struct.Struct("<Q")

# The top table: entries 256 to 511 map the kernel half. Bits of an entry: Present, PS and the frame where
# tpwaits/own/paging.py keeps them (no symbol file is open yet, so its defaults); R/W and U/S are the
# processor's own and paging.py has no use for them (Intel SDM Vol. 3A, 4.5).
ENTRIES = INDEX_MASK + 1
KERNEL_HALF_FIRST = ENTRIES // 2
TABLE = struct.Struct("<%dQ" % ENTRIES)
PRESENT = 1 << DEFAULT_BITS.valid
WRITABLE = 1 << 1
USER_ALLOWED = 1 << 2
LARGE_PAGE = 1 << DEFAULT_BITS.large_page
FRAME_MASK = ((1 << DEFAULT_BITS.frame[1]) - 1) << DEFAULT_BITS.frame[0]

# The self-reference scan reads the capture this many bytes at a time, and looks in each page for the
# bytes an entry pointing at that page must hold: bits 16-47 of the page's address, bytes 2 to 5 of the
# entry. The rest of the entry is then checked in full.
SCAN_CHUNK = 1 << 20
NEEDLE_BYTES = slice(2, 6)

# The walk of the kernel half, through one page-table base, proposes at most MAX_WALK_PAGES pages (16 GB of
# kernel memory) and reads at most MAX_WALK_TABLES page tables (eight times the last-level tables those
# pages need). Both are needed: a damaged table can lead to many tables that map nothing, and then no page
# is proposed at all. At most MAX_BASES_WALKED page-table bases are walked in one search, hints and scan
# together. These are this reader's own bounds, not Windows numbers.
MAX_WALK_PAGES = 1 << 22
MAX_WALK_TABLES = 1 << 16
MAX_BASES_WALKED = 8

# All of KERNEL_RANGE lies under this one entry of the top table (bits 39-47 of the range's addresses, the
# same at both ends). The steps through a base therefore read that base's top table at this entry only, and
# from there on only physical addresses the entries give, which are the same whichever top table they were
# reached from. So two bases whose top tables hold the same value here give exactly the same result of the
# steps, and the search keeps that result instead of running the steps again. This is a cache of one exact
# result, not a grouping of bases: each base is still tried to the end on its own. (Under a page policy
# that follows prototype entries, such an entry can lead through any kernel-half entry of the top table, so
# the whole top table is the key then.)
STEPS_TOP_ENTRY = (KERNEL_RANGE[0] >> LEVEL_SHIFTS[0]) & INDEX_MASK
# The steps are run for at most this many different keys in one search. Each run looks at
# KERNEL_RANGE / KERNEL_STEP = 16384 addresses (measured by a review: about 0.06 s, or 0.5 s when every step
# holds a program file), so this keeps the steps of a search to well under a minute however many forged top
# tables a capture holds. A base whose key comes past the limit gets no steps; the walk (with its own limit)
# is still tried through it. This reader's own bound, not a Windows number: the top tables of one running
# Windows are expected to share this entry (the kernel's own mappings), so one run is expected. Lab round
# L2 (order a27) found the kernel through the emulator's note on the captures it reports this for, where
# the steps run once at most, so it did not test this bound.
MAX_STEP_RUNS = 64
# A stop message names at most this many of the page-table bases it tried.
NAMED_IN_A_MESSAGE = 5
# Kernel.how gives a line to at most this many bases set aside, and counts the rest in one line, so a
# capture with thousands of top tables before the one taken does not give thousands of lines.
SET_ASIDE_LINES = 16

LIST_HEAD = "PsActiveProcessHead"

# Where a candidate page-table base came from, as Kernel.how and the stop messages say it.
FROM_QEMU = "the QEMU note of the capture"
FROM_START_BLOCK = "the processor start block at physical 0x%x"
FROM_SCAN = "the self-reference scan (entry %d (0x%x) of the table points back at it)"


def find_kernel(physical, symbols_folder, policy=KERNEL_POLICY, open_symbols=symstore.open_matching):
    """Find the kernel in a capture, and its symbol file in `symbols_folder`. Returns a Kernel.

    physical      what tpwaits/own/capture.py's open_capture gives
    symbols_folder  the folder laid out <name>/<GUID><AGE>/<name>, or None when the user gave none
    policy        the page policy for kernel memory (rule A5)
    open_symbols  open_symbols(folder, name, guid, age) -> Symbols or None, raising as symstore.open_matching
                  does; tests give a stand-in. It is called at most once per kernel identity.
    Raises KernelNotFound with one plain reason when no base gives a confirmed kernel; it carries the kernel
    identities set aside only because their symbol file is missing (see KernelNotFound). Raises
    SymbolFileMissing (a KernelNotFound) at once, before the scan, when the kernel found through a hint has
    no symbol file in the folder (rule A60). Nothing is fetched here.

    The hints are tried first, each to the end, and the scan only when none gives a confirmed kernel (see
    the module comment). A caller cannot guess two things: the base taken may be any program's top table,
    and a kernel the SCAN finds whose symbol file is missing is set aside, not stopped at, when a later base
    gives one that holds up (Kernel.how then says so).

    The build plan (design/OWN-READER.md, section 3) gives this function a `fetch=None` parameter. Slice S8
    settled it otherwise: fetching is the command's (tpwaits/own/main.py), which catches SymbolFileMissing,
    fetches the one file it names, and calls find_kernel again; it does the same for the one identity a
    search that ends with no kernel carries (rule A78), unless a hint led to a kernel image (rule A81). So
    this module never touches the network.
    Kernel also carries dtb, which the plan does not list."""
    search = _Search(physical, symbols_folder, policy, open_symbols)
    for cr3, source in _hints(physical):
        found = search.attempt(cr3, source, hinted=True)
        if found is not None:
            return found
    # Reached only when no hint gave a confirmed kernel. The scan is a generator: each table is tried as
    # soon as it is met, so the scan stops at the first that gives one.
    for page, source in _scanned(physical):
        found = search.attempt(page, source, hinted=False)
        if found is not None:
            return found
    raise search.stop()


# ---- the search: one page-table base at a time, each to the end -------------------------------------------

# A way to the kernel's base: its long name for Kernel.how, and its short name for a line about one base.
_Way = collections.namedtuple("_Way", "name short")
_STEPS = _Way("the 2 MB steps over 0x%x to 0x%x" % KERNEL_RANGE, "the steps")
_WALK = _Way("the walk of the kernel half of the page tables", "the walk")
# A kernel image found through one base: the base, where it came from, whether it was a hint, the image's
# load base, its CodeView record, the way that found it, and how many other program files were seen.
_Found = collections.namedtuple("_Found", "dtb source hinted base record way others")


def _stepped():
    """The 2 MB steps over KERNEL_RANGE; the same for every base, and never cut short."""
    return range(KERNEL_RANGE[0], KERNEL_RANGE[1], KERNEL_STEP)


def _on_a_step(address):
    """True for an address the steps look at; the walk passes those by when there is a result of the steps for
    its base's key (_Search._steps)."""
    return KERNEL_RANGE[0] <= address < KERNEL_RANGE[1] and address % KERNEL_STEP == 0


class _Seen:
    """What the search saw without finding a kernel image, for the stop message. It keeps counts and the
    first reason only, never one entry per program file: a search can meet millions of them."""

    def __init__(self):
        self.unreadable = 0             # program files whose debug record could not be read
        self.first_unreadable = None    # why the first of them could not be
        self.limits = []                # each limit that held, in words, once

    def unreadable_file(self, why):
        self.unreadable += 1
        if self.first_unreadable is None:
            self.first_unreadable = why

    def limit(self, words):
        if words not in self.limits:
            self.limits.append(words)


class _Search:
    """One search for the kernel: what was tried so far, what was set aside, and the record of how.

    attempt() tries one base to the end and gives a Kernel or None; nothing_confirmed() gives the stop
    message once every base has been tried. Everything it keeps is bounded whatever the number of bases:
    counts, the first few names, one result of the steps per key (MAX_STEP_RUNS), one symbol file per kernel
    identity, and one entry per hinted base (the hints are few)."""

    def __init__(self, physical, folder, policy, open_symbols):
        self._physical, self._folder, self._policy = physical, folder, policy
        self._open_symbols = open_symbols
        self.how = ["kernel memory is read under the page policy %r" % (policy,)]
        self.seen = _Seen()
        self.hinted = self.scanned = 0
        self.named = []             # the first NAMED_IN_A_MESSAGE bases tried, for the stop message
        self._hints_tried = set()   # the scan meets the hinted bases again; they are not tried twice
        self.walked = 0             # walks that read a table below the top one, towards MAX_BASES_WALKED
        self._steps_done = {}       # key (see STEPS_TOP_ENTRY) -> ([(base, record)], others)
        self._symbols = {}          # (GUID, age) -> (Symbols, None), or (None, the KernelNotFound raised)
        self.first_aside = None     # (where, why, missing) of the first base through which a kernel image was
        self.found_aside = 0        # ... found, set aside; how many such bases in all. missing: True when
                                    # ... the only reason was a symbol file not in the folder
        self.first_aside_kind = None  # the kind (KINDS) of the reason the first of them was set aside
        self._missing = {}          # (GUID, age) -> the SymbolFileMissing of each identity set aside only for
                                    # ... that; one per identity, like self._symbols
        self._kernels_aside = {}    # identity of a kernel image set aside -> the first base that showed it
        self.hinted_image = None    # where the first hint came from through which a kernel image was found
                                    # ... and set aside (rule A81); None while no hint has led to one
        self._aside_lines = 0       # lines given in self.how to bases set aside, towards SET_ASIDE_LINES
        self._aside_unwritten = 0   # bases set aside past that limit, counted only
        self._walk_cut = {}         # page-table base -> the limit that cut its walk short, in words
        self.reads_past_the_end = 0  # reads made while a base was tried that lay past the end of a raw image

    def attempt(self, raw, source, hinted):
        """Try the page-table base `raw` (a CR3 or a page; its low 12 bits are ignored), which came from
        `source` (in words) and is a hint or not. Returns the Kernel when a kernel image is found through it
        and confirmed; None when the base was tried before as a hint, or is set aside (with one line in
        self.how saying why, within SET_ASIDE_LINES). The capture's reads past the end of a raw image made
        meanwhile are added to self.reads_past_the_end: the hints and the scan read between attempts, and
        those reads are not counted (a stand-in capture of the tests may have no counter: it counts none)."""
        before = getattr(self._physical, "reads_past_the_end", 0)
        try:
            return self._attempt(raw, source, hinted)
        finally:
            self.reads_past_the_end += getattr(self._physical, "reads_past_the_end", 0) - before

    def _attempt(self, raw, source, hinted):
        """attempt() without the count of its reads past the end."""
        dtb = raw & CR3_ADDRESS_MASK
        if dtb in self._hints_tried:
            return None
        if hinted:
            self._hints_tried.add(dtb)
            self.hinted += 1
        else:
            self.scanned += 1       # the scan yields each page once, so it needs no record of its own
        if len(self.named) < NAMED_IN_A_MESSAGE:
            self.named.append(dtb)
        where = "page-table base 0x%x from %s" % (dtb, source)
        found = self._image(dtb, source, hinted, where)
        if found is None:
            return None
        try:
            symbols = self._symbols_for(found.record)
            space = AddressSpace(self._physical, dtb, self._policy, _bits(symbols))
            head, first = _check_process_list(space, found.base, symbols)
        except KernelNotFound as error:
            if hinted and isinstance(error, SymbolFileMissing):
                # Rule A60: the kernel the processor ran on is the one wanted; stop now, not after the scan.
                raise error.at_once(source) from None
            self._aside("%s: set aside: %s found a kernel image at 0x%x through it, but %s%s"
                        % (where, found.way.short, found.base, error.reason, _others(found.others, "; ")))
            missing = isinstance(error, SymbolFileMissing)
            if missing:
                self._missing.setdefault((found.record.guid.upper(), found.record.age), error)
            self._found_aside(where, error.reason, error.kind, missing, source if hinted else None)
            self._kernels_aside.setdefault(_identity(found), where)
            return None
        return self._taken(found, space, symbols, head, first)

    def _image(self, dtb, source, hinted, where):
        """The _Found of the one kernel image through `dtb`, by the steps and then by the walk; None, with
        the base set aside, when there is none or more than one."""
        space = AddressSpace(self._physical, dtb, self._policy)
        steps = self._steps(dtb, space)
        others = 0
        if steps is not None:
            kernels, others = steps
            if kernels:
                return self._one(kernels, others, dtb, source, hinted, _STEPS, where)
            steps_said = "the steps found no kernel image through it"
        else:
            steps_said = "the steps were not run through it (their limit)"
        if self.walked == MAX_BASES_WALKED:
            self.seen.limit("the walk was made through %d of them only, its limit" % MAX_BASES_WALKED)
            self._aside("%s: set aside: %s, and the walk was not made (it had been made through %d bases, its "
                        "limit)%s" % (where, steps_said, MAX_BASES_WALKED, _others(others, "; ")))
            return None
        walk = _Walk(self._physical, dtb)
        pages = walk.pages()
        if steps is not None:
            # The steps looked at these already and found no kernel there. Their result is kept per key (see
            # STEPS_TOP_ENTRY), so it may have been worked out through another table with the same key.
            pages = (address for address in pages if not _on_a_step(address))
        kernels, walk_others = _kernel_images(space, pages, self.seen)
        others += walk_others
        if walk.cut_short:
            self.seen.limit(walk.cut_short)
            self._walk_cut[dtb] = walk.cut_short
        # A walk is counted only when it read a table below the top one: a top table that is not in the
        # capture, or whose kernel half is empty, costs one read, and must not use up the limit before the
        # base the processor ran on is reached.
        if walk.tables_read > 1:
            self.walked += 1
        if not kernels:
            self._aside("%s: set aside: %s, and neither did the walk%s" % (where, steps_said, _others(others, "; ")))
            return None
        return self._one(kernels, others, dtb, source, hinted, _WALK, where)

    def _steps(self, dtb, space):
        """([(base, record)], others) from the steps through `dtb`, run once per key (see STEPS_TOP_ENTRY);
        None when the key is new and the steps have been run MAX_STEP_RUNS times already."""
        key = self._steps_key(dtb)
        if key not in self._steps_done:
            if len(self._steps_done) == MAX_STEP_RUNS:
                self.seen.limit("the 2 MB steps were run for %d different top-table entries over the kernel's "
                                "range only, their limit" % MAX_STEP_RUNS)
                return None
            self._steps_done[key] = _kernel_images(space, _stepped(), self.seen)
        return self._steps_done[key]

    def _steps_key(self, dtb):
        """What the result of the steps through `dtb` rests on; see STEPS_TOP_ENTRY. None when the top table
        is not in the capture in full: then no address can be read through it at all."""
        top = self._physical.read(dtb, PAGE_4K)
        if top is None:
            return None
        if self._policy.prototype:
            return top
        return top[STEPS_TOP_ENTRY * U64.size:(STEPS_TOP_ENTRY + 1) * U64.size]

    def _one(self, kernels, others, dtb, source, hinted, way, where):
        """The _Found of the one kernel image in `kernels`; None, with the base set aside, when there are
        more: the reader does not pick one."""
        if len(kernels) > 1:
            reason = ("%d kernel images were found through it by %s, at %s; the reader does not pick one"
                      % (len(kernels), way.short, ", ".join("0x%x" % base for base, _ in kernels)))
            self._aside("%s: set aside: %s%s" % (where, reason, _others(others, "; ")))
            self._found_aside(where, reason, SET_ASIDE, hint=source if hinted else None)
            return None
        base, record = kernels[0]
        return _Found(dtb, source, hinted, base, record, way, others)

    def _aside(self, line):
        """One line in self.how for a base set aside, or a count once SET_ASIDE_LINES are written."""
        if self._aside_lines < SET_ASIDE_LINES:
            self.how.append(line)
            self._aside_lines += 1
        else:
            self._aside_unwritten += 1

    def _found_aside(self, where, why, kind, missing=False, hint=None):
        """Note a base set aside after a kernel image (or more) was found through it; `kind` the kind of the
        reason (NO_SYMBOL_FILE or SET_ASIDE); `missing` when the only reason was its symbol file not being in
        the folder; `hint` the hint's source (in words) when the base was a hint, else None."""
        self.found_aside += 1
        if self.first_aside is None:
            self.first_aside = (where, why, missing)
            self.first_aside_kind = kind
        if hint is not None and self.hinted_image is None:
            self.hinted_image = hint

    def _symbols_for(self, record):
        """The symbol file for a kernel's debug record, opened once per identity. Raises KernelNotFound."""
        key = (record.guid.upper(), record.age)
        if key not in self._symbols:
            try:
                self._symbols[key] = (_open_symbols(self._folder, record, self._open_symbols), None)
            except KernelNotFound as error:
                # The error itself is kept, not only its text: a SymbolFileMissing must stay one.
                self._symbols[key] = (None, error)
        symbols, refused = self._symbols[key]
        if refused is not None:
            raise refused
        return symbols

    def _taken(self, found, space, symbols, head, first):
        """The Kernel for a confirmed image, with the full record of how."""
        how = self.how
        if self._aside_unwritten:
            how.append("%d more page-table base(s) were set aside; only the first %d are named above"
                       % (self._aside_unwritten, SET_ASIDE_LINES))
        if not found.hinted:
            # Said plainly, because the scan's choice is only as strong as the check through the process
            # list, and that check is cheap to forge (16 bytes at the head, 8 at the first entry).
            how.append("no hint gave a confirmed kernel (%d hint(s) tried); the scan took the first table, in "
                       "rising physical address, whose kernel held up, and looked at no table above it"
                       % self.hinted)
        how.append("page-table base 0x%x: taken, from %s" % (found.dtb, found.source))
        how.append("kernel base 0x%x: found by %s%s"
                   % (found.base, found.way.name, " (the 2 MB steps found none)" if found.way is _WALK else ""))
        if found.way is _WALK and found.dtb in self._walk_cut:
            # The rule "more than one kernel image: the reader does not pick one" covers only what the walk
            # came to. Said here, because a person reading how the kernel was found should know it. Not "past
            # that point": the walk takes the kernel's own entry first, so what it had not come to can lie at
            # lower addresses.
            how.append("%s: a kernel image the walk had not yet come to would not have been seen"
                       % self._walk_cut[found.dtb])
        if found.others:
            how.append(_others(found.others, "", "page-table base 0x%x" % found.dtb))
        # The file's name only (rule A50): a record may put a folder in front of it, and that folder is the
        # capture's own text, which Kernel.how never holds. The record was taken by that name (KERNEL_PDB_NAME,
        # in any case), so the name is the record's and the reader's both.
        how.append("kernel image: its debug record names %s, GUID %s age %d"
                   % (ntpath.basename(found.record.pdb_name), found.record.guid, found.record.age))
        how.append("symbol file: %s (GUID %s, DBI age %d)" % (symbols.path, symbols.guid, symbols.age))
        how.append("checked: %s at 0x%x and its first entry at 0x%x point at each other" % (LIST_HEAD, head, first))
        for identity, where in self._kernels_aside.items():
            if identity != _identity(found):
                how.append("%s, set aside, showed a different kernel: at 0x%x, GUID %s age %d"
                           % ((where,) + identity))
        return Kernel(space, found.dtb, found.base, symbols, tuple(how))

    def stop(self):
        """The KernelNotFound when no base gave a confirmed kernel: its one line (nothing_confirmed), the
        identities set aside only for a missing symbol file, whether any kernel image was found, and the hint
        that led to one, if any."""
        return KernelNotFound(self.nothing_confirmed(), self._missing.values(), self.found_aside > 0,
                              self.hinted_image, self.kind(), self.reads_past_the_end)

    def kind(self):
        """What the search found, as KernelNotFound.kind says it: no base tried, no kernel image through any,
        or the kind of the reason the first kernel image found was set aside (the reason nothing_confirmed
        puts first)."""
        if not self.hinted + self.scanned:
            return NO_BASE
        if self.first_aside is None:
            return NO_IMAGE
        return self.first_aside_kind

    def nothing_confirmed(self):
        """The stop message when no base gave a confirmed kernel: what was tried, why the first kernel image
        found (if any) was set aside, the identities set aside only for a missing symbol file, and every
        limit that held. One line."""
        tried_in_all = self.hinted + self.scanned
        if not tried_in_all:
            return ("no page-table base was found: the file has no QEMU note that gives one, no processor start "
                    "block in its first megabyte, and no page that looks like a top page table (no self-reference "
                    "entry in its kernel half)")
        named = ", ".join("0x%x" % dtb for dtb in self.named)
        more = ", ..." if tried_in_all > len(self.named) else ""
        tried = ("%d page-table base(s) were tried (%d from hints, %d from the self-reference scan): %s%s"
                 % (tried_in_all, self.hinted, self.scanned, named, more))
        notes = list(self.seen.limits)
        if self.seen.unreadable:
            # A count of sightings, not of files. _kernel_images counts a file once for each address it is
            # given. The walk is given each address it comes to, once for each base it walks, less those on
            # a 2 MB step when there is a result of the steps for that base's key (from a run through it,
            # or through an earlier base with the same key). The steps are given each
            # 2 MB step once for each key (_steps_key: the value of the top table's entry STEPS_TOP_ENTRY, or
            # the whole top table under a policy that follows prototype entries), so bases with the same key
            # add nothing. One file can therefore be counted many times, and the line says no more than that.
            notes.append("program files whose debug record could not be read as an RSDS record were seen %d "
                         "time(s); this is a count of sightings, not of files: one file can be counted many "
                         "times (the first: %s)" % (self.seen.unreadable, self.seen.first_unreadable))
        notes = "".join("; " + note for note in notes)
        if self.first_aside is not None:
            where, why, first_missing = self.first_aside
            others = self.found_aside - 1
            also = "; %d more base(s) showed a kernel image and were set aside too" % others if others else ""
            if not self._missing:
                return "%s (found through %s); %s%s%s" % (why, where, tried, also, notes)
            # The missing files lead the line when the first base was set aside for one, so that the line
            # names the file wanted once, not twice; otherwise they come after the first reason.
            missing = self._missing_words()
            if first_missing:
                return "%s, the first found through %s; %s%s%s" % (missing, where, tried, also, notes)
            return "%s (found through %s); %s%s; %s%s" % (why, where, tried, also, missing, notes)
        return ("no kernel image was found: %s, and through none of them did the 2 MB steps or the walk of the "
                "kernel half find a program file whose debug record names %s%s" % (tried, KERNEL_PDB_NAME, notes))


    def _missing_words(self):
        """The identities set aside only because their symbol file is not in the folder, in words: for one,
        the file wanted, the folder and what the folder holds instead; for more, each identity (the first
        NAMED_IN_A_MESSAGE). It says that nothing past the missing file was checked: with its file, such a
        kernel may still not hold up, and the line must not promise that it would."""
        missing = list(self._missing.values())
        where = ("is not in the folder %s" % self._folder if self._folder is not None
                 else "is not there: no symbol folder was given")
        if len(missing) == 1:
            one = missing[0]
            wanted = "%s/%s/%s" % (one.pdb_name, symstore.folder_name(one.guid, one.age), one.pdb_name)
            holds = ("; %s" % _what_the_folder_holds(self._folder, one.guid, one.age)
                     if self._folder is not None else "")
            return ("a kernel image (GUID %s age %d) was set aside because its symbol file %s, and nothing past "
                    "that was checked (wanted %s%s)"
                    % (one.guid, one.age, where, wanted, holds))
        named = ", ".join("GUID %s age %d" % (one.guid, one.age) for one in missing[:NAMED_IN_A_MESSAGE])
        more = ", ..." if len(missing) > NAMED_IN_A_MESSAGE else ""
        return ("%d kernel images of different identity were set aside because their symbol file %s, and "
                "nothing past that was checked: %s%s"
                % (len(missing), where, named, more))


def _identity(found):
    """What makes two kernel images the same kernel: the load base, the GUID and the age."""
    return found.base, found.record.guid.upper(), found.record.age


def _others(count, lead, through="it"):
    """The words for `count` other program files seen through a base, after `lead`; "" for none."""
    if not count:
        return ""
    return ("%s%d other program %s seen through %s and set aside: their debug record names another file or "
            "cannot be read" % (lead, count, "file was" if count == 1 else "files were", through))


def _kernel_images(space, addresses, seen):
    """([(base, CodeView record)] of every kernel image that starts at one of `addresses`, in their order;
    the number of other program files seen). Those whose record cannot be read are counted in `seen`."""
    read = _reader(space)
    kernels, others = [], 0
    for address in addresses:
        if read(address, len(pe.DOS_MAGIC)) != pe.DOS_MAGIC:
            continue
        try:
            record = pe.codeview(read, address)
        except ValueError as error:
            others += 1
            seen.unreadable_file(str(error))
            continue
        if ntpath.basename(record.pdb_name).lower() == KERNEL_PDB_NAME:
            kernels.append((address, record))
        else:
            others += 1
    return kernels, others


def _reader(space):
    """space.read as pe.py wants it: bytes, or None when they are not in the capture."""
    def read(address, length):
        try:
            return space.read(address, length)
        except NotInCapture:
            return None
    return read


# ---- the candidates for the page-table base ----------------------------------------------------------------

def _hints(physical):
    """Yields (CR3, where it came from in words) for each hint from the processor's state: the QEMU notes
    first, then the start blocks in rising physical address."""
    for cr3 in physical.cpu_hints():
        yield cr3, FROM_QEMU
    for page, cr3 in _start_blocks(physical):
        yield cr3, FROM_START_BLOCK % page


def _scanned(physical):
    """Yields (page, where it came from in words) for each page the self-reference scan takes, in rising
    physical address (capture.py gives its ranges sorted)."""
    for page, index in _self_referencing_tables(physical):
        yield page, FROM_SCAN % (index, index)


def _start_blocks(physical):
    """Yields (page, CR3) for each page in the first megabyte that starts like a processor start block."""
    for page in range(0, LOW_MEMORY_END, PAGE_4K):
        head = physical.read(page, U64.size)
        if head is None or U64.unpack(head)[0] & START_BLOCK_MASK != START_BLOCK_VALUE:
            continue
        cr3 = physical.read(page + START_BLOCK_CR3_AT, U64.size)
        if cr3 is not None:
            yield page, U64.unpack(cr3)[0]


def _self_referencing_tables(physical):
    """Yields (page, index) for each page of the capture that passes for a top page table: entry `index` in
    its kernel half points back at the page itself, and see _looks_like_a_top_table."""
    for start, end in physical.ranges():
        first = -(-start // PAGE_4K) * PAGE_4K
        for chunk in range(first, end - PAGE_4K + 1, SCAN_CHUNK):
            data = physical.read(chunk, min(SCAN_CHUNK, end - chunk) // PAGE_4K * PAGE_4K)
            if data is None:
                continue            # cannot happen inside a range the file gives; never read as zeros
            for offset in range(0, len(data), PAGE_4K):
                index = _self_reference(data, offset, chunk + offset)
                if index is not None and _looks_like_a_top_table(physical, data[offset:offset + PAGE_4K], index):
                    yield chunk + offset, index


def _self_reference(data, offset, page):
    """The index of the kernel-half entry of the page at data[offset:] that points back at `page` and is
    present, writable, closed to user mode and not a large page; None when there is none."""
    needle = U64.pack(page)[NEEDLE_BYTES]
    first = offset + KERNEL_HALF_FIRST * U64.size
    end = offset + PAGE_4K
    hit = data.find(needle, first + NEEDLE_BYTES.start, end)
    while hit != -1:
        at = hit - NEEDLE_BYTES.start
        if (at - offset) % U64.size == 0:
            entry = U64.unpack_from(data, at)[0]
            if entry & FRAME_MASK == page and entry & (PRESENT | WRITABLE) == PRESENT | WRITABLE \
                    and not entry & (USER_ALLOWED | LARGE_PAGE):
                return (at - offset) // U64.size
        hit = data.find(needle, hit + 1, end)
    return None


def _looks_like_a_top_table(physical, table, self_index):
    """True when some kernel-half entry other than the self-reference is present and leads to a page the
    capture holds: the kernel itself is mapped through such an entry."""
    entries = TABLE.unpack(table)
    return any(entry & PRESENT and physical.read(entry & FRAME_MASK, 1) is not None
               for index, entry in enumerate(entries[KERNEL_HALF_FIRST:], KERNEL_HALF_FIRST) if index != self_index)


# ---- the walk of the kernel half (rule A14) ----------------------------------------------------------------

class _TableLimit(Exception):
    """The walk has read MAX_WALK_TABLES page tables. Raised inside the walk, caught by _Walk.pages."""


class _Walk:
    """The pages the kernel half of the page tables at `dtb` maps, as virtual addresses: first those under
    the top-table entry the kernel's own range lies under (STEPS_TOP_ENTRY), then the rest, each in address
    order.

    Why the kernel's range first: the walk has a limit of pages (MAX_WALK_PAGES), and what a Windows maps
    in the rest of the kernel half can use the whole of it. What was seen: on the lab's first capture of
    Windows Server 2019 (order a33, 2026-12-01) no kernel was found, and a walk stopped at its limit of
    4,194,304 pages; that line does not say where the kernel lay. With this order, and nothing else changed,
    a kernel image was found in the same capture through the emulator's note (kit v19, the same day); once
    its symbol file was there, the reader took it and ran to its end (order a33's record). The lab's captures
    so far and public write-ups put the kernel in KERNEL_RANGE, which lies under that one entry; that is not
    a documented promise, so a kernel image anywhere else in the kernel half is still come to after it. It
    is an order, not a filter, and it is a trade: a capture that fills that entry with pages and keeps its
    kernel elsewhere is now the one that runs into the limit first.

    It only proposes addresses: whether a page is read is decided by the address space and its policy. It
    follows present entries of the upper levels; a large page gives each of its 4 KB pages; at the last level
    every entry that is not empty is proposed. Entries that point back at the top table are not followed:
    they map the page tables themselves, not a program file."""

    def __init__(self, physical, dtb):
        self._physical, self._dtb = physical, dtb
        self.tables_read = 0        # page tables read so far, the top one included
        self.cut_short = None       # once a limit has stopped the walk: that limit, in words

    def pages(self):
        try:
            for proposed, address in enumerate(self._below(self._dtb, 0, 0)):
                if proposed == MAX_WALK_PAGES:
                    self.cut_short = "a walk stopped after %d pages, its limit" % MAX_WALK_PAGES
                    return
                yield address
        except _TableLimit:
            self.cut_short = "a walk stopped after reading %d page tables, its limit" % MAX_WALK_TABLES

    def _below(self, table, level, prefix):
        if self.tables_read == MAX_WALK_TABLES:
            raise _TableLimit()
        self.tables_read += 1
        raw = self._physical.read(table, PAGE_4K)
        if raw is None:
            return
        shift = LEVEL_SHIFTS[level]
        entries = TABLE.unpack(raw)
        if level == 0:
            # The top table: the kernel half only, the kernel's own entry first (see the class comment).
            indexes = [STEPS_TOP_ENTRY] + [i for i in range(KERNEL_HALF_FIRST, ENTRIES) if i != STEPS_TOP_ENTRY]
        else:
            indexes = range(ENTRIES)
        for index in indexes:
            entry = entries[index]
            address = prefix | index << shift
            if shift == PAGE_SHIFT:
                if entry:
                    yield full_form(address)
            elif entry & PRESENT and entry & FRAME_MASK != self._dtb:
                if level and entry & LARGE_PAGE:
                    yield from (full_form(address + offset) for offset in range(0, 1 << shift, PAGE_4K))
                else:
                    yield from self._below(entry & FRAME_MASK, level + 1, address)


# ---- the symbol file, and the check that everything holds together ------------------------------------------

def _open_symbols(folder, record, open_symbols):
    """The symbol file for the kernel's debug record, from open_symbols. Every failure is KernelNotFound,
    whose reason names the identity and, when the file is missing, the path wanted and what the folder holds."""
    identity = "GUID %s age %d" % (record.guid, record.age)
    wanted = "%s/%s/%s" % (KERNEL_PDB_NAME, symstore.folder_name(record.guid, record.age), KERNEL_PDB_NAME)
    if folder is None:
        raise SymbolFileMissing("no symbol folder was given; this kernel (%s) needs %s from a folder laid out "
                                "the way a symbol server lays one out" % (identity, wanted),
                                None, KERNEL_PDB_NAME, record.guid, record.age)
    try:
        symbols = open_symbols(folder, KERNEL_PDB_NAME, record.guid, record.age)
    except (symstore.WrongSymbolFile, symstore.UnusableSymbolFile, PdbError) as error:
        raise KernelNotFound(str(error), kind=NO_SYMBOL_FILE) from None
    except OSError as error:
        raise KernelNotFound("the symbol file for this kernel cannot be read: %s" % error,
                             kind=NO_SYMBOL_FILE) from None
    if symbols is None:
        raise SymbolFileMissing("no symbol file for this kernel (%s): wanted %s; %s"
                                % (identity, symstore.wanted_path(folder, KERNEL_PDB_NAME, record.guid, record.age),
                                   _what_the_folder_holds(folder, record.guid, record.age)),
                                folder, KERNEL_PDB_NAME, record.guid, record.age)
    return symbols


def _what_the_folder_holds(folder, guid, age):
    """For the message when no symbol file was found: what the user's folder holds instead, in words."""
    if not os.path.isdir(folder):
        return "the symbol folder %s does not exist or is not a folder" % folder
    wanted = symstore.folder_name(guid, age)
    held = symstore.folders_held(folder, KERNEL_PDB_NAME)
    if wanted in held:
        return "the folder %s is there but holds no file %s" % (wanted, KERNEL_PDB_NAME)
    if held:
        return "the folder holds only these for %s: %s" % (KERNEL_PDB_NAME, ", ".join(held))
    return "the folder holds none for %s" % KERNEL_PDB_NAME


def _bits(symbols):
    """The page-table entry bits the symbol file gives (rule A6), or KernelNotFound when they are not usable."""
    try:
        return PteBits.from_symbols(symbols)
    except (ValueError, PdbError) as error:
        raise KernelNotFound("the symbol file %s gives page-table entry bits this reader cannot use: %s"
                             % (symbols.path, error), kind=NO_SYMBOL_FILE) from None


def _check_process_list(space, base, symbols):
    """The head of the process list, where the symbol file places it in this kernel, must lead to an entry
    whose back link is the head. This ties the page-table base, the load base and the symbol file together:
    a stale or forged top table is expected not to lead to a live list. Returns (head, first entry), both
    virtual addresses; raises KernelNotFound with the reason when the list does not hold up."""
    try:
        rva = symbols.rva(LIST_HEAD)
        _, offset_of = symbols.structure("_LIST_ENTRY")
        forward, back = offset_of("Flink"), offset_of("Blink")
    except KeyError as error:
        raise KernelNotFound("the symbol file %s lacks %s, which the check of the kernel reads"
                             % (symbols.path, _missing(error)), kind=NO_SYMBOL_FILE) from None
    except PdbError as error:
        raise KernelNotFound(str(error), kind=NO_SYMBOL_FILE) from None
    size = pe.image_size(_reader(space), base)
    if size is None or rva >= size:
        raise KernelNotFound("the symbol file %s places %s at 0x%x, outside the kernel image (its size is %s)"
                             % (symbols.path, LIST_HEAD, rva, "not readable" if size is None else "0x%x" % size),
                             kind=SET_ASIDE)
    head = base + rva
    # The head is a whole _LIST_ENTRY: both its links must be in the capture. Only the forward link is
    # followed; the back link (the last entry) is read so that a head cut off half way is not taken.
    first = _pointer(space, head + forward, "the process list head %s (0x%x)" % (LIST_HEAD, head))
    _pointer(space, head + back, "the process list head %s (0x%x) (its back link)" % (LIST_HEAD, head))
    if first == head:
        raise KernelNotFound("the process list at %s (0x%x) is empty; a running Windows has at least one "
                             "process, so this is not the kernel's list" % (LIST_HEAD, head), kind=SET_ASIDE)
    link = _pointer(space, first + back, "the first entry (0x%x) of the process list at %s" % (first, LIST_HEAD))
    if link != head:
        raise KernelNotFound("the first entry of the process list at %s (0x%x) does not point back at it (it "
                             "points at 0x%x); the symbol file or the base does not fit this kernel"
                             % (LIST_HEAD, head, link), kind=SET_ASIDE)
    return head, first


def _pointer(space, address, what):
    """The 8-byte pointer at `address`, or KernelNotFound naming `what` when it is not in the capture."""
    try:
        return U64.unpack(space.read(address, U64.size))[0]
    except NotInCapture:
        raise KernelNotFound("%s is not in the capture" % what, kind=SET_ASIDE) from None


def _missing(error):
    """The name a KeyError from the symbols was raised for."""
    return error.args[0] if error.args else "a name"
