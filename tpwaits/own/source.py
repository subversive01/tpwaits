"""tpwaits.own.source -- the own reader's source: the contract of tpwaits/source.py over a kernel it found.

WHAT IT IS
    OwnSource gives the kernel's facts (its memory, its record layouts, its symbol file's identity, its
    variables, the object types, the cookie, object names, the hint which regions may hold code) and its list
    of programs. OwnProcess gives what one program's kernel record holds (its number, name, handle table,
    32-bit flag) and the program side: the program's own memory, its regions, and the identity of a program
    file mapped in it. Both read through the Kernel that tpwaits/own/kernel.py found and confirmed, by the
    offsets its symbol file gives; a program's memory is read from the capture's physical memory through the
    program's own page tables, under the page policy the source was given.
    It adds no rule of its own about the facts: tpwaits/collect.py decides what is read and what is written.
    The few choices made here are named where they are made, each with its reason.

WHY IT EXISTS
    The tool reads a capture without Volatility (design/OWN-READER.md, slices S6 and S7). The collection logic
    is shared with the Volatility plugin and asks only for this contract, so both readers write the facts the
    same way. Lab round L2 (order a27) showed the kernel side's lines are the plugin's on the lab's 29 kept
    captures of two Windows Server builds; lab round L3 (order a28, 2026-11-30) showed every kind of line is
    the plugin's by position on those 29 under WITH_TRANSITION, but for a file name of length 0, written as
    an empty text where the plugin writes null (fixed since; the fix has not been run in the lab). Neither
    round read a raw capture, desktop Windows or a running machine.

ONE BOUND ACROSS A WHOLE RUN FOR REGIONS
    tpwaits/own/regions.py bounds one program's walk. A forged capture can point every program at the same
    very large tree, so the source also bounds the run: at most REGIONS_PER_RUN region records, and at most
    REGION_NAME_BYTES_PER_RUN bytes of file-name text, all programs together. Reaching either is a vad_error
    line that says so (see OwnProcess.regions), never silent.

HOW A FAILURE LOOKS
    A field that is not in the capture raises NotInCapture with the one fixed text NOT_IN_CAPTURE (record,
    field, address), so the lab comparer's rule N7 can recognise it. The walk of the list of programs never
    stops the run part way: it stops at a loop, at a link it cannot follow, or at MAX_PROGRAMS entries, keeps
    what it read, and says which in self.notes, which the command writes to tpwaits-reader.txt. A list that
    ends early also leaves one line in the facts (ListEndsEarly), so the inventory is not called complete.

SOURCES
    design/OWN-READER-MAPS.md, map A (what the plugin takes from Volatility) and item D8 (the process list, the
    process fields, the handle table); design/OWN-READER.md, section 9 (A16, A18, A26) and section 11 (A29 to
    A33).
"""
import struct

from ..collect import ReaderStop
from ..source import OWN_HANDLE_SOURCE, NotInCapture, Process, Region, Source
from . import needs, objects, pe, regions
from .objects import kernel_address
from .paging import ADDRESS_BITS, CR3_ADDRESS_MASK, PROGRAM_POLICY, USER_HALF_END, AddressSpace, PagePolicy, PteBits
from .pdb import PdbError

# meta.handle_source: the own reader walks each handle table itself and has no second walk to check it with
# (the plugin's has Volatility's). The lab comparer's rule N1 takes it off both files. The text is the
# contract's (tpwaits/source.py), because the findings name the one walk by it (rule A53).
HANDLE_SOURCE = OWN_HANDLE_SOURCE
# meta.layer_address_mask: the mask of the addresses tpwaits/own/paging.py reads, 48 bits; the value lab round
# L0 found the plugin writes on every capture (A30).
ADDRESS_MASK = (1 << ADDRESS_BITS) - 1
# The one form of the text of a field not in the capture (design/OWN-READER.md, section 1, the error contract).
NOT_IN_CAPTURE = "not in the capture: %s.%s at 0x%x"
# The text of the facts' line for a list of programs that ends early (OwnSource.processes): why, in a few words.
LIST_ENDS_EARLY = "the list of programs ends early, so programs after this point are not read: %s"
# ---- a program that has ended (design/OWN-READER.md, section 26, rules A107 and A108) ----------------------
# A program that has ended can keep its entry on Windows' list. Its record then shows three things: a null
# handle-table pointer, an exit time that is set (not zero), and no threads left. Only all three, read, make
# exited() True. The two fields besides the pointer are OPTIONAL names (tpwaits/own/needs.py) and are read only
# for a null pointer, so a program with a handle table costs no read more.
EXIT_TIME_FIELD, THREADS_FIELD = "ExitTime", "ActiveThreads"
EXIT_TIME = struct.Struct("<Q")         # _EPROCESS.ExitTime: a LARGE_INTEGER, 8 bytes
THREADS = struct.Struct("<I")           # _EPROCESS.ActiveThreads: a ULONG, 4 bytes
# table_code()'s text for a null pointer when the record does not show all three: what was and was not shown.
# The exit time is "set", "not set" or "not read"; the threads left are a number or "not read". No address.
NULL_TABLE = ("the handle-table pointer is null, and the program's record does not show that it has ended "
              "(exit time: %s; threads left: %s)")
# table_code()'s text for a program that has ended. collect does not ask such a program (rule A109); the text
# is here so that the method still says what is so if it is asked.
ENDED_NO_TABLE = ("the program's record shows the signs of a program that has ended (a null handle-table "
                  "pointer, an exit time and no threads left): there is no handle table to read")
# The list of programs is walked for at most this many entries; this reader's own bound, not a Windows number
# (the plan's, section 3). A running Windows has a few hundred programs; a forged list may have no end.
MAX_PROGRAMS = 65536
# _EPROCESS.ImageFileName is UCHAR[15] (map D8). The symbol file gives where it starts, not its length.
IMAGE_FILE_NAME_BYTES = 15
LIST_HEAD = "PsActiveProcessHead"
POINTER = struct.Struct("<Q")
# The program's page-table base: the physical address of its top page table (map D8).
DIRECTORY_TABLE_BASE = "Pcb.DirectoryTableBase"
# The _EPROCESS fields read, by their names in the symbol file.
PROGRAM_FIELDS = ("UniqueProcessId", "ImageFileName", "ObjectTable", "WoW64Process", "ActiveProcessLinks",
                  DIRECTORY_TABLE_BASE)
# Only bits 12 to 51 of a page-table base are its address (Intel SDM Vol. 3A, 4.5, CR3): the low 12 bits are
# flags or a context number, which the plan says to clear (design/OWN-READER.md, section 3), and the bits above
# 51 are not address bits either. tpwaits/own/paging.py's AddressSpace keeps only those bits (CR3_ADDRESS_MASK),
# so the check for a base of 0 is made on them too: a base whose only set bits lie outside them names page 0.

# The text of meta.ntdll.why for a program file said to lie outside the program half (module_identity), in the
# form of tpwaits/own/pe.py's reasons ("the program file at 0x...: why").
PROGRAM_HALF_ONLY = "the program file at 0x%x: it is not in the program half of memory"

# ---- one bound across a whole run, for regions ----------------------------------------------------------
# The most region records read in one run, all programs together. tpwaits/own/regions.py's NODE_LIMIT bounds
# one program; a forged capture can point every program at the same tree of that size, and a run then has as
# many walks as programs (up to MAX_PROGRAMS). Each record read is at most one line of the facts. The lab's
# largest capture has 6,500 regions over 75 programs, and a busy server is expected to have some hundreds of
# thousands; this is about 150 times the first and five times one program's NODE_LIMIT. A program reached
# once it is spent gets one vad_error line with REGIONS_SPENT and no regions; a walk it cuts short ends with
# one such line in place of the rest.
REGIONS_PER_RUN = 1000000
REGIONS_SPENT = ("the run reached its limit of %d region records, so the regions of this program from here on "
                 "are not listed")
# The most bytes of file-name text the regions of one run give, all programs together. regions.py's
# NAME_BYTES_LIMIT bounds one walk; across a run a forged capture could give that many in every program. A real
# capture is expected to hold about a megabyte of names (a few thousand regions, names of a few hundred bytes),
# so this is expected never to cut a real one. Past it a region's name is None; the program then gets one vad_error line
# with NAMES_SPENT, so a name dropped this way is never taken for "no file".
REGION_NAME_BYTES_PER_RUN = 256 * 1024 * 1024
NAMES_SPENT = ("the run reached its limit of %d bytes of file-name text, so %d region(s) of this program are "
               "listed with no file name")


class OwnSource(Source):
    """One capture, read through a Kernel that tpwaits/own/kernel.py found.

    kernel    what find_kernel returned: its address space, its load base and its symbol file.
    physical  the capture's physical memory (what tpwaits/own/capture.py's open_capture gives): each program's
              memory is read from it through the program's own page tables. It must stay open while the
              collection logic runs.
    policy    the page policy for program memory (tpwaits/own/paging.py): PROGRAM_POLICY unless the command or
              a test asks for another. Lab round L3 picked the default (WITH_TRANSITION).
    notes     plain lines saying how the list of programs and the type table ended, and why no region has a
              "code" answer if none has; filled while the collection logic reads them, and written by the
              command to tpwaits-reader.txt. They hold names and numbers only, never memory contents.
    Raises ReaderStop, with the plugin's fixed beginning (A26), when the symbol file lacks a name the own
    reader reads (tpwaits/own/needs.py), cannot give it, or gives page-table entry bits this reader cannot use
    (find_kernel has already refused such bits, so only a Kernel made some other way does this). Raises
    TypeError for a policy that is not a PagePolicy: a caller's mistake."""

    handle_source = HANDLE_SOURCE
    layer_address_mask = ADDRESS_MASK

    def __init__(self, kernel, physical, policy=PROGRAM_POLICY):
        if not isinstance(policy, PagePolicy):
            raise TypeError("policy must be a PagePolicy, not %r" % (policy,))
        self._kernel, self._physical, self._policy = kernel, physical, policy
        self.notes = []
        # What is left of the run's bounds on regions (see REGIONS_PER_RUN), spent by every program's walk.
        self._regions_left = REGIONS_PER_RUN
        self._names = regions.NameBudget(REGION_NAME_BYTES_PER_RUN)
        # What the region walks of the run found, for the one line of counts (regions_line).
        self._region_counts = {"programs": 0, "listed": 0, "set_aside": 0, "not_whole": 0}
        # The offsets of ExitTime and ActiveThreads, looked up the first time a null pointer needs them
        # (ended_offsets): a capture with no such program asks the symbols for nothing more.
        self._ended_offsets = None
        symbols = kernel.symbols
        try:
            missing = needs.check(symbols)
            if not missing:
                _, eprocess = symbols.structure("_EPROCESS")
                self._field = {name: eprocess(name) for name in PROGRAM_FIELDS}
                self._flink = symbols.structure("_LIST_ENTRY")[1]("Flink")
                self._table_code = symbols.structure("_HANDLE_TABLE")[1]("TableCode")
                self._head = kernel.base + symbols.rva(LIST_HEAD)
                # The same bits the kernel's own address space was built with (find_kernel takes them from the
                # symbol file the same way), so a program's pages are read by the kernel's rules.
                self._bits = PteBits.from_symbols(symbols)
        except (KeyError, ValueError, PdbError) as error:
            raise ReaderStop("the kernel symbols for this capture do not describe what this reader reads (the "
                             "symbol file %s: %s)" % (symbols.path, error)) from None
        if missing:
            raise ReaderStop("the kernel symbols for this capture do not describe %s (the symbol file %s lacks "
                             "them, and this reader reads each)" % (", ".join(missing), symbols.path))

    def kernel_memory(self):
        return self._kernel.space

    def ended_offsets(self):
        """{field: its offset in _EPROCESS, or None when the symbols do not name it} for ExitTime and
        ActiveThreads. Looked up once, the first time it is asked. Never raises: a name the symbols lack or
        cannot give is None, and a None proves nothing (rule A108)."""
        if self._ended_offsets is None:
            offsets = {}
            for field in (EXIT_TIME_FIELD, THREADS_FIELD):
                try:
                    offsets[field] = self._kernel.symbols.structure("_EPROCESS")[1](field)
                except (KeyError, ValueError, PdbError):
                    offsets[field] = None
            self._ended_offsets = offsets
        return self._ended_offsets

    def structure(self, name):
        return self._kernel.symbols.structure(name)

    def symbol_identity(self):
        """The symbol file's identity in the forms lab round L0 found in the plugin's facts (A31): the GUID as
        32 upper-case hex digits, the DBI age as a number, and no version text (null on all 29 captures)."""
        symbols = self._kernel.symbols
        return {"pdb_guid": symbols.guid, "pdb_age": symbols.age, "pe_version_string": None}

    def symbol_address(self, name):
        """The load base plus the variable's RVA, in the full form. Raises KeyError for a name the symbol file
        does not hold."""
        return self._kernel.base + self._kernel.symbols.rva(name)

    def type_map(self):
        return objects.type_map(self._kernel, self.notes)

    def cookie(self):
        return objects.cookie(self._kernel)

    def object_name(self, header, token):
        """The object's name from its own name header; token (the second walk's entry) is never given here,
        as the own reader has no second walk."""
        return objects.object_name(self._kernel, header)

    def code_reader(self):
        """A function Region -> bool, from each region's protection (tpwaits/own/regions.py, code_reader and its
        table CODE_BY_PROTECTION), or None when the symbol file's layout of the protection cannot be used:
        the facts then hold the one reader_note line that says no region has an answer, and self.notes says
        why. The function raises for a region that failed or whose index is outside the table; that region's
        answer is then null."""
        try:
            return regions.code_reader(self._kernel)
        except (KeyError, ValueError, PdbError) as error:
            self.notes.append("region protections: not read, so no region has a code answer: %s" % error)
            return None

    def regions_line(self):
        """One line of numbers for tpwaits-reader.txt: how many programs' regions were walked, how many region
        records were listed, how many records were set aside as damaged (tpwaits/own/regions.py, SET_ASIDE),
        and for how many programs the list is not whole (fewer regions than the kernel counts). Numbers only,
        so the line reads the same way on every capture and holds nothing the capture wrote."""
        counts = self._region_counts
        return ("regions: programs read %d; region records listed %d; records set aside as damaged %d; programs "
                "whose list is not whole %d" % (counts["programs"], counts["listed"], counts["set_aside"],
                                                 counts["not_whole"]))

    def processes(self):
        """Each program on the kernel's list, from PsActiveProcessHead, in the list's own order (A33). Nothing
        is sorted.

        Each entry's link is followed forward. The walk ends at the head (the whole list read), at an entry it
        met before (a loop), at a link that is not a kernel address or cannot be read, or after MAX_PROGRAMS
        entries; it keeps what it read, and adds one line to self.notes saying which. An entry the list leads
        to is given even when its own record cannot be read: collect then writes the "process not read" line
        for it (A18), which is the fact that the list names a program this reader could not read.
        A list that ends anywhere but at its head ends EARLY: programs after that point may be in memory, but
        the list no longer leads to them. So the walk then gives one last ListEndsEarly in place of a program.
        Its basics() raise NotInCapture saying why, so collect writes one "process not read" line with no
        program number and the inventory is not complete: the facts never say a list is whole when it was
        cut. EXPECTED: how Volatility's list ends at a loop or a broken link is not known here; on a list that
        ends early the two readers' facts may differ by that one line. Lab round L2 (order a27) found the
        programs the plugin's by position on the lab's 29 captures; whether any of their lists ended early
        is not recorded here.
        Raises ReaderStop when the head itself cannot be read (find_kernel has read it, so only a symbol file
        that places it elsewhere does this)."""
        try:
            entry = self._link(self._head)
        except NotInCapture:
            raise ReaderStop("the kernel's list of programs cannot be read: its head %s at 0x%x is not in the "
                             "capture" % (LIST_HEAD, self._head)) from None
        seen = set()
        while True:
            if entry == self._head:
                self._note("%s, back at its head" % _entries(len(seen)))
                return
            if entry is None:
                yield self._ends_early("it ends after %s at a link that is not a kernel address" % _entries(len(seen)),
                                       "a link is not a kernel address")
                return
            if entry in seen:
                yield self._ends_early("it loops: after %s a link leads back to the entry at 0x%x; the walk stopped "
                                       "there and kept what it read" % (_entries(len(seen)), entry),
                                       "it loops back to an entry it gave before")
                return
            if len(seen) == MAX_PROGRAMS:
                yield self._ends_early("the walk stopped at its limit of %d entries and kept what it read"
                                       % MAX_PROGRAMS, "the walk reached its limit of %d entries" % MAX_PROGRAMS)
                return
            seen.add(entry)
            yield OwnProcess(self, entry - self._field["ActiveProcessLinks"])
            try:
                entry = self._link(entry)
            except NotInCapture:
                yield self._ends_early("it breaks after %s: the link of the entry at 0x%x is not in the capture; "
                                       "the walk stopped there and kept what it read" % (_entries(len(seen)), entry),
                                       "a link is not in the capture")
                return

    def _link(self, entry):
        """The forward link of the list entry at `entry`: a kernel address in the full form, or None when the
        value is not one. Raises NotInCapture when it cannot be read."""
        (value,) = POINTER.unpack(self._kernel.space.read(entry + self._flink, POINTER.size))
        return kernel_address(value)

    def _note(self, how):
        self.notes.append("the list of programs (%s): %s" % (LIST_HEAD, how))

    def _ends_early(self, how, why):
        """Note how the list ended, and give the ListEndsEarly that puts it in the facts. `why` is short and
        holds no address, so the facts' line reads the same on every capture where the list ends that way."""
        self._note(how)
        return ListEndsEarly(LIST_ENDS_EARLY % why)


class OwnProcess(Process):
    """One program, at its kernel record `eprocess` (an _EPROCESS, full form). Made by OwnSource.processes()."""

    def __init__(self, source, eprocess):
        self._source = source
        self._eprocess = eprocess
        self._table = None              # the handle-table pointer, read by basics()
        self._shown = None              # (exit time, threads left), each None when not read; see _ended_fields

    def basics(self):
        """(pid, name), and the handle-table pointer kept for exited() and table_code(): one guarded group
        (A18). Raises NotInCapture, with the fixed text naming the field, when any of the three is not in the
        capture.

        The name: ImageFileName, cut at its first NUL (it need not hold one: 15 letters fill it) and decoded
        as ASCII, a byte that is not ASCII becoming U+FFFD. EXPECTED: that is how Volatility's text of it reads
        (it is asked for with errors="replace"). Lab round L2 (order a27) found every program line, names
        included, the plugin's on the lab's 29 captures; beyond them it is still expected."""
        pid = self._number("UniqueProcessId")
        name = self._read("ImageFileName", IMAGE_FILE_NAME_BYTES)
        self._table = self._number("ObjectTable")
        return pid, name.split(b"\0", 1)[0].decode("ascii", "replace")

    def address(self):
        """The record's address with its top 16 bits clear: the form of the plugin's facts (A29)."""
        return self._eprocess & ADDRESS_MASK

    def exited(self):
        """True when the record shows the three signs of a program that has ended (rule A107): the
        handle-table pointer basics() read is null, the exit time is set (not zero) and no threads are left
        (0). False when any one is not so or was not read (the pointer before basics(), a field the symbols do
        not name or the capture does not hold): a value not read is no proof. The two fields are read only for
        a null pointer (A108), and only once."""
        if self._table != 0:
            return False
        exit_time, threads = self._ended_fields()
        return exit_time is not None and exit_time != 0 and threads == 0

    def is_wow64(self):
        """True when WoW64Process is not null: a 32-bit program on 64-bit Windows (map D8). Raises
        NotInCapture when the field is not in the capture."""
        return self._number("WoW64Process") != 0

    def table_code(self):
        """The handle table's TableCode, as it is stored. Raises NotInCapture:
          - for a null handle-table pointer: there is no table to read. The text says so in plain words, with
            what the record showed of the other two signs of an ended program (NULL_TABLE), so the facts'
            "handle table not read" line tells why. For a program whose record shows all three signs
            (exited() True; collect does not ask it, rule A109) the text says that (ENDED_NO_TABLE);
          - for a pointer that is not a kernel address: the table is not followed into the user half;
          - when the TableCode is not in the capture."""
        if self._table is None:
            raise NotInCapture(text="the handle-table pointer was not read")
        if self._table == 0:
            if self.exited():
                raise NotInCapture(text=ENDED_NO_TABLE)
            exit_time, threads = self._ended_fields()
            raise NotInCapture(text=NULL_TABLE % (
                "not read" if exit_time is None else "set" if exit_time else "not set",
                "not read" if threads is None else "%d" % threads))
        table = kernel_address(self._table)
        if table is None:
            raise NotInCapture(text="the handle-table pointer 0x%x is not a kernel address" % self._table)
        address = table + self._source._table_code
        try:
            return POINTER.unpack(self._source.kernel_memory().read(address, POINTER.size))[0]
        except NotInCapture:
            raise NotInCapture(text=NOT_IN_CAPTURE % ("_HANDLE_TABLE", "TableCode", address & ADDRESS_MASK)) \
                from None

    def second_handle_walk(self, type_map, cookie):
        """None: the own reader has one walk of the handle table. The facts then count the cross-check as
        unavailable (tpwaits/handletable.py), and lab rule N6 names that difference."""
        return None

    def memory(self):
        """The program's own memory: an AddressSpace over its page tables, whose top table is at its
        page-table base (Pcb.DirectoryTableBase with its low 12 bits cleared), under the source's page policy
        and with the kernel's page-table entry bits. A new one on every call, as the contract says; it holds
        no state but a cache of page tables, so two are the same view.

        The bound on that cache is per program, not per run: each space keeps at most
        AddressSpace.TABLE_CACHE_PAGES page tables (4 MB), and collect keeps each program's opened memory until
        the run ends, so a run holds at most that much times the programs whose memory it opened. That grows
        with the run's output (each program opened has lines of its own), not apart from it. One cache shared
        by every space of a run would bound it once; that needs a change to tpwaits/own/paging.py.

        Raises NotInCapture, with the fixed text naming the field, when the page-table base is not in the
        capture, and with a plain text when it is 0: a top table at physical 0 would be read as anything that
        page holds, which is a guess, not the program's memory; a base whose only set bits are not address bits
        (bits 12 to 51) names page 0 too, and is refused the same. A top table the capture does not hold is not
        refused here: every read through it then fails as "not in the capture", which is what it is."""
        source = self._source
        table = self._number(DIRECTORY_TABLE_BASE) & CR3_ADDRESS_MASK
        if table == 0:
            raise NotInCapture(text="the program's page-table base (_EPROCESS.%s) is 0 in its address bits, so "
                                    "its memory is not read" % DIRECTORY_TABLE_BASE)
        return AddressSpace(source._physical, table, source._policy, source._bits)

    def regions(self):
        """The program's regions, walked by tpwaits/own/regions.py in its order (WALK_ORDER), within what is
        left of the run's bounds (REGIONS_PER_RUN, REGION_NAME_BYTES_PER_RUN).

        Each region's file name is read here, once, so that a name dropped because the run's name bytes are
        spent is known now: the list then ends with one region that fails with NAMES_SPENT, and collect
        writes its vad_error line. A walk the run's record limit cuts ends with one region that fails with
        REGIONS_SPENT in place of the rest. Raises NotInCapture with REGIONS_SPENT when the run's records are
        spent before this program; and as regions.regions() raises (the record not at a kernel address, the
        root not in the capture, a layout the reader refuses)."""
        source = self._source
        if source._regions_left <= 0:
            raise NotInCapture(text=REGIONS_SPENT % REGIONS_PER_RUN)
        limit = min(regions.NODE_LIMIT, source._regions_left)
        found = regions.regions(source._kernel, self._eprocess, limit=limit, budget=source._names)
        # A walk that reached its limit ends with one failed region that says so (regions.py, AT_LIMIT). The
        # kind is asked, not the length: a walk that did not reach it may still end with one entry more than
        # its limit, the line that its list is not whole. Every entry is a line of the facts, so every entry is
        # counted.
        source._regions_left -= len(found)
        kinds = [region.failure_kind() for region in found]
        counts = source._region_counts
        counts["programs"] += 1
        counts["listed"] += kinds.count(None)
        counts["set_aside"] += kinds.count(regions.SET_ASIDE)
        counts["not_whole"] += regions.NOT_WHOLE in kinds
        if found and found[-1].failure_kind() == regions.AT_LIMIT and limit < regions.NODE_LIMIT:
            found[-1] = _NotListed(REGIONS_SPENT % REGIONS_PER_RUN)       # the run's limit, not the walk's
        refused_before = source._names.refused
        listed = [_Named(region) for region in found]
        refused = source._names.refused - refused_before
        if refused:
            listed.append(_NotListed(NAMES_SPENT % (REGION_NAME_BYTES_PER_RUN, refused)))
        return listed

    def module_identity(self, memory, base):
        """The identity of the program file mapped at `base`, read from its own header and CodeView record
        through `memory` (tpwaits/own/pe.py), in the form the plugin writes it (A31, A32):
        {"state": "read", "base": "0x...", "pdb_guid": 32 upper-case hex digits with no dashes, "pdb_age": the
        record's age, "pdb_name": the symbol file's name as the record writes it}, or {"state": "not_read",
        "why": pe.py's one plain reason, or PROGRAM_HALF_ONLY}. Never raises for anything the capture holds. The
        plugin's text about a missing helper module is never written: this reader needs none.

        `base` comes from a region record, which the capture holds. A program file of the program lies in the
        program half; program memory holds the kernel half too, so a base outside the program half could make
        the kernel's own image read as the program's file. Such a base is refused before anything is read."""
        if not 0 <= base < USER_HALF_END:
            return {"state": "not_read", "why": PROGRAM_HALF_ONLY % base}
        def read(address, length):
            try:
                return memory.read(address, length)
            except NotInCapture:
                return None
        try:
            record = pe.codeview(read, base)
        except ValueError as error:
            return {"state": "not_read", "why": str(error)}
        return {"state": "read", "base": "0x%x" % base, "pdb_guid": record.guid, "pdb_age": record.age,
                "pdb_name": record.pdb_name}

    def _ended_fields(self):
        """(exit time, threads left) from the record, each an int, or None when the symbols do not name the
        field or the capture does not hold it. Read once; called only for a null handle-table pointer."""
        if self._shown is None:
            offsets = self._source.ended_offsets()
            self._shown = (self._optional(offsets[EXIT_TIME_FIELD], EXIT_TIME),
                           self._optional(offsets[THREADS_FIELD], THREADS))
        return self._shown

    def _optional(self, offset, form):
        """The value of one optional field at `offset` in the record, or None when there is no offset or its
        bytes are not in the capture."""
        if offset is None:
            return None
        try:
            return form.unpack(self._source.kernel_memory().read(self._eprocess + offset, form.size))[0]
        except NotInCapture:
            return None

    def _number(self, field):
        return POINTER.unpack(self._read(field, POINTER.size))[0]

    def _read(self, field, length):
        """`length` bytes of the record's field, or NotInCapture with the fixed text naming it."""
        address = self._eprocess + self._source._field[field]
        try:
            return self._source.kernel_memory().read(address, length)
        except NotInCapture:
            raise NotInCapture(text=NOT_IN_CAPTURE % ("_EPROCESS", field, address & ADDRESS_MASK)) from None


class ListEndsEarly(Process):
    """Not a program: the point where the kernel's list of programs ended early (see OwnSource.processes).

    It is given to collect as a program whose record cannot be read, the one path by which the source contract
    can say "programs are missing" (tpwaits/source.py, Process.basics): collect then writes one "process not
    read" line with no program number and no address, counts it, and the inventory is not complete. No new
    option of collect is needed. collect asks it for nothing past basics() and address()."""

    def __init__(self, text):
        self._text = text

    def basics(self):
        raise NotInCapture(text=self._text)

    def address(self):
        raise NotInCapture(text=self._text)


class _Named(Region):
    """One region of tpwaits/own/regions.py with its file name read once, when the list was made (see
    OwnProcess.regions). Everything else is the region's own; bits() is there for regions.code_reader."""

    __slots__ = ("_region", "_name")

    def __init__(self, region):
        self._region = region
        self._name = region.file_name()

    def start(self):
        return self._region.start()

    def end(self):
        return self._region.end()

    def file_name(self):
        return self._name

    def private(self):
        return self._region.private()

    def bits(self, place):
        return self._region.bits(place)


class _NotListed(Region):
    """Not a region: the place in the list where the run's bounds on regions were reached. Its start(), end(),
    private() and bits() raise NotInCapture with the text saying which bound, so collect writes one vad_error
    line and the code answer of nothing else changes; file_name() is None, as the contract allows."""

    __slots__ = ("_text",)

    def __init__(self, text):
        self._text = text

    def _fail(self, *ignored):
        raise NotInCapture(text=self._text)

    start = end = private = bits = _fail

    def file_name(self):
        return None


def _entries(count):
    return "%d %s" % (count, "entry" if count == 1 else "entries")
