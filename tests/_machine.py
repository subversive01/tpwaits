"""tests/_machine.py -- one made-up Windows machine, described once, read by both readers.

WHAT IT IS
    A neutral description of a made-up machine (Machine). The kernel side: its programs and their handle
    tables (at levels 0, 1 and 2), its kernel objects with their types, names, wait lists and packets, the
    type table and the per-boot cookie, the build strings and the clocks. The program side: each program's
    own memory (the records a wait leads to, saved processor states, timer queues), its region tree
    (MadeRegion), the program files mapped in it with their headers, debug records and exported functions
    (ProgramFile), and how each of its pages is held: valid, in transition, or shared with another program
    through a prototype entry. The description says WHAT the machine holds. Two renderers say how each reader
    sees it:
      to_standins(machine)   the stand-ins for Volatility that tests/test_plugin.py has always used, as the
                             keyword arguments of its run_reader(): read through the plugin's
                             VolatilitySource;
      to_image(machine, path, form)
                             a capture file ("raw" or "elf") with real x64 page tables, a kernel image whose
                             debug record names the symbol file, the hints find_kernel looks for, and a
                             dict-backed stand-in for the symbol file: read through find_kernel and OwnSource.
    write_symbol_folder(machine, folder) also writes a real (made-up) symbol file for the command's tests.

WHY IT EXISTS
    The own reader must write what the plugin writes (design/OWN-READER.md, slice S6). The only fair test of
    that on this Mac is one machine fed to both: the same description, rendered for each reader, and the
    facts compared with the lab's own comparer. Every byte of memory both readers see comes from
    kernel_pages(). The stand-ins' other answers, which Volatility gives without the plugin reading memory
    (object names, the type table, each program's number, name and 32-bit flag, the cookie), come from the
    same description, not from those bytes. The stand-in's type table is the description's whole: it does
    not apply rule A4. So a description both readers must agree on keeps a type table with no gap and no
    slot whose own index differs; rule A4 itself is tested in tests/test_own_objects.py.

ONE RULE OF THE RENDERING: MEMORY IS WHOLE PAGES
    The capture file holds memory a page at a time, and the stand-in's memory (test_plugin.Layer) holds it a
    piece at a time. So that both say the same about what is in the capture, the stand-in gets one piece per
    run of adjacent pages: a read the image can answer, the stand-in answers too, and a read that runs into
    a page the image lacks fails in both. (The stand-in also gets a copy of each object's header as a piece
    of its own, because its handle walk looks a header up by its address; the bytes are the same.)

WHAT THE STAND-INS ARE NOT
    The stand-ins are written by the same author as this file and as the own reader (tests/test_plugin.py
    says so too). Agreement here shows that the two readers agree on this author's model of Windows. On real
    captures, lab round L2 (order a27) showed the kernel side's lines are the plugin's, and lab round L3
    (order a28) every kind of line by position but for a file name of length 0 (fixed since, and run in
    lab round L4, orders a29 and a31: every kind of line the same), on the lab's 29 captures of two
    Windows Server builds only. The choices the stand-ins make
    where Volatility's own behaviour is not known here, each marked EXPECTED where it is made:
      - a program's name is handed to the stand-in cut at its first NUL (Volatility's text ends there);
      - the stand-in's kernel layer says its address mask is 0xffffffffffff (lab round L0, section 11, A30);
      - the symbol file's identity has no version text (pe_version_string null on all 29 lab captures, A31);
      - the stand-in lists a program's regions in the order parent, then left side, then right side: the own
        reader's default walk (tpwaits/own/regions.py, WALK_ORDER), with which lab round L3 found the
        plugin's region lines by position on the lab's 29 captures (not known beyond them);
      - which pages of a program the stand-in's memory holds follows a page policy given to to_standins():
        round L3 found the plugin's lines the own reader's under WITH_TRANSITION on the lab's captures (rule
        A74), but how Volatility treats each kind of page is still not known here;
      - Volatility's reader of a debug record answers with the record's GUID (in lower case), age and name
        for each program file whose description gives one, and with nothing for any other file.

ONE EXCEPTION TO "THE SAME BYTES"
    The page of prototype entries (PROTOTYPE_AREA) holds physical addresses, which only the capture file has,
    so only to_image() writes it. No line of the facts reads it; only the own reader's paging follows it.

Made-up data only. Written from the public definitions the own reader's modules cite, and from this repo's
own notes (design/OWN-READER-MAPS.md, item D8: the process list, the handle table, the object header and its
optional headers, the type table, the region records). It shares no code with the reader.
"""
import collections
import dataclasses
import os
import struct
import types

import _made_image as made
import _made_pdb
import _made_regions

MASK48 = (1 << 48) - 1
HIGH = 0xFFFF << 48                     # the top bits a kernel pointer carries in memory (its full form)
PAGE = 0x1000

# ---- the kernel: where it is, and its variables ------------------------------------------------------------
# The load base and the two build variables are those of tests/test_plugin.py's stand-in Kernel, which its
# run_reader() always builds; to_standins() checks that they still are. In the full form the base is
# 0xFFFFF80000000000, the first 2 MB step of the range find_kernel searches.
KERNEL_BASE = 0xF80000000000
IMAGE_SIZE = 0x01000000                 # SizeOfImage of the made-up kernel: every RVA below lies inside it
# One page of the image holds the variables; the cookie has a page of its own, so that a machine can leave
# it out of the capture without losing the others.
RVA = {"NtBuildLab": 0xC00000, "NtBuildNumber": 0xC00100, "PsActiveProcessHead": 0xC00200,
       "ObTypeIndexTable": 0xC00400, "ObHeaderCookie": 0xC01000}
TYPE_SLOTS = 256                        # ObTypeIndexTable: 256 pointers (a type index is one byte)
TYPE_TABLE_MARKER = 0xBAD0B0B0          # slot 1 of the type table holds a marker, not a type (map D8)
SHARED_PAGE = 0xF78000000000            # the page Windows shares with every program, in the 48-bit form
CLOCK_PLACES = {"interrupt_time": 0x08, "system_time": 0x14}
# The kernel's symbol-file identity. The text is the GUID's fields written out: Data1, Data2, Data3, Data4.
GUID_FIELDS = (0x1A2B3C4D, 0x5E6F, 0x7081, bytes.fromhex("92A3B4C5D6E7F801"))
GUID_TEXT = "1A2B3C4D5E6F708192A3B4C5D6E7F801"
AGE = 1
PDB_NAME = "ntkrnlmp.pdb"

# Where the made-up kernel memory lies (48-bit form, bit 47 set: the kernel half). Programs' records, handle
# tables, type records and name texts each get an area of their own, so nothing overlaps by chance.
PROGRAM_AREA = 0xD88300000000           # each program gets PROGRAM_SPAN bytes here, in list order
PROGRAM_SPAN = 0x4000
POOL_AREA = 0xD88200000000              # handle-table records and pages, type records, name texts
OBJECT_AREA = 0xD88400000000            # objects made by new_object()
START_BLOCK_AT = 0x3000                 # the processor start block, a page in the first megabyte
REGION_AREA = 0xD88500000000            # region records, and the records on the way to a file's name
PROTOTYPE_AREA = 0xD88600000000         # the page of prototype entries (see the module comment)
# Where to_image() puts the programs' top page tables: tests/_made_image.py's Image hands physical pages out in
# order from 0x10000, the kernel's top table first, then one for each program in list order. kernel_pages()
# writes these into each program's record (Pcb.DirectoryTableBase), so both renderings hold the same bytes;
# to_image() checks that the tables land there.
FIRST_PHYSICAL = 0x10000
PROGRAM_TOP_TABLES = FIRST_PHYSICAL + PAGE

# ---- the layout of the kernel records -------------------------------------------------------------------
# What the made-up symbol file says. A member is an offset (a plain 8-byte member), Bits (a bit field), or
# (offset, record name) for a member that is a record itself. Every name tpwaits/own/needs.py lists is here;
# the offsets are made up but in the places public write-ups give for 64-bit Windows 10, so that nothing
# overlaps in a way Windows' records do not.
Bits = collections.namedtuple("Bits", "offset position length")
LAYOUT = {
    "_KWAIT_BLOCK": (0x30, {"WaitListEntry": 0x0, "WaitType": 0x10, "BlockState": 0x11, "WaitKey": 0x12,
                            "NotificationQueue": 0x18, "Object": 0x20}),
    "_DISPATCHER_HEADER": (0x18, {"SignalState": 0x4, "WaitListHead": 0x8}),
    "_OBJECT_HEADER": (0x38, {"TypeIndex": 0x18, "InfoMask": 0x1A, "Body": 0x30}),
    "_LIST_ENTRY": (0x10, {"Flink": 0x0, "Blink": 0x8}),
    "_KPROCESS": (0x438, {"DirectoryTableBase": 0x28}),
    "_EPROCESS": (0xA40, {"Pcb": (0x0, "_KPROCESS"), "UniqueProcessId": 0x440, "ActiveProcessLinks": 0x448,
                          "ObjectTable": 0x570, "ImageFileName": 0x5A8, "WoW64Process": 0x5C0,
                          "ActiveThreads": 0x5F0, "ExitTime": 0x600, "VadRoot": 0x7D8, "VadCount": 0x7E8}),
    "_HANDLE_TABLE": (0x80, {"TableCode": 0x8}),
    "_OBJECT_TYPE": (0xD8, {"Name": 0x10, "Index": 0x28}),
    "_UNICODE_STRING": (0x10, {"Length": 0x0, "Buffer": 0x8}),
    "_OBJECT_HEADER_NAME_INFO": (0x20, {"Name": 0x8}),
    # Not the name header's size: a reader that adds the wrong one of the two then puts the name in the wrong place.
    "_OBJECT_HEADER_CREATOR_INFO": (0x30, {}),
    "_RTL_AVL_TREE": (0x8, {"Root": 0x0}),
    "_RTL_BALANCED_NODE": (0x18, {"Left": 0x0, "Right": 0x8}),
    "_MMVAD_FLAGS": (0x4, {"Protection": Bits(0, 7, 5), "PrivateMemory": Bits(0, 20, 1)}),
    "_MMVAD_SHORT_U": (0x4, {"VadFlags": (0x0, "_MMVAD_FLAGS")}),
    "_MMVAD_SHORT": (0x40, {"VadNode": 0x0, "StartingVpn": 0x18, "EndingVpn": 0x1C, "StartingVpnHigh": 0x20,
                            "EndingVpnHigh": 0x21, "u": (0x30, "_MMVAD_SHORT_U")}),
    "_MMVAD": (0x88, {"Core": 0x0, "Subsection": 0x48}),   # Core: the short record inside the long one (needs.py)
    "_SUBSECTION": (0x38, {"ControlArea": 0x0}),
    "_CONTROL_AREA": (0x80, {"FilePointer": 0x40}),
    "_FILE_OBJECT": (0xD8, {"FileName": 0x58}),
    "_EX_FAST_REF": (0x8, {"RefCnt": Bits(0, 0, 4)}),
    # The bits of a page-table entry, where the public kernel symbol files put them (and tpwaits/own/paging.py
    # keeps as its defaults): Valid bit 0, LargePage bit 7, the frame from bit 12, Prototype bit 10,
    # Transition bit 11, ProtoAddress from bit 16.
    "_MMPTE_HARDWARE": (0x8, {"Valid": Bits(0, 0, 1), "LargePage": Bits(0, 7, 1),
                              "PageFrameNumber": Bits(0, 12, 40)}),
    "_MMPTE_TRANSITION": (0x8, {"Prototype": Bits(0, 10, 1), "Transition": Bits(0, 11, 1),
                                "PageFrameNumber": Bits(0, 12, 40)}),
    "_MMPTE_PROTOTYPE": (0x8, {"Prototype": Bits(0, 10, 1), "ProtoAddress": Bits(0, 16, 48)}),
}
IMAGE_FILE_NAME_BYTES = 15              # _EPROCESS.ImageFileName is UCHAR[15]
# InfoMask bits of the optional headers in front of an object header (map D8), and the sizes this file gives
# the two that are not in LAYOUT (they lie below the name header, so no reader needs their size).
CREATOR_INFO, NAME_INFO, HANDLE_INFO, QUOTA_INFO = 0x01, 0x02, 0x04, 0x08
OTHER_HEADER_SIZES = {HANDLE_INFO: 0x10, QUOTA_INFO: 0x20}
# Bytes the made-up optional headers are filled with, so a reader that reads the wrong one reads nonsense.
FILLER = {CREATOR_INFO: 0xCC, HANDLE_INFO: 0xDD, QUOTA_INFO: 0xEE}


def member(record, path):
    """(offset from the record's start, the member's entry in LAYOUT) of a member: a name, or a dotted path
    through members that are records. Raises KeyError for a missing record or member, or for a path that
    goes on past a member that is not a record."""
    at, current, value = 0, record, None
    for part in path.split("."):
        if current is None:
            raise KeyError("%s.%s" % (record, path))
        value = LAYOUT[current][1][part]
        if isinstance(value, Bits):
            at, current = at + value.offset, None
        elif isinstance(value, tuple):
            at, current = at + value[0], value[1]
        else:
            at, current = at + value, None
    return at, value


def offset(record, path):
    """The offset of a member from the record's start; see member()."""
    return member(record, path)[0]


def size(record):
    return LAYOUT[record][0]


# ---- the description ------------------------------------------------------------------------------------

@dataclasses.dataclass
class KernelObject:
    """One kernel object: its header (48-bit form) and the bytes of its body.

    type_index   the type number (its slot in the type table); stored in the header with the cookie
    body         the bytes from the body's start (header + Body)
    name         the object's name, or None for an object with no name header
    optional     InfoMask bits of the other optional headers it has (CREATOR_INFO, HANDLE_INFO, QUOTA_INFO)
    name_in_capture  False: the name's text lies on a page the capture does not hold"""
    header: int
    type_index: int
    body: bytes = b""
    name: str = None
    optional: int = 0
    name_in_capture: bool = True


@dataclasses.dataclass
class HandleTable:
    """One program's handle table.

    levels       0 (one page of entries), 1 (a page of pointers to such pages), 2 (pointers to level-1 pages)
    entries      {handle value: (object header, granted access)}
    missing      numbers of the pages of entries (handle value // 1024) that are not in the capture; the
                 pointer to such a page is there
    leaf_at      for a table of level 0, where its page lies (else it is placed in the pool)
    record_in_capture  False: the _HANDLE_TABLE record itself (its TableCode) is not in the capture"""
    levels: int = 0
    entries: dict = dataclasses.field(default_factory=dict)
    missing: frozenset = frozenset()
    leaf_at: int = None
    record_in_capture: bool = True


# A region's protection, as the small index its record keeps (the 5-bit field u.VadFlags.Protection), in the
# order tests/test_plugin.py's stand-ins number them (its PROTECT_VALUES): Microsoft's "Memory Protection
# Constants" none, read, execute, execute+read, read+write, write-copy, execute+read+write, execute+write-copy.
(NOACCESS, READONLY, EXECUTE, EXECUTE_READ, READWRITE, WRITECOPY, EXECUTE_READWRITE,
 EXECUTE_WRITECOPY) = range(8)


@dataclasses.dataclass
class MadeRegion:
    """One region of a program: one node of its region tree.

    start, end       its first byte and its LAST byte (inclusive); both in the user half, start on a page's
                     first byte and end on a page's last byte
    file             the name of the file mapped in it, or None for none; "" for a file whose name has
                     length 0 (in the image the name's Length is 0; the plugin's stand-in answers for it as
                     Volatility did on two real captures, order a28, Part 0: not with text)
    private          True for private memory (no file can be behind it)
    protection       its protection index (NOACCESS ... EXECUTE_WRITECOPY)
    name_in_capture  False: the text of the file's name lies on a page the capture does not hold
    damaged          True: the region's own record is not in the capture; such a node has no children
    left, right      the MadeRegion below it on each side, or None"""
    start: int
    end: int
    file: str = None
    private: bool = False
    protection: int = READWRITE
    name_in_capture: bool = True
    damaged: bool = False
    left: "MadeRegion" = None
    right: "MadeRegion" = None


def region_tree(regions):
    """The root of a balanced tree over `regions` (MadeRegion, in any order), so that a walk in order gives
    them back in rising address order, as Windows keeps its tree: the middle one by address is the root, and
    each side is built the same way. None for no regions. The regions are changed: their left and right are
    set."""
    ordered = sorted(regions, key=lambda region: region.start)
    if not ordered:
        return None
    middle = len(ordered) // 2
    root = ordered[middle]
    root.left, root.right = region_tree(ordered[:middle]), region_tree(ordered[middle + 1:])
    return root


def parent_left_right(root):
    """The regions of a tree in the order parent, then its whole left side, then its right side."""
    found, work = [], [root] if root is not None else []
    while work:
        node = work.pop()
        found.append(node)
        work.extend(child for child in (node.right, node.left) if child is not None)
    return found


@dataclasses.dataclass
class ProgramFile:
    """A program file (.exe or .dll) as Windows maps it into a program: its header, its list of exported
    functions and, when `identity` is given, a debug directory with one CodeView record.

    exports     [(name, offset of the function in the mapping)]; forwarders: names that pass the caller on
    identity    (GUID fields as GUID_FIELDS gives them, age, symbol file name) or None for no debug record
    bits        64 or 32: the form of its header
    damage      a function(bytearray) that changes the bytes last, or None
    missing     offsets of its pages (multiples of PAGE) that the capture does not hold"""
    exports: tuple = ()
    forwarders: tuple = ()
    identity: tuple = None
    bits: int = 64
    damage: object = None
    missing: frozenset = frozenset()


@dataclasses.dataclass
class Program:
    """One program, as the kernel's list of programs holds it.

    name         ImageFileName as the record holds it: up to 15 bytes; shorter names end with NULs
    table        its HandleTable, or None for a null handle-table pointer
    exit_time    _EPROCESS.ExitTime (8 bytes); not zero is "set"
    threads      _EPROCESS.ActiveThreads (4 bytes): the threads left. A program has ended (rule A107) when
                 table is None, exit_time is not zero and threads is 0; see ended()
    unreadable   None; "record" (its number, name and handle-table pointer are not in the capture, its links
                 are); "wow64" (its 32-bit flag and every field after it, the region tree's root among them,
                 are not); "whole" (none of it is: a broken link leads here, so it must be the last in the list)
    eprocess     where its record lies (48-bit form), or None to place it in PROGRAM_AREA
    memory       {program address: bytes} of its own memory, each page of it valid
    files        {where it is mapped: ProgramFile}; written into its memory, over `memory`
    regions      the root of its region tree (MadeRegion), or None for no tree (a null root)
    region_count the kernel's count of its regions (_EPROCESS.VadCount), or None for the true count: every
                 region of the tree, damaged ones included (0 for no tree)
    transition   page addresses of `memory` whose entries are in transition: the page is still in memory, the
                 entry is not valid
    shared       {page address: (key of Machine.shared, "valid" or "prototype")}: a page of a file shared
                 with other programs, mapped straight ("valid") or through a prototype entry
    memory_opens False: its memory cannot be opened at all (its record's page-table base is 0, and the
                 stand-in's Volatility adds no layer for it)"""
    pid: int
    name: bytes = b"service.exe"
    table: HandleTable = None
    wow64: bool = False
    unreadable: str = None
    eprocess: int = None
    memory: dict = dataclasses.field(default_factory=dict)
    files: dict = dataclasses.field(default_factory=dict)
    regions: MadeRegion = None
    region_count: int = None
    transition: frozenset = frozenset()
    shared: dict = dataclasses.field(default_factory=dict)
    memory_opens: bool = True
    exit_time: int = 0
    threads: int = 1


# An exit time for ended(): a FILETIME (100-nanosecond units since 1601), made up; only "not zero" counts.
EXIT_TIME = 0x01DC0FFE33334444


def ended(pid, name=b"gone.exe", **options):
    """A program whose record shows all three signs that it has ended (rule A107): a null handle-table pointer,
    an exit time that is set, and no threads left. options: Program's own, which may undo one of the three."""
    return Program(pid, name, None, **dict({"exit_time": EXIT_TIME, "threads": 0}, **options))


@dataclasses.dataclass
class Machine:
    """The kernel side of one made-up machine.

    programs      in the order of the kernel's list
    objects       the kernel objects the handles lead to
    types         {type index: name} of the type table, slot by slot (A4 reads from slot 2 to the first empty)
    own_index     {slot: index}: a type record whose own Index differs from its slot
    cookie        the per-boot cookie (one byte), or None: the headers then hold the plain type number and the
                  cookie's page is not in the capture
    loop_to       None: the list ends at its head; k: the last program's link leads back to program k
    clocks        (interrupt time, system time) on the shared page, or None for a page not in the capture
    extra         {address (48-bit): bytes} more kernel memory, written last (before the holes are cut)
    holes         more pages (48-bit) the capture does not hold
    shared        {key: bytes of one page}: pages of a file that programs share (Program.shared)"""
    programs: list = dataclasses.field(default_factory=list)
    objects: list = dataclasses.field(default_factory=list)
    types: dict = dataclasses.field(default_factory=dict)
    own_index: dict = dataclasses.field(default_factory=dict)
    cookie: int = 0xA7
    loop_to: int = None
    clocks: tuple = None
    build_lab: bytes = b"99999.1.amd64fre.made_up.000000-0000\0leftover\0"
    build_number: int = 0xF0A52710
    extra: dict = dataclasses.field(default_factory=dict)
    holes: set = dataclasses.field(default_factory=set)
    shared: dict = dataclasses.field(default_factory=dict)


# A type table: the names the readers act on at the numbers test_plugin.py gives them, and a made-up name in
# every other slot from 2 up, so that the table has no gap before the last of them.
NAMED_TYPES = {18: "Event", 20: "IoCompletion", 38: "WaitCompletionPacket", 42: "Section", 44: "IRTimer",
               46: "Semaphore", 47: "Mutant"}
FULL_TYPES = {index: NAMED_TYPES.get(index, "MadeUpType%d" % index) for index in range(2, 48)}


def entry_words(header, access):
    """A handle-table entry (16 bytes) for an object header, the way Windows 8.1 and later store one (map D8):
    the header's address bits 4-47 in bits 20-63 of the first word, bit 0 set (unlocked); the granted access
    in the second word. Bits 1-16 hold the attributes and a count; 0x7FFF is a value Windows writes there."""
    return ((header & MASK48) >> 4) << 20 | 0x7FFF << 1 | 1, access


def stored_type(header, index, cookie):
    """The type byte stored in an object header: the index XOR the cookie XOR bits 8-15 of the header's
    address; the plain index when there is no cookie (map D8)."""
    return index if cookie is None else (index ^ cookie ^ (header >> 8)) & 0xFF


# ---- the scene test_plugin.py's capture() builds, as a description -------------------------------------
# Every address and value here is the one tests/test_plugin.py's capture() and timer_queue() use, so that a
# test written for those runs on this description with the same expected values. tests/test_readers_agree.py
# holds the two files' constants equal.

EVENT, PORT, TIMER, PACKETS = 0xD8812A000000, 0xD8812A001000, 0xD8812A002000, 0xD8812B000000
TABLE = 0xD88100001000
HEAP, K32, NTDLL = 0x1F000000000, 0x7FF800000000, 0x7FF900000000
OTHER = 0x20000000000                   # a mapped region with no file and not private
REGION_SPAN = 0x100000                  # each of capture()'s regions is 1 MB
WAITS_PID = 1234
SPARE_SLOT = 110
SPARE = {"mid_page": 0xD8812C000400, "page_start": 0xD8812C002000 - 0x30,
         "page_end": 0xD8812C005000 - 0xF0, "page_last_bytes": 0xD8812C007000 - 0x70}
OBJECT_NAMES = {EVENT: "\\BaseNamedObjects\\MadeUpEvent", PORT: "\\MadeUpPort", PACKETS: "\\MadeUpPacket",
                TIMER: "\\MadeUpTimer"}
ACCESS = 0x1F0003
# ntdll.dll's debug record: the identity tests/test_plugin.py's stand-in hands back for it (NTDLL_ANSWERS),
# as the GUID's fields. Its text is 0F1E2D3C4B5A69788796A5B4C3D2E1F0.
NTDLL_IDENTITY = ((0x0F1E2D3C, 0x4B5A, 0x6978, bytes.fromhex("8796A5B4C3D2E1F0")), 2, "ntdll.pdb")
KERNEL32_FILE, NTDLL_FILE = "\\Windows\\System32\\kernel32.dll", "\\Windows\\System32\\ntdll.dll"
# The thread-pool timer queue of tests/test_plugin.py's timer_queue().
QUEUE_MEM = HEAP + 0x80000              # where the queue and its records live
PLACE = QUEUE_MEM + 0x100               # the place the kernel's packet on the queue's timer points at
TIMER_RECORDS = [QUEUE_MEM + 0x400 + 0x200 * i for i in range(5)]
TIMER_KIND, WAIT_KIND = NTDLL + 0x26210, NTDLL + 0x261A0
BEHIND_RECORD = QUEUE_MEM + 0x1800      # what one timer's context points at
QUEUE_SLOT = 60                         # the handle-table slot of the packet that waits on the timer object


def wait_record(index):
    """Where the program-side record of wait `index` lies (the place its packet points at)."""
    return HEAP + 0x1000 + 0x200 * index


def waits_scene(waits=12, timer=False, spare=None, zero_packet=None, types=None, cookie=0xA7, pid=WAITS_PID,
                eprocess=None, zero_record=None, queue=None):
    """tests/test_plugin.py's capture(), kernel side and program side: one program with `waits` armed wait
    packets on one event, whose completions go to one port; with timer, a timer object; with spare (a SPARE
    name), one more packet that was never armed. The bytes are those capture() writes.

    The program side: the records the packets point at, in its heap (each names a function in kernel32.dll,
    at +0x1000, +0x1010, ... and the handle of its wait), except record `zero_record`, left as zeros; four
    regions (see waits_regions); and ntdll.dll mapped with its header and debug record (NTDLL_IDENTITY), which
    capture()'s stand-in answers for without memory.
    queue: the bytes timer_queue_memory() gives, to add a timer queue: they go to QUEUE_MEM, and a packet in
    QUEUE_SLOT waits on the timer object (timer is then implied) and points at PLACE.
    types: the type table, FULL_TYPES by default. eprocess: where the program's record lies (None: in
    PROGRAM_AREA)."""
    blocks = [PACKETS + 0x200 * i + 0x30 for i in range(waits)]     # a packet's wait block starts its body
    head = EVENT + 0x30 + 0x8
    objects = [KernelObject(EVENT, 18, _list_head(blocks[0], blocks[-1]) if waits else _list_head(head, head),
                            name=OBJECT_NAMES[EVENT]),
               KernelObject(PORT, 20, _list_head(PORT + 0x38, PORT + 0x38), name=OBJECT_NAMES[PORT])]
    entries = {4: (EVENT, ACCESS), 8: (PORT, ACCESS)}
    heap = bytearray(0x1000 + 0x200 * waits + 0x1000)
    for i in range(waits):
        header, wait = PACKETS + 0x200 * i, wait_record(i)
        body = bytearray(0x200 - 0x30)
        following = blocks[i + 1] if i + 1 < waits else head
        previous = blocks[i - 1] if i else head
        struct.pack_into("<QQ", body, 0, following | HIGH, previous | HIGH)       # the wait-list links
        body[0x10], body[0x11] = 2, 4                                             # notification block, armed
        struct.pack_into("<QQ", body, 0x18, (PORT + 0x30) | HIGH, (EVENT + 0x30) | HIGH)
        struct.pack_into("<QQ", body, 0x30, wait + 0x188, wait)                   # pointers to the record
        if i == zero_packet:
            body = bytearray(len(body))
        objects.append(KernelObject(header, 38, bytes(body), name=OBJECT_NAMES[PACKETS] if i == 0 else None))
        entries[(3 + i) * 4] = (header, ACCESS)
        if i != zero_record:
            # The record: the function and its argument at +0x50, the waited-on handle at +0x170.
            struct.pack_into("<QQ", heap, wait - HEAP + 0x50, K32 + 0x1000 + 0x10 * i, 0xC0FFEE00 + i)
            struct.pack_into("<QQ", heap, wait - HEAP + 0x168, 4, (3 + i) * 4)
    if timer or queue is not None:
        timer_body = _list_head(TIMER + 0x38, TIMER + 0x38)
        if queue is not None:
            # The packet on the timer's wait list, alone there, pointing at the queue's place.
            header = PACKETS + 0x200 * QUEUE_SLOT
            body = bytearray(0x200 - 0x30)
            struct.pack_into("<QQ", body, 0, (TIMER + 0x38) | HIGH, (TIMER + 0x38) | HIGH)
            body[0x10], body[0x11] = 2, 4
            struct.pack_into("<QQ", body, 0x18, (PORT + 0x30) | HIGH, (TIMER + 0x30) | HIGH)
            struct.pack_into("<QQ", body, 0x30, PLACE, 0)
            objects.append(KernelObject(header, 38, bytes(body)))
            entries[QUEUE_SLOT * 4] = (header, ACCESS)
            timer_body = _list_head(header + 0x30, header + 0x30)
        objects.append(KernelObject(TIMER, 44, timer_body, name=OBJECT_NAMES[TIMER]))
        entries[100 * 4] = (TIMER, ACCESS)
    if spare:
        objects.append(KernelObject(SPARE[spare], 38, bytes(0x200 - 0x30)))
        entries[SPARE_SLOT * 4] = (SPARE[spare], ACCESS)
    memory = {HEAP: bytes(heap)}
    if queue is not None:
        memory[QUEUE_MEM] = bytes(queue)
    program = Program(WAITS_PID if pid is None else pid, b"service.exe",
                      HandleTable(0, entries, leaf_at=TABLE), eprocess=eprocess, memory=memory,
                      files={NTDLL: ProgramFile(identity=NTDLL_IDENTITY)}, regions=waits_regions())
    return Machine(programs=[program], objects=objects, types=dict(FULL_TYPES if types is None else types),
                   cookie=cookie)


def waits_regions(extra=()):
    """The region tree of capture()'s program: the heap (private, read and write), a mapped region with no
    file (read only), kernel32.dll and ntdll.dll (both execute and write-copy), and `extra` (MadeRegion), as
    a balanced tree in rising address order."""
    regions = [MadeRegion(HEAP, HEAP + REGION_SPAN - 1, private=True, protection=READWRITE),
               MadeRegion(OTHER, OTHER + REGION_SPAN - 1, protection=READONLY),
               MadeRegion(K32, K32 + REGION_SPAN - 1, KERNEL32_FILE, protection=EXECUTE_WRITECOPY),
               MadeRegion(NTDLL, NTDLL + REGION_SPAN - 1, NTDLL_FILE, protection=EXECUTE_WRITECOPY)]
    return region_tree(regions + list(extra))


def timer_queue_memory(children=(1, 2, 3), grandchildren=(4,)):
    """The program memory of tests/test_plugin.py's timer_queue(), 0x2000 bytes from QUEUE_MEM: the two root
    pointers beside PLACE, a root record (the timer inside a wait) with the given records in its ring of
    children, and more below the second of those; one timer's context points at BEHIND_RECORD. A bytearray,
    so a test can damage it before handing it to waits_scene(queue=...)."""
    memory = bytearray(0x2000)

    def put(address, *values):
        struct.pack_into("<%dQ" % len(values), memory, address - QUEUE_MEM, *values)

    def ring(head, entries):
        chain = [head] + list(entries) + [head]
        for here, following in zip(chain, chain[1:]):
            put(here, following)
            put(following + 8, here)

    for index, record in enumerate(TIMER_RECORDS):
        put(record + 0x08, WAIT_KIND if index == 0 else TIMER_KIND)
        put(record + 0x50, K32 + 0x2000 + 0x10 * index, BEHIND_RECORD if index == 3 else 0xC0DE00 + index)
        put(record + 0x160, 0x10101 if index == 0 else 0x10001)
        for link in (0xF8, 0x120):
            ring(record + link, [])
            ring(record + link + 0x10, [])
            put(record + link + 0x20, 5_000_000_000 + index)
    for link, root_slot in ((0x120, PLACE - 0x20), (0xF8, PLACE - 0x18)):
        put(root_slot, TIMER_RECORDS[0] + link)
        ring(TIMER_RECORDS[0] + link + 0x10, [TIMER_RECORDS[i] + link for i in children])
        if grandchildren:
            ring(TIMER_RECORDS[children[1]] + link + 0x10, [TIMER_RECORDS[i] + link for i in grandchildren])
    put(BEHIND_RECORD + 0x20, K32 + 0x7000, 0x5EED)
    return memory


# ---- the scene tests/test_signals.py builds on capture(), as a description ----------------------------------

RESUME, PLAIN, NTCONTINUE = K32 + 0x3000, K32 + 0x1060, NTDLL + 0x2000
HELPER = NTDLL + 0x79F0                 # Windows' helper for timer-queue timers, as in the lab's layout
STACK = HEAP + 0xE00
STATE_0, RECORD_1, STATE_1 = HEAP + 0x100, HEAP + 0x300, HEAP + 0x400
ZEROS, PATTERN, STATE_4 = HEAP + 0x500, HEAP + 0x600, HEAP + 0x700
NO_FILE_CODE = HEAP + 0x900
NOWHERE = 0x30000000000                 # inside no region of the made-up program
STATE_T1, STATE_T3 = QUEUE_MEM + 0x1B00, QUEUE_MEM + 0x1900


def saved_state_bytes(resume, stack=STACK, flags=0x10000F, arguments=(0x11, 0x22, 0x33, 0x44)):
    """The first 0x100 bytes of a saved processor state of a 64-bit program (the CONTEXT record of Windows'
    public headers): its flags at 0x30, CS at 0x38, the first four arguments' registers, the stack at 0x98 and
    the place it resumes at 0xF8. As tests/test_signals.py's state()."""
    body = bytearray(0x100)
    struct.pack_into("<I", body, 0x30, flags)
    struct.pack_into("<H", body, 0x38, 0x33)
    struct.pack_into("<Q", body, 0x98, stack)
    struct.pack_into("<Q", body, 0xF8, resume)
    for at, value in zip((0x80, 0x88, 0xB8, 0xC0), arguments):
        struct.pack_into("<Q", body, at, value)
    return bytes(body)


def signals_scene(ntdll_path=None):
    """tests/test_signals.py's build(): capture() with its timer queue, and in them what a signal is about.
    wait 0's argument is a saved state resuming at kernel32.dll's ResumeHere; wait 1 was made with the older
    call (behind Windows' helper, ntdll.dll's NtContinue and a saved state); waits 2 and 3 hand over a block
    the size of a state, of zeros and of a pattern; wait 4 a state that resumes nowhere; wait 5's function lies
    in no file; timer 1's argument is a state; timer 3 is a timer-queue timer (behind the helper, a state).
    kernel32.dll offers ResumeHere and Plain, ntdll.dll NtContinue and ZwContinue (one function, two names).
    ntdll_path: another full path for the region ntdll.dll is mapped in."""
    queue = timer_queue_memory()

    def put(address, data):
        queue[address - QUEUE_MEM:address - QUEUE_MEM + len(data)] = data
    put(TIMER_RECORDS[3] + 0x50, struct.pack("<Q", HELPER))
    put(BEHIND_RECORD + 0x28, struct.pack("<Q", STATE_T3))
    put(STATE_T3, saved_state_bytes(RESUME))
    put(TIMER_RECORDS[1] + 0x58, struct.pack("<Q", STATE_T1))
    put(STATE_T1, saved_state_bytes(PLAIN))
    described = waits_scene(queue=queue)
    program = described.programs[0]
    poke(program, wait_record(0) + 0x58, struct.pack("<Q", STATE_0))
    poke(program, STATE_0, saved_state_bytes(RESUME))
    behind = bytearray(0x60)
    struct.pack_into("<QQ", behind, 0x20, NTCONTINUE, STATE_1)      # the function the program registered, its argument
    struct.pack_into("<Q", behind, 0x38, 4)                         # handle 4: the event the wait is armed on
    poke(program, wait_record(1) + 0x58, struct.pack("<Q", RECORD_1))
    poke(program, RECORD_1, behind)
    poke(program, STATE_1, saved_state_bytes(RESUME + 0x10, arguments=(0xA, 0xB, 0xC, 0xD)))
    poke(program, wait_record(2) + 0x58, struct.pack("<Q", ZEROS))
    poke(program, wait_record(3) + 0x58, struct.pack("<Q", PATTERN))
    poke(program, PATTERN, bytes((7 * i + 3) % 251 for i in range(0x100)))
    poke(program, wait_record(4) + 0x58, struct.pack("<Q", STATE_4))
    poke(program, STATE_4, saved_state_bytes(NOWHERE))
    poke(program, wait_record(5) + 0x50, struct.pack("<Q", NO_FILE_CODE))
    program.files = {K32: ProgramFile((("ResumeHere", 0x3000), ("Plain", 0x1060))),
                     NTDLL: ProgramFile((("NtContinue", 0x2000), ("ZwContinue", 0x2000)), identity=NTDLL_IDENTITY)}
    if ntdll_path is not None:
        next(region for region in parent_left_right(program.regions) if region.start == NTDLL).file = ntdll_path
    return described


def packet_object(number, pointers):
    """A wait packet at its own place in OBJECT_AREA (number counts from 0, as for new_object) that is on no
    wait list and carries the program addresses `pointers` from body + 0x30 on."""
    body = bytearray(0x200 - 0x30)
    for index, pointer in enumerate(pointers):
        struct.pack_into("<Q", body, 0x30 + 8 * index, pointer)
    return new_object(number, 38, body=bytes(body))


def poke(program, address, data):
    """Write `data` into a program's memory at `address`, over what is there: memory is written in the order
    of its dict, so this piece is taken out and put back last."""
    program.memory.pop(address, None)
    program.memory[address] = bytes(data)


def _list_head(flink, blink):
    """The body of an object whose header's wait list holds (flink, blink): the dispatcher header."""
    body = bytearray(0x100 - 0x30)
    struct.pack_into("<QQ", body, offset("_DISPATCHER_HEADER", "WaitListHead"), flink | HIGH, blink | HIGH)
    return bytes(body)


def new_object(number, type_index, **options):
    """A kernel object of the given type at its own place in OBJECT_AREA (number counts from 0), with an empty
    wait list. options are those of KernelObject."""
    header = OBJECT_AREA + number * 0x400 + 0x200
    head = header + offset("_OBJECT_HEADER", "Body") + offset("_DISPATCHER_HEADER", "WaitListHead")
    return KernelObject(header, type_index, options.pop("body", _list_head(head, head)), **options)


# ---- the bytes both readers see -------------------------------------------------------------------------

class _Memory:
    """Kernel memory under construction, page by page (48-bit page address -> bytearray)."""

    def __init__(self):
        self.pages = {}

    def poke(self, address, data):
        done = 0
        while done < len(data):
            at = address + done
            take = min(len(data) - done, PAGE - (at & (PAGE - 1)))
            page = self.pages.setdefault(at & ~(PAGE - 1), bytearray(PAGE))
            page[at & (PAGE - 1):(at & (PAGE - 1)) + take] = data[done:done + take]
            done += take

    def pointer(self, address, value):
        """An 8-byte kernel pointer in its full form; 0 stays 0."""
        self.poke(address, struct.pack("<Q", (value | HIGH) if value else 0))


class _Pool:
    """Hands out kernel addresses in POOL_AREA, in order."""

    def __init__(self, start=POOL_AREA):
        self.next = start

    def take(self, length, align=0x10):
        start = -(-self.next // align) * align
        self.next = start + length
        return start

    def page(self):
        """A whole page of its own: nothing else is placed on it, so it may be left out of the capture."""
        start = self.take(PAGE, PAGE)
        return start


@dataclasses.dataclass
class Rendered:
    """What kernel_pages() works out: the pages, and where things were placed (all 48-bit form).

    pages      {page address: bytes(PAGE)} of every page the capture holds
    eprocess   [record address] by program, in list order
    tables     [(_HANDLE_TABLE address or None, TableCode or None)] by program
    headers    [object header] of every object, for the stand-in's handle walk"""
    pages: dict
    eprocess: list
    tables: list
    headers: list


def kernel_pages(machine):
    """Lay the machine's kernel memory out in pages. Raises ValueError for a description that cannot be
    laid out (a "whole" program that is not last, an address outside the kernel half)."""
    memory, pool, holes = _Memory(), _Pool(), set(machine.holes)
    _check(machine)

    # The kernel image: its first page, and the page of its variables.
    header = made.kernel_header(made.guid_bytes(*GUID_FIELDS), AGE, PDB_NAME.encode(), size_of_image=IMAGE_SIZE)
    memory.poke(KERNEL_BASE, bytes(header))
    memory.poke(KERNEL_BASE + RVA["NtBuildLab"], machine.build_lab)
    memory.poke(KERNEL_BASE + RVA["NtBuildNumber"], struct.pack("<I", machine.build_number))
    cookie_at = KERNEL_BASE + RVA["ObHeaderCookie"]
    memory.poke(cookie_at, bytes([machine.cookie or 0]))
    if machine.cookie is None:
        holes.add(cookie_at & ~(PAGE - 1))

    # The type table: slot 0 empty, slot 1 a marker, then a pointer to each type record.
    table = KERNEL_BASE + RVA["ObTypeIndexTable"]
    memory.poke(table + 8, struct.pack("<Q", TYPE_TABLE_MARKER))
    for slot, name in sorted(machine.types.items()):
        record = pool.take(size("_OBJECT_TYPE"))
        _unicode_string(memory, pool, record + offset("_OBJECT_TYPE", "Name"), name)
        memory.poke(record + offset("_OBJECT_TYPE", "Index"), bytes([machine.own_index.get(slot, slot)]))
        memory.pointer(table + 8 * slot, record)

    # The objects: the optional headers in front, the header, the body.
    for item in machine.objects:
        _put_object(memory, pool, holes, item, machine.cookie)

    # The programs, and the kernel's list of them.
    places, tables, regions = [], [], _Pool(REGION_AREA)
    for number, program in enumerate(machine.programs):
        eprocess, hole = _program_place(number, program)
        places.append(eprocess)
        holes |= hole
        tables.append(_put_program(memory, pool, holes, program, eprocess))
        top = program_top(number) if program.memory_opens else 0
        memory.poke(eprocess + offset("_EPROCESS", "Pcb.DirectoryTableBase"), struct.pack("<Q", top))
        _put_regions(memory, regions, holes, program, eprocess)
    _put_list(memory, machine, places)

    if machine.clocks is not None:
        for (name, place), value in zip(CLOCK_PLACES.items(), machine.clocks):
            memory.poke(SHARED_PAGE + place, struct.pack("<Iii", value & 0xFFFFFFFF, value >> 32, value >> 32))

    for address, data in machine.extra.items():
        memory.poke(address, data)
    pages = {page: bytes(data) for page, data in memory.pages.items() if page not in holes}
    return Rendered(pages, places, tables, [item.header for item in machine.objects])


def program_top(number):
    """The physical address of the top page table of the program at `number` in the list (see
    PROGRAM_TOP_TABLES)."""
    return PROGRAM_TOP_TABLES + number * PAGE


def _check(machine):
    for number, program in enumerate(machine.programs):
        if program.unreadable == "whole" and number != len(machine.programs) - 1:
            raise ValueError("a program none of which is in the capture ends the list: it must be the last")
        if program.unreadable not in (None, "record", "wow64", "whole"):
            raise ValueError("unknown kind of unreadable program: %r" % (program.unreadable,))
        for region in parent_left_right(program.regions):
            if not 0 <= region.start <= region.end < 1 << 47 or region.start % PAGE or (region.end + 1) % PAGE:
                raise ValueError("a region lies in the user half, from a page's first byte to a page's last: "
                                 "0x%x to 0x%x" % (region.start, region.end))
            if region.private and region.file is not None:
                raise ValueError("a private region has no file behind it")
            if region.damaged and (region.left or region.right):
                raise ValueError("a damaged region has no children: its record, which would point at them, "
                                 "is not in the capture")
        for page, (key, how) in program.shared.items():
            if key not in machine.shared or how not in ("valid", "prototype") or page % PAGE:
                raise ValueError("a shared page names a page of Machine.shared, valid or prototype, at a page's "
                                 "first byte")
    for item in machine.objects:
        if not item.header & (1 << 47) or item.header > MASK48:
            raise ValueError("an object header must be a kernel address in the 48-bit form: 0x%x" % item.header)


def _unicode_string(memory, pool, at, text, in_capture=True, holes=None):
    """A _UNICODE_STRING at `at` for `text` (UTF-16LE), its text placed in the pool."""
    data = text.encode("utf-16-le")
    buffer = pool.take(max(len(data), 2) + 2) if in_capture else pool.page()
    memory.poke(buffer, data)
    if not in_capture:
        holes.add(buffer & ~(PAGE - 1))
    memory.poke(at + offset("_UNICODE_STRING", "Length"), struct.pack("<HH", len(data), len(data) + 2))
    memory.pointer(at + offset("_UNICODE_STRING", "Buffer"), buffer)


def _put_object(memory, pool, holes, item, cookie):
    info_mask = item.optional | (NAME_INFO if item.name is not None else 0)
    below = item.header
    # In memory, from the header down: the creator header (bit 0x01), the name header (0x02), the handle
    # header (0x04), the quota header (0x08): each present header in front of those with a lower bit.
    for bit in (CREATOR_INFO, NAME_INFO, HANDLE_INFO, QUOTA_INFO):
        if not info_mask & bit:
            continue
        if bit == NAME_INFO:
            below -= size("_OBJECT_HEADER_NAME_INFO")
            memory.poke(below, bytes(size("_OBJECT_HEADER_NAME_INFO")))
            _unicode_string(memory, pool, below + offset("_OBJECT_HEADER_NAME_INFO", "Name"), item.name,
                            item.name_in_capture, holes)
        else:
            length = size("_OBJECT_HEADER_CREATOR_INFO") if bit == CREATOR_INFO else OTHER_HEADER_SIZES[bit]
            below -= length
            memory.poke(below, bytes([FILLER[bit]]) * length)
    head = bytearray(offset("_OBJECT_HEADER", "Body"))
    head[offset("_OBJECT_HEADER", "TypeIndex")] = stored_type(item.header, item.type_index, cookie)
    head[offset("_OBJECT_HEADER", "InfoMask")] = info_mask
    memory.poke(item.header, bytes(head) + item.body)


def _program_place(number, program):
    """(where the program's record lies, the pages of it the capture does not hold)."""
    span = PROGRAM_AREA + number * PROGRAM_SPAN
    record = size("_EPROCESS")
    if program.unreadable == "record":
        # The page boundary falls just before the links: the number lies on a page the capture lacks.
        at = span + 2 * PAGE - offset("_EPROCESS", "ActiveProcessLinks")
        return at, {span + PAGE}
    if program.unreadable == "wow64":
        # The page boundary falls at the 32-bit flag, which comes after every other field read.
        at = span + 2 * PAGE - offset("_EPROCESS", "WoW64Process")
        return at, {span + 2 * PAGE}
    at = span + PAGE + 0x100 if program.eprocess is None else program.eprocess
    if program.unreadable == "whole":
        return at, {page for page in range(at & ~(PAGE - 1), at + record, PAGE)}
    return at, set()


def _put_program(memory, pool, holes, program, eprocess):
    """The program's record and its handle table. Returns (handle-table record, TableCode) or (None, None)."""
    name = program.name.ljust(IMAGE_FILE_NAME_BYTES, b"\0")[:IMAGE_FILE_NAME_BYTES]
    memory.poke(eprocess + offset("_EPROCESS", "UniqueProcessId"), struct.pack("<Q", program.pid))
    memory.poke(eprocess + offset("_EPROCESS", "ImageFileName"), name)
    memory.pointer(eprocess + offset("_EPROCESS", "WoW64Process"), pool.take(0x10) if program.wow64 else 0)
    memory.poke(eprocess + offset("_EPROCESS", "ExitTime"), struct.pack("<Q", program.exit_time))
    memory.poke(eprocess + offset("_EPROCESS", "ActiveThreads"), struct.pack("<I", program.threads))
    if program.table is None:
        memory.pointer(eprocess + offset("_EPROCESS", "ObjectTable"), 0)
        return None, None
    record = pool.take(size("_HANDLE_TABLE")) if program.table.record_in_capture else pool.page()
    code = _put_table(memory, pool, holes, program.table)
    memory.pointer(eprocess + offset("_EPROCESS", "ObjectTable"), record)
    memory.pointer(record + offset("_HANDLE_TABLE", "TableCode"), code)
    if not program.table.record_in_capture:
        holes.add(record & ~(PAGE - 1))
    return record, code


class _FullFormMemory:
    """kernel memory as tests/_made_regions.py's writers want it: put(address, data). Those writers store the
    addresses they are given as pointers and also write at them, so they are given the full form (as Windows
    stores a pointer), and this puts the bytes at the 48-bit form _Memory keeps."""

    def __init__(self, memory):
        self._memory = memory

    def put(self, address, data):
        self._memory.poke(address & MASK48, bytes(data))


# The records on the way from a region to its file's name, as tests/_made_regions.py's write_file lays them
# out from one base: the subsection, the control area, the file object and the name's text, a page apart.
FILE_RECORDS_SPAN = 0x5000
FILE_NAME_TEXT_AT = 0x4000


def _put_regions(memory, pool, holes, program, eprocess):
    """The program's region tree, through tests/_made_regions.py's writers and the made-up symbols: the root in
    the program's record, one region record each, and for a region with a file the records that lead to its
    name. A damaged region's record is put on a page of its own and that page left out; so is the page of a
    name whose text is not in the capture. A program with no tree keeps a null root. Every program gets the
    kernel's count of its regions (Program.region_count)."""
    symbols, put = DictSymbols(), _FullFormMemory(memory)
    order = parent_left_right(program.regions)
    # The kernel's count of the program's regions, true unless the description gives another.
    _made_regions.write_count(put, symbols, eprocess | HIGH,
                              len(order) if program.region_count is None else program.region_count)
    if program.regions is None:
        return
    places = {id(region): (pool.page() if region.damaged else pool.take(size("_MMVAD"))) | HIGH
              for region in order}

    def node(region):
        return 0 if region is None else _made_regions.node_of(symbols, places[id(region)])
    for region in order:
        vad = places[id(region)]
        if region.damaged:
            holes.add(vad & MASK48)
            continue
        _made_regions.write_region(put, symbols, vad, region.start >> 12, region.end >> 12, private=region.private,
                                   protection=region.protection, left=node(region.left), right=node(region.right))
        if region.file is not None:
            base = pool.take(FILE_RECORDS_SPAN, PAGE) | HIGH
            _made_regions.write_file(put, symbols, vad, base, region.file)
            if not region.name_in_capture:
                holes.add((base + FILE_NAME_TEXT_AT) & MASK48)
    _made_regions.write_process(put, symbols, eprocess | HIGH, node(program.regions))


ENTRIES_PER_PAGE = PAGE // 16           # 256 entries of 16 bytes: 1024 handle values per page of entries
POINTERS_PER_PAGE = PAGE // 8


def _put_table(memory, pool, holes, table):
    """The pages of one handle table. Returns its TableCode (48-bit form, the levels in the low two bits)."""
    leaves = {}
    for value, (header, access) in table.entries.items():
        leaves.setdefault(value // (4 * ENTRIES_PER_PAGE), {})[value] = (header, access)
    for number in table.missing:
        leaves.setdefault(number, {})

    def leaf(number, entries, at=None):
        at = pool.page() if at is None else at
        page = bytearray(PAGE)
        for value, (header, access) in entries.items():
            struct.pack_into("<QQ", page, (value // 4 % ENTRIES_PER_PAGE) * 16, *entry_words(header, access))
        memory.poke(at, bytes(page))
        if number in table.missing:
            holes.add(at)
        return at

    if table.levels == 0:
        if set(leaves) - {0}:
            raise ValueError("a table of level 0 holds handle values below 1024 only")
        return leaf(0, leaves.get(0, {}), table.leaf_at)
    if table.levels == 1:
        directory = pool.page()
        memory.poke(directory, bytes(PAGE))
        for number, entries in sorted(leaves.items()):
            memory.pointer(directory + 8 * number, leaf(number, entries))
        return directory | 1
    top = pool.page()
    memory.poke(top, bytes(PAGE))
    middles = {}
    for number, entries in sorted(leaves.items()):
        upper, lower = divmod(number, POINTERS_PER_PAGE)
        if upper not in middles:
            middles[upper] = pool.page()
            memory.poke(middles[upper], bytes(PAGE))
            memory.pointer(top + 8 * upper, middles[upper])
        memory.pointer(middles[upper] + 8 * lower, leaf(number, entries))
    return top | 2


def _put_list(memory, machine, places):
    """The kernel's list of programs: the head, then each program's links, in list order."""
    head = KERNEL_BASE + RVA["PsActiveProcessHead"]
    links = [place + offset("_EPROCESS", "ActiveProcessLinks") for place in places]
    if not links:
        memory.pointer(head, head)
        memory.pointer(head + 8, head)
        return
    chain = [head] + links
    for number, at in enumerate(chain):
        following = chain[number + 1] if number + 1 < len(chain) else head
        if number == len(chain) - 1 and machine.loop_to is not None:
            following = links[machine.loop_to]
        memory.pointer(at + offset("_LIST_ENTRY", "Flink"), following)
        memory.pointer(at + offset("_LIST_ENTRY", "Blink"), chain[number - 1] if number else links[-1])


# ---- the program side: its own memory, page by page ---------------------------------------------------------

# Where tests/_made_image.py-style debug records go in a ProgramFile: past the list of exported functions,
# which tests/test_plugin.py's module_image lays out from 0x5000 to 0x5800, and inside its 0x9000 bytes.
DEBUG_DIRECTORY_AT, CODEVIEW_AT = 0x6000, 0x6100


def program_file_bytes(described):
    """The bytes of a ProgramFile as Windows maps it.

    The header and the list of exported functions are tests/test_plugin.py's module_image(), so that the
    damages its tests make to that layout apply here unchanged. With an identity, a debug directory of one
    CodeView entry is added, from Microsoft's "PE Format": SizeOfOptionalHeader (the COFF file header's sixth
    member) and NumberOfRvaAndSizes as a linker writes them, data directory 6 pointing at the entry, and the
    RSDS record it names."""
    import test_plugin                          # here, not at the top: it puts stand-ins for Volatility in place
    image = test_plugin.module_image(described.exports, described.forwarders, bits=described.bits)
    if described.identity is not None:
        guid, age, name = described.identity
        at = struct.unpack_from("<I", image, made.E_LFANEW_AT)[0]
        optional = at + len(made.PE_SIGNATURE) + 20                     # the 20-byte COFF file header
        magic = struct.unpack_from("<H", image, optional)[0]
        struct.pack_into("<H", image, at + len(made.PE_SIGNATURE) + 16, made.OPTIONAL_HEADER_SIZE[magic])
        directories = optional + made.DIRECTORIES_AT[magic]
        struct.pack_into("<I", image, directories - 4, made.DIRECTORY_COUNT)
        record = made.codeview_record(made.guid_bytes(*guid), age, name.encode())
        entry = made.debug_entry(made.DEBUG_TYPE_CODEVIEW, len(record), CODEVIEW_AT)
        struct.pack_into("<II", image, directories + made.DEBUG_DIRECTORY * 8, DEBUG_DIRECTORY_AT, len(entry))
        image[DEBUG_DIRECTORY_AT:DEBUG_DIRECTORY_AT + len(entry)] = entry
        image[CODEVIEW_AT:CODEVIEW_AT + len(record)] = record
    if described.damage is not None:
        described.damage(image)
    return image


def guid_text(guid):
    """The GUID's fields as 32 upper-case hex digits: Data1, Data2, Data3 as numbers, then Data4's bytes."""
    data1, data2, data3, data4 = guid
    return "%08X%04X%04X%s" % (data1, data2, data3, bytes(data4).hex().upper())


def program_pages(program):
    """{page address: bytes(PAGE)} of a program's own memory: its `memory` in order, then its files, less the
    pages of a file the description leaves out. Shared pages are not here (see Program.shared)."""
    memory = _Memory()
    for address, data in program.memory.items():
        memory.poke(address, data)
    missing = set()
    for base, described in program.files.items():
        memory.poke(base, program_file_bytes(described))
        missing |= {base + at for at in described.missing}
    return {page: bytes(data) for page, data in memory.pages.items() if page not in missing}


VALID_PAGES_ONLY = types.SimpleNamespace(transition=False, prototype=False)


def held_pages(machine, program, policy=VALID_PAGES_ONLY):
    """{page address: bytes} of the pages of a program a reader under `policy` can read: its valid pages, its
    pages in transition when policy.transition, its shared pages mapped straight, and those behind a prototype
    entry when policy.prototype. policy: anything with those two yes/no attributes, as a
    tpwaits/own/paging.PagePolicy has them."""
    pages = program_pages(program)
    held = {page: data for page, data in pages.items() if page not in program.transition or policy.transition}
    for page, (key, how) in program.shared.items():
        if how == "valid" or policy.prototype:
            held[page] = machine.shared[key]
    return held


# ---- rendering 1: the stand-ins of tests/test_plugin.py -------------------------------------------------

def to_standins(machine, policy=VALID_PAGES_ONLY):
    """The keyword arguments of tests/test_plugin.py's run_reader() for this machine: its stand-in kernel
    memory (Layer), each program's memory (a Layer of its own, by name), its programs (Proc) with their
    regions, the record layout, the object names, the symbol file's metadata, the type table, and the answers
    of Volatility's reader of a debug record. Read through the plugin's VolatilitySource.

    policy: which of a program's pages the stand-in's memory holds (see held_pages). EXPECTED: how Volatility
    reads a page in transition or behind a prototype entry is not known here; lab round L3 found its lines
    the own reader's under WITH_TRANSITION (rule A74). A test compares the two readers under one policy at a
    time."""
    import test_plugin                          # here, not at the top: it puts stand-ins for Volatility in place
    if (test_plugin.KERNEL_BASE, test_plugin.NT_BUILD_LAB_RVA, test_plugin.NT_BUILD_NUMBER_RVA) != \
            (KERNEL_BASE, RVA["NtBuildLab"], RVA["NtBuildNumber"]):
        raise AssertionError("tests/test_plugin.py's stand-in kernel has moved; tests/_machine.py must follow it")
    rendered = kernel_pages(machine)
    kernel = test_plugin.Layer(machine.cookie)
    for start, data in _runs(rendered.pages):
        kernel.put(start, data)
    # The stand-in's own handle walk looks a header up as a piece of its own (tests/test_plugin.py,
    # run_reader): give it each header's bytes, to the end of the pages that hold it.
    for header in rendered.headers:
        for start, data in _runs(rendered.pages):
            if start <= header < start + len(data):
                kernel.put(header, data[header - start:])
    # EXPECTED (A30): Volatility's kernel layer gives the mask of its 48-bit addresses.
    kernel.address_mask = MASK48
    procs, layers, answers = [], {}, {}
    for number, (program, eprocess, (record, code)) in enumerate(zip(machine.programs, rendered.eprocess,
                                                                      rendered.tables)):
        name = "program %d" % number
        layers[name] = test_plugin.Layer()
        for start, data in _runs(held_pages(machine, program, policy)):
            layers[name].put(start, data)
        procs.append(_proc(test_plugin, program, eprocess, record, code, name if program.memory_opens else None))
        for base, described in program.files.items():
            if not _debug_record_held(described):
                continue
            guid, age, pdb_name = described.identity
            # EXPECTED: Volatility's reader of a debug record hands the GUID back in lower case (the plugin
            # writes it in upper case), as tests/test_plugin.py's stand-in does.
            answer = (guid_text(guid).lower(), age, pdb_name)
            if answers.setdefault(base, answer) != answer:
                raise ValueError("the stand-in answers by place only: two files with different debug records "
                                 "are mapped at 0x%x" % base)
    names = {item.header: item.name for item in machine.objects if item.name is not None and item.name_in_capture}
    symbols = {name: dict(LAYOUT[name][1], size=size(name)) for name in ("_KWAIT_BLOCK", "_DISPATCHER_HEADER",
                                                                          "_OBJECT_HEADER")}
    # EXPECTED (A31): the lab's symbol files gave no version text.
    metadata = types.SimpleNamespace(pdb_guid=GUID_TEXT, pdb_age=AGE, pe_version_string=None)
    return {"kernel": kernel, "user": test_plugin.Layer(), "procs": procs, "symbols": symbols, "names": names,
            "metadata": metadata, "type_names": dict(machine.types), "layers": layers, "ntdll_answers": answers}


# The pages of a ProgramFile that a reader of its debug record reads: the header's (the MS-DOS and PE headers
# lie in the first page, as module_image lays them out) and the debug directory's (which holds the CodeView
# record too).
DEBUG_RECORD_PAGES = frozenset({0, DEBUG_DIRECTORY_AT & ~(PAGE - 1), CODEVIEW_AT & ~(PAGE - 1)})


def _debug_record_held(described):
    """Whether the stand-in for Volatility's reader of a debug record answers for this ProgramFile: only when it
    has an identity, every page that reader reads is in the capture, and nothing damaged its bytes. The image
    rendering applies `missing` and `damage` to the bytes the own reader reads, so the stand-in must not answer
    from `identity` alone. EXPECTED: Volatility's reader gives nothing for a file whose header or record is not
    in the capture; what it gives for a damaged file is not known here, so the stand-in gives nothing for any
    damage (the descriptions damage only files with no identity)."""
    return described.identity is not None and described.damage is None \
        and not described.missing & DEBUG_RECORD_PAGES


def _proc(test_plugin, program, eprocess, record, code, layer_name):
    """One stand-in program (test_plugin.Proc) for a described one, its memory the layer `layer_name`."""
    fails, pointer, table_code = (), 1, None
    if program.unreadable in ("record", "whole"):
        pointer = test_plugin.UNREADABLE
    elif program.table is None:
        pointer = 0                                 # a null pointer, with no TableCode behind it
    else:
        pointer = record | HIGH
        table_code = (code | HIGH) if program.table.record_in_capture else None
    if program.unreadable == "wow64":
        # The exit time and the count of threads lie after the 32-bit flag too (LAYOUT), on the page left out.
        fails = ("wow64", "exit_time", "threads")
    # EXPECTED: Volatility's text of a name ends at its first NUL. The stand-in then decodes the bytes with
    # the error rule the plugin asks for.
    proc = test_plugin.Proc(program.pid, table_code, _vads(test_plugin, program.regions), layer_name,
                            name=program.name.split(b"\0")[0], wow64=program.wow64, table_pointer=pointer,
                            fails=fails, exit_time=program.exit_time, threads=program.threads)
    proc.vol = types.SimpleNamespace(offset=eprocess)       # where the record lies, in the 48-bit form (A29)
    if program.unreadable == "wow64":
        # The root of the region tree lies after the 32-bit flag, on the page the capture lacks.
        def no_root():
            raise test_plugin._Invalid("the root of the region tree is not in the capture")
        proc.get_vad_root = no_root
    return proc


def _vads(test_plugin, root):
    """The stand-in's regions (test_plugin.Vad) of a tree, in the order parent, left side, right side.
    EXPECTED (A34): that is the order Volatility lists them in. Lab round L3 (order a28, 2026-11-30) found
    the plugin's region lines in this order by position on the lab's 29 captures of two Windows Server
    builds; beyond them it is not known."""
    vads = []
    for region in parent_left_right(root):
        # A name of length 0: on two real captures the plugin wrote null for it (order a28, Part 0), so
        # Volatility gave it no text. The stand-in answers the way it answers for no file.
        if region.file is None or region.file == "":
            name = test_plugin.NotApplicableValue()
        else:
            name = region.file if region.name_in_capture else test_plugin.NAME_FAILS
        vads.append(test_plugin.Vad(region.start, region.end, name, region.private, broken=region.damaged,
                                    protection=region.protection))
    return vads


def _runs(pages):
    """[(start, bytes)] of each run of adjacent pages."""
    runs = []
    for page in sorted(pages):
        if runs and runs[-1][0] + len(runs[-1][1]) == page:
            runs[-1][1].extend(pages[page])
        else:
            runs.append((page, bytearray(pages[page])))
    return [(start, bytes(data)) for start, data in runs]


def run_plugin(machine, policy=VALID_PAGES_ONLY, protections=True):
    """The plugin's facts for this machine, through the stand-ins ("paused" as the way it was taken).

    protections  False: the stand-in for Volatility's region-protection helper (vadinfo) is taken away for
                 this run, as on a Volatility that lacks it, so no region has a code answer; it is put back.

    The stand-in marks a name read from Volatility's own handle entry (test_plugin.ENTRY_NAME_MARK), so its
    own tests can see which way the plugin took. Volatility gives the same text either way, so the mark is
    taken off for this run, and put back."""
    import test_plugin
    mark = test_plugin.ENTRY_NAME_MARK
    test_plugin.ENTRY_NAME_MARK = ""
    helpers = test_plugin._helpers

    def without_protections(present, ntdll_identity=None):
        """run_reader puts the stand-ins in place as it starts; then the protection helper is taken away."""
        helpers(present, ntdll_identity)
        if hasattr(test_plugin._WINDOWS_PLUGINS, "vadinfo"):
            del test_plugin._WINDOWS_PLUGINS.vadinfo
    if not protections:
        test_plugin._helpers = without_protections
    try:
        return test_plugin.run_reader(**to_standins(machine, policy))[1]
    finally:
        test_plugin.ENTRY_NAME_MARK = mark
        if not protections:
            test_plugin._helpers = helpers
            helpers(True)               # the usual state: every fuller stand-in in place


# ---- rendering 2: a capture file and a symbol file --------------------------------------------------------

class DictSymbols:
    """A stand-in for tpwaits/own/pdb.Symbols with the made-up symbol file's answers (LAYOUT and RVA)."""

    path = "made-up symbols"
    guid, age, info_age = GUID_TEXT, AGE, 5

    def __init__(self, missing=()):
        """missing: names to leave out: a record, "record.member", or a public symbol."""
        self.missing = set(missing)

    def structure(self, name):
        if name not in LAYOUT or name in self.missing:
            raise KeyError(name)

        def offset_of(path):
            if "%s.%s" % (name, path) in self.missing:
                raise KeyError("%s.%s" % (name, path))
            return offset(name, path)
        return size(name), offset_of

    def bitfield(self, record, path):
        at = self.structure(record)[1](path)
        value = member(record, path)[1]
        if not isinstance(value, Bits):
            raise KeyError("%s.%s is not a bit field" % (record, path))
        return at, value.position, value.length

    def rva(self, name):
        if name not in RVA or name in self.missing:
            raise KeyError(name)
        return RVA[name]


@dataclasses.dataclass
class MadeImage:
    """A capture file written by to_image: its path, its form, the kernel's page-table base, the symbols, what
    kernel_pages() laid out, and each program's page-table base in list order."""
    path: str
    form: str
    dtb: int
    symbols: DictSymbols
    rendered: Rendered
    tops: list


def to_image(machine, path, form="raw", symbols=None):
    """Write the machine as a capture file at `path` ("raw" or "elf") and return a MadeImage.

    Every kernel page is mapped at its address (4 KB pages) in one address space, whose top table holds a
    self-referencing entry and is named by a processor start block in low memory (and, in an ELF file, by
    a QEMU note), so find_kernel finds it every way it may look. Each program gets an address space of its
    own: its pages mapped as the description says (valid, in transition, or through a prototype entry in the
    page at PROTOTYPE_AREA), its own self-reference, and the kernel half of the kernel's top table, as
    Windows shares the kernel's mappings with every program. symbols: the stand-in for the symbol file,
    DictSymbols() by default."""
    rendered = kernel_pages(machine)
    image = made.Image(FIRST_PHYSICAL)
    dtb = image.new_space()
    tops = [image.new_space() for _ in machine.programs]
    if dtb != FIRST_PHYSICAL or tops != [program_top(number) for number in range(len(tops))]:
        raise AssertionError("tests/_made_image.py hands pages out in another order; PROGRAM_TOP_TABLES must follow")
    for page, data in sorted(rendered.pages.items()):
        physical = image.alloc()
        image.poke(physical, data)
        image.map(dtb, page, physical, PAGE)
    # The shared pages: one frame each, and one prototype entry each, in the page at PROTOTYPE_AREA.
    frames, entries = {}, {}
    if machine.shared:
        prototypes = image.alloc()
        image.map(dtb, PROTOTYPE_AREA, prototypes, PAGE)
        for index, (key, data) in enumerate(sorted(machine.shared.items())):
            frames[key] = image.alloc()
            image.poke(frames[key], data)
            entries[key] = (PROTOTYPE_AREA | HIGH) + 8 * index
            image.poke(prototypes + 8 * index, image.prototype_entry(frames[key]))
    used = {(page >> 39) & 0x1FF for page in list(rendered.pages) + [PROTOTYPE_AREA]}
    reference = max(index for index in range(0x100, 0x200) if index not in used)
    made.self_reference(image, dtb, reference)
    for program, top in zip(machine.programs, tops):
        for page, data in sorted(program_pages(program).items()):
            physical = image.alloc()
            image.poke(physical, data)
            image.map(top, page, physical, PAGE, transition=page in program.transition)
        for page, (key, how) in sorted(program.shared.items()):
            if how == "valid":
                image.map(top, page, frames[key], PAGE)
            else:
                image.map(top, page, None, PAGE, prototype=entries[key])
    # Last, when every kernel mapping is in place: the kernel half of each program's top table is the kernel's,
    # but for its own self-reference.
    half = image.peek(dtb + 0x100 * 8, 0x100 * 8)
    for top in tops:
        image.poke(top + 0x100 * 8, half)
        made.self_reference(image, top, reference)
    made.start_block(image, START_BLOCK_AT, dtb)
    if form == "raw":
        made.write_raw(path, image)
    elif form == "elf":
        made.write_elf(path, image, cr3s=[dtb])
    else:
        raise ValueError("form is raw or elf, not %r" % (form,))
    return MadeImage(path, form, dtb, DictSymbols() if symbols is None else symbols, rendered, tops)


def run_own(machine, folder, form="raw", policy=None, symbols=None):
    """The own reader's facts for this machine ("paused" as the way it was taken): the machine written as a
    capture file in `folder`, its kernel found with find_kernel, and the facts read through OwnSource, its
    programs' memory under `policy` (OwnSource's default when None), with `symbols` as the symbol file
    (DictSymbols() when None; see to_image)."""
    from tpwaits import collect
    from tpwaits.own import capture, kernel, paging
    from tpwaits.own.source import OwnSource
    made = to_image(machine, os.path.join(folder, "capture.%s" % form), form, symbols)
    with capture.open_capture(made.path) as physical:
        found = kernel.find_kernel(physical, "symbols", paging.VALID_ONLY, open_symbols=lambda *asked: made.symbols)
        options = {} if policy is None else {"policy": policy}
        return collect.collect(OwnSource(found, physical, **options), "paused")


def write_symbol_folder(folder, missing=()):
    """Write the made-up kernel symbol file where a symbol server's layout puts it:
    <folder>/ntkrnlmp.pdb/<GUID><AGE>/ntkrnlmp.pdb. missing: record names to leave out. Returns its path."""
    path = os.path.join(folder, PDB_NAME, "%s%X" % (GUID_TEXT, AGE), PDB_NAME)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    built, kinds = {}, _made_pdb.Types()

    def record(name):
        if name not in built:
            members = []
            for field, value in LAYOUT[name][1].items():
                if isinstance(value, Bits):
                    width = _made_pdb.T_UQUAD if value.position + value.length > 32 else _made_pdb.T_ULONG
                    kind = kinds.add(_made_pdb.LF_BITFIELD, _made_pdb.bitfield(width, value.length, value.position))
                    members.append(_made_pdb.member(field, kind, value.offset))
                elif isinstance(value, tuple):
                    members.append(_made_pdb.member(field, record(value[1]), value[0]))
                else:
                    members.append(_made_pdb.member(field, _made_pdb.T_UQUAD, value))
            fields = kinds.add(_made_pdb.LF_FIELDLIST, _made_pdb.field_list(*members))
            built[name] = kinds.add(_made_pdb.LF_STRUCTURE, _made_pdb.structure(name, fields, size(name)))
        return built[name]

    for name in LAYOUT:
        if name not in missing:
            record(name)
    text = 0x1000                       # one section, .text, from RVA 0x1000 to the end of the image
    publics = [_made_pdb.public(name, 1, rva - text) for name, rva in RVA.items()]
    _made_pdb.write_pdb(path, types=kinds, guid=made.guid_bytes(*GUID_FIELDS), dbi_age=AGE,
                        sections=[(".text", text, IMAGE_SIZE - text)], publics=publics)
    return path
