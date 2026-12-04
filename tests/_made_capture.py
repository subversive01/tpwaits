#!/usr/bin/env python3
"""Made-up memory used by tests of the standalone reader and reporting pipeline.

Every address, name, byte, object, and program in this module is synthetic. The small adapters implement
tpwaits.source's public reader contract directly; no external memory framework is imported or emulated.
"""
import os
import struct
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tpwaits import collect, report
from tpwaits.facts import Facts
from tpwaits.source import OWN_HANDLE_SOURCE, Memory, NotInCapture, Process, Region, Source


class _Invalid(Exception):
    """The made-up image does not contain the requested bytes."""


class NotApplicableValue:
    """A made-up region has no readable file name."""

HIGH = 0xFFFF << 48                               # the top bits a kernel pointer carries in memory
SYMBOLS = {"_KWAIT_BLOCK": {"size": 0x30, "WaitListEntry": 0x0, "WaitType": 0x10, "BlockState": 0x11,
                            "WaitKey": 0x12, "NotificationQueue": 0x18, "Object": 0x20},
           "_DISPATCHER_HEADER": {"size": 0x18, "SignalState": 0x4, "WaitListHead": 0x8},
           "_OBJECT_HEADER": {"size": 0x38, "TypeIndex": 0x18, "Body": 0x30}}
TYPES = {18: "Event", 20: "IoCompletion", 38: "WaitCompletionPacket", 44: "IRTimer"}
TABLE, EVENT, PORT, TIMER, PACKETS = 0xD88100001000, 0xD8812A000000, 0xD8812A001000, 0xD8812A002000, 0xD8812B000000
HEAP, K32, NTDLL = 0x1F000000000, 0x7FF800000000, 0x7FF900000000
PID = 1234
# A spare packet that was created and never armed (its bytes are zeros), in two places: with its header on
# the same page as its body, and with its body starting a page (so its header is on the page before).
SPARE_SLOT = 110
SPARE = {"mid_page": 0xD8812C000400, "page_start": 0xD8812C002000 - 0x30,
         "page_end": 0xD8812C005000 - 0xF0,       # as in the lab's capture G2: the body's last 0xC0 bytes end a page
         "page_last_bytes": 0xD8812C007000 - 0x70}  # only 0x40 bytes of the body are on the header's page

# ---- answers supplied by the made-up reader ----------------------------------------------------------------

# Windows' memory protection constants, from Microsoft's public "Memory Protection Constants" page.
PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY = 0x01, 0x02, 0x04, 0x08
PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY = 0x10, 0x20, 0x40, 0x80
PROTECTION_NAMES = {"PAGE_NOACCESS": PAGE_NOACCESS, "PAGE_READONLY": PAGE_READONLY, "PAGE_READWRITE": PAGE_READWRITE,
                    "PAGE_WRITECOPY": PAGE_WRITECOPY, "PAGE_EXECUTE": PAGE_EXECUTE,
                    "PAGE_EXECUTE_READ": PAGE_EXECUTE_READ, "PAGE_EXECUTE_READWRITE": PAGE_EXECUTE_READWRITE,
                    "PAGE_EXECUTE_WRITECOPY": PAGE_EXECUTE_WRITECOPY}
# A region record keeps its protection as a small index into a table of those constants. This made-up machine
# numbers them in this order; a Vad is given one of these indexes.
(NOACCESS, READONLY, EXECUTE, EXECUTE_READ, READWRITE, WRITECOPY, EXECUTE_READWRITE,
 EXECUTE_WRITECOPY) = range(8)
PROTECT_VALUES = (PAGE_NOACCESS, PAGE_READONLY, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_READWRITE, PAGE_WRITECOPY,
                  PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY)
PROTECTION_NOT_IN_TABLE = len(PROTECT_VALUES)           # an index past the table: the lookup fails

# A section object, added only where a test asks for it (add_object), with a type number of its own.
SECTION, SECTION_SLOT, SECTION_TYPE = 0xD8812A003000, 101, 42

# The names of kernel objects, by the address of their header.
OBJECT_NAMES = {EVENT: "\\BaseNamedObjects\\MadeUpEvent", PORT: "\\MadeUpPort", SECTION: "\\MadeUpSection",
                PACKETS: "\\MadeUpPacket", TIMER: "\\MadeUpTimer"}

# Windows 10 and later keep an object's type number in its header XORed with a per-boot "cookie" and with
# bits 8 to 15 of the header's address (the rule tpwaits/handletable.py decodes). This is the made-up cookie
# the fuller stand-in "finds"; capture(cookie=None) stores the plain type number, as the older stand-in had it.
COOKIE = 0xA7

# A synthetic ntdll.dll debug identity. The GUID begins in lower case so the source adapter's normalization
# is exercised alongside the age and file name.
NTDLL_GUID, NTDLL_AGE = "0f1e2d3c4b5a69788796a5b4c3d2e1f0", 2
NTDLL_ANSWERS = {NTDLL: (NTDLL_GUID, NTDLL_AGE, "ntdll.pdb")}

# The kernel: its symbol file's identity, where it is loaded, and where its two build variables lie in it.
KERNEL_GUID, KERNEL_AGE, KERNEL_VERSION_TEXT = "1A2B3C4D5E6F708192A3B4C5D6E7F801", 3, "10.0.99999.1"
KERNEL_METADATA = types.SimpleNamespace(pdb_guid=KERNEL_GUID, pdb_age=KERNEL_AGE, pe_version_string=KERNEL_VERSION_TEXT)
KERNEL_BASE = 0xF80000000000
NT_BUILD_LAB_RVA, NT_BUILD_NUMBER_RVA = 0xC00000, 0xC00100
KERNEL_VARIABLES = {"NtBuildLab": NT_BUILD_LAB_RVA, "NtBuildNumber": NT_BUILD_NUMBER_RVA}
BUILD_LAB_TEXT = b"99999.1.amd64fre.made_up.000000-0000"
# A build text longer than the reader's 96-byte bound, with no NUL to end it: 130 letters.
LONG_BUILD_LAB_TEXT = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ" * 5
# Windows keeps flags in the high bits; the build number is the low 16 bits. This word has flag bits in
# bits 16 to 27 too, so a wider mask would show.
BUILD_NUMBER_WORD = 0xF0A52710

# Handed to Proc as table_pointer: the program's handle-table pointer is not in the capture.
UNREADABLE = object()
# Handed to Vad as its name: get_file_name() raises.
NAME_FAILS = object()

# ntdll.dll's 32-bit copy, which a 32-bit program on 64-bit Windows maps, and a debug record that reads for it.
WOW64_NTDLL = 0x77000000
WOW64_NTDLL_ANSWERS = {**NTDLL_ANSWERS, WOW64_NTDLL: ("00112233445566778899aabbccddeeff", 1, "wntdll.pdb")}

# Program addresses a packet can carry that give no window: one in no captured memory, one in captured memory
# that holds only zeros. And a value that is in the program range but not 8-aligned, so it is no pointer.
NOT_CAPTURED, ZEROS_AT, UNALIGNED = HEAP + 0x500000, HEAP + 0x600000, HEAP + 0x1004

# Three events whose wait lists cannot be walked: one whose body is not in the capture, one whose list head is
# a null pointer, one whose list loops between two blocks. And an event whose list is longer than the limit.
ODD_EVENTS, ODD_EVENT_SLOTS = (0xD8812A004000, 0xD8812A005000, 0xD8812A006000), (102, 103, 104)
LOOP_BLOCKS = 0xD8812A007000
LONG_EVENT, LONG_EVENT_SLOT, LONG_BLOCKS = 0xD8812A008000, 105, 0xD8812D000000

# kernel32.dll's exports with a name of 127 letters (it ends inside the 128 bytes read) and one of 128 (it does
# not), at the places the first two waits' callbacks point at.
LONG_NAME_EXPORTS = (("L" * 127, 0x1000), ("M" * 128, 0x1010))


class Layer:
    """A made-up capture: pieces of memory by address. Reading outside them raises.

    cookie: for the kernel's memory, the cookie its object headers' type bytes are stored with (see COOKIE),
    or None when they hold the plain type number.
    """

    def __init__(self, cookie=None):
        self.blobs, self.cookie = {}, cookie

    def put(self, address, data):
        self.blobs[address] = bytes(data)

    def read(self, address, length):
        for start, data in self.blobs.items():
            if start <= address and address + length <= start + len(data):
                return data[address - start:address - start + length]
        raise _Invalid("not in the capture: %x" % address)


class Vad:
    def __init__(self, start, end, name, private, broken=False, protection=READWRITE):
        """name: the file name, a NotApplicableValue, or NAME_FAILS (get_file_name raises).
        protection: the index the region record keeps (READWRITE, EXECUTE_WRITECOPY, ...)."""
        self.start, self.end, self.name, self.private, self.broken = start, end, name, private, broken
        self.protection = protection

class Proc:
    def __init__(self, pid, table_code, vads, layer_name, name="service.exe", wow64=False, table_pointer=1,
                 fails=(), exit_time=0, threads=1):
        """A synthetic program record consumed only through the tpwaits.source adapters below.

        table_pointer is the handle-table pointer's value (0 for null), or UNREADABLE. ``name`` is text or
        the bytes stored in the record. ``fails`` names fields whose synthetic bytes are unavailable.
        """
        self.pid, self.name = pid, name
        self.table_code, self.table_pointer = table_code, table_pointer
        self.vads, self.layer_name, self.wow64, self.fails = vads, layer_name, wow64, set(fails)
        self.exit_time, self.threads = exit_time, threads
        self.address = 0xD88100F00000 + pid


def entry(header48, access=0x1F0003):
    """One handle-table entry the way Windows stores it."""
    return ((header48 >> 4) << 20) | (0x7FFF << 1) | 1, access


def stored_type(header, type_number, cookie):
    """The type byte Windows stores in the object header at `header` (48-bit form): the type number XOR the
    cookie XOR bits 8 to 15 of the header's address; the plain type number when cookie is None."""
    return type_number if cookie is None else (type_number ^ cookie ^ (header >> 8)) & 0xFF


def type_from_stored(header, stored, cookie):
    """The type number back from a stored type byte: the same XOR again."""
    return stored_type(header, stored, cookie)


def header_blob(kernel, header, type_number, size=0x100):
    """An object header and body of `size` bytes, zeros but for the stored type byte."""
    blob = bytearray(size)
    blob[0x18] = stored_type(header, type_number, kernel.cookie)
    return blob


def add_object(kernel, slot, header, type_number):
    """Put an object of the given type into the made-up capture's handle table, at `slot`. Its wait list is
    left empty (its head points at itself)."""
    blob = header_blob(kernel, header, type_number)
    struct.pack_into("<QQ", blob, 0x30 + 0x8, (header + 0x38) | HIGH, (header + 0x38) | HIGH)
    kernel.put(header, blob)
    page = bytearray(kernel.blobs[TABLE])
    struct.pack_into("<QQ", page, slot * 16, *entry(header))
    kernel.put(TABLE, page)


def empty_table(kernel, offset=0x10000):
    """A handle table with no handle in it, for a program that has no packet. Returns its TableCode."""
    address = TABLE + offset
    kernel.put(address, bytes(0x1000))
    return address | HIGH


def capture(waits=12, zero_packet=None, zero_record=None, timer=False, vads=None, spare=None, cookie=COOKIE):
    """A made-up capture: one program with `waits` armed waits on one event, in the lab's layout.

    spare: one of the SPARE names adds one more packet that was never armed (see SPARE above).
    cookie: what the headers' type bytes are stored with (see COOKIE); None stores the plain type numbers.
    """
    kernel, user = Layer(cookie), Layer()
    slots = {1: entry(EVENT), 2: entry(PORT)}
    for header, kind in ((EVENT, 18), (PORT, 20)):
        kernel.put(header, header_blob(kernel, header, kind))
    blocks = [PACKETS + 0x200 * i + 0x30 for i in range(waits)]          # the wait block is the packet's start
    head = EVENT + 0x30 + 0x8
    event_blob = bytearray(kernel.blobs[EVENT])
    struct.pack_into("<QQ", event_blob, 0x30 + 0x8, blocks[0] | HIGH, blocks[-1] | HIGH)
    kernel.put(EVENT, event_blob)
    port_blob = bytearray(kernel.blobs[PORT])
    struct.pack_into("<QQ", port_blob, 0x30 + 0x8, (PORT + 0x38) | HIGH, (PORT + 0x38) | HIGH)      # an empty list
    kernel.put(PORT, port_blob)
    heap = bytearray(0x1000 + 0x200 * waits + 0x1000)
    for i in range(waits):
        header, wait = PACKETS + 0x200 * i, HEAP + 0x1000 + 0x200 * i
        handle = (3 + i) * 4
        slots[3 + i] = entry(header)
        blob = header_blob(kernel, header, 38, 0x200)
        following = blocks[i + 1] if i + 1 < waits else head
        previous = blocks[i - 1] if i else head
        struct.pack_into("<QQ", blob, 0x30, following | HIGH, previous | HIGH)             # the wait-list links
        blob[0x30 + 0x10], blob[0x30 + 0x11] = 2, 4                                         # notification block, armed
        struct.pack_into("<QQ", blob, 0x30 + 0x18, (PORT + 0x30) | HIGH, (EVENT + 0x30) | HIGH)
        struct.pack_into("<QQ", blob, 0x30 + 0x30, wait + 0x188, wait)                      # pointers to the record
        if i == zero_packet:
            blob[0x30:] = bytes(0x200 - 0x30)
        kernel.put(header, blob)
        if i != zero_record:
            struct.pack_into("<QQ", heap, 0x1000 + 0x200 * i + 0x50, K32 + 0x1000 + 0x10 * i, 0xC0FFEE00 + i)
            struct.pack_into("<QQ", heap, 0x1000 + 0x200 * i + 0x168, 4, handle)
    if timer:
        slots[100] = entry(TIMER)
        blob = header_blob(kernel, TIMER, 44)
        struct.pack_into("<QQ", blob, 0x30 + 0x8, (TIMER + 0x38) | HIGH, (TIMER + 0x38) | HIGH)
        kernel.put(TIMER, blob)
    if spare:
        slots[SPARE_SLOT] = entry(SPARE[spare])
        blob = header_blob(kernel, SPARE[spare], 38, 0x200)     # a header with its type in it, then a body of zeros
        kernel.put(SPARE[spare], blob)
    page = bytearray(0x1000)
    for index, (low, high) in slots.items():
        struct.pack_into("<QQ", page, index * 16, low, high)
    kernel.put(TABLE, page)
    build = bytearray(0x200)                        # the kernel's two build variables
    build[:len(BUILD_LAB_TEXT) + 10] = BUILD_LAB_TEXT + b"\0leftover\0"        # the text ends at its first NUL
    struct.pack_into("<I", build, NT_BUILD_NUMBER_RVA - NT_BUILD_LAB_RVA, BUILD_NUMBER_WORD)
    kernel.put(KERNEL_BASE + NT_BUILD_LAB_RVA, build)
    for offset in range(0, len(heap), 0x1000):
        user.put(HEAP + offset, heap[offset:offset + 0x1000])
    vads = vads or [Vad(K32, K32 + 0xFFFFF, "\\Windows\\System32\\kernel32.dll", False, protection=EXECUTE_WRITECOPY),
                    Vad(NTDLL, NTDLL + 0xFFFFF, "\\Windows\\System32\\ntdll.dll", False, protection=EXECUTE_WRITECOPY),
                    Vad(HEAP, HEAP + 0xFFFFF, NotApplicableValue(), True, protection=READWRITE),
                    Vad(0x20000000000, 0x200000FFFFF, NotApplicableValue(), False, protection=READONLY)]
    return kernel, user, Proc(PID, TABLE | HIGH, vads, "proc_layer")


# ---- changes to the made-up capture that some tests and golden scenarios make ------------------------------

def put_build_lab(kernel, text):
    """Write the kernel's NtBuildLab text, with nothing after it but zeros (no NUL inside a long text)."""
    blob = bytearray(kernel.blobs[KERNEL_BASE + NT_BUILD_LAB_RVA])
    blob[:NT_BUILD_NUMBER_RVA - NT_BUILD_LAB_RVA] = text.ljust(NT_BUILD_NUMBER_RVA - NT_BUILD_LAB_RVA, b"\0")
    kernel.put(KERNEL_BASE + NT_BUILD_LAB_RVA, blob)


def wow64_vads():
    """The regions of a 32-bit program on 64-bit Windows: the 32-bit ntdll.dll first, then the 64-bit one."""
    return [Vad(WOW64_NTDLL, WOW64_NTDLL + 0xFFFFF, "\\Windows\\SysWOW64\\ntdll.dll", False, protection=EXECUTE_WRITECOPY),
            Vad(K32, K32 + 0xFFFFF, "\\Windows\\System32\\kernel32.dll", False, protection=EXECUTE_WRITECOPY),
            Vad(NTDLL, NTDLL + 0xFFFFF, "\\Windows\\System32\\ntdll.dll", False, protection=EXECUTE_WRITECOPY),
            Vad(HEAP, HEAP + 0xFFFFF, NotApplicableValue(), True)]


def shorten_packets(kernel):
    """Keep less of two packets in the capture: of packet 6 only 0xC0 bytes of its body, of packet 7 only 0x80."""
    for index, body_kept in ((6, 0xC0), (7, 0x80)):
        header = PACKETS + 0x200 * index
        kernel.put(header, kernel.blobs[header][:0x30 + body_kept])


def odd_packet_pointers(kernel, user):
    """Packet 5 carries, past the values the lab's layout uses, three more: NOT_CAPTURED, ZEROS_AT (whose
    window is in the capture and all zeros) and UNALIGNED."""
    header = PACKETS + 0x200 * 5
    blob = bytearray(kernel.blobs[header])
    struct.pack_into("<QQQ", blob, 0x30 + 0x80, NOT_CAPTURED, ZEROS_AT, UNALIGNED)
    kernel.put(header, blob)
    user.put(ZEROS_AT - 0x1000, bytes(0x2000))


def odd_wait_lists(kernel):
    """Add the three ODD_EVENTS to the handle table (see ODD_EVENTS)."""
    short, empty, loop = ODD_EVENTS
    for header, slot in zip(ODD_EVENTS, ODD_EVENT_SLOTS):
        add_object(kernel, slot, header, 18)
    kernel.put(short, kernel.blobs[short][:0x30])                      # the header only: its body is not captured
    blob = bytearray(kernel.blobs[empty])
    struct.pack_into("<QQ", blob, 0x30 + 0x8, 0, 0)                     # a list head of null pointers
    kernel.put(empty, blob)
    blob = bytearray(kernel.blobs[loop])
    struct.pack_into("<QQ", blob, 0x30 + 0x8, LOOP_BLOCKS | HIGH, (LOOP_BLOCKS + 0x30) | HIGH)
    kernel.put(loop, blob)
    blocks = bytearray(0x60)                                             # two blocks, each leading to the other
    struct.pack_into("<Q", blocks, 0, (LOOP_BLOCKS + 0x30) | HIGH)
    struct.pack_into("<Q", blocks, 0x30, LOOP_BLOCKS | HIGH)
    kernel.put(LOOP_BLOCKS, blocks)


def export_count(count):
    """A change to a made-up program file (module_image): its list of exports claims `count` functions and
    `count` names."""
    def damage(image):
        struct.pack_into("<II", image, 0x5000 + 20, count, count)
    return damage


class _Memory(Memory):
    """One synthetic address space exposed through the reader contract."""

    def __init__(self, layer, name):
        self.layer, self.name = layer, name

    def read(self, address, length):
        try:
            return self.layer.read(address, length)
        except _Invalid as error:
            raise NotInCapture(str(error)) from None


class _Region(Region):
    def __init__(self, vad):
        self.vad = vad

    def start(self):
        return int(self.vad.start)

    def end(self):
        return int(self.vad.end)

    def file_name(self):
        if self.vad.name is NAME_FAILS:
            return None
        value = self.vad.name
        return value if isinstance(value, str) else None

    def private(self):
        if self.vad.broken:
            raise AttributeError("this region's record could not be read")
        return bool(self.vad.private)


class _Process(Process):
    def __init__(self, source, proc):
        self.source, self.proc = source, proc

    def basics(self):
        if "pid" in self.proc.fails:
            raise RuntimeError("a fault that is not a missing address")
        if self.proc.table_pointer is UNREADABLE:
            error = _Invalid("the handle-table pointer is not in the capture")
            raise NotInCapture(repr(error)) from None
        pid = int(self.proc.pid)
        name = self.proc.name[:15].decode("ascii", "replace") if isinstance(self.proc.name, bytes) else self.proc.name
        return pid, name

    def address(self):
        return int(self.proc.address)

    def exited(self):
        try:
            if "table_number" in self.proc.fails:
                raise _Invalid("the handle-table pointer's value is not in the capture")
            if int(self.proc.table_pointer) != 0:
                return False
            if "exit_time_name" in self.proc.fails:
                raise AttributeError("ExitTime")
            if "exit_time" in self.proc.fails:
                raise _Invalid("the exit time is not in the capture")
            if "threads_name" in self.proc.fails:
                raise AttributeError("ActiveThreads")
            if "threads" in self.proc.fails:
                raise _Invalid("the count of threads is not in the capture")
            return int(self.proc.exit_time) != 0 and int(self.proc.threads) == 0
        except Exception:
            return False

    def is_wow64(self):
        if "wow64" in self.proc.fails:
            raise _Invalid("the 32-bit flag is not in the capture")
        return bool(self.proc.wow64)

    def table_code(self):
        return int(self.proc.table_code)

    def second_handle_walk(self, type_map, cookie):
        return None

    def memory(self):
        name = self.proc.layer_name
        if name is None:
            raise RuntimeError("no program memory")
        return _Memory(self.source.layers[name], name)

    def regions(self):
        return [_Region(vad) for vad in self.proc.vads]

    def module_identity(self, memory, base):
        return self.source.module_identity(memory.name, base)


class _Source(Source):
    handle_source = OWN_HANDLE_SOURCE

    def __init__(self, kernel, user, procs, symbols, layers, bare, names, identities, metadata, type_names):
        self.kernel = kernel
        self.layers = dict({"layer_name": kernel, "proc_layer": user}, **(layers or {}))
        self._procs = list(procs)
        self._symbols = symbols
        self._bare = bare
        self._names = {} if bare else names
        self._identities = {} if bare else identities
        self._metadata = None if bare else metadata
        self._type_names = dict(type_names)
        self.layer_address_mask = int(getattr(kernel, "address_mask", 0) or 0)

    def kernel_memory(self):
        return _Memory(self.kernel, "layer_name")

    def structure(self, name):
        record = self._symbols[name]
        return record["size"], lambda member: record[member]

    def symbol_identity(self):
        if self._metadata is None:
            return {}
        identity = {name: getattr(self._metadata, name, None)
                    for name in ("pdb_guid", "pdb_age", "pe_version_string")}
        if identity["pe_version_string"] is not None:
            identity["pe_version_string"] = str(identity["pe_version_string"])
        return identity

    def symbol_address(self, name):
        return KERNEL_BASE + KERNEL_VARIABLES[name]

    def type_map(self):
        return dict(self._type_names)

    def cookie(self):
        return None if self._bare else self.kernel.cookie

    def processes(self):
        return iter(_Process(self, proc) for proc in self._procs)

    def object_name(self, header, token):
        return self._names.get(header)

    def code_reader(self):
        if self._bare:
            return None
        def is_code(region):
            value = PROTECT_VALUES[region.vad.protection]
            protection = "|".join(name for name, bit in sorted(PROTECTION_NAMES.items(), key=lambda item: item[1])
                                  if value & bit)
            return "EXECUTE" in protection
        return is_code

    def module_identity(self, layer_name, base):
        if layer_name not in self.layers:
            raise KeyError(layer_name)
        found = self._identities.get(base)
        if not found:
            return {"state": "not_read", "why": "no debug record was read from its header"}
        identity = {"state": "read", "base": hex(base)}
        for part in found:
            if isinstance(part, int):
                identity["pdb_age"] = part
            elif str(part).lower().endswith(".pdb"):
                identity["pdb_name"] = str(part)
            else:
                identity["pdb_guid"] = str(part).upper()
        return identity


def run_reader(kernel, user, procs, symbols=SYMBOLS, layers=None, bare=False, names=None, ntdll_answers=None,
               metadata=KERNEL_METADATA, type_names=None):
    """Run the shared collector over a completely synthetic source. Returns ``(source, records)``."""
    made = _Source(kernel, user, procs, symbols, layers, bare,
                   OBJECT_NAMES if names is None else names,
                   NTDLL_ANSWERS if ntdll_answers is None else ntdll_answers,
                   metadata, TYPES if type_names is None else type_names)
    return made, collect.collect(made, "paused")


def rows_of(records):
    return [r for r in report.build(Facts(records=records))["findings"] if r["record"] == "finding"]


QUEUE_MEM = HEAP + 0x80000                        # where the made-up timer queue and its records live
PLACE = QUEUE_MEM + 0x100                         # the place the kernel's packet on the queue's timer points at
TIMER_RECORDS = [QUEUE_MEM + 0x400 + 0x200 * i for i in range(5)]
TIMER_KIND, WAIT_KIND = NTDLL + 0x26210, NTDLL + 0x261A0
BEHIND_RECORD = QUEUE_MEM + 0x1800                # what one timer's context points at


def timer_queue(kernel, user, proc, children=(1, 2, 3), grandchildren=(4,), slot=60):
    """Add a thread-pool timer queue to a made-up capture: a packet that waits on the kernel timer object and
    points at PLACE; the two root pointers beside PLACE; a root record (the timer inside a wait) with the
    given records in its ring of children, and more below the second of those. Returns the user memory as
    a bytearray so a test can damage it and put it back with `store`."""
    header = PACKETS + 0x200 * slot
    block, head = header + 0x30, TIMER + 0x30 + 0x8
    blob = header_blob(kernel, header, 38, 0x200)
    struct.pack_into("<QQ", blob, 0x30, head | HIGH, head | HIGH)                       # alone on the timer's list
    blob[0x30 + 0x10], blob[0x30 + 0x11] = 2, 4
    struct.pack_into("<QQ", blob, 0x30 + 0x18, (PORT + 0x30) | HIGH, (TIMER + 0x30) | HIGH)
    struct.pack_into("<QQ", blob, 0x30 + 0x30, PLACE, 0)                                # the queue's place
    kernel.put(header, blob)
    timer_blob = bytearray(kernel.blobs[TIMER])
    struct.pack_into("<QQ", timer_blob, 0x30 + 0x8, block | HIGH, block | HIGH)
    kernel.put(TIMER, timer_blob)
    page = bytearray(kernel.blobs[TABLE])
    struct.pack_into("<QQ", page, slot * 16, *entry(header))
    kernel.put(TABLE, page)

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

    def store():
        for offset in range(0, len(memory), 0x1000):
            user.put(QUEUE_MEM + offset, memory[offset:offset + 0x1000])
    store()
    return memory, store


def module_image(exports, forwarders=(), image_size=0x9000, bits=64):
    """A made-up program file as Windows maps it: just enough of its header for its list of exported
    functions to be found. exports: [(name, offset of the function in the file's mapping)]."""
    image = bytearray(image_size)
    image[0:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)                          # where the second header starts
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", image, 0x80 + 0x18, 0x20B if bits == 64 else 0x10B)
    directory = 0x80 + 0x18 + (0x70 if bits == 64 else 0x60)
    table, size = 0x5000, 0x800
    struct.pack_into("<II", image, directory, table, size)
    names = sorted(list(exports) + [(name, None) for name in forwarders])      # Windows keeps the names sorted
    functions, name_table, ordinals, strings = table + 0x40, table + 0x100, table + 0x200, table + 0x300
    struct.pack_into("<IIIII", image, table + 20, len(names), len(names), functions, name_table, ordinals)
    at = strings
    for index, (name, offset) in enumerate(names):
        if offset is None:                                             # a forwarder: its "function" is text
            offset = at                                                # inside the export table itself
            text = b"OTHER.Function\0"
            image[at:at + len(text)] = text
            at += len(text)
        struct.pack_into("<I", image, functions + 4 * index, offset)
        struct.pack_into("<I", image, name_table + 4 * index, at)
        struct.pack_into("<H", image, ordinals + 2 * index, index)
        image[at:at + len(name) + 1] = name.encode() + b"\0"
        at += len(name) + 1
    return image


def map_image(user, base, image):
    for offset in range(0, len(image), 0x1000):
        user.put(base + offset, image[offset:offset + 0x1000])
