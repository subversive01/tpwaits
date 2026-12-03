#!/usr/bin/env python3
"""The reader plugin with Volatility replaced by stand-ins, on a made-up capture built byte by byte.

Run: python3 -I tests/test_plugin.py

WHAT THIS SHOWS AND WHAT IT DOES NOT
    It shows the reader's own logic (what it writes, and that nothing is skipped without a record) and its
    wiring to the judge. It does NOT show that the plugin runs under real Volatility on a real capture: the
    stand-ins below are written by the same author as the plugin. Only the lab can show that
    (lab/STEP12-ORDER.md). Where a stand-in imitates Volatility, it imitates what Volatility's source does.
    The fuller stand-ins added for the own reader's first slice (region protections, ntdll.dll's identity,
    object names, the cookie, the kernel's symbol metadata and variables) imitate only the shape of the calls
    the plugin makes; their answers are made up. run_reader(bare=True) keeps the older stand-ins, which give
    none of them. Two places where the stand-ins are plainly NOT Volatility: the walk of a handle table reads
    only tables of one level, and a name read from Volatility's own entry carries a mark (ENTRY_NAME_MARK).
"""
import importlib.util
import inspect
import json
import os
import struct
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


class _Invalid(Exception):
    """Stands in for Volatility's "this address is not in the capture"."""


class _Anything:
    def __init__(self, *args, **kwargs):
        pass


class NotApplicableValue:
    """What Volatility's get_file_name() returns when it has no name to give. It returns this same value
    whether the region has no file or the name could not be read, so the reader cannot tell which."""


def _stub(name, **members):
    module = types.ModuleType(name)
    for key, value in members.items():
        setattr(module, key, value)
    sys.modules[name] = module
    return module


_stub("volatility3")
_stub("volatility3.framework", constants=types.SimpleNamespace(BANG="!"),
      exceptions=types.SimpleNamespace(InvalidAddressException=_Invalid),
      interfaces=types.SimpleNamespace(plugins=types.SimpleNamespace(PluginInterface=object)),
      renderers=types.SimpleNamespace(TreeGrid=_Anything))
_stub("volatility3.framework.configuration",
      requirements=types.SimpleNamespace(ModuleRequirement=_Anything, VersionRequirement=_Anything,
                                         ChoiceRequirement=_Anything, BooleanRequirement=_Anything))
_stub("volatility3.plugins")
_stub("volatility3.plugins.windows", handles=types.SimpleNamespace(Handles=object),
      pslist=types.SimpleNamespace(PsList=object))


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The frozen reader still asks for a requirement class the new one no longer uses.
sys.modules["volatility3.framework.configuration"].requirements.ListRequirement = _Anything
plugin = load(os.path.join(ROOT, "tpwaits", "volplugin", "tpwaits_plugin.py"), "tpwaits_plugin")
frozen_plugin = load(os.path.join(ROOT, "extractor", "volplugins", "wdtfacts.py"), "wdtfacts_frozen")

from tpwaits import collect, handletable, report, source  # noqa: E402
from tpwaits.facts import Facts                   # noqa: E402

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

# ---- what the fuller stand-ins answer ------------------------------------------------------------------------
# The plugin asks Volatility for five things the made-up memory alone does not give: a region's protection,
# ntdll.dll's identity, object names, the identity of the kernel's symbol file, and where two kernel variables
# lie. The stand-ins below answer with these made-up values, so the facts carry values and not nulls on those
# paths. They imitate only the shape of each call the plugin makes; the values themselves are invented here.
# run_reader(bare=True) keeps the older stand-ins, which answer none of them.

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

# The names of kernel objects, by the address of their header (the 48-bit form the plugin asks with). The
# first packet and the timer object have names too, though the plugin names neither type: that shows its
# list of types worth naming at work.
OBJECT_NAMES = {EVENT: "\\BaseNamedObjects\\MadeUpEvent", PORT: "\\MadeUpPort", SECTION: "\\MadeUpSection",
                PACKETS: "\\MadeUpPacket", TIMER: "\\MadeUpTimer"}
# A name read from Volatility's own handle entry carries this mark; one read by the object's header does not.
# Volatility would give the same text either way. The mark is the stand-in's, so a test and a golden file
# can see which of the two ways the plugin took.
ENTRY_NAME_MARK = "entry:"

# Windows 10 and later keep an object's type number in its header XORed with a per-boot "cookie" and with
# bits 8 to 15 of the header's address (the rule tpwaits/handletable.py decodes). This is the made-up cookie
# the fuller stand-in "finds"; capture(cookie=None) stores the plain type number, as the older stand-in had it.
COOKIE = 0xA7

# ntdll.dll's debug record, as the stand-in for Volatility's reader of it hands it back: an identity in lower
# case (the plugin writes it in upper case), an age and a file name.
NTDLL_GUID, NTDLL_AGE = "0f1e2d3c4b5a69788796a5b4c3d2e1f0", 2
NTDLL_ANSWERS = {NTDLL: (NTDLL_GUID, NTDLL_AGE, "ntdll.pdb")}

# The kernel: its symbol file's identity, where it is loaded, and where its two build variables lie in it.
KERNEL_GUID, KERNEL_AGE, KERNEL_VERSION_TEXT = "1A2B3C4D5E6F708192A3B4C5D6E7F801", 3, "10.0.99999.1"
KERNEL_METADATA = types.SimpleNamespace(pdb_guid=KERNEL_GUID, pdb_age=KERNEL_AGE, pe_version_string=KERNEL_VERSION_TEXT)
KERNEL_BASE = 0xF80000000000
NT_BUILD_LAB_RVA, NT_BUILD_NUMBER_RVA = 0xC00000, 0xC00100
KERNEL_VARIABLES = {"NtBuildLab": NT_BUILD_LAB_RVA, "NtBuildNumber": NT_BUILD_NUMBER_RVA}
BUILD_LAB_TEXT = b"99999.1.amd64fre.made_up.000000-0000"
# A build text that fills more than the 96 bytes the plugin reads, with no NUL to end it: 130 letters.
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
    """A made-up capture: pieces of memory by address. Reading outside them raises, as Volatility does.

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


class Template:
    def __init__(self, members):
        self.size, self.members = members["size"], members

    def relative_child_offset(self, member):
        return self.members[member]


class Kernel:
    layer_name, symbol_table_name, offset, name = "layer_name", "nt", KERNEL_BASE, "kernel"

    def __init__(self, symbols=SYMBOLS, variables=None):
        """variables: {name: offset from the kernel's base} of the kernel variables it knows; none by default."""
        self.symbols, self.variables = symbols, variables or {}

    def get_type(self, name):
        return Template(self.symbols[name])

    def get_symbol(self, name):
        """Raises KeyError for a variable it does not know."""
        return types.SimpleNamespace(address=self.variables[name])


class Vad:
    def __init__(self, start, end, name, private, broken=False, protection=READWRITE):
        """name: the file name, a NotApplicableValue, or NAME_FAILS (get_file_name raises).
        protection: the index the region record keeps (READWRITE, EXECUTE_WRITECOPY, ...)."""
        self.start, self.end, self.name, self.private, self.broken = start, end, name, private, broken
        self.protection = protection

    def get_start(self):
        return self.start

    def get_end(self):
        return self.end

    def get_file_name(self):
        if self.name is NAME_FAILS:
            raise _Invalid("this region's file name is not in the capture")
        return self.name

    def get_private_memory(self):
        if self.broken:
            raise AttributeError("this region's record could not be read")
        return self.private

    def get_protection(self, values, names):
        """The protection as text: the names of the constant's bits. Raises IndexError for an index that is
        not in the table, as a lookup that fails."""
        value = values[self.protection]
        return "|".join(name for name, bit in sorted(names.items(), key=lambda item: item[1]) if value & bit)


class Table(int):
    """A handle-table pointer: a number (zero for a null pointer) with a TableCode behind it."""


class UnreadableTable:
    """A handle-table pointer whose value cannot be turned into a number, with a TableCode behind it."""

    def __init__(self, table_code):
        self.TableCode = table_code

    def __int__(self):
        raise _Invalid("the handle-table pointer's value is not in the capture")


def _image_name(name):
    """The stand-in for ImageFileName.cast("string", max_length=..., errors=...). A name given as bytes is
    decoded as ASCII with the error rule the plugin asks for, so that rule shows; text is handed back."""
    def cast(kind, max_length, errors):
        return name[:max_length].decode("ascii", errors) if isinstance(name, bytes) else name
    return types.SimpleNamespace(vol=types.SimpleNamespace(count=15), cast=cast)


class Proc:
    def __init__(self, pid, table_code, vads, layer_name, name="service.exe", wow64=False, table_pointer=1,
                 fails=(), exit_time=0, threads=1):
        """table_pointer: the handle-table pointer's value (0 for a null pointer), or UNREADABLE.
        name: text, or bytes as the record holds them. fails: the parts of the record that raise when read:
        "pid" (with an error that is not a missing address), "wow64", "table_number" (the pointer's value),
        "exit_time" and "threads" (not in the capture), "exit_time_name" and "threads_name" (the symbols do
        not name the field: Volatility's object then has no such member).
        exit_time and threads: _EPROCESS.ExitTime.QuadPart and _EPROCESS.ActiveThreads. A program has ended
        (rule A107) when the pointer is 0, exit_time is not 0 and threads is 0."""
        self.pid, self.vads, self.layer_name, self.wow64, self.fails = pid, vads, layer_name, wow64, fails
        self._exit_time, self._threads = exit_time, threads
        self.asked = []                 # the names of the record's fields read, in order
        if table_pointer is UNREADABLE:
            self._table = None
        elif "table_number" in fails:
            self._table = UnreadableTable(table_code)
        else:
            self._table = Table(table_pointer)
            if table_code is not None:
                self._table.TableCode = table_code
        self.vol = types.SimpleNamespace(offset=0xD88100F00000 + pid)
        self.ImageFileName = _image_name(name)

    @property
    def UniqueProcessId(self):
        if "pid" in self.fails:
            raise RuntimeError("a fault that is not a missing address")
        return self.pid

    @property
    def ObjectTable(self):
        if self._table is None:
            raise _Invalid("the handle-table pointer is not in the capture")
        return self._table

    @property
    def ExitTime(self):
        self.asked.append("ExitTime")
        if "exit_time_name" in self.fails:
            raise AttributeError("ExitTime")
        if "exit_time" in self.fails:
            raise _Invalid("the exit time is not in the capture")
        return types.SimpleNamespace(QuadPart=self._exit_time)

    @property
    def ActiveThreads(self):
        self.asked.append("ActiveThreads")
        if "threads_name" in self.fails:
            raise AttributeError("ActiveThreads")
        if "threads" in self.fails:
            raise _Invalid("the count of threads is not in the capture")
        return self._threads

    def get_is_wow64(self):
        if "wow64" in self.fails:
            raise _Invalid("the 32-bit flag is not in the capture")
        return self.wow64

    def add_process_layer(self):
        if self.layer_name is None:
            raise RuntimeError("no program memory")
        return self.layer_name

    def get_vad_root(self):
        return types.SimpleNamespace(traverse=lambda: iter(self.vads))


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


# The modules the plugin imports only when it needs them. Present with the fuller stand-ins, absent (so the
# import fails, as when Volatility lacks them) with the bare ones.
_WINDOWS_PLUGINS = sys.modules["volatility3.plugins.windows"]
_SYMBOL_MODULES = ("volatility3.framework.symbols", "volatility3.framework.symbols.windows")


def _helpers(present, ntdll_identity=None):
    """Put in place, or take away, the stand-ins for Volatility's region-protection helper (vadinfo) and its
    reader of a program file's debug record (pdbutil). ntdll_identity is pdbutil's one function; by default
    it answers from NTDLL_ANSWERS."""
    if not present:
        if hasattr(_WINDOWS_PLUGINS, "vadinfo"):
            del _WINDOWS_PLUGINS.vadinfo
        for name in _SYMBOL_MODULES:
            sys.modules.pop(name, None)
        return
    _WINDOWS_PLUGINS.vadinfo = types.SimpleNamespace(
        VadInfo=types.SimpleNamespace(protect_values=lambda context, layer_name, symbol_table: PROTECT_VALUES),
        winnt_protections=dict(PROTECTION_NAMES))
    _stub(_SYMBOL_MODULES[0])
    _stub(_SYMBOL_MODULES[1], pdbutil=types.SimpleNamespace(PDBUtility=types.SimpleNamespace(
        get_guid_from_mz=ntdll_identity or (lambda context, layer_name, base: NTDLL_ANSWERS.get(base)))))


# The fuller stand-ins are the usual state, from the start. A bare run takes them away only while it runs.
_helpers(True)


def _name_info(name):
    """What Volatility's object header gives for a name: NameInfo.Name.String. None: no name header at all."""
    if name is None:
        return types.SimpleNamespace()
    return types.SimpleNamespace(NameInfo=types.SimpleNamespace(Name=types.SimpleNamespace(String=name)))


class Cookie:
    """What Volatility hands back for the cookie: an object the plugin turns into a number with int()."""

    def __init__(self, value):
        self.value = value

    def __int__(self):
        return self.value


def run_reader(kernel, user, procs, symbols=SYMBOLS, layers=None, bare=False, names=None, ntdll_answers=None,
               metadata=KERNEL_METADATA, volatility_extra=None, type_names=None):
    """Run the reader over the made-up capture. Returns (context, records).

    layers           more programs' memory, by the layer name their Proc was given
    bare             True: the older stand-ins, which give no protection, no ntdll identity, no object name,
                     no cookie, no symbol metadata and no kernel variable (the plugin's fallback paths). Build
                     the capture with cookie=None for it. The fuller stand-ins are put back afterwards.
    names            {object header: name}; OBJECT_NAMES when not given
    ntdll_answers    {base: what the debug-record reader hands back}; NTDLL_ANSWERS when not given. A base not
                     in it gives nothing, as when no debug record was found
    metadata         the kernel symbol file's metadata
    volatility_extra {table address (48-bit): [(handle value, header) or (handle value, header, type)]}:
                     entries Volatility's own walk yields on top of what that table holds. A type given
                     (None included) replaces the one read from the header
    type_names       {type number: type name}, the type map; TYPES when not given
    The context also keeps what the stand-ins were asked: headers_asked (object names asked for by header)
    and ntdll_asked ((layer name, base) for each debug record asked for).
    """
    names = OBJECT_NAMES if names is None else names
    ntdll_answers = NTDLL_ANSWERS if ntdll_answers is None else ntdll_answers
    type_map = TYPES if type_names is None else type_names

    def fake_handles(context, kernel_module_name, handle_table):
        """Volatility's walk of the one table it is handed. The stand-in walks only a table of one level (a
        single leaf page), as every made-up table but a few is; for any other it raises, so no fact holds a
        cross-check that Volatility would not give. A page that is not in the capture raises as Layer does."""
        code = int(handle_table.TableCode)
        if code & 3:
            raise _Invalid("the stand-in walks only tables of one level")
        address = code & handletable.MASK48
        page = kernel.read(address, handletable.PAGE)
        listed = []
        for index in range(1, 120):
            low = struct.unpack("<Q", page[index * 16:index * 16 + 8])[0]
            if not low or index == 1:               # Volatility's own walk skips one, as on real captures
                continue
            listed.append((index * 4, handletable.decode_header(low)))
        found = []
        for value, header, *given in listed + list((volatility_extra or {}).get(address, ())):
            def object_type(type_map_given, cookie, header=header, given=given):
                """The type from the stored byte, decoded with the cookie handed in. Raises KeyError for a
                type number the map does not hold."""
                if given:
                    return given[0]
                stored = kernel.blobs[header][0x18]
                return type_map_given[type_from_stored(header, stored, None if cookie is None else int(cookie))]
            entry = types.SimpleNamespace(
                HandleValue=value, Body=types.SimpleNamespace(vol=types.SimpleNamespace(offset=header + 0x30)),
                get_object_type=object_type)
            name = None if bare else names.get(header)
            if name is not None:
                entry.NameInfo = _name_info(ENTRY_NAME_MARK + name).NameInfo
            found.append(entry)
        return iter(found)

    def object_header(type_name, layer_name, offset):
        """Volatility's object at a kernel object's header, from which the plugin reads the name."""
        context.headers_asked.append(offset)
        return _name_info(names.get(offset))

    def ntdll_identity(context_given, layer_name, base):
        """The debug record of the program file mapped at base. The layer must be one Volatility knows."""
        context.ntdll_asked.append((layer_name, base))
        if layer_name not in context_given.layers:
            raise KeyError(layer_name)
        return ntdll_answers.get(base)

    plugin.handles = types.SimpleNamespace(Handles=types.SimpleNamespace(
        get_type_map=lambda context, kernel_module_name: dict(type_map),
        find_cookie=lambda context, kernel_module_name: None if bare or kernel.cookie is None else Cookie(kernel.cookie),
        handles=fake_handles))
    plugin.pslist = types.SimpleNamespace(PsList=types.SimpleNamespace(
        list_processes=lambda context, kernel_module_name: iter(procs)))
    context = types.SimpleNamespace(
        modules={"kernel": Kernel(symbols, None if bare else KERNEL_VARIABLES)},
        symbol_space={} if bare else {Kernel.symbol_table_name: types.SimpleNamespace(metadata=metadata)},
        object=None if bare else object_header, headers_asked=[], ntdll_asked=[],
        layers=dict({"layer_name": kernel, "proc_layer": user}, **(layers or {})))
    _helpers(not bare, ntdll_identity)
    try:
        return context, plugin.collect(context, "kernel", "paused")
    finally:
        if bare:
            _helpers(True)


def rows_of(records):
    return [r for r in report.build(Facts(records=records))["findings"] if r["record"] == "finding"]


class Reader(unittest.TestCase):
    def test_the_facts_are_format_4_and_the_end_line_counts_every_line(self):
        _, records = run_reader(*self._capture())
        kinds = [r["kind"] for r in records]
        self.assertEqual((records[0]["kind"], records[0]["format"], kinds[-1]), ("meta", 4, "end"))
        self.assertEqual(records[0]["capture_taken"], "paused")
        self.assertEqual(records[-1]["records"]["packet"], 12)
        self.assertEqual(sum(records[-1]["records"].values()), len(records) - 1)
        json.dumps(records)                                    # every record is plain data
        Facts(records=records)                                 # and the judge's reader accepts the file

    def _capture(self, **options):
        kernel, user, proc = capture(**options)
        return kernel, user, [proc]

    def test_the_captures_own_clocks_are_written_down_when_they_can_be_read(self):
        kernel, user, procs = self._capture()
        _, records = run_reader(kernel, user, procs)
        self.assertEqual((records[0]["interrupt_time"], records[0]["system_time"]), (None, None))    # page not captured
        page = bytearray(0x400)
        struct.pack_into("<IiI", page, 0x08, 0x9534E000, 0x64, 0x64)            # twelve hours since boot
        struct.pack_into("<IiI", page, 0x14, 0x11112222, 0x01DC0FFE, 0x01DC0FFD)   # being updated: copies differ
        kernel.put(0xF78000000000, page)
        _, records = run_reader(kernel, user, procs)
        self.assertEqual(records[0]["interrupt_time"], 0x649534E000)
        self.assertIsNone(records[0]["system_time"])
        Facts(records=records)

    def test_every_handle_is_there_including_the_one_volatility_skips(self):
        _, records = run_reader(*self._capture())
        handles = {r["h"]: r for r in records if r["kind"] == "handle"}
        self.assertEqual((handles["0x4"]["type"], handles["0x4"]["source"]), ("Event", "raw"))
        inventory = [r for r in records if r["kind"] == "inventory"][0]
        self.assertEqual((inventory["in_use"], inventory["crosscheck_not_yielded"], inventory["complete"]), (14, 1, True))
        walked = {r["type"]: r for r in records if r["kind"] == "object"}
        self.assertEqual((len(walked["Event"]["wait_list"]), walked["Event"]["wait_list_error"]), (12, None))

    def test_a_region_without_a_file_name_is_not_called_unreadable_or_no_file(self):
        """Review finding M3. Volatility gives the same answer for "no file" and "name not read"."""
        _, records = run_reader(*self._capture())
        regions = {r["start"]: r for r in records if r["kind"] == "vad"}
        self.assertEqual(regions[hex(K32)]["file"], "\\Windows\\System32\\kernel32.dll")
        self.assertEqual((regions[hex(HEAP)]["file"], regions[hex(HEAP)]["private"]), (None, True))
        self.assertEqual((regions[hex(0x20000000000)]["file"], regions[hex(0x20000000000)]["private"]), (None, False))
        self.assertNotIn("file_state", regions[hex(HEAP)])
        facts = Facts(records=records)
        self.assertEqual(facts.region_detail(PID, HEAP + 8)["kind"], "private_no_file")
        self.assertEqual(facts.region_detail(PID, 0x20000000008)["kind"], "mapped_no_file_name")

    def test_one_unreadable_region_does_not_lose_the_regions_after_it(self):
        """Review finding M4."""
        vads = [Vad(K32, K32 + 0xFFFFF, "\\Windows\\System32\\kernel32.dll", False),
                Vad(0x30000000000, 0x300000FFFFF, NotApplicableValue(), False, broken=True),
                Vad(HEAP, HEAP + 0xFFFFF, NotApplicableValue(), True)]
        _, records = run_reader(*self._capture(vads=vads))
        self.assertEqual(len([r for r in records if r["kind"] == "vad"]), 2)
        self.assertEqual(len([r for r in records if r["kind"] == "vad_error"]), 1)
        self.assertEqual(Facts(records=records).region_detail(PID, 0x40000000000)["kind"], "not_read")

    def test_end_to_end_the_waits_are_verified_with_their_callbacks(self):
        _, records = run_reader(*self._capture())
        findings = report.build(Facts(records=records))["findings"]
        self.assertEqual(findings[0]["layout"]["evidence"], "confirmed_on_this_capture")
        self.assertEqual(findings[0]["layout"]["callback"]["position"], "assumed_from_known_layout")
        rows = [r for r in findings if r["record"] == "finding"]
        self.assertEqual([r["status"] for r in rows], ["armed_verified"] * 12)
        self.assertEqual({r["action"]["callback_region"]["kind"] for r in rows}, {"file"})
        self.assertEqual(sorted(r["action"]["context"] for r in rows)[0], hex(0xC0FFEE00))

    def test_a_packet_that_was_never_armed_is_read_as_zeros_and_judged_not_armed(self):
        """Seen in the lab (step 12, capture G2). Its header, on the same page, is not zeros, so the page
        is in the capture and the zeros are what Windows had there. The research tool said "not armed" for
        it; calling it "not read" would lose a true answer."""
        _, records = run_reader(*self._capture(spare="mid_page"))
        self.assertEqual([r for r in records if r["kind"] == "packet_not_read"], [])
        body = hex(SPARE["mid_page"] + 0x30)
        line = [r for r in records if r["kind"] == "packet" and r["obj"] == body]
        self.assertEqual((len(line), any(bytes.fromhex(line[0]["body"]))), (1, False))
        rows = rows_of(records)
        row = [r for r in rows if r["evidence"]["packet"] == body][0]
        self.assertEqual((row["status"], row["reason"]), ("not_armed", "packet_has_no_target"))
        self.assertEqual(sum(r["status"] == "armed_verified" for r in rows), 12)       # the others are untouched

    def test_a_packet_of_zeros_that_ends_a_page_is_kept_only_as_far_as_that_page(self):
        """The lab's own case (capture G2): 0xC0 bytes of the body are on the header's page, and the reader
        reads 0x100. The 0x40 bytes on the next page are dropped: nothing shows they were read."""
        _, records = run_reader(*self._capture(spare="page_end"))
        body = hex(SPARE["page_end"] + 0x30)
        line = [r for r in records if r["kind"] == "packet" and r["obj"] == body][0]
        self.assertEqual((line["body"], line["read"]), ("00" * 0xC0, 0xC0))
        row = [r for r in rows_of(records) if r["evidence"]["packet"] == body][0]
        self.assertEqual((row["status"], row["reason"]), ("not_armed", "packet_has_no_target"))

    def test_a_packet_of_zeros_whose_page_cannot_be_shown_to_be_read_is_not_read(self):
        """Its body starts a page (its header is on the page before and says nothing about this one), or
        too little of it lies on the header's page to judge anything."""
        for place in ("page_start", "page_last_bytes"):
            _, records = run_reader(*self._capture(spare=place))
            lost = [r for r in records if r["kind"] == "packet_not_read"]
            self.assertEqual((len(lost), lost[0]["why"], lost[0]["owners"]),
                             (1, "all zeros", [{"pid": PID, "h": hex(SPARE_SLOT * 4)}]), place)
            row = [r for r in rows_of(records) if r["evidence"]["packet"] == hex(SPARE[place] + 0x30)][0]
            self.assertEqual((row["status"], row["reason"]), ("unknown", "packet_body_not_read"), place)

    def test_how_many_zeros_are_shown_to_be_read(self):
        # The stand-in Layer is read through the plugin's adapter (VolMemory), as the reader reads it.
        layer, body = Layer(), 0xD8812C000430
        memory = plugin.VolMemory(layer, "layer_name")
        layer.put(body - 0x30, bytes([0] * 0x18 + [38] + [0] * 0x17) + bytes(0x100))
        self.assertEqual(collect.zeros_shown_read(memory, body, 0x100, 0x30), 0x100)
        self.assertEqual(collect.zeros_shown_read(memory, body, 0xC00, 0x30), 0xBD0)     # only up to the page's end
        self.assertEqual(collect.zeros_shown_read(plugin.VolMemory(Layer(), "layer_name"), body, 0x100, 0x30),
                         0)                                                              # the header is missing
        layer.put(body - 0x30, bytes(0x130))
        self.assertEqual(collect.zeros_shown_read(memory, body, 0x100, 0x30), 0)         # the header is zeros too
        # Only the part of the header on the body's own page counts. Here that part is the last 0x10 bytes.
        body = 0xD8812C003010
        layer.put(body - 0x30, bytes([0] * 0x18 + [38] + [0] * 0x17) + bytes(0x100))
        self.assertEqual(collect.zeros_shown_read(memory, body, 0x100, 0x30), 0)         # its type byte is a page back
        layer.put(body - 0x30, bytes([0] * 0x28 + [7] + [0] * 0x7) + bytes(0x100))
        self.assertEqual(collect.zeros_shown_read(memory, body, 0x100, 0x30), 0x100)
        self.assertEqual(collect.zeros_shown_read(memory, 0xD8812C004000, 0x100, 0x30), 0)   # the body starts a page

    def test_zeros_where_the_kernel_lists_a_waiter_are_reported_as_a_disagreement(self):
        """A packet whose bytes are zeros although another packet's links lead to it. On a paused capture
        this cannot happen; on a running machine's capture it can (the two pages were copied at different
        moments). It is never "not armed"."""
        _, records = run_reader(*self._capture(waits=24, zero_packet=20))
        self.assertEqual([r for r in records if r["kind"] == "packet_not_read"], [])
        by_reason = {}
        for row in rows_of(records):
            by_reason.setdefault((row["status"], row["reason"]), []).append(row["id"])
        # The zeros also cut the event's wait list at that packet. The twenty packets before it were reached
        # and stay verified. The walk reached the zeroed packet and found no notification block there: the
        # kernel's records disagree. The three after it could not be reached: "unknown", never "not armed".
        self.assertEqual(len(by_reason[("armed_verified", "both_sides_agree")]), 20)
        self.assertEqual(by_reason[("armed_unverified", "kernel_side_inconsistent")],
                         ["%d:%s:0x5c" % (PID, hex(PACKETS + 0x200 * 20 + 0x30))])
        self.assertEqual(len(by_reason[("unknown", "target_wait_list_not_read")]), 3)
        self.assertNotIn("not_armed", {status for status, _ in by_reason})

    def test_a_program_record_that_reads_as_zeros_is_not_read(self):
        """Review finding M5. The page was not captured and came back as zeros; that is not a disagreement."""
        _, records = run_reader(*self._capture(zero_record=3))
        odd = [r for r in rows_of(records) if r["status"] != "armed_verified"]
        self.assertEqual(len(odd), 1)
        self.assertEqual((odd[0]["status"], odd[0]["reason"]), ("armed_unverified", "program_record_not_read"))
        self.assertEqual(odd[0]["not_read"][0]["why"], "it reads as zeros")
        self.assertIsNone(odd[0]["action"]["callback"])

    def test_the_memory_behind_a_records_context_is_read_one_step_further(self):
        """Lab order a7. A wait made with the older call keeps the program's real function in a small record
        that the wait's context points at. The reader keeps a little of that memory, under a kind of its own,
        and the report then shows the function behind Windows' helper."""
        def poke(user, address, data):
            page = address & ~0xFFF
            blob = bytearray(user.blobs[page])
            blob[address - page:address - page + len(data)] = data
            user.blobs[page] = bytes(blob)

        kernel, user, proc = capture()
        record, real = HEAP + 0x800, HEAP + 0x40
        poke(user, HEAP + 0x1000 + 0x58, struct.pack("<Q", record))        # wait 0: its context is that record
        body = bytearray(0x60)
        struct.pack_into("<QQ", body, 0x20, real, 0x7001)                  # the real function and its context
        struct.pack_into("<Q", body, 0x38, 4)                              # handle 4: the event it waits on
        poke(user, record, body)
        _, records = run_reader(kernel, user, [proc])
        behind = [r for r in records if r["kind"] == "behind"]
        # Only that one: the other waits' contexts are plain numbers that point at no captured memory.
        self.assertEqual([(r["pid"], r["addr"]) for r in behind], [(PID, hex(record))])
        self.assertEqual(bytes.fromhex(behind[0]["hex"]), bytes(body))
        self.assertEqual(records[-1]["records"]["behind"], 1)              # counted in the end line like any kind
        shown = [r for r in report.build(Facts(records=records))["findings"]
                 if r["record"] == "finding" and r["action"].get("behind")]
        self.assertEqual(len(shown), 1)
        self.assertEqual(shown[0]["action"]["behind"]["callback"], hex(real))
        self.assertEqual(shown[0]["action"]["behind"]["callback_region"]["kind"], "private_no_file")
        self.assertEqual(shown[0]["status"], "armed_verified")

    def test_the_kernel_timer_objects_are_walked(self):
        _, records = run_reader(*self._capture(timer=True))
        self.assertIn("IRTimer", {r["type"] for r in records if r["kind"] == "object"})

    def test_an_ended_program_and_an_unreadable_handle_table_are_told_apart(self):
        """Review finding L6, and rules A107 to A110: a program that has ended (null pointer, exit time set, no
        threads left) is counted apart and has nothing to read; a null pointer alone is a table not read."""
        kernel, user, proc = capture()
        ended = Proc(777, None, [], None, name="gone.exe", table_pointer=0, exit_time=0x01DC0FFE33334444, threads=0)
        unreadable = Proc(778, None, [], None, name="odd.exe", table_pointer=1)
        null_alone = Proc(779, None, [], None, name="null.exe", table_pointer=0)
        _, records = run_reader(kernel, user, [proc, ended, unreadable, null_alone])
        flags = {r["pid"]: r["exited"] for r in records if r["kind"] == "proc"}
        self.assertEqual((flags[777], flags[778], flags[779]), (True, False, False))
        self.assertEqual(sorted(r["pid"] for r in records if r["kind"] == "handle_error"), [778, 779])
        inventory = [r for r in records if r["kind"] == "inventory"][0]
        self.assertEqual((inventory["programs_ended"], inventory["tables_not_read"]), (1, 2))
        programs = {r["pid"]: r for r in report.build(Facts(records=records))["findings"] if r["record"] == "process"}
        self.assertEqual((programs[777]["statement"], programs[777]["coverage"]["gaps"]),
                         ("not_analysed", [report.ENDED_GAP]))
        self.assertIn("could not be read", programs[778]["sentence"])
        self.assertIn("could not be read", programs[779]["sentence"])
        self.assertEqual(programs[779]["statement"], "not_analysed")

    def test_symbols_that_lack_a_structure_stop_the_reader_instead_of_guessing(self):
        kernel, user, proc = capture()
        broken = {k: v for k, v in SYMBOLS.items() if k != "_KWAIT_BLOCK"}
        with self.assertRaises(collect.ReaderStop):
            run_reader(kernel, user, [proc], symbols=broken)
        self.assertFalse(hasattr(collect, "FALLBACK"))


def run_plugin(config, symbols=SYMBOLS):
    """Run the plugin's own way in (TpWaits._generator) over the default capture, with the fuller stand-ins.

    config: the plugin's options besides "kernel" ("taken", "dump-facts"). symbols: the kernel's structures.
    Returns (rows, written): the table's rows, and {file name: the bytes the plugin wrote to it}.
    """
    kernel, user, proc = capture()
    context, _ = run_reader(kernel, user, [proc])
    context.modules["kernel"] = Kernel(symbols, KERNEL_VARIABLES)
    written = {}

    class Out:
        def __init__(self, name):
            self.name = name

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def write(self, data):
            written[self.name] = written.get(self.name, b"") + data

    instance = plugin.TpWaits.__new__(plugin.TpWaits)
    instance.config, instance.context, instance.open = dict({"kernel": "kernel"}, **config), context, Out
    return list(instance._generator()), written


class TheAdapter(unittest.TestCase):
    """The plugin's VolMemory gives the contract's one read (tpwaits/source.py)."""

    def test_only_volatilitys_not_in_the_capture_becomes_not_in_capture(self):
        with self.assertRaises(source.NotInCapture):
            plugin.VolMemory(Layer(), "layer_name").read(0x1000, 8)          # Layer raises _Invalid

    def test_any_other_error_goes_through_as_it_is(self):
        class Broken:
            """A layer whose every read fails with an error that is not Volatility's "not in the capture"."""

            def read(self, address, length):
                raise RuntimeError("a fault in Volatility")
        with self.assertRaises(RuntimeError) as raised:
            plugin.VolMemory(Broken(), "layer_name").read(0x1000, 8)
        self.assertNotIsInstance(raised.exception, source.NotInCapture)


class TheEndedProgram(unittest.TestCase):
    """VolProcess.exited() (rule A107): True only when the record shows a null handle-table pointer, an exit
    time that is set and no threads left; False when any one is not so or cannot be read. Read through these
    stand-ins only: this path has not run against a real Volatility."""

    def exited(self, **options):
        made = Proc(4, None, [], None, **dict({"table_pointer": 0, "exit_time": 7, "threads": 0}, **options))
        process = plugin.VolProcess(None, made)
        process.basics()
        return process.exited(), made.asked

    def test_all_three_shown(self):
        self.assertEqual(self.exited(), (True, ["ExitTime", "ActiveThreads"]))

    def test_each_one_not_so(self):
        for case, options in (("a handle table", {"table_pointer": 1}), ("no exit time", {"exit_time": 0}),
                              ("threads left", {"threads": 2})):
            with self.subTest(case):
                self.assertFalse(self.exited(**options)[0])

    def test_a_program_with_a_handle_table_reads_neither_field(self):
        self.assertEqual(self.exited(table_pointer=1), (False, []))

    def test_a_field_that_cannot_be_read_or_is_not_named_gives_false(self):
        for fails in (("exit_time",), ("threads",), ("exit_time_name",), ("threads_name",), ("table_number",)):
            with self.subTest(fails=fails):
                self.assertFalse(self.exited(fails=fails)[0])

    def test_a_pointer_not_read_gives_false(self):
        made = Proc(4, None, [], None, table_pointer=UNREADABLE, exit_time=7, threads=0)
        process = plugin.VolProcess(None, made)
        with self.assertRaises(source.NotInCapture):
            process.basics()
        self.assertFalse(process.exited())

    def test_any_other_exception_gives_false(self):
        class Odd:
            """A field whose value cannot be made a number by int()."""
            def __int__(self):
                raise RuntimeError("a fault in Volatility")
        made = Proc(4, None, [], None, table_pointer=0, exit_time=7, threads=0)
        made._threads = Odd()
        process = plugin.VolProcess(None, made)
        process.basics()
        self.assertFalse(process.exited())


class Wiring(unittest.TestCase):
    def run_plugin(self, config, symbols=SYMBOLS):
        return run_plugin(config, symbols)

    def test_the_plugin_writes_findings_and_shows_a_table(self):
        rows, written = self.run_plugin({})
        self.assertEqual(list(written), [plugin.FINDINGS_FILE])                 # no facts file unless asked for
        findings = [json.loads(line) for line in written[plugin.FINDINGS_FILE].decode().splitlines()]
        self.assertEqual(findings[0]["record"], "header")
        self.assertEqual((rows[0][0], rows[0][1][2]), (0, "armed_found"))
        self.assertEqual({row[2] for level, row in rows if level == 1}, {"armed_verified"})

    def test_every_row_has_the_types_the_table_declares(self):
        """One whole number and six pieces of text, as the plugin's table says."""
        rows, _ = self.run_plugin({})
        for _, row in rows:
            self.assertEqual([type(value) for value in row], [int, str, str, str, str, str, str])

    def test_the_facts_file_is_kept_only_when_asked(self):
        _, written = self.run_plugin({"dump-facts": True})
        self.assertEqual(sorted(written), sorted([plugin.FACTS_FILE, plugin.FINDINGS_FILE]))
        Facts(records=[json.loads(line) for line in written[plugin.FACTS_FILE].decode().splitlines()])

    def test_a_reader_stop_is_shown_as_one_plain_row(self):
        rows, written = self.run_plugin({}, symbols={})
        self.assertEqual((len(rows), rows[0][1][2]), (1, "could_not_read"))
        self.assertFalse(written)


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


class TimerQueues(unittest.TestCase):
    def capture(self, **options):
        kernel, user, proc = capture(timer=True)
        memory, store = timer_queue(kernel, user, proc, **options)
        return kernel, user, proc, memory, store

    def heaps(self, records):
        return {r["block"]: r for r in records if r["kind"] == "timer_heap"}

    def test_the_reader_follows_both_heaps_from_the_roots_beside_the_packets_place(self):
        kernel, user, proc, _, _ = self.capture()
        _, records = run_reader(kernel, user, [proc])
        heaps = self.heaps(records)
        self.assertEqual(set(heaps), {"0xf8", "0x120"})
        for heap in heaps.values():
            self.assertEqual((heap["place"], heap["root"]), (hex(PLACE), hex(TIMER_RECORDS[0])))
            self.assertEqual({(m[0], m[1]) for m in heap["members"]},
                             {(hex(TIMER_RECORDS[0]), 0), (hex(TIMER_RECORDS[1]), 1), (hex(TIMER_RECORDS[2]), 1),
                              (hex(TIMER_RECORDS[3]), 1), (hex(TIMER_RECORDS[4]), 2)})
            self.assertEqual((heap["rings_open"], heap["not_pointing_back"], heap["not_read"], heap["cut_short"]),
                             (0, 0, 0, False))
        timers = [r for r in records if r["kind"] == "timer"]
        self.assertEqual(sorted(r["addr"] for r in timers), sorted(hex(a) for a in TIMER_RECORDS))   # each once
        self.assertEqual(len(bytes.fromhex(timers[0]["hex"])), 0x170)
        Facts(records=records)

    def test_what_a_timers_context_points_at_is_kept_too(self):
        kernel, user, proc, _, _ = self.capture()
        _, records = run_reader(kernel, user, [proc])
        behind = {r["addr"]: bytes.fromhex(r["hex"]) for r in records if r["kind"] == "behind"}
        self.assertEqual(struct.unpack_from("<QQ", behind[hex(BEHIND_RECORD)], 0x20), (K32 + 0x7000, 0x5EED))

    def test_the_timers_get_rows_and_the_waits_keep_theirs(self):
        kernel, user, proc, _, _ = self.capture()
        _, records = run_reader(kernel, user, [proc])
        rows = rows_of(records)
        timers = {r["action"]["record"]: r for r in rows if r["kind"] == "timer"}
        # Not a build the lab checked: the four records of the timers' kind outvote the root (a wait's timer).
        self.assertEqual(set(timers), {hex(a) for a in TIMER_RECORDS[1:]})
        self.assertEqual({r["reason"] for r in timers.values()}, {"timer_on_its_queue"})
        self.assertEqual(timers[hex(TIMER_RECORDS[2])]["action"]["callback"], hex(K32 + 0x2020))
        waits = [r for r in rows if r["kind"] == "wait"]
        self.assertEqual((len(waits), {r["status"] for r in waits}), (12, {"armed_verified"}))
        plain_kernel, plain_user, plain_proc = capture(timer=True)
        _, before = run_reader(plain_kernel, plain_user, [plain_proc])
        same = lambda found: sorted((r["id"], r["status"], r["reason"]) for r in found if r["kind"] == "wait")
        self.assertEqual(same(rows_of(before)), same(rows))

    def test_a_place_without_both_roots_is_no_queue(self):
        for damage in ((PLACE - 0x20, 0), (PLACE - 0x18, 0x15)):
            kernel, user, proc, memory, store = self.capture()
            struct.pack_into("<Q", memory, damage[0] - QUEUE_MEM, damage[1])
            store()
            _, records = run_reader(kernel, user, [proc])
            self.assertEqual([r for r in records if r["kind"] in ("timer_heap", "timer")], [], damage)

    def test_only_a_packet_on_a_timer_object_gives_a_place_to_look_at(self):
        """A wait's packet points into the program too. Even with two pointers beside that place that look
        like a queue's roots, the reader does not take it for a timer queue."""
        kernel, user, proc = capture()
        page = bytearray(user.blobs[HEAP])
        first_wait = HEAP + 0x1000                             # the first wait's record: a place its packet points at
        looks_like_a_ring = HEAP + 0x800
        struct.pack_into("<QQ", page, 0x800 + 0x10, looks_like_a_ring + 0x10, looks_like_a_ring + 0x10)
        struct.pack_into("<QQ", page, first_wait - 0x20 - HEAP, looks_like_a_ring, looks_like_a_ring)
        user.put(HEAP, page)
        _, records = run_reader(kernel, user, [proc])
        self.assertEqual([r for r in records if r["kind"].startswith("timer")], [])

    def test_a_ring_that_does_not_read_the_same_backwards_is_counted(self):
        kernel, user, proc, memory, store = self.capture()
        struct.pack_into("<Q", memory, TIMER_RECORDS[2] + 0xF8 + 8 - QUEUE_MEM, 0xBAD0)
        store()
        _, records = run_reader(kernel, user, [proc])
        heaps = self.heaps(records)
        self.assertEqual((heaps["0xf8"]["not_pointing_back"], heaps["0x120"]["not_pointing_back"]), (1, 0))
        rows = {r["action"]["record"]: r for r in rows_of(records) if r["kind"] == "timer"}
        self.assertEqual(rows[hex(TIMER_RECORDS[1])]["reason"], "timer_on_its_queue")     # the other heap is whole
        self.assertEqual(rows[hex(TIMER_RECORDS[1])]["checks"]["in_the_heaps_of_both_link_blocks"], "pass")

    def test_a_ring_that_leads_nowhere_or_into_memory_not_captured_is_counted(self):
        for value, key in ((0, "rings_open"), (HEAP + 0x700000, "not_read")):
            kernel, user, proc, memory, store = self.capture()
            struct.pack_into("<Q", memory, TIMER_RECORDS[1] + 0xF8 - QUEUE_MEM, value)    # the first child's "next"
            store()
            _, records = run_reader(kernel, user, [proc])
            heap = self.heaps(records)["0xf8"]
            self.assertEqual(heap[key], 1, key)
            self.assertIn([hex(TIMER_RECORDS[1]), 1], heap["members"])                   # what was reached is kept

    def test_a_record_whose_memory_is_not_in_the_capture_leaves_a_line(self):
        kernel, user, proc, memory, store = self.capture()
        far = HEAP + 0x900000                                  # a child that lies in memory the capture lacks
        for link in (0xF8, 0x120):
            struct.pack_into("<Q", memory, TIMER_RECORDS[3] + link - QUEUE_MEM, far + link)   # 3's "next" is the far one
        store()
        _, records = run_reader(kernel, user, [proc])
        self.assertEqual([r for r in records if r["kind"] == "timer_not_read"], [])       # it was never reached:
        self.assertEqual(self.heaps(records)["0xf8"]["not_read"], 1)                      # the ring broke before it

    def test_the_walk_alone(self):
        words = {}

        def put(address, *values):
            for index, value in enumerate(values):
                words[address + 8 * index] = value

        def read(address, length):
            out = [words.get(address + 8 * i) for i in range(length // 8)]
            return None if None in out else struct.pack("<%dQ" % len(out), *out)

        base = 0x1F000100000
        blocks = [base + 0x400 * i + 0xF8 for i in range(4)]
        for block in blocks:
            put(block + 0x10, block + 0x10, block + 0x10)      # no children
        put(blocks[0] + 0x10, blocks[1], blocks[2])            # root: children 1 and 2
        put(blocks[1], blocks[2], blocks[0] + 0x10)
        put(blocks[2], blocks[0] + 0x10, blocks[1])
        put(blocks[2] + 0x10, blocks[3], blocks[3])            # 2: child 3
        put(blocks[3], blocks[2] + 0x10, blocks[2] + 0x10)
        members, account = collect.walk_timer_heap(read, blocks[0], 0xF8, 0x10)
        self.assertEqual(sorted(members), sorted([(base, 0), (base + 0x400, 1), (base + 0x800, 1), (base + 0xC00, 2)]))
        self.assertEqual(account, {"rings_open": 0, "not_pointing_back": 0, "not_read": 0, "cut_short": False})
        put(blocks[1] + 0x10, blocks[3], blocks[3])            # a record that hangs below two parents is listed once
        members, _ = collect.walk_timer_heap(read, blocks[0], 0xF8, 0x10)
        self.assertEqual(len(members), len({record for record, _ in members}))
        put(blocks[1] + 0x10, blocks[1] + 0x10, blocks[1] + 0x10)
        put(blocks[0] + 0x18, blocks[1])                       # the root's list now ends at the wrong record
        self.assertEqual(collect.walk_timer_heap(read, blocks[0], 0xF8, 0x10)[1]["not_pointing_back"], 1)
        put(blocks[0] + 0x18, blocks[2])
        put(blocks[2], blocks[1], blocks[1])                   # 1 -> 2 -> 1 -> 2 ...: a ring that never comes home
        limit, collect.HEAP_LIMIT = collect.HEAP_LIMIT, 8
        try:
            members, account = collect.walk_timer_heap(read, blocks[0], 0xF8, 0x10)
        finally:
            collect.HEAP_LIMIT = limit
        self.assertEqual(account["rings_open"], 1)
        self.assertLessEqual(len(members), 8)
        # The limit of 8 is the one in effect. Worked out by hand: the root's ring is read at steps 0 to 7, and
        # from step 2 on, each even step is on record 1, whose back pointer is the root's list, not record 2.
        # That is steps 2, 4 and 6. Under the usual limit of 4096 it would be 2047.
        self.assertEqual(account["not_pointing_back"], 3)

    def test_of_a_walk_whose_rings_do_not_agree_only_the_first_few_records_are_kept(self):
        kernel, user, proc, memory, store = self.capture()
        struct.pack_into("<Q", memory, TIMER_RECORDS[2] + 0xF8 + 8 - QUEUE_MEM, 0xBAD0)      # one bad back pointer
        struct.pack_into("<Q", memory, TIMER_RECORDS[2] + 0x120 + 8 - QUEUE_MEM, 0xBAD0)     # in both heaps
        store()
        keep, collect.DOUBTFUL_KEEP = collect.DOUBTFUL_KEEP, 2
        try:
            _, records = run_reader(kernel, user, [proc])
        finally:
            collect.DOUBTFUL_KEEP = keep
        self.assertEqual(len([r for r in records if r["kind"] == "timer"]), 2)      # the limit of 2 is in effect: 5 else
        self.assertEqual({len(h["members"]) for h in self.heaps(records).values()}, {5})     # the account is whole
        Facts(records=records)

    def test_a_ring_that_never_comes_home_is_walked_only_as_far_as_the_limit(self):
        """The second child's "next" leads back to the first child, so the ring goes 1, 2, 1, 2, ... The walk
        takes 4096 steps (the limit), then counts the ring as open. Worked out by hand: step k (from 0) is on
        child 1 when k is even, and from step 2 on child 1's back pointer (the head) is not the entry before
        it (child 2). That is steps 2, 4, ..., 4094: 2047 times."""
        kernel, user, proc, memory, store = self.capture()
        struct.pack_into("<Q", memory, TIMER_RECORDS[2] + 0xF8 - QUEUE_MEM, TIMER_RECORDS[1] + 0xF8)
        store()
        _, records = run_reader(kernel, user, [proc])
        heap = self.heaps(records)["0xf8"]
        self.assertEqual((heap["rings_open"], heap["not_pointing_back"], heap["not_read"], heap["cut_short"]),
                         (1, 2047, 0, False))
        self.assertEqual(sorted(record for record, _ in heap["members"]),
                         sorted(hex(TIMER_RECORDS[i]) for i in (0, 1, 2, 4)))

    def test_a_root_that_is_aligned_to_4_but_not_to_8_is_no_root(self):
        kernel, user, proc, memory, store = self.capture()
        struct.pack_into("<Q", memory, PLACE - 0x18 - QUEUE_MEM, TIMER_RECORDS[0] + 0xF8 + 4)
        store()
        _, records = run_reader(kernel, user, [proc])
        self.assertEqual([r for r in records if r["kind"] in ("timer_heap", "timer")], [])

    def test_a_place_two_timers_point_at_is_kept_once(self):
        kernel, user, proc, memory, store = self.capture()
        struct.pack_into("<Q", memory, TIMER_RECORDS[2] + 0x58 - QUEUE_MEM, BEHIND_RECORD)     # as timer 3's does
        store()
        _, records = run_reader(kernel, user, [proc])
        self.assertEqual(len([r for r in records if r["kind"] == "behind" and r["addr"] == hex(BEHIND_RECORD)]), 1)

    def test_the_known_layouts_give_one_shape(self):
        self.assertEqual(collect.TIMER_SHAPES, [{"roots": [[-32, 288], [-24, 248]], "size": 368,
                                                "children_off": 16, "context_off": 88}])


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


class Exports(unittest.TestCase):
    """The callbacks of the made-up capture lie in kernel32.dll at +0x1000, +0x1010, ... one per wait."""

    def records(self, exports=(("FirstFunction", 0x1000), ("SecondFunction", 0x1010), ("Later", 0x1200)),
                forwarders=("Forwarded",), damage=None, bits=64):
        kernel, user, proc = capture()
        image = module_image(exports, forwarders, bits=bits)
        if damage:
            damage(image)
        map_image(user, K32, image)
        return run_reader(kernel, user, [proc])[1]

    def named(self, records):
        return {(r["file"].split("\\")[-1], r["rva"]): r for r in records if r["kind"] == "export"}

    def test_a_pointer_at_the_start_of_an_exported_function_is_named(self):
        named = self.named(self.records())
        first = named[("kernel32.dll", "0x1000")]
        self.assertEqual((first["exact"], first["before"], first["base"]), (["FirstFunction"], None, hex(K32)))
        self.assertEqual(named[("kernel32.dll", "0x1010")]["exact"], ["SecondFunction"])

    def test_a_pointer_past_the_start_names_the_nearest_function_before_it_and_how_far(self):
        named = self.named(self.records())
        third = named[("kernel32.dll", "0x1020")]
        self.assertEqual((third["exact"], third["before"]), ([], ["SecondFunction", "0x10"]))
        self.assertEqual(named[("kernel32.dll", "0x10b0")]["before"], ["SecondFunction", "0xa0"])

    def test_two_names_for_one_function_are_both_given_and_a_forwarder_is_no_function(self):
        records = self.records(exports=(("FirstFunction", 0x1000), ("AlsoFirst", 0x1000), ("SecondFunction", 0x1010)))
        named = self.named(records)
        self.assertEqual(named[("kernel32.dll", "0x1000")]["exact"], ["AlsoFirst", "FirstFunction"])
        self.assertNotIn("Forwarded", json.dumps([r for r in records if r["kind"] == "export"]))

    def test_each_pointer_is_named_once_and_only_pointers_into_files(self):
        records = self.records()
        lines = [r for r in records if r["kind"] == "export"]
        self.assertEqual(len(lines), len({(r["file"], r["base"], r["rva"]) for r in lines}))
        self.assertEqual({r["file"].split("\\")[-1] for r in lines}, {"kernel32.dll"})    # nothing points into ntdll here
        Facts(records=records)

    def test_a_file_shared_by_two_programs_is_read_once_and_each_place_named_once(self):
        kernel, user, proc = capture()
        twin = Proc(PID + 4, TABLE | HIGH, proc.vads, "proc_layer")        # a second program with the same memory
        records = run_reader(kernel, user, [proc, twin])[1]
        self.assertEqual(len([r for r in records if r["kind"] == "exports_not_read"]), 1)     # not once per program
        map_image(user, K32, module_image((("FirstFunction", 0x1000),)))
        lines = [r for r in run_reader(kernel, user, [proc, twin])[1] if r["kind"] == "export"]
        self.assertEqual(len(lines), len({(r["file"], r["base"], r["rva"]) for r in lines}))
        self.assertGreater(len(lines), 0)

    def test_a_pointer_just_past_the_end_of_a_file_is_not_named(self):
        kernel, user, proc = capture()
        map_image(user, K32, module_image((("FirstFunction", 0x1000),)))
        page = bytearray(user.blobs[HEAP + 0x1000])
        struct.pack_into("<Q", page, 0x60, K32 + 0x100000 + 0x1000)         # past kernel32.dll's last byte
        user.put(HEAP + 0x1000, page)
        lines = [r for r in run_reader(kernel, user, [proc])[1] if r["kind"] == "export"]
        self.assertTrue(all(int(r["rva"], 16) <= 0xFFFFF for r in lines))

    def test_one_programs_view_does_not_decide_for_the_whole_machine(self):
        """Order a14: on three real captures the first program that pointed into ntdll.dll saw its list of
        functions one page short, and the whole machine lost every name in that file. The list was whole as
        seen from forty other programs."""
        kernel, user, proc = capture()                         # this program's view: the file's pages are missing
        whole = Layer()
        for address, blob in user.blobs.items():
            whole.put(address, blob)
        map_image(whole, K32, module_image((("FirstFunction", 0x1000),)))
        twin = Proc(PID + 4, TABLE | HIGH, proc.vads, "second_view")       # the same handles, a whole view
        records = run_reader(kernel, user, [proc, twin], layers={"second_view": whole})[1]
        named = self.named(records)
        self.assertEqual(named[("kernel32.dll", "0x1000")]["exact"], ["FirstFunction"])
        self.assertEqual([r for r in records if r["kind"] == "exports_not_read"], [])

    def test_no_more_programs_are_tried_than_the_limit(self):
        kernel, user, proc = capture()
        whole = Layer()
        for address, blob in user.blobs.items():
            whole.put(address, blob)
        map_image(whole, K32, module_image((("FirstFunction", 0x1000),)))
        twin = Proc(PID + 4, TABLE | HIGH, proc.vads, "second_view")
        limit, collect.EXPORT_TRIES = collect.EXPORT_TRIES, 1
        try:
            records = run_reader(kernel, user, [proc, twin], layers={"second_view": whole})[1]
        finally:
            collect.EXPORT_TRIES = limit
        missing = [r for r in records if r["kind"] == "exports_not_read"]
        # The limit of 1 is in effect: under the usual limit the second, whole view is read and nothing is missing.
        self.assertEqual((len(missing), missing[0]["tried"]), (1, 1))

    def test_a_program_that_only_maps_the_file_is_tried_too(self):
        kernel, user, proc = capture()
        whole = Layer()
        map_image(whole, K32, module_image((("FirstFunction", 0x1000),)))
        empty_table = TABLE + 0x10000
        kernel.put(empty_table, bytes(0x1000))                 # a program with no handles at all, so no pointers
        bystander = Proc(PID + 8, empty_table | HIGH, [Vad(K32, K32 + 0xFFFFF, "\\Windows\\System32\\kernel32.dll", False)],
                         "bystander")
        records = run_reader(kernel, user, [proc, bystander], layers={"bystander": whole})[1]
        self.assertEqual(self.named(records)[("kernel32.dll", "0x1000")]["exact"], ["FirstFunction"])

    def test_when_no_program_can_read_it_the_line_says_how_many_were_tried(self):
        kernel, user, proc = capture()
        twin = Proc(PID + 4, TABLE | HIGH, proc.vads, "proc_layer")
        missing = [r for r in run_reader(kernel, user, [proc, twin])[1] if r["kind"] == "exports_not_read"]
        self.assertEqual((len(missing), missing[0]["tried"]), (1, 2))
        self.assertIn("not in the capture", missing[0]["why"])

    def test_a_file_that_is_no_program_file_is_not_tried_again(self):
        kernel, user, proc = capture()
        data_file = bytearray(0x9000)
        data_file[0:8] = b"NLS data"                           # its first page is in the capture and is no program's
        map_image(user, K32, data_file)
        twin = Proc(PID + 4, TABLE | HIGH, proc.vads, "proc_layer")
        missing = [r for r in run_reader(kernel, user, [proc, twin])[1] if r["kind"] == "exports_not_read"]
        self.assertEqual((len(missing), missing[0]["tried"]), (1, 1))
        self.assertTrue(missing[0]["why"].startswith("not a program file"))

    def test_a_program_file_that_offers_no_function_by_name_says_so(self):
        records = self.records(exports=(), forwarders=())
        self.assertEqual([r for r in records if r["kind"] in ("export", "exports_not_read")], [])
        none = [r for r in records if r["kind"] == "exports_none"]
        self.assertEqual([(r["file"].split("\\")[-1], r["base"]) for r in none], [("kernel32.dll", hex(K32))])
        row = next(r for r in rows_of(records) if r["kind"] == "wait")
        self.assertEqual(row["action"]["callback_region"]["functions_list"], "file_offers_none")

    def test_a_file_whose_list_cannot_be_read_leaves_one_line_saying_why(self):
        def no_header(image):
            image[0:2] = b"\0\0"
        records = self.records(damage=no_header)
        self.assertEqual([r for r in records if r["kind"] == "export"], [])
        missing = [r for r in records if r["kind"] == "exports_not_read"]
        self.assertEqual(len(missing), 1)
        self.assertEqual((missing[0]["file"].split("\\")[-1], missing[0]["base"]), ("kernel32.dll", hex(K32)))
        self.assertIn("header", missing[0]["why"])
        kernel, user, proc = capture()                         # the file's pages are not in the capture at all
        records = run_reader(kernel, user, [proc])[1]
        self.assertEqual(len([r for r in records if r["kind"] == "exports_not_read"]), 1)

    def test_a_list_with_absurd_counts_or_names_is_not_believed(self):
        def absurd(image):
            struct.pack_into("<II", image, 0x5000 + 20, 0x7FFFFFFF, 0x7FFFFFFF)
        records = self.records(damage=absurd)
        self.assertEqual([r for r in records if r["kind"] == "export"], [])
        self.assertEqual(len([r for r in records if r["kind"] == "exports_not_read"]), 1)

        def odd_name(image):
            at = image.index(b"FirstFunction")
            image[at:at + 5] = b"\x01\x02\x03\x04\x05"
        named = self.named(self.records(damage=odd_name))
        self.assertEqual(named[("kernel32.dll", "0x1000")]["exact"], [])                   # a name that is no name is dropped

    def test_a_name_is_read_up_to_128_bytes_and_one_longer_is_dropped(self):
        """A name of 127 letters ends inside the 128 bytes read, so it is kept. One of 128 letters does not end
        there, so it is no name; the place it names gets the nearest kept name before it."""
        named = self.named(self.records(exports=LONG_NAME_EXPORTS, forwarders=()))
        self.assertEqual(named[("kernel32.dll", "0x1000")]["exact"], ["L" * 127])
        self.assertEqual((named[("kernel32.dll", "0x1010")]["exact"], named[("kernel32.dll", "0x1010")]["before"]),
                         ([], ["L" * 127, "0x10"]))

    def test_a_list_of_65536_functions_is_believed_and_one_more_is_not(self):
        """The limit is 65536. At the limit the list is believed, and its 65536 places are then looked for
        (and are not in the capture). One more is an absurd count."""
        for count, why in ((65536, "part of its list of exported functions is not in the capture"),
                           (65537, "its list of exported functions claims an absurd number of functions")):
            records = self.records(damage=export_count(count))
            self.assertEqual([r["why"] for r in records if r["kind"] == "exports_not_read"], [why], count)

    def test_a_32_bit_file_is_read_too(self):
        named = self.named(self.records(bits=32))
        self.assertEqual(named[("kernel32.dll", "0x1000")]["exact"], ["FirstFunction"])

    def test_the_rows_then_name_the_function(self):
        rows = [r for r in rows_of(self.records()) if r["kind"] == "wait"]
        by_callback = {r["action"]["callback"]: r for r in rows}
        first, third = by_callback[hex(K32 + 0x1000)], by_callback[hex(K32 + 0x1020)]
        self.assertEqual(first["action"]["callback_region"]["function"], "FirstFunction")
        self.assertIn("the start of its exported function FirstFunction", first["sentence"])
        self.assertEqual(third["action"]["callback_region"]["nearest_function_before"], {"name": "SecondFunction", "offset": "0x10"})
        self.assertNotIn("SecondFunction", third["sentence"])
        header = report.build(Facts(records=self.records()))["findings"][0]
        self.assertEqual(header["functions_named"], {"rows": 2, "by_function": {"kernel32.dll!FirstFunction": 1,
                                                                                 "kernel32.dll!SecondFunction": 1}})

    def test_the_exports_reader_alone(self):
        image = module_image((("B", 0x2000), ("A", 0x1000)), forwarders=("Forwarded",))     # a forwarder is left out
        read = lambda address, length: bytes(image[address - K32:address - K32 + length]) if K32 <= address and address - K32 + length <= len(image) else None
        table, why = collect.read_exports(read, K32)
        self.assertEqual((table, why), ([(0x1000, "A"), (0x2000, "B")], None))
        self.assertEqual(collect.read_exports(lambda address, length: None, K32)[0], None)


class PinnedValues(unittest.TestCase):
    """The paths where the plugin asks Volatility for a value it cannot get from the made-up capture alone:
    a region's protection, ntdll.dll's identity, object names, and the kernel's identity. Each is pinned with
    a value here, and the old stand-in (which gives nothing) is kept as a variant, so both ways are held."""

    def run_default(self, **options):
        """The default capture. With bare=True it is built without a cookie, as the older stand-ins had it."""
        kernel, user, proc = capture(cookie=None if options.get("bare") else COOKIE)
        return run_reader(kernel, user, [proc], **options)

    def test_a_plain_execute_region_is_code_too(self):
        vads = [Vad(K32, K32 + 0xFFFFF, "\\Windows\\System32\\kernel32.dll", False, protection=EXECUTE)]
        kernel, user, proc = capture(vads=vads)
        _, records = run_reader(kernel, user, [proc])
        self.assertEqual([r["code"] for r in records if r["kind"] == "vad"], [True])

    def test_the_types_are_read_through_the_cookie_volatility_finds(self):
        _, records = self.run_default()
        self.assertTrue(records[0]["cookie_found"])
        kinds = {r["h"]: r["type"] for r in records if r["kind"] == "handle"}
        self.assertEqual((kinds["0x4"], kinds["0x8"], kinds["0xc"]), ("Event", "IoCompletion", "WaitCompletionPacket"))
        # Worked out by hand from the rule (type number XOR cookie XOR bits 8..15 of the header's address):
        # the event's header ends in 0x000000, so 0x12 ^ 0xA7 ^ 0x00 = 0xB5; the port's in 0x001000, so
        # 0x14 ^ 0xA7 ^ 0x10 = 0xA3. Neither stored byte is the type number itself.
        kernel, _, _ = capture()
        self.assertEqual((kernel.blobs[EVENT][0x18], kernel.blobs[PORT][0x18]), (0xB5, 0xA3))
        # Both walks read the types the same way: the only note is the handle Volatility's walk skips.
        self.assertEqual([(r["kind"], r.get("check")) for r in records
                          if r["kind"] in ("handle_untyped", "handle_crosscheck")], [("handle_crosscheck", "not_yielded")])

    def test_without_a_cookie_the_stored_byte_is_the_type_number(self):
        _, records = self.run_default(bare=True)
        self.assertFalse(records[0]["cookie_found"])
        kinds = {r["h"]: r["type"] for r in records if r["kind"] == "handle"}
        self.assertEqual((kinds["0x4"], kinds["0x8"], kinds["0xc"]), ("Event", "IoCompletion", "WaitCompletionPacket"))
        kernel, _, _ = capture(cookie=None)
        self.assertEqual((kernel.blobs[EVENT][0x18], kernel.blobs[PORT][0x18]), (18, 20))

    def test_a_build_number_word_keeps_only_its_low_16_bits(self):
        # The word 0xF0A52710 has flag bits above bit 15, inside bits 16 to 27 too. Its low 16 bits are
        # 0x2710, which is 10000.
        self.assertEqual(BUILD_NUMBER_WORD, 0xF0A52710)
        _, records = self.run_default()
        self.assertEqual(records[0]["build"]["nt_build_number"], 10000)

    def test_a_build_text_with_no_end_is_cut_at_96_bytes(self):
        kernel, user, proc = capture()
        put_build_lab(kernel, LONG_BUILD_LAB_TEXT)
        _, records = run_reader(kernel, user, [proc])
        self.assertEqual(len(LONG_BUILD_LAB_TEXT), 130)
        self.assertEqual(records[0]["build"]["nt_build_lab"], LONG_BUILD_LAB_TEXT[:96].decode("ascii"))

    def test_only_the_types_worth_naming_are_given_a_name(self):
        """OBJECT_NAMES names the first packet's header and the timer object's too, but neither type is one
        the plugin names, so neither handle gets a name and neither is asked for by header."""
        self.assertIn(PACKETS, OBJECT_NAMES)
        self.assertIn(TIMER, OBJECT_NAMES)
        kernel, user, proc = capture(timer=True)
        context, records = run_reader(kernel, user, [proc])
        named = {r["h"]: r for r in records if r["kind"] == "handle"}
        self.assertEqual((named["0xc"]["type"], named["0x190"]["type"]), ("WaitCompletionPacket", "IRTimer"))
        self.assertNotIn("name", named["0xc"])
        self.assertNotIn("name", named["0x190"])
        self.assertEqual(context.headers_asked, [EVENT])

    def test_a_section_is_named(self):
        kernel, user, proc = capture()
        add_object(kernel, SECTION_SLOT, SECTION, SECTION_TYPE)
        _, records = run_reader(kernel, user, [proc], type_names={**TYPES, SECTION_TYPE: "Section"})
        section = [r for r in records if r["kind"] == "handle" and r["h"] == hex(SECTION_SLOT * 4)][0]
        self.assertEqual((section["type"], section["name"]), ("Section", ENTRY_NAME_MARK + OBJECT_NAMES[SECTION]))

    def test_a_bare_run_puts_the_fuller_stand_ins_back(self):
        """A plugin function called on its own after a bare run sees the fuller stand-ins, whatever the
        order the tests run in."""
        self.run_default(bare=True)
        self.assertIsNotNone(plugin.protection_reader(None, Kernel()))
        self.assertEqual(plugin.ntdll_identity(types.SimpleNamespace(layers={"proc_layer": None}), "proc_layer", NTDLL),
                         {"state": "read", "base": hex(NTDLL), "pdb_guid": NTDLL_GUID.upper(), "pdb_age": NTDLL_AGE,
                          "pdb_name": "ntdll.pdb"})

    def test_a_regions_code_answer_comes_from_its_protection(self):
        _, records = self.run_default()
        code = {r["start"]: r["code"] for r in records if r["kind"] == "vad"}
        # kernel32.dll and ntdll.dll are mapped "execute, write-copy"; the heap "read, write"; the mapping with
        # no name "read only". Only the first two say EXECUTE.
        self.assertEqual(code, {hex(K32): True, hex(NTDLL): True, hex(HEAP): False, hex(0x20000000000): False})
        self.assertEqual([r for r in records if r["kind"] == "reader_note"], [])

    def test_a_region_whose_protection_cannot_be_read_has_no_code_answer(self):
        vads = [Vad(K32, K32 + 0xFFFFF, "\\Windows\\System32\\kernel32.dll", False, protection=EXECUTE_WRITECOPY),
                Vad(HEAP, HEAP + 0xFFFFF, NotApplicableValue(), True, protection=PROTECTION_NOT_IN_TABLE)]
        kernel, user, proc = capture(vads=vads)
        _, records = run_reader(kernel, user, [proc])
        code = {r["start"]: r["code"] for r in records if r["kind"] == "vad"}
        self.assertEqual(code, {hex(K32): True, hex(HEAP): None})
        self.assertEqual([r for r in records if r["kind"] == "reader_note"], [])

    def test_without_the_protection_helper_no_region_has_a_code_answer_and_one_note_says_so(self):
        _, records = self.run_default(bare=True)
        self.assertEqual({r["code"] for r in records if r["kind"] == "vad"}, {None})
        self.assertEqual([r["note"] for r in records if r["kind"] == "reader_note"],
                         ["region protections were not read: no hint about which memory may hold code"])

    def test_the_identity_of_ntdll_is_read_through_the_programs_own_memory(self):
        context, records = self.run_default()
        self.assertEqual(records[0]["ntdll"], {"state": "read", "base": hex(NTDLL), "pdb_guid": NTDLL_GUID.upper(),
                                               "pdb_age": NTDLL_AGE, "pdb_name": "ntdll.pdb"})
        self.assertEqual(context.ntdll_asked, [("proc_layer", NTDLL)])

    def test_an_ntdll_with_no_debug_record_or_one_not_understood_is_not_read(self):
        _, records = self.run_default(ntdll_answers={})
        self.assertEqual(records[0]["ntdll"], {"state": "not_read", "why":
                         "no debug record was read from its header (this needs the pefile module)"})
        _, records = self.run_default(ntdll_answers={NTDLL: (NTDLL_GUID, "ntdll.pdb")})        # no age in it
        self.assertEqual(records[0]["ntdll"], {"state": "not_read", "why":
                         "the debug record was not understood: ('%s', 'ntdll.pdb')" % NTDLL_GUID})

    def test_without_the_debug_record_helper_ntdll_is_not_read(self):
        _, records = self.run_default(bare=True)
        self.assertEqual(records[0]["ntdll"]["state"], "not_read")
        self.assertTrue(records[0]["ntdll"]["why"].startswith("ModuleNotFoundError("), records[0]["ntdll"]["why"])

    def test_names_are_written_for_named_types_by_either_walk(self):
        context, records = self.run_default()
        named = {r["h"]: r.get("name") for r in records if r["kind"] == "handle"}
        # Handle 0x4 (the event) is the one Volatility's walk skips, so its name is asked for by its header.
        # Handle 0x8 (the port) is one both walks agree on, so Volatility's own entry gives its name, with
        # the stand-in's mark on it.
        self.assertEqual((named["0x4"], named["0x8"]), (OBJECT_NAMES[EVENT], ENTRY_NAME_MARK + OBJECT_NAMES[PORT]))
        self.assertEqual(context.headers_asked, [EVENT])
        self.assertEqual({named[h] for h in named if h not in ("0x4", "0x8")}, {None})      # packets are not named

    def test_an_object_with_no_name_has_no_name_field(self):
        _, records = self.run_default(names={EVENT: OBJECT_NAMES[EVENT]})
        named = {r["h"]: r for r in records if r["kind"] == "handle"}
        self.assertEqual(named["0x4"]["name"], OBJECT_NAMES[EVENT])
        self.assertNotIn("name", named["0x8"])

    def test_without_names_from_volatility_no_handle_has_a_name(self):
        _, records = self.run_default(bare=True)
        self.assertEqual([r for r in records if r["kind"] == "handle" and "name" in r], [])

    def test_the_kernels_identity_and_build_values_are_written(self):
        _, records = self.run_default()
        # The build number is the low 16 bits of the stored word 0xF0A52710: 0x2710 is 10000. The build text
        # ends at its first NUL; what follows it in memory is not part of it.
        self.assertEqual(records[0]["build"], {"pdb_guid": KERNEL_GUID, "pdb_age": KERNEL_AGE,
                                               "pe_version_string": KERNEL_VERSION_TEXT,
                                               "nt_build_lab": "99999.1.amd64fre.made_up.000000-0000",
                                               "nt_build_number": 10000})

    def test_a_build_value_that_is_neither_number_nor_text_is_written_as_text_and_a_missing_one_as_null(self):
        class Version:
            def __str__(self):
                return "10.0.99999.1 as an object"
        metadata = types.SimpleNamespace(pdb_guid=KERNEL_GUID, pe_version_string=Version())     # no pdb_age
        _, records = self.run_default(metadata=metadata)
        build = records[0]["build"]
        self.assertEqual((build["pdb_guid"], build["pdb_age"], build["pe_version_string"]),
                         (KERNEL_GUID, None, "10.0.99999.1 as an object"))

    def test_a_build_text_with_a_byte_that_is_not_ascii_keeps_a_replacement_character(self):
        kernel, user, proc = capture()
        blob = bytearray(kernel.blobs[KERNEL_BASE + NT_BUILD_LAB_RVA])
        blob[5] = 0xE9
        kernel.put(KERNEL_BASE + NT_BUILD_LAB_RVA, blob)
        _, records = run_reader(kernel, user, [proc])
        self.assertEqual(records[0]["build"]["nt_build_lab"], "99999\ufffd1.amd64fre.made_up.000000-0000")

    def test_without_symbol_metadata_or_kernel_symbols_the_build_values_are_null(self):
        _, records = self.run_default(bare=True)
        self.assertEqual(records[0]["build"], {"nt_build_lab": None, "nt_build_number": None})

    def test_a_program_whose_handle_table_pointer_cannot_be_read_is_not_read_at_all(self):
        """Plan A18: the program's number, name and handle-table pointer are read as one group. Any of the
        three missing gives the "process not read" line, with no proc line, even when the other two read."""
        kernel, user, proc = capture()
        lost = Proc(PID + 4, TABLE | HIGH, [], "proc_layer", name="lost.exe", table_pointer=UNREADABLE)
        _, records = run_reader(kernel, user, [proc, lost])
        self.assertEqual([r["pid"] for r in records if r["kind"] == "proc"], [PID])
        errors = [r for r in records if r["kind"] == "handle_error"]
        self.assertEqual(len(errors), 1)
        self.assertEqual((errors[0]["pid"], errors[0]["eprocess"]), (None, hex(0xD88100F00000 + PID + 4)))
        self.assertEqual(errors[0]["error"], "process not read, its handles are missing: "
                         "_Invalid('the handle-table pointer is not in the capture')")
        inventory = [r for r in records if r["kind"] == "inventory"][0]
        self.assertEqual((inventory["processes"], inventory["processes_unreadable"], inventory["complete"]),
                         (1, 1, False))

    def test_a_program_whose_memory_cannot_be_opened_leaves_ntdll_not_read_with_the_reason(self):
        """Plan A18: the memory is first opened when ntdll.dll is looked at (no packet points into this
        program), and that fails."""
        kernel, user, proc = capture(vads=[Vad(K32, K32 + 0xFFFFF, "\\Windows\\System32\\kernel32.dll", False)])
        empty_table = TABLE + 0x10000
        kernel.put(empty_table, bytes(0x1000))
        closed = Proc(PID + 4, empty_table | HIGH, [Vad(NTDLL, NTDLL + 0xFFFFF, "\\Windows\\System32\\ntdll.dll", False)],
                      None, name="closed.exe")
        _, records = run_reader(kernel, user, [proc, closed])
        self.assertEqual(records[0]["ntdll"], {"state": "not_read", "why": "RuntimeError('no program memory')"})
        self.assertEqual([r for r in records if r["kind"] == "umem_error"], [])   # no packet pointed into it

    def test_a_later_programs_ntdll_replaces_one_that_could_not_be_read(self):
        kernel, user, proc = capture()
        empty_table = TABLE + 0x10000
        kernel.put(empty_table, bytes(0x1000))
        closed = Proc(PID - 4, empty_table | HIGH, [Vad(NTDLL, NTDLL + 0xFFFFF, "\\Windows\\System32\\ntdll.dll", False)],
                      None, name="closed.exe")
        context, records = run_reader(kernel, user, [closed, proc])
        self.assertEqual(records[0]["ntdll"]["state"], "read")
        self.assertEqual(context.ntdll_asked, [("proc_layer", NTDLL)])           # never asked for the closed one


class VolatilitysOwnWalk(unittest.TestCase):
    """The stand-in for Volatility's handle walk, used by the plugin as a cross-check."""

    def test_it_reads_only_the_table_it_is_handed(self):
        kernel, user, proc = capture()
        empty_table = TABLE + 0x10000
        kernel.put(empty_table, bytes(0x1000))
        bystander = Proc(PID + 8, empty_table | HIGH, [], "proc_layer")
        _, records = run_reader(kernel, user, [proc, bystander])
        theirs = [r for r in records if r.get("pid") == PID + 8 and r["kind"] in ("handle", "handle_crosscheck")]
        self.assertEqual(theirs, [])
        self.assertEqual([r for r in records if r["kind"] == "inventory"][0]["crosscheck_volatility_only"], 0)

    def test_an_entry_only_it_yields_or_one_it_reads_otherwise_is_written_and_counted(self):
        """Slot 124 (handle 0x1f0) is free in the table, so an Event there is one only Volatility saw. Slot 3
        (handle 0xc) holds a packet, so an Event there is a disagreement. Volatility's later answer for a
        value replaces its earlier one."""
        kernel, user, proc = capture()
        _, records = run_reader(kernel, user, [proc], volatility_extra={TABLE: [(0x1F0, EVENT), (0xC, EVENT)]})
        checks = {r["h"]: r for r in records if r["kind"] == "handle_crosscheck"}
        self.assertEqual({h: r["check"] for h, r in checks.items()},
                         {"0x4": "not_yielded", "0xc": "differs", "0x1f0": "volatility_only"})
        self.assertEqual((checks["0xc"]["type"], checks["0xc"]["volatility"]),
                         ("WaitCompletionPacket", {"type": "Event", "obj": hex(EVENT + 0x30)}))
        only = [r for r in records if r["kind"] == "handle" and r["h"] == "0x1f0"][0]
        # Its name comes from Volatility's own entry, as for any handle both sides agree on.
        self.assertEqual(only, {"kind": "handle", "pid": PID, "h": "0x1f0", "type": "Event", "obj": hex(EVENT + 0x30),
                                "access": None, "source": "volatility", "name": ENTRY_NAME_MARK + OBJECT_NAMES[EVENT]})
        inventory = [r for r in records if r["kind"] == "inventory"][0]
        self.assertEqual((inventory["crosscheck_differs"], inventory["crosscheck_volatility_only"], inventory["complete"]),
                         (1, 1, False))

    def test_when_the_walks_disagree_on_a_named_object_its_name_is_read_by_its_header(self):
        """Volatility's entry for handle 0x8 says it is the event; the table says the port. The port's name is
        read by its header, never taken from Volatility's entry for another object."""
        kernel, user, proc = capture()
        context, records = run_reader(kernel, user, [proc], volatility_extra={TABLE: [(0x8, EVENT)]})
        port = [r for r in records if r["kind"] == "handle" and r["h"] == "0x8"][0]
        self.assertEqual((port["type"], port["name"]), ("IoCompletion", OBJECT_NAMES[PORT]))
        self.assertEqual(context.headers_asked, [EVENT, PORT])

    def test_an_entry_it_yields_without_a_type_is_counted_as_yielded_untyped(self):
        kernel, user, proc = capture()
        _, records = run_reader(kernel, user, [proc], volatility_extra={TABLE: [(0x10, PACKETS + 0x200, None)]})
        checks = {r["h"]: r for r in records if r["kind"] == "handle_crosscheck"}
        self.assertEqual((checks["0x10"]["check"], checks["0x10"]["type"], checks["0x10"]["volatility"]),
                         ("yielded_untyped", "WaitCompletionPacket", {"type": None, "obj": hex(PACKETS + 0x230)}))
        self.assertEqual([r for r in records if r["kind"] == "inventory"][0]["crosscheck_yielded_untyped"], 1)

    def test_a_table_of_more_than_one_level_leaves_the_cross_check_unavailable(self):
        """The stand-in walks only tables of one level (as every made-up table but these is). For any other
        it raises, so the facts do not hold a cross-check Volatility would not give."""
        kernel, user, proc = capture()
        directory = TABLE + 0x30000
        kernel.put(directory, struct.pack("<Q", TABLE | HIGH) + bytes(0x1000 - 8))
        deeper = Proc(PID + 4, directory | HIGH | 1, [], None, name="level1.exe")
        _, records = run_reader(kernel, user, [proc, deeper])
        errors = [r for r in records if r["kind"] == "crosscheck_error"]
        self.assertEqual([(r["pid"], r["error"]) for r in errors],
                         [(PID + 4, "_Invalid('the stand-in walks only tables of one level')")])
        self.assertEqual([r for r in records if r.get("pid") == PID + 4 and r["kind"] == "handle_crosscheck"], [])
        self.assertEqual([r for r in records if r["kind"] == "inventory"][0]["crosscheck_unavailable"], 1)

    def test_a_table_page_not_in_the_capture_fails_as_an_address_not_in_the_capture(self):
        kernel, user, proc = capture()
        missing = TABLE + 0x700000
        torn = Proc(PID + 4, missing | HIGH, [], None, name="torn.exe")
        _, records = run_reader(kernel, user, [proc, torn])
        self.assertEqual([r["error"] for r in records if r["kind"] == "crosscheck_error"],
                         ["_Invalid('not in the capture: %x')" % missing])


class OddPrograms(unittest.TestCase):
    """Programs whose records give less than usual, and memory the reader cannot use."""

    def test_a_wow64_programs_own_ntdll_is_not_taken_for_the_systems(self):
        """SysWOW64\\ntdll.dll is the 32-bit copy. Only System32\\ntdll.dll gives the machine's identity, even
        when the other comes first and its debug record reads."""
        kernel, user, proc = capture(vads=wow64_vads())
        _, records = run_reader(kernel, user, [proc], ntdll_answers=WOW64_NTDLL_ANSWERS)
        self.assertEqual((records[0]["ntdll"]["state"], records[0]["ntdll"]["base"]), ("read", hex(NTDLL)))

    def test_values_a_program_record_fails_to_give_are_written_as_not_known(self):
        kernel, user, proc = capture(vads=[Vad(K32, K32 + 0xFFFFF, NAME_FAILS, False)])
        odd = Proc(PID + 4, empty_table(kernel), [Vad(K32, K32 + 0xFFFFF, NAME_FAILS, False)], "proc_layer",
                   name=b"caf\xe9.exe", fails=("wow64", "table_number"))
        _, records = run_reader(kernel, user, [proc, odd])
        line = [r for r in records if r["kind"] == "proc" and r["pid"] == PID + 4][0]
        # A number that cannot be read is no proof of exit; a 32-bit flag that cannot be read is not known.
        self.assertEqual((line["name"], line["wow64"], line["exited"]), ("caf\ufffd.exe", None, False))
        self.assertEqual({r["file"] for r in records if r["kind"] == "vad"}, {None})

    def test_an_error_that_is_not_a_missing_address_stops_the_reader(self):
        """Only "this address is not in the capture" makes a program's first read a "process not read" line.
        Any other error is a fault, and is not hidden."""
        kernel, user, proc = capture()
        odd = Proc(PID + 4, TABLE | HIGH, [], "proc_layer", fails=("pid",))
        with self.assertRaises(RuntimeError):
            run_reader(kernel, user, [proc, odd])

    def test_a_packet_is_read_at_the_longest_length_that_is_in_the_capture(self):
        kernel, user, proc = capture()
        shorten_packets(kernel)
        _, records = run_reader(kernel, user, [proc])
        read = {r["obj"]: r["read"] for r in records if r["kind"] == "packet"}
        self.assertEqual((read[hex(PACKETS + 0x200 * 6 + 0x30)], read[hex(PACKETS + 0x200 * 7 + 0x30)]), (0xC0, 0x80))
        self.assertEqual(read[hex(PACKETS + 0x30)], 0x100)

    def test_windows_not_captured_or_all_zeros_are_not_read_and_an_unaligned_value_is_no_pointer(self):
        kernel, user, proc = capture()
        odd_packet_pointers(kernel, user)
        _, records = run_reader(kernel, user, [proc])
        lost = {r["addr"]: r["why"] for r in records if r["kind"] == "window_not_read"}
        self.assertEqual(lost, {hex(NOT_CAPTURED - 0x300): "not in the capture", hex(ZEROS_AT - 0x300): "all zeros"})
        self.assertEqual([r for r in records if r["kind"] == "umem" and r["addr"] == hex(UNALIGNED - 0x300)], [])

    def test_wait_lists_that_cannot_be_walked_say_why(self):
        kernel, user, proc = capture()
        odd_wait_lists(kernel)
        _, records = run_reader(kernel, user, [proc])
        objects = {r["obj"]: r for r in records if r["kind"] == "object"}
        short, empty, loop = (objects[hex(header + 0x30)] for header in ODD_EVENTS)
        self.assertEqual((short["wait_list"], short["wait_list_error"]), (None, "header_unreadable"))
        self.assertEqual((empty["wait_list"], empty["wait_list_error"]), (None, "list_head_empty_pointer"))
        self.assertEqual(([b["block"] for b in loop["wait_list"]], loop["wait_list_error"]),
                         ([hex(LOOP_BLOCKS), hex(LOOP_BLOCKS + 0x30)], "loop_or_limit"))

    def test_a_wait_list_longer_than_the_limit_stops_at_the_limit(self):
        """The limit is 4096 wait blocks. A list of 4097 distinct blocks is cut there, and says so."""
        kernel, user, proc = capture()
        add_object(kernel, LONG_EVENT_SLOT, LONG_EVENT, 18)
        blocks = [LONG_BLOCKS + 0x30 * i for i in range(4097)]
        head = LONG_EVENT + 0x30 + 0x8
        body = bytearray(kernel.blobs[LONG_EVENT])
        struct.pack_into("<QQ", body, 0x30 + 0x8, blocks[0] | HIGH, blocks[-1] | HIGH)
        kernel.put(LONG_EVENT, body)
        chain = bytearray(0x30 * len(blocks))
        for index in range(len(blocks)):
            following = blocks[index + 1] if index + 1 < len(blocks) else head
            struct.pack_into("<Q", chain, 0x30 * index, following | HIGH)
        kernel.put(LONG_BLOCKS, chain)
        _, records = run_reader(kernel, user, [proc])
        walked = [r for r in records if r["kind"] == "object" and r["obj"] == hex(LONG_EVENT + 0x30)][0]
        self.assertEqual((len(walked["wait_list"]), walked["wait_list_error"]), (4096, "loop_or_limit"))


class Copies(unittest.TestCase):
    def test_the_handle_table_functions_are_the_frozen_ones(self):
        for name in ("decode_header", "walk_table", "type_name", "inventory", "_hex"):
            self.assertEqual(inspect.getsource(getattr(handletable, name)),
                             inspect.getsource(getattr(frozen_plugin, name)), name)
        for name in ("MASK48", "PAGE", "LEAF_ENTRIES", "POINTERS", "ACCESS_BITS"):
            self.assertEqual(getattr(handletable, name), getattr(frozen_plugin, name), name)

    @staticmethod
    def statements(function):
        """A function's statements as text, one a line, without its docstring and its comments."""
        lines = inspect.getsource(function).splitlines()
        start = next(i for i, line in enumerate(lines) if line.strip().endswith('"""') and i > 0) + 1 \
            if '"""' in lines[1] else 1
        return [line.split("  #")[0].rstrip() for line in lines[start:] if line.strip() and not line.strip().startswith("#")]

    def test_the_wait_list_walk_and_the_window_read_are_the_frozen_ones(self):
        """Their bodies are r3's; only the names and the comments changed."""
        old = self.statements(frozen_plugin.WdtFacts._wait_list)
        new = self.statements(collect.walk_wait_list)
        self.assertEqual([l.replace("self._read(", "read_or_none(").strip() for l in old], [l.strip() for l in new])

    # read_window's statements as the plugin held them before the move into tpwaits/collect.py (the same at the
    # S0 commit 490e2b1 and at 3f38ece), comments left out.
    READ_WINDOW_BEFORE_THE_MOVE = [
        "data, holes, current = bytearray(end - start), [], start",
        "while current < end:",
        "following = min(end, (current | 0xFFF) + 1)",
        "try:",
        "data[current - start:following - start] = layer.read(current, following - current)",
        "except exceptions.InvalidAddressException:",
        "holes.append([current - start, following - current])",
        "current = following",
        "return bytes(data), holes",
    ]

    def test_the_window_read_kept_its_body_in_the_move(self):
        """Plan S1: only the name of the exception it catches changed (Volatility's became NotInCapture)."""
        before = [line.replace("exceptions.InvalidAddressException", "NotInCapture")
                  for line in self.READ_WINDOW_BEFORE_THE_MOVE]
        self.assertEqual([line.strip() for line in self.statements(collect.read_window)], before)

    def test_the_plugin_folder_holds_only_the_plugin(self):
        folder = os.path.join(ROOT, "tpwaits", "volplugin")
        self.assertEqual([n for n in os.listdir(folder) if n.endswith(".py")], ["tpwaits_plugin.py"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
