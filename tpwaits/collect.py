"""tpwaits.collect -- what the tool reads from a Windows memory capture, and what it writes down: the facts.

WHAT IT IS
    collect(source) reads a capture through the contract of tpwaits/source.py and returns the facts (format 4,
    design/FACTS.md) as a list of records:
      - every handle of every program, read straight from the handle tables;
      - the wait list of every waitable kernel object those handles lead to;
      - the bytes of every wait packet;
      - small windows of program memory around the program addresses those packets carry;
      - the records on each thread-pool timer queue, reached by following Windows' own pointers from the
        place the kernel's packet on the queue's timer points at;
      - each program's list of memory regions;
      - for every pointer in that memory that leads into a mapped file: which exported function of the file
        starts there, or the nearest one before it (read from the file's own header in the capture).
    judge_and_save() then hands the facts to the judge and writes the files.
    THIS MODULE DECIDES NOTHING. Every verdict comes from the judge.

WHY IT EXISTS
    The tool has two readers of a capture: the Volatility plugin (tpwaits/volplugin/) and its own reader
    (tpwaits/own/, design/OWN-READER.md). This module is the single owner of WHAT is read and WHAT is written:
    the five steps and their order, every limit, the sort keys and the reason texts. Both readers feed it, so
    their facts cannot drift apart. It talks only to tpwaits/source.py and imports nothing from Volatility.

THE ONE RULE (design/FACTS.md)
    Nothing is skipped without a record. Whatever the reader asks for and does not get leaves a line saying
    what, for which program, at which address, and why. That is what lets the judge keep "not read" apart
    from "absent".

WHERE IT COMES FROM
    Moved, not rewritten, from tpwaits/volplugin/tpwaits_plugin.py as it was at commit 3f38ece. Three kinds of
    edit: a call of Volatility became a call of the source; Volatility's "address not in the capture"
    exception became NotInCapture; an error's repr in a facts field became error_text(error). So the plugin's
    facts stay the same byte for byte (tests/golden/).
    Two differences the golden files cannot show, both in opening a program's memory:
      - It is now one guarded call (Process.memory). The plugin looked the new layer up in Volatility's
        context outside its guard, so a layer missing right after Volatility added it stopped the whole run
        with a KeyError. Now that program counts as "could not be opened", and a later step may try to open
        it again. Volatility always adds the layer it names, so on a real capture the facts are the same;
        lab round L1 checks that.
      - The last step asks whether a program's memory was opened by comparing with False, where the plugin
        tested a layer's name for truth. A Memory need not be true (one may call itself empty), and a name
        always was, so the plugin's facts do not change.
    The handle-table read, the wait-list walk and the packet and memory reads are those of the frozen research
    reader (extractor/volplugins/wdtfacts.py, "r3"), which ran on real captures; tests/test_plugin.py (Copies)
    holds them to it.
"""
import bisect
import struct

from . import __version__ as TOOL_VERSION
from . import layout as tp_layouts
from . import report as tp_report
from .facts import Facts
from .handletable import MASK48, inventory, walk_table
from .source import NotInCapture

# Kernel object types whose body starts with a "dispatcher header", so their wait list can be walked from
# the body. IRTimer is the kernel object behind thread-pool timers; the lab showed that its wait list sits
# where an event's does.
DISPATCHER_TYPES = {"Event", "Semaphore", "Mutant", "Timer", "Process", "Thread", "Job", "IoCompletion", "IRTimer"}
NAMED_TYPES = {"Event", "Semaphore", "Mutant", "Timer", "Job", "IoCompletion", "Section"}    # types worth naming
PACKET_TYPE = "WaitCompletionPacket"
PACKET_BYTES = (0x100, 0xC0, 0x80)      # how much of a packet to read; shorter tries if the longer one fails
USER_WINDOW = 0x300                     # program memory captured either side of each pointer a packet carries
USER_MIN, USER_MAX = 0x10000, 0x7FFFFFFEFFFF     # the range of program addresses on 64-bit Windows
BEHIND_SPAN = 0x60                      # program memory captured at the place a record's context points at
# Where, in a program record, the known layouts keep the context value. The reader still judges nothing:
# it only needs to know which pointer to follow one step further (see "behind" below).
CONTEXT_OFFSETS = sorted({item["tp_wait"]["context_off"] for item in tp_layouts.load_known()
                          if tp_layouts.usable(item)})
LIST_LIMIT = 4096                       # a wait list longer than this is reported as an error, not walked on
# The most handle-table entries walked in one run, all programs together (design/OWN-READER.md, rule A47). An
# entry is one slot, free or in use, or one page of entries that could not be read: each is at most one line
# of the facts. A forged capture can point a table's directory at the same pages again and again, so one
# table alone can claim 512 * 512 pages of entries (a review got 16.7 million lines and 4.9 GB from a small
# made-up chain); this limit bounds the entries walked and the lines written in the whole run, for both
# readers. It does not count the pages of a table's directories, which hold pointers, not entries: a page of
# them that is all zeros gives nothing to count. A table has at most 513 such pages (a level-2 table's top page
# and its 512 pages below), so those reads are bounded per table, and across a run by the number of programs
# (the own reader's MAX_PROGRAMS), not by this limit; they write no line.
# The limit is far above any real machine: the lab's largest capture has 21,045 handle lines over 75 programs,
# and a busy server is expected to have a few hundred thousand handles, while this is 2 ** 22, about four
# million. Reaching it is
# never silent: the table being walked when it is reached is not kept (a table cut part way is no table read),
# it and every table after it get a "handle table not read" line saying why, and the inventory is then not
# complete. Below the limit nothing changes (tests/golden/ holds that byte for byte).
HANDLE_SLOT_LIMIT = 1 << 22
HANDLE_LIMIT_TEXT = "the run reached its limit of %d handle-table entries, so this table is not read"
# Thread-pool timers (lab orders a7, a11, a12). Windows keeps the timers of a queue in a heap: one record is
# the root, every other one hangs below a parent, in a ring that starts and ends at the parent's list of
# children. The queue's two root pointers sit beside the place the kernel's packet on the queue's timer
# points at. The known layouts say where: the reader only follows those pointers and writes down what it
# reads. Whether a record it reached is a timer is decided later (tpwaits/timers.py).
TIMER_SHAPES = []
for _item in tp_layouts.load_known():
    if tp_layouts.usable(_item) and _item.get("tp_timer"):
        _shape = {key: _item["tp_timer"][key] for key in ("roots", "size", "children_off", "context_off")}
        if _shape not in TIMER_SHAPES:
            TIMER_SHAPES.append(_shape)
HEAP_LIMIT = 4096                       # a heap or a ring with more records than this is cut short, and says so
# Naming a function. A file that other programs call into carries a list of the functions it offers ("exports"),
# each with its place in the file. The reader reads that list from the file's header as the capture holds it,
# and writes down, for each pointer it met that leads into the file, the function that starts exactly there or
# the nearest one before it. A lookup, not a judgement: a place between two exported functions usually belongs
# to a function of the file's own that has no public name.
# One program's view must not decide for the whole machine. A file is mapped into many programs, and a page
# of it that is missing from one program's view is often there in another's (order a14: on three real captures
# the first program that pointed into ntdll.dll saw its list one page short, and every name in that file was
# lost; forty other programs saw it whole). So a list that is "not in the capture" as seen from one program is
# read again through the next, the programs that point into the file first, then others that only map it.
EXPORT_TRIES = 16                       # how many programs' views are tried for one file
EXPORT_LIMIT = 65536                    # a list claiming more functions than this is not believed
NAME_LIMIT = 128                        # nor a name longer than this
DOUBTFUL_KEEP = 64                      # records kept from a walk whose rings do not close or do not read the same
#                                         backwards: such a walk is most likely through memory that is no heap
# The page Windows shares with every program holds its clocks. Timers keep their due time on one of them, so
# the capture's own "now" is what turns a due time into "due in about N seconds". Read from the kernel's
# mapping of that page; the two clocks sit at fixed places in it on every 64-bit Windows.
# A saved processor state of a 64-bit program: the CONTEXT record of Windows' own public headers. Its layout is
# part of how 64-bit Windows programs are built, the same on every Windows build, so it is not a learned layout.
# A function that restores such a state makes the thread go on at the address it holds (see signals.py).
STATE_SPAN = 0x100                      # enough of it to see its flags, its stack and where it resumes
STATE_FLAGS, STATE_CS, STATE_STACK, STATE_RESUME = 0x30, 0x38, 0x98, 0xF8
STATE_ARGUMENTS = (0x80, 0x88, 0xB8, 0xC0)      # the registers that carry a function's first four arguments
STATE_IS_64BIT = 0x00100000             # the flag every such record of a 64-bit program carries
STATE_PARTS = 0x000000FF                # which parts of the state the record holds; at least one must be set
STATE_OTHER_FLAGS = 0xF8000000          # flags Windows itself may add
SHARED_PAGE = 0xFFFFF78000000000
CLOCKS = {"interrupt_time": 0x08, "system_time": 0x14}     # time since boot; wall-clock time (both in 100 ns)

# The kernel structures the reader needs, and the fields of each. Their positions come from Microsoft's
# symbols for the capture's own kernel. There are NO built-in fallback numbers: on another Windows build a
# silent fallback would be wrong data that looks right.
KERNEL_STRUCTURES = {
    "_KWAIT_BLOCK": ["WaitListEntry", "WaitType", "BlockState", "WaitKey", "NotificationQueue", "Object"],
    "_DISPATCHER_HEADER": ["SignalState", "WaitListHead"],
    "_OBJECT_HEADER": ["TypeIndex", "Body"],
}


def _hex(value):
    return "0x%x" % value


class ReaderStop(Exception):
    """The reader cannot go on. The message says why in plain words."""


def error_text(error):
    """The text an error field of the facts carries for `error`: the one maker of every such text.

    A NotInCapture with its .text set gives that text: the reader that raised it chose the exact words.
    Anything else gives repr(error), as the facts have always held. Only NotInCapture's text is taken: another
    kind of error may have a .text of its own (SyntaxError does) that is no facts text."""
    if isinstance(error, NotInCapture) and error.text is not None:
        return error.text
    return repr(error)


# ---- small readers ------------------------------------------------------------------------------------------

def read_or_none(layer, address, length):
    """Bytes from the capture, or None if they are not in it."""
    try:
        return layer.read(address, length)
    except NotInCapture:
        return None


def zeros_shown_read(layer, body, length, header_size):
    """A packet whose bytes are all zeros: how many of them does the capture show were really read?

    Two things look the same here. A packet that was created and never armed holds zeros. A page the
    capture tool could not copy also comes back as zeros. One fact tells them apart: memory is captured a
    page (0x1000 bytes) at a time, whole or not at all, and every kernel object has a header directly
    before its body. If part of that header lies on the same page as the body, and holds anything but
    zeros, that page is in the capture, so the zeros on it are what Windows had there.

    Returns the number of bytes, from the start of the body, that lie on that page: at most `length`.
    Returns 0 when nothing shows it: the body starts a page (its header is on the page before), or the
    header is zeros or missing too. Bytes on the NEXT page are never counted; nothing vouches for them.
    """
    in_page = body & 0xFFF                              # how far into its page the body starts
    shared = min(header_size, in_page)                  # how much of the header lies on that same page
    if not shared:
        return 0
    header = read_or_none(layer, body - shared, shared)
    if header is None or not any(header):
        return 0
    return min(length, 0x1000 - in_page)


def structure_offsets(source, type_name):
    """Where the fields of one kernel structure sit, from the symbols. Stops the reader if they are missing.

    The stop message keeps its fixed beginning; the part in brackets is the reader's own (plan A26)."""
    try:
        size, offset_of = source.structure(type_name)
        offsets = {"size": int(size), "source": "symbols"}
        for member in KERNEL_STRUCTURES[type_name]:
            offsets[member] = int(offset_of(member))
        return offsets
    except Exception as error:
        raise ReaderStop("the kernel symbols for this capture do not describe %s (%s)" % (type_name, error_text(error)))


def kernel_identity(source, layer):
    """What identifies this Windows kernel: the identity of its symbol file, and its build strings.

    Each build string is read at the kernel variable's address as the source gives it, and any failure on
    the way (no such variable, memory not in the capture) leaves that value null."""
    identity = dict(source.symbol_identity())
    try:
        raw = layer.read(source.symbol_address("NtBuildLab"), 96)
        identity["nt_build_lab"] = raw.split(b"\x00")[0].decode("ascii", "replace")
    except Exception:
        identity["nt_build_lab"] = None
    try:
        raw = layer.read(source.symbol_address("NtBuildNumber"), 4)
        identity["nt_build_number"] = struct.unpack("<I", raw)[0] & 0xFFFF
    except Exception:
        identity["nt_build_number"] = None
    return identity


def clocks(layer):
    """The capture's own clocks: {"interrupt_time": n or None, "system_time": n or None}.

    Windows writes each clock as a low half and two copies of the high half. While it is being updated the
    two copies differ; such a value is not used.
    """
    found = {}
    for name, offset in CLOCKS.items():
        raw = read_or_none(layer, (SHARED_PAGE + offset) & MASK48, 12)
        low, high, again = struct.unpack("<Iii", raw) if raw else (0, 0, 1)
        found[name] = ((high << 32) | low) if high == again and (high or low) else None
    return found


def walk_wait_list(layer, body, header, block, mask):
    """Walk the wait list of one waitable object. Returns (blocks, signal state, error).

    A waitable object begins with a header that holds the head of a circular linked list. Every thread or
    packet waiting on the object has a wait block on that list. We follow the links until we are back at
    the head. `error` is None for a list that was read to the end.
    """
    raw = read_or_none(layer, body, header["size"])
    if raw is None:
        return None, None, "header_unreadable"
    signal = struct.unpack_from("<i", raw, header["SignalState"])[0]
    head = (body + header["WaitListHead"]) & mask
    current = struct.unpack_from("<Q", raw, header["WaitListHead"])[0] & mask
    if current == 0:
        return None, signal, "list_head_empty_pointer"
    blocks, seen = [], set()
    while current != head:
        if current in seen or len(blocks) >= LIST_LIMIT:
            return blocks, signal, "loop_or_limit"
        seen.add(current)
        base = current - block["WaitListEntry"]
        raw = read_or_none(layer, base, block["size"])
        if raw is None:
            return blocks, signal, "block_unreadable"
        blocks.append({
            "block": _hex(base),
            "wait_type": raw[block["WaitType"]],
            "block_state": raw[block["BlockState"]],
            "wait_key": struct.unpack_from("<H", raw, block["WaitKey"])[0],
            "queue": _hex(struct.unpack_from("<Q", raw, block["NotificationQueue"])[0] & mask),
            "object": _hex(struct.unpack_from("<Q", raw, block["Object"])[0] & mask),
        })
        current = struct.unpack_from("<Q", raw, block["WaitListEntry"])[0] & mask
    return blocks, signal, None


def walk_timer_heap(read, root, block_off, children_off):
    """Follow one heap of a timer queue from its root, through the rings of children.

    read(address, length) gives bytes or None. `root` is the address of the root's link block; a record
    starts `block_off` before its link block. Returns (members, account):
      members   [(record address, depth below the root)] in the order reached
      account   {"rings_open": rings that led to something that is no address, or went on too long,
                 "not_pointing_back": ring entries whose back pointer is not the entry before them,
                 "not_read": rings whose memory is not in the capture,
                 "cut_short": True if the walk stopped at HEAP_LIMIT records}
    Nothing here decides what a record is. A walk through memory that is no heap ends at once, with rings
    that do not close; the account says so.
    """
    account = {"rings_open": 0, "not_pointing_back": 0, "not_read": 0, "cut_short": False}
    members, seen, waiting = [], set(), [(root, 0)]
    while waiting:
        block, depth = waiting.pop()
        if block in seen:
            continue
        if len(members) >= HEAP_LIMIT:
            account["cut_short"] = True
            break
        seen.add(block)
        members.append((block - block_off, depth))
        head = block + children_off
        raw = read(head, 16)
        if raw is None:
            account["not_read"] += 1
            continue
        entry, last = struct.unpack("<QQ", raw)
        before, steps = head, 0
        while entry != head:
            links = read(entry, 16) if USER_MIN <= entry <= USER_MAX and steps < HEAP_LIMIT else None
            if links is None:
                account["rings_open" if not USER_MIN <= entry <= USER_MAX or steps >= HEAP_LIMIT else "not_read"] += 1
                break
            following, back = struct.unpack("<QQ", links)
            if back != before:
                account["not_pointing_back"] += 1
            waiting.append((entry, depth + 1))
            before, entry, steps = entry, following, steps + 1
        else:
            if last != before:                  # the head's own back pointer must name the last entry
                account["not_pointing_back"] += 1
    return members, account


def read_exports(read, base):
    """The exported functions of a program file mapped at `base`: ([(place in the mapping, name)], None),
    sorted by place; or (None, why) when the list cannot be read or cannot be believed.

    read(address, length) gives bytes or None. A forwarder (a name that only passes the caller on to another
    file) is no function of this file and is left out.
    """
    def number(data, offset, size=4):
        return int.from_bytes(data[offset:offset + size], "little")

    # A reason that says "not in the capture" may differ from one program's view to the next, and the caller
    # tries another view. Any other reason is about the file itself and is final.
    first = read(base, 0x40)
    if first is None:
        return None, "the start of its mapping is not in the capture"
    if first[:2] != b"MZ" or number(first, 0x3C) >= 0x1000:
        return None, "not a program file: no program header at the start of its mapping"
    second = read(base + number(first, 0x3C), 0x18 + 0x78)
    if second is None:
        return None, "its second header is not in the capture"
    if second[:4] != b"PE\0\0":
        return None, "not a program file: its second header is not a program's"
    kind = number(second, 0x18, 2)
    if kind not in (0x20B, 0x10B):                         # a 64-bit file, a 32-bit file
        return None, "its header is of a kind this reader does not know"
    table, size = struct.unpack_from("<II", second, 0x18 + (0x70 if kind == 0x20B else 0x60))
    if not table or not size:
        return [], None                                     # the file offers no functions
    if size > 0x400000:
        return None, "its list of exported functions claims an absurd size"
    whole = read(base + table, size)
    if whole is None or size < 40:
        return None, "its list of exported functions is not in the capture"
    functions_n, names_n, functions_at, names_at, ordinals_at = struct.unpack_from("<IIIII", whole, 20)
    if functions_n > EXPORT_LIMIT or names_n > EXPORT_LIMIT:
        return None, "its list of exported functions claims an absurd number of functions"

    def part(place, length):
        """Bytes of the mapping: from the list already read where they lie in it, else read afresh."""
        if table <= place and place + length <= table + size:
            return whole[place - table:place - table + length]
        return read(base + place, length)

    functions, names, ordinals = part(functions_at, 4 * functions_n), part(names_at, 4 * names_n), part(ordinals_at, 2 * names_n)
    if functions is None or names is None or ordinals is None:
        return None, "part of its list of exported functions is not in the capture"
    found = []
    for index in range(names_n):
        ordinal = number(ordinals, 2 * index, 2)
        place = number(functions, 4 * ordinal) if ordinal < functions_n else 0
        if not place or table <= place < table + size:      # nothing there, or a forwarder
            continue
        at = number(names, 4 * index)
        text = whole[at - table:at - table + NAME_LIMIT] if table <= at < table + size else read(base + at, NAME_LIMIT) or b""
        name = text.split(b"\0")[0]
        if b"\0" in text and name and all(0x21 <= byte <= 0x7E for byte in name):
            found.append((place, name.decode("ascii")))
    return sorted(set(found)), None


def name_of(table, place):
    """(the exported functions that start exactly at `place`, or else the nearest one before it and how far).
    `table` is sorted by place, as read_exports gives it."""
    after = bisect.bisect_right(table, (place, "\x7f"))            # the first entry past `place`
    exact = [name for at, name in table[max(0, after - 8):after] if at == place]
    if exact or not after:
        return exact, None
    return [], [table[after - 1][1], _hex(place - table[after - 1][0])]


def pointers_in(data):
    """Every 8-byte value in a piece of program memory that could be a program address."""
    return {value for (value,) in struct.iter_unpack("<Q", data[:len(data) - len(data) % 8])
            if USER_MIN <= value <= USER_MAX}


def saved_state(data):
    """If these bytes are laid out like a saved processor state of a 64-bit program: what it holds, else None.

    The test is the record's own: its flags word says "64-bit program" and names at least one part and nothing
    unknown, and both the address it would resume at and its stack are possible program addresses. The reader
    judges nothing more; whether those addresses lie anywhere real is for signals.py.
    """
    if data is None or len(data) < STATE_SPAN:
        return None
    flags = struct.unpack_from("<I", data, STATE_FLAGS)[0]
    if not flags & STATE_IS_64BIT or not flags & STATE_PARTS or flags & ~(STATE_IS_64BIT | STATE_PARTS | STATE_OTHER_FLAGS):
        return None
    resume, stack = (struct.unpack_from("<Q", data, offset)[0] for offset in (STATE_RESUME, STATE_STACK))
    if not (USER_MIN <= resume <= USER_MAX and USER_MIN <= stack <= USER_MAX):
        return None
    return {"flags": _hex(flags), "resume": _hex(resume), "stack": _hex(stack),
            "arguments": [_hex(struct.unpack_from("<Q", data, offset)[0]) for offset in STATE_ARGUMENTS],
            "cs": _hex(struct.unpack_from("<H", data, STATE_CS)[0])}


class _AtMost:
    """The items of `items`, at most `limit` of them, when iterated once.

    taken  how many were given so far
    cut    True once a further item was there past the limit (it is fetched to know that, and not given). A
           source of exactly `limit` items is not cut."""

    def __init__(self, items, limit):
        self._items, self._limit = items, limit
        self.taken, self.cut = 0, False

    def __iter__(self):
        for item in self._items:
            if self.taken >= self._limit:
                self.cut = True
                return
            self.taken += 1
            yield item


def read_window(layer, start, end):
    """Read [start, end) of a program's memory, page by page. Returns (bytes, holes).

    A hole is [offset, length] of a page that is not in the capture. Its bytes are left as zeros; the hole
    list is what tells the judge they were not read.
    """
    data, holes, current = bytearray(end - start), [], start
    while current < end:
        following = min(end, (current | 0xFFF) + 1)         # the end of the page `current` lies in
        try:
            data[current - start:following - start] = layer.read(current, following - current)
        except NotInCapture:
            holes.append([current - start, following - current])
        current = following
    return bytes(data), holes


# ---- the reader ---------------------------------------------------------------------------------------------

def collect(source, taken="not_known"):
    """Read the capture through `source` (tpwaits/source.py's Source) and return the facts (format 4) as a
    list of records; the last one is the "end" line. Decides nothing.

    taken: how the capture was taken ("paused", "running" or "not_known"), repeated in meta.
    Raises ReaderStop when the kernel's symbols lack a structure the reader needs. A failure the contract
    does not let the reader record (see tpwaits/source.py) is raised as it is.
    """
    layer = source.kernel_memory()
    mask = MASK48
    records, counts = [], {}

    def emit(record):
        records.append(record)
        counts[record["kind"]] = counts.get(record["kind"], 0) + 1

    block = structure_offsets(source, "_KWAIT_BLOCK")
    header = structure_offsets(source, "_DISPATCHER_HEADER")
    object_header = structure_offsets(source, "_OBJECT_HEADER")

    # From Windows 10 on, the type of an object is stored encoded with a per-boot "cookie". The source finds
    # the type table and the cookie.
    type_map = source.type_map()
    cookie = source.cookie()
    try:
        cookie_number = int(cookie) if cookie is not None else None
    except Exception:
        cookie_number = None

    meta = {"kind": "meta", "format": 4, "reader": "tpwaits " + TOOL_VERSION, "address_mask": _hex(mask),
            "layer_address_mask": _hex(source.layer_address_mask),
            "build": kernel_identity(source, layer),
            "offsets": {"kwait_block": block, "dispatcher_header": header, "object_header": object_header},
            "user_window": USER_WINDOW, "handle_source": source.handle_source,
            "types_known": len(type_map), "cookie_found": cookie_number is not None, "capture_taken": taken,
            **clocks(layer),
            "ntdll": {"state": "not_read", "why": "no 64-bit program's ntdll.dll was found"}}
    emit(meta)

    def read(address, length):
        return read_or_none(layer, address & MASK48, length)

    def byte_at(address):
        raw = read(address, 1)
        return raw[0] if raw else None

    # ---- step 1: every handle of every program ---------------------------------------------------------
    totals = {}

    def bump(name, by=1):
        totals[name] = totals.get(name, 0) + by

    processes = {}          # pid -> the source's Process
    object_type = {}        # object address -> type, for the wait-list walks of step 2
    packet_owners = {}      # packet address -> [(pid, handle)]
    # Read when the walk starts, not when this module is loaded, so that a test can set the limit low.
    slots_left = HANDLE_SLOT_LIMIT

    def table_not_read(pid, text):
        emit({"kind": "handle_error", "pid": pid, "error": "handle table not read: %s" % text})
        bump("tables_not_read")

    for process in source.processes():
        try:
            pid, name = process.basics()
        except NotInCapture as error:
            # The program's own kernel record is not in the capture. It leaves a line with no program
            # number, and the result says that a program could not be read at all.
            try:
                where = _hex(process.address())
            except Exception:
                where = None
            emit({"kind": "handle_error", "pid": None, "eprocess": where,
                  "error": "process not read, its handles are missing: %s" % error_text(error)})
            bump("processes_unreadable")
            continue
        processes[pid] = process
        try:
            wow64 = process.is_wow64()                  # a 32-bit program on 64-bit Windows
        except Exception:
            wow64 = None
        # A program that has ended can still be on Windows' list. What a reader can see of that is three
        # fields of its record: a null handle-table pointer, an exit time that is set, no threads left.
        # exited() is True only when all three are read and so (design/OWN-READER.md, rule A107). Of such a
        # program no handle table is read: it gets its proc line and no handle_error line, and it is
        # counted under programs_ended, not under tables_not_read, so it does not make the count "not complete"
        # (rule A109). A null pointer without the other two is a table not read, as any other. The three
        # fields are kernel memory and can be written (rule A111): the count says what was seen, no more.
        exited = process.exited()
        if not exited:
            try:
                table_code = process.table_code()
            except Exception as error:
                table_code, table_error = None, error
        emit({"kind": "proc", "pid": pid, "name": str(name), "eprocess": _hex(process.address()),
              "wow64": wow64, "exited": exited})
        if exited:
            bump("programs_ended")              # so the key is in the inventory only when a program is marked
            continue
        if table_code is None:
            table_not_read(pid, error_text(table_error))
            continue
        if slots_left <= 0:
            # The run's limit is spent (rule A47): this table is not walked at all, not even by the second walk.
            table_not_read(pid, HANDLE_LIMIT_TEXT % HANDLE_SLOT_LIMIT)
            continue

        # The source's second handle walk, if it has one, kept as a cross-check. Volatility's skips entries
        # whose stored type byte is zero (about one live object in 256), which is why the reader does its
        # own walk below.
        theirs, entries = {}, {}
        try:
            walk = process.second_handle_walk(type_map, cookie)
            if walk is None:
                theirs = None           # no second walk: the cross-check is counted as unavailable
            else:
                for item in walk:
                    if item is None:
                        bump("crosscheck_entry_unreadable")
                        continue
                    value, kind, body, token = item
                    theirs[value] = (kind, body)
                    entries[value] = token
        except Exception as error:
            emit({"kind": "crosscheck_error", "pid": pid, "error": error_text(error)})
            theirs = None               # a partial listing would read as a list of skips

        # The reader's own walk of the handle table, slot by slot (tpwaits/handletable.py), as far as the run's
        # limit allows.
        slots = _AtMost(walk_table(read, table_code), slots_left)
        found, notes, tally = inventory(slots, theirs, object_header, byte_at, type_map, cookie_number)
        slots_left -= slots.taken
        if slots.cut:
            # Cut part way: what was read of it is not kept, so no line claims a table that was not read whole
            # (and a second walk's handles beyond the cut are not taken for handles only it saw).
            table_not_read(pid, HANDLE_LIMIT_TEXT % HANDLE_SLOT_LIMIT)
            continue
        for note in notes:
            emit(dict(note, pid=pid))
        for item in found:
            body, kind = item["obj"], item["type"]
            record = {"kind": "handle", "pid": pid, "h": _hex(item["h"]), "type": kind, "obj": _hex(body),
                      "access": None if item["access"] is None else _hex(item["access"]), "source": item["source"]}
            if kind in NAMED_TYPES:
                agrees = theirs is not None and theirs.get(item["h"]) == (kind, body)
                name_found = source.object_name((body - object_header["Body"]) & mask,
                                                entries.get(item["h"]) if agrees else None)
                if name_found is not None:
                    record["name"] = name_found
            emit(record)
            object_type.setdefault(body, kind)
            if kind == PACKET_TYPE:
                packet_owners.setdefault(body, []).append((pid, item["h"]))
        bump("tables_read")
        for key, value in tally.items():
            bump(key, value)

    # The handle count, and whether it is complete: no unreadable page, program or table, no handle of
    # unknown type, no handle only the second walk saw, no disagreement between the two walks. A program
    # marked as ended (programs_ended, rule A109) is not among these: no handle table of it is read.
    totals["processes"] = len(processes)
    totals["complete"] = not any(totals.get(key) for key in (
        "pages_unreadable", "untyped", "tables_not_read", "processes_unreadable",
        "crosscheck_volatility_only", "crosscheck_differs"))
    emit(dict(totals, kind="inventory"))

    # ---- step 2: the wait list of every waitable object ------------------------------------------------
    timer_blocks = set()    # the wait blocks that sit on the wait list of a kernel timer object
    for body, kind in sorted(object_type.items()):
        if kind not in DISPATCHER_TYPES:
            continue
        blocks, signal, error = walk_wait_list(layer, body, header, block, mask)
        emit({"kind": "object", "obj": _hex(body), "type": kind, "signal_state": signal,
              "wait_list": blocks, "wait_list_error": error})
        if kind in tp_layouts.TIMER_TYPES:
            timer_blocks.update(int(item["block"], 16) for item in blocks or [])

    # ---- step 3: the bytes of every wait packet --------------------------------------------------------
    user_pointers = {}      # pid -> the program addresses its packets carry
    timer_places = {}       # pid -> those of them carried by a packet that waits on a kernel timer object
    for body in sorted(packet_owners):
        raw = None
        for length in PACKET_BYTES:
            raw = read_or_none(layer, body, length)
            if raw is not None:
                break
        if raw is not None and not any(raw):
            # All zeros. Keep only the zeros the capture shows were really read: a packet that was created
            # and never armed (seen in the lab, step 12: one in capture G2). They must reach at least the
            # shortest length the reader accepts for any packet; otherwise nothing is kept.
            shown = zeros_shown_read(layer, body, len(raw), object_header["Body"])
            raw = raw[:shown] if shown >= PACKET_BYTES[-1] else b""
        if not raw:
            # Not in the capture, or zeros that nothing shows were read (some capture tools write zeros
            # for pages they could not copy). Recorded as not read, with every program that holds it.
            emit({"kind": "packet_not_read", "obj": _hex(body),
                  "why": "not in the capture" if raw is None else "all zeros",
                  "owners": [{"pid": pid, "h": _hex(handle)} for pid, handle in packet_owners[body]]})
            continue
        emit({"kind": "packet", "obj": _hex(body), "body": raw.hex(), "read": len(raw)})
        on_timer = any(body <= address < body + len(raw) for address in timer_blocks)
        for offset in range(0, len(raw) - 7, 8):
            value = struct.unpack_from("<Q", raw, offset)[0]
            if USER_MIN <= value <= USER_MAX and value % 8 == 0:
                for pid, _ in packet_owners[body]:
                    user_pointers.setdefault(pid, set()).add(value)
                    if on_timer:
                        timer_places.setdefault(pid, set()).add(value)

    # ---- step 4: program memory around those addresses, and each program's memory regions --------------
    met_by_pid, files_by_pid, memory_by_pid = {}, {}, {}    # kept for the last step, which names functions
    code_of = source.code_reader()
    if code_of is None:
        emit({"kind": "reader_note", "note": "region protections were not read: no hint about which memory may hold code"})
    for pid in sorted(processes):
        process = processes[pid]
        user_layer = None

        def open_memory():
            """Open this program's memory once, when it is first needed."""
            nonlocal user_layer
            if user_layer is None:
                user_layer = process.memory()
            return user_layer

        pointers = sorted(user_pointers.get(pid, ()))
        behind_seen = set()                     # places already read for this program
        states_seen = set()                     # places already looked at for a saved processor state
        met = set()                             # every possible program address in the memory kept for it

        def look_for_states(argument, beyond, met=met, states_seen=states_seen):
            """A record's argument, and each address in the little memory kept behind it (where a helper of
            Windows keeps the program's own argument): is a saved processor state there? If so, one "state"
            line, and the address it would resume at joins the places to name."""
            for place in [argument] + sorted(pointers_in(beyond or b"")):
                if place in states_seen:
                    continue
                states_seen.add(place)
                found = saved_state(read_or_none(user_layer, place, STATE_SPAN))
                if found:
                    emit(dict(found, kind="state", pid=pid, addr=_hex(place)))
                    met.add(int(found["resume"], 16))
        if pointers:
            try:
                open_memory()
            except Exception as error:
                emit({"kind": "umem_error", "pid": pid, "error": error_text(error)})
        for pointer in pointers:
            start = max(USER_MIN, pointer - USER_WINDOW)
            if user_layer is None:
                emit({"kind": "window_not_read", "pid": pid, "addr": _hex(start),
                      "why": "the program's memory could not be opened"})
                continue
            data, holes = read_window(user_layer, start, pointer + USER_WINDOW)
            missing = sum(length for _, length in holes)
            if missing >= len(data) or not any(data):
                emit({"kind": "window_not_read", "pid": pid, "addr": _hex(start),
                      "why": "not in the capture" if missing >= len(data) else "all zeros"})
                continue
            emit({"kind": "umem", "pid": pid, "addr": _hex(start), "hex": data.hex(), "holes": holes})
            met |= pointers_in(data)
            # One step further: the place this record's context points at. A wait made with the older call
            # (RegisterWaitForSingleObject) keeps the function the program really registered there, behind
            # a helper of Windows (report._look_behind; lab order a7). A little of that memory is kept, under
            # a kind of its own, so that nothing the judge reads changes.
            for offset in CONTEXT_OFFSETS:
                at = pointer - start + offset
                if at + 8 > len(data):
                    continue
                behind = struct.unpack_from("<Q", data, at)[0]
                if not USER_MIN <= behind <= USER_MAX or behind in behind_seen:
                    continue
                behind_seen.add(behind)
                beyond = read_or_none(user_layer, behind, BEHIND_SPAN)
                if beyond and any(beyond):
                    emit({"kind": "behind", "pid": pid, "addr": _hex(behind), "hex": beyond.hex()})
                    met |= pointers_in(beyond)
                look_for_states(behind, beyond)

        # The timer queues. For each place a packet on a kernel timer object points at: the two root
        # pointers beside it, and from each root the heap below it.
        places = sorted(timer_places.get(pid, ())) if user_layer is not None else []
        timers_seen = set()
        for place in places:
            for shape in TIMER_SHAPES:
                roots = []
                for root_off, block_off in shape["roots"]:
                    raw = read_or_none(user_layer, place + root_off, 8)
                    roots.append((struct.unpack("<Q", raw)[0] if raw else None, block_off))
                # A queue with timers on it has both roots; one with none has neither. Anything else at
                # this place is not a queue's pair of roots.
                if not all(value is not None and USER_MIN <= value <= USER_MAX and value % 8 == 0 for value, _ in roots):
                    continue
                for root, block_off in roots:
                    members, account = walk_timer_heap(lambda address, length: read_or_none(user_layer, address, length),
                                                       root, block_off, shape["children_off"])
                    emit(dict(account, kind="timer_heap", pid=pid, place=_hex(place), block=_hex(block_off),
                              root=_hex(root - block_off), members=[[_hex(record), depth] for record, depth in members]))
                    # A walk whose rings do not agree is most likely no heap at all (a place that is not a
                    # queue, with two pointers beside it by chance). Its account is written in full, above;
                    # of its records only the first few are kept.
                    if account["rings_open"] or account["not_pointing_back"]:
                        members = members[:DOUBTFUL_KEEP]
                    for record, _depth in members:
                        if record in timers_seen:
                            continue
                        timers_seen.add(record)
                        data, holes = read_window(user_layer, record, record + shape["size"])
                        if sum(length for _, length in holes) >= len(data):
                            emit({"kind": "timer_not_read", "pid": pid, "addr": _hex(record), "why": "not in the capture"})
                            continue
                        emit({"kind": "timer", "pid": pid, "addr": _hex(record), "hex": data.hex(), "holes": holes})
                        met |= pointers_in(data)
                        # One step further, as for waits: what the record's context points at. A timer made
                        # with the older call keeps the function the program registered there.
                        behind = struct.unpack_from("<Q", data, shape["context_off"])[0]
                        if USER_MIN <= behind <= USER_MAX and behind not in behind_seen:
                            behind_seen.add(behind)
                            beyond = read_or_none(user_layer, behind, BEHIND_SPAN)
                            if beyond and any(beyond):
                                emit({"kind": "behind", "pid": pid, "addr": _hex(behind), "hex": beyond.hex()})
                                met |= pointers_in(beyond)
                            look_for_states(behind, beyond)

        try:
            regions = process.regions()
        except Exception as error:
            emit({"kind": "vad_error", "pid": pid, "error": error_text(error)})
            regions = []
        files = []                              # (start, end, file name) of this program's mapped files
        for region in regions:
            # One region that cannot be read must not lose the regions after it.
            try:
                start, end = region.start(), region.end()
                name = region.file_name()
                private = region.private()
            except Exception as error:
                emit({"kind": "vad_error", "pid": pid, "error": error_text(error)})
                continue
            code = None
            if code_of is not None:
                try:
                    code = code_of(region)
                except Exception:
                    code = None
            emit({"kind": "vad", "pid": pid, "start": _hex(start), "end": _hex(end),
                  "file": name, "private": private, "code": code})
            if name:
                files.append((start, end, name))
            # The first 64-bit ntdll.dll we meet gives the library's identity for the whole machine. It is read
            # through this program's memory, opened here if no window needed it (plan A18).
            if meta["ntdll"].get("state") != "read" and name and name.lower().endswith("\\system32\\ntdll.dll"):
                try:
                    meta["ntdll"] = process.module_identity(open_memory(), start)
                except Exception as error:
                    meta["ntdll"] = {"state": "not_read", "why": error_text(error)}

        # Kept for the last step, which names functions: what this program's kept memory may point at, the
        # files it maps, and its memory if it was opened.
        met_by_pid[pid], files_by_pid[pid], memory_by_pid[pid] = met, files, user_layer

    # ---- step 5: name the functions ---------------------------------------------------------------------
    # For every possible address met in a program's kept memory that leads into a mapped file: the exported
    # function that starts there, or the nearest one before it. A file mapped at the same place in several
    # programs is one file, and each place in it is named once.
    def memory_of(pid):
        """A program's memory, opened now if it was not needed before. None if it cannot be opened."""
        if memory_by_pid.get(pid) is None:
            try:
                memory_by_pid[pid] = processes[pid].memory()
            except Exception:
                memory_by_pid[pid] = False          # tried and failed: not tried again
        # Compared with False, not tested for truth: the contract asks nothing of a Memory's truth value, and
        # an open Memory that calls itself empty is still open.
        return None if memory_by_pid[pid] is False else memory_by_pid[pid]

    wanted, names, pointing, mapping = {}, {}, {}, {}       # by (file name, where it is mapped)
    for pid in sorted(files_by_pid):
        files = sorted(files_by_pid[pid])
        starts = [start for start, _, _ in files]
        for start, _, name in files:
            mapping.setdefault((name.lower(), start), []).append(pid)
        for value in met_by_pid[pid]:
            index = bisect.bisect_right(starts, value) - 1
            if index < 0 or value > files[index][1]:
                continue
            start, _, name = files[index]
            key = (name.lower(), start)
            wanted.setdefault(key, set()).add(value - start)
            names.setdefault(key, name)
            if pid not in pointing.setdefault(key, []):
                pointing[key].append(pid)
    for key in sorted(wanted):
        table, why, tried = None, "no program that maps it could be opened", 0
        for pid in pointing[key] + [other for other in mapping[key] if other not in pointing[key]]:
            layer = memory_of(pid) if tried < EXPORT_TRIES else None
            if layer is None:
                continue
            tried += 1

            def whole(address, length, layer=layer):
                data, holes = read_window(layer, address, address + length)
                return None if holes else data
            table, why = read_exports(whole, key[1])
            if table is not None or "not in the capture" not in why:
                break                                      # read, or a reason no other view can change
        if table is None:
            emit({"kind": "exports_not_read", "pid": pointing[key][0], "file": names[key], "base": _hex(key[1]),
                  "why": why, "tried": tried})
        elif not table:
            emit({"kind": "exports_none", "file": names[key], "base": _hex(key[1])})   # it offers no function by name
        else:
            for place in sorted(wanted[key]):
                exact, before = name_of(table, place)
                emit({"kind": "export", "file": names[key], "base": _hex(key[1]), "rva": _hex(place),
                      "exact": exact, "before": before})

    # The last line: how many lines of each kind were written. A facts file with lines missing is refused.
    records.append({"kind": "end", "records": dict(counts)})
    return records


# ---- judging the facts and writing the files ----------------------------------------------------------------

def judge_and_save(records, save_findings, save_facts=None):
    """Hand the facts to the judge and write both files: the one owner of this step for every way in (plan
    A24). Each way in names its own files and how to write them.

    records        the facts, as collect() returns them.
    save_findings  save_findings(findings) writes the findings file.
    save_facts     save_facts(records) writes the facts file, or None when it is not to be kept. It holds small
                   pieces of memory from every program, so it is kept only when asked for.
    Returns the findings. Raises FactsError when the judge refuses the facts: the facts file, if asked for,
    is then already written (it shows what was refused), and the findings file is not.
    """
    if save_facts is not None:
        save_facts(records)
    findings = tp_report.build(Facts(records=records))["findings"]
    save_findings(findings)
    return findings
