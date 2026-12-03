"""tpwaits.own.regions -- the memory regions of one program, read by the tool's own reader from the kernel's tree.

WHAT IT IS
    Windows keeps the memory regions of a program (its "virtual address descriptors", VADs) in a balanced
    binary tree whose root is in the program's kernel record (_EPROCESS.VadRoot). Each node of the tree is a
    region record. This module walks that tree and gives one OwnRegion per node: the region's first and last
    byte, whether it is private memory, the name of the file mapped in it, and (through code_reader) whether
    it may hold code. OwnRegion is the Region of tpwaits/source.py; the collection logic (tpwaits/collect.py,
    step 4) writes one vad line per region, or one vad_error line for a region that fails.

WHY IT EXISTS
    The tool reads captures without Volatility (design/OWN-READER.md, section 3 and slice S7). The facts of
    both readers are compared line by line, so this module must give the same regions, in the same order, as
    the plugin does through Volatility. Where that is not known from documentation, the choice is a named
    constant marked EXPECTED, and the lab round that tested it is named.

WHAT IS EXPECTED, NOT KNOWN
    Lab round L3 (order a28, 2026-11-30) held the region lines ("vad": start, end, file, code) of this module
    to the plugin's by position on the lab's 29 kept captures (Windows Server 2022 and 2025, core files of a
    paused machine): no line differed, but for a file name of length 0, which this module then wrote as an
    empty text and now gives as no name (that correction ran in the lab in round L4, orders a29 and a31:
    every kind of line the same on all 29). So on those captures the choices below gave the plugin's lines.
    The region lines of the two readers were also the same on two captures of test V11 (s19-2-b, Windows
    Server 2019, once a name ends at its first NUL; w10-S, Windows 10 22H2). On the one real capture, a
    running Windows 11 machine, only this reader ran, so nothing was compared there. Beyond these captures
    (other builds, desktop Windows, raw captures, a running machine) they are still EXPECTED, NOT KNOWN:
    - the order of the walk (WALK_ORDER): lab order a26, then round L3 (rules A11, A34);
    - which protection index may hold code (CODE_BY_PROTECTION): round L3 (rule A13), for the protections
      those captures hold;
    - how a file name's text is decoded (decode_unicode_string): round L3 (round L2 compared the kernel
      side and said nothing of regions), and for a NUL inside a name ONE line of test V11 (order a33, a
      capture of Windows Server 2019).

A CAPTURE MAY BE HOSTILE
    The machine's owner may have shaped the tree to make a reader loop for ever, use all memory or crash. So the
    tree is walked with a list of work, never by recursion; a pointer back to a node already met ends that
    branch; the walk stops at NODE_LIMIT nodes; every pointer is checked to be a kernel address before it is
    read. A record whose range cannot be a region (it ends before it starts, reaches outside the user half, or
    does not fit its place in the tree) is set aside, and so is a region that holds such a record found below
    it; see "a record that cannot be a region" below. Each of these leaves one failed region in the list (its
    start() raises NotInCapture with a plain text), so the facts carry one vad_error line that says what
    happened. A branch can still be lost with no such line (a pointer that leads to a true but wrong node, say);
    so, where the symbols name it, the list is held against the kernel's own count of the program's regions, and
    a list shorter than that count says it is not whole. Without the count such a loss stays silent. The text of file names is held to a NameBudget; past it a name is None, and the
    text is not even read (only a forged capture reaches it). A walk run alone has a budget of its own,
    NAME_BYTES_LIMIT. tpwaits/own/source.py instead hands every walk of a run one shared budget,
    REGION_NAME_BYTES_PER_RUN, which is then the only bound on names (one program may spend all of it), bounds
    the run's region records too (REGIONS_PER_RUN), and makes a name dropped for want of bytes visible.

EVERYTHING BY NAME
    Every place in a record comes from the kernel's symbol file by name (rule A7: the two lab builds lay the
    region records out differently). Only names that tpwaits/own/needs.py lists are asked for. What is built in
    is the width of a few plain members, which their public types fix (see the constants below).

SOURCES (public)
    Microsoft, "Memory Protection Constants" (the PAGE_ values); Microsoft, "UNICODE_STRING structure" (Length
    in bytes, a USHORT; Buffer); the kernel's public symbol files (the records, members and bit fields named
    here). Public write-ups of the Windows memory manager (for example the book "Windows Internals") describe
    the region tree as an AVL tree of _MMVAD_SHORT and _MMVAD records, and a region's protection as a 5-bit
    index into the kernel's table of PAGE_ values.
"""
import collections
import struct

from ..source import NotInCapture, Region
from .paging import KERNEL_HALF_START, USER_HALF_END, full_form

# ---- the widths of plain members ----------------------------------------------------------------------------
# The symbol reader gives offsets, not member widths. These widths are those of the members' public types in
# both lab kernels' symbol files: StartingVpn and EndingVpn are ULONG, their High parts UCHAR, a pointer on x64
# is 8 bytes, and UNICODE_STRING.Length is a USHORT (Microsoft's UNICODE_STRING documentation).
POINTER = struct.Struct("<Q")
PAGE_NUMBER_LOW = struct.Struct("<I")
PAGE_NUMBER_HIGH = struct.Struct("<B")
STRING_LENGTH = struct.Struct("<H")
# A name's text ends at its first NUL character (decode_unicode_string says why).
NUL = "\x00"

PAGE_SHIFT = 12                            # 4 KB pages: a page number times 4096 is the page's first byte
PAGE_LAST_BYTE = (1 << PAGE_SHIFT) - 1     # added to the last page's first byte: the region's last byte
ADDRESS_END = 1 << 64

# ---- the order of the walk (rules A11 and A34) ---------------------------------------------------------------
# The lab showed (order a25, round L0) that the plugin's facts do not list a program's regions by start
# address. These are the walks left as candidates. Each is a walk of the tree itself; nothing is sorted.
PARENT_LEFT_RIGHT = "parent then left then right"         # a node, then its whole left side, then its right
PARENT_RIGHT_LEFT = "parent then right then left"         # a node, then its whole right side, then its left
LEVEL_FROM_LEFT = "level by level from the left"          # the root, then each level from left to right
LEVEL_FROM_RIGHT = "level by level from the right"        # the root, then each level from right to left
ORDERS = (PARENT_LEFT_RIGHT, PARENT_RIGHT_LEFT, LEVEL_FROM_LEFT, LEVEL_FROM_RIGHT)

# EXPECTED, NOT KNOWN. Lab order a26 asks the kept facts which of ORDERS fits every program (lab/facts_survey.py,
# the line "vad order, programs it fits"), and round L3 held the own reader's lines to the plugin's by position:
# with this order, no region line differed on its 29 captures (see the module comment). Parent then left then
# right is also the plainest walk of a tree.
WALK_ORDER = PARENT_LEFT_RIGHT

# The most nodes one walk reads. A real program has up to a few thousand regions; the plugin has no limit. This
# is far above any real program (and so never cuts one), yet keeps a forged tree from using all memory: each
# region kept is a few hundred bytes, so the limit holds the regions of a walk to some tens of megabytes (the
# names behind them are held by NAME_BYTES_LIMIT). Reaching it is never silent: it gives one failed region at
# the end of the list.
# It bounds ONE program, not a whole capture: a forged capture can point every program at the same large tree.
# The whole capture is bounded by tpwaits/own/source.py, which walks every program (REGIONS_PER_RUN).
NODE_LIMIT = 200000

# The most bytes of file-name text one walk keeps (UTF-16 bytes, as Length counts them), when the walk is given
# no budget of its own (regions(), budget=None). The node limit alone does not bound the names: a forged capture
# can lead every region to one name of 65534 bytes, which at NODE_LIMIT regions is some gigabytes of text. A real
# program has a few thousand regions with names of a few hundred bytes, about a megabyte in all, so 64 MB never
# cuts a real one. Past it, file_name() gives None, which the contract allows for a name that could not be read.
# This is the one place where this reader may give a different answer from the plugin, and only on a forged
# capture. NOT USED when a budget is handed in: tpwaits/own/source.py hands every walk of a run one budget of
# REGION_NAME_BYTES_PER_RUN, and that is then the bound, for one program and for all of them together.
NAME_BYTES_LIMIT = 64 * 1024 * 1024

# ---- a record that cannot be a region, and the kernel's own count -----------------------------------------
# Until this check the walk listed whatever bytes a pointer led to as a region. On a capture of a RUNNING
# Windows 11 machine (the first real one the reader read) the tree changed while memory was copied, so some
# pointers led to bytes that were no region record: one "region" was far longer than the whole user half (128
# terabytes) and held many true regions of the program; the judge took it for them and raised false "function
# in no file" signals. Two checks now keep such a list from passing for whole:
# - The tree is a search tree of ranges that do not overlap, in the user half: everything under a region's left
#   pointer lies below its start, everything under its right pointer above its end. So each node's place gives
#   it bounds, carried down the walk. A record that ends before it starts, reaches outside the user half, or
#   does not lie inside the bounds of its place is set aside: it is not listed and its children are not
#   followed (they were found through bytes that are not a region, so nothing says they are regions), and one
#   failed region says so. A damaged record can also be too large and yet fit its place (a root just under 128
#   terabytes, say); then the true regions below it lie INSIDE it and are the ones that do not fit. So a region
#   that wholly holds a record found below it, which crossed a bound that region set, is set aside too
#   (HOLDS_TEXT), in its own place in the list. A healthy tree always meets these bounds, so its lines are as
#   before.
# - The program's record counts its regions (_EPROCESS.VadCount, in the symbol files of both lab kernels,
#   Windows Server 2022 build 20348 and Server 2025 build 26100). A walk that lists fewer ends with one failed
#   region that says so. The count is OPTIONAL: a symbol file without it, a count not in the capture, or an
#   absurd count (above NODE_LIMIT) adds nothing. A count below what was listed adds nothing either: on a
#   running machine it can move a little while memory is copied, and only a list with regions missing misleads.
#   A failed region makes the judge answer "not read" for an address in no listed region of that program, so
#   such an address raises no "function in no file" signal (tpwaits/facts.py, region_errors).
# Both are tested on made-up data (tests/test_own_regions.py). The lab has since read that capture and its own
# kept captures with them (USING.md, the table at the end: "The own reader on a capture of a running machine").
SET_ASIDE_TEXT = ("the region record at 0x%x spans 0x%x to 0x%x, which %s; it is set aside as damaged and the "
                  "regions below it are not listed")
HOLDS_TEXT = ("the region record at 0x%x spans 0x%x to 0x%x, which holds the region record at 0x%x found below it "
              "in the tree; it is set aside as damaged")
NOT_WHOLE_TEXT = "the kernel counts %d regions for this program and the walk listed %d; the list is not whole"
# The count is 8 bytes (a ULONGLONG) in both lab kernels' symbol files: the next member starts 8 bytes on.
COUNT = struct.Struct("<Q")

# What a failed region stands for (OwnRegion.failure_kind), so a caller can count each kind without reading
# its text. None is a region that was read.
NOT_READ = "not read"                   # the record the tree leads to is not in the capture
BROKEN_LINK = "broken link"             # a pointer that is not a kernel address, or leads to a node met before
SET_ASIDE = "set aside"                 # a record that cannot be a region (see above)
NOT_WHOLE = "not whole"                 # the walk listed fewer regions than the kernel counts
AT_LIMIT = "at limit"                   # the walk stopped at its limit of records

# ---- may a region hold code (rule A13) -----------------------------------------------------------------------
# A region's protection is kept as a small index (the 5-bit field _MMVAD_SHORT.u.VadFlags.Protection). Public
# write-ups of the memory manager describe it so: the low three bits name the access, 0 none, 1 read, 2 execute,
# 3 execute and read, 4 read and write, 5 write copy, 6 execute, read and write, 7 execute and write copy (the
# PAGE_ values of Microsoft's "Memory Protection Constants"); the two bits above add no-cache (8), guard (16)
# or write-combine (24), and with no access bits (0, 8, 16, 24) the index means no access. Microsoft's own
# documentation gives the PAGE_ values but not this index, so the table is EXPECTED, NOT KNOWN. Round L3
# compared it with the plugin's "code" answer region by region on its 29 captures, and no region differed; an
# index none of those regions held was not tested.
# The plugin calls a region "code" when its protection's name holds EXECUTE (tpwaits_plugin.py, code_reader).
# This table gives that same answer for every index, as far as the public description tells which index is
# which protection: True exactly where the low three bits are 2, 3, 6 or 7.
CODE_BY_PROTECTION = (
    # none   read   exec   exec+r rw     wcopy  exec+rw exec+wcopy
    False, False, True, True, False, False, True, True,      # 0-7    plain
    False, False, True, True, False, False, True, True,      # 8-15   no-cache (8: no access)
    False, False, True, True, False, False, True, True,      # 16-23  guard (16: no access)
    False, False, True, True, False, False, True, True,      # 24-31  write-combine (24: no access)
)


def regions(kernel, eprocess, order=WALK_ORDER, limit=NODE_LIMIT, name_bytes=NAME_BYTES_LIMIT, budget=None):
    """The memory regions of one program, as a list of OwnRegion, in the order of the walk. Nothing is sorted.

    kernel      anything with .space (kernel memory: read(address, length) as tpwaits/source.py's Memory,
                raising NotInCapture) and .symbols (the kernel's symbols: structure, bitfield, as
                tpwaits/own/pdb.Symbols)
    eprocess    the address of the program's kernel record (_EPROCESS), in its full or its 48-bit form
    order       one of ORDERS; WALK_ORDER unless a test or a lab round asks for another
    limit       the most nodes read; NODE_LIMIT unless a test asks for a small one
    name_bytes  the most bytes of name text the regions of this walk give, all file_name() calls together;
                NAME_BYTES_LIMIT unless a test asks for a small one. Each call that gives a name spends its
                length, so a second call on the same region spends it again.
    budget      a NameBudget to spend from instead, shared with other walks (name_bytes is then not used);
                None for a budget of this walk's own

    A program with no tree (a null root) gives [], or one failed region when the kernel counts regions for it.
    A node that cannot be read, a pointer that is not a kernel address, a pointer back to a node already met, a
    record that cannot be a region (set aside, see SET_ASIDE_TEXT), and the limit reached each give one
    OwnRegion whose start(), end() and private() raise NotInCapture with a plain text, at the place in the list
    where that node would have been; the walk goes on with what can still be reached. A walk that did not stop
    at its limit and listed fewer regions than the kernel counts ends with one more (NOT_WHOLE_TEXT).
    Raises NotInCapture, with a plain text, when the program's record is not at a kernel address or the root
    pointer cannot be read: the program then has one vad_error line and no regions. Raises ValueError for an
    order that is not named, and for symbols whose layout cannot be read safely (see _Layout); KeyError when the
    symbols lack a name (needs.check() is meant to have stopped the run before that)."""
    if order not in ORDERS:
        raise ValueError("%r is not a named order of the region walk; the named ones are %s"
                         % (order, ", ".join(ORDERS)))
    layout = _Layout(kernel.symbols)
    space = kernel.space
    program = full_form(eprocess)
    if program is None or not _kernel_address(program):
        raise NotInCapture("the program's record at 0x%x is not a kernel address, so its region tree is not read"
                           % eprocess)
    try:
        root = _pointer(space, program + layout.root_at)
    except NotInCapture:
        raise NotInCapture("the root of the region tree of the program at 0x%x is not in the capture"
                           % eprocess) from None
    found = [] if root == 0 else _walk(space, layout, root, order, limit,
                                       NameBudget(name_bytes) if budget is None else budget)
    # A walk stopped at its limit already says its list is not whole, and its last entry must stay that one
    # (tpwaits/own/source.py replaces it when the run's limit, not the walk's, was the cause).
    if not (found and found[-1].failure_kind() == AT_LIMIT):
        counted = _kernel_count(space, layout, program)
        listed = sum(1 for region in found if region.failure_kind() is None)
        # A record the tree leads to that is not in the capture is a region the kernel counts, and its own failed
        # region already names it, so it counts as met. Without this a healthy tree with one LEAF's page missing
        # would say so twice, and the plugin (which has no count) writes one line for it. A missing record with
        # regions below it still leaves the list short, and that is said too: one line more than the plugin
        # writes, true, and the judge's answer is the same (the program already has a vad_error line).
        met = listed + sum(1 for region in found if region.failure_kind() == NOT_READ)
        if counted is not None and counted > met:
            found.append(_failed(layout, NOT_WHOLE_TEXT % (counted, listed), NOT_WHOLE))
    return found


def _walk(space, layout, root, order, limit, budget):
    """The walk of regions() from the node `root` (not 0): the list of regions and failed regions."""
    # One list of work serves all four orders: a node's children are taken from its end for a walk that goes
    # down a whole side first (a stack), from its front for a walk level by level (a queue). Each entry carries
    # the bounds of its place in the tree: the first and last byte a region there may hold. The root's are the
    # user half. With each bound goes the place in `found` of the region that set it (None for the user half's),
    # so a region that turns out to hold a record found below it can be set aside too (see _holds).
    down_first = order in (PARENT_LEFT_RIGHT, PARENT_RIGHT_LEFT)
    left_first = order in (PARENT_LEFT_RIGHT, LEVEL_FROM_LEFT)
    work, seen, found = collections.deque([(root, 0, USER_HALF_END - 1, None, None)]), set(), []
    while work:
        if len(found) >= limit:
            found.append(_failed(layout, "the region walk stopped at its limit of %d records; the rest of the "
                                         "tree is not listed" % limit, AT_LIMIT))
            break
        node, low, high, low_by, high_by = work.pop() if down_first else work.popleft()
        if not _kernel_address(node):
            found.append(_failed(layout, "a pointer in the region tree, 0x%x, is not a kernel address; that "
                                         "branch is not followed" % node, BROKEN_LINK))
            continue
        if node in seen:
            # In a tree each node has one parent. A node met again is a loop, which would walk for ever, or a
            # node shared by two parents; from here the two cannot be told apart, so the text names both.
            found.append(_failed(layout, "a pointer in the region tree leads to the node at 0x%x, already "
                                         "listed (a loop or a shared node); that branch is not followed" % node,
                                 BROKEN_LINK))
            continue
        seen.add(node)
        vad = node - layout.node_in_short
        try:
            record = space.read(vad, layout.short_size)
        except NotInCapture:
            # The children's pointers are in the node itself, so a node that cannot be read hides everything
            # below it. It keeps its place in the list as one failed region.
            found.append(_failed(layout, "the region record at 0x%x is not in the capture; the regions below "
                                         "it are not listed" % vad, NOT_READ))
            continue
        region = OwnRegion(space, layout, vad, record, budget)
        start, end = region.start(), region.end()
        why = _cannot_be_a_region(start, end, low, high)
        if why:
            # The bound this record crossed was set by a region above it. When the record lies wholly inside
            # that region, the two cannot both be regions, and the one that holds the other is the one too
            # large: the damage seen on a running machine is a record far too large over true ones. It is set
            # aside as well, so it is not left as the only line that holds the addresses below it. (When a
            # small damaged record happens to fall inside a true region, the true one is lost too; that leaves
            # its addresses "not read", which raises no signal, never a false answer.)
            for by in ((low_by,) if start < low else ()) + ((high_by,) if end > high else ()):
                _set_aside_if_it_holds(found, by, layout, vad, start, end)
            found.append(_failed(layout, SET_ASIDE_TEXT % (vad, start, end, why), SET_ASIDE))
            # A record set aside was not listed and its children were not followed, so it is not "met": a
            # damaged pointer may have led here from the wrong parent, and the walk may still come to this
            # record at its true place, where it is listed. It cannot make the walk loop: nothing below a
            # record set aside is followed, and every visit adds one entry towards the walk's limit.
            seen.discard(node)
            continue
        here = len(found)
        found.append(region)
        left = POINTER.unpack_from(record, layout.left_at)[0]
        right = POINTER.unpack_from(record, layout.right_at)[0]
        # Everything on the left lies below this region's start, everything on the right above its end. A
        # region at the very start (or end) of its bounds leaves an empty range (low above high) to that side,
        # which no child can meet.
        sides = ((left, low, start - 1, low_by, here), (right, end + 1, high, here, high_by))
        first, second = sides if left_first else sides[::-1]
        # A stack gives back last what went in first, so the side to visit first goes in last.
        children = (second, first) if down_first else (first, second)
        work.extend(child for child in children if child[0] != 0)
    return found


def _cannot_be_a_region(start, end, low, high):
    """Why a record whose first byte is `start` and last byte `end` cannot be a region at a place in the tree
    whose bounds are `low` to `high`, in a few words; "" when it can be one."""
    if end < start:
        return "ends before it starts"
    if end >= USER_HALF_END:
        # start is a page number times 4096, so it is never below 0; end is at least start here.
        return "reaches outside the user half of the address space"
    if low > high:
        # Left of a region that starts at 0, or right of one that ends at the user half's end: a range from
        # low to high would print as one that runs backwards.
        return "lies where its place in the tree leaves no room for a region"
    if start < low or end > high:
        return "lies outside 0x%x to 0x%x, the range its place in the tree allows" % (low, high)
    return ""


def _set_aside_if_it_holds(found, place, layout, vad, start, end):
    """Replace the region at `place` in `found` (None: no region) by a failed region when it holds the range
    `start` to `end` of the record at `vad`, found below it in the tree. A region already set aside is left."""
    if place is None or found[place].failure_kind() is not None:
        return
    holder = found[place]
    if holder.start() <= start and end <= holder.end():
        found[place] = _failed(layout, HOLDS_TEXT % (holder._vad, holder.start(), holder.end(), vad), SET_ASIDE)


def _kernel_count(space, layout, program):
    """The kernel's count of the program's regions (_EPROCESS.VadCount), or None when the symbols do not name
    it, the capture does not hold it, or it is absurd (above NODE_LIMIT, which no real program reaches): an
    optional check is never a reason to say more than the capture shows."""
    if layout.count_at is None:
        return None
    try:
        (counted,) = COUNT.unpack(space.read(program + layout.count_at, COUNT.size))
    except NotInCapture:
        return None
    return counted if counted <= NODE_LIMIT else None


def code_reader(kernel):
    """A function OwnRegion -> bool: may this region hold code, from its protection index and CODE_BY_PROTECTION.

    kernel is what regions() takes; only its .symbols are used, for the place of the protection bit field.
    The function raises ValueError for an index the table does not hold (a wider field on another build), and
    NotInCapture for a failed region; the collection logic then writes null for that region's answer. Raises
    KeyError now when the symbols lack the bit field, and ValueError now, in plain words, when the symbols put
    the bit field past the end of the short record: that layout would fail every region, so it is refused once."""
    place = kernel.symbols.bitfield("_MMVAD_SHORT", "u.VadFlags.Protection")
    byte, bit, length = place
    _fits_short(kernel.symbols.structure("_MMVAD_SHORT")[0], "u.VadFlags.Protection", byte,
                (bit + length + 7) // 8)

    def may_hold_code(region):
        index = region.bits(place)
        if index >= len(CODE_BY_PROTECTION):
            raise ValueError("protection index %d is not in the table of %d values" % (index,
                                                                                    len(CODE_BY_PROTECTION)))
        return CODE_BY_PROTECTION[index]
    return may_hold_code


class OwnRegion(Region):
    """One region record, as regions() read it. Each method is tpwaits/source.py's Region.

    The short record (_MMVAD_SHORT) is read once, by regions(); start, end, private and the protection come
    from those bytes. The file name is read only when asked for. A failed region (see regions()) holds the text
    of its failure instead of a record."""

    __slots__ = ("_space", "_layout", "_vad", "_record", "_budget", "_failure", "_kind")

    def __init__(self, space, layout, vad, record, budget, failure=None, kind=None):
        self._space, self._layout, self._vad, self._record = space, layout, vad, record
        self._budget, self._failure, self._kind = budget, failure, kind

    def failure_kind(self):
        """None for a region that was read; for a failed region what it stands for: NOT_READ, BROKEN_LINK,
        SET_ASIDE, NOT_WHOLE or AT_LIMIT."""
        return self._kind

    def start(self):
        """The region's first byte: its first page number (StartingVpn, with StartingVpnHigh as the bits above
        32) times 4096. Raises NotInCapture for a failed region.

        start() and end() give the record as it stands. A record whose range cannot be a region's is never
        listed: regions() sets it aside (see SET_ASIDE_TEXT). For the regions listed, EXPECTED to match the
        plugin, which reports a record's own start and end; round L3 compared the two region by region on its
        29 captures, and none differed."""
        return self._page("start") << PAGE_SHIFT

    def end(self):
        """The region's LAST byte: its last page number (EndingVpn with EndingVpnHigh) times 4096, plus 4095.
        Raises NotInCapture for a failed region."""
        return (self._page("end") << PAGE_SHIFT) + PAGE_LAST_BYTE

    def private(self):
        """True when the region is private memory (the bit u.VadFlags.PrivateMemory). Raises NotInCapture for a
        failed region."""
        return self.bits(self._layout.private) == 1

    def file_name(self):
        """The name of the file mapped in the region, as text, or None. Never raises for anything the capture
        holds.

        None for a failed region, for a private region (read nothing: rule A7, below), whenever a step of the
        way cannot be read, is null, or is not a kernel address, and once the walk's name budget is spent (see
        NAME_BYTES_LIMIT). The way is the long record's Subsection,
        then the subsection's ControlArea, then the control area's FilePointer (its reference count masked off),
        then the file object's FileName."""
        if self._failure is not None:
            return None
        # Rule A7: private memory is held in the short record, which has no file part. Its Subsection would lie
        # past the record's end, in whatever the kernel keeps there, so it is never read.
        if self.private():
            return None
        layout, space = self._layout, self._space
        try:
            subsection = _pointer(space, self._vad + layout.subsection_at)
            if not _kernel_address(subsection):
                return None
            control_area = _pointer(space, subsection + layout.control_area_at)
            if not _kernel_address(control_area):
                return None
            # FilePointer is a reference-counted pointer (_EX_FAST_REF): its lowest bits count references and
            # are no part of the address.
            file_object = _pointer(space, control_area + layout.file_pointer_at) & layout.address_mask
            if not _kernel_address(file_object):
                return None
            return decode_unicode_string(space, file_object + layout.file_name_at, layout, self._budget)
        except NotInCapture:
            return None

    def bits(self, place):
        """The value of a bit field of the short record. place is (byte offset, lowest bit, length in bits),
        as Symbols.bitfield gives it. Raises NotInCapture for a failed region, ValueError for a place outside
        the record."""
        record = self._read()
        byte, bit, length = place
        width = (bit + length + 7) // 8
        if byte + width > len(record):
            raise ValueError("the bit field at byte %d, bits %d to %d, lies outside the %d-byte region record"
                             % (byte, bit, bit + length - 1, len(record)))
        return (int.from_bytes(record[byte:byte + width], "little") >> bit) & ((1 << length) - 1)

    def _page(self, which):
        """The first ("start") or last ("end") page number: the low 32 bits and the High byte above them."""
        record = self._read()
        low_at, high_at = self._layout.pages[which]
        return (PAGE_NUMBER_HIGH.unpack_from(record, high_at)[0] << 32) \
            | PAGE_NUMBER_LOW.unpack_from(record, low_at)[0]

    def _read(self):
        if self._failure is not None:
            raise NotInCapture(self._failure)
        return self._record


def decode_unicode_string(space, address, layout, budget):
    """The text of the UNICODE_STRING at `address`, or None. Raises NotInCapture when it cannot be read.

    budget is the walk's NameBudget of name bytes: a text that does not fit in what is left gives None and is
    not read (so a spent budget bounds the work, not only what is kept), and is counted as refused; a text
    that fits and has been read spends its Length. A text that cannot be read spends nothing.

    Each choice below is EXPECTED to give the plugin's text. Round L3 counted every difference in the region
    lines on its 29 captures, and the only one was a length of 0 (below). Test V11 (order a33) met one more,
    a NUL inside a name (last point below).
    - The length: Length counts bytes, not characters, and is a USHORT, so a name is at most 65535 bytes. That
      is the only limit: a longer name cannot be stored, and a shorter limit would cut real names.
    - Length 0 gives None, "no name": an empty name names no file. The lab saw it so (order a28, Part 0,
      2026-11-30): on two real captures the plugin wrote null for such regions where this reader wrote "",
      and that was the only difference in the first differing line of that kind. (The decoder of object and
      type names, tpwaits/own/objects.py, keeps "" for Length 0: a different rule, for different names.)
    - An odd length gives None: UTF-16 text is whole 2-byte units, so an odd length is a damaged record, and
      cutting or padding it would be a guess.
    - A Buffer that is null or not a kernel address gives None: a file object's name is kept in kernel memory.
    - Bad UTF-16 (a surrogate without its pair; Windows file names may hold one) is kept, each bad unit as
      U+FFFD, so the rest of the name still reads. Characters outside the basic plane are decoded whole.
    - EXPECTED: the text ends at its first NUL character (a whole UTF-16 unit of 0), whatever Length says.
      ONE case was seen (order a33, Windows Server 2019, blind run s19-2-b, 2026-12-01): a region of the
      System process whose name is 4 characters by its Length, the 2nd and 3rd a NUL; the plugin wrote the
      1st character only, and this reader, which then kept all that Length counts, wrote all four. It was
      the one line of the facts that differed between the readers on that capture, and on that line the cut
      gives the plugin's text. A NUL at another place was not seen, and how the plugin finds the end of a
      name is not known here. What file, if any, such a name names is not known either: Microsoft's rules
      for file names do not allow the value zero in one ("Naming Files, Paths, and Namespaces"); whether a
      kernel file object's name can hold one all the same is not known here. What follows the NUL is not
      in the facts, and nothing in them says that a name was cut. All of Length is still read, and spent of
      the budget, before the NUL can be seen.
    - A text that starts with a NUL is therefore empty and gives None, as a length of 0 does (but its
      Length is spent, where a length of 0 spends nothing). Not seen in the lab: what the plugin writes
      for it is not known. The judge reads such a region as one for which no file name was obtained
      ("mapped_no_file_name"), so a callback inside it can carry the signal for a function in no file."""
    length = STRING_LENGTH.unpack_from(space.read(address + layout.length_at, STRING_LENGTH.size))[0]
    if length == 0:
        return None
    if length % 2:
        return None
    buffer = _pointer(space, address + layout.buffer_at)
    if not _kernel_address(buffer):
        return None
    if not budget.fits(length):
        return None
    data = space.read(buffer, length)
    budget.spend(length)
    text = data.decode("utf-16-le", errors="replace")
    return text.split(NUL, 1)[0] or None


class NameBudget:
    """The bytes of name text that walks may still give. regions() makes one per walk (NAME_BYTES_LIMIT) unless
    it is handed one; tpwaits/own/source.py hands every walk of a run the same one, to bound a whole capture.

    left     bytes still to be given
    refused  how many names were refused for want of bytes, so a caller can say that names were dropped"""

    __slots__ = ("left", "refused")

    def __init__(self, total):
        self.left = total
        self.refused = 0

    def fits(self, count):
        """Whether `count` bytes are left. A refusal is counted. Asked before a text is read, so that a text the
        budget would refuse is never read."""
        if count > self.left:
            self.refused += 1
            return False
        return True

    def spend(self, count):
        """Take `count` bytes, which fits(count) has just allowed. Raises ValueError when they are not left: a
        caller's mistake, never the capture's."""
        if count > self.left:
            raise ValueError("%d bytes of name text asked for, %d left" % (count, self.left))
        self.left -= count


class _Layout:
    """The places this module reads, all from the symbols by name, worked out once per walk.

    Raises ValueError, in plain words, when a place of the short record lies past its end (it is read as one
    block, so a field past it would read the wrong bytes), or when the reference count of _EX_FAST_REF is not
    in its lowest bits (the address would then not be what masking leaves)."""

    def __init__(self, symbols):
        _, process = symbols.structure("_EPROCESS")
        _, tree = symbols.structure("_RTL_AVL_TREE")
        self.root_at = process("VadRoot") + tree("Root")
        # OPTIONAL (tpwaits/own/needs.py, OPTIONAL): the kernel's count of the program's regions. A symbol file
        # without it only loses the check that the list is whole (see _kernel_count).
        try:
            self.count_at = process("VadCount")
        except KeyError:
            self.count_at = None

        self.short_size, short = symbols.structure("_MMVAD_SHORT")
        _, node = symbols.structure("_RTL_BALANCED_NODE")
        # The tree's pointers lead to the node member inside a region record, not to the record's start.
        self.node_in_short = short("VadNode")
        self.left_at = self.node_in_short + node("Left")
        self.right_at = self.node_in_short + node("Right")
        self.pages = {"start": (short("StartingVpn"), short("StartingVpnHigh")),
                      "end": (short("EndingVpn"), short("EndingVpnHigh"))}
        self.private = symbols.bitfield("_MMVAD_SHORT", "u.VadFlags.PrivateMemory")
        self._fits("VadNode.Left", self.left_at, POINTER.size)
        self._fits("VadNode.Right", self.right_at, POINTER.size)
        for which, name in (("start", "StartingVpn"), ("end", "EndingVpn")):
            low_at, high_at = self.pages[which]
            self._fits(name, low_at, PAGE_NUMBER_LOW.size)
            self._fits(name + "High", high_at, PAGE_NUMBER_HIGH.size)
        byte, bit, length = self.private
        self._fits("u.VadFlags.PrivateMemory", byte, (bit + length + 7) // 8)

        # The long record (_MMVAD) holds the short one as its member Core; a region's address is its short
        # record's, so the long record's members are found from there.
        _, long_record = symbols.structure("_MMVAD")
        self.subsection_at = long_record("Subsection") - long_record("Core")
        _, subsection = symbols.structure("_SUBSECTION")
        self.control_area_at = subsection("ControlArea")
        _, control_area = symbols.structure("_CONTROL_AREA")
        self.file_pointer_at = control_area("FilePointer")
        _, file_object = symbols.structure("_FILE_OBJECT")
        self.file_name_at = file_object("FileName")
        _, string = symbols.structure("_UNICODE_STRING")
        self.length_at, self.buffer_at = string("Length"), string("Buffer")

        count = symbols.bitfield("_EX_FAST_REF", "RefCnt")
        if count[:2] != (0, 0):
            raise ValueError("the symbols put _EX_FAST_REF.RefCnt at byte %d, bit %d; this reader masks the "
                             "count off the lowest bits of the pointer, so it does not walk this layout"
                             % count[:2])
        self.address_mask = (ADDRESS_END - 1) ^ ((1 << count[2]) - 1)

    def _fits(self, member, offset, width):
        _fits_short(self.short_size, member, offset, width)


def _fits_short(short_size, member, offset, width):
    """Raise ValueError, in plain words, when `width` bytes at `offset` pass the end of the short record."""
    if offset + width > short_size:
        raise ValueError("the symbols put _MMVAD_SHORT.%s at bytes %d to %d, past the record's %d bytes"
                         % (member, offset, offset + width - 1, short_size))


def _failed(layout, text, kind):
    """A region that could not be read: its start, end and private flag raise NotInCapture(text); its
    failure_kind() is `kind`."""
    return OwnRegion(None, layout, None, None, None, failure=text, kind=kind)


def _pointer(space, address):
    """The 8-byte pointer at a kernel address. Raises NotInCapture when it is not in the capture."""
    return POINTER.unpack(space.read(address, POINTER.size))[0]


def _kernel_address(value):
    """True for an address in the kernel half, in its full 64-bit form (as pointers are stored in memory)."""
    return KERNEL_HALF_START <= value < ADDRESS_END
