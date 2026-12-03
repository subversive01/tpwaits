"""tpwaits.own.paging -- one x64 address space over a capture's physical memory: four-level paging.

WHAT IT IS
    AddressSpace turns a virtual address into a physical one by walking the page tables in the capture, the
    way an x64 processor does with four-level paging (4 KB, 2 MB and 1 GB pages), and reads the bytes there.
    It is the Memory of tpwaits/source.py for the own reader: the kernel's view and each program's view are
    each one AddressSpace, with their own page-table base.

WHY IT EXISTS
    The tool reads captures without Volatility (design/OWN-READER.md). This module is the single owner of two
    rules, so that no other module makes them its own way:
    - which pages count as readable: the page policy (PagePolicy). Kernel memory and program memory each
      have a named policy (KERNEL_POLICY, PROGRAM_POLICY), each picked by a lab round from what real
      captures show (design/OWN-READER.md, section 9, A5): L2 picked the kernel's, L3 the programs' (both
      WITH_TRANSITION);
    - the forms of an address: the collection logic passes kernel addresses in a 48-bit form (address &
      MASK48). Such an address with bit 47 set is made whole here (full_form) and nowhere else.

WHAT IS READ, AND WHAT IS NEVER READ
    A read is whole or it fails with NotInCapture. Memory that is not in the capture is never returned as
    zeros. A page is read when its entry is valid (Present), at any level. When the last-level entry is not
    valid, Windows keeps one of these in it (public kernel symbols: _MMPTE_TRANSITION, _MMPTE_PROTOTYPE,
    _MMPTE_SOFTWARE):
    - transition: the page is still in memory, at the frame the entry names. Read only when the policy
      allows transition pages;
    - prototype: the entry points at a shared "prototype" entry in kernel memory, which is read and decoded
      in turn. Followed only when the policy allows prototype pages, and only one step deep;
    - prototype with the special address PROTO_ADDRESS_LOOK_AT_REGION: Windows says "look at the region
      record (VAD) for this page". An address space has no region records, so such a page is NEVER read;
    - anything else (demand zero, the paging file, nothing at all): not in the capture. A demand-zero page
      would read as zeros in a live system, but the capture does not hold it, so it is not read.
    Only the last level is read this way: an upper-level entry that is not valid ends the walk.

WHAT IS NOT CHECKED
    - Four-level paging only. A capture taken with five-level paging on (CR4.LA57) is walked wrongly and
      nothing here can tell; the caller that picks the page-table base must check CR4 first.
    - The processor's reserved bits are not checked. Where hardware would fault (PS set in a PML4 entry,
      nonzero bits between the PAT bit and the page size in a large-page entry), this walk reads on: PS is
      ignored in a PML4 entry and the low frame bits of a large page are masked off. Windows does not write
      such entries, so this matters only for a damaged or forged capture.

SOURCES
    Intel 64 and IA-32 Architectures Software Developer's Manual, Vol. 3A, section 4.5 (4-level paging): the
    table layout, Present (bit 0), PS (bit 7), the frame, canonical addresses, and the PAT bit (bit 12) of a
    large-page entry. Windows' own bits: the public kernel symbol files (_MMPTE_HARDWARE, _MMPTE_TRANSITION,
    _MMPTE_PROTOTYPE); DEFAULT_BITS are the positions both lab kernels' symbol files give, and
    PteBits.from_symbols() takes them from a symbol file where it has them (section 9, A6).
"""
import collections
import dataclasses
import struct

from ..source import Memory, NotInCapture

# ---- the shape of x64 four-level paging (Intel SDM Vol. 3A, 4.5) ---------------------------------------

PAGE_SHIFT = 12
PAGE_4K = 1 << PAGE_SHIFT
PAGE_2M = 1 << 21
PAGE_1G = 1 << 30
# The shift of the table index in a virtual address, level by level from the top table (PML4, PDPT, PD, PT).
LEVEL_SHIFTS = (39, 30, 21, PAGE_SHIFT)
# The levels whose entry may map a large page when its PS bit is set: a PDPT entry (1 GB), a PD entry (2 MB).
# PS in a PML4 entry is reserved, so a PML4 entry always points at a table.
LARGE_PAGE_SHIFTS = (30, 21)
INDEX_MASK = 0x1FF                 # 9 bits of table index: 512 entries per table
ENTRY = struct.Struct("<Q")        # one entry: 8 bytes, little-endian
ENTRY_BITS = 64
TABLE_SIZE = PAGE_4K
# The page-table base (CR3) is bits 12-51; the low 12 bits are flags or the PCID.
CR3_ADDRESS_MASK = 0x000FFFFFFFFFF000

# ---- the forms of an address ---------------------------------------------------------------------------

ADDRESS_BITS = 48
MASK48 = (1 << ADDRESS_BITS) - 1
SIGN_BIT = 1 << (ADDRESS_BITS - 1)          # bit 47: set for the kernel half
HIGH_BITS = ((1 << ENTRY_BITS) - 1) ^ MASK48
USER_HALF_END = SIGN_BIT                    # the first address past the user half
KERNEL_HALF_START = HIGH_BITS | SIGN_BIT    # 0xFFFF800000000000
ADDRESS_SPACE_END = 1 << ENTRY_BITS

# ---- Windows' prototype entries ------------------------------------------------------------------------

# A prototype entry whose address part holds this value points at no prototype entry: Windows reads it as
# "look at the region record (VAD)". The value is the one design/OWN-READER-MAPS.md records in its map of
# the public file formats (paging, state (b): ProtoAddress all ones). No single public page that states it
# could be cited here, so the lab rounds must confirm it. Whatever its source, such an entry is never read
# here (section 9, A6): taking the value as an address would read an unrelated page.
PROTO_ADDRESS_LOOK_AT_REGION = 0xFFFFFFFF0000


@dataclasses.dataclass(frozen=True)
class PagePolicy:
    """Which last-level entries that are not valid are still read: transition entries (the page is in memory
    on a standby or modified list) and prototype entries (followed one step to the shared entry). A valid
    page is always read."""
    transition: bool
    prototype: bool


VALID_ONLY = PagePolicy(transition=False, prototype=False)
WITH_TRANSITION = PagePolicy(transition=True, prototype=False)
WITH_TRANSITION_AND_PROTOTYPE = PagePolicy(transition=True, prototype=True)

# The policy for kernel memory, chosen by lab round L2 (order a27, 2026-11-30; section 9, A5). What the lab
# saw on real captures of both builds: under VALID_ONLY the own reader could not read some pages of handle
# tables (7 on one capture, so about 600 handles, 450 objects and 12 packets fewer than the Volatility plugin
# listed) nor the names of two or three object types (so up to 517 handles on a capture had no type). Those
# pages are in the capture; their entries are "in transition": the page is still in memory, on a list Windows
# keeps before it reuses it. Under WITH_TRANSITION every kernel-side kind of line was the plugin's, by
# position, on all four captures tried first, and following prototype entries as well changed nothing; the
# round then held it on all 29 kept captures (its pass line, rule A59 of the plan). So the plainest policy
# that reads what is there is this one.
KERNEL_POLICY = WITH_TRANSITION
# The policy for program memory, chosen by lab round L3 (order a28, kit commit f749618, 2026-11-30; rules A12
# and A74 of the plan), from the kinds of line that depend on it. Each of the 29 kept captures (Server 2022
# and Server 2025, all taken of a paused machine by the lab's emulator) was read by the plugin once and by
# the own reader under each of the three policies: 87 runs, none stopped. Under VALID_ONLY the own reader
# read fewer pages of program memory than the plugin on 20 captures (umem, behind, timer and timer_heap
# lines, and with them the exports). Under WITH_TRANSITION_AND_PROTOTYPE it read MORE than the plugin on 21
# captures (the export lines, and on three of them also behind or the timers): perhaps a truer reading, but
# not the yardstick's, so it stays an option of --page-policy. Under WITH_TRANSITION every kind of line was
# the plugin's by position on all 29, except the regions, where the own reader wrote an empty text for a
# file name of length 0 and the plugin null; read as null, no region line differed. So this is the policy,
# the same as the kernel's. What the round did not show: the fix for the empty name (tpwaits/own/regions.py)
# has not been run in the lab yet (round L4 runs it), and no raw capture file, no desktop Windows and no
# running machine has been read; why the third policy reads more was not looked into.
PROGRAM_POLICY = WITH_TRANSITION


@dataclasses.dataclass(frozen=True)
class PteBits:
    """Where each part of a page-table entry lies. A flag is a bit position; a field is (first bit, length).

    frame and transition_frame hold a page frame number (the physical address divided by 4 KB).
    proto_address holds a 48-bit kernel address, sign-extended from its top bit."""
    valid: int
    large_page: int
    frame: tuple
    transition: int
    transition_frame: tuple
    prototype: int
    proto_address: tuple

    @classmethod
    def from_symbols(cls, symbols):
        """The bits as a symbol file gives them, each one it lacks kept at its DEFAULT_BITS value.

        symbols.bitfield(record, member) gives (byte offset, bit position, bit length), and raises KeyError
        for a record or member the file does not hold (as the Symbols of slice S2, tpwaits/own/pdb.py, will;
        that file does not exist yet). Raises
        ValueError when a value is not of that shape, a flag is not one bit, or a field does not fit in the
        64 bits of an entry."""
        found = {}
        for name, record, member, kind in SYMBOL_FIELDS:
            try:
                given = symbols.bitfield(record, member)
            except KeyError:
                continue
            found[name] = _bit_place(given, record, member, flag=kind == FLAG)
        return dataclasses.replace(DEFAULT_BITS, **found)


# The positions both lab kernels' symbol files give (Server 2022 build 20348 and Server 2025 build 26100).
# Valid, LargePage and the frame are also the processor's own (Intel SDM 3A, 4.5).
DEFAULT_BITS = PteBits(valid=0, large_page=7, frame=(12, 40), transition=11, transition_frame=(12, 40),
                       prototype=10, proto_address=(16, 48))

# (PteBits field, record, member as the public kernel symbol files name them, one bit or a field).
FLAG, FIELD = "flag", "field"
SYMBOL_FIELDS = (
    ("valid", "_MMPTE_HARDWARE", "Valid", FLAG),
    ("large_page", "_MMPTE_HARDWARE", "LargePage", FLAG),
    ("frame", "_MMPTE_HARDWARE", "PageFrameNumber", FIELD),
    ("transition", "_MMPTE_TRANSITION", "Transition", FLAG),
    ("transition_frame", "_MMPTE_TRANSITION", "PageFrameNumber", FIELD),
    ("prototype", "_MMPTE_PROTOTYPE", "Prototype", FLAG),
    ("proto_address", "_MMPTE_PROTOTYPE", "ProtoAddress", FIELD),
)


def _bit_place(given, record, member, flag):
    """A symbol file's (byte offset, bit position, bit length) as a flag's bit or a field's (first, length)."""
    shape_ok = isinstance(given, (tuple, list)) and len(given) == 3 \
        and all(isinstance(value, int) and value >= 0 for value in given)
    if not shape_ok:
        raise ValueError("the symbols give %s.%s as %r, not (byte offset, bit position, bit length)"
                         % (record, member, given))
    offset, position, length = given
    first = offset * 8 + position
    if length == 0 or first + length > ENTRY_BITS:
        raise ValueError("the symbols put %s.%s at bits %d to %d, outside a 64-bit page-table entry"
                         % (record, member, first, first + length - 1))
    if flag and length != 1:
        raise ValueError("the symbols give %s.%s %d bits; it is one bit" % (record, member, length))
    return first if flag else (first, length)


def full_form(address):
    """The full 64-bit form of a virtual address, or None when it is in neither form.

    An address below 2**48 is in the 48-bit form: with bit 47 set it is a kernel address and gets bits 48-63
    set; with bit 47 clear it is a user address and stays as it is. An address of 2**48 or more must already
    be canonical (bits 48-63 all copies of bit 47). A negative address, or one of 2**64 or more, is None."""
    if address < 0 or address >= ADDRESS_SPACE_END:
        return None
    if address <= MASK48:
        return address | HIGH_BITS if address & SIGN_BIT else address
    return address if _canonical(address) else None


def _canonical(address):
    return 0 <= address < USER_HALF_END or KERNEL_HALF_START <= address < ADDRESS_SPACE_END


class AddressSpace(Memory):
    """One x64 four-level address space over a capture's physical memory.

    physical: what tpwaits/own/capture.py's open_capture gives (read(address, length) -> bytes or None).
    dtb: the page-table base (CR3, or a process's DirectoryTableBase); its low 12 bits are ignored.
    policy: a PagePolicy, normally KERNEL_POLICY or PROGRAM_POLICY. bits: where the parts of an entry lie,
    DEFAULT_BITS or PteBits.from_symbols(...).
    Page tables read are kept in a cache of at most TABLE_CACHE_PAGES pages; the capture does not change."""

    TABLE_CACHE_PAGES = 1024        # 4 MB of page tables

    def __init__(self, physical, dtb, policy, bits=DEFAULT_BITS):
        if not isinstance(policy, PagePolicy):
            raise TypeError("policy must be a PagePolicy, not %r" % (policy,))
        self._physical = physical
        self._top = dtb & CR3_ADDRESS_MASK
        self._policy = policy
        self._bits = bits
        self._tables = collections.OrderedDict()

    def read(self, address, length):
        """The `length` bytes at virtual `address` (either form), whole, or NotInCapture when any byte is
        not in the capture. Never runs from one half of the address space into the other, or past its
        end. A length of 0 gives b""; a negative length raises ValueError."""
        if length < 0:
            raise ValueError("a read of a negative length (%d)" % length)
        if length == 0:
            return b""
        at = full_form(address)
        if at is None:
            raise NotInCapture()
        end, pieces = at + length, []
        while at < end:
            found = self._translate(at, follow_prototype=True) if _canonical(at) else None
            if found is None:
                raise NotInCapture()
            physical, size = found
            take = min(end - at, size - (at & (size - 1)))
            data = self._physical.read(physical, take)
            if data is None:
                raise NotInCapture()
            pieces.append(data)
            at += take
        return b"".join(pieces)

    def translate(self, address):
        """(physical address, size of the page that maps it) for a virtual address in either form, or None
        when it does not lead to a page in the capture under this space's policy. A page the tables map but
        whose byte at that address the capture file does not hold is not in the capture either."""
        at = full_form(address)
        found = None if at is None else self._translate(at, follow_prototype=True)
        if found is None or self._physical.read(found[0], 1) is None:
            return None
        return found

    # ---- the walk ---------------------------------------------------------------------------------------

    def _translate(self, address, follow_prototype):
        table = self._top
        for shift in LEVEL_SHIFTS:
            page = self._table(table)
            if page is None:
                return None
            entry = ENTRY.unpack_from(page, ((address >> shift) & INDEX_MASK) * ENTRY.size)[0]
            if not self._flag(entry, self._bits.valid):
                if shift != PAGE_SHIFT:
                    return None             # Windows' not-valid states are read at the last level only
                return self._not_valid(entry, address & (PAGE_4K - 1), follow_prototype)
            frame = self._field(entry, self._bits.frame) << PAGE_SHIFT
            if shift == PAGE_SHIFT:
                return frame + (address & (PAGE_4K - 1)), PAGE_4K
            if shift in LARGE_PAGE_SHIFTS and self._flag(entry, self._bits.large_page):
                size = 1 << shift
                # The low frame bits of a large-page entry are not address bits (bit 12 is PAT): mask them.
                return (frame & ~(size - 1)) + (address & (size - 1)), size
            table = frame
        raise AssertionError("the walk ends at the last level")

    def _not_valid(self, entry, offset, follow_prototype):
        """(physical, PAGE_4K) for a last-level entry that is not valid, or None, under the policy."""
        if not self._flag(entry, self._bits.prototype):
            return self._in_transition(entry, offset)
        if not (self._policy.prototype and follow_prototype):
            return None
        value = self._field(entry, self._bits.proto_address)
        if value == PROTO_ADDRESS_LOOK_AT_REGION:
            return None                     # "look at the region record": never read here
        width = self._bits.proto_address[1]
        where = value - (1 << width) if value >> (width - 1) else value
        where &= ADDRESS_SPACE_END - 1
        if where < KERNEL_HALF_START or where % ENTRY.size:
            return None                     # prototype entries are aligned entries in kernel memory
        # Read the shared entry, but follow no prototype from there: a chain is not a Windows shape.
        found = self._translate(where, follow_prototype=False)
        raw = None if found is None else self._physical.read(found[0], ENTRY.size)
        if raw is None:
            return None
        shared = ENTRY.unpack(raw)[0]
        if self._flag(shared, self._bits.valid):
            return (self._field(shared, self._bits.frame) << PAGE_SHIFT) + offset, PAGE_4K
        if self._flag(shared, self._bits.prototype):
            return None
        return self._in_transition(shared, offset)

    def _in_transition(self, entry, offset):
        """(physical, PAGE_4K) when the entry is in transition and the policy reads such pages, else None."""
        if self._policy.transition and self._flag(entry, self._bits.transition):
            return (self._field(entry, self._bits.transition_frame) << PAGE_SHIFT) + offset, PAGE_4K
        return None

    def _table(self, address):
        """The 4 KB page table at a physical address, or None when the capture does not hold all of it."""
        if address in self._tables:
            self._tables.move_to_end(address)
            return self._tables[address]
        page = self._physical.read(address, TABLE_SIZE)
        self._tables[address] = page
        while len(self._tables) > self.TABLE_CACHE_PAGES:
            self._tables.popitem(last=False)
        return page

    @staticmethod
    def _flag(entry, bit):
        return entry >> bit & 1

    @staticmethod
    def _field(entry, place):
        first, length = place
        return entry >> first & ((1 << length) - 1)
