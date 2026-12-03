"""tpwaits.own.objects -- kernel object facts: the table of object types, the per-boot cookie, object names.

WHAT IT IS
    Four readers of kernel memory, each over a Kernel that tpwaits/own/kernel.py found:
      type_map(kernel)                 {type index: type name}, from the table at ObTypeIndexTable (rule A4)
      cookie(kernel)                   the one-byte cookie at ObHeaderCookie, or None
      object_name(kernel, header)      the name in an object's optional name header, or None; never raises
      decode_unicode_string(kernel, a) one kernel text record (_UNICODE_STRING) as text, or None
    Every record and member is placed by the kernel's symbol file; nothing here is a built-in offset.

WHY IT EXISTS
    The handle facts name each object's type, and the types are known only through the kernel's own table.
    From Windows 10 on, the type number in an object's header is stored mixed with a per-boot cookie, so the
    cookie is needed to read it (tpwaits/handletable.py decodes it). Some objects carry a name, which the
    facts write beside the handle. The Volatility plugin takes all three from Volatility; the own reader
    reads them here (design/OWN-READER.md, section 3; design/OWN-READER-MAPS.md, item D8).

WHAT IS NOT KNOWN, AND WHAT THE LAB SHOWED
    How Volatility decodes a text (its length limits, an odd length, bad UTF-16) and which slots of the type
    table it keeps are its own choices, which this repo may not read. Each choice made here is one named
    choice, in one place, marked EXPECTED. Lab round L2 (order a27) compared the kernel side's lines with the
    plugin's on the lab's 29 captures of two Windows Server builds (A59): the handle and object lines, names
    included, were the plugin's by position, and 68 types were kept on every Server 2022 capture and 71 on
    every Server 2025 one. Beyond those captures (other builds, desktop Windows, raw captures, a running
    machine) the choices are still EXPECTED, NOT KNOWN.

SOURCES
    design/OWN-READER-MAPS.md, item D8 (the type table with its empty slot 0 and marker slot 1; the optional
    headers in front of an object header and the InfoMask bits; the one-byte cookie); Microsoft's public
    UNICODE_STRING documentation (Length in bytes, not counting a terminating NUL; Buffer need not end in one).
"""
import struct

from ..source import NotInCapture
from .paging import ADDRESS_SPACE_END, KERNEL_HALF_START, full_form
from .pdb import PdbError

# ---- the type table (rule A4) -----------------------------------------------------------------------------
# ObTypeIndexTable is an array of pointers to the kernel's _OBJECT_TYPE records, one per type index. Slot 0
# is empty and slot 1 holds a marker, not a type (map D8), so the reading starts at slot 2. A type index is
# one byte, so the table has no slot past TYPE_SLOTS - 1: that is the limit of the reading, and a table that
# fills it is said to end there.
FIRST_TYPE_SLOT = 2
TYPE_SLOTS = 256
POINTER = struct.Struct("<Q")

# ---- object names ---------------------------------------------------------------------------------------
# The InfoMask bits of an object header (map D8) that place the name header: the name header is there when
# NAME_INFO is set, and it lies in front of the object header, behind the creator header when CREATOR_INFO is
# set. The headers with higher bits lie further in front and do not move it.
CREATOR_INFO = 0x01
NAME_INFO = 0x02


def type_map(kernel, notes=None):
    """{type index: type name} of the kernel's object types, by the one written rule of A4.

    Slots are read from FIRST_TYPE_SLOT until the first empty one (a null pointer), at most up to TYPE_SLOTS.
    A slot is kept only when its record's own Index equals the slot's number, and its name can be read.
    A slot that cannot be read at all ends the reading: what lies after it cannot be told from the end of
    the table. A pointer that is not a kernel address leaves its slot out, as an unreadable record does.
    notes: a list, or None. One line is added to it saying how many types were kept, where the table ended
    and why, and which slots were left out, each with its reason (its record could not be read, its name
    could not be read, or its own index is another number), so that a short table is never silent and a
    lab round can tell an unreadable page from a wrong rule.
    Raises KeyError when the symbols lack a name this needs (OwnSource checks them all at its start)."""
    space, symbols = kernel.space, kernel.symbols
    table = kernel.base + symbols.rva("ObTypeIndexTable")
    _, type_offset = symbols.structure("_OBJECT_TYPE")
    name_at, index_at = type_offset("Name"), type_offset("Index")
    found, left_out, end = {}, [], None
    for slot in range(FIRST_TYPE_SLOT, TYPE_SLOTS):
        try:
            (pointer,) = POINTER.unpack(space.read(table + slot * POINTER.size, POINTER.size))
        except NotInCapture:
            end = "it ends where slot %d could not be read" % slot
            break
        if pointer == 0:
            end = "it ends at slot %d, the first empty slot" % slot
            break
        record = kernel_address(pointer)
        own_index = None if record is None else _byte(space, record + index_at)
        # The index is the rule's own test, so it is judged before the name is read: a slot it leaves out is
        # said to be left out for that reason (not for a name that could not be read), and its name is not read.
        name = None if own_index != slot else decode_unicode_string(kernel, record + name_at)
        if own_index is None:
            left_out.append("%d (its record could not be read)" % slot)
        elif own_index != slot:
            left_out.append("%d (its own index is %d)" % (slot, own_index))
        elif name is None:
            left_out.append("%d (its name could not be read)" % slot)
        else:
            found[slot] = name
    if end is None:
        end = "it ends at its limit of %d slots" % TYPE_SLOTS
    if notes is not None:
        notes.append("the type table (ObTypeIndexTable): %d types kept, read from slot %d on; %s%s"
                     % (len(found), FIRST_TYPE_SLOT, end,
                        "; left out: %s" % ", ".join(left_out) if left_out else ""))
    return found


def cookie(kernel):
    """The per-boot cookie: the byte at ObHeaderCookie, as an int; None when it is not in the capture.

    EXPECTED: the cookie is one byte, as the type index it is mixed with is (map D8). The symbol file gives
    the variable's place, not its size. Lab round L2 (order a27) found every handle typed, as the plugin's,
    on the lab's 29 captures; beyond them it is still expected.
    Raises KeyError when the symbols lack ObHeaderCookie (OwnSource checks that at its start)."""
    try:
        return kernel.space.read(kernel.base + kernel.symbols.rva("ObHeaderCookie"), 1)[0]
    except NotInCapture:
        return None


def object_name(kernel, header):
    """The name of the kernel object whose header is at `header` (either address form), or None.

    None when the header's InfoMask has no name header, when the name header would lie outside the kernel
    half, or when the name header or its text cannot be read.
    The name header lies in front of the object header, at the distance the symbol file gives: the size of
    _OBJECT_HEADER_NAME_INFO, plus that of _OBJECT_HEADER_CREATOR_INFO when the creator header is there too.
    It never raises: a name not read is no fact (the facts then leave the name out). A symbol file that lacks
    one of those names also gives None; OwnSource checks them all at its start, so that is not expected."""
    try:
        symbols = kernel.symbols
        _, header_offset = symbols.structure("_OBJECT_HEADER")
        mask = _byte(kernel.space, header + header_offset("InfoMask"))
        if mask is None or not mask & NAME_INFO:
            return None
        name_size, name_offset = symbols.structure("_OBJECT_HEADER_NAME_INFO")
        distance = name_size + (symbols.structure("_OBJECT_HEADER_CREATOR_INFO")[0] if mask & CREATOR_INFO else 0)
        # Worked out in the full form, so that a header at the very start of the kernel half cannot place its
        # name header in the user half: a name header lies in kernel memory, as its object header does.
        start = full_form(header)
        name = None if start is None else start - distance + name_offset("Name")
        if name is None or name < KERNEL_HALF_START:
            return None
        return decode_unicode_string(kernel, name)
    except (NotInCapture, KeyError, PdbError):
        return None


def decode_unicode_string(kernel, address):
    """The text of the _UNICODE_STRING record at `address` (either form), or None when it cannot be read.

    The ONE place where a kernel object's or type's name is decoded. The names of the files mapped into a
    program's memory have their own decoder (tpwaits/own/regions.py), with its own rules: there a Length of 0
    gives None, as the plugin writes it for a region. Each choice is marked
    EXPECTED: how Volatility decodes these is not known here. Lab round L2 (order a27) found the object
    lines, names included, the plugin's by position on the lab's 29 captures of two Windows Server builds;
    a name of another form there could still differ (A10).
      - The length is the record's Length, in bytes. It is a 16-bit field, so a text is at most 65535 bytes
        and needs no limit of its own. MaximumLength is not read: it says how much room there is, not how
        much text.
      - EXPECTED: an odd Length leaves half a UTF-16 unit at the end; that last byte is dropped.
      - EXPECTED: bad UTF-16 (a surrogate without its pair) becomes U+FFFD, the replacement character, so a
        damaged name still shows as a name.
      - EXPECTED: a NUL inside the length is kept, not taken as the end: the length says where the text ends.
        (A mapped file's name in regions.py ends at its first NUL since test V11, rule A103: one such line
        differed from the plugin's there. No object's or type's name line was seen to differ, so this
        decoder is not changed on a guess; the two decoders differ in this on purpose.)
      - A Length of 0 is the empty text, whatever the Buffer holds. (Not so for a mapped file's name in
        regions.py; the kernel side, these names included, gave the plugin's facts on 29 lab captures.)
      - A Buffer that is null, not in the kernel half, or not in the full form a kernel pointer is stored in
        (kernel_address), gives None: every text read here is a kernel object's, kept in kernel memory, and a
        user-half address would read whichever program's memory the kernel's page tables happen to map.
    Raises nothing but KeyError (the symbols lack _UNICODE_STRING) or PdbError (the symbol file is damaged)."""
    _, offset_of = kernel.symbols.structure("_UNICODE_STRING")
    try:
        (length,) = struct.unpack("<H", kernel.space.read(address + offset_of("Length"), 2))
        if length == 0:
            return ""
        (pointer,) = POINTER.unpack(kernel.space.read(address + offset_of("Buffer"), POINTER.size))
        buffer = kernel_address(pointer)
        if buffer is None:
            return None
        data = kernel.space.read(buffer, length - length % 2)
    except NotInCapture:
        return None
    return data.decode("utf-16-le", "replace")


def kernel_address(value):
    """`value`, a pointer as it is stored in kernel memory, when it is a kernel-half address; None for null, a
    user-half address, or a value that is no address at all. Every pointer the kernel side reads from a
    capture is checked with this before it is followed: the records it leads to (types, names, the list of
    programs, handle tables) all lie in kernel memory.

    Only the full (canonical) form is taken: bits 48 to 63 all set, as bit 47 is. The processor cannot follow
    any other form, so the kernel never stores one; a value with bit 47 set and the top bits clear is damage
    or forgery, not a pointer. EXPECTED: Volatility may take such a value as a 48-bit address; no real capture
    is expected to hold one. Lab round L2 (order a27) found the kernel side's lines the plugin's on the lab's
    29 captures, so if any held one, it made no difference there."""
    return value if KERNEL_HALF_START <= value < ADDRESS_SPACE_END else None


def _byte(space, address):
    """One byte of kernel memory as an int, or None when it is not in the capture."""
    try:
        return space.read(address, 1)[0]
    except NotInCapture:
        return None
