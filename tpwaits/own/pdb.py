"""tpwaits/own/pdb.py -- reads a Microsoft symbol file (PDB): its identity, record layouts, bit fields and the
addresses of its public symbols. Standard library only.

WHY THIS EXISTS
    The tool's own reader of a capture must know where Windows keeps each field it reads (the place of a
    process's handle table inside the process record, for example). Those places change from one Windows
    build to the next, and Microsoft publishes them only in the kernel's symbol file. Volatility reads that
    file for the plugin; the own reader reads it here, with no other program.

WHAT IT READS, AND NOTHING MORE
    identity       the GUID, the age in the DBI stream (the one that identifies the file: see below) and the
                   age in the info stream (kept only so a message can show both)
    records        the size of a structure, class or union, and the offset of a member by name or by a
                   dotted path through nested records ("Pcb.DirectoryTableBase")
    bit fields     a member's byte offset, the position of its lowest bit and its length in bits
    publics        a public symbol's address relative to the image base (its RVA)
    No line numbers, no modules, no hash tables. It reads no capture and decides nothing about Windows.

WHICH AGE IDENTIFIES THE FILE
    The age in the DBI stream. On both lab kernels it is 1, and so is the age in the kernel image's own debug
    record and in the folder name a symbol server gives the file. The age in the info stream (5 and 6 there)
    matches none of them. (design/OWN-READER.md, sections 8 and 9, rule A9.)

A NAME THAT IS NOT UNIQUE IS NEVER USED
    Hundreds of records in a kernel symbol file are called "<unnamed-tag>", and a few ordinary names are
    defined twice. A lookup by such a name raises PdbError instead of picking one (rule A8). A member whose
    type is an unnamed record is reached through that record's type index or its unique name, never its
    plain name. The members of an unnamed union inside a record are written by the compiler straight into
    the record's own list, at overlapping offsets, so they are found by their own names with no extra rule.

WHAT IS REFUSED
    A file that is not in the expected shape raises PdbError with a reason a person can act on: a wrong
    signature, a block size the format does not allow, a file cut short, a block or a record that runs past
    its end, a stream larger than the whole file, a number that is not a whole number where an offset belongs,
    a sub-record kind this reader does not read, a list that loops or goes on twice, a bit field with no bits
    or bits past bit 63, and a file whose image was reordered after linking (OMAP: its public addresses would
    need a map this reader does not apply). Every public symbol's name is read when the file loads, so one
    public name that is not UTF-8 refuses the whole file, even when no needed name is that one. Nothing is
    guessed. Every PdbError message begins with the file's path. A record, member or symbol that is simply
    not in the file raises KeyError with its name.

SOURCES (public)
    LLVM, "The MSF File Format"              https://llvm.org/docs/PDB/MsfFile.html
    LLVM, "The PDB Info Stream"              https://llvm.org/docs/PDB/PdbStream.html
    LLVM, "The PDB TPI and IPI Streams"      https://llvm.org/docs/PDB/TpiStream.html
    LLVM, "The PDB DBI Stream"               https://llvm.org/docs/PDB/DbiStream.html
    LLVM, "CodeView Type Records" and "CodeView Symbol Records"; Microsoft's public cvinfo.h (the leaf
    numbers and record layouts); Microsoft, "PE Format" (the 40-byte section header).
"""
import struct
from collections import namedtuple
from contextlib import contextmanager

# ---- the container (MSF 7.00; LLVM, "The MSF File Format") ----------------------------------------------------
MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"     # the first 32 bytes of the file
# The superblock after the signature: BlockSize, FreeBlockMapBlock, NumBlocks, NumDirectoryBytes, unknown,
# BlockMapAddr, all u32.
SUPERBLOCK = struct.Struct("<6I")
SUPERBLOCK_AT = len(MSF_MAGIC)
BLOCK_SIZES = (512, 1024, 2048, 4096)
ABSENT_STREAM = 0xFFFFFFFF             # a stream size meaning the stream does not exist
U32 = struct.Struct("<I")
I32 = struct.Struct("<i")
U16 = struct.Struct("<H")

# ---- the fixed streams (LLVM, "The PDB File Format") ----------------------------------------------------------
INFO_STREAM, TPI_STREAM, DBI_STREAM = 1, 2, 3

# ---- the info stream: u32 Version, u32 Signature, u32 Age, 16-byte GUID ---------------------------------------
INFO_HEADER = struct.Struct("<III16s")
# A GUID as Windows stores it: Data1 u32, Data2 u16, Data3 u16 (little-endian), then Data4 as 8 raw bytes.
GUID_PARTS = struct.Struct("<IHH8s")

# ---- the DBI stream (LLVM, "The PDB DBI Stream") --------------------------------------------------------------
DBI_HEADER_SIZE = 64
DBI_SIGNATURE = -1                     # VersionSignature: -1 in every DBI stream of the current format
DBI_SIGNATURE_AT, DBI_AGE_AT, DBI_SYMBOLS_AT = 0, 8, 20      # i32 VersionSignature, u32 Age, u16 SymRecordStream
# Five i32 substream sizes at 24 (module info, section contributions, section map, file info, type server
# map), then u32 MFCTypeServerIndex at 44, i32 OptionalDbgHeaderSize at 48, i32 ECSubstreamSize at 52. The
# substreams follow the header in that order, with the EC substream last, and the optional debug header after.
DBI_SIZES = struct.Struct("<5i")
DBI_SIZES_AT = 24
DBI_DEBUG_HEADER_SIZE_AT, DBI_EC_SIZE_AT = 48, 52
NO_STREAM16 = 0xFFFF                   # a u16 stream number meaning "none"
# The optional debug header is a run of u16 stream numbers. Slot 5 names the image's section headers. Slots 3
# and 4 (OmapToSrc, OmapFromSrc) and 10 (SectionHdrOrig) are in use only when the image was reordered after
# linking; its public offsets are then in the old layout and need a map this reader does not apply.
SECTION_HEADER_SLOT = 5
OMAP_SLOTS = (3, 4, 10)

# ---- section headers (Microsoft, "PE Format"): 40 bytes each, u32 VirtualAddress at +12 -----------------------
SECTION_HEADER_SIZE = 40
SECTION_ADDRESS_AT = 12

# ---- symbol records (CodeView Symbol Records; cvinfo.h) -------------------------------------------------------
RECORD_PREFIX = struct.Struct("<HH")   # u16 length (not counting itself), u16 kind; types use the same prefix
S_PUB32 = 0x110E
PUB32 = struct.Struct("<IIH")          # u32 flags, u32 offset, u16 segment (sections count from 1), then a name

# ---- the type stream (LLVM, "The PDB TPI and IPI Streams") ----------------------------------------------------
TPI_HEADER = struct.Struct("<IIIII")   # Version, HeaderSize, TypeIndexBegin, TypeIndexEnd, TypeRecordBytes
TPI_HEADER_SIZE = 56                   # the header in full, hash fields included
# Type indices below 0x1000 are the built-in simple types (T_ULONG is 0x22): no record in the stream has one.
FIRST_RECORD_INDEX = 0x1000

# Leaf kinds (cvinfo.h). Only these are read; every other kind of type record is "not a record".
LF_MODIFIER = 0x1001                   # u32 type, u16 attributes (const, volatile, unaligned)
LF_FIELDLIST = 0x1203                  # a run of sub-records, each aligned to four bytes
LF_BITFIELD = 0x1205                   # u32 base type, u8 length in bits, u8 position of the lowest bit
LF_INDEX = 0x1404                      # in a field list: u16 pad, u32 index of the list that goes on
LF_CLASS, LF_STRUCTURE, LF_UNION = 0x1504, 0x1505, 0x1506
LF_MEMBER = 0x150D                     # in a field list: u16 attributes, u32 type, numeric offset, name
RECORD_LEAVES = (LF_CLASS, LF_STRUCTURE, LF_UNION)
MODIFIER = struct.Struct("<I")
BITFIELD = struct.Struct("<IBB")
BITFIELD_TOP = 64                      # no bit field reaches past the 64 bits of the widest integer
MEMBER = struct.Struct("<HI")
INDEX = struct.Struct("<HI")
# Class and structure: u16 count, u16 properties, u32 field list, u32 derived, u32 vshape, numeric size, name.
# Union: u16 count, u16 properties, u32 field list, numeric size, name. Both: a unique name when bit 0x200 is set.
CLASS_HEAD = struct.Struct("<HHIII")
UNION_HEAD = struct.Struct("<HHI")
PROP_FORWARD_REF = 0x80                # a declaration only: the definition is another record of the same name
PROP_HAS_UNIQUE_NAME = 0x200

# Numeric leaves (cvinfo.h). A u16 below 0x8000 is the value itself; at or above it names the form that follows.
NUMERIC_DIRECT_BELOW = 0x8000
NUMERIC_FORMS = {0x8000: struct.Struct("<b"),     # LF_CHAR
                 0x8001: struct.Struct("<h"),     # LF_SHORT
                 0x8002: struct.Struct("<H"),     # LF_USHORT
                 0x8003: struct.Struct("<i"),     # LF_LONG
                 0x8004: struct.Struct("<I"),     # LF_ULONG
                 0x8009: struct.Struct("<q"),     # LF_QUADWORD
                 0x800A: struct.Struct("<Q")}     # LF_UQUADWORD
REAL_FORMS = range(0x8005, 0x8009)     # LF_REAL32, LF_REAL64, LF_REAL80, LF_REAL128: not whole numbers

# Inside a field list, pad bytes 0xF0..0xFF bring the next sub-record to a four-byte boundary. The low four
# bits of the first pad byte say how many bytes to skip, that byte included.
PAD_FIRST = 0xF0
PAD_COUNT = 0x0F


class PdbError(Exception):
    """The symbol file is not in the shape this reader expects, or asks it to pick between records of one name.
    The message says which, in plain words."""


# ---- small strict readers -------------------------------------------------------------------------------------

def _unpack(layout, data, at, what):
    """layout.unpack_from(data, at), or PdbError naming `what` when data is too short."""
    if at < 0 or at + layout.size > len(data):
        raise PdbError("%s runs past the end of its data" % what)
    return layout.unpack_from(data, at)


def _name(data, at, what):
    """(the zero-terminated name at `at`, the position after it). PdbError when it has no end or is not UTF-8."""
    end = data.find(b"\x00", at)
    if end < 0:
        raise PdbError("the name in %s runs past the end of its record" % what)
    try:
        return data[at:end].decode("utf-8"), end + 1
    except UnicodeDecodeError:
        raise PdbError("the name in %s is not UTF-8 text" % what) from None


def _numeric(data, at, what):
    """(a whole number in CodeView's numeric form at `at`, the position after it).

    PdbError for a real number (the four LF_REAL forms) or a form this reader does not know."""
    (lead,) = _unpack(U16, data, at, what)
    if lead < NUMERIC_DIRECT_BELOW:
        return lead, at + U16.size
    form = NUMERIC_FORMS.get(lead)
    if form is None:
        kind = "a real number" if lead in REAL_FORMS else "a numeric form this reader does not read"
        raise PdbError("%s holds %s (leaf 0x%04x) where a whole number belongs" % (what, kind, lead))
    (value,) = _unpack(form, data, at + U16.size, what)
    return value, at + U16.size + form.size


def _count(data, at, what):
    """A size or an offset: a whole number that is not negative."""
    value, after = _numeric(data, at, what)
    if value < 0:
        raise PdbError("%s holds a negative size or offset (%d)" % (what, value))
    return value, after


# ---- the container --------------------------------------------------------------------------------------------

class _Streams:
    """The streams of an MSF 7.00 file. Each stream is its blocks joined in order and cut to its size."""

    def __init__(self, data):
        if data[:SUPERBLOCK_AT] != MSF_MAGIC:
            raise PdbError("not a Microsoft symbol file: it does not begin with the MSF 7.00 signature")
        block_size, _, blocks, directory_bytes, _, block_map = _unpack(SUPERBLOCK, data, SUPERBLOCK_AT,
                                                                       "the file header")
        if block_size not in BLOCK_SIZES:
            raise PdbError("the block size %d is not one the format allows (%s)"
                           % (block_size, ", ".join(map(str, BLOCK_SIZES))))
        if len(data) < blocks * block_size:
            raise PdbError("the file is cut short: its header says %d blocks of %d bytes (%d bytes), the file "
                           "holds %d bytes" % (blocks, block_size, blocks * block_size, len(data)))
        self.data, self.block_size, self.blocks = data, block_size, blocks
        # The block map is one block that lists the directory's blocks; a directory that would need more
        # numbers than one block holds is not in this format.
        directory_blocks = -(-directory_bytes // block_size)
        if directory_blocks * U32.size > block_size:
            raise PdbError("the stream directory (%d bytes) needs more blocks than one block map lists"
                           % directory_bytes)
        numbers = struct.unpack_from("<%dI" % directory_blocks, self._block(block_map))
        self.sizes, self.lists = self._directory(self._join(numbers, directory_bytes))

    def _block(self, number):
        """The bytes of one block. PdbError when the number lies past the end of the file."""
        if number >= self.blocks:
            raise PdbError("block %d lies past the end of the file (%d blocks)" % (number, self.blocks))
        return self.data[number * self.block_size:(number + 1) * self.block_size]

    def _join(self, numbers, size):
        """These blocks joined in order and cut to `size` bytes."""
        return b"".join(self._block(number) for number in numbers)[:size]

    def _directory(self, directory):
        """([stream size or None when absent], [the block numbers of each stream])."""
        (count,) = _unpack(U32, directory, 0, "the stream directory")
        at = U32.size
        sizes = []
        file_size = self.blocks * self.block_size
        for number in range(count):
            (size,) = _unpack(U32, directory, at, "the stream directory")
            # No stream can hold more bytes than the file. Checked here, before any stream is joined, because
            # a list may name one block many times and a small file could otherwise ask for gigabytes.
            if size != ABSENT_STREAM and size > file_size:
                raise PdbError("stream %d says %d bytes, the file holds only %d" % (number, size, file_size))
            sizes.append(None if size == ABSENT_STREAM else size)
            at += U32.size
        lists = []
        for number, size in enumerate(sizes):
            used = 0 if size is None else -(-size // self.block_size)
            if at + used * U32.size > len(directory):
                raise PdbError("the stream directory ends inside the block list of stream %d" % number)
            lists.append(struct.unpack_from("<%dI" % used, directory, at))
            at += used * U32.size
        return sizes, lists

    def stream(self, number, what):
        """The bytes of one stream. PdbError naming `what` when the file has no such stream."""
        if number >= len(self.sizes) or self.sizes[number] is None:
            raise PdbError("the %s (stream %d) is not in the file" % (what, number))
        return self._join(self.lists[number], self.sizes[number])


# ---- identity, sections and public symbols --------------------------------------------------------------------

def _identity(info):
    """(GUID as 32 upper-case hex digits, the info stream's age)."""
    _, _, age, raw = _unpack(INFO_HEADER, info, 0, "the info stream")
    data1, data2, data3, data4 = GUID_PARTS.unpack(raw)
    return "%08X%04X%04X%s" % (data1, data2, data3, data4.hex().upper()), age


def _dbi(dbi):
    """(the DBI age, the symbol record stream, the section header stream) from the DBI stream."""
    if len(dbi) < DBI_HEADER_SIZE:
        raise PdbError("the DBI stream is shorter than its %d-byte header" % DBI_HEADER_SIZE)
    (signature,) = I32.unpack_from(dbi, DBI_SIGNATURE_AT)
    if signature != DBI_SIGNATURE:
        raise PdbError("the DBI stream is not in the current format (its signature is %d, not -1)" % signature)
    (age,) = U32.unpack_from(dbi, DBI_AGE_AT)
    (symbols,) = U16.unpack_from(dbi, DBI_SYMBOLS_AT)
    substreams = DBI_SIZES.unpack_from(dbi, DBI_SIZES_AT)
    (debug_size,) = I32.unpack_from(dbi, DBI_DEBUG_HEADER_SIZE_AT)
    (ec_size,) = I32.unpack_from(dbi, DBI_EC_SIZE_AT)
    if min(substreams) < 0 or debug_size < 0 or ec_size < 0:
        raise PdbError("the DBI stream gives a negative substream size")
    if (SECTION_HEADER_SLOT + 1) * U16.size > debug_size:
        raise PdbError("the DBI stream has no slot for the section headers in its optional debug header")
    debug_header = DBI_HEADER_SIZE + sum(substreams) + ec_size

    def slot(number):
        """The stream number in one slot of the optional debug header."""
        return _unpack(U16, dbi, debug_header + number * U16.size, "the DBI stream's optional debug header")[0]

    # An older, shorter header may stop before slot 10; a slot it does not hold is not in use.
    present = debug_size // U16.size
    if any(slot(number) != NO_STREAM16 for number in OMAP_SLOTS if number < present):
        raise PdbError("the image was reordered after linking (OMAP), so the public symbols' offsets are in "
                       "its old layout, and this reader does not apply the map to the new one")
    sections = slot(SECTION_HEADER_SLOT)
    if sections == NO_STREAM16:
        raise PdbError("the file has no copy of the image's section headers, so no public symbol has an address")
    return age, symbols, sections


def _sections(data):
    """[virtual address] of the image's sections, in order (segment 1 first)."""
    if len(data) % SECTION_HEADER_SIZE:
        raise PdbError("the section header stream (%d bytes) is not a whole number of %d-byte headers"
                       % (len(data), SECTION_HEADER_SIZE))
    return [U32.unpack_from(data, at + SECTION_ADDRESS_AT)[0] for at in range(0, len(data), SECTION_HEADER_SIZE)]


def _publics(data):
    """{name: [(segment, offset)]} from every S_PUB32 record. Other kinds of record are skipped."""
    found = {}
    at = 0
    while at < len(data):
        length, kind = _unpack(RECORD_PREFIX, data, at, "a symbol record")
        end = at + U16.size + length
        if length < U16.size:
            raise PdbError("a symbol record at byte %d of the symbol record stream is too short to hold its kind"
                           % at)
        if end > len(data):
            raise PdbError("a symbol record at byte %d of the symbol record stream runs past the end" % at)
        if kind == S_PUB32:
            record = data[at + RECORD_PREFIX.size:end]
            _, offset, segment = _unpack(PUB32, record, 0, "a public symbol record")
            symbol, _ = _name(record, PUB32.size, "a public symbol record")
            found.setdefault(symbol, []).append((segment, offset))
        at = end
    return found


# ---- types ----------------------------------------------------------------------------------------------------

_Record = namedtuple("_Record", "index name unique forward fields size")


class _Types:
    """The type stream: every record by its type index, and the structures, classes and unions by name."""

    def __init__(self, data):
        _, header_size, self.first, self.end, record_bytes = _unpack(TPI_HEADER, data, 0, "the type stream header")
        if header_size < TPI_HEADER_SIZE:
            raise PdbError("the type stream's header says it is %d bytes; the format's is %d"
                           % (header_size, TPI_HEADER_SIZE))
        if header_size + record_bytes > len(data):
            raise PdbError("the type stream is cut short: its header says %d bytes of records after a %d-byte "
                           "header, the stream holds %d bytes" % (record_bytes, header_size, len(data)))
        if self.first < FIRST_RECORD_INDEX:
            raise PdbError("the type stream's first record index is 0x%x; the format starts at 0x%x, because "
                           "lower indices are the built-in types" % (self.first, FIRST_RECORD_INDEX))
        self.data = data
        self.spans = []                # (leaf, start of body, end of body), by type index - first
        at, stop = header_size, header_size + record_bytes
        while at < stop:
            length, leaf = _unpack(RECORD_PREFIX, data, at, "a type record")
            end = at + U16.size + length
            if length < U16.size:
                raise PdbError("the type record 0x%x is too short to hold its kind" % (self.first + len(self.spans)))
            if end > stop:
                raise PdbError("the type record 0x%x runs past the end of the type stream"
                               % (self.first + len(self.spans)))
            self.spans.append((leaf, at + RECORD_PREFIX.size, end))
            at = end
        if len(self.spans) != self.end - self.first:
            raise PdbError("the type stream header says %d records, the stream holds %d"
                           % (self.end - self.first, len(self.spans)))
        self.by_name, self.by_unique = {}, {}
        for offset, (leaf, _, _) in enumerate(self.spans):
            if leaf in RECORD_LEAVES:
                record = self._head(self.first + offset)
                if not record.forward:
                    self.by_name.setdefault(record.name, []).append(record)
                    if record.unique:
                        self.by_unique.setdefault(record.unique, []).append(record)
        self._members = {}

    def body(self, index):
        """(leaf, body bytes) of the record with this type index. PdbError when the index is past the stream."""
        if not self.first <= index < self.end:
            raise PdbError("the type index 0x%x is not in the type stream (0x%x to 0x%x)"
                           % (index, self.first, self.end - 1))
        leaf, start, end = self.spans[index - self.first]
        return leaf, self.data[start:end]

    def _head(self, index):
        """The name, unique name, properties, field list and size of a structure, class or union."""
        leaf, body = self.body(index)
        what = "the type record 0x%x" % index
        if leaf == LF_UNION:
            _, properties, fields = _unpack(UNION_HEAD, body, 0, what)
            size, at = _count(body, UNION_HEAD.size, what)
        else:
            _, properties, fields, _, _ = _unpack(CLASS_HEAD, body, 0, what)
            size, at = _count(body, CLASS_HEAD.size, what)
        name, at = _name(body, at, what)
        unique = _name(body, at, what)[0] if properties & PROP_HAS_UNIQUE_NAME else None
        return _Record(index, name, unique, bool(properties & PROP_FORWARD_REF), fields, size)

    def named(self, name):
        """The one whole record of this name. KeyError when there is none; PdbError when there is more than one."""
        found = self.by_name.get(name, [])
        if not found:
            raise KeyError(name)
        if len(found) > 1:
            raise PdbError("the record name %r is not unique in this file (%d records have it), so it is never "
                           "used to find a record" % (name, len(found)))
        return found[0]

    def record(self, index):
        """The whole record a member's type leads to, or None when the type is not a structure, class or union.

        A modifier (const, volatile) is looked through. A forward reference is resolved by its unique name when
        it has one and that name is found, else by its plain name; either must be unique. A definition found by
        its plain name that carries a different unique name is another type, so it is refused, not used."""
        seen = set()
        while index >= self.first:
            if index in seen:
                raise PdbError("the modifier records from type 0x%x lead back to themselves" % index)
            seen.add(index)
            leaf, body = self.body(index)
            if leaf == LF_MODIFIER:
                (index,) = _unpack(MODIFIER, body, 0, "the type record 0x%x" % index)
                continue
            if leaf not in RECORD_LEAVES:
                return None
            head = self._head(index)
            if not head.forward:
                return head
            by_unique = self.by_unique.get(head.unique, []) if head.unique else []
            if len(by_unique) > 1:
                raise PdbError("the unique name %r is not unique in this file" % head.unique)
            if by_unique:
                return by_unique[0]
            definition = self.named(head.name)
            if head.unique and definition.unique and definition.unique != head.unique:
                raise PdbError("the forward reference 0x%x names the unique name %r, which no definition carries; "
                               "the one record called %s carries %r, so it is another type"
                               % (index, head.unique, head.name, definition.unique))
            return definition
        return None

    def members(self, record):
        """{member name: [(offset, type index)]} of a whole record, its continued field lists included."""
        if record.index not in self._members:
            self._members[record.index] = self._read_members(record)
        return self._members[record.index]

    def _read_members(self, record):
        """{member name: [(offset, type index)]} read from a record's field list and every list it goes on in."""
        found = {}
        index, seen = record.fields, set()
        while index:
            if index in seen:
                raise PdbError("the field list of %s continues into itself" % record.name)
            seen.add(index)
            leaf, body = self.body(index)
            if leaf != LF_FIELDLIST:
                raise PdbError("the field list of %s (type 0x%x) is a record of kind 0x%04x"
                               % (record.name, index, leaf))
            index = self._read_field_list(record.name, body, found)
        return found

    def _read_field_list(self, owner, body, found):
        """Add the members of one field list to `found`. Returns the index of the list it continues in, or None."""
        what = "the field list of %s" % owner
        going_on, at = None, 0
        while at < len(body):
            if body[at] >= PAD_FIRST:
                skip = body[at] & PAD_COUNT
                if skip == 0 or at + skip > len(body):
                    raise PdbError("%s holds a pad byte that does not fit" % what)
                at += skip
                continue
            # LF_INDEX is the last sub-record of a list. Anything after it would make one of two lists the
            # one that counts, and a member could go missing with no error.
            if going_on is not None:
                raise PdbError("%s goes on after its continuation (LF_INDEX)" % what)
            (kind,) = _unpack(U16, body, at, what)
            if kind == LF_MEMBER:
                _, type_index = _unpack(MEMBER, body, at + U16.size, what)
                offset, after = _count(body, at + U16.size + MEMBER.size, what)
                name, at = _name(body, after, what)
                found.setdefault(name, []).append((offset, type_index))
            elif kind == LF_INDEX:
                _, going_on = _unpack(INDEX, body, at + U16.size, what)
                at += U16.size + INDEX.size
            else:
                raise PdbError("%s holds a sub-record of kind 0x%04x, which this reader does not read"
                               % (what, kind))
        return going_on


@contextmanager
def _in_file(path):
    """Put the file's path in front of any PdbError raised inside, so a person with several symbol folders
    knows which file is at fault."""
    try:
        yield
    except PdbError as error:
        raise PdbError("%s: %s" % (path, error)) from None


class Symbols:
    """What read_pdb found in one symbol file.

    path       the file it was read from; every PdbError its methods raise begins with it
    guid       32 upper-case hex digits
    age        the DBI stream's age: the one that identifies the file
    info_age   the info stream's age: for messages only, never for matching"""

    def __init__(self, path, guid, age, info_age, types, sections, publics):
        self.path, self.guid, self.age, self.info_age = path, guid, age, info_age
        self._types, self._sections, self._publics = types, sections, publics

    def structure(self, name):
        """(size in bytes, offset_of) of the structure, class or union of this name.

        offset_of(path) gives the byte offset of a member from the record's start. path is a member name or a
        dotted path through members that are records themselves ("Pcb.DirectoryTableBase").
        Raises KeyError for a missing record or member, or a path through a member that is not a record.
        Raises PdbError when the name is not unique in the file, or when the record's member list cannot be
        read; a member name held twice in one record raises PdbError only when that name is asked for."""
        with _in_file(self.path):
            record = self._types.named(name)
            self._types.members(record)

        def offset_of(path):
            with _in_file(self.path):
                return self._locate(record, path)[0]
        return record.size, offset_of

    def bitfield(self, record, member):
        """(byte offset, position of the lowest bit, length in bits) of a bit field. member may be a dotted path.

        Raises KeyError when the member is missing or is not a bit field; PdbError as structure() does, and
        for a bit field of no bits or one that reaches past bit 63."""
        with _in_file(self.path):
            offset, type_index = self._locate(self._types.named(record), member)
            if type_index < self._types.first or self._types.body(type_index)[0] != LF_BITFIELD:
                raise KeyError("%s.%s is not a bit field" % (record, member))
            what = "the bit field %s.%s" % (record, member)
            _, length, position = _unpack(BITFIELD, self._types.body(type_index)[1], 0, what)
            if length == 0 or position + length > BITFIELD_TOP:
                raise PdbError("%s is %d bits from bit %d; a bit field has at least one bit and ends by bit %d"
                               % (what, length, position, BITFIELD_TOP - 1))
            return offset, position, length

    def rva(self, name):
        """The address of a public symbol relative to the image base: its section's address plus its offset.

        Raises KeyError when there is no public symbol of that name. Raises PdbError when it lies in a section
        the image does not have, or when the name is given two different addresses."""
        places = self._publics.get(name)
        if not places:
            raise KeyError(name)
        addresses = set()
        with _in_file(self.path):
            for segment, offset in places:
                if not 1 <= segment <= len(self._sections):
                    raise PdbError("the public symbol %s lies in section %d, the image has %d sections"
                                   % (name, segment, len(self._sections)))
                addresses.add(self._sections[segment - 1] + offset)
            if len(addresses) > 1:
                raise PdbError("the public symbol %s has %d different addresses, so none is used"
                               % (name, len(addresses)))
        return addresses.pop()

    def _locate(self, record, path):
        """(offset from the record's start, type index) of the member at the end of a dotted path."""
        offset, type_index, current = 0, None, record
        parts = path.split(".")
        for step, part in enumerate(parts):
            if current is None:
                raise KeyError("%s.%s: %s is not a record" % (record.name, path, ".".join(parts[:step])))
            places = self._types.members(current).get(part)
            if not places:
                raise KeyError("%s.%s" % (record.name, ".".join(parts[:step + 1])))
            if len(places) > 1:
                raise PdbError("%s holds the member name %s %d times" % (current.name, part, len(places)))
            member_offset, type_index = places[0]
            offset += member_offset
            if step < len(parts) - 1:
                current = self._types.record(type_index)
        return offset, type_index


def read_pdb(path):
    """Read the symbol file at path and return its Symbols.

    Raises PdbError, with the path and the reason, for a file that is not in the expected shape. Raises
    OSError when the file cannot be opened. The whole file is read into memory (a kernel's is about 12 MB)."""
    with open(path, "rb") as stream:
        data = stream.read()
    with _in_file(path):
        streams = _Streams(data)
        guid, info_age = _identity(streams.stream(INFO_STREAM, "info stream"))
        age, symbol_stream, section_stream = _dbi(streams.stream(DBI_STREAM, "DBI stream"))
        types = _Types(streams.stream(TPI_STREAM, "type stream"))
        sections = _sections(streams.stream(section_stream, "section header stream"))
        publics = _publics(streams.stream(symbol_stream, "symbol record stream"))
    return Symbols(path, guid, age, info_age, types, sections, publics)
