"""tests/_made_pdb.py -- writes tiny, valid Microsoft symbol files (PDB, MSF 7.00) for the tests.

WHY THIS EXISTS
    The tool's own symbol reader (tpwaits/own/pdb.py) must be tested on files whose every byte is known. The
    two real symbol files on the build machine are Microsoft's: they may be read, never copied or quoted. So
    the tests write their own small files, each holding exactly the case a test needs.

WHY IT SHARES NO CODE WITH THE READER
    If the writer and the reader shared a constant or a helper, one mistake in it would be made twice and the
    tests would still pass. So every number here is written out again from the public format pages, not
    imported:
        LLVM, "The MSF File Format"            https://llvm.org/docs/PDB/MsfFile.html
        LLVM, "The PDB Info Stream"            https://llvm.org/docs/PDB/PdbStream.html
        LLVM, "The PDB TPI and IPI Streams"    https://llvm.org/docs/PDB/TpiStream.html
        LLVM, "The PDB DBI Stream"             https://llvm.org/docs/PDB/DbiStream.html
        LLVM, "CodeView Type Records" and "CodeView Symbol Records", and Microsoft's public cvinfo.h
        Microsoft, "PE Format" (the 40-byte section header)

HOW A TEST USES IT
    types = Types()                         a type stream, built record by record
    index = types.add(LEAF, body)           each record gets the next type index, from 0x1000
    write_pdb(path, types=types, ...)       the whole file: container, identity, types, publics

    The body helpers (member, structure, union, bitfield, ...) build the bytes of one record. numeric() writes
    a number in any of CodeView's numeric forms, so a test can choose the form on purpose.

Made-up data only. Nothing here reads a real symbol file.
"""
import struct

# ---- the container (LLVM, "The MSF File Format") --------------------------------------------------------------
MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"     # 32 bytes at the start of the file
FREE_MAP_BLOCK = 1             # the free-block map in use: block 1 (block 2 is the other copy)
ABSENT = 0xFFFFFFFF            # a stream size meaning "this stream does not exist"

# ---- fixed stream numbers (LLVM, "The PDB File Format") -------------------------------------------------------
DBI_STREAM = 3

# ---- the info stream (LLVM, "The PDB Info Stream") ------------------------------------------------------------
INFO_VERSION_VC70 = 20000404

# ---- the type stream (LLVM, "The PDB TPI and IPI Streams") ----------------------------------------------------
TPI_VERSION_V80 = 20040203
TPI_HEADER_SIZE = 56
FIRST_TYPE_INDEX = 0x1000
NO_HASH_STREAM = 0xFFFF

# ---- leaf kinds (cvinfo.h) ------------------------------------------------------------------------------------
LF_MODIFIER = 0x1001
LF_FIELDLIST = 0x1203
LF_BITFIELD = 0x1205
LF_INDEX = 0x1404
LF_CLASS = 0x1504
LF_STRUCTURE = 0x1505
LF_UNION = 0x1506
LF_MEMBER = 0x150D
LF_NESTTYPE = 0x1510
# Numeric leaves: a u16 at or above 0x8000 names the form of the number that follows it.
LF_CHAR, LF_SHORT, LF_USHORT, LF_LONG, LF_ULONG = 0x8000, 0x8001, 0x8002, 0x8003, 0x8004
LF_REAL32, LF_REAL64, LF_REAL80, LF_REAL128 = 0x8005, 0x8006, 0x8007, 0x8008
LF_QUADWORD, LF_UQUADWORD = 0x8009, 0x800A
NUMERIC_FORMS = {LF_CHAR: "<b", LF_SHORT: "<h", LF_USHORT: "<H", LF_LONG: "<i", LF_ULONG: "<I",
                 LF_QUADWORD: "<q", LF_UQUADWORD: "<Q"}
REAL_WIDTHS = {LF_REAL32: 4, LF_REAL64: 8, LF_REAL80: 10, LF_REAL128: 16}
PAD_BASE = 0xF0                # a pad byte is 0xF0 + the number of pad bytes left, itself included

# Record properties (cvinfo.h, CV_prop_t).
PROP_FORWARD_REF = 0x80
PROP_HAS_UNIQUE_NAME = 0x200

# Simple (built-in) types (cvinfo.h): below 0x1000 no record is written for them.
T_UCHAR, T_ULONG, T_UQUAD = 0x20, 0x22, 0x23
T_64PVOID = 0x603

# ---- the DBI stream (LLVM, "The PDB DBI Stream") --------------------------------------------------------------
DBI_VERSION_V70 = 19990903
MACHINE_AMD64 = 0x8664
DEBUG_HEADER_SLOTS = 11        # the optional debug header: eleven u16 stream numbers
SECTION_HEADER_SLOT = 5        # slot 5 names the stream holding the image's section headers
NO_STREAM16 = 0xFFFF

# ---- symbol records (CodeView Symbol Records; cvinfo.h) -------------------------------------------------------
S_PUB32 = 0x110E
S_PROCREF = 0x1125


# ---- numbers and names inside records -------------------------------------------------------------------------

def numeric(value, form=None):
    """A CodeView number. With no form: the value itself as a u16 when it is below 0x8000, else an error (the
    test must choose a form). With a form: that numeric leaf, then the value in that form."""
    if form is None:
        if not 0 <= value < 0x8000:
            raise ValueError("choose a numeric form for %r" % (value,))
        return struct.pack("<H", value)
    if form in REAL_WIDTHS:
        return struct.pack("<H", form) + bytes(REAL_WIDTHS[form])
    return struct.pack("<H", form) + struct.pack(NUMERIC_FORMS[form], value)


def name(text):
    """A zero-terminated name."""
    return text.encode("ascii") + b"\x00"


def pad_to_four(data, already=0):
    """data followed by the pad bytes that bring (already + its length) to a multiple of four."""
    missing = (-(already + len(data))) % 4
    return data + bytes(PAD_BASE + left for left in range(missing, 0, -1))


# ---- record bodies --------------------------------------------------------------------------------------------

def member(field_name, type_index, offset, form=None):
    """One LF_MEMBER sub-record: u16 attributes, u32 type, numeric offset, name."""
    return struct.pack("<HHI", LF_MEMBER, 3, type_index) + numeric(offset, form) + name(field_name)


def index_continuation(type_index):
    """One LF_INDEX sub-record: the field list goes on in the list with this index."""
    return struct.pack("<HHI", LF_INDEX, 0, type_index)


def nested_type(field_name, type_index):
    """One LF_NESTTYPE sub-record (a kind of sub-record the reader does not read)."""
    return struct.pack("<HHI", LF_NESTTYPE, 0, type_index) + name(field_name)


def field_list(*subrecords):
    """An LF_FIELDLIST body: the sub-records, each padded so the next one starts on a four-byte boundary."""
    body = b""
    for item in subrecords:
        body += pad_to_four(item, already=len(body))
    return body


def structure(record_name, fields, size, *, unique=None, forward=False, size_form=None, count=1):
    """An LF_STRUCTURE (or LF_CLASS) body: u16 count, u16 properties, u32 field list, u32 derived,
    u32 vshape, numeric size, name, then the unique name when the property says there is one."""
    properties = (PROP_FORWARD_REF if forward else 0) | (PROP_HAS_UNIQUE_NAME if unique else 0)
    body = struct.pack("<HHIII", count, properties, fields, 0, 0) + numeric(size, size_form) + name(record_name)
    return body + (name(unique) if unique else b"")


def union(record_name, fields, size, *, unique=None, forward=False):
    """An LF_UNION body: u16 count, u16 properties, u32 field list, numeric size, name, unique name."""
    properties = (PROP_FORWARD_REF if forward else 0) | (PROP_HAS_UNIQUE_NAME if unique else 0)
    body = struct.pack("<HHI", 1, properties, fields) + numeric(size) + name(record_name)
    return body + (name(unique) if unique else b"")


def bitfield(base_type, length, position):
    """An LF_BITFIELD body: u32 base type, u8 length in bits, u8 position of the lowest bit."""
    return struct.pack("<IBB", base_type, length, position)


def modifier(type_index, attributes=2):
    """An LF_MODIFIER body: u32 type, u16 attributes (2 is volatile)."""
    return struct.pack("<IH", type_index, attributes)


class Types:
    """A type stream under construction. Each record added gets the next type index."""

    def __init__(self):
        self.records = []

    def add(self, leaf, body):
        """Add one record and return its type index."""
        self.records.append(self.encode(leaf, body))
        return FIRST_TYPE_INDEX + len(self.records) - 1

    def add_raw(self, data):
        """Add bytes exactly as given, for a record a test breaks on purpose. Returns its would-be index."""
        self.records.append(data)
        return FIRST_TYPE_INDEX + len(self.records) - 1

    @staticmethod
    def encode(leaf, body):
        """u16 length (not counting itself), u16 leaf, body, padded to four bytes."""
        content = pad_to_four(struct.pack("<H", leaf) + body, already=2)
        return struct.pack("<H", len(content)) + content

    def stream(self):
        """The whole type stream: the 56-byte header, then the records."""
        records = b"".join(self.records)
        header = struct.pack("<IIIIIHHIIiIiIiI", TPI_VERSION_V80, TPI_HEADER_SIZE, FIRST_TYPE_INDEX,
                             FIRST_TYPE_INDEX + len(self.records), len(records), NO_HASH_STREAM, NO_HASH_STREAM,
                             4, 0, 0, 0, 0, 0, 0, 0)
        return header + records


# ---- the other streams ----------------------------------------------------------------------------------------

def guid_bytes(data1, data2, data3, data4):
    """A GUID as Windows stores it: Data1 u32, Data2 u16, Data3 u16 (all little-endian), then 8 raw bytes."""
    return struct.pack("<IHH", data1, data2, data3) + bytes(data4)


def info_stream(guid, age):
    """Stream 1: u32 version, u32 signature (a time stamp), u32 age, 16-byte GUID, then an empty name map."""
    return struct.pack("<III", INFO_VERSION_VC70, 0x5F5E100, age) + guid + struct.pack("<II", 0, 0)


def section_headers(sections):
    """The image's section headers, 40 bytes each: name, VirtualSize, VirtualAddress, and zeros after."""
    return b"".join(struct.pack("<8sII24x", label.encode("ascii"), size, address)
                    for label, address, size in sections)


def public(symbol_name, segment, offset, kind=S_PUB32):
    """One S_PUB32 record: u16 length (not counting itself), u16 kind, u32 flags, u32 offset, u16 segment, name;
    padded to four bytes with zeros."""
    body = struct.pack("<HIIH", kind, 0, offset, segment) + name(symbol_name)
    body += bytes((-(2 + len(body))) % 4)
    return struct.pack("<H", len(body)) + body


def dbi_stream(age, symbol_stream, section_stream, substream_filler=(8, 4, 4, 4, 0, 4), *,
               debug_slots=DEBUG_HEADER_SLOTS, other_slots=None):
    """Stream 3: the 64-byte header, six substreams of filler bytes (module info, section contributions,
    section map, file info, type server map, EC), then the optional debug header whose slot 5 names the
    section header stream. The filler is junk on purpose, so a reader that misplaces it reads wrong numbers.

    debug_slots   how many u16 slots the optional debug header holds (eleven in the format)
    other_slots   {slot: stream number} for other slots, such as 3 and 4 (OmapToSrc, OmapFromSrc)"""
    module, contributions, section_map, files, server_map, ec = substream_filler
    slots = [NO_STREAM16] * DEBUG_HEADER_SLOTS
    if section_stream is not None:
        slots[SECTION_HEADER_SLOT] = section_stream
    for slot, stream in (other_slots or {}).items():
        slots[slot] = stream
    debug_header = struct.pack("<%dH" % debug_slots, *slots[:debug_slots])
    header = struct.pack("<iIIHHHHHHiiiiiIiiHHI", -1, DBI_VERSION_V70, age, NO_STREAM16, 0, NO_STREAM16, 0,
                         symbol_stream, 0, module, contributions, section_map, files, server_map, 0,
                         len(debug_header), ec, 0, MACHINE_AMD64, 0)
    filler = bytes([0xEE]) * (module + contributions + section_map + files + server_map + ec)
    return header + filler + debug_header


# ---- the container --------------------------------------------------------------------------------------------

def msf(streams, block_size=4096):
    """A whole MSF file holding these streams (bytes, or None for an absent stream), in order from stream 0."""
    blocks = {}

    def free_map_block(number):
        return number % block_size in (1, 2)

    next_block = [3]

    def take(data):
        """Store data in fresh blocks; return their numbers."""
        numbers = []
        for start in range(0, len(data), block_size):
            while free_map_block(next_block[0]):
                next_block[0] += 1
            blocks[next_block[0]] = data[start:start + block_size].ljust(block_size, b"\x00")
            numbers.append(next_block[0])
            next_block[0] += 1
        return numbers

    lists = [take(data) if data is not None else [] for data in streams]
    directory = struct.pack("<I", len(streams))
    directory += b"".join(struct.pack("<I", ABSENT if data is None else len(data)) for data in streams)
    directory += b"".join(struct.pack("<%dI" % len(numbers), *numbers) for numbers in lists)
    directory_blocks = take(directory)
    block_map = take(struct.pack("<%dI" % len(directory_blocks), *directory_blocks))[0]
    total = next_block[0]
    superblock = MAGIC + struct.pack("<IIIIII", block_size, FREE_MAP_BLOCK, total, len(directory), 0, block_map)
    out = bytearray(superblock.ljust(block_size, b"\x00"))
    for number in range(1, total):
        out += blocks.get(number, b"\xFF" * block_size)
    return bytes(out)


def msf_with_directory(sizes, lists, contents, block_size=512):
    """A whole MSF file whose stream directory is given as is, so a test can list one block many times or
    claim a stream size the file cannot hold.

    sizes      the size of each stream, in order from stream 0
    lists      the block numbers of each stream, written as given
    contents   {block number: bytes} for the data blocks, numbered from 3 (blocks 1 and 2 are the free maps)
    The directory and the block map take the two blocks after the highest data block."""
    directory = struct.pack("<I", len(sizes)) + struct.pack("<%dI" % len(sizes), *sizes)
    directory += b"".join(struct.pack("<%dI" % len(numbers), *numbers) for numbers in lists)
    directory_block = max(contents) + 1
    block_map = directory_block + 1
    blocks = dict(contents)
    blocks[directory_block] = directory
    blocks[block_map] = struct.pack("<I", directory_block)
    superblock = MAGIC + struct.pack("<IIIIII", block_size, FREE_MAP_BLOCK, block_map + 1, len(directory), 0,
                                     block_map)
    out = bytearray(superblock.ljust(block_size, b"\x00"))
    for number in range(1, block_map + 1):
        out += blocks.get(number, b"\xFF" * block_size).ljust(block_size, b"\x00")
    return bytes(out)


def write_pdb(path, *, types, guid=guid_bytes(0x12345678, 0x9ABC, 0xDEF0, range(1, 9)), info_age=5, dbi_age=1,
              sections=(), publics=(), block_size=4096, extra_streams=0):
    """Write one whole symbol file and return its bytes.

    types          a Types
    guid, ages     the identity: the age in stream 1 and the age in the DBI header are given apart on purpose
    sections       [(name, virtual address, virtual size)], the image's sections in order (segment 1 first)
    publics        bytes of symbol records (public() joined), for the symbol record stream
    extra_streams  absent streams added at the end, to make the directory longer"""
    streams = [b"", info_stream(guid, info_age), types.stream(), None, None, section_headers(sections),
               b"".join(publics)]
    streams[DBI_STREAM] = dbi_stream(dbi_age, symbol_stream=6, section_stream=5)
    streams += [None] * extra_streams
    data = msf(streams, block_size)
    with open(path, "wb") as stream:
        stream.write(data)
    return data
