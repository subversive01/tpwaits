"""tpwaits.own.pe -- the header of a program file as Windows maps it into memory, and its debug record.

WHAT IT IS
    Two questions about a program file (an .exe or .dll, the kernel included) that lies mapped in memory:
    - codeview(): which symbol file belongs to it. The answer is its CodeView record ("RSDS"): a GUID, an age
      and the symbol file's name, which together name exactly one symbol file;
    - image_size(): how many bytes the mapped file spans (SizeOfImage).

WHY IT EXISTS
    The own reader ties the kernel in a capture to its symbol file by this record (tpwaits/own/kernel.py),
    and later reads the same record of ntdll.dll in each program. This module is the one owner of the
    parsing, so both are read the same way (design/OWN-READER.md, section 3). The list of exported names is
    read elsewhere, on purpose: its reason texts are facts. That is read_exports, today in the plugin
    (tpwaits/volplugin/tpwaits_plugin.py), and in tpwaits/collect.py once slice S1 moves it there.

THE RULES
    - It is given a read(address, length) that returns the bytes, or None when any of them is not in the
      capture. It never takes zeros for memory that is not there.
    - Only addresses relative to the image (RVAs) are used. The debug entry's PointerToRawData is a place in
      the file on disk and means nothing in memory, so it is never read.
    - Nothing is guessed. A header or record that is not in the expected shape is refused with one plain
      reason; a debug directory with more than one CodeView record is refused rather than one being picked.

SOURCES
    Microsoft, "PE Format" (learn.microsoft.com): the MS-DOS stub's e_lfanew at 0x3C, the "PE\\0\\0"
    signature, the 20-byte COFF file header, the optional header's magic (0x10B for PE32, 0x20B for PE32+),
    SizeOfImage, NumberOfRvaAndSizes and the data directories (entry 6 is the debug directory), and the
    28-byte IMAGE_DEBUG_DIRECTORY with type 2 for CodeView. The CodeView record "RSDS" (signature, 16-byte
    GUID, u32 age, file name ending in a zero byte): Microsoft's public debug-information documentation, as
    design/OWN-READER-MAPS.md item D2 records it. The GUID is laid out as Windows stores one: Data1 u32,
    Data2 u16, Data3 u16, little-endian, then Data4 as 8 bytes.
"""
import struct
from collections import namedtuple

# ---- the MS-DOS header and the PE signature ---------------------------------------------------------------

DOS_MAGIC = b"MZ"
E_LFANEW = struct.Struct("<I")        # where the PE signature starts, from the image's start
E_LFANEW_AT = 0x3C
DOS_HEADER_SIZE = 0x40
PE_SIGNATURE = b"PE\0\0"

# ---- the COFF file header (20 bytes after the signature) and the optional header --------------------------

# Machine, NumberOfSections, TimeDateStamp, PointerToSymbolTable, NumberOfSymbols, SizeOfOptionalHeader,
# Characteristics.
FILE_HEADER = struct.Struct("<HHIIIHH")
OPTIONAL_HEADER_AT = len(PE_SIGNATURE) + FILE_HEADER.size     # from the signature
MAGIC = struct.Struct("<H")
PE32, PE32_PLUS = 0x10B, 0x20B
SIZE_OF_IMAGE = struct.Struct("<I")
SIZE_OF_IMAGE_AT = 56                 # the same place in both forms
# Where NumberOfRvaAndSizes (u32) lies, and where the data directories (8 bytes each) start, by form.
DIRECTORY_COUNT = struct.Struct("<I")
DIRECTORY_COUNT_AT = {PE32: 92, PE32_PLUS: 108}
DIRECTORIES_AT = {PE32: 96, PE32_PLUS: 112}
DATA_DIRECTORY = struct.Struct("<II")  # VirtualAddress (an RVA), Size
DEBUG_DIRECTORY = 6

# ---- the debug directory and the CodeView record ----------------------------------------------------------

# Characteristics, TimeDateStamp, MajorVersion, MinorVersion, Type, SizeOfData, AddressOfRawData,
# PointerToRawData.
DEBUG_ENTRY = struct.Struct("<IIHHIIII")
DEBUG_TYPE_CODEVIEW = 2
# A kernel or ntdll.dll carries a handful of debug entries. The limit bounds the read of a damaged header.
MAX_DEBUG_ENTRIES = 32
RSDS = b"RSDS"
CODEVIEW_HEAD = struct.Struct("<4s16sI")   # signature, GUID, age; the file name follows
GUID_PARTS = struct.Struct("<IHH8s")
# Far above any path a linker writes; it bounds the read of a damaged record.
MAX_CODEVIEW_SIZE = 0x1000

CodeView = namedtuple("CodeView", "guid age pdb_name")
CodeView.__doc__ = """A program file's debug record.

guid      32 upper-case hex digits: Data1, Data2 and Data3 as numbers, then Data4's bytes in order. It is the
          form tpwaits/own/pdb.py gives a symbol file's GUID in, and the form of a symbol folder's name.
age       the record's age, an int.
pdb_name  the symbol file's name as the record writes it, sometimes a full path."""


def codeview(read, base):
    """The CodeView record of the program file mapped at virtual address `base`, as a CodeView.

    read(address, length) gives bytes, or None when any of them is not in the capture.
    Raises ValueError, with one plain reason that names the address, when the header or the record is not in
    the capture, is not in the expected shape, or holds no single CodeView record of the RSDS form."""
    header = _optional_header(read, base)
    directory = _debug_directory(read, base, header)
    size, rva = _the_codeview_entry(read, base, directory)
    return _rsds(read, base, size, rva)


def image_size(read, base):
    """SizeOfImage of the program file mapped at `base`, or None when its header is not in the capture, is
    not in the expected shape, or gives a size of 0."""
    try:
        header = _optional_header(read, base)
    except ValueError:
        return None
    raw = read(header.at + SIZE_OF_IMAGE_AT, SIZE_OF_IMAGE.size)
    if raw is None or len(raw) != SIZE_OF_IMAGE.size:
        return None
    return SIZE_OF_IMAGE.unpack(raw)[0] or None


def guid_text(raw):
    """The 16 bytes of a GUID as Windows stores one, as 32 upper-case hex digits (see CodeView.guid)."""
    data1, data2, data3, data4 = GUID_PARTS.unpack(raw)
    return "%08X%04X%04X%s" % (data1, data2, data3, data4.hex().upper())


# ---- the steps, in the order codeview() takes them -----------------------------------------------------------

_OptionalHeader = namedtuple("_OptionalHeader", "form at size")


def _fail(base, reason):
    return ValueError("the program file at 0x%x: %s" % (base, reason))


def _read(read, base, address, length, what):
    """The bytes, or ValueError naming `what` when they are not in the capture."""
    data = read(address, length)
    if data is None or len(data) != length:
        raise _fail(base, "%s is not in the capture" % what)
    return data


def _optional_header(read, base):
    """The optional header's form (PE32 or PE32_PLUS), its virtual address, and its size as the file header
    gives it (SizeOfOptionalHeader)."""
    dos = _read(read, base, base, DOS_HEADER_SIZE, "its MS-DOS header")
    if dos[:len(DOS_MAGIC)] != DOS_MAGIC:
        raise _fail(base, "it does not start with MZ")
    signature = base + E_LFANEW.unpack_from(dos, E_LFANEW_AT)[0]
    head = _read(read, base, signature, OPTIONAL_HEADER_AT + MAGIC.size, "its PE header")
    if head[:len(PE_SIGNATURE)] != PE_SIGNATURE:
        raise _fail(base, "there is no PE signature where its MS-DOS header points")
    form = MAGIC.unpack_from(head, OPTIONAL_HEADER_AT)[0]
    if form not in DIRECTORIES_AT:
        raise _fail(base, "its optional header has the magic 0x%x, neither PE32 (0x%x) nor PE32+ (0x%x)"
                    % (form, PE32, PE32_PLUS))
    size = FILE_HEADER.unpack_from(head, len(PE_SIGNATURE))[5]
    return _OptionalHeader(form, signature + OPTIONAL_HEADER_AT, size)


def _debug_directory(read, base, header):
    """(RVA, size in bytes) of the debug directory. The header must hold the entry, both by the count of
    data directories it gives and by its own size."""
    count_at = DIRECTORY_COUNT_AT[header.form]
    entry_at = DIRECTORIES_AT[header.form] + DEBUG_DIRECTORY * DATA_DIRECTORY.size
    if header.size < entry_at + DATA_DIRECTORY.size:
        raise _fail(base, "it has no debug directory (its optional header is %d bytes)" % header.size)
    count = DIRECTORY_COUNT.unpack(_read(read, base, header.at + count_at, DIRECTORY_COUNT.size,
                                         "its optional header"))[0]
    if count <= DEBUG_DIRECTORY:
        raise _fail(base, "it has no debug directory (it gives %d data directories)" % count)
    rva, size = DATA_DIRECTORY.unpack(_read(read, base, header.at + entry_at, DATA_DIRECTORY.size,
                                            "its optional header"))
    if rva == 0 or size == 0:
        raise _fail(base, "it has no debug directory")
    if size % DEBUG_ENTRY.size:
        raise _fail(base, "its debug directory is %d bytes, not whole entries of %d" % (size, DEBUG_ENTRY.size))
    if size // DEBUG_ENTRY.size > MAX_DEBUG_ENTRIES:
        raise _fail(base, "its debug directory has %d entries, more than the %d this reader reads"
                    % (size // DEBUG_ENTRY.size, MAX_DEBUG_ENTRIES))
    return rva, size


def _the_codeview_entry(read, base, directory):
    """(SizeOfData, AddressOfRawData) of the one CodeView entry in the debug directory."""
    rva, size = directory
    data = _read(read, base, base + rva, size, "its debug directory")
    found = [(entry[5], entry[6]) for entry in DEBUG_ENTRY.iter_unpack(data) if entry[4] == DEBUG_TYPE_CODEVIEW]
    if not found:
        raise _fail(base, "its debug directory has no CodeView entry")
    if len(found) > 1:
        raise _fail(base, "its debug directory has %d CodeView entries; this reader does not pick one"
                    % len(found))
    return found[0]


def _rsds(read, base, size, rva):
    """The CodeView record of `size` bytes at `rva`, which must be of the RSDS form."""
    if not CODEVIEW_HEAD.size < size <= MAX_CODEVIEW_SIZE:
        raise _fail(base, "its CodeView record is %d bytes; one of the RSDS form is more than %d and at most %d"
                    % (size, CODEVIEW_HEAD.size, MAX_CODEVIEW_SIZE))
    if rva == 0:
        raise _fail(base, "its CodeView record is not mapped into memory (it is kept only in the file)")
    data = _read(read, base, base + rva, size, "its CodeView record")
    signature, guid, age = CODEVIEW_HEAD.unpack_from(data)
    if signature != RSDS:
        raise _fail(base, "its CodeView record starts %r, not RSDS" % signature)
    name, end, _ = data[CODEVIEW_HEAD.size:].partition(b"\0")
    if not end:
        raise _fail(base, "the file name in its CodeView record has no end (no zero byte)")
    if not name:
        raise _fail(base, "the file name in its CodeView record is empty")
    try:
        text = name.decode("utf-8")
    except UnicodeDecodeError:
        raise _fail(base, "the file name in its CodeView record is not UTF-8") from None
    return CodeView(guid_text(guid), age, text)
