"""Made-up physical memory with real x64 page tables, and the two capture files it can be written as.

WHAT IT IS
    A test helper. Image holds made-up physical memory, page by page, and builds four-level x64 page tables
    in it: 4 KB, 2 MB and 1 GB pages, and the entries Windows leaves when a page is not present (transition,
    prototype, plain not present). write_raw and write_elf write the memory out as a raw image or as an ELF
    core file laid out the way QEMU's dump-guest-memory writes one, with gaps, PN_XNUM and a QEMU note.

WHY IT EXISTS
    The own reader (tpwaits/own/capture.py and paging.py) must be tested on bytes laid out exactly as the
    formats define them, and no real capture may be on this machine. This file is written from the public
    definitions (Intel's 64-bit paging, the ELF-64 core file, QEMU's dump layout, Windows' page-table entry
    bits as the public kernel symbols name them) and shares no code with the reader, so a mistake in the
    reader is not copied into its tests.

Everything here is made-up data.
"""
import struct

PAGE = 0x1000
LARGE_2MB = 0x200000
LARGE_1GB = 0x40000000

# Page-table entry bits. Intel SDM Vol. 3A, 4.5 (Present, R/W, PS, the frame), and the public kernel symbols
# for Windows' own bits (_MMPTE_SOFTWARE.Prototype bit 10, .Transition bit 11, _MMPTE_PROTOTYPE.ProtoAddress
# bits 16-63).
PRESENT = 1 << 0
WRITABLE = 1 << 1
LARGE = 1 << 7
PROTOTYPE = 1 << 10
TRANSITION = 1 << 11
FRAME = 0x000FFFFFFFFFF000
PROTO_SHIFT = 16
# A prototype entry whose address part is this value says "look at the region record".
LOOK_AT_REGION = 0xFFFFFFFF0000
MASK48 = (1 << 48) - 1

# The shift of the table index at each level, from the top table down (Intel SDM Vol. 3A, 4.5).
SHIFTS = (39, 30, 21, 12)
LEVEL = {"pml4": 0, "pdpt": 1, "pd": 2, "pt": 3}

# ELF-64 (System V gABI) and QEMU's dump layout (qemu dump/dump.c, target/i386/arch_dump.c).
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
SECTION_HEADER = struct.Struct("<IIQQQQIIQQ")
NOTE_HEADER = struct.Struct("<III")
PT_LOAD, PT_NOTE = 1, 4
ET_CORE, EM_X86_64 = 4, 62
PN_XNUM = 0xFFFF
# QEMUCPUState: version and size (u32 each), 18 registers (u64 each), 10 segment records of 24 bytes, then
# cr[0..4] and kernel_gs_base. So cr[3] sits at 8 + 18*8 + 10*24 + 3*8 = 416, and the record is 440 bytes.
QEMU_STATE_SIZE = 440
QEMU_CR3_AT = 416


class Image:
    """Made-up physical memory, kept page by page so that a 1 GB page needs no 1 GB of bytes."""

    def __init__(self, first_free=0x10000):
        self.pages = {}               # physical page number -> bytearray(PAGE)
        self.next_free = first_free   # where alloc() hands out memory next

    def alloc(self, size=PAGE, align=PAGE):
        """A fresh physical address, `align`-aligned, with `size` bytes reserved after it (zeros)."""
        start = -(-self.next_free // align) * align
        self.next_free = start + size
        for number in range(start // PAGE, (start + size + PAGE - 1) // PAGE):
            self.pages.setdefault(number, bytearray(PAGE))
        return start

    def poke(self, address, data):
        """Write bytes at a physical address, across pages if need be."""
        for at, byte in enumerate(data):
            self.pages.setdefault((address + at) // PAGE, bytearray(PAGE))[(address + at) % PAGE] = byte

    def peek(self, address, length):
        """The bytes at a physical address; pages never written read as zeros here (not in a reader)."""
        out = bytearray()
        while len(out) < length:
            at = address + len(out)
            take = min(length - len(out), PAGE - at % PAGE)
            out += self.pages.get(at // PAGE, bytes(PAGE))[at % PAGE:at % PAGE + take]
        return bytes(out)

    def top(self):
        """The first physical address past the highest page written."""
        return (max(self.pages) + 1) * PAGE

    # ---- page tables ------------------------------------------------------------------------------------

    def new_space(self):
        """A fresh, empty top table (PML4). Its address is the space's page-table base (CR3)."""
        return self.alloc()

    def _entry_at(self, table, address, level):
        return table + ((address >> SHIFTS[level]) & 0x1FF) * 8

    def _read_entry(self, at):
        return struct.unpack("<Q", self.peek(at, 8))[0]

    def _table_for(self, dtb, address, depth):
        """The physical address of the table at `depth` (0 = PML4) on the way to `address`, made if missing."""
        table = dtb
        for level in range(depth):
            at = self._entry_at(table, address, level)
            entry = self._read_entry(at)
            if entry == 0:
                entry = self.alloc() | PRESENT | WRITABLE
                self.poke(at, struct.pack("<Q", entry))
            if entry & LARGE:
                raise ValueError("a large page is already mapped over 0x%x" % address)
            table = entry & FRAME
        return table

    def map(self, dtb, va, pa, size, large=None, present=True, transition=False, prototype=None):
        """Map `size` bytes at virtual `va` to physical `pa` in the space whose top table is `dtb`.

        large: None for 4 KB pages, LARGE_2MB or LARGE_1GB for large pages.
        present=False writes the frame but leaves the Present bit clear: a reader that ignored the bit would
        find real bytes there. transition=True writes Windows' transition entry (not present, frame kept).
        prototype=<kernel virtual address of a prototype entry> (or LOOK_AT_REGION) writes a prototype
        entry; `pa` is then not used. va may be given in the 48-bit or the full form."""
        step = large or PAGE
        if va % step or size % step or (pa is not None and pa % step):
            raise ValueError("va, pa and size must be multiples of the page size")
        depth = {None: 3, LARGE_2MB: 2, LARGE_1GB: 1}[large]
        for done in range(0, size, step):
            table = self._table_for(dtb, va + done, depth)
            if prototype is not None:
                entry = PROTOTYPE | ((prototype & MASK48) << PROTO_SHIFT)
            else:
                entry = (pa + done) | (LARGE if large else 0) | WRITABLE
                if transition:
                    entry |= TRANSITION
                elif present:
                    entry |= PRESENT
            self.poke(self._entry_at(table, va + done, depth), struct.pack("<Q", entry))

    def entry_address(self, dtb, va, level):
        """The physical address of the entry for `va` at a level ("pml4", "pdpt", "pd" or "pt")."""
        table = dtb
        for depth in range(LEVEL[level]):
            table = self._read_entry(self._entry_at(table, va, depth)) & FRAME
        return self._entry_at(table, va, LEVEL[level])

    def clear_present(self, dtb, va, level):
        """Clear only the Present bit of the entry for `va` at `level`; the frame stays in the entry."""
        at = self.entry_address(dtb, va, level)
        self.poke(at, struct.pack("<Q", self._read_entry(at) & ~PRESENT))

    def prototype_entry(self, pa, transition=False):
        """The 8 bytes of a prototype page-table entry that holds physical page `pa` (valid or transition)."""
        return struct.pack("<Q", pa | WRITABLE | (TRANSITION if transition else PRESENT))


# ---- the two capture files ---------------------------------------------------------------------------------

def write_raw(path, image, zero=(), length=None):
    """A raw image: file offset = physical address. Ranges in `zero` are written as zero pads, the way a raw
    acquisition fills memory it may not read. `length` cuts the file there; by default it ends at the top
    page. Pages never written read as zeros (the file is sparse)."""
    length = image.top() if length is None else length
    with open(path, "wb") as out:
        out.truncate(length)
        for number, page in sorted(image.pages.items()):
            data = bytearray(page)
            for start, end in zero:
                for at in range(max(start, number * PAGE), min(end, (number + 1) * PAGE)):
                    data[at - number * PAGE] = 0
            if number * PAGE < length:
                out.seek(number * PAGE)
                out.write(bytes(data[:length - number * PAGE]))


def runs(image):
    """The physical ranges (start, end) that hold written pages, each run of adjacent pages as one range."""
    found = []
    for number in sorted(image.pages):
        if found and found[-1][1] == number * PAGE:
            found[-1][1] += PAGE
        else:
            found.append([number * PAGE, (number + 1) * PAGE])
    return [tuple(pair) for pair in found]


def qemu_note(cr3, desc_size=QEMU_STATE_SIZE, state_size=QEMU_STATE_SIZE):
    """One 'QEMU' note (type 0) holding a QEMUCPUState whose cr[3] is `cr3`.

    desc_size cuts the note's description to that many bytes (the note says so in its own descsz).
    state_size is the size the state records in its own size field."""
    state = bytearray(QEMU_STATE_SIZE)
    struct.pack_into("<II", state, 0, 1, state_size)
    struct.pack_into("<Q", state, QEMU_CR3_AT, cr3)
    return _note(b"QEMU\0", 0, bytes(state[:desc_size]))


def core_note():
    """One 'CORE' NT_PRSTATUS note (type 1), as QEMU writes beside its own; its content is not read."""
    return _note(b"CORE\0", 1, bytes(336))


def _note(name, kind, desc):
    def padded(data):
        return data + bytes(-len(data) % 4)
    return NOTE_HEADER.pack(len(name), len(desc), kind) + padded(name) + padded(desc)


def write_elf(path, image, ranges=None, cr3s=(), pn_xnum=False, memsz_extra=0, cut_at=None,
              elf_class=2, elf_type=ET_CORE, machine=EM_X86_64, qemu_desc_size=QEMU_STATE_SIZE,
              qemu_state_size=QEMU_STATE_SIZE):
    """An ELF-64 core file laid out as QEMU's dump-guest-memory writes one: the header, the PT_NOTE program
    header first, one PT_LOAD per range, the notes, then the memory.

    ranges: the physical ranges (start, end) to put in the file; memory outside them is a gap. By default,
    every run of written pages. cr3s: one QEMU note per value (plus a CORE note before each). pn_xnum:
    store the program-header count in section header 0, as for very many segments. memsz_extra: added to
    p_memsz of the LAST range only, so its tail is described but not in the file. cut_at: cut the finished
    file to this many bytes. elf_class, elf_type and machine: change the header to make a file of another
    kind. qemu_desc_size and qemu_state_size: passed to each qemu_note, to make a QEMU note of another
    shape. Ranges are written in the order given, so a test can give them out of order."""
    ranges = runs(image) if ranges is None else list(ranges)
    notes = b"".join(core_note() + qemu_note(cr3, qemu_desc_size, qemu_state_size) for cr3 in cr3s)
    count = 1 + len(ranges)
    headers_at = ELF_HEADER.size
    section_at = headers_at + count * PROGRAM_HEADER.size if pn_xnum else 0
    notes_at = headers_at + count * PROGRAM_HEADER.size + (SECTION_HEADER.size if pn_xnum else 0)
    data_at = -(-(notes_at + len(notes)) // PAGE) * PAGE

    ident = b"\x7fELF" + bytes([elf_class, 1, 1]) + bytes(9)
    out = bytearray(ELF_HEADER.pack(ident, elf_type, machine, 1, 0, headers_at, section_at, 0,
                                     ELF_HEADER.size, PROGRAM_HEADER.size, PN_XNUM if pn_xnum else count,
                                     SECTION_HEADER.size, 1 if pn_xnum else 0, 0))
    out += PROGRAM_HEADER.pack(PT_NOTE, 0, notes_at, 0, 0, len(notes), len(notes), 0)
    offset = data_at
    for index, (start, end) in enumerate(ranges):
        extra = memsz_extra if index == len(ranges) - 1 else 0
        out += PROGRAM_HEADER.pack(PT_LOAD, 0, offset, 0, start, end - start, end - start + extra, 0)
        offset += end - start
    if pn_xnum:
        out += SECTION_HEADER.pack(0, 0, 0, 0, 0, 0, 0, count, 0, 0)    # sh_info = the real count
    out += notes
    out += bytes(data_at - len(out))
    for start, end in ranges:
        out += image.peek(start, end - start)
    if cut_at is not None:
        del out[cut_at:]
    with open(path, "wb") as stream:
        stream.write(out)


# ---- a made-up kernel, and the three things that lead a reader to it ---------------------------------------
#
# Used by tests/test_own_kernel.py only; nothing above uses it. Written from the public definitions, not from
# the reader: Microsoft's "PE Format" page (the DOS header's e_lfanew at 0x3C, the "PE\0\0" signature, the
# 20-byte COFF file header, the PE32 and PE32+ optional headers, data directory 6 for debug data, the 28-byte
# IMAGE_DEBUG_DIRECTORY entry, debug type 2 for CodeView), the CodeView "RSDS" record as Microsoft's tools
# write it ("RSDS", the GUID as Windows stores one, the age, then the file name ending in a zero byte),
# Windows' self-referencing top page-table entry, and the processor start block in low memory as public
# write-ups describe it.

ACCESSED = 1 << 5
DIRTY = 1 << 6
NO_EXECUTE = 1 << 63
USER = 1 << 2

E_LFANEW_AT = 0x3C
PE_SIGNATURE = b"PE\0\0"
MACHINE_AMD64 = 0x8664
PE32_MAGIC, PE32_PLUS_MAGIC = 0x10B, 0x20B
OPTIONAL_HEADER_SIZE = {PE32_MAGIC: 0xE0, PE32_PLUS_MAGIC: 0xF0}
DIRECTORIES_AT = {PE32_MAGIC: 96, PE32_PLUS_MAGIC: 112}      # inside the optional header
SIZE_OF_IMAGE_AT = 56                                        # inside the optional header, both forms
DIRECTORY_COUNT = 16
DEBUG_DIRECTORY = 6
DEBUG_ENTRY_SIZE = 28
DEBUG_TYPE_CODEVIEW = 2
DEBUG_TYPE_POGO = 13          # another kind of debug data a linker writes; a reader passes it by

# The processor start block: its first 8 bytes, with bits 8-15 (the jump's distance) masked off, hold
# START_BLOCK_VALUE; the kernel's page-table base is at START_BLOCK_CR3_AT.
START_BLOCK_VALUE = 0x00000001000600E9
START_BLOCK_JUMP = 0x5D00     # a jump distance in bits 8-15, which the mask must ignore
START_BLOCK_CR3_AT = 0xA0


def guid_bytes(data1, data2, data3, data4):
    """A GUID as Windows stores one: Data1 u32, Data2 u16, Data3 u16 (little-endian), then 8 bytes as they are."""
    return struct.pack("<IHH", data1, data2, data3) + bytes(data4)


def codeview_record(guid, age, file_name, signature=b"RSDS", terminated=True):
    """The bytes of a CodeView record: the signature, the 16 GUID bytes, the age (u32), the file name."""
    return signature + guid + struct.pack("<I", age) + file_name + (b"\0" if terminated else b"")


def debug_entry(kind, size, rva):
    """One IMAGE_DEBUG_DIRECTORY entry: Characteristics, TimeDateStamp, MajorVersion, MinorVersion, Type,
    SizeOfData, AddressOfRawData, PointerToRawData (a file offset, which a reader of memory must not use)."""
    return struct.pack("<IIHHIIII", 0, 0x5F5E100, 0, 0, kind, size, rva, 0x7777)


def program_header(size_of_image, entries, debug_at=0x200, magic=PE32_PLUS_MAGIC, e_lfanew=0x100,
                   debug_size=None, directory_count=DIRECTORY_COUNT, signature=PE_SIGNATURE, length=PAGE):
    """The first `length` bytes of a program file as Windows maps it: the DOS header, the PE headers, and a
    debug directory of `entries` (debug_entry() results joined) at `debug_at`. debug_size overrides the size
    the data directory gives (by default the size of the entries)."""
    data = bytearray(length)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, E_LFANEW_AT, e_lfanew)
    data[e_lfanew:e_lfanew + 4] = signature
    struct.pack_into("<HHIIIHH", data, e_lfanew + 4, MACHINE_AMD64, 0, 0, 0, 0, OPTIONAL_HEADER_SIZE[magic], 0)
    optional = e_lfanew + 24
    struct.pack_into("<H", data, optional, magic)
    struct.pack_into("<I", data, optional + SIZE_OF_IMAGE_AT, size_of_image)
    directories = optional + DIRECTORIES_AT[magic]
    struct.pack_into("<I", data, directories - 4, directory_count)          # NumberOfRvaAndSizes
    size = len(entries) if debug_size is None else debug_size
    struct.pack_into("<II", data, directories + DEBUG_DIRECTORY * 8, debug_at if entries else 0, size)
    data[debug_at:debug_at + len(entries)] = entries
    return data


def kernel_header(guid, age, file_name=b"ntkrnlmp.pdb", size_of_image=0x00A00000, codeview_at=0x400, **options):
    """The first page of a made-up kernel image: a POGO entry first, then one CodeView entry whose record lies
    in the same page at `codeview_at`. options are passed to codeview_record (signature, terminated)."""
    record = codeview_record(guid, age, file_name, **options)
    entries = debug_entry(DEBUG_TYPE_POGO, 0x40, 0x600) + debug_entry(DEBUG_TYPE_CODEVIEW, len(record), codeview_at)
    page = program_header(size_of_image, entries)
    page[codeview_at:codeview_at + len(record)] = record
    return page


def self_reference(image, dtb, index, flags=PRESENT | WRITABLE | ACCESSED | DIRTY | NO_EXECUTE):
    """Make entry `index` of the top table at `dtb` point back at that table, as Windows does for one
    kernel-half entry (the index is random since Windows 10 1607)."""
    image.poke(dtb + index * 8, struct.pack("<Q", dtb | flags))


def start_block(image, at, cr3):
    """A processor start block at physical `at` (a page in the first megabyte) naming `cr3`."""
    image.poke(at, struct.pack("<Q", START_BLOCK_VALUE | START_BLOCK_JUMP))
    image.poke(at + START_BLOCK_CR3_AT, struct.pack("<Q", cr3))
