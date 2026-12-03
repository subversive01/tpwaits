"""tpwaits.own.capture -- physical memory from a capture file: a raw image, or a QEMU ELF core file.

WHAT IT IS
    The lowest layer of the own reader. It answers one question: the bytes at this physical address, or
    "not in the file". It knows nothing of paging or of Windows. tpwaits/own/paging.py builds address
    spaces on top of it.

WHY IT EXISTS
    The tool reads captures without Volatility (design/OWN-READER.md). The scope is two formats only:
    - a raw image, where the file offset is the physical address (WinPmem's raw output);
    - an ELF-64 core file as QEMU's dump-guest-memory writes it, where each PT_LOAD program header names a
      physical range and where its bytes lie in the file.
    A file of another known kind (a crash dump, a zip container, a hibernation file, a compressed file) is
    refused with one line naming the kind. A file is taken as raw only when no known header is found.

THE RULE ABOVE ALL
    A read is whole or it fails. Memory that is not in the file (between ELF segments, past a segment's
    bytes, past the end of a raw image) is never returned as zeros. A raw image cannot tell a pad of zeros
    from memory that held zeros: it holds every address up to its end, so its zeros are its content.

ONE LIMIT
    The file is read through a read-only memory map, so it must not change while it is open (see Physical).

SOURCES
    ELF-64: the System V gABI (ELF-64 Object File Format). QEMU's layout and its note: QEMU's public source,
    dump/dump.c and target/i386/arch_dump.c (QEMUCPUState, version 1). The headers of the refused kinds: see
    KNOWN_KINDS.
"""
import bisect
import mmap
import os
import stat
import struct

# ---- the ELF-64 core file (System V gABI) --------------------------------------------------------------

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1                # little-endian
ELFDATA2MSB = 2                # big-endian
ET_CORE = 4
EM_X86_64 = 62
PT_LOAD = 1
PT_NOTE = 4
# e_phnum holds this when the real count does not fit; the count is then in section header 0's sh_info.
PN_XNUM = 0xFFFF

# Elf64_Ehdr: e_ident[16], e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize,
# e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx.
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
EI_CLASS = 4                   # byte positions inside e_ident
EI_DATA = 5
# Elf64_Phdr: p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align.
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
# Elf64_Shdr: sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign,
# sh_entsize.
SECTION_HEADER = struct.Struct("<IIQQQQIIQQ")
# Elf64_Nhdr: n_namesz, n_descsz, n_type. Name and description are each padded to 4 bytes, as QEMU writes.
NOTE_HEADER = struct.Struct("<III")
NOTE_ALIGN = 4

# ---- QEMU's own note (target/i386/arch_dump.c) ---------------------------------------------------------

QEMU_NOTE_NAME = b"QEMU"
QEMU_NOTE_TYPE = 0
QEMU_STATE_VERSION = 1
# QEMUCPUState: u32 version, u32 size, 18 registers of 8 bytes (rax..r15, rip, rflags), 10 segment records
# of 24 bytes (cs, ds, es, fs, gs, ss, ldt, tr, gdt, idt), then u64 cr[5]. cr[3] is at 8 + 144 + 240 + 24.
QEMU_STATE_HEAD = struct.Struct("<II")
QEMU_CR3_AT = 416
QEMU_CR3 = struct.Struct("<Q")

# ---- kinds of file that are out of scope (design/OWN-READER.md, section 9, A17) ------------------------

# (bytes the file starts with, the kind in plain words). Each is the documented start of its format:
# Windows crash dumps begin "PAGE" then "DU64" or "DUMP" (DUMP_HEADER64 / DUMP_HEADER32, Microsoft's public
# wdm.h and debugger documentation); a minidump begins "MDMP" (MINIDUMP_HEADER, Microsoft Learn); a zip
# container (also AFF4, WinPmem's default output) begins "PK\x03\x04" (PKWARE APPNOTE); a hibernation file
# begins "hibr", "wake" or "rstr" in either case (Suiche, Black Hat USA 2008); an EWF (E01) evidence file
# begins "EVF\x09\x0d\x0a\xff\x00" (the EWF specification in the public libewf documentation); a LiME
# memory file begins with the magic 0x4C694D45 written little-endian, "EMiL" (LiME's public documentation of
# its format). Compressed files, the form a compressed dump is kept in: gzip "\x1f\x8b" then method 8,
# deflate, the only method RFC 1952 defines; xz (the .xz file format); bzip2 "BZh" then the block size, a
# digit from 1 to 9 (the bzip2 file format); zstd RFC 8878; 7-Zip (7zFormat.txt); cabinet "MSCF"
# (Microsoft's cabinet format). The full documented start is matched, so a raw image whose first bytes
# only happen to begin the same way is still taken as raw.
BZIP2_BLOCK_SIZES = "123456789"
KNOWN_KINDS = (
    (b"PAGEDU64", "a Windows crash dump"),
    (b"PAGEDUMP", "a Windows crash dump"),
    (b"MDMP", "a Windows minidump"),
    (b"PK\x03\x04", "a zip container (perhaps AFF4)"),
    (b"hibr", "a Windows hibernation file"), (b"HIBR", "a Windows hibernation file"),
    (b"wake", "a Windows hibernation file"), (b"WAKE", "a Windows hibernation file"),
    (b"rstr", "a Windows hibernation file"), (b"RSTR", "a Windows hibernation file"),
    (b"EVF\x09\x0d\x0a\xff\x00", "an EWF (E01) evidence file"),
    (b"EMiL", "a LiME memory file"),
    (b"\x1f\x8b\x08", "a compressed file (gzip)"),
    (b"\xfd7zXZ\x00", "a compressed file (xz)"),
    (b"\x28\xb5\x2f\xfd", "a compressed file (zstd)"),
    (b"7z\xbc\xaf\x27\x1c", "a compressed file (7-Zip)"),
    (b"MSCF", "a compressed file (cabinet)"),
) + tuple((b"BZh" + digit.encode(), "a compressed file (bzip2)") for digit in BZIP2_BLOCK_SIZES)
TAKES = "this reader takes only a raw memory image or a QEMU ELF core file"
LONGEST_KNOWN_START = max(len(start) for start, _ in KNOWN_KINDS)


class CaptureError(Exception):
    """The file cannot be read as a capture. The message is one plain line that names the file and says why.

    The plan (design/OWN-READER.md, section 3) names ReaderStop for this. ReaderStop lives in the plugin until
    slice S1 moves it to tpwaits/collect.py, so this module has its own error for now. Slice S6's command
    must catch CaptureError beside ReaderStop, or make one a subclass of the other once S1 is done."""


# Open read-only, in binary form on Windows, and without waiting: a named pipe would block a plain open
# until a writer came, and it is refused as soon as it is seen not to be a regular file.
OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)


def open_capture(path):
    """Open a capture file read-only and give its physical memory as a Physical.

    The file is an ELF core file when it begins with the ELF magic; it must then be a 64-bit little-endian
    x86-64 core file. It is refused when it begins like one of KNOWN_KINDS. Otherwise it is a raw image.
    Raises CaptureError, with one line naming the file and the reason, when the file cannot be opened, is
    not a regular file, is empty, cannot be mapped, is of a kind out of scope, or is an ELF file that is cut
    short or not in the expected shape. The file must not change while it is open (see Physical)."""
    data, size = _mapped(path)
    try:
        if data[:len(ELF_MAGIC)] == ELF_MAGIC:
            segments, notes = _elf_layout(data, path)
            return Physical(data, "elf", segments, _qemu_page_table_bases(data, notes, path))
        kind = _known_kind(data[:LONGEST_KNOWN_START])
        if kind:
            raise CaptureError("%s: this is %s; %s" % (path, kind, TAKES))
        return Physical(data, "raw", [(0, size, 0)], [])
    except BaseException:
        data.close()
        raise


def _mapped(path):
    """(read-only map of the whole file, its size). Raises CaptureError when the path cannot be opened, is
    not a regular file (a pipe, a device, a folder), is empty, or cannot be mapped."""
    try:
        handle = os.open(path, OPEN_FLAGS)
    except OSError as error:
        raise CaptureError("%s: cannot be opened (%s)" % (path, error.strerror or error)) from None
    try:
        try:
            status = os.fstat(handle)
        except OSError as error:
            raise CaptureError("%s: cannot be opened (%s)" % (path, error.strerror or error)) from None
        if not stat.S_ISREG(status.st_mode):
            raise CaptureError("%s: not a regular file; %s" % (path, TAKES))
        if status.st_size == 0:
            raise CaptureError("%s: the file is empty" % path)
        try:
            return mmap.mmap(handle, 0, access=mmap.ACCESS_READ), status.st_size
        except (OSError, ValueError) as error:
            raise CaptureError("%s: cannot be mapped (%s)" % (path, getattr(error, "strerror", None) or error)) \
                from None
    finally:
        os.close(handle)    # the map keeps its own hold on the file


def _known_kind(head):
    """The plain name of the out-of-scope kind the file starts like, or None."""
    for start, kind in KNOWN_KINDS:
        if head.startswith(start):
            return kind
    return None


class Physical:
    """The physical memory of one capture file. Made by open_capture(); not built directly.

    format is "raw" or "elf". The file stays mapped read-only until close() (or the end of a with block).
    A read after close() is a caller's mistake and raises ValueError.

    The file must not change while it is open. It is read through a memory map, and a read of a part of the
    map that the file no longer holds (a capture still being written or copied, cut short meanwhile) ends the
    process with a bus error, which no Python code can catch. Take the capture to a local disk, whole, first."""

    def __init__(self, data, form, segments, hints):
        self._data = data
        self.format = form
        # (first physical address, address after the last, file offset of the first), sorted, not overlapping.
        self._segments = sorted(segments)
        self._starts = [start for start, _, _ in self._segments]
        self._hints = hints
        # What the reads asked for and did not get (for the reader file and the screen, tpwaits/own/main.py):
        # every read refused, and of those the reads of a raw image that run past the end of the file. A raw
        # image holds every address up to its end, so a read past it is the one sign a raw file gives that it
        # may be cut short. Real memory can also lie past the end of a whole image, so it is a count, not a stop.
        self.refused_reads = 0
        self.reads_past_the_end = 0

    def read(self, address, length):
        """The `length` bytes at physical `address`, or None when any one of them is not in the file.

        A read may run across segments that touch end to end. A length of 0 gives b"". A negative length
        is a caller's mistake and raises ValueError; a negative address is simply not in the file. Each read
        that gives None is counted (refused_reads, and reads_past_the_end for a raw image)."""
        if self._data.closed:
            raise ValueError("a read after close(): the capture is closed")
        if length < 0:
            raise ValueError("a read of a negative length (%d)" % length)
        if length == 0:
            return b""
        data = self._read_whole(address, length)
        if data is None:
            self.refused_reads += 1
            if self.format == "raw" and address >= 0 and address + length > self._segments[-1][1]:
                self.reads_past_the_end += 1
        return data

    def _read_whole(self, address, length):
        """read() without its checks and counts: the bytes, or None when any one of them is not in the file."""
        if address < 0:
            return None
        pieces, at, end = [], address, address + length
        while at < end:
            index = bisect.bisect_right(self._starts, at) - 1
            if index < 0:
                return None
            start, stop, offset = self._segments[index]
            if at >= stop:
                return None
            take = min(end, stop) - at
            pieces.append(self._data[offset + at - start:offset + at - start + take])
            at += take
        return b"".join(pieces)

    def ranges(self):
        """The physical ranges the file holds, as (first address, address after the last), in order."""
        return [(start, stop) for start, stop, _ in self._segments]

    def cpu_hints(self):
        """The page-table bases (CR3) that QEMU's notes give, each once, in the order of the notes. They are
        hints only: whoever uses one must confirm it. Empty for a raw image or a core with no QEMU note."""
        return list(self._hints)

    def close(self):
        """Unmap the file. Closing twice does no harm."""
        self._data.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# ---- the ELF core file ---------------------------------------------------------------------------------

def _unpack(layout, data, at, path, what):
    """layout.unpack_from(data, at), or CaptureError when the file ends before the record does."""
    if at + layout.size > len(data):
        raise CaptureError("%s: the ELF file is cut short: %s ends past the end of the file" % (path, what))
    return layout.unpack_from(data, at)


def _elf_layout(data, path):
    """(segments, notes) of an ELF core file. segments: [(first address, after last, file offset)] of the
    PT_LOAD bytes in the file. notes: [(file offset, size)] of each PT_NOTE. Raises CaptureError."""
    header = _unpack(ELF_HEADER, data, 0, path, "the ELF header")
    ident, e_type, machine = header[0], header[1], header[2]
    phoff, shoff, phentsize, phnum, shentsize = header[5], header[6], header[9], header[10], header[11]
    wrong = _not_an_x86_64_core(ident, e_type, machine)
    if wrong:
        raise CaptureError("%s: an ELF file, but not a 64-bit x86 core file: %s; %s" % (path, wrong, TAKES))
    if phentsize != PROGRAM_HEADER.size:
        raise CaptureError("%s: program headers of %d bytes, not %d" % (path, phentsize, PROGRAM_HEADER.size))
    if phnum == PN_XNUM:
        if shoff == 0 or shentsize != SECTION_HEADER.size:
            raise CaptureError("%s: the segment count is kept in section header 0, but there is none" % path)
        phnum = _unpack(SECTION_HEADER, data, shoff, path, "section header 0")[7]      # sh_info
    # Check the whole table first: a wrong count (sh_info may say up to 2**32 - 1) must not make the loop
    # below walk the whole capture, taking memory bytes for program headers, before it fails.
    if phoff + phnum * PROGRAM_HEADER.size > len(data):
        raise CaptureError("%s: the program-header table (%d headers) runs past the end of the file; the file "
                           "is cut short or the count is wrong" % (path, phnum))

    segments, notes = [], []
    for index in range(phnum):
        what = "program header %d" % index
        kind, _, offset, _, paddr, filesz, memsz, _ = PROGRAM_HEADER.unpack_from(
            data, phoff + index * PROGRAM_HEADER.size)
        if kind not in (PT_LOAD, PT_NOTE) or filesz == 0:
            continue
        if offset + filesz > len(data):
            raise CaptureError("%s: the ELF file is cut short: the bytes of %s end at %d, the file at %d"
                               % (path, what, offset + filesz, len(data)))
        if kind == PT_NOTE:
            notes.append((offset, filesz))
        elif filesz > memsz:
            # The gABI forbids it; taking the extra file bytes would place them at addresses the header does
            # not give memory for.
            raise CaptureError("%s: %s holds more bytes in the file than in memory (%d, not at most %d)"
                               % (path, what, filesz, memsz))
        else:
            # Only p_filesz bytes are in the file. A tail where p_memsz is larger is not in the capture.
            segments.append((paddr, paddr + filesz, offset))
    if not segments:
        raise CaptureError("%s: the ELF core file holds no memory (no PT_LOAD with bytes)" % path)
    segments.sort()
    for (_, stop, _), (start, _, _) in zip(segments, segments[1:]):
        if start < stop:
            raise CaptureError("%s: two memory segments overlap at physical 0x%x" % (path, start))
    return segments, notes


def _not_an_x86_64_core(ident, e_type, machine):
    """In plain words, each way the ELF header differs from a 64-bit little-endian x86-64 core file, joined
    by commas; "" when it is one."""
    wrong = []
    if ident[EI_CLASS] == ELFCLASS32:
        wrong.append("it is 32-bit")
    elif ident[EI_CLASS] != ELFCLASS64:
        wrong.append("its class is not known (%d)" % ident[EI_CLASS])
    if ident[EI_DATA] == ELFDATA2MSB:
        wrong.append("it is big-endian")
    elif ident[EI_DATA] != ELFDATA2LSB:
        wrong.append("its byte order is not known (%d)" % ident[EI_DATA])
    if e_type != ET_CORE:
        wrong.append("it is not a core file (type %d)" % e_type)
    if machine != EM_X86_64:
        wrong.append("it is not for x86-64 (machine %d)" % machine)
    return ", ".join(wrong)


def _notes(data, offset, size, path):
    """Yields (name, type, description) for each note in one PT_NOTE segment. Raises CaptureError when a
    note runs past the end of its segment."""
    at, end = offset, offset + size
    while at < end:
        if at + NOTE_HEADER.size > end:
            raise CaptureError("%s: a note header runs past the end of its note segment" % path)
        namesz, descsz, kind = NOTE_HEADER.unpack_from(data, at)
        name_at = at + NOTE_HEADER.size
        desc_at = name_at + _padded(namesz)
        after = desc_at + _padded(descsz)
        if after > end:
            raise CaptureError("%s: a note runs past the end of its note segment" % path)
        yield data[name_at:name_at + namesz].rstrip(b"\0"), kind, data[desc_at:desc_at + descsz]
        at = after


def _padded(size):
    return -(-size // NOTE_ALIGN) * NOTE_ALIGN


def _qemu_page_table_bases(data, notes, path):
    """The cr[3] of every QEMU note of version 1, each value once, in note order. A QEMU note of another
    version, or too short to hold cr[3], gives no hint: its layout is not known here."""
    found = []
    for offset, size in notes:
        for name, kind, desc in _notes(data, offset, size, path):
            if name != QEMU_NOTE_NAME or kind != QEMU_NOTE_TYPE or len(desc) < QEMU_CR3_AT + QEMU_CR3.size:
                continue
            version, state_size = QEMU_STATE_HEAD.unpack_from(desc, 0)
            if version != QEMU_STATE_VERSION or state_size < QEMU_CR3_AT + QEMU_CR3.size:
                continue
            cr3 = QEMU_CR3.unpack_from(desc, QEMU_CR3_AT)[0]
            if cr3 not in found:
                found.append(cr3)
    return found
