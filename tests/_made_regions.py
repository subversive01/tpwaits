"""Made-up kernel memory and made-up symbols for the tests of tpwaits/own/regions.py. Made-up data only.

WHAT IS HERE
    MadeMemory    kernel memory held byte by byte in a dict. read() gives whole bytes or raises NotInCapture,
                  as tpwaits/source.py's Memory does, and it keeps a list of every read so a test can see what
                  was read.
    MadeSymbols   a symbol file reduced to three methods (structure, bitfield, rva), as tpwaits/own/pdb.Symbols
                  has them, over a dict. A name it does not hold raises KeyError.
    LAYOUT_A, LAYOUT_B
                  two made-up layouts of the region records. Every offset differs between them (and B puts the
                  tree node, the short record inside the long one and the left child at places other than 0),
                  so a reader that used a built-in offset would read the wrong bytes under one of them.
    LAYOUT_A_COUNTED
                  LAYOUT_A with the program record's count of its regions (_EPROCESS.VadCount); write_count
                  puts a count there.
    write_*       put a process, a region record, the way to a file and a name into a MadeMemory, at the places
                  the symbols give. They place fields through the same three methods the reader uses, so the
                  same writers serve a made-up layout and a real symbol file.

The writers share no code with the reader. The widths of the plain members are the ones Microsoft's public
symbols give them: StartingVpn and EndingVpn are ULONG (4 bytes), their High parts UCHAR (1 byte), a pointer
8 bytes, UNICODE_STRING.Length a USHORT (2 bytes).
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tpwaits.source import NotInCapture       # noqa: E402


class MadeMemory:
    """Kernel memory of a made-up capture: only the bytes put() into it are there."""

    def __init__(self):
        self.bytes = {}
        self.reads = []

    def put(self, address, data):
        for index, value in enumerate(bytes(data)):
            self.bytes[address + index] = value

    def drop(self, address, length):
        """Take bytes out again, so a test can make one step unreadable."""
        for index in range(length):
            self.bytes.pop(address + index, None)

    def read(self, address, length):
        if length < 0:
            raise ValueError("a read of a negative length (%d)" % length)
        self.reads.append((address, length))
        try:
            return bytes(self.bytes[address + index] for index in range(length))
        except KeyError:
            raise NotInCapture() from None


class MadeSymbols:
    """records: {record: (size, {member path: offset})}; bits: {record: {member path: (byte, bit, length)}}."""

    def __init__(self, records, bits):
        self.records, self.bits = records, bits

    def structure(self, name):
        size, members = self.records[name]

        def offset_of(path):
            return members[path]
        return size, offset_of

    def bitfield(self, record, member):
        return self.bits[record][member]

    def rva(self, name):
        raise KeyError(name)


LAYOUT_A = MadeSymbols(
    records={
        "_EPROCESS": (0x900, {"VadRoot": 0x7D8}),
        "_RTL_AVL_TREE": (0x8, {"Root": 0x0}),
        "_RTL_BALANCED_NODE": (0x18, {"Left": 0x0, "Right": 0x8}),
        "_MMVAD_SHORT": (0x40, {"VadNode": 0x0, "StartingVpn": 0x18, "EndingVpn": 0x1C,
                                "StartingVpnHigh": 0x20, "EndingVpnHigh": 0x21}),
        "_MMVAD": (0x88, {"Core": 0x0, "Subsection": 0x48}),
        "_SUBSECTION": (0x38, {"ControlArea": 0x0}),
        "_CONTROL_AREA": (0x80, {"FilePointer": 0x40}),
        "_FILE_OBJECT": (0xD8, {"FileName": 0x58}),
        "_UNICODE_STRING": (0x10, {"Length": 0x0, "Buffer": 0x8}),
        "_EX_FAST_REF": (0x8, {}),
    },
    bits={
        "_MMVAD_SHORT": {"u.VadFlags.Protection": (0x30, 7, 5), "u.VadFlags.PrivateMemory": (0x30, 21, 1)},
        "_EX_FAST_REF": {"RefCnt": (0, 0, 4)},
    })

LAYOUT_B = MadeSymbols(
    records={
        "_EPROCESS": (0x600, {"VadRoot": 0x500}),
        "_RTL_AVL_TREE": (0x10, {"Root": 0x8}),
        "_RTL_BALANCED_NODE": (0x18, {"Left": 0x8, "Right": 0x0}),
        "_MMVAD_SHORT": (0x50, {"VadNode": 0x10, "StartingVpn": 0x30, "EndingVpn": 0x34,
                                "StartingVpnHigh": 0x3A, "EndingVpnHigh": 0x3B}),
        "_MMVAD": (0x90, {"Core": 0x8, "Subsection": 0x60}),
        "_SUBSECTION": (0x40, {"ControlArea": 0x10}),
        "_CONTROL_AREA": (0x90, {"FilePointer": 0x48}),
        "_FILE_OBJECT": (0xE0, {"FileName": 0x60}),
        "_UNICODE_STRING": (0x18, {"Length": 0x4, "Buffer": 0x10}),
        "_EX_FAST_REF": (0x8, {}),
    },
    bits={
        "_MMVAD_SHORT": {"u.VadFlags.Protection": (0x40, 3, 5), "u.VadFlags.PrivateMemory": (0x44, 0, 1)},
        "_EX_FAST_REF": {"RefCnt": (0, 0, 3)},
    })


# LAYOUT_A with the program record's count of its regions (_EPROCESS.VadCount), which LAYOUT_A and LAYOUT_B
# lack: the reader reads the count only where the symbols name it. 0x7E8 is 0x10 past VadRoot, its place in
# the Windows Server 2022 lab kernel's symbol file; the count is 8 bytes there, as the next member starts 8
# bytes on.
LAYOUT_A_COUNTED = MadeSymbols(
    records=dict(LAYOUT_A.records, _EPROCESS=(0x900, {"VadRoot": 0x7D8, "VadCount": 0x7E8})),
    bits=LAYOUT_A.bits)


class Kernel:
    """What regions() takes as `kernel`: kernel memory and the symbols."""

    def __init__(self, space, symbols):
        self.space, self.symbols = space, symbols


def _member(symbols, record, path):
    return symbols.structure(record)[1](path)


def _set_bits(record_bytes, place, value):
    byte, bit, length = place
    width = (bit + length + 7) // 8
    old = int.from_bytes(record_bytes[byte:byte + width], "little")
    mask = ((1 << length) - 1) << bit
    new = (old & ~mask) | ((value << bit) & mask)
    record_bytes[byte:byte + width] = new.to_bytes(width, "little")


def node_of(symbols, vad):
    """The address the tree's pointers hold for the region record at `vad`: its VadNode member."""
    return vad + _member(symbols, "_MMVAD_SHORT", "VadNode")


def write_process(memory, symbols, eprocess, root_node):
    """Put the root pointer of the program's region tree into its kernel record."""
    at = eprocess + _member(symbols, "_EPROCESS", "VadRoot") + _member(symbols, "_RTL_AVL_TREE", "Root")
    memory.put(at, struct.pack("<Q", root_node))


def write_count(memory, symbols, eprocess, count):
    """Put the kernel's count of the program's regions (_EPROCESS.VadCount, 8 bytes) into its kernel record."""
    memory.put(eprocess + _member(symbols, "_EPROCESS", "VadCount"), struct.pack("<Q", count))


def write_region(memory, symbols, vad, start_page, end_page, private=False, protection=0, left=0, right=0):
    """Put a short region record at `vad`; return the address of its tree node. Page numbers may pass 32 bits:
    the bits above 32 go into the High parts."""
    size, offset_of = symbols.structure("_MMVAD_SHORT")
    record = bytearray(size)
    node = offset_of("VadNode")
    _, child_at = symbols.structure("_RTL_BALANCED_NODE")
    struct.pack_into("<Q", record, node + child_at("Left"), left)
    struct.pack_into("<Q", record, node + child_at("Right"), right)
    struct.pack_into("<I", record, offset_of("StartingVpn"), start_page & 0xFFFFFFFF)
    struct.pack_into("<I", record, offset_of("EndingVpn"), end_page & 0xFFFFFFFF)
    struct.pack_into("<B", record, offset_of("StartingVpnHigh"), start_page >> 32)
    struct.pack_into("<B", record, offset_of("EndingVpnHigh"), end_page >> 32)
    _set_bits(record, symbols.bitfield("_MMVAD_SHORT", "u.VadFlags.Protection"), protection)
    _set_bits(record, symbols.bitfield("_MMVAD_SHORT", "u.VadFlags.PrivateMemory"), 1 if private else 0)
    memory.put(vad, record)
    return vad + node


def write_subsection_pointer(memory, symbols, vad, subsection):
    """The long record's Subsection pointer, for the region whose short record is at `vad`."""
    long_record = vad - _member(symbols, "_MMVAD", "Core")
    memory.put(long_record + _member(symbols, "_MMVAD", "Subsection"), struct.pack("<Q", subsection))


def write_control_area_pointer(memory, symbols, subsection, control_area):
    memory.put(subsection + _member(symbols, "_SUBSECTION", "ControlArea"), struct.pack("<Q", control_area))


def write_file_pointer(memory, symbols, control_area, raw):
    """FilePointer as stored: the file object's address with the reference count in its low bits."""
    memory.put(control_area + _member(symbols, "_CONTROL_AREA", "FilePointer"), struct.pack("<Q", raw))


def write_name(memory, symbols, file_object, buffer, text=None, length=None, data=None):
    """FileName of the file object: Length (bytes) and Buffer, and the UTF-16LE text at buffer. `data` puts raw
    bytes instead of text; `length` overrides the length worked out from them."""
    if data is None:
        data = text.encode("utf-16-le") if text is not None else b""
    if length is None:
        length = len(data)
    string = file_object + _member(symbols, "_FILE_OBJECT", "FileName")
    memory.put(string + _member(symbols, "_UNICODE_STRING", "Length"), struct.pack("<H", length))
    memory.put(string + _member(symbols, "_UNICODE_STRING", "Buffer"), struct.pack("<Q", buffer))
    if data:
        memory.put(buffer, data)


def write_file(memory, symbols, vad, base, text, refcount=0b101):
    """The whole way from the region at `vad` to a file name, with its records at base + 0x1000, + 0x2000, +
    0x3000 and the text at + 0x4000. Returns those four addresses (subsection, control area, file object,
    buffer). The reference count is put into the file pointer's low bits."""
    subsection, control_area, file_object, buffer = (base + 0x1000, base + 0x2000, base + 0x3000, base + 0x4000)
    write_subsection_pointer(memory, symbols, vad, subsection)
    write_control_area_pointer(memory, symbols, subsection, control_area)
    write_file_pointer(memory, symbols, control_area, file_object | refcount)
    write_name(memory, symbols, file_object, buffer, text)
    return subsection, control_area, file_object, buffer
