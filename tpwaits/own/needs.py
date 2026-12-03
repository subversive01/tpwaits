"""tpwaits/own/needs.py -- the one table of every kernel record, member, bit field and public symbol the tool's
own reader reads, and the check that a symbol file holds them all.

WHY THIS EXISTS
    The own reader finds each field of Windows' kernel through the kernel's symbol file, never through a
    built-in number: on another build a silent fallback would be wrong data that looks right. So before it
    reads anything, it asks the symbol file for every name it will need, and stops at once, naming what is
    missing. This table is that list, in one place. It follows the same rule as KERNEL_STRUCTURES, the table
    of the collection logic both readers share (tpwaits/collect.py), which it holds in full (a test reads
    that table and checks), extended to what the own reader needs.

WHAT IS LISTED, AND FOR WHOM (design/OWN-READER.md, section 3)
    waits and objects   _KWAIT_BLOCK, _DISPATCHER_HEADER, _OBJECT_HEADER: what the shared logic reads today
    the process list    PsActiveProcessHead, a _LIST_ENTRY whose entries sit in each _EPROCESS
    a process           its number, name, handle table, regions, 32-bit flag and page-table base
    object types        ObTypeIndexTable, _OBJECT_TYPE's name and index, and ObHeaderCookie
    object names        the header's InfoMask, and the optional headers in front of it, by their sizes
    regions             the region tree, each region's range, protection and private flag, and the way from a
                        region to the name of the file behind it (the file pointer counts references in its
                        low bits, whose width is the bit field _EX_FAST_REF.RefCnt)
    paging              the bit positions of a page-table entry, where the symbol file has them (rule A6)
    the build           NtBuildLab and NtBuildNumber
    A record listed with no members is needed for its size only.

ONLY WHAT BOTH LAB BUILDS HAVE (rule A7)
    The region records differ between the two lab builds: Windows Server 2022's short region record has a
    second flags member (u1, holding _MMVAD_FLAGS1) that Server 2025's lacks. Nothing here uses it. Every
    name below is in both builds' symbol files; a test checks that on both.
"""
from functools import partial

# {record: [member, or dotted path through members that are records]}
NEEDS = {
    # What the collection logic reads today (tpwaits/collect.py, KERNEL_STRUCTURES).
    "_KWAIT_BLOCK": ["WaitListEntry", "WaitType", "BlockState", "WaitKey", "NotificationQueue", "Object"],
    "_DISPATCHER_HEADER": ["SignalState", "WaitListHead"],
    "_OBJECT_HEADER": ["TypeIndex", "Body", "InfoMask"],
    # The process list and the process.
    "_LIST_ENTRY": ["Flink", "Blink"],
    "_EPROCESS": ["Pcb.DirectoryTableBase", "UniqueProcessId", "ActiveProcessLinks", "ImageFileName",
                  "ObjectTable", "VadRoot", "WoW64Process"],
    "_HANDLE_TABLE": ["TableCode"],
    # Object types and object names.
    "_OBJECT_TYPE": ["Name", "Index"],
    "_UNICODE_STRING": ["Length", "Buffer"],
    "_OBJECT_HEADER_NAME_INFO": ["Name"],
    "_OBJECT_HEADER_CREATOR_INFO": [],
    # Regions, and the name of the file behind one.
    "_RTL_AVL_TREE": ["Root"],
    "_RTL_BALANCED_NODE": ["Left", "Right"],
    "_MMVAD_SHORT": ["VadNode", "StartingVpn", "EndingVpn", "StartingVpnHigh", "EndingVpnHigh"],
    # Core is the short record inside the long one: a region's address is its short record's, so the long
    # record's Subsection is found from Core's offset, not by assuming Core comes first.
    "_MMVAD": ["Core", "Subsection"],
    "_SUBSECTION": ["ControlArea"],
    "_CONTROL_AREA": ["FilePointer"],
    "_FILE_OBJECT": ["FileName"],
}

# {record: [bit field, by name or dotted path]}
BITFIELDS = {
    "_MMVAD_SHORT": ["u.VadFlags.Protection", "u.VadFlags.PrivateMemory"],
    "_EX_FAST_REF": ["RefCnt"],
    "_MMPTE_HARDWARE": ["Valid", "LargePage", "PageFrameNumber"],
    "_MMPTE_TRANSITION": ["Prototype", "Transition", "PageFrameNumber"],
    "_MMPTE_PROTOTYPE": ["Prototype", "ProtoAddress"],
}

# {record: [member]} read only when the symbol file holds them. check() never asks for these, so a file
# without one does not stop the run; the reader then skips the one check it serves.
OPTIONAL = {
    # The kernel's count of a program's regions: the region walk holds its list against it
    # (tpwaits/own/regions.py). Both lab kernels' symbol files hold it.
    # ExitTime (a LARGE_INTEGER) and ActiveThreads (a ULONG): with a null handle-table pointer, an exit time
    # that is set and no threads left are the three signs of a program that has ended (design/OWN-READER.md,
    # rule A107). They
    # are read only for a program whose pointer is null (rule A108). Symbols without them prove nothing: such a
    # program is then a handle table not read, as it was before the rule (tpwaits/own/source.py).
    "_EPROCESS": ["VadCount", "ExitTime", "ActiveThreads"],
}

# Public symbols, each read at the kernel's load base plus its address in the symbol file.
SYMBOLS = ["PsActiveProcessHead", "ObTypeIndexTable", "ObHeaderCookie", "NtBuildLab", "NtBuildNumber"]


def check(symbols):
    """The names in this table that the symbol file lacks, in the table's order; empty when it holds them all.

    symbols  anything with structure(name), bitfield(record, member) and rva(name) that raise KeyError for a
             missing name, as tpwaits/own/pdb.Symbols does.
    A missing record is named once ("_HANDLE_TABLE"), even when both NEEDS and BITFIELDS list it, and its
    members are then not named; a missing member or bit field as "record.member"; a missing public symbol by
    its name. A PdbError (a name that is not unique, a record that cannot be read) is not a missing name: it
    is raised, because the file cannot be trusted for that record."""
    missing = []
    for record, paths in NEEDS.items():
        try:
            _, offset_of = symbols.structure(record)
        except KeyError:
            missing.append(record)
            continue
        missing += ["%s.%s" % (record, path) for path in paths if not _found(offset_of, path)]
    for record, paths in BITFIELDS.items():
        if record in missing:
            continue
        if not _found(symbols.structure, record):
            missing.append(record)
            continue
        bit_field = partial(symbols.bitfield, record)
        missing += ["%s.%s" % (record, path) for path in paths if not _found(bit_field, path)]
    missing += [name for name in SYMBOLS if not _found(symbols.rva, name)]
    return missing


def _found(look_up, name):
    """True when look_up(name) gives an answer, False when it raises KeyError."""
    try:
        look_up(name)
    except KeyError:
        return False
    return True
