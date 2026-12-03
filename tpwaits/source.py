"""tpwaits.source -- the contract between the collection logic and any reader of a capture.

WHAT IT IS
    The small set of names that every reader of a capture shares: the one failure a read may show
    (NotInCapture), the one way to read memory (Memory), and what a reader gives about the machine (Source),
    each program on it (Process) and each memory region of a program (Region). It holds no logic and does no
    I/O. The classes only state the contract: a reader gives objects with these methods.

WHY IT EXISTS
    The tool has two readers of a capture: the Volatility plugin and its own reader (tpwaits/own/). The logic
    that decides what is read and what is written (tpwaits/collect.py) must not care which one feeds it. So
    both readers speak this contract, and "not in the capture" means one thing for both. See
    design/OWN-READER.md, sections 3 and 9.

HOW A FAILURE LOOKS
    Each method says what it may raise, because tpwaits/collect.py turns a failure into a facts line, and
    which line depends on where the failure happened. The contract follows the plugin's guarded groups
    exactly (plan A18): each group the plugin read inside one try is one method here (a program's number,
    name and handle-table pointer: Process.basics), or a few methods that collect.py calls inside one try (a
    region's start, end, file name and private flag). Either way a failure of any part of a group gives the
    same line it gave before. Opening a program's memory is the one place the guard is wider than the
    plugin's; tpwaits/collect.py says how, at its top.

THE TWO TEXTS ABOUT THE HANDLE WALK (design/OWN-READER.md, rule A53)
    The own reader walks each handle table once and has no second walk to check it against; the owner's
    answer (2026-11-30) is that it may still say "complete", and must name it. The text it writes in the
    facts (meta.handle_source) and the text the findings' first line then carries (the key "handle_walk")
    live here, in the contract, so that the own reader (tpwaits/own/source.py) and the judge's side
    (tpwaits/report.py) both import them and neither imports the other.
"""

# meta.handle_source as the own reader writes it: one walk of each handle table, no second walk.
OWN_HANDLE_SOURCE = "raw table walk, no second walk"
# The value of "handle_walk" in the findings' first line, given only when meta.handle_source is
# OWN_HANDLE_SOURCE. The Volatility plugin has a second walk, so its findings carry no such key.
ONE_HANDLE_WALK = "one handle walk, no second walk to check it against"


class NotInCapture(Exception):
    """The bytes asked for are not in the capture, wholly or in part.

    text is the exact text a facts line should carry for this failure, or None when the reader that raised
    it has nothing more to say than "not in the capture". A caller that writes an error field uses .text
    when it is set and repr(error) otherwise."""

    def __init__(self, text=None):
        super().__init__(text if text is not None else "not in the capture")
        self.text = text


class Memory:
    """One view of memory that can be read: a kernel's address space, or one program's.

    A reader of a capture gives an object with this one method. This class only states the contract; it
    has no state and is not used on its own. Its truth value means nothing: an open Memory may call itself
    empty, and the collection logic never tests one for truth."""

    def read(self, address, length):
        """The `length` bytes that start at `address`, as bytes of exactly that length.

        Whole or nothing: when any one of the bytes is not in the capture, NotInCapture is raised and no
        bytes are returned. Memory that is not in the capture is never returned as zeros. A length of 0
        gives b"". A negative length is a caller's mistake and raises ValueError."""
        raise NotImplementedError("a reader of a capture must give its own read()")


class Region:
    """One memory region of a program, as the program's list of regions holds it."""

    def start(self):
        """The address of the region's first byte, as an int. May raise anything; the collection logic then
        writes one vad_error line for this region and goes on with the next."""
        raise NotImplementedError("a reader of a capture must give its own start()")

    def end(self):
        """The address of the region's LAST byte (inclusive, not one past it), as an int. May raise anything,
        as start() may."""
        raise NotImplementedError("a reader of a capture must give its own end()")

    def file_name(self):
        """The name of the file mapped in this region, as text, or None. Never raises.

        None covers two cases a reader may not be able to tell apart: "there is no file" and "the name could
        not be read". So the facts never claim to know which."""
        raise NotImplementedError("a reader of a capture must give its own file_name()")

    def private(self):
        """True when the region is the program's private memory (no file can be behind it). May raise
        anything, as start() may."""
        raise NotImplementedError("a reader of a capture must give its own private()")


class Process:
    """One program on the machine, as the kernel's list of programs holds it."""

    def basics(self):
        """(pid, name): the program's number (int) and its name (text).

        This is the program's FIRST read, and it is one guarded group (plan A18): the number, the name and
        the handle-table pointer are read together, here. The pointer is kept by the object for exited()
        and table_code(). Raises NotInCapture, with .text set to the text the facts line carries, when any of
        the three is not in the capture; the program then gets a "process not read" line and nothing more.
        Any other failure is a fault in the reader and is raised as it is, so it is not hidden."""
        raise NotImplementedError("a reader of a capture must give its own basics()")

    def address(self):
        """The address of the program's kernel record (written as "eprocess"), as an int. May raise anything:
        on the "process not read" path the facts then hold null; after basics() succeeded it is expected to
        read."""
        raise NotImplementedError("a reader of a capture must give its own address()")

    def exited(self):
        """True when the program's kernel record shows the three signs of a program that has ended
        (design/OWN-READER.md, rule A107): its handle-table pointer is null, its exit time is set (not zero),
        and it has no threads left (a count of 0). All three must be read and all three so. It is what the
        record shows, not proof that the program ended: the three fields can be written (rule A111). Never
        raises; False when any one of them is not so, is not in the capture, or is not named by the kernel's
        symbols, because a value not read is no proof.

        The exit time and the count of threads are read only when the pointer is null (rule A108), so a
        program with a handle table costs no read more. Before rule A107 this meant the null pointer alone."""
        raise NotImplementedError("a reader of a capture must give its own exited()")

    def is_wow64(self):
        """True for a 32-bit program on 64-bit Windows. May raise anything; the facts then hold null."""
        raise NotImplementedError("a reader of a capture must give its own is_wow64()")

    def table_code(self):
        """The handle table's TableCode, as an int (its two low bits are the number of levels). May raise
        anything; the facts then hold a "handle table not read" line with the error's text.

        The collection logic does not ask a program that exited() for it (rule A109): such a program has no
        handle table. So a null pointer reaches this method only when the record does not show the other two
        signs of an ended program. The own reader's error text then says what was and was not shown; the
        plugin's is the repr of the error Volatility gave."""
        raise NotImplementedError("a reader of a capture must give its own table_code()")

    def second_handle_walk(self, type_map, cookie):
        """A second, independent walk of the program's handle table, used only as a cross-check.

        type_map and cookie are what the Source gave (cookie as it was given, not made a number).
        Returns None when this reader has no second walk (the facts then count the cross-check as
        unavailable). Otherwise an iterator of (handle value, type name or None, object body in the 48-bit
        form, token), with None in place of one entry that could not be read. The token is handed back to
        Source.object_name() for a handle both walks agree on. The iterator may raise part-way; the facts
        then hold a crosscheck_error line and no cross-check for this program."""
        raise NotImplementedError("a reader of a capture must give its own second_handle_walk()")

    def memory(self):
        """The program's own memory, as a Memory. Opens it anew on every call; the collection logic keeps it
        once it is open. May raise anything when it cannot be opened."""
        raise NotImplementedError("a reader of a capture must give its own memory()")

    def regions(self):
        """The program's memory regions, as a list of Region, in this reader's own order. May raise anything;
        the facts then hold one vad_error line for the program."""
        raise NotImplementedError("a reader of a capture must give its own regions()")

    def module_identity(self, memory, base):
        """The identity of the program file mapped at `base`, read through `memory`: the Memory that
        memory() gave and the collection logic already holds (plan A18). Returns the dict meta.ntdll holds:
        {"state": "read", "base", "pdb_guid", "pdb_age", "pdb_name"} or {"state": "not_read", "why": text}.
        Meant never to raise; if it does, the facts hold "not_read" with the error's text."""
        raise NotImplementedError("a reader of a capture must give its own module_identity()")


class Source:
    """One capture, as a reader gives it: the kernel's facts and the list of programs.

    Two plain values:
        handle_source        text for meta.handle_source: how this reader reads handles.
        layer_address_mask   int for meta.layer_address_mask: the address mask of the reader's kernel view.
    """

    handle_source = None
    layer_address_mask = None

    def kernel_memory(self):
        """The kernel's view of memory, as a Memory. May raise anything; it is raised as it is, and the run
        stops."""
        raise NotImplementedError("a reader of a capture must give its own kernel_memory()")

    def structure(self, name):
        """(size, offset_of) for the kernel record `name`, from the kernel's symbols. offset_of(member) gives
        the offset of one member. Either may raise anything; the collection logic then stops with ReaderStop,
        because without the record's layout every fact would be a guess."""
        raise NotImplementedError("a reader of a capture must give its own structure()")

    def symbol_identity(self):
        """The identity of the kernel's symbol file: a new dict with the keys "pdb_guid", "pdb_age" and
        "pe_version_string" (each a value or None), or {} when the reader has none. Never raises."""
        raise NotImplementedError("a reader of a capture must give its own symbol_identity()")

    def symbol_address(self, name):
        """The kernel virtual address of the kernel variable `name`, as an int, in the form kernel_memory()
        reads. May raise anything; the build value read from it is then null."""
        raise NotImplementedError("a reader of a capture must give its own symbol_address()")

    def type_map(self):
        """{type index: type name} of the kernel's object types. May raise anything; it is raised as it is,
        and the run stops."""
        raise NotImplementedError("a reader of a capture must give its own type_map()")

    def cookie(self):
        """The per-boot cookie object types are stored with, as this reader has it (the collection logic
        makes it a number with int()), or None when none was found. May raise anything; it is raised as it
        is, and the run stops. A value that int() refuses is not an error: the facts say no cookie was found."""
        raise NotImplementedError("a reader of a capture must give its own cookie()")

    def processes(self):
        """An iterator of Process, one per program, in this reader's own order. It may raise, when asked for
        or part-way; that is raised as it is, and the run stops."""
        raise NotImplementedError("a reader of a capture must give its own processes()")

    def object_name(self, header, token):
        """The name of the kernel object whose header is at `header` (48-bit form), or None when it has none
        or it cannot be read. token is what second_handle_walk() gave for the handle when both walks agree on
        it, else None. Never raises."""
        raise NotImplementedError("a reader of a capture must give its own object_name()")

    def code_reader(self):
        """None when this reader cannot tell which regions may hold code (the facts then hold one
        reader_note line). Otherwise a function Region -> bool: may the region hold code. That function may
        raise for one region; its "code" answer is then null."""
        raise NotImplementedError("a reader of a capture must give its own code_reader()")
