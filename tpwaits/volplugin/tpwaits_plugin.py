# tpwaits_plugin.py -- the Volatility way in: a Volatility 3 plugin. Read-only.
#
# WHAT IT IS
#   Two things:
#     - the TpWaits plugin: its options, the two files it writes and the table it shows;
#     - VolatilitySource (with VolProcess, VolRegion and VolMemory): the contract of tpwaits/source.py, given by
#       making the Volatility calls the plugin has always made.
#   What is read and what is written down is decided by tpwaits/collect.py, which the tool's own reader shares
#   (design/OWN-READER.md). This file adds no rule of its own about the facts; the plugin decides nothing.
#
# WHY IT EXISTS
#   It is the second way in (anyone with Volatility, any capture format Volatility reads) and the yardstick the
#   tool's own reader is measured against. Its facts are held byte for byte by tests/golden/.
#
# HOW TO RUN IT
#   tpwaits run CAPTURE --reader volatility    (the wrapper), or directly:
#   vol -p <this folder> -f CAPTURE -o <empty folder> tpwaits_plugin.TpWaits
#   Written against Volatility 3 2.28.x.
#
# Keep this folder free of other .py files: Volatility imports every one it finds in a plugin folder.

import logging
import os
import sys

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.plugins.windows import handles, pslist

# The tpwaits package sits two folders up. Volatility loads this file by path, so put that folder on the path.
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from tpwaits import collect as tp_collect            # noqa: E402
from tpwaits import report as tp_report              # noqa: E402
# ReaderStop must be collect's own class, not one of this file's: collect raises it, and _generator catches it
# to show one plain row instead of a Python error (plan A22).
from tpwaits.collect import ReaderStop               # noqa: E402
from tpwaits.facts import FactsError                 # noqa: E402
from tpwaits.handletable import MASK48               # noqa: E402
from tpwaits.source import Memory, NotInCapture, Process, Region, Source     # noqa: E402

vollog = logging.getLogger(__name__)

# The two files the plugin writes in Volatility's output folder (plan A22: they belong to this way in).
FINDINGS_FILE, FACTS_FILE = "tpwaits-findings.jsonl", "tpwaits-facts.jsonl"
# meta.handle_source: the plugin walks each handle table itself and has Volatility's walk as a second one.
HANDLE_SOURCE = "raw table walk, Volatility walk as cross-check"


# ---- the Volatility calls the contract needs --------------------------------------------------------------

def object_name(context, kernel, layer_name, header, entry):
    """The name of a kernel object, or None if it has none or it could not be read."""
    try:
        if entry is None:
            entry = context.object(kernel.symbol_table_name + constants.BANG + "_OBJECT_HEADER",
                                   layer_name=layer_name, offset=header)
        return str(entry.NameInfo.Name.String)
    except Exception:
        return None


def region_file_name(vad):
    """The file behind a memory region, or None.

    None covers two cases the reader cannot tell apart: "there is no file" and "the name could not be
    read". Volatility returns the same value for both, so the tool does not claim to know which.
    """
    try:
        value = vad.get_file_name()
    except Exception:
        return None
    return value if isinstance(value, str) else None


def protection_reader(context, kernel):
    """A function that gives a region's protection as text, or None if this Volatility does not offer it.

    The protection is only a HINT: Windows records what a region was first reserved with, and memory made
    executable later still shows its first protection.
    """
    try:
        from volatility3.plugins.windows import vadinfo
        values = vadinfo.VadInfo.protect_values(context=context, layer_name=kernel.layer_name,
                                                symbol_table=kernel.symbol_table_name)
    except Exception:
        return None
    return lambda vad: str(vad.get_protection(values, vadinfo.winnt_protections))


def ntdll_identity(context, proc_layer_name, base):
    """The identity of ntdll.dll, read from its header in the capture. No network use.

    ntdll.dll is the system library that owns the program-side record of a wait, so its identity is half of
    what ties a layout to a Windows build.
    """
    try:
        from volatility3.framework.symbols.windows import pdbutil
        found = pdbutil.PDBUtility.get_guid_from_mz(context, proc_layer_name, base)
    except Exception as error:
        return {"state": "not_read", "why": repr(error)}
    if not found:
        return {"state": "not_read", "why": "no debug record was read from its header (this needs the pefile module)"}
    identity = {"state": "read", "base": "0x%x" % base}
    for part in found:                      # (identity, age, file name): tell them apart by what they look like
        if isinstance(part, int):
            identity["pdb_age"] = part
        elif str(part).lower().endswith(".pdb"):
            identity["pdb_name"] = str(part)
        else:
            identity["pdb_guid"] = str(part).upper()
    if "pdb_guid" not in identity or "pdb_age" not in identity:
        return {"state": "not_read", "why": "the debug record was not understood: %r" % (found,)}
    return identity


# ---- the adapter: tpwaits/source.py over Volatility -------------------------------------------------------
# Each method makes the Volatility calls the plugin made before the move, in the same order and inside the same
# guarded group, with one exception that its own doc comment names: VolProcess.memory() also guards the lookup
# of the program's layer. What each method gives and may raise is the contract's (tpwaits/source.py); a doc
# comment here notes only what Volatility adds. The modules `handles` and `pslist` are looked up when a method
# runs, not when this file is loaded, so stand-ins put on this module in their place (tests/test_plugin.py)
# take effect.

class VolMemory(Memory):
    """One Volatility layer as a Memory. layer_name is the layer's name in Volatility's context."""

    def __init__(self, layer, layer_name):
        self.layer, self.layer_name = layer, layer_name

    def read(self, address, length):
        """The bytes, or NotInCapture when Volatility says the address is not in the capture. Every other
        error of Volatility's goes through as it is."""
        try:
            return self.layer.read(address, length)
        except exceptions.InvalidAddressException:
            raise NotInCapture() from None


class VolRegion(Region):
    """One region record (Volatility's VAD object) as a Region. Each method is the contract's."""

    def __init__(self, vad):
        self.vad = vad

    def start(self):
        return int(self.vad.get_start())

    def end(self):
        return int(self.vad.get_end())

    def file_name(self):
        return region_file_name(self.vad)

    def private(self):
        return bool(self.vad.get_private_memory())


class VolProcess(Process):
    """One program (Volatility's _EPROCESS object) as a Process. Each method is the contract's; only what
    Volatility adds is noted."""

    def __init__(self, source, proc):
        self.source, self.proc = source, proc
        self.table = None               # the handle-table pointer, read by basics()

    def basics(self):
        """The number, the name and the handle-table pointer, read as one group (plan A18). Only Volatility's
        "address not in the capture" becomes NotInCapture, with the error's repr as its text."""
        proc = self.proc
        try:
            pid = int(proc.UniqueProcessId)
            name = proc.ImageFileName.cast("string", max_length=proc.ImageFileName.vol.count, errors="replace")
            self.table = proc.ObjectTable
        except exceptions.InvalidAddressException as error:
            raise NotInCapture(text=repr(error)) from error
        return pid, name

    def address(self):
        return int(self.proc.vol.offset)

    def exited(self):
        """The contract's three signs of a program that has ended (design/OWN-READER.md, rule A107), read
        through Volatility's objects: a null handle-table pointer, an exit time that is not zero, and no
        threads left. The two fields are read only when the pointer is null (rule A108). Any exception (a
        field not in the capture, or not named by the symbols) gives False. Tested here with the stand-ins of
        tests/test_plugin.py. Run against a real Volatility in the lab on three captures (orders a36 to a38,
        2026-12-01): four programs with a null pointer, each showing all three signs, and the facts the own
        reader's. A null pointer without the other two was not met there."""
        try:
            return (int(self.table) == 0 and int(self.proc.ExitTime.QuadPart) != 0
                    and int(self.proc.ActiveThreads) == 0)
        except Exception:
            return False

    def is_wow64(self):
        return bool(self.proc.get_is_wow64())

    def table_code(self):
        return int(self.table.TableCode)

    def second_handle_walk(self, type_map, cookie):
        """Volatility's own handle walk, as (value, type or None, body, entry); None for an entry it gave
        but that could not be read. Volatility's entry is the token object_name() takes."""
        source = self.source
        for entry in handles.Handles.handles(context=source.context, kernel_module_name=source.kernel_name,
                                             handle_table=self.table):
            try:
                value = int(entry.HandleValue)
                kind = entry.get_object_type(type_map, cookie)
                body = int(entry.Body.vol.offset) & MASK48
            except Exception:
                yield None
                continue
            yield value, (str(kind) if kind is not None else None), body, entry

    def memory(self):
        """Volatility adds the program's layer and names it; the layer is looked up inside this one call, so a
        failure of either is one failure to open (see the top of tpwaits/collect.py)."""
        layer_name = self.proc.add_process_layer()
        return VolMemory(self.source.context.layers[layer_name], layer_name)

    def regions(self):
        return [VolRegion(vad) for vad in self.proc.get_vad_root().traverse()]

    def module_identity(self, memory, base):
        return ntdll_identity(self.source.context, memory.layer_name, base)


class VolatilitySource(Source):
    """A capture as Volatility reads it: the contract of tpwaits/source.py for the kernel module
    `kernel_name` in Volatility's `context`. Raises KeyError, as Volatility does, for a module or layer the
    context does not have."""

    handle_source = HANDLE_SOURCE

    def __init__(self, context, kernel_name):
        self.context, self.kernel_name = context, kernel_name
        self.kernel = context.modules[kernel_name]
        self.layer = context.layers[self.kernel.layer_name]

    @property
    def layer_address_mask(self):
        return int(getattr(self.layer, "address_mask", 0) or 0)

    def kernel_memory(self):
        return VolMemory(self.layer, self.kernel.layer_name)

    def structure(self, name):
        template = self.kernel.get_type(name)
        return template.size, template.relative_child_offset

    def symbol_identity(self):
        identity = {}
        try:
            metadata = self.context.symbol_space[self.kernel.symbol_table_name].metadata
            for name in ("pdb_guid", "pdb_age", "pe_version_string"):
                try:
                    value = getattr(metadata, name)
                    identity[name] = value if isinstance(value, (int, str)) or value is None else str(value)
                except Exception:
                    identity[name] = None
        except Exception:
            pass                                    # no symbol metadata: the identity stays unknown
        return identity

    def symbol_address(self, name):
        return self.kernel.offset + self.kernel.get_symbol(name).address

    def type_map(self):
        return handles.Handles.get_type_map(context=self.context, kernel_module_name=self.kernel_name)

    def cookie(self):
        return handles.Handles.find_cookie(context=self.context, kernel_module_name=self.kernel_name)

    def processes(self):
        for proc in pslist.PsList.list_processes(context=self.context, kernel_module_name=self.kernel_name):
            yield VolProcess(self, proc)

    def object_name(self, header, token):
        return object_name(self.context, self.kernel, self.kernel.layer_name, header, token)

    def code_reader(self):
        protection = protection_reader(self.context, self.kernel)
        if protection is None:
            return None
        return lambda region: "EXECUTE" in protection(region.vad)


def collect(context, kernel_name, taken="not_known"):
    """Read the capture through Volatility and return the facts (format 4) as a list of records. Decides
    nothing: tpwaits/collect.py does the reading. Raises ReaderStop as that does."""
    return tp_collect.collect(VolatilitySource(context, kernel_name), taken)


# ---- the plugin ---------------------------------------------------------------------------------------------

class TpWaits(interfaces.plugins.PluginInterface):
    """Lists armed thread-pool waits and timers: what will run later in each program, and what triggers it.
    Read-only."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 2, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(name="kernel", description="Windows kernel", architectures=["Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.VersionRequirement(name="handles", component=handles.Handles, version=(4, 0, 0)),
            requirements.ChoiceRequirement(
                name="taken", choices=["paused", "running", "not_known"], default="not_known", optional=True,
                description="How the capture was taken; repeated in the result"),
            requirements.BooleanRequirement(
                name="dump-facts", default=False, optional=True,
                description="Also keep the facts file. It holds small pieces of memory from every program"),
        ]

    def _save(self, name, records):
        """Write records as JSON lines, one line at a time."""
        with self.open(name) as out:
            for record in records:
                out.write(tp_report.to_bytes([record]))

    def _generator(self):
        try:
            records = collect(self.context, self.config["kernel"], self.config.get("taken") or "not_known")
            keep_facts = (lambda lines: self._save(FACTS_FILE, lines)) if self.config.get("dump-facts") else None
            findings = tp_collect.judge_and_save(records, lambda lines: self._save(FINDINGS_FILE, lines), keep_facts)
        except (ReaderStop, FactsError) as error:
            # Shown as one plain row, not as a Python error.
            vollog.error("tpwaits could not read this capture: %s", error)
            yield 0, (-1, "", "could_not_read", str(error), "", "", "")
            return
        for level, row in tp_report.table(findings):
            yield level, row

    def run(self):
        return renderers.TreeGrid([("PID", int), ("Process", str), ("Status", str), ("Reason", str),
                                   ("Trigger", str), ("Callback", str), ("Detail", str)], self._generator())
