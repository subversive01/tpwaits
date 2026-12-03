# wdtfacts.py -- Volatility 3 plugin, research lane WDT (Windows dispatch research).
#
# Read-only. It writes one file, wdt-facts.jsonl, holding the raw facts the offline tool (wdt_core.py)
# needs to work out which thread-pool waits are armed in a memory capture:
#   handle    every handle of every process (object address, type, name where it has one)
#   object    the wait list of every waitable object reached through a handle
#   packet    the first bytes of every wait-completion-packet object
#   nblock    the bytes around every notification wait block found on a wait list
#   umem      small windows of process memory around the user-mode addresses a packet carries
#   vad       the mapped regions of each process (to say whether a callback sits in a file or not)
# It decides nothing. Written against Volatility 3 2.28.2 (Handles 4.x, PsList 3.x).
#
# r2 (after run A on Windows Server 2022 build 20348): Volatility gives the address of an object without
# the sign-extension bits (0xd881...), while a pointer read from memory carries them (0xffffd881...).
# r1 compared the two forms, so no wait-list walk ever met its list head again and no block address
# matched a packet address. Every kernel pointer this plugin writes or compares is now cut to 48 bits,
# the form the handle table uses.
#
# r3 (after blind run B): run B missed two armed waits because one handle (an Event) never reached the
# facts file. Volatility's handle walk skips an entry whose object header stores a type byte of zero, and
# from Windows 10 on that byte is stored encoded (type index XOR a boot-time cookie XOR one byte of the
# header address), so about one live object in 256 has a stored zero and is skipped without a word. A
# read-only probe on runs A and B showed it: 32 and 38 skipped entries, every one with a stored zero,
# every stored zero skipped, nothing else different. r2 also skipped an entry silently when no type came
# back. r3 reads every handle table itself, slot by slot, decodes each in-use entry the way Windows does,
# and takes that as the list of handles. Volatility's walk still runs, as a cross-check: every difference
# is counted and written down, and a handle only Volatility saw is kept too. Nothing is skipped without a
# record. An "inventory" line gives the counts. The facts file says format 3; the offline tool refuses 1 and 2.

import json
import logging
import struct

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.plugins.windows import handles, pslist

vollog = logging.getLogger(__name__)

# Object types whose body starts with a dispatcher header (so the wait list can be walked from the body).
DISPATCHER_TYPES = {"Event", "Semaphore", "Mutant", "Timer", "Process", "Thread", "Job", "IoCompletion"}
NAMED_TYPES = {"Event", "Semaphore", "Mutant", "Timer", "Job", "IoCompletion", "Section"}
PACKET_TYPE = "WaitCompletionPacket"
PACKET_BYTES = (0x100, 0xC0, 0x80)
USER_WINDOW = 0x300
USER_MIN, USER_MAX = 0x10000, 0x7FFFFFFEFFFF
LIST_LIMIT = 4096
MASK48 = (1 << 48) - 1
PAGE = 0x1000
LEAF_ENTRIES = PAGE // 16      # handle-table entries in one leaf page (16 bytes each)
POINTERS = PAGE // 8           # pointers in one directory page
ACCESS_BITS = 0x1FFFFFF        # GrantedAccessBits: the low 25 bits of the entry's second word

# Used only if the kernel symbol file lacks a type; the meta line then says "fallback".
FALLBACK = {
    "_KWAIT_BLOCK": {"size": 0x30, "WaitListEntry": 0x0, "WaitType": 0x10, "BlockState": 0x11,
                     "WaitKey": 0x12, "NotificationQueue": 0x18, "Object": 0x20},
    "_DISPATCHER_HEADER": {"size": 0x18, "SignalState": 0x4, "WaitListHead": 0x8},
    "_OBJECT_HEADER": {"size": 0x38, "TypeIndex": 0x18, "Body": 0x30},
}


def _hex(value):
    return "0x%x" % value


# ---- the handle table, read directly (pure functions, tested without Volatility) -----------------------

def decode_header(low):
    """The object header address held in a handle-table entry, the way Windows decodes it: the 44 pointer
    bits (bits 20..63 of the entry's first word) moved to bits 4..47. Given in the 48-bit form."""
    return ((low >> 16) & ~0xF) & MASK48


def walk_table(read, table_code):
    """Yields (handle value, low, high) for every slot of one handle table, free or in use, page by page.
    read(address, length) returns bytes or None; addresses are passed in the 48-bit form. A page that cannot
    be read, or a table with an unknown number of levels, is yielded as (None, address, level)."""
    levels = table_code & 3
    base = (table_code & ~3) & MASK48

    def leaf(address, first):
        raw = read(address, PAGE)
        if raw is None or len(raw) < PAGE:
            yield None, address, 0
            return
        for index in range(LEAF_ENTRIES):
            low, high = struct.unpack_from("<QQ", raw, index * 16)
            yield (first + index) * 4, low, high

    def directory(address, level, first):
        raw = read(address, PAGE)
        if raw is None or len(raw) < PAGE:
            yield None, address, level
            return
        span = LEAF_ENTRIES if level == 1 else LEAF_ENTRIES * POINTERS
        for index, pointer in enumerate(struct.unpack("<%dQ" % POINTERS, raw)):
            if pointer == 0:
                continue
            if level == 1:
                yield from leaf(pointer & MASK48, first + index * span)
            else:
                yield from directory(pointer & MASK48, 1, first + index * span)

    if levels == 0:
        yield from leaf(base, 0)
    elif levels in (1, 2):
        yield from directory(base, levels, 0)
    else:
        yield None, base, levels


def type_name(type_map, header, stored, cookie):
    """The object type, from the type byte as stored in the header. From Windows 10 on the stored byte is
    the type index XOR the cookie XOR bits 8..15 of the header address; with no cookie it is the index."""
    if stored is None:
        return None
    index = stored if cookie is None else ((header >> 8) ^ cookie ^ stored) & 0xFF
    kind = type_map.get(index)
    return None if kind is None else str(kind)


def inventory(slots, seen_by_volatility, offsets, byte_at, type_map, cookie):
    """One process. slots: what walk_table yields. seen_by_volatility: {handle value: (type or None, body)}
    as Volatility's walk gave it, or None when that walk failed (the cross-check is then counted as
    unavailable and no cross-check note is written). offsets: {"TypeIndex": .., "Body": ..} of the object header.
    Returns (handles, notes, counts). handles: one dict per handle, with "source" "raw" (read here) or
    "volatility" (only Volatility's walk had it). notes: one dict per entry that is not a plain agreement
    (kind "handle_untyped", "handle_page_unreadable" or "handle_crosscheck"). Nothing is dropped unrecorded."""
    counts = {"slots": 0, "in_use": 0, "free": 0, "pages_unreadable": 0, "handles": 0, "untyped": 0,
              "crosscheck_agree": 0, "crosscheck_not_yielded": 0, "crosscheck_yielded_untyped": 0,
              "crosscheck_differs": 0, "crosscheck_volatility_only": 0,
              "crosscheck_unavailable": 1 if seen_by_volatility is None else 0}
    checking = seen_by_volatility is not None
    seen_by_volatility = seen_by_volatility or {}
    handles, notes, in_use = [], [], set()
    for value, low, high in slots:
        if value is None:
            counts["pages_unreadable"] += 1
            notes.append({"kind": "handle_page_unreadable", "address": _hex(low), "level": high})
            continue
        counts["slots"] += 1
        if low == 0:
            counts["free"] += 1
            continue
        counts["in_use"] += 1
        in_use.add(value)
        header = decode_header(low)
        stored = byte_at(header + offsets["TypeIndex"])
        kind = type_name(type_map, header, stored, cookie)
        theirs = seen_by_volatility.get(value)
        if kind is None:
            counts["untyped"] += 1
            notes.append({"kind": "handle_untyped", "h": _hex(value), "low": _hex(low), "header": _hex(header),
                          "type_byte_stored": stored, "header_readable": stored is not None,
                          "volatility": None if theirs is None else {"type": theirs[0], "obj": _hex(theirs[1])}})
            if theirs is not None and theirs[0] is not None:      # Volatility could type it: keep its reading
                handles.append({"h": value, "type": theirs[0], "obj": theirs[1], "access": high & ACCESS_BITS,
                                "source": "volatility"})
                counts["handles"] += 1
            continue
        body = (header + offsets["Body"]) & MASK48
        handles.append({"h": value, "type": kind, "obj": body, "access": high & ACCESS_BITS, "source": "raw"})
        counts["handles"] += 1
        if not checking:
            continue
        if theirs is None:
            check = "not_yielded"
        elif theirs[0] is None:
            check = "yielded_untyped"
        elif theirs[0] == kind and theirs[1] == body:
            counts["crosscheck_agree"] += 1
            continue
        else:
            check = "differs"
        counts["crosscheck_" + check] += 1
        notes.append({"kind": "handle_crosscheck", "h": _hex(value), "check": check, "type": kind,
                      "obj": _hex(body), "type_byte_stored": stored,
                      "volatility": None if theirs is None else {"type": theirs[0], "obj": _hex(theirs[1])}})
    for value in sorted(set(seen_by_volatility) - in_use):
        kind, body = seen_by_volatility[value]
        counts["crosscheck_volatility_only"] += 1
        notes.append({"kind": "handle_crosscheck", "h": _hex(value), "check": "volatility_only", "type": kind,
                      "obj": _hex(body)})
        if kind is not None:
            handles.append({"h": value, "type": kind, "obj": body, "access": None, "source": "volatility"})
            counts["handles"] += 1
    return handles, notes, counts


class WdtFacts(interfaces.plugins.PluginInterface):
    """Dumps the raw facts about thread-pool waits (handles, wait lists, wait packets) to wdt-facts.jsonl."""

    _required_framework_version = (2, 0, 0)
    _version = (3, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(name="kernel", description="Windows kernel", architectures=["Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.VersionRequirement(name="handles", component=handles.Handles, version=(4, 0, 0)),
            requirements.ListRequirement(
                name="pid", element_type=int, optional=True,
                description="Limit process-memory windows and mapped regions to these processes (handles always cover all)"),
        ]

    # ---- small readers -------------------------------------------------------------------------

    @staticmethod
    def _read(layer, address, length):
        try:
            return layer.read(address, length)
        except exceptions.InvalidAddressException:
            return None

    def _offsets(self, kernel, type_name, members):
        try:
            template = kernel.get_type(type_name)
            out = {"size": int(template.size), "source": "symbols"}
            for member in members:
                out[member] = int(template.relative_child_offset(member))
            return out
        except Exception as error:  # symbol file lacks the type or a member
            fallback = FALLBACK.get(type_name)
            if fallback is None:
                return None
            vollog.warning("%s not usable from symbols (%r); using fallback offsets", type_name, error)
            return dict(fallback, source="fallback")

    def _build(self, kernel, layer):
        out = {}
        try:
            metadata = self.context.symbol_space[kernel.symbol_table_name].metadata
            for name in ("pdb_guid", "pdb_age", "pe_version_string"):
                try:
                    value = getattr(metadata, name)
                    out[name] = value if isinstance(value, (int, str)) or value is None else str(value)
                except Exception:
                    out[name] = None
        except Exception:
            pass
        try:
            raw = layer.read(kernel.offset + kernel.get_symbol("NtBuildLab").address, 96)
            out["nt_build_lab"] = raw.split(b"\x00")[0].decode("ascii", "replace")
        except Exception:
            out["nt_build_lab"] = None
        try:
            raw = layer.read(kernel.offset + kernel.get_symbol("NtBuildNumber").address, 4)
            out["nt_build_number"] = struct.unpack("<I", raw)[0] & 0xFFFF
        except Exception:
            out["nt_build_number"] = None
        return out

    def _wait_list(self, layer, body, header, block, mask):
        """Walks the wait list of one waitable object. Returns (blocks, signal_state, error)."""
        raw = self._read(layer, body, header["size"])
        if raw is None:
            return None, None, "header_unreadable"
        signal = struct.unpack_from("<i", raw, header["SignalState"])[0]
        head = (body + header["WaitListHead"]) & mask
        current = struct.unpack_from("<Q", raw, header["WaitListHead"])[0] & mask
        if current == 0:
            return None, signal, "list_head_empty_pointer"
        blocks, seen = [], set()
        while current != head:
            if current in seen or len(blocks) >= LIST_LIMIT:
                return blocks, signal, "loop_or_limit"
            seen.add(current)
            base = current - block["WaitListEntry"]
            raw = self._read(layer, base, block["size"])
            if raw is None:
                return blocks, signal, "block_unreadable"
            blocks.append({
                "block": _hex(base),
                "wait_type": raw[block["WaitType"]],
                "block_state": raw[block["BlockState"]],
                "wait_key": struct.unpack_from("<H", raw, block["WaitKey"])[0],
                "queue": _hex(struct.unpack_from("<Q", raw, block["NotificationQueue"])[0] & mask),
                "object": _hex(struct.unpack_from("<Q", raw, block["Object"])[0] & mask),
            })
            current = struct.unpack_from("<Q", raw, block["WaitListEntry"])[0] & mask
        return blocks, signal, None

    def _name(self, kernel, layer_name, header, entry):
        """The object's name, if it has one: through Volatility's own entry when its walk gave one, otherwise
        through an object header built at the address the table holds. None when there is no name."""
        try:
            if entry is None:
                entry = self.context.object(kernel.symbol_table_name + constants.BANG + "_OBJECT_HEADER",
                                            layer_name=layer_name, offset=header)
            return str(entry.NameInfo.Name.String)
        except Exception:
            return None

    @staticmethod
    def _user_window(layer, start, end):
        """Reads [start, end) page by page. Returns (bytes, holes); holes are [offset, length] not captured."""
        data, holes, current = bytearray(end - start), [], start
        while current < end:
            following = min(end, (current | 0xFFF) + 1)
            try:
                data[current - start:following - start] = layer.read(current, following - current)
            except exceptions.InvalidAddressException:
                holes.append([current - start, following - current])
            current = following
        return bytes(data), holes

    # ---- the dump ------------------------------------------------------------------------------

    def _generator(self):
        kernel_name = self.config["kernel"]
        kernel = self.context.modules[kernel_name]
        layer = self.context.layers[kernel.layer_name]
        only = set(self.config.get("pid") or [])
        counts = {}
        # Volatility's handle table gives object addresses as 48-bit values (its pointer decoding leaves the
        # sign-extension off), so 48 bits is the form everything here is brought to. What the layer itself
        # reports is written to the meta line for the record only.
        mask = (1 << 48) - 1
        layer_mask = int(getattr(layer, "address_mask", 0) or 0)

        def count(name, by=1):
            counts[name] = counts.get(name, 0) + by

        block = self._offsets(kernel, "_KWAIT_BLOCK",
                              ["WaitListEntry", "WaitType", "BlockState", "WaitKey", "NotificationQueue", "Object"])
        header = self._offsets(kernel, "_DISPATCHER_HEADER", ["SignalState", "WaitListHead"])
        ohdr = self._offsets(kernel, "_OBJECT_HEADER", ["TypeIndex", "Body"])
        mini = self._offsets(kernel, "_IO_MINI_COMPLETION_PACKET_USER",
                             ["ListEntry", "PacketType", "KeyContext", "ApcContext", "IoStatus",
                              "IoStatusInformation", "MiniPacketCallback", "Context", "Allocated"])

        with self.open("wdt-facts.jsonl") as out:
            def emit(record):
                out.write((json.dumps(record, sort_keys=True) + "\n").encode("utf-8"))
                count(record["kind"])

            type_map = handles.Handles.get_type_map(context=self.context, kernel_module_name=kernel_name)
            cookie = handles.Handles.find_cookie(context=self.context, kernel_module_name=kernel_name)
            try:
                cookie_number = int(cookie) if cookie is not None else None
            except Exception:
                cookie_number = None
            emit({"kind": "meta", "format": 3, "address_mask": _hex(mask), "layer_address_mask": _hex(layer_mask),
                  "build": self._build(kernel, layer),
                  "offsets": {"kwait_block": block, "dispatcher_header": header, "mini_packet": mini,
                              "object_header": ohdr},
                  "user_window": USER_WINDOW, "handle_source": "raw table walk, Volatility walk as cross-check",
                  "types_known": len(type_map), "cookie_found": cookie_number is not None})

            def read(address, length):
                return self._read(layer, address & MASK48, length)

            def byte_at(address):
                raw = read(address, 1)
                return raw[0] if raw else None

            totals = {}

            processes, object_type, packet_owners = {}, {}, {}
            for proc in pslist.PsList.list_processes(context=self.context, kernel_module_name=kernel_name):
                try:
                    pid = int(proc.UniqueProcessId)
                    name = proc.ImageFileName.cast("string", max_length=proc.ImageFileName.vol.count, errors="replace")
                    table = proc.ObjectTable
                except exceptions.InvalidAddressException as error:
                    try:
                        where = _hex(int(proc.vol.offset))
                    except Exception:
                        where = None
                    emit({"kind": "handle_error", "pid": None, "eprocess": where,
                          "error": "process not read, its handles are missing: %r" % (error,)})
                    totals["processes_unreadable"] = totals.get("processes_unreadable", 0) + 1
                    continue
                processes[pid] = proc
                emit({"kind": "proc", "pid": pid, "name": str(name), "eprocess": _hex(int(proc.vol.offset))})
                try:
                    table_code = int(table.TableCode)
                except Exception as error:      # no table (an exiting process) or one that cannot be read
                    emit({"kind": "handle_error", "pid": pid, "error": "handle table not read: %r" % (error,)})
                    totals["tables_not_read"] = totals.get("tables_not_read", 0) + 1
                    continue
                # The cross-check: Volatility's own walk, called as r2 called it.
                theirs, entries = {}, {}
                try:
                    for entry in handles.Handles.handles(context=self.context, kernel_module_name=kernel_name,
                                                         handle_table=table):
                        try:
                            value = int(entry.HandleValue)
                            kind = entry.get_object_type(type_map, cookie)
                            body = int(entry.Body.vol.offset) & mask
                        except Exception:
                            totals["crosscheck_entry_unreadable"] = totals.get("crosscheck_entry_unreadable", 0) + 1
                            continue
                        theirs[value] = (str(kind) if kind is not None else None, body)
                        entries[value] = entry
                except Exception as error:
                    emit({"kind": "crosscheck_error", "pid": pid, "error": repr(error)})
                    theirs = None                  # a partial listing would read as a list of skips
                found, notes, tally = inventory(walk_table(read, table_code), theirs, ohdr, byte_at, type_map,
                                                cookie_number)
                for note in notes:
                    emit(dict(note, pid=pid))
                for item in found:
                    body, kind = item["obj"], item["type"]
                    record = {"kind": "handle", "pid": pid, "h": _hex(item["h"]), "type": kind, "obj": _hex(body),
                              "access": None if item["access"] is None else _hex(item["access"]),
                              "source": item["source"]}
                    if kind in NAMED_TYPES:
                        agrees = theirs is not None and theirs.get(item["h"]) == (kind, body)
                        mine = entries.get(item["h"]) if agrees else None
                        object_name = self._name(kernel, kernel.layer_name, (body - ohdr["Body"]) & mask, mine)
                        if object_name is not None:
                            record["name"] = object_name
                    emit(record)
                    object_type.setdefault(body, kind)
                    if kind == PACKET_TYPE:
                        packet_owners.setdefault(body, []).append(pid)
                totals["tables_read"] = totals.get("tables_read", 0) + 1
                for key, value in tally.items():
                    totals[key] = totals.get(key, 0) + value
            totals["processes"] = len(processes)
            # complete: no unreadable page, process or table, no untyped entry, no handle only Volatility saw,
            # and no disagreement between the two listings. A failed cross-check is counted, not a gap.
            totals["complete"] = not any(totals.get(key) for key in (
                "pages_unreadable", "untyped", "tables_not_read", "processes_unreadable",
                "crosscheck_volatility_only", "crosscheck_differs"))
            emit(dict(totals, kind="inventory"))

            for body, kind in sorted(object_type.items()):
                if kind not in DISPATCHER_TYPES:
                    continue
                blocks, signal, error = self._wait_list(layer, body, header, block, mask)
                emit({"kind": "object", "obj": _hex(body), "type": kind, "signal_state": signal,
                      "wait_list": blocks, "wait_list_error": error})
                # The memory around each notification block, so a layout that differs from the one
                # the offline tool expects can be worked out from this file alone.
                for item in blocks or []:
                    if item["wait_type"] == 2:
                        base = int(item["block"], 16)
                        before, after = self._read(layer, base - 0x80, 0x80), self._read(layer, base, 0x80)
                        emit({"kind": "nblock", "block": item["block"], "listed_on": _hex(body),
                              "before": before.hex() if before else None, "at": after.hex() if after else None})

            user_pointers = {}
            for body in sorted(packet_owners):
                raw = None
                for length in PACKET_BYTES:
                    raw = self._read(layer, body, length)
                    if raw is not None:
                        break
                if raw is None:
                    emit({"kind": "packet_error", "obj": _hex(body), "error": "body unreadable"})
                    continue
                emit({"kind": "packet", "obj": _hex(body), "body": raw.hex()})
                for offset in range(0, len(raw) - 7, 8):
                    value = struct.unpack_from("<Q", raw, offset)[0]
                    if USER_MIN <= value <= USER_MAX and value % 8 == 0:
                        for pid in packet_owners[body]:
                            user_pointers.setdefault(pid, set()).add(value)

            for pid in sorted(processes):
                if only and pid not in only:
                    continue
                proc = processes[pid]
                if user_pointers.get(pid):
                    try:
                        user_layer = self.context.layers[proc.add_process_layer()]
                    except Exception as error:
                        emit({"kind": "umem_error", "pid": pid, "error": repr(error)})
                        user_layer = None
                    if user_layer is not None:
                        for pointer in sorted(user_pointers[pid]):
                            start = max(USER_MIN, pointer - USER_WINDOW)
                            data, holes = self._user_window(user_layer, start, pointer + USER_WINDOW)
                            if sum(length for _, length in holes) >= len(data):
                                count("user_pointer_not_captured")
                                continue
                            emit({"kind": "umem", "pid": pid, "addr": _hex(start), "hex": data.hex(), "holes": holes})
                try:
                    for vad in proc.get_vad_root().traverse():
                        file_name = vad.get_file_name()
                        emit({"kind": "vad", "pid": pid, "start": _hex(int(vad.get_start())),
                              "end": _hex(int(vad.get_end())),
                              "file": file_name if isinstance(file_name, str) else None,
                              "private": bool(vad.get_private_memory())})
                except Exception as error:
                    emit({"kind": "vad_error", "pid": pid, "error": repr(error)})

        for name in sorted(counts):
            yield 0, (name, counts[name])

    def run(self):
        return renderers.TreeGrid([("Item", str), ("Count", int)], self._generator())
