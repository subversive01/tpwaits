#!/usr/bin/env python3
"""Tests of the r3 plugin's pure parts (the direct handle-table read), with Volatility replaced by empty
stand-ins. Run: python3 -I extractor/test_wdtfacts.py

Kept outside volplugins/ on purpose: Volatility imports every .py file in a plugin folder.
The numbers in RunBCase are the ones the probe read from blind run B's capture (handle 0x484 of pid 576
and its neighbours), so the decode is checked against real Windows, not only against itself.
"""
import importlib.util
import json
import os
import struct
import sys
import types
import unittest


def _stub(name, **members):
    module = types.ModuleType(name)
    for key, value in members.items():
        setattr(module, key, value)
    sys.modules[name] = module
    return module


class _Anything:
    def __init__(self, *args, **kwargs):
        pass


_stub("volatility3")
_stub("volatility3.framework",
      constants=types.SimpleNamespace(BANG="!"),
      exceptions=types.SimpleNamespace(InvalidAddressException=type("InvalidAddressException", (Exception,), {})),
      interfaces=types.SimpleNamespace(plugins=types.SimpleNamespace(PluginInterface=object)),
      renderers=types.SimpleNamespace(TreeGrid=_Anything))
_stub("volatility3.framework.configuration",
      requirements=types.SimpleNamespace(ModuleRequirement=_Anything, VersionRequirement=_Anything,
                                         ListRequirement=_Anything))
_stub("volatility3.plugins")
_stub("volatility3.plugins.windows", handles=types.SimpleNamespace(Handles=object),
      pslist=types.SimpleNamespace(PsList=object))

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("wdtfacts", os.path.join(HERE, "volplugins", "wdtfacts.py"))
plugin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plugin)

OFFSETS = {"TypeIndex": 0x18, "Body": 0x30}
COOKIE_B = 1833837540                       # the cookie the probe found in run B (low byte 0xe4)
TYPES_B = {18: "Event", 19: "Mutant", 38: "WaitCompletionPacket"}


def entry(header48, unlocked=1, refcnt=0x7FFF, attributes=0, access=0x1F0003):
    low = ((header48 >> 4) << 20) | (attributes << 17) | (refcnt << 1) | unlocked
    return low & 0xFFFFFFFFFFFFFFFF, access


def leaf_page(entries):
    raw = bytearray(0x1000)
    for index, (low, high) in entries.items():
        struct.pack_into("<QQ", raw, index * 16, low, high)
    return bytes(raw)


class Memory:
    def __init__(self):
        self.pages, self.bytes = {}, {}

    def read(self, address, length):
        page = self.pages.get(address & plugin.MASK48)
        return None if page is None else page[:length]

    def byte_at(self, address):
        return self.bytes.get(address & plugin.MASK48)


class Decoding(unittest.TestCase):
    def test_header_address_comes_back(self):
        low, _ = entry(0xD8812A4C6050)
        self.assertEqual(plugin.decode_header(low), 0xD8812A4C6050)

    def test_reference_count_and_attribute_bits_do_not_move_the_address(self):
        for attributes in (1, 2, 4, 7):
            for refcnt in (0, 1, 0x7FFF, 0x8000, 0xFFFF):
                low, _ = entry(0xD8812A4C6050, refcnt=refcnt, attributes=attributes)
                self.assertEqual(plugin.decode_header(low), 0xD8812A4C6050)


class RunBCase(unittest.TestCase):
    """Real values from run B's capture."""

    def test_the_skipped_event_decodes_as_an_event(self):
        low = 0xde864ad9f630fffd                       # pid 576, handle 0x484
        header = plugin.decode_header(low)
        self.assertEqual(header, 0xde864ad9f630)
        self.assertEqual(plugin.type_name(TYPES_B, header, 0, COOKIE_B), "Event")   # stored byte 0

    def test_its_neighbours_decode_as_volatility_named_them(self):
        for low, stored, kind in ((0xde864c064db00001, 187, "Event"), (0xde864c4495d00001, 98, "Mutant"),
                                  (0xde864c46fcb0ffff, 62, "WaitCompletionPacket"),
                                  (0xde864c3561b0fffd, 151, "Event")):
            self.assertEqual(plugin.type_name(TYPES_B, plugin.decode_header(low), stored, COOKIE_B), kind)

    def test_no_cookie_means_the_stored_byte_is_the_index(self):
        self.assertEqual(plugin.type_name(TYPES_B, 0xde864ad9f630, 18, None), "Event")
        self.assertIsNone(plugin.type_name(TYPES_B, 0xde864ad9f630, 0, None))

    def test_unreadable_header_has_no_type(self):
        self.assertIsNone(plugin.type_name(TYPES_B, 0xde864ad9f630, None, COOKIE_B))


class Walking(unittest.TestCase):
    def test_single_level_table(self):
        memory = Memory()
        memory.pages[0xD88100001000] = leaf_page({1: entry(0xD8812A4C6050), 200: entry(0xD8812A4C7050)})
        slots = list(plugin.walk_table(memory.read, 0xFFFFD88100001000))
        self.assertEqual(len(slots), 256)
        used = [(value, plugin.decode_header(low)) for value, low, _ in slots if low]
        self.assertEqual(used, [(0x4, 0xD8812A4C6050), (0x320, 0xD8812A4C7050)])

    def test_two_level_table_numbers_handles_across_leaves(self):
        memory = Memory()
        directory = bytearray(0x1000)
        struct.pack_into("<QQ", directory, 0, 0xFFFFD88100002000, 0xFFFFD88100003000)
        memory.pages[0xD88100001000] = bytes(directory)
        memory.pages[0xD88100002000] = leaf_page({})
        memory.pages[0xD88100003000] = leaf_page({33: entry(0xD8812A4C6050)})   # (256 + 33) * 4 = 0x484
        used = [value for value, low, _ in plugin.walk_table(memory.read, 0xFFFFD88100001001) if low]
        self.assertEqual(used, [0x484])

    def test_three_level_table(self):
        memory = Memory()
        top, middle = bytearray(0x1000), bytearray(0x1000)
        struct.pack_into("<QQ", top, 0, 0, 0xFFFFD88100002000)
        struct.pack_into("<Q", middle, 8, 0xFFFFD88100003000)
        memory.pages[0xD88100001000], memory.pages[0xD88100002000] = bytes(top), bytes(middle)
        memory.pages[0xD88100003000] = leaf_page({2: entry(0xD8812A4C6050)})
        used = [value for value, low, _ in plugin.walk_table(memory.read, 0xFFFFD88100001002) if low]
        self.assertEqual(used, [(256 * 512 + 256 + 2) * 4])

    def test_unreadable_page_is_reported_not_skipped(self):
        memory = Memory()
        directory = bytearray(0x1000)
        struct.pack_into("<QQ", directory, 0, 0xFFFFD88100002000, 0xFFFFD88100009000)
        memory.pages[0xD88100001000] = bytes(directory)
        memory.pages[0xD88100002000] = leaf_page({})
        holes = [item for item in plugin.walk_table(memory.read, 0xFFFFD88100001001) if item[0] is None]
        self.assertEqual(holes, [(None, 0xD88100009000, 0)])

    def test_unknown_level_count_is_reported(self):
        self.assertEqual(list(plugin.walk_table(Memory().read, 0xFFFFD88100001003)), [(None, 0xD88100001000, 3)])


class Inventory(unittest.TestCase):
    """The run B situation and its neighbours, through inventory()."""

    def setUp(self):
        self.memory = Memory()
        self.event, self.mutant, self.packet = 0xde864ad9f630, 0xde864c4495d0, 0xde864c46fcb0
        self.memory.bytes[self.event + 0x18] = 0           # the stored zero Volatility skips
        self.memory.bytes[self.mutant + 0x18] = 98
        self.memory.bytes[self.packet + 0x18] = 62
        self.slots = [(0x470, *entry(self.mutant)), (0x474, 0, 0), (0x484, *entry(self.event)),
                      (0x498, *entry(self.packet, access=0x1)), (0x49c, *entry(0xde8600000100))]   # last: unreadable
        self.volatility = {0x470: ("Mutant", self.mutant + 0x30), 0x498: ("WaitCompletionPacket", self.packet + 0x30)}

    def run_inventory(self, slots=None, volatility=None):
        return plugin.inventory(self.slots if slots is None else slots,
                                self.volatility if volatility is None else volatility,
                                OFFSETS, self.memory.byte_at, TYPES_B, COOKIE_B)

    def test_the_event_volatility_skips_is_kept_and_the_skip_is_written_down(self):
        handles, notes, counts = self.run_inventory()
        mine = [h for h in handles if h["h"] == 0x484]
        self.assertEqual(mine, [{"h": 0x484, "type": "Event", "obj": self.event + 0x30, "access": 0x1F0003,
                                 "source": "raw"}])
        skip = [n for n in notes if n.get("h") == "0x484"]
        self.assertEqual(skip[0]["kind"], "handle_crosscheck")
        self.assertEqual((skip[0]["check"], skip[0]["type_byte_stored"]), ("not_yielded", 0))
        self.assertEqual(counts["crosscheck_not_yielded"], 1)
        self.assertEqual(counts["crosscheck_agree"], 2)

    def test_every_slot_in_use_is_a_handle_or_a_note(self):
        handles, notes, counts = self.run_inventory()
        self.assertEqual((counts["slots"], counts["in_use"], counts["free"]), (5, 4, 1))
        self.assertEqual(counts["in_use"], len([h for h in handles if h["source"] == "raw"]) + counts["untyped"])
        untyped = [n for n in notes if n["kind"] == "handle_untyped"]
        self.assertEqual([(n["h"], n["header_readable"]) for n in untyped], [("0x49c", False)])

    def test_access_comes_from_the_second_word(self):
        handles, _, _ = self.run_inventory()
        self.assertEqual({h["h"]: h["access"] for h in handles}, {0x470: 0x1F0003, 0x484: 0x1F0003, 0x498: 0x1})

    def test_a_handle_only_volatility_saw_is_kept_and_counted(self):
        volatility = {**self.volatility, 0x600: ("Event", 0xde8611110030)}
        handles, notes, counts = self.run_inventory(volatility=volatility)
        self.assertIn({"h": 0x600, "type": "Event", "obj": 0xde8611110030, "access": None, "source": "volatility"},
                      handles)
        self.assertEqual(counts["crosscheck_volatility_only"], 1)
        self.assertTrue(any(n.get("check") == "volatility_only" for n in notes))

    def test_a_disagreement_is_written_down_and_the_direct_read_is_kept(self):
        volatility = {**self.volatility, 0x470: ("Mutant", 0xde8622220030)}
        handles, notes, counts = self.run_inventory(volatility=volatility)
        self.assertEqual([h["obj"] for h in handles if h["h"] == 0x470], [self.mutant + 0x30])
        self.assertEqual(counts["crosscheck_differs"], 1)
        self.assertEqual([n["check"] for n in notes if n.get("h") == "0x470"], ["differs"])

    def test_an_unreadable_page_is_a_note(self):
        _, notes, counts = self.run_inventory(slots=[(None, 0xD88100009000, 0)])
        self.assertEqual(counts["pages_unreadable"], 1)
        self.assertEqual(notes[0]["kind"], "handle_page_unreadable")

    def test_untyped_here_but_typed_by_volatility_keeps_volatilitys_reading(self):
        self.memory.bytes.pop(self.event + 0x18)            # our read of the header fails
        volatility = {**self.volatility, 0x484: ("Event", self.event + 0x30)}
        handles, notes, counts = self.run_inventory(volatility=volatility)
        self.assertIn({"h": 0x484, "type": "Event", "obj": self.event + 0x30, "access": 0x1F0003,
                       "source": "volatility"}, handles)
        self.assertEqual([n["volatility"]["type"] for n in notes if n.get("h") == "0x484"], ["Event"])
        self.assertEqual(counts["untyped"], 2)              # 0x484 and 0x49c, both written down

    def test_a_failed_volatility_walk_is_counted_once_not_as_a_flood_of_skips(self):
        handles, notes, counts = plugin.inventory(self.slots, None, OFFSETS, self.memory.byte_at, TYPES_B, COOKIE_B)
        self.assertEqual(counts["crosscheck_unavailable"], 1)
        self.assertEqual(counts["crosscheck_not_yielded"], 0)
        self.assertFalse([n for n in notes if n["kind"] == "handle_crosscheck"])
        self.assertEqual(sorted(h["h"] for h in handles), [0x470, 0x484, 0x498])

    def test_an_entry_with_no_pointer_bits_is_untyped_not_a_crash(self):
        _, notes, counts = self.run_inventory(slots=[(0x500, 0x1, 0x0)])
        self.assertEqual(counts["untyped"], 1)
        self.assertEqual((notes[0]["header"], notes[0]["header_readable"]), ("0x0", False))


# ---- the plugin's wiring, with a made-up Volatility ------------------------------------------------------

class _Invalid(plugin.exceptions.InvalidAddressException):
    pass


class FakeLayer:
    name = "layer_name"
    address_mask = (1 << 48) - 1

    def __init__(self):
        self.pages = {}

    def put(self, address, data):
        for offset, value in enumerate(data):
            page = self.pages.setdefault((address + offset) & ~0xFFF, bytearray(0x1000))
            page[(address + offset) & 0xFFF] = value

    def read(self, address, length):
        out = bytearray()
        for at in range(address, address + length):
            page = self.pages.get(at & ~0xFFF)
            if page is None:
                raise _Invalid("not captured: 0x%x" % at)
            out.append(page[at & 0xFFF])
        return bytes(out)


class FakeTemplate:
    def __init__(self, members):
        self.size, self.members = members["size"], members

    def relative_child_offset(self, member):
        return self.members[member]


class FakeKernel:
    layer_name, symbol_table_name, offset = "layer_name", "nt", 0

    def get_type(self, name):
        if name not in plugin.FALLBACK:
            raise KeyError(name)
        return FakeTemplate(plugin.FALLBACK[name])

    def get_symbol(self, name):
        raise KeyError(name)


class FakeEntry:
    def __init__(self, value, kind, body):
        self.HandleValue, self.kind = value, kind
        self.Body = types.SimpleNamespace(vol=types.SimpleNamespace(offset=body))

    def get_object_type(self, type_map, cookie):
        return self.kind


class FakeProc:
    def __init__(self, pid, table_code, yielded, readable=True):
        self.pid, self.readable, self.yielded = pid, readable, yielded
        self.ObjectTable = types.SimpleNamespace(TableCode=table_code)
        self.vol = types.SimpleNamespace(offset=0xD88100F00000 + pid)
        self.ImageFileName = types.SimpleNamespace(vol=types.SimpleNamespace(count=15),
                                                   cast=lambda *a, **k: "specimen.exe")

    @property
    def UniqueProcessId(self):
        if not self.readable:
            raise _Invalid("EPROCESS page missing")
        return self.pid

    def add_process_layer(self):
        raise RuntimeError("no user memory in this test")

    def get_vad_root(self):
        raise RuntimeError("no regions in this test")


class Wiring(unittest.TestCase):
    """_generator end to end: the facts lines, the inventory line, and the run B case."""

    def run_plugin(self, unreadable_process=False, volatility_fails=False):
        layer, procs = FakeLayer(), []
        event_skipped, event_kept, packet = 0xde864ad9f630, 0xde864c064db0, 0xde864c46fcb0
        layer.put(event_skipped + 0x18, b"\x00")
        layer.put(event_kept + 0x18, bytes([187]))
        layer.put(packet + 0x18, bytes([62]))
        for header in (event_skipped, event_kept):           # empty wait lists: the head points at itself
            body = header + 0x30
            layer.put(body, struct.pack("<iiQQ", 0, 0, (body + 8) | (0xFFFF << 48), (body + 8) | (0xFFFF << 48)))
        layer.put(packet + 0x30, bytes(0x100))
        slots = {1: entry(event_kept), 2: entry(event_skipped), 3: entry(packet, access=0x1)}
        layer.put(0xD88100001000, leaf_page(slots))
        yielded = [FakeEntry(4, "Event", event_kept + 0x30), FakeEntry(12, "WaitCompletionPacket", packet + 0x30)]
        procs.append(FakeProc(576, 0xFFFFD88100001000, yielded))
        if unreadable_process:
            procs.append(FakeProc(999, 0, [], readable=False))

        def fake_handles(context, kernel_module_name, handle_table):
            if volatility_fails:
                raise RuntimeError("walk failed")
            return iter(procs[0].yielded)

        saved = (plugin.handles, plugin.pslist)
        plugin.handles = types.SimpleNamespace(Handles=types.SimpleNamespace(
            get_type_map=lambda context, kernel_module_name: dict(TYPES_B),
            find_cookie=lambda context, kernel_module_name: COOKIE_B,
            handles=fake_handles))
        plugin.pslist = types.SimpleNamespace(PsList=types.SimpleNamespace(
            list_processes=lambda context, kernel_module_name: iter(procs)))
        self.addCleanup(lambda: (setattr(plugin, "handles", saved[0]), setattr(plugin, "pslist", saved[1])))

        written = bytearray()

        class Out:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def write(self, data):
                written.extend(data)

        facts = plugin.WdtFacts.__new__(plugin.WdtFacts)
        facts.config = {"kernel": "kernel"}
        facts.context = types.SimpleNamespace(modules={"kernel": FakeKernel()}, layers={"layer_name": layer},
                                              symbol_space={}, object=None)
        facts.open = lambda name: Out()
        rows = list(facts._generator())
        lines = [json.loads(line) for line in written.decode("utf-8").splitlines()]
        return lines, rows

    def test_the_skipped_event_reaches_the_facts_and_its_wait_list_is_walked(self):
        lines, _ = self.run_plugin()
        handles = {r["h"]: r for r in lines if r["kind"] == "handle"}
        self.assertEqual((handles["0x8"]["type"], handles["0x8"]["source"]), ("Event", "raw"))
        walked = {r["obj"] for r in lines if r["kind"] == "object"}
        self.assertIn(hex(0xde864ad9f630 + 0x30), walked)
        self.assertEqual(lines[0]["format"], 3)

    def test_the_inventory_line_holds_only_inventory_counts(self):
        lines, rows = self.run_plugin()
        inventory = [r for r in lines if r["kind"] == "inventory"]
        self.assertEqual(len(inventory), 1)
        line = inventory[0]
        self.assertFalse({"handle", "handle_crosscheck", "proc", "meta", "object"} & set(line))
        self.assertEqual((line["in_use"], line["handles"], line["crosscheck_agree"], line["crosscheck_not_yielded"]),
                         (3, 3, 2, 1))
        self.assertTrue(line["complete"])
        self.assertEqual(dict(row[1] for row in rows)["handle"], 3)      # the console tally counts records

    def test_an_unreadable_process_is_written_down_and_the_inventory_is_not_complete(self):
        lines, _ = self.run_plugin(unreadable_process=True)
        line = [r for r in lines if r["kind"] == "inventory"][0]
        self.assertEqual(line["processes_unreadable"], 1)
        self.assertFalse(line["complete"])
        self.assertTrue([r for r in lines if r["kind"] == "handle_error" and r["pid"] is None])

    def test_a_failed_volatility_walk_still_gives_every_handle(self):
        lines, _ = self.run_plugin(volatility_fails=True)
        self.assertEqual(sorted(r["h"] for r in lines if r["kind"] == "handle"), ["0x4", "0x8", "0xc"])
        line = [r for r in lines if r["kind"] == "inventory"][0]
        self.assertEqual((line["crosscheck_unavailable"], line["crosscheck_not_yielded"]), (1, 0))


if __name__ == "__main__":
    unittest.main(verbosity=1)
