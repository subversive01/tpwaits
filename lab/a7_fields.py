#!/usr/bin/env python3
"""lab/a7_fields.py -- what does Windows keep for each kind of "call me later"? Lab use only, answers open.

WHY THIS EXISTS
    The tool reads waits made with CreateThreadpoolWait. Order a6 showed that most callbacks it shows point
    into ntdll.dll: Windows' own helper, with the function the program really registered somewhere behind it.
    To show that function, and to read timers at all, the tool has to know where Windows keeps it. This
    script learns that from one open run of the coverage test program (specimen/wdt3.c), which writes down
    every address, callback and context it was given.

WHAT IT READS
    --truth     the run's serial log (the test program's own list).
    --findings  the tool's findings file for the same capture (judge-findings.jsonl).
    --facts     the tool's facts file for the same capture (for the map of memory regions).
    --vads      a folder of memory-region dumps of the test program's process, as Volatility's own
                "windows.vadinfo --pid N --dump" writes them (pid.N.vad.0xSTART-0xEND.dmp).

WHAT IT PRINTS
    1. For every item of the list: what the tool says about it today (the row whose record, context or
       target matches), and where that row's callback lies, as a file name and an offset inside the file.
    2. For every kind and state: the fields of Windows' record that hold the same KIND of thing in every
       item. A field is described by what it holds, never by its raw value:
           the item's own callback / context / handle, as the list gives them;
           a pointer to code in a named file, with its offset inside that file;
           a pointer to the item's own record, or to another listed item;
           one small constant shared by all of them.
       The offsets where every armed item agrees are the layout the tool needs.
    3. For the whole machine: where the callbacks of all verified waits lie, as file name and offset inside
       the file, most common first. If the helper found in part 1 is also the most common place on the whole
       machine, then most waits of ordinary Windows programs are of that kind too.

    Offsets, file names, state names and counts only. No absolute address is printed, and no memory content
    other than small shared constants.

USAGE
    TPWAITS_KIT=/path/to/kit python3 -I a7_fields.py --truth T --findings F --facts X --vads DIR
    Exit code 0 when it ran, 2 when an input could not be used.
"""
import argparse
import glob
import json
import os
import re
import struct
import sys
from collections import Counter, defaultdict

KIT = os.environ.get("TPWAITS_KIT") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, KIT)

SPAN = 0x300                      # how much of each record is looked at, as the earlier timer research did
KINDS = ("wait", "oldwait", "tqtimer", "tptimer")
ADDRESS_OF = {"wait": "tp_wait", "oldwait": "reg_handle", "tqtimer": "timer_handle", "tptimer": "tp_timer"}
USER_MIN, USER_MAX = 0x10000, 0x7FFFFFFEFFFF
DUMP_NAME = re.compile(r"pid\.(\d+)\.vad\.0x([0-9a-fA-F]+)-0x([0-9a-fA-F]+)\.dmp$")


def number(text):
    """A list value like "0x1f4" as a number. None and "0x0" give 0."""
    return int(text, 16) if isinstance(text, str) else int(text or 0)


def load_list(path):
    """The test program's list: {kind: [item]}, each item with its fields as numbers where they are addresses."""
    items = defaultdict(list)
    with open(path, encoding="utf-8", errors="replace") as stream:
        for line in stream:
            line = line.strip()
            if not line.startswith("WDT-TRUTH {"):
                continue
            record = json.loads(line[len("WDT-TRUTH "):])
            items[record["kind"]].append(record)
    return items


class Memory:
    """The dumped memory regions of one process: read a 64-bit word at an address, or None."""

    def __init__(self, folder, pid):
        self.regions = []
        for path in sorted(glob.glob(os.path.join(folder, "*.dmp"))):
            match = DUMP_NAME.search(os.path.basename(path))
            if match and int(match.group(1)) == pid:
                self.regions.append((int(match.group(2), 16), int(match.group(3), 16), path))
        self._open = {}

    def word(self, address):
        for start, end, path in self.regions:
            if start <= address and address + 8 <= end + 1:
                if path not in self._open:
                    with open(path, "rb") as stream:
                        self._open[path] = stream.read()
                data = self._open[path]
                at = address - start
                return struct.unpack_from("<Q", data, at)[0] if at + 8 <= len(data) else None
        return None


def base_name(path):
    return str(path).replace("/", "\\").rstrip("\\").split("\\")[-1].lower() if path else None


def in_file(regions, address):
    """(file name, offset inside the file) when the address lies in a mapped file, else None."""
    for region in regions:
        if region["start"] <= address <= region["end"] and region.get("file"):
            return base_name(region["file"]), address - region["start"]
    return None


def describe(value, item, kind, regions, listed):
    """What one 64-bit field holds, in words. None when it is nothing this script can name."""
    own = number(item[ADDRESS_OF[kind]])
    if value == number(item.get("callback")) and value:
        return "the item's own callback"
    if value == number(item.get("context")) and value:
        return "the item's own context"
    if item.get("arm_handle") and value == number(item["arm_handle"]) and value:
        return "the handle it waits on"
    if item.get("queue_handle") and value == number(item["queue_handle"]) and value:
        return "its timer queue's handle"
    if USER_MIN <= value <= USER_MAX:
        if own <= value < own + SPAN:
            return "a pointer into this record, at +0x%x" % (value - own)
        for other_kind, address in listed:
            if address <= value < address + SPAN and address != own:
                return "a pointer into another listed %s" % other_kind
        where = in_file(regions, value)
        if where:
            return "code or data in %s at +0x%x" % where
    # Small numbers are flags and counts, not addresses (the lowest program addresses are small numbers too,
    # so this comes after the pointer checks, not before).
    if 0 < value < 0x100000:
        return "the constant 0x%x" % value
    return None


def fields(items, kind, memory, regions, listed):
    """For each state: {offset: description} for the offsets where EVERY item of that state agrees."""
    by_state = defaultdict(list)
    for item in items:
        by_state[item["state"]].append(item)
    result = {}
    for state, group in sorted(by_state.items()):
        agreed = None
        read = 0
        for item in group:
            own = number(item[ADDRESS_OF[kind]])
            seen = {}
            for offset in range(0, SPAN, 8):
                value = memory.word(own + offset)
                if value is None:
                    continue
                words = describe(value, item, kind, regions, listed)
                if words:
                    seen[offset] = words
            if seen:
                read += 1
                agreed = seen if agreed is None else {o: w for o, w in agreed.items() if seen.get(o) == w}
        result[state] = {"items": len(group), "items_read": read, "fields": agreed or {}}
    return result


def callback_places(findings, facts, top=15):
    """Part 3: (file name, offset inside the file) of every verified callback on the machine, counted."""
    places = Counter()
    for row in findings:
        if row.get("record") != "finding" or row.get("status") != "armed_verified":
            continue
        callback = number((row.get("action") or {}).get("callback"))
        where = in_file(facts.regions.get((row.get("process") or {}).get("pid"), []), callback) if callback else None
        places[where if where else ("(not in a file)", 0)] += 1
    return sorted(places.items(), key=lambda item: (-item[1], str(item[0])))[:top], sum(places.values())


def tool_rows(findings, pid):
    return [r for r in findings if r.get("record") == "finding" and (r.get("process") or {}).get("pid") == pid]


def what_the_tool_says(item, kind, rows, regions):
    """The tool's row for one item of the list, found by its record, its context or its target handle."""
    own = number(item[ADDRESS_OF[kind]])
    arm = number(item.get("arm_handle"))
    found = []
    for row in rows:
        action, trigger = row.get("action") or {}, row.get("trigger") or {}
        record, context = number(action.get("record")), number(action.get("context"))
        handles = {number(h) for h in trigger.get("handles") or []}
        how = ("its record is this item" if record and record == own else
               "its context is this item" if context and context == own else
               "its context points 0x%x into this item" % (context - own) if own < context < own + SPAN else
               "it waits on this item's handle" if arm and arm in handles else None)
        if how:
            callback = number(action.get("callback"))
            where = in_file(regions, callback) if callback else None
            region = (action.get("callback_region") or {}).get("kind")
            lies = ("%s at +0x%x" % where) if where else str(region)
            same = "the item's own callback" if callback and callback == number(item.get("callback")) else "NOT the item's own callback"
            said = "%s / %s: %s; callback shown lies in %s, %s" % (row["status"], row["reason"], how, lies, same)
            behind = action.get("behind")
            if behind:
                # From kit v5 on, the tool looks behind Windows' helper (waits made with the older call).
                right = (number(behind.get("callback")) == number(item.get("callback"))
                         and number(behind.get("context")) == number(item.get("context")))
                said += "; BEHIND THE HELPER it shows %s" % (
                    "the item's own callback and context" if right else "something that is NOT the item's own")
            found.append(said)
    return found or ["no row"]


def main(argv=None):
    parser = argparse.ArgumentParser(description="What Windows keeps for each kind of deferred call (open run).")
    for name in ("truth", "findings", "facts", "vads"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    try:
        from tpwaits.facts import Facts
        items = load_list(args.truth)
        with open(args.findings, encoding="utf-8") as stream:
            findings = [json.loads(line) for line in stream if line.strip()]
        facts = Facts(args.facts)
    except (OSError, ValueError, ImportError) as error:
        print("refused: %s" % error, file=sys.stderr)
        return 2
    if not items.get("meta"):
        print("refused: the list holds no meta line", file=sys.stderr)
        return 2
    pid = items["meta"][0]["pid"]
    memory, regions, rows = Memory(args.vads, pid), facts.regions.get(pid, []), tool_rows(findings, pid)
    listed = [(kind, number(item[ADDRESS_OF[kind]])) for kind in KINDS for item in items.get(kind, [])]
    print("memory regions dumped for the test program: %d | regions the tool listed for it: %d | its rows: %d"
          % (len(memory.regions), len(regions), len(rows)))
    print("rows of the test program by status and reason: " + json.dumps(
        dict(sorted(Counter("%s / %s" % (r["status"], r["reason"]) for r in rows).items()))))

    for kind in KINDS:
        group = items.get(kind, [])
        print("\n== %s: %d in the list" % (kind, len(group)))
        print("-- what the tool says today, item by item")
        for item in group:
            says = what_the_tool_says(item, kind, rows, regions)
            print("  #%d %s (%s callback): %s" % (item["index"], item["state"], item["callback_kind"], " || ".join(says)))
        print("-- fields of Windows' record on which every item of a state agrees")
        for state, found in fields(group, kind, memory, regions, listed).items():
            print("  %s: %d items, %d read" % (state, found["items"], found["items_read"]))
            for offset, words in sorted(found["fields"].items()):
                print("    +0x%03x  %s" % (offset, words))

    places, total = callback_places(findings, facts)
    print("\n== where the callbacks of ALL programs' verified waits lie: %d in all, the most common places" % total)
    for (file_name, offset), count in places:
        print("  %5d  %s at +0x%x" % (count, file_name, offset))
    return 0


if __name__ == "__main__":
    sys.exit(main())
