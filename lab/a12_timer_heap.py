#!/usr/bin/env python3
"""lab/a12_timer_heap.py -- can every armed timer be reached from the kernel side, with no scan? Lab use only,
answers open.

WHY THIS EXISTS
    Order a11 showed that armed timers can be found by scanning a program's memory for the mark they carry.
    A scan of every program of a whole machine is slow, and it finds only records with that one mark.
    Reading a11's output again gave a better idea, and this script tests it before anything is built on it.

    THE IDEA. Windows keeps the timers of a queue in a heap: one timer is the root, and every other timer
    hangs below a parent, in a ring that starts and ends at the parent's "list of children" (two pointers
    at +0x10 of a link block). The queue keeps a pointer to the root, and the queue is the place the
    kernel's packet on the queue's kernel timer points at. If so:

        kernel packet on a timer object -> the place in the program it points at -> a root pointer close by
        -> the root -> its ring of children -> their rings of children ...

    reaches every armed timer with nothing scanned, whatever mark it carries. Order a10 looked for exactly
    such a root and found none, but it only accepted a root that was one of the test program's own listed
    timers. The root may well be something else: a wait that has a time-out is a timer too, and the test
    program made its waits first.

    What a11 printed fits this: the "roots" it found, in pairs 0x28 apart, would be a parent's two lists of
    children (0x28 is the distance between a record's two link blocks), and the listed timers, all made
    one after the other with the same due time, would all be children of one parent.

    THIS IS A GUESS UNTIL THIS SCRIPT HAS RUN. It assumes the heap shape only in part C. Parts A and E
    print what is there without it.

WHAT IT READS
    The same four things as a11_timers.py: --truth (the test program's list), --findings and --facts (the
    tool's result for the capture, for the kernel packets on timer objects) and --vads (the dumped memory
    regions of the test program).

WHAT IT PRINTS (offsets, counts, state names, file names with offsets; never an address)
    A. Around each place a kernel packet on a timer object points at: what every 8 bytes from -0x80 to
       +0x80 hold, in words.
    B. The pointers found there that lead to a link block of a thread-pool record ("root pointers").
    C. The walk from those roots through the rings of children: how many records, how deep, whether each
       ring also reads the same backwards, whether a parent is always due no later than its children; and
       against the list: armed timers reached, idle ones (the aim is none), timer-queue timers, waits that
       have a time-out, and anything else, by kind and by the mark it carries.
    D. The walk against a11's scan: records with the armed mark that the walk did not reach, and records the
       walk reached that carry another mark.
    E. Where a11's "roots" lie: inside which record, and at what offset.

USAGE
    TPWAITS_KIT=/path/to/kit python3 -I a12_timer_heap.py --truth T --findings F --facts X --vads DIR
"""
import argparse
import json
import os
import struct
import sys
from collections import Counter

KIT = os.environ.get("TPWAITS_KIT") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "lab"))
import a7_fields                                  # noqa: E402  its memory reader and list loader, as they are

number, in_file = a7_fields.number, a7_fields.in_file
USER_MIN, USER_MAX = 0x10000, 0x7FFFFFFEFFFF

TYPE, CALLBACK, CONTEXT = 0x08, 0x50, 0x58        # in a thread-pool record: its kind, callback and context
BLOCKS = {0xF8: "first", 0x120: "second"}         # the two link blocks of a timer
SIBLINGS, CHILDREN, KEY = 0x00, 0x10, 0x20        # in a link block: its place in a ring, its children, its due time
MARK, ARMED_MARK = 0x160, 0x10001
NEAR = 0x80                                       # how far around a packet place is looked at
NO_TIMEOUT = 0xFFFFFFFF
LIMIT = 100000
LIBRARY = "ntdll.dll"


def packet_places(facts, findings, pid):
    """The program addresses carried by the kernel's packets on timer objects that this program holds."""
    places = set()
    for row in findings:
        if (row.get("record") == "finding" and (row.get("process") or {}).get("pid") == pid
                and row.get("kind") == "timer_packet"):
            body = facts.packets.get(number(row["evidence"]["packet"]))
            if body:
                places.update(value for value in facts.kwords(body).values()
                              if USER_MIN <= value <= USER_MAX and value % 8 == 0)
    return places


class Look:
    """The dumped memory of the test program, the tool's list of its regions, and the test program's list."""

    def __init__(self, memory, regions, items):
        self.memory, self.regions = memory, regions
        self.pool = {number(i["tp_timer"]): i for i in items.get("tptimer", [])}
        self.queue = {number(i["timer_handle"]): i for i in items.get("tqtimer", [])}
        self.waits = {number(i["tp_wait"]): i for i in items.get("wait", [])}
        self.older = {number(i["reg_handle"]): i for i in items.get("oldwait", [])}

    def word(self, address):
        return self.memory.word(address)

    def kind(self, record):
        """(file, offset) of the value a thread-pool record holds at +0x8, if it lies in ntdll.dll."""
        value = self.word(record + TYPE)
        where = in_file(self.regions, value) if value and USER_MIN <= value <= USER_MAX else None
        return where if where and where[0] == LIBRARY else None

    def block_of(self, pointer):
        """If the pointer leads into a link block of a thread-pool record: (record, which block, which part)."""
        for offset, name in BLOCKS.items():
            for part, words in ((SIBLINGS, "its start"), (CHILDREN, "its list of children")):
                record = pointer - offset - part
                if self.kind(record):
                    return record, name, words
        return None

    def name(self, record):
        """What a thread-pool record is, by the test program's list. (group, words)"""
        context = self.word(record + CONTEXT)
        if record in self.pool:
            item = self.pool[record]
            return "listed timer", "listed timer #%d (%s)" % (item["index"], item["state"])
        if record in self.waits:
            item = self.waits[record]
            return "listed wait", "the timer inside listed wait #%d (%s)" % (item["index"], item["state"])
        if context in self.queue:
            item = self.queue[context]
            return "timer-queue timer", "the timer behind listed timer-queue timer #%d (%s)" % (item["index"], item["state"])
        if context in self.older:
            item = self.older[context]
            return "older-call wait", "the timer inside the wait behind listed older-call wait #%d (%s)" % (item["index"], item["state"])
        return "not in the list", "a record not in the list"

    def mark(self, record):
        value = self.word(record + MARK)
        return "not read" if value is None else "0x%x" % value if value < 0x100000000 else "a large number"


def describe(look, value, place, places, due):
    """What one word near a packet place holds, in words."""
    if value is None:
        return "not read"
    if value == 0:
        return "nothing"
    # A due time and a program address can be numbers of the same size. What tells them apart: an address
    # lies in a memory region the tool listed for the program.
    if USER_MIN <= value <= USER_MAX and any(r["start"] <= value <= r["end"] for r in look.regions):
        hit = look.block_of(value)
        if hit:
            return "-> the %s link block (%s) of %s" % (hit[1], hit[2], look.name(hit[0])[1])
        if abs(value - place) <= NEAR:
            return "-> this area, at %s0x%x" % ("-" if value < place else "+", abs(value - place))
        if any(abs(value - other) <= NEAR for other in places):
            return "-> the area of another packet place"
        where = in_file(look.regions, value)
        return "-> %s at +0x%x" % where if where else "-> somewhere else in the program"
    if value < 0x100000:
        return "the constant 0x%x" % value
    if due and abs(value - due) < 24 * 3600 * 10_000_000:
        return "a time within a day of the timers' due time"
    return "a number"


def root_pointers(look, places):
    """Words near the packet places that lead to the START of a link block of a thread-pool record.
    Returns [(index of the place, offset from it, the pointer, the record, which block's offset)]."""
    found = []
    for index, place in enumerate(places):
        for offset in range(-NEAR, NEAR + 8, 8):
            value = look.word(place + offset)
            if value and USER_MIN <= value <= USER_MAX:
                for block in BLOCKS:
                    if look.kind(value - block):
                        found.append((index, offset, value, value - block, block))
    return found


def ring(look, head):
    """The entries of a ring that starts and ends at `head`, and how many of them do not point back at the
    entry before them."""
    entries, wrong, before, entry = [], 0, head, look.word(head)
    while entry and entry != head and len(entries) < LIMIT:
        if look.word(entry + 8) != before:
            wrong += 1
        entries.append(entry)
        before, entry = entry, look.word(entry)
    return entries, wrong, entry == head


def walk(look, node):
    """Every link block reached from a root through the rings of children.
    Returns {"depth": {block: depth}, "rings_wrong", "rings_open", "order": [kept, checked], "parents"}."""
    out = {"depth": {}, "rings_wrong": 0, "rings_open": 0, "order": [0, 0], "parents": 0}
    waiting = [(node, 0)]
    while waiting and len(out["depth"]) < LIMIT:
        block, depth = waiting.pop()
        if block in out["depth"]:
            continue
        out["depth"][block] = depth
        children, wrong, closed = ring(look, block + CHILDREN)
        out["rings_wrong"] += wrong
        out["rings_open"] += 0 if closed else 1
        out["parents"] += 1 if children else 0
        key = look.word(block + KEY)
        for child in children:
            child_key = look.word(child + KEY)
            if key is not None and child_key is not None:
                out["order"][1] += 1
                out["order"][0] += 1 if key <= child_key else 0
            waiting.append((child, depth + 1))
    return out


def armed_marked(look):
    """a11's scan, in short: every record with the armed mark and two equal due times, after the vote on
    the value at +0x8."""
    candidates = {}
    for start, end, path in look.memory.regions:
        if path not in look.memory._open:
            with open(path, "rb") as stream:
                look.memory._open[path] = stream.read()
        data = look.memory._open[path]
        for index, (value,) in enumerate(struct.iter_unpack("<Q", data[:len(data) - len(data) % 8])):
            if value == ARMED_MARK:
                record = start + 8 * index - MARK
                first, second = look.word(record + 0xF8 + KEY), look.word(record + 0x120 + KEY)
                if first and first == second:
                    candidates[record] = look.word(record + TYPE)
    vote = Counter(candidates.values())
    winner = vote.most_common(1)[0][0] if vote else None
    return {record for record, kind in candidates.items() if kind == winner}


def outside_pointers(look, marked):
    """a11's "roots": pointers to a link block of an armed-marked record that do not lie in the four
    pointers of such a record's link blocks."""
    targets = {record + block for record in marked for block in BLOCKS}
    inside = {target + part for target in targets for part in (0x00, 0x08, 0x10, 0x18)}
    found = []
    for start, end, path in look.memory.regions:
        data = look.memory._open[path]
        for index, (value,) in enumerate(struct.iter_unpack("<Q", data[:len(data) - len(data) % 8])):
            if value in targets and start + 8 * index not in inside:
                found.append(start + 8 * index)
    return found


def against_the_list(look, records):
    """The reached records against the test program's list. Lines of text."""
    lines = []
    armed = {a for a, i in look.pool.items() if i["state"].startswith("armed")}
    lines.append("armed thread-pool timers of the list: %d of %d" % (len(armed & records), len(armed)))
    lines.append("idle thread-pool timers of the list (the aim is none): %d of %d"
                 % (len((set(look.pool) - armed) & records), len(set(look.pool) - armed)))
    behind = {look.word(record + CONTEXT) for record in records}
    queue_armed = {a for a, i in look.queue.items() if i["state"].startswith("armed")}
    lines.append("armed timer-queue timers of the list, through the timer Windows made: %d of %d (idle ones: %d)"
                 % (len(queue_armed & behind), len(queue_armed), len((set(look.queue) - queue_armed) & behind)))
    for title, group, reached in (("waits", look.waits, records), ("older-call waits", look.older, behind)):
        # The list gives a due time for older-call waits only; for both kinds the state name says it too.
        timed = {a for a, i in group.items() if i["state"].startswith("armed")
                 and ("timeout" in i["state"] or i.get("due_ms") not in (None, NO_TIMEOUT))}
        lines.append("armed %s of the list that have a time-out: %d of %d; other %s of the list reached: %d"
                     % (title, len(timed & reached), len(timed), title, len((set(group) - timed) & reached)))
    return lines


def by_kind_and_mark(look, records):
    counted = Counter()
    for record in records:
        kind = look.kind(record)
        first, second = look.word(record + 0xF8 + KEY), look.word(record + 0x120 + KEY)
        dues = "equal" if first == second else "first later" if (first or 0) > (second or 0) else "second later"
        counted[(look.name(record)[0], "%s at +0x%x" % kind if kind else "not in ntdll.dll", look.mark(record), dues)] += 1
    return ["%3d  %s | kind: %s | mark at +0x160: %s | the two due times: %s" % ((count,) + key)
            for key, count in sorted(counted.items(), key=lambda pair: (-pair[1], pair[0]))]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Can every armed timer be reached from the kernel side? (open run)")
    for name in ("truth", "findings", "facts", "vads"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    try:
        from tpwaits.facts import Facts
        items = a7_fields.load_list(args.truth)
        with open(args.findings, encoding="utf-8") as stream:
            findings = [json.loads(line) for line in stream if line.strip()]
        facts = Facts(args.facts)
    except (OSError, ValueError, ImportError) as error:
        print("refused: %s" % error, file=sys.stderr)
        return 2
    pid = items["meta"][0]["pid"]
    look = Look(a7_fields.Memory(args.vads, pid), facts.regions.get(pid, []), items)
    places = sorted(packet_places(facts, findings, pid))
    dues = [look.word(a + 0xF8 + KEY) for a, i in look.pool.items() if i["state"].startswith("armed")]
    due = min((d for d in dues if d), default=None)

    print("A. around each place a kernel packet on a timer object points at: %d places" % len(places))
    for index, place in enumerate(places):
        said = [(offset, describe(look, look.word(place + offset), place, places, due))
                for offset in range(-NEAR, NEAR + 8, 8)]
        if all(words == "not read" for _, words in said):
            print("  place %d: its memory is not in the dumps" % index)
            continue
        print("  place %d" % index)
        for offset, words in said:
            if words != "nothing":
                print("    %s0x%02x  %s" % ("-" if offset < 0 else "+", abs(offset), words))

    roots = root_pointers(look, places)
    print("\nB. root pointers: words there that lead to the start of a link block of a thread-pool record: %d" % len(roots))
    for index, offset, _, record, block in roots:
        print("  place %d, %s0x%02x: the %s link block of %s" % (
            index, "-" if offset < 0 else "+", abs(offset), BLOCKS[block], look.name(record)[1]))

    print("\nC. the walk from each root pointer, through the rings of children")
    reached = {block: set() for block in BLOCKS}
    for index, offset, value, record, block in roots:
        found = walk(look, value)
        records = {node - block for node in found["depth"]}
        reached[block] |= records
        print("  from place %d, %s0x%02x (%s link blocks): %d records | deepest: %d below the root | records that "
              "have children: %d | ring entries that do not point back: %d | rings that do not close: %d | a parent "
              "is due no later than its child: %d of %d" % (
                  index, "-" if offset < 0 else "+", abs(offset), BLOCKS[block], len(records),
                  max(found["depth"].values(), default=0), found["parents"], found["rings_wrong"],
                  found["rings_open"], found["order"][0], found["order"][1]))
    everything = set().union(*reached.values())
    print("  both kinds of link block lead to the same records: %s" % (reached[0xF8] == reached[0x120]))
    print("  all walks together: %d records" % len(everything))
    for line in against_the_list(look, everything):
        print("    " + line)
    print("  what the reached records are:")
    for line in by_kind_and_mark(look, everything):
        print("    " + line)

    marked = armed_marked(look)
    print("\nD. against a11's scan")
    print("  records with the armed mark (after the vote): %d | of them reached by the walk: %d | not reached: %d"
          % (len(marked), len(marked & everything), len(marked - everything)))
    print("  records the walk reached that the scan did not find: %d" % len(everything - marked))
    for line in by_kind_and_mark(look, marked - everything):
        print("    not reached: " + line)

    print("\nE. where a11's \"roots\" lie (pointers to an armed-marked record's link block, from outside such blocks)")
    counted = Counter()
    for address in outside_pointers(look, marked):
        hit = look.block_of(address) or look.block_of(address - 8)
        near = [i for i, place in enumerate(places) if abs(address - place) <= NEAR]
        if hit:
            part = "list of children" if hit[2] != "its start" else "place in a ring"
            counted["inside the %s link block (%s) of %s, which the walk %s" % (
                hit[1], part, look.name(hit[0])[1], "reached" if hit[0] in everything else "did NOT reach")] += 1
        elif near:
            counted["near place %d, at %s0x%x" % (near[0], "-" if address < places[near[0]] else "+",
                                                  abs(address - places[near[0]]))] += 1
        else:
            counted["in no thread-pool record and near no packet place"] += 1
    for words, count in sorted(counted.items()):
        print("  %3d  %s" % (count, words))
    return 0


if __name__ == "__main__":
    sys.exit(main())
