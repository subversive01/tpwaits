#!/usr/bin/env python3
"""lab/a11_timers.py -- how are armed timers linked, and can they be found? Lab use only, answers open.

WHY THIS EXISTS
    Order a10 tried one guess about how Windows keeps its armed timers and found nothing where it looked.
    The Studio's own look at the same dumps showed that the links exist, arranged differently: four pointers
    outside the timers point at link blocks, and the timers point at each other through fields the guess
    did not follow. This script does not guess a shape. It prints what is there, and tries the two ways a
    timer could be found:

      THE WALK   start at every pointer, anywhere in the program's dumped memory, that points at a link
                 block of a record carrying the mark of an armed timer and does not itself lie in such a
                 record ("a root"); from there follow EVERY pointer in a link block that leads to another
                 record of the same kind. No tree shape is assumed.
      THE SCAN   look at every 8-byte position of the dumped memory for a record with the mark of an armed
                 timer, two equal due times, and a callback inside a memory region the tool listed; then let
                 the records vote on the one value they all share at +0x8 (it says what kind of record it
                 is), and drop the ones that disagree.

    Both are judged against the test program's list (order a7), where every timer and its state is known.

WHAT IT PRINTS (offsets, counts, state names and file names with offsets; never an address)
    A. For each listed thread-pool timer: what each pointer of its two link blocks leads to, in words.
    B. The roots: how many, which link block each points at, how far from the nearest place a kernel
       packet points at (in three bands), and what the walk reaches from them.
    C. The scan: how many records it finds, what they vote for at +0x8, and how they compare with the list.
    D. For the timers Windows makes behind timer-queue timers: what their callback is.

USAGE
    TPWAITS_KIT=/path/to/kit python3 -I a11_timers.py --truth T --findings F --facts X --vads DIR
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

# What orders a7 and the earlier timer research found in a thread-pool timer's record.
TYPE, CALLBACK, CONTEXT = 0x08, 0x50, 0x58        # what kind of record; the callback; its context
BLOCKS = {0xF8: "first", 0x120: "second"}         # the two link blocks
POINTERS = (0x00, 0x08, 0x10, 0x18)               # the four pointers of a link block (two lists)
DUE = 0x20                                        # the due time, inside a link block
MARK, MARK_VALUE = 0x160, 0x10001                 # the mark of an armed timer
QUEUE_CALLBACK = 0x20                             # in a timer-queue timer's own record
LIMIT = 100000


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


def all_words(memory):
    """Every (address, 64-bit word) of the dumped regions, at 8-byte steps."""
    for start, end, path in memory.regions:
        if path not in memory._open:
            with open(path, "rb") as stream:
                memory._open[path] = stream.read()
        data = memory._open[path]
        for index, (value,) in enumerate(struct.iter_unpack("<Q", data[:len(data) - len(data) % 8])):
            yield start + 8 * index, value


def looks_armed(memory, record):
    """Does this address carry what an armed timer's record carries? (The mark, and two equal due times.)"""
    first, second = memory.word(record + 0xF8 + DUE), memory.word(record + 0x120 + DUE)
    return memory.word(record + MARK) == MARK_VALUE and first is not None and first == second and first != 0


def record_of(memory, pointer):
    """If `pointer` points at a link block of an armed-looking record: (record address, which block)."""
    for offset, name in BLOCKS.items():
        if looks_armed(memory, pointer - offset):
            return pointer - offset, name
    return None


def find_roots(memory):
    """Pointers to a link block of an armed-looking record that do not themselves lie inside such a
    record's link blocks. Returns {where the pointer is: (the record, which block)}."""
    inside, hits = set(), {}
    for address, value in all_words(memory):
        if USER_MIN <= value <= USER_MAX and value % 8 == 0:
            hit = record_of(memory, value)
            if hit:
                hits[address] = hit
    for record, _ in set(hits.values()):
        for offset in BLOCKS:
            inside.update(record + offset + pointer for pointer in POINTERS)
    return {address: hit for address, hit in hits.items() if address not in inside}


def walk(memory, roots):
    """Every armed-looking record reached from the roots through ANY pointer of a link block."""
    reached, waiting = set(), [record for record, _ in roots.values()]
    while waiting and len(reached) < LIMIT:
        record = waiting.pop()
        if record in reached:
            continue
        reached.add(record)
        for offset in BLOCKS:
            for pointer in POINTERS:
                value = memory.word(record + offset + pointer)
                hit = record_of(memory, value) if value and USER_MIN <= value <= USER_MAX else None
                if hit and hit[0] not in reached:
                    waiting.append(hit[0])
    return reached


def scan(memory, regions):
    """Every armed-looking record in the dumped memory whose callback lies in a listed region, after the
    records have voted on the value they share at +0x8. Returns (records kept, the vote as a Counter)."""
    candidates = {}
    for address, value in all_words(memory):
        if value == MARK_VALUE:
            record = address - MARK
            callback = memory.word(record + CALLBACK)
            if looks_armed(memory, record) and callback and any(r["start"] <= callback <= r["end"] for r in regions):
                candidates[record] = memory.word(record + TYPE)
    vote = Counter(candidates.values())
    winner = vote.most_common(1)[0][0] if vote else None
    return {record for record, kind in candidates.items() if kind == winner}, vote


def against_the_list(memory, found, pool_timers, queue_timers):
    """How a set of found records compares with the test program's list. Counts only."""
    armed = {a for a, item in pool_timers.items() if item["state"].startswith("armed")}
    idle = set(pool_timers) - armed
    queue_armed = {a for a, item in queue_timers.items() if item["state"].startswith("armed")}
    behind = {memory.word(record + CONTEXT) for record in found - set(pool_timers)}
    others = {record for record in found - set(pool_timers) if memory.word(record + CONTEXT) not in queue_timers}
    return {"found": len(found), "armed": len(armed), "armed_found": len(armed & found),
            "idle": len(idle), "idle_found": len(idle & found),
            "queue_armed": len(queue_armed), "queue_armed_found": len(queue_armed & behind),
            "queue_idle_found": len((set(queue_timers) - queue_armed) & behind), "others": len(others)}


def say(found):
    return ("%d records | armed thread-pool timers of the list: %d of %d | idle ones (the aim is none): %d of %d | "
            "armed timer-queue timers of the list, through the timer Windows made for them: %d of %d (idle ones: %d) | "
            "not in the list: %d" % (found["found"], found["armed_found"], found["armed"], found["idle_found"],
                                     found["idle"], found["queue_armed_found"], found["queue_armed"],
                                     found["queue_idle_found"], found["others"]))


def leads_to(memory, value, own, pool_timers, roots):
    """What one pointer of a link block leads to, in words."""
    if not value:
        return "nothing"
    if own <= value < own + 0x170:
        return "this timer, +0x%x" % (value - own)
    for address, item in pool_timers.items():
        if address <= value < address + 0x170:
            return "listed timer #%d (%s), +0x%x" % (item["index"], item["state"], value - address)
    hit = record_of(memory, value)
    if hit:
        return "a timer not in the list, its %s link block" % hit[1]
    near = [address for address in roots if abs(value - address) < 0x40]
    if near:
        return "a place %s0x%x from a root" % ("+" if value >= near[0] else "-", abs(value - near[0]))
    return "somewhere else"


def main(argv=None):
    parser = argparse.ArgumentParser(description="How armed timers are linked, and two ways to find them (open run).")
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
    memory, regions = a7_fields.Memory(args.vads, pid), facts.regions.get(pid, [])
    pool_timers = {number(item["tp_timer"]): item for item in items.get("tptimer", [])}
    queue_timers = {number(item["timer_handle"]): item for item in items.get("tqtimer", [])}
    places = sorted(packet_places(facts, findings, pid))
    roots = find_roots(memory)

    print("A. the link blocks of each listed thread-pool timer")
    for address, item in sorted(pool_timers.items(), key=lambda pair: pair[1]["index"]):
        mark = memory.word(address + MARK)
        print("  #%d %s | mark at +0x160: %s | the two due times are equal: %s" % (
            item["index"], item["state"], "0x%x" % mark if mark is not None else "not read",
            memory.word(address + 0xF8 + DUE) == memory.word(address + 0x120 + DUE)))
        for offset, name in BLOCKS.items():
            print("      %s block: %s" % (name, " | ".join(
                "+0x%02x -> %s" % (pointer, leads_to(memory, memory.word(address + offset + pointer), address, pool_timers, roots))
                for pointer in POINTERS)))

    print("\nB. the roots: pointers to a link block of an armed-looking record, from outside such records: %d" % len(roots))
    bands = Counter()
    for address, (record, name) in sorted(roots.items()):
        distance = min((abs(address - place) for place in places), default=None)
        band = ("no packet place known" if distance is None else "within 0x400 of a packet place" if distance < 0x400
                else "within 0x10000 of one" if distance < 0x10000 else "further than 0x10000 from any")
        bands[(name, band)] += 1
    for (name, band), count in sorted(bands.items()):
        print("  %3d  point at a %s link block, %s" % (count, name, band))
    ordered = sorted(roots)
    gaps = Counter(b - a for a, b in zip(ordered, ordered[1:]) if b - a < 0x100)
    print("  roots that sit close together, by the gap between them: %s"
          % ", ".join("0x%x: %d" % pair for pair in sorted(gaps.items())))
    print("  the walk from all roots: " + say(against_the_list(memory, walk(memory, roots), pool_timers, queue_timers)))

    print("\nC. the scan of all dumped memory")
    found, vote = scan(memory, regions)
    print("  what the armed-looking records hold at +0x8, by how many: %s" % ", ".join(
        "%s: %d" % ("%s at +0x%x" % in_file(regions, kind) if kind and in_file(regions, kind) else "not in a file", count)
        for kind, count in vote.most_common(5)))
    print("  after the vote: " + say(against_the_list(memory, found, pool_timers, queue_timers)))
    print("  the walk and the scan find the same records: %s" % (walk(memory, roots) == found))

    print("\nD. the timers Windows made behind the listed timer-queue timers (found by the scan)")
    shown = Counter()
    for record in found:
        context = memory.word(record + CONTEXT)
        if context in queue_timers:
            item, callback = queue_timers[context], memory.word(record + CALLBACK)
            where = in_file(regions, callback) if callback else None
            lies = "%s at +0x%x" % where if where else "not in a file"
            own = "the item's own callback" if callback == number(item["callback"]) else "NOT the item's own callback"
            kept = "holds" if memory.word(context + QUEUE_CALLBACK) == number(item["callback"]) else "does NOT hold"
            shown["%s: callback lies in %s, %s; the item's own record %s its callback at +0x20" % (item["state"], lies, own, kept)] += 1
    for words, count in sorted(shown.items()):
        print("  %3d  %s" % (count, words))
    return 0


if __name__ == "__main__":
    sys.exit(main())
