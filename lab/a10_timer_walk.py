#!/usr/bin/env python3
"""lab/a10_timer_walk.py -- can thread-pool timers be found by following Windows' own links? Lab use only,
answers open.

WHY THIS EXISTS
    The tool shows no timer. A thread-pool timer has no kernel object of its own: a whole queue of timers
    shares one kernel timer, and the kernel knows nothing of the single timers. The earlier research found
    them only by scanning all of a program's memory for the mark an armed timer carries. Scanning is slow
    and matches things that are not timers.

    Order a7 showed something better. An armed timer's record holds two small link blocks (at +0xf8 and
    +0x120), each a pair of lists and a due time. That is the shape of a heap of timers ordered by due
    time: Windows must keep, somewhere near the queue, a pointer to the first timer of each heap, and
    every other armed timer hangs below it. The queue itself is found from the kernel: the tool already
    reads the kernel's packet on the queue's kernel timer, and that packet points into the program.

    If that is right, every armed timer can be reached like this, with nothing scanned:
        kernel packet on a timer object -> the place in the program it points at -> a root pointer nearby
        -> the first timer -> the timers below it, through the lists in the link blocks.
    This script tries exactly that on the dumps of the coverage test program (order a7), where the answers
    are known, and says how far it gets.

WHAT IT READS
    --truth     the run's serial log (the test program's list: which timers exist, and their state).
    --findings  the tool's findings file for the capture (for the kernel packets on timer objects).
    --facts     the tool's facts file for the capture (the packets' bytes).
    --vads      the folder of memory-region dumps of the test program (as for a7_fields.py).

WHAT IT PRINTS
    1. How many kernel packets on timer objects the test program has, and where their program-side
       pointers point (as offsets from each other, never as addresses).
    2. Near each such place: the pointers that lead to a link block of a timer (a "root"), as an offset
       from the place the packet points at, and which of the two link blocks it is.
    3. From each root, the timers reached through the lists, and for all roots together:
       how many of the list's armed thread-pool timers were reached (the aim: all), how many of its idle
       ones (the aim: none), and what else was reached and what that is (a timer-queue timer of the list,
       or a timer the test program did not make).
    Offsets, counts and state names only. No address.

USAGE
    TPWAITS_KIT=/path/to/kit python3 -I a10_timer_walk.py --truth T --findings F --facts X --vads DIR
"""
import argparse
import json
import os
import sys
from collections import Counter

# The kit: its tpwaits package, and lab/a7_fields.py, whose memory reader and list loader are reused as they
# are. Kept inside a kit's lab/ folder this script finds both by itself; kept elsewhere, name the kit.
KIT = os.environ.get("TPWAITS_KIT") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, KIT)
sys.path.insert(0, os.path.join(KIT, "lab"))
import a7_fields                                  # noqa: E402

LINK_BLOCKS = {0xF8: "first link block", 0x120: "second link block"}   # where order a7 found them in a timer
CHILDREN = 0x10                   # inside a link block: the list of timers below this one
NEAR = 0x400                      # how far around the place a packet points at a root is looked for
LIMIT = 100000                    # a walk that visits more than this many records is going in circles
USER_MIN, USER_MAX = 0x10000, 0x7FFFFFFEFFFF
number = a7_fields.number


def walk_list(memory, head):
    """The entries of one of Windows' doubly linked lists, starting after `head`. Stops at the head, at a
    pointer that was not dumped, or after LIMIT entries."""
    entry, seen = memory.word(head), 0
    while entry and entry != head and seen < LIMIT:
        yield entry
        entry, seen = memory.word(entry), seen + 1


def reach(memory, root):
    """Every link block reached from a root: the root itself, then the timers below it, and below those."""
    found, waiting = [], [root]
    while waiting and len(found) < LIMIT:
        block = waiting.pop()
        if block in found:
            continue
        found.append(block)
        waiting.extend(walk_list(memory, block + CHILDREN))
    return found


def packet_pointers(facts, findings, pid):
    """For each kernel packet on a timer object that the program holds: the program addresses it carries."""
    out = []
    for row in findings:
        if (row.get("record") == "finding" and (row.get("process") or {}).get("pid") == pid
                and row.get("kind") == "timer_packet"):
            body = facts.packets.get(number(row["evidence"]["packet"]))
            if body:
                words = [value for value in facts.kwords(body).values()
                         if USER_MIN <= value <= USER_MAX and value % 8 == 0]
                out.append(sorted(set(words)))
    return out


def find_roots(memory, places, pool_timers):
    """Words near the places the packets point at that lead to a link block of a listed timer.
    Returns {(place, offset from the place): (the pointer, which link block)}."""
    roots = {}
    for place in places:
        for offset in range(-NEAR, NEAR, 8):
            value = memory.word(place + offset)
            if value is None or not USER_MIN <= value <= USER_MAX:
                continue
            for link_offset in LINK_BLOCKS:
                if value - link_offset in pool_timers:
                    roots[(place, offset)] = (value, link_offset)
    return roots


def summarise(memory, roots, pool_timers, queue_timers):
    """What all the roots together reach, against the test program's list. Counts only."""
    reached = set()
    for value, link_offset in roots.values():
        reached.update(block - link_offset for block in reach(memory, value))
    armed = {address for address, item in pool_timers.items() if item["state"].startswith("armed")}
    idle = set(pool_timers) - armed
    others = reached - set(pool_timers)
    # A timer-queue timer is known by its own record; the thread-pool timer Windows makes for it is
    # recognised by its context (+0x58), which is that record. The record keeps the callback at +0x20.
    of_queue_timers, unknown, behind = Counter(), 0, set()
    for address in others:
        context = memory.word(address + 0x58)
        if context in queue_timers:
            item = queue_timers[context]
            behind.add(context)
            same = memory.word(context + 0x20) == number(item["callback"])
            of_queue_timers["%s, its record %s the item's own callback" % (item["state"], "holds" if same else "does NOT hold")] += 1
        else:
            unknown += 1
    queue_armed = {a for a, item in queue_timers.items() if item["state"].startswith("armed")}
    return {"states": Counter(pool_timers[a]["state"] for a in reached if a in pool_timers),
            "armed": len(armed), "armed_reached": len(armed & reached),
            "idle": len(idle), "idle_reached": len(idle & reached),
            "others": len(others), "of_queue_timers": of_queue_timers, "unknown": unknown,
            "queue_armed": len(queue_armed), "queue_armed_reached": len(queue_armed & behind)}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Can timers be found by following Windows' own links? (open run)")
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
    memory = a7_fields.Memory(args.vads, pid)

    # What the list says exists. A timer-queue timer is known by its own record; the thread-pool timer
    # Windows makes for it is recognised by its context, which is that record.
    pool_timers = {number(item["tp_timer"]): item for item in items.get("tptimer", [])}
    queue_timers = {number(item["timer_handle"]): item for item in items.get("tqtimer", [])}

    packets = packet_pointers(facts, findings, pid)
    places = sorted({pointer for pointers in packets for pointer in pointers})
    print("kernel packets on timer objects held by the test program: %d" % len(packets))
    print("program-side pointers per packet: %s" % sorted(Counter(len(p) for p in packets).items()))
    if places:
        print("the places they point at, as offsets from the lowest: %s"
              % ", ".join("+0x%x" % (place - places[0]) for place in places))

    roots = find_roots(memory, places, pool_timers)
    print("\nroots found near those places (a pointer to a link block of a listed thread-pool timer): %d" % len(roots))
    for (place, offset), (value, link_offset) in sorted(roots.items()):
        print("  at %s0x%x from the place a packet points at: the %s of a timer; %d records reached from it"
              % ("-" if offset < 0 else "+", abs(offset), LINK_BLOCKS[link_offset], len(reach(memory, value))))

    found = summarise(memory, roots, pool_timers, queue_timers)
    print("\nlisted thread-pool timers reached, by state: %s" % dict(sorted(found["states"].items())))
    print("armed thread-pool timers of the list: %d; reached: %d" % (found["armed"], found["armed_reached"]))
    print("idle thread-pool timers of the list: %d; reached (the aim is none): %d" % (found["idle"], found["idle_reached"]))
    print("other records reached: %d" % found["others"])
    for words, count in sorted(found["of_queue_timers"].items()):
        print("  %3d  the thread-pool timer behind a listed timer-queue timer (%s)" % (count, words))
    print("  %3d  not in the list (Windows' own timers, or not a timer)" % found["unknown"])
    print("armed timer-queue timers of the list: %d; reached through their thread-pool timer: %d"
          % (found["queue_armed"], found["queue_armed_reached"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
