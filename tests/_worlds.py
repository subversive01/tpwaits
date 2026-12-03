"""Shared test helpers: the frozen research tool, its made-up worlds, random worlds, format-4 facts.

Everything here is made-up data. No capture and no Volatility are needed.
"""
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for folder in (ROOT, os.path.join(ROOT, "extractor")):
    if folder not in sys.path:
        sys.path.insert(0, folder)

import wdt_core as frozen            # noqa: E402  the frozen research tool (r3); never edited
import test_wdt_core as made_up      # noqa: E402  its made-up worlds

LAYOUTS = {"invented": made_up.ASSUMED, "lab_shape": made_up.OBSERVED}
CODE = (0x1E000000000, 0x1EFFFFFFFFF)       # where the made-up worlds put callbacks that have no file
HEAP = (0x1F000000000, 0x1FFFFFFFFFF)       # where they put the programs' own records


def random_world(seed, layout):
    """A made-up world with random programs, events and waits in every state, including the awkward ones."""
    rng = random.Random(seed)
    world = made_up.World(layout)
    pids = rng.sample(range(100, 900, 4), rng.randint(1, 3))
    for pid in pids:
        world.process(pid, "prog%d.exe" % pid, specimen=False)
    index, first = 0, None
    for pid in pids:
        events = [made_up.ev(world, pid, i, truth=False) for i in range(rng.randint(1, 5))]
        first = first or events[0]
        for _ in range(rng.randint(1, 12)):
            state = rng.choice(["armed", "armed", "armed", "armed_timeout", "rearmed", "never_armed", "disarmed", "spent"])
            event = None if state == "never_armed" and rng.random() < 0.5 else rng.choice(events)
            callback = rng.choice([CODE[0] + 0x1000 * rng.randint(1, 6), made_up.K32[0] + 8 * rng.randint(1, 0x900)])
            options = {}
            if rng.random() < 0.10:
                options["listed"] = False
            if rng.random() < 0.08:
                options["target_walked"] = False
            if rng.random() < 0.08:
                options["arm"] = 0x9990
            world.wait(pid, index, event, state, callback, truth=False, **options)
            index += 1
    if rng.random() < 0.2:
        world.drop_handle(first[0])
    return world


def big_world(layout, programs=4, waits=12, seed=7, world=None):
    """Enough armed waits in ordinary programs for a layout to be confirmed from the facts alone.

    Given a `world`, the ordinary programs are added to it. That is how a made-up blind run is built: the
    test program with its answer key, among programs that have no key.
    """
    rng = random.Random(seed)
    world = world if world is not None else made_up.World(layout)
    index = 0
    for number in range(programs):
        pid = 200 + 16 * number
        world.process(pid, "service%d.exe" % number, specimen=False)
        events = [made_up.ev(world, pid, i, truth=False) for i in range(4)]
        for _ in range(waits):
            state = rng.choice(["armed", "armed", "armed", "disarmed", "spent"])
            callback = rng.choice([CODE[0] + 0x1000 * rng.randint(1, 9), made_up.K32[0] + 8 * rng.randint(1, 0x900)])
            world.wait(pid, index, rng.choice(events), state, callback, truth=False)
            index += 1
    return world


def read(path):
    with open(path, encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def with_end(records):
    """The records followed by a correct "end" line: the count of every kind of line, as the reader writes it."""
    counts = {}
    for record in records:
        if record["kind"] != "end":
            counts[record["kind"]] = counts.get(record["kind"], 0) + 1
    return [r for r in records if r["kind"] != "end"] + [{"kind": "end", "records": counts}]


def as_format_4(records, wow64=(), ntdll=None, drop_end=False, code_flags=True):
    """The same facts as the current reader would write them: format 4, the extra detail, an end line.

    code_flags=True marks the made-up region that holds file-less callbacks as "may hold code" and the heap as
    not. code_flags=False leaves every private region unflagged, which is what Windows often shows for memory
    that was made executable after it was reserved."""
    out = []
    for record in records:
        record = dict(record)
        if record["kind"] == "meta":
            record["format"] = 4
            record["ntdll"] = ntdll or {"state": "not_read", "why": "made-up world"}
            record["capture_taken"] = "paused"
        elif record["kind"] == "proc":
            record.update(wow64=record["pid"] in wow64, exited=False)
        elif record["kind"] == "vad":
            if record.get("file"):
                out.append(dict(record, code=True))
            else:                       # split the one private region into the callback part and the heap
                out.append(dict(record, start=hex(CODE[0]), end=hex(CODE[1]), code=bool(code_flags)))
                out.append(dict(record, start=hex(HEAP[0]), end=hex(HEAP[1]), code=False))
            continue
        out.append(record)
    return out if drop_end else with_end(out)


def lines(records):
    return [json.dumps(record, sort_keys=True) for record in records]
