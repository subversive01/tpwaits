"""tpwaits.timers -- the rows for armed thread-pool timers.

WHY TIMERS ARE NOT LIKE WAITS
    An armed wait leaves a record in the kernel and one in the program, and the tool calls it "verified"
    when the two name each other. A timer leaves no record of its own in the kernel. A whole queue of timers
    shares one kernel timer; which single timers are armed, and what each will call, is written only in the
    program's own memory. So a timer row never says "verified". Its status is "armed_program_side".

HOW THE TIMERS ARE FOUND (lab orders a7, a11 and a12)
    Windows keeps the timers of a queue in a heap. One record is the root; every other one hangs below a
    parent, in a ring that starts and ends at the parent's list of children. The queue keeps two pointers to
    the root, one for each of a record's two link blocks, at a fixed distance from the place the kernel's
    packet on the queue's timer points at. So the reader starts at the kernel's packet and follows Windows'
    own pointers: nothing is scanned, and what it reaches is what Windows itself would fire.

        kernel packet on a timer object -> the place it points at -> the two root pointers beside it
        -> the root -> its ring of children -> their rings of children ...

    The reader hands over every record it reached, and for each walk an account: which records, how deep,
    and whether every ring closed and read the same backwards. This module decides what each record is.

WHAT IS ON A HEAP
    Timers, and also the timer inside every wait that has a time-out (a wait is built on a timer). The two
    are told apart by the value each record holds at one fixed place, which says what kind of record it is:
    on a Windows build the lab checked, by that value's known place inside ntdll.dll; on any other build, by
    the tool's own wait rows (a record that is a wait's record is a wait), with the rest voting on their
    shared value. A record of neither kind is counted and not shown.

WHAT A ROW RESTS ON, AND WHAT IT DOES NOT
    Reached from the kernel's own packet, through rings that read the same both ways, in the heaps of both
    link blocks: that is the queue Windows itself walks. But all of it lies in the program's memory, which
    the program can write. A program could link in a record that will never fire, or hold a timer back by
    unlinking it. The row says what the memory shows, not what the program meant.

THE TIMER-QUEUE HELPER
    A timer made with the older call (CreateTimerQueueTimer) is, underneath, a thread-pool timer whose
    callback is a helper of Windows inside ntdll.dll, and whose context is the older timer's own record.
    That record holds the function the program registered. Where a known layout says how, the row shows it.

Standard library only.
"""
from collections import Counter

from . import layout as layouts
from .facts import hx, unhx

STATUS = "armed_program_side"
SENTENCE = ("In program {pid} ({name}) a thread-pool timer is armed{due}. Its record gives the callback as "
            "{callback}, which lies {where}.{caveat} The kernel keeps no record of single timers: this rests on "
            "the program's own memory, where the timer hangs on a timer queue that the kernel's packet leads to{how}")
HOW = {
    "timer_on_its_queue": ", and every link on the way to it reads the same in both directions.",
    "timer_queue_not_read_in_full": ". Part of that queue could not be read, or its links do not agree.",
}
CAVEAT = (" The callback's position in the record is assumed from a known layout; it is not proven for this "
          "Windows build.")
BEHIND_SENTENCE = (" The callback shown is Windows' own helper for timer-queue timers. The record behind it gives the "
                   "function the program registered as {callback}, which lies {where}.{caveat}")
BEHIND_CAVEAT = (" Where that function sits in the record is assumed from a known layout; it is not proven for this "
                 "Windows build.")
SYSTEM_CLOCK_FROM = 10 ** 17      # a due time this large is a wall-clock time, not a time since the machine started


def shapes_of(known):
    """The timer parts of the known layouts: [(layout name, tp_timer, queue_timer or None)]."""
    return [(item.get("name"), item["tp_timer"], item.get("queue_timer")) for item in known if item.get("tp_timer")]


def _word(body, offset):
    return int.from_bytes(body[offset:offset + 8], "little") if 0 <= offset and offset + 8 <= len(body) else None


def _sound(heap):
    return not (heap["rings_open"] or heap["not_pointing_back"] or heap["not_read"] or heap["cut_short"])


def _in_library(region, shape):
    return region.get("kind") == "file" and str(region.get("file") or "").lower().endswith("\\" + shape["kind_file"])


def build(facts, known, info, rows, clean, raw, where):
    """The timer rows, and the header's count of them.

    known   the known layouts (their "tp_timer" and "queue_timer" parts say where the fields sit)
    info    the layout result for this capture (for the labels "lab_tested" and "assumed")
    rows    the wait rows already made (a record that is a wait's own record is not a timer)
    clean, raw, where   the report's own helpers for text from the capture and for "where an address lies"
    """
    summary = {"found": 0, "queues": 0, "queues_not_read_in_full": 0, "places_that_are_no_queue": 0,
               "timed_waits_on_the_queues": 0, "of_another_kind": 0, "records_not_read": facts.timers_not_read,
               "kind": None, "behind": 0}
    shapes = shapes_of(known)
    if not shapes:
        return [], summary                                 # no known layout says what a timer looks like
    # The layout chosen for this capture first, so a lab-checked build is read through its own file.
    shapes.sort(key=lambda shape: shape[0] != info.get("source"))
    source, shape, queue = shapes[0]
    lab_tested = info.get("evidence") == "lab_tested" and info.get("source") == source
    position = "lab_tested" if lab_tested else "assumed_from_known_layout"
    wait_records = {(row["process"]["pid"], unhx(row["action"]["record"])) for row in rows
                    if (row.get("action") or {}).get("record")}

    # Every record on a heap, with the walks it was reached in.
    reached = {}                                           # (pid, record) -> [heap]
    places = {}                                            # (pid, place) -> are all its walks sound?
    for pid in sorted(facts.timer_heaps):
        for heap in facts.timer_heaps[pid]:
            places[(pid, heap["place"])] = places.get((pid, heap["place"]), True) and _sound(heap)
            for record, _depth in heap["members"]:
                if record in facts.timers.get(pid, {}):
                    reached.setdefault((pid, record), []).append(heap)

    # What kind of record is each one?
    kinds = {}                                             # (pid, record) -> "timer", "wait" or "other"
    undecided = []
    for (pid, record) in sorted(reached):
        region = facts.region_detail(pid, _word(facts.timers[pid][record], shape["kind_off"]))
        if lab_tested:
            offset = unhx(region.get("offset")) if _in_library(region, shape) else None
            kinds[(pid, record)] = ("timer" if offset == shape["kind_offset"] else
                                    "wait" if offset == shape["wait_kind_offset"] else "other")
        elif (pid, record) in wait_records:
            kinds[(pid, record)] = "wait"
        elif _in_library(region, shape):
            undecided.append((pid, record))
        else:
            kinds[(pid, record)] = "other"
    if undecided:
        # Not a build the lab checked. Every timer of a machine holds the same value there (ntdll.dll sits at
        # the same address in every program of one boot), so the records vote, and the rest are set aside.
        vote = Counter(_word(facts.timers[pid][record], shape["kind_off"]) for pid, record in undecided)
        winner = vote.most_common(1)[0][0]
        for pid, record in undecided:
            same = _word(facts.timers[pid][record], shape["kind_off"]) == winner
            kinds[(pid, record)] = "timer" if same else "other"
    timers = [key for key in sorted(reached) if kinds[key] == "timer"]
    # A place is a timer queue if a walk from it reached at least one timer or timed wait. The reader tries
    # every place a packet on a kernel timer object points at, and not all of them are queues.
    queues = {(pid, heap["place"]) for (pid, record), heaps in reached.items() if kinds[(pid, record)] != "other"
              for heap in heaps}
    summary["queues"] = len(queues)
    summary["queues_not_read_in_full"] = sum(1 for place in queues if not places[place])
    summary["places_that_are_no_queue"] = len(places) - len(queues)
    # Records of neither kind, counted only on real queues. What a walk from a place that is no queue runs
    # into is not a record of anything (order a13: hundreds per capture there, none on any real queue).
    summary["of_another_kind"] = sum(1 for key, heaps in reached.items() if kinds[key] == "other"
                                     and any((key[0], heap["place"]) in queues for heap in heaps))
    summary.update(found=len(timers), timed_waits_on_the_queues=sum(1 for k in kinds.values() if k == "wait"))
    if timers:
        pid, record = timers[0]
        region = facts.region_detail(pid, _word(facts.timers[pid][record], shape["kind_off"]))
        summary["kind"] = {"file": clean(region.get("file")), "offset": region.get("offset")}

    out = []
    for pid, record in timers:
        body, heaps = facts.timers[pid][record], reached[(pid, record)]
        sound = [heap for heap in heaps if _sound(heap)]
        reason = "timer_on_its_queue" if sound else "timer_queue_not_read_in_full"
        mark = _word(body, shape["mark_off"])
        checks = {
            "reached_from_the_kernels_packet": "pass",
            "links_read_the_same_both_ways": "pass" if sound else "fail",
            "in_the_heaps_of_both_link_blocks": "pass" if len({heap["block"] for heap in heaps}) == len(shape["blocks"]) else "fail",
            # Two marks are known: a timer due a time after it was set, and one due at a wall-clock time.
            "armed_mark": ("not_read" if mark is None else
                           "pass" if mark in (shape["mark"], shape.get("wall_clock_mark")) else "fail"),
        }
        callback, context = _word(body, shape["callback_off"]), _word(body, shape["context_off"])
        region = facts.region_detail(pid, callback)
        raw_text = {}
        if region.get("file"):
            if raw(region["file"]):
                raw_text["action.callback_region.file"] = raw(region["file"])
            region = dict(region, file=clean(region["file"]))
        name = clean(facts.procs.get(pid))
        if raw(facts.procs.get(pid)):
            raw_text["process.name"] = raw(facts.procs.get(pid))
        seconds, window, clock = _due(facts, body, shape)
        row = {
            "record": "finding", "id": "%s:timer:%s" % (pid, hx(record)), "kind": "timer",
            "status": STATUS, "reason": reason, "checks": checks, "not_read": [],
            "process": {"pid": pid, "name": name},
            "trigger": {"type": "Timer", "name": None, "address": None, "handles": [], "signal_state": None,
                        "signalled": None, "due_in_seconds": seconds, "window_seconds": window,
                        "due_clock": clock, "queue": hx(heaps[0]["place"])},
            "action": {"record": hx(record), "callback": hx(callback), "callback_position": position,
                       "callback_region": region, "context": hx(context),
                       "mark": hx(mark) if mark is not None else None},
            "evidence": {"packet": None, "packet_handle": None, "queue": None, "wait_type": None, "block_state": None},
            "raw_text": raw_text,
        }
        due_words = "" if seconds is None else (", due in about %d seconds" % seconds if seconds >= 0
                                                 else ", due about %d seconds ago" % -seconds)
        row["sentence"] = SENTENCE.format(pid=pid, name=name, due=due_words, callback=hx(callback), where=where(region),
                                          caveat="" if lab_tested else CAVEAT, how=HOW[reason])
        if queue and _is_the_helper(region, queue, lab_tested):
            summary["behind"] += _look_behind(facts, row, pid, context, queue, lab_tested, clean, raw, where)
        out.append(row)
    return out, summary


def _due(facts, body, shape):
    """(seconds until the timer is due, seconds of leeway Windows was given, which clock the due time is on),
    from the capture's own clocks.

    Each link block keeps a time: the second one the due time, the first one the latest time the timer may
    fire (the due time plus its window). A time since the machine started is measured against the capture's
    "time since start" clock, a wall-clock time against its wall clock. None where the clock was not read.
    """
    first, second = (_word(body, block + shape["due_off"]) for block in shape["blocks"])
    if not second:
        return None, None, None
    clock = "wall_clock" if second >= SYSTEM_CLOCK_FROM else "since_start"
    now = facts.meta.get("system_time" if clock == "wall_clock" else "interrupt_time")
    seconds = int((second - now) // 10_000_000) if isinstance(now, int) else None
    window = int((first - second) // 10_000_000) if first and first >= second else None
    return seconds, window, clock


def _is_the_helper(region, queue, lab_tested):
    """Is this timer's callback Windows' helper for timer-queue timers?

    On a build the lab checked, the helper's place inside ntdll.dll is known, and only that place counts.
    On any other build the place is not known: a callback inside ntdll.dll is taken as a possible helper,
    and whatever is then shown behind it is labelled as assumed.
    """
    if region.get("kind") != "file" or not str(region.get("file") or "").lower().endswith("\\" + queue["helper_file"]):
        return False
    return not lab_tested or region.get("offset") == hx(queue["helper_offset"])


def _look_behind(facts, row, pid, context, queue, lab_tested, clean, raw, where):
    """Add the function behind the timer-queue helper to a row, if the record behind it was captured and
    holds a program address there. Returns 1 if something was added, else 0."""
    if context is None:
        return 0
    callback = facts.behind_word(pid, context + queue["callback_off"])
    if callback is None or not layouts.USER_MIN <= callback <= layouts.USER_MAX:
        return 0
    region = facts.region_detail(pid, callback)
    if region["kind"] in ("not_listed", "not_read"):
        return 0                                           # not a place a function can be: not the helper's record
    if region.get("file"):
        if raw(region["file"]):
            row["raw_text"]["action.behind.callback_region.file"] = raw(region["file"])
        region = dict(region, file=clean(region["file"]))
    inner = facts.behind_word(pid, context + queue["context_off"])
    row["action"]["behind"] = {
        "made_with": "timer_queue_timer", "callback": hx(callback), "callback_region": region,
        "context": hx(inner) if inner is not None else None,
        "position": "lab_tested" if lab_tested else "assumed_from_known_layout"}
    row["sentence"] += BEHIND_SENTENCE.format(callback=hx(callback), where=where(region),
                                              caveat="" if lab_tested else BEHIND_CAVEAT)
    return 1
