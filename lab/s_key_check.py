#!/usr/bin/env python3
"""lab/s_key_check.py -- is a list written by the signals test program (specimen/wdt5.c) as that program says
it should be? Lab use only. No tool is involved: this reads the program's own list and nothing else.

WHAT IT CHECKS (the rules in wdt5.c's top comment)
    The list is whole (one "meta" line, one "WDT-READY S" line, no "WDT-FAIL"); every item has its fields,
    with values that agree with each other; the numbers of items are in the program's ranges; the callback
    is one of the four kinds and the argument one of the four kinds; a saved state says where it was taken
    and a block says how it was filled; in each of the four kinds the first item is armed with a saved state
    as its argument and the second is armed with a block of zeros or random bytes. And what keeps the
    program harmless, as far as a list can show it: nothing that stays armed is due in less than an hour;
    no event is signaled except for an item that was meant to fire once; and only an item with a function of
    the program's own and one of its counters ever fired.

WHAT IT PRINTS
    One JSON object: the verdict, the problems in words, and counts. Never an address.

USAGE
    python3 -I lab/s_key_check.py serial.log
    Exit code 0 when the list is as it should be, 1 when it is not, 2 when the file could not be used.
"""
import json
import sys
from collections import Counter

KINDS = ("wait", "oldwait", "tqtimer", "tptimer")
HOUR, TWELVE_HOURS, NONE = 3600000, 43200000, 0xFFFFFFFF
STATES = {
    "wait": {"armed", "armed_timeout", "disarmed", "never_armed", "disarmed_late"},
    "oldwait": {"armed", "armed_timeout", "unregistered", "fired_once", "unregistered_late"},
    "tqtimer": {"armed", "armed_periodic", "deleted", "fired_once", "deleted_late"},
    "tptimer": {"armed", "armed_periodic", "armed_set_again", "disarmed", "never_set", "fired_once", "disarmed_late"},
}
HOW_MANY = {"wait": (4, 8), "oldwait": (6, 12), "tqtimer": (6, 12), "tptimer": (8, 16)}
ADDRESS = {"wait": "tp_wait", "oldwait": "reg_handle", "tqtimer": "timer_handle", "tptimer": "tp_timer"}
EXPORTED = {"wait": "Wdt5WaitCallback", "oldwait": "Wdt5OlderWaitCallback", "tqtimer": "Wdt5QueueTimerCallback",
            "tptimer": "Wdt5TimerCallback"}
GONE = ("unregistered", "fired", "deleted")           # states in which Windows may hand the item's address on
COMMON = ("index", "state", "callback", "callback_kind", "callback_name", "callback_file", "context", "context_kind",
          "data_fill", "context_flags", "resume", "resume_name", "resume_file", "stack", "group", "due_ms",
          "period_ms", "window_ms", "absolute", "set_tick_ms", "fired")
BY_KIND = {"wait": ("tp_wait", "event", "arm_handle"), "oldwait": ("reg_handle", "event", "arm_handle", "flags"),
           "tqtimer": ("timer_handle", "queue_handle", "flags"), "tptimer": ("tp_timer",)}
HEX_FIELDS = ("callback", "context", "context_flags", "resume", "stack", "tp_wait", "arm_handle", "reg_handle",
              "timer_handle", "queue_handle", "tp_timer")


def number(text):
    return int(text, 16)


def armed(item):
    return str(item.get("state")).startswith("armed")


def parse(text):
    """(the list's lines by kind, how many WDT-READY S lines, the WDT-FAIL reasons, lines that are neither)."""
    items, ready, failed, stray = {}, 0, [], 0
    for line in text.replace("\r", "").split("\n"):
        line = line.strip()
        if line.startswith("WDT-TRUTH {"):
            record = json.loads(line[len("WDT-TRUTH "):])
            items.setdefault(record.get("kind"), []).append(record)
        elif line.startswith("WDT-READY S"):
            ready += 1
        elif line.startswith("WDT-FAIL"):
            failed.append(line[len("WDT-FAIL"):].strip()[:80])
        elif line.startswith("WDT-"):
            stray += 1
    return items, ready, failed, stray


def load(path):
    with open(path, encoding="utf-8", errors="replace") as stream:
        return parse(stream.read())


def item_problems(kind, item, events, program_file):
    """What is wrong with one item, in words. An item is named by kind, number and state, never by an address."""
    missing = [name for name in COMMON + BY_KIND[kind] if name not in item]
    if missing:
        return ["fields missing: %s" % ", ".join(missing)]
    for name in HEX_FIELDS:
        if name in item and not (isinstance(item[name], str) and item[name].startswith("0x")):
            return ["%s is not a hexadecimal string" % name]
    said, state = [], item["state"]
    if state not in STATES[kind]:
        said.append("a state this kind does not have")

    how, name, file_name = item["callback_kind"], item["callback_name"], item["callback_file"]
    if how == "own_export":
        if not str(name).startswith(EXPORTED[kind]):
            said.append("an exported function of the program with the wrong public name")
    elif how == "system":
        if name != "GetTickCount" or state not in ("armed", "disarmed_late", "unregistered_late", "deleted_late"):
            said.append("the Windows function under another name, or on an item that was not plainly armed")
    elif how not in ("own", "private") or name is not None:
        said.append("an unknown kind of callback, or one without a public name that has a name")
    if (file_name is None) != (how == "private"):
        said.append("callback_file does not fit callback kind %s" % how)
    if how in ("own", "own_export") and file_name != program_file:
        said.append("a function of the program that lies in another file than the program's other functions")
    if how == "system" and file_name == program_file:
        said.append("the Windows function lies in the program's own file")

    what, is_state = item["context_kind"], item["context_kind"] == "state"
    if what not in ("counter", "value", "data", "state"):
        return said + ["an unknown kind of argument"]
    if what == "counter" and how not in ("own", "own_export"):
        said.append("a counter as the argument of a callback that is not the program's own")
    if what == "value" and not 0 < number(item["context"]) < 0x10000:
        said.append("a plain number that is not below 0x10000")
    if (item["data_fill"] in ("zero", "random")) != (what == "data") or (what != "data" and item["data_fill"] is not None):
        said.append("data_fill does not fit argument kind %s" % what)
    for field in ("context_flags", "resume", "stack"):
        if bool(number(item[field])) != is_state:
            said.append("%s does not fit argument kind %s" % (field, what))
    if (item["resume_file"] is None) == is_state:
        said.append("resume_file does not fit argument kind %s" % what)
    if item["resume_name"] is not None or item["group"] != -1:
        said.append("a resume name or a group, which this program never has")

    if state == "fired_once" and (item["fired"] < 1 or what != "counter"):
        said.append("said to have fired, but its counter did not move or it has none")
    if state != "fired_once" and item["fired"]:
        said.append("its counter moved though it should not have fired")
    timed = kind in ("tqtimer", "tptimer") or state == "armed_timeout"
    if armed(item) and timed and not HOUR <= item["due_ms"] <= TWELVE_HOURS:
        said.append("armed, but not due in one to twelve hours")
    if armed(item) and timed and not item["set_tick_ms"]:
        said.append("armed with a due time, but no tick count was noted")
    if kind in ("wait", "oldwait") and state in ("armed", "disarmed", "never_armed", "unregistered") and item["due_ms"] != NONE:
        said.append("a due time on a wait that has no time-out")
    if (item["absolute"] or item["window_ms"]) and kind != "tptimer":
        said.append("a window or a wall-clock due time on something that is no thread-pool timer")
    if item["window_ms"] > 60000:
        said.append("a window over a minute")
    if kind in ("wait", "oldwait") and state != "never_armed":
        event = events.get(item["event"])
        if not event or event.get("handle") != item["arm_handle"]:
            said.append("its event is not in the list")
        elif event.get("signaled") != (state == "fired_once"):
            said.append("its event is signaled when it should not be, or the other way round")
    return said


def check(items, ready, failed, stray=0):
    problems = []
    if failed:
        problems.append("the program wrote WDT-FAIL: %s" % "; ".join(failed))
    if ready != 1:
        problems.append("%d WDT-READY S lines" % ready)
    if stray:
        problems.append("%d lines that begin WDT- and are neither a list line nor the last line" % stray)
    meta = items.get("meta", [])
    if len(meta) != 1 or meta[0].get("run") != "S" or not all(isinstance(meta[0].get(n), int) and meta[0].get(n)
                                                              for n in ("pid", "seed", "ready_tick_ms")):
        problems.append("not exactly one meta line with run S, pid, seed and ready_tick_ms")
    unknown = sorted(str(kind) for kind in items if kind not in KINDS + ("meta", "event"))
    if unknown:
        problems.append("lines of a kind the program does not write: %s" % ", ".join(unknown))
    events = {record.get("index"): record for record in items.get("event", [])}
    everything = [(kind, item) for kind in KINDS for item in items.get(kind, [])]
    files = Counter(item.get("callback_file") for _, item in everything if item.get("callback_kind") in ("own", "own_export"))
    program_file = files.most_common(1)[0][0] if files else None
    if program_file is not None and not str(program_file).endswith(".exe"):
        problems.append("the program's own functions lie in a file that is no .exe")

    usable = True
    for kind in KINDS:
        group = items.get(kind, [])
        low, high = HOW_MANY[kind]
        if not low <= len(group) <= high:
            problems.append("%d items of kind %s, outside %d to %d" % (len(group), kind, low, high))
        if [item.get("index") for item in group] != list(range(len(group))):
            problems.append("%s: the index numbers are not 0, 1, 2 ..." % kind)
        for item in group:
            wrong = item_problems(kind, item, events, program_file)
            usable = usable and not any(w.startswith(("fields missing", "an unknown kind of argument")) or "hexadecimal" in w for w in wrong)
            problems.extend("%s #%s (%s): %s" % (kind, item.get("index"), item.get("state"), w) for w in wrong)
    if usable:
        for kind in KINDS:
            group = items.get(kind, [])
            live = [number(item[ADDRESS[kind]]) for item in group if not str(item["state"]).startswith(GONE)]
            if len(set(live)) != len(live):
                problems.append("%s: two live items share one address" % kind)
            first, second = (group + [None, None])[:2]
            if not (first and armed(first) and first["context_kind"] == "state"):
                problems.append("%s: the first item is not armed with a saved state as its argument" % kind)
            if not (second and armed(second) and second["context_kind"] == "data"):
                problems.append("%s: the second item is not armed with a block as its argument" % kind)
        blocks = [number(item["context"]) for _, item in everything if item["context_kind"] in ("data", "state")]
        if len(set(blocks)) != len(blocks):
            problems.append("two items share one block of memory as their argument")
        named = {}
        for _, item in everything:
            if item["callback_name"]:
                named.setdefault(item["callback_name"], set()).add((number(item["callback"]), item["callback_file"]))
        if any(len(places) != 1 for places in named.values()):
            problems.append("one public name stands for more than one address or file")

    live = [(kind, item) for kind, item in everything if armed(item)]
    counts = {"items_by_kind": {kind: len(items.get(kind, [])) for kind in KINDS},
              "armed_by_kind": dict(sorted(Counter(kind for kind, _ in live).items())),
              "not_armed": len(everything) - len(live),
              "armed_by_callback_kind": dict(sorted(Counter(str(i.get("callback_kind")) for _, i in live).items())),
              "armed_by_argument_kind": dict(sorted(Counter(str(i.get("context_kind")) + ("/" + i["data_fill"] if i.get("data_fill") else "")
                                                            for _, i in live).items())),
              "armed_saved_states_by_the_file_they_were_taken_in": dict(sorted(Counter(
                  str(i.get("resume_file")) for _, i in live if i.get("context_kind") == "state").items())),
              "armed_saved_states_by_their_flags": dict(sorted(Counter(
                  str(i.get("context_flags")) for _, i in live if i.get("context_kind") == "state").items())),
              "different_places_the_armed_saved_states_were_taken_at": len({i.get("resume") for _, i in live
                                                                           if i.get("context_kind") == "state"}),
              "files_the_callbacks_lie_in": sorted({str(i.get("callback_file")) for _, i in everything if i.get("callback_file")}),
              "fired_once": sum(1 for _, i in everything if i.get("state") == "fired_once"),
              "seed": meta[0].get("seed") if meta else None}
    return {"verdict": "LIST AS IT SHOULD BE" if not problems else "LIST NOT AS IT SHOULD BE",
            "problems": problems, "counts": counts}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: s_key_check.py serial.log", file=sys.stderr)
        return 2
    try:
        result = check(*load(argv[0]))
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        print("refused: %r" % (error,), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["verdict"] == "LIST AS IT SHOULD BE" else 1


if __name__ == "__main__":
    sys.exit(main())
