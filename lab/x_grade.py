#!/usr/bin/env python3
"""lab/x_grade.py -- the grade for a blind run of the randomised coverage test program (specimen/wdt4.c).
Lab use only.

WHAT IT COMPARES
    The test program's own list (the run's serial log: every wait and timer it made, its state, callback
    and context) with the tool's findings for the capture. Only rows of the test program are looked at.

THE THREE GRADES, EACH A CLAIM OF ITS OWN
    found      For each of the four kinds: everything the list says is armed has a row that shows the right
               function and context, and nothing the list says is idle is shown as armed.
                 wait      the row whose record is the item; status armed_verified; its own callback and
                           context; its event among the row's handles.
                 oldwait   the armed_verified row that waits on the item's event; the function BEHIND
                           Windows' helper is the item's own callback and context.
                 tptimer   the timer row whose record is the item; its own callback and context.
                 tqtimer   the timer row whose context is the item; the function BEHIND Windows' helper is
                           the item's own callback and context.
               "Armed" is a state that begins with "armed". This is the pass line of the run.
    due        For each armed timer of the list: the tool's "due in about N seconds" is what the list
               gives. The list says when each timer was set and for how long; the findings' first line
               says what time it was in the capture, on the same clock. The two must agree to within five
               seconds. (Order a14 measured under one second on 24 timers.) A findings file without the
               capture's clock is graded the older, looser way: from the moment the list was written,
               with fifteen minutes allowed; the result says which rule was used.
    names      For each armed item whose callback has a public name: the tool names that function.

    Windows may hand a freed record's address to the next item (seen in order a8). An idle item whose
    address an armed item of the list also carries is therefore not held against the tool.

WHAT IT PRINTS
    One JSON object: the three verdicts, and for each kind the counts and the items that failed, named by
    kind, number and state. Never an address.

USAGE
    python3 -I lab/x_grade.py --truth serial.log --findings judge-findings.jsonl
    Exit code 0 when "found" passes, 1 when it does not, 2 when a file could not be used.
"""
import argparse
import json
import sys

KINDS = ("wait", "oldwait", "tptimer", "tqtimer")
ADDRESS = {"wait": "tp_wait", "oldwait": "reg_handle", "tptimer": "tp_timer", "tqtimer": "timer_handle"}
ARMED_STATUSES = ("armed_verified", "armed_unverified", "armed_program_side")
CLOSE_SECONDS = 5                     # how far a due time may be off when the capture's own clock is known
SLACK_SECONDS = 900                   # without that clock: allowed between the list being written and the capture
NO_TIMEOUT = 0xFFFFFFFF


def number(text):
    return int(text, 16) if isinstance(text, str) else int(text or 0)


def load_truth(path):
    items = {}
    with open(path, encoding="utf-8", errors="replace") as stream:
        for line in stream:
            line = line.strip()
            if line.startswith("WDT-TRUTH {"):
                record = json.loads(line[len("WDT-TRUTH "):])
                items.setdefault(record["kind"], []).append(record)
    if len(items.get("meta", [])) != 1:
        raise ValueError("the list does not hold exactly one meta line")
    return items


def load_rows(path, pid):
    """(the tool's rows for the test program, the capture's time since the machine started in milliseconds or None)"""
    with open(path, encoding="utf-8") as stream:
        records = [json.loads(line) for line in stream if line.strip()]
    clock = ((records[0].get("capture_clocks") or {}).get("since_start") if records else None)
    rows = [r for r in records if r.get("record") == "finding" and (r.get("process") or {}).get("pid") == pid]
    return rows, (clock // 10000 if isinstance(clock, int) else None)


def armed(item):
    return str(item["state"]).startswith("armed")


def label(kind, item):
    return "%s #%d (%s)" % (kind, item["index"], item["state"])


def rows_for(kind, item, rows):
    """The tool's rows that are about this item."""
    own = number(item[ADDRESS[kind]])
    if kind == "wait":
        return [r for r in rows if r.get("kind") != "timer" and number(r["action"].get("record")) == own]
    if kind == "oldwait":
        handle = number(item["arm_handle"])
        return [r for r in rows if r.get("kind") != "timer" and handle in {number(h) for h in r["trigger"].get("handles") or []}]
    if kind == "tptimer":
        return [r for r in rows if r.get("kind") == "timer" and number(r["action"].get("record")) == own]
    return [r for r in rows if r.get("kind") == "timer" and number(r["action"].get("context")) == own]


def shown(kind, row):
    """(callback, context, the region of the function) the row shows for the item: behind Windows' helper
    for the two kinds made with an older call, else the record's own."""
    action = row["action"]
    if kind in ("oldwait", "tqtimer"):
        behind = action.get("behind") or {}
        return number(behind.get("callback")), number(behind.get("context")), behind.get("callback_region") or {}
    return number(action.get("callback")), number(action.get("context")), action.get("callback_region") or {}


def what_is_wrong(kind, item, rows):
    """None when the tool shows this armed item right, else the reason in words."""
    mine = [r for r in rows_for(kind, item, rows) if r["status"] in ARMED_STATUSES]
    if not mine:
        return "no armed row"
    if len(mine) > 1:
        return "%d armed rows" % len(mine)
    row = mine[0]
    if kind in ("wait", "oldwait") and row["status"] != "armed_verified":
        return "armed, but not verified (%s)" % row["reason"]
    if kind == "wait" and number(item["arm_handle"]) not in {number(h) for h in row["trigger"].get("handles") or []}:
        return "the row is not armed on the item's event"
    callback, context, _ = shown(kind, row)
    if kind in ("oldwait", "tqtimer") and not row["action"].get("behind"):
        return "the function behind Windows' helper is not shown"
    if callback != number(item["callback"]):
        return "the callback shown is not the item's own"
    if context != number(item["context"]):
        return "the context shown is not the item's own"
    return None


def grade_found(items, rows):
    out, passed = {}, True
    for kind in KINDS:
        group = items.get(kind, [])
        armed_addresses = {number(i[ADDRESS[kind]]) for i in group if armed(i)}
        wrong = {label(kind, i): what_is_wrong(kind, i, rows) for i in group if armed(i)}
        wrong = {name: why for name, why in wrong.items() if why}
        idle_shown = []
        for item in group:
            if armed(item) or (kind != "oldwait" and number(item[ADDRESS[kind]]) in armed_addresses):
                continue                                   # armed, or its address was handed to an armed item
            if kind in ("wait", "oldwait") and not number(item.get("arm_handle")):
                continue                                   # never armed on anything: nothing to look for
            if any(r["status"] in ARMED_STATUSES for r in rows_for(kind, item, rows)):
                idle_shown.append(label(kind, item))
        out[kind] = {"armed_in_the_list": sum(1 for i in group if armed(i)),
                     "shown_right": sum(1 for i in group if armed(i)) - len(wrong),
                     "not_right": wrong,
                     "idle_in_the_list": sum(1 for i in group if not armed(i)),
                     "idle_shown_as_armed": idle_shown}
        passed = passed and not wrong and not idle_shown
    return passed, out


def grade_due(items, rows, capture_ms=None):
    """capture_ms: the machine's time since start at the capture, in milliseconds, from the findings' first
    line. Windows' tick count, which the list notes, runs on the same clock."""
    ready = items["meta"][0].get("ready_tick_ms") or 0
    checked, off, unknown = 0, {}, []
    for kind in ("tptimer", "tqtimer"):
        for item in items.get(kind, []):
            mine = [r for r in rows_for(kind, item, rows) if r["status"] in ARMED_STATUSES]
            if not armed(item) or len(mine) != 1:
                continue                                   # the "found" grade already says what is missing
            checked += 1
            said = mine[0]["trigger"].get("due_in_seconds")
            name = label(kind, item) + (", wall-clock" if item.get("absolute") else "")
            if said is None:
                unknown.append(label(kind, item))
            elif capture_ms is not None:
                expected = (item["due_ms"] - (capture_ms - item["set_tick_ms"])) / 1000.0
                if abs(said - expected) > CLOSE_SECONDS:
                    off[name] = "said %d s, the list and the capture's clock give %d s" % (said, expected)
            else:
                expected = (item["due_ms"] - (ready - item["set_tick_ms"])) / 1000.0
                if not expected - SLACK_SECONDS <= said <= expected + 5:
                    off[name] = "said %d s, the list gives %d s at most" % (said, expected)
    rule = ("within %d s, by the capture's own clock" % CLOSE_SECONDS if capture_ms is not None else
            "within %d s after the list was written (the findings give no clock)" % SLACK_SECONDS)
    return not off and not unknown, {"timers_checked": checked, "not_given": unknown, "off": off, "rule": rule}


def grade_names(items, rows):
    checked, wrong = 0, {}
    for kind in KINDS:
        for item in items.get(kind, []):
            mine = [r for r in rows_for(kind, item, rows) if r["status"] in ARMED_STATUSES]
            if not armed(item) or not item.get("callback_name") or len(mine) != 1:
                continue
            checked += 1
            region = shown(kind, mine[0])[2]
            names = [region.get("function")] + list(region.get("function_also") or [])
            if item["callback_name"] not in names:
                wrong[label(kind, item)] = "expected %s, the tool names %s" % (item["callback_name"], region.get("function"))
    return not wrong, {"named_callbacks_checked": checked, "not_named_right": wrong}


def what_was_drawn(items):
    """What this run's list holds of the things a claim rests on. A run that drew none of something has not
    tested it, whatever its verdicts say."""
    everything = [(kind, item) for kind in KINDS for item in items.get(kind, [])]
    live = [(kind, item) for kind, item in everything if armed(item)]
    addresses = [number(item[ADDRESS[kind]]) for kind, item in everything if kind == "tqtimer"]
    return {"armed_timers_with_a_wall_clock_due_time": sum(1 for _, i in live if i.get("absolute")),
            "armed_timers_with_a_window": sum(1 for _, i in live if i.get("window_ms")),
            "armed_timers_that_repeat": sum(1 for kind, i in live if kind in ("tptimer", "tqtimer") and i.get("period_ms")),
            "armed_with_a_named_callback_of_the_program": sum(1 for _, i in live if i.get("callback_kind") == "module"),
            "armed_with_the_windows_function": sum(1 for _, i in live if i.get("callback_kind") == "system"),
            "armed_with_a_callback_in_private_memory": sum(1 for _, i in live if i.get("callback_kind") == "thunk"),
            "taken_away_afterwards": sum(1 for _, i in everything if str(i["state"]).endswith("_late")),
            "timer_queue_timers_that_share_an_address": len(addresses) - len(set(addresses))}


def other_rows(items, rows):
    """The test program's rows that are about no item of its list, counted by kind and status. They are
    Windows' own (a C program's start-up code and the thread pool arm a few things themselves). An
    armed_verified wait among them is real: the kernel and the program both say so. Counted, not graded."""
    listed = set()
    for kind in KINDS:
        for item in items.get(kind, []):
            listed.update(r["id"] for r in rows_for(kind, item, rows))
    counted = {}
    for row in rows:
        if row["id"] not in listed:
            key = "%s, %s" % (row.get("kind"), row.get("status"))
            counted[key] = counted.get(key, 0) + 1
    return counted


def grade(items, rows, capture_ms=None):
    found, by_kind = grade_found(items, rows)
    due, due_detail = grade_due(items, rows, capture_ms)
    names, names_detail = grade_names(items, rows)
    others = other_rows(items, rows)
    return {"verdict": "PASS" if found else "FAIL",
            "found": "PASS" if found else "FAIL", "due": "PASS" if due else "FAIL", "names": "PASS" if names else "FAIL",
            "by_kind": by_kind, "due_times": due_detail, "function_names": names_detail,
            "what_this_run_drew": what_was_drawn(items),
            "rows_of_the_test_program_about_no_item_of_its_list": others,
            "timer_rows_of_the_test_program_not_in_its_list": others.get("timer, armed_program_side", 0),
            "seed": items["meta"][0].get("seed")}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Grade a blind run of the randomised coverage test program.")
    parser.add_argument("--truth", required=True)
    parser.add_argument("--findings", required=True)
    args = parser.parse_args(argv)
    try:
        items = load_truth(args.truth)
        rows, capture_ms = load_rows(args.findings, items["meta"][0]["pid"])
        result = grade(items, rows, capture_ms)
    except (OSError, ValueError, KeyError) as error:
        print("refused: %r" % (error,), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
