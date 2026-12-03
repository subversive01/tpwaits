#!/usr/bin/env python3
"""lab/a14_names.py -- kit v7 on a capture that kit v6 has read: are the rows the same apart from what kit v7
adds, and what do the function names look like? Lab use only.

WHY THIS EXISTS
    Kit v7 names the function a callback points at, where that is the very start of a function a Windows file
    offers by name. It also corrects two things order a13 found in kit v6's timer rows: the check "armed_mark"
    read "fail" on every timer with a wall-clock due time, and the header counted, as "records of another
    kind", what walks from places that are no timer queue ran into. Everything else must be what kit v6 gave.
    (The facts are compared with lab/same_facts.py.)

WHAT COUNTS AS THE SAME
    Every row of the old findings is in the new ones and the other way round, and each says the same once
    these are set aside: the sentence; in "where the callback lies" (and the same behind Windows' helper)
    the four new fields function, function_also, nearest_function_before and functions_list; and, on timer
    rows, the check armed_mark and the new field due_clock. A program's line must give the same counts.

WHAT IT PRINTS (file names with function names, reason names, counts; never an address)
    1. rows: SAME-ROWS or DIFFERENT, and how the two things a13 found now read.
    2. the names: how many armed rows name a function, how many have only a nearest function before, how many
       lie in a file whose list could not be read, how many lie in no file; the functions named, most common
       first; and from the facts file, how many files' lists were read and why any was not.

USAGE
    python3 -I lab/a14_names.py --old-findings A --new-findings B --new-facts C
    Exit code 0 when the rows are the same, 1 when not, 2 when a file could not be read.
"""
import argparse
import copy
import json
import sys
from collections import Counter

NAME_FIELDS = ("function", "function_also", "nearest_function_before", "functions_list")
ROW_PARTS = ("kind", "status", "reason", "checks", "trigger", "action", "evidence", "not_read")
ARMED = ("armed_verified", "armed_program_side")


def load(path):
    with open(path, encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def base_name(path):
    return str(path).replace("/", "\\").rstrip("\\").split("\\")[-1].lower() if path else None


def without_the_new(row):
    """A row with everything kit v7 adds or corrects taken out."""
    row = copy.deepcopy({part: row.get(part) for part in ROW_PARTS})
    action = row.get("action") or {}
    for holder in (action, action.get("behind") or {}):
        region = holder.get("callback_region")
        if isinstance(region, dict):
            for field in NAME_FIELDS:
                region.pop(field, None)
    if row.get("kind") == "timer":
        (row.get("checks") or {}).pop("armed_mark", None)
        (row.get("trigger") or {}).pop("due_clock", None)
    return row


def same_rows(old, new):
    rows = lambda found: {r["id"]: r for r in found if r.get("record") == "finding"}
    was, now = rows(old), rows(new)
    bad = Counter()
    bad["rows only in the old findings"] = len(set(was) - set(now))
    bad["rows only in the new findings"] = len(set(now) - set(was))
    for key in set(was) & set(now):
        before, after = without_the_new(was[key]), without_the_new(now[key])
        for part in ROW_PARTS:
            if before.get(part) != after.get(part):
                bad["rows that differ in %r" % part] += 1
    programs = lambda found: {r["pid"]: r for r in found if r.get("record") == "process"}
    was_programs, now_programs = programs(old), programs(new)
    bad["programs only in one of the two"] = len(set(was_programs) ^ set(now_programs))
    for pid in set(was_programs) & set(now_programs):
        if was_programs[pid].get("counts") != now_programs[pid].get("counts") \
                or was_programs[pid].get("statement") != now_programs[pid].get("statement"):
            bad["programs whose counts or statement differ"] += 1
    bad = {words: count for words, count in bad.items() if count}
    out = ["rows: old %d, new %d; programs: %d" % (len(was), len(now), len(now_programs))]
    out.append("DIFFERENT: " + json.dumps(bad, sort_keys=True) if bad else
               "SAME-ROWS: apart from what kit v7 adds, every row says what it said")
    marks = lambda found: Counter((r["checks"] or {}).get("armed_mark") for r in rows(found).values() if r.get("kind") == "timer")
    out.append("timer rows by the check armed_mark: old %s, new %s" % (json.dumps(dict(marks(old)), sort_keys=True),
                                                                        json.dumps(dict(marks(new)), sort_keys=True)))
    out.append("timer rows by the clock their due time is on: " + json.dumps(dict(sorted(Counter(
        str((r.get("trigger") or {}).get("due_clock")) for r in rows(new).values() if r.get("kind") == "timer").items()))))
    counted = lambda found: {k: (found[0].get("timers") or {}).get(k) for k in
                             ("found", "queues", "queues_not_read_in_full", "timed_waits_on_the_queues", "of_another_kind",
                              "places_that_are_no_queue")}
    out.append("header, timers: old %s" % json.dumps(counted(old), sort_keys=True))
    out.append("header, timers: new %s" % json.dumps(counted(new), sort_keys=True))
    return not bad, out


def names_block(new, facts):
    rows = [r for r in new if r.get("record") == "finding" and r.get("status") in ARMED and (r.get("action") or {}).get("callback")]
    how, named, near, unnamed = Counter(), Counter(), Counter(), Counter()
    for row in rows:
        action = row["action"]
        region = (action.get("behind") or action).get("callback_region") or {}
        what = "timers" if row.get("kind") == "timer" else "waits"
        if region.get("kind") != "file":
            how[(what, "in no file")] += 1
        elif region.get("function"):
            how[(what, "named: the very start of an exported function")] += 1
            named["%s!%s" % (base_name(region.get("file")), region["function"])] += 1
        elif region.get("nearest_function_before"):
            how[(what, "not named: past the start of an exported function")] += 1
            near[base_name(region.get("file"))] += 1
        else:
            how[(what, {"not_read": "not named: the file's list could not be read",
                        "not_a_program_file": "not named: the file is no program file",
                        "file_offers_none": "not named: the program file offers no function by name",
                        "nothing_at_or_before": "not named: before the file's first exported function",
                        }.get(region.get("functions_list"), "not named: nothing was looked up for that place"))] += 1
            if region.get("functions_list") in (None, "not_read"):
                unnamed[base_name(region.get("file"))] += 1
    out = ["header: " + json.dumps((new[0].get("functions_named") or {}).get("rows")) + " armed rows name a function",
           "armed rows that show a function (behind Windows' helper where that is shown): %d" % len(rows)]
    for (what, words), count in sorted(how.items()):
        out.append("  %5d  %s, %s" % (count, what, words))
    out.append("the functions named, most common first (%d different):" % len(named))
    out += ["  %5d  %s" % (count, name) for name, count in sorted(named.items(), key=lambda item: (-item[1], item[0]))[:40]]
    out.append("files with rows past the start of an exported function, most common first:")
    out += ["  %5d  %s" % (count, name) for name, count in sorted(near.items(), key=lambda item: (-item[1], str(item[0])))[:12]]
    out.append("files with rows whose list was not read, or for which nothing was looked up:")
    out += ["  %5d  %s" % (count, name) for name, count in sorted(unnamed.items(), key=lambda item: (-item[1], str(item[0])))[:12]]
    lines = [r for r in facts if r.get("kind") == "export"]
    unread = [r for r in facts if r.get("kind") == "exports_not_read"]
    out.append("from the facts: %d places looked up in %d files (exactly at a function's start: %d); program files "
               "that offer no function by name: %d; files whose list was not read: %d, by how many programs' views "
               "were tried: %s" % (len(lines), len({(r.get("file"), r.get("base")) for r in lines}),
                                    sum(1 for r in lines if r.get("exact")),
                                    sum(1 for r in facts if r.get("kind") == "exports_none"), len(unread),
                                    json.dumps(dict(sorted(Counter(str(r.get("tried")) for r in unread).items())))))
    for why, count in sorted(Counter(r.get("why") for r in unread).items(), key=lambda item: -item[1]):
        out.append("  %5d  %s" % (count, why))
    out.append("  such files, by name: " + ", ".join("%s %d" % item for item in sorted(
        Counter(base_name(r.get("file")) for r in unread).items(), key=lambda item: (-item[1], str(item[0])))[:15]))
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description="Kit v7 against kit v6 on one capture, and the function names it shows.")
    for name in ("old-findings", "new-findings", "new-facts"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    try:
        old, new, facts = load(args.old_findings), load(args.new_findings), load(args.new_facts)
        same, row_lines = same_rows(old, new)
        name_lines = names_block(new, facts)
    except (OSError, ValueError, KeyError, IndexError) as error:
        print("refused: %r" % (error,), file=sys.stderr)
        return 2
    for title, lines in (("1. rows", row_lines), ("2. the names", name_lines)):
        print(title)
        for line in lines:
            print("  " + line)
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main())
