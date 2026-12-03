#!/usr/bin/env python3
"""lab/a13_timers.py -- kit v6 on a capture that kit v5 has read: is everything else the same, and what are
the timers it now shows? Lab use only.

WHY THIS EXISTS
    Kit v6's reader does one thing more than kit v5's: it follows each thread-pool timer queue from the place
    the kernel's packet points at and writes down the records on it (lines of kind "timer" and "timer_heap").
    It also notes the capture's own clocks in its first line. Everything else must be what kit v5 wrote,
    because the blind runs stand on that. And the timer rows are new: this script counts what they say, and,
    for an open run of the coverage test program, compares them with the program's own list.

WHAT COUNTS AS THE SAME
    Facts. Leave out of the new file the lines of the new kinds ("timer", "timer_heap", "timer_not_read")
    and, from both files, the "behind" lines. Every remaining line must equal the line at the same place in
    the old file, apart from the first line's reader version and clocks and the last line's counts of the
    kinds left out. Every "behind" line of the old file must still be in the new one (the new reader adds
    some: what a timer's context points at).
    Rows. Every row that is not a timer row must be in both findings files with the same status, reason,
    checks, trigger, action and evidence. A program's line must give the same four counts for waits.

WHAT IT PRINTS (program names, file names with offsets inside the file, reason names, counts; never an address)
    1. facts: SAME or DIFFERENT, and how many lines of each new kind there are.
    2. rows: SAME-ROWS or DIFFERENT.
    3. the timers: what the reader's walks looked like (how many, how deep, how many did not close); the
       header's count; rows by reason, by check that did not pass, by mark, by program, and by where the
       function lies; how many show a function behind Windows' helper; the due times.
    4. with --truth (an open run's serial log): the timer rows against the test program's list.

USAGE
    python3 -I lab/a13_timers.py --old-facts A --new-facts B --old-findings C --new-findings D [--truth T]
    Exit code 0 when the facts and the rows are the same (and, with --truth, every armed timer of the list is
    shown right and no idle one is shown); 1 when not; 2 when a file could not be read.
"""
import argparse
import json
import statistics
import sys
from collections import Counter

NEW_KINDS = ("timer", "timer_heap", "timer_not_read")
SET_ASIDE = NEW_KINDS + ("behind",)
NEW_META = ("reader", "interrupt_time", "system_time")
ROW_PARTS = ("kind", "status", "reason", "checks", "trigger", "action", "evidence", "not_read")
WAIT_COUNTS = ("armed_verified", "armed_unverified", "not_armed", "unknown")
TWELVE_HOURS = 12 * 3600


def load(path):
    with open(path, encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def number(text):
    return int(text, 16) if isinstance(text, str) else int(text or 0)


def base_name(path):
    return str(path).replace("/", "\\").rstrip("\\").split("\\")[-1].lower() if path else None


def same_facts(old, new):
    """(same, lines to print)"""
    counts = Counter(record.get("kind") for record in new)
    out = ["new lines by kind: " + ", ".join("%s %d" % (kind, counts.get(kind, 0)) for kind in NEW_KINDS)]
    behind = lambda records: {(r.get("pid"), r.get("addr"), r.get("hex")) for r in records if r.get("kind") == "behind"}
    was, now = behind(old), behind(new)
    out.append("\"behind\" lines: old %d, new %d; every old one is still there: %s" % (len(was), len(now), was <= now))
    kept_old = [r for r in old if r.get("kind") != "behind"]
    kept_new = [r for r in new if r.get("kind") not in SET_ASIDE]
    if len(kept_old) != len(kept_new):
        out.append("DIFFERENT: apart from the new kinds the new file has %d lines, the old one %d" % (len(kept_new), len(kept_old)))
        return False, out
    differing = Counter()
    for before, after in zip(kept_old, kept_new):
        if before.get("kind") == "meta" and after.get("kind") == "meta":
            before = {key: value for key, value in before.items() if key not in NEW_META}
            after = {key: value for key, value in after.items() if key not in NEW_META}
        if before.get("kind") == "end" and after.get("kind") == "end":
            strip = lambda record: dict(record, records={kind: n for kind, n in (record.get("records") or {}).items()
                                                         if kind not in SET_ASIDE})
            before, after = strip(before), strip(after)
        if before != after:
            differing[str(before.get("kind"))] += 1
    if differing or not was <= now:
        out.append("DIFFERENT: lines that differ, by kind: " + json.dumps(dict(sorted(differing.items()))))
        return False, out
    out.append("SAME: every other line is what the earlier reader wrote")
    return True, out


def same_rows(old, new):
    """(same, lines to print)"""
    rows = lambda found: {r["id"]: r for r in found if r.get("record") == "finding" and r.get("kind") != "timer"}
    was, now = rows(old), rows(new)
    out, bad = [], Counter()
    bad["rows only in the old findings"] = len(set(was) - set(now))
    bad["rows only in the new findings"] = len(set(now) - set(was))
    for key in set(was) & set(now):
        for part in ROW_PARTS:
            if was[key].get(part) != now[key].get(part):
                bad["rows that differ in %r" % part] += 1
    programs = lambda found: {r["pid"]: r for r in found if r.get("record") == "process"}
    was_programs, now_programs = programs(old), programs(new)
    bad["programs only in one of the two"] = len(set(was_programs) ^ set(now_programs))
    with_timers = 0
    for pid in set(was_programs) & set(now_programs):
        before, after = was_programs[pid], now_programs[pid]
        if any(before["counts"].get(name) != after["counts"].get(name) for name in WAIT_COUNTS):
            bad["programs whose counts of waits differ"] += 1
        if after["counts"].get("armed_program_side"):
            with_timers += 1
        elif before.get("statement") != after.get("statement"):
            bad["programs with no timer whose statement differs"] += 1
    bad = {words: count for words, count in bad.items() if count}
    out.append("rows that are not timer rows: old %d, new %d; programs: %d, of which %d now show timers"
               % (len(was), len(now), len(now_programs), with_timers))
    out.append("DIFFERENT: " + json.dumps(bad, sort_keys=True) if bad else
               "SAME-ROWS: every row that is not a timer row says what it said before")
    return not bad, out


def function_of(row):
    """Where the function a timer will call lies: behind Windows' helper if that is shown, else the callback."""
    action = row["action"]
    region = (action.get("behind") or {}).get("callback_region") or action.get("callback_region") or {}
    if region.get("kind") == "file":
        return "%s at +%s" % (base_name(region.get("file")), region.get("offset"))
    return "(%s)" % region.get("kind")


def top(counter, limit=15):
    return ["  %5d  %s" % (count, words) for words, count in sorted(counter.items(), key=lambda item: (-item[1], str(item[0])))[:limit]]


def heaps_block(new_facts):
    """What the reader's walks looked like, from the new facts file. Counts only."""
    heaps = [r for r in new_facts if r.get("kind") == "timer_heap"]
    places = {(r.get("pid"), r.get("place")) for r in heaps}
    sound = [r for r in heaps if not (r.get("rings_open") or r.get("not_pointing_back") or r.get("not_read") or r.get("cut_short"))]
    depth = Counter(max((member[1] for member in r.get("members") or []), default=0) for r in sound)
    sizes = [len(r.get("members") or []) for r in sound]
    out = ["walks: %d, from %d places in %d programs | walks in which every ring closed and read the same backwards: %d"
           % (len(heaps), len(places), len({pid for pid, _ in places}), len(sound))]
    out.append("the other walks: a ring that did not close %d | an entry that did not point back %d | memory not in the "
               "capture %d | cut short %d" % tuple(sum(1 for r in heaps if r.get(key)) for key in
                                                    ("rings_open", "not_pointing_back", "not_read", "cut_short")))
    out.append("whole walks by how deep they go below the root: " + json.dumps({str(k): v for k, v in sorted(depth.items())}))
    if sizes:
        out.append("records per whole walk: fewest %d | middle %d | most %d" % (min(sizes), statistics.median(sizes), max(sizes)))
    both = Counter(len({r.get("block") for r in heaps if (r.get("pid"), r.get("place")) == place}) for place in places)
    out.append("places by how many of the two heaps were walked: " + json.dumps({str(k): v for k, v in sorted(both.items())}))
    return out


def timers_block(new):
    header = new[0]
    rows = [r for r in new if r.get("record") == "finding" and r.get("kind") == "timer"]
    out = ["header: " + json.dumps(header.get("timers"), sort_keys=True),
           "header, behind the helper: " + json.dumps(header.get("behind_helper"), sort_keys=True)]
    first = set((header.get("read_first") or {}).get("rows") or ())
    out.append("timer rows: %d | on the read-first list: %d | with a function shown behind Windows' helper: %d | "
               "timer queues with at least one row: %d"
               % (len(rows), sum(1 for r in rows if r["id"] in first), sum(1 for r in rows if r["action"].get("behind")),
                  len({(r["process"]["pid"], r["trigger"].get("queue")) for r in rows})))
    out.append("by reason: " + json.dumps(dict(sorted(Counter(r["reason"] for r in rows).items()))))
    out.append("checks that did not pass: " + json.dumps(dict(sorted(Counter(
        "%s: %s" % (name, value) for r in rows for name, value in r["checks"].items() if value != "pass").items()))))
    out.append("by mark: " + json.dumps(dict(sorted(Counter(str(r["action"].get("mark")) for r in rows).items()))))
    out.append("callback position: " + json.dumps(dict(sorted(Counter(r["action"].get("callback_position") for r in rows).items()))))
    dues = [r["trigger"]["due_in_seconds"] for r in rows if r["trigger"].get("due_in_seconds") is not None]
    if dues:
        out.append("due, in seconds from the capture: known for %d of %d | soonest %d | middle %d | latest %d | already past: %d"
                   % (len(dues), len(rows), min(dues), statistics.median(dues), max(dues), sum(1 for d in dues if d < 0)))
    else:
        out.append("due: not known for any row (the capture's clock was not read)")
    windows = [r["trigger"].get("window_seconds") for r in rows]
    out.append("leeway given to Windows: none %d | some %d | not known %d" % (
        sum(1 for w in windows if w == 0), sum(1 for w in windows if w), sum(1 for w in windows if w is None)))
    out.append("by program:")
    out += top(Counter(base_name(r["process"]["name"]) or "?" for r in rows), 12)
    out.append("where the function lies (behind the helper where that is shown):")
    out += top(Counter(function_of(r) for r in rows))
    return out


def truth_block(new, truth_path):
    """(right, lines): the timer rows against the coverage test program's own list."""
    items = {}
    with open(truth_path, encoding="utf-8", errors="replace") as stream:
        for line in stream:
            line = line.strip()
            if line.startswith("WDT-TRUTH {"):
                record = json.loads(line[len("WDT-TRUTH "):])
                items.setdefault(record["kind"], []).append(record)
    pid = items["meta"][0]["pid"]
    rows = [r for r in new if r.get("record") == "finding" and r.get("kind") == "timer" and r["process"]["pid"] == pid]
    by_record = {number(r["action"]["record"]): r for r in rows}
    by_context = {number(r["action"]["context"]): r for r in rows}
    armed = lambda item: item["state"].startswith("armed")
    out, used, right = [], set(), True

    pool = items.get("tptimer", [])
    shown = [by_record.get(number(i["tp_timer"])) for i in pool if armed(i)]
    own = sum(1 for i, r in zip([i for i in pool if armed(i)], shown) if r
              and number(r["action"]["callback"]) == number(i["callback"]) and number(r["action"]["context"]) == number(i["context"]))
    idle = [by_record.get(number(i["tp_timer"])) for i in pool if not armed(i)]
    out.append("armed thread-pool timers of the list: shown %d of %d; with the item's own callback and context: %d"
               % (sum(1 for r in shown if r), len(shown), own))
    out.append("idle thread-pool timers of the list shown (the aim is none): %d of %d" % (sum(1 for r in idle if r), len(idle)))
    right = right and own == len(shown) and not any(idle)
    used.update(r["id"] for r in shown + idle if r)

    queue = items.get("tqtimer", [])
    behind_right, found, idle_found = 0, 0, 0
    for item in queue:
        row = by_context.get(number(item["timer_handle"]))
        if not row:
            continue
        used.add(row["id"])
        if not armed(item):
            idle_found += 1
            continue
        found += 1
        behind = row["action"].get("behind") or {}
        if number(behind.get("callback")) == number(item["callback"]) and number(behind.get("context")) == number(item["context"]):
            behind_right += 1
    queue_armed = sum(1 for i in queue if armed(i))
    out.append("armed timer-queue timers of the list: shown %d of %d; the function behind Windows' helper is the item's "
               "own callback and context: %d" % (found, queue_armed, behind_right))
    out.append("idle timer-queue timers of the list shown (the aim is none): %d of %d" % (idle_found, len(queue) - queue_armed))
    right = right and behind_right == queue_armed and not idle_found

    listed = [r for r in rows if r["id"] in used]
    dues = [r["trigger"]["due_in_seconds"] for r in listed if r["trigger"].get("due_in_seconds") is not None]
    if dues:
        out.append("the list says every armed timer is due twelve hours after it was set. Due times the tool gives for "
                   "them: known for %d of %d | all between eleven and twelve hours from the capture: %s | soonest %d s, latest %d s"
                   % (len(dues), len(listed), all(TWELVE_HOURS - 3600 <= d <= TWELVE_HOURS for d in dues), min(dues), max(dues)))
    else:
        out.append("due times: not known for the listed timers")
    others = [r for r in rows if r["id"] not in used]
    out.append("timer rows of the test program that are not in its list (Windows' own timers): %d" % len(others))
    out += top(Counter("%s | leeway %s" % (function_of(r), "some" if r["trigger"].get("window_seconds") else "none")
                       for r in others))
    return right, out


def main(argv=None):
    parser = argparse.ArgumentParser(description="Kit v6 against kit v5 on one capture, and the timers it shows.")
    for name in ("old-facts", "new-facts", "old-findings", "new-findings"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--truth")
    args = parser.parse_args(argv)
    try:
        old_facts, new_facts = load(args.old_facts), load(args.new_facts)
        old_findings, new_findings = load(args.old_findings), load(args.new_findings)
        facts_same, facts_lines = same_facts(old_facts, new_facts)
        rows_same, rows_lines = same_rows(old_findings, new_findings)
        timer_lines = heaps_block(new_facts) + timers_block(new_findings)
        truth_right, truth_lines = truth_block(new_findings, args.truth) if args.truth else (True, [])
    except (OSError, ValueError, KeyError, IndexError) as error:
        print("refused: %r" % (error,), file=sys.stderr)
        return 2
    for title, lines in (("1. facts", facts_lines), ("2. rows", rows_lines), ("3. the timers", timer_lines),
                         ("4. against the test program's list", truth_lines)):
        if lines:
            print(title)
            for line in lines:
                print("  " + line)
    return 0 if facts_same and rows_same and truth_right else 1


if __name__ == "__main__":
    sys.exit(main())
