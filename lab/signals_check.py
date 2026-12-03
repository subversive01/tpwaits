#!/usr/bin/env python3
"""lab/signals_check.py -- the version with signals on a capture that kit v8 has read: are the rows the same apart from the
signals, and which rows carry a signal? Lab use only.

WHY THIS EXISTS
    Version 0.7.0 adds signals: a list on every row, mostly empty, of checkable facts that make the row worth reading
    first (tpwaits/signals.py). Nothing else may change. And a signal is only useful if ordinary Windows
    programs do not show it, so the second half counts the signals on captures of clean machines.
    (The facts are compared with lab/same_facts.py.)

WHAT COUNTS AS THE SAME
    Every row of the old findings is in the new ones and the other way round, and each is the same once the
    new row's "signals" list is taken off and its sentence is cut where the first " Signal:" begins. Every
    program's line must be the same. The header must be the same apart from "schema", "tool" and "signals".

WHAT IT PRINTS (program names, file names with function names or offsets, counts; never an address)
    1. rows: SAME-ROWS or DIFFERENT.
    2. the signals: how many rows carry one; for each signal how many rows, in which programs, and what it
       points at; how many saved processor states the reader found and how many were set aside.

USAGE
    python3 -I lab/signals_check.py --old-findings A --new-findings B
    python3 -I lab/signals_check.py --new-findings B              (no earlier kit read this capture: part 2 only)
    Exit code 0 when the rows are the same (or were not compared), 1 when not, 2 when a file could not be read.
"""
import argparse
import copy
import json
import sys
from collections import Counter

HEADER_MAY_DIFFER = ("schema", "tool", "signals")
SHOWN = 40                                    # how many different things a count lists


def load(path):
    with open(path, encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def base_name(path):
    return str(path).replace("/", "\\").rstrip("\\").split("\\")[-1].lower() if path else None


def without_signals(row):
    row = copy.deepcopy(row)
    row.pop("signals", None)
    row["sentence"] = str(row.get("sentence") or "").split(" Signal:")[0]
    (row.get("raw_text") or {}).pop("signals.resumes_in.file", None)
    return row


def same_rows(old, new):
    """(same?, lines). Rows are matched by their id."""
    problems = []
    old_header = {k: v for k, v in old[0].items() if k not in HEADER_MAY_DIFFER}
    new_header = {k: v for k, v in new[0].items() if k not in HEADER_MAY_DIFFER}
    if old_header != new_header:
        keys = sorted(k for k in set(old_header) | set(new_header) if old_header.get(k) != new_header.get(k))
        problems.append("the header differs in: %s" % ", ".join(keys))
    old_programs = [r for r in old if r.get("record") == "process"]
    new_programs = [r for r in new if r.get("record") == "process"]
    if old_programs != new_programs:
        problems.append("the programs' lines differ")
    old_rows = {r["id"]: r for r in old if r.get("record") == "finding"}
    new_rows = {r["id"]: r for r in new if r.get("record") == "finding"}
    only_old, only_new = sorted(set(old_rows) - set(new_rows)), sorted(set(new_rows) - set(old_rows))
    if only_old or only_new:
        problems.append("rows only in the old findings: %d | only in the new: %d" % (len(only_old), len(only_new)))
    differ = Counter()
    for row_id in set(old_rows) & set(new_rows):
        before, after = old_rows[row_id], without_signals(new_rows[row_id])
        if before != after:
            for part in sorted(set(before) | set(after)):
                if before.get(part) != after.get(part):
                    differ[part] += 1
    if differ:
        problems.append("rows that differ, by the part that differs: %s" % json.dumps(dict(sorted(differ.items()))))
    no_list = sum(1 for row in new_rows.values() if not isinstance(row.get("signals"), list))
    if no_list:
        problems.append("new rows without a signals list: %d" % no_list)
    lines = ["rows: %d old, %d new | schema %s -> %s | tool %s -> %s"
             % (len(old_rows), len(new_rows), old[0].get("schema"), new[0].get("schema"), old[0].get("tool"), new[0].get("tool"))]
    return not problems, lines + problems + ["SAME-ROWS" if not problems else "DIFFERENT"]


def place(region):
    """Where an address lies, without the address: file and function, file and offset, or the kind of memory."""
    if not isinstance(region, dict):
        return "not given"
    if region.get("kind") != "file":
        return str(region.get("kind"))
    name = base_name(region.get("file"))
    if region.get("function"):
        return "%s!%s" % (name, region["function"])
    before = region.get("nearest_function_before")
    if before:
        return "%s!%s+%s" % (name, before["name"], before["offset"])
    return "%s at +%s" % (name, region.get("offset"))


def counted(counter):
    most = sorted(counter.items(), key=lambda item: (-item[1], item[0]))
    more = "" if len(most) <= SHOWN else " | and %d more" % (len(most) - SHOWN)
    return json.dumps(dict(most[:SHOWN])) + more


def signals_block(new):
    header = new[0].get("signals") or {}
    rows = [r for r in new if r.get("record") == "finding"]
    marked = [r for r in rows if r.get("signals")]
    lines = ["rows with a signal: %d of %d | the header says %s | saved processor states the reader found: %s, "
             "set aside: %s" % (len(marked), len(rows), header.get("count"),
                                header.get("saved_states_found_by_the_reader"), header.get("saved_states_set_aside")),
             "by signal: %s" % counted(Counter(s["signal"] for r in marked for s in r["signals"])),
             "rows with a signal, by program: %s" % counted(Counter(str((r.get("process") or {}).get("name")) for r in marked)),
             "rows with a signal, by kind and status: %s"
             % counted(Counter("%s, %s" % (r.get("kind"), r.get("status")) for r in marked)),
             "rows by how many signals they carry: %s" % counted(Counter(str(len(r["signals"])) for r in marked))]
    in_no_file, named, known, resumes = Counter(), Counter(), Counter(), Counter()
    for row in marked:
        program = str((row.get("process") or {}).get("name"))
        for signal in row["signals"]:
            if signal["signal"] == "function_in_no_file":
                in_no_file[program] += 1
            elif signal["signal"] == "named_function_as_callback":
                named["%s: %s!%s" % (program, signal.get("file"), signal.get("function"))] += 1
                if signal.get("known_use"):
                    known["%s: %s!%s" % (program, signal.get("file"), signal.get("function"))] += 1
            elif signal["signal"] == "argument_is_a_saved_processor_state":
                resumes["%s: %s (stack in %s)" % (program, place(signal.get("resumes_in")), signal.get("stack_in"))] += 1
    lines += ["function_in_no_file, by program: %s" % counted(in_no_file),
              "named_function_as_callback, by program and function: %s" % counted(named),
              "  of those, a function with a publicly described hostile use: %s" % counted(known),
              "argument_is_a_saved_processor_state, by program and where it would resume: %s" % counted(resumes)]
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description="Version 0.7.0 against kit v8 on one capture: the same rows, and the signals.")
    parser.add_argument("--old-findings")
    parser.add_argument("--new-findings", required=True)
    args = parser.parse_args(argv)
    try:
        new = load(args.new_findings)
        same, lines = same_rows(load(args.old_findings), new) if args.old_findings else (True, ["not compared: no earlier findings given"])
        block = signals_block(new)
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError) as error:
        print("refused: %r" % (error,), file=sys.stderr)
        return 2
    print("1. rows")
    print("\n".join("   " + line for line in lines))
    print("2. the signals")
    print("\n".join("   " + line for line in block))
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main())
