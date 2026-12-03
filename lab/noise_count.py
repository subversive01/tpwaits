#!/usr/bin/env python3
"""lab/noise_count.py -- on a capture of an honest machine: how many rows carry a signal, in which programs, and
what do honest callbacks look like? Lab use only.

WHY THIS EXISTS
    A signal says "read this row first". That is only worth something if honest programs rarely show one. On
    twenty captures of a quiet lab server no row of Windows' own carried a signal. This script counts the same
    thing on a capture of a machine that is doing work, where nothing was planted: every row with a signal
    there is honest noise. It also counts where honest callbacks lie, program by program, because that is the
    baseline a later ranking would be read against.

WHAT IT PRINTS (program names, file names with function names or offsets, kinds of memory, counts; never an address)
    1. the capture: programs, rows, the rows that could carry a signal (armed, with a function shown), the
       rows that do.
    2. the two things test V3 level 1 asks of a row: a verified row's function lies in a listed region, and
       every row has a reason. "SANE: yes" or "SANE: NO".
    3. by program: processes, rows, rows that could carry a signal, rows that do.
    4. where the functions of honest rows lie: by kind of memory, by file, by program and file.
    5. every row with a signal, one line each (at most 200).
    6. the last line: ROWS OF THIS CAPTURE WITH A SIGNAL: N (NONE, FEW, SOME or MANY).

THE READING, WRITTEN BEFORE ANY SUCH CAPTURE WAS TAKEN
    0 rows: NONE. 1 to 10: FEW (each one can be looked at and explained by name). 11 to 100: SOME (a signal
    alone is not enough on such a machine; the rows need ranking). Over 100: MANY (a single signal is not
    worth reading first there).

USAGE (it needs no other file of the kit and runs from any folder)
    python3 -I noise_count.py judge-findings.jsonl
    Exit code 0 when the capture is sane, 1 when it is not, 2 when the file could not be used.
"""
import json
import sys
from collections import Counter

ARMED = ("armed_verified", "armed_program_side")       # the states whose rows can carry a signal (tpwaits/signals.py)
NO_FILE = ("private_no_file", "mapped_no_file_name", "not_listed")
FEW, SOME = 10, 100
LISTED = 200
SHOWN = 60                                             # how many different things a count lists


# The next three are lab/signals_check.py's, copied so that this file runs from any folder
# (tests/test_noise_count.py holds them to the same answers).
def base_name(path):
    return str(path).replace("/", "\\").rstrip("\\").split("\\")[-1].lower() if path else None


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


def as_text(counter):
    most = sorted(counter.items(), key=lambda item: (-item[1], item[0]))
    more = "" if len(most) <= SHOWN else " | and %d more" % (len(most) - SHOWN)
    return json.dumps(dict(most[:SHOWN])) + more


def shown(row):
    """The region of the function a row shows: the one behind Windows' helper where there is one."""
    action = row.get("action") or {}
    return (action.get("behind") or action).get("callback_region") or {}


def reading(number):
    return "NONE" if number == 0 else "FEW" if number <= FEW else "SOME" if number <= SOME else "MANY"


def one_line(row):
    parts = ["%s | %s, %s" % ((row.get("process") or {}).get("name"), row.get("kind"), row.get("status")),
             " + ".join(signal["signal"] for signal in row["signals"])]
    for signal in row["signals"]:
        if signal["signal"] == "function_in_no_file":
            parts.append(str(shown(row).get("kind")))
        elif signal["signal"] == "named_function_as_callback":
            parts.append("%s!%s" % (base_name(signal.get("file")), signal.get("function")))
            parts.append("known use: %s" % ("yes" if signal.get("known_use") else "no"))
        elif signal["signal"] == "argument_is_a_saved_processor_state":
            parts.append("would resume in %s, stack in %s" % (place(signal.get("resumes_in")), signal.get("stack_in")))
    return " | ".join(parts)


def count(findings):
    header = findings[0]
    rows = [record for record in findings if record.get("record") == "finding"]
    programs = [record for record in findings if record.get("record") == "process"]
    by_program = {}

    def program(name):
        return by_program.setdefault(str(name), {"processes": 0, "rows": 0, "could": 0, "marked": 0})

    for record in programs:
        program(record.get("name"))["processes"] += 1
    by_memory, by_file, by_program_and_file, by_signal = Counter(), Counter(), Counter(), Counter()
    marked, nowhere, no_reason = [], 0, 0
    for row in rows:
        name = str((row.get("process") or {}).get("name"))
        action = row.get("action") or {}
        program(name)["rows"] += 1
        if not row.get("reason"):
            no_reason += 1
        if row.get("status") == "armed_verified" and action.get("callback"):
            regions = [action.get("callback_region") or {}, (action.get("behind") or {}).get("callback_region") or {}]
            if any(region.get("kind") == "not_listed" for region in regions):
                nowhere += 1
        if row.get("status") in ARMED and action.get("callback"):
            region = shown(row)
            program(name)["could"] += 1
            by_memory[str(region.get("kind"))] += 1
            if region.get("kind") == "file":
                by_file[str(base_name(region.get("file")))] += 1
                by_program_and_file["%s: %s" % (name, base_name(region.get("file")))] += 1
        if row.get("signals"):
            program(name)["marked"] += 1
            marked.append(row)
            by_signal.update(signal["signal"] for signal in row["signals"])
    return {"programs": len(programs), "rows": len(rows), "could": sum(p["could"] for p in by_program.values()),
            "marked": len(marked), "by_program": by_program, "by_memory": dict(by_memory), "by_file": dict(by_file),
            "by_program_and_file": dict(by_program_and_file), "by_signal": dict(by_signal),
            "verified_in_no_listed_region": nowhere, "rows_with_no_reason": no_reason,
            "sane": nowhere == 0 and no_reason == 0,
            "handle_count_complete": (header.get("handle_inventory") or {}).get("complete") is True,
            "reading": reading(len(marked)), "lines": [one_line(row) for row in marked]}


def lines(counted):
    busiest = sorted(counted["by_program"].items(), key=lambda item: (-item[1]["could"], -item[1]["rows"], item[0]))
    listed, more = counted["lines"][:LISTED], len(counted["lines"]) - LISTED
    last = "ROWS OF THIS CAPTURE WITH A SIGNAL: %d (%s)" % (counted["marked"], counted["reading"])
    return (["1. the capture",
             "   programs: %d | rows: %d | rows that could carry a signal: %d | rows with a signal: %d | handle count complete: %s"
             % (counted["programs"], counted["rows"], counted["could"], counted["marked"], counted["handle_count_complete"]),
             "   by signal: %s" % as_text(Counter(counted["by_signal"])),
             "2. what test V3 level 1 asks of a row",
             "   verified rows whose function lies in no listed region: %d | rows with no reason: %d"
             % (counted["verified_in_no_listed_region"], counted["rows_with_no_reason"]),
             "   SANE: %s" % ("yes" if counted["sane"] else "NO"),
             "3. by program: processes, rows, rows that could carry a signal, rows with a signal"]
            + ["   %s: %d, %d, %d, %d" % (name, p["processes"], p["rows"], p["could"], p["marked"]) for name, p in busiest]
            + ["4. where the functions of the rows that could carry a signal lie",
               "   by kind of memory: %s" % as_text(Counter(counted["by_memory"])),
               "   by file: %s" % as_text(Counter(counted["by_file"])),
               "   by program and file: %s" % as_text(Counter(counted["by_program_and_file"])),
               "5. the rows with a signal"]
            + ["   " + line for line in listed]
            + (["   and %d more rows with a signal, not listed" % more] if more > 0 else [])
            + [last])


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: python3 -I noise_count.py judge-findings.jsonl", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8") as stream:
            findings = [json.loads(line) for line in stream if line.strip()]
        if not findings or findings[0].get("record") != "header":
            raise ValueError("this is not a findings file (its first line is not the header)")
        counted = count(findings)
        text = lines(counted)
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError) as error:
        print("refused: %r" % (error,), file=sys.stderr)
        return 2
    print("\n".join(text))
    return 0 if counted["sane"] else 1


if __name__ == "__main__":
    sys.exit(main())
