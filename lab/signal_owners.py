#!/usr/bin/env python3
"""lab/signal_owners.py -- do the rows that carry a signal belong to the run's own test program? Lab use only.

WHY THIS EXISTS
    A signal is only useful if ordinary Windows programs do not show it. On a lab capture the test program
    shows plenty, on purpose, and it may run inside a program with an ordinary name (the first test program is
    a script inside powershell.exe). A name therefore cannot say whose a row is. The run's own list can: every
    line of it carries the process number of the test program's process that wrote it.

WHAT IT READS, AND WHAT IT PRINTS
    From the list (the run's serial log) it takes nothing but the process numbers on its "WDT-TRUTH" lines.
    From the findings it takes each row's process and whether the row carries a signal. It prints counts and
    program names. It prints no address, no handle, no state and nothing else of the list, so it can be run
    on a blind run's list by whoever keeps the blind rules.

USAGE
    python3 -I lab/signal_owners.py serial.log judge-findings.jsonl
    Exit code 0 when every row with a signal is the test program's, 1 when some are not, 2 when a file could
    not be used.
"""
import json
import sys
from collections import Counter


def listed_processes(path):
    numbers = set()
    with open(path, encoding="utf-8", errors="replace") as stream:
        for line in stream:
            at = line.find("WDT-TRUTH {")
            if at >= 0:
                try:
                    number = json.loads(line[at + len("WDT-TRUTH "):]).get("pid")
                except ValueError:
                    continue
                if isinstance(number, int):
                    numbers.add(number)
    return numbers


def owners(listed, findings):
    """One line of counts, and whether every row with a signal belongs to a process of the list."""
    rows = [r for r in findings if r.get("record") == "finding" and r.get("signals")]
    mine = [r for r in rows if (r.get("process") or {}).get("pid") in listed]
    others = Counter(str((r.get("process") or {}).get("name")) for r in rows if (r.get("process") or {}).get("pid") not in listed)
    names = Counter(str((r.get("process") or {}).get("name")) for r in mine)
    line = ("processes in the run's list: %d | rows with a signal: %d | of those, in a process of the list: %d (%s) | "
            "in any other process: %d (%s)" % (len(listed), len(rows), len(mine), json.dumps(dict(sorted(names.items()))),
                                               len(rows) - len(mine), json.dumps(dict(sorted(others.items())))))
    return line, not others


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        print("usage: signal_owners.py serial.log judge-findings.jsonl", file=sys.stderr)
        return 2
    try:
        listed = listed_processes(argv[0])
        with open(argv[1], encoding="utf-8") as stream:
            findings = [json.loads(line) for line in stream if line.strip()]
        if not listed:
            raise ValueError("the list names no process")
        line, all_mine = owners(listed, findings)
    except (OSError, ValueError, TypeError, AttributeError) as error:
        print("refused: %r" % (error,), file=sys.stderr)
        return 2
    print(line)
    print("ALL THE TEST PROGRAM'S" if all_mine else "SOME ARE NOT THE TEST PROGRAM'S")
    return 0 if all_mine else 1


if __name__ == "__main__":
    sys.exit(main())
