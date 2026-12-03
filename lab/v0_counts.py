#!/usr/bin/env python3
"""lab/v0_counts.py -- the counts a blind run's operator posts, from one findings file. Lab use only.

WHY THIS EXISTS
    In a blind run the operator must decide one thing before the answer key is opened: was the handle count
    complete? If it was not, the run is void (design/VALIDATION.md, rule 8). That decision should not hang
    on a command typed by hand, so this script prints it as one plain line:

        handle count complete: True

    The other lines are the counts the lab order asks for. They hold names of statuses and reasons, and
    numbers. Nothing here is read from memory: no address, no program name, no object name.

    It needs no answer key and reads none.

USAGE
    python3 -I lab/v0_counts.py FINDINGS_FILE
    Exit code 0 when the file was read, 2 when it is not a findings file.
"""
import json
import sys
from collections import Counter


def counts(findings):
    """The counts, as one dictionary. `findings` is the list of records of a findings file, header first."""
    header = findings[0]
    rows = [record for record in findings if record.get("record") == "finding"]
    programs = [record for record in findings if record.get("record") == "process"]
    inventory = header.get("handle_inventory") or {}
    layout = header.get("layout") or {}
    return {
        "layout_evidence": layout.get("evidence"),
        "callback_position": (layout.get("callback") or {}).get("position"),
        # Only the value True counts. A missing or odd value is "not complete": a run is never saved from
        # being void by a field that could not be read.
        "handle_count_complete": inventory.get("complete") is True,
        "handle_inventory": inventory,
        "capture_gaps": header.get("capture_gaps"),
        "waiters_with_no_program": header.get("waiters_with_no_program"),
        "rows_by_status": dict(Counter(row["status"] for row in rows)),
        "rows_by_reason": dict(Counter(row["reason"] for row in rows)),
        "programs_by_statement": dict(Counter(program["statement"] for program in programs)),
    }


def lines(counted):
    """The same counts as the lines the operator posts. Keys are sorted, so equal input prints equal text."""
    def as_text(value):
        return json.dumps(value, sort_keys=True)
    return [
        "layout: evidence %s | callback position %s" % (counted["layout_evidence"], counted["callback_position"]),
        "handle count complete: %s" % counted["handle_count_complete"],
        "handle_inventory: " + as_text(counted["handle_inventory"]),
        "capture_gaps: " + as_text(counted["capture_gaps"]),
        "waiters_with_no_program: " + as_text(counted["waiters_with_no_program"]),
        "rows by status: " + as_text(counted["rows_by_status"]),
        "rows by reason: " + as_text(counted["rows_by_reason"]),
        "programs by statement: " + as_text(counted["programs_by_statement"]),
    ]


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: python3 -I lab/v0_counts.py FINDINGS_FILE", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8") as stream:
            findings = [json.loads(line) for line in stream if line.strip()]
    except (OSError, ValueError) as error:
        print("refused: %s" % error, file=sys.stderr)
        return 2
    if not findings or findings[0].get("record") != "header":
        print("refused: this is not a findings file (its first line is not the header)", file=sys.stderr)
        return 2
    print("\n".join(lines(counts(findings))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
