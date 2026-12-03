#!/usr/bin/env python3
"""lab/a2_look.py -- who is behind the rows of chosen reasons, from one findings file. Lab use only.

WHY THIS EXISTS
    The blind runs on Windows Server 2025 (order a1) showed counts that Windows Server 2022 does not have:
    27 rows "packet_handle_held_by_another_program", 38 rows "no_program_record", and a few more. The
    counts say how many. They do not say which programs. This script says which, so the user guide can
    tell an ordinary Windows habit from something worth a look.

WHAT IT PRINTS
    For each chosen reason: how many rows, and those rows counted by
        (the program the row belongs to, the kind of object waited on, the programs holding the packet handle).
    And one line with the Windows identity the capture gave (the kernel's and ntdll.dll's symbol-file
    identity), which a known-layout file for this build needs.

    Only program names, object type names, reason names and numbers. No address, no handle number, no
    object name, no process number. Program names are run through the report's own text cleaning already.

    It reads a findings file only. It needs no answer key and reads none.

USAGE
    python3 -I lab/a2_look.py FINDINGS_FILE [REASON ...]
    With no REASON, the reasons in DEFAULT_REASONS below are shown.
    Exit code 0 when the file was read, 2 when it is not a findings file.
"""
import json
import sys
from collections import Counter

# The reasons order a2 asks about. Each is a kind of row that a clean machine has, in numbers that differ
# between Windows Server 2022 and Windows Server 2025.
DEFAULT_REASONS = (
    "packet_handle_held_by_another_program",
    "no_program_record",
    "target_has_no_handle_record",
    "no_program_record_kernel_owner",
    "packet_handle_held_by_kernel_program",
    "program_32bit_not_supported",
)


def look(findings, reasons=DEFAULT_REASONS):
    """The counts, as one dictionary. `findings` is the list of records of a findings file, header first."""
    header = findings[0]
    # Program number -> program name, from the file's own program records. Used only to turn the numbers
    # in "packet_handle_held_by" into names; the numbers themselves are never printed.
    names = {record["pid"]: record.get("name") for record in findings if record.get("record") == "process"}
    rows = [record for record in findings if record.get("record") == "finding"]

    by_reason = {}
    for reason in reasons:
        groups = Counter()
        chosen = [row for row in rows if row.get("reason") == reason]
        for row in chosen:
            holders = (row.get("evidence") or {}).get("packet_handle_held_by") or []
            # A holder with no program record in the file is shown as "(no program record)", not dropped.
            held_by = "+".join(sorted({str(names.get(pid) or "(no program record)") for pid in holders})) or "-"
            groups[(str((row.get("process") or {}).get("name")), str((row.get("trigger") or {}).get("type")),
                    held_by)] += 1
        by_reason[reason] = {"rows": len(chosen), "groups": groups}
    return {"identity": (header.get("layout") or {}).get("identity"),
            "build": header.get("build"), "by_reason": by_reason}


def lines(looked):
    """The same counts as text. Groups are sorted by count, then by name, so equal input prints equal text."""
    out = ["identity: " + json.dumps(looked["identity"], sort_keys=True),
           "build: " + json.dumps(looked["build"], sort_keys=True)]
    for reason, found in looked["by_reason"].items():
        out.append("%s: %d rows" % (reason, found["rows"]))
        for (program, waited_on, held_by), count in sorted(found["groups"].items(), key=lambda item: (-item[1], item[0])):
            out.append("  %4d  program %s | waits on %s | packet handle held by %s" % (count, program, waited_on, held_by))
    return out


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("usage: python3 -I lab/a2_look.py FINDINGS_FILE [REASON ...]", file=sys.stderr)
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
    print("\n".join(lines(look(findings, tuple(argv[1:]) or DEFAULT_REASONS))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
