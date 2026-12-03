#!/usr/bin/env python3
"""lab/a6_regions.py -- where do the callbacks of verified waits lie? From findings files. Lab use only.

WHY THIS EXISTS
    The tool lists hundreds of armed waits on a clean machine. An investigator cannot read hundreds of rows.
    The row worth reading first is a wait whose callback lies outside every program file: code that no file
    on disk stands behind. That is only a useful short list if a clean machine has few such rows. This
    script counts them, so the claim rests on a number.

WHAT IT PRINTS, PER FINDINGS FILE
    - how many waits are "armed_verified" (only those show a callback);
    - those counted by where the callback lies: inside a file, in private memory, and so on;
    - the callbacks inside a file, counted by the file's name (the last part of its path, in lower case);
    - the callbacks NOT inside a file, counted by program and by kind of region;
    - from kit v5 on: how many waits were made with the older call, where the functions behind Windows'
      helper lie (by file, and outside every file by program), and how many rows are on the read-first list.

    Program names, file names, region kinds and numbers only. No address, no handle number, no object name,
    no program number, no folder path.

USAGE
    python3 -I lab/a6_regions.py FINDINGS_FILE [FINDINGS_FILE ...]
    Exit code 0 when every file was read, 2 when one is not a findings file.
"""
import json
import sys
from collections import Counter


def base_name(path):
    """The last part of a Windows or device path, in lower case. None stays "(no name)"."""
    if not path:
        return "(no name)"
    return str(path).replace("/", "\\").rstrip("\\").split("\\")[-1].lower()


def regions(findings):
    """The counts for one findings file, as one dictionary."""
    verified = [record for record in findings
                if record.get("record") == "finding" and record.get("status") == "armed_verified"]
    by_kind, by_file, outside_files = Counter(), Counter(), Counter()
    behind_by_file, behind_outside = Counter(), Counter()
    for row in verified:
        region = (row.get("action") or {}).get("callback_region") or {}
        kind = str(region.get("kind"))
        by_kind[kind] += 1
        if kind == "file":
            by_file[base_name(region.get("file"))] += 1
        else:
            outside_files[(base_name((row.get("process") or {}).get("name")), kind)] += 1
        # The function behind Windows' helper, where the tool shows one (waits made with the older call).
        behind = ((row.get("action") or {}).get("behind") or {}).get("callback_region")
        if behind and behind.get("kind") == "file":
            behind_by_file[base_name(behind.get("file"))] += 1
        elif behind:
            behind_outside[(base_name((row.get("process") or {}).get("name")), str(behind.get("kind")))] += 1
    header = findings[0]
    return {"build": (header.get("build") or {}).get("nt_build_lab"), "verified": len(verified),
            "by_kind": by_kind, "by_file": by_file, "outside_files": outside_files,
            "behind_by_file": behind_by_file, "behind_outside": behind_outside,
            "behind_count": (header.get("behind_helper") or {}).get("older_wait_call"),
            "read_first": (header.get("read_first") or {}).get("count")}


def lines(name, counted):
    """The same counts as text. Sorted by count, then by name, so equal input prints equal text."""
    def ordered(counter):
        return sorted(counter.items(), key=lambda item: (-item[1], str(item[0])))
    out = ["== %s | Windows build %s" % (name, counted["build"]),
           "verified waits: %d" % counted["verified"],
           "by where the callback lies: " + json.dumps(dict(ordered(counted["by_kind"])))]
    out.append("callbacks inside a file, by file:")
    out += ["  %5d  %s" % (count, file_name) for file_name, count in ordered(counted["by_file"])]
    out.append("callbacks NOT inside a file, by program: %d" % sum(counted["outside_files"].values()))
    out += ["  %5d  program %s | %s" % (count, program, kind) for (program, kind), count in ordered(counted["outside_files"])]
    if counted["behind_count"] is not None:               # a findings file of kit v5 or later
        out.append("waits made with the older call (the function behind Windows' helper is shown): %d" % counted["behind_count"])
        out.append("functions behind the helper inside a file, by file:")
        out += ["  %5d  %s" % (count, file_name) for file_name, count in ordered(counted["behind_by_file"])]
        out.append("functions behind the helper NOT inside a file, by program: %d" % sum(counted["behind_outside"].values()))
        out += ["  %5d  program %s | %s" % (count, program, kind) for (program, kind), count in ordered(counted["behind_outside"])]
        out.append("rows on the read-first list: %s" % counted["read_first"])
    return out


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("usage: python3 -I lab/a6_regions.py FINDINGS_FILE [FINDINGS_FILE ...]", file=sys.stderr)
        return 2
    for path in argv:
        try:
            with open(path, encoding="utf-8") as stream:
                findings = [json.loads(line) for line in stream if line.strip()]
        except (OSError, ValueError) as error:
            print("refused: %s" % error, file=sys.stderr)
            return 2
        if not findings or findings[0].get("record") != "header":
            print("refused: %s is not a findings file (its first line is not the header)" % path, file=sys.stderr)
            return 2
        # The name printed for a file is its folder's name: runs/a1-1-v4/judge-findings.jsonl -> a1-1-v4.
        parts = path.replace("\\", "/").rstrip("/").split("/")
        print("\n".join(lines(parts[-2] if len(parts) > 1 else parts[-1], regions(findings))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
