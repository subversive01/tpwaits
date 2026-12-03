#!/usr/bin/env python3
"""lab/a8_same_facts.py -- did a new reader read the same facts as an earlier one? Lab use only.

WHY THIS EXISTS
    Kit v5's reader does one thing more than kit v4's: it keeps a little memory at the place each record's
    context points at (lines of kind "behind"). Everything else it writes must be what the earlier reader
    wrote, line for line, because the blind runs were made with the earlier reader. This script checks
    that on a capture both have read.

WHAT COUNTS AS THE SAME
    Take the new facts file. Leave out the lines of kind "behind". Then every line must equal the line at
    the same place in the old file, except:
      - the first line's "reader" field (the tool's version number), and
      - the last line's count of "behind" lines.
    Nothing else may differ, and no line may be missing or added.

USAGE
    python3 -I lab/a8_same_facts.py OLD_FACTS NEW_FACTS
    Exit code 0 when they are the same, 1 when they differ, 2 when a file could not be read.
"""
import json
import sys
from collections import Counter

EXTRA = "behind"


def load(path):
    with open(path, encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def compare(old, new):
    """Returns (same, lines): the verdict and what to print."""
    extra = [record for record in new if record.get("kind") == EXTRA]
    kept = [record for record in new if record.get("kind") != EXTRA]
    out = ["lines: old %d, new %d, of which %d are of kind %r" % (len(old), len(new), len(extra), EXTRA)]
    differing = Counter()
    if len(old) != len(kept):
        out.append("DIFFERENT: without the %r lines the new file has %d lines, the old one %d"
                   % (EXTRA, len(kept), len(old)))
        return False, out
    for before, after in zip(old, kept):
        if before.get("kind") == "meta" and after.get("kind") == "meta":
            before, after = dict(before, reader=None), dict(after, reader=None)
        if before.get("kind") == "end" and after.get("kind") == "end":
            counts = dict(after.get("records") or {})
            counts.pop(EXTRA, None)
            after = dict(after, records=counts)
        if before != after:
            differing[str(before.get("kind"))] += 1
    if differing:
        out.append("DIFFERENT: lines that differ, by kind: " + json.dumps(dict(sorted(differing.items()))))
        return False, out
    out.append("SAME: every other line is what the earlier reader wrote")
    return True, out


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        print("usage: python3 -I lab/a8_same_facts.py OLD_FACTS NEW_FACTS", file=sys.stderr)
        return 2
    try:
        old, new = load(argv[0]), load(argv[1])
    except (OSError, ValueError) as error:
        print("refused: %s" % error, file=sys.stderr)
        return 2
    same, out = compare(old, new)
    print("\n".join(out))
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main())
