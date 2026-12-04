#!/usr/bin/env python3
"""lab/same_facts.py -- did a newer reader read the same facts as an earlier one, apart from what it adds?
Lab use only.

WHY THIS EXISTS
    Each new kit's reader writes everything the kit before it wrote, and some lines of new kinds. The blind
    runs were made with earlier readers, so "everything else is unchanged" has to be checked on real captures
    each time. Orders a8 and a13 each had a script of their own for this; this one takes the names of the new
    things as arguments, so that the next kit needs no new script.

WHAT COUNTS AS THE SAME
    --only-new K1,K2   kinds of line only the new reader writes. They are left out of the new file. The old
                       file must hold none of them.
    --may-grow K1,K2   kinds of which the new reader may write more. They are left out of both files for the
                       comparison below, and every such line of the old file must still be in the new one.
    --changed K1,K2    kinds of line both fact streams hold and the new one writes differently on purpose. They
                       are left out of both files, and only counted.
    --new-meta F1,F2   fields of the first line that only the new reader writes. The reader's version always
                       may differ.
    Then every remaining line of the new file must equal the line at the same place in the old file, with
    the last line's counts of the kinds left out set aside. No line may be missing or added.

USAGE
    python3 -I lab/same_facts.py OLD_FACTS NEW_FACTS [--only-new ...] [--may-grow ...] [--changed ...] [--new-meta ...]
    Exit code 0 when they are the same, 1 when they differ, 2 when a file could not be used.
"""
import argparse
import json
import sys
from collections import Counter


def load(path):
    with open(path, encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def kinds(text):
    return tuple(part for part in (text or "").split(",") if part)


def compare(old, new, only_new=(), may_grow=(), new_meta=(), changed=()):
    """(verdict, lines to print): verdict True (same), False (different) or None (the files cannot be compared)."""
    counts = Counter(record.get("kind") for record in new)
    out = ["lines: old %d, new %d" % (len(old), len(new))]
    if only_new:
        out.append("of kinds only the new reader writes: " + ", ".join("%s %d" % (kind, counts.get(kind, 0)) for kind in only_new))
    already = sorted({record.get("kind") for record in old} & set(only_new))
    if already:
        out.append("REFUSED: the old file already holds lines of kind " + ", ".join(already))
        return None, out
    lost = 0
    for kind in may_grow:
        key = lambda record: json.dumps(record, sort_keys=True)
        was = {key(r) for r in old if r.get("kind") == kind}
        now = {key(r) for r in new if r.get("kind") == kind}
        lost += len(was - now)
        out.append("kind %r: old %d, new %d; old lines no longer there: %d" % (kind, len(was), len(now), len(was - now)))
    old_counts = Counter(record.get("kind") for record in old)
    for kind in changed:
        out.append("kind %r, written differently on purpose and not compared: old %d, new %d"
                   % (kind, old_counts.get(kind, 0), counts.get(kind, 0)))
    aside = set(only_new) | set(may_grow) | set(changed)
    kept_old = [r for r in old if r.get("kind") not in aside]
    kept_new = [r for r in new if r.get("kind") not in aside]
    if len(kept_old) != len(kept_new):
        out.append("DIFFERENT: apart from the kinds set aside the new file has %d lines, the old one %d" % (len(kept_new), len(kept_old)))
        return False, out
    skip = set(new_meta) | {"reader"}
    differing = Counter()
    for before, after in zip(kept_old, kept_new):
        if before.get("kind") == "meta" and after.get("kind") == "meta":
            before = {k: v for k, v in before.items() if k not in skip}
            after = {k: v for k, v in after.items() if k not in skip}
        if before.get("kind") == "end" and after.get("kind") == "end":
            strip = lambda record: dict(record, records={k: n for k, n in (record.get("records") or {}).items() if k not in aside})
            before, after = strip(before), strip(after)
        if before != after:
            differing[str(before.get("kind"))] += 1
    if differing or lost:
        out.append("DIFFERENT: lines that differ, by kind: " + json.dumps(dict(sorted(differing.items())))
                   + ("; old lines of a kind that may grow are gone: %d" % lost if lost else ""))
        return False, out
    out.append("SAME: every other line is what the earlier reader wrote")
    return True, out


def main(argv=None):
    parser = argparse.ArgumentParser(description="Did a newer reader read the same facts, apart from what it adds?")
    parser.add_argument("old")
    parser.add_argument("new")
    parser.add_argument("--only-new", default="")
    parser.add_argument("--may-grow", default="")
    parser.add_argument("--changed", default="")
    parser.add_argument("--new-meta", default="")
    args = parser.parse_args(argv)
    try:
        old, new = load(args.old), load(args.new)
    except (OSError, ValueError) as error:
        print("refused: %r" % (error,), file=sys.stderr)
        return 2
    verdict, lines = compare(old, new, kinds(args.only_new), kinds(args.may_grow), kinds(args.new_meta), kinds(args.changed))
    print("\n".join(lines))
    return 2 if verdict is None else 0 if verdict else 1


if __name__ == "__main__":
    sys.exit(main())
