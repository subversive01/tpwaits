#!/usr/bin/env python3
"""lab/findings_same.py -- are the findings of one capture the same under both readers, apart from the named
differences? Lab use only.

WHY THIS EXISTS
    Lab round L4 (design/OWN-READER.md, slice S8) runs the tool through the command twice on each kept
    capture: once with the Volatility plugin's facts and once with the own reader's. lab/own_vs_plugin.py
    compares the two facts files. This script compares what the judge made of them: the two findings files.
    They must be the same, line for line and in the same order, apart from two named differences. Each is a
    rule with a name, applied the same way every time, and printed with its count. Nothing else is set
    aside.

THE RULES
    F1  The own reader's findings say on their first line that the reader has one handle walk: the key
        HANDLE_WALK_KEY with exactly HANDLE_WALK_TEXT. It is taken off the first line wherever it is. The
        plugin's findings must not have it, and the own reader's must: either is said as a fault, and a
        fault makes the verdict DIFFERENT. A value other than the fixed text is refused when the file is
        loaded (suspicious_check.load), like any other shape the tool does not write: exit code 2.
    F2  The plugin's handle_inventory holds the counts of Volatility's second handle walk; the own reader's
        holds the counts of a reader with no second walk. The keys rule N6 of lab/own_vs_plugin.py takes off
        the facts (every key that begins with its CROSSCHECK_PREFIX) are taken off handle_inventory in both
        files. Only those counts are set aside. The plugin works out "complete" with two of them
        (crosscheck_volatility_only and crosscheck_differs, tpwaits/collect.py), and "capture_gaps" says so
        when the count is not complete. If the files then still differ in handle_inventory's "complete" or
        in "capture_gaps", that is a difference like any other, and a line says whether the second walk's
        counts explain it, naming those of them that are not 0 in the plugin's file. They explain it when
        all of these hold: one of those two is not 0 (no other count of the second walk changes
        "complete"); the plugin's "complete" is false and the own reader's is true; the plugin's own counts
        without them give true (the rule N6 uses); and the plugin's capture_gaps is the own reader's with
        one entry more, the tool's HANDLE_COUNT_GAP, which the own reader's does not have.
        The own reader has no second walk, so it writes 0 for each of its counts but crosscheck_unavailable.
        Any other that is not 0 is said as a fault, as rule N6 does with the facts, and makes the verdict
        DIFFERENT: set aside on both sides, it would otherwise go unseen. So is an own reader's
        handle_inventory that does not hold the keys as the reader writes them: all of SECOND_WALK_KEYS and
        no other of that form once one handle table was read, and none of them when no table was read.

WHAT IT PRINTS (forms and counts; never a value from either file)
    The output goes back from the lab as text, so it holds counts and names from fixed lists only: a header
    key or a row's field is named when it is on suspicious_check's copy of the tool's own keys, and counted
    otherwise; a key of the second walk is named when it is one of the keys the tool writes. First the size
    of each file, then one line per rule. When the files are not the same: the header keys that differ, how
    many program lines differ, how many rows are only in one file, how many rows differ and in how many of
    them each field differs, whether the lines are the same ones in the same order (by kind and id), and how
    many lines differ at the same place. Last line: SAME or DIFFERENT.

USAGE
    python3 -I lab/findings_same.py PLUGIN_FINDINGS OWN_FINDINGS
    Exit code 0 SAME, 1 DIFFERENT, 2 when a file could not be read or is not a findings file in the tool's
    shape (suspicious_check.load), or when the check itself failed. Each is said in one line.
"""
import argparse
import os
import sys
from collections import Counter

# A lab script runs alone, with python3 -I from the repo root, and -I leaves the script's own folder off the
# import path. The lab scripts this one stands on are put back on it here, as the tests do.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from facts_survey import COMPLETE_KEYS, CROSSCHECK_CHECKS                              # noqa: E402
from own_vs_plugin import CROSSCHECK_PREFIX, CROSSCHECK_UNAVAILABLE                    # noqa: E402
# One strict loader for findings files, and one way of telling values and keys apart: suspicious_check's.
from suspicious_check import (HEADER_KEYS, PROGRAM_LINE, ROW, ROW_KEYS, NoFirstLine,  # noqa: E402
                              NotTheToolsShape, load, _keys_named, _shown, _written)
# The key and the one text of rule F1. tpwaits/report.py writes the key and tpwaits/source.py owns the text;
# suspicious_check holds the lab's one copy (its loader checks the text), and tests/test_suspicious_check.py
# ties that copy to both (test_the_lab_copies_are_the_key_report_writes_and_the_text_source_owns).
from suspicious_check import HANDLE_WALK_KEY, HANDLE_WALK_TEXT                         # noqa: E402

INVENTORY = "handle_inventory"
COMPLETE = "complete"
GAPS = "capture_gaps"
# The keys of the second walk that the tool writes (tpwaits/handletable.py, inventory()), built from the
# names lab/facts_survey.py and lab/own_vs_plugin.py already hold. Only these are ever printed by name.
# The ones that count a disagreement of the two walks come first; then the count of entries both walks agree
# on, and the count of programs with no second walk.
DISAGREEMENT_KEYS = tuple(CROSSCHECK_PREFIX + check for check in CROSSCHECK_CHECKS)
SECOND_WALK_KEYS = DISAGREEMENT_KEYS + (CROSSCHECK_PREFIX + "agree", CROSSCHECK_UNAVAILABLE)
# The two of them that make "complete" false (tpwaits/collect.py, step 1). A slot not yielded, or yielded with
# no type, is counted but leaves "complete" as it is.
INCOMPLETE_KEYS = (CROSSCHECK_PREFIX + "volatility_only", CROSSCHECK_PREFIX + "differs")
# handle_inventory's count of handle tables read. The second walk's keys are added table by table
# (tpwaits/collect.py, step 1), so a reader that read no table writes none of them.
TABLES_READ = "tables_read"
# What capture_gaps says when the handle count is not complete. tpwaits/report.py owns the text
# (_capture_gaps); a test ties this copy to it.
HANDLE_COUNT_GAP = "the handle count is not complete (see handle_inventory)"


def _value(record, key):
    """The value of `key` as it is written, or None when the record does not have it."""
    return _written(record[key]) if key in record else None


def _without_second_walk(header):
    """(header, keys taken off): the first line with every key of the second walk taken off its
    handle_inventory. A handle_inventory that is not an object is left as it is, for the comparison."""
    inventory = header.get(INVENTORY)
    if not isinstance(inventory, dict):
        return header, 0
    kept = {key: value for key, value in inventory.items() if not key.startswith(CROSSCHECK_PREFIX)}
    return dict(header, **{INVENTORY: kept}), len(inventory) - len(kept)


def _with_the_handle_gap(longer, shorter):
    """True when the list `longer` is the list `shorter` with HANDLE_COUNT_GAP put in somewhere, as written,
    and `shorter` does not have it: a count that is complete has no such gap."""
    if not (isinstance(longer, list) and isinstance(shorter, list)) or HANDLE_COUNT_GAP in shorter:
        return False
    if HANDLE_COUNT_GAP not in longer:
        return False
    place = longer.index(HANDLE_COUNT_GAP)
    return [_written(item) for item in longer[:place] + longer[place + 1:]] == [_written(item) for item in shorter]


def _own_keys_fault(inventory):
    """The line that says the own reader's handle_inventory does not hold the second walk's keys as the reader
    writes them, or None when it does. The reader writes all of SECOND_WALK_KEYS once it has read one handle
    table (tpwaits/handletable.py, inventory(), gives every table all of them) and none when it read no table.
    Keys of that form that are not the tool's are counted, never named: such a key could be anything."""
    held = [key for key in inventory if key.startswith(CROSSCHECK_PREFIX)]
    known = sum(1 for key in held if key in SECOND_WALK_KEYS)
    others = len(held) - known
    read_a_table = bool(inventory.get(TABLES_READ))
    if not others and known == (len(SECOND_WALK_KEYS) if read_a_table else 0):
        return None
    return ("rule F2: not as the readers write it: the own reader's %s holds %d of the second walk's %d keys and "
            "%d %s of that form; a reader that read %s"
            % (INVENTORY, known, len(SECOND_WALK_KEYS), others, "other" if others == 1 else "others",
               "a handle table holds all of them and no other" if read_a_table else "no handle table holds none"))


def rule_f1(plugin, own):
    """(plugin, own, lines, faults): both first lines without HANDLE_WALK_KEY, the rule's lines, and how many
    faults it found (the plugin's file with the key, the own reader's without it). The key is taken off
    wherever it is, so that the fault is said once, here, and the verdict rests on the fault count."""
    in_plugin, in_own = HANDLE_WALK_KEY in plugin[0], HANDLE_WALK_KEY in own[0]

    def without(records):
        return [{key: value for key, value in records[0].items() if key != HANDLE_WALK_KEY}] + records[1:]
    lines = ["rule F1: %s with its fixed text on the first line: plugin %s, own %s; taken off where it is"
             % (HANDLE_WALK_KEY, "yes" if in_plugin else "no", "yes" if in_own else "no")]
    if in_plugin:
        lines.append("rule F1: not as the readers write it: the plugin's first line has %s" % HANDLE_WALK_KEY)
    if not in_own:
        lines.append("rule F1: not as the readers write it: the own reader's first line has no %s" % HANDLE_WALK_KEY)
    return without(plugin), without(own), lines, int(in_plugin) + int(not in_own)


def rule_f2(plugin, own):
    """(plugin, own, lines, faults): both first lines without the second walk's counts, the rule's lines and
    how many faults it found. The lines: the count taken off each; the own reader's counts of a second walk
    that are not 0, when there are any (each a fault); the own reader's keys of a second walk, when they are
    not the ones the reader writes (one fault); and, when "complete" or capture_gaps still differ,
    which, and whether the second walk's counts explain it (see THE RULES)."""
    plugin_header, in_plugin = _without_second_walk(plugin[0])
    own_header, in_own = _without_second_walk(own[0])
    lines = ["rule F2: the second handle walk's counts taken off %s: plugin %d, own %d"
             % (INVENTORY, in_plugin, in_own)]
    before, after = plugin[0].get(INVENTORY), own[0].get(INVENTORY)
    # Counted, not named: a key of this form that is not the tool's could be anything.
    faults = sum(1 for key, value in after.items() if key.startswith(CROSSCHECK_PREFIX)
                 and key != CROSSCHECK_UNAVAILABLE and _written(value) != _written(0)) if isinstance(after, dict) else 0
    if faults:
        lines.append("rule F2: not as the readers write it: the own reader's %s has %d %s of a second walk "
                     "that %s not 0" % (INVENTORY, faults, "count" if faults == 1 else "counts",
                                        "is" if faults == 1 else "are"))
    odd_keys = _own_keys_fault(after) if isinstance(after, dict) else None
    if odd_keys:
        lines.append(odd_keys)
        faults += 1
    still = []
    if isinstance(before, dict) and isinstance(after, dict) and _value(before, COMPLETE) != _value(after, COMPLETE):
        still.append("%s.%s" % (INVENTORY, COMPLETE))
    if _value(plugin[0], GAPS) != _value(own[0], GAPS):
        still.append(GAPS)
    if still:
        not_zero = [key for key, value in before.items() if key.startswith(CROSSCHECK_PREFIX)
                    and _written(value) != _written(0)] if isinstance(before, dict) else []
        # The plugin's rule for "complete", without the second walk's two keys: what rule N6 works out.
        alone = isinstance(before, dict) and not any(before.get(key) for key in COMPLETE_KEYS)
        # Only these two of the second walk's counts make "complete" false.
        disagreed = any(key in INCOMPLETE_KEYS for key in not_zero)
        explained = (disagreed and alone and isinstance(after, dict) and before.get(COMPLETE) is False
                     and after.get(COMPLETE) is True and _with_the_handle_gap(plugin[0].get(GAPS), own[0].get(GAPS)))
        lines += ["rule F2 sets aside the counts only: the files still differ in " + ", ".join(still),
                  "rule F2: the second walk's counts %s; not 0 in the plugin's file: %s"
                  % ("explain it" if explained else "do not explain it",
                     _keys_named(not_zero, SECOND_WALK_KEYS) or "none")]
    return [plugin_header] + plugin[1:], [own_header] + own[1:], lines, faults


def _rows(records):
    return {record["id"]: record for record in records if record["record"] == ROW}


def what_differs(plugin, own):
    """The lines that say what differs, by count and by the tool's own names only."""
    # _value() gives None for a key a line does not have and a text for any it has, so a key on one side
    # only differs too.
    header_keys = [key for key in set(plugin[0]) | set(own[0]) if _value(plugin[0], key) != _value(own[0], key)]
    programs = [[_written(r) for r in records if r["record"] == PROGRAM_LINE] for records in (plugin, own)]
    program_lines = sum(1 for a, b in zip(*programs) if a != b) + abs(len(programs[0]) - len(programs[1]))
    plugin_rows, own_rows = _rows(plugin), _rows(own)
    differ, fields = 0, Counter()
    for row_id in plugin_rows.keys() & own_rows.keys():
        before, after = plugin_rows[row_id], own_rows[row_id]
        parts = {part for part in set(before) | set(after) if _value(before, part) != _value(after, part)}
        if parts:
            differ += 1
            fields.update(part if part in ROW_KEYS else "?" for part in parts)  # a part not the tool's: not named
    in_order = [(r["record"], r.get("id")) for r in plugin] == [(r["record"], r.get("id")) for r in own]
    lines_written = [[_written(r) for r in records] for records in (plugin, own)]
    at_same_place = sum(1 for a, b in zip(*lines_written) if a != b) + abs(len(plugin) - len(own))
    return ["header keys that differ: %s" % (_keys_named(header_keys, HEADER_KEYS) or "none"),
            "program lines that differ: %d" % program_lines,
            "rows only in the plugin's file: %d | only in the own reader's: %d"
            % (len(plugin_rows.keys() - own_rows.keys()), len(own_rows.keys() - plugin_rows.keys())),
            "rows that differ: %d; by field: %s"
            % (differ, ", ".join("%s %d" % item for item in sorted(fields.items())) or "none"),
            "the same lines in the same order, by kind and id: %s" % ("yes" if in_order else "no"),
            "lines that differ at the same place: %d" % at_same_place]


def compare_findings(plugin, own):
    """(same?, lines to print) for the plugin's findings and the own reader's, both from load(). The records
    given are not changed. Same means: no fault of rule F1, and every line the same as written, in the same
    order, once rules F1 and F2 are applied, and no fault of rule F2."""
    lines = ["plugin's findings: %d lines, %d rows | own reader's findings: %d lines, %d rows"
             % (len(plugin), len(_rows(plugin)), len(own), len(_rows(own)))]
    plugin, own, said, faults = rule_f1(plugin, own)
    lines += said
    plugin, own, said, more = rule_f2(plugin, own)
    lines += said
    faults += more
    same = not faults and [_written(r) for r in plugin] == [_written(r) for r in own]
    if not same:
        lines += what_differs(plugin, own)
    return same, lines + ["SAME" if same else "DIFFERENT"]


def main(argv=None):
    parser = argparse.ArgumentParser(description="The findings of one capture under both readers: the same, "
                                                 "apart from the named differences F1 and F2?")
    parser.add_argument("plugin", help="the findings made from the plugin's facts")
    parser.add_argument("own", help="the findings made from the own reader's facts")
    args = parser.parse_args(argv)
    loaded = []
    for path in (args.plugin, args.own):
        try:
            loaded.append(load(path))
            continue
        except OSError as error:
            reason = error.strerror or type(error).__name__            # the system's own words, never the file's
        except ValueError as error:                                    # the loader's refusals; a path with a NUL
            reason = str(error) if isinstance(error, (NoFirstLine, NotTheToolsShape)) else "the path cannot be used"
        except (MemoryError, RecursionError):
            reason = "it is too large or too deep to read"
        print("could not read %s: %s" % (_shown(path), reason), file=sys.stderr)
        return 2
    try:
        same, lines = compare_findings(*loaded)
    except Exception:
        # A fault of this script's own, or a shape nobody foresaw. Said in fixed words, with nothing of the
        # report printed: a traceback would end with exit code 1, which means "they differ".
        print("could not check: a file is not in a shape this script foresaw", file=sys.stderr)
        return 2
    print("\n".join(lines))
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main())
