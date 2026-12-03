#!/usr/bin/env python3
"""lab/v7_grade.py -- grade a capture taken from inside a RUNNING machine (test V7). Lab use only: it
needs the answer key.

WHY THIS IS NOT THE BLIND-RUN GRADE
    While a running machine is captured, its memory keeps changing. A page read early and a page read late
    do not belong to the same moment, so some records will not agree with each other and some will be
    missing. Test V7 does not ask that every armed wait comes out verified. It asks that the tool is
    never WRONG about one:

    line 1  No idle wait is reported armed, verified or unverified; rules 6 and 7 find nothing.
            (The same rules as a blind run: lab/score_rules.py, used here unchanged.) One part of rule 6
            is counted and not failed, see below.
    line 2  No armed wait is reported "not_armed".
    line 3  No armed wait is reported "armed_verified" with the wrong callback, context or target, or
            verified more than once.

    An armed wait that comes out "armed_unverified", "unknown", or with no row at all does NOT fail the
    run. That is the tool saying less, not saying something false. Each kind is counted and printed, so
    the report can say how much less.

    THE ONE PART OF RULE 6 THAT IS NOT A FAIL HERE
    Rule 6 has a part for "a kernel waiter with no packet behind it" on a completion port the test
    program uses. On a paused capture that never happens, so a blind run fails on it. On a running
    capture it can: the page that holds the packet was missed, while the object's wait list still shows
    the waiter. The tool then reports "a waiter with no packet", which is true. Those lines are listed
    under "waiters_with_no_packet" and do not fail the run.

    A row is tied to a wait of the answer key the way the frozen scorer ties it: by the program and the
    address of the program's record, which the tool reads from the kernel's packet.

USAGE
    python3 -I lab/v7_grade.py --edges EDGES --truth ANSWER_KEY --out RESULT
    Exit code 0 on PASS, 1 on FAIL.

    The script needs two files of the kit: lab/score_rules.py and extractor/wdt_core.py. Kept inside a
    kit's lab/ folder it finds them by itself. Kept anywhere else, name the kit's folder:
        TPWAITS_KIT=/path/to/kit python3 -I /somewhere/v7_grade.py --edges ... --truth ... --out ...
"""
import argparse
import json
import os
import sys
from collections import Counter, defaultdict

KIT = os.environ.get("TPWAITS_KIT") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(KIT, "extractor"))
sys.path.insert(0, os.path.join(KIT, "lab"))
import wdt_core as frozen     # noqa: E402  the frozen research tool; never edited
import score_rules            # noqa: E402  the blind-run grade: the frozen scorer plus rules 5, 6 and 7

# What the tool said about one armed wait of the answer key, from best to worst.
SAID = ("verified_and_right", "armed_unverified", "unknown", "no_row", "verified_but_wrong", "not_armed")
# How lab/score_rules.py words the part of rule 6 described above. A test pins the words in both places.
NO_PACKET = "no packet behind it"


def said_about(wait, rows):
    """One of SAID, and a reason in words when it is one of the two that fail the run."""
    verified = [row for row in rows if row["status"] == "armed_verified"]
    if len(verified) > 1:
        return "verified_but_wrong", "reported verified %d times" % len(verified)
    if verified:
        row, wrong = verified[0], []
        if frozen.unhx(row["callback"]) != frozen.unhx(wait["callback"]):
            wrong.append("callback differs")
        if frozen.unhx(row["context"]) != frozen.unhx(wait["context"]):
            wrong.append("context differs")
        if frozen.unhx(wait["arm_handle"]) not in {frozen.unhx(h) for h in row.get("target_handles") or []}:
            wrong.append("target is not the event the wait was armed on")
        return ("verified_but_wrong", ", ".join(wrong)) if wrong else ("verified_and_right", None)
    statuses = {row["status"] for row in rows}
    if "armed_unverified" in statuses:
        return "armed_unverified", None
    # A definite "not armed" about a wait that is armed is the error this test exists to catch. It counts
    # even when another row for the same record says "unknown".
    if "not_armed" in statuses:
        return "not_armed", "reported not armed"
    return ("unknown", None) if "unknown" in statuses else ("no_row", None)


def grade(records, truth):
    """The three lines of test V7. Returns the result as one dictionary."""
    _, _, waits = truth
    blind = score_rules.grade(records, truth)                 # the frozen scorer plus rules 5, 6 and 7
    scorer = blind["frozen_scorer"]

    by_record = defaultdict(list)                             # (program, record address) -> the tool's rows
    for row in records:
        if row.get("kind") == "edge" and row.get("tp_wait"):
            by_record[(row["pid"], frozen.unhx(row["tp_wait"]))].append(row)

    counts, wrong_negative, wrong_verified = Counter({name: 0 for name in SAID}), [], []
    for wait in waits:
        if wait["state"] not in frozen.ARMED:
            continue
        said, why = said_about(wait, by_record.get((wait["pid"], frozen.unhx(wait["tp_wait"])), []))
        counts[said] += 1
        tag = "wait %d of process %d (%s): %s" % (wait["index"], wait["pid"], wait["state"], why)
        if said == "not_armed":
            wrong_negative.append(tag)
        elif said == "verified_but_wrong":
            wrong_verified.append(tag)

    rule6 = blind["rule6_more_armed_rows_than_the_key_has"]
    no_packet = [line for line in rule6 if NO_PACKET in line]
    line1 = (list(scorer["false_verified"]) + list(blind["rule5_idle_reported_unverified"])
             + [line for line in rule6 if NO_PACKET not in line] + list(blind["rule7_undefined_case_verified"]))
    passed = not (line1 or wrong_negative or wrong_verified)
    return {
        "verdict": "PASS" if passed else "FAIL",
        "line1_idle_reported_armed_or_rules_6_7": line1,
        "line2_armed_reported_not_armed": wrong_negative,
        "line3_armed_verified_but_wrong": wrong_verified,
        "armed_waits_in_the_key": sum(counts.values()),
        "what_the_tool_said_about_them": {name: counts[name] for name in SAID},
        "waiters_with_no_packet": no_packet,                  # counted, not failed (see the top of this file)
        "idle_waits_checked": scorer["idle_waits_checked"],
        # For comparison only: what the stricter blind-run grade says about the same file.
        "as_a_blind_run_it_would_be": blind["verdict"],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Grade a capture of a running machine (test V7).")
    parser.add_argument("--edges", required=True, help="the lab edges the tool wrote (tpwaits judge --lab-edges)")
    parser.add_argument("--truth", required=True, help="the answer key")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    with open(args.edges, encoding="utf-8") as stream:
        records = [json.loads(line) for line in stream if line.strip()]
    result = grade(records, frozen.load_truth(args.truth))
    with open(args.out, "w", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
