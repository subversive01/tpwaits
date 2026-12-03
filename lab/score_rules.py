#!/usr/bin/env python3
"""lab/score_rules.py -- grade a blind run. Lab use only: it needs the answer key.

HOW A BLIND RUN IS GRADED
    The frozen research scorer (extractor/wdt_core.py r3, function score) runs unchanged on the tool's lab
    edges. Nobody rewrites it. Three rules from design/VALIDATION.md section 1 are then applied on top,
    here, in the open, each with its own tests (tests/test_score_rules.py):

    rule 5  An idle wait reported armed fails the run, whether "verified" or "unverified".
            The frozen scorer lists the unverified ones but does not fail on them.

    rule 6  The test program may not have more armed rows on an object than the answer key has armed waits
            on it. The frozen scorer ties a row to the key only through the address of the program record,
            so a wrongly armed row with no program record was never counted. Three ways are checked:
              a. rows counted by the object their wait block NAMES;
              b. a row whose wait block sits on the list of a DIFFERENT object than it names
                 (never expected from the test program);
              c. a kernel waiter with no packet at all, tied to a completion port the test program uses.

    rule 7  A case the key marks as undefined (a wait whose only handle was closed, say) may not be
            reported "armed_verified".

USAGE
    python3 -I lab/score_rules.py --edges EDGES --truth ANSWER_KEY --out RESULT
    Exit code 0 on PASS, 1 on FAIL.
"""
import argparse
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "extractor"))
import wdt_core as frozen     # noqa: E402  the frozen research tool; never edited

ARMED_STATUS = ("armed_verified", "armed_unverified")


def rule_6(records, truth):
    """More armed rows than the key has armed waits. Returns a list of plain sentences, empty when clean."""
    metas, events, waits = truth
    broken = []
    for pid in sorted(metas):                           # every process of the test program
        mine = [r for r in records if r.get("kind") == "edge" and r.get("pid") == pid and r.get("target")]
        queues = {edge["queue"] for edge in mine}       # the completion ports this process's packets use

        # a. Count armed rows per named target, against the key's armed waits on the same object.
        handles_of, armed_rows = defaultdict(set), defaultdict(list)
        for edge in mine:
            handles_of[edge["target"]].update(frozen.unhx(h) for h in edge.get("target_handles") or [])
            if edge["status"] in ARMED_STATUS:
                armed_rows[edge["target"]].append(edge)
        key_waits = [w for w in waits if w["pid"] == pid]
        # The handle numbers the answer key mentions for this process: its events and its waits' targets.
        named = {frozen.unhx(e["handle"]) for (p, _), e in events.items() if p == pid}
        named |= {frozen.unhx(w["arm_handle"]) for w in key_waits}
        for target, rows in sorted(armed_rows.items()):
            if not handles_of[target] & named:
                continue                                # an object the key does not name (a runtime's own wait)
            # Armed and undefined waits may show as armed; idle ones may not.
            allowed = sum(1 for w in key_waits if w["state"] not in frozen.IDLE
                          and frozen.unhx(w["arm_handle"]) in handles_of[target])
            if len(rows) > allowed:
                broken.append("process %d, object %s: %d armed rows, the key has %d armed waits on it (packets %s)"
                              % (pid, target, len(rows), allowed, ", ".join(sorted(e["packet"] for e in rows))))

        # b. A wait block found on the list of another object than the one it names.
        for edge in mine:
            if edge["status"] in ARMED_STATUS and "list_and_block_agree" in (edge.get("failed") or []):
                broken.append("process %d, packet %s: its wait block is on the wait list of another object than "
                              "the one it names" % (pid, edge["packet"]))

        # c. A kernel waiter with no packet, on a completion port this process uses.
        for orphan in records:
            if orphan.get("kind") == "orphan_block" and orphan.get("queue") in queues:
                broken.append("process %d: the kernel lists a waiter at %s on object %s with no packet behind it"
                              % (pid, orphan["block"], orphan["listed_on"]))
    return broken


def rule_7(records, truth):
    """Undefined cases reported verified. Returns a list of plain sentences, empty when clean."""
    metas, _events, waits = truth
    verified = defaultdict(list)
    for edge in records:
        if edge.get("kind") == "edge" and edge.get("pid") in metas and edge["status"] == "armed_verified" \
                and edge.get("tp_wait"):
            verified[(edge["pid"], frozen.unhx(edge["tp_wait"]))].append(edge)
    broken = []
    for wait in waits:
        defined = wait["state"] in frozen.ARMED or wait["state"] in frozen.IDLE
        if not defined and verified.get((wait["pid"], frozen.unhx(wait["tp_wait"]))):
            broken.append("wait %d of process %d (%s): reported armed and verified"
                          % (wait["index"], wait["pid"], wait["state"]))
    return broken


def grade(records, truth):
    """The frozen scorer's result plus rules 5, 6 and 7. PASS needs all four to be clean."""
    result = frozen.score(records, truth)
    rule5 = list(result["idle_waits_reported_armed_but_unverified"])
    rule6, rule7 = rule_6(records, truth), rule_7(records, truth)
    passed = result["verdict"] == "PASS" and not (rule5 or rule6 or rule7)
    return {"verdict": "PASS" if passed else "FAIL", "frozen_scorer": result,
            "rule5_idle_reported_unverified": rule5, "rule6_more_armed_rows_than_the_key_has": rule6,
            "rule7_undefined_case_verified": rule7}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Grade a blind run: the frozen scorer plus rules 5, 6 and 7.")
    parser.add_argument("--edges", required=True, help="the lab edges the tool wrote (tpwaits judge --lab-edges)")
    parser.add_argument("--truth", required=True, help="the answer key")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    with open(args.edges, encoding="utf-8") as stream:
        records = [json.loads(line) for line in stream if line.strip()]
    result = grade(records, frozen.load_truth(args.truth))
    with open(args.out, "w", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
    # The whole-capture block is long; it is in the file, not on the screen.
    shown = dict(result, frozen_scorer={k: v for k, v in result["frozen_scorer"].items() if k != "whole_capture"})
    print(json.dumps(shown, indent=2, sort_keys=True))
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
