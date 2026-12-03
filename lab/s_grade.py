#!/usr/bin/env python3
"""lab/s_grade.py -- the grade for a blind run of the harmless look-alike test program (wdt5, test V10).
Lab use only.

WHAT IT COMPARES
    The program's own list (the run's serial log: every wait and timer it made, what its callback is and
    what its argument points at) with the tool's findings for the capture. Only rows of the test program
    are looked at.

THE GRADES, EACH A CLAIM OF ITS OWN
    found      As in lab/x_grade.py, whose code does it: everything the list says is armed has a row that
               shows the right function and argument, and nothing the list says is idle is shown as armed.
    signals    For every armed item that has its one row: the row carries exactly the signals the list calls
               for, no more and no fewer, and each says the right thing.
                 function_in_no_file                  if, and only if, the callback is in private memory.
                 named_function_as_callback           if, and only if, the callback is an exported function
                                                      (the program's own or Windows'). It must name that
                                                      function and its file, and say that public sources
                                                      describe a hostile use if, and only if, the function
                                                      is NtContinue.
                 argument_is_a_saved_processor_state  if, and only if, the argument is a CONTEXT structure
                                                      the program filled. It must give the address the list
                                                      put in it to resume at, the file that address lies in,
                                                      the stack address and the flags.
               A block of the same size filled with zeros or random bytes must carry no such signal.
    due, names As in lab/x_grade.py.
    resume_names   For each saved state shown: the tool names the function it would resume at as the list
               does. Reported; not part of the pass line (Windows may hand out an address whose public
               name in the file it lies in is another).

    THE PASS LINE OF A RUN: "found" and "signals" both pass.

WHAT IT PRINTS
    One JSON object: the verdicts, counts, and the items that failed, named by kind, number and what they
    are. Never an address.

USAGE
    python3 -I lab/s_grade.py --truth serial.log --findings judge-findings.jsonl
    Exit code 0 when the run passes, 1 when it does not, 2 when a file could not be used.
"""
import argparse
import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x_grade as base                                      # noqa: E402  the grade of test V9: found, due, names

KINDS = base.KINDS
NO_FILE, NAMED, STATE = "function_in_no_file", "named_function_as_callback", "argument_is_a_saved_processor_state"
SIGNALS = (NO_FILE, NAMED, STATE)
WITH_A_KNOWN_USE = ("NtContinue",)      # the claim under test: the tool says so for this function and for no other here
number = base.number


def base_name(path):
    return str(path).replace("/", "\\").rstrip("\\").split("\\")[-1].lower() if path else None


def label(kind, item):
    what = item["callback_name"] or item["callback_kind"]
    return "%s #%d (%s, %s)" % (kind, item["index"], what, item["context_kind"] + ("/" + item["data_fill"] if item.get("data_fill") else ""))


def called_for(item):
    """The signals the list calls for on this item."""
    want = set()
    if item["callback_kind"] == "private":
        want.add(NO_FILE)
    if item["callback_kind"] in ("own_export", "system"):
        want.add(NAMED)
    if item["context_kind"] == "state":
        want.add(STATE)
    return want


def what_is_wrong(item, row):
    """Everything wrong with the signals of one armed item's row, in words. Empty when all is right."""
    said = []
    shown = {}
    for signal in row.get("signals") or []:
        if signal.get("signal") in shown or signal.get("signal") not in SIGNALS:
            said.append("the row carries %s twice, or a signal of no known kind" % signal.get("signal"))
        shown[signal.get("signal")] = signal
    want = called_for(item)
    for name in SIGNALS:
        if name in want and name not in shown:
            said.append("%s is not shown" % name)
        elif name not in want and name in shown:
            said.append("%s is shown, and the list does not call for it" % name)
    if NAMED in want and NAMED in shown:
        signal = shown[NAMED]
        if item["callback_name"] not in [signal.get("function")] + list(signal.get("function_also") or []):
            said.append("the named function is %s, the list says %s" % (signal.get("function"), item["callback_name"]))
        if base_name(signal.get("file")) != item["callback_file"]:
            said.append("the function's file is %s, the list says %s" % (base_name(signal.get("file")), item["callback_file"]))
        if bool(signal.get("known_use")) != (item["callback_name"] in WITH_A_KNOWN_USE):
            said.append("a publicly described hostile use is %s for %s"
                        % ("claimed" if signal.get("known_use") else "not mentioned", item["callback_name"]))
    if STATE in want and STATE in shown:
        signal = shown[STATE]
        if number(signal.get("resumes_at")) != number(item["resume"]):
            said.append("it resumes at another address than the list's")
        if number(signal.get("stack")) != number(item["stack"]):
            said.append("its stack is another address than the list's")
        if number(signal.get("flags")) != number(item["context_flags"]):
            said.append("its flags are not the list's")
        if base_name((signal.get("resumes_in") or {}).get("file")) != item["resume_file"]:
            said.append("it resumes in %s, the list says %s"
                        % (base_name((signal.get("resumes_in") or {}).get("file")), item["resume_file"]))
    return said


def one_row(kind, item, rows):
    mine = [r for r in base.rows_for(kind, item, rows) if r["status"] in base.ARMED_STATUSES]
    return mine[0] if len(mine) == 1 else None


def grade_signals(items, rows):
    wrong, checked, not_checked = {}, 0, []
    called, right = Counter(), Counter()
    for kind in KINDS:
        for item in items.get(kind, []):
            if not base.armed(item):
                continue
            row = one_row(kind, item, rows)
            if row is None:
                not_checked.append(label(kind, item))       # the "found" grade says what is missing
                continue
            checked += 1
            problems = what_is_wrong(item, row)
            if problems:
                wrong[label(kind, item)] = problems
            for name in called_for(item):
                called[name] += 1
                right[name] += not problems
    return not wrong, {"armed_items_checked": checked, "armed_items_without_their_one_row": not_checked,
                       "signals_the_list_calls_for": dict(sorted(called.items())),
                       "of_those_on_rows_with_nothing_wrong": dict(sorted(right.items())),
                       "not_right": wrong}


def grade_resume_names(items, rows):
    checked, wrong = 0, {}
    for kind in KINDS:
        for item in items.get(kind, []):
            row = one_row(kind, item, rows) if base.armed(item) and item["context_kind"] == "state" else None
            signal = next((s for s in (row or {}).get("signals") or [] if s.get("signal") == STATE), None)
            if signal is None:
                continue
            checked += 1
            region = signal.get("resumes_in") or {}
            if item["resume_name"] not in [region.get("function")] + list(region.get("function_also") or []):
                wrong[label(kind, item)] = "the list says %s, the tool names %s" % (item["resume_name"], region.get("function"))
    return not wrong, {"saved_states_checked": checked, "not_named_as_the_list_does": wrong}


def what_was_drawn(items):
    live = [(kind, item) for kind in KINDS for item in items.get(kind, []) if base.armed(item)]
    return {"armed_by_callback_kind": dict(sorted(Counter(i["callback_kind"] for _, i in live).items())),
            "armed_by_context_kind": dict(sorted(Counter(i["context_kind"] + ("/" + i["data_fill"] if i.get("data_fill") else "")
                                                         for _, i in live).items())),
            "armed_by_callback_name": dict(sorted(Counter(str(i["callback_name"]) for _, i in live).items())),
            "armed_saved_states_by_resume_name": dict(sorted(Counter(str(i["resume_name"]) for _, i in live
                                                                     if i["context_kind"] == "state").items())),
            "armed_by_kind": dict(sorted(Counter(kind for kind, _ in live).items())),
            "idle": sum(1 for kind in KINDS for i in items.get(kind, []) if not base.armed(i))}


def other_rows_with_a_signal(items, rows):
    """Rows of the test program that are about no item of its list and carry a signal. Counted, not graded:
    whatever they are, they are not the program's own doing as its list tells it."""
    listed = set()
    for kind in KINDS:
        for item in items.get(kind, []):
            listed.update(r["id"] for r in base.rows_for(kind, item, rows))
    return dict(sorted(Counter(s.get("signal") for r in rows if r["id"] not in listed for s in r.get("signals") or []).items()))


def grade(items, rows, capture_ms=None):
    found, by_kind = base.grade_found(items, rows)
    due, due_detail = base.grade_due(items, rows, capture_ms)
    names, names_detail = base.grade_names(items, rows)
    marks, marks_detail = grade_signals(items, rows)
    resume, resume_detail = grade_resume_names(items, rows)

    def word(passed):
        return "PASS" if passed else "FAIL"
    return {"verdict": word(found and marks), "found": word(found), "signals": word(marks), "due": word(due),
            "names": word(names), "resume_names": word(resume),
            "by_kind": by_kind, "signal_detail": marks_detail, "due_times": due_detail, "function_names": names_detail,
            "resume_name_detail": resume_detail,
            "what_this_run_drew": what_was_drawn(items),
            "rows_of_the_test_program_about_no_item_of_its_list": base.other_rows(items, rows),
            "of_those_rows_the_signals_they_carry": other_rows_with_a_signal(items, rows),
            "seed": items["meta"][0].get("seed")}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Grade a blind run of the harmless look-alike test program.")
    parser.add_argument("--truth", required=True)
    parser.add_argument("--findings", required=True)
    args = parser.parse_args(argv)
    try:
        items = base.load_truth(args.truth)
        rows, capture_ms = base.load_rows(args.findings, items["meta"][0]["pid"])
        result = grade(items, rows, capture_ms)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print("refused: %r" % (error,), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
