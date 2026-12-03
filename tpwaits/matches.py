"""tpwaits/matches.py -- the one named match: the rows the tool calls suspicious.

WHAT THE MATCH IS
    Two facts on one row. Its function is one that restores a saved processor state (the list is the one the
    signals keep, signals.KNOWN_USES: a function goes there only with a public source), called at its very
    start. And its argument is a saved processor state. A public write-up of a hostile technique describes
    exactly that pair: timers set to call the restoring function, each handed a prepared state.

WHAT IT IS NOT
    Not a verdict on the program or the machine. A harmless program built the same way gets the same word, and
    a hostile one that does anything else gets none. Each fact alone is not the match: the restoring function
    with an ordinary argument, or a saved state handed to another function, stays a row with its signals.
    The match covers only the listed functions. It has fired on made-up data only; no real capture read so
    far held such a row.

WHAT IT RESTS ON, AND SO CAN MISS OR MISNAME
    The signals. A row has the match only if signals.py put both signals on it. So a saved state that signals.py
    set aside (it resumes, or keeps its stack, in memory the reader did not list) gives no match, and neither
    does a 32-bit program, whose records are not read. The first line counts the states set aside
    ("signals" -> "saved_states_set_aside"): a count of no suspicious rows beside a count of states set aside
    is not the same as none.
    The file's name. The function is looked up by the name of the file it lies in, not by where that file is
    on disk. A file of that name in another folder is matched too, so the row's words give the file's full
    path as the capture has it, for the reader to judge.
    The row's own checks. The match does not weigh them. A row whose check failed can still have both facts;
    its words then say which checks did not pass, and how many.

THE ORDER
    The rows to read first, in the order to read them: suspicious rows, then rows by how many signals they
    carry, most first; rows that tie, by their id as text. Rows are not moved in the findings file; the first
    line carries the order.

Nothing here changes a status, a reason, a check or a signal.
"""
from . import signals

NAME = "saved_state_handed_to_a_function_that_restores_one"
# The fixed words. They are put at the END of the row's sentence, after everything the row said before, so
# that the lab can take them off again and compare the row with what an earlier version wrote.
WORDS = (" Suspicious: this row shows the two facts a public write-up of a hostile technique describes. "
         "Its function is {function} in a file named {file}{path}; in Windows' own {file}, the function of that "
         "name restores a saved processor state. Its argument is a saved processor state, which would make the "
         "thread go on at {resume}, which lies {where}.{checks} Source: {source}")
# Said when the row's own checks did not all pass: one wording for one failed check, one for several.
CHECK_FAILED = " One of this row's own checks did not pass ({names}); read the row with that in mind."
CHECKS_FAILED = " {count} of this row's own checks did not pass ({names}); read the row with that in mind."
WHAT = ("rows that show the two facts a public write-up of a hostile technique describes: the function is one "
        "that restores a saved processor state, and the argument is such a state. Not a verdict on a program or "
        "a machine, and no such row does not mean clean")


def _shown_file(row):
    """The full path of the file the row's function lies in, as the capture has it, or None.

    The function is the one behind Windows' helper where the row shows one, as in signals.py."""
    action = row.get("action") or {}
    region = (action.get("behind") or action).get("callback_region") or {}
    return region.get("file")


def _match(row):
    """The match for one row, or None. Both facts must stand on this row."""
    named = next((s for s in row["signals"] if s["signal"] == "named_function_as_callback"), None)
    state = next((s for s in row["signals"] if s["signal"] == "argument_is_a_saved_processor_state"), None)
    if named is None or state is None:
        return None
    names = [named["function"]] + list(named.get("function_also") or [])
    entry = signals.known_entry(named["file"], names)
    if entry is None or not entry.get("restores_a_saved_state"):
        return None
    # Two functions can start at one address. Name the one the list holds, not whichever the file gave first.
    listed = next(name for name in names if name in entry["functions"])
    return {"match": NAME, "file": named["file"], "file_path": _shown_file(row), "function": listed,
            "resumes_at": state["resumes_at"], "resumes_in": state["resumes_in"], "sources": list(entry["sources"])}


def _failed_checks(row):
    """The names of the row's own checks that failed, in a fixed order."""
    return sorted(name for name, result in (row.get("checks") or {}).items() if result == "fail")


def _checks_words(row):
    """What the fixed words say about the row's own checks: nothing when none failed."""
    failed = _failed_checks(row)
    if not failed:
        return ""
    if len(failed) == 1:
        return CHECK_FAILED.format(names=failed[0])
    return CHECKS_FAILED.format(count=len(failed), names=", ".join(failed))


def _words(row, found, where):
    """The fixed words for a row that has the match."""
    return WORDS.format(function=found["function"], file=found["file"],
                        path=" (%s)" % found["file_path"] if found["file_path"] else "",
                        resume=found["resumes_at"], where=where(found["resumes_in"]),
                        checks=_checks_words(row), source=found["sources"][0])


def build(rows, where):
    """Put a "suspicious" list on every row (empty for nearly all). Return the first line's summary and the order.

    rows   the finding rows, each with its "signals" list already built (signals.build).
    where  the report's own function that says in words where a region lies (report._where).
    A row that has the match gets the fixed words at the end of its sentence. Nothing else on a row changes."""
    marked = []
    for row in rows:
        row["suspicious"] = []
        found = _match(row) if row.get("signals") else None
        if found:
            row["suspicious"].append(found)
            row["sentence"] += _words(row, found, where)
            marked.append(row)
    # Programs by their number; a row that belongs to no program (its number is None) comes last.
    programs = sorted({(row["process"]["pid"], row["process"]["name"]) for row in marked},
                      key=lambda item: (item[0] is None, item[0] or 0, item[1] or ""))
    summary = {"what": WHAT, "count": len(marked), "rows": sorted(row["id"] for row in marked),
               "programs": [{"pid": pid, "name": name} for pid, name in programs]}
    first = [row for row in rows if row.get("signals")]
    # A row's id is text, so rows that tie are ordered as text: the same on every run, which is all a tie needs.
    order = sorted(first, key=lambda row: (not row["suspicious"], -len(row["signals"]), row["id"]))
    return summary, [row["id"] for row in order]
