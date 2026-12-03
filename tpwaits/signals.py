"""tpwaits/signals.py -- signals: checkable facts about a row that make it worth reading first.

WHAT A SIGNAL IS
    A fact about what an armed wait or timer would call, and with what argument, that ordinary Windows
    programs were not seen to show in the lab and that public write-ups of hostile techniques describe.
    A signal is not a verdict. A row with a signal can be honest, and a hostile row can carry none.

THE THREE SIGNALS
    function_in_no_file
        The function lies in memory that no file name was read for: private memory (no file on disk is behind
        it), a mapping whose file name was not read (the tool cannot tell whether a file is behind it), or no
        region the reader listed. The row's words say which of the three; the signal's name is the same for
        all. (The same rule as the header's "read_first" list, now also on the row. On twelve clean lab
        captures no ordinary Windows program had such a row: order a6.)
    named_function_as_callback
        The function is the very start of a function that a file offers by name. Programs register their
        own internal functions as callbacks; a public function of a library is built to be called by name,
        with its own arguments, not to be handed to the thread pool. (On sixteen clean lab captures no wait
        or timer of Windows' own pointed at one: order a14.) Where public sources describe a hostile use
        of that very function as a callback, the signal says so ("known_use").
    argument_is_a_saved_processor_state
        The argument the function would get points at memory laid out like a saved processor state (the
        CONTEXT record of Windows' public headers), and both the place it would resume at and its stack lie
        in memory the program really has. Handed to a function that restores such a state, it sends the
        thread wherever the state says: that is how the published timer-based sleeping technique calls
        functions that were never registered anywhere. The signal shows where it would resume.

WHICH ROWS
    The rows the tool shows a function for: armed, verified waits, and armed timers. "Its function" and
    "its argument" are the ones behind Windows' helper where the row shows them, else the record's own.

WHAT COULD NOT BE CHECKED
    A function in a file whose list of exported functions was not read cannot be named, so it can carry
    neither the named-function signal nor the tool's one named match (matches.py). Its row says so
    (NOT_NAMED), and the capture's gaps count such rows (report.py), so a missing mark is never silent.
    "Not read" covers a list missing from the capture and a list the reader refused (an absurd count or
    size, a header of a kind it does not know), so the words never say which.

Nothing here changes a status, a reason or a check.
"""
from collections import Counter

from . import timers
from .facts import hx, unhx

ARMED = ("armed_verified", timers.STATUS)
# A function in one of these kinds of region has no file name the reader read. Only for the first is it known
# that no file is behind it: the words below say what was read for each.
NO_FILE = ("private_no_file", "mapped_no_file_name", "not_listed")
# A place a saved state may resume at, or keep its stack in, must lie in memory the program really has.
REAL_MEMORY = ("file", "private_no_file", "mapped_no_file_name")

# Functions whose use as a callback public sources describe as hostile. Short on purpose: a function goes
# here only with a public source, and the signal fires for every named function whether listed or not.
KNOWN_USES = (
    {"file": "ntdll.dll", "functions": ("NtContinue", "ZwContinue"),
     "restores_a_saved_state": True,    # what matches.py asks: handed a saved state, it sends the thread there
     "use": "This function restores a saved processor state: the thread goes on wherever that state says. "
            "A public write-up of sleeping implants describes timers queued to call it with such a state.",
     # Read on 2026-11-28: "Timers are queued to call NtContinue, which is passed thread contexts."
     "sources": ("https://binarydefense.com/resources/blog/understanding-sleep-obfuscation",)},
)

WORDS = {
    "function_in_no_file": " Signal: this function lies in memory with no file on disk behind it.",
    "named_function_as_callback": " Signal: this function is the very start of {function}, which {file} offers by name.{use}",
    "argument_is_a_saved_processor_state": " Signal: the argument points at a saved processor state. A function that "
                                           "restores it would make the thread go on at {resume}, which lies {where}.",
}
# The signal function_in_no_file in words, by the kind of region the function lies in. Private memory keeps the
# words the signal always had; the other two say no more than was read (the same facts as report.WHERE).
NO_FILE_WORDS = {
    "private_no_file": WORDS["function_in_no_file"],
    "mapped_no_file_name": " Signal: this function lies in mapped memory for which no file name was read; the tool "
                           "cannot tell whether a file is behind it.",
    "not_listed": " Signal: this function lies in no memory region the reader listed for this program.",
}
# Said on a row whose function lies in a file whose list of exported functions was not read. Not a signal: a fact
# about what the tool could not check. "Not read" and not "not in the capture": the reader also refuses lists
# that were in the capture (tpwaits/collect.py, read_exports), and the facts do not carry which it was.
NOT_NAMED = (" The list of functions of the file this function lies in was not read, so the function could not "
             "be named.")
WHAT = "facts to read first, not verdicts: a row with a signal can be honest, and a hostile row can carry none"


def _base_name(path):
    return str(path).replace("/", "\\").split("\\")[-1].lower()


def file_name(facts, row, clean):
    """The lower-case name of the file the row's function lies in, without its folders.

    facts  the facts the row was built from
    row    a row that shows a function ("its function" as above: behind Windows' helper where shown)
    clean  the report's cleaning of capture text (report.clean)
    The row's region holds the file's path cleaned AND cut to the length limit, and a cut can fall before
    the file's own name. So the name is taken from the whole path, looked up again where the row's own was:
    for a path within the limit that is exactly the name of the row's path, and only a name that is itself
    past the limit is cut."""
    action = row["action"]
    shown = action.get("behind") or action
    path = facts.region_detail(row["process"]["pid"], unhx(shown["callback"])).get("file")
    if not path:
        return _base_name(shown["callback_region"].get("file"))
    whole = clean(path, cap=len(str(path)))                 # cleaning never makes text longer, so nothing is cut
    name = _base_name(whole)
    return name if whole == clean(path) else clean(name)


def _shown_region(row):
    """The region of the row's function ("its function" as above), or None when the row shows no function."""
    action = row.get("action") or {}
    if row.get("status") not in ARMED or not action.get("callback"):
        return None
    return (action.get("behind") or action).get("callback_region") or {}


def function_not_named(row):
    """True for an armed row whose function lies in a file whose list of exported functions was not read: the
    function could not be named, so the row could carry neither the named-function signal nor the match."""
    region = _shown_region(row)
    return bool(region) and region.get("kind") == "file" and region.get("functions_list") == "not_read"


def known_entry(file_name, functions):
    """The list's entry for this function (its described use, what it does, its sources), or None."""
    for entry in KNOWN_USES:
        if _base_name(file_name) == entry["file"] and set(functions) & set(entry["functions"]):
            return entry
    return None


def known_use(file_name, functions):
    """What public sources say about registering this function as a callback, or None."""
    entry = known_entry(file_name, functions)
    return entry["use"] if entry else None


def _state(facts, pid, argument, clean, raw, row):
    """The saved-state signal for one row, or (None, True) when a state is there but does not hold up."""
    state = facts.states.get(pid, {}).get(argument)
    if state is None:
        return None, False
    resumes_in, stack_in = facts.region_detail(pid, state["resume"]), facts.region_detail(pid, state["stack"])
    if resumes_in["kind"] not in REAL_MEMORY or stack_in["kind"] not in REAL_MEMORY:
        return None, True                                  # it resumes, or keeps its stack, in no memory the program has
    if resumes_in.get("file"):
        if raw(resumes_in["file"]):
            row["raw_text"]["signals.resumes_in.file"] = raw(resumes_in["file"])
        resumes_in = dict(resumes_in, file=clean(resumes_in["file"]))
    return {"signal": "argument_is_a_saved_processor_state", "argument": hx(argument), "flags": hx(state["flags"]),
            "resumes_at": hx(state["resume"]), "resumes_in": resumes_in,
            "stack": hx(state["stack"]), "stack_in": stack_in["kind"],
            "first_arguments": [hx(value) for value in state["arguments"]]}, False


def build(facts, rows, clean, raw, where):
    """Put a "signals" list on every row (empty for most) and return the header's summary."""
    counted, marked, known, set_aside = Counter(), [], 0, 0
    for row in rows:
        row["signals"] = []
        action = row["action"]
        if row["status"] not in ARMED or not action.get("callback"):
            continue
        shown = action.get("behind") or action
        region, pid = shown["callback_region"], row["process"]["pid"]

        if region["kind"] in NO_FILE:
            row["signals"].append({"signal": "function_in_no_file"})
            row["sentence"] += NO_FILE_WORDS[region["kind"]]
        if function_not_named(row):
            row["sentence"] += NOT_NAMED

        if region.get("function"):
            names = [region["function"]] + list(region.get("function_also") or [])
            named_file = file_name(facts, row, clean)
            use = known_use(named_file, names)
            known += bool(use)
            row["signals"].append({"signal": "named_function_as_callback", "file": named_file,
                                   "function": region["function"], "function_also": names[1:], "known_use": use})
            row["sentence"] += WORDS["named_function_as_callback"].format(
                function=region["function"], file=named_file, use=" " + use if use else "")

        argument = unhx(shown.get("context")) if shown.get("context") else None
        if argument is not None:
            signal, aside = _state(facts, pid, argument, clean, raw, row)
            set_aside += aside
            if signal:
                row["signals"].append(signal)
                row["sentence"] += WORDS["argument_is_a_saved_processor_state"].format(
                    resume=signal["resumes_at"], where=where(signal["resumes_in"]))

        for signal in row["signals"]:
            counted[signal["signal"]] += 1
        if row["signals"]:
            marked.append(row["id"])
    return {"what": WHAT, "count": len(marked), "by_signal": dict(sorted(counted.items())),
            "with_a_known_use": known,
            "saved_states_found_by_the_reader": sum(len(found) for found in facts.states.values()),
            "saved_states_set_aside": set_aside, "rows": sorted(marked)}
