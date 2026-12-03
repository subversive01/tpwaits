"""A made-up list for the tests of the signals grade (lab/s_grade.py). For the tests only.

It has the fields the grade reads and more variety than the real test program (specimen/wdt5.c) ever makes:
a function with a publicly described hostile use as a callback, and saved states that name where they resume.
Nothing here is run or registered anywhere; it is text, so that every rule of the grade can be tried both ways.
Every address is invented. The same combinations of callback and context recur in each kind, so a test can
name an item by its kind and number.
"""
import json

EXE, NTDLL, K32 = 0x7FF600000000, 0x7FFA00000000, 0x7FFB00000000
OWN = [EXE + 0x1000, EXE + 0x1040, EXE + 0x1080]
EXPORTED = {"Wdt5CallbackA": EXE + 0x2000, "Wdt5CallbackB": EXE + 0x2040}
SYSTEM = {"NtContinue": (NTDLL + 0x1000, "ntdll.dll"), "GetTickCount": (K32 + 0x2000, "kernel32.dll")}
RESUME = {"GetLastError": K32 + 0x3000, "GetCurrentThreadId": K32 + 0x3100, "GetCurrentProcessId": K32 + 0x3200,
          "GetTickCount64": K32 + 0x3300, "GetTickCount": K32 + 0x2000}
PRIVATE = 0x1A0000
STACK = 0x5000000
HOUR = 3600 * 1000
PID = 4321
ADDRESS = {"wait": ("tp_wait", 0x10000000, 0x200), "oldwait": ("reg_handle", 0x20000000, 0x100),
           "tqtimer": ("timer_handle", 0x30000000, 0x100), "tptimer": ("tp_timer", 0x40000000, 0x200)}

# (callback kind, callback name, context kind, data fill), by the item's number within its kind
COMBOS = [("system", "NtContinue", "value", None), ("own", None, "state", None),
          ("own_export", "Wdt5CallbackA", "data", "random"), ("private", None, "data", "zero"),
          ("system", "NtContinue", "state", None), ("system", "GetTickCount", "value", None),
          ("own", None, "value", None), ("own_export", "Wdt5CallbackB", "state", None),
          ("private", None, "value", None), ("own", None, "data", "random"),
          ("own_export", "Wdt5CallbackA", "data", "zero"), ("private", None, "state", None)]
HOW_MANY = {"wait": 10, "oldwait": 10, "tqtimer": 12, "tptimer": 12}
CANCELLED, NEVER = (6, 9), 8


def _item(kind, index, serial, combo, state="armed"):
    how, name, what, fill = combo
    if how == "own":
        callback, file_name = OWN[index % len(OWN)], "wdt5.exe"
    elif how == "own_export":
        callback, file_name = EXPORTED[name], "wdt5.exe"
    elif how == "system":
        callback, file_name = SYSTEM[name]
    else:
        callback, file_name = PRIVATE + 0x10 * serial, None
    resume_name = sorted(RESUME)[serial % len(RESUME)] if what == "state" else None
    field, base, step = ADDRESS[kind]
    item = {"kind": kind, "index": index, "state": state, "callback": hex(callback), "callback_kind": how,
            "callback_name": name, "callback_file": file_name,
            "context": hex({"value": 0x101 + serial, "data": 0x2000000 + 0x1000 * serial, "state": 0x3000000 + 0x1000 * serial}[what]),
            "context_kind": what, "data_fill": fill,
            "context_flags": "0x10000f" if what == "state" else "0x0",
            "resume": hex(RESUME[resume_name]) if resume_name else "0x0", "resume_name": resume_name,
            "resume_file": "kernel32.dll" if resume_name else None,
            "stack": hex(STACK + 0x100 * serial) if what == "state" else "0x0", "group": -1,
            field: hex(base + step * index)}
    if kind in ("wait", "oldwait"):
        item["arm_handle"] = hex(0x100 * (1 + (kind == "oldwait")) + 4 * index)
    if kind == "tqtimer":
        item["queue"] = "0x800"
    if kind in ("tqtimer", "tptimer"):
        item["due_ms"] = 12 * HOUR + 60000 * (index + 1)
        item["set_tick_ms"] = 50000 + serial
        if state == "never_armed":
            item["set_tick_ms"] = 0
    return item


def make_key():
    """The records of a list that meets the brief: one meta line, then the items."""
    records, serial = [{"kind": "meta", "run": "S", "pid": PID, "seed": 12345, "ready_tick_ms": 61000}], 0
    for kind in ("wait", "oldwait", "tqtimer", "tptimer"):
        for index in range(HOW_MANY[kind]):
            state = "cancelled" if index in CANCELLED else "armed"
            if index == NEVER and kind in ("wait", "tptimer"):
                state = "never_armed"
            records.append(_item(kind, index, serial, COMBOS[index % len(COMBOS)], state))
            serial += 1
    return records


def as_log(records, ready=True, fail=None):
    lines = ["boot noise"] + ["WDT-TRUTH " + json.dumps(record) for record in records]
    if fail:
        lines.append("WDT-FAIL " + fail)
    elif ready:
        lines.append("WDT-READY S")
    return "\r\n".join(lines) + "\r\n"


def find(records, kind, index):
    return next(r for r in records if r["kind"] == kind and r.get("index") == index)


# ---- the rows a tool that is exactly right would show for such a list --------------------------------------

CAPTURE_MS = 100000                     # the machine's time since start at the made-up capture
HELPER = NTDLL + 0x79F0                 # Windows' helper, which stands in front of the two older kinds
USE = "This function restores a saved processor state."


def _region(item):
    if item["callback_kind"] == "private":
        return {"kind": "private_no_file"}
    folder = "\\Windows\\System32\\" if item["callback_kind"] == "system" else "\\wdt\\"
    region = {"kind": "file", "file": folder + item["callback_file"], "offset": "0x1000"}
    if item["callback_name"]:
        region["function"] = item["callback_name"]
    return region


def _signals(item):
    out = []
    if item["callback_kind"] == "private":
        out.append({"signal": "function_in_no_file"})
    if item["callback_name"]:
        out.append({"signal": "named_function_as_callback", "file": item["callback_file"], "function": item["callback_name"],
                    "function_also": [], "known_use": USE if item["callback_name"] == "NtContinue" else None})
    if item["context_kind"] == "state":
        resumes_in = {"kind": "file", "file": "\\somewhere\\" + item["resume_file"], "offset": "0x3000"}
        if item["resume_name"]:
            resumes_in["function"] = item["resume_name"]
        out.append({"signal": "argument_is_a_saved_processor_state", "argument": item["context"],
                    "flags": item["context_flags"], "resumes_at": item["resume"], "stack": item["stack"],
                    "stack_in": "private_no_file", "first_arguments": ["0x1", "0x2", "0x3", "0x4"],
                    "resumes_in": resumes_in})
    return out


def right_rows(records, capture_ms=CAPTURE_MS):
    """One row per armed item, as a tool that is exactly right would show it; idle items get no armed row."""
    rows = []
    for number, item in enumerate(r for r in records if r["kind"] != "meta"):
        kind, armed = item["kind"], str(item["state"]).startswith("armed")
        own = {"callback": item["callback"], "context": item["context"], "callback_region": _region(item)}
        if kind in ("oldwait", "tqtimer"):                  # Windows' helper in front; the program's own behind it
            inner = item["reg_handle"] if kind == "oldwait" else item["timer_handle"]
            action = {"record": hex(0x60000000 + 0x200 * number), "callback": hex(HELPER), "context": inner,
                      "callback_region": {"kind": "file", "file": "\\Windows\\System32\\ntdll.dll", "offset": "0x79f0"},
                      "behind": dict(own, made_with="older")}
        else:
            action = dict(own, record=item["tp_wait"] if kind == "wait" else item["tp_timer"])
        row = {"record": "finding", "id": "%s-%d" % (kind, item["index"]), "process": {"pid": PID, "name": "wdt5.exe"},
               "action": action, "signals": _signals(item) if armed else []}
        if kind in ("wait", "oldwait"):
            if item["state"] == "never_armed":
                continue
            row.update(kind="wait", status="armed_verified" if armed else "not_armed", reason="both_sides_agree",
                       trigger={"handles": [item["arm_handle"]]})
        else:
            if not armed:
                continue                                    # a timer that is not armed is on no queue: no row
            due = (item["due_ms"] - (capture_ms - item["set_tick_ms"])) // 1000
            row.update(kind="timer", status="armed_program_side", reason="timer_on_its_queue",
                       trigger={"handles": [], "due_in_seconds": due, "queue": item.get("queue") or "0x700"})
        rows.append(row)
    return rows


def header(capture_ms=CAPTURE_MS):
    return {"record": "header", "schema": 5, "capture_clocks": {"since_start": capture_ms * 10000, "wall_clock": None}}
