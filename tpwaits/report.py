"""tpwaits.report -- turn the judge's verdicts into findings a person or an AI agent can read.

THIS MODULE DECIDES NO STATUS. The judge does that. This module:
  1. gives every row ONE reason, chosen by a fixed order of precedence (design/OUTPUT.md 4.3);
  2. adds the rows the judge has no place for (a packet that could not be read; a program that holds the
     completion port of a wait whose packet handle sits in another program);
  3. gives every program a statement that says whether "nothing found" can be trusted;
  4. cleans every piece of text that came out of the capture, because an attacker can choose it.

TWO WRITERS, ONE JUDGE (DESIGN.md 6.1)
    "findings"   what this module builds; described in design/OUTPUT.md
    "lab edges"  exactly what judge.edges() returns: the research tool's own format, kept so the frozen
                 scorer and the hashes recorded during the blind runs still work

Standard library only.
"""
import hashlib
import json
import unicodedata
from collections import Counter, defaultdict

from . import __version__, judge, layout as layouts, matches, signals, timers
from .source import ONE_HANDLE_WALK, OWN_HANDLE_SOURCE
from .facts import SYSTEM_PID, hx, unhx

FUNCTIONS_SHOWN = 60                # how many named functions the header lists, most common first
SCHEMA = 6                          # the version of the findings format (3: behind the helper, read_first; 4: timers; 5: signals;
                                    # 6: suspicious rows and the order to read in)
TEXT_CAP = 200                      # longest piece of capture text that is shown
CAPTURE_TAKEN = ("paused", "running", "not_known")
ARMED = ("armed_verified", "armed_unverified")
# The research tool's name for one reason was long; the findings use a shorter one.
UNKNOWN_REASON = {"target_has_a_handle_but_no_wait_list_record": "target_type_not_walked"}
# Callback positions that may be shown. Anything else means: show no callback.
CALLBACK_SHOWN = ("lab_tested", "assumed_from_known_layout", "given")


# ---- text from the capture -------------------------------------------------------------------------------

def clean(text, cap=TEXT_CAP):
    """Make text from a capture safe to show. None stays None.

    Program names, object names, object types and file paths come out of the captured machine's memory.
    Whoever controlled that machine can put anything there: terminal escape codes, characters that
    reverse the reading direction, a megabyte of filler. So control and formatting characters are
    removed, other non-printing characters become "?", double quotes become single quotes (the fixed
    sentences put names inside double quotes), and the length is capped.
    """
    if text is None:
        return None
    kept = []
    for char in str(text):
        if unicodedata.category(char) in ("Cc", "Cf", "Cs", "Co", "Cn"):    # control, format, surrogate, private, unassigned
            continue
        kept.append("'" if char == '"' else char if char.isprintable() else "?")
    cleaned = "".join(kept)
    return cleaned if len(cleaned) <= cap else cleaned[:cap] + "...[%d more]" % (len(cleaned) - cap)


def raw(text):
    """The original bytes of a piece of capture text, as hex, so nothing is lost by cleaning it."""
    return None if text is None else str(text).encode("utf-8", "surrogatepass").hex()


# ---- one reason per row ----------------------------------------------------------------------------------

def reason_for(edge, checks, confirmed, wow64, callback_established):
    """The one reason for a row. The first rule that applies wins (design/OUTPUT.md 4.3).

    edge                 the judge's verdict for this packet in this program
    checks               the eight checks from judge.explain()
    confirmed            was a layout confirmed for this capture?
    wow64                is this a 32-bit program?
    callback_established does the layout say where the callback sits?
    """
    status = edge["status"]
    if status == "unknown":
        return UNKNOWN_REASON.get(edge.get("why_unknown"), edge.get("why_unknown"))
    if status == "not_armed":
        return "packet_has_no_target" if unhx(edge["target"]) == 0 else "block_not_on_target_wait_list"
    if status == "armed_verified":
        return "both_sides_agree"

    # armed_unverified. Kernel-side trouble first: it concerns every reader of this packet.
    if checks["notification_block"] != "pass" or checks["list_and_block_agree"] == "fail":
        return "kernel_side_inconsistent"
    if checks["queue_is_completion_port"] != "pass":
        return "queue_not_a_completion_port" if checks["queue_is_completion_port"] == "fail" else "queue_not_read"
    if checks["process_holds_the_port"] == "fail":
        # For Windows' own kernel program no copied handle is behind this, so it has a reason of its own.
        # Not seen on the real captures where it was counted (eleven lab captures; design/DECISIONS.md, S12):
        # there the kernel program holds the port as well, and its row falls through to
        # "no_program_record_kernel_owner" below. It was not counted on the captures read since.
        return "port_not_held_kernel_owner" if edge["pid"] == SYSTEM_PID else "port_not_held_by_this_program"
    if checks["process_holds_the_port"] != "pass":
        return "port_holder_not_read"

    # Then the cases where this version does not read the program side at all.
    if edge.get("target_type") in layouts.TIMER_TYPES:
        return "timer_packet_program_side_not_read"
    if wow64:
        return "program_32bit_not_supported"
    if not confirmed:
        return "layout_not_confirmed"

    # Then what the program side said.
    pointer = checks["packet_points_at_one_wait"]
    if pointer == "not_read":
        return "program_record_not_read"
    if pointer != "pass":
        return "no_program_record_kernel_owner" if edge["pid"] == SYSTEM_PID else "no_program_record"
    names = (checks["wait_names_this_packet"], checks["wait_names_this_target"])
    if "not_read" in names:
        return "program_record_not_read"
    if "fail" in names:
        return "program_record_disagrees"
    # The record agrees with the kernel. Only the callback is missing.
    return "program_record_not_read" if callback_established else "callback_position_not_established"


# ---- fixed sentences -------------------------------------------------------------------------------------
# An AI agent quotes these instead of composing its own, so it cannot say more than the tool found.

WHERE = {"file": "inside the file {file}, at +{offset}",
         "private_no_file": "in private memory with no file behind it",
         "mapped_no_file_name": "in a shared mapping for which no file name was obtained",
         "not_listed": "in no memory region the reader listed",
         "not_read": "in memory whose region was not read"}

SENTENCES = {
    "both_sides_agree": "In program {pid} ({name}) a wait is armed on {target}. The program's record gives the callback as {callback}, which lies {where}. The kernel's record and the program's record agree.{caveat}",
    "kernel_side_inconsistent": "In program {pid} ({name}) the kernel lists a wait on {target}, but the kernel's own records disagree with each other. Not verified.",
    "queue_not_a_completion_port": "In program {pid} ({name}) the kernel lists a wait on {target}, but the queue it is tied to is not a completion port. Not verified.",
    "queue_not_read": "In program {pid} ({name}) the kernel lists a wait on {target}. The queue it is tied to could not be identified. Not verified.",
    "port_not_held_by_this_program": "Program {pid} ({name}) holds a handle to a packet that is armed on {target}, but not the completion port it is tied to. It may only hold a copy of another program's handle.",
    "port_not_held_kernel_owner": "Windows' own kernel program holds a wait armed on {target}, but not the completion port it is tied to. Any program that holds that port has its own row for this wait.",
    "port_holder_not_read": "In program {pid} ({name}) the kernel lists a wait on {target}. Whether this program holds its completion port could not be read. Not verified.",
    "packet_handle_held_by_another_program": "A wait armed on {target} is tied to a completion port that program {pid} ({name}) holds. The handle to its packet sits in another program ({held_by}). The callback is not known.",
    "port_also_held_by_kernel_program": "Windows' own kernel program also holds the completion port that a wait armed on {target} is tied to. The handle to its packet sits in program {held_by}. Every program that holds that handle has its own row for this wait.",
    "packet_handle_held_by_kernel_program": "A wait armed on {target} is tied to a completion port that program {pid} ({name}) holds. The handle to its packet sits in Windows' own kernel program, not in this one. The callback is not known.",
    "timer_packet_program_side_not_read": "In program {pid} ({name}) a packet is armed on a kernel timer object: most often the one timer a whole thread-pool timer queue shares. The packet itself names no callback. The timers that hang on such a queue have rows of their own (kind \"timer\").",
    "program_32bit_not_supported": "In 32-bit program {pid} ({name}) the kernel lists a wait armed on {target}. This version does not read 32-bit programs' own records, so the callback is not known.",
    "layout_not_confirmed": "In program {pid} ({name}) the kernel lists a wait armed on {target}. The memory layout could not be confirmed for this capture, so the program's own record was not read and the callback is not known.",
    "callback_position_not_established": "In program {pid} ({name}) a wait is armed on {target}, and the program's own record agrees with the kernel's. Where the callback sits in that record is not established for this Windows build, so the callback is not shown.",
    "no_program_record_kernel_owner": "Windows' own kernel program holds a wait armed on {target}. It has no program-side record; that is expected.",
    "no_program_record": "In program {pid} ({name}) the kernel lists a wait armed on {target}, and no thread-pool record in the program explains it. Worth a look.",
    "program_record_not_read": "In program {pid} ({name}) the kernel lists a wait armed on {target}. The program's own record was not in the capture, so the callback is not known. Not verified.",
    "program_record_disagrees": "In program {pid} ({name}) the kernel lists a wait armed on {target}, but the program record it points at names a different packet or target. Not verified.",
    "no_packet_for_this_waiter": "The kernel lists a waiter on {target} tied to a completion port that program {pid} ({name}) holds, and no packet that was read accounts for it.",
    "waiter_tied_to_no_program": "The kernel lists a waiter on {target}. No packet that was read accounts for it, and no program that was read holds the queue it is tied to.",
    "packet_not_read_but_listed": "Program {pid} ({name}) holds a wait packet whose memory was not in the capture, and the kernel lists a waiter at that packet. The wait is armed; on what, and with which callback, is not known.",
    "packet_has_no_target": "Program {pid} ({name}) holds a wait packet that names no target. Not armed.",
    "block_not_on_target_wait_list": "Program {pid} ({name}) holds a wait packet for {target}. That object's wait list was read in full and the packet is not on it. Not armed.",
    "packet_body_not_read": "Program {pid} ({name}) holds a wait packet whose memory was not in the capture. Whether it is armed is not known.",
    "packet_shorter_than_layout": "Program {pid} ({name}) holds a wait packet that could not be read in full. Whether it is armed is not known.",
    "target_wait_list_not_read": "Program {pid} ({name}) holds a wait packet for {target}. That object's wait list could not be read. Whether the wait is armed is not known.",
    "target_type_not_walked": "Program {pid} ({name}) holds a wait packet for {target}, an object of a kind this tool does not read. Whether the wait is armed is not known.",
    "target_has_no_handle_record": "Program {pid} ({name}) holds a wait packet for an object that no program holds a handle to, so it was never reached. Whether the wait is armed is not known.",
    "packet_layout_not_confirmed": "Program {pid} ({name}) holds a wait packet. The capture shows too few armed packets to learn the packet layout from, so whether it is armed is not known.",
}
ASSUMED_CAVEAT = (" The callback's position in the record is assumed from a known layout; it is not proven for this "
                  "Windows build.")
# Added to a row when the wait was made with the older call (RegisterWaitForSingleObject). See _look_behind.
BEHIND_SENTENCE = (" The callback shown is Windows' own helper for waits made with the older call. The record behind "
                   "it names this wait's own target, and gives the function the program registered as {callback}, "
                   "which lies {where}.{caveat}")
BEHIND_CAVEAT = (" Where that function sits in the record is assumed from a known layout; it is not proven for this "
                 "Windows build.")
NO_FILE = signals.NO_FILE           # a callback in one of these kinds of region has no file name the reader read
# What the list to read first is, in words. The first text is the one it always had; it is true while every row
# listed lies in private memory (or none is listed). Where a listed row lies in a mapping whose file name was not
# read, or in no listed region, the words name the kinds of the rows listed, so they say no more than was read.
READ_FIRST_WHAT = "armed waits (verified) and armed timers whose function lies in no file"
READ_FIRST_WHERE = (("private_no_file", "in no file"),
                    ("mapped_no_file_name", "in mapped memory for which no file name was read"),
                    ("not_listed", "in no memory region the reader listed"))
# The capture's gap for armed rows whose function could not be named (signals.function_not_named): one line, with
# the count, so that the screen's NOT READ, the exit code and the note say what the missing marks rest on.
NOT_NAMED_GAP = ("%d armed rows have their function in a file whose list of functions was not read; none of them "
                 "could be named, so none could carry the named-function signal or the tool's one named match")
NOT_NAMED_GAP_ONE = ("1 armed row has its function in a file whose list of functions was not read; it could not be "
                     "named, so it could carry neither the named-function signal nor the tool's one named match")

STATEMENTS = {
    "armed_found": "{armed} armed registrations found ({verified} verified, {unverified} unverified{timers}).{gaps}",
    "undecided_rows_present": "None found, but {unknown} rows could not be decided. Absence is not established.",
    "none_found_coverage_partial": "None found, but not everything could be read: {gap_list}. Absence is not established.",
    "none_found_coverage_complete": "No armed thread-pool waits found. Everything this method looks at was read.",
    "not_analysed": "Not analysed: {gap_list}.",
}
# The one gap of a program the reader marked as ended (design/OWN-READER.md, rules A110, A116 and A117). Such a
# program is NOT ANALYSED, as it was before rule A107: the tool read no handle table of it, so it does not get
# the statement that means "nothing here". What rule A109 changed is the capture's handle count, which such a
# program no longer makes "not complete". The gap says what was seen and what was done: three fields of the
# kernel record, and that no handle table was read. Not "there was no handle table": the tool saw a null
# POINTER, and the three fields can be written (rule A111).
ENDED_GAP = ("its kernel record shows the signs of a program that has ended (a null handle-table pointer, an exit "
             "time set, no threads left), so the tool read no handle table of it")
# A file whose lines about such programs do not agree with each other was not written so by a reader (rules
# A113 and A117; tpwaits/facts.py, _settle_the_ended): each of its marked programs is not analysed, with this
# gap, and ONE gap of the capture gives every number the judge's side checked. It ends with ENDED_NOT_TAKEN,
# and ended_count_believed() below knows a header by that end.
ENDED_NOT_COUNTED = ("a line with its number says it had exited, and the file's lines about such programs do not "
                     "agree with each other (see capture_gaps)")
ENDED_NOT_TAKEN = "none of them is taken as ended"
ENDED_DOUBT = ("the facts file's lines about programs with the signs of having ended do not agree with each other "
               "(program numbers marked so, with no handle_error line: %d, of which %d have handle-table lines; "
               "the file's count of such programs: %s; marked program numbers that another program line has "
               "too: %d); " + ENDED_NOT_TAKEN)


def ended_doubt_text(doubt):
    """The capture's gap for facts.ended_doubt (what tpwaits/facts.py found not to agree): all four numbers in
    one text, so that it is true whichever of them is the cause, and names every cause when there are two.
    Each number is worded as what it counts: the second is counted among the program numbers of the first,
    and "handle-table lines" are the four kinds of facts.HANDLE_TABLE_KINDS."""
    return ENDED_DOUBT % (doubt["marked"], doubt["with_handles"], doubt["counted"], doubt["repeated"])


def ended_count_believed(header):
    """True when a findings header holds a count of programs marked as ended (handle_inventory.programs_ended)
    that the judge's side believed: a whole number above 0, and no line in capture_gaps saying it was not
    taken. The screen prints its ENDED line and the note its "Not examined" line only then (tpwaits/cli.py,
    tpwaits/note.py): neither may say a number the findings do not stand behind, and a count that is not a
    number must not stop either. Never raises: a header that is not built as report.build builds one (no
    inventory, gaps that are no list) gives False."""
    inventory = header.get("handle_inventory") if isinstance(header, dict) else None
    count = inventory.get("programs_ended") if isinstance(inventory, dict) else None
    gaps = header.get("capture_gaps") if isinstance(header, dict) else None
    if type(count) is not int or count <= 0 or not isinstance(gaps, list):
        return False
    return not any(isinstance(gap, str) and gap.endswith(ENDED_NOT_TAKEN) for gap in gaps)


def _where(region):
    """Where an address lies, as the words used in a sentence."""
    words = WHERE.get(region["kind"], WHERE["not_read"]).format(file=region.get("file"), offset=region.get("offset"))
    if region.get("function"):
        words += ", the start of its exported function " + region["function"]
    return words


def _target_words(trigger):
    if not trigger.get("address"):
        return "an unknown object"
    name = ' named "%s"' % trigger["name"] if trigger.get("name") else ""
    return "the %s%s at %s" % (trigger.get("type") or "object", name, trigger["address"])


# ---- building rows ---------------------------------------------------------------------------------------

def _row(facts, pid, packet, handle, kind, status, reason, checks=None, missing=None, edge=None,
         callback_position=None, held_by=None, row_id=None):
    """One finding. `edge` is the judge's verdict when there is one; callback_position is set only when
    the callback may be shown."""
    edge = edge or {}
    name = facts.procs.get(pid)
    target = unhx(edge.get("target")) if edge.get("target") else None
    target_name, target_type = facts.obj_name.get(target), edge.get("target_type") or facts.obj_type.get(target)
    walked = facts.objects.get(target) or {}

    # The callback is shown only when the layout says where it sits AND the program record names this very
    # packet back. Otherwise the bytes at that position belong to we-know-not-what.
    callback = unhx(edge["callback"]) if callback_position and edge.get("callback") else None
    region = facts.region_detail(pid, callback) if callback is not None else {"kind": "not_read"}
    file_name = region.get("file")
    if file_name:
        region = dict(region, file=clean(file_name))

    row = {
        "record": "finding",
        "id": row_id or "%s:%s:%s" % (pid, hx(packet), hx(handle)),
        "kind": kind, "status": status, "reason": reason,
        "checks": checks or {check: "not_applicable" for check in judge.CHECKS},
        "not_read": missing or [],
        "process": {"pid": pid, "name": clean(name)},
        "trigger": {"type": clean(target_type), "name": clean(target_name), "address": hx(target) if target else None,
                    "handles": edge.get("target_handles") or [], "signal_state": walked.get("signal_state"),
                    "signalled": None if walked.get("signal_state") is None else walked["signal_state"] > 0},
        "action": {"record": edge.get("tp_wait") if callback is not None else None, "callback": hx(callback),
                   "callback_position": callback_position if callback is not None else None,
                   "callback_region": region, "context": edge.get("context") if callback is not None else None},
        "evidence": {"packet": hx(packet), "packet_handle": hx(handle), "queue": edge.get("queue"),
                     "wait_type": edge.get("wait_type"), "block_state": edge.get("block_state")},
        "raw_text": {key: value for key, value in (("process.name", raw(name)), ("trigger.name", raw(target_name)),
                                                    ("action.callback_region.file", raw(file_name))) if value},
    }
    if held_by:
        row["evidence"]["packet_handle_held_by"] = held_by
    where = _where(region)
    caveat = ASSUMED_CAVEAT if callback_position == "assumed_from_known_layout" else ""
    row["sentence"] = SENTENCES[reason].format(
        pid=pid, name=row["process"]["name"], target=_target_words(row["trigger"]), callback=hx(callback),
        where=where, caveat=caveat, held_by=", ".join(str(p) for p in held_by or []))
    return row


def _rows_from_edges(facts, layout, info, lab_edges):
    """One row per verdict of the judge, plus the rows the judge has no place for."""
    confirmed = info["evidence"] != "not_confirmed"
    position = info["callback"]["position"]
    callback_established = position in CALLBACK_SHOWN
    block_off = layout["packet"]["block_off"]
    listed = facts.listed_blocks()
    rows = []

    def unread_packet_rows(packet, owners, why, short):
        """A packet that could not be read (or not far enough). If the kernel still lists a notification
        block at that packet, the wait IS armed: say so, rather than "unknown"."""
        entry = listed.get(packet + block_off)
        armed = entry is not None and entry[1]["wait_type"] == judge.WAIT_NOTIFICATION
        status, reason = (("armed_unverified", "packet_not_read_but_listed") if armed
                          else ("unknown", "packet_shorter_than_layout" if short else "packet_body_not_read"))
        note = [{"what": "the packet", "address": hx(packet), "why": why}]
        edge = {"target": hx(entry[0])} if armed else None
        for pid, handle in owners or [(None, None)]:
            rows.append(_row(facts, pid, packet, handle, "wait", status, reason, missing=note, edge=edge))

    unparsed = set(facts.packets_not_read)
    for edge in lab_edges:
        if edge["kind"] == "edge" and edge["pid"] is None:
            # The judge could not fit a wait block into the bytes that were read.
            packet = unhx(edge["packet"])
            unparsed.add(packet)
            unread_packet_rows(packet, facts.obj_handles.get(packet), "it was read short", short=True)
        elif edge["kind"] == "edge":
            rows.append(_row_for_edge(facts, layout, edge, confirmed, position if callback_established else None))
    for packet, lost in sorted(facts.packets_not_read.items()):
        owners = lost["owners"] or facts.obj_handles.get(packet)
        unread_packet_rows(packet, owners, lost["why"] or "not in the capture", short=False)

    # A notification block on a wait list that no packet accounts for. If it sits at a packet that could
    # not be read, the rows above already report it. Otherwise it is a waiter without a packet, and it
    # counts against every program that holds the completion port it is tied to.
    #
    # Often no program holds that queue at all. The lab has 50 to 79 such waiters in every capture, every
    # one of them waiting on a completion port (step 12b). Such a row has no program; the header counts them.
    for edge in lab_edges:
        if edge["kind"] != "orphan_block" or unhx(edge["block"]) - block_off in unparsed:
            continue
        queue, target = facts.kp(unhx(edge["queue"])), unhx(edge["listed_on"])
        holders = sorted({pid for pid, _ in facts.obj_handles.get(queue, ())})
        reason = "no_packet_for_this_waiter" if holders else "waiter_tied_to_no_program"
        for pid in holders or [None]:
            rows.append(_row(facts, pid, unhx(edge["block"]), None, "waiter_without_packet", "armed_unverified",
                             reason, edge={"target": hx(target), "queue": hx(queue)}))
    return rows + _port_holder_rows(facts, rows)


def _row_for_edge(facts, layout, edge, confirmed, callback_position):
    """The row for one verdict of the judge."""
    pid = edge["pid"]
    wow64 = bool((facts.proc_flags.get(pid) or {}).get("wow64"))
    timer = edge.get("target_type") in layouts.TIMER_TYPES
    checks, missing = judge.explain(facts, layout, edge, program_side=confirmed,
                                    callback_established=callback_position is not None)
    if (timer or wow64) and edge["status"] != "armed_verified":
        # By design this version does not read the thread pool's timer records or 32-bit programs' records.
        for check in judge.PROGRAM_SIDE:
            checks[check] = "not_applicable"
        missing = []
    reason = reason_for(edge, checks, confirmed, wow64, callback_position is not None)
    names_packet = checks["wait_names_this_packet"] == "pass"
    # Nearly every packet on a timer object belongs to the thread pool's own timer queue and points at no
    # wait record: a "timer_packet". But a program can also wait on a timer object like on any other
    # object (seen in the lab, step 12: one such wait in every capture). When the program's record
    # confirms that, the row is a "wait" like any other.
    kind = "timer_packet" if timer and edge["status"] != "armed_verified" else "wait"
    return _row(facts, pid, unhx(edge["packet"]), unhx(edge["packet_handle"]),
                kind, edge["status"], reason, checks, missing, edge,
                callback_position=callback_position if names_packet else None)


def _port_holder_rows(facts, rows):
    """Rows for programs that hold the completion port of an armed wait but not the handle to its packet.

    A wait's callback runs in the program whose thread pool listens on the completion port. Normally that
    program also holds the packet's handle. But a handle can be copied into another program and the
    original closed; the wait stays armed on the first program's port. Without this, that program would be
    reported as having nothing armed.

    Three reasons, by who is who:
      - the handle sits in Windows' own kernel program alone: common on a clean machine (the lab has 54 to
        116 in every capture);
      - the port holder IS the kernel program, and the handle sits in an ordinary program: the kernel
        program shares that program's port. Common where dwm.exe runs (27 in every Server 2025 capture,
        order a2). Nothing was copied; the program has its own row for the wait;
      - anything else, a handle in one ordinary program and the port in another: not seen in the lab;
        worth a look.
    """
    extra, seen = [], set()
    for row in rows:
        queue = row["evidence"].get("queue")
        if row["status"] not in ARMED or row["kind"] == "waiter_without_packet" or not queue:
            continue
        packet = unhx(row["evidence"]["packet"])
        owners = sorted({pid for pid, _ in facts.obj_handles.get(packet, ())})
        for holder in sorted({pid for pid, _ in facts.obj_handles.get(facts.kp(unhx(queue)), ())}):
            if holder in owners or (holder, packet) in seen:
                continue
            seen.add((holder, packet))
            if holder == SYSTEM_PID:
                reason = "port_also_held_by_kernel_program"
            elif owners == [SYSTEM_PID]:
                reason = "packet_handle_held_by_kernel_program"
            else:
                reason = "packet_handle_held_by_another_program"
            extra.append(_row(facts, holder, packet, None, "wait", "armed_unverified", reason,
                              edge={"target": row["trigger"]["address"], "queue": queue},
                              held_by=owners, row_id="%s:%s:via-port" % (holder, hx(packet))))
    return extra


# ---- looking behind Windows' helper ---------------------------------------------------------------------

def _look_behind(facts, rows, known, info):
    """Show the function behind Windows' helper, for waits made with the older call. Returns how many.

    WHAT THE LAB FOUND (order a7)
        RegisterWaitForSingleObject does not hand the program's function to the thread pool. It hands over a
        helper inside ntdll.dll, and as the context a small record of its own. That record holds the function
        the program registered, the program's context value, and a handle to the object waited on. On a
        clean machine more than half of all waits are of this kind, so without this step more than half of
        all rows would show the same helper and say nothing about what will really be called.

    THE CHECK
        The record must name this wait's OWN target back: the handle number it holds must be, in the
        kernel's handle table of that program, a handle to the very object the kernel's packet is armed
        on. That is the same kind of cross-check as the rest of the tool. A context that is not such a
        record does not pass it by luck, and then nothing is shown.

    WHAT IS STILL ASSUMED
        Where the function sits inside that record. Nothing in the kernel repeats it, so no capture can
        prove it. The position comes from a known layout (learned in the lab with an answer key) and the
        row says "assumed" unless this exact Windows build was tested in the lab with that layout.

    Nothing here changes a status or a reason: the wait is as armed, and as verified, as it was.
    """
    shapes = [(item.get("name"), item["registered_wait"]) for item in known if item.get("registered_wait")]
    # The layout that was chosen for this capture is tried first, so that a build the lab checked is
    # labelled through its own file and not through another build's that happens to hold the same numbers.
    shapes.sort(key=lambda shape: shape[0] != info.get("source"))
    found = 0
    for row in rows:
        action, target = row["action"], row["trigger"].get("address")
        if not shapes or not action.get("callback") or not action.get("context") or not target:
            continue
        pid, record, target = row["process"]["pid"], unhx(action["context"]), facts.kp(unhx(target))
        for source, shape in shapes:
            handle = facts.behind_word(pid, record + shape["handle_off"])
            held = facts.handles.get(pid, {}).get(handle) if handle else None
            if not held or held[1] != target:
                continue                                   # the record does not name this wait's own target
            callback = facts.behind_word(pid, record + shape["callback_off"])
            if callback is None or not layouts.USER_MIN <= callback <= layouts.USER_MAX:
                continue                                   # no program address there: not a function
            context = facts.behind_word(pid, record + shape["context_off"])
            region = facts.region_detail(pid, callback)
            file_name = region.get("file")
            if file_name:
                region = dict(region, file=clean(file_name))
                if raw(file_name):
                    row["raw_text"]["action.behind.callback_region.file"] = raw(file_name)
            lab_tested = info["evidence"] == "lab_tested" and info["source"] == source
            action["behind"] = {
                "made_with": "older_wait_call", "callback": hx(callback), "callback_region": region,
                "context": hx(context) if context is not None else None,
                "position": "lab_tested" if lab_tested else "assumed_from_known_layout"}
            row["sentence"] += BEHIND_SENTENCE.format(callback=hx(callback), where=_where(region),
                                                      caveat="" if lab_tested else BEHIND_CAVEAT)
            found += 1
            break
    return found


def _functions_named(facts, rows):
    """How many armed rows call the very start of an exported function, and which ones, most common first.

    "Its function" is the one behind Windows' helper where shown, else the callback. A count, not a verdict:
    which of these functions an ordinary program would hand to the thread pool is for the reader to judge.
    The file is named as the signals name it (signals.file_name), from its whole path.
    """
    counted = Counter()
    for row in rows:
        action = row["action"]
        if row["status"] not in ("armed_verified", timers.STATUS) or not action.get("callback"):
            continue
        region = (action.get("behind") or action)["callback_region"]
        if region.get("function"):
            counted["%s!%s" % (signals.file_name(facts, row, clean), region["function"])] += 1
    most = sorted(counted.items(), key=lambda item: (-item[1], item[0]))[:FUNCTIONS_SHOWN]
    return {"rows": sum(counted.values()), "by_function": dict(most)}


def _read_first(rows):
    """The rows to read first: armed, verified waits, and armed timers, whose function lies in memory that no file
    name was read for (signals.NO_FILE). The words say which kinds of region the rows listed lie in.

    "Its function" is the function behind Windows' helper where one is shown, and otherwise the callback
    itself. On twelve clean lab captures no ordinary Windows program had such a wait (order a6).
    This is a place to start reading, not a verdict: a callback inside a file can be hostile too.
    """
    listed, kinds = [], set()
    for row in rows:
        action = row["action"]
        if row["status"] not in ("armed_verified", timers.STATUS) or not action.get("callback"):
            continue
        region = (action.get("behind") or action)["callback_region"]
        if region["kind"] in NO_FILE:
            listed.append(row["id"])
            kinds.add(region["kind"])
    return {"what": _read_first_what(kinds), "count": len(listed), "rows": sorted(listed)}


def _read_first_what(kinds):
    """The words for the list to read first, given the kinds of region its rows lie in."""
    if kinds <= {"private_no_file"}:
        return READ_FIRST_WHAT
    return ("armed waits (verified) and armed timers whose function lies "
            + ", or ".join(words for kind, words in READ_FIRST_WHERE if kind in kinds))


# ---- the statement per program ---------------------------------------------------------------------------

def _process(facts, pid, rows):
    """One program's line: its counts, what could not be read (the "gaps"), and its statement.

    Only "none_found_coverage_complete" means nothing is armed here. Every gap below blocks it.
    """
    flags = facts.proc_flags.get(pid) or {}
    counts = defaultdict(int)
    for row in rows:
        counts[row["status"]] += 1
    unverified = [row for row in rows if row["status"] == "armed_unverified"]

    gaps = []
    if facts.fmt != 4:
        gaps.append("what was not read (the facts file is the research format, which did not record it)")
    if pid in facts.tables_unread:
        gaps.append("its handle table")
    elif facts.pages_unreadable.get(pid):
        gaps.append("%d pages of its handle table" % facts.pages_unreadable[pid])
    untyped = sum(1 for record in facts.untyped if record.get("pid") == pid)
    if untyped:
        gaps.append("the type of %d of its handles" % untyped)
    if pid in facts.region_errors:
        gaps.append("part of its list of memory regions")
    # Memory that was not read matters where it changed an answer: on armed rows that could not be verified.
    unread = sum(1 for row in unverified if "not_read" in row["checks"].values() or row["not_read"])
    if unread:
        gaps.append("memory needed to verify %d armed rows" % unread)
    # Two kinds of row are unverified by design. A packet on a kernel timer object names no callback itself
    # (the timers on its queue have rows of their own, where the queue could be followed). A 32-bit
    # program's records are not read by this version.
    on_timers = sum(1 for row in unverified if row["reason"] == "timer_packet_program_side_not_read")
    if on_timers:
        gaps.append("what %d packets on kernel timer objects lead to, beyond the timer rows shown" % on_timers)
    bits_32 = sum(1 for row in unverified if row["reason"] == "program_32bit_not_supported")
    if bits_32:
        gaps.append("the program side of %d rows, which this version does not read" % bits_32)
    if counts["unknown"]:
        gaps.append("%d rows that could not be decided" % counts["unknown"])
    if any(row["kind"] == "waiter_without_packet" for row in rows):
        gaps.append("the packet behind a kernel waiter")

    armed = counts["armed_verified"] + counts["armed_unverified"] + counts[timers.STATUS]
    # A program the reader marked as ended (rules A110 and A116): it marks a program exited only when its record
    # shows all three signs (a null handle-table pointer, an exit time, no threads left), and writes no
    # handle_error line for it (rule A109). There was no handle table to read, so the program is not analysed,
    # and its line gives that one gap and no other: not a region error either, because the regions of a program
    # answer where a callback lies, and a program with no row asks nothing. What rule A109 changed is the
    # capture's handle count (tpwaits/collect.py); this line keeps the statement it had before rule A107
    # ("it had exited and has no handle table"), with a reason that says what was seen. facts.ended holds
    # such programs only when the file's lines about them agree with each other (rules A113 and A117,
    # tpwaits/facts.py). A file a reader wrote before rule A107 marks a program WITH a handle_error line, and
    # is judged as it was then (the branch below this one).
    #
    # A marked program with ROWS (rule A119). No reader writes one: a marked program gets its program line and
    # its regions, and nothing else (tpwaits/collect.py). A file made by hand can hold one, through timer lines
    # or through handle lines. Its rows decide the statement, as for any program, and the mark still blocks
    # "complete": no handle table of it was read, whatever its rows say. So no file with a marked program is
    # called settled, and the screen's ENDED line ("so the run is not settled") is never printed beside exit
    # code 0.
    mark = ENDED_GAP if pid in facts.ended else ENDED_NOT_COUNTED if pid in facts.ended_not_believed else None
    if mark and rows:
        gaps.append(mark)
    if armed:
        statement = "armed_found"
    elif mark and not rows:
        statement, gaps = "not_analysed", [mark]
    elif pid in facts.tables_unread and not rows:
        statement = "not_analysed"
        # A facts file written before rule A107 marks exited on a null pointer alone, WITH a handle_error line:
        # it is judged as it was then.
        gaps = ["it had exited and has no handle table" if flags.get("exited") else "its handle table could not be read"]
    elif counts["unknown"]:
        statement = "undecided_rows_present"
    else:
        statement = "none_found_coverage_partial" if gaps else "none_found_coverage_complete"

    return {"record": "process", "pid": pid, "name": clean(facts.procs.get(pid)),
            "flags": {"wow64": flags.get("wow64"), "exited": flags.get("exited", False)},
            "counts": {status: counts[status] for status in ("armed_verified", "armed_unverified", timers.STATUS,
                                                             "not_armed", "unknown")},
            "coverage": {"complete": not gaps and statement != "not_analysed", "gaps": gaps},
            "statement": statement,
            "sentence": STATEMENTS[statement].format(
                armed=armed, verified=counts["armed_verified"], unverified=counts["armed_unverified"],
                unknown=counts["unknown"], gap_list="; ".join(gaps),
                timers=", %d timers by the program's own record" % counts[timers.STATUS] if counts[timers.STATUS] else "",
                gaps=" Not read: %s." % "; ".join(gaps) if gaps else "")}


def _capture_gaps(facts, rows):
    """What could not be read that belongs to no single program. Any of these means: not settled."""
    gaps = []
    if facts.programs_unreadable:
        gaps.append("%d programs could not be read at all and appear nowhere below" % facts.programs_unreadable)
    if not facts.inventory.get("complete"):
        gaps.append("the handle count is not complete (see handle_inventory)")
    if facts.ended_doubt is not None:
        gaps.append(ended_doubt_text(facts.ended_doubt))
    # Rows under no program, other than the waiters counted by _waiters_with_no_program below.
    homeless = sum(1 for row in rows if row["process"]["pid"] is None and row["kind"] != "waiter_without_packet")
    if homeless:
        gaps.append("%d rows belong to no program that was read" % homeless)
    # Armed rows whose function could not be named: without this line a missing named-function signal or a
    # missing match would be silent (signals.py, "What could not be checked").
    not_named = sum(1 for row in rows if signals.function_not_named(row))
    if not_named:
        gaps.append(NOT_NAMED_GAP_ONE if not_named == 1 else NOT_NAMED_GAP % not_named)
    return gaps


def _waiters_with_no_program(rows):
    """Kernel waiters whose queue no program holds: how many, and what kind of object each waits on.

    Nothing about them was "not read", so they are not a capture gap. But no program accounts for them
    either, so a capture that has any is not settled. What the lab saw: 50 to 79 in every capture, all
    waiting on completion ports (type "IoCompletion"). One waiting on anything else would be new.
    """
    waiting_on = defaultdict(int)
    for row in rows:
        if row["kind"] == "waiter_without_packet" and row["process"]["pid"] is None:
            waiting_on[row["trigger"]["type"] or "unknown"] += 1
    return {"count": sum(waiting_on.values()), "waiting_on": dict(waiting_on)}


# ---- the whole result ------------------------------------------------------------------------------------

def build(facts, known=None, explicit=None, min_waits=layouts.MIN_WAITS, ratio=layouts.FIT_RATIO):
    """Judge the facts. Returns {"findings": [...], "lab_edges": [...] or None, "layout": info}.

    findings is a list of records: one "header", then for each program one "process" record followed by
    its "finding" rows.
    """
    layout, info = layouts.choose(facts, known, explicit, min_waits, ratio)

    if layout["packet"]["block_off"] is None:
        # The capture shows too few armed packets to say where the wait block sits in a packet. Nothing can
        # be judged, and nothing is called "not armed".
        lab_edges = None
        rows = [_row(facts, pid, packet, handle, "wait", "unknown", "packet_layout_not_confirmed")
                for packet in sorted(facts.packets)
                for pid, handle in facts.obj_handles.get(packet) or [(None, None)]]
    else:
        lab_edges = judge.edges(facts, layout)
        rows = _rows_from_edges(facts, layout, info, lab_edges)

    known_layouts = layouts.load_known() if known is None else list(known)
    behind = _look_behind(facts, rows, known_layouts, info)
    # Thread-pool timers: rows of their own kind and their own status (see timers.py for why).
    timer_rows, timer_summary = timers.build(facts, known_layouts, info, rows, clean, raw, _where)
    rows = rows + timer_rows
    # Signals: checkable facts that make a row worth reading first (see signals.py). They change no status.
    signal_summary = signals.build(facts, rows, clean, raw, _where)
    # The one named match (see matches.py): the rows the tool calls suspicious, and the order to read in.
    suspicious, read_first_order = matches.build(rows, _where)

    by_pid = defaultdict(list)
    for row in rows:
        by_pid[row["process"]["pid"]].append(row)
    taken = facts.meta.get("capture_taken")
    header = {"record": "header", "schema": SCHEMA, "tool": "tpwaits " + __version__, "facts_format": facts.fmt,
              "coverage_recorded": facts.fmt == 4, "build": facts.meta.get("build"), "layout": info,
              "capture_taken": taken if taken in CAPTURE_TAKEN else "not_known",
              "capture_gaps": _capture_gaps(facts, rows), "waiters_with_no_program": _waiters_with_no_program(rows),
              "handle_inventory": facts.inventory,
              "behind_helper": {"older_wait_call": behind, "timer_queue_timer": timer_summary.pop("behind")},
              "timers": timer_summary, "read_first": _read_first(rows), "signals": signal_summary,
              "suspicious": suspicious, "read_first_order": read_first_order,
              "functions_named": _functions_named(facts, rows),
              # The capture's own clocks, as the reader found them (100-nanosecond units; None if not read).
              "capture_clocks": {"since_start": facts.meta.get("interrupt_time"), "wall_clock": facts.meta.get("system_time")}}
    # The own reader's one handle walk, named where a person reads (rule A53: the owner's "Yes, and name it").
    # Only for its exact text: the plugin's findings stay the same bytes as before, with no such key.
    if facts.meta.get("handle_source") == OWN_HANDLE_SOURCE:
        header["handle_walk"] = ONE_HANDLE_WALK

    findings = [header]
    for pid in sorted(facts.procs):
        findings.append(_process(facts, pid, by_pid.get(pid, [])))
        findings.extend(sorted(by_pid.get(pid, []), key=lambda row: row["id"]))
    # Rows whose program was never read (or that have none) come last, under no program line.
    for pid in sorted((p for p in by_pid if p not in facts.procs), key=lambda p: (p is None, p or 0)):
        findings.extend(sorted(by_pid[pid], key=lambda row: row["id"]))
    return {"findings": findings, "lab_edges": lab_edges, "layout": info}


def exit_code(findings):
    """0: everything is settled. 3: something is undecided, partial or unread, or the layout was not confirmed.

    "Settled" needs all of: a confirmed layout; nothing unread at the level of the whole capture; no kernel
    waiter that no program accounts for; and every program either has armed rows with nothing unread, or
    has none with everything read.
    """
    header = findings[0]
    programs = [record for record in findings if record["record"] == "process"]
    settled = (header["layout"]["evidence"] != "not_confirmed" and not header["capture_gaps"]
               and not header["waiters_with_no_program"]["count"]
               and all(p["coverage"]["complete"] for p in programs))
    return 0 if settled else 3


def to_bytes(records):
    """Records as JSON lines. Keys are sorted, so the same records always give the same bytes."""
    return "".join(json.dumps(record, sort_keys=True) + "\n" for record in records).encode("utf-8")


def write(path, records):
    """Write records as JSON lines. Returns the SHA-256 of the bytes written, the way the research tool did."""
    data = to_bytes(records)
    with open(path, "wb") as stream:
        stream.write(data)
    return hashlib.sha256(data).hexdigest()


def table(findings):
    """Rows for a screen table: a line per program (level 0) and its findings under it (level 1).

    Every row is (pid, name, status, reason, trigger, callback, detail): one int and six strings, which is
    what the Volatility plugin's table declares.
    """
    for record in findings:
        if record["record"] == "process":
            yield 0, (record["pid"], record["name"] or "", record["statement"], "", "", "", record["sentence"])
        elif record["record"] == "finding":
            trigger, action = record["trigger"], record["action"]
            what = "%s %s" % (trigger.get("type") or "?", trigger.get("name") or trigger.get("address") or "")
            if record["kind"] == "timer" and trigger.get("due_in_seconds") is not None:
                what = "Timer, due in about %d s" % trigger["due_in_seconds"]
            pid = record["process"]["pid"]
            where = (action["callback_region"]["kind"] if action.get("callback") else "")
            if record.get("signals"):
                where += " | signals: " + ", ".join(signal["signal"] for signal in record["signals"])
            if record.get("suspicious"):
                where += " | SUSPICIOUS"
            yield 1, (pid if pid is not None else -1, record["process"]["name"] or "", record["status"],
                      record["reason"], what.strip(), action.get("callback") or "", where)
