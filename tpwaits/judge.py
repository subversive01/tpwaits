"""tpwaits.judge -- decide, for every wait packet, whether a wait is armed. Standard library only.

HOW A WAIT LOOKS IN MEMORY
    A program asks the Windows thread pool: "when this object is signalled, run this callback". While that
    wait is armed, Windows keeps two records of it.

      In the kernel: a "wait completion packet". Inside it is a wait block. The wait block is linked into
      the wait list of the object being waited on (the "target"), and it names the completion port the
      thread pool listens on (the "queue"). The packet also carries pointers into the program's memory.

      In the program: the thread pool's own record of the wait (Microsoft calls it TP_WAIT). It holds the
      callback and its context, the handle of the target and the handle of the packet.

    A "layout" tells this module where those fields sit. It comes from layout.py.

THE FOUR STATUSES
    armed_verified     the packet is on its target's wait list, and all eight checks pass
    armed_unverified   the packet is on its target's wait list, and at least one check does not pass
    not_armed          the packet names no target; or its target's list was read in full and it is not there
    unknown            whether the packet is on a wait list could not be decided

TWO FUNCTIONS, TWO JOBS
    edges()   decides every status. Its statements are the frozen research tool's (wdt_core.py r3,
              function extract), kept one for one; only comments were added. tests/test_differential.py
              holds it to the frozen file byte for byte. DO NOT "improve" it: seven blind lab runs were
              passed by exactly this logic.
    explain() decides nothing. For one edge it says, check by check, WHY: "pass", "fail" (the memory was
              read and it disagrees), "not_read" (the memory was not there) or "not_applicable". A check
              that is "pass" in explain() is exactly a check that passed in edges().
"""
import struct
from collections import defaultdict

from .facts import hx, unhx

WAIT_NOTIFICATION = 2             # the kind of wait block that reports to a completion port
LAB_EDGE_TOOL = "wdt_core r3"     # the lab-edge format is r3's, tool name included, so old hashes still match

# The eight checks, by the names the research tool gave them. None is renamed, merged or dropped.
CHECKS = ("notification_block", "queue_is_completion_port", "process_holds_the_port",
          "packet_points_at_one_wait", "wait_names_this_packet", "wait_names_this_target",
          "callback_and_context_read", "list_and_block_agree")
# The four that need the program's own record, and so a confirmed layout.
PROGRAM_SIDE = ("packet_points_at_one_wait", "wait_names_this_packet", "wait_names_this_target",
                "callback_and_context_read")


def block_at(body, offset, kwb, kp=lambda value: value):
    """The kernel wait block that sits at `offset` inside a packet's bytes, or None if it does not fit.

    kwb gives where each field of a wait block sits; it comes from Microsoft's symbols for this kernel.
    """
    if offset is None or offset < 0 or offset + kwb["size"] > len(body):
        return None
    q = lambda member, extra=0: kp(struct.unpack_from("<Q", body, offset + kwb[member] + extra)[0])
    return {"flink": q("WaitListEntry"), "blink": q("WaitListEntry", 8),
            "wait_type": body[offset + kwb["WaitType"]], "block_state": body[offset + kwb["BlockState"]],
            "queue": q("NotificationQueue"), "object": q("Object")}


def edges(facts, layout):
    """Judge every wait packet. Returns edges, orphan blocks and one summary, in r3's format.

    An "edge" is one packet as seen from one program that holds a handle to it.
    The statements below are r3's. Only the comments are new.
    """
    kwb, pk, tp = layout["kwait_block"], layout["packet"], layout["tp_wait"]
    listed = facts.listed_blocks()
    edges, block_of_packet = [], {}
    states = {"listed": defaultdict(int), "not_listed": defaultdict(int)}

    for packet in sorted(facts.packets):
        body = facts.packets[packet]
        block = block_at(body, pk["block_off"], kwb, facts.kp)
        if block is None:
            edges.append({"kind": "edge", "status": "unknown", "packet": hx(packet), "pid": None, "tp_wait": None,
                          "failed": ["packet body shorter than the layout"], "why_unknown": "packet_shorter_than_layout"})
            continue
        base = packet + pk["block_off"]
        block_of_packet[base] = packet
        target, queue = block["object"], block["queue"]
        target_record = facts.objects.get(target)
        why_unknown = None
        # Is the packet's wait block on a wait list? Three answers: yes, no, cannot tell.
        if base in listed:
            linked = True
        elif target == 0:
            linked = False
        elif target_record is not None and target_record.get("wait_list") is not None \
                and not target_record.get("wait_list_error"):
            linked = False
        else:
            linked = None            # the target's wait list was not walked, so we cannot tell
            if target_record is not None:
                why_unknown = "target_wait_list_not_read"
            elif target in facts.obj_type:
                why_unknown = "target_has_a_handle_but_no_wait_list_record"
            else:
                why_unknown = "target_has_no_handle_record"
        states["listed" if linked else "not_listed"][block["block_state"]] += 1

        # The program's record: every pointer word the layout names must lead to the same record address.
        pw = facts.kwords(body)
        pointed = {pw.get(o, 0) - d if pw.get(o) else None for o, d in pk["refs"]}
        wait = pointed.pop() if len(pointed) == 1 else None

        for pid, handle in facts.obj_handles.get(packet, []):
            checks = {
                "notification_block": block["wait_type"] == WAIT_NOTIFICATION,
                "queue_is_completion_port": facts.obj_type.get(queue) == "IoCompletion",
                "process_holds_the_port": any(owner == pid for owner, _ in facts.obj_handles.get(queue, ())),
                "packet_points_at_one_wait": wait is not None,
            }
            callback = context = None
            if wait is not None:
                checks["wait_names_this_packet"] = facts.uword(pid, wait + tp["waitpkt_off"]) == handle
                if tp.get("handle_off") is not None:
                    held = facts.handles.get(pid, {}).get(facts.uword(pid, wait + tp["handle_off"]))
                    checks["wait_names_this_target"] = bool(held) and held[1] == target
                callback = facts.uword(pid, wait + tp["callback_off"])
                context = facts.uword(pid, wait + tp["context_off"])
                checks["callback_and_context_read"] = callback is not None and context is not None
            if linked:
                checks["list_and_block_agree"] = listed[base][0] == target
            failed = sorted(name for name, good in checks.items() if not good)
            if linked:
                status = "armed_unverified" if failed else "armed_verified"
            else:
                status = "not_armed" if linked is False else "unknown"
            edge = {
                "kind": "edge", "status": status, "pid": pid, "process": facts.procs.get(pid),
                "tp_wait": hx(wait), "packet": hx(packet), "packet_handle": hx(handle),
                "target": hx(target), "target_type": facts.obj_type.get(target),
                "target_name": facts.obj_name.get(target),
                "target_handles": sorted(hx(h) for owner, h in facts.obj_handles.get(target, ()) if owner == pid),
                "queue": hx(queue), "callback": hx(callback), "callback_region": facts.region(pid, callback),
                "context": hx(context), "wait_type": block["wait_type"], "block_state": block["block_state"],
                "failed": failed,
            }
            if status == "unknown":
                edge["why_unknown"] = why_unknown
            edges.append(edge)

    # The other direction: every notification block found on a wait list should belong to a packet we hold.
    orphans = [{"kind": "orphan_block", "block": hx(base), "listed_on": hx(obj), "queue": block["queue"]}
               for base, (obj, block) in sorted(listed.items())
               if block["wait_type"] == WAIT_NOTIFICATION and base not in block_of_packet]
    by_status, unknown_reasons = defaultdict(int), defaultdict(int)
    for edge in edges:
        by_status[edge["status"]] += 1
        if edge["status"] == "unknown":
            unknown_reasons[edge["why_unknown"]] += 1
    summary = {"kind": "summary", "build_key": facts.build_key(), "packets": len(facts.packets),
               "edges_by_status": dict(by_status), "orphan_notification_blocks": len(orphans),
               "notification_blocks_on_wait_lists": sum(
                   1 for _, block in listed.values() if block["wait_type"] == WAIT_NOTIFICATION),
               "block_state_counts": {k: dict(v) for k, v in states.items()},
               "wait_lists_walked": sum(1 for r in facts.objects.values() if r.get("wait_list") is not None),
               "wait_lists_with_error": sum(1 for r in facts.objects.values() if r.get("wait_list_error")),
               "unknown_reasons": dict(unknown_reasons),
               "handle_inventory": facts.inventory, "handles_untyped": len(facts.untyped),
               "facts_errors": len(facts.errors), "tool": LAB_EDGE_TOOL}
    return edges + orphans + [summary]


def explain(facts, layout, edge, program_side=True, callback_established=True):
    """Say why: the eight checks for one edge, and a list of what could not be read.

    Returns (checks, missing). `checks` maps each check name to "pass", "fail", "not_read" or
    "not_applicable". `missing` is a list of {"what", "address", "why"} entries.

    program_side=False         no layout was confirmed for this capture, so the program's record is not
                               read at all: the four program-side checks are "not_read".
    callback_established=False the layout places the two handle fields, but not the callback: the callback
                               check is "not_read" and says so.

    This function decides nothing. It reads the same memory edges() read and reports each check in more
    detail. It never turns a "not read" into a "fail" or the other way round.
    """
    checks = {name: "not_applicable" for name in CHECKS}
    missing = []
    pid = edge.get("pid")
    if pid is None or edge.get("packet") is None:
        return checks, missing          # a packet that was read short: no check could be made

    kwb, pk, tp = layout["kwait_block"], layout["packet"], layout["tp_wait"]
    packet, handle = unhx(edge["packet"]), unhx(edge["packet_handle"])
    body = facts.packets[packet]
    block = block_at(body, pk["block_off"], kwb, facts.kp)
    base, target, queue = packet + pk["block_off"], block["object"], block["queue"]
    table_whole = facts.table_complete(pid)

    # ---- the kernel side: the packet's own bytes and the handle tables -------------------------------
    checks["notification_block"] = "pass" if block["wait_type"] == WAIT_NOTIFICATION else "fail"

    queue_type = facts.obj_type.get(queue)
    if queue_type == "IoCompletion":
        checks["queue_is_completion_port"] = "pass"
    elif queue == 0 or queue_type is not None:
        # A queue pointer of zero is a value that was read: the packet is tied to no queue (an idle
        # packet looks like this). A queue of another type was read too. Neither is "not read".
        checks["queue_is_completion_port"] = "fail"
    else:
        checks["queue_is_completion_port"] = "not_read"
        missing.append({"what": "the type of the queue object", "address": hx(queue),
                        "why": "no handle record names it"})

    if any(owner == pid for owner, _ in facts.obj_handles.get(queue, ())):
        checks["process_holds_the_port"] = "pass"
    elif queue != 0 and (queue_type is None or not table_whole):
        # We cannot say this program does not hold the port if the port is unknown to every handle
        # table, or if part of this program's own handle table could not be read.
        checks["process_holds_the_port"] = "not_read"
    else:
        checks["process_holds_the_port"] = "fail"

    listed = facts.listed_blocks()
    if base in listed:
        checks["list_and_block_agree"] = "pass" if listed[base][0] == target else "fail"

    # ---- the program side: only with a confirmed layout ----------------------------------------------
    if not program_side:
        for name in PROGRAM_SIDE:
            checks[name] = "not_read"
        return checks, missing

    if any(offset + 8 > len(body) for offset, _ in pk["refs"]):
        # The packet was read far enough for its wait block but not for its pointer words.
        checks["packet_points_at_one_wait"] = "not_read"
        missing.append({"what": "the packet's pointers to the program record", "address": hx(packet),
                        "why": "the packet was not read that far"})
        return checks, missing
    pw = facts.kwords(body)
    pointed = {pw.get(o, 0) - d if pw.get(o) else None for o, d in pk["refs"]}
    wait = pointed.pop() if len(pointed) == 1 else None
    if wait is None:
        checks["packet_points_at_one_wait"] = "fail"
        return checks, missing
    checks["packet_points_at_one_wait"] = "pass"

    names_packet = facts.uword(pid, wait + tp["waitpkt_off"])
    names_target = facts.uword(pid, wait + tp["handle_off"]) if tp.get("handle_off") is not None else None
    if names_packet == 0 and names_target == 0:
        # Both handle fields read as zero. A record of an armed wait always names its packet, so these
        # are not the record's real bytes: the page was not captured and came back as zeros.
        names_packet = names_target = None
        missing.append({"what": "the program record", "address": hx(wait), "why": "it reads as zeros"})
    else:
        for value, offset, what in ((names_packet, tp["waitpkt_off"], "the program record's packet handle"),
                                    (names_target, tp.get("handle_off"), "the program record's target handle")):
            if value is None and offset is not None:
                missing.append({"what": what, "address": hx(wait + offset), "why": "not in the capture"})

    checks["wait_names_this_packet"] = ("not_read" if names_packet is None
                                        else "pass" if names_packet == handle else "fail")
    if tp.get("handle_off") is not None:
        held = None if names_target is None else facts.handles.get(pid, {}).get(names_target)
        if names_target is None:
            checks["wait_names_this_target"] = "not_read"
        elif held and held[1] == target:
            checks["wait_names_this_target"] = "pass"
        else:
            # The record names a handle that is not the target's. That is a disagreement, unless this
            # program's handle table was only partly read: then the handle may simply be missing.
            checks["wait_names_this_target"] = "fail" if held or table_whole else "not_read"

    if not callback_established:
        checks["callback_and_context_read"] = "not_read"
        missing.append({"what": "the callback", "address": hx(wait),
                        "why": "its position in the program record is not established for this Windows build"})
    else:
        callback = facts.uword(pid, wait + tp["callback_off"])
        context = facts.uword(pid, wait + tp["context_off"])
        checks["callback_and_context_read"] = "pass" if callback is not None and context is not None else "not_read"
        for value, offset, what in ((callback, tp["callback_off"], "the callback"), (context, tp["context_off"], "the context")):
            if value is None:
                missing.append({"what": what, "address": hx(wait + offset), "why": "not in the capture"})
    return checks, missing
