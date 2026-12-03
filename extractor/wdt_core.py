#!/usr/bin/env python3
"""wdt_core.py -- research lane WDT (Windows dispatch research). Standard library only.

Works on the facts file written by the Volatility plugin wdtfacts (never on the capture itself).

  calibrate  learn where the fields sit, from run A, whose ground truth is open
  extract    list every thread-pool wait and say whether it is armed; needs no ground truth
  score      compare an extract with the ground truth of that run
  inspect    print the raw words around each known wait (a help when calibrate cannot decide)

An armed wait is reported as verified only when the kernel side and the process side agree:
the packet's wait block is on the wait list of the target object, it is a notification block
for a completion port the process holds, the packet points at a thread-pool wait in the process,
and that wait names the same packet (and the same target, where the layout lets us read it).

r2 (after run A on Windows Server 2022 build 20348). Two faults found by the first real capture:
  1. A kernel pointer read from memory carries sign-extension bits (0xffffd881...); the object addresses
     Volatility reports do not (0xd881...). r1 compared the two forms. Every kernel pointer is now brought
     to the short form before it is compared, here and in the plugin (facts format 2; format 1 is refused).
  2. Thread-pool waits can sit closer together than the 0x300-byte window, so a packet of the next wait
     looked like a packet of this one. Calibration now asks first for a packet that holds this wait's own
     address, and falls back to the window only if no packet does.
Two more changes guard against the same class of mix-up on the kernel side and against partly captured
user memory: calibration looks only at the part of a packet read that can belong to that packet (no body
is longer than the smallest distance between two packets; the plugin reads more than that), and it reads
a thread-pool wait word by word, so one missing page no longer hides the whole wait.
No check in extract or score was loosened.

r3 (after blind run B, which missed two armed waits): the r2 plugin took its list of handles from Volatility's
handle walk, which skips about one live object in 256 (those whose encoded type byte is stored as zero), and
it skipped an untyped entry silently. One skipped Event meant its wait list was never walked, so both waits
armed on it came out "unknown". The r3 plugin reads the handle tables itself (facts format 3, with an
"inventory" line of counts); this tool refuses formats 1 and 2, carries the inventory into the extract
summary, and says for every "unknown" edge why its target's wait list was not read. No check in extract or
score was changed. The layout profile format is unchanged (a profile learned by r2 is still readable, but
order amendment 3 learns a new one from r3 facts).
"""
import argparse
import hashlib
import json
import struct
import sys
from collections import defaultdict

ARMED = {"armed", "armed_timeout", "rearmed"}
IDLE = {"never_armed", "disarmed", "spent"}
MARKER = 0x574454            # "WDT": top three bytes of every context value the specimen makes
WAIT_NOTIFICATION = 2
WINDOW = 0x300
TOOL = "wdt_core r3"
FACTS_FORMAT = 3
KERNEL_FLOOR = 0xFFFF800000000000     # a 64-bit value at or above this is a sign-extended kernel pointer


def hx(value):
    return None if value is None else "0x%x" % value


def unhx(text):
    return None if text is None else int(text, 16)


def words(data):
    return {o: struct.unpack_from("<Q", data, o)[0] for o in range(0, len(data) - 7, 8)}


class Facts:
    def __init__(self, path):
        self.meta = None
        self.procs = {}
        self.handles = defaultdict(dict)        # pid -> handle -> (type, object)
        self.obj_handles = defaultdict(list)    # object -> [(pid, handle)]
        self.obj_type, self.obj_name = {}, {}
        self.objects, self.packets = {}, {}
        self.umem, self.vads = defaultdict(list), defaultdict(list)
        self.errors = []
        self.inventory = None                   # the plugin's handle-inventory counts (format 3)
        self.untyped = []                       # in-use handle entries whose type could not be read
        self.mask = (1 << 48) - 1
        with open(path, encoding="utf-8") as stream:
            for line in stream:
                if not line.strip():
                    continue
                r = json.loads(line)
                kind = r["kind"]
                if kind == "meta":
                    self.meta = r
                    if r.get("format") != FACTS_FORMAT:
                        raise SystemExit("refused: this facts file is format %r; this tool reads format %d. "
                                         "Run the r3 plugin on the capture again." % (r.get("format"), FACTS_FORMAT))
                    self.mask = unhx(r.get("address_mask")) or self.mask
                elif kind == "proc":
                    self.procs[r["pid"]] = r["name"]
                elif kind == "handle":
                    obj, handle = self.kp(unhx(r["obj"])), unhx(r["h"])
                    self.handles[r["pid"]][handle] = (r["type"], obj)
                    self.obj_handles[obj].append((r["pid"], handle))
                    self.obj_type[obj] = r["type"]
                    if r.get("name"):
                        self.obj_name[obj] = r["name"]
                elif kind == "object":
                    self.objects[self.kp(unhx(r["obj"]))] = r
                elif kind == "packet":
                    self.packets[self.kp(unhx(r["obj"]))] = bytes.fromhex(r["body"])
                elif kind == "umem":
                    self.umem[r["pid"]].append((unhx(r["addr"]), bytes.fromhex(r["hex"]), r.get("holes") or []))
                elif kind == "vad":
                    self.vads[r["pid"]].append((unhx(r["start"]), unhx(r["end"]), r.get("file"), r.get("private")))
                elif kind == "inventory":
                    self.inventory = {k: v for k, v in r.items() if k != "kind"}
                elif kind == "handle_untyped":
                    self.untyped.append(r)
                elif kind.endswith("_error"):
                    self.errors.append(r)
        if self.meta is None:
            raise SystemExit("facts file has no meta line")
        if self.inventory is None:
            raise SystemExit("refused: this facts file has no inventory line (the plugin did not finish its handle walk)")
        self.kwb = self.meta["offsets"]["kwait_block"]

    def kp(self, value):
        """A kernel pointer in the short form Volatility uses for object addresses; anything else unchanged."""
        return value & self.mask if value is not None and value >= KERNEL_FLOOR else value

    def kwords(self, data):
        """The 8-byte words of a piece of kernel memory, kernel pointers in the short form."""
        return {o: self.kp(v) for o, v in words(data).items()}

    def build_key(self):
        build = self.meta.get("build") or {}
        return "|".join(str(build.get(k)) for k in ("pdb_guid", "pdb_age", "nt_build_lab"))

    def uread(self, pid, address, length):
        for start, data, holes in self.umem.get(pid, ()):
            if start <= address and address + length <= start + len(data):
                offset = address - start
                if any(h < offset + length and offset < h + n for h, n in holes):
                    continue
                return data[offset:offset + length]
        return None

    def uword(self, pid, address):
        raw = self.uread(pid, address, 8)
        return None if raw is None else struct.unpack("<Q", raw)[0]

    def region(self, pid, address):
        if address is None:
            return {"kind": "unknown"}
        for start, end, file_name, private in self.vads.get(pid, ()):
            if start <= address <= end:
                return {"kind": "file", "file": file_name} if file_name else {"kind": "private"}
        return {"kind": "unknown"}

    def listed_blocks(self):
        """Wait-block address -> (object it is listed on, the block as the walk read it)."""
        out = {}
        for obj, record in self.objects.items():
            for block in record.get("wait_list") or []:
                out[self.kp(unhx(block["block"]))] = (obj, block)
        return out


def block_at(body, offset, kwb, kp=lambda value: value):
    if offset is None or offset < 0 or offset + kwb["size"] > len(body):
        return None
    q = lambda member, extra=0: kp(struct.unpack_from("<Q", body, offset + kwb[member] + extra)[0])
    return {"flink": q("WaitListEntry"), "blink": q("WaitListEntry", 8),
            "wait_type": body[offset + kwb["WaitType"]], "block_state": body[offset + kwb["BlockState"]],
            "queue": q("NotificationQueue"), "object": q("Object")}


def load_truth(path):
    metas, events, waits = {}, {}, []
    with open(path, encoding="utf-8", errors="replace") as stream:
        for line in stream:
            line = line.strip()
            if line.startswith("WDT-TRUTH "):
                line = line[len("WDT-TRUTH "):]
            if not line.startswith("{"):
                continue
            r = json.loads(line)
            if r["kind"] == "meta":
                metas[r["pid"]] = r
            elif r["kind"] == "event":
                events[(r["pid"], r["index"])] = r
            elif r["kind"] == "wait":
                waits.append(r)
    if not waits:
        raise SystemExit("ground-truth file holds no waits")
    return metas, events, waits


def event_identity(events, pid, index):
    seen = set()
    while events[(pid, index)]["dup_of"] >= 0 and index not in seen:
        seen.add(index)
        index = events[(pid, index)]["dup_of"]
    name = events[(pid, index)].get("name")
    return ("named", name) if name else ("anonymous", pid, index)


# ---- calibrate -------------------------------------------------------------------------------------

def packets_of(facts, pid):
    return [p for p in facts.packets if any(owner == pid for owner, _ in facts.obj_handles.get(p, ()))]


def packet_span(facts):
    """How much of a packet read can belong to the packet itself. Two packets never overlap, so no body is
    longer than the smallest distance between two of them; what the plugin read past that is the next
    allocation."""
    ordered = sorted(facts.packets)
    longest = max((len(body) for body in facts.packets.values()), default=0)
    return min([longest] + [b - a for a, b in zip(ordered, ordered[1:])])


def user_words(facts, pid, address, length=WINDOW):
    """The captured 8-byte words of user memory from address on; a word in a hole is simply absent."""
    out = {}
    for offset in range(0, length, 8):
        value = facts.uword(pid, address + offset)
        if value is not None:
            out[offset] = value
    return out


def calibrate(facts, truth):
    _, _, waits = truth
    kwb = facts.kwb
    listed = facts.listed_blocks()
    notes, found, used = [], {}, 0
    span = packet_span(facts)

    def cut(packet):
        return {o: v for o, v in facts.kwords(facts.packets[packet]).items() if o < span}

    def meet(key, values, whole=True):
        # A wait whose memory was captured whole must agree with the others (an empty answer empties the
        # result). A wait captured only in part adds what it can show and cannot veto what it cannot show.
        values = set(values)
        if values or whole:
            found[key] = values if key not in found else found[key] & values

    for w in waits:
        pid, wait = w["pid"], unhx(w["tp_wait"])
        tag = "wait %d of process %d" % (w["index"], pid)
        user = user_words(facts, pid, wait)
        whole = len(user) == WINDOW // 8
        if not user:
            notes.append(tag + ": its memory was not captured (expected for a wait that was never armed)")
        else:
            if not whole:
                notes.append(tag + ": %d of %d words of its memory were captured" % (len(user), WINDOW // 8))
            meet("callback", [o for o, v in user.items() if v == unhx(w["callback"])], whole)
            meet("context", [o for o, v in user.items() if v == unhx(w["context"])], whole)
        if w["state"] not in ARMED:
            continue
        arm = unhx(w["arm_handle"])
        entry = facts.handles.get(pid, {}).get(arm)
        if not entry or entry[0] != "Event":
            notes.append(tag + ": its event handle is not in the handle table")
            continue
        event = entry[1]
        naming = [(packet, pw) for packet, pw in ((p, cut(p)) for p in packets_of(facts, pid))
                  if event in pw.values()]
        # First choice: the packet holds this wait's own address. Only if no packet does: any address inside
        # the window (which the next wait in the same allocation can also fall into).
        matches = [(packet, pw) for packet, pw in naming if wait in pw.values()]
        if not matches:
            matches = [(packet, pw) for packet, pw in naming if any(wait <= v < wait + WINDOW for v in pw.values())]
        if len(matches) > 1 and user:
            # Still more than one: keep the packet this wait itself names by handle.
            named = [(packet, pw) for packet, pw in matches
                     if any(h in user.values() for owner, h in facts.obj_handles[packet] if owner == pid)]
            matches = named or matches
        if len(matches) != 1:
            notes.append(tag + ": %d packets name both this wait and its event (need exactly one)" % len(matches))
            continue
        packet, pw = matches[0]
        # The wait block is where the event pointer sits AND the block built around it is on the event's list.
        meet("object", [o for o, v in pw.items() if v == event
                        and listed.get(packet + o - kwb["Object"], (None,))[0] == event])
        meet("refs", [(o, v - wait) for o, v in pw.items() if wait <= v < wait + WINDOW])
        if user:
            meet("handle", [o for o, v in user.items() if v == arm], whole)
            mine = {h for owner, h in facts.obj_handles[packet] if owner == pid}
            meet("waitpkt", [o for o, v in user.items() if v in mine], whole)
        used += 1

    def pick(key):
        values = sorted(found.get(key) or [])
        return (values[0] if values else None), values

    obj, obj_all = pick("object")
    refs = sorted(found.get("refs") or [])
    callback, callback_all = pick("callback")
    context, context_all = pick("context")
    handle, handle_all = pick("handle")
    waitpkt, waitpkt_all = pick("waitpkt")
    missing = [label for label, value in (
        ("where the wait block sits in the packet", obj),
        ("the packet's pointer to the thread-pool wait", refs or None),
        ("where the callback sits in the thread-pool wait", callback),
        ("where the context sits in the thread-pool wait", context),
        ("where the thread-pool wait names its packet", waitpkt)) if value is None]
    if handle is None:
        notes.append("the thread-pool wait does not hold the target handle at a fixed place; "
                     "the target is then taken from the kernel side only")
    if not facts.inventory.get("complete"):
        notes.append("the handle inventory is not complete (see the inventory line of the facts file)")
    return {
        "format": 2, "tool": TOOL, "build_key": facts.build_key(), "build": facts.meta.get("build"), "kwait_block": kwb,
        "complete": not missing and used > 0, "missing": missing, "calibrated_armed_waits": used, "notes": notes,
        "packet": {"span": span, "block_off": None if obj is None else obj - kwb["Object"],
                   "object_word_candidates": obj_all, "refs": [list(r) for r in refs]},
        "tp_wait": {"callback_off": callback, "callback_candidates": callback_all,
                    "context_off": context, "context_candidates": context_all,
                    "handle_off": handle, "handle_candidates": handle_all,
                    "waitpkt_off": waitpkt, "waitpkt_candidates": waitpkt_all},
    }


# ---- extract ---------------------------------------------------------------------------------------

def extract(facts, profile):
    if profile.get("build_key") != facts.build_key():
        raise SystemExit("refused: the layout profile was learned on another Windows build")
    if not profile.get("complete"):
        raise SystemExit("refused: the layout profile is incomplete: " + "; ".join(profile.get("missing") or []))
    kwb, pk, tp = profile["kwait_block"], profile["packet"], profile["tp_wait"]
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
               "facts_errors": len(facts.errors), "tool": TOOL}
    return edges + orphans + [summary]


# ---- score -----------------------------------------------------------------------------------------

def score(records, truth):
    metas, events, waits = truth
    edges = [r for r in records if r.get("kind") == "edge"]
    summary = next((r for r in records if r.get("kind") == "summary"), {})
    by_wait = defaultdict(list)
    for edge in edges:
        if edge.get("tp_wait"):
            by_wait[(edge["pid"], unhx(edge["tp_wait"]))].append(edge)

    recovered, missed, false_verified, unverified_on_idle, unscored = [], [], [], [], []
    region_good = region_total = 0
    targets = defaultdict(set)
    expected = [w for w in waits if w["state"] in ARMED]
    for w in waits:
        key = (w["pid"], unhx(w["tp_wait"]))
        tag = "wait %d of process %d (%s)" % (w["index"], w["pid"], w["state"])
        verified = [e for e in by_wait.get(key, []) if e["status"] == "armed_verified"]
        unverified = [e for e in by_wait.get(key, []) if e["status"] == "armed_unverified"]
        if w["state"] in ARMED:
            why = []
            if len(verified) != 1:
                why.append("%d verified reports (%d unverified)" % (len(verified), len(unverified)))
            else:
                edge = verified[0]
                if unhx(edge["callback"]) != unhx(w["callback"]):
                    why.append("callback differs")
                if unhx(edge["context"]) != unhx(w["context"]):
                    why.append("context differs")
                if unhx(w["arm_handle"]) not in {unhx(h) for h in edge["target_handles"]}:
                    why.append("target is not the event the wait was armed on")
            if why:
                missed.append(tag + ": " + ", ".join(why))
                continue
            recovered.append(tag)
            targets[event_identity(events, w["pid"], w["event"])].add(unhx(edge["target"]))
            region_total += 1
            region = edge.get("callback_region") or {}
            if w["callback_kind"] == "module":
                region_good += region.get("kind") == "file" and (region.get("file") or "").lower().endswith("kernel32.dll")
            else:
                region_good += region.get("kind") == "private"
        elif w["state"] in IDLE:
            if verified:
                false_verified.append(tag + ": reported armed and verified")
            if unverified:
                unverified_on_idle.append(tag)
        else:
            unscored.append(tag)

    known = {(w["pid"], unhx(w["tp_wait"])) for w in waits}      # judged one by one above
    background = 0
    for edge in edges:
        if edge["status"] != "armed_verified" or edge["pid"] not in metas:
            continue
        context = unhx(edge.get("context")) or 0
        if (edge["pid"], unhx(edge["tp_wait"])) in known:
            continue
        if context >> 40 == MARKER:
            false_verified.append("process %d: verified wait at %s carries a specimen context (%s) but is not "
                                  "an armed wait of the specimen" % (edge["pid"], edge["tp_wait"], edge["context"]))
        else:
            background += 1

    grouping = ["event %r resolved to %d kernel objects" % (identity, len(objs))
                for identity, objs in targets.items() if len(objs) != 1]
    owner = defaultdict(set)
    for identity, objs in targets.items():
        for obj in objs:
            owner[obj].add(identity)
    grouping += ["kernel object %s stands for %d different events" % (hx(obj), len(ids))
                 for obj, ids in owner.items() if len(ids) != 1]

    passed = bool(expected) and len(recovered) == len(expected) and not false_verified and not grouping
    return {
        "verdict": "PASS" if passed else "FAIL",
        "armed_waits_expected": len(expected), "armed_waits_recovered": len(recovered),
        "missed": missed, "false_verified": false_verified, "grouping_errors": grouping,
        "idle_waits_checked": sum(1 for w in waits if w["state"] in IDLE),
        "idle_waits_reported_armed_but_unverified": unverified_on_idle, "unscored": unscored,
        "callback_region_correct": region_good, "callback_region_checked": region_total,
        "other_verified_waits_in_specimen_processes": background,
        "whole_capture": summary,
    }


# ---- inspect ---------------------------------------------------------------------------------------

def inspect(facts, truth, only):
    _, _, waits = truth
    for w in waits:
        if only is not None and w["index"] != only:
            continue
        pid, wait = w["pid"], unhx(w["tp_wait"])
        print("== wait %d of process %d, state %s, thread-pool wait %s, callback %s, context %s, handle %s"
              % (w["index"], pid, w["state"], w["tp_wait"], w["callback"], w["context"], w["arm_handle"]))
        entry = facts.handles.get(pid, {}).get(unhx(w["arm_handle"]))
        event = entry[1] if entry else None
        print("   event object:", hx(event))
        walked = facts.objects.get(event) if event is not None else None
        if walked is not None:
            blocks = walked.get("wait_list")
            print("   its wait list as walked: %s, signal state %s, error %s" % (
                "not read" if blocks is None else "%d block(s): %s" % (len(blocks), ", ".join(b["block"] for b in blocks)),
                walked.get("signal_state"), walked.get("wait_list_error")))
        head = None if event is None else event + ((facts.meta["offsets"].get("dispatcher_header") or {})
                                                   .get("WaitListHead", 0x8))
        user = user_words(facts, pid, wait)
        if not user:
            print("   thread-pool wait memory: not captured")
        else:
            for o, v in sorted(user.items()):
                if not v:
                    continue
                held = facts.handles.get(pid, {}).get(v)
                note = ("callback" if v == unhx(w["callback"]) else "context" if v == unhx(w["context"])
                        else "handle to %s %s" % (held[0], hx(held[1])) if held
                        else "inside this wait (+0x%x)" % (v - wait) if wait <= v < wait + WINDOW else "")
                print("   wait+0x%03x  %016x  %s" % (o, v, note))
        span, listed = packet_span(facts), facts.listed_blocks()
        for packet in packets_of(facts, pid):
            pw = facts.kwords(facts.packets[packet])
            if not any(wait <= v < wait + WINDOW for v in pw.values()) and (event is None or event not in pw.values()):
                continue
            on_list = ["+0x%x on the list of %s" % (o, hx(listed[packet + o][0]))
                       for o in range(0, len(facts.packets[packet]), 8) if packet + o in listed]
            print("   packet %s (handles %s); wait blocks found by the list walks: %s" % (hx(packet), ", ".join(
                hx(h) for owner, h in facts.obj_handles[packet] if owner == pid), ", ".join(on_list) or "none"))
            for o, v in sorted(pw.items()):
                if not v:
                    continue
                note = ("this event" if v == event else "wait-list head of this event" if v == head
                        else "this wait (+0x%x)" % (v - wait) if wait <= v < wait + WINDOW
                        else facts.obj_type.get(v, "")
                        or ("inside this packet (+0x%x)" % (v - packet) if packet <= v < packet + 0x100 else "")
                        or ("another packet of this process" if v in facts.packets else ""))
                print("   pkt+0x%03x   %016x  %s%s" % (o, v, note, "" if o < span else "  [past this packet: next allocation]"))


# ---- command line ----------------------------------------------------------------------------------

def write_json_lines(path, records):
    data = "".join(json.dumps(r, sort_keys=True) + "\n" for r in records).encode("utf-8")
    with open(path, "wb") as stream:
        stream.write(data)
    return hashlib.sha256(data).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("calibrate"); p.add_argument("--facts", required=True)
    p.add_argument("--truth", required=True); p.add_argument("--out", required=True)
    p = sub.add_parser("extract"); p.add_argument("--facts", required=True)
    p.add_argument("--profile", required=True); p.add_argument("--out", required=True)
    p = sub.add_parser("score"); p.add_argument("--edges", required=True)
    p.add_argument("--truth", required=True); p.add_argument("--out", required=True)
    p = sub.add_parser("inspect"); p.add_argument("--facts", required=True)
    p.add_argument("--truth", required=True); p.add_argument("--wait", type=int)
    args = parser.parse_args(argv)

    if args.command == "calibrate":
        profile = calibrate(Facts(args.facts), load_truth(args.truth))
        with open(args.out, "w", encoding="utf-8") as stream:
            json.dump(profile, stream, indent=2, sort_keys=True)
        print("profile complete:", profile["complete"])
        for line in profile["missing"] + profile["notes"]:
            print(" -", line)
        return 0 if profile["complete"] else 2
    if args.command == "extract":
        with open(args.profile, encoding="utf-8") as stream:
            profile = json.load(stream)
        records = extract(Facts(args.facts), profile)
        print("sha256 of", args.out, "=", write_json_lines(args.out, records))
        print(json.dumps(records[-1], sort_keys=True))
        return 0
    if args.command == "score":
        with open(args.edges, encoding="utf-8") as stream:
            records = [json.loads(line) for line in stream if line.strip()]
        result = score(records, load_truth(args.truth))
        with open(args.out, "w", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
        print(json.dumps({k: v for k, v in result.items() if k != "whole_capture"}, indent=2, sort_keys=True))
        return 0 if result["verdict"] == "PASS" else 1
    inspect(Facts(args.facts), load_truth(args.truth), args.wait)
    return 0


if __name__ == "__main__":
    sys.exit(main())
