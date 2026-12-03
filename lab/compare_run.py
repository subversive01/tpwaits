#!/usr/bin/env python3
"""lab/compare_run.py -- the reader check: the new reader and judge against the frozen research run.

WHEN
    In the lab, with the answers open, before any freeze (DESIGN.md step 12; lab/STEP12-ORDER.md step 5).
    One capture at a time. The frozen research tool ("r3") already produced a facts file and an edges file
    for it. The new reader has now produced a facts file and a findings file for the same capture.

WHAT MUST HOLD
    Facts.    Everything both formats share must be identical: the Windows identity and structure offsets,
              every handle, every wait list, every packet, every memory window, every region, the handle
              count. Only the things that are new in format 4 may differ, and each is listed.
    Verdicts. Every (program, packet, packet handle) the frozen tool judged must have the same status in
              the new findings. Where both say "armed_verified", the callback, context, program record and
              target must be the same too.
    Layout.   The new findings must have confirmed a layout, and its numbers must equal the lab's profile.

THE ONLY EXPECTED DIFFERENCES
    - Kernel timer objects are now walked. Rows on them were "unknown" and become "armed_unverified" or
      "not_armed". One may become "armed_verified": an ordinary wait whose target happens to be a timer
      object (the lab has one in every capture). That is accepted only when the frozen tool had no
      objection of its own (its one reason for "unknown" was the wait list it did not walk, and none of
      its checks failed) and it had already read the same callback, context, program record and target.
      Nothing else about them may change.
    - A memory window that is all zeros is now recorded as "not read". Accepted only if the old reader's
      bytes for it really are all zeros.
    - A packet that is all zeros is now kept only as far as the capture shows the zeros were really read
      (the part on the same memory page as the packet's own header). So its line may hold fewer zeros
      than the old one; its row does not change. Where nothing shows it, the packet is recorded as "not
      read", and its row goes from "not_armed" to "unknown" (packet_body_not_read): the frozen tool
      judged the zeros, the new one says it read nothing. Both are accepted only if the old reader's
      bytes really are all zeros.
    - New kinds of row that r3 could not make (a program that holds a wait's completion port but not its
      packet handle).

Everything else is printed as UNEXPECTED and makes the exit code 1. Standard library only.

USAGE
    python3 -I lab/compare_run.py --old-facts OLD --new-facts NEW --old-edges OLD_EDGES \\
        --new-findings NEW_FINDINGS --profile profile-r3.json
"""
import argparse
import json
import sys
from collections import Counter

TIMER_TYPES = {"IRTimer"}
# Rows for a program that holds a wait's completion port but not the handle to its packet. r3 could not make them.
PORT_HOLDER_REASONS = ("packet_handle_held_by_another_program", "packet_handle_held_by_kernel_program",
                       "port_also_held_by_kernel_program")
# Fields that exist only in the new format; they are set aside before two lines are compared.
NEW_FIELDS = {"proc": {"wow64", "exited"}, "vad": {"code"}, "packet": {"read"}}
# Kinds of line that exist only in the new format, or only in the old one.
NEW_KINDS = {"window_not_read", "packet_not_read", "reader_note", "end"}
OLD_KINDS = {"nblock", "packet_error"}      # nblock was a calibration aid; packet_error became packet_not_read
# What the meta line of both formats must agree on.
SHARED_OFFSETS = ("kwait_block", "dispatcher_header", "object_header")
BUILD_KEYS = ("pdb_guid", "pdb_age", "nt_build_lab", "nt_build_number")


def read(path):
    with open(path, encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def key_of(record):
    """What identifies a facts line, so the same line can be found in the other file."""
    kind = record["kind"]
    for names in (("pid", "h"), ("pid", "addr"), ("pid", "start"), ("obj",), ("pid",)):
        if all(name in record for name in names):
            return (kind,) + tuple(record[name] for name in names)
    return (kind,)


def without_new_fields(record):
    drop = NEW_FIELDS.get(record["kind"], set())
    return {key: value for key, value in record.items() if key not in drop}


def all_zeros(hex_text):
    """True for bytes that were read and are all zeros. Nothing read at all is not "all zeros"."""
    return bool(hex_text) and not any(bytes.fromhex(hex_text))


def fewer_zeros(before, after):
    """True if the two readers' lines for one packet differ in one way only: both hold nothing but zeros,
    and the new reader kept fewer of them (the ones the capture shows were really read)."""
    if len(before) != 1 or len(after) != 1:
        return False
    old, new = without_new_fields(before[0]), without_new_fields(after[0])
    return (all_zeros(old.get("body")) and all_zeros(new.get("body")) and len(new["body"]) < len(old["body"])
            and dict(old, body=None) == dict(new, body=None))


def compare_meta(old, new):
    """The Windows identity, the address mask and the structure offsets must be the same."""
    bad = []
    old_meta = next((r for r in old if r["kind"] == "meta"), {})
    new_meta = next((r for r in new if r["kind"] == "meta"), {})
    for key in BUILD_KEYS:
        if (old_meta.get("build") or {}).get(key) != (new_meta.get("build") or {}).get(key):
            bad.append("the Windows identity differs (%s): old %r, new %r"
                       % (key, (old_meta.get("build") or {}).get(key), (new_meta.get("build") or {}).get(key)))
    if old_meta.get("address_mask") != new_meta.get("address_mask"):
        bad.append("the address mask differs: old %r, new %r" % (old_meta.get("address_mask"), new_meta.get("address_mask")))
    for name in SHARED_OFFSETS:
        strip = lambda offsets: {k: v for k, v in (offsets or {}).items() if k != "source"}
        before, after = strip((old_meta.get("offsets") or {}).get(name)), strip((new_meta.get("offsets") or {}).get(name))
        if before != after:
            bad.append("the offsets of %s differ: old %r, new %r" % (name, before, after))
    return bad


def compare_facts(old, new):
    """Returns (unexpected differences, expected differences), each a list of plain sentences."""
    bad, noted = compare_meta(old, new), []
    old_by, new_by = {}, {}
    for source, target in ((old, old_by), (new, new_by)):
        for record in source:
            target.setdefault(key_of(record), []).append(record)
    timer_objects = {r["obj"] for r in new if r["kind"] == "handle" and r.get("type") in TIMER_TYPES}
    walked_timers = 0

    for key in sorted(set(old_by) | set(new_by), key=str):
        kind = key[0]
        if kind in NEW_KINDS or kind in OLD_KINDS or kind == "meta":
            continue
        before, after = old_by.get(key), new_by.get(key)
        if before is None:
            if kind == "object" and key[1] in timer_objects:
                walked_timers += 1                      # expected: these lists are walked now
            else:
                bad.append("only in the new facts: %s" % (key,))
        elif after is None:
            # A line the old reader wrote and the new one did not. Accepted only when the new reader says
            # "all zeros" for it AND the old reader's bytes really are all zeros.
            replacement = {"umem": ("window_not_read", "hex"), "packet": ("packet_not_read", "body")}.get(kind)
            lost = new_by.get((replacement[0],) + key[1:]) if replacement else None
            if lost and lost[0].get("why") == "all zeros" and all_zeros(before[0].get(replacement[1])):
                noted.append("all zeros, now recorded as not read: %s" % (key,))
            else:
                bad.append("missing from the new facts: %s%s" % (key, " (new reason: %r)" % lost[0].get("why") if lost else ""))
        elif [without_new_fields(r) for r in before] != [without_new_fields(r) for r in after]:
            if kind == "packet" and fewer_zeros(before, after):
                noted.append("a packet of zeros, kept only as far as the capture shows it was read "
                             "(%d of %d bytes): %s" % (len(after[0]["body"]) // 2, len(before[0]["body"]) // 2, key))
            else:
                bad.append("differs: %s" % (key,))

    if walked_timers:
        noted.append("%d kernel timer objects are now walked (new in this reader)" % walked_timers)
    noted.append("line counts, old: %s" % dict(sorted(Counter(r["kind"] for r in old).items())))
    noted.append("line counts, new: %s" % dict(sorted(Counter(r["kind"] for r in new).items())))
    return bad, noted


def zero_packets(old, new):
    """Packets whose bytes in the old facts are all zeros and which the new reader recorded as "all zeros"."""
    old_zero = {r["obj"] for r in old if r["kind"] == "packet" and all_zeros(r.get("body"))}
    return {r["obj"] for r in new if r["kind"] == "packet_not_read" and r.get("why") == "all zeros"} & old_zero


def same_reading(edge, row):
    """The frozen edge and the new row name the same callback, context, program record and target."""
    return (edge.get("callback"), edge.get("context"), edge.get("tp_wait"), edge.get("target")) == \
        (row["action"]["callback"], row["action"]["context"], row["action"]["record"], row["trigger"]["address"])


def compare_verdicts(old_edges, new_findings, profile_numbers=None, zero_packet_objects=()):
    """Returns (unexpected differences, expected differences), each a list of plain sentences.

    zero_packet_objects: what zero_packets() returned for the two facts files. Without it no status change
    on an all-zero packet is accepted.
    """
    bad, noted = [], []
    header = new_findings[0]["layout"]

    # The layout the new tool used.
    if header["evidence"] not in ("confirmed_on_this_capture", "lab_tested"):
        bad.append("the new findings did not confirm a layout (evidence: %s)" % header["evidence"])
    if profile_numbers is not None and header.get("numbers") != profile_numbers:
        bad.append("the layout numbers differ from the lab profile: new %s, profile %s"
                   % (json.dumps(header.get("numbers"), sort_keys=True), json.dumps(profile_numbers, sort_keys=True)))
    noted.append("layout: %s, source %s, callback position %s, numbers %s"
                 % (header["evidence"], header["source"], header["callback"]["position"],
                    json.dumps(header.get("numbers"), sort_keys=True)))

    # The new rows, by (program, packet, packet handle). Rows of a kind r3 could not make are set aside.
    new_rows, new_kinds_of_row = {}, Counter()
    for row in new_findings:
        if row.get("record") != "finding":
            continue
        # Rows r3 could not make: a waiter with no packet, a port holder, and (from kit v6 on) a timer.
        if row["kind"] in ("waiter_without_packet", "timer") or row["reason"] in PORT_HOLDER_REASONS:
            new_kinds_of_row[row["reason"]] += 1
            continue
        new_rows[(row["process"]["pid"], row["evidence"]["packet"], row["evidence"]["packet_handle"])] = row

    seen = set()
    for edge in old_edges:
        if edge.get("kind") != "edge" or edge.get("pid") is None:
            continue
        key = (edge["pid"], edge["packet"], edge["packet_handle"])
        seen.add(key)
        row = new_rows.get(key)
        if row is None:
            bad.append("judged by the frozen tool, missing from the new findings: %s" % (key,))
            continue
        if row["status"] != edge["status"]:
            line = "%s: frozen %s, new %s (%s)" % (key, edge["status"], row["status"], row["reason"])
            # The one expected change: a row on a kernel timer object, which the frozen tool could not decide.
            timer_row = row["kind"] == "timer_packet" and edge["status"] == "unknown" \
                and row["status"] in ("armed_unverified", "not_armed")
            # A wait on a timer object that the new tool verified. Everything here is taken from the FROZEN
            # tool's own record, not from what the new row says of itself: its target was a timer object,
            # it lacked only that object's wait list, none of its own checks failed, and it had already
            # read the very same callback, context, program record and target.
            timer_wait = edge.get("target_type") in TIMER_TYPES and edge["status"] == "unknown" \
                and edge.get("why_unknown") == "target_has_a_handle_but_no_wait_list_record" \
                and not edge.get("failed") and row["status"] == "armed_verified" \
                and edge.get("callback") is not None and same_reading(edge, row)
            # A packet of zeros: the frozen tool judged the zeros "not_armed", the new one read nothing.
            zeros = edge["status"] == "not_armed" and row["status"] == "unknown" \
                and row["reason"] == "packet_body_not_read" and edge["packet"] in zero_packet_objects
            if timer_row:
                noted.append("timer-object row, expected: " + line)
            elif timer_wait:
                noted.append("wait on a timer object, now verified with the frozen tool's own reading: " + line)
            elif zeros:
                noted.append("all-zero packet, was judged, now not read: " + line)
            else:
                bad.append("status changed: " + line)
            continue
        if edge["status"] == "armed_verified":
            # Same status is not enough: the two tools must have read the same record and the same callback.
            pairs = (("callback", edge.get("callback"), row["action"]["callback"]),
                     ("context", edge.get("context"), row["action"]["context"]),
                     ("program record", edge.get("tp_wait"), row["action"]["record"]),
                     ("target", edge.get("target"), row["trigger"]["address"]))
            for what, before, after in pairs:
                if before != after:
                    bad.append("%s: both verified, but the %s differs: frozen %s, new %s" % (key, what, before, after))

    for key in sorted((k for k in new_rows if k not in seen), key=str):
        row = new_rows[key]
        if row["reason"] in ("packet_body_not_read", "packet_not_read_but_listed"):
            noted.append("a packet the new reader recorded as not read: %s (%s)" % (key, row["status"]))
        else:
            bad.append("in the new findings only: %s (%s, %s)" % (key, row["status"], row["reason"]))
    for reason, count in sorted(new_kinds_of_row.items()):
        noted.append("%d rows of a kind the frozen tool does not make: %s" % (count, reason))
    noted.append("statuses, new: %s" % dict(sorted(Counter(r["status"] for r in new_rows.values()).items())))
    return bad, noted


def profile_as_numbers(profile):
    """A lab profile's layout as the same plain numbers the findings header carries."""
    record = profile["tp_wait"]
    return {"block_off": profile["packet"]["block_off"], "refs": sorted(map(list, profile["packet"]["refs"])),
            "callback_off": record["callback_off"], "context_off": record["context_off"],
            "handle_off": record["handle_off"], "waitpkt_off": record["waitpkt_off"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description="The reader check: new reader and judge against the frozen run.")
    parser.add_argument("--old-facts", required=True, help="the facts file the frozen reader wrote")
    parser.add_argument("--new-facts", required=True, help="the facts file the new reader wrote (--dump-facts)")
    parser.add_argument("--old-edges", required=True, help="the edges file the frozen judge wrote")
    parser.add_argument("--new-findings", required=True, help="the findings file the new tool wrote")
    parser.add_argument("--profile", help="the lab's layout file (profile-r3.json): the layout numbers must equal it")
    args = parser.parse_args(argv)

    numbers = profile_as_numbers(json.load(open(args.profile, encoding="utf-8"))) if args.profile else None
    old_facts, new_facts = read(args.old_facts), read(args.new_facts)
    bad, noted = compare_facts(old_facts, new_facts)
    more_bad, more_noted = compare_verdicts(read(args.old_edges), read(args.new_findings), numbers,
                                            zero_packets(old_facts, new_facts))
    bad, noted = bad + more_bad, noted + more_noted
    for line in noted:
        print("note: " + line)
    for line in bad[:200]:
        print("UNEXPECTED: " + line)
    print("\n%d unexpected differences%s" % (len(bad), "" if len(bad) <= 200 else " (first 200 shown)"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
