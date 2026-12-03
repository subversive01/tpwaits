"""tpwaits.layout -- find the memory layout for a capture, and confirm it against that capture.

WHAT A LAYOUT IS
    Seven numbers that say where fields sit in the two records of a wait (see judge.py):

      in the kernel's packet    block_off     where the wait block sits inside the packet
                                refs          which packet words point into the program's record, and how
                                              far into it each one points
      in the program's record   waitpkt_off   where the record keeps the handle of its packet
                                handle_off    where it keeps the handle of the object waited on
                                callback_off  where it keeps the callback
                                context_off   where it keeps the callback's context

    These positions can move when Windows is updated, and Windows is updated every month.

THE IDEA: A LAYOUT IS A CLAIM, AND THE CAPTURE TESTS IT
    This module does not trust a layout because of a Windows version number. It asks the capture.
    An armed wait leaves two records that name each other: the packet points at the program's record, and
    that record holds the HANDLE NUMBER of that very packet and a HANDLE to the very object the packet
    waits on. Handle numbers are checked against the kernel's own handle tables. A normal machine has
    hundreds of armed waits, so a wrong layout cannot pass this by chance. That is the "fit test".

WHAT THE FIT TEST CANNOT PROVE: THE CALLBACK
    Nothing in the kernel repeats the callback, so no cross-check can show where it sits. This module
    therefore never guesses a callback position. It uses the position of a known layout, and only while the
    capture does not contradict it; the result says the position is assumed, not proven. If no known
    position survives, no callback is shown at all. (An earlier version searched for "a pointer to code
    that varies". A review showed that picks wrong fields, such as a saved return address, so it was
    removed.)

Standard library only.
"""
import bisect
import json
import os
from collections import Counter

from .judge import WAIT_NOTIFICATION

# ---- constants ----------------------------------------------------------------------------------------

WINDOW = 0x300                    # the reader captures this much program memory either side of a pointer
USER_MIN, USER_MAX = 0x10000, 0x7FFFFFFEFFFF     # the range of program (user-mode) addresses on 64-bit Windows
PACKET_TYPE = "WaitCompletionPacket"
# The kernel's timer objects. Nearly all packets on them belong to the thread pool's own timer queue and
# point at no wait record. A few are ordinary waits whose target happens to be a timer object (the lab
# saw one in every capture); the judge verifies those like any other wait.
TIMER_TYPES = {"IRTimer"}

# Thresholds. Still PROVISIONAL, and every result says so ("provisional": true). They were set on clean
# lab installs. What those showed:
#   Windows Server 2022 (ten runs, step 12): 433 to 740 program records judged per capture, every one
#     naming its packet and target back (a ratio of 1.00); 4 to 6 armed packets that point at no record.
#   Windows Server 2025 (five captures, orders a1 and a2): 537 to 745 records judged, again every one
#     naming both back; 38 armed packets that point at no record, 36 of them dwm.exe's.
# The numbers below leave a wide margin on both. Since then the known layout was confirmed with them on
# more captures (design/BUILD-STATUS.md, section 1w), among them Windows Server 2019 (421 of 421 records
# judged naming back on one blind run), Windows 10 22H2 (652 of 652 on the open capture), and one real
# capture of a running Windows 11 machine (no number of it is given here). How a machine with few records
# fares is not known.
MIN_WAITS = 10                    # fewer program records than this cannot confirm a layout
FIT_RATIO = 0.90                  # share of the records read that must name their packet and target back
MIN_BLOCK_VOTES = 3               # fewer armed packets than this cannot say where the wait block sits
# Working positions out with no known layout: the share of armed waits that must agree on ONE place for
# the packet's handle before that place is even proposed. It is a majority, not FIT_RATIO, as a guard
# for armed packets that use no thread-pool record and yet point at readable program memory: they would
# vote for nothing. On real captures this has not happened (order a3: dwm.exe's 36 such packets on Windows
# Server 2025 do not vote at all, and every wait that votes agreed); it is seen on made-up data only.
# A proposal is never a result: the fit test must still pass, at FIT_RATIO, on the records it leads to.
DERIVE_SHARE = 0.50
CALLBACK_MIN_DISTINCT = 3         # a real callback position holds different addresses in different waits
CALLBACK_RATIO = 0.90             # share of the values there that must be program addresses in listed memory

# An offset that no record reaches. When the callback's position is not established, the layout handed to
# the judge carries this offset for the callback and the context. The judge then finds nothing to read
# there, its "callback and context read" check does not pass, and the wait is "armed_unverified" with no
# callback shown. The frozen judge needs no change for that.
UNREADABLE = 1 << 46

HERE = os.path.dirname(os.path.abspath(__file__))


# ---- known layouts ------------------------------------------------------------------------------------

def load_known(folder=None):
    """The known layouts shipped with the tool (the .json files in tpwaits/layouts), in file-name order."""
    folder = folder or os.path.join(HERE, "layouts")
    known = []
    for name in sorted(os.listdir(folder)):
        if name.endswith(".json"):
            with open(os.path.join(folder, name), encoding="utf-8") as stream:
                known.append(dict(json.load(stream), file=name))
    return known


def usable(layout):
    """True if the layout gives every position. The target-handle position is never optional: without it
    "the record names the same target" could not be checked, and "verified" would mean less."""
    try:
        packet, record = layout["packet"], layout["tp_wait"]
        return packet["block_off"] is not None and bool(packet["refs"]) and all(
            record[key] is not None for key in ("callback_off", "context_off", "handle_off", "waitpkt_off"))
    except (KeyError, TypeError):
        return False


def identity_match(layout, identity):
    """How well a known layout's Windows identity matches this capture's.

    "exact"   the kernel AND ntdll.dll are both named on both sides and both equal
    "kernel"  only the kernel is
    "none"    otherwise
    A part that is missing on either side never matches anything.
    """
    def same(part):
        mine, theirs = (layout.get("identity") or {}).get(part), identity.get(part)
        return (bool(mine and theirs) and str(mine["pdb_guid"]).upper() == str(theirs["pdb_guid"]).upper()
                and int(mine["pdb_age"]) == int(theirs["pdb_age"]))
    if same("kernel") and same("ntdll"):
        return "exact"
    return "kernel" if same("kernel") else "none"


def numbers(layout):
    """The layout as plain numbers, for a result and for comparing two layouts. A callback position that is
    not established shows as None."""
    record = layout.get("tp_wait") or {}

    def shown(key):
        return None if record.get(key) in (None, UNREADABLE) else record[key]
    return {"block_off": layout["packet"]["block_off"], "refs": sorted(map(list, layout["packet"]["refs"])),
            "callback_off": shown("callback_off"), "context_off": shown("context_off"),
            "handle_off": record.get("handle_off"), "waitpkt_off": record.get("waitpkt_off")}


# ---- the kernel side: packets and where their wait block sits ------------------------------------------

def known_packets(facts):
    """Every packet address the facts know of, sorted: packets that were read, packets that could not be
    read, and any object a handle table types as a wait packet."""
    return sorted(set(facts.packets) | set(facts.packets_not_read)
                  | {obj for obj, kind in facts.obj_type.items() if kind == PACKET_TYPE})


def packet_span(facts):
    """How many of the bytes read at a packet can belong to that packet.

    The reader reads a fixed number of bytes, which is more than a packet holds; the rest is whatever was
    allocated next. No packet is longer than the smallest distance between two packets, so that distance
    is the limit. A distance smaller than one wait block is ignored: two packets cannot be that close, so
    it can only come from a stray handle record.
    """
    ordered = known_packets(facts)
    longest = max((len(body) for body in facts.packets.values()), default=0)
    gaps = [later - earlier for earlier, later in zip(ordered, ordered[1:]) if later - earlier >= facts.kwb["size"]]
    return min([longest] + gaps)


def block_position(facts):
    """Where the wait block sits inside a packet, learned from the wait-list walks alone.

    The reader walked the wait list of every waitable object, using Microsoft's own symbols. Each
    notification block it met there lies inside some packet; "block address minus packet address" is the
    position. It must be the same for (nearly) every armed packet.

    A block is credited only to the packet it really sits in. The bytes read at a packet run on into the
    next packet, so the next packet's block also lies inside this packet's bytes; it is not counted here.

    Returns None when too few blocks say, or when they do not agree. With None, nothing at all is judged.
    """
    ordered, span = known_packets(facts), packet_span(facts)
    votes = Counter()
    for block_address, (_, block) in facts.listed_blocks().items():
        if block["wait_type"] != WAIT_NOTIFICATION:
            continue
        index = bisect.bisect_right(ordered, block_address) - 1       # the last packet starting at or before it
        if index < 0:
            continue
        owner, offset = ordered[index], block_address - ordered[index]
        if owner in facts.packets and offset < min(span, len(facts.packets[owner])):
            votes[offset] += 1
    if not votes:
        return None
    position, count = votes.most_common(1)[0]
    agreed = count >= MIN_BLOCK_VOTES and count >= FIT_RATIO * sum(votes.values())
    return position if agreed else None


def armed_population(facts, block_off):
    """Yield (packet, pid, handle, target) for every kernel-armed packet held by an ordinary program.

    "Kernel-armed" means the packet's wait block is on some object's wait list; that object is the target.
    Left out: Windows' own kernel program and 32-bit programs (their records are not read), and packets
    that wait on the kernel's timer objects (nearly all of them point at no wait record, so they would
    say nothing about the layout).
    """
    listed = facts.listed_blocks()
    for packet in sorted(facts.packets):
        entry = listed.get(packet + block_off)
        if entry is None or facts.obj_type.get(entry[0]) in TIMER_TYPES:
            continue
        for pid, handle in facts.obj_handles.get(packet, []):
            if facts.is_ordinary(pid):
                yield packet, pid, handle, entry[0]


# ---- the program side: the record a packet points at ---------------------------------------------------

def record_address(facts, layout, packet):
    """The address of the program record a packet points at, or None.

    The layout's refs say: the packet word at offset O points D bytes into the record. Every ref must lead
    to the same record address, or the packet points at no single record. (The same rule as in the judge.)
    """
    packet_words = facts.kwords(facts.packets[packet])
    pointed = {packet_words.get(offset, 0) - delta if packet_words.get(offset) else None
               for offset, delta in layout["packet"]["refs"]}
    return pointed.pop() if len(pointed) == 1 else None


def read_record(facts, layout, packet, pid):
    """Read the two handle fields of the record a packet points at.

    Returns (state, record address, packet handle it names, target handle it names). state is one of:
      "no_record"  the packet points at no single program record
      "not_read"   the record's memory was not captured, or reads as zeros (a page that was not captured
                   and came back as zeros: a real record of an armed wait always names its packet)
      "read"       both fields were read
    """
    wait = record_address(facts, layout, packet)
    if wait is None:
        return "no_record", None, None, None
    names_packet = facts.uword(pid, wait + layout["tp_wait"]["waitpkt_off"])
    names_target = facts.uword(pid, wait + layout["tp_wait"]["handle_off"])
    if names_packet is None or names_target is None or (names_packet == 0 and names_target == 0):
        return "not_read", wait, None, None
    return "read", wait, names_packet, names_target


def fit(facts, layout, min_waits=MIN_WAITS, ratio=FIT_RATIO):
    """The fit test. Returns the counts, with "passes": is this layout confirmed by this capture?

    Only records that were actually read are judged. Two kinds of packet are counted but stay out of the
    judgement, because they say nothing about the layout:
      - packets that point at no program record (Windows' wait packets can be used without the thread
        pool), and
      - records whose memory was not in the capture.
    A wrong layout does not gain from this: with wrong positions the packets point at no record, nothing
    is judged, and "too few" is not a pass.
    """
    counts = {"armed_packets_in_ordinary_programs": 0, "points_at_no_record": 0, "record_not_read": 0,
              "records_judged": 0, "names_packet_back": 0, "names_target_back": 0, "names_both_back": 0}
    for packet, pid, handle, target in armed_population(facts, layout["packet"]["block_off"]):
        counts["armed_packets_in_ordinary_programs"] += 1
        state, _wait, names_packet, names_target = read_record(facts, layout, packet, pid)
        if state == "no_record":
            counts["points_at_no_record"] += 1
            continue
        if state == "not_read":
            counts["record_not_read"] += 1
            continue
        counts["records_judged"] += 1
        held = facts.handles.get(pid, {}).get(names_target)      # what that handle number refers to
        packet_ok = names_packet == handle
        target_ok = bool(held) and held[1] == target
        counts["names_packet_back"] += packet_ok
        counts["names_target_back"] += target_ok
        counts["names_both_back"] += packet_ok and target_ok
    counts["too_few_waits"] = counts["records_judged"] < min_waits
    counts["passes"] = (not counts["too_few_waits"]
                        and counts["names_both_back"] >= ratio * counts["records_judged"])
    return counts


def callback_check(facts, layout, callback_off):
    """Does this capture contradict a callback position? Returns counts, with "consistent".

    The values at that position are read from every record that names its packet and target back. The
    position is CONSISTENT with being the callback when:
      - the values differ from wait to wait (a field holding one constant pointer is not a callback), and
      - nearly all of them are program addresses inside memory the reader listed.
    Consistent is not proven. Another field that holds varying pointers would pass too. That is why a
    callback found this way is always labelled as assumed.
    """
    seen, outside = [], 0
    for packet, pid, handle, target in armed_population(facts, layout["packet"]["block_off"]):
        state, wait, names_packet, names_target = read_record(facts, layout, packet, pid)
        held = facts.handles.get(pid, {}).get(names_target) if state == "read" else None
        if state != "read" or names_packet != handle or not held or held[1] != target:
            continue                    # only records the fit test agrees on
        value = facts.uword(pid, wait + callback_off)
        if value is None:
            continue
        seen.append(value)
        if not (USER_MIN <= value <= USER_MAX) or facts.code_hint(pid, value) == "outside":
            outside += 1
    result = {"values_read": len(seen), "distinct_values": len(set(seen)), "outside_listed_memory": outside}
    result["consistent"] = (len(seen) > 0 and result["distinct_values"] >= CALLBACK_MIN_DISTINCT
                            and outside <= (1 - CALLBACK_RATIO) * len(seen))
    return result


# ---- working the handle positions out from the capture alone -------------------------------------------

def derive_positions(facts, min_waits=MIN_WAITS, ratio=FIT_RATIO):
    """Work out block_off, refs, waitpkt_off and handle_off from the capture, with no known layout.

    Returns (layout or None, notes). The layout has no callback position: that is settled separately.

    How: for every kernel-armed packet, look at each packet word that is a program address, and search the
    memory around it for (a) a word equal to this packet's own handle number in that program, and (b) a
    word that is a handle to this packet's target. The right places are the same in nearly every armed
    wait that has a thread-pool record; a coincidence is not.

    Two bars, in this order:
      1. One place for the packet's handle must be named by a majority of the armed waits (DERIVE_SHARE).
         Packets that use no thread-pool record name no place, and a minority of them does not block this.
      2. Every other position (a second packet word that points into the record, the target's handle) must
         be named by nearly all of the waits that named that place (`ratio`).
    What comes out is a proposal. choose() then runs the fit test on it, which is the real check.
    """
    notes = []
    block_off = block_position(facts)
    if block_off is None:
        return None, ["no notification block on any wait list lies inside a packet: nothing to learn from"]
    population = list(armed_population(facts, block_off))
    span = packet_span(facts)

    packet_votes, target_votes, voters = Counter(), Counter(), 0
    for packet, pid, handle, target in population:
        handles_to_target = {number for number, (_, obj) in facts.handles.get(pid, {}).items() if obj == target}
        found_packet, found_target, read_anything = set(), set(), False
        for offset, value in facts.kwords(facts.packets[packet]).items():
            # Only words that belong to this packet, and only program addresses on an 8-byte boundary.
            if offset >= span or not (USER_MIN <= value <= USER_MAX) or value % 8:
                continue
            for rel in range(-WINDOW, WINDOW, 8):
                word = facts.uword(pid, value + rel)
                if word is None:
                    continue
                read_anything = True
                if word == handle:
                    found_packet.add((offset, rel))
                if word in handles_to_target:
                    found_target.add((offset, rel))
        voters += read_anything          # a wait whose memory was not captured cannot vote either way
        packet_votes.update(found_packet)
        target_votes.update(found_target)

    if voters < min_waits:
        return None, ["only %d armed waits with readable program memory: too few to work a layout out" % voters]

    # For each packet word, the best-supported place where the record holds the packet's handle.
    best = {}                            # packet offset -> (votes, rel)
    for (offset, rel), votes in packet_votes.items():
        if votes > best.get(offset, (0, 0))[0]:
            best[offset] = (votes, rel)
    # Bar 1: the best-supported place of all must have a majority of the armed waits behind it.
    most = max((votes for votes, _ in best.values()), default=0)
    if most < max(min_waits, DERIVE_SHARE * voters):
        return None, ["no position in the program records holds the packet's own handle in a majority of %d "
                      "armed waits (the best has %d)" % (voters, most)]
    # Bar 2: the other positions are measured against the waits that named that place, not against all
    # armed waits. A packet word that points into the record in only some of them is not part of the layout.
    need = ratio * most
    best = {offset: place for offset, place in best.items() if place[0] >= need}

    # Several packet words may point into the record. The one that points lowest is taken as the record's
    # start; the handle then lies furthest above it. Every other pointer is described relative to that.
    base_offset = max(best, key=lambda offset: best[offset][1])
    waitpkt_off = best[base_offset][1]
    target_places = [(votes, rel) for (offset, rel), votes in target_votes.items()
                     if offset == base_offset and votes >= need]
    if waitpkt_off < 0 or not target_places:
        return None, ["the records name their packet back, but no position holds a handle to the target"]
    handle_off = max(target_places)[1]
    refs = sorted([offset, waitpkt_off - rel] for offset, (_, rel) in best.items())

    if most < voters:
        notes.append("%d of %d armed waits with readable program memory name the packet handle's place; the rest "
                     "name none (packets that use no thread-pool record, or records not captured whole)"
                     % (most, voters))
    notes.append("positions the records prove themselves: wait block at packet +0x%x; packet words %s point into "
                 "the record; packet handle at record +0x%x; target handle at record +0x%x"
                 % (block_off, ", ".join("+0x%x (record +0x%x)" % (o, d) for o, d in refs), waitpkt_off, handle_off))
    layout = {"kwait_block": facts.kwb, "packet": {"block_off": block_off, "refs": refs},
              "tp_wait": {"callback_off": UNREADABLE, "context_off": UNREADABLE,
                          "handle_off": handle_off, "waitpkt_off": waitpkt_off}}
    return layout, notes


# ---- putting it together -------------------------------------------------------------------------------

def settle_callback(facts, layout, known, lab_tested):
    """Decide what to do about the callback position. Returns (layout, label, check, notes).

    label is one of:
      "lab_tested"                 this exact Windows build passed blind runs in the lab with this position
      "assumed_from_known_layout"  the position of a known layout, which this capture does not contradict.
                                   Not proven for this build; every row that shows a callback says so
      "not_established"            no known position survives; no callback is shown
    """
    if lab_tested:
        return layout, "lab_tested", None, []
    # Try the layout's own position first (if it has one), then every other known layout's.
    candidates, own = [], layout["tp_wait"]
    if own["callback_off"] != UNREADABLE:
        candidates.append((own["callback_off"], own["context_off"], layout.get("name")))
    candidates += [(k["tp_wait"]["callback_off"], k["tp_wait"]["context_off"], k.get("name")) for k in known if usable(k)]
    check = None
    for callback_off, context_off, name in candidates:
        check = callback_check(facts, layout, callback_off)
        if check["consistent"]:
            settled = dict(layout, tp_wait=dict(own, callback_off=callback_off, context_off=context_off))
            return settled, "assumed_from_known_layout", check, [
                "callback position taken from the known layout %r. This capture does not contradict it, but "
                "nothing in a capture can prove where the callback sits" % (name,)]
    blank = dict(layout, tp_wait=dict(own, callback_off=UNREADABLE, context_off=UNREADABLE))
    return blank, "not_established", check, [
        "the callback's position in the program record is not established for this Windows build: no callback is shown"]


def choose(facts, known=None, explicit=None, min_waits=MIN_WAITS, ratio=FIT_RATIO):
    """Pick the layout to judge this capture with. Returns (layout, info).

    info["evidence"] says how the layout was established:
      "lab_tested"                 a lab-tested layout whose kernel AND ntdll.dll identities equal this
                                   capture's, and which also fits this capture
      "confirmed_on_this_capture"  a known layout, from whatever build, that fits this capture
      "derived_from_this_capture"  no known layout fits; the handle positions were worked out here, and fit
      "given"                      a layout handed over (lab use only)
      "not_confirmed"              nothing fits. The layout then holds the kernel side only, and
                                   info["block_position"] None means not even that could be established
    """
    info = {"evidence": "not_confirmed", "source": None, "numbers": None, "fit": None,
            "callback": {"position": None, "check": None}, "block_position": None, "too_few_waits": False,
            "notes": [], "identity": facts.identity(),
            "thresholds": {"min_waits": min_waits, "fit_ratio": ratio, "provisional": True}}

    # Lab use: a layout handed over is used as it is. Nothing is confirmed and nothing is claimed.
    if explicit is not None:
        if not explicit.get("complete", True) or not usable(explicit):
            raise ValueError("the layout handed over is incomplete")
        layout = dict(explicit, kwait_block=explicit.get("kwait_block") or facts.kwb)
        info.update(evidence="given", source=explicit.get("name") or explicit.get("tool") or "a layout file",
                    block_position=layout["packet"]["block_off"], numbers=numbers(layout),
                    fit=fit(facts, layout, min_waits, ratio), callback={"position": "given", "check": None})
        return layout, info

    known = load_known() if known is None else list(known)
    # Nearest first: an exact identity match, then the same kernel, then the rest.
    rank = {"exact": 0, "kernel": 1, "none": 2}
    known = sorted(known, key=lambda item: rank[identity_match(item, info["identity"])])
    block_off = info["block_position"] = block_position(facts)

    chosen, last_fit = None, None
    if block_off is not None:
        # 1. A known layout that fits.
        for candidate in known:
            if not usable(candidate) or candidate["packet"]["block_off"] != block_off:
                continue
            layout = dict(candidate, kwait_block=facts.kwb)
            last_fit = fit(facts, layout, min_waits, ratio)
            if last_fit["passes"]:
                exact = identity_match(candidate, info["identity"]) == "exact" and bool(candidate.get("lab_tested"))
                chosen = (layout, "lab_tested" if exact else "confirmed_on_this_capture", candidate.get("name"), exact)
                break
        # 2. Otherwise, handle positions worked out from this capture.
        if chosen is None:
            derived, notes = derive_positions(facts, min_waits, ratio)
            info["notes"] += notes
            if derived is not None:
                last_fit = fit(facts, derived, min_waits, ratio)
                if last_fit["passes"]:
                    chosen = (derived, "derived_from_this_capture", "worked out from this capture", False)

    info["fit"] = last_fit
    if chosen is None:
        # 3. Nothing fits: the kernel side only. With no refs the judge reads no program record.
        info["too_few_waits"] = bool(last_fit and last_fit["too_few_waits"]) or (
            block_off is not None and len(list(armed_population(facts, block_off))) < min_waits)
        return {"kwait_block": facts.kwb, "tp_wait": None, "packet": {"block_off": block_off, "refs": []}}, info

    layout, evidence, source, lab_tested = chosen
    layout, label, check, notes = settle_callback(facts, layout, known, lab_tested)
    info.update(evidence=evidence, source=source, numbers=numbers(layout), callback={"position": label, "check": check})
    info["notes"] += notes
    return layout, info
