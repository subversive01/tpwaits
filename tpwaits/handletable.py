"""tpwaits.handletable -- read a Windows handle table directly. Standard library only.

These functions are the pure part of the frozen research reader (extractor/volplugins/wdtfacts.py, r3), copied
without a change; tests/test_plugin.py holds them to the frozen file. They exist because Volatility's own handle
walk skips entries whose stored type byte is zero, which is about one live object in 256.
"""
import struct

MASK48 = (1 << 48) - 1
PAGE = 0x1000
LEAF_ENTRIES = PAGE // 16      # handle-table entries in one leaf page (16 bytes each)
POINTERS = PAGE // 8           # pointers in one directory page
ACCESS_BITS = 0x1FFFFFF        # GrantedAccessBits: the low 25 bits of the entry's second word


def _hex(value):
    return "0x%x" % value


# ---- the handle table, read directly (pure functions, tested without Volatility) -----------------------

def decode_header(low):
    """The object header address held in a handle-table entry, the way Windows decodes it: the 44 pointer
    bits (bits 20..63 of the entry's first word) moved to bits 4..47. Given in the 48-bit form."""
    return ((low >> 16) & ~0xF) & MASK48


def walk_table(read, table_code):
    """Yields (handle value, low, high) for every slot of one handle table, free or in use, page by page.
    read(address, length) returns bytes or None; addresses are passed in the 48-bit form. A page that cannot
    be read, or a table with an unknown number of levels, is yielded as (None, address, level)."""
    levels = table_code & 3
    base = (table_code & ~3) & MASK48

    def leaf(address, first):
        raw = read(address, PAGE)
        if raw is None or len(raw) < PAGE:
            yield None, address, 0
            return
        for index in range(LEAF_ENTRIES):
            low, high = struct.unpack_from("<QQ", raw, index * 16)
            yield (first + index) * 4, low, high

    def directory(address, level, first):
        raw = read(address, PAGE)
        if raw is None or len(raw) < PAGE:
            yield None, address, level
            return
        span = LEAF_ENTRIES if level == 1 else LEAF_ENTRIES * POINTERS
        for index, pointer in enumerate(struct.unpack("<%dQ" % POINTERS, raw)):
            if pointer == 0:
                continue
            if level == 1:
                yield from leaf(pointer & MASK48, first + index * span)
            else:
                yield from directory(pointer & MASK48, 1, first + index * span)

    if levels == 0:
        yield from leaf(base, 0)
    elif levels in (1, 2):
        yield from directory(base, levels, 0)
    else:
        yield None, base, levels


def type_name(type_map, header, stored, cookie):
    """The object type, from the type byte as stored in the header. From Windows 10 on the stored byte is
    the type index XOR the cookie XOR bits 8..15 of the header address; with no cookie it is the index."""
    if stored is None:
        return None
    index = stored if cookie is None else ((header >> 8) ^ cookie ^ stored) & 0xFF
    kind = type_map.get(index)
    return None if kind is None else str(kind)


def inventory(slots, seen_by_volatility, offsets, byte_at, type_map, cookie):
    """One process. slots: what walk_table yields. seen_by_volatility: {handle value: (type or None, body)}
    as Volatility's walk gave it, or None when that walk failed (the cross-check is then counted as
    unavailable and no cross-check note is written). offsets: {"TypeIndex": .., "Body": ..} of the object header.
    Returns (handles, notes, counts). handles: one dict per handle, with "source" "raw" (read here) or
    "volatility" (only Volatility's walk had it). notes: one dict per entry that is not a plain agreement
    (kind "handle_untyped", "handle_page_unreadable" or "handle_crosscheck"). Nothing is dropped unrecorded."""
    counts = {"slots": 0, "in_use": 0, "free": 0, "pages_unreadable": 0, "handles": 0, "untyped": 0,
              "crosscheck_agree": 0, "crosscheck_not_yielded": 0, "crosscheck_yielded_untyped": 0,
              "crosscheck_differs": 0, "crosscheck_volatility_only": 0,
              "crosscheck_unavailable": 1 if seen_by_volatility is None else 0}
    checking = seen_by_volatility is not None
    seen_by_volatility = seen_by_volatility or {}
    handles, notes, in_use = [], [], set()
    for value, low, high in slots:
        if value is None:
            counts["pages_unreadable"] += 1
            notes.append({"kind": "handle_page_unreadable", "address": _hex(low), "level": high})
            continue
        counts["slots"] += 1
        if low == 0:
            counts["free"] += 1
            continue
        counts["in_use"] += 1
        in_use.add(value)
        header = decode_header(low)
        stored = byte_at(header + offsets["TypeIndex"])
        kind = type_name(type_map, header, stored, cookie)
        theirs = seen_by_volatility.get(value)
        if kind is None:
            counts["untyped"] += 1
            notes.append({"kind": "handle_untyped", "h": _hex(value), "low": _hex(low), "header": _hex(header),
                          "type_byte_stored": stored, "header_readable": stored is not None,
                          "volatility": None if theirs is None else {"type": theirs[0], "obj": _hex(theirs[1])}})
            if theirs is not None and theirs[0] is not None:      # Volatility could type it: keep its reading
                handles.append({"h": value, "type": theirs[0], "obj": theirs[1], "access": high & ACCESS_BITS,
                                "source": "volatility"})
                counts["handles"] += 1
            continue
        body = (header + offsets["Body"]) & MASK48
        handles.append({"h": value, "type": kind, "obj": body, "access": high & ACCESS_BITS, "source": "raw"})
        counts["handles"] += 1
        if not checking:
            continue
        if theirs is None:
            check = "not_yielded"
        elif theirs[0] is None:
            check = "yielded_untyped"
        elif theirs[0] == kind and theirs[1] == body:
            counts["crosscheck_agree"] += 1
            continue
        else:
            check = "differs"
        counts["crosscheck_" + check] += 1
        notes.append({"kind": "handle_crosscheck", "h": _hex(value), "check": check, "type": kind,
                      "obj": _hex(body), "type_byte_stored": stored,
                      "volatility": None if theirs is None else {"type": theirs[0], "obj": _hex(theirs[1])}})
    for value in sorted(set(seen_by_volatility) - in_use):
        kind, body = seen_by_volatility[value]
        counts["crosscheck_volatility_only"] += 1
        notes.append({"kind": "handle_crosscheck", "h": _hex(value), "check": "volatility_only", "type": kind,
                      "obj": _hex(body)})
        if kind is not None:
            handles.append({"h": value, "type": kind, "obj": body, "access": None, "source": "volatility"})
            counts["handles"] += 1
    return handles, notes, counts
