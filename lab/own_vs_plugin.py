#!/usr/bin/env python3
"""lab/own_vs_plugin.py -- did the own reader write the same facts as the Volatility plugin, apart from the
named differences? Lab use only.

WHY THIS EXISTS
    The tool gets its own reader of a capture (design/OWN-READER.md). The plugin stays as the yardstick: on
    every capture the lab keeps, the own reader must write what the plugin writes. A few differences are
    known before any run, because some of what the plugin writes comes from Volatility's own second walk of
    the handle tables or from Volatility's own error texts. This script is the ONE owner of those named
    differences. Each is a rule with a name and a reason; each is applied to both files the same way and
    prints how many lines it touched. What is left is handed, unchanged, to lab/same_facts.py's compare().
    Rules N1 and N3 to N6 name what only the plugin writes. They rewrite both files, so that the end line and
    the inventory still add up (A1), but the same thing in the own reader's file is the own reader's fault:
    the rule's line counts it as "not allowed in the own file", and any such count makes the verdict
    DIFFERENT, on a last line that names the rules.

THE RULES (design/OWN-READER.md, section 3, and section 9, A1)
    N1  meta.handle_source is taken off both first lines. Not allowed: an own first line without it (the
        own reader says in its own text that it has no second walk).
    N3  the kinds handle_crosscheck and crosscheck_error are handed to compare() as "changed": only the
        plugin writes them. They are not deleted, so compare() also sets their counts aside on the end line.
        Not allowed: any line of these kinds in the own file.
    N4  handle lines of source "volatility" are removed from both files, and end.records.handle and
        inventory.handles are lowered by the same number on the same file. Not allowed: any such own line.
    N5  handle_untyped.volatility is set to null on both files, where the line has that key. Not allowed: an
        own value that is not null. A line without the key is left so, and compare() sees the difference.
    N6  the crosscheck_* keys are taken off both inventory lines, and "complete" is worked out again on both
        from the keys that are left (the rule the plugin uses, without its two cross-check keys). Not
        allowed: an own crosscheck_* count other than crosscheck_unavailable that is not 0, and an own
        "complete" that is not what the own counts give.
    N7  error texts: in handle_error.error the fixed plain-words beginning is kept and the rest becomes
        "<error>" (a text with another beginning is left as it is, so a changed beginning is a difference);
        umem_error.error and vad_error.error become "<error>"; meta.ntdll.why does the same when BOTH files
        say ntdll was not read, except that a why in plain words of the facts' own is kept whole.
    N2 and N8 to N10 are not written, and lab round L0 (order a25, 29 captures) called for none of them:
    the mask N2 was kept for is one constant on every capture, and no other difference came up
    (design/OWN-READER.md, section 11). Each is still printed as not written, so a later round can use one.

HOW TO ADD A RULE
    Write a function (plugin records, own records) -> Applied(plugin, own, said, changed, own_faults). It
    must not change the lists or lines it is given (it returns new ones), must treat both files the same
    way, must recount end.records (and inventory.handles for handle lines) for any line it removes, and must
    say in `said` how many lines it touched in each file. own_faults counts what the own file holds that the
    rule says only the plugin writes (0 when the rule names no such thing). Add Rule(name, why, function) to
    RULES in order. A rule named in WAITING then replaces its waiting line; take the name out of WAITING in
    the same change.

WHAT IT PRINTS (forms and counts; never memory contents and never an address)
    The reader text and commit of each file (A19: both runs fresh, at one commit). One line per rule. For
    every kind compared: the line counts, the verdict by position and as a set, and the first line that
    differs, by its place in that kind, its pids and the names of the fields that differ. Below the line of a
    kind that differs, on indented lines of their own (lab round L4): how many lines differ by position and
    in how many of them each field differs (when both files hold as many lines of the kind), and how many
    lines are only in each file, counted as a multiset (when the kind differs as a set). A differing text is
    shown by its form (A10): both lengths, where it first differs, whether only the case differs, whether
    either side holds a NUL, a non-ASCII or a replacement character, and a short hash of each side (keyed
    for this run only, see lab/facts_survey.py). Last, what compare() prints, ending with SAME or DIFFERENT.

WHAT COUNTS AS EQUAL
    Two values are equal when their JSON is: true is not 1, and 1.0 is not 1, though Python's == says they
    are. compare() is handed a view of the lines in which every true, false and fractional number carries its
    JSON type, so its == holds to that too.

USAGE
    python3 -I lab/own_vs_plugin.py PLUGIN_FACTS OWN_FACTS --plugin-commit HASH --own-commit HASH
                                    [--kinds k1,k2,...] [--rule-off NAME ...]
    Both commits are needed (A19): the plugin and the own reader are run fresh, at one commit. Kept files
    from an earlier kit are never the yardstick.
    --kinds compares only those kinds: every other kind is handed to compare() as "changed", so the end line
    is stripped of it too. The end line itself is always compared.
    Exit code 0 SAME, 1 DIFFERENT, 2 when a file or an option could not be used.
"""
import argparse
import collections
import os
import re
import sys

# A lab script runs alone, with python3 -I from the repo root, and -I leaves the script's own folder off the
# import path. The two lab scripts this one stands on are put back on it here, as the tests do.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from facts_survey import (COMPLETE_KEYS, PLAIN_KIND, FactsRefused, check_facts, json_key,  # noqa: E402
                          load_facts, reader_line, short_hash)
from same_facts import compare, kinds as kind_list                                           # noqa: E402

# Every kind of line format 4 has, in the order the plugin writes them (design/OWN-READER-MAPS.md, map B).
FORMAT_KINDS = ("meta", "proc", "handle_error", "crosscheck_error", "handle_page_unreadable", "handle_untyped",
                "handle_crosscheck", "handle", "inventory", "object", "packet", "packet_not_read", "reader_note",
                "umem_error", "umem", "window_not_read", "behind", "state", "timer_heap", "timer", "timer_not_read",
                "vad", "vad_error", "export", "exports_not_read", "exports_none", "end")
SECOND_WALK_KINDS = ("handle_crosscheck", "crosscheck_error")       # written only from Volatility's own walk
CROSSCHECK_PREFIX = "crosscheck_"
# The one cross-check count the own reader writes: 1 per program, as it has no second walk (handletable.py,
# inventory(), with no reading of Volatility's walk). Every other crosscheck_* count in its file is 0.
CROSSCHECK_UNAVAILABLE = "crosscheck_unavailable"
ERROR_MARK = "<error>"
# The fixed beginnings of a handle_error text (tpwaits/collect.py, step 1); what follows is an error's repr.
HANDLE_ERROR_PREFIXES = ("process not read, its handles are missing: ", "handle table not read: ")
# The texts of meta.ntdll.why that are the facts' own plain words, not an error's repr. The first text of
# NTDLL_PLAIN_WHY is written by tpwaits/collect.py (collect). Its second text, and the beginning in
# NTDLL_WHY_PREFIXES, are written by the plugin's ntdll_identity (tpwaits/volplugin/tpwaits_plugin.py).
# The plain texts are kept whole; the one that ends in a repr keeps its beginning.
NTDLL_PLAIN_WHY = ("no 64-bit program's ntdll.dll was found",
                   "no debug record was read from its header (this needs the pefile module)")
NTDLL_WHY_PREFIXES = ("the debug record was not understood: ",)
RULE_NAME = re.compile(r"N[1-9][0-9]*\Z")
COMMIT = re.compile(r"[0-9a-f]{7,40}\Z")
# Only a key of this form is printed by name; the facts format has no other.
PLAIN_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
# The characters A10 asks about in a differing text. U+FFFD is what a decoder puts in place of bytes it could
# not decode, so its presence on one side points at a decoding choice.
NUL = "\x00"
LAST_ASCII = 0x7F
REPLACEMENT_CHARACTER = "\ufffd"

Rule = collections.namedtuple("Rule", "name why apply")
Applied = collections.namedtuple("Applied", "plugin own said changed own_faults", defaults=((), 0))
Applied.__doc__ = """What one rule gives back: both files after it, the count line it prints, the kinds it
hands to compare() as "changed", and how many places in the own file hold what the rule says only the
plugin writes (any such place makes the verdict DIFFERENT)."""


class Refused(ValueError):
    """The two files, the rules or the options cannot be used for a comparison. The text says why."""


# ---- the rules ----------------------------------------------------------------------------------------------

def _both(rewrite, plugin, own):
    """rewrite(records) -> (records, count), run on each file: ((plugin, count), (own, count))."""
    return rewrite(plugin), rewrite(own)


def handle_source_aside(plugin, own):
    """N1. Each reader names its own way of reading the handles. An own first line without the name is a
    fault: the own reader says in its own words that it has no second walk."""
    def take_off(records):
        meta = records[0]
        if "handle_source" not in meta:
            return records, 0
        return [{key: value for key, value in meta.items() if key != "handle_source"}] + records[1:], 1
    (plugin, in_plugin), (own, in_own) = _both(take_off, plugin, own)
    return Applied(plugin, own, "meta.handle_source taken off: plugin %d, own %d" % (in_plugin, in_own),
                   own_faults=1 - in_own)


def second_walk_kinds(plugin, own):
    """N3. Lines only Volatility's own walk gives. Handed to compare() as changed, so its end line agrees."""
    def count(records):
        return sum(1 for record in records if record["kind"] in SECOND_WALK_KINDS)
    return Applied(plugin, own, "kinds handed to compare as changed: %s; lines: plugin %d, own %d"
                   % (", ".join(SECOND_WALK_KINDS), count(plugin), count(own)), SECOND_WALK_KINDS, count(own))


def _without_volatility_handles(records):
    """(records, removed): the handle lines of source "volatility" taken out, and the end line's handle
    count and the inventory's handles count lowered by as many (A1). Raises Refused when there is no single
    inventory line whose handles count can be lowered by that many."""
    kept = [r for r in records if not (r["kind"] == "handle" and r.get("source") == "volatility")]
    removed = len(records) - len(kept)
    if not removed:
        return records, 0
    places = [index for index, record in enumerate(kept) if record["kind"] == "inventory"]
    handles = kept[places[0]].get("handles") if len(places) == 1 else None
    if not isinstance(handles, int) or isinstance(handles, bool) or handles < removed:
        raise Refused("rule N4 removed %d handle lines, but the file has no single inventory line whose handles "
                      "count holds them" % removed)
    kept[places[0]] = dict(kept[places[0]], handles=handles - removed)
    counts = dict(kept[-1]["records"])
    counts["handle"] -= removed             # check_facts() has made sure the end line counts these lines
    if not counts["handle"]:
        del counts["handle"]                # a reader writes no count for a kind it wrote no line of
    kept[-1] = dict(kept[-1], records=counts)
    return kept, removed


def volatility_handles_removed(plugin, own):
    """N4. A handle only Volatility's walk could type has no line in the own reader's file."""
    (plugin, in_plugin), (own, in_own) = _both(_without_volatility_handles, plugin, own)
    return Applied(plugin, own, "handle lines of source volatility removed: plugin %d, own %d; "
                                "end.records.handle and inventory.handles lowered by %d and %d"
                   % (in_plugin, in_own, in_plugin, in_own), own_faults=in_own)


def untyped_volatility_aside(plugin, own):
    """N5. What Volatility's walk said of an entry the reader could not type. A line without the key is not
    given one: that is a difference of its own, for compare() to see."""
    def set_null(records):
        def holds_a_reading(record):
            return record["kind"] == "handle_untyped" and record.get("volatility") is not None
        touched = sum(1 for record in records if holds_a_reading(record))
        return [dict(r, volatility=None) if holds_a_reading(r) else r for r in records], touched
    (plugin, in_plugin), (own, in_own) = _both(set_null, plugin, own)
    return Applied(plugin, own, "handle_untyped.volatility set to null: plugin %d, own %d" % (in_plugin, in_own),
                   own_faults=in_own)


def inventory_without_second_walk(plugin, own):
    """N6. The inventory as one walk alone would write it: no crosscheck_* keys, and "complete" from the
    keys that are left. The old "complete" values that this changes are counted. In the own file, a changed
    "complete" or a cross-check count other than crosscheck_unavailable that is not 0 is a fault: the own
    reader has one walk, so its "complete" already comes from these keys alone."""
    def rewrite(records):
        out, keys, flipped, counted = [], 0, 0, 0
        for record in records:
            if record["kind"] == "inventory":
                kept = {key: value for key, value in record.items() if not key.startswith(CROSSCHECK_PREFIX)}
                keys += len(record) - len(kept)
                counted += sum(1 for key, value in record.items() if key.startswith(CROSSCHECK_PREFIX)
                               and key != CROSSCHECK_UNAVAILABLE and json_key(value) != json_key(0))
                kept["complete"] = not any(kept.get(key) for key in COMPLETE_KEYS)
                # `is`, not ==: an old value of 1 or 0 is not the yes/no the facts hold, and counts as changed.
                flipped += 0 if record.get("complete") is kept["complete"] else 1
                record = kept
            out.append(record)
        return out, (keys, flipped, counted)
    (plugin, (keys_plugin, flipped_plugin, _)), (own, (keys_own, flipped_own, counted_own)) = _both(
        rewrite, plugin, own)
    return Applied(plugin, own, "cross-check keys taken off inventory: plugin %d, own %d; complete recomputed; "
                                "old values that differ: plugin %d, own %d"
                   % (keys_plugin, keys_own, flipped_plugin, flipped_own), own_faults=flipped_own + counted_own)


def _without_repr(text, prefixes):
    """The text with its repr part replaced by ERROR_MARK after the first of `prefixes` it begins with, or
    None when it begins with none of them."""
    for prefix in prefixes:
        if isinstance(text, str) and text.startswith(prefix):
            return prefix + ERROR_MARK
    return None


def _ntdll_not_read(records):
    ntdll = records[0].get("ntdll")
    return isinstance(ntdll, dict) and ntdll.get("state") == "not_read"


def error_texts_aside(plugin, own):
    """N7. An error's repr names the reader's own exception; the plain-words beginning is the facts' own."""
    both_not_read = _ntdll_not_read(plugin) and _ntdll_not_read(own)

    def rewrite(records):
        out, touched = [], 0
        for record in records:
            if record["kind"] == "handle_error":
                text = _without_repr(record.get("error"), HANDLE_ERROR_PREFIXES)
                if text is not None:
                    record, touched = dict(record, error=text), touched + 1
            elif record["kind"] in ("umem_error", "vad_error") and "error" in record:
                record, touched = dict(record, error=ERROR_MARK), touched + 1
            elif record["kind"] == "meta" and both_not_read and "why" in record["ntdll"]:
                why = record["ntdll"]["why"]
                if why not in NTDLL_PLAIN_WHY:
                    why = _without_repr(why, NTDLL_WHY_PREFIXES) or ERROR_MARK
                    record, touched = dict(record, ntdll=dict(record["ntdll"], why=why)), touched + 1
            out.append(record)
        return out, touched
    (plugin, in_plugin), (own, in_own) = _both(rewrite, plugin, own)
    return Applied(plugin, own, "error texts with their repr part replaced: plugin %d, own %d" % (in_plugin, in_own))


RULES = [
    Rule("N1", "meta.handle_source names how the handles were read; the own reader has no second walk and "
               "says so in its own text", handle_source_aside),
    Rule("N3", "handle_crosscheck and crosscheck_error come only from Volatility's own handle walk, which the "
               "own reader does not imitate", second_walk_kinds),
    Rule("N4", "a handle of source volatility is one only Volatility's walk could type; the own reader has no "
               "such walk", volatility_handles_removed),
    Rule("N5", "handle_untyped.volatility is what Volatility's walk said of the entry; the own reader writes "
               "null", untyped_volatility_aside),
    Rule("N6", "the inventory's crosscheck_* counts come from the second walk, and 'complete' uses two of them",
         inventory_without_second_walk),
    Rule("N7", "an error's repr names the reader's own exception; only its plain-words beginning is part of "
               "the facts", error_texts_aside),
]
# Why each is not written. Lab round L0 has answered (design/OWN-READER.md, section 11): none is needed so far.
WAITING = {
    "N2": "meta.layer_address_mask; lab round L0 found one constant on every capture, so no rule is needed",
    "N8": "kept free; lab round L0 called for no rule. The owner approves any new rule before L4",
    "N9": "kept free; lab round L0 called for no rule. The owner approves any new rule before L4",
    "N10": "kept free; lab round L0 called for no rule. The owner approves any new rule before L4",
}


def check_rules(rules, off):
    """Raises Refused unless every rule has a name of the form N<number>, a reason and a function, no name is
    used twice, and every name in `off` is a rule in `rules`."""
    seen = set()
    for rule in rules:
        if not isinstance(rule.name, str) or not RULE_NAME.match(rule.name):
            raise Refused("a rule's name is not of the form N<number>")
        if rule.name in seen:
            raise Refused("rule %s is given twice" % rule.name)
        if not rule.why or not callable(rule.apply):
            raise Refused("rule %s has no reason or no function" % rule.name)
        seen.add(rule.name)
    for name in off:
        if name not in seen:
            raise Refused("--rule-off %s: %s" % (
                name if RULE_NAME.match(name) else "<that name>",
                "that rule is not written yet" if name in WAITING else "there is no such rule"))


# ---- forms of a difference (A10) ----------------------------------------------------------------------------

def text_difference(plugin_text, own_text):
    """Two texts that differ, by their form only (A10): both lengths, the place (from 1) of the first
    character that differs, whether only the case differs, whether either holds a NUL, a non-ASCII or a
    replacement character, and a short hash of each. Never a character of either text."""
    place = next((index for index, (a, b) in enumerate(zip(plugin_text, own_text)) if a != b),
                 min(len(plugin_text), len(own_text))) + 1

    def has(test):
        return "%s and %s" % tuple("yes" if any(test(c) for c in text) else "no" for text in (plugin_text, own_text))
    return ("lengths %d and %d, first difference at character %d, case only: %s, NUL: %s, non-ASCII: %s, "
            "replacement character: %s, hashes %s and %s"
            % (len(plugin_text), len(own_text), place,
               "yes" if plugin_text.lower() == own_text.lower() else "no",
               has(lambda c: c == NUL), has(lambda c: ord(c) > LAST_ASCII), has(lambda c: c == REPLACEMENT_CHARACTER),
               short_hash(plugin_text), short_hash(own_text)))


def _single_form(value):
    """One value by its JSON type, and a short hash for a text, a list or an object. Only null and yes/no are
    shown as themselves. A number gets no hash: it is shown only where the two sides differ, so a hash
    would say nothing more."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return "a number"
    if isinstance(value, float):
        return "a fractional number"
    if isinstance(value, str):
        return "a text of length %d, hash %s" % (len(value), short_hash(value))
    if isinstance(value, list):
        return "a list of %d, hash %s" % (len(value), short_hash(value))
    return "an object of %d keys, hash %s" % (len(value), short_hash(value))


def _value_difference(plugin_value, own_value):
    if isinstance(plugin_value, str) and isinstance(own_value, str):
        return text_difference(plugin_value, own_value)
    return "plugin %s; own %s" % (_single_form(plugin_value), _single_form(own_value))


# Stands for a field one side does not have, where _differing() yields the two sides' values.
MISSING = object()


def _differing(plugin_line, own_line, path=""):
    """Yields (field path, plugin value, own value) for each field that differs, going into nested objects,
    with MISSING for a side that does not have the field. A key that is not of the plain form is named by
    its hash. The values are for working out a form; they are never printed as they are."""
    for key in sorted(set(plugin_line) | set(own_line)):
        name = path + (key if PLAIN_KEY.match(key) else "<key hash %s>" % short_hash(key))
        mine, theirs = plugin_line.get(key, MISSING), own_line.get(key, MISSING)
        if isinstance(mine, dict) and isinstance(theirs, dict):
            yield from _differing(mine, theirs, name + ".")
        elif mine is MISSING or theirs is MISSING or json_key(mine) != json_key(theirs):
            yield name, mine, theirs


def differing_fields(plugin_line, own_line, path=""):
    """Yields (field path, form of the difference) for each field that differs, going into nested objects.
    A key that is not of the plain form is named by its hash."""
    for name, mine, theirs in _differing(plugin_line, own_line, path):
        if theirs is MISSING:
            yield name, "only in the plugin file"
        elif mine is MISSING:
            yield name, "only in the own file"
        else:
            yield name, _value_difference(mine, theirs)


def _fields(plugin_line, own_line):
    return ", ".join("%s (%s)" % found for found in differing_fields(plugin_line, own_line)) or "none"


def _pid(value):
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return _single_form(value)


# ---- the verdict of each kind -------------------------------------------------------------------------------

def _first_difference(plugin_lines, own_lines):
    """Where two lists of lines of one kind first differ: the place in the kind, the pids, the fields."""
    for index, (mine, theirs) in enumerate(zip(plugin_lines, own_lines)):
        if json_key(mine) != json_key(theirs):
            pids = ("pids %s and %s" % (_pid(mine.get("pid")), _pid(theirs.get("pid")))
                    if "pid" in mine or "pid" in theirs else "no pid in this kind")
            return "line %d of this kind, %s; fields: %s" % (index + 1, pids, _fields(mine, theirs))
    return "line %d of this kind is only in the %s file" % (
        min(len(plugin_lines), len(own_lines)) + 1, "plugin" if len(plugin_lines) > len(own_lines) else "own")


def kind_line(kind, plugin_lines, own_lines):
    """One kind: the counts, the verdict by position and as a set, and the first difference by position.
    Lines are equal when their JSON texts are (see WHAT COUNTS AS EQUAL)."""
    return kind_report(kind, plugin_lines, own_lines)[0]


def _by_position(kind, plugin_lines, own_lines, plugin_texts, own_texts):
    """The count line of a kind whose two files hold as many lines of it: how many lines differ by position
    and, for each field, in how many of them it differs. A field counts once per line. One pass over the
    lines, and each differing pair is walked once: the work grows with the size of the kind, no faster."""
    differ, fields = 0, collections.Counter()
    for mine, theirs, mine_text, their_text in zip(plugin_lines, own_lines, plugin_texts, own_texts):
        if mine_text != their_text:
            differ += 1
            fields.update({name for name, _, _ in _differing(mine, theirs)})
    return "  kind %s, lines that differ by position: %d; by field: %s" % (
        kind, differ, ", ".join("%s %d" % item for item in sorted(fields.items())))


def kind_report(kind, plugin_lines, own_lines):
    """The kind's line (see kind_line), then, for a kind that differs, the counts behind it: lab round L3
    showed that a first difference alone can hide whether anything else in the kind differs.
    - DIFFERENT by position, with as many lines in both files: how many lines differ, and by which fields.
    - DIFFERENT as a set: how many lines are only in each file, counted as a multiset (a line given twice
      in one file and once in the other is one line only in the first).
    The count lines are indented and do not begin with "kind ", so the kind's own line reads as it always
    did and can be found by its beginning. Counts and the tool's field names only."""
    plugin_texts, own_texts = [json_key(line) for line in plugin_lines], [json_key(line) for line in own_lines]
    in_order = plugin_texts == own_texts
    plugin_counted, own_counted = collections.Counter(plugin_texts), collections.Counter(own_texts)
    as_a_set = plugin_counted == own_counted
    line = "kind %s: plugin %d, own %d, by position %s, as a set %s" % (
        kind, len(plugin_lines), len(own_lines), "SAME" if in_order else "DIFFERENT",
        "SAME" if as_a_set else "DIFFERENT")
    if in_order:
        return [line]
    lines = [line + "; first difference: " + _first_difference(plugin_lines, own_lines)]
    if len(plugin_lines) == len(own_lines):
        lines.append(_by_position(kind, plugin_lines, own_lines, plugin_texts, own_texts))
    if not as_a_set:
        lines.append("  kind %s, as a multiset, lines only in the plugin file: %d, only in the own file: %d" % (
            kind, sum((plugin_counted - own_counted).values()), sum((own_counted - plugin_counted).values())))
    return lines


def meta_line(plugin_meta, own_meta):
    """The first lines' fields that differ, as compare() sees them: the reader's version is left out."""
    def without_reader(meta):
        return {key: value for key, value in meta.items() if key != "reader"}
    return "kind meta: fields that differ: " + _fields(without_reader(plugin_meta), without_reader(own_meta))


def end_line(plugin_end, own_end, aside):
    """The end lines' counts that differ, once the kinds set aside are left out, as compare() does."""
    mine, theirs = plugin_end["records"], own_end["records"]
    differ = ["%s (plugin %d, own %d)" % (kind, mine.get(kind, 0), theirs.get(kind, 0))
              for kind in sorted(set(mine) | set(theirs)) if kind not in aside and mine.get(kind) != theirs.get(kind)]
    return "kind end: counts that differ: " + (", ".join(differ) or "none")


def kind_lines(plugin, own, aside):
    """One line per kind that is compared, in the order of the format, then any other kind by name."""
    present = {record["kind"] for record in plugin + own}
    order = list(FORMAT_KINDS) + sorted(present - set(FORMAT_KINDS))
    lines = []
    for kind in order:
        if kind in aside or kind not in present:
            continue
        if kind == "meta":
            lines.append(meta_line(plugin[0], own[0]))
        elif kind == "end":
            lines.append(end_line(plugin[-1], own[-1], aside))
        else:
            lines += kind_report(kind, [r for r in plugin if r["kind"] == kind], [r for r in own if r["kind"] == kind])
    return lines


# ---- the comparison -----------------------------------------------------------------------------------------

def _commits_line(plugin_commit, own_commit):
    """A19: both runs are fresh and made at one commit. Raises Refused for a missing commit, for a commit
    that is not 7 to 40 lower-case hex digits, or for two different commits. A short commit that begins
    the long one names the same commit."""
    if plugin_commit is None or own_commit is None:
        raise Refused("A19 asks for both commits (--plugin-commit and --own-commit): compare fresh runs of "
                      "both readers made at one commit")
    if not COMMIT.match(plugin_commit) or not COMMIT.match(own_commit):
        raise Refused("a commit is given as 7 to 40 lower-case hex digits")
    if not (plugin_commit.startswith(own_commit) or own_commit.startswith(plugin_commit)):
        raise Refused("A19: the plugin was run at commit %s and the own reader at %s; compare fresh runs made "
                      "at one commit" % (plugin_commit, own_commit))
    return "commits: plugin %s, own %s: the same" % (plugin_commit, own_commit)


def _kinds_aside(kinds, plugin, own):
    """The kinds --kinds leaves out: every kind of the format or of either file that it does not name. The
    end line is never left out. Raises Refused for a name the format does not have."""
    if not kinds:
        raise Refused("--kinds names no kind")
    unknown = [kind for kind in kinds if kind not in FORMAT_KINDS]
    if unknown:
        raise Refused("--kinds names a kind format 4 does not have: %s"
                      % ", ".join(kind if PLAIN_KIND.match(kind) else "<odd name>" for kind in unknown))
    present = {record["kind"] for record in plugin + own}
    every = list(FORMAT_KINDS) + sorted(present - set(FORMAT_KINDS))
    return [kind for kind in every if kind not in kinds and kind != "end"]


def _json_typed(value):
    """`value` with every true, false and fractional number put in a pair with its JSON type, so that ==
    on the result is equality of JSON: true is not 1, 1.0 is not 1, -0.0 is not 0.0. Text, whole numbers
    and null are left as they are, so the kinds and the end line's counts read as before."""
    if isinstance(value, dict):
        return {key: _json_typed(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_typed(item) for item in value]
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, float):
        return ("float", repr(value))
    return value


def _faults_line(faults):
    """The last line when the own file holds what only the plugin writes; faults: [(rule name, count)]."""
    return ("DIFFERENT: the own reader's file holds what only the plugin writes, by rule: "
            + ", ".join("%s %d" % fault for fault in faults))


def compare_readers(plugin, own, plugin_commit, own_commit, kinds=None, off=(), rules=None):
    """(verdict, lines to print) for the plugin's records and the own reader's.

    plugin_commit, own_commit: the commits the two runs were made at (A19), the same commit.
    kinds: None to compare every kind, or the kinds to compare (every other one is set aside, see --kinds).
    off: names of rules not to apply. rules: the list of rules, RULES when None (a test may pass more).
    verdict is what same_facts.compare() gives: True (SAME), False (DIFFERENT) or None (it refused);
    False too when a rule found in the own file what only the plugin writes.
    Raises Refused when a file is not a whole facts file of format 4, or a rule, a kind or a commit cannot be
    used. The records passed in are not changed.
    """
    rules = RULES if rules is None else rules
    check_rules(rules, off)
    commits = _commits_line(plugin_commit, own_commit)
    for side, records in (("the plugin's file", plugin), ("the own reader's file", own)):
        try:
            check_facts(records)
        except FactsRefused as refused:
            raise Refused("%s: %s" % (side, refused))
    lines = ["plugin's file: %d lines, %s" % (len(plugin), reader_line(plugin[0])),
             "own reader's file: %d lines, %s" % (len(own), reader_line(own[0])),
             "same reader text: %s" % ("yes" if plugin[0].get("reader") == own[0].get("reader") else "no"), commits]
    changed, faults = [], []
    for rule in rules:
        if rule.name in off:
            lines.append("rule %s: off" % rule.name)
            continue
        applied = rule.apply(plugin, own)
        plugin, own = applied.plugin, applied.own
        said = "rule %s: %s" % (rule.name, applied.said)
        if applied.own_faults:
            said += "; not allowed in the own file: %d" % applied.own_faults
            faults.append((rule.name, applied.own_faults))
        lines.append(said)
        changed += [kind for kind in applied.changed if kind not in changed]
    written = {rule.name for rule in rules}
    lines += ["rule %s: not written yet: %s" % (name, why) for name, why in WAITING.items() if name not in written]
    if kinds is not None:
        aside = _kinds_aside(kinds, plugin, own)
        lines.append("set aside by --kinds: " + (", ".join(aside) or "none"))
        changed += [kind for kind in aside if kind not in changed]
    lines += kind_lines(plugin, own, set(changed))
    lines.append("same_facts.compare, with old = the plugin's file and new = the own reader's:")
    verdict, said = compare(_json_typed(plugin), _json_typed(own), changed=tuple(changed))
    if faults and verdict is not None:
        verdict, said = False, said + [_faults_line(faults)]
    return verdict, lines + said


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="The own reader's facts against the plugin's, apart from the named differences.",
        epilog="rules:\n" + "\n".join("  %s  %s" % (rule.name, rule.why) for rule in RULES)
               + "\nwaiting:\n" + "\n".join("  %s  %s" % item for item in WAITING.items()),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("plugin")
    parser.add_argument("own")
    parser.add_argument("--kinds", help="compare only these kinds, comma-separated")
    parser.add_argument("--rule-off", action="append", default=[], metavar="NAME", help="do not apply this rule")
    # Not required=True: argparse would stop with its own message; a missing commit is refused like the rest.
    parser.add_argument("--plugin-commit", help="the commit the plugin was run at (A19)")
    parser.add_argument("--own-commit", help="the commit the own reader was run at: the same commit")
    args = parser.parse_args(argv)
    try:
        records = {}
        for side, path in (("the plugin's file", args.plugin), ("the own reader's file", args.own)):
            try:
                records[side] = load_facts(path)
            except FactsRefused as refused:
                raise Refused("%s: %s" % (side, refused))
        verdict, lines = compare_readers(
            records["the plugin's file"], records["the own reader's file"], args.plugin_commit, args.own_commit,
            kinds=None if args.kinds is None else kind_list(args.kinds), off=tuple(args.rule_off))
    except Refused as refused:
        print("refused: %s" % refused)
        return 2
    print("\n".join(lines))
    return 2 if verdict is None else 0 if verdict else 1


if __name__ == "__main__":
    sys.exit(main())
