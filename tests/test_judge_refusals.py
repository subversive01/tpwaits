#!/usr/bin/env python3
"""judge and layouts on made-up bad input: never a traceback, and every refusal is one line that says what to do.

Run: python3 -I tests/test_judge_refusals.py

WHAT IS TESTED
    - A bounded, deterministic fuzz (C1-1): every field of every line of examples/made-up-facts.jsonl and of
      three golden facts files, one field at a time, replaced by each of ten values (missing, null, a number,
      a text, a list, an object, true, a huge number, "0x1", -1). Each outcome is exit 0, 2 or 3; exit 2 is one
      line that starts "refused: " and shows no Python internals; nothing escapes as a traceback.
    - The smallest inputs the review helpers found, one by one (C1-1).
    - JSON nested 10,000 deep in a facts file, a layout file and a list (C1-2).
    - --out and --lab-edges to a place that cannot be written, and --out naming the facts file itself (C1-3).
    - A layout file that is not a JSON object, for judge --layout and layouts --check (C1-4).
    - The wrong kind of file given to judge: a findings file, a capture or other binary data, a file cut
      short (C1-5).
    - From the review of C1: a facts file read once, through a pipe; bytes that are not text after a whole
      first line (a damaged file, not a capture); one direct case per check of a line's shape, and a fuzz of
      the values nested inside the example's lines; what judge takes, said when the first line is not a facts
      line; a layout file whose positions are of the wrong type; an empty --out, --out naming the layout
      file, and a write that fails part way.
Made-up data only. The captures here are the made-up ones tests/_machine.py builds.
"""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from tpwaits import cli                                     # noqa: E402

EXAMPLE_FACTS = os.path.join(ROOT, "examples", "made-up-facts.jsonl")
EXAMPLE_FINDINGS = os.path.join(ROOT, "examples", "expected-findings.jsonl")
GOLDEN = os.path.join(ROOT, "tests", "golden")
# The example, and three golden files that between them hold every kind of line a reader writes today: the
# timer queue, saved states, exports and the look behind the helper (matches_world); unreadable handle pages,
# untyped handles and error lines (handle_tables_damaged); a timer record not in the capture
# (timer_queue_record_not_in_capture).
FUZZED = (EXAMPLE_FACTS, os.path.join(GOLDEN, "matches_world.jsonl"),
          os.path.join(GOLDEN, "handle_tables_damaged.jsonl"),
          os.path.join(GOLDEN, "timer_queue_record_not_in_capture.jsonl"))
MISSING = object()                          # the field is taken out of the line
REPLACEMENTS = (MISSING, None, 7, "text", [1], {"a": 1}, True, 10 ** 30, "0x1", -1)
# What no refusal may show: a Python class name, a traceback, Python's own wording, or a memory address.
INTERNALS = re.compile(r"[A-Z][A-Za-z]*(Error|Exception)\b|Traceback|codec|Errno|Expecting|unpack|NoneType|"
                       r"subscriptable|has no attribute|literal for int|0x[0-9a-fA-F]{5,}")
DEEP = 10000                                # how deep the nested JSON goes


def run(*argv):
    """(exit code, standard output, standard error) of the command."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def read_records(path):
    with open(path, encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def write_records(path, records):
    with open(path, "w", encoding="utf-8") as stream:
        for record in records:
            stream.write(json.dumps(record) + "\n")
    return path


class Folder(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def assertRefused(self, result, *words):
        """Exit 2, nothing on standard output... one line on standard error, starting "refused: ", in plain
        words: no internals. Returns the line."""
        code, out, err = result
        self.assertEqual(code, 2, err)
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertTrue(err.startswith("refused: "), err)
        self.assertIsNone(INTERNALS.search(err), err)
        for word in words:
            self.assertIn(word, err)
        return err.strip()


# ---- C1-1: one field at a time ----------------------------------------------------------------------------

class OneFieldAtATime(Folder):

    def test_every_field_of_every_line_replaced_by_each_value_never_gives_a_traceback(self):
        facts, findings = self.path("fuzzed.jsonl"), self.path("findings.jsonl")
        problems, runs = [], 0
        for source in FUZZED:
            records = read_records(source)
            for index, record in enumerate(records):
                for key in sorted(record):
                    for value in REPLACEMENTS:
                        changed = dict(record)
                        if value is MISSING:
                            del changed[key]
                        else:
                            changed[key] = value
                        write_records(facts, records[:index] + [changed] + records[index + 1:])
                        runs += 1
                        problem = self.one_run(facts, findings)
                        if problem:
                            problems.append("%s line %d %r=%s: %s" % (os.path.basename(source), index + 1, key,
                                                                      "missing" if value is MISSING else repr(value),
                                                                      problem))
        self.assertGreater(runs, 30000)
        self.assertEqual(problems[:20], [], "%d of %d runs" % (len(problems), runs))

    def one_run(self, facts, findings):
        """What is wrong with one judge run, in words, or None. The full screen is printed, and the findings
        written, so that a value that passes loading and fails later is found too."""
        try:
            code, out, err = run("judge", facts, "--out", findings)
        except BaseException as error:              # the point of the test: nothing may escape
            return "traceback: %s" % type(error).__name__
        if code not in (0, 2, 3):
            return "exit %r" % (code,)
        if code == 2:
            if len(err.splitlines()) != 1 or not err.startswith("refused: ") or INTERNALS.search(err) or out:
                return "not one plain line: %r" % err[:300]
        elif err:
            return "exit %d with standard error %r" % (code, err[:300])
        return None


# ---- C1-1: the smallest inputs the review helpers found ---------------------------------------------------

class TheFoundCases(Folder):
    """Each was a traceback (exit 1) before: a value that passed loading and failed later, in the judge."""

    def changed(self, kind, edit, nth=0):
        """The example facts with the nth line of `kind` changed by edit(line)."""
        records, seen = read_records(EXAMPLE_FACTS), 0
        for record in records:
            if record["kind"] == kind:
                if seen == nth:
                    edit(record)
                    break
                seen += 1
        return write_records(self.path("changed.jsonl"), records)

    def test_meta_parts_that_are_not_objects(self):
        for field in ("ntdll", "build"):
            with self.subTest(field=field):
                changed = self.changed("meta", lambda r: r.update({field: 1}))
                line = self.assertRefused(run("judge", changed, "--quiet"), "line 1", '"%s"' % field)
                self.assertIn("meta", line)

    def test_a_wait_list_that_is_not_a_list_of_wait_blocks(self):
        for value in (-1, True, "x", [[1]], [{"block": None}]):
            with self.subTest(value=value):
                self.assertRefused(run("judge", self.changed("object", lambda r: r.update(wait_list=value)),
                                       "--quiet"), '"wait_list"')

    def test_addresses_that_are_null(self):
        for kind, field in (("umem", "addr"), ("vad", "start"), ("vad", "end"), ("packet", "obj")):
            with self.subTest(kind=kind, field=field):
                self.assertRefused(run("judge", self.changed(kind, lambda r: r.update({field: None})), "--quiet"),
                                   '"%s"' % field, "a %s line" % kind)

    def test_a_handle_line_without_a_program_number_after_the_first(self):
        self.assertRefused(run("judge", self.changed("handle", lambda r: r.update(pid=None), nth=3), "--quiet"),
                           '"pid"')

    def test_timer_lines_with_program_numbers_of_mixed_types(self):
        # Two timer_heap lines, one with a number and one with null for the program: sorting them failed.
        records = read_records(EXAMPLE_FACTS)
        end = records.pop()
        for pid in (200, None):
            records.append({"kind": "timer_heap", "place": "0x1000", "block": "0xf8", "root": "0x2000",
                            "members": [], "pid": pid})
        end["records"]["timer_heap"] = 2
        self.assertRefused(run("judge", write_records(self.path("timers.jsonl"), records + [end]), "--quiet"),
                           '"pid"', "a timer_heap line")

    def test_a_behind_line_with_a_null_address(self):
        records = read_records(os.path.join(GOLDEN, "matches_world.jsonl"))
        for record in records:
            if record["kind"] == "behind":
                record["addr"] = None
                break
        self.assertRefused(run("judge", write_records(self.path("behind.jsonl"), records), "--quiet"),
                           '"addr"', "a behind line")

    def test_the_line_and_the_field_are_named_and_nothing_from_the_file_is_echoed(self):
        line = self.assertRefused(run("judge", self.changed("umem", lambda r: r.update(holes="\x1b[31mred")),
                                      "--quiet"))
        self.assertRegex(line, r"^refused: line \d+ is not a usable facts line: ")
        self.assertNotIn("\x1b", line)
        self.assertNotIn("red", line)


# ---- C1-2: deeply nested JSON -----------------------------------------------------------------------------

class DeeplyNested(Folder):
    NESTED = "[" * DEEP + "]" * DEEP

    def test_a_facts_file(self):
        with open(self.path("deep.jsonl"), "w") as stream:
            stream.write(self.NESTED + "\n")
        self.assertRefused(run("judge", self.path("deep.jsonl")), "line 1")
        # And as the value of a field of a line that is otherwise whole.
        records = read_records(EXAMPLE_FACTS)
        with open(self.path("deep-field.jsonl"), "w") as stream:
            for number, record in enumerate(records):
                text = json.dumps(record)
                if number == 1:
                    text = text[:-1] + ', "deep": ' + self.NESTED + "}"
                stream.write(text + "\n")
        self.assertRefused(run("judge", self.path("deep-field.jsonl")), "line 2")

    def test_a_layout_file(self):
        with open(self.path("deep.json"), "w") as stream:
            stream.write(self.NESTED)
        self.assertRefused(run("judge", EXAMPLE_FACTS, "--layout", self.path("deep.json")))
        self.assertRefused(run("layouts", "--check", self.path("deep.json")))

    def test_a_list(self):
        # "note" counts the depth itself before it parses, so the answer is the same on every Python: an input
        # refused (exit 2), one line on the error stream, nothing printed.
        findings = self.path("findings.jsonl")
        self.assertEqual(run("judge", EXAMPLE_FACTS, "--out", findings, "--quiet")[0], 0)
        with open(self.path("list.json"), "w") as stream:
            stream.write(self.NESTED)
        self.assertEqual(run("note", findings, self.path("list.json")),
                         (2, "", "refused: the list is nested too deeply (more than 16 levels)\n"))


# ---- C1-3: where the findings are written ------------------------------------------------------------------

class WhereTheFindingsGo(Folder):

    def test_a_place_that_cannot_be_written_is_refused_in_one_line(self):
        nowhere = os.path.join(self.path("no-such-folder"), "findings.jsonl")
        for flag, target in (("--out", nowhere), ("--out", self.tmp.name), ("--lab-edges", nowhere),
                             ("--lab-edges", self.tmp.name)):
            with self.subTest(flag=flag, target=target):
                code, _, err = run("judge", EXAMPLE_FACTS, "--quiet", flag, target)
                self.assertRefused((code, "", err), "could not be written to %s" % target)

    def test_out_that_names_the_facts_file_itself_is_refused_and_the_file_is_left_as_it_was(self):
        facts = self.path("facts.jsonl")
        with open(EXAMPLE_FACTS, "rb") as stream:
            before = stream.read()
        with open(facts, "wb") as stream:
            stream.write(before)
        for flag in ("--out", "--lab-edges"):
            for spelling in (facts, os.path.join(self.tmp.name, ".", "facts.jsonl")):
                with self.subTest(flag=flag, spelling=spelling):
                    self.assertRefused(run("judge", facts, flag, spelling), "the facts file itself")
                    with open(facts, "rb") as stream:
                        self.assertEqual(stream.read(), before)


# ---- C1-4: a layout file that is not a JSON object ---------------------------------------------------------

class LayoutFileShape(Folder):

    def test_judge_layout_and_layouts_check_refuse_a_file_that_is_not_an_object(self):
        for text in ("[1]", '"x"', "3", "null", "true"):
            with open(self.path("layout.json"), "w") as stream:
                stream.write(text)
            with self.subTest(text=text):
                self.assertRefused(run("judge", EXAMPLE_FACTS, "--layout", self.path("layout.json")),
                                   "not a layout file")
                self.assertRefused(run("layouts", "--check", self.path("layout.json")), "not a layout file")


# ---- C1-5: the wrong kind of file ---------------------------------------------------------------------------

class TheWrongKindOfFile(Folder):

    def test_a_findings_file(self):
        self.assertRefused(run("judge", EXAMPLE_FINDINGS),
                           "this is a findings file; judge takes the facts file that run --dump-facts writes")

    def test_a_capture_and_other_binary_data(self):
        import _machine as machine
        capture = self.path("capture.raw")
        machine.to_image(machine.waits_scene(), capture, "raw")
        with open(self.path("zeros.bin"), "wb") as stream:
            stream.write(bytes(1 << 16))
        with open(self.path("bytes.bin"), "wb") as stream:
            stream.write(bytes(range(256)) * 64)
        with open(self.path("not-utf8.bin"), "wb") as stream:   # no zero byte, but not UTF-8 from the start
            stream.write(b"\xe9\xff\xfe" * 1000)
        with open(self.path("zero-first.bin"), "wb") as stream:  # text, then one zero byte in the first line
            stream.write(b'{"kind": "meta"' + b"\0" + b"}\n")
        for name in ("capture.raw", "zeros.bin", "bytes.bin", "not-utf8.bin", "zero-first.bin"):
            with self.subTest(name=name):
                self.assertRefused(run("judge", self.path(name)), "to read a capture use run")

    def test_a_file_cut_short(self):
        with open(EXAMPLE_FACTS, "rb") as stream:
            whole = stream.read()
        for cut in (20000, len(whole) // 2, len(whole) - 5):
            with open(self.path("cut.jsonl"), "wb") as stream:
                stream.write(whole[:cut])
            with self.subTest(cut=cut):
                self.assertRefused(run("judge", self.path("cut.jsonl")),
                                   "the last line is not whole: the file looks cut short")

    def test_a_broken_line_in_the_middle_is_not_called_cut_short(self):
        with open(EXAMPLE_FACTS, encoding="utf-8") as stream:
            lines = stream.read().splitlines(True)
        lines[3] = lines[3][:40] + "\n"
        with open(self.path("broken.jsonl"), "w", encoding="utf-8") as stream:
            stream.writelines(lines)
        line = self.assertRefused(run("judge", self.path("broken.jsonl")), "line 4 is not JSON")
        self.assertNotIn("cut short", line)

    def test_lines_that_are_not_facts_lines(self):
        for text, words in (("[1, 2]\n", "line 1 is not a facts line"), ("3\n", "line 1 is not a facts line"),
                            ('{"record": "x"}\n', "line 1 is not a facts line"),
                            ('{"kind": 7}\n', "line 1 is not a facts line"),
                            ('{"kind": "meta"}\n', "this facts file does not give its format as 3 or 4")):
            with open(self.path("odd.jsonl"), "w") as stream:
                stream.write(text)
            with self.subTest(text=text):
                self.assertRefused(run("judge", self.path("odd.jsonl")), words)

    def test_the_tests_own_check_catches_internals(self):
        # The pattern the refusals are held to, against what judge printed before C1-5.
        for old in ("refused: line 1 is not a usable facts line (KeyError: 'kind')",
                    "refused: 'utf-8' codec can't decode byte 0xe9 in position 4096: invalid continuation byte",
                    "refused: line 3 is not JSON (Expecting ',' delimiter: line 1 column 5 (char 4))",
                    "refused: line 9 at 0xd8812a000030"):
            self.assertIsNotNone(INTERNALS.search(old), old)


def with_lines(extra):
    """The example's records with `extra` lines added before its end line, and the end line's counts kept true."""
    records = read_records(EXAMPLE_FACTS)
    end = records.pop()
    for record in extra:
        end["records"][record["kind"]] = end["records"].get(record["kind"], 0) + 1
    return records + list(extra) + [end]


def changed_example(kind, edit, nth=0):
    """The example's records with the nth line of `kind` changed by edit(line)."""
    records, seen = read_records(EXAMPLE_FACTS), 0
    for record in records:
        if record["kind"] == kind:
            if seen == nth:
                edit(record)
                break
            seen += 1
    return records


def nested_paths(value, prefix=()):
    """Every path below the top of a value: each key of an object and the first item of a list, all the way down."""
    if isinstance(value, dict):
        for key in sorted(value):
            yield prefix + (key,)
            yield from nested_paths(value[key], prefix + (key,))
    elif isinstance(value, list) and value:
        yield prefix + (0,)
        yield from nested_paths(value[0], prefix + (0,))


def replaced(value, path, new):
    """A deep copy of `value` with the place at `path` replaced by `new` (or taken out, for MISSING)."""
    value = json.loads(json.dumps(value))
    place = value
    for step in path[:-1]:
        place = place[step]
    if new is MISSING:
        del place[path[-1]]
    else:
        place[path[-1]] = new
    return value


# ---- review of the mended C1: a facts file read once, through a pipe ---------------------------------------

class ThroughAPipe(Folder):
    """A pipe or a process substitution can be read only once. judge must read its facts file once."""

    def through_a_pipe(self, data, *flags):
        import threading
        reader, writer = os.pipe()

        def feed():
            try:
                with os.fdopen(writer, "wb") as stream:
                    stream.write(data)
            except OSError:
                pass                                # judge stopped reading early: nothing more to give
        thread = threading.Thread(target=feed)
        thread.start()
        try:
            return run("judge", "/dev/fd/%d" % reader, *flags)
        finally:
            os.close(reader)                        # first: a writer left waiting on a full pipe then stops
            thread.join()

    def test_a_facts_file_larger_and_smaller_than_the_first_piece_read_is_judged_as_from_a_file(self):
        with open(EXAMPLE_FACTS, "rb") as stream:
            example = stream.read()
        meta_only = example[:example.index(b"\n") + 1]           # far smaller than 64 KB: refused, the same way
        self.assertGreater(len(example), 1 << 16)
        for name, data in (("the example", example), ("its meta line alone", meta_only)):
            with self.subTest(name):
                with open(self.path("facts.jsonl"), "wb") as stream:
                    stream.write(data)
                self.assertEqual(self.through_a_pipe(data, "--summary"),
                                 run("judge", self.path("facts.jsonl"), "--summary"))

    def test_binary_data_is_refused_after_the_first_piece_without_waiting_for_a_line_end(self):
        # A capture may hold no line end for gigabytes. Through a pipe that is still open, judge must refuse
        # from the first 64 KB alone, not wait for the rest of a "line".
        import threading
        reader, writer = os.pipe()
        release, result = threading.Event(), []

        def feed():
            try:
                with os.fdopen(writer, "wb") as stream:
                    stream.write(bytes(70000))
                    stream.flush()
                    release.wait(60)                # the pipe stays open until the test is done
            except OSError:
                pass
        feeder = threading.Thread(target=feed)
        judge = threading.Thread(target=lambda: result.append(run("judge", "/dev/fd/%d" % reader)))
        feeder.start()
        judge.start()
        judge.join(20)
        waited = judge.is_alive()
        release.set()
        os.close(reader)                            # a writer left waiting on a full pipe then stops
        feeder.join()
        judge.join()
        self.assertFalse(waited, "judge waited for the rest of the first line")
        self.assertRefused(result[0], "to read a capture use run")


# ---- review of the mended C1: bytes that are not text after the first line ---------------------------------

class DamagedAfterTheFirstLine(Folder):
    """A facts file whose first line is whole but which holds bytes no facts file holds further on is damaged,
    not a capture: the refusal names the line and never sends the user to "run"."""

    def assertDamaged(self, data, number):
        with open(self.path("damaged.jsonl"), "wb") as stream:
            stream.write(data)
        line = self.assertRefused(run("judge", self.path("damaged.jsonl")),
                                  "line %d holds bytes that a facts file never holds" % number, "looks damaged")
        self.assertNotIn("capture", line)
        self.assertNotIn("not a facts file", line)

    def test_a_tail_of_zero_bytes(self):
        with open(EXAMPLE_FACTS, "rb") as stream:
            example = stream.read()
        count = example.count(b"\n")
        half = len(example) // 2
        self.assertDamaged(example[:half] + bytes(len(example) - half), example[:half].count(b"\n") + 1)
        self.assertDamaged(example + bytes(4096), count + 1)

    def test_a_line_saved_as_latin_1(self):
        with open(EXAMPLE_FACTS, "rb") as stream:
            lines = stream.read().splitlines(True)
        number = next(index for index, line in enumerate(lines) if b"service0.exe" in line)
        lines[number] = lines[number].replace(b"service0.exe", b"serv\xe9.exe")
        self.assertDamaged(b"".join(lines), number + 1)

    def test_a_zero_byte_inside_a_later_line(self):
        with open(EXAMPLE_FACTS, "rb") as stream:
            lines = stream.read().splitlines(True)
        lines[2] = lines[2][:10] + b"\0" + lines[2][10:]
        self.assertDamaged(b"".join(lines), 3)


# ---- review of the mended C1: each check, one direct case --------------------------------------------------

class EachCheckOnItsOwn(Folder):
    """One case per check of a line's shape, each named by the words of its own refusal. The last guard in
    Facts refuses these too, with other words, so these tests fail if a check is lost."""

    def judged(self, records):
        return run("judge", write_records(self.path("case.jsonl"), records), "--quiet")

    def assertNamed(self, records, *words):
        line = self.assertRefused(self.judged(records), *words)
        self.assertNotIn("one of its values is not of a kind", line)       # the last guard's words
        return line

    def kwait_block(self, **fields):
        def edit(meta):
            meta["offsets"]["kwait_block"].update(fields)
        return changed_example("meta", edit)

    def test_the_wait_block_layout_must_lie_inside_the_block(self):
        for fields in ({"Object": 100}, {"Object": 44}, {"WaitListEntry": 40}, {"WaitType": 48}, {"size": "48"},
                       {"BlockState": -1}):
            with self.subTest(fields):
                self.assertRefused(run("judge", write_records(self.path("case.jsonl"), self.kwait_block(**fields)),
                                       "--quiet"), "layout of the kernel's wait block")
        # The edge: the last word of the block, and the two words of the list entry, still fit.
        for fields in ({"Object": 40}, {"WaitListEntry": 32}):
            with self.subTest(fields):
                self.assertNotEqual(self.judged(self.kwait_block(**fields))[0], 2)

    def test_pairs_of_the_wrong_length(self):
        self.assertNamed(changed_example("umem", lambda r: r.update(holes=[[0, 8, 1]])), '"holes"')
        self.assertNamed(changed_example("umem", lambda r: r.update(holes=[[0]])), '"holes"')
        for members in ([["0x10"]], [["0x10", 1, 2]]):
            with self.subTest(members=members):
                self.assertNamed(with_lines([{"kind": "timer_heap", "pid": 200, "place": "0x1000", "block": "0xf8",
                                              "root": "0x2000", "members": members}]), '"members"')

    def test_true_is_not_a_program_number(self):
        for kind in ("proc", "handle", "vad", "umem"):
            with self.subTest(kind=kind):
                self.assertNamed(changed_example(kind, lambda r: r.update(pid=True)), '"pid"', _a(kind))

    def test_text_that_is_not_hex(self):
        for kind, field in (("umem", "addr"), ("vad", "start"), ("vad", "end"), ("handle", "h"), ("handle", "obj"),
                            ("packet", "obj")):
            for value in ("zz", "0x", "", "0x1g"):
                with self.subTest(kind=kind, field=field, value=value):
                    self.assertNamed(changed_example(kind, lambda r: r.update({field: value})), '"%s"' % field)

    def test_hex_bytes_of_odd_length_or_not_hex(self):
        for kind, field in (("packet", "body"), ("umem", "hex")):
            for value in ("abc", "zz"):
                with self.subTest(kind=kind, value=value):
                    self.assertNamed(changed_example(kind, lambda r: r.update({field: value})), '"%s"' % field,
                                     "as hex bytes")

    def test_required_fields_that_are_missing(self):
        for kind, field in (("proc", "pid"), ("proc", "name"), ("handle", "h"), ("handle", "type"),
                            ("packet", "body"), ("vad", "start"), ("umem", "hex")):
            with self.subTest(kind=kind, field=field):
                def drop(record):
                    del record[field]
                self.assertNamed(changed_example(kind, drop), '"%s"' % field, _a(kind))

    def test_a_program_name_that_is_a_list_or_an_object(self):
        for value in ([1], {"a": 1}):
            with self.subTest(value=value):
                self.assertNamed(changed_example("proc", lambda r: r.update(name=value)), '"name"')

    def test_wait_blocks_and_owners_of_the_wrong_shape(self):
        block = {"block": "0xa00000100500", "wait_type": 1, "block_state": 2}
        for broken in (dict(block, block_state="2"), {"block": "0x10", "wait_type": 1}, dict(block, block="zz")):
            with self.subTest(broken=broken):
                self.assertNamed(changed_example("object", lambda r: r.update(wait_list=[broken])), '"wait_list"')
        for owners in ([{"pid": "x", "h": "0x4"}], [{"pid": 200}], [{"pid": 200, "h": "zz"}], [7]):
            with self.subTest(owners=owners):
                self.assertNamed(with_lines([{"kind": "packet_not_read", "obj": "0xa00000100900", "owners": owners}]),
                                 '"owners"')

    def test_program_numbers_of_lines_the_judge_does_not_read(self):
        for line in ({"kind": "timer", "pid": "x", "addr": "0x1000", "hex": "00"},
                     {"kind": "window_not_read"},
                     {"kind": "window_not_read", "pid": None}):
            with self.subTest(line=line):
                self.assertNamed(with_lines([line]), '"pid"')

    def test_pdb_age_must_be_a_whole_number_or_its_digits(self):
        for part, value in (("build", "x"), ("build", " 1"), ("build", "1.0"), ("build", "\uff11"),
                            ("build", 1.0), ("ntdll", [1])):
            with self.subTest(part=part, value=value):
                def edit(meta):
                    meta[part] = dict(meta[part], pdb_age=value)
                self.assertNamed(changed_example("meta", edit), '"pdb_age"', '"%s"' % part)

    def test_pdb_age_given_as_its_digits_is_read_as_the_number(self):
        # The Volatility-side readers keep a pdb_age that comes to them as text (wdtfacts.py; the plugin's
        # symbol_identity), so a facts file of theirs may hold one. It is judged as the number it spells, as
        # before C1; the findings carry the meta line's own spelling of it, and differ only there.
        for part, number in (("build", 1), ("ntdll", 2)):
            with self.subTest(part=part):
                outputs = []
                for value in (number, str(number)):
                    def edit(meta):
                        meta[part] = dict(meta[part], pdb_age=value)
                        if part == "ntdll":
                            meta[part]["state"] = "read"
                    out = self.path("findings-%r.jsonl" % (value,))
                    result = run("judge", write_records(self.path("case.jsonl"), changed_example("meta", edit)),
                                 "--out", out, "--summary")
                    with open(out, "rb") as stream:
                        written = stream.read().replace(b'"pdb_age": "%d"' % number, b'"pdb_age": %d' % number)
                    screen = re.sub(r"^sha256 of .*\n", "", result[1])
                    outputs.append((result[0], screen, result[2], written))
                self.assertIn(outputs[0][0], (0, 3))
                self.assertEqual(outputs[0], outputs[1])

    def test_a_format_that_is_not_small_is_not_shown(self):
        line = self.assertRefused(self.judged(changed_example("meta", lambda r: r.update(format=10 ** 400))))
        self.assertIn("does not give its format as 3 or 4", line)
        self.assertLess(len(line), 200)
        self.assertIn("format 5;", self.assertRefused(self.judged(changed_example("meta",
                                                                                  lambda r: r.update(format=5)))))

    def test_a_number_too_long_to_read_is_refused_the_same_on_every_python(self):
        with open(EXAMPLE_FACTS, encoding="utf-8") as stream:
            lines = stream.read().splitlines(True)
        lines[1] = lines[1].replace('"pid": 200', '"pid": ' + "9" * 5000)
        self.assertIn("9" * 5000, lines[1])
        with open(self.path("long.jsonl"), "w", encoding="utf-8") as stream:
            stream.writelines(lines)
        self.assertRefused(run("judge", self.path("long.jsonl")), "line 2 holds a number too long to read")
        # 4,300 digits is the longest every Python reads; such a number is refused by its field, not its length.
        lines[1] = lines[1].replace("9" * 5000, "9" * 4300)
        with open(self.path("long.jsonl"), "w", encoding="utf-8") as stream:
            stream.writelines(lines)
        code, _, err = run("judge", self.path("long.jsonl"), "--quiet")
        self.assertIn(code, (0, 2, 3))
        self.assertNotIn("too long", err)

    def test_nested_values_of_the_example_one_at_a_time_never_give_a_traceback(self):
        # Every path inside the first line of each kind (keys of objects, the first item of lists), each value
        # replaced in turn. The fuzz of OneFieldAtATime changes only the top of a line.
        records = read_records(EXAMPLE_FACTS)
        firsts = {}
        for index, record in enumerate(records):
            firsts.setdefault(record["kind"], index)
        facts, findings, problems, runs = self.path("fuzzed.jsonl"), self.path("findings.jsonl"), [], 0
        values = REPLACEMENTS + ("zz", "", 1.5, [], {})
        for kind, index in sorted(firsts.items()):
            for path in nested_paths(records[index]):
                if len(path) < 2:
                    continue
                for value in values:
                    write_records(facts, records[:index] + [replaced(records[index], path, value)]
                                  + records[index + 1:])
                    runs += 1
                    problem = OneFieldAtATime.one_run(self, facts, findings)
                    if problem:
                        problems.append("%s %s=%r: %s" % (kind, "/".join(map(str, path)), value, problem))
        self.assertGreater(runs, 300)
        self.assertEqual(problems[:20], [], "%d of %d runs" % (len(problems), runs))


def _a(kind):
    return ("an " if kind[0] in "aeio" else "a ") + kind + " line"


# ---- review of the mended C1: the first line of the wrong kind of file says what judge takes ----------------

class WhatJudgeTakes(Folder):
    TAKES = "judge takes the facts file that run --dump-facts writes"

    def test_a_first_line_that_is_not_a_facts_line(self):
        with open(EXAMPLE_FINDINGS, encoding="utf-8") as stream:
            findings = stream.read().splitlines(True)
        cases = {"a text file": "Lists armed waits.\n", "a findings file without its header": "".join(findings[1:]),
                 "a list": "[1, 2]\n", "an empty file": "", "blank lines only": "\n\n",
                 "a line with no kind first": '{"a": 1}\n'}
        for name, text in cases.items():
            with self.subTest(name):
                with open(self.path("odd.jsonl"), "w", encoding="utf-8") as stream:
                    stream.write(text)
                self.assertRefused(run("judge", self.path("odd.jsonl")), self.TAKES)

    def test_a_broken_line_further_on_does_not_say_it(self):
        with open(EXAMPLE_FACTS, encoding="utf-8") as stream:
            lines = stream.read().splitlines(True)
        lines[3] = "[1]\n"
        with open(self.path("odd.jsonl"), "w", encoding="utf-8") as stream:
            stream.writelines(lines)
        self.assertNotIn(self.TAKES, self.assertRefused(run("judge", self.path("odd.jsonl")), "line 4"))


# ---- review of the mended C1: a layout file whose parts are of the wrong type -----------------------------

LAB_LAYOUT = os.path.join(ROOT, "tpwaits", "layouts", "server2022-20348-lab.json")


class LayoutFileParts(Folder):
    """judge --layout reads the positions in a layout file as whole numbers. A wrong one is refused in one line,
    never left to fail inside the judge."""

    def layout(self):
        with open(LAB_LAYOUT, encoding="utf-8") as stream:
            layout = json.load(stream)
        # A layout file may carry the wait block's layout too (the lab's profile does); the judge then reads it.
        layout["kwait_block"] = read_records(EXAMPLE_FACTS)[0]["offsets"]["kwait_block"]
        return layout

    def judged(self, layout, *flags):
        with open(self.path("layout.json"), "w", encoding="utf-8") as stream:
            json.dump(layout, stream)
        return run("judge", EXAMPLE_FACTS, "--layout", self.path("layout.json"), *flags)

    def test_the_lab_layout_is_judged(self):
        self.assertIn(self.judged(self.layout(), "--quiet")[0], (0, 3))

    def test_a_position_of_the_wrong_type(self):
        for part, field, value in (("tp_wait", "callback_off", "x"), ("tp_wait", "waitpkt_off", -1),
                                   ("tp_wait", "handle_off", 1.5), ("tp_wait", "context_off", True),
                                   ("packet", "block_off", "0"), ("packet", "refs", {"a": 1}),
                                   ("packet", "refs", "ab"), ("packet", "refs", [[48]]),
                                   ("packet", "refs", [[48, "x"]]),
                                   ("kwait_block", "Object", 100), ("kwait_block", "size", None)):
            with self.subTest(part=part, field=field, value=value):
                self.assertRefused(self.judged(replaced(self.layout(), (part, field), value)),
                                   "is not a usable layout file", '"%s"' % part)

    def test_every_part_replaced_by_each_value_never_gives_a_traceback(self):
        problems, runs = [], 0
        base = self.layout()
        paths = [path for path in nested_paths(base) if path[0] in ("packet", "tp_wait", "kwait_block")]
        for path in paths:
            for value in REPLACEMENTS + ([[1, "x"]], 1.5, [], {}):
                runs += 1
                try:
                    code, out, err = self.judged(replaced(base, path, value), "--out", self.path("f.jsonl"))
                except BaseException as error:              # the point of the test: nothing may escape
                    problems.append("%s=%r: traceback %s" % ("/".join(map(str, path)), value,
                                                             type(error).__name__))
                    continue
                if code not in (0, 2, 3) or (code == 2 and (len(err.splitlines()) != 1 or INTERNALS.search(err))):
                    problems.append("%s=%r: exit %r %r" % ("/".join(map(str, path)), value, code, err[:200]))
        self.assertGreater(runs, 200)
        self.assertEqual(problems[:20], [], "%d of %d runs" % (len(problems), runs))

    def test_invalid_json_and_an_object_of_the_wrong_shape(self):
        with open(self.path("bad.json"), "w") as stream:
            stream.write('{"packet": ')
        self.assertRefused(run("judge", EXAMPLE_FACTS, "--layout", self.path("bad.json")), "it is not JSON text")
        self.assertRefused(run("layouts", "--check", self.path("bad.json")), "it is not JSON text")
        with open(self.path("odd.json"), "w") as stream:
            stream.write('{"packet": 7}')
        self.assertRefused(run("layouts", "--check", self.path("odd.json")), "does not give the packet's layout")

    def test_a_layout_nested_deep_inside_an_object_is_refused_in_the_same_words_on_every_python(self):
        with open(self.path("deep.json"), "w") as stream:
            stream.write('{"a": ' + DeeplyNested.NESTED + "}")
        self.assertRefused(run("judge", EXAMPLE_FACTS, "--layout", self.path("deep.json")), "nested too deeply")
        self.assertRefused(run("layouts", "--check", self.path("deep.json")), "nested too deeply")


# ---- review of the mended C1: where the findings go -------------------------------------------------------

class WhereTheFindingsGoToo(Folder):

    def test_an_empty_out_is_refused(self):
        for flag in ("--out", "--lab-edges"):
            with self.subTest(flag=flag):
                self.assertRefused(run("judge", EXAMPLE_FACTS, flag, ""), "%s is empty" % flag)

    def test_out_that_names_the_layout_file_is_refused_and_the_layout_is_kept(self):
        with open(LAB_LAYOUT, "rb") as stream:
            before = stream.read()
        layout = self.path("layout.json")
        with open(layout, "wb") as stream:
            stream.write(before)
        for flag in ("--out", "--lab-edges"):
            with self.subTest(flag=flag):
                self.assertRefused(run("judge", EXAMPLE_FACTS, "--layout", layout, flag, layout),
                                   "the layout file itself")
                with open(layout, "rb") as stream:
                    self.assertEqual(stream.read(), before)

    def test_a_write_that_fails_part_way_leaves_no_part_written(self):
        # A file-size limit stands in for a full disk: the open works, the write stops part way.
        import subprocess
        target = self.path("findings.jsonl")
        child = ("import resource, signal, sys; sys.path.insert(0, %r); "
                 "signal.signal(signal.SIGXFSZ, signal.SIG_IGN); "
                 "resource.setrlimit(resource.RLIMIT_FSIZE, (4000, 4000)); "
                 "from tpwaits import cli; sys.exit(cli.main(['judge', %r, '--quiet', '--out', %r]))"
                 % (ROOT, EXAMPLE_FACTS, target))
        done = subprocess.run([sys.executable, "-I", "-B", "-c", child], capture_output=True, text=True)
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertEqual(len(done.stderr.splitlines()), 1, done.stderr)
        self.assertIn("could not be written to %s" % target, done.stderr)
        self.assertIn("the part written was removed", done.stderr)
        self.assertFalse(os.path.exists(target))

    def test_a_file_that_cannot_be_opened_is_left_as_it_was(self):
        target = self.path("findings.jsonl")
        with open(target, "w") as stream:
            stream.write("kept\n")
        os.chmod(target, 0o444)
        self.addCleanup(os.chmod, target, 0o644)
        if os.access(target, os.W_OK):
            self.skipTest("this user can write a read-only file")
        line = self.assertRefused(run("judge", EXAMPLE_FACTS, "--quiet", "--out", target), "could not be written")
        self.assertNotIn("removed", line)
        with open(target) as stream:
            self.assertEqual(stream.read(), "kept\n")


if __name__ == "__main__":
    unittest.main(verbosity=1)
