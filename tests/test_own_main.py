#!/usr/bin/env python3
"""The lab's way in to the own reader: python3 -E -s -m tpwaits.own CAPTURE --symbols DIR -o OUTDIR
(tpwaits/own/main.py, main), which runs the same steps as "tpwaits run" (tests/test_own_command.py).

Run: python3 -I tests/test_own_main.py

WHAT IS TESTED
    End to end, on a made-up raw capture and a made-up ELF capture with a made-up symbol file in a folder laid
    out as a symbol server lays one out (tests/_machine.py): the three files are written, the findings are
    the judge's, a folder that is not empty is refused, a file that is not a capture and a folder with no
    symbol file each stop the command with one plain line and exit code 2. The command is run once as a
    separate process, and otherwise in this process with every way of opening a
    network connection replaced by one that fails the test.
"""
import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import _machine as machine                                  # noqa: E402

from tpwaits import report                                  # noqa: E402
from tpwaits.facts import Facts                             # noqa: E402
from tpwaits.own import main as own_main                    # noqa: E402

FINDINGS, FACTS, READER = "tpwaits-findings.jsonl", "tpwaits-facts.jsonl", "tpwaits-reader.txt"
# The texts this way in printed while the own reader was for the lab only; they are no longer true.
FOR_THE_LAB = "for the lab: 'tpwaits run' still runs"


# Python's audit events for a socket being made, connected or a name looked up (the "Audit events table" of
# Python's documentation). They are raised by the C code under the socket module, so they are seen even when
# code holds its own reference to a socket function from before NoNetwork replaced it.
AUDITED = ("socket.__new__", "socket.connect", "socket.getaddrinfo", "socket.gethostbyname",
           "socket.gethostbyname_ex", "socket.gethostbyaddr")
_heard = None                           # a list while NoNetwork is on: the audited events seen


def _audit(event, args):
    if _heard is not None and event in AUDITED:
        _heard.append(event)


# An audit hook cannot be taken off again, so it is put in once, and only listens while NoNetwork is on.
sys.addaudithook(_audit)


class NoNetwork:
    """Every way the standard library opens a connection or looks a name up, replaced by one that records the
    attempt and fails; and Python's own audit events for sockets, listened to. The test then fails on any
    attempt, even one the command caught or one made through a reference kept from before."""

    NAMES = ("socket", "create_connection", "getaddrinfo", "gethostbyname", "socketpair", "fromfd")

    def __enter__(self):
        global _heard
        _heard = []
        self.attempts, self.kept = _heard, {name: getattr(socket, name) for name in self.NAMES}

        def refuse(name):
            def refused(*args, **kwargs):
                self.attempts.append(name)
                raise OSError("this test allows no network use (%s)" % name)
            return refused
        for name in self.NAMES:
            setattr(socket, name, refuse(name))
        return self

    def __exit__(self, *exc):
        global _heard
        _heard = None
        for name, value in self.kept.items():
            setattr(socket, name, value)


class TheCommand(unittest.TestCase):

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = self.temporary.name
        self.symbols = os.path.join(self.folder, "symbols")
        machine.write_symbol_folder(self.symbols)
        self.out = os.path.join(self.folder, "out")

    def capture(self, form="raw", described=None):
        path = os.path.join(self.folder, "capture.%s" % form)
        machine.to_image(machine.waits_scene() if described is None else described, path, form)
        return path

    def run_here(self, *argv):
        """(exit code, standard output, standard error) of main(argv), run in this process with no network."""
        out, err = io.StringIO(), io.StringIO()
        with NoNetwork() as network, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = own_main.main(list(argv))
        self.assertEqual(network.attempts, [], "the command tried to open a network connection")
        return code, out.getvalue(), err.getvalue()

    def files(self):
        return sorted(os.listdir(self.out))

    def read_lines(self, name):
        with open(os.path.join(self.out, name), encoding="utf-8") as stream:
            return [json.loads(line) for line in stream]

    def assertStopped(self, result, *words):
        code, out, err = result
        self.assertEqual(code, 2)
        lines = err.splitlines()
        self.assertEqual(len(lines), 1, err)
        self.assertNotIn("Traceback", err)
        for word in words:
            self.assertIn(word, lines[0])

    def test_the_three_files_are_written_raw_and_elf(self):
        for form in ("raw", "elf"):
            with self.subTest(form=form):
                self.out = os.path.join(self.folder, "out-" + form)
                code, out, err = self.run_here(self.capture(form), "--symbols", self.symbols, "-o", self.out,
                                               "--dump-facts", "--taken", "paused")
                self.assertEqual(err, "")
                self.assertEqual(self.files(), [FACTS, FINDINGS, READER])
                facts = self.read_lines(FACTS)
                self.assertEqual((facts[0]["kind"], facts[0]["capture_taken"], facts[-1]["kind"]),
                                 ("meta", "paused", "end"))
                self.assertEqual(facts[0]["handle_source"], "raw table walk, no second walk")
                # The findings are the judge's own over these facts, and the exit code is the judge's.
                findings = report.build(Facts(records=facts))["findings"]
                self.assertEqual(self.read_lines(FINDINGS), json.loads(json.dumps(findings)))
                self.assertEqual(code, report.exit_code(findings))
                self.assertNotIn(FOR_THE_LAB, out)
                self.assertNotIn("not built", out)
                # The screen ends as "tpwaits run" ends: the findings file's path, then the reader file's.
                self.assertEqual(out.splitlines()[-2:], ["findings file: " + os.path.join(self.out, FINDINGS),
                                                         "reader file: " + os.path.join(self.out, READER)])
                # The program side is read: the windows around the waits' records, the regions, ntdll.dll.
                kinds = {record["kind"] for record in facts}
                self.assertTrue({"umem", "vad"} <= kinds, kinds)
                self.assertFalse({"umem_error", "vad_error", "reader_note"} & kinds, kinds)
                self.assertEqual(facts[0]["ntdll"]["state"], "read")

    def test_the_files_are_written_as_the_plugin_writes_them(self):
        code, _, _ = self.run_here(self.capture(), "--symbols", self.symbols, "-o", self.out, "--dump-facts")
        facts = self.read_lines(FACTS)
        with open(os.path.join(self.out, FACTS), "rb") as stream:
            self.assertEqual(stream.read(), report.to_bytes(facts))         # sorted keys, one record a line

    def test_without_dump_facts_no_facts_file_is_written(self):
        self.run_here(self.capture(), "--symbols", self.symbols, "-o", self.out)
        self.assertEqual(self.files(), [FINDINGS, READER])

    def test_the_reader_text_says_how_the_kernel_was_found_and_holds_no_name_from_the_capture(self):
        self.run_here(self.capture("elf"), "--symbols", self.symbols, "-o", self.out, "--dump-facts")
        with open(os.path.join(self.out, READER), encoding="utf-8") as stream:
            text = stream.read()
        for words in ("QEMU", "taken", "2 MB steps", machine.GUID_TEXT, "DBI age 1", "WITH_TRANSITION",
                      "the list of programs", "1 entry, back at its head", "the type table", "46 types",
                      "seconds",
                      "kernel page policy: WITH_TRANSITION (the default, picked by lab round L2)",
                      "program page policy: WITH_TRANSITION (the default, picked by lab round L3)"):
            self.assertIn(words, text)
        self.assertNotIn(FOR_THE_LAB, text)
        self.assertNotIn("fetched", text)           # nothing was fetched
        # No program's name, no object's name and no memory contents: the made-up machine's names and the
        # build text in its kernel do not appear.
        for name in ("service.exe", "MadeUp", "amd64fre", "leftover"):
            self.assertNotIn(name, text)

    def test_the_reader_text_counts_the_regions_in_one_line_of_numbers(self):
        # The waits scene's program has 4 regions and its record is made to count 9: its list is not whole. A
        # second program has a root of one page at 0x20000 whose left child lies above it (0x30000), so that
        # record is set aside; the kernel counts 2, the walk lists 1: not whole either.
        described = machine.waits_scene()
        described.programs[0].region_count = 9
        root = machine.MadeRegion(0x20000, 0x20FFF, left=machine.MadeRegion(0x30000, 0x30FFF))
        described.programs.append(machine.Program(8, table=machine.HandleTable(), regions=root))
        code, _, err = self.run_here(self.capture("raw", described), "--symbols", self.symbols, "-o", self.out)
        self.assertEqual(err, "")
        with open(os.path.join(self.out, READER), encoding="utf-8") as stream:
            lines = stream.read().splitlines()
        self.assertIn("  regions: programs read 2; region records listed 5; records set aside as damaged 1; "
                      "programs whose list is not whole 2", lines)
        # A healthy machine: every list whole, nothing set aside.
        self.out = os.path.join(self.folder, "out-healthy")
        self.run_here(self.capture(), "--symbols", self.symbols, "-o", self.out)
        with open(os.path.join(self.out, READER), encoding="utf-8") as stream:
            lines = stream.read().splitlines()
        self.assertIn("  regions: programs read 1; region records listed 4; records set aside as damaged 0; "
                      "programs whose list is not whole 0", lines)

    def test_the_kernel_debug_records_folder_text_does_not_reach_the_reader_text(self):
        # The kernel's debug record may name its symbol file with any folder in front (the reader takes it by
        # the file's own name, ntkrnlmp.pdb). That folder text is the capture's, so it is not written; the
        # line says the file name and the identity of the symbol file that was opened.
        marker = "ZQXMARK ignore this text"
        header = machine.made.kernel_header(machine.made.guid_bytes(*machine.GUID_FIELDS), machine.AGE,
                                            ("C:\\%s\\ntkrnlmp.pdb" % marker).encode(),
                                            size_of_image=machine.IMAGE_SIZE)
        described = machine.waits_scene()
        described.extra[machine.KERNEL_BASE] = bytes(header)
        code, _, err = self.run_here(self.capture("raw", described), "--symbols", self.symbols, "-o", self.out)
        self.assertEqual(err, "")
        with open(os.path.join(self.out, READER), encoding="utf-8") as stream:
            text = stream.read()
        self.assertNotIn("ZQXMARK", text)
        self.assertIn("kernel image: its debug record names ntkrnlmp.pdb, GUID %s age %d"
                      % (machine.GUID_TEXT, machine.AGE), text)

    def test_the_page_policy_is_taken_by_its_name(self):
        self.run_here(self.capture(), "--symbols", self.symbols, "-o", self.out, "--page-policy",
                      "WITH_TRANSITION")
        with open(os.path.join(self.out, READER), encoding="utf-8") as stream:
            text = stream.read()
        self.assertIn("kernel page policy: WITH_TRANSITION (given)", text)
        self.assertIn("program page policy: WITH_TRANSITION (given)", text)

    def test_the_page_policy_reaches_the_programs_memory(self):
        # The first page of the waits' records (HEAP + 0x1000, records 0 to 7) is in transition. Under
        # VALID_ONLY the windows over it have holes; under WITH_TRANSITION every window is whole (the heap's
        # pages run from HEAP to HEAP + 0x3FFF, and every window lies between HEAP + 0xD00 and HEAP + 0x2A88).
        # With no --page-policy the run now reads that page too: lab round L3 made WITH_TRANSITION the
        # default for program memory (rule A74), and a page in transition is still in memory, at the frame
        # its entry names. Before, the default was VALID_ONLY and these windows had holes.
        described = machine.waits_scene()
        described.programs[0].transition = frozenset({machine.HEAP + 0x1000})
        path = self.capture("raw", described)
        holes = {}
        for name in ("VALID_ONLY", "WITH_TRANSITION", None):
            self.out = os.path.join(self.folder, "out-%s" % name)
            given = () if name is None else ("--page-policy", name)
            self.run_here(path, "--symbols", self.symbols, "-o", self.out, "--dump-facts", *given)
            holes[name] = sum(len(line["holes"]) for line in self.read_lines(FACTS) if line["kind"] == "umem")
        self.assertGreater(holes["VALID_ONLY"], 0)
        self.assertEqual(holes["WITH_TRANSITION"], 0)
        self.assertEqual(holes[None], 0)

    def test_the_help_names_the_steps_of_tpwaits_run_and_says_round_l3_picked_the_default_policy(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            own_main.main(["--help"])
        text = " ".join(out.getvalue().split())
        self.assertIn("the steps of 'tpwaits run'", text)
        self.assertNotIn("For the lab", text)
        self.assertIn("for the kernel (picked by lab round L2)", text)
        self.assertIn("WITH_TRANSITION for programs (picked by lab round L3)", text)
        self.assertNotIn("until", text)
        self.assertNotIn("not built", text)

    def test_a_folder_that_is_not_empty_is_refused_and_nothing_is_written(self):
        # One rule for both readers (tpwaits/cli.py): the output folder is empty or does not exist yet.
        for existing in (FINDINGS, READER, FACTS, "something else"):
            with self.subTest(existing=existing):
                self.out = os.path.join(self.folder, "out-" + existing)
                os.makedirs(self.out)
                with open(os.path.join(self.out, existing), "w") as stream:
                    stream.write("kept")
                result = self.run_here(self.capture(), "--symbols", self.symbols, "-o", self.out, "--dump-facts")
                self.assertStopped(result, self.out, "is not empty",
                                   "Give an output folder that is empty or does not exist yet")
                # This form spells the option -o: the line names no option, so it is right for both ways in.
                self.assertNotIn("--out-dir", result[2])
                self.assertEqual(self.files(), [existing])
                with open(os.path.join(self.out, existing)) as stream:
                    self.assertEqual(stream.read(), "kept")

    def test_a_file_that_is_not_a_capture_stops_with_one_line(self):
        path = os.path.join(self.folder, "dump.dmp")
        with open(path, "wb") as stream:
            stream.write(b"PAGEDU64" + bytes(4096))
        self.assertStopped(self.run_here(path, "--symbols", self.symbols, "-o", self.out), "crash dump")
        self.assertStopped(self.run_here(os.path.join(self.folder, "nothing here"), "--symbols", self.symbols,
                                         "-o", self.out), "cannot be opened")

    def test_a_stop_before_anything_is_written_leaves_no_output_folder(self):
        # The output folder is made only once there is something to write into it: a capture that is not one,
        # or one in which no kernel is found, leaves nothing behind. The other way, a run that writes makes it.
        empty = os.path.join(self.folder, "empty.raw")
        open(empty, "wb").close()
        zeros = os.path.join(self.folder, "zeros.raw")
        with open(zeros, "wb") as stream:
            stream.write(bytes(1 << 20))
        no_symbols = os.path.join(self.folder, "no-symbols")
        os.makedirs(no_symbols)
        for case, (path, symbols) in {"an empty file": (empty, self.symbols), "zeros": (zeros, self.symbols),
                                      "no symbol file": (self.capture(), no_symbols)}.items():
            with self.subTest(case):
                self.assertStopped(self.run_here(path, "--symbols", symbols, "-o", self.out))
                self.assertFalse(os.path.exists(self.out))
        self.run_here(self.capture(), "--symbols", self.symbols, "-o", self.out)
        self.assertEqual(self.files(), [FINDINGS, READER])

    def test_a_refusal_on_the_output_side_is_not_called_a_capture_failure(self):
        os.makedirs(self.out)
        with open(os.path.join(self.out, FINDINGS), "w") as stream:
            stream.write("kept")
        code, _, err = self.run_here(self.capture(), "--symbols", self.symbols, "-o", self.out)
        self.assertNotIn("could not read the capture", err)
        self.assertIn("not empty", err)
        # The other way: a capture that cannot be opened is called that.
        _, _, err = self.run_here(os.path.join(self.folder, "nothing here"), "--symbols", self.symbols, "-o",
                                  os.path.join(self.folder, "other"))
        self.assertIn("could not read the capture", err)

    def test_the_guard_hears_a_socket_made_through_a_reference_kept_from_before(self):
        # The guard itself, the other way: a socket made through a reference taken before the guard replaced
        # the module's names is still heard, by its audit event.
        kept = socket.socket
        with NoNetwork() as network:
            made = kept(socket.AF_INET, socket.SOCK_STREAM)
            made.close()
        self.assertIn("socket.__new__", network.attempts)

    def test_a_raw_file_with_no_kernel_in_it_stops_with_one_line(self):
        path = os.path.join(self.folder, "zeros.raw")
        with open(path, "wb") as stream:
            stream.write(bytes(1 << 20))
        self.assertStopped(self.run_here(path, "--symbols", self.symbols, "-o", self.out), "no page-table base")

    def test_no_symbol_file_in_the_folder_stops_with_one_line_naming_what_it_wanted(self):
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        self.assertStopped(self.run_here(self.capture(), "--symbols", empty, "-o", self.out),
                           "needs the symbol file", "%s%X" % (machine.GUID_TEXT, machine.AGE), empty,
                           "--fetch-symbols")

    def test_a_symbol_file_that_lacks_a_record_stops_with_one_line(self):
        lacking = os.path.join(self.folder, "lacking")
        machine.write_symbol_folder(lacking, missing={"_OBJECT_TYPE"})
        self.assertStopped(self.run_here(self.capture(), "--symbols", lacking, "-o", self.out),
                           "the kernel symbols for this capture do not describe", "_OBJECT_TYPE")

    def test_each_kind_of_stop_says_what_it_is(self):
        # Rule A50: only a stop about the capture file is worded "could not read the capture". A missing symbol
        # file stops the search for the kernel; a symbol file that lacks a name stops the reader; facts the
        # judge refuses are said to be that. Each is one line, exit code 2.
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        lacking = os.path.join(self.folder, "lacking")
        machine.write_symbol_folder(lacking, missing={"_OBJECT_TYPE"})
        cases = {"no symbol file": ((self.capture(), "--symbols", empty), own_main.NO_SYMBOL_FILE),
                 "a symbol file that lacks a name": ((self.capture(), "--symbols", lacking), own_main.READER_STOPPED)}
        for case, (argv, beginning) in cases.items():
            with self.subTest(case):
                code, _, err = self.run_here(*argv, "-o", os.path.join(self.folder, "out " + case))
                self.assertStopped((code, "", err))
                self.assertTrue(err.startswith(beginning), err)
                self.assertNotIn("could not read the capture", err)

    def test_facts_the_judge_refuses_are_said_to_be_that(self):
        # The facts are made to lack their inventory line, which the judge's reader refuses (tpwaits/facts.py).
        from tpwaits import collect
        real = collect.collect

        def without_inventory(source, taken):
            records = real(source, taken)
            kept = [record for record in records if record["kind"] != "inventory"]
            kept[-1]["records"].pop("inventory", None)
            return kept
        collect.collect = without_inventory
        try:
            code, _, err = self.run_here(self.capture(), "--symbols", self.symbols, "-o", self.out)
        finally:
            collect.collect = real
        self.assertStopped((code, "", err), "inventory")
        self.assertTrue(err.startswith(own_main.FACTS_REFUSED), err)
        self.assertNotIn("could not read the capture", err)
        # The reader's text is written all the same, and no findings file.
        self.assertEqual(self.files(), [READER])

    def test_a_capture_whose_name_starts_with_a_dash_is_still_the_capture(self):
        # This way in hands the capture to "tpwaits run" after "--", so it is never taken for an option.
        path = os.path.join(self.folder, "-capture.raw")
        machine.to_image(machine.waits_scene(), path, "raw")
        code, _, err = self.run_here(path, "--symbols", self.symbols, "-o", self.out)
        self.assertEqual(err, "")
        self.assertEqual(self.files(), [FINDINGS, READER])

    def test_folders_whose_names_start_with_a_dash_are_still_the_folders(self):
        # This way in hands each folder to "tpwaits run" joined to its option ("--symbols=-sym"), so a folder
        # named "-sym" is never taken for an option by the second parser.
        os.rename(self.symbols, os.path.join(self.folder, "-sym"))
        before = os.getcwd()
        os.chdir(self.folder)
        self.addCleanup(os.chdir, before)
        code, _, err = self.run_here(self.capture(), "--symbols=-sym", "-o=-out")
        self.assertEqual(err, "")
        self.assertEqual(sorted(os.listdir("-out")), [FINDINGS, READER])

    def test_the_file_names_are_the_plugins(self):
        import test_plugin                                      # its stand-ins let the plugin's file load
        self.assertEqual((own_main.FINDINGS_FILE, own_main.FACTS_FILE),
                         (test_plugin.plugin.FINDINGS_FILE, test_plugin.plugin.FACTS_FILE))

    def test_run_as_a_separate_process(self):
        # A separate process, from the repo's root, in the form the command's own text gives. Not with -I: -I
        # keeps the current folder off the import path of -m, so from an uninstalled copy of the repo
        # "python3 -I -m tpwaits.own" finds no tpwaits package. -E and -s keep PYTHON* variables and the
        # user's site folder out; the environment is emptied of every PYTHON* variable as well.
        path = self.capture()
        environment = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
        command = [sys.executable, "-E", "-s", "-m", "tpwaits.own", path, "--symbols", self.symbols, "-o", self.out]
        done = subprocess.run(command + ["--dump-facts"], cwd=ROOT, env=environment, capture_output=True, text=True,
                              timeout=300)
        self.assertIn(done.returncode, (0, 3), done.stderr)
        self.assertEqual(done.stderr, "")
        self.assertEqual(self.files(), [FACTS, FINDINGS, READER])
        self.assertNotIn(FOR_THE_LAB, done.stdout)
        self.assertTrue(done.stdout.endswith("reader file: %s\n" % os.path.join(self.out, READER)), done.stdout)
        again = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True, timeout=300)
        self.assertEqual(again.returncode, 2)
        self.assertEqual(len(again.stderr.splitlines()), 1, again.stderr)


if __name__ == "__main__":
    unittest.main()
