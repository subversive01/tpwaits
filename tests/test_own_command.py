#!/usr/bin/env python3
"""Acceptance through the command a person types: tpwaits run CAPTURE (tpwaits/cli.py, slice S8).

Run: python3 -I tests/test_own_command.py

WHAT IS TESTED
    tpwaits.cli.main(["run", ...]) on a made-up raw image and a made-up ELF image of one made-up machine
    (tests/_machine.py, tests/_made_image.py), with its made-up symbol file:
    - the own reader is the default: the facts and the findings are written, and the findings name the one
      handle walk ("handle_walk", rule A53);
    - one rule for the output folder: a folder that is not empty is refused, and a run that stops before
      anything is written leaves nothing behind;
    - a missing symbol file stops the run with one line that names the file and the folder, exit code 2;
      the line offers --fetch-symbols only when the flag would fetch that file: never into a folder the user
      named that is not there, and never after the run fetched one file already;
    - --fetch-symbols, with a stand-in "get": it asks for the right address, the file lands in the folder and
      the run goes on, the screen and tpwaits-reader.txt each say so in one line, a fetch that fails keeps no
      partial file, and get is never called without the flag;
    - with no hint (a raw file with no start block), the kernel only the scan finds has its one missing file
      fetched with the flag, and the run goes on; without the flag the line names the file, the folder and
      the flag; a search that stops again after the fetch has its own line, and nothing more is fetched
      (rule A78);
    - when the flag fetches nothing, the line says why in true words: the hinted kernel's file is there but
      wrong or unusable (it is never replaced), a hint led to several kernel images and nothing else (the
      reader picks none, and the words point to that reason at the start of the line), no kernel image was
      found at all, or kernels of different identity lack their file;
    - when a hint led to a kernel image (or to more than one) that was set aside, the file of a kernel
      image the scan set aside is neither fetched nor offered, and the line says why; a hint that led to no
      kernel image does not hold the fetch back (rule A81);
    - the default symbols folder lies in the home folder, worked out when the command runs (every test here
      points HOME at a folder of its own: the real home folder is never touched);
    - --reader volatility still builds the plugin's command as before;
    - an option of the reader not in use stops the run with one line and exit code 2.

NO NETWORK
    The real fetch is never run. For the whole file, socket.socket and every other way the standard library
    opens a connection or looks a name up are replaced by ones that raise, and Python's audit events for
    sockets raise as well (so a reference to a socket function kept from before is stopped too). Each test
    also checks that no attempt was made, so an attempt the command caught still fails the test.
"""
import contextlib
import io
import json
import os
import socket
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import _machine as machine                                  # noqa: E402
import _made_pdb as made_pdb                                # noqa: E402

from tpwaits import cli, report                             # noqa: E402
from tpwaits.facts import Facts                             # noqa: E402
from tpwaits.own import symstore                            # noqa: E402

FINDINGS, FACTS, READER = "tpwaits-findings.jsonl", "tpwaits-facts.jsonl", "tpwaits-reader.txt"
# Written out by hand: the symbol file's place in a symbol store and on Microsoft's server (its layout:
# <name>/<GUID><AGE in hex>/<name>), and the one line that says it was fetched.
WANTED = "ntkrnlmp.pdb/%s%X/ntkrnlmp.pdb" % (machine.GUID_TEXT, machine.AGE)
ADDRESS_OF = "https://msdl.microsoft.com/download/symbols/%s"
ADDRESS = ADDRESS_OF % WANTED
WALK_TEXT = "one handle walk, no second walk to check it against"
# What the stop line offers, without the flag, when a fetch would put the one missing file in its place: the
# file's identity, so that no reader takes it for another file the line names. NOT_FETCHABLE is said
# instead when the folder the user named is not there to fetch into (symstore.fetch() would refuse it), and
# ONE_A_RUN when the run fetched a file already and a file is still missing.
OFFER = "--fetch-symbols fetches the missing file of GUID %s age %d from Microsoft's symbol server"
NOT_FETCHABLE = "--fetch-symbols fetches only into a symbols folder that exists, and %s is not one"
# Rule A81: the words that say why nothing is fetched when a hint led to kernel memory.
HELD_BACK_WORDS = ("the capture points to kernel memory through the processor start block",
                   "no symbol file is fetched for a kernel image the scan set aside")
# Said instead of an offer when the default folder is not there and cannot be made: a file sits above it.
CANNOT_BE_MADE = "--fetch-symbols cannot make the symbols folder %s: %s is not a folder"
ONE_A_RUN = "nothing more is fetched: --fetch-symbols fetches one symbol file a run"
# The words when kernel images were found and none was set aside for a missing symbol file: the flag fetches
# only for such a one, and the start of the line holds the real reason the first was set aside.
NONE_SET_ASIDE_FOR_THAT = ("it fetches only the file of a kernel image set aside for a missing symbol file",
                           "this search set none aside for that",
                           "the start of this line says why the first one found was set aside",
                           "a symbol file that is there is never replaced")
# Where Windows 10 and later load the kernel: the first address the 2 MB steps look at (tpwaits/own/kernel.py).
KERNEL_START = 0xFFFFF80000000000
# How a stop of the search for the kernel begins, by what the search had in fact found (round 4, item R1;
# tests/test_stop_starts.py tests each kind on its own). The old start, "could not find the kernel and its symbol
# file: ", was said before every one of them, also when a kernel image had been found.
NOT_A_CAPTURE = "this file does not look like a raw memory image or a QEMU core file of 64-bit Windows: "
NO_KERNEL_IN_FILE = "could not find the Windows kernel in this file: "
NO_SYMBOL_FILE = "a kernel image was found, but no usable symbol file for it: "
KERNEL_NOT_USED = "a kernel image was found, but it was not used: "


# ---- no network, for the whole file ------------------------------------------------------------------------

AUDITED = ("socket.__new__", "socket.connect", "socket.getaddrinfo", "socket.gethostbyname",
           "socket.gethostbyname_ex", "socket.gethostbyaddr")
NAMES = ("socket", "create_connection", "getaddrinfo", "gethostbyname", "socketpair", "fromfd")
ATTEMPTS = []                           # every attempt to use the network, made anywhere in this file
_KEPT = {}
_GUARD_ON = [False]


def _audit(event, args):
    if _GUARD_ON[0] and event in AUDITED:
        ATTEMPTS.append(event)
        # Raising here stops the operation itself, before it reaches the network.
        raise OSError("this test allows no network use (%s)" % event)


# An audit hook cannot be taken off again, so it is put in once and acts only while the guard is on.
sys.addaudithook(_audit)


def setUpModule():
    def refuse(name):
        def refused(*args, **kwargs):
            ATTEMPTS.append(name)
            raise OSError("this test allows no network use (%s)" % name)
        return refused
    for name in NAMES:
        _KEPT[name] = getattr(socket, name)
        setattr(socket, name, refuse(name))
    _GUARD_ON[0] = True


def tearDownModule():
    _GUARD_ON[0] = False
    for name, value in _KEPT.items():
        setattr(socket, name, value)


# ---- a stand-in for the symbol server -------------------------------------------------------------------------

class Server:
    """A stand-in "get": records each address asked for and answers with `answer()` (a binary stream)."""

    def __init__(self, answer):
        self.answer, self.asked = answer, []

    def __call__(self, where):
        self.asked.append(where)
        return self.answer()


class BreaksOff(io.BytesIO):
    """An answer that gives its first bytes, then breaks off as a dropped connection does."""

    def read(self, size=-1):
        if self.tell() > 0:
            raise ConnectionResetError("made up: the connection was reset")
        return super().read(min(size, 4096))


def made_guid(number):
    """The GUID bytes of made-up kernel number `number`, and below, its text and its file's place."""
    return machine.made.guid_bytes(number, 0, 0, bytes(8))


def made_guid_text(number):
    return "%08X%s" % (number, "0" * 24)


def wanted_of(number):
    return "ntkrnlmp.pdb/%s1/ntkrnlmp.pdb" % made_guid_text(number)


def never_called(where):
    raise AssertionError("get was called for %s" % where)


class Command(unittest.TestCase):

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = self.temporary.name
        # Every test has a home folder of its own, so the default symbols folder is never the real one.
        self.home = os.path.join(self.folder, "home")
        os.makedirs(self.home)
        environment = mock.patch.dict(os.environ, {"HOME": self.home, "USERPROFILE": self.home})
        environment.start()
        self.addCleanup(environment.stop)
        self.symbols = os.path.join(self.folder, "symbols")
        self.pdb_path = machine.write_symbol_folder(self.symbols)
        with open(self.pdb_path, "rb") as stream:
            self.pdb_bytes = stream.read()
        self.out = os.path.join(self.folder, "out")
        # No stand-in is put in place unless a test asks for one: then a real fetch would fail the test.
        server = mock.patch.object(symstore, "get_from_microsoft", never_called)
        server.start()
        self.addCleanup(server.stop)
        self.attempts_before = len(ATTEMPTS)

    def tearDown(self):
        self.assertEqual(ATTEMPTS[self.attempts_before:], [], "something tried to open a network connection")

    def capture(self, form="raw"):
        path = os.path.join(self.folder, "capture.%s" % form)
        if not os.path.exists(path):
            machine.to_image(machine.waits_scene(), path, form)
        return path

    def tpwaits(self, *argv):
        """(exit code, standard output, standard error) of tpwaits run ARGV."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["run"] + list(argv))
        return code, out.getvalue(), err.getvalue()

    def assertStopped(self, result, *words):
        code, _, err = result
        self.assertEqual(code, 2, err)
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertNotIn("Traceback", err)
        for word in words:
            self.assertIn(word, err)
        return err

    def read_lines(self, name):
        with open(os.path.join(self.out, name), encoding="utf-8") as stream:
            return [json.loads(line) for line in stream]

    def everything_under(self, folder):
        return sorted(os.path.relpath(os.path.join(top, name), folder)
                      for top, folders, files in os.walk(folder) for name in folders + files)

    # ---- the own reader is the default ---------------------------------------------------------------------

    def test_facts_and_findings_are_written_raw_and_elf_and_name_the_one_handle_walk(self):
        for form in ("raw", "elf"):
            with self.subTest(form=form):
                self.out = os.path.join(self.folder, "out-" + form)
                code, out, err = self.tpwaits(self.capture(form), "--symbols", self.symbols, "--out-dir", self.out,
                                              "--dump-facts", "--taken", "paused")
                self.assertEqual(err, "")
                self.assertEqual(sorted(os.listdir(self.out)), [FACTS, FINDINGS, READER])
                facts = self.read_lines(FACTS)
                self.assertEqual(facts[0]["handle_source"], "raw table walk, no second walk")
                findings = self.read_lines(FINDINGS)
                self.assertEqual(findings[0]["handle_walk"], WALK_TEXT)
                self.assertEqual(findings, json.loads(json.dumps(report.build(Facts(records=facts))["findings"])))
                self.assertEqual(code, report.exit_code(findings))
                # The screen: the header (with the one walk named), the findings, then the two paths.
                lines = out.splitlines()
                self.assertIn("  HANDLES: one handle walk; there was no second walk to check it against", lines)
                self.assertEqual(lines[-2:], ["findings file: " + os.path.join(self.out, FINDINGS),
                                              "reader file: " + os.path.join(self.out, READER)])
                self.assertNotIn("fetched", out)

    def test_the_reader_is_named_own_by_default_and_volatility_is_not_run(self):
        with mock.patch.object(cli.subprocess, "run", side_effect=AssertionError("Volatility was run")):
            code, _, err = self.tpwaits(self.capture(), "--symbols", self.symbols, "--out-dir", self.out)
        self.assertEqual(err, "")
        self.assertIn(code, (0, 3))
        self.assertEqual(sorted(os.listdir(self.out)), [FINDINGS, READER])

    # ---- the output folder ----------------------------------------------------------------------------------

    def test_a_folder_that_is_not_empty_is_refused_and_left_as_it_was(self):
        os.makedirs(self.out)
        with open(os.path.join(self.out, "kept.txt"), "w") as stream:
            stream.write("kept")
        self.assertStopped(self.tpwaits(self.capture(), "--symbols", self.symbols, "--out-dir", self.out),
                           "the folder %s is not empty" % self.out,
                           "Give an output folder that is empty or does not exist yet")
        self.assertEqual(os.listdir(self.out), ["kept.txt"])

    def test_an_empty_folder_is_taken(self):
        os.makedirs(self.out)
        code, _, err = self.tpwaits(self.capture(), "--symbols", self.symbols, "--out-dir", self.out)
        self.assertEqual(err, "")
        self.assertEqual(sorted(os.listdir(self.out)), [FINDINGS, READER])

    def test_a_file_where_the_folder_should_be_is_refused(self):
        with open(self.out, "w") as stream:
            stream.write("kept")
        self.assertStopped(self.tpwaits(self.capture(), "--symbols", self.symbols, "--out-dir", self.out),
                           "%s is not a folder" % self.out)

    # ---- the symbol file --------------------------------------------------------------------------------------

    def test_a_missing_symbol_file_is_one_line_naming_the_file_and_the_folder_and_nothing_is_left(self):
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        line = self.assertStopped(self.tpwaits(self.capture(), "--symbols", empty, "--out-dir", self.out),
                                  WANTED, "the folder %s" % empty, OFFER % (machine.GUID_TEXT, machine.AGE))
        self.assertTrue(line.startswith(NO_SYMBOL_FILE), line)
        self.assertFalse(os.path.exists(self.out))
        self.assertEqual(os.listdir(empty), [])

    def test_a_folder_that_is_not_there_to_fetch_into_is_not_offered_a_fetch(self):
        # The user named a folder that does not exist, or a file: the flag would fetch nothing there
        # (symstore.fetch() refuses, so as not to make a folder whose name may be mistyped), so the line does
        # not offer it, with a hint or without (rule A78).
        a_file = os.path.join(self.folder, "a-file")
        with open(a_file, "w") as stream:
            stream.write("kept")
        for named in (os.path.join(self.folder, "mistyped"), a_file):
            for capture in (self.capture(), self.no_hint_capture()):
                with self.subTest(named=os.path.basename(named), capture=os.path.basename(capture)):
                    line = self.assertStopped(self.tpwaits(capture, "--symbols", named, "--out-dir", self.out),
                                              WANTED, NOT_FETCHABLE % named)
                    self.assertNotIn("fetches the missing file", line)
                    self.assertFalse(os.path.exists(self.out))
        self.assertFalse(os.path.exists(os.path.join(self.folder, "mistyped")))
        # The default folder is made by a fetch, but not when a file sits where a folder above it would be
        # (HOME/.tpwaits is a file): the fetch could not make it, so it is not offered either.
        dot_tpwaits = os.path.join(self.home, ".tpwaits")
        with open(dot_tpwaits, "w") as stream:
            stream.write("kept")
        default = os.path.join(dot_tpwaits, "symbols")
        for capture in (self.capture(), self.no_hint_capture()):
            with self.subTest(named="the default, under a file", capture=os.path.basename(capture)):
                line = self.assertStopped(self.tpwaits(capture, "--out-dir", self.out), WANTED,
                                          CANNOT_BE_MADE % (default, dot_tpwaits))
                self.assertNotIn("fetches the missing file", line)
                self.assertFalse(os.path.exists(self.out))
        with open(dot_tpwaits) as stream:
            self.assertEqual(stream.read(), "kept")

    def test_the_default_symbols_folder_is_in_the_home_folder_worked_out_when_the_command_runs(self):
        # HOME was set by setUp, after every module was loaded: the folder named is under it.
        default = os.path.join(self.home, ".tpwaits", "symbols")
        # The default folder need not exist: a fetch makes it, so the line offers one.
        self.assertStopped(self.tpwaits(self.capture(), "--out-dir", self.out), WANTED, "the folder %s" % default,
                           OFFER % (machine.GUID_TEXT, machine.AGE))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".tpwaits")))
        # The other way: with the file there, the default folder is read.
        os.makedirs(os.path.dirname(os.path.join(default, WANTED)))
        with open(os.path.join(default, WANTED), "wb") as stream:
            stream.write(self.pdb_bytes)
        code, _, err = self.tpwaits(self.capture(), "--out-dir", self.out)
        self.assertEqual(err, "")
        self.assertIn(code, (0, 3))

    # ---- fetching on request -----------------------------------------------------------------------------------

    def test_fetch_symbols_asks_for_the_right_address_once_and_the_run_goes_on(self):
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        server = Server(lambda: io.BytesIO(self.pdb_bytes))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            code, out, err = self.tpwaits(self.capture("elf"), "--symbols", empty, "--out-dir", self.out,
                                          "--fetch-symbols")
        self.assertEqual(err, "")
        self.assertIn(code, (0, 3))
        self.assertEqual(server.asked, [ADDRESS])
        fetched = os.path.join(empty, WANTED)
        self.assertEqual(self.everything_under(empty), ["ntkrnlmp.pdb", os.path.dirname(WANTED), WANTED])
        with open(fetched, "rb") as stream:
            self.assertEqual(stream.read(), self.pdb_bytes)
        line = "symbol file fetched from msdl.microsoft.com: %s" % fetched
        self.assertEqual(out.splitlines().count(line), 1)
        with open(os.path.join(self.out, READER), encoding="utf-8") as stream:
            reader = stream.read().splitlines()
        self.assertEqual(reader.count(line), 1)
        self.assertEqual(len([text for text in reader if "fetched" in text]), 1)
        self.assertEqual(self.read_lines(FINDINGS)[0]["handle_walk"], WALK_TEXT)

    def test_fetch_symbols_into_the_default_folder_makes_it(self):
        server = Server(lambda: io.BytesIO(self.pdb_bytes))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            code, _, err = self.tpwaits(self.capture(), "--out-dir", self.out, "--fetch-symbols")
        self.assertEqual(err, "")
        self.assertTrue(os.path.isfile(os.path.join(self.home, ".tpwaits", "symbols", WANTED)))
        self.assertEqual(server.asked, [ADDRESS])

    def test_a_fetch_that_breaks_off_is_one_line_and_keeps_no_partial_file(self):
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        server = Server(lambda: BreaksOff(self.pdb_bytes))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            line = self.assertStopped(self.tpwaits(self.capture(), "--symbols", empty, "--out-dir", self.out,
                                                   "--fetch-symbols"), "broke off", "connection was reset")
        self.assertTrue(line.startswith("could not fetch the symbol file: "), line)
        self.assertEqual(server.asked, [ADDRESS])
        self.assertEqual(self.everything_under(empty), [])
        self.assertFalse(os.path.exists(self.out))

    def test_a_fetch_that_fails_into_the_default_folder_leaves_no_folder_either(self):
        server = Server(lambda: BreaksOff(self.pdb_bytes))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            self.assertStopped(self.tpwaits(self.capture(), "--out-dir", self.out, "--fetch-symbols"), "broke off")
        self.assertEqual(os.listdir(self.home), [])

    def test_a_folder_the_user_named_that_does_not_exist_is_not_made(self):
        missing = os.path.join(self.folder, "mistyped")
        server = Server(lambda: io.BytesIO(self.pdb_bytes))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            self.assertStopped(self.tpwaits(self.capture(), "--symbols", missing, "--out-dir", self.out,
                                            "--fetch-symbols"), "does not exist")
        self.assertFalse(os.path.exists(missing))
        self.assertEqual(server.asked, [])

    def test_the_server_answering_with_another_file_is_refused_and_not_kept(self):
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        server = Server(lambda: io.BytesIO(b"not a symbol file" * 100))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            self.assertStopped(self.tpwaits(self.capture(), "--symbols", empty, "--out-dir", self.out,
                                            "--fetch-symbols"), "not a symbol file this tool can read")
        self.assertEqual(self.everything_under(empty), [])

    # ---- fetching for a kernel only the scan finds (rule A78) ---------------------------------------------------

    def no_hint_capture(self):
        """The made-up machine as a raw file with no start block: a raw file has no QEMU note either, so the
        kernel is found only by the self-reference scan, as on a raw capture that holds no hint."""
        path = os.path.join(self.folder, "nohint.raw")
        if not os.path.exists(path):
            with mock.patch.object(machine.made, "start_block", lambda *args: None):
                machine.to_image(machine.waits_scene(), path, "raw")
        return path

    def test_with_no_hint_the_flag_fetches_the_one_missing_file_and_the_run_goes_on(self):
        # The scan finds the kernel; its symbol file is not in the folder, so it is set aside, and the search
        # ends with that one identity missing. The flag fetches that one file, and the search, run once more,
        # takes the kernel: the run writes its findings.
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        server = Server(lambda: io.BytesIO(self.pdb_bytes))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            code, out, err = self.tpwaits(self.no_hint_capture(), "--symbols", empty, "--out-dir", self.out,
                                          "--fetch-symbols")
        self.assertEqual(err, "")
        self.assertIn(code, (0, 3))
        self.assertEqual(server.asked, [ADDRESS])
        fetched = os.path.join(empty, WANTED)
        self.assertEqual(self.everything_under(empty), ["ntkrnlmp.pdb", os.path.dirname(WANTED), WANTED])
        line = "symbol file fetched from msdl.microsoft.com: %s" % fetched
        self.assertEqual(out.splitlines().count(line), 1)
        with open(os.path.join(self.out, READER), encoding="utf-8") as stream:
            reader = stream.read()
        self.assertEqual(reader.splitlines().count(line), 1)
        self.assertIn("taken, from the self-reference scan", reader)
        self.assertEqual(self.read_lines(FINDINGS)[0]["handle_walk"], WALK_TEXT)

    def test_with_no_hint_and_no_flag_the_line_names_the_file_the_folder_and_the_flag(self):
        # get_from_microsoft is never_called (setUp).
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        line = self.assertStopped(self.tpwaits(self.no_hint_capture(), "--symbols", empty, "--out-dir", self.out),
                                  WANTED, "the folder %s" % empty, OFFER % (machine.GUID_TEXT, machine.AGE))
        self.assertTrue(line.startswith(NO_SYMBOL_FILE), line)
        self.assertNotIn("fetched nothing", line)
        self.assertEqual(os.listdir(empty), [])
        self.assertFalse(os.path.exists(self.out))

    def test_a_search_that_fails_again_after_the_fetch_stops_with_its_own_line_and_fetches_once(self):
        # The server's file has the right identity, so it is kept, but it lacks the record the check of the
        # kernel reads: the second search stops. Its line is its own; nothing more is fetched or offered.
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        lacking = machine.write_symbol_folder(os.path.join(self.folder, "lacking"), missing=("_LIST_ENTRY",))
        with open(lacking, "rb") as stream:
            lacking_bytes = stream.read()
        server = Server(lambda: io.BytesIO(lacking_bytes))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            code, out, err = self.tpwaits(self.no_hint_capture(), "--symbols", empty, "--out-dir", self.out,
                                          "--fetch-symbols")
        line = self.assertStopped((code, out, err), "_LIST_ENTRY")
        self.assertTrue(line.startswith(NO_SYMBOL_FILE), line)
        self.assertEqual(server.asked, [ADDRESS])
        self.assertNotIn("fetches the missing file", line)
        self.assertNotIn("fetched nothing", line)
        self.assertNotIn(ONE_A_RUN, line)
        self.assertEqual(out.count("symbol file fetched from"), 1)
        self.assertFalse(os.path.exists(self.out))

    # ---- when --fetch-symbols fetches nothing, every word of the line is true (rule A78) ----------------------

    def assertFetchedNothing(self, capture, symbols, *words, starts):
        """Run with the flag (get is never_called) and check the one line: it begins with `starts` (what the
        search found), says nothing was fetched, in the `words` given, and never the old words that no kernel
        was found through a hint."""
        line = self.assertStopped(self.tpwaits(capture, "--symbols", symbols, "--out-dir", self.out,
                                               "--fetch-symbols"), "--fetch-symbols fetched nothing", *words)
        self.assertTrue(line.startswith(starts), line)
        self.assertNotIn("found none that way", line)
        self.assertNotIn("fetches the missing file", line)
        self.assertFalse(os.path.exists(self.out))
        return line

    def test_a_hinted_kernel_whose_file_is_there_but_wrong_or_unusable_is_never_fetched_for(self):
        # The start block gives the kernel; the file in its place is of another identity, or is not a symbol
        # file at all. A file that is there is never replaced, so nothing is fetched, and the line says so.
        wrong = os.path.join(self.folder, "wrong.pdb")
        made_pdb.write_pdb(wrong, types=made_pdb.Types(), guid=bytes(16), dbi_age=machine.AGE)
        with open(wrong, "rb") as stream:
            files = {"of another identity": stream.read(), "not a symbol file": b"not a symbol file" * 100}
        for what, data in files.items():
            with self.subTest(what):
                folder = os.path.join(self.folder, what)
                os.makedirs(os.path.dirname(os.path.join(folder, WANTED)))
                with open(os.path.join(folder, WANTED), "wb") as stream:
                    stream.write(data)
                line = self.assertFetchedNothing(self.capture(), folder, "start block",
                                                 *NONE_SET_ASIDE_FOR_THAT, starts=NO_SYMBOL_FILE)
                self.assertNotIn("no kernel image was found", line)
                with open(os.path.join(folder, WANTED), "rb") as stream:
                    self.assertEqual(stream.read(), data)
                self.assertEqual(self.everything_under(folder), ["ntkrnlmp.pdb", os.path.dirname(WANTED), WANTED])

    def test_with_no_kernel_image_at_all_the_line_says_none_was_found(self):
        # A file of zeros has no page tables; a capture with one top table that maps only an empty page has no
        # kernel image. Either way no symbol file was wanted.
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        zeros = os.path.join(self.folder, "zeros.raw")
        with open(zeros, "wb") as stream:
            stream.write(bytes(1 << 20))
        image = machine.made.Image()
        dtb = image.new_space()
        image.map(dtb, KERNEL_START, image.alloc(), machine.made.PAGE)
        machine.made.self_reference(image, dtb, 0x1ED)
        no_image = os.path.join(self.folder, "no-image.raw")
        machine.made.write_raw(no_image, image)
        # Zeros hold no page-table base at all; the other file holds one, through which no kernel image was found.
        for path, starts in ((zeros, NOT_A_CAPTURE), (no_image, NO_KERNEL_IN_FILE)):
            with self.subTest(os.path.basename(path)):
                self.assertFetchedNothing(path, empty, "no kernel image was found, so no symbol file was wanted",
                                          starts=starts)
        self.assertEqual(os.listdir(empty), [])

    def test_several_kernels_of_different_identity_lacking_their_file_fetch_nothing(self):
        # Two top tables, each with a kernel image of its own identity, and neither symbol file in the folder:
        # the tool does not pick one to fetch.
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        image = machine.made.Image()
        for number in (1, 2):
            dtb = image.new_space()
            page = image.alloc()
            image.poke(page, machine.made.kernel_header(machine.made.guid_bytes(number, 0, 0, bytes(8)), 1))
            image.map(dtb, KERNEL_START, page, machine.made.PAGE)
            machine.made.self_reference(image, dtb, 0x1ED)
        path = os.path.join(self.folder, "two-kernels.raw")
        machine.made.write_raw(path, image)
        line = self.assertFetchedNothing(path, empty, "2 kernel images of different identity",
                                         "it does not pick between them", starts=NO_SYMBOL_FILE)
        for number in (1, 2):
            self.assertIn("GUID %08X%s age 1" % (number, "0" * 24), line)
        self.assertEqual(os.listdir(empty), [])
        # Without the flag the line does not offer a fetch it would not make.
        line = self.assertStopped(self.tpwaits(path, "--symbols", empty, "--out-dir", self.out),
                                  "2 kernel images of different identity")
        self.assertNotIn("--fetch-symbols", line)

    def kernels(self, path, hinted, first=None):
        """A raw file with two top tables, each with a kernel image of its own identity (GUID n, age 1: n is 1
        and 2), and no process list. `hinted` lists the n whose table a processor start block names. first:
        (GUID bytes, age) to give kernel 1 instead, such as the made-up machine's, whose symbol file holds
        every name the check of the kernel reads."""
        image = machine.made.Image()
        for number in (1, 2):
            dtb = image.new_space()
            page = image.alloc()
            if number == 1 and first is not None:
                # The machine's image size too, so that its symbol file places the list head inside it.
                header = machine.made.kernel_header(*first, size_of_image=machine.IMAGE_SIZE)
            else:
                header = machine.made.kernel_header(made_guid(number), 1)
            image.poke(page, header)
            image.map(dtb, KERNEL_START, page, machine.made.PAGE)
            machine.made.self_reference(image, dtb, 0x1ED)
            if number in hinted:
                machine.made.start_block(image, 0x1000 * number, dtb)
        machine.made.write_raw(path, image)
        return path

    def symbol_file_of(self, number):
        """The bytes of a made-up symbol file of identity GUID `number`, age 1."""
        path = os.path.join(self.folder, "made-%d.pdb" % number)
        made_pdb.write_pdb(path, types=made_pdb.Types(), guid=made_guid(number), dbi_age=1)
        with open(path, "rb") as stream:
            return stream.read()

    def test_after_the_one_fetch_a_file_still_missing_is_not_offered_again(self):
        # Two start blocks name two kernels of different identity, and neither file is there. The first
        # hinted kernel's file is fetched (one fetch a run); on the second search that kernel does not hold up
        # (no process list), and the second hinted kernel lacks its file. The line names that file and says
        # nothing more is fetched; it does not offer the flag the user already gave.
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        path = self.kernels(os.path.join(self.folder, "two-hints.raw"), hinted=(1, 2))
        first = self.symbol_file_of(1)
        server = Server(lambda: io.BytesIO(first))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            code, out, err = self.tpwaits(path, "--symbols", empty, "--out-dir", self.out, "--fetch-symbols")
        line = self.assertStopped((code, out, err), wanted_of(2), ONE_A_RUN)
        self.assertEqual(server.asked, [ADDRESS_OF % wanted_of(1)])
        self.assertEqual(out.count("symbol file fetched from"), 1)
        self.assertNotIn("fetches the missing file", line)
        self.assertFalse(os.path.exists(self.out))

    def test_after_the_one_fetch_a_stop_that_rule_a81_holds_back_says_so(self):
        # One start block names kernel 1, whose file is missing: it is fetched (rule A60). On the second
        # search kernel 1 does not hold up (its made-up symbol file lacks the list of programs), so it is set
        # aside, and the scan meets kernel 2, whose file is missing. Nothing more is fetched, and not only
        # because one file a run is the limit: the capture points to kernel 1, so the file of kernel 2 is
        # never fetched (rule A81). The line gives that reason, so that it does not read as if a second run
        # with the flag would fetch it. A second run asks the server for nothing and says the same.
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        path = self.kernels(os.path.join(self.folder, "hint-then-scan.raw"), hinted=(1,))
        first = self.symbol_file_of(1)
        server = Server(lambda: io.BytesIO(first))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            result = self.tpwaits(path, "--symbols", empty, "--out-dir", self.out, "--fetch-symbols")
            line = self.assertStopped(result, "nothing more is fetched: ", *HELD_BACK_WORDS)
            self.assertNotIn(ONE_A_RUN, line)
            self.assertNotIn("fetches the missing file", line)
            self.assertEqual(server.asked, [ADDRESS_OF % wanted_of(1)])
            self.assertEqual(result[1].count("symbol file fetched from"), 1)
            self.assertFalse(os.path.exists(self.out))
            again = self.tpwaits(path, "--symbols", empty, "--out-dir", self.out, "--fetch-symbols")
            self.assertStopped(again, "--fetch-symbols fetched nothing: ", *HELD_BACK_WORDS)
            self.assertEqual(server.asked, [ADDRESS_OF % wanted_of(1)])

    def test_a_hinted_kernel_set_aside_and_another_kernel_missing_its_file_fetch_nothing(self):
        # Rule A81. The start block's kernel (GUID 1) is set aside: its file is in the folder but is not a
        # symbol file, or its file is a good one but the kernel fails the check of its list of programs (the
        # made-up image has no list). The scan goes on and meets a kernel of another identity (GUID 2) whose
        # file is missing. The capture points to kernel 1, so the file of kernel 2 is not fetched, and without
        # the flag it is not offered: at best it would let the tool read a kernel the machine did not run on.
        # The line says why, and the reason kernel 1 was set aside is in it.
        wrong = self.kernels(os.path.join(self.folder, "hint-and-scan.raw"), hinted=(1,))
        # Kernel 1 of the second file has the made-up machine's identity, so its file is a good one and the
        # search reaches the check of its list of programs, whose head is not in the capture.
        unchecked = self.kernels(os.path.join(self.folder, "hint-no-list.raw"), hinted=(1,),
                                 first=(machine.made.guid_bytes(*machine.GUID_FIELDS), machine.AGE))
        cases = {"a wrong file": (wrong, wanted_of(1), b"not a symbol file" * 100, "not a Microsoft symbol file",
                                  NO_SYMBOL_FILE),
                 "a list that fails its check": (unchecked, WANTED, self.pdb_bytes,
                                                 "the process list head PsActiveProcessHead", KERNEL_NOT_USED)}
        for what, (path, wanted, data, reason, starts) in cases.items():
            with self.subTest(what):
                folder = os.path.join(self.folder, what)
                os.makedirs(os.path.dirname(os.path.join(folder, wanted)))
                with open(os.path.join(folder, wanted), "wb") as stream:
                    stream.write(data)
                line = self.assertStopped(self.tpwaits(path, "--symbols", folder, "--out-dir", self.out),
                                          "start block", reason, *HELD_BACK_WORDS)
                self.assertNotIn("fetches the missing file", line)
                server = Server(lambda: io.BytesIO(self.symbol_file_of(2)))
                with mock.patch.object(symstore, "get_from_microsoft", server):
                    line = self.assertFetchedNothing(path, folder, "start block", reason,
                                                     *HELD_BACK_WORDS, starts=starts)
                self.assertEqual(server.asked, [])
                self.assertNotIn("symbol file fetched", line)
                with open(os.path.join(folder, wanted), "rb") as stream:
                    self.assertEqual(stream.read(), data)
                self.assertEqual(self.everything_under(folder), ["ntkrnlmp.pdb", os.path.dirname(wanted), wanted])

    def test_a_hint_that_leads_to_several_kernel_images_holds_the_fetch_back_too(self):
        # Rule A81 when the start block's table holds two kernel images (GUID 1 and GUID 2): the reader does
        # not pick one, and sets that table aside. A second table, named by no hint, holds kernel 1 alone, and
        # its file is missing. A kernel image was found through the hint, so nothing is fetched or offered.
        # Kernel 1 is one of the images found through the hint, so the line must not call it another kernel.
        image = machine.made.Image()
        pages = []
        for number in (1, 2):
            page = image.alloc()
            image.poke(page, machine.made.kernel_header(made_guid(number), 1))
            pages.append(page)
        hinted = image.new_space()
        image.map(hinted, KERNEL_START, pages[0], machine.made.PAGE)
        image.map(hinted, KERNEL_START + 0x200000, pages[1], machine.made.PAGE)
        machine.made.self_reference(image, hinted, 0x1ED)
        machine.made.start_block(image, 0x1000, hinted)
        scanned = image.new_space()
        image.map(scanned, KERNEL_START, pages[0], machine.made.PAGE)
        machine.made.self_reference(image, scanned, 0x1ED)
        path = os.path.join(self.folder, "two-in-hint.raw")
        machine.made.write_raw(path, image)
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        line = self.assertStopped(self.tpwaits(path, "--symbols", empty, "--out-dir", self.out),
                                  "2 kernel images were found through it", "GUID %08X%s age 1" % (1, "0" * 24),
                                  "--fetch-symbols would fetch nothing: ", *HELD_BACK_WORDS)
        self.assertNotIn("fetches the missing file", line)
        self.assertNotIn("another kernel", line)
        server = Server(lambda: io.BytesIO(self.symbol_file_of(1)))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            line = self.assertFetchedNothing(path, empty, "2 kernel images were found through it",
                                             *HELD_BACK_WORDS, starts=KERNEL_NOT_USED)
        self.assertEqual(server.asked, [])
        self.assertNotIn("another kernel", line)
        self.assertEqual(os.listdir(empty), [])

    def test_a_hint_that_leads_to_several_kernel_images_and_nothing_else_points_to_its_reason(self):
        # The start block's table holds two kernel images and there is no other table. The symbols folder is
        # empty, yet no image was set aside for a missing file: the reader does not pick between the two, so
        # it looked for no file at all. With the flag nothing is fetched, and the words must not read as if
        # a file in the folder were in the way: they point to the start of the line, which holds the reason.
        image = machine.made.Image()
        hinted = image.new_space()
        for number in (1, 2):
            page = image.alloc()
            image.poke(page, machine.made.kernel_header(made_guid(number), 1))
            image.map(hinted, KERNEL_START + 0x200000 * (number - 1), page, machine.made.PAGE)
        machine.made.self_reference(image, hinted, 0x1ED)
        machine.made.start_block(image, 0x1000, hinted)
        path = os.path.join(self.folder, "two-in-hint-only.raw")
        machine.made.write_raw(path, image)
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        server = Server(lambda: io.BytesIO(self.symbol_file_of(1)))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            line = self.assertFetchedNothing(path, empty, *NONE_SET_ASIDE_FOR_THAT, starts=KERNEL_NOT_USED)
        self.assertTrue(line.startswith(KERNEL_NOT_USED + "2 kernel images were found through it"), line)
        self.assertIn("the reader does not pick one", line)
        # The words this ending had before read as if no file were missing; the folder here is empty.
        self.assertNotIn("never replaces one that is there", line)
        self.assertNotIn("a symbol file in the folder", line)
        self.assertEqual(server.asked, [])
        self.assertEqual(os.listdir(empty), [])
        # Without the flag the line says nothing of fetching: there is nothing the flag would fetch.
        line = self.assertStopped(self.tpwaits(path, "--symbols", empty, "--out-dir", self.out),
                                  "the reader does not pick one")
        self.assertNotIn("--fetch-symbols", line)

    def test_a_hint_that_leads_to_no_kernel_image_does_not_hold_the_fetch_back(self):
        # The start block names a top table that is not in the capture, so no kernel image is found through
        # the hint. The scan finds the kernel; its file is missing; that one file is fetched (rule A78), and
        # the run goes on (rule A81 holds a fetch back only when a hint led to a kernel image).
        path = os.path.join(self.folder, "bad-hint.raw")
        real_start_block = machine.made.start_block
        with mock.patch.object(machine.made, "start_block",
                               lambda image, at, cr3: real_start_block(image, at, 0xFFFFFFF000)):
            machine.to_image(machine.waits_scene(), path, "raw")
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        line = self.assertStopped(self.tpwaits(path, "--symbols", empty, "--out-dir", self.out),
                                  OFFER % (machine.GUID_TEXT, machine.AGE))
        self.assertNotIn("the capture points to", line)
        server = Server(lambda: io.BytesIO(self.pdb_bytes))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            code, out, err = self.tpwaits(path, "--symbols", empty, "--out-dir", self.out, "--fetch-symbols")
        self.assertEqual(err, "")
        self.assertIn(code, (0, 3))
        self.assertEqual(server.asked, [ADDRESS])
        with open(os.path.join(self.out, READER), encoding="utf-8") as stream:
            reader = stream.read()
        self.assertIn("start block at physical", reader)
        self.assertIn("taken, from the self-reference scan", reader)
        self.assertEqual(self.read_lines(FINDINGS)[0]["handle_walk"], WALK_TEXT)

    def test_the_help_of_the_flag_gives_its_limits_on_both_ways_in(self):
        # The help is no wider than what the flag does: one file a run, only a missing one, only into a folder
        # that exists, and only for exactly one identity.
        from tpwaits.own import main as own_main
        for name, call in (("tpwaits run", lambda: cli.main(["run", "--help"])),
                           ("tpwaits.own", lambda: own_main.main(["--help"]))):
            with self.subTest(name):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
                    call()
                text = " ".join(out.getvalue().split())
                for words in ("one file a run at most", "never over a file that is there",
                              "only into a folder that exists",
                              "the default one is made, unless a file stands in its way",
                              "kernels of exactly one identity",
                              "and no kernel image was found through the capture's hint"):
                    self.assertIn(words, text)

    def test_an_empty_symbols_folder_name_is_refused(self):
        self.assertStopped(self.tpwaits(self.capture(), "--symbols", "", "--out-dir", self.out), "--symbols")
        self.assertFalse(os.path.exists(self.out))

    def test_without_the_flag_get_is_never_called(self):
        # get_from_microsoft is never_called (setUp); a missing file without the flag only stops.
        empty = os.path.join(self.folder, "empty")
        os.makedirs(empty)
        server = Server(lambda: io.BytesIO(self.pdb_bytes))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            self.assertStopped(self.tpwaits(self.capture(), "--symbols", empty, "--out-dir", self.out), WANTED)
            code, _, err = self.tpwaits(self.capture(), "--symbols", self.symbols, "--out-dir", self.out)
        self.assertEqual(err, "")
        self.assertEqual(server.asked, [])

    def test_with_the_file_already_there_the_flag_fetches_nothing(self):
        server = Server(lambda: io.BytesIO(self.pdb_bytes))
        with mock.patch.object(symstore, "get_from_microsoft", server):
            code, out, err = self.tpwaits(self.capture(), "--symbols", self.symbols, "--out-dir", self.out,
                                          "--fetch-symbols")
        self.assertEqual(err, "")
        self.assertEqual(server.asked, [])
        self.assertNotIn("fetched", out)

    # ---- the Volatility reader, and the options of each reader ----------------------------------------------------

    def test_reader_volatility_builds_the_plugins_command_as_before(self):
        # The stand-in for subprocess.run writes the findings the plugin would write, so the run goes to its end.
        findings = report.build(Facts(os.path.join(HERE, "golden", "default.jsonl")))["findings"]
        ran = []

        def plugin_run(command, **options):
            ran.append(command)
            report.write(os.path.join(self.out, FINDINGS), findings)
            return mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(cli.subprocess, "run", plugin_run):
            code, out, err = self.tpwaits(self.capture(), "--reader", "volatility", "--vol", sys.executable,
                                          "--out-dir", self.out, "--offline", "--dump-facts", "--taken", "paused")
        self.assertEqual(err, "")
        self.assertEqual(ran, [[sys.executable, "--offline", "-q", "-p", cli.PLUGIN_DIR, "-f", self.capture(),
                                "-o", self.out, cli.PLUGIN_NAME, "--taken", "paused", "--dump-facts"]])
        self.assertEqual(code, report.exit_code(findings))
        self.assertTrue(out.endswith("\nfindings file: %s\n" % os.path.join(self.out, FINDINGS)), out)
        self.assertNotIn("handle_walk", findings[0])
        self.assertNotIn("HANDLES", out)

    def test_a_volatility_run_that_writes_nothing_leaves_no_folder_behind(self):
        # The one folder rule: a run that stops before anything is written leaves nothing behind. The folder
        # Volatility was given is removed again when the run made it and it is still empty; a folder that was
        # there before is kept.
        with mock.patch.object(cli.subprocess, "run", return_value=mock.Mock(returncode=1, stdout="", stderr="")):
            self.assertStopped(self.tpwaits(self.capture(), "--reader", "volatility", "--vol", sys.executable,
                                            "--out-dir", self.out), "without writing findings")
            self.assertFalse(os.path.lexists(self.out))
            os.makedirs(self.out)
            self.assertStopped(self.tpwaits(self.capture(), "--reader", "volatility", "--vol", sys.executable,
                                            "--out-dir", self.out), "without writing findings")
            self.assertEqual(os.listdir(self.out), [])

    def test_an_option_of_the_reader_not_in_use_is_refused(self):
        cases = [(("--vol", "vol"), "--vol"), (("--offline",), "--offline"),
                 (("--reader", "volatility", "--symbols", self.symbols), "--symbols"),
                 (("--reader", "volatility", "--fetch-symbols"), "--fetch-symbols"),
                 (("--reader", "volatility", "--page-policy", "VALID_ONLY"), "--page-policy"),
                 (("--reader", "own", "--vol", "vol"), "--vol")]
        with mock.patch.object(cli.subprocess, "run", side_effect=AssertionError("Volatility was run")):
            for options, flag in cases:
                with self.subTest(options=options):
                    line = self.assertStopped(self.tpwaits(self.capture(), "--out-dir", self.out, *options), flag)
                    self.assertIn("is an option of", line)
                    self.assertFalse(os.path.exists(self.out))


if __name__ == "__main__":
    unittest.main()
