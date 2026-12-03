#!/usr/bin/env python3
"""The own reader fetches a kernel's symbol file from Microsoft's symbol server, when the user asks for it.

Run: python3 -I tests/test_own_symstore_fetch.py

WHAT IS TESTED
    tpwaits/own/symstore.py: address(), fetch() and get_from_microsoft(), the fetching half of slice S8
    (design/OWN-READER.md, section 3 and rule A27).

NO NETWORK
    No test here opens a socket or looks a name up, and none downloads anything. fetch() is given stand-in
    "get" functions that hand back made-up bytes. The default get, get_from_microsoft(), is run with urllib's
    opener replaced by a stand-in that records what it was asked, or with urllib's own handlers for https,
    http and ftp replaced by stand-ins that answer from memory. Every test runs inside NoNetwork (the idea of
    tests/test_own_main.py): every way the standard library opens a connection is replaced by one that fails,
    and Python's audit events for sockets are listened to and stopped, so any attempt fails the test and is
    not carried out, even one made through a reference to a socket function kept from before.

WHERE THE DATA COMES FROM
    made-up symbol files   written by tests/_made_pdb.py with a chosen GUID and age.
    real files             Microsoft's two kernel symbol files, found through TPWAITS_TEST_SYMBOLS, else in
                           <repo>/symbols, are handed to fetch() by a stand-in get, into a temporary folder;
                           SKIPPED with the reason when they are not there. Nothing from them is printed.
The expected values are worked out here by hand, not copied from the code's output.
"""
import email.message
import errno
import getpass
import inspect
import io
import os
import socket
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
import urllib.response
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import _made_pdb                                            # noqa: E402

from tpwaits.own import symstore                            # noqa: E402

NAME = "ntkrnlmp.pdb"
# One GUID, as Windows stores it (Data1, Data2, Data3 little-endian, then Data4's bytes in order), and the same
# GUID written out by hand as the symbol reader gives it.
GUID = _made_pdb.guid_bytes(0x1A2B3C4D, 0x5E6F, 0x7081, bytes.fromhex("92A3B4C5D6E7F801"))
GUID_TEXT = "1A2B3C4D5E6F708192A3B4C5D6E7F801"
# An age above 9, so that its hex form differs from its decimal one: 26 = 0x1A.
AGE = 26
FOLDER_NAME = GUID_TEXT + "1A"


# ---- no network ------------------------------------------------------------------------------------------------

# Python's audit events for a socket being made, connected or a name looked up (the "Audit events table" of
# Python's documentation). They are raised by the C code under the socket module, so they are seen even when
# code holds its own reference to a socket function from before NoNetwork replaced it.
AUDITED = ("socket.__new__", "socket.connect", "socket.getaddrinfo", "socket.gethostbyname",
           "socket.gethostbyname_ex", "socket.gethostbyaddr")
_heard = None                           # a list while NoNetwork is on: the audited events seen


def _audit(event, args):
    if _heard is not None and event in AUDITED:
        _heard.append(event)
        # Raising here stops the operation itself, before it reaches the network: Python lets an audit hook
        # refuse what it is told about. Recording alone would fail the test only after the attempt was made.
        raise OSError("this test allows no network use (%s)" % event)


# An audit hook cannot be taken off again, so it is put in once, and only listens while NoNetwork is on.
sys.addaudithook(_audit)


class NoNetwork:
    """Every way the standard library opens a connection or looks a name up, replaced by one that records the
    attempt and fails; and Python's own audit events for sockets, listened to."""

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


# ---- made-up answers from the server ---------------------------------------------------------------------------

def symbol_file_bytes(guid=GUID, dbi_age=AGE, info_age=5):
    """The bytes of a small made-up symbol file with this identity."""
    with tempfile.TemporaryDirectory() as scratch:
        return _made_pdb.write_pdb(os.path.join(scratch, "made.pdb"), types=_made_pdb.Types(), guid=guid,
                                   dbi_age=dbi_age, info_age=info_age)


GOOD = symbol_file_bytes()


def _check_piece(size):
    """A real answer's read() with no size, or a huge one, would pull the whole answer into memory before the
    size limit is checked. So every read of a stand-in answer must ask for a bounded piece."""
    if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= symstore.PIECE_SIZE:
        raise AssertionError("an answer was read with size %r, not a piece of 1 to %d bytes"
                             % (size, symstore.PIECE_SIZE))


class Stream(io.BytesIO):
    """An answer: gives `data` in pieces of at most `piece` bytes, then raises `then` (or ends) when it runs
    out. Calls `on_first_read` once, before the first piece. Remembers whether it was closed."""

    def __init__(self, data, piece=1000, then=None, on_first_read=None):
        super().__init__(data)
        self.piece, self.then, self.on_first_read, self.was_closed = piece, then, on_first_read, False

    def read(self, size=-1):
        _check_piece(size)
        if self.on_first_read is not None:
            first, self.on_first_read = self.on_first_read, None
            first()
        data = super().read(min(size, self.piece))
        if not data and self.then is not None:
            raise self.then
        return data

    def close(self):
        self.was_closed = True
        super().close()


class EndlessStream:
    """An answer that never ends: zero bytes for ever. It counts what it gave."""

    def __init__(self):
        self.given, self.was_closed = 0, False

    def read(self, size=-1):
        _check_piece(size)
        self.given += size
        return bytes(size)

    def close(self):
        self.was_closed = True


class Server:
    """A stand-in get: records each address asked for, and answers with what make_answer() returns, or
    raises it when it is an exception."""

    def __init__(self, make_answer):
        self.make_answer, self.asked, self.answers = make_answer, [], []

    def __call__(self, address):
        self.asked.append(address)
        answer = self.make_answer()
        if isinstance(answer, BaseException):
            raise answer
        self.answers.append(answer)
        return answer


def never_called(address):
    raise AssertionError("get was called for %s" % address)


def everything_under(folder):
    """Every path under folder, files and folders, relative to it, sorted."""
    found = []
    for top, folders, files in os.walk(folder):
        for name in folders + files:
            found.append(os.path.relpath(os.path.join(top, name), folder))
    return sorted(found)


class FetchCase(unittest.TestCase):
    """A fresh empty folder for the store, and no network for the whole test."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = temporary.name
        self.final = os.path.join(self.folder, NAME, FOLDER_NAME, NAME)
        network = NoNetwork()
        network.__enter__()
        self.addCleanup(self.assertEqual, network.attempts, [], "a test tried to use the network")
        self.addCleanup(network.__exit__, None, None, None)

    def fetch(self, get, guid=GUID_TEXT, age=AGE, name=NAME):
        return symstore.fetch(self.folder, name, guid, age, get=get)

    def assertRefused(self, get, *words):
        """fetch() raises CouldNotFetch with one line holding every word, and leaves nothing in the folder."""
        with self.assertRaises(symstore.CouldNotFetch) as caught:
            self.fetch(get)
        message = str(caught.exception)
        self.assertNotIn("\n", message)
        for word in words:
            self.assertIn(word, message)
        self.assertEqual(everything_under(self.folder), [], "something was left behind")
        return message


# ---- the address ------------------------------------------------------------------------------------------------

class TheAddress(FetchCase):

    def test_the_address_is_the_server_then_name_guid_and_age_then_name(self):
        # By hand: the GUID in upper case, then 26 in hex (1A), between two copies of the name.
        self.assertEqual(
            symstore.address(NAME, GUID_TEXT.lower(), 26),
            "https://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/"
            "1A2B3C4D5E6F708192A3B4C5D6E7F8011A/ntkrnlmp.pdb")

    def test_the_age_has_no_leading_zeros(self):
        # 1 is "1", not "01" or "00000001"; 271 = 0x10F.
        self.assertTrue(symstore.address(NAME, GUID_TEXT, 1).endswith("/" + GUID_TEXT + "1/ntkrnlmp.pdb"))
        self.assertTrue(symstore.address(NAME, GUID_TEXT, 271).endswith("/" + GUID_TEXT + "10F/ntkrnlmp.pdb"))

    def test_the_largest_age_is_the_largest_32_bit_number(self):
        # A debug record keeps the age in 4 bytes, so 2**32 - 1 = 0xFFFFFFFF is the largest; 2**32 is not an age.
        self.assertTrue(symstore.address(NAME, GUID_TEXT, 2 ** 32 - 1).endswith(
            "/" + GUID_TEXT + "FFFFFFFF/ntkrnlmp.pdb"))
        with self.assertRaises(ValueError):
            symstore.address(NAME, GUID_TEXT, 2 ** 32)

    def test_marks_in_a_name_that_would_change_the_path_are_written_as_percent_codes(self):
        # By hand: "?" is 0x3F, "#" is 0x23, "%" is 0x25, a space is 0x20. Letters, digits and "." stay.
        self.assertEqual(symstore.address("a?b#c%d e.pdb", GUID_TEXT, 1),
                         "https://msdl.microsoft.com/download/symbols/a%3Fb%23c%25d%20e.pdb/"
                         + GUID_TEXT + "1/a%3Fb%23c%25d%20e.pdb")

    def test_a_name_or_identity_not_in_its_form_gives_no_address(self):
        for name, guid, age in (("../x.pdb", GUID_TEXT, 1), ("a/b.pdb", GUID_TEXT, 1), ("..", GUID_TEXT, 1),
                                (NAME, GUID_TEXT[:-1], 1), (NAME, GUID_TEXT, 1.0)):
            with self.subTest(name=name, guid=guid, age=age):
                with self.assertRaises(ValueError):
                    symstore.address(name, guid, age)


# ---- fetch() with a stand-in get ----------------------------------------------------------------------------------

class AGoodAnswer(FetchCase):

    def test_the_file_is_fetched_put_in_its_place_and_opened(self):
        server = Server(lambda: Stream(GOOD))
        self.assertEqual(self.fetch(server), self.final)
        self.assertEqual(server.asked, ["https://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/"
                                        "1A2B3C4D5E6F708192A3B4C5D6E7F8011A/ntkrnlmp.pdb"])
        # Only the file itself is left, under its real name: no temporary file.
        self.assertEqual(everything_under(self.folder), [NAME, os.path.join(NAME, FOLDER_NAME),
                                                         os.path.join(NAME, FOLDER_NAME, NAME)])
        with open(self.final, "rb") as stream:
            self.assertEqual(stream.read(), GOOD)
        symbols = symstore.open_matching(self.folder, NAME, GUID_TEXT, AGE)
        self.assertEqual((symbols.guid, symbols.age), (GUID_TEXT, AGE))
        self.assertTrue(server.answers[0].was_closed)

    def test_a_guid_in_lower_case_fetches_the_same_file(self):
        server = Server(lambda: Stream(GOOD))
        self.assertEqual(self.fetch(server, guid=GUID_TEXT.lower()), self.final)
        self.assertIn("/" + FOLDER_NAME + "/", server.asked[0])

    def test_a_file_already_there_with_the_right_identity_is_not_fetched_again(self):
        os.makedirs(os.path.dirname(self.final))
        with open(self.final, "wb") as stream:
            stream.write(GOOD)
        self.assertEqual(self.fetch(never_called), self.final)

    def test_a_file_of_exactly_the_limit_is_kept_and_one_byte_less_refuses_it(self):
        original = symstore.MAX_SYMBOL_FILE_SIZE
        self.addCleanup(setattr, symstore, "MAX_SYMBOL_FILE_SIZE", original)
        symstore.MAX_SYMBOL_FILE_SIZE = len(GOOD) - 1
        self.assertRefused(Server(lambda: Stream(GOOD)), "larger than", str(len(GOOD) - 1))
        symstore.MAX_SYMBOL_FILE_SIZE = len(GOOD)
        self.assertEqual(self.fetch(Server(lambda: Stream(GOOD))), self.final)

    def test_two_fetches_of_one_file_at_once_use_two_temporary_names(self):
        # The second fetch runs while the first is reading its answer, so both temporary files exist at once.
        seen = []

        def second_fetch():
            def look():
                seen.extend(name for name in os.listdir(os.path.dirname(self.final)) if name != NAME)
            self.assertEqual(self.fetch(Server(lambda: Stream(GOOD, on_first_read=look))), self.final)
        self.assertEqual(self.fetch(Server(lambda: Stream(GOOD, on_first_read=second_fetch))), self.final)
        self.assertEqual(len(seen), 2)
        self.assertNotEqual(seen[0], seen[1])
        self.assertEqual(os.listdir(os.path.dirname(self.final)), [NAME])

    def test_the_store_folders_already_there_are_used(self):
        os.makedirs(os.path.join(self.folder, NAME, FOLDER_NAME))
        self.assertEqual(self.fetch(Server(lambda: Stream(GOOD))), self.final)


class ABadAnswer(FetchCase):

    def test_a_file_of_another_guid_is_refused_and_not_kept(self):
        server = Server(lambda: Stream(symbol_file_bytes(guid=bytes(16))))
        self.assertRefused(server, GUID_TEXT, "0" * 32)
        self.assertTrue(server.answers[0].was_closed)

    def test_a_file_of_another_dbi_age_is_refused_and_not_kept(self):
        # The info-stream age is 26 here, the one asked for; the DBI age, the one that counts, is 25.
        self.assertRefused(Server(lambda: Stream(symbol_file_bytes(dbi_age=25, info_age=26))),
                           "age 26", "age 25")

    def test_an_answer_that_is_not_a_symbol_file_is_refused(self):
        self.assertRefused(Server(lambda: Stream(b"<html>not here</html>" * 10)), "not a symbol file")

    def test_an_empty_answer_is_refused(self):
        self.assertRefused(Server(lambda: Stream(b"")), "not a symbol file")

    def test_a_compressed_answer_is_refused_with_where_to_put_an_unpacked_copy(self):
        # Rule A27: a cabinet file starts with the four bytes "MSCF".
        message = self.assertRefused(Server(lambda: Stream(b"MSCF" + bytes(200))), "compressed", "cannot unpack",
                                     self.final)
        self.assertIn(os.path.dirname(self.final), message)

    def test_a_file_that_only_holds_mscf_later_is_not_taken_for_a_cabinet(self):
        message = self.assertRefused(Server(lambda: Stream(b"xMSCF" + bytes(200))), "not a symbol file")
        self.assertNotIn("compressed", message)

    def test_an_answer_cut_short_is_refused(self):
        # The stream ends cleanly half way: the file is not whole, so it is not a symbol file the reader can read.
        self.assertRefused(Server(lambda: Stream(GOOD[:len(GOOD) // 2])), "not a symbol file")

    def test_an_answer_that_breaks_part_way_is_refused(self):
        server = Server(lambda: Stream(GOOD[:3000], then=ConnectionResetError("connection reset by peer")))
        self.assertRefused(server, "connection reset by peer")
        self.assertTrue(server.answers[0].was_closed)

    def test_an_answer_larger_than_the_limit_is_refused_without_reading_it_all(self):
        original = symstore.MAX_SYMBOL_FILE_SIZE
        self.addCleanup(setattr, symstore, "MAX_SYMBOL_FILE_SIZE", original)
        symstore.MAX_SYMBOL_FILE_SIZE = 5000
        server = Server(EndlessStream)
        self.assertRefused(server, "larger than", "5000")
        # It stops soon after the limit, not at the end of an answer that has none.
        self.assertLess(server.answers[0].given, 5000 + 2 * (1 << 20))
        self.assertTrue(server.answers[0].was_closed)

    def test_the_server_saying_no_is_refused_with_its_reason(self):
        body = Stream(b"<html>404</html>")
        no = urllib.error.HTTPError(symstore.address(NAME, GUID_TEXT, AGE), 404, "Not Found", {}, body)
        self.assertRefused(Server(lambda: no), "404", "Not Found")
        # The error answer is let go at once, not left for the garbage collector.
        self.assertTrue(body.was_closed)

    def test_the_server_saying_no_with_no_body_is_refused_with_its_reason(self):
        # A stand-in get may raise an HTTPError that holds no answer (fp None); on Python 3.9, closing one raises
        # KeyError, which must not take the place of the plain refusal.
        no = urllib.error.HTTPError(symstore.address(NAME, GUID_TEXT, AGE), 404, "Not Found", {}, None)
        self.assertRefused(Server(lambda: no), "404", "Not Found")

    def test_an_answer_that_fails_as_it_is_closed_leaves_nothing_behind(self):
        # The whole file came, but letting the connection go fails: the temporary file must still go.
        class FailsOnClose(Stream):
            def close(self):
                super().close()
                raise ConnectionResetError("reset on close")
        self.assertRefused(Server(lambda: FailsOnClose(GOOD)), "reset on close")

    def test_an_answer_that_takes_longer_than_the_deadline_is_refused(self):
        # Each piece comes within the timeout, but the clock says 10 seconds pass per piece; with a deadline of
        # 25 seconds, the third piece is past it (0, 10, 20 seconds in: fine; 30: past).
        self.addCleanup(setattr, symstore, "FETCH_DEADLINE_SECONDS", symstore.FETCH_DEADLINE_SECONDS)
        symstore.FETCH_DEADLINE_SECONDS = 25
        ticks = iter(range(0, 10 ** 6, 10))
        server = Server(EndlessStream)
        with mock.patch.object(symstore.time, "monotonic", lambda: next(ticks)):
            self.assertRefused(server, "25 seconds")
        self.assertTrue(server.answers[0].was_closed)
        self.assertLessEqual(server.answers[0].given, 4 * symstore.PIECE_SIZE)

    def test_no_answer_at_all_is_refused_with_its_reason(self):
        self.assertRefused(Server(lambda: urllib.error.URLError("no route to host")), "no route to host")

    def test_any_other_failure_also_leaves_nothing_behind(self):
        # A mistake in a stand-in get is not turned into a plain refusal: it goes up as it is, but the
        # temporary file and the folders made for it are still removed.
        server = Server(lambda: Stream(GOOD[:3000], then=RuntimeError("a bug")))
        with self.assertRaises(RuntimeError):
            self.fetch(server)
        self.assertEqual(everything_under(self.folder), [])

    def test_a_folder_held_before_is_kept_after_a_failure(self):
        # The folders under the store that were there before are the user's; only the ones made here go.
        os.makedirs(os.path.join(self.folder, NAME))
        with self.assertRaises(symstore.CouldNotFetch):
            self.fetch(Server(lambda: Stream(b"")))
        self.assertEqual(everything_under(self.folder), [NAME])

    def test_a_full_disk_is_refused_and_nothing_left(self):
        # The files symstore opens (only the temporary one) refuse every write, as a full disk does.
        class FullDisk:
            def __init__(self, stream):
                self.stream = stream

            def write(self, data):
                raise OSError(errno.ENOSPC, "No space left on device")

            def __getattr__(self, name):
                return getattr(self.stream, name)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.stream.close()

        def opened(*args, **kwargs):
            return FullDisk(open(*args, **kwargs))
        with mock.patch.object(symstore, "open", opened, create=True):
            self.assertRefused(Server(lambda: Stream(GOOD)), "No space left on device")


class RefusedBeforeAsking(FetchCase):
    """Anything from a capture that could change which host or path is asked is refused before get is called."""

    def test_a_name_that_is_not_a_plain_file_name(self):
        # Also: a line end or an escape code (they would break a one-line message and name odd folders), a colon
        # (on Windows "C:x" joined to a folder leaves that folder for drive C), and a last dot or space (Windows
        # drops them, so the file would get another name than the one asked for).
        for name in ("", ".", "..", "../ntkrnlmp.pdb", "a/ntkrnlmp.pdb", "a\\ntkrnlmp.pdb", "nt\0krnl.pdb",
                     "x/../../etc", 7, "ntkrnlmp.pdb\nX", "nt\x1b[31mkrnl.pdb", "nt\x7fkrnl.pdb", "C:x",
                     "ntkrnlmp.pdb:stream", "ntkrnlmp.pdb.", "ntkrnlmp.pdb "):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.fetch(never_called, name=name)
                self.assertEqual(everything_under(self.folder), [])

    def test_a_name_windows_keeps_for_a_device(self):
        # On Windows "NUL", "con.pdb" or "Com1.pdb" name a device wherever they are put, not a file in the
        # folder: a write would go to the device and a read would come from it. Any case, with or without an
        # extension. The names that only start the same way are plain names and are taken.
        # The same page also names COM0, LPT0 and the forms with a superscript digit (COM\u00b9, LPT\u00b3);
        # CONIN$ and CONOUT$ name the console's input and output.
        for name in ("CON", "con", "Con.pdb", "PRN.pdb", "aux", "NUL", "nul.pdb", "COM1", "com9.pdb", "LPT1",
                     "lpt9.PDB", "nul.tar.gz", "CON .pdb", "COM0.pdb", "lpt0", "COM\u00b9.pdb", "com\u00b2",
                     "LPT\u00b3.pdb", "CONIN$", "conout$.pdb"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.fetch(never_called, name=name)
                with self.assertRaises(ValueError):
                    symstore.wanted_path(self.folder, name, GUID_TEXT, AGE)
                self.assertEqual(everything_under(self.folder), [])
        for name in ("console.pdb", "com10.pdb", "lpt0x.pdb", "nulled.pdb", "ntkrnlmp.pdb", "acon.pdb",
                     "com\u2074.pdb", "conin.pdb"):
            with self.subTest(name=name):
                self.assertTrue(symstore.wanted_path(self.folder, name, GUID_TEXT, AGE).endswith(name))

    def test_a_guid_that_is_not_32_hex_digits(self):
        for guid in (GUID_TEXT[:-1], GUID_TEXT + "0", "G" * 32, GUID_TEXT[:-1] + "/", None):
            with self.subTest(guid=guid):
                with self.assertRaises(ValueError):
                    self.fetch(never_called, guid=guid)
                self.assertEqual(everything_under(self.folder), [])

    def test_an_age_that_is_not_a_whole_number(self):
        for age in (-1, "1", 1.0, True, None, 2 ** 32, 2 ** 40):
            with self.subTest(age=age):
                with self.assertRaises(ValueError):
                    self.fetch(never_called, age=age)
                self.assertEqual(everything_under(self.folder), [])

    def test_a_store_folder_that_does_not_exist_is_refused_not_made(self):
        missing = os.path.join(self.folder, "no such folder")
        with self.assertRaises(symstore.CouldNotFetch) as caught:
            symstore.fetch(missing, NAME, GUID_TEXT, AGE, get=never_called)
        self.assertIn(missing, str(caught.exception))
        self.assertIn("does not exist", str(caught.exception))
        self.assertFalse(os.path.exists(missing))

    def test_a_store_folder_that_is_a_file_is_refused_as_not_a_folder(self):
        not_a_folder = os.path.join(self.folder, "a file")
        with open(not_a_folder, "wb") as stream:
            stream.write(b"kept")
        with self.assertRaises(symstore.CouldNotFetch) as caught:
            symstore.fetch(not_a_folder, NAME, GUID_TEXT, AGE, get=never_called)
        self.assertIn(not_a_folder, str(caught.exception))
        self.assertIn("is not a folder", str(caught.exception))
        self.assertNotIn("does not exist", str(caught.exception))
        with open(not_a_folder, "rb") as stream:
            self.assertEqual(stream.read(), b"kept")

    def test_a_wrong_file_already_in_the_place_is_left_alone_and_nothing_is_fetched(self):
        os.makedirs(os.path.dirname(self.final))
        wrong = symbol_file_bytes(guid=bytes(16))
        with open(self.final, "wb") as stream:
            stream.write(wrong)
        with self.assertRaises(symstore.WrongSymbolFile):
            self.fetch(never_called)
        with open(self.final, "rb") as stream:
            self.assertEqual(stream.read(), wrong)


# ---- the default get ----------------------------------------------------------------------------------------------

class Opener:
    """A stand-in for urllib's opener: records the request and the timeout, and answers with `answer`."""

    def __init__(self, answer):
        self.answer, self.requests = answer, []

    def open(self, request, timeout=None):
        self.requests.append((request, timeout))
        return self.answer


class TheDefaultGet(FetchCase):

    def opener(self, answer=b""):
        """Replace urllib's build_opener with one that records its handlers and gives an Opener."""
        opener, self.handlers = Opener(Stream(answer)), []

        def build_opener(*handlers):
            self.handlers.extend(handlers)
            return opener
        patcher = mock.patch.object(urllib.request, "build_opener", build_opener)
        patcher.start()
        self.addCleanup(patcher.stop)
        return opener

    def test_fetch_uses_it_when_given_no_get(self):
        self.assertIs(inspect.signature(symstore.fetch).parameters["get"].default, symstore.get_from_microsoft)

    def test_it_asks_with_the_generic_client_name_and_the_timeout(self):
        opener = self.opener(b"answer")
        address = symstore.address(NAME, GUID_TEXT, AGE)
        with symstore.get_from_microsoft(address) as stream:
            self.assertEqual(stream.read(symstore.PIECE_SIZE), b"answer")
        [(request, timeout)] = opener.requests
        self.assertEqual(request.full_url, address)
        self.assertEqual(request.get_method(), "GET")
        # urllib keeps a header name with only its first letter in upper case.
        self.assertEqual(request.get_header("User-agent"), symstore.USER_AGENT)
        self.assertEqual(timeout, symstore.FETCH_TIMEOUT_SECONDS)

    def test_the_client_name_is_generic(self):
        # Not the tool's name, nor the name of the person or machine running it. gethostname() and getuser()
        # read local settings only; neither asks the network.
        for word in ("tpwaits", getpass.getuser(), socket.gethostname().split(".")[0]):
            if word:
                self.assertNotIn(word.lower(), symstore.USER_AGENT.lower())

    def test_it_reads_no_proxy_setting(self):
        self.opener()
        symstore.get_from_microsoft(symstore.address(NAME, GUID_TEXT, AGE))
        proxies = [handler for handler in self.handlers if isinstance(handler, urllib.request.ProxyHandler)]
        self.assertEqual(len(proxies), 1)
        self.assertEqual(proxies[0].proxies, {})

    def test_fetch_through_it_puts_the_file_in_place(self):
        opener = self.opener(GOOD)
        self.assertEqual(symstore.fetch(self.folder, NAME, GUID_TEXT, AGE), self.final)
        self.assertEqual(len(opener.requests), 1)

    def test_it_refuses_any_address_but_https_on_the_one_host(self):
        opener = self.opener()
        path = "/download/symbols/ntkrnlmp.pdb/" + FOLDER_NAME + "/ntkrnlmp.pdb"
        for address in ("http://msdl.microsoft.com" + path,
                        "https://example.com" + path,
                        "https://msdl.microsoft.com.example" + path,
                        "https://msdl.microsoft.com@example" + path,
                        "https://user:pass@msdl.microsoft.com" + path,
                        "https://msdl.microsoft.com:8443" + path,
                        "ftp://msdl.microsoft.com" + path,
                        "https://msdl.microsoft.com/other/place",
                        "//msdl.microsoft.com" + path,
                        "https://msdl.microsoft.com" + path + "?x=1",
                        "https://msdl.microsoft.com" + path + "#x"):
            with self.subTest(address=address):
                with self.assertRaises(ValueError):
                    symstore.get_from_microsoft(address)
        self.assertEqual(opener.requests, [])
        self.assertEqual(self.handlers, [], "an opener was built for an address that is refused")


def answer(url, code, body=b"", location=None):
    """A made-up answer as urllib's own https, http and ftp handlers give one."""
    headers = email.message.Message()
    if location is not None:
        headers["Location"] = location
    response = urllib.response.addinfourl(io.BytesIO(body), headers, url, code)
    response.msg = "Found" if code == 302 else "OK"
    return response


class TheDefaultGetsRedirects(FetchCase):
    """urllib's real opener, with its handlers for https, http and ftp replaced by stand-ins that answer from
    memory. The server may send the client on to its own storage over https; anything else is not followed,
    because on a plain hop anyone on the way could hand over a file made to carry the right identity."""

    def handlers(self, https_answers):
        """https answers in turn from `https_answers`; http and ftp, if ever asked, give the good file."""
        self.asked = []
        https = iter(https_answers)

        def https_open(handler, request):
            self.asked.append(request.full_url)
            return next(https)(request.full_url)

        def plain_open(handler, request):
            self.asked.append(request.full_url)
            return answer(request.full_url, 200, GOOD)
        for handler, method, stand_in in ((urllib.request.HTTPSHandler, "https_open", https_open),
                                          (urllib.request.HTTPHandler, "http_open", plain_open),
                                          (urllib.request.FTPHandler, "ftp_open", plain_open)):
            patcher = mock.patch.object(handler, method, stand_in)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_redirect_to_https_is_followed(self):
        storage = "https://storage.example/ntkrnlmp.pdb"
        self.handlers([lambda url: answer(url, 302, location=storage), lambda url: answer(url, 200, GOOD)])
        self.assertEqual(symstore.fetch(self.folder, NAME, GUID_TEXT, AGE), self.final)
        self.assertEqual(self.asked, [symstore.address(NAME, GUID_TEXT, AGE), storage])

    def test_a_redirect_away_from_https_is_not_followed(self):
        for elsewhere in ("http://storage.example/ntkrnlmp.pdb", "ftp://storage.example/ntkrnlmp.pdb"):
            with self.subTest(elsewhere=elsewhere):
                self.handlers([lambda url: answer(url, 302, location=elsewhere)])
                self.assertRefused(symstore.get_from_microsoft, "302", elsewhere)
                self.assertEqual(self.asked, [symstore.address(NAME, GUID_TEXT, AGE)])


# ---- the guard itself ---------------------------------------------------------------------------------------------

class TheGuardItself(unittest.TestCase):

    def test_an_audited_socket_event_is_stopped_while_no_network_is_on(self):
        # Called as Python calls it, without any socket being made: the event is recorded and refused.
        with NoNetwork() as network:
            with self.assertRaises(OSError):
                _audit("socket.connect", (None, ("192.0.2.1", 443)))
            self.assertEqual(network.attempts, ["socket.connect"])
        # Off again afterwards: the hook lets everything be.
        _audit("socket.connect", (None, ("192.0.2.1", 443)))


# ---- Microsoft's real files, handed over by a stand-in get --------------------------------------------------------

# Microsoft's two kernel symbol files, by the folder names a symbol server gives them.
REAL = {"Server 2022": "D801A9AFC0FB7761380800F708633DEA1", "Server 2025": "953A8DE880B0818C32DA2DEC1D79C2D91"}


def real_file(name):
    """The path of a real symbol file in TPWAITS_TEST_SYMBOLS or <repo>/symbols, or None."""
    for base in (os.environ.get("TPWAITS_TEST_SYMBOLS"), os.path.join(ROOT, "symbols")):
        if base and os.path.isfile(os.path.join(base, NAME, name, NAME)):
            return os.path.join(base, NAME, name, NAME)
    return None


class TheRealSymbolFiles(FetchCase):
    """Each real file, served by a stand-in get, is taken under its own identity and refused under another."""

    def test_each_is_kept_under_its_identity_and_refused_under_another(self):
        for build, name in REAL.items():
            with self.subTest(build=build):
                path = real_file(name)
                if path is None:
                    self.skipTest("the real symbol file %s is not here (set TPWAITS_TEST_SYMBOLS to the folder "
                                  "that holds ntkrnlmp.pdb/)" % name)
                guid, age = name[:32], int(name[32:], 16)
                with open(path, "rb") as stream:
                    data = stream.read()
                # Each build in a store of its own, so the first one's file is not in the second one's way.
                store = os.path.join(self.folder, build)
                os.mkdir(store)
                # Another age: refused, nothing kept.
                with self.assertRaises(symstore.CouldNotFetch):
                    symstore.fetch(store, NAME, guid, age + 1, get=Server(lambda: Stream(data, piece=1 << 20)))
                self.assertEqual(everything_under(store), [])
                kept = symstore.fetch(store, NAME, guid, age, get=Server(lambda: Stream(data, piece=1 << 20)))
                self.assertEqual(kept, os.path.join(store, NAME, name, NAME))
                self.assertEqual(os.path.getsize(kept), len(data))


if __name__ == "__main__":
    unittest.main()
