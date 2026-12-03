"""tpwaits.own.symstore -- finds the symbol file that belongs to a kernel, in a folder the user gives, and
fetches it from Microsoft's symbol server when the user asks for that.

WHAT IT IS
    A kernel's debug record (tpwaits/own/pe.py) names its symbol file by a file name, a GUID and an age.
    This module looks for that file in a folder laid out the way a symbol server lays one out:
        <folder>/<name>/<GUID><AGE>/<name>      for example  symbols/ntkrnlmp.pdb/D801...EA1/ntkrnlmp.pdb
    where <GUID> is 32 upper-case hex digits and <AGE> is the age in hex with no leading zeros. It opens the
    file it finds there and checks that the file really is the one the record names.
    fetch() asks Microsoft's public symbol server for that one file and puts it in that place.

WHY IT EXISTS
    The own reader needs the kernel's symbol file to know where Windows keeps each field (design/OWN-READER.md,
    section 3). The folder name alone proves nothing: a file can be copied into the wrong folder. So the file's
    own identity is read and compared, and a file that is not the one asked for is refused, never used.

WHICH AGE (design/OWN-READER.md, sections 8 and 9, rule A9)
    The age that identifies a symbol file is the one in its DBI stream (Symbols.age). It is the one the
    kernel's debug record and the folder name carry. The age in the info stream (Symbols.info_age) matches
    neither on the lab kernels; it is only shown in a message, beside the DBI age, when a file is refused.

FETCHING (design/OWN-READER.md, slice S8, rule A27 and section 5)
    The network is used only when a caller calls fetch(), which the command does only behind the user's own
    flag (--fetch-symbols), and then only Microsoft's symbol server is asked, for exactly one file. The one
    function that touches the network is the "get" that fetch() is handed; the default one,
    get_from_microsoft(), refuses every address but https on that one host, so no caller can point it
    elsewhere. The name, GUID and age come from a capture, so they are checked before any address is made.
    A file from the server is kept only when it came over https on every hop (a redirect to anything else is
    not followed) and its own identity, read from the file, is the one asked for. Until then it lies under a
    temporary name, and on any failure it is removed: no partial or wrong file is ever left in the store.
    The server can answer with a compressed file (a "cabinet"). The standard library cannot unpack one, so it
    is refused with a line that says where the user can put an unpacked copy (rule A27).

WHAT IT DOES NOT DO
    The name it is given comes from a capture, so it is checked to be a plain file name before it is put in a
    path: a name that could lead out of the folder ("..", a slash, a colon that names a drive on Windows), that
    holds a control character, or that Windows keeps for a device (CON, NUL, COM1 and the others), is refused.
    It opens only a regular file of at most MAX_SYMBOL_FILE_SIZE bytes: tpwaits/own/pdb.py reads a symbol
    file whole into memory, and a folder, a pipe or a device where the file belongs is a mistake to report,
    not a file to open. A fetched file is held to the same size.
    It prints nothing, and reads no proxy setting (see get_from_microsoft()).
"""
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from http.client import HTTPException

from .pdb import PdbError, read_pdb

GUID_FORM = re.compile(r"[0-9A-Fa-f]{32}\Z")
# A kernel's symbol file is about 12 MB. A file far larger than that is not one, and reading it whole would
# take the memory of the machine.
MAX_SYMBOL_FILE_SIZE = 1 << 29
# Characters that would make a name more than one plain file name, on Windows or elsewhere: the two path
# separators, and the colon, which on Windows names a drive ("C:x" joined to a folder leaves it) or a stream.
# Control characters (below 0x20, and 0x7F) are refused too, in _check_name(): a line end or an escape code
# in a name would name odd folders and break a one-line message.
NOT_IN_A_NAME = ("/", "\\", ":")
# The names Windows keeps for devices (Microsoft Learn, "Naming Files, Paths, and Namespaces"). On Windows such a
# name, in any case and with or without an extension ("nul.pdb"), opens the device wherever the path puts it,
# not a file in the folder, so a symbol file can never be given one of them. The page names COM0 to COM9 and
# LPT0 to LPT9, and the forms with a superscript digit (COM followed by the superscript one, two or three);
# CONIN$ and CONOUT$ name the console's input and output.
_DEVICE_DIGITS = "0123456789\u00b9\u00b2\u00b3"
DEVICE_NAMES = frozenset(["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
                         + [port + digit for port in ("COM", "LPT") for digit in _DEVICE_DIGITS])
# A debug record keeps the age in 4 bytes (an unsigned 32-bit number), so no age is larger than this.
MAX_AGE = 0xFFFFFFFF

# Microsoft's public symbol server. It serves a file at <server>/<name>/<GUID><AGE>/<name>, the same layout
# as a symbol store on disk: Microsoft's documented symbol-server layout (Microsoft Learn, "Microsoft public
# symbol server" and "Symbol Server and Symbol Stores"). It is the only server this tool ever asks
# (design/OWN-READER.md, section 5).
SYMBOL_HOST = "msdl.microsoft.com"
SYMBOL_SERVER = "https://" + SYMBOL_HOST + "/download/symbols/"
# How long one wait on the server may last, in seconds. urllib applies it to each blocking step (connecting,
# then each read), not to the whole file, so a slow but moving download of 12 MB is not cut off.
FETCH_TIMEOUT_SECONDS = 60
# The client name sent to the server. Generic on purpose: it names no tool, person or machine.
USER_AGENT = "symbol-client/1.0"
# How long the whole download may last, in seconds. The timeout above bounds each wait, the size limit bounds
# the bytes; this bounds the time, so that a server sending one byte a minute cannot keep fetch() running for
# ever. A kernel's symbol file (about 12 MB) in 30 minutes needs only about 7 KB a second.
FETCH_DEADLINE_SECONDS = 30 * 60
# How much of the answer is read and written at a time: the file is never held whole while it arrives.
PIECE_SIZE = 1 << 20
# A cabinet file (Microsoft's compressed archive form) begins with these four bytes ("Microsoft Cabinet File
# Format", the CFHEADER signature).
CABINET_SIGNATURE = b"MSCF"


class WrongSymbolFile(ValueError):
    """A file lies where the symbol file should be, but its own identity is not the one asked for. The message
    names the file and gives both identities, with the file's DBI age and its info-stream age."""


class UnusableSymbolFile(ValueError):
    """Something lies where the symbol file should be, but it is not opened: it is not a regular file (a
    folder, a pipe, a device, a link that leads nowhere), or it is larger than MAX_SYMBOL_FILE_SIZE. The
    message names the path and the reason."""


class CouldNotFetch(Exception):
    """fetch() could not put the symbol file in its place. The message is one line with one plain reason,
    ready to print as it is; nothing was left behind in the folder."""


def folder_name(guid, age):
    """The name of the folder that holds the symbol file of this identity: the GUID in upper case, then the
    age in upper-case hex with no leading zeros. Raises ValueError for a GUID or age not in its form."""
    _check_identity(guid, age)
    return "%s%X" % (guid.upper(), age)


def find(folder, pdb_name, guid, age):
    """The path of the symbol file for this identity in `folder`, or None when no file lies there.

    The file is opened and its GUID and DBI age are compared with the ones asked for. None means nothing at
    all lies at the path; a missing folder, at any level, is the same.
    Raises ValueError when pdb_name is not a plain file name or the identity is not in its form;
    UnusableSymbolFile when what lies there is not a regular file or is too large to open; WrongSymbolFile
    when the file there has another identity; PdbError when it is not a symbol file the reader can read;
    OSError when it cannot be opened."""
    symbols = open_matching(folder, pdb_name, guid, age)
    return None if symbols is None else symbols.path


def open_matching(folder, pdb_name, guid, age):
    """As find(), but gives the opened file (tpwaits/own/pdb.py's Symbols; its .path is the path), so that a
    caller who needs its contents does not read it twice."""
    path = wanted_path(folder, pdb_name, guid, age)
    # lexists, not exists: a link that leads nowhere is something there to report, not nothing.
    if not os.path.lexists(path):
        return None
    _check_openable(path)
    symbols = read_pdb(path)
    if not _is(symbols, guid, age):
        raise WrongSymbolFile("%s is not the symbol file asked for: %s"
                              % (path, _both_identities(symbols, guid, age)))
    return symbols


def wanted_path(folder, pdb_name, guid, age):
    """<folder>/<pdb_name>/<GUID><AGE>/<pdb_name>, whether or not it is there. Raises ValueError as find()."""
    _check_name(pdb_name)
    return os.path.join(folder, pdb_name, folder_name(guid, age), pdb_name)


def folders_held(folder, pdb_name):
    """The names of the folders under <folder>/<pdb_name>, sorted; empty when there is none. For messages:
    they say which identities the user's folder does hold. Raises ValueError as find() for the name."""
    _check_name(pdb_name)
    try:
        names = os.listdir(os.path.join(folder, pdb_name))
    except OSError:
        return []
    return sorted(name for name in names if os.path.isdir(os.path.join(folder, pdb_name, name)))


def address(pdb_name, guid, age):
    """The address of the symbol file of this identity on Microsoft's symbol server:
    SYMBOL_SERVER + <name>/<GUID><AGE>/<name>, the GUID in upper case and the age in upper-case hex with no
    leading zeros. Raises ValueError as find() for a name or identity not in its form, so that nothing from a
    capture can change which host or path is asked. The name is percent-encoded: a plain file name may still
    hold "?", "#" or "%", which would otherwise change the path an address names."""
    _check_name(pdb_name)
    name = urllib.parse.quote(pdb_name, safe="")
    return "%s%s/%s/%s" % (SYMBOL_SERVER, name, folder_name(guid, age), name)


def get_from_microsoft(where):
    """The default "get" of fetch(): asks Microsoft's symbol server for the file at `where`.

    In: an address that begins with SYMBOL_SERVER (https, on SYMBOL_HOST only, no port, no user name, no query).
    Out: urllib's open answer, a binary stream; the caller reads it and must close it.
    Raises ValueError, before anything is sent, for any other address, so that no caller can make it fetch
    from elsewhere. Raises OSError (urllib.error.HTTPError when the server answers with an error such as 404,
    urllib.error.URLError when no answer comes, a timeout after FETCH_TIMEOUT_SECONDS) when there is no file.

    What a caller cannot guess:
    - Proxies. urllib, by default, takes a proxy from the environment (http_proxy, https_proxy, no_proxy) and,
      on macOS and Windows, from the system's settings. That is turned off here (an empty ProxyHandler), so
      the request goes straight to the server and no proxy setting the user did not give this tool is read. A
      user who must go through a proxy can fetch the file another way and put it in the folder.
    - Certificate roots. urllib's default https context checks the certificate and the host name against the
      roots the system trusts, which OpenSSL finds in its default places or through the SSL_CERT_FILE and
      SSL_CERT_DIR environment variables. That is left on on purpose: it is how a machine names the roots it
      trusts.
    - Redirects. The server may send the client on to its own storage. A redirect to another https address is
      followed; one to http or ftp is refused (an HTTPError), because a plain hop lets anyone on the way hand
      over any file. What keeps the content honest is https on every hop; fetch() then reads the file's own
      identity, which proves it is the file asked for (a GUID and an age in the file, not proof of origin)."""
    # The prefix holds "/" straight after the host, so it fixes the scheme and the host (no port, no user
    # name). urlsplit is needed only to rule out a query or a fragment after the path.
    parts = urllib.parse.urlsplit(where) if isinstance(where, str) else None
    if parts is None or not where.startswith(SYMBOL_SERVER) or parts.query or parts.fragment:
        raise ValueError("%r is not an address on Microsoft's symbol server (%s), so it is not asked"
                         % (where, SYMBOL_SERVER))
    request = urllib.request.Request(where, headers={"User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _HttpsOnlyRedirects())
    return opener.open(request, timeout=FETCH_TIMEOUT_SECONDS)


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """urllib's redirect handling, but a redirect is followed only to another https address. urllib's own
    handler also follows one to http or ftp."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # urllib has already made newurl whole (joined to the address asked for) before it calls this.
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise urllib.error.HTTPError(newurl, code, "the server sent the client on to %s, which is not https, "
                                         "so it is not followed" % newurl, headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(folder, pdb_name, guid, age, get=get_from_microsoft):
    """Fetch the symbol file of this identity from Microsoft's symbol server into `folder`, at its place
    (wanted_path()), and return that path. Only a caller acting on the user's own request may call it.

    In: the folder the user gave (it must exist), the file name, GUID and age from the kernel's debug record,
    and `get`, the one thing that touches the network: get(address) returns an open binary stream whose
    read(size) gives at most `size` bytes and b"" at the end. fetch() closes it. get and the stream raise
    OSError or http.client.HTTPException when no file comes or the answer breaks off.

    Out: the path. If a file with this identity is already there, it is returned and nothing is asked.

    Raises:
    - ValueError, before anything is asked, when the name or identity is not in its form (as find()).
    - WrongSymbolFile, UnusableSymbolFile, PdbError or OSError as find(), when something other than the right
      file already lies at the place: it is the user's, so it is left alone and nothing is fetched.
    - CouldNotFetch, one line, for every other failure: the folder does not exist, the server says no or does
      not answer, the answer breaks off or is cut short, it is larger than MAX_SYMBOL_FILE_SIZE, it takes
      longer than FETCH_DEADLINE_SECONDS, it is compressed (rule A27), it is not a symbol file, it has another
      identity, or the disk is full.
    Any other exception (a mistake in a stand-in get, say) goes up as it is. Whatever fails, the temporary
    file and the folders this call made are removed first: no partial or wrong file is ever left.

    The answer is written in pieces under a temporary name of its own, in the folder where the file will
    live, and gets its real name only after it has been read and found to have the identity asked for. Two
    fetches of one file at once each use their own temporary name; both keep the same file."""
    path = wanted_path(folder, pdb_name, guid, age)
    where = address(pdb_name, guid, age)
    # A folder that is not there is refused, not made: the user names it, and a mistyped name would otherwise
    # leave a new folder somewhere with a 12 MB file in it. The levels under it belong to the store's layout
    # and are made as needed.
    if os.path.exists(folder) and not os.path.isdir(folder):
        raise CouldNotFetch("the symbols folder %s is not a folder" % folder)
    if not os.path.isdir(folder):
        raise CouldNotFetch("the symbols folder %s does not exist; make it first (it is not made here, in case "
                            "its name is mistyped)" % folder)
    if open_matching(folder, pdb_name, guid, age) is not None:
        return path
    made = _make_folders(folder, (pdb_name, folder_name(guid, age)))
    try:
        temporary = _download(get, where, os.path.dirname(path), pdb_name)
        try:
            _check_download(temporary, where, path, guid, age)
            os.replace(temporary, path)
        except BaseException:
            _remove(temporary)
            raise
    except OSError as error:
        _remove_folders(made)
        raise CouldNotFetch("could not put the symbol file at %s: %s" % (path, error)) from None
    except BaseException:
        _remove_folders(made)
        raise
    return path


def _download(get, where, directory, pdb_name):
    """Ask get for `where` and write the answer to a new temporary file in `directory`; return its path.
    On any failure the temporary file is removed. CouldNotFetch for a refusal, a broken or too large answer;
    OSError when the file cannot be written."""
    try:
        stream = get(where)
    except (OSError, HTTPException) as error:
        # An HTTPError is also the server's answer, with its connection held open: let it go now. One made
        # with no answer (fp None) has nothing to let go, and on Python 3.9 its close() raises KeyError.
        if isinstance(error, urllib.error.HTTPError) and error.fp is not None:
            error.close()
        raise CouldNotFetch("Microsoft's symbol server did not give %s: %s" % (where, _reason(error))) from None
    # A random part makes the name its own: two fetches of one file never write to one temporary file. It
    # starts with "." and ends with ".part", so it is not taken for a symbol file or a store folder.
    temporary = os.path.join(directory, ".%s.%s.part" % (pdb_name, secrets.token_hex(8)))
    created = False
    try:
        try:
            # "x": made new, never an existing file opened. Only once this succeeds is the file ours to remove.
            with open(temporary, "xb") as out:
                created = True
                _copy(stream, out, where)
                out.flush()
                # On disk before it is renamed, so a crash cannot leave an empty file under the real name.
                os.fsync(out.fileno())
        finally:
            # Inside the outer try: if letting the answer go fails, the temporary file is still removed.
            stream.close()
    except BaseException:
        # The file is closed by now (the with block has ended), so it can be removed on every system.
        if created:
            _remove(temporary)
        raise
    return temporary


def _copy(stream, out, where):
    """Copy the answer to `out` in pieces of at most PIECE_SIZE bytes, refusing it once it is larger than
    MAX_SYMBOL_FILE_SIZE or has taken longer than FETCH_DEADLINE_SECONDS. CouldNotFetch when the answer breaks
    off, is too large or too slow. The deadline is checked between pieces, so one wait may pass it by up to
    FETCH_TIMEOUT_SECONDS."""
    limit, size = MAX_SYMBOL_FILE_SIZE, 0
    # monotonic: a clock that a change of the system's time cannot move.
    deadline = time.monotonic() + FETCH_DEADLINE_SECONDS
    while True:
        if time.monotonic() > deadline:
            raise CouldNotFetch("the answer for %s took longer than %d seconds after %d bytes, so it is not kept"
                                % (where, FETCH_DEADLINE_SECONDS, size))
        try:
            # One byte past the limit is asked for at most, so a too large answer is seen without reading it all.
            piece = stream.read(min(PIECE_SIZE, limit + 1 - size))
        except (OSError, HTTPException) as error:
            raise CouldNotFetch("the answer for %s broke off after %d bytes: %s"
                                % (where, size, _reason(error))) from None
        if not piece:
            return
        size += len(piece)
        if size > limit:
            raise CouldNotFetch("the answer for %s is larger than the %d bytes a symbol file may be here (a "
                                "kernel's is about 12 MB), so it is not kept" % (where, limit))
        out.write(piece)


def _check_download(temporary, where, path, guid, age):
    """CouldNotFetch unless the downloaded file is a symbol file with the identity asked for. An answer cut
    short is caught here too: a symbol file's header gives its length, and the reader refuses a shorter one."""
    with open(temporary, "rb") as stream:
        start = stream.read(len(CABINET_SIGNATURE))
    if start == CABINET_SIGNATURE:
        raise CouldNotFetch("Microsoft's symbol server sent %s in compressed form (a cabinet file), which this "
                            "tool cannot unpack; unpack it with another tool and put the file at %s"
                            % (where, path))
    try:
        symbols = read_pdb(temporary)
    except PdbError as error:
        # The reader's message begins with the path it read, a temporary name that is about to be removed.
        reason = str(error)
        if reason.startswith(temporary + ": "):
            reason = reason[len(temporary) + 2:]
        raise CouldNotFetch("the answer for %s is not a symbol file this tool can read: %s"
                            % (where, reason)) from None
    if not _is(symbols, guid, age):
        raise CouldNotFetch("the answer for %s is not the symbol file asked for, so it is not kept: %s"
                            % (where, _both_identities(symbols, guid, age)))


def _make_folders(folder, levels):
    """Make each missing folder of folder/levels[0]/levels[1]/..., and return the ones made, outermost
    first, so that a failure can remove exactly those. CouldNotFetch when one cannot be made; the ones made
    by then are removed."""
    made, current = [], folder
    for part in levels:
        current = os.path.join(current, part)
        try:
            os.mkdir(current)
        except FileExistsError:
            continue
        except OSError as error:
            _remove_folders(made)
            raise CouldNotFetch("could not make the folder %s: %s" % (current, error)) from None
        made.append(current)
    return made


def _remove_folders(made):
    """Remove the folders this call made, innermost first, if they are empty. A folder that is not empty (a
    second fetch may be using it) is left, as is one that cannot be removed: it holds no file of ours."""
    for path in reversed(made):
        try:
            os.rmdir(path)
        except OSError:
            pass


def _remove(path):
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


def _reason(error):
    """The plain reason in an error from urllib: for "no answer" its reason, without urllib's "<urlopen
    error ...>" wrapping; otherwise the error's own text."""
    if isinstance(error, urllib.error.URLError) and not isinstance(error, urllib.error.HTTPError):
        return str(error.reason)
    return str(error)


def _is(symbols, guid, age):
    """Whether the opened file has this identity: its GUID and its DBI age (rule A9)."""
    return symbols.guid == guid.upper() and symbols.age == age


def _both_identities(symbols, guid, age):
    return ("the kernel's debug record gives GUID %s age %d, the file holds GUID %s age %d (the age in its DBI "
            "stream, the one that counts; its info stream says age %d)"
            % (guid.upper(), age, symbols.guid, symbols.age, symbols.info_age))


def _check_openable(path):
    """UnusableSymbolFile unless `path` is a regular file (or a link to one) of at most MAX_SYMBOL_FILE_SIZE
    bytes. The file could still change before it is read; this guards against mistakes, not against a
    folder someone changes on purpose while the reader runs."""
    if not os.path.isfile(path):
        raise UnusableSymbolFile("%s is not a regular file, so it is not opened as the symbol file" % path)
    size = os.path.getsize(path)
    if size > MAX_SYMBOL_FILE_SIZE:
        raise UnusableSymbolFile("%s is %d bytes, larger than the %d a symbol file may be here (a kernel's is "
                                 "about 12 MB), so it is not read" % (path, size, MAX_SYMBOL_FILE_SIZE))


def _check_name(pdb_name):
    # A last dot or space is dropped by Windows, so the file would get another name than the one asked for.
    if not isinstance(pdb_name, str) or pdb_name in ("", ".", "..") \
            or any(mark in pdb_name for mark in NOT_IN_A_NAME) \
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in pdb_name) \
            or pdb_name.endswith((".", " ")) or _names_a_device(pdb_name):
        raise ValueError("%r is not a plain file name for a symbol file" % (pdb_name,))


def _names_a_device(pdb_name):
    """True for a name Windows takes as a device (DEVICE_NAMES): the part before the first dot, with the spaces
    Windows drops at its end taken off, is one of them, in any case."""
    return pdb_name.split(".", 1)[0].rstrip(" ").upper() in DEVICE_NAMES


def _check_identity(guid, age):
    if not isinstance(guid, str) or not GUID_FORM.match(guid):
        raise ValueError("%r is not a GUID of 32 hex digits" % (guid,))
    # bool is an int in Python; an age of True is a caller's mistake, not age 1.
    if not isinstance(age, int) or isinstance(age, bool) or not 0 <= age <= MAX_AGE:
        raise ValueError("%r is not an age (a whole number from 0 to %d)" % (age, MAX_AGE))
