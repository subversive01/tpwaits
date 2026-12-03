"""tpwaits.own.main -- one run of the tool's own reader: from a capture file to the findings on the screen.

    tpwaits run CAPTURE [--symbols DIR] [--fetch-symbols] [--out-dir OUTDIR] [--taken paused|running|not_known]
                        [--dump-facts] [--page-policy NAME]

    The own reader is what "tpwaits run" uses unless it is given --reader volatility (the owner's decision,
    2026-11-30: design/OWN-READER.md, rules A51 and A52). tpwaits/cli.py parses that command and calls run()
    here. The lab's orders use a second way in, built on the same steps:

    python3 -E -s -m tpwaits.own CAPTURE --symbols DIR -o OUTDIR [--taken ...] [--dump-facts] [--page-policy NAME]
                                         [--fetch-symbols]

    main() below only turns that form into the "tpwaits run" form and hands it to tpwaits/cli.py, so both ways
    check the output folder, print and stop the same way: there is no second copy of the steps. It is run
    with -E -s, not -I (rule A46): -I leaves the current folder off the import path of -m, so an uninstalled
    copy of the repo would find no tpwaits package.

WHAT A RUN DOES (run)
    Opens the capture (a raw image or a QEMU ELF core file), finds the kernel and its symbol file in the
    symbols folder (laid out as a symbol server lays one out: ntkrnlmp.pdb/<GUID><AGE>/ntkrnlmp.pdb), reads
    the facts through the shared collection logic over OwnSource, and writes into the output folder:
      tpwaits-findings.jsonl   the judge's findings, written exactly as the Volatility plugin writes them
      tpwaits-facts.jsonl      the facts, only with --dump-facts (they hold small pieces of program memory)
      tpwaits-reader.txt       how the kernel was found, how the list of programs and the type table ended,
                               the page policies, how many reads the capture file refused while the kernel
                               was sought and after it was found (and, for a raw image, how many of them lay
                               past its end; the screen says so in one line when any read after the kernel
                               was found did), and a fetch if there was one: names of files, numbers, the
                               symbol file's identity, seconds. Never memory contents, never a program's or
                               an object's name.
    Judging the facts and writing both files is tpwaits/collect.py's judge_and_save, the one owner of that
    step for every way in (A24). The screen then shows what the plugin's run shows (the findings, then the
    findings file's path), and the path of tpwaits-reader.txt.

THE SYMBOL FILE, AND THE ONE NETWORK CONNECTION
    Without --symbols the folder is SYMBOLS_HOME in the user's home folder, worked out when the command runs
    (default_symbols_folder), never when a module is loaded. Only with --fetch-symbols, and only at one of
    two stops, the run asks Microsoft's public symbol server for one file (tpwaits/own/symstore.py fetch(),
    the only code that opens a network connection), puts it in the folder, and finds the kernel again:
    - the kernel found through a hint has no symbol file there: tpwaits/own/kernel.py stops at once with
      SymbolFileMissing (rule A60), and that file is fetched;
    - no hint led to any kernel image (a raw capture may hold no hint, or a hint may lead to none), the
      search ended with no kernel, and exactly ONE kernel identity was set aside only because its symbol
      file is not there (rule A78): that file is fetched. With none, or with more than one, nothing is
      fetched (_the_one_missing says why one).
    When a hint led to a kernel image that was set aside (its file is there but wrong or unusable, or it
    failed the check of its list of programs), no file is fetched for a kernel only the scan found (rule
    A81): the capture points to the hinted kernel, and another kernel's file would at best let the tool read
    the wrong kernel; when the hint led to several kernel images, the tool does not pick one by fetching its
    file. The stop line says so, with the flag or without, and offers nothing.
    A file that is in the folder is never replaced, even a wrong one, and a folder the user named is never
    made. At most one fetch a run: a search that stops again after the fetch stops with its own line, which
    says nothing more is fetched when a file is still missing. The screen and tpwaits-reader.txt each say a
    fetch in one line: the host and the path fetched. A fetch that fails is one line and exit code 2, and
    fetch() leaves no partial file. When nothing is fetched, the stop line says why in true words, and
    without the flag it offers the flag only when the flag would fetch (_no_fetch). Without the flag nothing
    is ever fetched.

THE PAGE POLICY
    --page-policy names which page-table entries that are not valid are still followed (tpwaits/own/paging.py),
    in kernel memory and in every program's memory alike. Without it, kernel memory is read under
    paging.KERNEL_POLICY, which lab round L2 picked from real captures, and program memory under
    paging.PROGRAM_POLICY, which lab round L3 picked: both WITH_TRANSITION (design/OWN-READER.md, rules A5,
    A56 and A74; tpwaits/own/paging.py holds what the lab saw). The option is kept for the lab's rounds.

EXIT CODES (tpwaits/cli.py, at its top)
    0  everything is settled; 3  it ran, but something is undecided, unread, or the layout was not confirmed;
    2  it could not run: the reason is printed in ONE line, never a Python traceback; 1  an error nobody
    planned for (Python's own report of it).
"""
import argparse
import os
import sys
import time

from .. import __version__, collect, report
from ..collect import ReaderStop
from ..facts import FactsError
from . import capture, kernel, paging, symstore
from .source import OwnSource

# The same two names as the Volatility plugin's (tpwaits/volplugin/tpwaits_plugin.py, FINDINGS_FILE and
# FACTS_FILE). That file imports Volatility and cannot be imported here; tests/test_own_main.py holds the
# names equal.
FINDINGS_FILE, FACTS_FILE = "tpwaits-findings.jsonl", "tpwaits-facts.jsonl"
READER_FILE = "tpwaits-reader.txt"
POLICIES = {"VALID_ONLY": paging.VALID_ONLY, "WITH_TRANSITION": paging.WITH_TRANSITION,
            "WITH_TRANSITION_AND_PROTOTYPE": paging.WITH_TRANSITION_AND_PROTOTYPE}
# The symbols folder when --symbols is not given: these parts under the user's home folder.
SYMBOLS_HOME = (".tpwaits", "symbols")
COULD_NOT_RUN = 2
# How each kind of stop begins its one line (rule A50): only a stop about the capture file itself is worded as
# one. The rest of the line is the stop's own reason, which says what was wanted and what was found.
CAPTURE_NOT_READ = "could not read the capture: "
# The search for the kernel (tpwaits/own/kernel.py) begins its line by what it had in fact found when it stopped
# (KernelNotFound.kind), never by the words of its reason (round 4, item R1):
# - nothing of a kernel, not even a page-table base: most often the file is not a capture at all (a text file,
#   a facts file, random bytes), so the line says so without claiming it, and names no symbol file;
NOT_A_CAPTURE = "this file does not look like a raw memory image or a QEMU core file of 64-bit Windows: "
# - page-table bases, but no kernel image through any: this CAN be a real capture (damaged, cut short, or of a
#   kind the reader does not know), so the line does not say the file is not one;
NO_KERNEL_IN_FILE = "could not find the Windows kernel in this file: "
# - a kernel image, and no usable symbol file for it (missing, wrong, unusable, or lacking a name the check of
#   the kernel reads);
NO_SYMBOL_FILE = "a kernel image was found, but no usable symbol file for it: "
# - a kernel image set aside for another reason: its list of programs did not hold up, or the reader does not
#   pick one of several;
KERNEL_NOT_USED = "a kernel image was found, but it was not used: "
# - a stop of no kind (raised by code other than kernel.py's search): words that claim nothing was found.
SEARCH_STOPPED = "the search for the kernel stopped: "
KERNEL_STARTS = {kernel.NO_BASE: NOT_A_CAPTURE, kernel.NO_IMAGE: NO_KERNEL_IN_FILE,
                 kernel.NO_SYMBOL_FILE: NO_SYMBOL_FILE, kernel.SET_ASIDE: KERNEL_NOT_USED}
READER_STOPPED = "the reader stopped: "
FACTS_REFUSED = "the judge refused the facts: "
FETCH_FAILED = "could not fetch the symbol file: "
# The one line, on the screen and in tpwaits-reader.txt, that says a symbol file was fetched: host and path.
FETCHED = "symbol file fetched from %s: %s"
# The reader file's two lines on the reads the capture file did not answer (tpwaits/own/capture.py, Physical.read):
# one for the search for the kernel, one for the reads after it. Only a raw image adds how many lay past its end.
READS_SOUGHT = "capture file reads while the kernel was sought: %d refused"
READS_AFTER = "capture file reads after the kernel was found: %d refused"
READS_PAST_THE_END = ", of them past the end of the raw image: %d"
# The one screen line, after the findings and before the files are named, when reads made AFTER the kernel was
# found lay past the end of a raw image. The search's own probes are left out: it tries page-table entries that,
# on a whole image, may point at device memory above the end of RAM. A count, not an address; the file may be
# whole and the memory there simply not captured.
PAST_THE_END = "  CAPTURE FILE: %d %s asked for memory past the end of this raw image, so the file may be cut short"
# Added to the stop line of a search that found page-table bases but no kernel image (kernel.NO_IMAGE), when the
# file is a raw image and reads through those bases lay past its end (round 4, item R2). A hedge, not a fact: a read
# through a top table that is not the kernel's lands past the end of a whole file too, and the file may not be a
# capture at all. A QEMU core file counts no such reads (tpwaits/own/capture.py), so it never gets these words.
SEARCH_PAST_THE_END = ("%d %s of the search lay past the end of the file: if it is a capture, it may be cut short, "
                       "but a read through a page-table base that is not the kernel's lands past the end too")


class Refused(Exception):
    """The command will not go on; str() is the one line that says why."""


# The words added to the stop line of a search that ended with no kernel (rules A60 and A78), so that the user knows
# what --fetch-symbols did or would do. Each is true only in its own case (see _no_fetch): with the flag, nothing
# fetched because no kernel image was found at all, or because none found was set aside for a missing file (the
# line begins with the reason the first one was set aside), or because more than one identity lacked its file;
# without the flag, the one missing file it would fetch (OFFER), or, when the folder the user named is not there,
# that it would fetch nothing into it (NOT_FETCHABLE: symstore.fetch() does not make that folder), or, when the
# default folder is not there and a file sits where it or a folder above it would be, that the fetch cannot make it
# (CANNOT_BE_MADE). OFFER names the file by its identity, so that it is never read as one for another file the line
# names. HELD_BACK, with the flag or without, is rule A81: a hint led to a kernel image, so the file of another
# kernel the scan found is not fetched (see _the_one_missing).
NOTHING_FETCHED_NO_IMAGE = "--fetch-symbols fetched nothing: no kernel image was found, so no symbol file was wanted"
# Said when kernel images were found and none was set aside for a missing symbol file. There are several ways
# to get here: a kernel's file is in the folder and is wrong or unusable; a kernel failed the check of its list
# of programs; a hint led to several kernel images and the reader picked none (the folder may then hold no
# file at all). So the words do not speak of "the file in the folder" as the reason. They say what the flag
# fetches for, and point to the start of the line, where the search gives the real reason for the first
# kernel image it set aside (tpwaits/own/kernel.py, nothing_confirmed, puts that reason first).
NOTHING_FETCHED_NONE_MISSING = ("--fetch-symbols fetched nothing: it fetches only the file of a kernel image set "
                                "aside for a missing symbol file, and this search set none aside for that (the "
                                "start of this line says why the first one found was set aside); a symbol file "
                                "that is there is never replaced")
NOTHING_FETCHED_SEVERAL = ("--fetch-symbols fetched nothing: %d kernel images of different identity lack their "
                           "symbol file, and it fetches one only when exactly one does; it does not pick between "
                           "them")
NOTHING_FETCHED_NO_FOLDER = "--fetch-symbols fetched nothing: no symbol folder was given to fetch into"
OFFER = "--fetch-symbols fetches the missing file of GUID %s age %d from Microsoft's symbol server"
NOT_FETCHABLE = "--fetch-symbols fetches only into a symbols folder that exists, and %s is not one"
CANNOT_BE_MADE = "--fetch-symbols cannot make the symbols folder %s: %s is not a folder"
# The first reason in the line is the hinted kernel's: hints are tried before the scan, so the first kernel
# image set aside in a search is the one a hint led to (tpwaits/own/kernel.py, nothing_confirmed). The words
# say "kernel memory" and "a kernel image the scan set aside", not "the kernel" and "another kernel": a hint
# can lead to more than one kernel image (the reader does not pick one), and the image the scan set aside for
# a missing file may then be one of them. A file is set aside as missing only by the scan: a hinted kernel
# whose file is missing stops the search at once (rule A60).
HELD_BACK = ("the capture points to kernel memory through %s, and the first reason in this line says why what "
             "was found there was not used; no symbol file is fetched for a kernel image the scan set aside, "
             "which may not be the kernel the machine ran")
FETCHED_NOTHING, WOULD_FETCH_NOTHING = "--fetch-symbols fetched nothing: ", "--fetch-symbols would fetch nothing: "
# Added to the stop of the search run again after a fetch when a symbol file is still missing and the one-file
# limit is the reason nothing more is fetched: the user gave the flag already, so the line must not offer it
# again. When rule A81 is the reason, the line says that instead (_after_the_fetch picks between the two).
ONE_A_RUN = "nothing more is fetched: --fetch-symbols fetches one symbol file a run"


class FetchFailed(Exception):
    """--fetch-symbols could not put the symbol file in its place; str() is the reason, one line."""


def default_symbols_folder():
    """The symbols folder when --symbols is not given: SYMBOLS_HOME under the user's home folder. Worked out
    when it is called, so that loading a module never looks at the home folder."""
    return os.path.join(os.path.expanduser("~"), *SYMBOLS_HOME)


# The help text of --fetch-symbols, for both ways in: what it fetches, and its limits (rules A60, A78 and A81).
FETCH_HELP = ("when the kernel's symbol file is not in the symbols folder, fetch it from Microsoft's public "
              "symbol server (the only network connection the tool makes): one file a run at most, never over a "
              "file that is there, only into a folder that exists (the default one is made, unless a file "
              "stands in its way), and for a kernel the scan found only when kernels of exactly one identity "
              "lack their file and no kernel image was found through the capture's hint")


def policy_help():
    """The help text of --page-policy, for both ways in."""
    return ("which pages whose entries are not valid are still read, in kernel memory and in every program's "
            "memory. Without it: %s for the kernel (picked by lab round L2) and %s for programs (picked by "
            "lab round L3)" % (_name(paging.KERNEL_POLICY), _name(paging.PROGRAM_POLICY)))


def run(args, show, make_symbols_folder=False):
    """One run of the own reader. Returns the exit code (see the module comment).

    args  capture, symbols (a folder), out_dir, taken, dump_facts, page_policy (a name or None) and
          fetch_symbols, as tpwaits/cli.py's "run" gives them. The caller has already checked that out_dir is
          empty or does not exist (one rule for both readers, in tpwaits/cli.py).
    show  show(findings) prints the findings: tpwaits/cli.py's print_findings, the plugin's way.
    make_symbols_folder  True when args.symbols is the default folder: a fetch may then make it. A folder the
          user named is never made, in case its name is mistyped (as symstore.fetch() says).
    Every stop the run plans for is one line on standard error and COULD_NOT_RUN."""
    try:
        return _run(args, show, make_symbols_folder)
    except Refused as error:
        # The output side: the message says itself what was refused.
        print(_one_line(error), file=sys.stderr)
        return COULD_NOT_RUN
    except FetchFailed as error:
        return _stopped(FETCH_FAILED, error)
    except (capture.CaptureError, OSError) as error:
        # Opening or reading the capture file. A failure to write is Refused (see _writing), a symbol file
        # that cannot be read is a KernelNotFound (tpwaits/own/kernel.py), and a fetch that fails is
        # FetchFailed, so what is left here is the capture.
        return _stopped(CAPTURE_NOT_READ, error)
    except kernel.KernelNotFound as error:
        # No page-table base or kernel image in the file, no usable symbol file for the kernel image found, or
        # that image set aside: find_kernel's one reason says which, and its kind picks the start of the line.
        return _stopped(KERNEL_STARTS.get(error.kind, SEARCH_STOPPED), error)
    except ReaderStop as error:
        # The symbol file lacks a name the reader reads, or the kernel's list of programs cannot be read.
        return _stopped(READER_STOPPED, error)
    except FactsError as error:
        return _stopped(FACTS_REFUSED, error)


def _name(policy):
    """The name --page-policy gives a policy."""
    return next(name for name, value in POLICIES.items() if value == policy)


def _policies(name):
    """(the policy for kernel memory, the policy for program memory): the one named by --page-policy for both,
    or each one's default (paging.KERNEL_POLICY, paging.PROGRAM_POLICY) when none is named."""
    if name is None:
        return paging.KERNEL_POLICY, paging.PROGRAM_POLICY
    return POLICIES[name], POLICIES[name]


# What tpwaits-reader.txt says of a default policy: which lab round picked it. The picks themselves, with
# what the lab saw, are in tpwaits/own/paging.py.
KERNEL_DEFAULT = "the default, picked by lab round L2"
PROGRAM_DEFAULT = "the default, picked by lab round L3"


def _policy_words(name, default, whose):
    """How tpwaits-reader.txt names a policy: the one given, or the default and whose choice it is (`whose`:
    KERNEL_DEFAULT or PROGRAM_DEFAULT)."""
    if name is not None:
        return "%s (given)" % name
    return "%s (%s)" % (_name(default), whose)


def _stopped(beginning, error):
    """Print the one line of a stop, `beginning` then the error's own reason, and give the exit code."""
    print(beginning + _one_line(error), file=sys.stderr)
    return COULD_NOT_RUN


def _run(args, show, make_symbols_folder):
    started = time.monotonic()
    paths = {name: os.path.join(args.out_dir, name) for name in (FINDINGS_FILE, READER_FILE)}
    if args.dump_facts:
        paths[FACTS_FILE] = os.path.join(args.out_dir, FACTS_FILE)
    # A second guard beside the caller's check of the folder: refused before anything is read, so that a long
    # read does not end in a refusal; each file is then also opened in a mode that refuses a file that came
    # meanwhile.
    for path in paths.values():
        if os.path.lexists(path):
            raise Refused("the output file %s exists; this reader never writes over a file" % path)
    kernel_policy, program_policy = _policies(args.page_policy)
    with capture.open_capture(args.capture) as physical:
        found, fetched = _find_kernel(physical, args, kernel_policy, make_symbols_folder)
        kernel_found = time.monotonic()
        while_sought = _reads_refused(physical)
        source = OwnSource(found, physical, program_policy)
        records = collect.collect(source, args.taken)
        read = time.monotonic()
        # The output folder is made only now, when there is something to write: a run that stops before
        # this point leaves nothing behind.
        _writing(os.makedirs, args.out_dir, exist_ok=True)
        try:
            findings = _writing(collect.judge_and_save, records, _saver(paths[FINDINGS_FILE]),
                                _saver(paths[FACTS_FILE]) if args.dump_facts else None)
        except FactsError:
            # The reader's text still says what was read; then the refusal is the one line.
            _writing(_write_text, paths[READER_FILE], _reader_text(args, physical, found, source, records, None,
                                                                   fetched, while_sought,
                                                                   (started, kernel_found, read, time.monotonic())))
            raise
        _writing(_write_text, paths[READER_FILE], _reader_text(args, physical, found, source, records, findings,
                                                               fetched, while_sought,
                                                               (started, kernel_found, read, time.monotonic())))
    # The end of the screen, as the plugin's run ends (tpwaits/cli.py), and the reader's own account.
    show(findings)
    # The counts stay readable after the file is closed. Only the reads after the kernel was found count here.
    past = physical.reads_past_the_end - while_sought[1]
    if past:
        print("\n" + PAST_THE_END % (past, "read" if past == 1 else "reads"))
    print("\nfindings file: %s" % paths[FINDINGS_FILE])
    print("reader file: %s" % paths[READER_FILE])
    return report.exit_code(findings)


def _find_kernel(physical, args, policy, make_symbols_folder):
    """(the Kernel, the path fetched or None). --fetch-symbols steps in at two stops only, and fetches one
    file at most a run:
    - the kernel found through a hint has no symbol file: the search stops at once (SymbolFileMissing, rule
      A60), and the one file it names is fetched;
    - the search ends with no kernel, no hint led to a kernel image (KernelNotFound.hinted_image is None,
      rule A81), and exactly one kernel identity was set aside only because its symbol file is not in the
      folder (KernelNotFound.missing, rule A78): that one file is fetched. A file that is there is never
      replaced, even a wrong one.
    Then the search is run once more. If it stops again, its own line is the stop: there is no second fetch,
    and when a file is still missing the line says so and why (_after_the_fetch) rather than offer the flag
    again. Every other stop gets words that say truly why nothing was fetched, or what the flag would fetch
    (_no_fetch)."""
    try:
        return kernel.find_kernel(physical, args.symbols, policy), None
    except kernel.KernelNotFound as error:
        wanted = error if isinstance(error, kernel.SymbolFileMissing) else _the_one_missing(error)
        if not args.fetch_symbols or wanted is None or wanted.folder is None:
            _stop_with(error, _past_the_end(error, physical),
                       _no_fetch(error, wanted, args.fetch_symbols, make_symbols_folder))
    fetched = _fetch(wanted, make_symbols_folder)
    # Printed at once: the user should know the network was used even if the run stops later.
    print(FETCHED % (symstore.SYMBOL_HOST, fetched))
    try:
        return kernel.find_kernel(physical, args.symbols, policy), fetched
    except kernel.KernelNotFound as error:
        _stop_with(error, _past_the_end(error, physical), _after_the_fetch(error))


def _past_the_end(error, physical):
    """SEARCH_PAST_THE_END for a search that found page-table bases but no kernel image in a raw image, with the
    reads through those bases that lay past the end of the file (error.reads_past_the_end); "" otherwise. The
    probes of the first megabyte for a processor start block go through no base and are not counted: on a file
    shorter than a megabyte they would be most of the count, and the hedge speaks of reads through a base. A
    search that found no base (kernel.NO_BASE) read through none, so it never gets these words."""
    past = error.reads_past_the_end
    if error.kind != kernel.NO_IMAGE or physical.format != "raw" or not past:
        return ""
    return SEARCH_PAST_THE_END % (past, "read" if past == 1 else "reads")


def _after_the_fetch(error):
    """The words added to the stop of the search run again after the one fetch, or "" for none.

    A file still missing: the line must not offer the flag again, and must give the true reason nothing more
    is fetched. When a hint led to kernel memory and the file missing is that of a kernel image the scan set
    aside, the reason is rule A81, and a second run with the flag would fetch nothing either: saying only
    "one file a run" would read as if it would. Otherwise the reason is the one-file limit (ONE_A_RUN). A
    stop with no file missing keeps its own line."""
    hinted_stop = isinstance(error, kernel.SymbolFileMissing)
    if not hinted_stop and error.missing and error.hinted_image is not None:
        return "nothing more is fetched: " + HELD_BACK % error.hinted_image
    return ONE_A_RUN if hinted_stop or error.missing else ""


def _stop_with(error, *words):
    """Raise the stop `error` again, with each of `words` added to its one line ("" adds nothing). The new stop
    keeps the kind of `error`, which picks the start of the line (KERNEL_STARTS)."""
    added = "".join("; " + part for part in words if part)
    if not added:
        raise error
    raise kernel.KernelNotFound(_one_line(error) + added, kind=error.kind) from None


def _the_one_missing(error):
    """The one SymbolFileMissing a search that ended with no kernel carries, or None when it carries none or
    more than one, or has no folder to fetch into.

    Why exactly one: the scan can meet more than one kernel image whose debug record names the kernel's
    symbol file (a stale image left by an earlier start, or a forged one), each through its own top table.
    When they differ in identity, nothing in the capture says which is the running kernel, and the tool does
    not guess between identities, nor fetch more than one file a run. With one identity there is no choice
    to make: the file fetched is the only one any kernel found asked for.

    Why none when a hint led to a kernel image (rule A81, the design owner's decision of 2026-11-30): the
    capture's processor state points to that kernel, so it is the kernel the machine ran, even when it was
    set aside (its file is there but wrong, or it failed the check of its list of programs). An image of
    another identity elsewhere in memory is not it, and its symbol file would at best let the tool read the
    wrong kernel. When the hint led to more than one kernel image (the reader does not pick one), the
    image the scan set aside may be one of them, but the tool does not pick between them either. A hint
    that led to no kernel image at all holds nothing back."""
    if error.hinted_image is not None:
        return None
    if len(error.missing) != 1 or error.missing[0].folder is None:
        return None
    return error.missing[0]


def _no_fetch(error, wanted, flag, make_folder):
    """The words added to a stop when nothing is fetched. With the flag, why it fetched nothing. Without it,
    what it would do for the one missing file `wanted` (None when there is not exactly one): OFFER, or
    NOT_FETCHABLE when the folder is not there to fetch into, or CANNOT_BE_MADE when it is the default
    folder and a file stands in the way of making it. HELD_BACK, with the flag or without, when a hint led
    to a kernel image and a kernel the scan found lacks its file (rule A81). "" when there is nothing true
    and useful to add (no flag, and no one missing file)."""
    if error.hinted_image is not None and error.missing:
        return (FETCHED_NOTHING if flag else WOULD_FETCH_NOTHING) + HELD_BACK % error.hinted_image
    if not flag:
        if wanted is None or wanted.folder is None:
            return ""
        if os.path.isdir(wanted.folder):
            return OFFER % (wanted.guid, wanted.age)
        if not make_folder:
            # A folder the user named is never made.
            return NOT_FETCHABLE % wanted.folder
        # The default folder: a fetch makes it, and the folders above it that are missing, but only under a
        # folder. When the nearest path above it that exists is a file, the fetch would fail.
        above = _nearest_there(wanted.folder)
        if os.path.isdir(above):
            return OFFER % (wanted.guid, wanted.age)
        return CANNOT_BE_MADE % (wanted.folder, above)
    if (wanted is not None and wanted.folder is None) or (error.missing and error.missing[0].folder is None):
        # Not from tpwaits run, which always gives a folder; said truly all the same.
        return NOTHING_FETCHED_NO_FOLDER
    if len(error.missing) > 1:
        return NOTHING_FETCHED_SEVERAL % len(error.missing)
    if not error.images_found:
        return NOTHING_FETCHED_NO_IMAGE
    return NOTHING_FETCHED_NONE_MISSING


def _nearest_there(folder):
    """The nearest path that exists, `folder` itself or one above it (a link counts as there, whether or not
    it leads anywhere). The root always exists, so there is always one."""
    current = os.path.abspath(folder)
    while not os.path.lexists(current):
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return current


def _fetch(missing, make_folder):
    """Fetch the one symbol file `missing` names into its folder; return its path. FetchFailed (one line) on
    any failure, with nothing left behind: symstore.fetch() removes its partial file, and the folders this
    made for the default symbols folder are removed again."""
    made = _make_folder(missing.folder) if make_folder else []
    try:
        # get is looked up now, not bound when a module is loaded, so a test can put a stand-in in its place.
        return symstore.fetch(missing.folder, missing.pdb_name, missing.guid, missing.age,
                              get=symstore.get_from_microsoft)
    except (symstore.CouldNotFetch, symstore.WrongSymbolFile, symstore.UnusableSymbolFile, ValueError,
            OSError) as error:
        for folder in reversed(made):
            try:
                os.rmdir(folder)
            except OSError:
                pass            # not empty, or not ours to remove: it holds no file of this run
        raise FetchFailed(_one_line(error)) from None


def _make_folder(folder):
    """Make `folder` and the folders above it that are missing; return those made, outermost first.
    FetchFailed when one cannot be made."""
    missing = []
    current = os.path.abspath(folder)
    while not os.path.isdir(current):
        missing.append(current)
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    made = []
    for path in reversed(missing):
        try:
            os.mkdir(path)
        except FileExistsError:
            continue
        except OSError as error:
            raise FetchFailed("could not make the symbols folder %s: %s" % (path, _one_line(error))) from None
        made.append(path)
    return made


def _writing(step, *args, **kwargs):
    """step(*args, **kwargs), with a failure of the file system worded as what it is: the output could not be
    written (Refused), not the capture could not be read."""
    try:
        return step(*args, **kwargs)
    except OSError as error:
        raise Refused("could not write the output: %s" % error) from None


def _saver(path):
    """save(records): the records as JSON lines, one record at a time, as the plugin's _save writes them, into
    a new file at `path` (a file that exists is refused)."""
    def save(records):
        with open(path, "xb") as out:
            for record in records:
                out.write(report.to_bytes([record]))
    return save


def _write_text(path, lines):
    with open(path, "x", encoding="utf-8") as out:
        out.write("".join(line + "\n" for line in lines))


def _reads_refused(physical):
    """(reads refused so far, of them past the end of a raw image), from the capture's own counts."""
    return physical.refused_reads, physical.reads_past_the_end


def _reads_lines(physical, while_sought):
    """tpwaits-reader.txt's two lines on refused reads: while the kernel was sought (`while_sought`, the counts
    taken when it was found) and after. Numbers only; the end of a raw image is named only for a raw image."""
    refused, past = _reads_refused(physical)
    lines = []
    for words, (refused_here, past_here) in ((READS_SOUGHT, while_sought),
                                              (READS_AFTER, (refused - while_sought[0], past - while_sought[1]))):
        line = words % refused_here
        if physical.format == "raw":
            line += READS_PAST_THE_END % past_here
        lines.append(line)
    return lines


def _reader_text(args, physical, found, source, records, findings, fetched, while_sought, times):
    """The lines of tpwaits-reader.txt. Names of files the user gave, numbers, the symbol file's identity and
    the reader's own words; the lines of Kernel.how and of source.notes are of the same kind, and
    source.regions_line() is numbers only. Every line is
    made plain (see _plain), so nothing read from the capture can add a line or a control character."""
    started, kernel_found, read, ended = times
    symbols = found.symbols
    counts = records[-1]["records"]
    lines = ["tpwaits %s" % __version__,
             "capture: %s (%s file)" % (args.capture, physical.format)]
    if fetched is not None:
        lines.append(FETCHED % (symstore.SYMBOL_HOST, fetched))
    lines.append("how the kernel was found:")
    lines += ["  " + line for line in found.how]
    lines += ["kernel: base 0x%x, page-table base 0x%x" % (found.base, found.dtb),
              "kernel page policy: %s" % _policy_words(args.page_policy, paging.KERNEL_POLICY, KERNEL_DEFAULT),
              "program page policy: %s" % _policy_words(args.page_policy, paging.PROGRAM_POLICY, PROGRAM_DEFAULT),
              "symbol file: %s (GUID %s, DBI age %d)" % (symbols.path, symbols.guid, symbols.age),
              "what was read:"]
    lines += ["  " + note for note in source.notes]
    lines.append("  " + source.regions_line())
    lines += _reads_lines(physical, while_sought)
    lines += ["facts: %d lines; by kind: %s" % (len(records), ", ".join("%s %d" % item for item in sorted(counts.items()))),
              "findings: %s" % ("refused by the judge" if findings is None else "%d lines" % len(findings)),
              "seconds: %.1f to find the kernel, %.1f to read the facts, %.1f to judge and write, %.1f in all"
              % (kernel_found - started, read - kernel_found, ended - read, ended - started)]
    return [_plain(line) for line in lines]


def _plain(text):
    """The text with every character that is not printable ASCII written as Python writes its escape."""
    return "".join(c if " " <= c <= "~" else c.encode("unicode_escape").decode("ascii") for c in text)


def _one_line(error):
    """An error's message as one line."""
    return " ".join(str(error).split()) or type(error).__name__


# ---- the lab's way in: python3 -E -s -m tpwaits.own ------------------------------------------------------------

def main(argv=None):
    """The lab's form of the command, turned into "tpwaits run ... --reader own" and run by tpwaits/cli.py, so
    that it takes the very same steps. Returns the exit code."""
    # Imported here, not at the top: tpwaits/cli.py imports this module when it is loaded.
    from .. import cli
    parser = argparse.ArgumentParser(prog="python3 -E -s -m tpwaits.own",
                                     description="The tool's own reader of a memory capture (no Volatility): "
                                                 "the steps of 'tpwaits run', in the form the lab's orders use.")
    parser.add_argument("capture", help="a raw memory image or a QEMU ELF core file")
    parser.add_argument("--symbols", required=True, metavar="DIR",
                        help="the folder that holds ntkrnlmp.pdb/<GUID><AGE>/ntkrnlmp.pdb")
    parser.add_argument("-o", dest="out_dir", required=True, metavar="OUTDIR",
                        help="an empty folder, or one that does not exist yet, for the files")
    parser.add_argument("--taken", choices=report.CAPTURE_TAKEN, default="not_known",
                        help="how the capture was taken; the tool cannot tell, so the result repeats what you say")
    parser.add_argument("--dump-facts", action="store_true",
                        help="also keep the facts file (it holds small pieces of memory from every program)")
    parser.add_argument("--page-policy", choices=sorted(POLICIES), default=None, help=policy_help())
    parser.add_argument("--fetch-symbols", action="store_true",
                        help=FETCH_HELP)
    args = parser.parse_args(argv)
    # Each folder is joined to its option ("--symbols=-sym"), so a folder whose name starts with "-" is never
    # taken for an option by the second parser.
    command = ["run", "--reader", "own", "--symbols=" + args.symbols, "--out-dir=" + args.out_dir,
               "--taken", args.taken]
    if args.dump_facts:
        command.append("--dump-facts")
    if args.page_policy is not None:
        command += ["--page-policy", args.page_policy]
    if args.fetch_symbols:
        command.append("--fetch-symbols")
    # "--" ends the options, so a capture whose name starts with "-" is still taken as the capture.
    return cli.main(command + ["--", args.capture])
