"""tpwaits.cli -- the command a person types. Standard library only.

    tpwaits run CAPTURE        read a memory capture and print the findings. The tool's own reader
                               (tpwaits/own/) reads it; it needs only Python and the kernel's symbol file.
                               --reader volatility runs Volatility 3 with the reader plugin
                               (tpwaits/volplugin) instead, the way the tool read captures before.
    tpwaits judge FACTS        judge a saved facts file. Needs no Volatility and no capture.
    tpwaits layouts            list the known layouts; with --check FILE, compare one with a lab profile.
    tpwaits note FINDINGS LIST check an AI's short list against the findings and, if it is accepted, print the
                               reading note the script puts together (tpwaits/note.py). Exit 0: accepted;
                               1: refused, one fault per line; 2: a file could not be read.

EXIT CODES
    0   everything is settled
    3   it ran, but something is undecided, unread, or the layout was not confirmed. Read the output
    2   it could not run; the reason is printed in one line
    1   an error nobody planned for
    1   for tpwaits note only: the list was refused, one fault per line (see the note command above)
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

from . import __version__, layout as layouts, report
from . import note
from .facts import (MAX_DEPTH, WAIT_BLOCK_BYTES, WAIT_BLOCK_WORDS, Facts, FactsError, deeper_than,
                    wait_block_fits)
from .own import main as own_main

PLUGIN_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "volplugin")
PLUGIN_NAME = "tpwaits_plugin.TpWaits"      # how Volatility names a plugin class found in a -p folder
PROGRAMS_NAMED = 6                  # how many programs the SUSPICIOUS line names before it says "and N more"
FINDINGS_FILE = "tpwaits-findings.jsonl"
# The readers "tpwaits run" can use. The own reader is the default (the owner's decision, 2026-11-30:
# design/OWN-READER.md, rules A51 and A52); the Volatility plugin stays as a second way in.
READERS = ("own", "volatility")
# The options that belong to one reader only, as (where argparse keeps it, the flag). Each is None unless the
# user gave it, so that an option given for the reader not in use stops the run (rule A52) instead of being
# ignored without a word.
READER_OPTIONS = {"own": (("symbols", "--symbols"), ("fetch_symbols", "--fetch-symbols"),
                          ("page_policy", "--page-policy")),
                  "volatility": (("vol", "--vol"), ("offline", "--offline"))}
READER_NAMES = {"own": "the tool's own", "volatility": "the Volatility"}
DEFAULT_VOL = "vol"
# The screen's line for programs marked as ended (design/OWN-READER.md, rule A110), printed when the handle
# inventory holds a count of them that the judge's side believed (report.ended_count_believed, rule A113).
# It says what was seen (three fields of each kernel record; a null POINTER, not the absence of a table), what
# was done (no handle table read, the programs not examined), and why such a run is not settled: with the
# handle count complete and no NOT READ line, nothing else in the header would say that programs were set
# aside (the adversarial reviewer of rule A116; design/OWN-READER.md, rule A117). "The run is not settled" is
# true whenever the line is printed for a facts file of today's format (4): its count is believed only when it
# equals the program lines marked so, and such a line never has complete coverage (rule A119). A file of the
# research format (3), which only the lab's flags let the judge read, is not checked this way (rule A120).
ENDED_LINE = ("  ENDED: %d programs show the signs of having ended (each one's kernel record: a null handle-table "
              "pointer, an exit time, no threads left); the tool read no handle table of theirs and did not "
              "examine them: each one's line in the findings says not_analysed, so the run is not settled")
ENDED_LINE_ONE = ("  ENDED: 1 program shows the signs of having ended (its kernel record: a null handle-table "
                  "pointer, an exit time, no threads left); the tool read no handle table of it and did not "
                  "examine it: its line in the findings says not_analysed, so the run is not settled")


# ---- printing ---------------------------------------------------------------------------------------------

def print_header(findings):
    """The few lines that say how far the whole result can be trusted."""
    header = findings[0]
    info = header["layout"]
    label = info["source"] or "kernel side only"
    if info["evidence"] == "confirmed_on_this_capture":
        # The source is then the NAME of a known layout whose numbers this capture's equal, from whatever
        # build. Shown bare it read as if the capture were that Windows (a Windows 11 capture showed "Windows
        # Server 2022, build 20348"), so the screen says whose name it is. The findings file keeps the bare name.
        label = 'the numbers of the known layout "%s"' % info["source"]
    print("tpwaits %s | capture taken: %s | layout: %s (%s)" % (
        header["tool"].split()[-1], header["capture_taken"], info["evidence"], label))
    # Second, where a reader looks first: the capture's own Windows build. The line above may name a known
    # layout of another build, so the build the capture itself gives must stand next to it.
    print(_build_line(header.get("build")))
    if info["evidence"] == "not_confirmed":
        print("  The memory layout could not be confirmed for this capture. Kernel side only; no callback is shown.")
    if info.get("numbers"):
        print("  layout numbers: " + json.dumps(info["numbers"], sort_keys=True))
    position = info["callback"]["position"]
    if position:
        print("  callback position: " + position)
    fit = info.get("fit")
    if fit:
        print("  fit: %d armed packets in ordinary programs; %d program records judged; %d name their packet and "
              "target back; %d packets point at no record; %d records not read" % (
                  fit["armed_packets_in_ordinary_programs"], fit["records_judged"], fit["names_both_back"],
                  fit["points_at_no_record"], fit["record_not_read"]))
    for note in info.get("notes") or []:
        print("  note: " + note)
    for gap in header["capture_gaps"]:
        print("  NOT READ: " + gap)
    if header.get("handle_walk"):
        # Only the own reader's findings carry it (tpwaits/report.py): its handle count rests on one walk.
        print("  HANDLES: one handle walk; there was no second walk to check it against")
    if report.ended_count_believed(header):
        # Rule A110: programs whose record shows the three signs are counted apart (rule A109), not as unread.
        # Only a count the judge's side believed (rule A113): otherwise the capture's gaps above say why not.
        ended = header["handle_inventory"]["programs_ended"]
        print(ENDED_LINE_ONE if ended == 1 else ENDED_LINE % ended)
    behind = (header.get("behind_helper") or {}).get("older_wait_call")
    if behind:
        print("  BEHIND THE HELPER: %d waits were made with the older call; the function the program registered "
              "is shown for each" % behind)
    found = header.get("timers") or {}
    if found.get("queues") or found.get("places_that_are_no_queue"):
        print("  TIMERS: %d armed timers on %d timer queues (for %d of them, made with the older call, the function "
              "behind Windows' helper is shown); also on those queues: %d waits that have a time-out, %d records of "
              "another kind; %d queues not read in full"
              % (found["found"], found["queues"], (header.get("behind_helper") or {}).get("timer_queue_timer") or 0,
                 found["timed_waits_on_the_queues"], found["of_another_kind"], found["queues_not_read_in_full"]))
    named = header.get("functions_named") or {}
    if named.get("rows"):
        # Sorted here, not taken as it comes: a findings file is written with its keys in the order of their
        # names, so a list read back from one (the plugin's way) is by name, and its first six are not the six
        # most often. Lab round L4 saw the two ways' screens differ for this alone. A tie goes by name.
        most = sorted(named["by_function"].items(), key=lambda item: (-item[1], item[0]))[:6]
        print("  NAMED FUNCTIONS: %d armed rows call the very start of an exported function; most often: %s"
              % (named["rows"], ", ".join("%s (%d)" % item for item in most)))
    first = header.get("read_first") or {}
    if first.get("count"):
        print("  READ FIRST: %d %s (listed first below)" % (first["count"], first["what"]))
    marked = header.get("signals") or {}
    if marked.get("count"):
        print("  SIGNALS: %d rows carry a signal (%s); %d of them a function with a publicly described hostile use. "
              "Signals are facts to read first, not verdicts (listed first below)"
              % (marked["count"], ", ".join("%s %d" % item for item in marked["by_signal"].items()),
                 marked["with_a_known_use"]))
    found = header.get("suspicious") or {}
    if found.get("count"):
        rows, programs = found["count"], found["programs"]
        named = ", ".join(_program_named(program) for program in programs[:PROGRAMS_NAMED])
        if len(programs) > PROGRAMS_NAMED:
            named += ", and %d more" % (len(programs) - PROGRAMS_NAMED)
        print("  SUSPICIOUS: %d row%s in %d program%s (%s) show%s the two facts a public write-up of a hostile "
              "technique describes (listed first below). Not a verdict, and no such row does not mean clean"
              % (rows, "" if rows == 1 else "s", len(programs), "" if len(programs) == 1 else "s", named,
                 "s" if rows == 1 else ""))
    # Not a gap in the capture: waiters the kernel lists that no program accounts for. They are the last rows.
    waiters = header["waiters_with_no_program"]
    if waiters["count"]:
        kinds = ", ".join("%s %d" % item for item in sorted(waiters["waiting_on"].items()))
        print("  NO PROGRAM: %d kernel waiters are tied to no program that was read (waiting on: %s)"
              % (waiters["count"], kinds))


def _build_line(build):
    """The screen's line for the capture's Windows build, as the findings header holds it: nt_build_lab, and
    nt_build_number when given. Both are text from the capture, so both go through report.clean; the build lab
    is quoted, as the fixed sentences quote names."""
    build = build if isinstance(build, dict) else {}
    lab, number = build.get("nt_build_lab"), build.get("nt_build_number")
    said = '"%s"' % report.clean(lab) if lab is not None else "not read"
    if number is None:
        return "  WINDOWS BUILD: %s" % said + (" (as the capture gives it)" if lab is not None else "")
    if lab is None:
        return "  WINDOWS BUILD: not read; build number %s (as the capture gives it)" % report.clean(str(number))
    return "  WINDOWS BUILD: %s, build number %s (as the capture gives them)" % (said, report.clean(str(number)))


def _program_named(program):
    """One program as the SUSPICIOUS line names it: its number, then its name in double quotes.

    The name is text from the capture. Quoted, as the fixed sentences quote names, it cannot pass for more
    programs or for the tool's own words; report.clean has already made any double quote in it a single one.
    A number or a name the first line does not give is shown as "?", never as "None"."""
    pid = "?" if program.get("pid") is None else program["pid"]
    name = "?" if program.get("name") is None else '"%s"' % program["name"]
    return "%s %s" % (pid, name)


def print_findings(findings):
    """The header, then one line per program with its findings under it."""
    print_header(findings)
    # The rows to read first, as whole sentences, before the long listing.
    first = set((findings[0].get("read_first") or {}).get("rows") or ())
    first |= set((findings[0].get("signals") or {}).get("rows") or ())
    by_id = {record["id"]: record for record in findings if record["record"] == "finding" and record["id"] in first}
    # In the order the first line gives: suspicious rows, then rows by their number of signals. Then any row
    # that order does not name, as it comes.
    order = [row_id for row_id in findings[0].get("read_first_order") or () if row_id in by_id]
    ordered = set(order)
    for row_id in order + [row_id for row_id in by_id if row_id not in ordered]:
        record = by_id[row_id]
        print("  ! " + ("SUSPICIOUS. " if record.get("suspicious") else "") + record["sentence"])
    for level, row in report.table(findings):
        if level == 0:
            print("\n[%s] %s: %s" % (row[0], row[1], row[6]))
        else:
            print("    %-17s %-38s %-40s %s %s" % (row[2], row[3], row[4][:40], row[5], row[6]))


# ---- tpwaits judge ----------------------------------------------------------------------------------------

class Refusal(Exception):
    """A command cannot go on. str() is its one line, without the word "refused"."""


def judge_command(args):
    """Judge a facts file. The lab switches let the lab reproduce the research tool's output exactly.

    Every planned stop is one line, "refused: ...", and exit code 2. The facts file's lines are checked as they
    are loaded (tpwaits/facts.py), so a damaged file stops there, by its line number; nothing here catches
    errors broadly, so a fault of the tool's own on valid input is not hidden."""
    try:
        outputs = (("--out", args.out), ("--lab-edges", args.lab_edges))
        _refuse_writing_over((("facts", args.facts), ("layout", args.layout)), outputs)
        explicit = read_layout_file(args.layout) if args.layout else None
        if explicit is not None:
            check_layout_positions(explicit, args.layout)
        facts = Facts(args.facts, allow_format_3=args.lab_format_3)
        # The research tool refused a layout learned on another Windows kernel. Lab runs keep that rule.
        if explicit is not None and explicit.get("build_key") and explicit["build_key"] != facts.build_key():
            raise Refusal("the layout file was learned on another Windows build")
        result = report.build(facts, known=[] if args.no_known_layouts else None, explicit=explicit)
    except (FactsError, ValueError, OSError, Refusal) as error:
        print("refused: %s" % error, file=sys.stderr)
        return 2

    try:
        if args.out is not None:
            print("sha256 of %s = %s" % (args.out, _write(args.out, result["findings"], "the findings")))
        if args.lab_edges is not None:
            if result["lab_edges"] is None:
                print("no lab edges: the packet layout could not be established", file=sys.stderr)
                return 2
            written = _write(args.lab_edges, result["lab_edges"], "the lab edges")
            print("sha256 of %s = %s" % (args.lab_edges, written))
    except Refusal as error:
        print("refused: %s" % error, file=sys.stderr)
        return 2
    if args.summary:
        print_header(result["findings"])
    elif not args.quiet:
        print_findings(result["findings"])
    return report.exit_code(result["findings"])


def _refuse_writing_over(inputs, targets):
    """Refuse an output (flag, path) that is empty, or that names an input file itself (what, path): writing
    there would replace the facts, which without the capture are the only thing that can be judged again, or
    the layout handed over. Checked before anything is read. Any other file that is there is written over, as
    before (left for the owner to decide)."""
    for flag, path in targets:
        if path == "":
            raise Refusal("%s is empty; give the name of the file to write" % flag)
        for what, source in inputs:
            if path and source and os.path.exists(path) and os.path.exists(source) \
                    and os.path.samefile(path, source):
                raise Refusal("%s names the %s file itself; give another file name, so the %s file is kept"
                              % (flag, what, what))


def _write(path, records, what):
    """report.write, with a place that cannot be written given as one line (Refusal), not a traceback.

    An error that carries no file name came after the file was opened, while it was written (a full disk):
    the part written is then removed, so that no findings file cut short is left looking like a whole one.
    When `path` is a symbolic link, nothing is removed through it: the file it leads to may be one the user
    keeps elsewhere, so the part written is left there and the line says it is not whole. The same holds for a
    file that has another name too (a hard link): removing this name would leave the part written under the
    other one.
    An error with the file name came from opening it, and the file there, if any, was not touched."""
    try:
        return report.write(path, records)
    except OSError as error:
        removed = ""
        if error.filename is None and os.path.islink(path):
            removed = "; the part written is left there and is not whole (the file is reached through a link)"
        elif error.filename is None and os.path.isfile(path) and _other_names(path):
            removed = "; the part written is left there and is not whole (the file has another name too)"
        elif error.filename is None and os.path.isfile(path):
            try:
                os.remove(path)
                removed = "; the part written was removed"
            except OSError:
                removed = "; the part written is still there and is not whole"
        raise Refusal("%s could not be written to %s (%s)%s" % (what, path, _reason(error), removed)) from None


def _other_names(path):
    """True when the file at `path` has more than one name (a hard link); False when it has one, or when that
    cannot be told."""
    try:
        return os.stat(path).st_nlink > 1
    except OSError:
        return False


def _reason(error):
    """An operating-system error in plain words, without its number or Python's own wording."""
    return error.strerror or "the system refused it"


def read_layout_file(path):
    """The JSON object of a layout file (judge --layout, layouts --check), or a Refusal in one line."""
    try:
        with open(path, encoding="utf-8") as stream:
            layout = json.load(stream)
    except OSError as error:
        raise Refusal("the layout file %s could not be read (%s)" % (path, _reason(error))) from None
    except RecursionError:
        # Python 3.9 to 3.12 stop the decoder this way on JSON nested very deep; later ones decode it, and the
        # depth check below refuses what they give, in the same words.
        raise Refusal("%s is not a layout file: it is nested too deeply" % path) from None
    except ValueError:
        raise Refusal("%s is not a layout file: it is not JSON text" % path) from None
    if not isinstance(layout, dict):
        raise Refusal("%s is not a layout file: it holds no JSON object" % path)
    if deeper_than(layout, MAX_DEPTH):
        raise Refusal("%s is not a layout file: it is nested too deeply" % path)
    return layout


# The largest position judge --layout takes in a layout file (round 4, R3e): 64 KB. Every part it checks is a
# position inside a small structure: the kernel's wait completion packet (the reader reads at most its first
# 0x100 bytes, collect.PACKET_BYTES), the thread pool's wait record in a program's heap, and the kernel's wait
# block. Each is a few hundred bytes at most; 64 KB, the granularity Windows reserves memory in, is far past any
# of them, so a position past it can only be a mistake in the file. A pointer word's distance into the record
# (the second of a "refs" pair) may be negative, and is held to the same size either way. Any other position
# below 0 keeps its own refusal ("of 0 or more", "inside the block"), which is the true one for it.
MAX_LAYOUT_POSITION = 1 << 16
# The wait block's keys the judge reads (facts.wait_block_fits): only these are bounded. A layout file may carry
# other keys, which the judge never reads as positions.
_WAIT_BLOCK_READ = ("size",) + WAIT_BLOCK_WORDS + WAIT_BLOCK_BYTES


def _place(value):
    """A position inside a record: a whole number (not true or false) of 0 or more."""
    return type(value) is int and value >= 0


def _too_big(value):
    """True for a whole number past MAX_LAYOUT_POSITION; False for anything else, a negative number too."""
    return type(value) is int and value > MAX_LAYOUT_POSITION


def _ref(value):
    """One of the packet's pointer words: [its position in the packet, how far into the record it points]."""
    return isinstance(value, list) and len(value) == 2 and _place(value[0]) and type(value[1]) is int


def check_layout_positions(layout, path):
    """judge --layout: refuse, in one line, a layout whose positions the judge cannot read as whole numbers.

    Only parts that are given are checked. A part that is missing or null is left to the judge's own refusal
    ("the layout handed over is incomplete"), and a missing wait block to the one the facts file gives."""
    def refuse(part, words):
        raise Refusal('%s is not a usable layout file: "%s" needs %s' % (path, part, words))

    def too_big(part, field):
        # The number itself is not shown: it may be hundreds of digits long.
        raise Refusal('%s is not a usable layout file: "%s" gives "%s" past %d bytes, and no structure of this '
                      'kind is that big' % (path, part, field, MAX_LAYOUT_POSITION))
    packet, record, block = layout.get("packet"), layout.get("tp_wait"), layout.get("kwait_block")
    if isinstance(packet, dict):
        if packet.get("block_off") is not None and not _place(packet["block_off"]):
            refuse("packet", '"block_off" as a whole number of 0 or more')
        if _too_big(packet.get("block_off")):
            too_big("packet", "block_off")
        refs = packet.get("refs")
        if refs is not None and not (isinstance(refs, list) and all(_ref(item) for item in refs)):
            refuse("packet", '"refs" as a list of [position, whole number] pairs')
        # Each pair is [position, whole number] by now; the second is a signed distance.
        if refs is not None and any(_too_big(position) or _too_big(abs(distance)) for position, distance in refs):
            too_big("packet", "refs")
    if isinstance(record, dict):
        for field in ("callback_off", "context_off", "handle_off", "waitpkt_off"):
            if record.get(field) is not None and not _place(record[field]):
                refuse("tp_wait", '"%s" as a whole number of 0 or more' % field)
            if _too_big(record.get(field)):
                too_big("tp_wait", field)
    if isinstance(block, dict):
        # The size and each field the judge reads, before wait_block_fits: the line then names the one past the
        # bound, not only that a field lies outside the block.
        for field in _WAIT_BLOCK_READ:
            if _too_big(block.get(field)):
                too_big("kwait_block", field)
    if block and not (isinstance(block, dict) and wait_block_fits(block)):
        refuse("kwait_block", "its size, and each field the judge reads as a whole number inside the block")


# ---- tpwaits run ------------------------------------------------------------------------------------------

def volatility_command(vol, args):
    """The command line that runs the reader plugin under Volatility 3.

    Volatility's own options come before the plugin name and the plugin's options after it. Volatility
    finds plugins only in its own folders or in a folder given with -p; it has no install hook.
    """
    command = [vol]
    if args.offline:
        command.append("--offline")             # do not fetch symbol files from Microsoft
    command += ["-q", "-p", PLUGIN_DIR, "-f", args.capture, "-o", args.out_dir, PLUGIN_NAME, "--taken", args.taken]
    if args.dump_facts:
        command.append("--dump-facts")
    return command


def run_command(args):
    """Read a capture with the reader asked for (--reader; the own reader by default), then print the findings.

    Two rules hold for both readers, so they are checked here, once, before anything is read: an option that
    belongs to the other reader stops the run, and the output folder must be empty or not exist yet."""
    other = "volatility" if args.reader == "own" else "own"
    for dest, flag in READER_OPTIONS[other]:
        if getattr(args, dest) is not None:
            print("could not run: %s is an option of %s reader, and this run uses %s reader (--reader %s)"
                  % (flag, READER_NAMES[other], READER_NAMES[args.reader], args.reader), file=sys.stderr)
            return 2
    refused = _out_dir_refused(args.out_dir)
    if refused:
        # No option is named: the lab's way in (python3 -m tpwaits.own) spells this one -o, not --out-dir.
        print("could not run: %s. Give an output folder that is empty or does not exist yet." % refused,
              file=sys.stderr)
        return 2
    if args.reader == "own" and args.symbols == "":
        # An empty name would be read as the current folder, and the stop line would name no folder at all.
        print("could not run: --symbols needs a folder's name, and it was given an empty one", file=sys.stderr)
        return 2
    if args.reader == "own":
        # The default folder is worked out now, when the command runs, never when a module is loaded.
        given = args.symbols is not None
        args.symbols = args.symbols if given else own_main.default_symbols_folder()
        args.fetch_symbols = bool(args.fetch_symbols)
        return own_main.run(args, print_findings, make_symbols_folder=not given)
    return _run_volatility(args)


def _out_dir_refused(path):
    """Why the output folder cannot be used, in words, or None when it is empty or does not exist yet.

    One rule for both readers. Volatility never overwrites: into a used folder it writes "name-1", and the
    old file would be read. The own reader never writes over a file either; it also opens each file in a
    mode that refuses one that exists, as a second guard."""
    if not os.path.lexists(path):
        return None
    if not os.path.isdir(path):
        return "%s is not a folder" % path
    if os.listdir(path):
        return "the folder %s is not empty" % path
    return None


def _run_volatility(args):
    """Run Volatility with the reader plugin, then print what it wrote (--reader volatility)."""
    args.vol = DEFAULT_VOL if args.vol is None else args.vol
    args.offline = bool(args.offline)
    vol = shutil.which(args.vol) or (args.vol if os.path.exists(args.vol) else None)
    if vol is None:
        print("could not run: Volatility 3 was not found (%r). Install it, or give its path with --vol." % args.vol,
              file=sys.stderr)
        return 2
    made = not os.path.lexists(args.out_dir)
    os.makedirs(args.out_dir, exist_ok=True)
    target = os.path.join(args.out_dir, FINDINGS_FILE)
    command = volatility_command(vol, args)
    done = subprocess.run(command, capture_output=True, text=True)
    if not os.path.exists(target):
        # One rule for both readers: a run that stops before anything is written leaves nothing behind. Only
        # the folder this run made is removed, and only while it is empty (rmdir refuses one that is not).
        if made:
            try:
                os.rmdir(args.out_dir)
            except OSError:
                pass            # Volatility left something in it: it is kept for the user to look at
        # A plugin that fails to load is hidden by Volatility unless it is asked to be verbose.
        tail = (done.stderr or done.stdout or "").strip().splitlines()[-3:]
        print("could not run: Volatility finished without writing findings (exit %d). %s"
              % (done.returncode, " | ".join(tail) or "Run again with -vv: " + " ".join(command[:1] + ["-vv"] + command[1:])),
              file=sys.stderr)
        return 2
    with open(target, encoding="utf-8") as stream:
        findings = [json.loads(line) for line in stream if line.strip()]
    print_findings(findings)
    print("\nfindings file: %s" % target)
    return report.exit_code(findings)


# ---- tpwaits layouts --------------------------------------------------------------------------------------

def layouts_command(args):
    """List the known layouts. With --check, compare each with a layout file from the lab."""
    known = layouts.load_known()
    theirs = None
    if args.check:
        try:
            theirs = layouts.numbers(read_layout_file(args.check))
        except Refusal as error:
            print("refused: %s" % error, file=sys.stderr)
            return 2
        except (KeyError, TypeError, AttributeError):
            # An object, but not the shape of a layout: layouts.numbers reads its "packet" and "tp_wait" parts.
            print("refused: %s could not be read as a layout file (it does not give the packet's layout)"
                  % args.check, file=sys.stderr)
            return 2
    same_as_any = False
    for item in known:
        identity = item.get("identity") or {}
        mine = layouts.numbers(item)
        print("%s\n  file %s | lab tested: %s | kernel identity: %s | ntdll identity: %s\n  numbers: %s" % (
            item.get("name"), item["file"], bool(item.get("lab_tested")),
            "recorded" if identity.get("kernel") else "not recorded",
            "recorded" if identity.get("ntdll") else "not recorded", json.dumps(mine, sort_keys=True)))
        if theirs is not None:
            same = mine == theirs
            same_as_any = same_as_any or same
            print("  %s: %s" % (args.check, json.dumps(theirs, sort_keys=True)))
            print("  " + ("SAME numbers" if same else "DIFFERENT numbers"))
    return 0 if theirs is None or same_as_any else 1


# ---- tpwaits note -----------------------------------------------------------------------------------------

def note_command(args):
    """Check an AI's list against the findings; print the faults, or the note the script puts together.

    The findings are read as bytes and hashed as they are, so a list made from other findings is refused.
    Nothing here calls an AI: the list is a file the AI already wrote.
    With --comparison, a comparison file of "tpwaits baseline compare" made from these findings is read
    strictly first; the list is checked exactly as without it, and the note gets one part more at its end,
    in the tool's own words (tpwaits/note_compared.py, imported only then).
    Exit 0: accepted and the note written; 1: refused; 2: a file could not be read, or the note not written.
    """
    def same_file(one, other):
        """True when two paths name one file: the same path once resolved, or (both existing) one file."""
        if os.path.realpath(one) == os.path.realpath(other):
            return True
        try:
            return os.path.samefile(one, other)
        except OSError:
            return False

    inputs = [args.findings, args.list] + ([args.comparison] if args.comparison else [])
    if args.out and any(same_file(args.out, path) for path in inputs):
        # Writing the note there would destroy the very file it was made from.
        print("refused: --out %s is one of the files note reads; give another file" % args.out, file=sys.stderr)
        return 2
    try:
        with open(args.findings, "rb") as stream:
            findings_bytes = stream.read()
        with open(args.list, "rb") as stream:
            # One byte past the limit is enough for read_list to refuse a list that is too large.
            listing = note.read_list(stream.read(note.MAX_LIST_BYTES + 1))
        findings = note.read_findings(findings_bytes)
        comparison = None
        if args.comparison:
            from tpwaits import note_compared
            with open(args.comparison, "rb") as stream:
                # One byte past the most a comparison of these findings can be is enough to refuse it.
                data = stream.read(note_compared.most_bytes(findings) + 1)
            comparison = note_compared.read_comparison(data, findings, findings_bytes)
    except (OSError, note.InputError) as error:
        print("refused: %s" % error, file=sys.stderr)
        return 2

    faults = note.check(listing, findings, findings_bytes)
    if faults:
        # One line per fault, each starting with its rule's name, so the AI can fix the list and run again.
        for fault in faults:
            print(fault)
        return 1
    text = note.render(listing, findings) if comparison is None else note_compared.render(listing, findings,
                                                                                          comparison)
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as stream:
                stream.write(text)
        except OSError as error:
            # Not 1: that means "refused", and this list was accepted.
            print("refused: the note could not be written to %s: %s" % (args.out, error), file=sys.stderr)
            return 2
        print("note written to %s" % args.out)
    else:
        print(text, end="")
    return 0


# ---- the command line -------------------------------------------------------------------------------------

BASELINE_PROG = "tpwaits baseline"         # the name tpwaits.baseline's messages give the command


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    # "tpwaits baseline ...": everything after the word is tpwaits.baseline's own, "-h" included, so it is
    # handed on before this parser reads it. The module is imported only here, so "run", "judge", "layouts"
    # and "note" run exactly the code they ran before the command was added.
    if argv[:1] == ["baseline"]:
        from tpwaits import baseline
        return baseline.main(argv[1:], prog=BASELINE_PROG)
    parser = argparse.ArgumentParser(prog="tpwaits", description="Lists armed Windows thread-pool waits and timers "
                                     "from a memory capture. Read-only. Version " + __version__)
    # argparse prints this to standard output and ends with 0, before it asks for a command.
    parser.add_argument("--version", action="version", version="tpwaits " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("run", help="read a memory capture and print findings (the tool's own reader by default)")
    p.add_argument("capture")
    p.add_argument("--reader", choices=READERS, default="own",
                   help="own (the default): the tool's own reader, which needs only Python and the kernel's "
                        "symbol file; volatility: Volatility 3 with the reader plugin")
    p.add_argument("--out-dir", default="tpwaits-out",
                   help="an empty folder, or one that does not exist yet, for the files")
    p.add_argument("--taken", choices=report.CAPTURE_TAKEN, default="not_known",
                   help="how the capture was taken; the tool cannot tell, so the result repeats what you say")
    p.add_argument("--dump-facts", action="store_true",
                   help="also keep the facts file (it holds small pieces of memory from every program)")
    # The own reader's options, then the plugin's. Each defaults to None, so run_command can tell it was given.
    p.add_argument("--symbols", metavar="DIR", default=None,
                   help="own reader: the folder that holds the kernel's symbol file, laid out "
                        "ntkrnlmp.pdb/<GUID><AGE>/ntkrnlmp.pdb (default: %s in your home folder)"
                        % "/".join(own_main.SYMBOLS_HOME))
    p.add_argument("--fetch-symbols", action="store_const", const=True, default=None,
                   help="own reader: " + own_main.FETCH_HELP)
    p.add_argument("--page-policy", choices=sorted(own_main.POLICIES), default=None,
                   help="own reader, for the lab: " + own_main.policy_help())
    p.add_argument("--vol", default=None, help="Volatility reader: the Volatility 3 command (default: vol)")
    p.add_argument("--offline", action="store_const", const=True, default=None,
                   help="Volatility reader: tell Volatility not to fetch symbol files")
    p.set_defaults(func=run_command)

    p = sub.add_parser("judge", help="judge a saved facts file (no Volatility, no capture)")
    p.add_argument("facts")
    p.add_argument("--out", help="write the findings file here")
    p.add_argument("--summary", action="store_true", help="print only the header lines")
    p.add_argument("--quiet", action="store_true", help="print nothing but the file hashes")
    p.add_argument("--lab-edges", help="lab use: also write the edges in the research tool's format")
    p.add_argument("--layout", help="lab use: judge with this layout file instead of confirming one")
    p.add_argument("--lab-format-3", action="store_true", help="lab use: accept a facts file of the research format")
    p.add_argument("--no-known-layouts", action="store_true",
                   help="lab use: ignore the known layouts, so the layout must be worked out from the facts alone")
    p.set_defaults(func=judge_command)

    p = sub.add_parser("layouts", help="list the known layouts")
    p.add_argument("--check", metavar="FILE", help="lab use: compare the known layouts with this layout file")
    p.set_defaults(func=layouts_command)

    p = sub.add_parser("note", help="check an AI's list against the findings and print the reading note")
    p.add_argument("findings", help="the findings file the tool wrote (judge --out)")
    p.add_argument("list", help="the AI's list (JSON; its shape is in agent/GUIDE.md)")
    p.add_argument("--out", help="write the note here instead of to the screen")
    p.add_argument("--comparison", metavar="FILE",
                   help="a comparison file that \"tpwaits baseline compare\" made from these findings: the note "
                        "then ends with what it says of each row the list names, in the tool's own words")
    p.set_defaults(func=note_command)

    # Listed for the help only: main hands "baseline ..." on before parsing (see above).
    sub.add_parser("baseline", add_help=False,
                   help="make, check, show and diff baselines, or compare findings with baselines you name "
                        "(tpwaits baseline -h)")

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except BrokenPipeError:
        # The output was piped into something that stopped reading (head, for one). Not a failure of ours.
        try:
            sys.stdout.close()
        except Exception:
            pass
        return 0


if __name__ == "__main__":
    sys.exit(main())
