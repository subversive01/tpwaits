"""tpwaits/note.py -- the AI layer's script: check the short list an AI wrote, then put the reading note together.

WHY THIS EXISTS
    Decision record D8, part 2 (design/DECISIONS.md). An AI may help a person read the findings, but it must
    never change what the tool says. So the AI does not write the note. It writes a small list: which rows to
    read first, a few plain words of its own on each, and next checks picked by number from a fixed list.
    This module checks that list against fixed rules. Only when every rule holds does it build the note,
    and it builds it itself: every sentence, every count and the word "suspicious" come from the findings,
    by row id, and the AI's words are printed in their own blocks, labelled as the AI's.

THE LIST (one JSON object, exactly these keys)
    findings_sha256   the SHA-256 (lower-case hex) of the findings file the list was made from
    read_first        at most MAX_ROWS objects, each with exactly:
                        row    a row id from the findings
                        why    the AI's own plain text, at most MAX_WHY characters
                        next   at most MAX_NEXT numbers from NEXT_CHECKS
    overall           the AI's own plain text, at most MAX_OVERALL characters

THE RULES (each fault names one of them)
    shape              the list has exactly that shape; its text is plain ASCII, printable, on one line
    hash               the list was made from these very findings
    row_exists         every row is in the findings, and none is listed twice
    suspicious_listed  every suspicious row is listed, before every other row
    signal_rows_listed every row that carries a signal is listed (the first MAX_ROWS of the tool's own
                       order, where there are more than a list can hold), and no row without a signal
                       stands before one of them. Suspicious rows are left to the rule above
    verdict_word       the AI's words hold no word of VERDICT_WORDS, nor a common form of one, no word of
                       the project's words rule (RULE_WORD_FORMS), and no conclusion that a row needs no
                       look (NO_LOOK_PATTERN)
    capture_text       the AI's words hold no name from the capture and no address
    next_check         every next check is on the fixed list, and picked for a row that has what it looks at:
                       check 3 only on a row with the saved-state signal, check 8 only on a row whose own
                       record names something that was not read (_names_something_unread)
    row_facts          a row's "why" does not contradict that row's own record (ROW FACTS below)
    count              a count in the AI's words is one the findings give (COUNTS below)
    overall_facts      no "why" and no "overall" says the rows the list does not name are not armed unless
                       the findings say so, and "overall" names every kind of place the rows with the signal
                       function_in_no_file lie in, or none (OVERALL FACTS below)
    baseline_text      the AI's words do not speak of a baseline, a comparison file or other machines
                       (BASELINE_PATTERN): "tpwaits note --comparison" joins a comparison to the note itself

ROW FACTS (rule row_facts; round 5: the test with a real AI wrote lines about rows it had not read)
    Each row's "why" is read against that row's own record, clause by clause (a clause ends at . ; : ! ?).
    It is a short, closed list of known contradictions:
      (a) agreement: words that say the kernel's record and the program's record agree (AGREEMENT_WORDS, in a
          clause that speaks of records, sides or the kernel, and not said of links, a queue, a position and
          the like: _NOT_THE_RECORDS) on a row whose reason is not one of AGREEING_REASONS; or that they do not
          agree ("disagree", "differ", "do not agree") on a row whose reason is. "verified" said of the row
          (not of a position, a layout, links: _NOT_THE_ROW) on a row whose status is not armed_verified, and
          "not verified" or "unverified" on one whose status is. A denied denial ("do not disagree", "not
          unverified") is the claim itself.
      (b) place: the place words of one kind of region (PLACE_WORDS, after the tool's own sentences for each
          kind) on a row that has no region of that kind. "No file behind it", "in no file", "file-less" are
          private memory's words: for the two other kinds no file name was read, which is not the same as no
          file. Only "no file name" ("memory for which no file name was read") is true of all three kinds with
          no file name, and is refused only where every region the row names lies in a file. A phrase is read
          against the last region named before it in its clause (the function or callback, where the thread
          would go on, the saved state's stack, the saved state or its argument), and against every region
          named together with that one ("its function and its stack", "the function, like the stack"): it is
          refused when it is false of any of them. Where the thread would go on is the function itself on a
          row with no saved state; the argument or the context of such a row is placed by no record, and is
          not read. With no region named, any region the row names will do.
      (c) the saved state: "another file", "a different file", "a file other than" or "the same file" (or
          DLL, module), said of where the saved state would resume, on a row whose record says the opposite.
          The words are about the saved state where the regions they follow include it, or, where their clause
          names no region, where their sentence names the saved state anywhere ("Function and resume point:
          same file"). "would not resume in the same file" says another file. Settled only where the resume
          point and the function both lie in files with a name, and, for a row behind Windows' helper, where
          the callback shown and the function behind it give the same answer. Two paths that differ are taken
          as two files (compared without case, from the row's raw_text where it holds them).
    Doubts and negations are no claims, read only where they are about the claim: in the claim's own stretch
    of its clause (a stretch ends at a comma, a bracket, a dash, or a word like "but", "though", "so"):
    "whether", "if", "unless" anywhere in it; "not", "never", "no", "non", "cannot" or a word ending in
    "n't" among its three words before the claim; "nothing" or "none" anywhere in it; a modal among the three
    words before ("may", "might", "could"; for (a) also "can", "should", "would", "must"); "rather",
    "instead" or "unlike" before a place phrase; and, for (a), "was not checked", "is not known" and the like
    right after the claim word. So in "If you read its line, the two records agree" and in "the two records
    agree, though the layout is unknown" the claim stands. The rule does not read "overall": a sentence about
    the whole result is not about one row (the rule overall_facts reads it, below).

COUNTS (rule count; round 5: an accepted list said "across five programs" where the rows lay in six)
    A number (digits, the words one to twenty, or tens with a unit: "forty two", "forty-two") written directly
    before program(s), process(es), row(s), wait(s) or timer(s), with a space, a hyphen or an underscore
    between, in a "why" or in "overall", must be a count the script works out itself (counts()): of programs,
    the program lines, those that hold a row, a row with a signal, a suspicious row or an armed row, those
    that show the signs of having ended, those not analysed, and those the first line's gaps say could not be
    read at all; of rows, waits and timers, all of them, those with a signal, those the tool calls suspicious,
    the armed ones, those that could not be decided, the rows the first line's gaps say belong to no program
    that was read, a count of rows for each signal the first line counts (signals.by_signal), the rows the
    list names, and, of the rows with a signal, how many have their function in each kind of place (round 6,
    so that the sentence the rule overall_facts asks for can be written with numbers). Such a count is a count
    of rows, not of rows "with a signal" ("40 rows lie in private memory" passes; "40 rows carry a signal"
    takes only the counts named "with a signal", as the counts for each signal do), and it is taken only where
    the place words of its kind (as overall_facts reads them) follow the number in its clause: "40 rows are
    armed" does not take the count of rows in private memory. A count of rows also
    takes a count of waits or timers (they are rows), except where the words after it say the rows carry a
    signal ("two rows carry a signal": only a count of rows with a signal) and where the words before it are
    "the list names" (only the count of the rows the list names). A number
    written just after another ("1 0 programs") is refused as a number in parts. In a row's "why" the number
    one always passes ("this one row"), and so do that row's own program's counts of rows, waits and timers,
    all, with a signal, and armed. A number after "the previous", "the next", "the last", "the first" or "the
    other", or before "rows before", "rows above" and the like, is a place in the list, not a count, and is
    not read. "Ten armed waits" is not read either: a word stands between the number and the noun.

OVERALL FACTS (rule overall_facts; round 6: the test with a real AI had false sentences accepted in "overall")
    Like ROW FACTS, a short, closed list of known contradictions, not a proof. Two parts:
      (a) the other rows: a clause, in "overall" or in any "why", that says the rows the list does not name
          are not armed (OTHER_ROWS_CLAIM: "other rows are not armed", "the remaining rows are idle", "the rest
          are inactive", "no other row is armed", "only the listed rows are armed", "the list names every
          armed row" and the like) is refused unless every row the list does not name has a status that says
          it is not armed (NOT_ARMED_STATUSES). A row that could not be decided is not "not armed". A list
          that names every row may say it. "These are the only armed rows", "there are no other armed rows"
          and "no other armed rows exist" are read as said of every row the list does not name, whatever
          follows them: "... that carry a signal" limits nothing (the strict mend of round 6). The strict mend
          also reads these forms, a number being digits or a number word, and they take no limit either:
          "these (six) (rows) are the only armed rows"; "the (six) listed rows", "the (six) rows listed" or "in
          this list", and "the list", as the subject of "are the only armed rows", "are all (of) the armed rows"
          or "are all that is armed"; "(these (six) (rows) are, they are, this or it is) the only rows that are
          armed" (the subject is read so that a denial before it counts: "I cannot say these are the only rows
          that are armed" passes);
          "only these (six) rows" and "only the (six) listed rows are armed"; "no rows other than these (six) are
          armed"; "nothing else (in the capture, the findings or the file) is armed"; and "there is nothing else
          armed". The test: "Other rows are not armed." was accepted where five rows the list did not name were
          armed.
      (b) the kind of place, in "overall" only: where the rows with the signal function_in_no_file lie in more
          than one kind of place (the kind of the region their function lies in, behind Windows' helper where
          the row shows one, as signals.py reads it), "overall" may use the place words of one of those kinds
          (PLACE_WORDS, with OVERALL_PLACE_WORDS) only together with the place words of every other kind those
          rows lie in. Words true of all kinds name none ("no file name", as in ROW FACTS; "memory for which
          the reader named no file"). The test: in the mixed case 40 such rows lay in private memory, one in
          mapped memory for which no file name was read and one in no memory region the reader listed, and
          three accepted overalls named one kind for all ("a function with no file behind it"). The stricter
          side is taken on purpose: a true sentence about part of the rows ("40 rows lie in private memory")
          is refused too when it names one kind and leaves the others out. Each kind can be named with its
          count (COUNTS). The signal's id written with its underscores is not read as place words: it is one
          name for all three kinds.
    Doubts and negations pass, read as in ROW FACTS: the same stretch of the clause, the same words.

ROWS THE AI DID NOT READ (round 6: in the 70 lists of the test, rows were written about that the agent's own
closing words said it had not read, and the guide's words for that were used in none)
    A "why" that begins with one of UNREAD_WHYS, compared without case and outer spaces, and that ends there or
    goes on after a mark that is no letter or digit (a full stop, a comma, a space and more words), says the AI
    did not read that row's own line. The sentence alone passes every rule, as any text does; what a "why" says
    after it is read by every other rule (the close of round 6: a "why" that went on was not counted at first,
    and the note then hid that the row was not read). When a list holds one or more, the note says how many
    near its top, in the script's own words (UNREAD_SAID). With none it says nothing new: the script cannot
    know what the AI read.

WHAT THIS DOES NOT CHECK
    Whether the AI's words are wise, or true. The script checks rows, hashes and listed words, not meaning.
    VERDICT_PATTERN, NO_LOOK_PATTERN and BASELINE_PATTERN are a list of known wordings, not a proof that
    the AI's words hold no verdict: a verdict, a no-look conclusion or a word on a baseline put in other
    words than the listed ones passes. The words are read in each text, and in texts read together (a phrase
    split between one text and the next is caught; one split in other ways is not).
    A name from the capture is caught when the AI copies it whole (four characters or more), a file or
    program name without its extension, or four words in a row of a longer name. A name the AI shortens
    further, or says in other words, is not caught.
    The rules row_facts and count are a list of known contradictions, not a proof that the AI's words are
    true: a false sentence in other words than the listed ones passes ("the two records match"), and so does
    a count with a word between the number and the noun. They read each text alone: a claim split between
    two texts ("... across six" and "programs ...") is not read. A line that says nothing of its row's own
    record ("read its sentence"), or that is true of every row of a findings file, passes on every row: a list
    written without reading the rows can still be accepted when its words are vague enough.
    Where a true sentence and a false one cannot be told apart by a closed pattern, the stricter side is
    taken: "mapped memory" is refused on a row in a file, though a file is mapped too; a "why" that says
    "private memory" of a region it does not name in the same clause is read against the row's function; a
    place phrase in a sentence about no row ("a function in a file would ...") is read as said of this row;
    and words after a place phrase that take it back ("no file behind it that the reader could name") are
    not read.
    The rule overall_facts reads only its listed wordings. Part (a) is a net of known wordings, never a full
    check: English has more ways to say that the rows a list leaves out are not armed than any list holds. What a
    reader goes by is the note's own count: under "## Overall", above the AI's words, the note states how many
    rows the list does not name, by status, and the kinds of place of the rows with the signal function_in_no_file
    (LABEL_COUNTED), from the findings alone. These still pass: other words for the rows the list does not name or
    for "not armed" ("apart from the list, all is at rest", "any row I did not list is not armed", "rows with no
    signal are idle", "other rows, as the tool shows, are not armed"); a claim about some of them ("other rows of
    this program are not armed": words after the rows other than "in the findings" are not read); and one kind of
    place said in words of no kind ("a region the reader could not tie to a file", "an unlisted place", "heap
    memory", "anonymous memory", "memory no file maps"). A word of denial among the three words before a claim
    is read as a denial even where it affirms: "No doubt these are the only armed rows." and "No doubt these
    are the only rows that are armed." pass (found by two verifiers of the round's last mend and left as a
    known hole of the net; a test pins it, so that a change to it shows). The stricter side is taken here too,
    and these true
    sentences are refused: "the only armed rows" or "no other armed rows" limited to the rows with a signal
    ("these are the only armed rows with a signal", "... that carry function_in_no_file", where the list names
    every row with a signal and leaves out an armed row without one: write "the list names every row with a
    signal" instead); a negation more than three words before its claim ("not every function lies in private
    memory", "not all functions lie in private memory", "the functions do not all lie in private memory"); a
    sentence that names some kinds and denies another ("the functions are not in private memory alone: some lie in
    mapped memory or in no listed region"); a limit of "the only armed rows" or "no other armed rows" in any other
    words ("these are the only armed rows whose function lies in no file", where that is so); a limit of the
    other forms the strict mend added, which take no limit either ("there is nothing else armed in this program"
    and "these two are the only ones that are armed in their program" are refused like the others where the
    findings do not bear them out); and a "why" or an "overall" that says in one of the listed forms that the
    other rows of its own program are not armed, which is read against every row the list does not name (the
    guide asks a "why" to speak of its own row only). A fault line of part (b) names as left out every kind
    whose place words the overall does not use, even where it tried other words for it. The signal's id
    function_in_no_file says "no file" for every kind of place, which invites the false summary: renaming it would
    change the findings format, which round 6 does not do. The id said in words of all the rows ("42 rows carry
    the signal for a function in no file", "the function lies in no file") passes part (b) where the overall
    names every kind beside it, though "no file" is true of private memory only. In the test with a real AI on
    the round's strict rule, before its last mend, four of the five accepted lists of the mixed case said so.
    No rule reads it: the guide
    asks the agent to write the id itself, and the note's own count states the kinds right above.
    The script cannot know which rows the AI read. A list whose every "why" is about its own row is not shown
    to have been read; only a "why" that begins with the sentence for a row not read is counted. One that says
    so in other words, or with anything before the sentence ("didn't", "this row's own line", the sentence in
    quotes), is read as any other "why" and is not counted. The guide asks for the sentence and nothing else;
    a "why" that goes on after it is counted all the same, and what it goes on to say is read by the other
    rules only, so a row claim there in words the rules do not list passes.

It only reads findings; it never changes them. Standard library only.
"""
import codecs
import hashlib
import json
import re
from collections import Counter
from typing import NamedTuple

from . import report

# ---- what the script reads -------------------------------------------------------------------------------

# The findings formats this script was written against (report.SCHEMA). A new format must be read and
# added here by hand: a check that enforces rules must not guess at a shape it has never seen.
SCHEMAS_READ = (6,)
# The one program statement that means "nothing here". Every other one means absence is not established.
NOTHING_HERE = "none_found_coverage_complete"
# Said when the file given as the findings is a facts file: its lines have a "kind" and no "record". "tpwaits baseline
# make" and "baseline compare" print it too, so it does not say which command to give the findings to (the last
# mend of round 6: it said "give note").
FACTS_GIVEN = ("this is a facts file, not a findings file. Judge it first (python3 -m tpwaits judge FACTS --out "
               "findings.jsonl) and give the findings file it writes")

# ---- the list --------------------------------------------------------------------------------------------

LIST_KEYS = ("findings_sha256", "read_first", "overall")
ENTRY_KEYS = ("row", "why", "next")
MAX_ROWS = 50               # rows the list may name
MAX_WHY = 400               # characters in one "why"
MAX_OVERALL = 600           # characters in "overall"
MAX_NEXT = 4                # next checks on one row
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
# The largest list file read, in bytes. A list within every limit above is far smaller: 50 rows of 400
# characters and 600 more, even with every character written as a six-byte JSON escape, is about 150 KiB.
# Anything larger is refused before it is parsed, so a huge file cannot fill the memory.
MAX_LIST_BYTES = 256 * 1024
# The most levels a JSON value in a file note reads may nest: the list, a findings line, a comparison line.
# The deepest the tool writes is 5 (a findings first line: header, layout, numbers, refs, one pair); a list
# that keeps the shape rule nests 4 (list, read_first, one row, next); a comparison line 3. 16 leaves room
# and stays far below the about 1,000 levels at which the decoder of Python 3.9 to 3.12 stops, while 3.13 and
# later read 10,000: the depth is counted on the text first, so every Python gives the same one line.
MAX_DEPTH = 16

# ---- the rules -------------------------------------------------------------------------------------------

RULE_SHAPE = "shape"
RULE_HASH = "hash"
RULE_ROW_EXISTS = "row_exists"
RULE_SUSPICIOUS_LISTED = "suspicious_listed"
RULE_SIGNAL_ROWS_LISTED = "signal_rows_listed"
RULE_VERDICT_WORD = "verdict_word"
RULE_CAPTURE_TEXT = "capture_text"
RULE_NEXT_CHECK = "next_check"
RULE_ROW_FACTS = "row_facts"
RULE_COUNT = "count"
RULE_OVERALL_FACTS = "overall_facts"
RULE_BASELINE_TEXT = "baseline_text"
RULES = (RULE_SHAPE, RULE_HASH, RULE_ROW_EXISTS, RULE_SUSPICIOUS_LISTED, RULE_SIGNAL_ROWS_LISTED,
         RULE_VERDICT_WORD, RULE_CAPTURE_TEXT, RULE_NEXT_CHECK, RULE_ROW_FACTS, RULE_COUNT, RULE_OVERALL_FACTS,
         RULE_BASELINE_TEXT)

# Words that would turn a fact into a verdict. "suspicious" is on the list because it is the tool's own word
# for a row with the named match (tpwaits/matches.py): only the script prints it, and only from the findings.
VERDICT_WORDS = ("clean", "safe", "harmless", "benign", "innocent", "legitimate", "trusted", "malicious", "malware",
                 "hostile", "compromised", "infected", "implant", "attack", "attacker", "suspicious")
# A listed word is also refused in its common forms, or a verdict could pass as "unsafe" or "attacks".
# A word that ends in "ed" is also caught from its root ("infected": "infect", "infection"; "compromised":
# "compromise", "compromising"), and a word that ends in "e" also without it, as before "ing"
# ("legitimize": "legitimizing"). Only one ending is matched, so the two-ending forms in common use are
# written as one ("fully", "fulness", "ingly": "trustingly"). The related words are ones the endings do not reach.
VERDICT_PREFIXES = ("un", "non", "in", "il", "mis")
VERDICT_ENDINGS = ("s", "es", "d", "ed", "r", "er", "ers", "st", "est", "ing", "ion", "ions", "ly", "ness", "ity",
                   "ful", "fully", "fulness", "ingly")
# "trustee" is "trust" with an ending these do not reach; its plural is caught by them already.
VERDICT_RELATED = ("suspect", "suspicion", "innocence", "legitimacy", "hostility", "hostilities", "safety",
                   "trustworthy", "trustworthiness", "trustworthily", "mistrustful", "distrust", "cleanliness",
                   "legit", "legitimize", "infectious", "trustee")


def _verdict_stems():
    """Every word VERDICT_PATTERN starts from: the listed words, their roots, and the related words."""
    stems = list(VERDICT_WORDS) + list(VERDICT_RELATED)
    stems += [stem for word in VERDICT_WORDS if word.endswith("ed") for stem in (word[:-2], word[:-1])]
    stems += [stem[:-1] for stem in stems if stem.endswith("e")]
    return sorted(set(stems), key=len, reverse=True)


# A word is a run of letters only: a digit or an underscore ends it, so "malicious_" is still "malicious".
# A longer word that only starts with a listed one ("safeguard", "cleanup") is not matched.
_VERDICT_WORD = r"(?<![a-z])(?:%s)?(?:%s)(?:%s)?(?![a-z])" % (
    "|".join(VERDICT_PREFIXES), "|".join(_verdict_stems()), "|".join(VERDICT_ENDINGS))
# A conclusion that a row needs no look is a verdict in other words. The checker of 2026-12-01 had lists
# accepted on all eleven kept cases that said "it needs no further look". These are its common phrasings; a
# paraphrase in other words still passes (see WHAT THIS DOES NOT CHECK). "known good" is here too.
_GAP = r"[\s_-]+"                       # what may stand between two words of a phrase
_GAP_OR_NONE = r"[\s_-]*"               # the same, where the two may also be written as one word
_LOOKING = r"(?:looks?|looking|reviews?|reviewing|actions?|attention|checks?|checking|follow%sup|investigation|" \
           r"analysis|reading)" % _GAP
# Said just before "rule out" or "ignore", these words turn it into the careful opposite of a conclusion
# ("does not rule out", "cannot rule it out", "do not ignore"). "cannot" ends in "not ". Each text is also read
# on its own, so a "not" that ends the text before does not guard: "It isn't" then "ignorable." is refused.
_NOT_BEFORE = r"(?<!not )(?<!never )(?<!n't )"
# Where a clause starts: at the start of a text; after a mark that ends a sentence or a clause (. ; : ! ? or a
# comma) or opens a bracket, with any run of spaces or line breaks between; after a dash; at each of these, also
# after a word that joins a clause to the one before ("Typical, hence no action.", "Typical. Also no action.");
# and after "so", "hence", "thus", "therefore", "ergo" or "accordingly" anywhere ("It is typical so no action.").
# "then", "also" and "and" alone join only after a mark: "it fired and then no action" can be a fact. "no
# action" is a conclusion at a clause start ("Typical, no action."), and a fact about the wait inside a clause
# ("The wait shows no action."). Unlike the other phrases, a match starts with the mark, the word or the dash
# (a look behind cannot span a run of spaces in Python); a fault quotes the words without them (_words_only).
_JOINING_WORD = r"(?:(?:and\s+)?(?:so|hence|thus|therefore|ergo|accordingly|then|also)\s+|and\s+)?"
_CLAUSE_START = (r"(?:(?:(?<![\s\S])\s*|[.;:!?,(\[]\s*|\s*(?:-+|[\u2012-\u2015])\s*)" + _JOINING_WORD
                 + r"|(?<![a-z])(?:so|hence|thus|therefore|ergo|accordingly)\s+)")
_CLAUSE_START_AT_FRONT = re.compile(r"\A[\s.;:!?,(\[\-\u2012-\u2015]*" + _JOINING_WORD, re.IGNORECASE)
_DOES_NOT = r"(?:(?:does|do|did){g}not|doesn't|don't|didn't)"
_NO_LOOK_PHRASES = "|".join((
    r"needs?{g}no{g}(?:(?:further|more|other){g})?{looking}",
    r"requires?{g}no{g}(?:(?:further|more|other){g})?{looking}",
    r"(?:no|without){g}(?:further|more){g}{looking}",
    r"no{g}{looking}{g}(?:(?:is|are){g})?(?:needed|required|necessary)",
    _DOES_NOT + r"{g}need{g}(?:(?:a|an|any){g})?(?:(?:further|more|other){g})?{looking}",
    _DOES_NOT + r"{g}need{g}to{g}(?:look|check|read|review|investigate|worry)",
    # "need not be read in this order." says the order is free, not that a row needs no reading: only when the
    # sentence ends right after "order" (at most "of rank" or "given" between). "in any order" is not freed.
    r"(?:need{g}not|needn't){g}be{g}(?:looked{g}at|read|checked|reviewed|investigated)"
    r"(?!{g}in{g}(?:this|that|the|an|its|their){g}order(?:{g}of{g}rank|{g}given)?\s*(?:[.!?]|$))",
    r"no{g}need{g}to{g}(?:look|check|read|review|investigate|worry)",
    r"no{g}need{g}(?:for|of){g}(?:(?:a|an|any){g})?(?:(?:further|more){g})?{looking}",
    r"(?:can|could|may|might|should){g}(?:safely{g})?be{g}(?:ignored|skipped|dismissed|disregarded|discounted)",
    r"(?:can|could|may|might|should){g}be{g}relied{g}(?:up)?on",
    _NOT_BEFORE + r"ignore{g}(?:this|that|these|those|it|them|the{g}rows?)",
    r"nothing{g}to{g}(?:worry{g}about|see)",
    r"nothing{g}(?:more|else|further){g}to{g}(?:see|look{g}at|check|read|review)",
    r"(?:needs?|requires?){g}nothing{g}(?:more|else|further)",
    r"nothing{g}(?:more|else|further){g}(?:is{g})?(?:needed|required|necessary)",
    r"{looking}{g}(?:(?:is|are){g}unnecessary|(?:(?:is|are){g})?not{g}(?:needed|required|necessary))",
    r"(?:not{g}|un)necessary{g}to{g}(?:look|check|read|review|investigate)",
    r"no{g}reason{g}to{g}(?:look|check|read|review|investigate)",
    _NOT_BEFORE + r"ignorable",
    r"take{g}no{g}(?:(?:further|more){g})?actions?",
    r"no{g}(?:cause{g}(?:for|of){g})?concerns?",
    r"not{g}a{g}concern",
    r"false{g}positives?",
    r"not{g}worth{g}(?:a{g}look|looking|reading|checking|investigating|pursuing|a{g}check|"
    r"(?:your|the){g}(?:time|attention)|spending{g}time(?:{g}on)?)",
    _NOT_BEFORE + r"rul(?:e|es|ed|ing){g}(?:it{g}|them{g}|this{g}|that{g})?out",
    r"known{g}good",
    # Round 5, F5 of the test with a real AI: "the tool names no row of concern", "lists no rows of interest".
    # "no row of its own pair of facts" stays free: only concern, interest or note may follow "of".
    r"no{g}(?:(?:rows?|findings?|items?|entries|programs?|waits?|timers?){g})?of{g}"
    r"(?:(?:its{g}own|any|particular|real|special|great|much){g})?(?:concern|interest|note)",
    r"nothing{g}(?:(?:else|more){g})?(?:of{g}(?:(?:any|particular|real|special|great|much){g})?"
    r"(?:concern|interest|note)|notable|noteworthy|interesting|remarkable|(?:that{g})?(?:stands?|stood){g}out)",
    r"no{g}rows?{g}(?:that{g})?(?:stands?|stood){g}out",
    # The mender of round 5: the plain variants both reviewers found accepted. "is/are" between the noun and
    # "of"; "none of the rows"; up to three words between "nothing" and "stands out" ("nothing here stands out");
    # "worth noting" after "nothing"; "no notable rows"; "no row raises concern".
    r"no{g}(?:rows?|findings?|items?|entries|programs?|waits?|timers?){g}(?:is|are|was|were){g}of{g}"
    r"(?:(?:any|particular|real|special|great|much){g})?(?:concern|interest|note)",
    r"none{g}of{g}(?:(?:the|these|those|its|their){g})?(?:rows?|findings?|items?|entries|programs?|waits?|timers?)"
    r"{g}(?:(?:is|are|was|were){g}(?:of{g}(?:(?:any|particular|real|special|great|much){g})?(?:concern|interest|"
    r"note)|notable|noteworthy|remarkable|interesting)|(?:stands?|stood){g}out)",
    r"nothing(?:{g}[a-z]+){{0,3}}?{g}(?:stands?|stood|jumps?|jumped){g}out",
    r"nothing{g}(?:(?:really|particularly|especially|very|much){g})(?:notable|noteworthy|interesting|remarkable)",
    r"nothing{g}(?:(?:is|that{g}is|here{g}is|here){g})?worth{g}not(?:ing|e)",
    r"of{g}(?:little|no){g}(?:interest|concern|note)",
    r"no{g}(?:notable|noteworthy|remarkable|interesting){g}(?:rows?|findings?|items?|entries|programs?|waits?|"
    r"timers?)",
    r"no{g}(?:rows?|findings?|items?|entries|programs?|waits?|timers?){g}(?:raises?|raised|gives?|causes?){g}"
    r"(?:(?:any|a){g})?concerns?",
))
# "no action" as a clause of its own ("Typical, no action.", "No action here."), not "no action set" inside a
# clause nor a fact about the wait ("The wait shows no action."). "take no action" anywhere (above). The clause
# ends at a mark, a comma, a closing bracket, a dash or the end of the text ("Typical, no action, next row."); a
# hyphen ends it only with a space before it or as "--", so "no action-related" stays one word.
_NO_ACTION_CLAUSE = (_CLAUSE_START + r"no{g}(?:(?:further|more){g})?(?:actions?|follow[\s_-]*ups?)"
                     r"(?:{g}(?:here|now|for{g}now|at{g}this{g}(?:time|point)|taken))?"
                     r"(?=\s*(?:[.;:!?,)\]\u2012-\u2015]|--|$)|\s+-)")
# The phrases start at a word (no letter before them); the "no action" clause starts at its mark (see above).
NO_LOOK_PATTERN = re.compile((r"(?:(?<![a-z])(?:" + _NO_LOOK_PHRASES + r")|" + _NO_ACTION_CLAUSE + r")(?![a-z])")
                             .format(g=_GAP, looking=_LOOKING), re.IGNORECASE)
# The words the project's own words rule keeps out of everything the tool writes, beyond VERDICT_WORDS. The
# note prints the AI's words, so they are refused there too. Only the forms in RULE_WORD_FORMS are matched:
# the roots are too common for the endings above ("fine" without its "e" and with "d" is "find").
RULE_WORDS = ("normal", "usual", "expected", "good", "fine", "ok", "approved", "whitelist", "allowlist")
RULE_WORD_FORMS = ("normal", "normally", "normality", "abnormal", "abnormally", "usual", "usually", "unusual",
                   "unusually", "expected", "expectedly", "unexpected", "unexpectedly", "good", "fine", "ok", "okay",
                   "approved", "unapproved", "whitelist", "whitelists", "whitelisted", "whitelisting", "allowlist",
                   "allowlists", "allowlisted", "allowlisting")
_RULE_WORD = r"(?<![a-z])(?:%s)(?![a-z])" % "|".join(sorted(RULE_WORD_FORMS, key=len, reverse=True))
# The pattern the verdict_word rule refuses: a listed word in any of its forms, a word of the words rule, or a
# no-look conclusion. tpwaits/baseline.py's tests hold every message of that module against it too.
VERDICT_PATTERN = re.compile(_VERDICT_WORD + "|" + _RULE_WORD + "|" + NO_LOOK_PATTERN.pattern, re.IGNORECASE)

# Words about a baseline, a comparison file, or what was seen on other machines. The AI never reads a
# comparison or a baseline file and never writes about them: "tpwaits note --comparison" adds each row's
# answer to the note in the tool's own words. Plain "compare" and "comparison" stay free: the guide's next
# check 7 asks for a second capture to compare with.
BASELINE_PATTERN = re.compile(r"(?<![a-z])(?:" + "|".join((
    r"base{o}lines?|base{o}lined|base{o}lining",
    r"comparison{o}files?|comparison\.jsonl|compared\.jsonl",
    r"reference{g}(?:machines?|sets?|images?|captures?|systems?|hosts?|computers?|builds?|data)",
    r"gold(?:en)?{g}(?:images?|machines?|builds?|sets?|systems?)",
    r"other{g}(?:machines?|computers?|pcs|hosts?|systems?|devices?|endpoints?)",
    r"fleets?",
    r"comparison{g}sets?",
)).format(g=_GAP, o=_GAP_OR_NONE) + r")(?![a-z])", re.IGNORECASE)

MIN_NAME = 4                # shorter names are too common to tell from ordinary words
# Four words in a row of a longer capture name are refused: enough to catch a copied clause of a name that
# reads like a note, few enough false refusals among ordinary words (three would refuse "note to the").
PHRASE_WORDS = 4
WORD = re.compile(r"[a-z0-9]+")
# An address: 0x and hex digits, or a run of eight or more hex digits that holds a digit (so "deadbeef",
# a word, passes, and "7ff800003010" does not). Only hex characters may border the run, so the "x" of a
# split "0 x7ff800003010" does not hide it.
ADDRESS = re.compile(r"0x[0-9a-f]+|(?<![0-9a-f])(?=[0-9a-f]*[0-9])[0-9a-f]{8,}(?![0-9a-f])", re.IGNORECASE)
# Where the findings keep names that came out of the capture. "name" holds program and object names (and
# the nearest named function), "function" and "function_also" function names, "file" file paths.
NAME_KEYS = ("name", "function", "function_also")
FILE_KEYS = ("file",)
# A shortened capture name is shown no longer than this inside a fault line.
SHOWN_IN_A_FAULT = 60

# The fixed next checks. The AI picks them by number; the note prints the words.
NEXT_CHECKS = {
    1: "List the memory regions of this program and look at the one the function lies in: its size, its "
       "protection, and whether a file is behind it.",
    2: "Check whether the region the function lies in starts with a program-file header, and compare it with "
       "the file on disk if there is one.",
    3: "Look at where the saved state would resume and at the memory its first arguments point at.",
    4: "Look at the other timers and waits of the same program together: when each is due and in which order "
       "they would run.",
    5: "Find out what the program is: its file on disk, who made it, when it started and what started it.",
    6: "Look at the threads of the program and what each one is waiting for.",
    7: "Take the same reading from a second capture of the machine, if one can be had, and compare.",
    8: "Read the part of the capture this row says was not read, if another tool can.",
}

# ---- the note's fixed words ------------------------------------------------------------------------------

TITLE = "Reading note on a tpwaits findings file"
HEADING_ROWS = "## Rows to read first"
HEADING_NOT_NAMED = "## Rows with a signal that the list does not name"
HEADING_OVERALL = "## Overall"
HEADING_CLOSING = "## What this note is"
# For evidence "confirmed_on_this_capture", the layout's source is the NAME of a known layout whose numbers
# this capture's equal, from whatever build. Bare, it read as if the capture were that Windows; so the note
# says whose name it is, as the screen does. Other evidence keeps the plain form "evidence (source)".
LAYOUT_KNOWN = 'with the numbers of the known layout "%s"'
LAYOUT_GIVEN = 'with the layout given ("%s")'      # evidence "given": a layout file handed over (lab use)
# The capture's own Windows build, as the findings' first line gives it.
CAPTURE_BUILD = "The capture's Windows build, as the findings' first line gives it: %s, %s."
BUILD_NUMBER, NO_BUILD_NUMBER = "nt_build_number %d", "no nt_build_number that is a whole number"
BUILD_LAB, NO_BUILD_LAB = "nt_build_lab %s", "no nt_build_lab"
MAX_BUILD_LAB = 300                     # the longest nt_build_lab the note prints
# Said once above the listed rows: the script holds the AI to the first two parts of the order, no more.
ORDER_CHOSEN = ("The rows below are in the order of the AI's list. The script requires the suspicious rows first "
                "and every row with a signal before any row without one; beyond that, the order is the AI's choice, "
                "not the tool's. The tool's own order is the first line's read_first_order.")
LABEL_SENTENCE = "The tool's sentence, as the findings hold it:"
LABEL_WHY = "The AI's words on this row (its own, not the tool's; the script does not check their meaning):"
LABEL_OVERALL = "The AI's overall words (its own, not the tool's; the script does not check their meaning):"
# The strict mend of round 6. A wording check cannot catch every false sentence about the rows a list leaves out:
# "these six are the only armed rows" passed in many forms, and English has more. So the note does not rest on
# the rule overall_facts alone: under "## Overall", above the AI's words, it states what the script itself counts
# in the findings, and the reader gets the tool's own count beside the AI's words. The AI cannot change these
# lines, and no rule reads them. The statuses are counted as the rule overall_facts counts them (ARMED_STATUSES,
# NOT_ARMED_STATUSES, "unknown"), and the kinds of place as its part (b) does (_function_kind, _kind_words).
LABEL_COUNTED = "What the script itself counts in the findings (not the AI's words):"
COUNTED_ROWS = "- Rows in the findings: %d. Named in this list: %d. Not named: %d%s."
COUNTED_NOT_NAMED = " (armed %d, not armed %d, could not be decided %d%s)"      # only when some row is not named
COUNTED_STATUS_NOT_KNOWN = ", of a status this script does not know %d"           # only when there is one
# Only when at least one row carries the signal function_in_no_file: how many, and in which kinds of place.
COUNTED_NO_FILE = "- Rows with the signal %s: %d (%s)."
COUNTED_IN_KIND = "%d in %s"
COUNTED_NO_KIND = "%d where the findings name no kind of place"                   # only when there is one
LABEL_NEXT = "Next checks:"
NO_NEXT = "Next checks: none picked."
NOTHING_UNREAD = "Not read: nothing was reported unread for the capture as a whole."
# Programs set aside for the three signs of having ended (design/OWN-READER.md, rules A109 and A117). The
# capture's handle count is complete without them and no gap of the whole capture names them, so the line
# above says nothing of them. They were not examined, and whoever reads the note must be told.
# With such programs and no gap of the whole capture, the "Not read" line must not say "nothing was reported
# unread": a person who reads only that line would take it for "everything was read" (the reviewers of rule
# A117). It says what is so, and sends the reader to the next line.
NO_GAP_BUT_NOT_EXAMINED = ("Not read: no gap of the capture as a whole was reported. Programs that were not "
                           "examined are on the next line.")
NOT_EXAMINED = ("Not examined: %d programs show the signs of having ended (a null handle-table pointer, an exit "
                "time set, no threads left). The tool read no handle table of theirs; each one's line in the "
                "findings says not_analysed.")
NOT_EXAMINED_ONE = ("Not examined: 1 program shows the signs of having ended (a null handle-table pointer, an exit "
                    "time set, no threads left). The tool read no handle table of it; its line in the findings "
                    "says not_analysed.")
# Round 6 (ROWS THE AI DID NOT READ above): the guide's words for a row whose own line the AI did not read, and
# the older words of round 5. The first is the one the guide gives now.
UNREAD_WHYS = ("I did not read this row's line", "I could not read this row's line")
# Said near the top of the note when the list holds one or more of them. Only the AI can say what it read, so
# the note says it as the AI's statement.
UNREAD_SAID = "The AI says it did not read the own line of %d of the %d rows it lists."
UNREAD_SAID_ONE = "The AI says it did not read the own line of the one row it lists."
NONE_LISTED = "The list names no row."
ALL_NAMED = "None: the list names every row that carries a signal."
NOT_NAMED_COUNT = "%d of %d rows with a signal are not named in this list."
SUSPICIOUS_MARK = "SUSPICIOUS"
CLOSING = (
    "The findings file is the record. This note is reading help, put together by a script from that file.",
    "A row with a signal can be honest, and a hostile row can carry none.",
    "No suspicious row and no signal does not mean clean.",
    "Where a program's statement in the findings is anything but the one that means \"nothing here\" (%s), "
    "absence is not established." % json.dumps(report.STATEMENTS[NOTHING_HERE]),
)


class InputError(ValueError):
    """A file is not in the shape this script reads. The message says what is wrong, in one line."""


class _RepeatedKey(ValueError):
    """A JSON object gives one key twice. Raised while parsing; the readers turn it into an InputError."""

    def __init__(self, key):
        super().__init__(key)
        self.key = key


class Fault(NamedTuple):
    """One broken rule: the rule's name and a plain message saying what to fix."""
    rule: str
    message: str

    def __str__(self):
        return "%s: %s" % (self.rule, self.message)


# ---- reading the findings --------------------------------------------------------------------------------

def _printable_line(value):
    """True for text that holds no control or formatting character, so it stays one line as it reads."""
    return isinstance(value, str) and value.isprintable()


def _need(condition, message):
    """Raise InputError with `message` unless `condition` holds: one line per check of the findings."""
    if not condition:
        raise InputError(message)


def _object_from_pairs(pairs):
    """Build one JSON object, refusing a key given twice.

    Plain json.loads keeps the last of two equal keys without a word, so a person who opens the file could
    read one value while the script checks another.
    """
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise _RepeatedKey(key)
        seen.add(key)
    return dict(pairs)


class _TooDeep(ValueError):
    """A JSON text nests deeper than the bound it was read with. The readers turn it into an InputError."""


# A JSON string, its escapes included: the brackets inside one are text, not lists or objects. A string that is
# never closed runs to the end of the text, a lone backslash at the end included, so that every quote starts a
# match that succeeds: a match that could fail would be tried again from each later quote, each time to the end,
# and the count would take time that grows with the square of the text. The brackets after such a string are
# then not counted, and json.loads says the text is not JSON.
_JSON_STRING = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*(?:"|\\?\Z)', re.DOTALL)
_NOT_A_BRACKET = re.compile(r"[^\[\]{}]+")


def _nested_deeper_than(text, limit):
    """True when the lists and objects of a JSON text nest more than `limit` levels. Counted on the text,
    before it is decoded, so the answer is the same on every Python and for text that is not whole JSON."""
    if text.count("[") + text.count("{") <= limit:
        return False                    # too few brackets to nest that deep: most lines stop here
    depth = 0
    for bracket in _NOT_A_BRACKET.sub("", _JSON_STRING.sub("", text)):
        depth += 1 if bracket in "[{" else -1
        if depth > limit:
            return True
    return False


def _parse_json(text, max_depth=None):
    """json.loads, strictly. A key given twice raises _RepeatedKey; a text that nests more than `max_depth`
    levels, when one is given, raises _TooDeep; any other text that is not JSON, including JSON nested too
    deep for Python to read (a RecursionError, not a ValueError), raises ValueError."""
    if max_depth is not None and _nested_deeper_than(text, max_depth):
        raise _TooDeep()
    try:
        return json.loads(text, object_pairs_hook=_object_from_pairs)
    except RecursionError:
        raise ValueError("JSON nested too deep to read")


def read_findings(data, for_a_list=True):
    """Parse the bytes of a findings file. Returns the records; raises InputError for anything else.

    Strict on purpose: the note is put together from these records, so every field the script prints or
    relies on is checked here, once, at the boundary. Counts in the first line must agree with the rows.

    for_a_list  True (the default) for a caller that checks an AI's list against the findings: findings
                that hold more than MAX_ROWS suspicious rows are then refused, since a list must name every
                suspicious row and may name at most MAX_ROWS rows. False for a caller with no list (the
                baselines, and the lab's scripts that read findings): every other check is made all the same.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("the findings file is not UTF-8 text")
    records = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = _parse_json(line, MAX_DEPTH)
        except _RepeatedKey as error:
            raise InputError("line %d of the findings file gives the key %s twice" % (number, json.dumps(error.key)))
        except _TooDeep:
            raise InputError("line %d of the findings file is nested too deeply (more than %d levels)"
                             % (number, MAX_DEPTH))
        except ValueError:
            raise InputError("line %d of the findings file is not JSON" % number)
        # A facts file's lines have a "kind" and no "record": say so, and what note takes instead.
        _need(not (isinstance(record, dict) and "record" not in record and "kind" in record), FACTS_GIVEN)
        _need(isinstance(record, dict) and isinstance(record.get("record"), str),
              "line %d of the findings file is not a findings record" % number)
        records.append(record)
    _check_findings(records, for_a_list)
    return records


def _check_findings(records, for_a_list=True):
    """Raise InputError unless the records are findings in the shape this script reads. for_a_list: see
    read_findings."""
    _need(isinstance(records, list) and records and isinstance(records[0], dict)
          and records[0].get("record") == "header",
          "the findings do not start with their first line (record \"header\"); give the file the tool wrote "
          "with judge --out")
    _check_header(records[0])
    _check_rows(records, for_a_list)


def _check_header(header):
    """The first line's fields that the note prints or relies on."""
    _need(header.get("schema") in SCHEMAS_READ, "the findings are format %r; this script reads format %s. Judge the "
          "facts again with this version of the tool" % (header.get("schema"), ", ".join(map(str, SCHEMAS_READ))))
    layout = header.get("layout")
    callback = layout.get("callback") if isinstance(layout, dict) else None
    _need(isinstance(callback, dict), "the first line has no layout or callback position")
    for name, value in (("tool", header.get("tool")), ("capture_taken", header.get("capture_taken")),
                        ("layout evidence", layout.get("evidence"))):
        _need(_printable_line(value), "the first line's %s is missing or not one line of text" % name)
    for name, value in (("layout source", layout.get("source")), ("callback position", callback.get("position"))):
        _need(value is None or _printable_line(value), "the first line's %s is not one line of text" % name)
    build = header.get("build")
    _need(build is None or isinstance(build, dict), "the first line's build is not an object")
    lab = (build or {}).get("nt_build_lab")
    _need(lab is None or _printable_line(lab), "the first line's nt_build_lab is not one line of text")
    gaps = header.get("capture_gaps")
    _need(isinstance(gaps, list) and all(_printable_line(gap) for gap in gaps),
          "the first line's capture_gaps is not a list of one-line texts")
    order = header.get("read_first_order")
    _need(isinstance(order, list) and all(isinstance(row_id, str) for row_id in order),
          "the first line's read_first_order is not a list of row ids")
    for part in ("signals", "suspicious"):
        _need(isinstance(header.get(part), dict) and type(header[part].get("count")) is int,
              "the first line has no count of %s" % part)


def _check_rows(records, for_a_list=True):
    """Every row's id, sentence and lists, and the first line's counts and order against the rows. With
    for_a_list, also no more suspicious rows than a list may name."""
    seen = set()
    for record in records[1:]:
        _need(isinstance(record, dict), "a record of the findings is not a JSON object")
        if record.get("record") == "process":
            _need(_printable_line(record.get("statement")), "a program's line has no statement")
            continue
        _need(record.get("record") == "finding", "the findings hold a record of kind %r where a program or a row "
                                                 "belongs" % record.get("record"))
        row_id = record.get("id")
        _need(_printable_line(row_id) and row_id, "a row has no id")
        # The note prints ids between backticks; one inside an id could end that mark early.
        _need("`" not in row_id, "the row id %s holds a backtick, which the tool never writes" % row_id)
        _need(row_id not in seen, "the row id %s is in the findings twice" % row_id)
        seen.add(row_id)
        _need(_printable_line(record.get("sentence")), "row %s has no sentence, or one on more than one line" % row_id)
        for part in ("signals", "suspicious"):
            _need(isinstance(record.get(part), list), "row %s has no %s list" % (row_id, part))
        _need(_is_raw_text(record.get("raw_text", {})), "row %s has a raw_text that is not names as hex" % row_id)
    rows = [record for record in records if record["record"] == "finding"]
    header = records[0]
    _need(header["suspicious"]["count"] == sum(1 for row in rows if row["suspicious"]),
          "the first line's count of suspicious rows does not agree with the rows")
    _need(header["signals"]["count"] == sum(1 for row in rows if row["signals"]),
          "the first line's count of rows with a signal does not agree with the rows")
    _need(all(row_id in seen for row_id in header["read_first_order"]),
          "the first line's read_first_order names a row that is not in the findings")
    # The rule about marked rows (signal_rows_listed) takes its rows from this order, so it must be exactly
    # the rows that carry a signal, each once.
    order = header["read_first_order"]
    _need(len(order) == len(set(order)) and set(order) == {row["id"] for row in rows if row["signals"]},
          "the first line's read_first_order does not hold exactly the rows that carry a signal, each once")
    # The suspicious rows lead the tool's order, and a list must name every one of them: findings with more
    # than a list can hold would make suspicious_listed and the list's limit a pair no list can meet. That
    # limit is the list's: a caller with no list (a baseline) reads such findings.
    suspicious = {row["id"] for row in rows if row["suspicious"]}
    _need(set(order[:len(suspicious)]) == suspicious,
          "the first line's read_first_order does not start with the suspicious rows")
    _need(not for_a_list or len(suspicious) <= MAX_ROWS,
          "the findings hold %d suspicious rows; a list can name at most %d, so no list could name them all"
          % (len(suspicious), MAX_ROWS))


def _is_raw_text(raw_text):
    """True for a row's raw_text as the tool writes it: text keys, each with the hex of a name's original bytes.

    The capture-text rule decodes these, so one it could not decode would be a name it never compared.
    """
    if not isinstance(raw_text, dict):
        return False
    for value in raw_text.values():           # JSON keys are always text; the values must be hex
        if not isinstance(value, str):
            return False
        try:
            bytes.fromhex(value)
        except ValueError:
            return False
    return True


def read_list(data):
    """Parse the bytes of the AI's list as JSON. Returns any JSON value; raises InputError when it is not JSON.

    Its shape is checked by check(), so the AI gets a fault line for that. Refused here, before any rule:
    a file over MAX_LIST_BYTES, text that is not UTF-8 JSON, a value nested more than MAX_DEPTH levels, and an
    object that gives one key twice. A UTF-8 byte-order mark at the very start is read past.
    """
    if len(data) > MAX_LIST_BYTES:
        raise InputError("the list is %d bytes; at most %d" % (len(data), MAX_LIST_BYTES))
    if data.startswith(codecs.BOM_UTF8):
        data = data[len(codecs.BOM_UTF8):]          # Windows editors write one before UTF-8 text
    try:
        return _parse_json(data.decode("utf-8"), MAX_DEPTH)
    except _RepeatedKey as error:
        raise InputError("the list gives the key %s twice in one object; give each key once"
                         % json.dumps(error.key))
    except _TooDeep:
        raise InputError("the list is nested too deeply (more than %d levels)" % MAX_DEPTH)
    except ValueError:                        # UnicodeDecodeError is a ValueError too
        raise InputError("the list is not JSON text")


# ---- names from the capture ------------------------------------------------------------------------------

def _last_path_part(path):
    """A file is compared by its own name, without the folders: a path in the AI's words would hold it anyway."""
    return str(path).replace("/", "\\").split("\\")[-1]


def _names_under(value, key, found):
    """Collect, into `found`, every capture name kept anywhere under `value`; `key` is the key it sits under."""
    if isinstance(value, dict):
        for child_key, child in value.items():
            if child_key == "raw_text" and isinstance(child, dict):
                _names_from_raw_text(child, found)
            else:
                _names_under(child, child_key, found)
    elif isinstance(value, list):
        for child in value:
            _names_under(child, key, found)
    elif isinstance(value, str) and key in NAME_KEYS:
        found.add(value)
    elif isinstance(value, str) and key in FILE_KEYS:
        found.add(_last_path_part(value))


def _names_from_raw_text(raw_text, found):
    """A row's raw_text keeps the original bytes of each capture name, as hex, before the tool cleaned it.

    The cleaned name can differ from the original (a double quote becomes a single one, a long name is cut),
    so the original is a name to look for too. Its key says what it is: one ending in ".file" is a path.
    """
    for key, hex_text in raw_text.items():
        # The findings were checked on reading (_is_raw_text), so this is hex. A byte that is not UTF-8
        # becomes a replacement mark: the AI's text, being UTF-8, could not hold that byte anyway.
        original = bytes.fromhex(hex_text).decode("utf-8", "replace")
        found.add(_last_path_part(original) if str(key).endswith(".file") else original)


def _all_names(findings):
    """Every name the findings carry from the capture, as they hold it."""
    found = set()
    for record in findings:
        _names_under(record, None, found)
    return found


def capture_names(findings):
    """Every name the findings carry from the capture, of MIN_NAME characters or more, case-folded.

    A name with an extension is also there without it ("kernel32.dll" and "kernel32"), since a file or a
    program is often written so. Give it findings as read_findings() returned them: their raw_text has
    been checked to be hex.
    """
    found = set()
    for name in _all_names(findings):
        found.add(name)
        if "." in name:
            found.add(name.rsplit(".", 1)[0])
    return {name.casefold() for name in found if len(name.strip()) >= MIN_NAME}


def _word_runs(text):
    """Every run of PHRASE_WORDS words in a row in the text, case-folded; punctuation between them is ignored."""
    words = WORD.findall(text.casefold())
    return {tuple(words[start:start + PHRASE_WORDS]) for start in range(len(words) - PHRASE_WORDS + 1)}


def capture_phrases(findings):
    """Every run of PHRASE_WORDS words in a row within one capture name, as tuples of case-folded words.

    A long name can be written like a sentence. Copying a clause of it into the AI's words is refused,
    though the whole name was not copied.
    """
    phrases = set()
    for name in _all_names(findings):
        phrases |= _word_runs(name)
    return phrases


def _shown(name):
    """A capture name as a fault line may show it: escaped and short, because it is the capture's text."""
    text = json.dumps(name)
    return text if len(text) <= SHOWN_IN_A_FAULT else text[:SHOWN_IN_A_FAULT] + '..."'


# ---- the rules -------------------------------------------------------------------------------------------

def _text_fault(value, where, limit):
    """The fault in one piece of the AI's text, or None."""
    if not isinstance(value, str):
        return Fault(RULE_SHAPE, "%s must be text" % where)
    if not value.strip():
        return Fault(RULE_SHAPE, "%s is empty" % where)
    if len(value) > limit:
        return Fault(RULE_SHAPE, "%s has %d characters; at most %d" % (where, len(value), limit))
    if not value.isprintable():
        return Fault(RULE_SHAPE, "%s holds a line break, a control character or a formatting character; write "
                                 "one line of plain text" % where)
    # A letter from another alphabet, a full-width letter or an accent can look exactly like a listed word,
    # a capture name or an address while the checks below see other characters. Plain ASCII leaves no room.
    if not value.isascii():
        return Fault(RULE_SHAPE, "%s holds a character that is not plain ASCII; write plain ASCII text (English "
                                 "letters, digits and common punctuation)" % where)
    return None


def _keys_fault(value, keys, where):
    """The fault in an object's keys, or None. Missing and extra keys are both named."""
    missing, extra = [key for key in keys if key not in value], sorted(set(value) - set(keys))
    if not missing and not extra:
        return None
    parts = []
    if missing:
        parts.append("missing: " + ", ".join(missing))
    if extra:
        parts.append("not allowed: " + ", ".join(extra))
    return Fault(RULE_SHAPE, "%s must have exactly the keys %s (%s)" % (where, ", ".join(keys), "; ".join(parts)))


def _entry_faults(entry, where):
    """The shape faults of one entry of read_first."""
    if not isinstance(entry, dict):
        return [Fault(RULE_SHAPE, "%s must be an object" % where)]
    fault = _keys_fault(entry, ENTRY_KEYS, where)
    if fault:
        return [fault]
    faults = []
    if not isinstance(entry["row"], str) or not entry["row"]:
        faults.append(Fault(RULE_SHAPE, "%s.row must be a row id, as text" % where))
    fault = _text_fault(entry["why"], where + ".why", MAX_WHY)
    if fault:
        faults.append(fault)
    numbers = entry["next"]
    # True and False are numbers to Python; to a reader of the list they are not.
    if not isinstance(numbers, list) or not all(type(number) is int for number in numbers):
        faults.append(Fault(RULE_SHAPE, "%s.next must be a list of whole numbers" % where))
    elif len(numbers) > MAX_NEXT:
        faults.append(Fault(RULE_SHAPE, "%s.next has %d numbers; at most %d" % (where, len(numbers), MAX_NEXT)))
    elif len(set(numbers)) != len(numbers):
        faults.append(Fault(RULE_SHAPE, "%s.next names a number twice" % where))
    return faults


def shape_faults(listing):
    """The shape rule: exactly the keys, types and limits of the list, and plain one-line text."""
    if not isinstance(listing, dict):
        return [Fault(RULE_SHAPE, "the list must be one JSON object")]
    fault = _keys_fault(listing, LIST_KEYS, "the list")
    if fault:
        return [fault]
    faults = []
    if not isinstance(listing["findings_sha256"], str) or not SHA256_HEX.fullmatch(listing["findings_sha256"]):
        faults.append(Fault(RULE_SHAPE, "findings_sha256 must be 64 lower-case hex digits"))
    entries = listing["read_first"]
    if not isinstance(entries, list):
        faults.append(Fault(RULE_SHAPE, "read_first must be a list"))
    elif len(entries) > MAX_ROWS:
        faults.append(Fault(RULE_SHAPE, "read_first names %d rows; at most %d" % (len(entries), MAX_ROWS)))
    else:
        for index, entry in enumerate(entries):
            faults += _entry_faults(entry, "read_first[%d]" % index)
    fault = _text_fault(listing["overall"], "overall", MAX_OVERALL)
    if fault:
        faults.append(fault)
    return faults


def _hash_faults(listing, findings_bytes):
    """The hash rule: the list was made from these very findings."""
    theirs = hashlib.sha256(findings_bytes).hexdigest()
    if listing["findings_sha256"] == theirs:
        return []
    return [Fault(RULE_HASH, "the list was made from other findings: its findings_sha256 is %s, the findings "
                             "given have %s. Make the list from these findings" % (listing["findings_sha256"], theirs))]


def _row_faults(entries, row_ids):
    """The row_exists rule: every row is in the findings, and none is listed twice."""
    faults, seen = [], set()
    for index, entry in enumerate(entries):
        if entry["row"] not in row_ids:
            faults.append(Fault(RULE_ROW_EXISTS, "read_first[%d].row is not a row id of these findings: %s"
                                % (index, _shown(entry["row"]))))
        elif entry["row"] in seen:
            faults.append(Fault(RULE_ROW_EXISTS, "read_first[%d].row lists row %s a second time"
                                % (index, entry["row"])))
        seen.add(entry["row"])
    return faults


def _suspicious_faults(entries, suspicious):
    """The suspicious_listed rule: every suspicious row is listed, and they all come before every other row."""
    listed = [entry["row"] for entry in entries]
    faults = [Fault(RULE_SUSPICIOUS_LISTED, "row %s is suspicious in the findings and the list does not name it"
                    % row_id) for row_id in suspicious if row_id not in listed]
    others = [index for index, row_id in enumerate(listed) if row_id not in suspicious]
    if others:
        late = [row_id for row_id in listed[others[0]:] if row_id in suspicious]
        faults += [Fault(RULE_SUSPICIOUS_LISTED, "row %s is suspicious and must come before every other row" % row_id)
                   for row_id in late]
    return faults


def _signal_row_faults(entries, order, suspicious, row_ids):
    """The signal_rows_listed rule: the list names every row that carries a signal, before any row that
    carries none.

    order       the first line's read_first_order: the rows with a signal, in the tool's own order
    suspicious  the ids of the suspicious rows: their place and presence are suspicious_listed's to check,
                so a list that leaves one out gets one fault line, not two
    row_ids     every row id of the findings. An id outside them, and a row listed a second time, are
                row_exists's to report: this rule names only rows the findings hold, each once, so the AI's
                own text never reaches its fault lines unchecked
    The AI may add rows and choose its words, but it may not leave out a row the tool marked, or put rows
    without a signal ahead of one: a list that pointed at one marked row of fifteen, or at none, or that
    numbered the marked rows last, would dress the findings down. Where the tool marked more rows than a
    list can hold, the first MAX_ROWS of the tool's order are the ones that must be named; the note itself
    gives the ids of the rest. The order among the marked rows is the AI's to choose.
    """
    required = [row_id for row_id in order[:MAX_ROWS] if row_id not in suspicious]
    listed = [entry["row"] for entry in entries]
    faults = [Fault(RULE_SIGNAL_ROWS_LISTED, "row %s carries a signal in the findings and the list does not name it"
                    % row_id) for row_id in required if row_id not in listed]
    marked, places = set(order), {row_id: index for index, row_id in enumerate(listed)}
    # The place of the last required row the list names; None where it names none (or none is required), and
    # then no row stands before one. listed[:-1] would wrongly take every row but the last.
    last = max((places[row_id] for row_id in required if row_id in places), default=None)
    early = [row_id for row_id in (listed[:last] if last is not None else [])
             if row_id in row_ids and row_id not in marked]
    faults += [Fault(RULE_SIGNAL_ROWS_LISTED, "row %s carries no signal and must come after every row that carries one"
                     % row_id) for row_id in dict.fromkeys(early)]
    return faults


def _ai_texts(listing):
    """The AI's own words, each with where it stands in the list."""
    return [("read_first[%d].why" % index, entry["why"]) for index, entry in enumerate(listing["read_first"])] + [
        ("overall", listing["overall"])]


def _matches(pattern, texts):
    """(where, matched words) for every match of a pattern in the AI's words: in each text on its own, and
    where a match runs from one text into the next when they are read together, joined by one space ("This
    row needs no" and then "further look ..."). Texts are read together in the list's order, all of them,
    and also each row's words with the overall words, which stand next to the last row's only. A match that
    runs over texts names each one ("read_first[0].why and overall, read together,"); a match inside one
    text is found once, on its own. A match over texts that overlaps one found inside a single text is left
    out: those words are reported already, by the text that holds them."""
    found = [(where, match.group(0)) for where, text in texts for match in pattern.finditer(text)]
    rows, overall = texts[:-1], texts[-1:]
    for together in [texts] + [[row] + overall for row in rows[:-1]]:
        found += _matches_across(pattern, together)
    return found


def _matches_across(pattern, texts):
    """The matches of a pattern in texts joined by one space that run over more than one of them, and overlap
    no match inside one of them."""
    spans, inside, at = [], [], 0
    for where, text in texts:
        spans.append((at, at + len(text), where))
        inside += [(at + match.start(), at + match.end()) for match in pattern.finditer(text)]
        at += len(text) + 1                     # the one space that joins it to the next
    for match in pattern.finditer(" ".join(text for _, text in texts)):
        over = [where for start, end, where in spans if start < match.end() and match.start() < end]
        if len(over) > 1 and not any(start < match.end() and match.start() < end for start, end in inside):
            yield " and ".join(over) + ", read together,", match.group(0)


def _holds(where):
    """'holds' after one text, 'hold' after texts read together."""
    return "hold" if where.endswith(", read together,") else "holds"


def _words_only(words):
    """Matched words without the mark, the dash or the "so" that a "no action" clause starts with (", so no
    action" is quoted as "no action"). Every other match starts with a letter, and none with "so ": unchanged."""
    return _CLAUSE_START_AT_FRONT.sub("", words, count=1)


def _verdict_faults(texts):
    """The verdict_word rule: none of VERDICT_WORDS, nor a common form of one, as a whole word, in any case;
    and no conclusion that a row needs no look (NO_LOOK_PATTERN)."""
    faults = []
    for where, words in _matches(VERDICT_PATTERN, texts):
        words = _words_only(words)
        if NO_LOOK_PATTERN.fullmatch(words):
            faults.append(Fault(RULE_VERDICT_WORD, "%s %s the words %r. Say what the row shows and what to "
                                                   "check next; never that a row or a program needs no look"
                                % (where, _holds(where), words)))
        else:
            faults.append(Fault(RULE_VERDICT_WORD, "%s %s the word %r. Say what the row shows and what to "
                                                   "check next; never whether anything is clean, safe or "
                                                   "malicious" % (where, _holds(where), words)))
    return faults


def _baseline_faults(texts):
    """The baseline_text rule: the AI's words do not speak of a baseline, a comparison file or other machines."""
    return [Fault(RULE_BASELINE_TEXT, "%s speaks of a baseline or of what was seen on other machines (%r). Leave "
                                      "that out: the script adds each row's baseline answer to the note itself, in "
                                      "the tool's own words" % (where, words))
            for where, words in _matches(BASELINE_PATTERN, texts)]


def _capture_faults(texts, names, phrases):
    """The capture_text rule: no name from the capture, no run of words from one, and no address.

    names    capture_names(): each is looked for anywhere in the text, even inside a longer word
    phrases  capture_phrases(): runs of words, looked for as words in a row of the text
    """
    faults = []
    for where, text in texts:
        folded = text.casefold()
        for name in sorted(name for name in names if name in folded):
            faults.append(Fault(RULE_CAPTURE_TEXT, "%s holds a name from the capture (%s). Point at rows by their "
                                                   "id in \"row\" only" % (where, _shown(name))))
        for phrase in sorted(_word_runs(text) & phrases):
            faults.append(Fault(RULE_CAPTURE_TEXT, "%s holds %d words in a row of a name from the capture (%s). "
                                                   "Say it in your own words" % (where, PHRASE_WORDS,
                                                                                _shown(" ".join(phrase)))))
        for found in ADDRESS.finditer(text):
            faults.append(Fault(RULE_CAPTURE_TEXT, "%s holds an address (%s). Point at rows by their id in \"row\" "
                                                   "only" % (where, found.group(0))))
    return faults


def _next_faults(entries, by_id):
    """The next_check rule: every number is one of NEXT_CHECKS, and checks 3 and 8 are picked only for a row that
    has what they look at. by_id: the findings' rows by id (a row not in them is row_exists's to report)."""
    faults = []
    for index, entry in enumerate(entries):
        row = by_id.get(entry["row"])
        for number in entry["next"]:
            if number not in NEXT_CHECKS:
                faults.append(Fault(RULE_NEXT_CHECK, "read_first[%d].next holds %d, which is not on the list of next "
                                                     "checks (%d to %d)"
                                    % (index, number, min(NEXT_CHECKS), max(NEXT_CHECKS))))
            elif row is not None and number == NEEDS_SAVED_STATE and not _has_saved_state(row):
                faults.append(Fault(RULE_NEXT_CHECK, "read_first[%d].next holds %d (where the saved state would "
                                                     "resume), and this row carries no saved-state signal (%s). "
                                                     "Pick checks for what this row has"
                                    % (index, number, SAVED_STATE)))
            elif row is not None and number == NEEDS_SOMETHING_UNREAD and not _names_something_unread(row):
                faults.append(Fault(RULE_NEXT_CHECK, "read_first[%d].next holds %d (the part this row says was not "
                                                     "read), and this row's own record names nothing that was not "
                                                     "read. Pick checks for what this row has" % (index, number)))
    return faults


# ---- what a row's own record holds -----------------------------------------------------------------------

NEEDS_SAVED_STATE = 3           # the next check that looks at where the saved state would resume
NEEDS_SOMETHING_UNREAD = 8      # the next check that reads the part a row says was not read
SAVED_STATE = "argument_is_a_saved_processor_state"
# The words of the tool's sentences that say a part of a row was not read (report.SENTENCES, timers.HOW).
_UNREAD_WORDS = re.compile(r"(?<![a-z])(?:not\s+read|not\s+in\s+the\s+capture|could\s+not\s+be\s+(?:read|identified)"
                           r"|does\s+not\s+read)(?![a-z])", re.IGNORECASE)


def _as_list(value):
    return value if isinstance(value, list) else []


def _as_dict(value):
    return value if isinstance(value, dict) else {}


def _shown_actions(row):
    """The row's action and, behind Windows' helper, the action behind it: each with its callback and region."""
    action = _as_dict(row.get("action"))
    return [part for part in (action, _as_dict(action.get("behind"))) if part]


def _saved_states(row):
    return [signal for signal in _as_list(row.get("signals"))
            if isinstance(signal, dict) and signal.get("signal") == SAVED_STATE]


def _has_saved_state(row):
    return bool(_saved_states(row))


def _names_something_unread(row):
    """True when the row's own record names a part of it that was not read: its not_read list, a reason or a check
    that says not_read, a region that was not read (for a callback that is known; a row with no callback has a
    region of kind not_read too), a file whose list of functions was not read, or its sentence's words for it."""
    if _as_list(row.get("not_read")) or "not_read" in str(row.get("reason") or ""):
        return True
    if "not_read" in _as_dict(row.get("checks")).values():
        return True
    for shown in _shown_actions(row):
        region = _as_dict(shown.get("callback_region"))
        if region.get("functions_list") == "not_read":
            return True
        if region.get("kind") == "not_read" and shown.get("callback") is not None:
            return True
    return bool(_UNREAD_WORDS.search(str(row.get("sentence") or "")))


def _function_kinds(row):
    """The kinds of region the row's function lies in: the callback shown, the function behind Windows' helper,
    and a file where the row carries the signal that its function is one a file offers by name."""
    kinds = {_as_dict(shown.get("callback_region")).get("kind") for shown in _shown_actions(row)}
    if any(isinstance(signal, dict) and signal.get("signal") == "named_function_as_callback"
           for signal in _as_list(row.get("signals"))):
        kinds.add("file")
    return {kind for kind in kinds if isinstance(kind, str)}


def _function_kind(row):
    """The kind of region the row's function lies in, as signals.py reads it to set a signal: the function behind
    Windows' helper where the row shows one, else the callback shown. None where the record names no kind."""
    action = _as_dict(row.get("action"))
    shown = _as_dict(action.get("behind")) or action
    kind = _as_dict(shown.get("callback_region")).get("kind")
    return kind if isinstance(kind, str) else None


def _carries(row, name):
    """True when the row carries the signal `name`."""
    return any(isinstance(signal, dict) and signal.get("signal") == name for signal in _as_list(row.get("signals")))


def _state_kinds(row):
    """The kinds of region a saved state of the row would resume in, or keep its stack in."""
    kinds = set()
    for state in _saved_states(row):
        kinds.add(_as_dict(state.get("resumes_in")).get("kind"))
        kinds.add(state.get("stack_in"))
    return {kind for kind in kinds if isinstance(kind, str)}


def _path_of(row, key, region):
    """A region's file path as the capture held it: from the row's raw_text where it keeps the original bytes,
    else as the row shows it. None where there is none, or where the tool cut it short."""
    raw = _as_dict(row.get("raw_text")).get(key + ".file")
    if isinstance(raw, str):
        try:
            return bytes.fromhex(raw).decode("utf-8", "replace").replace("/", "\\").casefold()
        except ValueError:
            return None
    path = region.get("file")
    if not isinstance(path, str) or not path or (path.endswith("more]") and "...[" in path):
        return None
    return path.replace("/", "\\").casefold()


def _resumes_in_the_same_file(row):
    """True or False when the row's own record settles whether its saved state would resume in the same file as
    its function; None when it does not (see ROW FACTS (c))."""
    states = _saved_states(row)
    if len(states) != 1:
        return None
    resume = _as_dict(states[0].get("resumes_in"))
    resume_path = _path_of(row, "signals.resumes_in", resume) if resume.get("kind") == "file" else None
    action = _as_dict(row.get("action"))
    regions = [("action.callback_region", _as_dict(action.get("callback_region")))]
    if _as_dict(action.get("behind")):
        regions.append(("action.behind.callback_region", _as_dict(_as_dict(action["behind"]).get("callback_region"))))
    answers = set()
    for key, region in regions:
        path = _path_of(row, key, region) if region.get("kind") == "file" else None
        if path is None or resume_path is None:
            return None
        answers.add(path == resume_path)
    return answers.pop() if len(answers) == 1 else None


# ---- the row_facts rule ----------------------------------------------------------------------------------

# The reasons whose sentence says the kernel's record and the program's record agree (report.SENTENCES).
AGREEING_REASONS = ("both_sides_agree", "callback_position_not_established")
VERIFIED_STATUS = "armed_verified"
_CLAUSE = re.compile(r"[^.;:!?]+")
_SENTENCE = re.compile(r"[^.!?]+")
_CLAUSE_WORD = re.compile(r"[a-z]+(?:'[a-z]+)?")
# Where a stretch of a clause starts: after a comma, a bracket or a dash, and at a word that joins one statement
# to another. Words of doubt and of "nothing" are read only in the stretch of their claim: in "If you read its
# line, the two records agree" the "if" is about reading, and the claim stands.
_STRETCH_START = re.compile(r"[,()\[\]]|\s-+\s|(?<![a-z])(?:but|though|although|yet|while|whereas|however|because|"
                            r"since|so|hence|thus|then)(?![a-z])", re.IGNORECASE)
_NEGATIONS = ("not", "never", "neither", "nor", "cannot", "no", "without", "non")
# Words that turn the place words after them into a contrast ("in private memory rather than in a file").
_CONTRASTS = ("unlike", "rather", "instead")
# Said anywhere in a claim's stretch, these deny it ("Nothing in the records disagrees").
_NOTHING = ("nothing", "none")
_DOUBTS = ("whether", "if", "unless")
_MODALS = ("can", "could", "may", "might", "should", "would", "must")
# Of these, only the ones that doubt where a region lies: "would" is the tool's own word for where a saved state
# would make the thread go on, a fact of the record ("it would resume in another file").
_PLACE_MODALS = ("could", "may", "might")
# A doubt that follows a claim directly is about the claim ("that the two records agree was not checked"); one
# after a comma or another word is about something else ("they agree, though the layout is unknown").
_DOUBT_AFTER = re.compile(r"(?:\s+(?:is|are|was|were|has|have|had|be|been|still|so|far)){0,3}\s+(?:(?:not|never)\s+"
                          r"(?:been\s+|yet\s+)?(?:checked|compared|known|established|settled|shown|tested|confirmed|"
                          r"proven|read)|unknown|unclear|unsettled|unchecked|untested|unconfirmed)(?![a-z])",
                          re.IGNORECASE)
# (a) The words for "the two records agree" and for "verified". An "agree" word is read only in a clause that
# speaks of records, sides or the kernel, and only where the last of these nouns before it is not one of
# _NOT_THE_RECORDS: "every link agrees in both directions" is about a timer queue, not the two records.
AGREEMENT_WORDS = re.compile(r"(?<![a-z])(?:(dis)?agree(?:s|d|ing|ment|ments)?|(differ)(?:s|ed|ing)?)(?![a-z])",
                             re.IGNORECASE)
_RECORDS_SPOKEN_OF = re.compile(r"(?<![a-z])(?:records?|sides?|kernel)(?![a-z])", re.IGNORECASE)
_THE_RECORDS = ("record", "records", "side", "sides", "kernel", "program", "both", "two", "they", "them", "it")
_NOT_THE_RECORDS = ("link", "links", "queue", "queues", "pointer", "pointers", "count", "counts", "number",
                    "numbers", "value", "values", "field", "fields", "offset", "offsets", "layout", "layouts",
                    "position", "positions", "name", "names")
# "verified" is read as said of the row only where the last of these nouns before it is not one of _NOT_THE_ROW:
# "the callback's position is not verified" is the tool's own doubt about a layout, not about the row.
VERIFIED_WORDS = re.compile(r"(?<![a-z])(un)?verified(?![a-z])", re.IGNORECASE)
_THE_ROW = ("row", "rows", "wait", "waits", "timer", "timers", "registration", "registrations", "it", "this", "one",
            "entry")
_NOT_THE_ROW = _NOT_THE_RECORDS + ("callback", "callbacks", "build", "builds", "function", "functions", "file",
                                   "files", "state", "states", "stack", "stacks", "hash", "address", "addresses",
                                   "region", "regions")
# The words of an agreement claim a fault line may quote; any other word of the AI's is shown as "...", so that a
# fault line never shows a name or an address the AI wrote between "records" and "agree".
_QUOTABLE = ("the", "two", "kernel", "kernel's", "program", "program's", "record", "records", "side", "sides",
             "both", "and", "its", "their", "do", "does", "did", "not", "never", "no", "don't", "doesn't", "didn't")
# (b) The place words of each kind of region, after the tool's own sentences (signals.WORDS and NO_FILE_WORDS,
# report.WHERE). "No file behind it" is the tool's word for private memory only: for the other two kinds with no
# file, no file name was read, which is not the same as no file (tpwaits/baseline.py, "True of all three kinds").
# "no_file" holds the words true of all three kinds: "no file name", as in "memory for which no file name was read".
_G = r"[\s_-]+"                         # what may stand between two words of a place phrase
PLACE_WORDS = (
    ("private_no_file", (r"private,?{g}(?:unbacked{g})?(?:memory|regions?)|privately{g}allocated|unbacked{g}memory|"
                         r"no{g}file(?:{g}on{g}disk)?(?:{g}is)?{g}behind|in{g}no{g}file(?!{g}(?:that{g})?(?:the{g}"
                         r"reader|names?))|with{g}no{g}file(?!{g}names?)|no{g}file(?:{g}on{g}disk)?{g}backs|not{g}"
                         r"backed{g}by{g}(?:a|any){g}file|file[\s_-]*less")),
    ("mapped_no_file_name", r"mapped{g}(?:memory|regions?)|shared{g}mapping"),
    ("not_listed", (r"in{g}no{g}(?:listed{g})?(?:memory{g})?regions?|no{g}(?:memory{g})?regions?{g}(?:that{g})?"
                    r"(?:the{g}reader{g})?listed|no{g}listed{g}(?:memory{g})?regions?|outside{g}(?:every|all|any|the)"
                    r"{g}(?:listed{g})?(?:memory{g})?regions?|not{g}in{g}any{g}(?:listed{g})?(?:memory{g})?regions?|"
                    r"unlisted{g}(?:memory{g})?regions?|regions?{g}(?:that{g})?the{g}reader{g}(?:did{g}not|didn't|"
                    r"does{g}not|doesn't|never){g}list(?:ed)?")),
    ("no_file", r"no{g}file{g}names?"),
    ("file", (r"(?:inside|in|within){g}(?:a|the){g}(?:file(?![\s_-]*(?:names?|less))|dll|module)|file[\s_-]*backed|"
              r"backed{g}by{g}(?:a|the){g}file|(?:a|the){g}file{g}offers")),
)


def _place_pattern(more=()):
    """The pattern of PLACE_WORDS, one named group per kind of place. `more` holds (kind, words) pairs that add
    words to a kind: the rule overall_facts reads a few more than row_facts does (OVERALL_PLACE_WORDS)."""
    added = dict(more)
    return re.compile("|".join(r"(?P<%s>(?<![a-z])(?:%s)(?![a-z]))"
                               % (kind, (words + ("|" + added[kind] if kind in added else "")).format(g=_G))
                               for kind, words in PLACE_WORDS), re.IGNORECASE)


_PLACE = _place_pattern()
# Round 6: words that say no file is there, found in an accepted "overall" of the test ("its function lies
# outside any file"). They are private memory's words, like "no file behind it". They are read in "overall"
# only, so that row_facts gives the answers it gave before round 6. The mender of round 6 added "without a
# (backing) file" and "private allocation", from a verifier's false sentences.
OVERALL_PLACE_WORDS = (("private_no_file", r"outside{g}(?:of{g})?(?:any|every|all){g}files?|not{g}in{g}(?:any{g})?"
                                           r"files?(?!{g}(?:that{g})?(?:the{g}reader|names?))|"
                                           r"without{g}(?:a{g}|any{g})?(?:backing{g})?files?(?!{g}names?)|"
                                           r"private{g}allocations?"),)
_OVERALL_PLACE = _place_pattern(OVERALL_PLACE_WORDS)
NO_FILE_KINDS = ("private_no_file", "mapped_no_file_name", "not_listed")       # signals.NO_FILE
# The regions a "why" can name: (1) the function or callback, (2) the saved state's stack, (3) where the thread
# would go on, (4) the saved state, the argument or the context.
_SUBJECT = re.compile(r"(?<![a-z])(?:(functions?|callbacks?|helper|code)|(stacks?)|(resum(?:e|es|ed|ing)|"
                      r"continu(?:e|es|ed|ing)|go|goes)|(states?|arguments?|context))(?![a-z])", re.IGNORECASE)
# Words that may stand between two regions named together ("its function and its stack", "the function, like
# the stack"): the regions are then one subject, and the place words that follow are read against each.
_JOINERS = ("and", "or", "nor", "its", "the", "their", "both", "like", "as", "well", "with", "along", "a", "an",
            "this", "that", "plus", "also", "either", "neither", "saved", "processor", "own")
# (c) "same file" or "another file", read only where the words speak of the saved state.
_SAME_OR_OTHER = re.compile(r"(?<![a-z])(?:(?:another|different|separate|other|second)[\s_-]+(?:file|dll|module)|"
                            r"(same[\s_-]+(?:file|dll|module))|(?:file|dll|module)[\s_-]+other[\s_-]+than)(?![a-z])",
                            re.IGNORECASE)


def _words(text):
    """The words of a text, lower case, with a final "'s" taken off ("callback's" is "callback")."""
    return [word[:-2] if word.endswith("'s") else word for word in _CLAUSE_WORD.findall(text.lower())]


def _stretch_before(clause, start):
    """The part of a clause from the start of its stretch (_STRETCH_START) to `start`."""
    begin = 0
    for found in _STRETCH_START.finditer(clause, 0, start):
        begin = found.end()
    return clause[begin:start]


# Words that link a negation to its claim without changing it; they do not count among the three words read
# back ("cannot be said to agree", "were never shown to agree").
_LINKING = ("be", "been", "being", "to", "said", "shown", "known", "seen", "found", "proven", "proved")


def _near(words):
    """The three words before a claim, linking words (_LINKING) not counted."""
    return [word for word in words if word not in _LINKING][-3:]


def _negated(words):
    """True when one of the three words before a claim negates it ("do not agree", "is not in private memory"),
    or when "nothing" or "none" stands in its stretch ("Nothing in the records disagrees")."""
    return (any(word in _NEGATIONS or word.endswith("n't") for word in _near(words))
            or any(word in _NOTHING for word in words))


def _doubted(words, modals=()):
    """True when the stretch before a claim asks whether it holds ("whether the two records agree"), or one of
    the three words before it is one of `modals` ("they might agree"). "if anything" is no doubt."""
    asked = any(word in _DOUBTS and not (word == "if" and words[index + 1:index + 2] == ["anything"])
                for index, word in enumerate(words))
    return asked or any(word in modals for word in _near(words))


def _said_of(clause, start, about, not_about):
    """False when the last noun of `about` or `not_about` before `start` in the clause is one of `not_about`."""
    last = None
    for word in _words(clause[:start]):
        if word in about or word in not_about:
            last = word
    return last not in not_about


def _claims(pattern, clause, about, not_about):
    """(the words, says_it) for each claim of `pattern` in one clause: "agree" or "verified", said or denied of
    the row. A doubt is no claim, nor are words said of another noun (_said_of), nor a denied denial ("do not
    disagree", "not unverified"), which is read neither way."""
    for match in pattern.finditer(clause):
        words = _words(_stretch_before(clause, match.start()))
        if (_doubted(words, _MODALS) or _DOUBT_AFTER.match(clause, match.end())
                or not _said_of(clause, match.start(), about, not_about)):
            continue
        denial = any(match.groups())                      # "disagree", "differ", "unverified"
        if denial and any(word in _NOTHING for word in words):
            continue                                    # "nothing disagrees" can be said where nothing was compared
        yield match, _negated(words) == denial            # "do not disagree" says they agree


def _agreement_claims(clause):
    """The claims, in one clause, that the kernel's record and the program's record agree, or do not."""
    if not _RECORDS_SPOKEN_OF.search(clause):
        return []
    return _claims(AGREEMENT_WORDS, clause, _THE_RECORDS, _NOT_THE_RECORDS)


def _verified_claims(clause):
    """The claims, in one clause, that the row is verified, or is not."""
    return _claims(VERIFIED_WORDS, clause, _THE_ROW, _NOT_THE_ROW)


def _subjects(clause, start):
    """The regions the words at `start` are about: the last region named before them in the clause, with the
    regions named together with it (_JOINERS between them). An empty list when the clause names none."""
    found = list(_SUBJECT.finditer(clause, 0, start))
    if not found:
        return []
    subjects = [found.pop()]
    while found and all(word in _JOINERS for word in _words(clause[found[-1].end():subjects[0].start()])):
        subjects.insert(0, found.pop())
    return subjects


def _kinds_of(row, subject):
    """The kinds of region a subject (a _SUBJECT match) lies in on this row, or None where the record does not
    place it: the argument or the context of a row with no saved state."""
    states = _saved_states(row)
    if subject.group(1):
        return _function_kinds(row)
    if subject.group(2):
        return {state.get("stack_in") for state in states if isinstance(state.get("stack_in"), str)}
    if subject.group(3):
        # Where the thread would go on: the saved state's resume point, or, with none, the function itself.
        if not states:
            return _function_kinds(row)
        return {kind for kind in (_as_dict(state.get("resumes_in")).get("kind") for state in states)
                if isinstance(kind, str)}
    return _state_kinds(row) if states else None


def _place_is_false(kind, kinds):
    """True when a place phrase of `kind` cannot be true of a region of the kinds given."""
    if kind == "no_file":
        return all(found == "file" for found in kinds)      # true of all three kinds with no file name
    return kind not in kinds


def _place_claims(clause, pattern=_PLACE):
    """The place phrases of one clause that are claims: not denied, not doubted ("could", "may", "might"), and
    not set against another place ("rather", "instead", "unlike"). The rules row_facts and overall_facts read
    them the same way, so that a doubt passes both."""
    for match in pattern.finditer(clause):
        words = _words(_stretch_before(clause, match.start()))
        if not (_negated(words) or _doubted(words, _PLACE_MODALS)
                or any(word in _CONTRASTS for word in _near(words))):
            yield match


def _place_faults(where, clause, row):
    """Part (b): place words of a kind that no region the words are about lies in."""
    faults = []
    for match in _place_claims(clause):
        subjects = _subjects(clause, match.start())
        regions = ([_kinds_of(row, subject) for subject in subjects] if subjects
                   else [_function_kinds(row) | _state_kinds(row)])
        if any(kinds and _place_is_false(match.lastgroup, kinds) for kinds in regions):
            faults.append(Fault(RULE_ROW_FACTS, "%s holds the words %r; this row's own record names no region of "
                                                "that kind. For where a function lies, use the words of this row's "
                                                "own sentence: the tool has different words for different places"
                                % (where, match.group(0))))
    return faults


def _row_fact_faults_in(where, why, row):
    """The row_facts faults of one row's "why", read clause by clause against that row's own record."""
    faults = []
    agrees = row.get("reason") in AGREEING_REASONS
    verified = row.get("status") == VERIFIED_STATUS
    same_file = _resumes_in_the_same_file(row)
    sentences = [(found.start(), found.end()) for found in _SENTENCE.finditer(why)]
    for found in _CLAUSE.finditer(why):
        clause = found.group(0)
        for match, says in _agreement_claims(clause):
            if says != agrees:
                faults.append(Fault(RULE_ROW_FACTS, "%s holds the words %r; this row's own record %s. Say only what "
                                                    "this row's own line says"
                                    % (where, _claim_words(clause, match), "says its two records agree" if agrees
                                       else "does not say that its two records agree")))
        for match, says in _verified_claims(clause):
            if says != verified:
                faults.append(Fault(RULE_ROW_FACTS, "%s holds the words %r; this row's own record %s. Say only what "
                                                    "this row's own line says"
                                    % (where, match.group(0), "says it is verified" if verified
                                       else "does not say it is verified")))
        faults += _place_faults(where, clause, row)
        if same_file is not None:
            sentence = next((why[start:end] for start, end in sentences if start <= found.start() < end), clause)
            faults += _saved_state_faults(where, clause, sentence, same_file)
    return faults


def _claim_words(clause, match):
    """The words of an agreement claim as a fault quotes them: from the records it names to the "agree" word,
    each word not in _QUOTABLE shown as "..." (it could be a name or an address the AI wrote)."""
    first = min((found.start() for found in _RECORDS_SPOKEN_OF.finditer(clause, 0, match.start())),
                default=match.start())
    shown = []
    for word in clause[first:match.start()].split():
        word = word.strip(",()[]")
        shown.append(word if word.lower() in _QUOTABLE else "...")
        if shown[-2:] == ["...", "..."]:
            shown.pop()
    return " ".join(shown[-8:] + [match.group(0)])


# The words that may stand between a negation and "same file" or "another file" for the negation to deny where
# the saved state would resume ("would not go on in the same file"); any other word makes it a negation of
# something else, and the words are then not read.
_TO_THE_PLACE = ("go", "goes", "on", "resume", "resumes", "continue", "continues", "lie", "lies", "be", "is", "in",
                 "at", "the", "a", "an", "within", "inside", "one", "and", "that")


def _speaks_of_the_state(subjects):
    return any(subject.group(3) or subject.group(4) for subject in subjects)


def _saved_state_faults(where, clause, sentence, same_file):
    """Part (c): "another file" or "the same file" about where the saved state would resume, against the record.
    The words are about the saved state where the regions they follow in their clause include it, or, where
    their clause names no region, where their sentence names the saved state anywhere ("Function and resume
    point: same file")."""
    faults = []
    for match in _SAME_OR_OTHER.finditer(clause):
        words = _words(_stretch_before(clause, match.start()))
        denied = [index for index, word in enumerate(words) if word in _NEGATIONS or word.endswith("n't")]
        if _doubted(words) or denied and not all(word in _TO_THE_PLACE for word in words[denied[-1] + 1:]):
            continue                                    # a negation of something else: not read either way
        subjects = _subjects(clause, match.start())
        if not _speaks_of_the_state(subjects or list(_SUBJECT.finditer(sentence))):
            continue
        # "would not resume in the same file" says it resumes in another one.
        says_same = bool(match.group(1)) != bool(denied)
        if says_same != same_file:
            faults.append(Fault(RULE_ROW_FACTS, "%s holds the words %r about where the saved state would resume; "
                                                "this row's own record puts it %s. Say only what this row's own "
                                                "line says"
                                % (where, match.group(0), "in the same file as its function" if same_file
                                   else "in a file other than its function's")))
    return faults


def _row_fact_faults(entries, by_id):
    """The row_facts rule: each row's "why" against that row's own record (ROW FACTS above)."""
    faults = []
    for index, entry in enumerate(entries):
        row = by_id.get(entry["row"])
        if row is not None:
            faults += _row_fact_faults_in("read_first[%d].why" % index, entry["why"], row)
    return faults


# ---- the count rule --------------------------------------------------------------------------------------

NUMBER_WORDS = ("one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
                "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty")
# Tens, read with a unit after them as one number ("forty two", "forty-two").
TENS_WORDS = ("twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety")
COUNTED_NOUNS = {"program": "program", "programs": "program", "process": "program", "processes": "program",
                 "row": "row", "rows": "row", "wait": "wait", "waits": "wait", "timer": "timer", "timers": "timer"}
_COUNTED = re.compile(r"(?<![\w.,/+-])(\d+|(?:%s)(?:[\s_-]+(?:%s))?|%s)[\s_-]+(programs?|process(?:es)?|rows?|"
                      r"waits?|timers?)(?![a-z])"
                      % ("|".join(TENS_WORDS), "|".join(NUMBER_WORDS[:9]), "|".join(NUMBER_WORDS)), re.IGNORECASE)
# A number written just before another, as in "1 0 programs" or "forty 2 rows", is a number in parts: refused,
# since it cannot be read as one count.
_NUMBER_BEFORE = re.compile(r"(?:\d|(?<![a-z])(?:%s|hundred|thousand))[\s_-]*\Z"
                            % "|".join(NUMBER_WORDS + TENS_WORDS), re.IGNORECASE)
# A count of rows said to carry a signal ("two rows carry a signal", "9 rows with a signal") is one of the counts
# of rows with a signal: a count of timers is not.
_WITH_A_SIGNAL = re.compile(r"[\s_-]+(?:that[\s_-]+|which[\s_-]+)?(?:with|carry|carries|carrying|have|has|having|"
                            r"hold|holds|holding|bear|bears|bearing)[\s_-]+(?:a[\s_-]+|one[\s_-]+|any[\s_-]+)?"
                            r"signals?(?![a-z])", re.IGNORECASE)
# The words before a count of the rows the list names ("the list names 9 rows"): only that count is taken.
_THE_LIST_NAMES = re.compile(r"(?<![a-z])list[\s_-]+(?:names|holds|gives|lists)[\s_-]+(?:all[\s_-]+)?\Z",
                             re.IGNORECASE)
# A number after one of these words, or before a noun these words follow, is a place in the list, not a count.
_PLACE_BEFORE = ("previous", "next", "last", "first", "preceding", "following", "other", "above", "below")
_PLACE_AFTER = re.compile(r"\s+(?:before|above|after|below|earlier|later|back|ahead)(?![a-z])", re.IGNORECASE)
# The statuses of an armed row: a verified or unverified wait (report.ARMED) and an armed timer (timers.STATUS).
ARMED_STATUSES = tuple(report.ARMED) + ("armed_program_side",)
# Which counts a noun may take: a count of rows also takes a count of waits or timers, since they are rows.
TAKES = {"program": ("program",), "row": ("row", "wait", "timer"), "wait": ("wait",), "timer": ("timer",)}


class Count(NamedTuple):
    """One count the findings give: its name (plural, as a fault line lists it), its number, its noun (TAKES),
    and its name for the number 1. `kind` is set only on a count of the rows whose function lies in one kind of
    place (_place_counts): such a count is taken only where that kind's place words follow it in its clause."""
    key: str
    number: int
    noun: str
    singular: str
    kind: object = None


_count = Count


SIGNALLED = " with a signal"              # the words that name a count of rows with a signal
THE_LIST_NAMES = "rows the list names"


def _row_counts(rows, label, singular, noun):
    """The counts of some rows: all of them, those with a signal, the suspicious ones, the armed ones."""
    return [_count(label, len(rows), noun, singular),
            _count(label + SIGNALLED, sum(1 for row in rows if row["signals"]), noun, singular + SIGNALLED),
            _count(label + " the tool calls suspicious", sum(1 for row in rows if row["suspicious"]), noun,
                   singular + " the tool calls suspicious"),
            _count("armed " + label, sum(1 for row in rows if row.get("status") in ARMED_STATUSES), noun,
                   "armed " + singular)]


def _ended_programs(findings):
    """How many programs show the signs of having ended: the first line's count where it is believed, else the
    program lines marked so."""
    if report.ended_count_believed(findings[0]):
        return findings[0]["handle_inventory"]["programs_ended"]
    return sum(1 for record in findings[1:] if record.get("record") == "process"
               and _as_dict(record.get("flags")).get("exited") is True)


# The first line's gap for programs that could not be read at all, in the words report.py writes it.
_UNREADABLE_GAP = re.compile(r"(\d{1,9}) programs could not be read at all(?![a-z])")


# The first line's gap for rows under no program that was read (report._capture_gaps).
_HOMELESS_GAP = re.compile(r"(\d{1,9}) rows belong to no program that was read(?![a-z])")


def _gap_count(header, pattern):
    """The count a gap of the first line gives in the words of `pattern`, else 0."""
    for gap in _as_list(header.get("capture_gaps")):
        found = pattern.match(gap) if isinstance(gap, str) else None
        if found:
            return int(found.group(1))
    return 0


def _by_signal_counts(header):
    """A count of rows for each signal the first line counts (signals.by_signal)."""
    return [_count("rows with the signal %s" % name, number, "row", "row with the signal %s" % name)
            for name, number in sorted(_as_dict(_as_dict(header.get("signals")).get("by_signal")).items())
            if isinstance(number, int) and not isinstance(number, bool)]


# The words for each kind of place a function lies in, as the tool's sentences say it (signals.NO_FILE_WORDS,
# report.WHERE). The rule overall_facts names the kinds with them, and the count rule names its counts with them.
KIND_WORDS = {"private_no_file": "private memory with no file behind it",
              "mapped_no_file_name": "mapped memory for which no file name was read",
              "not_listed": "no memory region the reader listed",
              "file": "a file",
              "not_read": "a region that was not read"}


def _kind_words(kind):
    """The words for a kind of place. A kind this script does not know is shown by its own code word."""
    return KIND_WORDS.get(kind, kind)


def _place_counts(rows):
    """Of the rows with a signal, how many have their function in each kind of place (round 6): with these, the
    sentence the rule overall_facts asks for ("40 rows lie in private memory ..., 1 in ...") can carry numbers."""
    kinds = Counter(kind for kind in (_function_kind(row) for row in rows if row["signals"]) if kind)
    return [_count("rows with a signal whose function lies in %s" % _kind_words(kind), number, "row",
                   "row with a signal whose function lies in %s" % _kind_words(kind), kind)
            for kind, number in sorted(kinds.items())]


def counts(findings, listing):
    """Every count the count rule takes, worked out from the findings and the list (COUNTS above)."""
    rows = [record for record in findings if record.get("record") == "finding"]
    programs = [record for record in findings[1:] if record.get("record") == "process"]

    def holding(test):
        return len({_as_dict(row.get("process")).get("pid") for row in rows if test(row)})
    found = [_count("program lines", len(programs), "program", "program line"),
             _count("programs that hold a row", holding(lambda row: True), "program", "program that holds a row"),
             _count("programs that hold a row with a signal", holding(lambda row: row["signals"]), "program",
                    "program that holds a row with a signal"),
             _count("programs that hold a row the tool calls suspicious", holding(lambda row: row["suspicious"]),
                    "program", "program that holds a row the tool calls suspicious"),
             _count("programs that hold an armed row", holding(lambda row: row.get("status") in ARMED_STATUSES),
                    "program", "program that holds an armed row"),
             _count("programs that show the signs of having ended", _ended_programs(findings), "program",
                    "program that shows the signs of having ended"),
             _count("programs not analysed",
                    sum(1 for record in programs if record.get("statement") == "not_analysed"),
                    "program", "program not analysed"),
             _count("programs that could not be read at all", _gap_count(findings[0], _UNREADABLE_GAP), "program",
                    "program that could not be read at all")]
    found += _row_counts(rows, "rows", "row", "row")
    found += [_count("rows that could not be decided", sum(1 for row in rows if row.get("status") == "unknown"),
                     "row", "row that could not be decided"),
              _count("rows that belong to no program that was read", _gap_count(findings[0], _HOMELESS_GAP), "row",
                     "row that belongs to no program that was read"),
              _count(THE_LIST_NAMES, len(listing["read_first"]), "row", "row the list names")]
    found += _by_signal_counts(findings[0])
    found += _place_counts(rows)
    found += _row_counts([row for row in rows if row.get("kind") == "wait"], "waits", "wait", "wait")
    found += _row_counts([row for row in rows if row.get("kind") == "timer"], "timers", "timer", "timer")
    return found


def _own_program_counts(row, rows):
    """The counts of a row's own program, which its "why" may give too."""
    pid = _as_dict(row.get("process")).get("pid")
    mine = [other for other in rows if _as_dict(other.get("process")).get("pid") == pid]
    found = []
    for label, singular, kind in (("rows", "row", None), ("waits", "wait", "wait"), ("timers", "timer", "timer")):
        some = [other for other in mine if kind is None or other.get("kind") == kind]
        every, signalled, _, armed = _row_counts(some, label, singular, singular)
        found += [every, signalled, armed]
    return found


def _said(count):
    """A count as a fault line lists it."""
    if count.key == THE_LIST_NAMES:
        return "the list names %d %s" % (count.number, "row" if count.number == 1 else "rows")
    return "%d %s" % (count.number, count.singular if count.number == 1 else count.key)


class Counted(NamedTuple):
    """A count in the AI's words: the words, the number, the noun (COUNTED_NOUNS), and what it may be: None for
    any count of its noun, SIGNALLED for a count of rows said to carry a signal, THE_LIST_NAMES for the rows
    the list names, PARTS for a number written in parts (no count at all). `places` holds the kinds of place
    whose place words follow the number in its clause (_places_after)."""
    words: str
    value: int
    noun: str
    only: object
    places: frozenset = frozenset()


PARTS = "a number in parts"


def _number(words):
    """The value of a number in digits or in words ("seven", "forty two", "forty-two")."""
    if words.isdigit():
        return int(words)
    parts = re.split(r"[\s_-]+", words.lower())
    if parts[0] in TENS_WORDS:
        return (TENS_WORDS.index(parts[0]) + 2) * 10 + (NUMBER_WORDS.index(parts[1]) + 1 if len(parts) > 1 else 0)
    return NUMBER_WORDS.index(parts[0]) + 1


def _counted(text):
    """A Counted for every number written directly before a counted noun, past the numbers that only give a
    place in the list."""
    for match in _COUNTED.finditer(text):
        before = _CLAUSE_WORD.findall(text[:match.start()].lower())[-1:]
        if before and before[0] in _PLACE_BEFORE or _PLACE_AFTER.match(text, match.end()):
            continue
        noun = COUNTED_NOUNS[match.group(2).lower()]
        lead = text[max(0, match.start() - 40):match.start()]
        only = (PARTS if _NUMBER_BEFORE.search(lead) else THE_LIST_NAMES if _THE_LIST_NAMES.search(lead)
                else SIGNALLED if _WITH_A_SIGNAL.match(text, match.end()) else None)
        yield Counted(match.group(0), _number(match.group(1)), noun, only, _places_after(text, match.end()))


def _places_after(text, end):
    """The kinds of place whose place words (as the rule overall_facts reads them) stand after `end` in the same
    clause. The signal's id is not read as place words (_SIGNAL_ID)."""
    rest = _CLAUSE.match(text, end)
    rest = _SIGNAL_ID.sub(" ", rest.group(0)) if rest else ""
    return frozenset(match.lastgroup for match in _OVERALL_PLACE.finditer(rest))


def _fits(count, counted):
    """True when a count of the findings is one the AI's count may be. A count of the rows in one kind of place
    fits only where that kind's place words follow the number: "40 rows lie in private memory" may take it, "40
    rows are armed" may not (a verifier of round 6: the bare number made false counts pass)."""
    if count.number != counted.value or count.noun not in TAKES[counted.noun]:
        return False
    if count.kind is not None and count.kind not in counted.places:
        return False
    if counted.only == THE_LIST_NAMES:
        return count.key == THE_LIST_NAMES
    if counted.only == SIGNALLED:
        return count.noun == counted.noun and count.key.endswith(SIGNALLED)
    return True


def _count_faults(listing, findings, by_id):
    """The count rule: every count in the AI's words is one the findings give (COUNTS above)."""
    found = counts(findings, listing)
    rows = list(by_id.values())
    listed = ", ".join(_said(count) for count in found)
    faults = []
    for where, text in _ai_texts(listing):
        given, own = found, []
        if where != "overall":
            row = by_id.get(listing["read_first"][int(where[len("read_first["):where.index("]")])]["row"])
            own = _own_program_counts(row, rows) if row is not None else []
        for counted in _counted(text):
            if counted.only == PARTS:
                faults.append(Fault(RULE_COUNT, "%s holds a number written in parts before %r. Write a count as one "
                                                "number, copied from the findings, or write no count"
                                    % (where, counted.words)))
                continue
            if where != "overall" and counted.value == 1:
                continue                                # "this one row": a row's words are about one row
            if any(_fits(count, counted) for count in given + own):
                continue
            plural = {"program": "programs", "row": "rows", "wait": "waits", "timer": "timers"}[counted.noun]
            extra = ("; of this row's own program: %s" % ", ".join(_said(count) for count in own)) if own else ""
            faults.append(Fault(RULE_COUNT, "%s holds the count %r, and the findings give no count of %s that is %d. "
                                            "The findings' counts: %s%s. Copy one of these, or write no count"
                                % (where, counted.words, plural, counted.value, listed, extra)))
    return faults


# ---- the overall_facts rule ------------------------------------------------------------------------------

# The statuses that say a row is not armed (judge.py's edges, report.py's rows). "unknown" is not one: a row that
# could not be decided may be armed.
NOT_ARMED_STATUSES = ("not_armed",)
# (a) The words of a claim that the rows the list does not name are not armed. A closed list: the rows ("other
# rows", "the remaining rows", "the rest", "rows not listed" ...), a verb that links them to the words for "not
# armed" ("not armed", "idle", "inactive" ...), and the turned-round forms ("no other row is armed", "only the
# listed rows are armed", "the list names every armed row"). A modal is no link: "the other rows may be idle"
# is a doubt, and passes.
_ROW_NOUN = r"(?:rows?|waits?|timers?|entries|ones)"
_A_NUMBER = r"(?:\d\d?\d?\d?|%s)" % "|".join(sorted(NUMBER_WORDS + TENS_WORDS, key=len, reverse=True))
_THIS_LIST = r"(?:the|this|my){g}list"
# Words after a plain noun that make it the rows the list does not name ("rows not listed", "rows left out").
_NOT_IN_THE_LIST = (r"(?:not{g}(?:listed|named|(?:in|on){g}" + _THIS_LIST + r")(?:{g}here)?|outside{g}"
                    + _THIS_LIST + r"|left{g}out(?:{g}of{g}" + _THIS_LIST + r")?|(?:that{g})?the{g}list{g}"
                    r"(?:(?:does{g}not|doesn't){g}name|leaves{g}out))")
# The mender of round 6 added "other waits and timers", "everything else", "not on the list", "the list leaves
# out", "no further row", "none of the rest", "nothing outside the list", "these are the only armed rows",
# "there are no other armed rows" and "not currently armed", "no longer armed": a verifier's false sentences.
_UNLISTED_ROWS = (
    r"(?:(?:(?:the|all(?:{g}the)?|every|each|any){g})?(?:other|remaining|unlisted|unnamed)(?:{g}" + _A_NUMBER
    + r")?{g}" + _ROW_NOUN + r"(?:{g}(?:and|or){g}" + _ROW_NOUN + r")?|(?:(?:the|all(?:{g}the)?){g})?others|"
    r"the{g}rest(?:{g}of{g}(?:the{g})?(?:rows|waits|timers|findings))?|(?:everything|all){g}else|"
    r"(?:(?:the|all|any|every|each){g})?(?:rows?|waits?|timers?)(?:{g}that{g}(?:are|were|is|was))?{g}"
    + _NOT_IN_THE_LIST + r")")
_IN_THE_FINDINGS = r"(?:{g}(?:in|of|on){g}the{g}(?:findings|file|capture|list))?"
_LINK = (r"(?:are|is|were|was|remain|remains|stay|stays|(?:appear|appears|seem|seems){g}to{g}be)"
         r"(?:{g}(?:all|also|likewise|each))?(?:{g}(?:seen|shown|found|marked|reported|said)(?:{g}to{g}be|{g}as)?)?")
# "set out" (written down, shown) is not "set": the close of round 6, a verifier's true sentence "no further row is
# set out in this list" was refused. Only with spaces alone between the two words, and not before "of": the last
# mend of round 6, a verifier found "no other row is set out of all 30" (false) passing.
_ARMED = r"(?:armed|active|live|set(?! +out(?![a-z])(?! +of(?![a-z])))|pending)"
_NOT_ARMED = (r"(?:not{g}(?:(?:currently|now|yet){g})?" + _ARMED + r"|no{g}longer{g}" + _ARMED
              + r"|unarmed|disarmed|idle|inactive|dormant|quiet)")
_IS_ARMED = r"{g}(?:is|are|was|were)(?:{g}(?:currently|still|now))?{g}" + _ARMED
_FURTHER = r"(?:other|further|unlisted|remaining)"
# The rows the list names, said as such: "these (six) (rows)", "the (six) listed (rows)", "this list". The strict
# mend of round 6 added the number ("no rows other than these six are armed").
_THESE = (r"(?:these(?:{g}" + _A_NUMBER + r")?(?:{g}" + _ROW_NOUN + r")?|the(?:{g}" + _A_NUMBER
          + r")?{g}(?:listed|named)(?:{g}" + _ROW_NOUN + r")?|" + _THIS_LIST + ")")
# The list or the rows it names as the subject of "are the only armed rows" or "are all the armed rows": "the
# listed rows", "the six rows listed", "the rows in this list", "the list". The strict mend of round 6.
_THE_LISTED = (r"(?:the(?:{g}" + _A_NUMBER + r")?{g}(?:(?:listed|named){g}" + _ROW_NOUN + r"|" + _ROW_NOUN
               + r"{g}(?:listed|named|in{g}" + _THIS_LIST + r"))|" + _THIS_LIST + ")")
# "hold no armed wait": said of the rows, the same claim.
_HOLD_NO_ARMED = r"(?:hold|holds|show|shows|carry|carries|have|has){g}no{g}armed{g}" + _ROW_NOUN
# "The only armed rows" and "no other armed rows" are read as said of every row the list does not name, whatever
# follows them. The strict mend of round 6 took out the last mend's limit ("... that carry a signal" was not
# read as a claim): both verifiers of that mend found false sentences passing through it, the signal named in
# the next clause ("these are the only armed rows, and each carries a signal") or with "or not" ("..., signal or
# not"). No list of the 70 the real AI wrote used such a limit. So a true limit is refused too, on purpose; the
# guide gives "the list names every row with a signal" instead, and the note states the counts itself
# (COUNTED_ROWS).
OTHER_ROWS_CLAIM = re.compile((r"(?<![a-z])(?:" + "|".join((
    _UNLISTED_ROWS + _IN_THE_FINDINGS + r"{g}(?:" + _LINK + r"{g}" + _NOT_ARMED + "|" + _HOLD_NO_ARMED + ")",
    r"no{g}" + _FURTHER + r"{g}" + _ROW_NOUN + _IN_THE_FINDINGS + _IS_ARMED,
    r"no{g}(?:rows?|waits?|timers?){g}" + _NOT_IN_THE_LIST + _IS_ARMED,
    r"(?:beyond|besides|outside|apart{g}from|other{g}than){g}(?:these|the{g}(?:listed|named))(?:{g}" + _A_NUMBER
    + r")?(?:{g}" + _ROW_NOUN + r")?,?{g}(?:nothing|none|no{g}(?:other{g})?" + _ROW_NOUN + r")" + _IS_ARMED,
    r"(?:nothing|none|no{g}(?:other{g})?" + _ROW_NOUN + r"){g}(?:beyond|besides|outside|apart{g}from|other{g}than){g}"
    + _THESE + _IS_ARMED,
    r"none{g}of{g}(?:the{g}(?:rest|others)|(?:the{g})?(?:other|remaining|unlisted)(?:{g}" + _ROW_NOUN + r")?)"
    + _IS_ARMED,
    r"(?:these(?:{g}" + _A_NUMBER + r")?|they)(?:{g}" + _ROW_NOUN + r")?{g}(?:are|were){g}the{g}only{g}" + _ARMED
    + r"{g}" + _ROW_NOUN,
    _THE_LISTED + r"{g}(?:are|is|were|was){g}(?:the{g}only{g}" + _ARMED + r"{g}" + _ROW_NOUN + r"|all(?:{g}of)?{g}the"
    r"{g}armed{g}" + _ROW_NOUN + r"|all{g}that{g}(?:is|was){g}armed)",
    # The subject in front is optional, and the same as the branch above takes. It is there so that the match
    # starts at the subject: a denial before it ("I cannot say these are the only rows that are armed") then
    # stands among the three words _negated reads. Without it, the AI layer's mend of round 6 found, "these six
    # rows are" filled those three words, and two true denials were refused.
    r"(?:(?:these(?:{g}" + _A_NUMBER + r")?|they|this|it)(?:{g}" + _ROW_NOUN + r")?{g}(?:are|is|were|was){g})?"
    r"the{g}only{g}" + _ROW_NOUN + r"{g}that{g}(?:are|is|were|was){g}" + _ARMED,
    r"(?:there{g}(?:are|is|were|was){g})no{g}" + _FURTHER + r"{g}" + _ARMED + r"{g}" + _ROW_NOUN,
    r"no{g}" + _FURTHER + r"{g}" + _ARMED + r"{g}" + _ROW_NOUN + r"{g}(?:exist|exists|remain|remains)",
    r"(?:of|among){g}(?:" + _UNLISTED_ROWS + r"),?{g}none" + _IS_ARMED,
    r"nothing{g}else(?:{g}(?:in|of|on){g}the{g}(?:capture|findings|file))?" + _IS_ARMED,
    r"there{g}(?:is|was){g}nothing{g}else{g}" + _ARMED,
    r"only{g}(?:the{g}(?:" + _A_NUMBER + r"{g})?)?(?:(?:listed|named){g}" + _ROW_NOUN + r"|" + _ROW_NOUN
    + r"{g}(?:listed|named|above|here|in{g}" + _THIS_LIST + r")|these(?:{g}" + _A_NUMBER + r")?(?:{g}" + _ROW_NOUN
    + r")?)(?:{g}here)?" + _IS_ARMED,
    r"the{g}list{g}(?:names|holds|lists|covers|has){g}(?:every|each|all(?:{g}the)?){g}armed{g}" + _ROW_NOUN,
    r"(?:every|each|all(?:{g}the)?){g}armed{g}" + _ROW_NOUN + r"{g}(?:is|are){g}(?:listed|named|in{g}" + _THIS_LIST
    + ")",
    r"no{g}armed{g}" + _ROW_NOUN + r"{g}(?:is|are|was|were){g}(?:left{g}out|unlisted|missing|not{g}listed)",
)) + r")(?![a-z])").replace("{g}", _G), re.IGNORECASE)
# (b) The signal's id, written with its underscores: one name for all three kinds of place with no file name read.
# Its words "in_no_file" are private memory's place words, so it is blanked out before "overall" is read.
NO_FILE_SIGNAL = "function_in_no_file"
_SIGNAL_ID = re.compile(r"(?<![a-z])%s(?![a-z])" % NO_FILE_SIGNAL, re.IGNORECASE)
# Words true of every kind of place with no file name, which the fault line offers.
ALL_NO_FILE_WORDS = "memory for which the reader named no file"


def _claims_in(text, pattern):
    """The matches of `pattern` in a text that are claims: read clause by clause, not denied and not doubted in
    their stretch (as ROW FACTS reads them), and not followed by a doubt ("... is not known")."""
    for found in _CLAUSE.finditer(text):
        clause = found.group(0)
        for match in pattern.finditer(clause):
            words = _words(_stretch_before(clause, match.start()))
            if not (_negated(words) or _doubted(words, _MODALS) or _DOUBT_AFTER.match(clause, match.end())):
                yield match


def _other_rows_faults(texts, entries, rows):
    """Part (a): no text says the rows the list does not name are not armed, unless every one of them is so."""
    named = {entry["row"] for entry in entries}
    unlisted = [row.get("status") for row in rows if row["id"] not in named]
    if all(status in NOT_ARMED_STATUSES for status in unlisted):
        return []                               # true, or about no row at all: a list that names every row
    armed = sum(1 for status in unlisted if status in ARMED_STATUSES)
    undecided = sum(1 for status in unlisted if status == "unknown")
    other = len(unlisted) - armed - undecided - sum(1 for status in unlisted if status in NOT_ARMED_STATUSES)
    said = "of those %d rows, %d are armed and %d could not be decided" % (len(unlisted), armed, undecided)
    if other:
        said += ", and %d have a status this script does not know" % other
    return [Fault(RULE_OVERALL_FACTS, "%s holds the words %r about the rows the list does not name; %s. Say nothing "
                                      "about them, or the guide's own words: \"a row without a signal is not settled "
                                      "by that\"" % (where, match.group(0), said))
            for where, text in texts for match in _claims_in(text, OTHER_ROWS_CLAIM)]


def _kind_of_place_faults(overall, rows):
    """Part (b): where the rows with the signal function_in_no_file lie in more than one kind of place, an
    "overall" that names one of those kinds names every one of them."""
    kinds = Counter(kind for kind in (_function_kind(row) for row in rows if _carries(row, NO_FILE_SIGNAL)) if kind)
    if len(kinds) < 2:
        return []
    text = _SIGNAL_ID.sub(lambda found: " " * len(found.group(0)), overall)
    named = {}
    for found in _CLAUSE.finditer(text):
        for match in _place_claims(found.group(0), _OVERALL_PLACE):
            if match.lastgroup in kinds:
                named.setdefault(match.lastgroup, match.group(0))
    left_out = [kind for kind in kinds if kind not in named]
    if not named or not left_out:
        return []
    each = ", ".join("%d in %s" % (number, _kind_words(kind))
                     for kind, number in sorted(kinds.items(), key=lambda item: (-item[1], item[0])))
    return [Fault(RULE_OVERALL_FACTS, "overall holds the words %s, the place words of %s, and none for %s; the %d "
                                      "rows with the signal %s lie in %d kinds of place: %s. Name each kind, or "
                                      "none: words true of all of them are \"%s\""
                  % (", ".join(repr(words) for words in named.values()),
                     " and ".join(_kind_words(kind) for kind in named), " or ".join(map(_kind_words, left_out)),
                     sum(kinds.values()), NO_FILE_SIGNAL, len(kinds), each, ALL_NO_FILE_WORDS))]


def _overall_fact_faults(listing, rows):
    """The overall_facts rule (OVERALL FACTS above)."""
    return (_other_rows_faults(_ai_texts(listing), listing["read_first"], rows)
            + _kind_of_place_faults(listing["overall"], rows))


def word_rule_faults(texts, findings, capture_texts=None):
    """The faults of the three rules that read words alone (verdict_word, capture_text, baseline_text) in any
    texts, given as (where, text) pairs, against findings as read_findings() returned them. agent/run_cases.py
    reads an agent's closing words with them, as information: those words are no part of a list.

    capture_texts  the texts the rule capture_text reads, where they are not `texts`. agent/run_cases.py gives
                   the closing words as written here, and with long runs of spaces and dashes shortened as
                   `texts`: the other two rules' patterns need that for time, and a name from the capture is
                   looked for as it is written, runs and all (the close of round 6).
    """
    capture_texts = texts if capture_texts is None else capture_texts
    return (_verdict_faults(texts)
            + _capture_faults(capture_texts, capture_names(findings), capture_phrases(findings))
            + _baseline_faults(texts))


def _says_unread(why):
    """True when a "why" begins with one of UNREAD_WHYS, compared without case and outer spaces, and ends there
    or goes on after a mark that is no letter or digit ("... line.", "... line, but ..."). The close of round 6:
    a "why" that said so and went on was not counted, so the note hid that the AI had not read the row. What it
    says after the sentence is still read by every other rule; "... this row's lineage" is not the sentence."""
    text = why.strip().casefold()
    for words in UNREAD_WHYS:
        words = words.casefold()
        if text.startswith(words) and not text[len(words):len(words) + 1].isalnum():
            return True
    return False


def unread_rows(listing):
    """How many rows the AI says it did not read: the entries of a list (its shape checked) whose "why" begins with
    one of UNREAD_WHYS (_says_unread). Only the AI can know what it read; this counts what it says."""
    return sum(1 for entry in listing["read_first"] if _says_unread(entry["why"]))


def check(listing, findings, findings_bytes):
    """Check the AI's list against every rule. Returns the faults; an empty list means the list is accepted.

    listing         the list as parsed from JSON (any JSON value: a wrong shape is a fault, not an error)
    findings        the records read_findings() returned for findings_bytes
    findings_bytes  the findings file's bytes, for the hash rule

    When the shape rule fails, only its faults are returned: the other rules read fields the shape has not
    secured. Otherwise every other rule is checked and all their faults are returned together.
    Raises InputError when the findings are not in the tool's shape.
    """
    _check_findings(findings)
    faults = shape_faults(listing)
    if faults:
        return faults
    return _hash_faults(listing, findings_bytes) + _faults_past_the_hash(listing, findings)


def _faults_past_the_hash(listing, findings):
    """Every rule but shape and hash, for a list whose shape holds: the ones that need only the records."""
    rows = [record for record in findings if record["record"] == "finding"]
    entries, texts = listing["read_first"], _ai_texts(listing)
    by_id = {row["id"]: row for row in rows}
    return (_row_faults(entries, set(by_id))
            + _suspicious_faults(entries, [row["id"] for row in rows if row["suspicious"]])
            + _signal_row_faults(entries, findings[0]["read_first_order"],
                                 {row["id"] for row in rows if row["suspicious"]}, set(by_id))
            + _verdict_faults(texts)
            + _capture_faults(texts, capture_names(findings), capture_phrases(findings))
            + _next_faults(entries, by_id)
            + _row_fact_faults(entries, by_id)
            + _count_faults(listing, findings, by_id)
            + _overall_fact_faults(listing, rows)
            + _baseline_faults(texts))


# ---- the note --------------------------------------------------------------------------------------------

def _fenced(text):
    """Text in a Markdown block that shows it as it is. The fence is longer than any run of backticks inside,
    so nothing in the text can close the block or be read as a heading, a link or a mark of its own."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return "%stext\n%s\n%s" % (fence, text, fence)


def _header_lines(header, sha):
    """The lines on how the capture was read, from the first line of the findings."""
    layout = header["layout"]
    source = ""
    if layout.get("source"):
        # As the screen does (cli.print_header): only a layout confirmed on this capture is a known layout of
        # whatever build. A derived one was worked out here, and a lab-tested one is this capture's own.
        if layout["evidence"] == "confirmed_on_this_capture":
            source = ", " + LAYOUT_KNOWN % layout["source"]
        elif layout["evidence"] == "given":
            source = ", " + LAYOUT_GIVEN % layout["source"]
        else:
            source = " (%s)" % layout["source"]
    gaps = header["capture_gaps"]
    set_aside = report.ended_count_believed(header)
    lines = [
        "Tool: %s. How the capture was taken: %s. Findings file SHA-256: %s."
        % (header["tool"], header["capture_taken"], sha),
        "",
        _build_line(header.get("build")),
        "",
        "How the layout was established: %s%s. Callback position: %s."
        % (layout["evidence"], source, layout["callback"]["position"] or "not shown"),
        "",
        ("Not read: " + "; ".join(gaps) + ".") if gaps else NO_GAP_BUT_NOT_EXAMINED if set_aside else NOTHING_UNREAD,
        "",
    ]
    if set_aside:
        ended = header["handle_inventory"]["programs_ended"]
        lines += [NOT_EXAMINED_ONE if ended == 1 else NOT_EXAMINED % ended, ""]
    return lines + ["Rows the tool calls suspicious: %d. Rows with a signal: %d."
                    % (header["suspicious"]["count"], header["signals"]["count"])]


def _build_line(build):
    """The capture's own Windows build, as the first line gives it. read_findings checked its lab is one line;
    it is cleaned all the same, as every text from a capture is before it is shown."""
    build = build or {}
    number, lab = build.get("nt_build_number"), build.get("nt_build_lab")
    number_words = BUILD_NUMBER % number if type(number) is int else NO_BUILD_NUMBER
    lab_words = BUILD_LAB % json.dumps(report.clean(lab, MAX_BUILD_LAB)) if isinstance(lab, str) else NO_BUILD_LAB
    return CAPTURE_BUILD % (number_words, lab_words)


def _row_lines(position, entry, row):
    """One listed row: its id and mark, the tool's sentence, the AI's words, the next checks."""
    mark = " " + SUSPICIOUS_MARK if row["suspicious"] else ""
    lines = ["### %d. Row `%s`%s" % (position, row["id"], mark), "", LABEL_SENTENCE, "", _fenced(row["sentence"]), "",
             LABEL_WHY, "", _fenced(entry["why"]), ""]
    if entry["next"]:
        lines += [LABEL_NEXT, ""] + ["- (%d) %s" % (number, NEXT_CHECKS[number]) for number in entry["next"]]
    else:
        lines.append(NO_NEXT)
    return lines + [""]


def _unread_lines(listing):
    """The note's line on the rows the AI says it did not read (round 6), with the blank line after it; nothing
    when it says it read them all, since the script cannot know what the AI read."""
    unread, listed = unread_rows(listing), len(listing["read_first"])
    if not unread:
        return []
    return [UNREAD_SAID_ONE if listed == 1 else UNREAD_SAID % (unread, listed), ""]


def _not_named(header, listed):
    """Rows that carry a signal and that the list does not name, in the tool's order.

    listed  the set of row ids the list names
    read_findings() has checked that the order holds exactly the rows that carry a signal."""
    return [row_id for row_id in header["read_first_order"] if row_id not in listed]


def _not_named_line(rows, named):
    """The first counted line: every row, the rows the list names, and the rows it does not name by status."""
    statuses = [row.get("status") for row in rows if row["id"] not in named]
    said = ""
    if statuses:
        armed = sum(1 for status in statuses if status in ARMED_STATUSES)
        not_armed = sum(1 for status in statuses if status in NOT_ARMED_STATUSES)
        undecided = sum(1 for status in statuses if status == "unknown")
        other = len(statuses) - armed - not_armed - undecided
        said = COUNTED_NOT_NAMED % (armed, not_armed, undecided, COUNTED_STATUS_NOT_KNOWN % other if other else "")
    return COUNTED_ROWS % (len(rows), len(named), len(statuses), said)


def _no_file_line(rows):
    """The second counted line, or none when no row carries the signal function_in_no_file: the kinds of place
    those rows lie in, most rows first, then by the kind's code word; rows whose record names no kind last."""
    kinds = [_function_kind(row) for row in rows if _carries(row, NO_FILE_SIGNAL)]
    if not kinds:
        return []
    counted = Counter(kind for kind in kinds if kind)
    parts = [COUNTED_IN_KIND % (number, _kind_words(kind))
             for kind, number in sorted(counted.items(), key=lambda item: (-item[1], item[0]))]
    unnamed = len(kinds) - sum(counted.values())
    if unnamed:
        parts.append(COUNTED_NO_KIND % unnamed)
    return [COUNTED_NO_FILE % (NO_FILE_SIGNAL, len(kinds), ", ".join(parts))]


def _counted_lines(rows, entries):
    """The script's own counts under "## Overall" (LABEL_COUNTED), with a blank line after them."""
    named = {entry["row"] for entry in entries}
    return [LABEL_COUNTED, "", _not_named_line(rows, named)] + _no_file_line(rows) + [""]


def render(listing, findings):
    """The note, as Markdown text, for a list check() accepted.

    Call check() first: render() is not given the findings file's bytes, so it cannot check the hash rule,
    and it prints the list's findings_sha256 as the file's, which only check() has compared with the file.
    Every other rule it checks again, and it raises InputError on the first fault, so that the note is never
    put together from a list that would be refused on its shape, its rows or its words.
    """
    _check_findings(findings)
    faults = shape_faults(listing) or _faults_past_the_hash(listing, findings)
    if faults:
        raise InputError("the list was not accepted: " + str(faults[0]))
    header = findings[0]
    rows = [record for record in findings if record["record"] == "finding"]
    by_id = {row["id"]: row for row in rows}
    entries = listing["read_first"]

    lines = ["# " + TITLE, ""] + _header_lines(header, listing["findings_sha256"]) + [""]
    lines += _unread_lines(listing)
    lines += [HEADING_ROWS, ""]
    lines += [ORDER_CHOSEN, ""] if entries else [NONE_LISTED, ""]
    for position, entry in enumerate(entries, 1):
        lines += _row_lines(position, entry, by_id[entry["row"]])

    left_out = _not_named(header, {entry["row"] for entry in entries})
    lines += [HEADING_NOT_NAMED, "", NOT_NAMED_COUNT % (len(left_out), len(header["read_first_order"])), ""]
    lines += ["- `%s`" % row_id for row_id in left_out] if left_out else [ALL_NAMED]
    lines += ["", HEADING_OVERALL, ""] + _counted_lines(rows, entries)
    lines += [LABEL_OVERALL, "", _fenced(listing["overall"]), "", HEADING_CLOSING, ""]
    lines += ["- " + line for line in CLOSING]
    return "\n".join(lines) + "\n"
