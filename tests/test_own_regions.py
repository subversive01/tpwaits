#!/usr/bin/env python3
"""The memory regions of one program, as the tool's own reader walks them (tpwaits/own/regions.py).

Run: python3 -I tests/test_own_regions.py

Made-up data only: trees of region records in a made-up kernel memory (tests/_made_regions.py), under two
made-up layouts whose offsets all differ, so nothing can be read at a built-in place. Every expected value is
worked out by hand from the record definitions, in the comment beside it, not by running the reader.

When Microsoft's two kernel symbol files are here (TPWAITS_TEST_SYMBOLS, else <repo>/symbols), a small tree is
also laid out at the real offsets and walked, and every name the reader asks for must be found in both. When
they are not here, those tests are SKIPPED with the reason. Nothing from them is printed.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)
import _made_regions as made                                  # noqa: E402
from _made_regions import LAYOUT_A, LAYOUT_B, Kernel, MadeMemory, MadeSymbols  # noqa: E402

from tpwaits.own import needs, regions as own                 # noqa: E402
from tpwaits.source import NotInCapture, Region               # noqa: E402

# Kernel addresses for the made-up records, and one program's kernel record.
K = 0xFFFFA00000000000
EPROCESS = 0xFFFFB00000000000
FILES = 0xFFFFC00000000000          # the records on the way to a file name, and the name's text
USER = 0x00007FF600000000           # a user address: never a place a kernel pointer may lead


def vad_at(index):
    return K + index * 0x1000


def starts(found):
    """The start of each region as the number put into it (start page >> 8, see seven())."""
    return [region.start() >> 20 for region in found]


def seven(memory, symbols, break_at=None):
    """The tree of seven regions used for the orders. Each region is named by a number n from 1 to 7; its first
    page is n << 8, so its start is n << 20 and the in-order (ascending) walk gives 1 to 7.

                    4
               2         6
             1   3     5   7

    break_at: the number of a region whose record is left out of memory (its parent still points at it).
    Returns the tree's node addresses by number."""
    nodes = {n: made.node_of(symbols, vad_at(n)) for n in range(1, 8)}
    children = {4: (2, 6), 2: (1, 3), 6: (5, 7)}
    for n in range(1, 8):
        if n == break_at:
            continue
        left, right = children.get(n, (None, None))
        made.write_region(memory, symbols, vad_at(n), n << 8, (n << 8) + 0xF,
                          left=nodes[left] if left else 0, right=nodes[right] if right else 0)
    made.write_process(memory, symbols, EPROCESS, nodes[4])
    return nodes


def walk(symbols, build, **options):
    memory = MadeMemory()
    build(memory, symbols)
    return own.regions(Kernel(memory, symbols), EPROCESS, **options)


# ---- the order of the walk (rules A11 and A34) ---------------------------------------------------------------

# Worked out by hand on the tree above. Ascending would be 1 2 3 4 5 6 7; the lab ruled it out, and each of the
# four below differs from it and from the three others.
EXPECTED_ORDERS = {
    own.PARENT_LEFT_RIGHT: [4, 2, 1, 3, 6, 5, 7],     # a node, then all of its left side, then its right side
    own.PARENT_RIGHT_LEFT: [4, 6, 7, 5, 2, 3, 1],     # a node, then all of its right side, then its left side
    own.LEVEL_FROM_LEFT: [4, 2, 6, 1, 3, 5, 7],       # the root; the second level left to right; the third
    own.LEVEL_FROM_RIGHT: [4, 6, 2, 7, 5, 3, 1],      # the same levels, each right to left
}


class TheOrder(unittest.TestCase):

    def test_each_named_order_on_seven_regions_under_both_layouts(self):
        for symbols in (LAYOUT_A, LAYOUT_B):
            for order, expected in EXPECTED_ORDERS.items():
                with self.subTest(layout=symbols is LAYOUT_A and "A" or "B", order=order):
                    self.assertEqual(starts(walk(symbols, seven, order=order)), expected)

    def test_the_four_orders_are_told_apart_and_none_is_ascending(self):
        found = [tuple(value) for value in EXPECTED_ORDERS.values()]
        self.assertEqual(len(set(found)), 4)
        self.assertNotIn((1, 2, 3, 4, 5, 6, 7), found)
        self.assertEqual(set(own.ORDERS), set(EXPECTED_ORDERS))

    def test_the_default_order_is_parent_then_left_then_right(self):
        self.assertEqual(own.WALK_ORDER, own.PARENT_LEFT_RIGHT)
        self.assertEqual(starts(walk(LAYOUT_A, seven)), EXPECTED_ORDERS[own.PARENT_LEFT_RIGHT])

    def test_an_order_that_is_not_named_is_refused(self):
        with self.assertRaises(ValueError) as caught:
            walk(LAYOUT_A, seven, order="ascending")
        self.assertIn("ascending", str(caught.exception))


# ---- the shape of one region --------------------------------------------------------------------------------

class OneRegion(unittest.TestCase):

    def one(self, symbols, start_page, end_page, **fields):
        def build(memory, symbols):
            node = made.write_region(memory, symbols, vad_at(1), start_page, end_page, **fields)
            made.write_process(memory, symbols, EPROCESS, node)
        found = walk(symbols, build)
        self.assertEqual(len(found), 1)
        self.assertIsInstance(found[0], Region)
        return found[0]

    def test_a_tree_of_one_region(self):
        for symbols in (LAYOUT_A, LAYOUT_B):
            with self.subTest(layout=symbols is LAYOUT_A and "A" or "B"):
                # Pages 0x7FF612340 to 0x7FF612342: the first byte is page * 4096, the last is the last byte of
                # the last page.
                region = self.one(symbols, 0x7FF612340, 0x7FF612342, private=True)
                self.assertEqual(region.start(), 0x7FF612340000)
                self.assertEqual(region.end(), 0x7FF612342FFF)
                self.assertTrue(region.private())

    def test_a_region_that_is_not_private_says_so(self):
        region = self.one(LAYOUT_A, 0x10, 0x10, private=False)
        self.assertFalse(region.private())

    def test_every_region_ends_on_the_last_byte_of_a_page(self):
        # Rule A35. A region of one page: start 0x10 * 4096 = 0x10000, end 0x10FFF.
        region = self.one(LAYOUT_B, 0x10, 0x10)
        self.assertEqual((region.start(), region.end()), (0x10000, 0x10FFF))

    def test_the_high_parts_of_the_page_numbers(self):
        # Page 0x700001000 = High 0x07 above bits 32, low 0x00001000. Start = 0x700001000 * 0x1000 =
        # 0x700001000000. End page 0x700002FFF: end = 0x700002FFF * 0x1000 + 0xFFF = 0x700002FFFFFF. Both lie in
        # the user half (below 0x800000000000), so the region is listed.
        for symbols in (LAYOUT_A, LAYOUT_B):
            with self.subTest(layout=symbols is LAYOUT_A and "A" or "B"):
                region = self.one(symbols, 0x700001000, 0x700002FFF)
                self.assertEqual(region.start(), 0x700001000000)
                self.assertEqual(region.end(), 0x700002FFFFFF)

    def test_the_high_part_is_not_ignored_when_the_low_part_is_zero(self):
        # Page 0x100000000: High 1, low 0. Start 0x100000000 * 0x1000 = 0x100000000000.
        region = self.one(LAYOUT_A, 0x100000000, 0x100000000)
        self.assertEqual(region.start(), 0x100000000000)
        self.assertEqual(region.end(), 0x100000000FFF)


class TheRoot(unittest.TestCase):

    def test_no_tree_gives_no_regions(self):
        def build(memory, symbols):
            made.write_process(memory, symbols, EPROCESS, 0)
        self.assertEqual(walk(LAYOUT_A, build), [])

    def test_a_root_pointer_not_in_the_capture_is_one_plain_failure_for_the_program(self):
        # Nothing at all is put into memory: the program's record cannot be read.
        with self.assertRaises(NotInCapture) as caught:
            walk(LAYOUT_A, lambda memory, symbols: None)
        self.assertIn("region tree", caught.exception.text)
        self.assertIn("0x%x" % EPROCESS, caught.exception.text)

    def test_a_program_record_that_is_not_a_kernel_address_is_refused_without_a_read(self):
        memory = MadeMemory()
        with self.assertRaises(NotInCapture) as caught:
            own.regions(Kernel(memory, LAYOUT_A), USER)
        self.assertIn("not a kernel address", caught.exception.text)
        self.assertEqual(memory.reads, [])

    def test_the_program_record_may_be_given_in_its_48_bit_form(self):
        # Rule A29: the facts give a program's record with the top 16 bits clear.
        memory = MadeMemory()
        seven(memory, LAYOUT_A)
        found = own.regions(Kernel(memory, LAYOUT_A), EPROCESS & 0xFFFFFFFFFFFF)
        self.assertEqual(len(found), 7)

    def test_a_root_that_is_not_a_kernel_address_is_one_failed_region(self):
        def build(memory, symbols):
            made.write_process(memory, symbols, EPROCESS, USER)
        found = walk(LAYOUT_A, build)
        self.assertEqual(len(found), 1)
        with self.assertRaises(NotInCapture) as caught:
            found[0].start()
        self.assertIn("not a kernel address", caught.exception.text)


# ---- a damaged node, and hostile trees ----------------------------------------------------------------------

class Damaged(unittest.TestCase):

    def failed(self, region, words):
        """The region is a failed one: start, end and private raise NotInCapture with plain text holding
        `words`; file_name gives None."""
        for method in (region.start, region.end, region.private):
            with self.assertRaises(NotInCapture) as caught:
                method()
            self.assertIn(words, caught.exception.text)
            self.assertNotIn("Traceback", caught.exception.text)
        self.assertIsNone(region.file_name())

    def test_a_damaged_node_in_the_middle_is_one_failed_region_and_the_walk_goes_on(self):
        # Region 2 is left out. Parent, left, right: 4, then 2 (failed: its children 1 and 3 cannot be found),
        # then 6, 5, 7.
        for symbols in (LAYOUT_A, LAYOUT_B):
            with self.subTest(layout=symbols is LAYOUT_A and "A" or "B"):
                found = walk(symbols, lambda memory, symbols: seven(memory, symbols, break_at=2))
                self.assertEqual(len(found), 5)
                self.assertEqual(found[0].start() >> 20, 4)
                self.failed(found[1], "not in the capture")
                self.assertIn("0x%x" % vad_at(2), self._text(found[1]))
                self.assertEqual([region.start() >> 20 for region in found[2:]], [6, 5, 7])

    def test_a_damaged_node_keeps_its_place_in_a_level_walk(self):
        # Level by level from the left: 4, 2 (failed), 6, then 5 and 7 (1 and 3 hang under the failed 2).
        found = walk(LAYOUT_A, lambda memory, symbols: seven(memory, symbols, break_at=2),
                     order=own.LEVEL_FROM_LEFT)
        self.assertEqual(found[0].start() >> 20, 4)
        self.failed(found[1], "not in the capture")
        self.assertEqual([region.start() >> 20 for region in found[2:]], [6, 5, 7])

    def test_a_child_pointer_that_loops_back_ends_that_branch_and_is_seen(self):
        # Region 7 (the last in parent-left-right order) points back at the root as its right child. The seven
        # regions are listed once each, then one failed region names the loop.
        def build(memory, symbols):
            nodes = seven(memory, symbols)
            made.write_region(memory, symbols, vad_at(7), 7 << 8, (7 << 8) + 0xF, right=nodes[4])
        for symbols in (LAYOUT_A, LAYOUT_B):
            with self.subTest(layout=symbols is LAYOUT_A and "A" or "B"):
                found = walk(symbols, build)
                self.assertEqual([region.start() >> 20 for region in found[:7]], [4, 2, 1, 3, 6, 5, 7])
                self.assertEqual(len(found), 8)
                self.failed(found[7], "loop")

    def test_a_node_that_is_its_own_child_does_not_loop_for_ever(self):
        def build(memory, symbols):
            node = made.node_of(symbols, vad_at(1))
            made.write_region(memory, symbols, vad_at(1), 0x10, 0x10, left=node, right=node)
            made.write_process(memory, symbols, EPROCESS, node)
        found = walk(LAYOUT_A, build)
        # The region itself, then each of its two child pointers met as a loop.
        self.assertEqual(len(found), 3)
        self.assertEqual(found[0].start(), 0x10000)
        self.failed(found[1], "loop")
        self.failed(found[2], "loop")

    def test_a_shared_child_is_listed_once_and_named_for_what_is_known(self):
        # Made-up tree: the root 4 has children 2 and 6, and both 2.Left and 6.Left point at 1. There is no loop,
        # only a node met twice. Parent, left, right: 4, 2, 1, then 6, whose left (1 again) is one failure, after
        # which 6 has no right child. So 4, 2, 1, 6, then the failure.
        def build(memory, symbols):
            nodes = {n: made.node_of(symbols, vad_at(n)) for n in (1, 2, 4, 6)}
            made.write_region(memory, symbols, vad_at(4), 4 << 8, 4 << 8, left=nodes[2], right=nodes[6])
            made.write_region(memory, symbols, vad_at(2), 2 << 8, 2 << 8, left=nodes[1])
            made.write_region(memory, symbols, vad_at(6), 6 << 8, 6 << 8, left=nodes[1])
            made.write_region(memory, symbols, vad_at(1), 1 << 8, 1 << 8)
            made.write_process(memory, symbols, EPROCESS, nodes[4])
        found = walk(LAYOUT_A, build)
        self.assertEqual([region.start() >> 20 for region in found[:4]], [4, 2, 1, 6])
        self.assertEqual(len(found), 5)
        text = self._text(found[4])
        self.assertIn("a loop or a shared node", text)
        self.assertIn("0x%x" % made.node_of(LAYOUT_A, vad_at(1)), text)
        self.assertNotIn("has a loop", text)

    def test_the_node_limit_is_per_program_two_programs_sharing_one_tree_each_list_it_whole(self):
        # NODE_LIMIT and the name budget bound one walk, so one program. Two programs whose roots are the same
        # seven-region tree each get the whole tree with a limit of 7: nothing is carried from one walk to the
        # next. (A whole capture is bounded by tpwaits/own/source.py; tests/test_run_limits.py holds that.)
        memory = MadeMemory()
        nodes = seven(memory, LAYOUT_A)
        second = EPROCESS + 0x10000
        made.write_process(memory, LAYOUT_A, second, nodes[4])
        kernel = Kernel(memory, LAYOUT_A)
        for program in (EPROCESS, second):
            with self.subTest(program=hex(program)):
                self.assertEqual(starts(own.regions(kernel, program, limit=7)), [4, 2, 1, 3, 6, 5, 7])

    def test_a_tree_without_a_loop_has_no_failed_region(self):
        found = walk(LAYOUT_A, seven)
        self.assertEqual(len(found), 7)
        for region in found:
            region.start()

    def test_a_child_pointer_that_is_not_a_kernel_address_is_not_read(self):
        # Region 6's right child (7) is replaced by a user address. That one place fails; the rest is listed.
        def build(memory, symbols):
            nodes = seven(memory, symbols)
            made.write_region(memory, symbols, vad_at(6), 6 << 8, (6 << 8) + 0xF, left=nodes[5], right=USER)
            memory.put(USER, b"\x00" * 0x100)       # readable, so only the address check can refuse it
        memory = MadeMemory()
        build(memory, LAYOUT_A)
        found = own.regions(Kernel(memory, LAYOUT_A), EPROCESS)
        self.assertEqual([region.start() >> 20 for region in found[:6]], [4, 2, 1, 3, 6, 5])
        self.failed(found[6], "not a kernel address")
        self.assertIn("0x%x" % USER, self._text(found[6]))
        self.assertFalse([read for read in memory.reads if read[0] < 0xFFFF800000000000])

    def test_the_node_limit_reached_is_one_failed_region_at_the_end(self):
        # A limit of 3 on the tree of seven: 4, 2, 1 are read, then the walk stops and says so.
        found = walk(LAYOUT_A, seven, limit=3)
        self.assertEqual([region.start() >> 20 for region in found[:3]], [4, 2, 1])
        self.assertEqual(len(found), 4)
        self.failed(found[3], "limit of 3")

    def test_a_tree_exactly_at_the_limit_is_whole_and_has_no_failed_region(self):
        found = walk(LAYOUT_A, seven, limit=7)
        self.assertEqual(starts(found), [4, 2, 1, 3, 6, 5, 7])

    def test_the_default_limit_is_far_above_a_real_program(self):
        # A real program has up to a few thousand regions.
        self.assertGreaterEqual(own.NODE_LIMIT, 100000)

    def test_a_deep_tree_is_walked_without_recursion(self):
        # A chain of left children deeper than Python's recursion limit: a recursive walk would fail.
        # Each left child lies below its parent, as in any region tree: the root is page `depth`, the deepest
        # node page 1, so the walk ends at the region of page 1.
        depth = sys.getrecursionlimit() + 500

        def build(memory, symbols):
            below = 0
            for page in range(1, depth + 1):
                below = made.write_region(memory, symbols, K + page * 0x100, page, page, left=below)
            made.write_process(memory, symbols, EPROCESS, below)
        for order in own.ORDERS:
            with self.subTest(order=order):
                found = walk(LAYOUT_A, build, order=order)
                self.assertEqual(len(found), depth)
                self.assertEqual(found[0].start(), depth * 0x1000)
                self.assertEqual(found[-1].start(), 0x1000)

    @staticmethod
    def _text(region):
        try:
            region.start()
        except NotInCapture as error:
            return error.text
        return ""


# ---- a record that cannot be a region is set aside ----------------------------------------------------------
# The region tree is a search tree of ranges that do not overlap, in the user half: everything under a region's
# left pointer lies below its start, everything under its right pointer above its end. A record that breaks
# that cannot be a region (on a running machine the tree changes while memory is copied, so a pointer can lead
# to bytes that are no region record). Such a record is one failed region, and its children are not followed.

USER_HALF_END = 1 << 47                 # the first address past the user half (64-bit Windows, 48-bit addresses)


def text_of(region):
    """The text of a failed region, or None for a region that was read."""
    try:
        region.start()
    except NotInCapture as error:
        return error.text
    return None


class TheBounds(unittest.TestCase):

    def assert_set_aside(self, region, vad, why):
        text = text_of(region)
        self.assertIsNotNone(text, "the record was listed as a region")
        self.assertIn("0x%x" % vad, text)
        self.assertIn(why, text)
        self.assertIn("set aside", text)
        self.assertEqual(region.failure_kind(), own.SET_ASIDE)
        self.assertNotIn("\n", text)

    def one(self, start_page, end_page, symbols=LAYOUT_A):
        def build(memory, symbols):
            made.write_process(memory, symbols, EPROCESS,
                               made.write_region(memory, symbols, vad_at(1), start_page, end_page))
        found = walk(symbols, build)
        self.assertEqual(len(found), 1)
        return found[0]

    def test_a_record_that_ends_before_it_starts_is_set_aside(self):
        # Start page 0x20, end page 0x10: start 0x20000, end 0x10FFF.
        for symbols in (LAYOUT_A, LAYOUT_B):
            with self.subTest(layout=symbols is LAYOUT_A and "A" or "B"):
                self.assert_set_aside(self.one(0x20, 0x10, symbols), vad_at(1), "ends before it starts")

    def test_a_record_outside_the_user_half_is_set_aside(self):
        # Start page 0xFF_FFFFFFFF: start 0xFFFFFFFFFF000, far above the user half. Then a record that starts on
        # the user half's last page (0x7FFFFFFFF, first byte 0x7FFFFFFFF000) and ends one page past it.
        self.assert_set_aside(self.one(0xFFFFFFFFFF, 0xFFFFFFFFFF), vad_at(1), "outside the user half")
        self.assert_set_aside(self.one(0x7FFFFFFFF, 0x800000000), vad_at(1), "outside the user half")

    def test_the_first_and_the_last_page_of_the_user_half_are_regions(self):
        self.assertEqual(self.one(0, 0).start(), 0)
        last = self.one(0x7FFFFFFFF, 0x7FFFFFFFF)
        self.assertEqual((last.start(), last.end()), (0x7FFFFFFFF000, USER_HALF_END - 1))
        self.assertIsNone(last.failure_kind())

    def test_a_giant_record_is_set_aside_and_its_children_are_not_followed(self):
        # Region 2 (the root's left child) is made to span pages 0 to 0x40F, over the root 4 (pages 0x400 to
        # 0x40F): it reaches past the root's start, so it cannot lie on the root's left. Its children 1 and 3 are
        # never read. Parent, left, right: 4, then 2 set aside, then 6, 5, 7.
        def build(memory, symbols):
            nodes = seven(memory, symbols)
            made.write_region(memory, symbols, vad_at(2), 0, (4 << 8) + 0xF, left=nodes[1], right=nodes[3])
        memory = MadeMemory()
        build(memory, LAYOUT_A)
        found = own.regions(Kernel(memory, LAYOUT_A), EPROCESS)
        self.assertEqual(len(found), 5)
        self.assertEqual(found[0].start() >> 20, 4)
        self.assert_set_aside(found[1], vad_at(2), "the range its place in the tree allows")
        self.assertEqual(starts(found[2:]), [6, 5, 7])
        self.assertFalse([read for read in memory.reads if read[0] in (vad_at(1), vad_at(3))])

    def test_a_left_child_above_its_parent_and_a_right_child_below_it_are_set_aside(self):
        # Region 1 (2's left child) is moved to pages 0x500 to 0x50F, above 2; region 7 (6's right child) to
        # pages 0x100 to 0x10F, below 6. Both are set aside; nothing else changes.
        def build(memory, symbols):
            seven(memory, symbols)
            made.write_region(memory, symbols, vad_at(1), 5 << 8, (5 << 8) + 0xF)
            made.write_region(memory, symbols, vad_at(7), 1 << 8, (1 << 8) + 0xF)
        for order, expected in ((own.PARENT_LEFT_RIGHT, [4, 2, 1, 3, 6, 5, 7]),
                                (own.LEVEL_FROM_LEFT, [4, 2, 6, 1, 3, 5, 7])):
            with self.subTest(order=order):
                found = walk(LAYOUT_A, build, order=order)
                self.assertEqual(len(found), 7)
                for place, number in enumerate(expected):
                    if number in (1, 7):
                        self.assert_set_aside(found[place], vad_at(number), "the range its place in the tree allows")
                    else:
                        self.assertEqual(found[place].start() >> 20, number)

    def test_a_node_first_met_at_a_wrong_place_is_still_listed_at_its_true_place(self):
        # On a running machine a damaged pointer can lead to a true region from the wrong parent. Here 2's right
        # pointer leads to region 5, which lies above 4 and so cannot be in 4's left side: it is set aside
        # there. 5 is also 6's left child, its true place, and the walk comes to it again. It must be listed
        # then: a record set aside was never listed, so it is not "met twice". (Before this rule the second
        # visit was refused as "already listed", and a true region was lost for a bad pointer elsewhere.)
        def build(memory, symbols):
            nodes = seven(memory, symbols)
            made.write_region(memory, symbols, vad_at(2), 2 << 8, 2 << 8, left=nodes[1], right=nodes[5])
        found = walk(LAYOUT_A, build)
        self.assertEqual(len(found), 7)
        self.assertEqual([region.start() >> 20 for region in found[:3]], [4, 2, 1])
        self.assert_set_aside(found[3], vad_at(5), "the range its place in the tree allows")
        self.assertEqual([region.start() >> 20 for region in found[4:]], [6, 5, 7])
        self.assertTrue(all(text_of(region) is None for region in found[4:]))

    def test_a_record_set_aside_twice_is_said_twice_and_never_loops(self):
        # The same wrong pointer from two parents: 2's right and 1's right both lead to region 7, which lies
        # above 4. Each visit sets it aside; it is not followed either time, so the walk ends.
        def build(memory, symbols):
            nodes = seven(memory, symbols)
            made.write_region(memory, symbols, vad_at(2), 2 << 8, 2 << 8, left=nodes[1], right=nodes[7])
            made.write_region(memory, symbols, vad_at(1), 1 << 8, 1 << 8, right=nodes[7])
        found = walk(LAYOUT_A, build)
        aside = [region for region in found if text_of(region) is not None]
        self.assertEqual(len(aside), 2)
        for region in aside:
            self.assert_set_aside(region, vad_at(7), "the range its place in the tree allows")
        self.assertEqual([region.start() >> 20 for region in found if text_of(region) is None], [4, 2, 1, 6, 5, 7])

    def test_the_bounds_are_carried_down_more_than_one_level(self):
        # Region 3 is 2's right child, so it lies above 2, and it is in 4's left side, so it lies below 4. Moved
        # to pages 0x600 to 0x60F it is above 2 but also above 4: set aside.
        def build(memory, symbols):
            seven(memory, symbols)
            made.write_region(memory, symbols, vad_at(3), 6 << 8, (6 << 8) + 0xF)
        found = walk(LAYOUT_A, build)
        self.assertEqual(found[0].start() >> 20, 4)
        self.assertEqual(found[1].start() >> 20, 2)
        self.assertEqual(found[2].start() >> 20, 1)
        self.assert_set_aside(found[3], vad_at(3), "the range its place in the tree allows")
        self.assertEqual(starts(found[4:]), [6, 5, 7])

    def test_regions_that_touch_their_parent_are_listed(self):
        # The root is pages 0x10 to 0x1F; its left child ends on page 0xF, the page just before; its right child
        # starts on page 0x20, the page just after.
        def build(memory, symbols):
            left = made.write_region(memory, symbols, vad_at(2), 0x0, 0xF)
            right = made.write_region(memory, symbols, vad_at(3), 0x20, 0x20)
            made.write_process(memory, symbols, EPROCESS,
                               made.write_region(memory, symbols, vad_at(1), 0x10, 0x1F, left=left, right=right))
        found = walk(LAYOUT_B, build)
        self.assertEqual([(region.start(), region.end()) for region in found],
                         [(0x10000, 0x1FFFF), (0x0, 0xFFFF), (0x20000, 0x20FFF)])
        self.assertEqual([region.failure_kind() for region in found], [None] * 3)

    def test_a_child_that_overlaps_its_parent_by_one_page_is_set_aside(self):
        # The same tree, the left child now ending on page 0x10, the root's first page.
        def build(memory, symbols):
            left = made.write_region(memory, symbols, vad_at(2), 0x0, 0x10)
            made.write_process(memory, symbols, EPROCESS,
                               made.write_region(memory, symbols, vad_at(1), 0x10, 0x1F, left=left))
        found = walk(LAYOUT_A, build)
        self.assertEqual(found[0].start(), 0x10000)
        self.assert_set_aside(found[1], vad_at(2), "the range its place in the tree allows")

    # A damaged record can also be too large and still lie inside the user half and inside its place. Then the
    # true regions below it do not fit beside it, they lie INSIDE it. The record they lie inside is set aside
    # too, so it is not left as the only line that holds their addresses.

    def test_a_root_too_large_but_inside_the_user_half_is_set_aside_with_the_regions_inside_it(self):
        # The root spans pages 0 to 0x7FFFFFFFE (0x0 to 0x7FFFFFFFEFFF, all but the user half's last page); its
        # true children lie inside it: page 0x10 on its left, pages 0x7FF000000 to 0x7FF00000F on its right.
        # The kernel counts 3. Nothing is listed: the root, set aside for the region at vad_at(2) inside it,
        # then its two children, then the count's line.
        def build(memory, symbols):
            left = made.write_region(memory, symbols, vad_at(2), 0x10, 0x10)
            right = made.write_region(memory, symbols, vad_at(3), 0x7FF000000, 0x7FF00000F)
            made.write_process(memory, symbols, EPROCESS,
                               made.write_region(memory, symbols, vad_at(1), 0, 0x7FFFFFFFE, private=True,
                                                 left=left, right=right))
        found = counted(3, build)
        self.assertEqual([region.failure_kind() for region in found],
                         [own.SET_ASIDE, own.SET_ASIDE, own.SET_ASIDE, own.NOT_WHOLE])
        self.assert_set_aside(found[0], vad_at(1), "holds the region record at 0x%x" % vad_at(2))
        self.assertEqual(text_of(found[3]), NOT_WHOLE % (3, 0))
        # Where a place leaves no room (left of a region that starts at 0), the text says so in words, not as a
        # range that runs backwards.
        for region in found:
            self.assertNotIn("0x-", text_of(region))
        self.assertIn("leaves no room", text_of(found[1]))

    def test_a_node_too_large_in_the_middle_is_set_aside_and_the_rest_is_listed(self):
        # Region 2 is widened to pages 0x100 to 0x3FF: it still lies left of the root 4 (pages 0x400 to 0x40F),
        # but its children 1 (page 0x100) and 3 (page 0x300) lie inside it. 2 is set aside, then 1 and 3; the
        # root and the right side are listed as before.
        def build(memory, symbols):
            nodes = seven(memory, symbols)
            made.write_region(memory, symbols, vad_at(2), 0x100, 0x3FF, left=nodes[1], right=nodes[3])
        found = walk(LAYOUT_A, build)
        self.assertEqual(len(found), 7)
        self.assertEqual(found[0].start() >> 20, 4)
        self.assert_set_aside(found[1], vad_at(2), "holds the region record at 0x%x" % vad_at(1))
        self.assert_set_aside(found[2], vad_at(1), "the range its place in the tree allows")
        # 2 now ends on the page just before the root, so its right side has no room at all.
        self.assert_set_aside(found[3], vad_at(3), "leaves no room for a region")
        self.assertEqual(starts(found[4:]), [6, 5, 7])

    def test_a_giant_child_over_its_parent_leaves_the_parent_listed(self):
        # The other way round: the child holds its parent, so the child is the damaged one (as in
        # test_a_giant_record_is_set_aside_and_its_children_are_not_followed), and the parent stays.
        def build(memory, symbols):
            left = made.write_region(memory, symbols, vad_at(2), 0x0, 0x7FFFFFFFF)
            made.write_process(memory, symbols, EPROCESS,
                               made.write_region(memory, symbols, vad_at(1), 0x10, 0x1F, left=left))
        found = walk(LAYOUT_A, build)
        self.assertIsNone(found[0].failure_kind())
        self.assertEqual(found[0].start(), 0x10000)
        self.assert_set_aside(found[1], vad_at(2), "the range its place in the tree allows")


# ---- the kernel's own count of the program's regions --------------------------------------------------------

NOT_WHOLE = "the kernel counts %d regions for this program and the walk listed %d; the list is not whole"


def counted(count, build=seven, symbols=made.LAYOUT_A_COUNTED, **options):
    """Walk the tree `build` makes, with `count` in the program record's VadCount (None: no count there)."""
    def with_count(memory, symbols):
        build(memory, symbols)
        if count is not None:
            made.write_count(memory, symbols, EPROCESS, count)
    return walk(symbols, with_count, **options)


class TheKernelCount(unittest.TestCase):

    def test_a_count_equal_to_the_regions_listed_adds_nothing(self):
        self.assertEqual(starts(counted(7)), [4, 2, 1, 3, 6, 5, 7])

    def test_a_count_above_the_regions_listed_adds_one_failed_region_at_the_end(self):
        found = counted(9)
        self.assertEqual(starts(found[:7]), [4, 2, 1, 3, 6, 5, 7])
        self.assertEqual(len(found), 8)
        self.assertEqual(text_of(found[7]), NOT_WHOLE % (9, 7))
        self.assertEqual(found[7].failure_kind(), own.NOT_WHOLE)

    def test_a_count_below_the_regions_listed_adds_nothing(self):
        # On a running machine the count can move a little while memory is copied; only a list with regions
        # missing misleads.
        self.assertEqual(starts(counted(6)), [4, 2, 1, 3, 6, 5, 7])
        self.assertEqual(starts(counted(0)), [4, 2, 1, 3, 6, 5, 7])

    def test_an_absurd_count_adds_nothing(self):
        self.assertEqual(starts(counted(own.NODE_LIMIT + 1)), [4, 2, 1, 3, 6, 5, 7])
        self.assertEqual(starts(counted(2 ** 64 - 1)), [4, 2, 1, 3, 6, 5, 7])
        # NODE_LIMIT itself is not absurd.
        self.assertEqual(text_of(counted(own.NODE_LIMIT)[-1]), NOT_WHOLE % (own.NODE_LIMIT, 7))

    def test_a_count_not_in_the_capture_adds_nothing(self):
        self.assertEqual(starts(counted(None)), [4, 2, 1, 3, 6, 5, 7])

    def test_symbols_without_the_count_add_nothing_and_do_not_stop_the_walk(self):
        self.assertEqual(starts(counted(None, symbols=LAYOUT_A)), [4, 2, 1, 3, 6, 5, 7])
        self.assertNotIn("VadCount", needs.NEEDS["_EPROCESS"])

    def test_a_record_not_in_the_capture_counts_as_met_so_a_lost_leaf_says_nothing_more(self):
        # Region 1, a leaf, is not in the capture: its own failed region already names it. Count 7, listed 6
        # plus the one record met and not read: the list is otherwise whole.
        found = counted(7, lambda memory, symbols: seven(memory, symbols, break_at=1))
        self.assertEqual(len(found), 7)
        self.assertEqual([region.failure_kind() for region in found].count(None), 6)
        self.assertNotIn(own.NOT_WHOLE, [region.failure_kind() for region in found])

    def test_a_record_not_in_the_capture_with_regions_below_it_leaves_the_list_not_whole(self):
        # Region 2 is not in the capture, so 1 and 3 below it are lost: listed 4, met 5, counted 7.
        found = counted(7, lambda memory, symbols: seven(memory, symbols, break_at=2))
        self.assertEqual(len(found), 6)
        self.assertEqual(found[1].failure_kind(), own.NOT_READ)
        self.assertEqual(text_of(found[5]), NOT_WHOLE % (7, 4))

    def test_a_record_set_aside_leaves_the_list_not_whole(self):
        def build(memory, symbols):
            nodes = seven(memory, symbols)
            made.write_region(memory, symbols, vad_at(2), 0, (4 << 8) + 0xF, left=nodes[1], right=nodes[3])
        found = counted(7, build)
        self.assertEqual([region.failure_kind() for region in found],
                         [None, own.SET_ASIDE, None, None, None, own.NOT_WHOLE])
        self.assertEqual(text_of(found[5]), NOT_WHOLE % (7, 4))

    def test_a_walk_stopped_at_its_limit_ends_with_the_limit_only(self):
        found = counted(7, limit=3)
        self.assertEqual(len(found), 4)
        self.assertIn("limit of 3", text_of(found[3]))
        self.assertEqual(found[3].failure_kind(), own.AT_LIMIT)

    def test_a_program_with_no_tree_and_a_count_above_0_is_not_whole(self):
        def build(memory, symbols):
            made.write_process(memory, symbols, EPROCESS, 0)
        found = counted(3, build)
        self.assertEqual(len(found), 1)
        self.assertEqual(text_of(found[0]), NOT_WHOLE % (3, 0))
        self.assertEqual(counted(0, build), [])

    def test_the_count_is_read_by_its_name_in_the_symbols(self):
        asking = Asking(made.LAYOUT_A_COUNTED)
        counted(7, symbols=asking)
        self.assertIn(("_EPROCESS", "VadCount"), asking.asked)


# ---- the file behind a region (rule A7) ---------------------------------------------------------------------

NTDLL = "\\Windows\\System32\\ntdll.dll"


class TheFile(unittest.TestCase):

    def region(self, symbols, private=False, file=True, text=NTDLL, refcount=0b101):
        """One region at vad_at(1), with the whole way to `text` behind it when `file`. Returns (memory,
        region, the four addresses on the way)."""
        memory = MadeMemory()
        node = made.write_region(memory, symbols, vad_at(1), 0x10, 0x20, private=private)
        made.write_process(memory, symbols, EPROCESS, node)
        way = made.write_file(memory, symbols, vad_at(1), FILES, text, refcount) if file else None
        found = own.regions(Kernel(memory, symbols), EPROCESS)
        self.assertEqual(len(found), 1)
        return memory, found[0], way

    def test_a_region_with_a_file_under_both_layouts(self):
        for symbols in (LAYOUT_A, LAYOUT_B):
            with self.subTest(layout=symbols is LAYOUT_A and "A" or "B"):
                _, region, _ = self.region(symbols)
                self.assertEqual(region.file_name(), NTDLL)

    def test_a_region_with_no_file(self):
        # A region that is not private but whose Subsection is null.
        memory, region, _ = self.region(LAYOUT_A, file=False)
        made.write_subsection_pointer(memory, LAYOUT_A, vad_at(1), 0)
        self.assertIsNone(region.file_name())

    def test_a_name_that_cannot_be_read_at_each_step_gives_none(self):
        # Each step of the chain taken out of memory in turn; every other step is there.
        symbols = LAYOUT_A
        member = made._member
        for step in ("subsection pointer", "control area pointer", "file pointer", "name record", "name text"):
            with self.subTest(step=step):
                memory, region, (subsection, control_area, file_object, buffer) = self.region(symbols)
                at, length = {
                    "subsection pointer": (vad_at(1) + member(symbols, "_MMVAD", "Subsection"), 8),
                    "control area pointer": (subsection + member(symbols, "_SUBSECTION", "ControlArea"), 8),
                    "file pointer": (control_area + member(symbols, "_CONTROL_AREA", "FilePointer"), 8),
                    "name record": (file_object + member(symbols, "_FILE_OBJECT", "FileName"), 16),
                    "name text": (buffer + 2, 2),
                }[step]
                memory.drop(at, length)
                self.assertIsNone(region.file_name())

    def test_a_pointer_on_the_way_that_is_not_a_kernel_address_gives_none_without_reading_it(self):
        symbols = LAYOUT_B
        writers = {
            "subsection": lambda memory, way: made.write_subsection_pointer(memory, symbols, vad_at(1), USER),
            "control area": lambda memory, way: made.write_control_area_pointer(memory, symbols, way[0], USER),
            "file object": lambda memory, way: made.write_file_pointer(memory, symbols, way[1], USER | 0b101),
            "name text": lambda memory, way: made.write_name(memory, symbols, way[2], USER, NTDLL),
        }
        for step, spoil in writers.items():
            with self.subTest(step=step):
                memory, region, way = self.region(symbols)
                spoil(memory, way)
                memory.put(USER, b"\x41" * 0x200)          # readable: only the address check can refuse it
                memory.reads.clear()
                self.assertIsNone(region.file_name())
                self.assertFalse([read for read in memory.reads if read[0] < 0xFFFF800000000000])

    def test_a_null_pointer_on_the_way_gives_none(self):
        symbols = LAYOUT_A
        for step in ("control area", "file object"):
            with self.subTest(step=step):
                memory, region, way = self.region(symbols)
                if step == "control area":
                    made.write_control_area_pointer(memory, symbols, way[0], 0)
                else:
                    made.write_file_pointer(memory, symbols, way[1], 0b101)     # a count, but no address
                self.assertIsNone(region.file_name())

    def test_the_reference_count_bits_are_masked_by_the_width_the_symbols_give(self):
        # Layout A: RefCnt is 4 bits. The file object is at FILES + 0x3010 and the pointer holds
        # 0x...3010 | 0xF = 0x...301F; masking 4 bits gives 0x...3010. Masking 3 would give 0x...3018, whose
        # name record would start inside this one's and lead to no readable name.
        # Layout B: RefCnt is 3 bits. The file object is at FILES + 0x3008 and the pointer holds 0x...300F;
        # masking 3 bits gives 0x...3008. Masking 4 would give 0x...3000, where self.region() left the first
        # file object, named NTDLL: a wrong mask would read that name.
        for symbols, file_object, count in ((LAYOUT_A, FILES + 0x3010, 0xF), (LAYOUT_B, FILES + 0x3008, 0x7)):
            with self.subTest(layout=symbols is LAYOUT_A and "A" or "B"):
                memory, region, way = self.region(symbols)
                made.write_file_pointer(memory, symbols, way[1], file_object | count)
                made.write_name(memory, symbols, file_object, FILES + 0x5000, "\\right.dll")
                self.assertEqual(region.file_name(), "\\right.dll")

    def test_a_private_region_never_reads_its_file_part(self):
        # A whole, readable way to a name lies where a long record's Subsection would be; a private region is a
        # short record, so it must not be followed, and no byte is read at all.
        for symbols in (LAYOUT_A, LAYOUT_B):
            with self.subTest(layout=symbols is LAYOUT_A and "A" or "B"):
                memory, region, _ = self.region(symbols, private=True)
                memory.reads.clear()
                self.assertIsNone(region.file_name())
                self.assertEqual(memory.reads, [])

    def test_a_region_that_is_not_private_does_read_its_file_part(self):
        memory, region, _ = self.region(LAYOUT_A, private=False)
        memory.reads.clear()
        self.assertEqual(region.file_name(), NTDLL)
        self.assertNotEqual(memory.reads, [])


class TheNameBudget(unittest.TestCase):
    """One walk keeps at most a set number of bytes of name text, so a forged capture whose regions all lead
    to one long name cannot fill memory through file_name()."""

    def three(self, symbols=LAYOUT_A):
        """Three mapped regions in a chain of right children, each with its own file named "abcdefghij" (10
        characters, 20 bytes of UTF-16). Returns the kernel."""
        memory = MadeMemory()
        below = 0
        for n in (3, 2, 1):
            below = made.write_region(memory, symbols, vad_at(n), n << 8, n << 8, right=below)
            made.write_file(memory, symbols, vad_at(n), FILES + n * 0x10000, "abcdefghij")
        made.write_process(memory, symbols, EPROCESS, below)
        return Kernel(memory, symbols)

    def names(self, kernel, **options):
        return [region.file_name() for region in own.regions(kernel, EPROCESS, **options)]

    def test_names_past_the_budget_are_none(self):
        # 20 bytes each: a budget of 45 holds two names (40 bytes); the third would make 60.
        self.assertEqual(self.names(self.three(), name_bytes=45), ["abcdefghij", "abcdefghij", None])

    def test_a_budget_spent_exactly_holds_every_name(self):
        # Three names of 20 bytes are 60 bytes: a budget of 60 holds them all, one of 59 does not hold the last.
        self.assertEqual(self.names(self.three(), name_bytes=60), ["abcdefghij"] * 3)
        self.assertEqual(self.names(self.three(), name_bytes=59), ["abcdefghij", "abcdefghij", None])

    def test_each_walk_has_its_own_budget(self):
        kernel = self.three(LAYOUT_B)
        for _ in range(2):
            self.assertEqual(self.names(kernel, name_bytes=40), ["abcdefghij", "abcdefghij", None])

    def test_a_name_that_cannot_be_read_spends_nothing(self):
        # The first region's text is taken out of memory: its name is None, and the two after it still fit in
        # a budget of 40.
        kernel = self.three()
        kernel.space.drop(FILES + 1 * 0x10000 + 0x4000, 20)
        self.assertEqual(self.names(kernel, name_bytes=40), [None, "abcdefghij", "abcdefghij"])

    def test_a_name_past_the_budget_is_refused_before_its_text_is_read(self):
        # The budget bounds the work as well as what is kept: a forged capture can lead every region to one
        # name of 65534 bytes, and reading each only to throw it away would cost a run its time. A budget of 45
        # holds the first two names (40 bytes); the third's 20 bytes of text, at FILES + 3 * 0x10000 + 0x4000
        # (write_file), must not be read at all. The first two are read.
        kernel = self.three()
        self.assertEqual(self.names(kernel, name_bytes=45), ["abcdefghij", "abcdefghij", None])
        texts = [read for read in kernel.space.reads if read[1] == 20]
        self.assertEqual(texts, [(FILES + n * 0x10000 + 0x4000, 20) for n in (1, 2)])

    def test_a_budget_handed_in_is_shared_by_walks_and_counts_what_it_refused(self):
        # One budget of 50 bytes over two walks of the same three names (20 bytes each): the first walk takes
        # two (40 bytes) and is refused the third; the second walk is refused all three. name_bytes is not used
        # when a budget is handed in.
        kernel = self.three()
        budget = own.NameBudget(50)
        self.assertEqual(self.names(kernel, budget=budget, name_bytes=10 ** 6), ["abcdefghij", "abcdefghij", None])
        self.assertEqual((budget.left, budget.refused), (10, 1))
        self.assertEqual(self.names(kernel, budget=budget), [None, None, None])
        self.assertEqual((budget.left, budget.refused), (10, 4))

    def test_the_default_budget_is_far_above_a_real_program(self):
        # A real program: a few thousand regions, names of a few hundred bytes each, about a megabyte.
        self.assertGreaterEqual(own.NAME_BYTES_LIMIT, 16 * 1024 * 1024)


class TheName(unittest.TestCase):
    """The decoding of FileName (one function; expected choices, whose differences round L3 counted)."""

    def name(self, symbols=LAYOUT_A, **string):
        memory = MadeMemory()
        node = made.write_region(memory, symbols, vad_at(1), 0x10, 0x20)
        made.write_process(memory, symbols, EPROCESS, node)
        subsection, control_area, file_object, buffer = made.write_file(memory, symbols, vad_at(1), FILES, "x")
        made.write_name(memory, symbols, file_object, buffer, **string)
        return own.regions(Kernel(memory, symbols), EPROCESS)[0].file_name()

    def test_length_counts_bytes_not_characters(self):
        # Buffer holds "abcd" (8 bytes); Length 4 bytes is the first two characters.
        self.assertEqual(self.name(data="abcd".encode("utf-16-le"), length=4), "ab")

    def test_a_name_of_length_0_is_no_name(self):
        # An empty name names no file. On two real captures the plugin wrote null where the own reader wrote ""
        # (order a28, Part 0, 2026-11-30), so length 0 gives None, whatever the Buffer holds.
        self.assertIsNone(self.name(text=""))
        self.assertIsNone(self.name(data="abcd".encode("utf-16-le"), length=0))

    def test_a_name_ends_at_its_first_nul(self):
        # What the lab saw (order a33, Windows Server 2019, blind run s19-2-b, 2026-12-01): one region of the
        # System process whose name is 4 characters by its Length, the 2nd and 3rd of them a NUL. The plugin
        # wrote the 1st character only; this reader wrote all four; it was the one line of the facts that
        # differed between the two readers. So a name ends at its first NUL, whatever Length says.
        self.assertEqual(self.name(data="a\x00\x00b".encode("utf-16-le")), "a")
        self.assertEqual(self.name(data="ab\x00".encode("utf-16-le")), "ab")
        # A first character that is not ASCII. (The lab's comparer said of that line "non-ASCII: yes and
        # yes": the plugin's one character, which is this reader's first, is not ASCII. What the fourth
        # character was is not recorded.)
        self.assertEqual(self.name(data="\u4e2d\x00\x00\u6587".encode("utf-16-le")), "\u4e2d")

    def test_a_zero_byte_inside_a_character_is_not_a_nul(self):
        # A NUL is a whole UTF-16 unit of 0. U+0100 is the bytes 00 01, and "A" then U+4100 is 41 00 00 41:
        # each holds a zero byte, and two in a row across two characters, but no NUL character.
        self.assertEqual(self.name(data="\u0100a".encode("utf-16-le")), "\u0100a")
        self.assertEqual(self.name(data=bytes.fromhex("41000041")), "A\u4100")

    def test_a_name_that_starts_with_a_nul_is_no_name(self):
        # Not seen in the lab. The text before the first NUL is empty, and an empty name names no file (the
        # rule for a length of 0, above).
        self.assertIsNone(self.name(data="\x00abc".encode("utf-16-le")))

    def test_a_name_cut_at_a_nul_spends_its_whole_length_of_the_budget(self):
        # The budget bounds what is READ, and all of Length was read before the NUL could be seen.
        memory = MadeMemory()
        node = made.write_region(memory, LAYOUT_A, vad_at(1), 0x10, 0x20)
        made.write_process(memory, LAYOUT_A, EPROCESS, node)
        _, _, file_object, buffer = made.write_file(memory, LAYOUT_A, vad_at(1), FILES, "x")
        made.write_name(memory, LAYOUT_A, file_object, buffer, data="a\x00\x00b".encode("utf-16-le"))
        budget = own.NameBudget(100)
        region = own.regions(Kernel(memory, LAYOUT_A), EPROCESS, budget=budget)[0]
        self.assertEqual(region.file_name(), "a")
        self.assertEqual(budget.left, 92)

    def test_a_name_that_starts_with_a_nul_spends_its_whole_length_too(self):
        # No name comes back, but its 8 bytes were read: they are spent, unlike a length of 0, which reads
        # nothing.
        memory = MadeMemory()
        node = made.write_region(memory, LAYOUT_A, vad_at(1), 0x10, 0x20)
        made.write_process(memory, LAYOUT_A, EPROCESS, node)
        _, _, file_object, buffer = made.write_file(memory, LAYOUT_A, vad_at(1), FILES, "x")
        made.write_name(memory, LAYOUT_A, file_object, buffer, data="\x00abc".encode("utf-16-le"))
        budget = own.NameBudget(100)
        region = own.regions(Kernel(memory, LAYOUT_A), EPROCESS, budget=budget)[0]
        self.assertIsNone(region.file_name())
        self.assertEqual(budget.left, 92)

    def test_an_odd_length_gives_none(self):
        self.assertIsNone(self.name(data="abcd".encode("utf-16-le"), length=5))

    def test_an_even_length_one_less_gives_text(self):
        self.assertEqual(self.name(data="abcd".encode("utf-16-le"), length=6), "abc")

    def test_bad_utf16_is_kept_with_a_replacement_character(self):
        # A lone high surrogate (0xD800) between "a" and "b".
        data = "a".encode("utf-16-le") + b"\x00\xd8" + "b".encode("utf-16-le")
        self.assertEqual(self.name(data=data), "a\ufffdb")

    def test_a_name_outside_the_basic_plane_is_decoded(self):
        self.assertEqual(self.name(text="\\x\U0001F600.dll"), "\\x\U0001F600.dll")

    def test_the_longest_length_a_name_can_hold_is_read(self):
        # Length is 16 bits: at most 65534 bytes in whole UTF-16 units, 32767 characters.
        text = "a" * 32767
        self.assertEqual(self.name(text=text), text)

    def test_a_null_buffer_with_a_length_gives_none(self):
        memory = MadeMemory()
        symbols = LAYOUT_A
        node = made.write_region(memory, symbols, vad_at(1), 0x10, 0x20)
        made.write_process(memory, symbols, EPROCESS, node)
        _, _, file_object, _ = made.write_file(memory, symbols, vad_at(1), FILES, "x")
        made.write_name(memory, symbols, file_object, 0, length=4, data=b"")
        self.assertIsNone(own.regions(Kernel(memory, symbols), EPROCESS)[0].file_name())

    def test_the_name_record_is_read_at_its_offsets_in_layout_b(self):
        self.assertEqual(self.name(symbols=LAYOUT_B, text=NTDLL), NTDLL)


# ---- may a region hold code (rule A13) ---------------------------------------------------------------------

# Worked out by hand from the memory protection constants (Microsoft, "Memory Protection Constants") and the
# kernel's index of them: the low three bits of the index name the access (0 none, 1 read, 2 execute, 3
# execute and read, 4 read and write, 5 write copy, 6 execute, read and write, 7 execute and write copy) and the
# two bits above add no-cache, guard or write-combine. The four with no access at all (0, 8, 16, 24) do not
# execute. So the indexes whose name holds EXECUTE are those with low bits 2, 3, 6 or 7:
EXECUTE = {2, 3, 6, 7, 10, 11, 14, 15, 18, 19, 22, 23, 26, 27, 30, 31}

SIX_BIT_PROTECTION = MadeSymbols(
    records=LAYOUT_A.records,
    bits={"_MMVAD_SHORT": {"u.VadFlags.Protection": (0x30, 7, 6), "u.VadFlags.PrivateMemory": (0x30, 21, 1)},
          "_EX_FAST_REF": {"RefCnt": (0, 0, 4)}})


class TheCodeAnswer(unittest.TestCase):

    def region(self, symbols, protection):
        memory = MadeMemory()
        node = made.write_region(memory, symbols, vad_at(1), 0x10, 0x20, protection=protection)
        made.write_process(memory, symbols, EPROCESS, node)
        return own.regions(Kernel(memory, symbols), EPROCESS)[0], Kernel(memory, symbols)

    def test_every_protection_index_both_ways_under_both_layouts(self):
        for symbols in (LAYOUT_A, LAYOUT_B):
            for index in range(32):
                with self.subTest(layout=symbols is LAYOUT_A and "A" or "B", index=index):
                    region, kernel = self.region(symbols, index)
                    self.assertIs(own.code_reader(kernel)(region), index in EXECUTE)

    def test_the_table_holds_exactly_the_32_values_of_a_5_bit_field(self):
        self.assertEqual(len(own.CODE_BY_PROTECTION), 32)

    def test_an_index_outside_the_table_raises(self):
        for index in (32, 63):
            with self.subTest(index=index):
                region, kernel = self.region(SIX_BIT_PROTECTION, index)
                with self.assertRaises(ValueError) as caught:
                    own.code_reader(kernel)(region)
                self.assertIn(str(index), str(caught.exception))

    def test_an_index_inside_a_wider_field_is_still_answered(self):
        region, kernel = self.region(SIX_BIT_PROTECTION, 6)
        self.assertTrue(own.code_reader(kernel)(region))

    def test_a_protection_field_past_the_short_record_is_refused_when_the_reader_is_built(self):
        # The field at byte 0x3F, bits 7 to 11, needs bytes 0x3F and 0x40; Layout A's short record has 0x40
        # bytes (0 to 0x3F). code_reader refuses it at once, in plain words, instead of failing every region.
        bits = dict(LAYOUT_A.bits)
        bits["_MMVAD_SHORT"] = dict(bits["_MMVAD_SHORT"], **{"u.VadFlags.Protection": (0x3F, 7, 5)})
        past = MadeSymbols(LAYOUT_A.records, bits)
        kernel = Kernel(MadeMemory(), past)
        with self.assertRaises(ValueError) as caught:
            own.code_reader(kernel)
        self.assertIn("_MMVAD_SHORT", str(caught.exception))
        self.assertIn("Protection", str(caught.exception))

    def test_a_protection_field_ending_on_the_records_last_byte_is_taken(self):
        # Byte 0x3F, bits 0 to 4: inside the 0x40 bytes.
        bits = dict(LAYOUT_A.bits)
        bits["_MMVAD_SHORT"] = dict(bits["_MMVAD_SHORT"], **{"u.VadFlags.Protection": (0x3F, 0, 5)})
        inside = MadeSymbols(LAYOUT_A.records, bits)
        region, kernel = self.region(inside, 6)
        self.assertTrue(own.code_reader(kernel)(region))

    def test_a_failed_region_has_no_code_answer(self):
        memory = MadeMemory()
        made.write_process(memory, LAYOUT_A, EPROCESS, made.node_of(LAYOUT_A, vad_at(1)))   # nothing there
        kernel = Kernel(memory, LAYOUT_A)
        region = own.regions(kernel, EPROCESS)[0]
        with self.assertRaises(NotInCapture):
            own.code_reader(kernel)(region)


# ---- the symbols: only names the table lists, and a layout that does not fit is refused ----------------------

class Asking:
    """Symbols that note every name asked for, then ask the symbols they wrap."""

    def __init__(self, inner):
        self.inner, self.asked = inner, set()

    def structure(self, name):
        self.asked.add((name, None))
        size, offset_of = self.inner.structure(name)

        def asking(path):
            self.asked.add((name, path))
            return offset_of(path)
        return size, asking

    def bitfield(self, record, member):
        self.asked.add((record, member))
        return self.inner.bitfield(record, member)

    def rva(self, name):
        self.asked.add((name, None))
        return self.inner.rva(name)


def walk_everything(symbols):
    """Walk a small tree with a file under `symbols` and ask for every answer; return the regions' answers."""
    memory = MadeMemory()
    two = made.write_region(memory, symbols, vad_at(2), 0x30, 0x31, private=True, protection=4)
    one = made.write_region(memory, symbols, vad_at(1), 0x10, 0x20, protection=3, right=two)
    made.write_process(memory, symbols, EPROCESS, one)
    made.write_file(memory, symbols, vad_at(1), FILES, NTDLL)
    kernel = Kernel(memory, symbols)
    code = own.code_reader(kernel)
    return [(region.start(), region.end(), region.private(), region.file_name(), code(region))
            for region in own.regions(kernel, EPROCESS)]


# By hand: region 1 is pages 0x10 to 0x20, mapped, index 3 (execute and read); region 2 is pages 0x30 to 0x31,
# private, index 4 (read and write).
EVERYTHING = [(0x10000, 0x20FFF, False, NTDLL, True), (0x30000, 0x31FFF, True, None, False)]


class TheSymbols(unittest.TestCase):

    def test_every_name_asked_for_is_in_the_needs_table(self):
        # A name read only when the symbols hold it is in the table's OPTIONAL part, which check() never asks.
        for symbols in (LAYOUT_A, LAYOUT_B, made.LAYOUT_A_COUNTED):
            asking = Asking(symbols)
            self.assertEqual(walk_everything(asking), EVERYTHING)
            for record, member in asking.asked:
                with self.subTest(record=record, member=member):
                    listed = (needs.NEEDS.get(record, []) + needs.BITFIELDS.get(record, [])
                              + needs.OPTIONAL.get(record, []))
                    if member is None:
                        self.assertTrue(record in needs.NEEDS or record in needs.BITFIELDS)
                    else:
                        self.assertIn(member, listed)

    def test_a_short_record_too_small_for_its_fields_is_refused_in_plain_words(self):
        records = dict(LAYOUT_A.records)
        records["_MMVAD_SHORT"] = (0x20, LAYOUT_A.records["_MMVAD_SHORT"][1])   # EndingVpnHigh at 0x21
        small = MadeSymbols(records, LAYOUT_A.bits)
        memory = MadeMemory()
        made.write_process(memory, small, EPROCESS, made.node_of(small, vad_at(1)))
        with self.assertRaises(ValueError) as caught:
            own.regions(Kernel(memory, small), EPROCESS)
        self.assertIn("_MMVAD_SHORT", str(caught.exception))

    def test_a_reference_count_that_is_not_in_the_lowest_bits_is_refused(self):
        bits = dict(LAYOUT_A.bits)
        bits["_EX_FAST_REF"] = {"RefCnt": (0, 2, 4)}
        moved = MadeSymbols(LAYOUT_A.records, bits)
        memory = MadeMemory()
        made.write_process(memory, moved, EPROCESS, 0)
        with self.assertRaises(ValueError) as caught:
            own.regions(Kernel(memory, moved), EPROCESS)
        self.assertIn("RefCnt", str(caught.exception))

    def test_a_reference_count_in_the_lowest_bits_is_taken(self):
        memory = MadeMemory()
        made.write_process(memory, LAYOUT_A, EPROCESS, 0)
        self.assertEqual(own.regions(Kernel(memory, LAYOUT_A), EPROCESS), [])


# ---- the two real files -------------------------------------------------------------------------------------

REAL = {"server2022": "D801A9AFC0FB7761380800F708633DEA1", "server2025": "953A8DE880B0818C32DA2DEC1D79C2D91"}


def real_path(folder_name):
    for base in (os.environ.get("TPWAITS_TEST_SYMBOLS"), os.path.join(ROOT, "symbols")):
        if base:
            path = os.path.join(base, "ntkrnlmp.pdb", folder_name, "ntkrnlmp.pdb")
            if os.path.isfile(path):
                return path
    return None


class TheRealFiles(unittest.TestCase):
    """A made-up tree laid out at the real offsets. Nothing from the files is printed."""

    def test_every_name_the_reader_asks_for_is_in_both_real_files(self):
        from tpwaits.own.pdb import read_pdb
        for build, folder in REAL.items():
            with self.subTest(build=build):
                path = real_path(folder)
                if path is None:
                    self.skipTest("the real symbol file %s is not here (set TPWAITS_TEST_SYMBOLS to the folder "
                                  "that holds ntkrnlmp.pdb/)" % folder)
                asking = Asking(read_pdb(path))
                # A KeyError here would be a name the real file lacks.
                self.assertEqual(walk_everything(asking), EVERYTHING)
                self.assertTrue(asking.asked)


if __name__ == "__main__":
    unittest.main()
