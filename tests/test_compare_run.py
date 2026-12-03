#!/usr/bin/env python3
"""The lab's reader-check script, on made-up data. Run: python3 -I tests/test_compare_run.py

The script is the exit test of the first build, so it matters more that it CATCHES a difference than that it
passes on equal runs. Most tests below change one thing and require it to be reported (review finding H4).
"""
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import LAYOUTS, ROOT, as_format_4, big_world, frozen, made_up, read, with_end

sys.path.insert(0, os.path.join(ROOT, "lab"))
import compare_run                                         # noqa: E402

from tpwaits import layout as layouts, report             # noqa: E402
from tpwaits.facts import Facts                            # noqa: E402

L = LAYOUTS["lab_shape"]
LAB = [item for item in layouts.load_known() if item["file"] == "server2022-20348-lab.json"]


class Compare(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        cal, truth = made_up.world_a(L).write(self.tmp.name, "cal")
        self.profile = frozen.calibrate(frozen.Facts(cal), frozen.load_truth(truth))
        self.numbers = compare_run.profile_as_numbers(self.profile)
        path, _ = big_world(L).write(self.tmp.name, "w")
        self.old = read(path)                                           # what the frozen reader wrote
        self.old_edges = frozen.extract(frozen.Facts(path), self.profile)
        self.new = self.as_the_new_reader_writes(self.old)              # the same capture, read by the new reader
        self.new_findings = self.judge(self.new)

    def as_the_new_reader_writes(self, old):
        """Format 4 with one line per region, as the reader writes it (the helper splits a region in two)."""
        new, seen = [], set()
        for record in as_format_4(old):
            if record["kind"] == "vad" and not record.get("file"):
                if record["pid"] in seen:
                    continue
                seen.add(record["pid"])
                original = [r for r in old if r["kind"] == "vad" and r["pid"] == record["pid"] and not r.get("file")][0]
                record = dict(original, code=None)
            new.append(record)
        return with_end(new)

    def judge(self, records):
        return report.build(Facts(records=with_end(records)), known=LAB)["findings"]

    def facts_bad(self, new):
        return compare_run.compare_facts(self.old, new)[0]

    def verdicts_bad(self, findings, numbers="default"):
        return compare_run.compare_verdicts(self.old_edges, findings, self.numbers if numbers == "default" else numbers)[0]

    # ---- equal runs ----

    def test_the_same_capture_read_by_both_readers_shows_nothing_unexpected(self):
        self.assertEqual(self.facts_bad(self.new), [])
        self.assertEqual(self.verdicts_bad(self.new_findings), [])

    # ---- facts that differ ----

    def test_a_dropped_or_changed_line_is_reported(self):
        self.assertTrue(self.facts_bad([r for r in self.new if not (r["kind"] == "handle" and r["type"] == "Event")]))
        self.assertTrue(self.facts_bad([dict(r, body="ab" * 0x100) if r["kind"] == "packet" else r for r in self.new]))

    def test_a_different_windows_identity_or_structure_layout_is_reported(self):
        meta = copy.deepcopy(self.new[0])
        meta["build"]["pdb_guid"] = "another-kernel"
        self.assertTrue(any("identity" in line for line in self.facts_bad([meta] + self.new[1:])))
        meta = copy.deepcopy(self.new[0])
        meta["offsets"]["kwait_block"]["Object"] += 8
        self.assertTrue(any("offsets" in line for line in self.facts_bad([meta] + self.new[1:])))
        meta = dict(self.new[0], address_mask="0xffffffff")
        self.assertTrue(any("address mask" in line for line in self.facts_bad([meta] + self.new[1:])))

    def test_packets_or_windows_lost_by_the_new_reader_are_reported(self):
        """Only "all zeros" is accepted, and only when the old bytes really are zeros."""
        handles = [r for r in self.new if r["kind"] == "handle"]

        def lose(kind, why):
            out = []
            for record in self.new:
                if record["kind"] == kind == "packet":
                    owners = [{"pid": h["pid"], "h": h["h"]} for h in handles if h["obj"] == record["obj"]]
                    record = {"kind": "packet_not_read", "obj": record["obj"], "why": why, "owners": owners}
                elif record["kind"] == kind == "umem":
                    record = {"kind": "window_not_read", "pid": record["pid"], "addr": record["addr"], "why": why}
                out.append(record)
            return out
        self.assertGreater(len(self.facts_bad(lose("packet", "not in the capture"))), 10)
        self.assertGreater(len(self.facts_bad(lose("umem", "the program's memory could not be opened"))), 10)
        self.assertGreater(len(self.facts_bad(lose("packet", "all zeros"))), 10)     # the old bytes were not zeros

    def test_a_packet_of_zeros_may_be_kept_shorter_and_nothing_else_about_it_may_change(self):
        """Seen in the lab (capture G2): a packet that was never armed, at the end of a memory page."""
        target = [r for r in self.old if r["kind"] == "packet"][0]["obj"]

        def with_body(records, body, **more):
            return [dict(r, body=body, **more) if r["kind"] == "packet" and r["obj"] == target else r for r in records]
        old = with_body(self.old, "00" * 0x100)
        bad = lambda body, **more: compare_run.compare_facts(old, with_body(self.new, body, **more))[0]
        self.assertEqual(bad("00" * 0xC0, read=0xC0), [])
        self.assertEqual(bad("00" * 0x100), [])                          # the very same zeros
        self.assertTrue(bad("00" * 0x140))                               # more than the old reader had
        self.assertTrue(bad("00" * 0xBF + "01"))                         # not zeros
        self.assertTrue(bad("00" * 0xC0, obj_note="something else differs too"))
        # And when the old reader's bytes were not zeros, a shorter run of zeros is a loss, not this case.
        self.assertTrue(compare_run.compare_facts(self.old, with_body(self.new, "00" * 0xC0))[0])

    def test_a_changed_handle_count_is_reported(self):
        changed = [dict(r, handles=r["handles"] + 1) if r["kind"] == "inventory" else r for r in self.new]
        self.assertTrue(self.facts_bad(changed))

    # ---- verdicts that differ ----

    def test_a_changed_status_is_reported(self):
        findings = copy.deepcopy(self.new_findings)
        row = [r for r in findings if r["record"] == "finding" and r["status"] == "armed_verified"][0]
        row["status"] = "not_armed"
        self.assertTrue(any("status changed" in line for line in self.verdicts_bad(findings)))

    def test_the_same_status_with_another_callback_or_target_is_reported(self):
        for field, group in (("callback", "action"), ("context", "action"), ("record", "action"), ("address", "trigger")):
            findings = copy.deepcopy(self.new_findings)
            row = [r for r in findings if r["record"] == "finding" and r["status"] == "armed_verified"][0]
            row[group][field] = "0x1234"
            bad = self.verdicts_bad(findings)
            self.assertEqual(len(bad), 1, (field, bad))
            self.assertIn("both verified", bad[0])

    def test_a_row_that_only_calls_itself_a_timer_row_may_not_change_freely(self):
        findings = copy.deepcopy(self.new_findings)
        row = [r for r in findings if r["record"] == "finding" and r["status"] == "not_armed"][0]
        row["status"], row["kind"] = "armed_verified", "timer_packet"
        self.assertTrue(any("status changed" in line for line in self.verdicts_bad(findings)))

    def pair_for(self, status="armed_verified"):
        """Copies of the frozen edges and the new findings, with one verified row and its edge picked out."""
        edges, findings = copy.deepcopy(self.old_edges), copy.deepcopy(self.new_findings)
        row = [r for r in findings if r["record"] == "finding" and r["status"] == status][0]
        key = (row["process"]["pid"], row["evidence"]["packet"], row["evidence"]["packet_handle"])
        edge = [e for e in edges if e.get("kind") == "edge" and (e["pid"], e["packet"], e["packet_handle"]) == key][0]
        return edges, findings, edge, row

    def test_a_verified_wait_on_a_timer_object_is_accepted_only_with_the_frozen_tools_own_reading(self):
        """Seen in the lab on A, B and G2: one wait per capture whose target is a timer object (step 12)."""
        edges, findings, edge, row = self.pair_for()
        # What the frozen tool wrote for such a wait: every check of its own passed, but it had not walked
        # the timer object's wait list, so it could not say "armed".
        edge.update(status="unknown", why_unknown="target_has_a_handle_but_no_wait_list_record",
                    target_type="IRTimer", failed=[])
        bad = lambda new=findings: compare_run.compare_verdicts(edges, new, self.numbers)[0]
        self.assertEqual(bad(), [])
        row["kind"] = "timer_packet"                                     # what the first kit called the row
        self.assertEqual(bad(), [])
        for change in ("callback", "context", "record"):                 # the new tool read something else
            other = copy.deepcopy(findings)
            [r for r in other if r.get("id") == row["id"]][0]["action"][change] = "0x1234"
            self.assertTrue(bad(other), change)
        for field, value in (("why_unknown", "another_reason"),          # the frozen tool doubted something else
                             ("failed", ["wait_names_this_packet"]),     # one of its own checks had failed
                             ("target_type", "Event"),                   # not a timer object
                             ("callback", None)):                        # it had read no callback
            kept, edge[field] = edge[field], value
            self.assertTrue(bad(), field)
            edge[field] = kept
        self.assertEqual(bad(), [])

    def test_a_packet_of_zeros_may_go_from_not_armed_to_not_read_and_nothing_else_may(self):
        edges, findings, edge, row = self.pair_for()
        edge["status"] = "not_armed"
        row["status"], row["reason"] = "unknown", "packet_body_not_read"
        zeros = {edge["packet"]}
        self.assertEqual(compare_run.compare_verdicts(edges, findings, self.numbers, zeros)[0], [])
        self.assertTrue(compare_run.compare_verdicts(edges, findings, self.numbers)[0])            # not known to be zeros
        self.assertTrue(compare_run.compare_verdicts(edges, findings, self.numbers, {"0x1"})[0])   # another packet
        row["reason"] = "some_other_reason"
        self.assertTrue(compare_run.compare_verdicts(edges, findings, self.numbers, zeros)[0])
        row["reason"], edge["status"] = "packet_body_not_read", "armed_verified"                   # a verdict lost
        self.assertTrue(compare_run.compare_verdicts(edges, findings, self.numbers, zeros)[0])

    def test_only_packets_whose_old_bytes_are_zeros_count_as_zero_packets(self):
        packets = [r for r in self.old if r["kind"] == "packet"][:2]
        old = [dict(packets[0], body="00" * 0x100), packets[1]]
        new = [{"kind": "packet_not_read", "obj": p["obj"], "why": "all zeros", "owners": []} for p in packets]
        self.assertEqual(compare_run.zero_packets(old, new), {packets[0]["obj"]})
        new[0]["why"] = "not in the capture"
        self.assertEqual(compare_run.zero_packets(old, new), set())
        self.assertFalse(compare_run.all_zeros(""))                      # nothing read is not "all zeros"
        self.assertFalse(compare_run.all_zeros(None))

    def test_rows_the_frozen_tool_cannot_make_are_set_aside_and_counted(self):
        """A program that holds a wait's port but not its packet handle, and a waiter with no packet. The lab
        has both in every capture (step 12b); they have no frozen row to be compared with."""
        findings = copy.deepcopy(self.new_findings)
        model = [r for r in findings if r["record"] == "finding"][0]
        for number, (reason, kind) in enumerate((("packet_handle_held_by_kernel_program", "wait"),
                                                 ("packet_handle_held_by_another_program", "wait"),
                                                 ("port_also_held_by_kernel_program", "wait"),
                                                 ("waiter_tied_to_no_program", "waiter_without_packet"))):
            extra = copy.deepcopy(model)
            extra.update(id="extra-%d" % number, reason=reason, kind=kind, status="armed_unverified")
            extra["evidence"] = dict(extra["evidence"], packet="0x%x" % (0xA00000F20000 + number), packet_handle=None)
            findings.append(extra)
        bad, noted = compare_run.compare_verdicts(self.old_edges, findings, self.numbers)
        self.assertEqual(bad, [])
        for reason in ("packet_handle_held_by_kernel_program", "packet_handle_held_by_another_program",
                       "port_also_held_by_kernel_program", "waiter_tied_to_no_program"):
            self.assertIn("1 rows of a kind the frozen tool does not make: " + reason, noted)
        # Any other row the frozen tool did not judge is a difference.
        findings[-1].update(kind="wait", reason="no_program_record")
        self.assertTrue(compare_run.compare_verdicts(self.old_edges, findings, self.numbers)[0])

    def test_a_layout_that_was_not_confirmed_or_differs_from_the_profile_is_reported(self):
        findings = copy.deepcopy(self.new_findings)
        findings[0]["layout"]["evidence"] = "not_confirmed"
        self.assertTrue(any("did not confirm a layout" in line for line in self.verdicts_bad(findings)))
        other = dict(self.numbers, callback_off=self.numbers["callback_off"] + 0x10)
        self.assertTrue(any("differ from the lab profile" in line for line in self.verdicts_bad(self.new_findings, other)))

    def test_a_missing_row_and_an_extra_row_are_reported(self):
        verified = [r for r in self.new_findings if r["record"] == "finding" and r["status"] == "armed_verified"]
        without = [r for r in self.new_findings if r is not verified[0]]
        self.assertTrue(any("missing from the new findings" in line for line in self.verdicts_bad(without)))
        extra = copy.deepcopy(verified[0])
        extra["evidence"]["packet_handle"] = "0xdead"
        self.assertTrue(any("in the new findings only" in line for line in self.verdicts_bad(self.new_findings + [extra])))

    # ---- the command ----

    def test_every_file_must_be_given(self):
        """With a file left out nothing would be compared, and "0 unexpected differences" would be a lie."""
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            compare_run.main(["--old-facts", "a", "--new-findings", "b"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            compare_run.main([])

    def test_the_command_exits_0_on_equal_runs_and_1_on_a_difference(self):
        paths = {}
        for name, records in (("old-facts", self.old), ("new-facts", self.new), ("old-edges", self.old_edges),
                              ("new-findings", self.new_findings), ("profile", None)):
            paths[name] = os.path.join(self.tmp.name, name + ".jsonl")
            with open(paths[name], "w") as stream:
                if records is None:
                    json.dump(self.profile, stream)
                else:
                    stream.write("".join(json.dumps(r) + "\n" for r in records))
        argv = [item for name in paths for item in ("--" + name, paths[name])]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(compare_run.main(argv), 0)
        self.assertIn("0 unexpected differences", out.getvalue())
        changed = copy.deepcopy(self.new_findings)
        [r for r in changed if r["record"] == "finding" and r["status"] == "armed_verified"][0]["status"] = "unknown"
        with open(paths["new-findings"], "w") as stream:
            stream.write("".join(json.dumps(r) + "\n" for r in changed))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(compare_run.main(argv), 1)


if __name__ == "__main__":
    unittest.main(verbosity=1)
