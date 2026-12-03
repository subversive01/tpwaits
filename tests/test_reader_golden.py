#!/usr/bin/env python3
"""The plugin's facts on every made-up scenario, held byte for byte against the golden files.

Run: python3 -I tests/test_reader_golden.py

WHY THIS EXISTS
    The next slice of the own reader (design/OWN-READER.md, S1) moves the plugin's collection logic into another
    module. That move must not change one byte of the facts. These tests run every scenario of
    tests/golden/make_golden.py through the plugin as it is, and compare the facts with the kept file in
    tests/golden/. Each file's SHA-256 is also kept here, so a golden file that is made again shows in this file's
    history too.

WHAT IS LEFT OUT (plan A21)
    The reader's version text, meta.reader. It is taken out before the facts are compared or hashed, so a new
    version number does not force new golden files. Nothing else is left out. Only the text's value is left
    out: facts whose meta line lacks the field, or holds something that is not the reader's version text, are
    refused. One test runs the plugin's own way in (TpWaits._generator) and holds the facts file it saves.

WHAT THIS DOES NOT SHOW
    That the plugin is right. The golden files hold what the plugin wrote on the day they were made, over the
    stand-ins of tests/test_plugin.py. They show only that it still writes the same.
"""
import contextlib
import copy
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "golden"))

import make_golden as golden                                # noqa: E402  the scenarios and the rules of the files
from tpwaits import collect                                  # noqa: E402  where the plugin's limits live

# The SHA-256 of each golden file, as written by make_golden.py (it prints these lines).
GOLDEN_SHA256 = {
    "default": "2123eadf10c85b694f9b234590d38ac0b3af6433fb3712d0458f410b27a28835",
    "clocks": "95fb80dbc642c69cb0d88d8b6746bae2a1e272bc160d3a5e3c7cf3c52e1e1fe7",
    "behind": "1eafee4576ae840362a22810d60b57ea5e1a0a7a85ce3a2bb22f2e550490d56f",
    "timer": "fd689b415ad1f19b14696eb9366d7639e14244b5ca477bdea1a6299b8e9b9206",
    "spare_mid_page": "ff18c8f84b43ae54fb1b7f3a6d4a427810228b47390aa1b8e70b796c59d15a23",
    "spare_page_start": "5348d9d7439b3f50214760d066bf675216ba9d45194496b15b963a56b4d3f9d4",
    "spare_page_end": "3c6ae024c49255969d3f869df049ffc3f2d82d14584cf3592e0a05683ac634a4",
    "spare_page_last_bytes": "ee9723b3ff2100c83a81bf8539d3669876a3356135a345298fa9a67fef492794",
    "zero_packet": "2020088372c51e0f8580544924c70668c5ea7599ba2a4ae819ba1f073cf7e979",
    "zero_record": "be69dbe7cd072d6e93f2fa656d4e34c7cf44af2ea3ed79a2a42490abbe3412b8",
    "vads_one_broken": "e538308e249cf8a33ff871b6bd9fb1aa8ffcb2fe92858a72538a52e76e92bae3",
    "protection_not_in_table": "6324aabbb6c2cee9e885228fc6aaa966584881eb306982d3b804305c55f57e5e",
    "exited_and_unreadable_table": "815746a6fe7ec0f9ff0f40570422870afb99da654567f1e5315f8bd473ea1895",
    "a18_table_pointer_unreadable": "ce9d3cae762788d6db9d5106a0a8beb31be574a2ffe029803c8163454c332856",
    "a18_memory_fails_at_ntdll": "76a0051d9535081ac727f46b35229b35d67da6685d7f1034f7f16503c1e1a7c7",
    "ntdll_after_a_failed_open": "c6b79e457206274c397f4217fc3d45d0e182500ee8437146c843c31714875641",
    "memory_fails_with_packets": "1e1aa28260acadb45d47ef8e014c51b7cf30ed8dbc2a864e2637268cc3f86a24",
    "crosscheck_disagrees": "1df2469d74fb8cc9f69acb01898c003b3fb52b6e61375fe4b3caff7f9f127ffa",
    "build_odd_values": "774a0f7cbb444285c2d95b0d60b8da16f4857f6cf49380a6d91902752655f025",
    "handle_tables_damaged": "fb76f027cf19057d0cd808af452a5eb361543eeb866868a5f68d8a7b8fd7fbaf",
    "crosscheck_named_and_untyped": "d7753b0fcdf52ffbc809d127dbbf9af2c0517edb3153a31cfea61e58c11ae157",
    "named_types": "5bf9b8741d7111981376fd7130642eef62fc1f36ee810c03625b4aa6b891ea10",
    "build_long_text": "65980ff1a264290a7cb27ce61fbbfb2225bf19b23ad3779159decf8440f1d073",
    "odd_programs": "9feead2512055a7a6412a30e62ab1060374107f9d3f5303860d1f3c3bf5d1f18",
    "packets_read_short": "bc4d5906ae4ce059d74d9b05c832fa40ff874a4165b5cbdfcc7c33ef5853cab0",
    "windows_not_read": "ae1ca6f679ab230773d7249ab2881816d885f2e58077f2eb76e973791052f1e8",
    "wait_lists_odd": "e7cf047a20255d754980800699416d0b02f97f11f3a0f6c0acb538423b4a09a8",
    "timer_queue": "146044136ca65be52b98983c003ebd47d60462cd7b55a549f05913e3702442f9",
    "timer_queue_not_pointing_back": "e84bfa327b7e22b792c1b53ca4ce91739a3326e39fd002d9b3f64a62928c5837",
    "timer_queue_ring_open": "d9f3537f755a2bc2783cf2cb7ef57df951855fac0c1f9d1ab933cf0700432479",
    "timer_queue_ring_not_read": "56a0994a163ff5b50a3dc13d7b8e379162941a9e9796b972075e451bb29a6afa",
    "timer_queue_far_record": "a696876a24da87223f4f15fbf01bc7b209afc57fd2e5a3a1bdd3ad009401cd6e",
    "timer_queue_record_not_in_capture": "995c5fdf279b47f2489dc2287668f1ab3be361701b8fb30aa4e1c619b038764f",
    "timer_queue_no_first_root": "77a9289e9f41b9fc1b5d1daffd405b3315ab4cc199cbf95581b8f346df556ec8",
    "timer_queue_odd_second_root": "696826cd6736d5bc20b30150d6a7fde0a59898dc8df6139364f00472f1a6d8ad",
    "timer_queue_doubtful": "d3c9d3c5631a60587136f4565dadfa07d9f1bed7584c7312276bd09cd25867fe",
    "timer_queue_ring_loops": "2ba1177d95c75dea8120a753addb3f3c008fb1ce3ac6f39d87a4b1a796a47d56",
    "timer_queue_root_aligned_to_4": "d8005f10b30e627b4f4e32558baa44945bec4fa54e1ab381ce9149e76fb76e46",
    "timer_queue_shared_behind": "68646d1494d3b663156399eeef809e4f1d70a1a91aa5b064c395774d94bc9487",
    "wait_place_looks_like_a_queue": "5d0c75aa030ef96ab65738c9639332cf4ae6c282c4cec39955ccf94ac8d190a5",
    "exports_named": "171b5dde81f98bad6bfb54866f865edb4f0de534cb746e5c8c252d48b629e01d",
    "exports_two_names": "9a9165b11186e45d5edf36ae77bf84a516128bbbfba3b489d44c70184889b754",
    "exports_twins_not_read": "5fa78c04c3c1969412bdc9d27e00495e72e7834141e06fa3bf3e975d3aa23522",
    "exports_twins_read": "f9e5d88237730a18bc3c52864fbd5896ad657bdab2b57b18348f8a8a0c01e612",
    "exports_past_end": "39f285492786d68949ca8d5faac7bc90af71c71c021050d2bc8533aa8e5b6046",
    "exports_second_view": "f9e5d88237730a18bc3c52864fbd5896ad657bdab2b57b18348f8a8a0c01e612",
    "exports_bystander": "738761114b016f2fb521060bb815fd176d3c39841f1bc6a71a1bdcdff1c2a08c",
    "exports_data_file": "c8da9e61e91d104f3f1390dfb2cbf1ac9bb65671417de61203237da9d4a85bea",
    "exports_none": "3b799ff6d6eb8ee37868fc34bf9866f4fd058daa9c5ea3f1d4c180d86b5567c9",
    "exports_no_header": "e246774554799e696cf4bf37ab8387db050b79b33b57b84689cdc2049f5d09cc",
    "exports_absurd_counts": "1354d61cdf29480433b7958d72d0e63e7d4bbd7d3d5b76672d39da4f7505e49e",
    "exports_odd_name": "4591e0ddcb2c408f3c8e2d6e5fe7e7ecec3c6b998548807557ab091519dbf27e",
    "exports_32_bit": "171b5dde81f98bad6bfb54866f865edb4f0de534cb746e5c8c252d48b629e01d",
    "exports_long_names": "a971f1bbdfded93a65b96e555f38bbefd6a38658b09cd4d91408a2d785c7073e",
    "exports_count_at_limit": "253398af353eaf96df360194b7a81ccc8c6e2d36927a41b6d1152df04d5c2efd",
    "exports_count_past_limit": "1354d61cdf29480433b7958d72d0e63e7d4bbd7d3d5b76672d39da4f7505e49e",
    "signals_world": "6e6b5513d6f1d6320a7d58b06b100bc52f986069539a4cc06c24d38c616002cd",
    "matches_world": "e09f0eadf641d93256724adfd7e5d7e17cd41c6a3791f1d68f80982037c3b8c1",
    "a13_world": "1a45f359d897aa9d5f8c3cf8ff1b823bcbda21523c1578421c45052bd7db7959",
    "a14_world": "60354e2c3f5393da2d6283ea1fcdddcdbb8c3e121ae651a767132431129aac1e",
    "signals_shared_state": "3424236d9bc91b3f18c0bfade2dc659e94bcc2b093415cff6138ffbeb163bf0a",
}


# Scenarios whose facts a later rule of the design changed, with each change named by line:
# {scenario: {line number: (bytes in the kept file, bytes today)}}. The golden file stays as it was written, and
# its hash stays the one kept above: a facts file written before the rule must be judged as before (the judging
# of this one is held in tests/test_report.py). The facts a scenario gives today must be its file with exactly
# these changes and no other.
CHANGED_BY_A_RULE = {
    # Rule A107 (design/OWN-READER.md, section 26): a null handle-table pointer alone no longer makes a program
    # "exited". The scenario's program 777 (gone.exe) has a null pointer and no exit time, so its proc line now
    # says exited false. Its handle_error line, and every other line, are the same as before.
    "exited_and_unreadable_table": {18: (b'"exited": true', b'"exited": false')},
}


def records_of(name):
    """The records a scenario gives today."""
    return golden.SCENARIOS[name]()


def expected_today(name, kept):
    """The bytes the scenario `name` must give today: its kept file with the changes CHANGED_BY_A_RULE names.
    Raises AssertionError when a named change does not find its kept text on its line, so a change can never
    be named for a line that does not hold it."""
    lines = kept.split(b"\n")
    for number, (before, after) in sorted(CHANGED_BY_A_RULE.get(name, {}).items()):
        if lines[number - 1].count(before) != 1:
            raise AssertionError("%s: line %d does not hold the kept text once" % (name, number))
        lines[number - 1] = lines[number - 1].replace(before, after)
    return b"\n".join(lines)


class GoldenFiles(unittest.TestCase):
    def test_each_scenario_gives_its_golden_file_byte_for_byte(self):
        for name in golden.SCENARIOS:
            with self.subTest(scenario=name):
                with open(golden.path_of(name), "rb") as stream:
                    kept = stream.read()
                made = golden.pinned_bytes(records_of(name))
                wanted = expected_today(name, kept)
                self.assertTrue(made == wanted, "%s: %s" % (name, golden.first_difference(wanted, made)))

    def test_a_changed_scenario_differs_from_its_kept_file_only_where_named(self):
        for name, changes in CHANGED_BY_A_RULE.items():
            with self.subTest(scenario=name):
                with open(golden.path_of(name), "rb") as stream:
                    kept = stream.read()
                made = golden.pinned_bytes(records_of(name)).split(b"\n")
                differ = [number for number, (left, right) in enumerate(zip(kept.split(b"\n"), made), 1)
                          if left != right]
                self.assertEqual(differ, sorted(changes))

    def test_each_golden_file_has_the_hash_kept_here(self):
        for name in golden.SCENARIOS:
            with self.subTest(scenario=name):
                with open(golden.path_of(name), "rb") as stream:
                    self.assertEqual(hashlib.sha256(stream.read()).hexdigest(), GOLDEN_SHA256.get(name))

    def test_the_scenarios_the_files_and_the_hashes_name_the_same_set(self):
        files = {name[:-len(golden.SUFFIX)] for name in os.listdir(golden.HERE) if name.endswith(golden.SUFFIX)}
        self.assertEqual(set(golden.SCENARIOS), files)
        self.assertEqual(set(golden.SCENARIOS), set(GOLDEN_SHA256))

    def test_every_golden_file_carries_values_on_the_fallback_paths(self):
        """No file may have code null on every region, ntdll.dll not read, no names, or no build values,
        except where a scenario exists for exactly that (golden.ALLOWED_EMPTY says which and why)."""
        for name in golden.SCENARIOS:
            with self.subTest(scenario=name):
                with open(golden.path_of(name), "rb") as stream:
                    missing = golden.what_is_missing(golden.records_from_bytes(stream.read()))
                self.assertEqual(sorted(missing), sorted(golden.ALLOWED_EMPTY.get(name, {})))

    def test_the_scenarios_are_many_and_cover_each_kind_the_plugin_writes(self):
        kinds = set()
        for name in golden.SCENARIOS:
            kinds.update(record["kind"] for record in records_of(name))
        self.assertGreaterEqual(len(golden.SCENARIOS), 40)
        # Every kind design/FACTS.md lists for format 4, the end line included.
        self.assertEqual(kinds, {"meta", "proc", "handle_error", "crosscheck_error", "handle_page_unreadable",
                                 "handle_untyped", "handle_crosscheck", "handle", "inventory", "object", "packet",
                                 "packet_not_read", "reader_note", "umem_error", "umem", "window_not_read", "behind",
                                 "state", "timer_heap", "timer", "timer_not_read", "vad", "vad_error", "export",
                                 "exports_not_read", "exports_none", "end"} - golden.KINDS_NOT_MADE)

    def test_the_facts_file_the_plugin_itself_writes_is_the_default_golden_file(self):
        """The scenarios call the plugin's collect() directly. This runs its own way in instead
        (TpWaits._generator: its options, then collect, then the facts file it saves) over the default
        capture, and holds the bytes of that file, less meta.reader, to the default golden file."""
        _, written = golden.made.run_plugin({"dump-facts": True, "taken": "paused"})
        saved = golden.pinned_bytes(golden.records_from_bytes(written[golden.made.plugin.FACTS_FILE]))
        with open(golden.path_of("default"), "rb") as stream:
            kept = stream.read()
        self.assertTrue(saved == kept, golden.first_difference(kept, saved))

    def test_each_limit_held_elsewhere_is_a_limit_of_the_plugin(self):
        for name in golden.LIMITS_HELD_ELSEWHERE:
            with self.subTest(limit=name):
                self.assertIsInstance(getattr(collect, name), int)

    def test_another_process_writes_the_same_bytes(self):
        """A run-twice control: another process (with its own random hash seed) checks every file."""
        done = subprocess.run([sys.executable, "-I", "-B", os.path.join(golden.HERE, "make_golden.py"), "--check"],
                              capture_output=True, text=True)
        # Every scenario SAME but those a rule changed (CHANGED_BY_A_RULE), each DIFFERENT first at the line named.
        wanted = ["%s: %s" % (name, "DIFFERENT, line %d (kind proc) differs" % min(CHANGED_BY_A_RULE[name])
                                     if name in CHANGED_BY_A_RULE else "SAME") for name in golden.SCENARIOS]
        self.assertEqual(done.stdout.splitlines(), wanted, done.stderr)
        self.assertEqual(done.returncode, 1 if CHANGED_BY_A_RULE else 0, done.stdout + done.stderr)


class Rules(unittest.TestCase):
    """The rules of the golden files themselves, each held both ways."""

    def setUp(self):
        self.records = records_of("default")

    def test_the_readers_version_text_is_left_out_and_nothing_else(self):
        other_version = copy.deepcopy(self.records)
        other_version[0]["reader"] = "tpwaits 99.0.0"
        self.assertEqual(golden.pinned_bytes(other_version), golden.pinned_bytes(self.records))
        other_meta = copy.deepcopy(self.records)
        other_meta[0]["capture_taken"] = "running"
        self.assertNotEqual(golden.pinned_bytes(other_meta), golden.pinned_bytes(self.records))
        self.assertNotIn(b'"reader"', golden.pinned_bytes(self.records).split(b"\n")[0])

    def test_the_readers_version_text_must_be_there_to_be_left_out(self):
        """Only the version text is left out, never the field: a meta line without it, or with a value that
        is not the reader's version text, is refused."""
        for value in (None, 7, "", "other 1.0"):
            changed = copy.deepcopy(self.records)
            if value is None:
                del changed[0]["reader"]
            else:
                changed[0]["reader"] = value
            with self.assertRaises(ValueError, msg=repr(value)):
                golden.pinned_bytes(changed)

    def test_records_whose_first_is_not_the_meta_line_are_refused(self):
        for records in ([], [{"kind": "end"}], self.records[1:]):
            with self.assertRaises(ValueError):
                golden.pinned_bytes(records)

    def test_the_records_given_are_not_changed(self):
        before = copy.deepcopy(self.records)
        golden.pinned_bytes(self.records)
        self.assertEqual(self.records, before)

    def test_records_read_back_from_a_file_are_the_records_written(self):
        data = golden.pinned_bytes(self.records)
        read_back = golden.records_from_bytes(data)
        read_back[0]["reader"] = self.records[0]["reader"]
        self.assertEqual(golden.pinned_bytes(read_back), data)

    def test_a_record_that_is_not_one_json_object_is_refused(self):
        for bad in (b"[1, 2]\n", b"{not json\n", b'{"kind": "meta"}\n\n', b'{"kind": "meta"}'):
            with self.assertRaises(ValueError, msg=bad):
                golden.records_from_bytes(bad)
        self.assertEqual(golden.records_from_bytes(b'{"kind": "meta"}\n'), [{"kind": "meta"}])

    def test_each_empty_fallback_is_named(self):
        self.assertEqual(golden.what_is_missing(self.records), [])
        empty = copy.deepcopy(self.records)
        for record in empty:
            if record["kind"] == "vad":
                record["code"] = None
            if record["kind"] == "handle":
                record.pop("name", None)
        empty[0]["ntdll"] = {"state": "not_read", "why": "x"}
        empty[0]["build"] = dict(empty[0]["build"], nt_build_lab=None)
        empty[0]["cookie_found"] = False
        self.assertEqual(golden.what_is_missing(empty), ["code", "ntdll", "names", "build", "cookie"])

    def test_records_with_no_meta_line_or_a_record_with_no_kind_are_refused_when_looked_over(self):
        for records in ([], [{"kind": "end"}], [self.records[0], {"pid": 1}]):
            with self.assertRaises(ValueError):
                golden.what_is_missing(records)

    def test_a_file_with_no_region_at_all_has_no_code_answer(self):
        without = [record for record in self.records if record["kind"] != "vad"]
        self.assertEqual(golden.what_is_missing(without), ["code"])

    def test_the_first_difference_is_named_by_line_and_kind(self):
        data = golden.pinned_bytes(self.records)
        lines = data.split(b"\n")
        lines[3] = lines[3].replace(b'"pid": 1234', b'"pid": 1235')
        self.assertEqual(golden.first_difference(data, b"\n".join(lines)), "line 4 (kind handle) differs")
        self.assertEqual(golden.first_difference(data, data + b'{"kind": "x"}\n'), "line %d is only in the new facts"
                         % (len(self.records) + 1))
        self.assertEqual(golden.first_difference(data + b"{}\n", data), "line %d is only in the golden file"
                         % (len(self.records) + 1))
        self.assertEqual(golden.first_difference(b"a\n", b"a"), "the lines are the same; the line ends differ")
        self.assertEqual(golden.first_difference(data, data), None)


class Command(unittest.TestCase):
    """make_golden.py writes into a folder, and --check compares with it. Tried here on a copy, never on the
    kept files."""

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder)
        self.scenarios = {name: golden.SCENARIOS[name] for name in ("default", "timer")}

    def run_main(self, *argv, scenarios=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = golden.main(["--folder", self.folder] + list(argv), scenarios or self.scenarios)
        return code, out.getvalue()

    def test_check_says_same_for_files_just_written_and_names_a_changed_or_missing_one(self):
        self.assertEqual(self.run_main()[0], 0)
        self.assertEqual(self.run_main("--check")[0], 0)
        changed = os.path.join(self.folder, "timer" + golden.SUFFIX)
        with open(changed, "rb") as stream:
            data = stream.read()
        with open(changed, "wb") as stream:
            stream.write(data.replace(b'"paused"', b'"running"', 1))
        code, out = self.run_main("--check")
        self.assertEqual(code, 1)
        self.assertIn("timer: DIFFERENT, line 1 (kind meta) differs", out)
        self.assertIn("default: SAME", out)
        os.remove(changed)
        code, out = self.run_main("--check")
        self.assertEqual(code, 1)
        self.assertIn("timer: DIFFERENT, no golden file", out)

    def test_a_golden_file_no_scenario_makes_is_named(self):
        self.run_main()
        with open(os.path.join(self.folder, "stray" + golden.SUFFIX), "wb") as stream:
            stream.write(b"")
        code, out = self.run_main("--check")
        self.assertEqual(code, 1)
        self.assertIn("stray: a golden file that no scenario makes", out)
        code, out = self.run_main()                         # writing names it too, after writing the others
        self.assertEqual(code, 1)
        self.assertIn("stray: a golden file that no scenario makes", out)
        self.assertIn('    "default": "', out)

    def test_check_names_a_golden_path_that_cannot_be_read(self):
        self.run_main()
        changed = os.path.join(self.folder, "timer" + golden.SUFFIX)
        os.remove(changed)
        os.mkdir(changed)
        code, out = self.run_main("--check")
        self.assertEqual(code, 1)
        self.assertIn("timer: DIFFERENT, golden file not readable (IsADirectoryError)", out)
        self.assertIn("default: SAME", out)

    def test_one_scenario_with_an_empty_fallback_stops_the_writing_of_every_file(self):
        def bare():
            kernel, user, proc = golden.made.capture(cookie=None)
            return golden.made.run_reader(kernel, user, [proc], bare=True)[1]
        code, out = self.run_main(scenarios={"default": golden.SCENARIOS["default"], "bare": bare})
        self.assertEqual(code, 2)
        self.assertEqual(os.listdir(self.folder), [])

    def test_writing_prints_each_hash_and_refuses_a_scenario_with_an_empty_fallback(self):
        code, out = self.run_main()
        self.assertEqual(code, 0)
        with open(os.path.join(self.folder, "default" + golden.SUFFIX), "rb") as stream:
            self.assertIn('    "default": "%s",' % hashlib.sha256(stream.read()).hexdigest(), out)

        def bare():
            kernel, user, proc = golden.made.capture(cookie=None)
            return golden.made.run_reader(kernel, user, [proc], bare=True)[1]
        code, out = self.run_main(scenarios={"bare": bare})
        self.assertEqual(code, 2)
        self.assertIn("bare: not written, it has no value for: code, ntdll, names, build, cookie", out)
        self.assertFalse(os.path.exists(os.path.join(self.folder, "bare" + golden.SUFFIX)))


if __name__ == "__main__":
    unittest.main(verbosity=1)
