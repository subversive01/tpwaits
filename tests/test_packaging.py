#!/usr/bin/env python3
"""The package list in pyproject.toml: an installed copy must hold every package of the tool.

Run: python3 -I tests/test_packaging.py

WHY
    setuptools installs only the packages pyproject.toml lists. Until slice S8 it listed only "tpwaits", so an
    installed copy had no tpwaits.own, and the own reader could not run from it (design/OWN-READER.md, rule
    A46). Every folder under tpwaits/ that holds an __init__.py is a package and must be in the list.

HOW THE LIST IS READ
    Python 3.9 has no TOML reader in its standard library (tomllib came in 3.11), so the one line that holds
    the list is found by a pattern. The test fails if that line is not found, rather than passing on nothing.
"""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# The line under [tool.setuptools] that lists the packages: packages = ["a", "b.c"].
PACKAGES_LINE = re.compile(r'^packages\s*=\s*\[([^\]]*)\]\s*$', re.MULTILINE)


def listed_packages():
    """The package names pyproject.toml lists, or None when the line is not found."""
    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as stream:
        found = PACKAGES_LINE.search(stream.read())
    if found is None:
        return None
    return sorted(re.findall(r'"([^"]+)"', found.group(1)))


def packages_on_disk():
    """Every folder under tpwaits/ (tpwaits itself included) that holds an __init__.py, as a dotted name."""
    names = []
    for folder, children, files in os.walk(os.path.join(ROOT, "tpwaits")):
        children[:] = sorted(child for child in children if child != "__pycache__")
        if "__init__.py" in files:
            names.append(os.path.relpath(folder, ROOT).replace(os.sep, "."))
    return sorted(names)


class ThePackageList(unittest.TestCase):

    def test_every_package_under_tpwaits_is_listed(self):
        listed = listed_packages()
        self.assertIsNotNone(listed, "pyproject.toml has no line 'packages = [...]'")
        self.assertEqual(listed, packages_on_disk())

    def test_the_standalone_reader_is_a_package(self):
        # So that the test above is not over nothing.
        self.assertIn("tpwaits.own", packages_on_disk())
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as stream:
            project = stream.read()
        self.assertNotIn("volatility", project.lower())
        self.assertIn('license = "Apache-2.0"', project)
        self.assertIn('license-files = ["LICENSE"]', project)

    def test_the_source_distribution_includes_the_complete_test_corpus(self):
        with open(os.path.join(ROOT, "MANIFEST.in"), encoding="utf-8") as stream:
            lines = [line.strip() for line in stream if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual(lines, ["recursive-include agent *.py *.md *.jsonl",
                                 "recursive-include baselines *.jsonl SHA256SUMS",
                                 "recursive-include examples *.jsonl",
                                 "recursive-include guest *.aspx *.html *.ps1 *.cmd",
                                 "recursive-include lab *.py",
                                 "recursive-include release *.py",
                                 "recursive-include tests *.py *.jsonl"])


if __name__ == "__main__":
    unittest.main()
