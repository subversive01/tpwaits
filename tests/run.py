#!/usr/bin/env python3
"""Runs every test file, each in its own process, and says how it went. Run: python3 -I tests/run.py

Made-up data only. No capture and no Volatility are needed. The frozen research tool's own tests are run too.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = sorted(os.path.join("tests", name) for name in os.listdir(os.path.join(ROOT, "tests"))
               if name.startswith("test_") and name.endswith(".py"))
FILES += ["extractor/test_wdt_core.py", "extractor/test_wdtfacts.py"]


def main():
    total, failed = 0, []
    for name in FILES:
        done = subprocess.run([sys.executable, "-I", "-B", name], cwd=ROOT, capture_output=True, text=True)
        found = re.search(r"Ran (\d+) tests?", done.stderr)
        count = int(found.group(1)) if found else 0
        total += count
        ok = done.returncode == 0 and count > 0
        print("%-34s %3d tests  %s" % (name, count, "OK" if ok else "FAILED"))
        if not ok:
            failed.append(name)
            print(done.stderr[-2000:])
    print("\n%d tests in %d files: %s" % (total, len(FILES), "all passed" if not failed else "FAILED: " + ", ".join(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
