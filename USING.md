# Using tpwaits

`tpwaits` reports Windows thread-pool waits, thread-pool timers, and timer-queue timers it can identify in a memory capture. Run the commands from the repository root with Python 3.9 or later. The default reader uses the Python standard library.

## Try the synthetic example

```bash
python3 -m tpwaits judge examples/made-up-facts.jsonl --out example-findings.jsonl
```

The tool prints a report and writes JSON Lines findings. The bundled `examples/expected-findings.jsonl` is the expected output for this example.

## Read a capture

The default reader accepts raw physical memory images and QEMU ELF core files from x64 Windows. It opens the capture in read-only mode.

```bash
python3 -m tpwaits run capture.raw --taken paused --out-dir results
```

- Use `--taken paused` for a capture of a paused machine or `--taken running` for a capture made from inside a running machine. The report records the value you supply.
- Choose a new or empty directory for `--out-dir`. The default directory is `tpwaits-out`.
- The findings go into `tpwaits-findings.jsonl`. The default reader also writes `tpwaits-reader.txt` with details about finding and reading the kernel.

### Set up kernel symbols

The default reader uses the Windows kernel's matching `ntkrnlmp.pdb`. It checks the PDB's GUID and age against the capture. Its default cache is `~/.tpwaits/symbols`. Use `--symbols DIR` for a different cache. Create that directory before using it with `--fetch-symbols`.

Place a PDB under `ntkrnlmp.pdb/<GUID><AGE>/ntkrnlmp.pdb` inside the cache. If the reader stops for a missing PDB, its message gives the required location. Add `--fetch-symbols` to let it retrieve the missing file from Microsoft's public symbol server.

### Use the Volatility reader

With Volatility 3 installed, pass `--reader volatility` to use the included plugin. Use `--vol COMMAND` to specify the Volatility executable or `--offline` to use its local symbols.

```bash
python3 -m tpwaits run capture.raw --reader volatility --taken paused --out-dir volatility-results
```

### Save and recheck the facts

Use `--dump-facts` if you want to run the judge again from the reader's saved observations.

```bash
python3 -m tpwaits run capture.raw --taken paused --out-dir kept --dump-facts
python3 -m tpwaits judge kept/tpwaits-facts.jsonl --out rechecked-findings.jsonl
```

A facts file contains fragments of process memory. Handle it like the original capture.

## Read the results

The report gives the capture provenance, layout evidence, and any gaps the reader detected. Each finding shows a status and a reason. A finding can also include the target, callback address and memory location, and signals.

| Status | Meaning |
| --- | --- |
| `armed_verified` | The wait is on a kernel wait list and the applicable checks passed. |
| `armed_unverified` | The kernel records show an armed wait. The evidence fell short of verification. |
| `not_armed` | The packet has no target, or a complete read of the target's wait list found no matching block. |
| `unknown` | The tool could not establish whether the wait was armed. |
| `armed_program_side` | The tool found a timer in a queue in process memory, reached through a kernel wait packet. |

The layout line reports whether a lab-tested layout of this exact build fit, a known layout fit this capture, the tool derived offsets from the capture, or the layout remains unconfirmed. Callback offsets have a separate label.

The report prioritizes findings with signals such as an unresolved callback file name, an exact match to a named export, or an argument that resembles a saved processor state. Use the findings alongside the rest of the evidence in the case.

### Exit status

For `run` and `judge`, exit code `0` means the tool considers the result settled. Exit code `3` means the run wrote findings and reported unresolved evidence. The report explains what remains unresolved. Exit code `2` indicates an input, command, or output problem. Exit code `1` indicates an unexpected error.

## Compare with a baseline

A baseline summarizes findings from reference captures you choose. Use reference captures from the same Windows build for a direct comparison.

```bash
python3 -m tpwaits baseline make reference-a.jsonl reference-b.jsonl --out baseline.jsonl --says "Two reference captures of the same build"
python3 -m tpwaits baseline check baseline.jsonl
python3 -m tpwaits baseline compare results/tpwaits-findings.jsonl --baseline baseline.jsonl --out comparison.jsonl
```

Use `baseline show` to inspect a baseline and `baseline diff` to compare two baseline files. The `baselines/` directory contains four lab reference baselines and their checksums.

### Try a baseline on synthetic data

Run these commands from the repository root with fresh output filenames. The three `judge` commands write findings and return exit code `3` for these fixtures.

```bash
python3 -m tpwaits judge tests/golden/default.jsonl --out a.jsonl --quiet
python3 -m tpwaits judge tests/golden/behind.jsonl --out b.jsonl --quiet
python3 -m tpwaits judge tests/golden/signals_world.jsonl --out c.jsonl --quiet
python3 -m tpwaits baseline make a.jsonl b.jsonl --out mine.jsonl --says "Two made-up captures of one made-up build, paused"
python3 -m tpwaits baseline check mine.jsonl --sha256 2a18afeac1cc6d1b72ef71a5d073ae42e473237583f115115b4582e317180cce
python3 -m tpwaits baseline show mine.jsonl --rare
python3 -m tpwaits baseline compare c.jsonl --baseline mine.jsonl --out cmp.jsonl
```

Selected lines from the example output follow.

```text
Baseline written to mine.jsonl: 2 captures of build 10000, 1 program name, 13 row shapes. SHA-256 ...
Of 17 rows: 8 seen at the same place, 0 seen with the same shape, 9 with a program of their name counted in a baseline capture but no row like them, ...
READ FIRST: 6 rows carry a signal or the findings' named match. 0 of them were seen at the same place in a baseline capture and 6 were not. A baseline takes no row off this list.
```

## Optional AI-assisted review

Follow the [agent guide](agent/GUIDE.md) to prepare a review list from the findings. The `note` command checks that list against the findings and builds the note. It labels the agent's comments separately.

```bash
python3 -m tpwaits note results/tpwaits-findings.jsonl list.json --out note.md
```

To include a baseline comparison made from the same findings, add `--comparison comparison.jsonl`.

The note includes counts computed directly from the findings. This example is from a synthetic case.

```text
What the script itself counts in the findings (not the AI's words):

- Rows in the findings: 115. Named in this list: 42. Not named: 73 (armed 37, not armed 36, could not be decided 0).
- Rows with the signal function_in_no_file: 42 (40 in private memory with no file behind it, 1 in mapped memory for which no file name was read, 1 in no memory region the reader listed).
```

## Validation

Blind lab tests used purpose-built test programs. The Windows Server 2022 and 2025 runs were graded using the Volatility reader's output. The Windows Server 2019 and Windows 10 22H2 runs were graded using the standalone reader's output.
