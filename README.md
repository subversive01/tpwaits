# tpwaits

`tpwaits` reads an x64 Windows memory capture and reports armed thread-pool waits and timers it can identify. It highlights findings for review with callback addresses, target objects, and the evidence behind each status.

## Try the example

From the repository root, use Python 3.9 or later.

```bash
python3 -m tpwaits judge examples/made-up-facts.jsonl --out example-findings.jsonl
```

This uses bundled synthetic data and prints the findings. The same findings are saved to `example-findings.jsonl`.

## Read a memory capture

The standalone reader accepts a raw physical memory image or a QEMU ELF core file. It opens the capture in read-only mode and uses the matching Windows kernel PDB.

```bash
python3 -m tpwaits run capture.raw --taken paused --out-dir results
```

Use `--taken running` for a capture made from inside a running machine. If the matching PDB is missing, add `--fetch-symbols` to retrieve it from Microsoft's public symbol server. Use a new or empty output directory for each run.

Review the terminal report first. The structured results are in `results/tpwaits-findings.jsonl`.

## Read a finding

- `armed_verified` means the captured kernel and process records agree.
- `armed_program_side` identifies a timer reported from a queue in process memory.
- A signal gives the investigator a reason to look at a finding first.

The [user guide](USING.md) covers symbol setup, result statuses, baselines, and optional AI-assisted review. Run `python3 -m tpwaits --help` for the command list.

## White paper

[Reading Armed Thread-pool Waits From a Windows Memory Capture](https://github.com/subversive01/tpwaits/releases/download/v0.10.1/tpwaits.pdf) describes the technique, its evidence checks, and the blind-lab validation behind the tool.

## License

tpwaits is licensed under the [Apache License, Version 2.0](LICENSE).
