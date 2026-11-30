---
name: crs-fuzz
description: Check the always-on libFuzzer campaign for the designated harness and feed it crafted seeds without restarting it. Use to see execs, corpus size and crash count, or to hand the fuzzer inputs that reach code it has not covered.
---

# Feed the always-on libFuzzer campaign

**Role:** you supply inputs; the Python supervisor runs the fuzzer.
**Action:** read the harness input format, craft seeds that reach your assigned
code, and feed them with `add-seeds`.
**Expected result:** the coverage-increasing seeds join the shared corpus
`/artifacts/corpus/{harness}` and the running fuzzer mutates them (`-reload=1`).

```bash
crs-fuzz status --harness {harness}
crs-fuzz add-seeds --harness {harness} /path/to/dir-of-seeds
```

## Details and constraints

- The supervisor starts libFuzzer at boot and keeps it running for the whole
  run. `start`, `stop`, `pause`, `resume`, `--merge` and foreground campaigns are
  refused in supervised runs; the fuzzer is never yours to turn off.
- `add-seeds` coverage-merges a directory into the live corpus and can block
  while merging. Put only inputs you expect to parse in that directory. When your
  task packet names a `worker_seeds` path, writing there is equivalent: Python
  screens those inputs and feeds both fuzzers.
- Use only `{harness}` and the existing ASan build. Do not rebuild or switch harnesses.
- A dictionary of source-derived tokens (for example `magic="HEADER"`) can be
  written to `/work/agent/tokens.dict`; mention it in your result so the
  supervisor can use it.
- Raw `crash-*`, `timeout-*`, `oom-*` files in `/artifacts/candidates/{harness}`
  are leads. Python replays every candidate twice on the original build and
  submits only reproduced sanitizer crashes; you never replay, copy into
  `/artifacts/povs`, or call `libCRS submit` yourself. Read outcomes in
  `/work/agent/evidence/ledger.jsonl`.
