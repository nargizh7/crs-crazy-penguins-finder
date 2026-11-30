---
name: crs-afl
description: Check the always-on AFL++ campaign (second fuzzing engine, CmpLog when available) and inject crafted seeds into it without restarting it.
---

# Feed the always-on AFL++ campaign

**Role:** you supply inputs; the Python supervisor runs AFL++ beside libFuzzer.
**Action:** inject seeds that reach your assigned code.
**Expected result:** AFL imports them from its sync queue within about a minute.

```bash
crs-afl status --harness {harness}
crs-afl add-seeds --harness {harness} /path/to/dir-of-seeds
```

## Details and constraints

- The supervisor starts AFL++ on its own CPU set when the `afl` build exists and
  restarts it if it dies. `start` and `stop` are refused in supervised runs. If
  AFL is unavailable, libFuzzer keeps running; never substitute the ASan harness.
- Python copies AFL crashes into `/artifacts/candidates/{harness}` for the same
  two-replay gate as every other candidate, and folds AFL's queue into the shared
  corpus. An AFL crash signal is a lead, not a PoV verdict.
- `crs-fuzz add-seeds` and task-packet `worker_seeds` feed both engines, so use
  this command only when you want AFL specifically.
