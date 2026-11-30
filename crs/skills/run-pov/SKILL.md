---
name: run-pov
description: Investigate a candidate with libCRS original-build replay and preserve sanitizer logs; the runtime gate controls final promotion and submission.
---

# Original-build candidate replay

**Preferred: run the bundled deterministic check.** Instead of reading exit codes
by eye, run the child script that ships with this skill — it replays through
libCRS and classifies the result with the *same* logic the runtime gate uses, so
your judgement and the gate never disagree:

```bash
python .claude/skills/run-pov/verify.py /artifacts/candidates/{harness}/candidate.bin --harness {harness}
```

It prints `{status, crash_class, reason, retcode, sha256, size}` where `status` is
`reproduced` | `rejected` | `unresolved`, and exits 0 only for a reproduced
memory finding. Trust that verdict over any impression from raw output.

To inspect the raw replay yourself:

```bash
libCRS run-pov /artifacts/candidates/{harness}/candidate.bin /work/replay --harness {harness}
```

Omit `--rebuild-id` to run the original available build in the runner sidecar.
Read `retcode`, `stdout.log`, and `stderr.log`; a nonzero exit without a supported
sanitizer memory diagnostic is insufficient. A deterministic `ERROR: libFuzzer: timeout`
counts as a finding (keep the input as a candidate). OOM, unavailable runners,
missing binaries and bare signals stay unresolved. Preserve raw output, source
location, proposed root cause, and the dynamic check used to test it.

Write inputs as `.partial` then rename inside `/artifacts/candidates/{harness}`.
Empty inputs are allowed. The runtime snapshots finished bytes, enforces the
configurable 16 MiB size limit, replays twice and explicitly submits reviewed
snapshots. Read `/work/agent/evidence/ledger.jsonl` for outcomes. Do not write the
ledger, official PoV directory, or submit through libCRS yourself. Matching bytes
are deduplicated; matching top frames alone do not establish the same bug.
Local reproduction never establishes private organizer corrected-build validity.
