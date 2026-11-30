---
name: crs-coverage
description: Measure execution of the current shared corpus to select a concrete missed line or uncertain parsing branch for the next seed or debugging attempt.
---

# Measure before targeting a gap

```bash
crs-coverage --harness {harness} --out-dir /work/current-coverage --timeout 120
```

Requires the coverage-instrumented build and compatible LLVM tools. It emits
`{harness}.coverage.txt` (annotations) and `{harness}.coverage.json` (segments,
counts and build/harness identity). Only a successful fresh report is measured
coverage. Missing, stale, empty, malformed, or failed output remains unknown.
A covered function/line does not imply the suspect branch or all outcomes ran;
a zero-count line is not proof that the harness can reach it.

Choose one specific input condition from a missed branch. Propose valid seeds
under a worker-private directory, then ask the corpus owner to feed both running
engines and remeasure. Use gdb on the debug build when the required value or path
is uncertain. Record report path and the seed's intended condition; do not replace
execution coverage with a narrative audit checklist or a vulnerability verdict.
