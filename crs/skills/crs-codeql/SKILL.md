---
name: crs-codeql
description: Use CodeQL to retrieve focused C/C++ call, length, ownership, and input-flow candidates from the provided target database.
---

# Retrieve native source candidates

```bash
crs-codeql info
crs-codeql run /work/candidate.ql --threads 1 --timeout 120
crs-codeql analyze --suite security-extended --threads 1 --timeout 300
```

Run `info` first: the CLI and database are shipped, so no network pack installs
are needed. Put `import cpp` in custom queries. Retrieve only the location,
nearby definitions and callers needed to test one hypothesis. Follow the actual
harness path before crafting input; a match is a suspect, not a finding.

Check buffer capacity versus copy length/index, integer conversion and allocation
arithmetic, object lifetime and ownership, return-value validation, and whether
checks dominate the sink. Identify the bound, validation, or reachability condition and test it dynamically. Preserve query text, locations, and raw output under the
work/log directory. A failed query means unknown results, not zero suspects.
Never inspect `.aixcc` references or external corrected source in discovery.
