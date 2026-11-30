# Decision record — 2026-11-03: extend the 16 MiB source cap past recon

Status: implemented locally, not pushed (held at the user's request on
2026-11-03). Supersedes the "16 MiB scan cap" claim in CURRENT-GAPS row 19 by
completing it; recorded as row 24.

## How this was found

Docker was not running and the host is arm64, so a real benchmark container run
was not available. Instead I drove the finder modules directly against a
synthetic oss-fuzz `/src` tree with a 9.7 MB `sqlite3.c` amalgamation next to
engine checkouts (`aflplusplus/`, `fuzztest/`). Three independent probes, each
reproducing one layer of the same gap:

| Probe | Module | Result before fix |
|---|---|---|
| `plan_areas(... project_dir=sqlite3)` | `area_planner.source_areas` | areas only for `ossfuzz.c` / `shell.c`; **`sqlite3.c` got no area** |
| `retrieve({files:[sqlite3.c], functions:[sqlite3VdbeExec]})` | `context_retriever._resolve` | returned `[]` — **worker on that area got no source** |
| `recon.scan_cert_c()` | `crs/tools/cert_c.scan_directory` | amalgamation skipped by the 256 KiB default |

For SQLite the whole engine is one file, so all three meant every LLM lane was
blind to the code that holds the bugs — the exact sqlite3 underperformance that
CURRENT-GAPS row 19 was written to close. Row 19's edit had only reached
`recon.py`; the three sibling paths above still carried their own small caps.

## The decision

Raise the source-size ceiling to 16 MiB in all three paths, and read a bounded
prefix for scoring rather than the whole file where the whole file is not
needed.

### 1. Area map — `area_planner.source_areas`

- **Was:** `st_size > 2 * 1024 * 1024 → continue` (hard skip).
- **Now:** include files up to `CRS_AREA_MAX_FILE_BYTES` (default
  `CRS_RECON_MAX_FILE_BYTES`, i.e. 16 MiB); score only the first
  `CRS_AREA_SCAN_BYTES` (default 2 MiB) of the file; add an `amalgamation`
  signal and +40 priority when the file is larger than the scored prefix.
- **Why score only a prefix:** two global `re.findall` over a 9.7 MB file
  materialise multi-hundred-thousand-match lists. Scoring the first 2 MiB keeps
  a 10 MB file at ~0.08 s and still yields enough sink/parser signal to rank the
  file; the `amalgamation` bump guarantees the engine file ranks even if its
  prefix is thin. Measured: 0.08 s for the full `plan_areas` on the 9.7 MB tree.
- **Alternative rejected:** raise the hard cap but keep scanning the whole file.
  Rejected on cost — recon already scans the whole file once; a second full scan
  here is wasted, and the ranking does not need it.

### 2. Worker source reader — `context_retriever._resolve`

- **Was:** `CRS_SOURCE_READ_MAX_BYTES` default 2 MiB, clamp 16 MiB → amalgamation
  rejected, worker got no excerpt.
- **Now:** default 16 MiB, clamp 64 MiB.
- **Why this is safe for context size:** only bounded snippets reach the prompt.
  `max_bytes` (`CRS_WORKER_SOURCE_CONTEXT_BYTES`, default 32 KiB) caps the
  payload; the file size only governs the in-memory line cache, which is bounded
  to 32 entries with LRU eviction. Measured: a function 150k lines deep in a
  9.6 MB file is located and returned as a 5 KB excerpt centred on it in 0.06 s.

### 3. CERT-C sink scan — `recon.scan_cert_c`

- **Was:** called `cert_c.scan_directory` with its 256 KiB default.
- **Now:** passes `max_file_bytes=self.max_file_bytes` (recon's 16 MiB).
- **Why:** CERT-C findings are a primary sink hint fed to the worker prompt
  (`cert_c_high`). `scan_file` costs ~1 s per 10 MB and `max_findings=500`
  bounds the total; toolchain dirs are already excluded from the walk. Measured:
  the amalgamation is covered and the scan returns in ~0.67 s.

## Edge cases verified

- A 2.2 MB file (just over the scored prefix) is included and tagged
  `amalgamation`.
- A 20.8 MB file (over the 16 MiB ceiling) is excluded.
- pcre2-style multi-file project: root detected via `configure.ac`, areas for
  the real `pcre2_compile/match/jit/study` files, dict + `max_len` resolved.
- SQLite harness `customfuzz3` (name has no "sql"): grammar resolves to `sql`
  via the project directory, ignoring an engine `http.cc`.
- UBSan manifestation parses to `ubsan-signed-integer-overflow` with location,
  frames, and a stable replay signature (pcre2 `cpv_2` path).

## Known limit and escape hatch

A single source file larger than 16 MiB is still excluded from the area map and
the worker reader. sqlite3.c (~9 MB) and the qualification set are covered; a
larger amalgamation would need `CRS_AREA_MAX_FILE_BYTES` /
`CRS_RECON_MAX_FILE_BYTES` / `CRS_SOURCE_READ_MAX_BYTES` raised. 16 MiB was
chosen as the default because it covers the known targets while keeping the line
cache and one-time scan bounded; it is not a hard architectural limit.

## Tests

`tests/regression/test_v3_run_findings.py::test_large_amalgamation_gets_an_area_and_is_resolvable`
asserts the full chain: project root → area created for the amalgamation →
`_resolve` accepts it → a bounded excerpt centred on a named function deep in
the file. Full suite: 385 passed; ruff clean; submission validator passed.
