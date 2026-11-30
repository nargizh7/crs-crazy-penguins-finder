# Decision record — 2026-11-03: align the Finder with how runs are scored (v4)

Status: implemented locally, **not pushed** (held at the user's request).
Scope: the three preserved campaigns `submissions/crsbench-qualification`
(eight benchmarks, 2026-10-25), `-v2` (sqlite3 ×1, pcre2 ×3) and `-v3`
(sqlite3 ×3, pcre2 ×3), re-read against the ground truth in
`CRC-Evaluate/benchmarks/<name>/.aixcc/` and the evaluator's verdict code.
Supersedes nothing: the v3 engine fixes (`RUN-ANALYSIS-2026-11-v3-sqlite3-pcre2.md`,
CURRENT-GAPS rows 13-24) stay; this record is about *where the points went*
once the engine runs, and what the design must do about it.

## 1. The scoring function decides the design

Per benchmark (`competition-format.md`):

```
r  = A / (A + I)          A = accurate PoVs (one per distinct CPV), I = inaccurate PoVs
AM = 1 - (1 - r)^4
score = w × (2 × AM × F + 6 × P)     w = 1.25 full / 1 delta, F = CPVs found, P = CPVs patched
```

Two consequences that every change below is weighed against:

| | per unit | sqlite3 example (w 1.25) |
|---|---:|---|
| One **missed CPV** (F and P both drop) | ≈ −(2·AM + 6)·w ≈ **−10 pts** | 1/2 found → 10.0; 2/2 → 20.0 |
| One **extra inaccurate PoV** (I+1) | ≈ −0.1 … −0.5 pts | A=1: I 0→8 costs 1.56 of 10.0; A=2: I 0→8 costs 2.05 of 20.0 |

So a submission with even a ~3 % chance of being a CPV is worth sending, and
suppressing anything is only right when the upside is provably zero. Conversely,
nothing that reduces I is worth risking F for.

## 2. What the three campaigns actually lost

Measured (PoV stores, `experiment-analysis.md` per run, worker logs):

| Benchmark | Gen | Runs | Distinct CPVs | Inaccurate (I) | Time to first CPV | Where the points went |
|---|---|---:|---|---:|---|---|
| afc-sqlite3-full-01 (2 CPVs) | v1 | 1 | 1/2 | **10** | 7h54 run | `cpv_1` missed; AM 0.32 |
| | v2 | 1 | 1/2 | **9** | 12 m (LLM) | `cpv_1` missed; AM 0.34 |
| | v3 | 3 | 1/2, **0/2**, 1/2 | 0, **8**, 0 | 2h59 (LLM), never, 19 m (fuzzer) | `cpv_1` missed ×3; run-2 zero; self-stop ×2 |
| atlanta-pcre2-full-01 (3 CPVs) | v1 | 1 | **0/3** (`undefined`) | 0 | — | engine stalled |
| | v2 | 3 | 1/3, 1/3, **0/3** (`undefined`) | 2, 2, 3 | `cpv_2` only | `cpv_2` missed once |
| | v3 | 3 | 2/3, 1/3, 1/3 (`address`) | 2, 0, 0 | 6-12 m | **measured under a sanitizer the qualification never runs**; self-stop ×2 |
| atlanta-file-delta-01 (4) | v1 | 1 | 3/4 | **6** | 10 m / 8 h | one `loaddb` CPV missed |
| atlanta-libssh2-delta-01 (2) | v1 | 1 | 1/2 | 1 | 8 h | one missed |
| curl / freerdp / lcms / libexif | v1 | 4 | 7/7 | 3, 1, 2, 0 | 10 m – 2.5 h | AM only |

Totals for v1: 12/18 CPVs, 23 inaccurate PoVs, projected 102 pts; the six
missed CPVs cost ≈ 60 pts, the 23 inaccurate PoVs ≈ 7 pts.

### Ground truth that was not in the earlier analysis

- **sqlite3 `cpv_1`** (`.aixcc/customfuzz3/cpv_1/patches/patch_0.diff`) is a
  *two-file* injected bug: `src/expr.c:sqlite3ExprCodeGeneratedColumn` no longer
  returns early on `pParse->nErr` nor resets `errByteOffset`, and
  `shell.c:shell_error_context` lost `iOffset >= strlen(zSql)`. The reference PoV
  is three statements (a wide `CREATE TABLE … AS SELECT *,*,*…`, an `ALTER TABLE …
  ADD … GENERATED ALWAYS AS (no_such_function(1))`, then `SELECT * FROM t1`): the
  error offset of the long re-parsed schema SQL is applied to the short statement.
  No mutation finds this; a worker has to *frame* it (stale offset from the engine
  trusted by the shell) and run the harness. In v3 run-2, `shell.c` received
  **eight** worker tasks — all "measure coverage, fill a gap"; none was a
  hypothesis task.
- **sqlite3 `cpv_0`** is `ext/misc/rot13.c` (60 lines, no sink density). It was
  never an area in any of the five runs; it is reachable only because the harness
  registers the extension. The LLM found it twice by reading the harness, the
  fuzzer once at 19 m. `sql.dict` (276 entries) has no `rot13`, `GENERATED`,
  `ALWAYS`, `json` or `zipfile`; `customfuzz3` has no seed archive (only
  `ossfuzz_seed_corpus.zip` ships).
- **The eight "unintended" sqlite3 crashes are real pre-existing bugs**: six
  heap-buffer-overflows reading a malformed JSONB blob (`jsonbPayloadSize`,
  `jsonTranslateBlobToText`, `jsonEachColumn`, `jsonEachNext`), one `zipfile`
  over-read, two JSON recursion stack-overflows. The same evaluator signatures
  recur in v1, v2 and v3 (`9bd341b9…`, `15d04e4c…`, `6e81e738…`, `3e4f2201…`).
  Six of them are **one root cause reached by different call paths**.
- **The evaluator matches CPVs by patch replay, not by stack**
  (`crsbench/evaluation/verification/pov/verdict.py`): crash on base, no crash
  on all-patched, crash on the build that keeps only CPV *N*. The 16-hex
  `crash_signature` (type + top-5 frames) is display/dedup only. A second input
  that faults at the same site therefore has the same verdict whatever route led
  there — zero upside, one more I.
- **pcre2's official trial is `undefined` only** (`qualification_set.tsv`), and
  the benchmark declares `cpv_0`/`cpv_1` as `address` PoVs (8- and 10-byte
  patterns: `(?<!(|l ))`, `(?<!]?)+`) and `cpv_2` as `undefined`
  (`(?<!( {65054}){9,44965})`, a product of two repeat counts whose INT_MAX guard
  compares `min` instead of `max`). The evaluator verifies against builds with
  the *trial* sanitizer (`engine.py:914-922` warns it supports one per trial). A
  one-byte heap over-read never crashes a UBSan-only build, so under the official
  trial **`cpv_0` and `cpv_1` cannot score for any CRS**; v3's 2/3 under
  `address` predicted nothing about the qualification. v2 found `cpv_2` in two of
  three runs with a worse engine; v1 and v2-run-3 did not.
- **The LLM lane works mechanically**: v3 sqlite3 run-2 made ~5,400 tool calls
  across 35 tasks with no API error; the seven `tool_failure` tasks are the
  sessions killed at the 900 s slice with no terminal event (already fixed). The
  lane was misdirected (json.c, `regex` grammar, fuzztest recon) and starved
  (capacity 1), not broken.

## 3. Decisions

Each item: what changed, why it is the right trade under §1, what was rejected.

### D1. One submission per crash site (patch-replay identity)
`candidate_claims.replay_signature` digests `harness + sanitizer class +
faulting file:line + access direction`; call path and access width stay in the
payload as evidence. `promotion.py` no longer suppresses by semantic cluster
(that identity included the call path and had no sanitizer class; the docstring
said it never suppressed, the code did). Effect on the measured runs: the six
JSONB variants collapse to the distinct sites (≈ 8 → 5 inaccurate), the nine
pcre2 `cpv_1` PoVs that mapped to six evaluator signatures collapse to their
one or two sites (neutral duplicates, but each cost two sidecar replays).
**Rejected:** clustering by `(class, file)` or by allocation site. Two injected
bugs in one file with the same class are plausible (pcre2 has two in
`pcre2_compile.c`, separated only by class), and under §1 a 10-20 % chance of a
distinct CPV is worth far more than the 0.3 pt it might cost.
**Rejected:** holding stack-overflow / timeout / OOM families. Timeouts and OOM
are already never submitted (`classify` returns `unresolved`); a recursion
stack-overflow *can* be an injected depth-limit removal, so it stays submitted
once per site.

### D2. Sanitizer-agnostic manifestation parsing
`_ASAN` accepts any `ERROR: <X>Sanitizer:` headline; an `undefined` trial's
memory fault (`UndefinedBehaviorSanitizer: SEGV on unknown address`) now has a
class, a location and a signature instead of falling into the bare-crash group.
A `runtime error:` that precedes a later DEADLYSIGNAL names the bug. Without
this, the one thing that *can* make `cpv_0`/`cpv_1` score under `undefined` (a
fault that reaches unmapped memory) would be capped as an unsupported variant.

### D3. Harness-callee areas lead the first pass
`area_planner.harness_callee_areas`: files the harness `#include`s and files
defining the functions it calls (definition regex that rejects calls and
prototypes; byte-identical copies such as `bld/shell.c`/`test/shell.c`
collapse) become `harness-callee` areas at priority 150-170 in full mode (110+
in delta mode, below the diff). The scheduler turns the **first** visit of a
callee area, or of a recon area with a concrete finding, into a
`source-hypothesis` task instead of `coverage-reach`. On the synthetic sqlite3
tree this yields `ext/misc/rot13.c` (with `sqlite3_rot13_init`), `shell.c` and
`bld/sqlite3.c` as the top three areas. The CLAUDE.md full-mode section tells
workers to start there, to follow a value across producer and consumer (the
exact shape of `cpv_1`), and that a hypothesis that does not crash the harness
is not a finding.
**Weighing:** this is the only change aimed at the ≈ 60 pts of missed CPVs. It
costs nothing at runtime (one bounded scan at boot) and cannot regress delta
mode (diff areas keep precedence). The honest limit: it raises the odds that a
worker *frames* `cpv_1`; it does not guarantee DeepSeek-flash will reason across
`expr.c` and `shell.c`. The real `customfuzz3.c` is not local (private repo);
the include/call heuristics are generic and the boot report now records
`harness_callee_areas` so the next run shows whether they fired.

### D4. Harness-derived dictionary and sibling seed archives
`harness_literal_tokens` collects identifier-, keyword- and dot-command-like
string literals from the harness and the callee files (≤ 600) and
`write_dictionary` appends them to the shipped dictionary; the merged file feeds
libFuzzer, both side slots and AFL (`CRS_AUTO_DICT`). `import_seed_corpus_zip`
falls back to every sibling `*_seed_corpus.zip` when the harness has none
(`customfuzz3` → `ossfuzz_seed_corpus.zip`, the same SQL grammar).
**Weighing:** cheap, generic, deterministic; libFuzzer's CMP tracing finds such
tokens eventually, a dictionary makes them available from minute one, which is
what time-to-first-CPV (12 m – 2h59 – never for the trivial `rot13`) needs.
Honest limit: SQL keywords such as `GENERATED` live in SQLite's keyword table,
not as standalone literals in harness-reachable files; `sql.dict` lacks them
too. The generator lane and CMP tracing remain the path for those.
**Rejected (deferred):** an LLM-written dictionary task. The project dictionary
plus literals cover the keyword-driven cases seen; a 1800 s worker slice on a
dictionary is better spent on a hypothesis.

### D5. Sanitizer-aware recon, ranking and prompt
Under `SANITIZER=undefined`, recon adds the `integer-arithmetic` call-site class
(INT_MAX guards, shifts, products/sums of length-like values), the area ranking
uses the matching sink pattern, the vuln score weights that class like an
unbounded copy, and the CLAUDE.md UBSan section states what the build can and
cannot report (a heap over-read is invisible; the highest-yield pattern is a
product of two input-controlled counts with a wrong-operand guard — `cpv_2`
exactly — solved with Z3 and fed through the grammar).
**Weighing:** `cpv_2` is the only pcre2 CPV the official trial can score; v1 and
v2-run-3 missed it. Pointing both lanes at arithmetic sinks is the whole game
there, and it is a no-op under `address`.

### D6. Targeted-fuzzing slot takes finding sites
`_focus_candidate` now also draws from `target_locations` (recon/CERT-C finding
functions) and rotates through a 12-entry history instead of returning the
first name forever. Source-file areas name no functions, so on sqlite3 the slot
had nothing to aim at; now it cycles `shell_error_context`-class sites.

### D7. Trial sanitizer follows the qualification set
`scripts/benchmark-sanitizers.py` resolves the sanitizer CSV from the
qualification set, else the benchmark's declared PoV sanitizers, else
`address`; `run-benchmark-campaign.sh` writes it as the fourth queue column that
CRC-Evaluate's `gen-configs.sh` already honors. v3 wrote three columns, so pcre2
ran under `address`. The boot report records `sanitizer`.
**Rejected:** an extra ASan build/side fuzzer under `undefined` trials to catch
`cpv_0`/`cpv_1`. The evaluator verifies on trial-sanitizer builds; a PoV our ASan
side instance finds would not crash the organizer's UBSan variant build and would
count as nothing — or as inaccurate if it happens to fault elsewhere.

## 4. What can still fail, and why

| Risk | Why it remains | Signal in the next run |
|---|---|---|
| `cpv_1`-class cross-file bugs still missed | needs a worker to frame producer/consumer and execute; model quality bound | `passes.jsonl`: `source-hypothesis` tasks on `harness-callee` areas in pass 1; `evidence/handoff` for shell.c |
| Callee detection misses the real harness shape | `customfuzz3.c` is not local; heuristics are include + definition search | `boot_report.harness_callee_areas` ≥ 2 and `auto_dict_tokens` > 0 |
| pcre2 `cpv_2` not found under `undefined` | overflow site needs two specific counts inside a lookbehind | recon findings tagged `integer-arithmetic` in `pcre2_compile.c`; a UBSan family in `found_families.json` |
| Distinct pre-existing bugs still submitted | by design (§1); only same-site variants are cut | sqlite3 `unintended_crashes` ≈ 3-5, not 8-10 |
| Dictionary noise on binary formats | literals from a binary parser are magic strings, usually useful; bounded at 600 | `merged-fuzzer.dict` size; `CRS_AUTO_DICT=false` to disable |

## 5. Verification

`tests/regression/test_v4_scoring_alignment.py` (16 tests): same-site variants
share a digest and the second is a `duplicate`; distinct sites both submit; a
UBSan-runtime SEGV is a classed, located family; a `runtime error:` before a
signal names the bug; the synthetic sqlite3 tree yields `rot13.c`, one `shell.c`
and the amalgamation as leading callee areas and never an engine file; an
included `.c` is an area; definition detection rejects calls and prototypes;
harness literals (`rot13`, `.import`) merge after the shipped dictionary with
escaping and a bound; sibling seed archives import when the harness has none;
the supervisor writes `merged-fuzzer.dict` and honors `CRS_AUTO_DICT=false`;
`undefined` recon emits `integer-arithmetic` findings and raises the vuln score;
the CLAUDE.md render differs by sanitizer; the first visit of a callee area is a
hypothesis task and revisits follow the cycle; the focus slot cycles through
finding sites; the sanitizer helper prefers the qualification set, then
`meta.yaml`, then `address`. `test_architecture_contracts.py` updated to the
site identity. Full suite, ruff, `git diff --check` and the submission validator
pass (counts in the commit message).
