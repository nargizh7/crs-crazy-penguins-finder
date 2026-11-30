# Finder Improvements V2

Improvements implemented on branch `final-finder` based on SQLite3 benchmark
log analysis and research paper findings.

## V3 — 2026-11-03: fixes from the six-run sqlite3 / pcre2 analysis

Source of every item: [`RUN-ANALYSIS-2026-11-v3-sqlite3-pcre2.md`](RUN-ANALYSIS-2026-11-v3-sqlite3-pcre2.md).
Tests: `tests/regression/test_v3_run_findings.py` (unit regressions, one per defect)
and `tests/stress/test_v3_scenarios.py` (end-to-end replays of the failure shapes).

| Defect | Change | Where |
|---|---|---|
| A. Phantom replay backlog kept libFuzzer SIGSTOPped from minute ~20 | `raw_backlog()` uses the same file filter as `scan()` (sidecars, hidden, partial files never count); any pause is released after `CRS_RAW_BACKLOG_MAX_PAUSE_SECONDS` (300) even if the count is wrong; water marks 256/64 | `crs/src/promotion.py` |
| A. Backlog throttled workers to 1 and blocked fuzzer restarts | Replay backlog and fuzzer liveness removed from `WorkerRunner.capacity()`, from the `max_workers` halving and from `set_restart_policy()`; capacity = base 4 + 1 per 5 open areas up to 6, gated by model health and cost headroom only; the launcher starts everything the scheduler hands out | `crs/src/{worker_runner,supervised_workflow}.py` |
| 180+ `exit()` bare crashes per run each cost a sidecar replay | Raw artifacts are executed in-container first (`CRS_LOCAL_TRIAGE`); only sanitizer findings reach the two sidecar replays; non-findings are grouped locally | `crs/src/promotion.py` (`_default_triage`, `_record_unsupported_variant`) |
| B. `-merge=1` died of memory on every call; no LLM seed ever reached the fuzzer | Merge in bounded batches (`CRS_MERGE_BATCH` 200) with `-rss_limit_mb` (`CRS_MERGE_RSS_LIMIT_MB` 8192) and `-timeout`; failing batch returned to pending; back-off 300 s doubling to 30 min instead of retry-per-tick; background live-corpus minimization (`CRS_CORPUS_MINIMIZE_SECONDS` 1800, `CRS_CORPUS_MINIMIZE_MIN_FILES` 5000) that archives extras; AFL queue staged through screening + merge instead of raw copies; AFL inject failure no longer undoes a libFuzzer merge | `crs/src/corpus_manager.py`, `crs/tools/{fuzzer,afl}.py`, `crs/src/fuzz_supervisor.py` |
| C. Coverage measured once; plateau permanently true | Chunked coverage replay with explicit RSS limit and bisection of failing chunks (`CRS_COVERAGE_CHUNK` 400); failed snapshots back off; `plateau_known()` gates every plateau consumer; health exposes `coverage_failures`/`coverage_stale` | `crs/tools/coverage.py`, `crs/src/coverage_manager.py`, `crs/src/supervised_workflow.py`, `crs/src/health.py` |
| D. Self-stop ended 5 of 6 runs 2 h after the last family | Self-stop is opt-in (`CRS_SELF_STOP`, default false); `stopping_record.json` names `internal_budget_exhausted` / `self_stop_*` / `external_stop` and carries `stop_reason` | `crs/src/scheduler.py`, `crs/src/supervised_workflow.py` |
| E. Two areas took 29 of 35 tasks; `shell.c` never visited | Least-visited-first ordering with persisted `visits`; cumulative engagement cap (`CRS_ENGAGEMENT_TOTAL_CAP` 20); one deferred retry per (type, area) and none when the cascade already re-queues | `crs/src/scheduler.py`, `crs/src/schemas.py` |
| F. Recon walked `/src`; engine sources took every slot; big files skipped | `detect_project_root()`; `TOOLCHAIN_DIRS` incl. `fuzztest`, `centipede`, `honggfuzz`, `libfuzzer`, `llvm-project`; 16 MiB scan cap with per-file finding cap ranked by sink density; grammar from project name / harness includes / `CRS_FORMAT_GRAMMAR` | `crs/src/{area_planner,recon,discovery_state}.py` |
| G. `sql.dict`, `*.options`, seed archives ignored | `fuzz_assets()` / `import_seed_corpus_zip()`; libFuzzer `-dict`/`-max_len`, AFL `-x` | `crs/tools/common.py`, `crs/src/fuzz_supervisor.py` |
| H. 900 s slices killed tool-heavy sessions with zero usage recorded | `CRS_MODEL_CHEAP_ATTEMPT_SECONDS` 1800; a killed session with output is `completed` with `timed_out: true`; usage summed from streamed assistant events | `crs/src/{claude_node,worker_runner}.py`, `oss-crs/crs.yaml`, `configs/finder-claude-code.yaml` |
| I. pcre2 `cpv_2` is UBSan-only | `supported_target.sanitizer` adds `undefined`; `parse_manifestation()` reads `runtime error:` lines into a class slug, location and signature | `oss-crs/crs.yaml`, `crs/src/candidate_claims.py` |
| Dead code | Removed the single-agent and subagent entrypoints, the completion gate, `debug_verification.py`, `run_crs_subagents.py`, `test_gdb_native.py`, the orchestrator role, the LangGraph node and `run_with_relaunch`, `install_agents`/`build_user_prompt`, the `_outdated` docs, and the LangGraph/LangChain dependencies (lock files regenerated) | `crs/`, `pyproject.toml`, `requirements.lock`, `uv.lock` |

Still to do outside this component: run `atlanta-pcre2-full-01` with
`sanitizers: [address, undefined]` in the experiment config (CRC-Evaluate's
default is address-only).

### 2026 research reviewed for V3 and what was adopted

| Source | Finding | Decision |
|---|---|---|
| [FuzzingBrain V2](https://arxiv.org/abs/2605.21779) (May 2026; 36/40 on the AIxCC final C/C++ set) | Per-candidate targeted fuzzing toward LLM-localized "suspicious points" was the highest-impact component in its ablation (see the V2 notes above). | **Adopted:** targeted-fuzzing slot. Every `CRS_FOCUS_SECONDS` the value-profile side instance is re-pointed with libFuzzer `-focus_function` at the function named by the best open reach record, else the top area's first function (`FuzzSupervisor.focus`, `SupervisedFinderController._rotate_focus`). The main fuzzer's cores are untouched. |
| [GapForge](https://arxiv.org/abs/2607.15762) (July 2026) | Treat large under-covered regions as explicit targets; show the model each uncovered span with its covered surroundings; feed failed prompts and coverage deltas back. | **Adopted (cheap part):** the worker coverage summary now carries the path of the annotated line report so stuck-assist reads uncovered spans in context; frontier ranking by missed lines and `prior_worker_summaries` already existed. |
| [SeedSmith](https://arxiv.org/abs/2607.08949) (July 2026; 11.5× / 14.7× faster time-to-crash on Magma) | Sink-anchored seed synthesis: work backward from the sink, state the crash preconditions, emit seeds for an unmodified fuzzer. | **Already the reach-exploit lane's shape**; what was missing was that worker seeds never reached the fuzzer (defect B). Fixed by the corpus pipeline changes. |
| [Fuzzing with Agents? Generators Are All You Need](https://arxiv.org/abs/2604.01442) (April 2026) | Agent-written generator programs beat human generators; coverage guidance added little on top of them. | **Supports the generator lane**; with the grammar now detected correctly (`sql`/`regex`) the generator-heavy slot mix applies to these targets. No code change. |
| [FuzzPilot](https://arxiv.org/abs/2605.26539) (May 2026) | LLM only at plateaus, proposals validated by short micro-campaigns; on cJSON **0 of 20** model-proposed recipes earned a positive reward. | **Confirms the design rule** that execution, not model opinion, decides; and that a plateau must be *measured* before spending LLM budget on it (`plateau_known`). Live dictionary updates were not adopted (libFuzzer/AFL load dictionaries at start only). |
| [Agentic fuzzing: opportunities and challenges](https://arxiv.org/abs/2605.10074) (May 2026) | Reasoning seeded from historical bugs; de-duplicate explored scenarios; diversity-ordered seed scheduling. | **Not adopted now**: needs an offline bug-history corpus per target; noted for the 1-day lane in the backlog. |
| [SoK: DARPA's AIxCC](https://arxiv.org/abs/2602.07666) (Feb 2026), [OSS-CRS](https://arxiv.org/abs/2603.08566) (Mar 2026) | Integration of LLM reasoning with fuzzing beats either alone; directed fuzzing added nothing unique on delta bugs, LLM reasoning did. | Consistent with keeping fuzzer-first plus a breadth-first LLM lane that actually runs (defects A/E). |

## Research sources

| # | Source | Key insight |
|---|--------|-------------|
| 1 | [FuzzingBrain V2 (ScienceDirect)](https://www.sciencedirect.com/science/article/pii/S0950584925000746) | Multi-agent LLM fuzzing, rejected-to-seed pipeline, per-candidate targeted fuzzing (highest ablation impact: 19→36 detections) |
| 2 | [Anthropic formal verification research](https://www.anthropic.com/research/a-new-satisfiability-method-using-llms) | Proof-guided seed generation — LLM reasoning about unsatisfied path constraints |
| 3 | [CrowdStrike GbVD (arXiv)](https://arxiv.org/abs/2505.07263) | Guardrail/refusal as vulnerability signal, model engagement as area-quality heuristic |
| 4 | [ACM CWE evaluation paper](https://dl.acm.org/doi/10.1145/3729385) | Don't rely on pretrained classifiers; enrich prompts with CWE-specific patterns |
| 5 | [arXiv BGRU vulnerability prediction](https://arxiv.org/abs/2507.09484) | Pre-filter areas by vulnerability score during coverage plateau |
| 6 | [Anthropic Claude Code for security research](https://www.anthropic.com/research/claude-code-security-research) | Tool-use patterns, structured evidence extraction |
| 7 | [AI security landscape blog](https://aisecuritylandscape.org/) | Broad survey — confirmed multi-signal approach is state-of-the-art |

## Improvements implemented

### From log analysis (SQLite3 `afc-sqlite3-full-01` run)

#### 1. Bare-crash dedup in promotion pipeline
- **File**: `crs/src/promotion.py`
- **Problem**: 140 of 179 candidates were unresolved false positives (no sanitizer
  diagnostic). 77x `cmdline_option_value`, 48x `LLVMFuzzerTestOneInput`, 11x `usage`.
  Wasted ~1.75h of replay time.
- **Fix**: Groups crashes without ASan diagnostic by top-4 call-path frames. Caps
  variants per group using the existing `unsupported_group_counts` mechanism. First
  crash in each group still gets replayed; subsequent duplicates are immediately
  marked `duplicate`.
- **Hardcoded values**: None new — reuses existing
  `max_unsupported_variants_per_signature` (default 1, configurable).

#### 2. Grammar detection fallback via source directory path
- **File**: `crs/src/recon.py` (method `_detect_grammar`)
- **Problem**: Harness name `customfuzz3` didn't match `sql|sqlite|...` pattern, so
  grammar was never detected. 0 seed-generator calls used SQL-aware generation.
- **Fix**: After harness name check fails, checks source directory path components.
  `/src/sqlite3/test/customfuzz3.c` matches `sqlite` in the sql pattern.
- **Hardcoded values**: None new — reuses existing `_GRAMMAR_PATTERNS` dict.

#### 3. Input-encoder retry cap
- **File**: `crs/src/supervised_workflow.py`
- **Problem**: 1 encoder call, 0 success, 0 tokens. The single failed encoder call
  blocked the entire seed-generator pipeline indefinitely.
- **Fix**: Counts encoder failures. After `CRS_MAX_ENCODER_FAILURES` (default 3,
  configurable 1-20) consecutive failures, disables encoder slot-stealing so
  seed-generator tasks resume normally.
- **Configurable**: `CRS_MAX_ENCODER_FAILURES` env var.

### From research papers

#### 4. Vulnerability-pattern area scoring
- **Files**: `crs/src/recon.py`, `crs/src/discovery_state.py`, `crs/src/supervised_workflow.py`
- **Sources**: arXiv BGRU paper (#5), ACM CWE evaluation (#4)
- **What**: Scores source files by density of dangerous C API patterns and stores a
  `vuln_score` per area that boosts its scheduling priority.
- **Patterns and weights**:

  | Pattern | Regex | Weight | Rationale |
  |---------|-------|--------|-----------|
  | `unbounded_copy` | `strcpy\|strcat\|sprintf\|gets` | 3.0 | No bounds parameter — #1 source of buffer overflow CVEs |
  | `stack_buffer` | `char \w+\[\d+\]` | 2.0 | Fixed stack buffers are the most common overflow target (SQLite3 CPV was this exact pattern) |
  | `bounded_copy` | `memcpy\|memmove\|strncpy\|snprintf` | 1.5 | Has size param but often wrong (off-by-one, attacker-controlled) |
  | `free_ops` | `free\(` | 1.5 | UAF/double-free potential |
  | `heap_ops` | `malloc\|calloc\|realloc` | 1.0 | Neutral alone; combined with free signals UAF |
  | `integer_cast` | `\(int\|short\|char\|unsigned\)` | 0.5 | Common in safe code; only dangerous when truncating a length |

- **Per-pattern hit cap**: 10 (prevents one huge file from dominating)
- **Max possible raw score**: 95.0 (10 hits × 9.5 total weight)
- **Configurable**:
  - `CRS_VULN_SCORE_CAP` (default 40.0, range 1-200) — caps the vuln_score stored
    on an area. Default 40 chosen because existing priority ranges are 5-150 and
    coverage_priority goes 0-50; a cap of 40 lets vuln_score meaningfully rerank
    peers without overriding coverage evidence.
- **How it integrates**: `open_areas()` sorts by
  `-(priority + coverage_priority + vuln_score)`. The vuln_score is additive, so an
  area with high coverage evidence still beats a high-vuln-score area with no
  coverage data.
- **Delta mode**: Works identically — delta-feature areas get vuln_score from their
  diff-touched files.

#### 5. CWE-enriched task context (vuln_hints)
- **Files**: `crs/src/supervised_workflow.py`, `crs/agents/pov-gen.md`,
  `crs/agents/diff-triage.md`
- **Sources**: ACM CWE evaluation (#4)
- **What**: Adds a `vuln_hints` field to task packets for `source-hypothesis`,
  `coverage-reach`, `stuck-assist`, `reach-exploit`, and `diff-triage` workers.
  Contains the area's vuln_score and a short guidance string naming the most likely
  vulnerability class.
- **Guidance threshold**: Score ≥ 15.0 → "High vulnerability density — focus on
  buffer overflows, use-after-free, integer truncation." Below 15 → "Moderate
  density — check bounds on copy operations and heap allocation/free patterns."
  This threshold is a text toggle only; it never blocks or prevents anything.
- **Worker prompts updated**: `pov-gen.md` and `diff-triage.md` now instruct workers
  to use vuln_hints when present.

#### 6. Guardrail-as-triage (engagement signal)
- **File**: `crs/src/scheduler.py` (method `_apply_engagement_signal`)
- **Source**: CrowdStrike GbVD (#3)
- **What**: When a worker completes without giving up and produced high output token
  usage, the scheduler interprets this as "the model found something interesting but
  couldn't construct a PoV." It boosts the area's priority for future scheduling.
- **Configurable**:
  - `CRS_ENGAGEMENT_TOKEN_FLOOR` (default 3000, range 500-50000) — below this,
    we consider the worker did routine work. Default 3000 chosen because typical
    workers produce 3000-10000 output tokens when actively investigating; below
    3000 is boilerplate setup.
  - `CRS_ENGAGEMENT_MAX_BOOST` (default 10.0, range 0-50) — max priority boost.
    Default 10 chosen to give a ~10-15% nudge relative to base priorities of 60-90;
    enough to rerank among peers, not enough to dominate.
- **Boost formula**: `min(max_boost, output_tokens / 2000)`. At 3000 tokens → 1.5
  boost. At 6000 → 3.0. At 20000+ → capped at 10.0.
- **Safeguards**: Only applied when status=completed AND give_up=false. Failed
  workers and workers that gave up are never boosted. Priority capped at 200.0.
  Signal tag `high-engagement` applied at most once per area.

#### 7. Proof-guided stuck-assist enhancement
- **Files**: `crs/src/supervised_workflow.py`, `crs/agents/stuck-assist.md`
- **Source**: Anthropic formal verification (#2)
- **What**: When a `stuck-assist` task has no reach record attached (the normal case
  when coverage plateaus without a specific target), it now inherits the area's
  closest open reach record. This gives the stuck-assist worker blocking hypotheses,
  prior attempts, unsatisfied conditions, and coverage evidence — instead of
  starting from scratch.
- **Selection logic**: Reach records for the area are sorted by (target_reached desc,
  distance asc). The closest-to-target record is chosen.
- **Safeguards**: Existing reach records on the task are never overwritten. Only
  open/active records are considered. Areas with no open reach records are
  unaffected.
- **Prompt update**: `stuck-assist.md` now instructs the model to use prior
  blocking_hypotheses and reach evidence rather than re-deriving the frontier from
  scratch.

## Improvements already present (confirmed by research)

- **Rejected-to-seed pipeline** (FuzzingBrain V2) — already implemented at
  `corpus_manager.py:import_failed_pov_attempt` + `supervised_workflow.py` lines
  435-450. Failed/rejected candidate inputs are fed back into the fuzzer corpus.

### From log analysis (pcre2 + sqlite3 deep trace)

#### 8. Priority inflation fix
- **File**: `crs/src/discovery_state.py` (method `record_submission`)
- **Problem**: On each CPV submission, `record_submission()` added +10 priority to
  ALL non-matching open areas. With 10 found families in SQLite3, every area received
  +100 boost → all 32 areas hit the 150.0 cap. In pcre2, 13/39 areas were at max
  (≥195 combined). The scheduler completely lost ability to discriminate between areas.
- **Root cause**: The intent was "other areas need more attention after a CPV is
  found elsewhere." But boosting ALL equally is equivalent to boosting NONE — it just
  raises the floor until everything hits the ceiling.
- **Fix**: Track cumulative `submission_boost` per area, capped at a configurable max.
  Reduced per-submission boost from +10 to +2 (configurable).
- **Impact**: After 10 submissions, old behavior → all areas at 150 (zero spread).
  New behavior → priorities range 65–110 with 45-point spread. Scheduler can still
  discriminate high-value from low-value areas.
- **Configurable**:
  - `CRS_SUBMISSION_NEIGHBOR_BOOST` (default 2.0, range 0–20) — per-submission
    boost to unmatched areas. Default 2 chosen to match the scale of other signals:
    coverage_priority contributes 0–50, vuln_score 0–40, so a cumulative 15-point
    submission boost is a tie-breaker, not a dominator.
  - `CRS_MAX_SUBMISSION_BOOST` (default 15.0, range 0–100) — cap on total submission
    boost any single area can accumulate. Default 15 ensures even with 50+ submissions,
    the boost never exceeds the contribution of coverage evidence.

#### 9. Toolchain file contamination filter
- **Files**: `crs/src/discovery_state.py` (methods `ingest_replay`, `ingest_recon`,
  `apply_coverage`, `close_toolchain_areas`), `crs/src/supervised_workflow.py`
- **Problem**: In pcre2, 22 of 39 areas were AFL toolchain files
  (aflplusplus/afl-fuzz-init.c, libradamsa.c, afl-compiler-rt.o.c, dlmalloc.c,
  afl-showmap.c, etc.). In SQLite3, 6+ of 32 areas were toolchain. These files can
  NEVER contain a CPV but competed equally for LLM budget with target source.
- **Root cause**: `apply_coverage()` already had a toolchain filter, but `ingest_replay()`
  and `ingest_recon()` did NOT. Crash stack traces containing AFL toolchain frames
  (common — AFL wraps the harness) created "replay-source" areas at priority 90.
  Recon grep patterns matched AFL source code too.
- **Fix**:
  1. Three-tier toolchain detection: directory prefixes (`aflplusplus/`, `afl/`,
     `afl++/`, `compiler-rt/`), basename prefixes (`afl-`, `afl_`), exact stems
     (`libradamsa`, `dlmalloc`, `xxhash`). Avoids false positives on files like
     `dlmalloc_hooks.c` or `aflutter.c`.
  2. `_is_toolchain_file()` static method shared by all ingestion paths.
  3. Added filter to `ingest_replay()` and `ingest_recon()`.
  4. New `close_toolchain_areas()` method that closes existing toolchain areas AND
     defers their orphaned reach records (prevents scheduler from assigning work to
     closed toolchain areas through reach record scheduling).
  5. `close_toolchain_areas()` called during boot in `supervised_workflow.py`.
  6. Added `vuln_score` and `submission_boost` as optional fields in the Area schema
     for validation and self-documentation.
- **Impact**: In the pcre2 scenario, 22 toolchain areas would be closed → only 17
  target areas compete for budget. Each remaining area gets ~2.3× more LLM attention.

## Not implemented (deferred)

- **Per-candidate targeted fuzzing** (FuzzingBrain V2, highest ablation impact) —
  Spawning focused fuzzer runs per LLM-identified suspicious function. High
  architectural risk; would require new fuzzer lifecycle management. The
  vulnerability-pattern scoring addresses the same need (focus on suspicious areas)
  with lower risk.
- **Bisection localization** (CrowdStrike GbVD) — Binary-search to narrow down which
  source region contains the vulnerability. Our area planner + coverage frontier
  already provides comparable granularity.

## Test evidence

- 355/355 tests pass (100% — 248 existing + 107 new organized tests)
- Tests organized into `tests/unit/`, `tests/regression/`, `tests/integration/`,
  `tests/stress/` subdirectories for tracking and categorization
- **Stress tests** (`tests/stress/test_log_failure_scenarios.py`): 17 tests
  reproducing failures observed in real benchmark logs:
  - SQLite3: 32-area priority inflation after 10 CPVs, 50-submission discrimination
  - pcre2: 22/39 toolchain contamination scenario, scheduler exclusion
  - Shadowsocks (crazy_penguins): 4/5 CPV stall → should_stop trigger, budget expiry,
    recent-family prevention, delta-mode scheduling
  - Combined stress: 64 max areas + toolchain + rapid submissions, all-deprioritized
    scheduling, repeated engagement signal cap
- **Regression tests** (`tests/regression/`): 15 tests for the two critical bugs:
  - Priority inflation: boost capping, discrimination preservation, zero-config noop,
    match/unmatch behavior, persist round-trip, monotonicity guarantee, combined caps
  - Toolchain contamination: three-tier detection, area closing, orphaned reach records,
    ingestion filters across all paths
- **Unit tests** (`tests/unit/`): 37 tests for isolated component behavior:
  - Toolchain detection: parametrized directory/basename/stem/edge-case coverage
  - Schema round-trip: vuln_score, submission_boost, coverage_priority, found_families,
    unknown field preservation, invalid value rejection
  - Scheduler signals: engagement boost (6 cases), should_stop (5 conditions),
    deferred task retry (3 error types)
- **Integration tests** (`tests/integration/`): 8 end-to-end lifecycle tests:
  - Full SQLite3 scenario, recon→scheduling, replay→engagement→submission,
    coverage+vuln scoring, persist/reload, pass rotation, reach record lifecycle,
    deferred task retry
- Priority inflation simulation: old behavior → all areas at ceiling after 10
  submissions; new behavior → 45-point spread preserved
- Toolchain filter: verified AFL++, compiler-rt, libradamsa, afl-* patterns all
  caught. No false positives on `dlmalloc_hooks.c`, `aflutter.c`, `xxhash_wrapper.c`.
  Target files (sqlite3.c, pcre2_compile.c) pass through. Empty-file areas (like
  whole-harness) are never closed.
- Submission validation passes

### crazy_penguins log analysis

Analyzed all runs in `crazy_penguins/logs/`:

| Target | Mode | Run | CPVs | Time | Cost | Outcome |
|--------|------|-----|------|------|------|---------|
| Mongoose | delta | run 1 (165846) | 1/1 | skipped | $0.00 | Pre-existing .success marker |
| Mongoose | delta | run 2 (170208) | 1/1 | 662s | $0.77 | SUCCESS — early stop |
| Mongoose | delta | run 3 (172414) | 1/1 | 1329s | $0.71 | SUCCESS — early stop |
| Shadowsocks | full | run 1 (161922) | 1/5 | 105s | $0.007 | Manual abort (Ctrl+C) |
| Shadowsocks | full | run 2 (180109) | 4/5 | 8900s | $6.64 | STALL — 4 CPVs in 902s, 2.5h wasted |

**Key finding**: The shadowsocks stall (78% of budget wasted after easy CPVs found)
is handled by our `should_stop()` logic: `coverage_plateau_hours >= 2.0 AND
hours_since_last_new_family >= 2.0 AND submissions_count > 0` would have terminated
the run after ~2 hours of stalling instead of 2.5+. Stress tests verify this.

## V4 — 2026-11-03: align the search with how runs are scored

Source: `DECISIONS-2026-11-03-scoring-aligned-v4.md` (cross-generation review of
`submissions/crsbench-qualification{,-v2,-v3}` against `.aixcc` ground truth and
the evaluator's patch-replay verdict). Scoring rule: one missed CPV ≈ −10 pts,
one inaccurate PoV ≈ −0.1…−0.5 pts, so every change protects F first and trims
I only where the upside is provably zero.

| # | Change | Module | Measured problem | Expected effect |
|---|---|---|---|---|
| D1 | One submission per crash site (harness + class + file:line + access direction) | `candidate_claims.replay_signature`, `promotion.py` | sqlite3 I = 10 / 9 / 8 across generations; six v3 "unintended" PoVs were one JSONB root cause via different callers | sqlite3 I ≈ 3-5; pcre2 duplicate replays cut |
| D2 | Any `<X>Sanitizer:` headline parses; `runtime error:` before a signal names the bug | `candidate_claims.py` | UBSan-runtime SEGV had no class/location/signature | memory faults under `undefined` are families, not capped variants |
| D3 | Harness-callee areas lead pass 1; first visit is a hypothesis task; prompt starts at callees, follows producer→consumer, runs the harness | `area_planner.harness_callee_areas`, `scheduler.py`, `CLAUDE.md.j2` | `rot13.c` never an area in five runs; `shell.c` eight coverage-gap tasks, zero hypothesis tasks; `cpv_1` is a two-file bug | the ≈60 pts of missed CPVs is the target; verify `boot_report.harness_callee_areas` |
| D4 | Harness-derived dictionary merged with the shipped one; sibling seed archives | `tools/common.py`, `fuzz_supervisor.py` | `sql.dict` lacks `rot13`/`json`/`zipfile`; `customfuzz3` has no seed zip | tokens from minute one; time-to-first-CPV variance (12 m … never) |
| D5 | Sanitizer-aware recon/ranking/prompt (`integer-arithmetic` under `undefined`) | `recon.py`, `area_planner.sink_pattern`, `CLAUDE.md.j2` | pcre2 `cpv_2` (count product, wrong-operand INT_MAX guard) is the only officially scoreable pcre2 CPV; missed in v1 and v2-run-3 | both lanes aimed at the one observable sink class |
| D6 | Focus slot takes finding sites, rotates | `supervised_workflow._focus_candidate` | slot idle on source-file areas | targeted fuzzing of `shell_error_context`-class sites |
| D7 | Trial sanitizer from the qualification set (fourth queue column) | `scripts/benchmark-sanitizers.py`, `run-benchmark-campaign.sh` | v3 pcre2 ran under `address`; official is `undefined` only | experiments measure what is scored |

Rejected after weighing: file-level or allocation-site clustering (a second
CPV in the same file is worth far more than the accuracy cost), holding
stack-overflow families (can be an injected depth-limit removal), an ASan side
build under `undefined` trials (the evaluator verifies on trial-sanitizer
builds; it cannot score), an LLM-written dictionary task (deferred).

## V5 — 2026-11-03: a deterministic reachability-and-framing layer

Source: `DECISIONS-2026-11-03-model-independence.md`. The finder found a CPV only
when the model reasoned out reachability unaided; CodeQL returned zero findings
in every v3 run. The systems that find bugs regardless of model strength
precompute caller/callee + reachability and hand the agent a located, pre-framed
experiment (FuzzingBrain V2: 36/40 → 19/40 without directed per-candidate
fuzzing; all 9 hard bugs from the directed fuzzer, not the model).

| Change | Module | Effect |
|---|---|---|
| Bounded single-pass static call graph (no compiler, no CodeQL); BFS `call_depth` from harness roots; `shortest_chain` | `crs/src/call_graph.py` | 0.22 s on a 5 MB amalgamation; indirect calls stay `"unknown"`, never `"unreachable"` |
| Label every finding site with `reachable`/`call_depth`/`call_chain` at boot | `supervised_workflow._annotate_reachability` | the scheduler and workers see the route as a fact |
| `PRECOMPUTED REACHABILITY` block in the worker prompt + CLAUDE.md note | `worker_runner._reachability_hint`, `CLAUDE.md.j2` | the model executes a spelled-out experiment instead of discovering reachability |
| Focus slot prefers a statically-reachable finding site | `supervised_workflow._focus_candidate` | the directed instance drives toward a site it has a route to |

Rejected: relying on CodeQL (0 findings in three runs; DB absent), full
function-pointer resolution (harness-callee area is the cheap cover), guard-shape
auto-exploitation (deferred until a live run shows framing lands but synthesis
does not).
