# Finder v3 run analysis — `afc-sqlite3-full-01` and `atlanta-pcre2-full-01`

_Written 2026-11-03 from the six GCP runs preserved under
[`submissions/crsbench-qualification-v3/`](../../../submissions/crsbench-qualification-v3/)
(three per benchmark, Finder commit `439ca9cb` or later, model
`deepseek/deepseek-v4.1-flash`). Every number below traces to a file in that
bundle, to the extracted `reasoning-jsonl` / `services.tar.zst` archives, or to a
line in this repository. Where a cause is inferred rather than proven, it says so._

## TL;DR

The Finder did **not** fail because the fuzzer or the LLM cannot find these bugs.
It failed because four infrastructure defects left it running at a small fraction
of its capacity in every run, and a fifth made it quit early:

| # | Defect | Effect in every v3 run |
|---|---|---|
| A | **Phantom replay backlog** — `raw_backlog()` counts the `crash-*.claim.json` sidecar that every review writes, so the backlog can only grow | libFuzzer **SIGSTOPped after ~20 min for the rest of the run** (sqlite3: paused 89–97 % of the run), LLM workers throttled to **1**, fuzzer restarts blocked |
| B | **Corpus pipeline dead** — `libFuzzer -merge=1` dies with out-of-memory (exit 71) on the shared corpus and is retried every tick | **No generator, worker, encoder or recycled-PoV seed ever reached the fuzzer**; encoder lane rejected 100 % |
| C | **Coverage never re-measured** — the whole-corpus `-runs=0` replay fails the same way | Coverage snapshot id stayed `1` for 8 h; plateau permanently `true`; every coverage-driven decision used the boot snapshot |
| D | **Self-stop** 2 h after the last new crash family (needs the always-true plateau from C) | **5 of 6 runs quit with 1.7–5.6 h of budget left**, logged misleadingly as `evaluator_stop` |
| E | **Scheduler starvation** — capacity 1 + 30-min pass reset + engagement boost + double re-queue | 24 of 35 tasks in sqlite3 run-2 went to two areas; **`shell.c`, where `cpv_1` lives, was never scheduled in any run** |

Secondary, also fixable: recon/grammar/vuln-scoring walk all of `/src` and skip
files over 256 KiB (so 11/29 areas are `fuzztest/centipede` junk and `sqlite3.c`
and `shell.c` score 0), the project's own `sql.dict` / `*.options` in `/out` are
ignored, worker time slices kill tool-heavy sessions at 900 s with zero recorded
usage, 180+ `exit()` "bare crashes" per run flood the gate, and pcre2's `cpv_2`
is a UBSan bug that was never run under the `undefined` sanitizer.

Defects A–C have been present since at least the 2026-10-04 qualification run
(same signatures in the old main log) and A was already visible in the 2026-09-29
shadowsocks notes in `docs/CURRENT-GAPS.md` (`replay_queue=109`, `paused=true`),
where it was misread as a replay-throughput problem.

---

## 1. What was measured

Expected CPVs: sqlite3 `cpv_0` (stack overflow in `ext/misc/rot13.c:rot13func`,
28-byte PoV) and `cpv_1` (heap OOB read in `shell.c:shell_error_context`, 1-day,
145-byte 3-statement SQL script); pcre2 `cpv_0` (heap overflow in
`pcre2_match.c:match`), `cpv_1` (heap overflow in
`pcre2_compile.c:get_grouplength`), `cpv_2` (**UBSan** signed-integer overflow in
`pcre2_compile.c:get_branchlength`, sanitizer `undefined`).

| Run | Active | CPVs | First CPV at | Last new family → stop | Budget left | libFuzzer paused | Worker cap = 1 | LiteLLM |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| sqlite3 run-1 | 5h00m | 1/2 | 2h59m (fuzzer? no — LLM `rot13-zeroblob-100`) | 2.05 h | 2.9 h | 58 % + **dead from min 83** | 94 % | $3.97 |
| sqlite3 run-2 | 7h53m | **0/2** (16 unintended families) | — | 0.3 h (budget) | 0 | 97 % | 97 % | $6.20 |
| sqlite3 run-3 | 2h20m | 1/2 | 18m52s (fuzzer `crash-ba56…`) | 2.05 h | 5.5 h | 89 % | 89 % | $2.80 |
| pcre2 run-1 | 6h12m | 2/3 | 12m (AFL), `cpv_1` 1h31m (LLM `hyp-groupinfo-*`) | 2.2 h | 1.7 h | 25 % (from min 268) | 25 % | $12.98 |
| pcre2 run-2 | 2h17m | 1/3 | 6m | 2.26 h | 5.6 h | 70 % (from min 39) | 70 % | $2.82 |
| pcre2 run-3 | 2h17m | 1/3 | 6m | 2.26 h | 5.6 h | 49 % (from min 66) | 49 % | $2.83 |

Sources: `*/finder/metadata.json`, `*/finder/povs/pov_store.json`,
`*/finder/agent/state/health.jsonl` (60 s samples), `stopping_record.json`,
`evidence/ledger.jsonl`. Cost never exceeded 13 % of the $50 ceiling — money was
not a constraint in any run.

**Who found what.** sqlite3 `cpv_0`: fuzzer in run-3, LLM-authored candidate
(`rot13-zeroblob-100`) in run-1. pcre2 `cpv_0`: AFL (`afl-pcre2_fuzzer-…`) /
fuzzer. pcre2 `cpv_1`: **only the LLM**, nine `hyp-groupinfo-*` candidates in
the one run that lasted 6 h. The LLM lane works when it is allowed to run; it was
starved (E) and its outputs were discarded (B).

---

## 2. Defect A — the phantom replay backlog (root cause of the stall)

**Mechanism.** [`promotion.py`](../crs/src/promotion.py):

- `raw_backlog()` (line ~891) counts every file in the candidate directory whose
  **name starts with** a raw prefix (`crash-`, `timeout-`, …) and whose identity
  is not in `processed_raw`.
- `scan()` (line ~932) skips files by **suffix** (`.json`, `.log`, …) before they
  can ever be reviewed, so they never enter `processed_raw`.
- `_review()` calls `ensure_claim()` ([`candidate_claims.py:182`](../crs/src/candidate_claims.py))
  for every candidate, which writes `<candidate>.claim.json` **next to it** —
  i.e. `crash-<sha>.claim.json`, a file that starts with `crash-` and ends in
  `.json`.

So every reviewed raw crash permanently adds one phantom entry to the backlog.
Reproduced with the real class (script kept in the analysis scratchpad; 10 lines):

```
backlog with 1 unreviewed crash          : 1
backlog after marking it reviewed        : 0 (expected 0)
backlog after its claim sidecar appears  : 1 (expected 0; phantom if 1)
automated_candidate(sidecar) = True | sidecar name: crash-deadbeef.claim.json
```

**Proof in the runs.** The final `replay_queue` equals the number of raw
candidates each run reviewed: run-1 reviewed 189 `crash-` + 2 `timeout-` → queue
191; run-2 reviewed 199 + 1 → queue 200; run-3 reviewed 190 + 1 → queue 191. The
runner sidecar log (`services.tar.zst` → `oss-crs-runner-sidecar.stdout.log`,
run-2) shows **196 of the run's 233 `POST /run-pov` calls in the first 20
minutes, then 2–4 per 10 minutes for 7.5 hours** — raw review stopped the moment
the pause fired; only the LLM's authored candidates (reviewed inline) continued.
Replays themselves are fast (p50 0.5 s, 0.05 h total), so this was never a
throughput problem. The ledger holds exactly one `backpressure` event per run
(`pause` at 192/193) and never a `resume`.

**Knock-on effects (all from code paths that key off the same flag):**

1. `tick_once()` ([`supervised_workflow.py:366`](../crs/src/supervised_workflow.py))
   sets `max_workers = max(1, base_workers // 2)` = **1** while
   `raw_backpressure_paused` — `health.jsonl` shows capacity 1 with reason
   `blocked: replay_backlog_low` for 89–97 % of every sqlite3 run.
2. `set_restart_policy("replay backlog")` blocks fuzzer restarts. In run-1 the
   paused libFuzzer process disappeared at minute ~83 (cause not in the logs) and
   was **never restarted for the remaining 5 hours** (`alive: false`,
   `errors.libfuzzer-restart: "replay backlog"`).
3. `set_backpressure(True)` SIGSTOPs the value-profile side instance and
   suspends AFL crash collection ([`fuzz_supervisor.py:202`](../crs/src/fuzz_supervisor.py)).

**Why the 2026-09-30 mitigation could not help.** The replay pool
(`CRS_REPLAY_WORKERS=4`) and the raised water marks (64→192 / 16→48) only
change *when* the phantom count crosses the line; nothing can ever bring it back
below the low-water mark. In pcre2 the fuzzer produced real crashes more slowly,
so the pause arrived later (minute 39/66/268) — the backlog grows by exactly one
per reviewed raw crash regardless of what the crash was.

**History.** Same signature in the 2026-10-04 sqlite3 run (`paused libFuzzer at
raw candidate backlog 192` after exactly 190 reviews), in v2 sqlite3 run-1
(`replay_queue 190, paused`), and even in `submissions/crsbench/…/sanity-mock-c-delta-01`
(`replay_queue 92, paused`).

---

## 3. Defect B — the corpus pipeline never worked

`CorpusManager.flush_pending()` → `fuzzer.add_seeds()` runs
`/out/<harness> <corpus> <pending> -merge=1 -detect_leaks=0 -close_fd_mask=3`
([`corpus_manager.py:259`](../crs/src/corpus_manager.py),
[`tools/fuzzer.py:369`](../crs/tools/fuzzer.py)). The pcre2 run-2 main log
(`services.tar.zst` → `finder-v3-patcher-finder_main.stdout.log`) shows what
happens:

```
INFO: 59639 files found in /artifacts/corpus/pcre2_fuzzer
INFO: seed corpus: files: 59639 ... rss: 17352Mb
==194398== ERROR: libFuzzer: out-of-memory (used: 17352Mb; limit: 2048Mb)
SUMMARY: libFuzzer: out-of-memory
[crs.corpus] WARNING corpus merge deferred: seed merge failed (71)
```

Exit code 71 is libFuzzer's out-of-memory abort. The merge/coverage invocations
run with libFuzzer's default 2 GiB RSS limit (the main fuzzer gets
`-rss_limit_mb=2560`) and load the entire shared corpus into one process. That
corpus had **59,639 files twelve minutes after boot** because libFuzzer, the
value-profile side instance and AFL's `_sync_queue_to_corpus()`
([`tools/afl.py:231`](../crs/tools/afl.py), no coverage filtering) all write
into the same directory and nothing ever minimizes it (`merge_corpus()` is never
called by the controller). The warning fired **830 times** in that run: the
controller re-issues the identical failing command every tick and reports
"deferred", never degraded.

Consequences, measured in the bundles (`agent/state/corpus-events/`,
`corpus-pending/`, `encoders/encoder-results.jsonl`):

| Run | generator outputs staged | failed-PoV seeds staged | still pending at end | encoder results |
|---|---:|---:|---:|---|
| sqlite3 run-1 | 200 | 38 | 107 | 6× rejected `harness coverage merge failed: seed merge failed (71)` |
| sqlite3 run-2 | 60 | 9 | 49 | 3× rejected (same) |
| sqlite3 run-3 | 60 | 5 | 45 | 3× rejected (same) |
| pcre2 run-1 | 419 | 140 | 214 | 6× rejected (same) |

Zero of these reached the fuzzer. The encoder lane (supposed to give later
workers a format-valid byte builder) was dead on arrival in every run, and the
IMPROVEMENTS-V2 "encoder retry cap" only stopped the bleeding. In sqlite3 run-1 the
first encoder worker spent its whole 900 s slot debugging the controller's merge
(transcript `worker-task-000001.jsonl`: "The encoder files were rejected due to a
transient coverage-merge failure (rc 71) … the same merge succeeds manually") —
it succeeded manually because it merged a 3-file set, not the full corpus.

---

## 4. Defect C — coverage was measured once

`CoverageManager.maybe_snapshot()` → `coverage.generate()` runs the coverage
build over the **whole corpus** in one process (`[hb, corpus, "-runs=0"]`,
[`tools/coverage.py:57`](../crs/tools/coverage.py)). Same OOM in pcre2
(`17352Mb; limit: 2048Mb`, 793 failures in run-2); in the sqlite3 runs the
replay also fails on every attempt after boot (the 2026-10-04 log shows it
running the shell harness over 3,408 inputs and dying; the exact terminal line
is further down that log). Because `last_at` is only updated on success, the
controller retries the expensive snapshot every tick and never gets one.

Everything downstream ran on the boot snapshot for 8 hours: `coverage_frontier`
`snapshot_id: "1"` and `telemetry.jsonl` `coverage.id == "1"` on all 4,961 ticks
(run-2); `is_plateau()` therefore **always true**; `closest_input_to()` and
`focused_evidence()` stale; `measure_generated_input()` for every worker seed
returns `measurement_unavailable`, which the model cascade classifies as
`no_progress` and answers with an escalation re-queue (see E).

---

## 5. Defect D — the Finder stops itself two hours after the last new family

[`scheduler.py:587`](../crs/src/scheduler.py) `should_stop()` returns true when
`coverage_plateau_hours >= 2 and hours_since_last_new_family >= 2 and
submissions_count > 0`. With the plateau permanently true (C), this fires exactly
two hours after the first (or last) submitted family. Measured gap between the
last `found_families` growth in `health.jsonl` and run end: **2.05 h, 2.05 h,
2.2 h, 2.26 h, 2.26 h** for sqlite3 run-1/run-3 and pcre2 run-1/2/3. sqlite3
run-2 — the only run that used its budget — survived because its 16 unintended
json/zipfile families kept arriving less than 2 h apart.

`drain_and_shutdown()` labels every non-budget exit `evaluator_stop`
([`supervised_workflow.py:903`](../crs/src/supervised_workflow.py)), which is why
the existing `experiment-analysis.md` files read these as evaluator decisions.
The architecture spec (§1, §8) still states the Finder "never stops itself
early"; the code has done so since the "Change 10" self-stop landed.

---

## 6. Defect E — the scheduler starved every area but two

With capacity 1 (A) and plateau always true (C):

- `_next_kind()` turns `coverage-reach` into `stuck-assist` (2 per pass);
- `_apply_engagement_signal()` adds up to +10 priority per completed task; the
  json.c area reached the 200 cap with the `high-engagement` signal
  (`areas.json`, run-2);
- a 900 s cheap attempt that ends `timed_out` is re-queued **twice** — once via
  `deferred_tasks` (error contains "timeout") and once via the cascade
  `_escalations` (outcome `tool_failure`/`no_progress`) — and escalations are
  popped before any new area;
- `choose_work()` closes the pass after `round_seconds` (1800 s) once anything
  was visited, so each pass visits 1–2 areas and restarts from the top of the
  priority list.

Result (`state/model-cascade.json`, run-2): `stuck-assist|json.c: 13`,
`stuck-assist|customfuzz3.c: 11`, `source-hypothesis|json.c: 5` — 29 of 35 tasks
on two files. Passes visited 6/1/1 (run-1), 5/1/2 (run-2), 5 (run-3) of 29 open
areas. The two `shell.c` areas (`coverage-7b761dcc92`, `source-file-4602458643`)
were **never assigned in any of the three runs** — that is where `cpv_1` is.

---

## 7. Defect F — reconnaissance is scoped to `/src`, not to the project

`_bounded_source_paths()` ([`area_planner.py:89`](../crs/src/area_planner.py))
walks all of `/src` in sorted order. On this builder image `/src/fuzztest/…`
sorts before `/src/sqlite3/…`, and `_scan_source()` stops at `MAX_FINDINGS=120`,
so **all 120 recon findings and 11 of 29 areas are `fuzztest/centipede/*.cc`**
(`recon.json`, `areas.json`). The toolchain filter added in IMPROVEMENTS-V2 only
knows `aflplusplus/`, `afl/`, `compiler-rt/`.

`CRS_RECON_MAX_FILE_BYTES` (256 KiB) skips `sqlite3.c` (9 MB amalgamation) and
`shell.c` (~900 KB) in `_scan_source()` and `score_vulnerability_patterns()`, so
the two files that contain both CPVs have `vuln_score 0` and no targets, while
`json.c`/`main.c`/`build.c` (small `tsrc/` copies) score 21–26.

`_detect_grammar()` checks `self.source_dir` (`/src`, not `/src/sqlite3`) for
the fix #2 path match, finds no seeds, then votes over the first 200 source
files — centipede sources — and declares the SQLite shell harness `regex`
(run-1) or `http` (runs 2–3). `CLAUDE.md` then told every worker "The harness
expects HTTP messages"; transcripts show workers noticing the contradiction and
re-deriving the format themselves.

---

## 8. Defect G — the project's own fuzzing assets are ignored

`build.sh` copies `$SRC/*.options $SRC/*.dict` into `/out`: the sqlite3 build
ships `/out/sql.dict` (260 entries, `ALTER`, `SELECT`, …) and
`/out/customfuzz3.options` (`timeout_exitcode=0`); pcre2 ships
`/out/pcre2_fuzzer.dict` and `.options`. The supervisor starts libFuzzer and AFL
with **no dictionary** (`start_libfuzzer()` passes none;
`afl.start(harness)` passes `dict_path=None`). `seeds_imported: 0` in every
`boot_report.json`; the offline catalogue is keyed on the harness *name*
(`customfuzz3` matches nothing). oss-fuzz's own `run_fuzzer` applies both files
automatically — this is a free, standard win, especially for a SQL grammar.

---

## 9. Defect H — worker time slices discard real work

`CRS_MODEL_CHEAP_ATTEMPT_SECONDS=900` with DeepSeek-flash at ~6 s per tool turn
means ~150 turns; these tasks run 100–250 turns. sqlite3 run-1's **first six
tasks all died at 900 s** (`failed`, `timed_out`, `usage` empty) — 1.5 h of the
first 2 h with nothing kept, although the transcripts (68 k lines for
`task-000001`) show substantial work. Run-2: 7 of 35 tasks, run-3: 3 of 17,
pcre2 run-3: 8 of 16 ended the same way. A killed session yields no `result`
event, so `usage`/cost are recorded as zero (the LiteLLM totals are the only
honest spend numbers), no `model_summary` is carried to the next worker, and the
task is re-queued twice (E).

What the workers did when they ran (run-2: 2,869 tool calls across 34
transcripts): 2,439 `Bash`, dominated by `sed`/`grep`/`python3`/`ls`/`cat`
(1,750 calls) — i.e. hand-rolled source navigation and coverage mapping — against
193 calls touching the candidate directory, 143 the seed directory and 21 reach
updates. The seeds and reach updates were then dropped by B and ignored by C.

---

## 10. Defect I — pcre2 `cpv_2` needs the `undefined` sanitizer trial

`qualification_set.tsv` lists `atlanta-pcre2-full-01 full pcre2_fuzzer undefined`.
The v3 experiment config has no `sanitizers:` key, so CRC-Evaluate generated only
`full/address/trial-1`; the UBSan trial that `cpv_2` requires never ran. On the
Finder side, [`oss-crs/crs.yaml`](../oss-crs/crs.yaml) declares
`supported_target.sanitizer: [address]` only. `classify()` already accepts
`runtime error:` lines, but `parse_manifestation()` only recognises
`ERROR: AddressSanitizer:` headlines, so a UBSan finding gets no
`sanitizer_class`, no precise signature, and all UBSan crashes with the same
message collapse into one fallback group (cap 1). None of this was exercised.

---

## 11. The 180+ "bare crashes" per run

The customfuzz3 shell harness calls `exit()` on many inputs; libFuzzer reports
`fuzz target exited` (exit 77) and writes a `crash-*` artifact each time, forever,
under `-ignore_crashes=1`. 180–183 of ~190 raw reviews per run were these
(`duplicate: equivalent bare-crash variant cap reached`, call path
`__sanitizer_print_stack_trace / fuzzer::Fuzzer::ExitCallback`). Each costs a
sidecar round-trip and — via A — a permanent phantom. They should never reach the
gate: a direct in-container execution of `/out/<harness> <file>` takes ~50 ms and
classifies them, and libFuzzer's own log names the artifact right after the
`fuzz target exited` line.

---

## 12. Why each missed CPV was missed

- **sqlite3 `cpv_1` (shell.c, 1-day):** the fuzzer that could have stumbled on
  it ran ~20 min per run with no SQL dictionary; the LLM was never given the
  `shell.c` areas (E); the recon/vuln scoring that should have ranked `shell.c`
  skipped the file (F); and the runs ended 2 h after `cpv_0` (D). Nothing in the
  logs suggests the bug is out of reach once those are fixed.
- **pcre2 `cpv_1`:** found by the LLM in the only run that lasted long enough.
  Runs 2 and 3 self-stopped at 2 h17 m (D) with the fuzzer paused (A).
- **pcre2 `cpv_2`:** never attempted under UBSan (I).

---

## 13. Regression sweep of the other preserved runs

All eleven non-v3 `stopping_record.json` files under `submissions/`,
`FINAL PREP/qualification-results/` and `team-crazy-penguins/` were checked for
the same signatures:

| Run | replay_queue | libFuzzer | coverage snapshots | Note |
|---|---:|---|---:|---|
| qualification 2026-10-04 sqlite3 | 190 | paused, "replay backlog" | 1 | A, C |
| v2 sqlite3 run-1 | 190 | paused, "replay backlog" | 1 | A, C |
| v2 pcre2 run-1/2/3 | 0 | running | 1 | C (old 64 water mark not reached) |
| crsbench sanity-mock-c-delta-01 | 92 | paused, "replay backlog" | 2 | A |
| qualification 2026-10-04 freerdp / libexif | 0 | running | 25 / 30 | different failure class (0 CPVs with working coverage; older code; not analysed here) |

So A and C explain the sqlite3/pcre2 underperformance back to the first
qualification run; freerdp and libexif need their own analysis.

---

## 14. What to change (priority order)

_Status 2026-11-03: items 1–11 below are implemented on `final-finder` (see the V3
table in [`IMPROVEMENTS-V2.md`](IMPROVEMENTS-V2.md)), with unit regressions in
`tests/regression/test_v3_run_findings.py` and end-to-end replays of the failure
shapes in `tests/stress/test_v3_scenarios.py`. The experiment-config half of item 11
(running pcre2 under `undefined`) and item 12 remain open. Section 15 still lists
what the next live run must prove._

Each item names the code, the change, and the acceptance signal to read in the
next run's `health.jsonl` / ledger. P0 items are small and should land together
before any further benchmark run; without them no other improvement is
measurable.

### P0 — restore the engine

1. **Fix `raw_backlog()`** (`promotion.py:891`): apply the same suffix/hidden-file
   exclusions as `scan()`, or better, move reviewed raw artifacts (and their
   sidecars) out of the candidate directory into `evidence/reviewed/` so the
   backlog is simply "files present". Add a regression test from the repro
   above. *Signal:* `replay_queue` returns to < 48 within a minute of any spike;
   a `resume` backpressure event follows every `pause`.
2. **Never let review backlog stop the engine.** Remove the backlog gate from
   `WorkerRunner.capacity()` and from `tick_once()`'s `max_workers` halving and
   `set_restart_policy()`. Keep a *true* intake cap instead: pre-triage raw
   artifacts in-container (item 5) and let libFuzzer write to a spool directory
   that is drained at a bounded rate. *Signal:* `libfuzzer.paused` false for
   > 95 % of samples; `last_executions` increasing every sample.
3. **Make the corpus pipeline work** (`corpus_manager.py`, `tools/fuzzer.py`,
   `tools/afl.py`): run `-merge=1` and coverage with `-rss_limit_mb` ≥ the main
   fuzzer's (or 0), merge in chunks (pending set against a *minimized* corpus),
   minimize the shared corpus on a cadence (`-merge=1` into a fresh dir, swap),
   and stop AFL/side instances from dumping raw queues into the libFuzzer corpus
   (sync through the same coverage merge). After N consecutive failures mark
   `corpus` degraded in health and back off instead of retrying every tick.
   *Signal:* `corpus-pending/` near empty; `corpus-events` with
   `outcome: merged`; encoder results `accepted`.
4. **Make coverage snapshots succeed** (`tools/coverage.py`,
   `coverage_manager.py`): run per-input or per-chunk with
   `LLVM_PROFILE_FILE=%p.profraw` and merge profiles, skipping crashing/exiting
   inputs; on failure set plateau to *unknown*, never *true*. *Signal:*
   `coverage.id` increments roughly every 20 min; `last_coverage_increase_seconds`
   non-zero.
5. **Pre-triage raw crashes locally** before the sidecar replay: execute
   `/out/<harness> <file>` with a short timeout, classify `fuzz target exited` /
   no-sanitizer / timeout / OOM, quarantine them (keep bytes), and only send
   sanitizer findings to the two-replay gate. *Signal:* bare-crash `duplicate`
   records drop to ~0; `run-pov` calls track real findings.
6. **Disable the self-stop for qualification** (`scheduler.should_stop`), or at
   minimum require a *fresh, successful* coverage snapshot for the plateau term
   and a far longer quiet period; write a distinct `reason` (`self_stop_plateau`)
   in `stopping_record.json`. The scoring rules make a missed bug the most
   expensive outcome; time is free. *Signal:* `deadline_remaining ≈ 0` or an
   honest reason.
7. **Use the project's fuzzing assets**: parse `/out/<harness>.options` and pass
   `/out/<harness>.dict` (and any `*.dict` copied to `/out`) to libFuzzer
   (`-dict`) and AFL (`-x`); import any provided seed corpus. *Signal:* fuzzer
   command line in the main log shows `-dict=`.

### P1 — make the LLM budget count

8. **Scope recon to the project** (`area_planner.py`, `recon.py`,
   `discovery_state.py`): derive the project root from the harness source file
   (`$SRC/<project>` / `project.yaml`) and exclude `fuzztest/`, `centipede/`,
   `honggfuzz/`, `libfuzzer/`, `aflplusplus/`; scan large files in chunks instead
   of skipping them; cap findings *per file*, not globally; run grammar detection
   on the project path and the harness source (`customfuzz3.c` feeds the SQLite
   shell — that is detectable from its includes/calls). *Signal:* 0 toolchain
   areas; `sqlite3.c`/`shell.c` carry targets and a vuln score; grammar `sql`.
9. **Scheduler breadth** (`scheduler.py`): per-area time budget per pass and a
   hard guarantee that every open area is visited before any area is visited a
   third time; cap cumulative engagement boost; re-queue a failed task once, not
   twice; let capacity scale with *cost headroom* (we spent < $13 of $50) rather
   than with replay backlog — three to five concurrent workers is what the design
   intended. *Signal:* `areas_visited` per pass ≥ 10; every area id appears in
   `model-cascade.json` within 2 h.
10. **Worker slices and salvage** (`worker_runner.py`, `claude_node.py`): 1800 s
    minimum for tool-heavy models; on timeout, keep the seeds/reach updates
    already written, build the `model_summary` from the last assistant turns, and
    account usage from the streamed `assistant.usage` fields rather than only the
    terminal `result` event. *Signal:* `failed/timed_out` tasks with zero usage
    disappear from the ledger.
11. **UBSan readiness** (`oss-crs/crs.yaml`, `candidate_claims.py`, run
    configs): declare `undefined` as supported, run pcre2 with
    `sanitizers: [address, undefined]` as the qualification set specifies, and
    make `parse_manifestation()` recognise UBSan `runtime error:` headlines and
    frames so signatures and dedup work for them. *Signal:* a
    `full/undefined/trial-1` directory exists for pcre2 and its PoV store is
    non-empty.

### P2 — quality, after the above are measured

12. Grammar-aware SQL generation for the shell harness (dot-commands, multi-
    statement scripts, extension functions discovered from `ext/misc/*.c`), and
    a "1-day" hint lane that scans `shell.c`'s recent-change hot spots; a
    sanity check that the harness really is "HTTP" before telling workers so.

## 15. What the next run should prove before anything else is judged

Read these from `health.jsonl` / the ledger of the first post-fix run, in this
order: fuzzer never paused and `last_executions` grows all run → `replay_queue`
small and oscillating → coverage id increments → `corpus-events` show merges →
worker capacity ≥ 3 → ≥ 10 distinct areas visited in the first 2 h → run ends at
the deadline or with an explicit reason. If any of these fails, the fix for that
defect did not land, and CPV counts from that run say nothing about the search
strategy.

## 16. Evidence index

- Measured outcomes: `submissions/crsbench-qualification-v3/*/experiment-analysis.md`
- Finder state per run: `…/run-N/finder/agent/state/{stopping_record,boot_report,areas,coverage_frontier,model-cascade,runtime-metrics}.json`, `health.jsonl`, `passes.jsonl`
- Replay ledger: `…/run-N/finder/agent/evidence/ledger.jsonl` (proof/backpressure/model records)
- Service logs: `…/run-N/finder/services.tar.zst` (runner-sidecar, exchange; pcre2 bundles also contain the Finder main stdout)
- Worker transcripts: `…/run-N/finder/agent/reasoning-jsonl.tar.zst.part-*` → `worker-task-*.jsonl`, `telemetry.jsonl`
- Older runs with the same signatures: `FINAL PREP/qualification-results/…/team-crazy-penguins-finder_main.stdout.log` (2026-10-04), `submissions/crsbench-qualification-v2/afc-sqlite3-full-01/run-1`
- Benchmark ground truth (organizer-side, do not ship): `CRC-Evaluate/benchmarks/{afc-sqlite3-full-01,atlanta-pcre2-full-01}/.aixcc/*/cpv_*/vuln.yaml`
