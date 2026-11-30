# Decision record — 2026-11-03: make the finder less dependent on model reasoning

Status: implemented locally, **not pushed**. Builds on the v4 scoring-alignment
record; this one answers "how do we find CPVs no matter which model we run, and
stop leaning on the agent to frame its own hypotheses."

## 1. What the research says actually moves the needle

Current systems that find bugs regardless of model strength do not ask the model
to reason out reachability or to invent the experiment. They precompute program
facts and hand the agent a located, pre-framed task; execution feedback replaces
speculation.

- **FuzzingBrain V2** ([arXiv 2605.21779](https://arxiv.org/html/2605.21779v1))
  reports 36/40 on the AIxCC 2025 C/C++ final set. Its static step extracts
  function metadata, caller/callee edges and `reached_by_fuzzers` with a BFS
  `call_depth` from the fuzzer entry; agents query these through tools rather
  than re-deriving them. Its ablation: without the directed per-candidate fuzzer
  the system drops to **19/40 and finds 0 of 12 hard bugs**; all 9 hard bugs it
  solved came from the directed fuzzer, not the model. It also frames locations
  by control-flow landmarks, "because LLMs frequently hallucinate exact line
  numbers," and favours high recall ("PoC failure is cheap, missing a real bug is
  expensive").
- **ATLANTIS/BULLSEYE** (AIxCC winner,
  [taesoo.kim/pubs/2025/kim:atlantis.pdf](https://taesoo.kim/pubs/2025/kim:atlantis.pdf))
  uses static closeness centrality to focus directed fuzzing on sinks reachable
  from a given entry.
- **SeedSmith** ([arXiv 2607.08949](https://arxiv.org/pdf/2607.08949)) and
  **HGFuzzer** ([arXiv 2505.03425](https://arxiv.org/pdf/2505.03425)) generate
  seeds along a supplied call chain to a supplied sink; HGFuzzer triggers 17/20,
  11 within the first minute. Both stress that **indirect/function-pointer calls
  are the static blind spot** that leaves reachable paths invisible.
- **The AIxCC SoK** ([ResearchGate 400604480](https://www.researchgate.net/publication/400604480))
  notes the CPVs are often textbook bugs with well-known fix patterns (a removed
  boundary check), and that bounds bugs can span several call layers and files
  (its lcms example — the exact shape of our sqlite3 `cpv_1`).

Our finder already has the execution half (coverage reachability, replay-as-judge,
a value-profile/`-focus_function` side instance). It had **no call graph**, and
CodeQL — the one component that could have supplied caller/callee facts — returned
**zero findings in every v3 run** (`codeql_security_count: 0` in all three
`runtime-metrics.json`; the DB was not present/usable in the run image). So every
run relied on the model to work out reachability from scratch.

## 2. Decision: a deterministic reachability-and-framing layer

`crs/src/call_graph.py` — a bounded single-pass static call graph over project
sources (no compiler, no CodeQL):

- definition sites (a regex that rejects calls and prototypes; body extracted by
  brace balance, bounded to 4000 lines), callees named in each body, then edges
  filtered to callees that are themselves defined in-project;
- BFS `call_depth` from the harness roots (`harness_callees` of the harness
  source) and a greedy `shortest_chain(function)` by names;
- **indirect calls stay "unknown", never "unreachable"**: a function reached only
  as a function pointer (e.g. `sqlite3_rot13_init` registering `rot13func`) has no
  static edge, so `annotate_targets` writes `reachable: "unknown"` and no chain.
  The registering function *is* a direct root, so the file still gets a
  harness-callee area — the SeedSmith blind spot is covered by the area, just not
  by a chain.

Measured on a synthetic 5 MB sqlite3-style amalgamation: build 0.22 s, correct
depths and chains (`run_script -> sqlite3_exec -> vdbe_step -> json_each_column`).

### Wiring (where the fact is used, so the model does not re-derive it)

1. **Boot** (`supervised_workflow._annotate_reachability`): build the graph once,
   compute depths from the harness roots, and label every area's
   `target_locations` with `reachable` / `call_depth` / `call_chain`. Logged:
   `call graph: N functions, R roots, K finding-sites statically reachable`.
2. **Worker packet** (`worker_runner._reachability_hint`): the task prompt gains a
   `PRECOMPUTED REACHABILITY` block naming the shallowest reachable finding site,
   the operation there, and the route from the harness — "start here, confirm by
   running the harness, test the one condition." This is the hypothesis-framing
   moved out of the model: a weak model executes a spelled-out experiment instead
   of discovering reachability. The CLAUDE.md standing instructions tell it to
   trust the route and confirm it dynamically.
3. **Directed fuzzer** (`_focus_candidate`): the `-focus_function` side slot now
   prefers a statically-reachable finding site (the instance has a real route to
   drive toward) over an unproven name, still rotating through a history so it
   does not pin one function. This is the component FuzzingBrain's ablation ranks
   highest.

### What was rejected / deferred

- **Rely on CodeQL for caller/callee facts.** It produced nothing in three runs
  and needs a DB that was not in the image; the in-process graph has no external
  dependency and always runs. CodeQL stays as an optional enrichment.
- **Full function-pointer resolution** (SeedSmith's LLM indirect-call step). Out
  of scope for a deterministic pass; the harness-callee area is the cheap cover,
  and the honest "unknown" label keeps the model from trusting a false negative.
- **Guard-shape auto-exploitation** (emit the exact violating input for a detected
  removed-bound pattern). The arithmetic/CERT-C finding kinds already name the
  condition; turning that into bytes is the worker's one job, now pre-framed with
  the route. A full template library is the next step if a live run shows the
  framing lands but the input synthesis does not.

## 3. What this does and does not guarantee

It removes reachability reasoning and experiment framing from the model's
critical path for every site the static graph can place — which, combined with
the v4 harness-callee areas, is most of the reachable attack surface. It does
**not** make the model's job zero: synthesising the input that satisfies a
multi-field precondition (pcre2 `cpv_2`'s two repeat counts, sqlite3 `cpv_1`'s
three-statement schema/offset interplay) still needs the worker, now handed the
site and the route. The honest next measurement is a live run: `boot_report`
reachable-site count > 0, `PRECOMPUTED REACHABILITY` blocks in the worker
packets, and whether time-to-first-CPV on sqlite3/pcre2 drops.

## 4. Verification

`tests/regression/test_call_graph_reachability.py` (5 tests): depths and chains;
indirect registration stays "unknown"; a 3 MB+ amalgamation builds under 8 s;
the hint spells out the shallowest route and omits unknown sites; the controller
annotates areas and the focus slot aims at the reachable site, not the
pointer-registered one. Full suite 406 passed; ruff clean; `git diff --check`
clean; submission validator passed.
