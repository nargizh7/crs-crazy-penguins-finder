# Decision record — 2026-11-03 (v6): build the top research items, confined to deterministic scaffolding

Status: implemented locally, not pushed. Follows the research sweep
(`RESEARCH-2026-11-03-finder-improvements.md`) and the finals Q&A with the
organizers. Goal, in the user's words: find CPVs no matter which model runs,
without capping the model's creativity, without wasting time, with deep coverage,
broad scope, smart testing, and latency detection. The through-line is the one
the strong CRSs share: precomputed program facts and execution feedback replace
model reasoning on the critical path; the model keeps the open-ended part
(synthesising the triggering input).

## Finals Q&A (2026-11-03) that unblocked two of these

- Extra and newer fuzzing engines are allowed if pinned in the Dockerfiles and
  needing no network at run time.
- The 8 h Finder / 2 h Patcher clocks start at `oss-crs run`. Image prep and the
  initial target+harness build happen before and do not count; a rebuild the CRS
  triggers after `oss-crs run` does count. Finals use the same target builder
  image tag as qualification.

So: all five of our build phases are free, and a newer AFL++ built at image time
costs nothing against the run. "No runtime downloads" is a hard rule.

## What was built

### 1. `crs-src` facts tool (model-independence, no time waste)
`crs/tools/src_facts.py`, console-script `crs-src`, skill `crs/skills/crs-src/`.
Commands: `def`, `callers`, `callees`, `chain`, `reach FILE:LINE`, `roots`, over
the v5 static call graph, which the controller now persists at boot to
`state/call-graph.json` (`CallGraph.save/load`, with definition end-lines added).
Answers are capped (60 body lines, 30 list items) and an unknown name returns
close matches, never a traceback. The worker role and CLAUDE.md tell workers to
start here instead of grep. Evidence: Theori replaced generic shell access with
narrow `read_definition`/`find_references` tools after one grep flooded 9 MB into
a session; FuzzingBrain V2 exposes the same facts as MCP tools. A route reported
"unknown" stays "unknown" (indirect call), never a false "unreachable".

### 2. Chain trace on a failed candidate (execution feedback, latency detection)
`coverage.trace_functions` / `chain_execution` and `crs-coverage --trace-input
FILE --trace-target FUNCTION`: run one input on the coverage build, report which
functions of the harness→site route it executed and the first it never reached.
The controller runs it on the best open reach record each `CRS_TRACE_SECONDS` and
writes `divergence_function` into the record, which the stuck-assist and
reach-exploit packets already carry. Evidence: PBFuzz `detect_deviation`,
FuzzingBrain `trace_pov`. This is the one fact a weak model needs after "it
didn't crash": where on the route it stopped.

### 3. Directed per-candidate loop (deep coverage, smart testing)
`fuzz_supervisor.focus(function, seeds)` now gives the `-focus_function` side
slot its own small corpus seeded with the worker's near-miss inputs for that
site (reach-record inputs + newest worker seeds), with the shared corpus added
read-only. `focus_new_files()` feeds whatever the slot discovers back through the
normal corpus admission; `focus_stalled()` lets the controller rotate the slot
early when it stops making progress toward the site. The controller seeds and
rotates in `_rotate_focus`/`_merge_focus_finds`. Evidence: FuzzingBrain V2 drops
36/40 → 19/40 without directed per-candidate fuzzing and all 9 hard bugs came
from it; PBFuzz "the fuzzer mutates while the LLM thinks." Near-miss seeds often
add no coverage, so the main merge rejects them; here they are the starting
material by construction.

### 4. CodeQL off the boot path, findings as targets (broad scope)
`recon.start_codeql_background` fetches the `codeql` build output through libCRS
(organizer infrastructure, not the internet) and runs the security suite in a
thread; `codeql_findings_as_recon` turns SARIF rows into `ReconFinding` dicts
(new `codeql-security` kind, enclosing function resolved from the line) so they
become areas and targets, and the controller ingests them on a later tick and
re-annotates reachability. Evidence: all three v3 runs recorded
`codeql_security_count: 0` because only the agent CLI ever downloaded the DB and
recon found none; the findings, when they existed, reached only the prompt.

### 5. AFL++ 5.x bug-pass binary (deep coverage on the injected-bug shapes)
`builder/build_aflpp_toolchain` builds a pinned AFL++ (`v5.03c`) into
`$SRC/aflplusplus` at image time, fail-open (on any build failure the base
toolchain stays). `builder/build_afl` then also compiles a `<harness>.bugpass`
variant with `AFL_LLVM_BUG_SCALAR_SLICE=1` (arithmetic that feeds allocation
sizes / indices / copy lengths) and `AFL_LLVM_BUG_SLACK=1` (per-comparison
tightness). `afl.py` fuzzes the `.bugpass` binary when present and adds `M`
(tightness scheduling) to the cmplog `-l` options; the plain binary is the
fallback so a pass bug never costs the AFL lane. ALLOCSIZE is left out (the
runtime disables it under ASan). These are exactly the length-arithmetic and
off-by-one guard shapes the injected CPVs take (pcre2 `cpv_2`, sqlite3 `cpv_0`).

### 6. No non-essential runtime network (hard rule compliance)
Runner image and every worker session set `DISABLE_AUTOUPDATER`,
`DISABLE_TELEMETRY`, `DISABLE_ERROR_REPORTING`,
`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`. Workers already ran with
`WebFetch`/`WebSearch` disallowed. Model traffic goes through the internal
LiteLLM proxy only.

## What creativity is preserved

Hypothesis tasks stay open-ended and high-recall. The precomputed facts are
offered, not imposed: the worker is told to start at the route but is free to go
anywhere, and the only structured check (a crash site must trace to the harness)
runs after the fact, never as a pre-filter. The directed slot is one side
instance; the main fuzzer and the LLM lane are untouched.

## Rejected / deferred (unchanged from the sweep)

Locus predicates and Code-Augur assertions (need per-hypothesis rebuilds, which
now cost run-budget minutes); LLM dedup votes (lose CPVs under patch-replay
scoring); harness switching; a second model (kept to one for now, revisit after
a live run shows the above landed). The local time-to-CPV benchmark (R4) is the
next step and is a process task, not finder code.

## Verification

413 tests pass (8 new in `tests/regression/test_call_graph_reachability.py`:
crs-src chain/def/callers/reach + unknown-name + indirect-unknown, chain trace
first-unreached, directed-slot seeding and new-find reporting, focus stall,
CodeQL-row-to-target mapping, worker web-tools blocked). ruff clean; builder
scripts pass `bash -n`; `crs-src` and the trace exercised end-to-end on
synthetic sqlite3/pcre2 trees. The AFL++ 5.x build and the CodeQL download only
exercise fully inside the real builder/runner images, so the live run is their
test: `bugpass-availability.json` should read `available`, and
`codeql_security_count` should be > 0.
