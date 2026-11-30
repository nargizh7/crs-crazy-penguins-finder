# Finder Architecture — what the system does, and why

## How to read this document

This describes the Finder — the bug-finding component at
[`crs/crs-finder-claude-code/`](../crs/crs-finder-claude-code/) — end to end: how it starts,
what triggers what, how long each part runs, how the LLM's limited context is managed, how
decisions are made while it runs, and how it all ends before the results go to the Patcher.
It is written to be understood by someone outside this project.

Where an idea or a piece of code came from is stated **right where it is used**, and it is
always made explicit which of two things happened:

- **idea from …** — we took a *concept* from someone else's system and re-implemented it
  ourselves, and the sentence says *why*; or
- **code ported from …** — we started from someone else's *actual code* and adapted it, and
  the sentence says *what we kept, what we dropped, and why*.

The only outside things referenced are **code we borrowed** from the AI Cyber Challenge
winners (Team Atlanta, Buttercup/Trail of Bits, Theori) and **findings from our own earlier
test runs** (the run logs that revealed a concrete problem). Everything else is our own
design, and every behaviour links to the file that implements it.

Related working documents, if you need more depth than this gives:
[implementation status per component](FINDER-IMPLEMENTATION-HANDOFF.md) ·
[the concrete limit values with their run evidence](../CURRENT-LIMITS.md) ·
[strategy analysis and rejected designs](../FINDER-STRATEGY-REVIEW.md) ·
[run-by-run evidence](../PLAN.md) and [the open-gap list](../README.md).

---

## 1. What the Finder is, and the one principle behind it

The Finder looks for security bugs in a target program. It is given **one harness** (a fixed
entry point that turns a chunk of bytes into a run of the target) and about **16 CPU cores,
64 GB, $50 of model budget, and an 8-hour run**, and its goal is to submit as many
**distinct reproducing crashes** as it can.

Everything follows from one principle:

> A fuzzer, running non-stop on most of the cores, is the engine that actually finds bugs.
> The large-language model (LLM) is a guide that makes the fuzzer reach places it cannot
> reach alone and reasons about code changes the fuzzer cannot triage. **Execution — never a
> model's opinion — decides what is a real bug. Ordinary Python code, not an LLM
> conversation, owns every step that must happen.**

Why the fuzzer is the engine: across the AI Cyber Challenge, plain parallel fuzzing alone
solved about **75% of the C vulnerabilities**, and the LLM's added value was the last mile —
the bugs behind checks a blind fuzzer cannot pass, with *code changes* (deltas) dominating
those LLM-only wins (**idea from** the AIxCC systematization-of-knowledge study, §VII —
[2602.07666v2](https://arxiv.org/html/2602.07666v2) — which is why the whole design puts a
non-stop fuzzer first and treats the LLM as a helper). Why Python owns the loop and the LLM
is only a worker: both of the strongest finalists ran everything from one always-on driver
rather than trusting a model to remember to act — **idea from**
[Team Atlanta's asynchronous engine](https://github.com/Team-Atlanta/aixcc-afc-atlantis/tree/8a2b41329515dcdbd201a106cd4f25a7569c1969)
and [Theori's single orchestrator](https://github.com/theori-io/aixcc-asc-archive/tree/c08805a25697a942424d643cd3c765416aa5462f).
Our own earlier test runs showed exactly why this matters: the fuzzer was started by the
agent and *often never started at all* (it launched in only 6 of 17 retained trials, and in
none of the runs that missed bugs), and coverage measurement ran in only 1 of 8 of those
runs ([test-log findings, PLAN.md](../PLAN.md)). Python now guarantees both.

**The scoring rules that drive every decision.** Points come from submitting reproducing
crashes; a duplicate of an already-found bug is worth nothing extra, a crash that does not
reproduce counts *against* accuracy, and a *missed* bug is the most expensive outcome
([competition-format.md](https://github.com/Secure-Reasoning-Lab/CRC-CSAW/blob/50d96ea261ed22c05b8796a24f917978e77a633a/docs/competition-format.md)).
Two rules fall straight out of this:

- **Never throw away a crash that reproduces.** No LLM step and no similarity guess may drop
  a candidate that crashes twice on the real build; it may reorder or de-prioritise, never
  delete. The reason is measured: the best LLM "is this a real bug?" filter in the study
  wrongly discarded about **22%** of genuine bugs, so a false drop costs far more than an
  extra submission. This is enforced in one place,
  [`promotion.py`](../crs/crs-finder-claude-code/crs/src/promotion.py).
- **Money and time are not scored, but a missed bug is** — so the run uses the whole budget
  and never stops early on a hunch (§8, §13).

**Run budget and the boundaries.** The run uses the full ~8-hour budget
([`oss-crs/crs.yaml`](../crs/crs-finder-claude-code/oss-crs/crs.yaml),
[`runtime.py`](../crs/crs-finder-claude-code/crs/src/runtime.py#L197)); earlier testing showed
a 30-minute whole-run limit killed the libssh2 run at ~1,799 s and stopped tmux at a
round cap, and that cost — not time — was never the binding constraint (the highest recorded
model spend was **$16.89**, well under the $50 ceiling)
([test-log findings, CURRENT-LIMITS.md](../CURRENT-LIMITS.md)). No worker may fetch solution
content or hints — Claude Code's web tools are withheld from every worker
([`claude_node.py`](../crs/crs-finder-claude-code/crs/src/claude_node.py#L177)) — because
network access to answers is an audit disqualifier
([RULES.md](https://github.com/Secure-Reasoning-Lab/CRC-CSAW/blob/50d96ea261ed22c05b8796a24f917978e77a633a/RULES.md));
a fully airtight no-network guarantee still has to be enforced by the container the Finder
runs in (§16).

---

## 2. Vocabulary (for readers outside the field)

- **Harness** — the fixed entry point that turns bytes into a run of the target.
- **Corpus** — the growing folder of "interesting" inputs the fuzzer keeps and mutates.
- **Coverage** — how much of the target's code the current inputs reach; the *frontier* is
  the reached-but-not-fully-explored edge.
- **Candidate** — a suspicious input not yet proven to crash.
- **PoV (proof of vulnerability)** — a candidate proven to crash twice; only PoVs are
  submitted.
- **Area** — a named region of the target worth investigating; the list of areas is the map.
- **Worker** — one bounded, single-shot call to the LLM with a specific job.
- **Tick** — one pass of the controller's ~2-second housekeeping loop.
- **Pass** — one sweep of the scheduler across every open area.

---

## 3. The whole flow on one page

The diagram is the one-page overview. The numbered walkthrough below expands every box:
what it is as running software, what starts it, what it reads and writes, how it connects to
the next box, and what happens when something fails. This describes the **default supervised
Finder path in the current code**, not a claim that every recovery case has passed a real
eight-hour run. Values are code defaults unless stated otherwise; configuration can change them.

**First distinguish the things that actually run.** There is one long-lived Python
controller process. It owns ordinary Python manager objects, starts native fuzzer processes,
and launches bounded Claude Code worker processes through a thread pool. A separate Python
thread inside that same controller process is the **replay gate**. It starts short-lived
`libCRS run-pov` clients, which ask the runner sidecar to execute the harness. The gate is
not an LLM, not a Claude Code subagent, and not a conversation that needs a context window.
An *area* is a JSON investigation record, not another running agent. An *encoder* or
*generator* is a Python file written by a worker, not a model that keeps thinking forever.

Solid arrows show input and control flow; dashed arrows show feedback. After startup, boxes
④, ⑤, ⑧, and ⑨ overlap in time. The diagram is therefore not a chain that waits for every
LLM job to finish before it can fuzz or replay.

```mermaid
flowchart TD
    A["① Container start<br/>entrypoint.sh → run_crs.py → supervised main"] --> B["② Boot (once)<br/>fetch target + source + inputs · configure model access<br/>write CLAUDE.md + skills · start replay thread"]
    B --> C["③ Start core services (once)<br/>model canaries · CPU plan + fuzzers<br/>seed import · first coverage · areas + recon"]
    C --> D{{"④ Native fuzzer processes (campaign lifetime)<br/>libFuzzer ~10 cores + AFL++ ~2 on 16 CPUs<br/>mutate bytes → execute harness → save interesting inputs"}}
    C --> E["⑤ Python heartbeat<br/>tick work + ~2 s sleep · pressure + liveness<br/>ingest artifacts · coverage · schedule + poll workers"]
    D -->|crash artifacts| CAND[/"⑥ /artifacts/candidates/&lt;harness&gt;<br/>untrusted input files + claim sidecars"/]
    D <-->|"reload seeds / export queue"| CORP[("shared corpus + coverage files")]
    E -->|supervises| D
    E -->|"~60 s cadence"| GEN["⑦ Python generator / encoder execution<br/>worker-authored code → bounded output batches<br/>screen inputs → merge useful seeds"]
    GEN --> CORP
    GEN -->|screened crashes| CAND
    E -->|"bounded jobs · launch ≤1 per tick"| W["⑧ Claude Code workers<br/>fresh headless session · role + JSON task packet<br/>multi-turn tool use within one timed job"]
    W -->|possible crashing bytes| CAND
    W -->|seed files via corpus ingestion| CORP
    W -.->|reach notes + source reviews| E
    W -->|program files + done markers| GEN
    CAND --> O{{"⑨ Replay gate: Python background thread<br/>snapshot + hash bytes · original-build replay ×2<br/>classify results + compare crash signatures"}}
    O -->|consistent finding + exchange succeeds| SUB[("⑩ Submit PoV through libCRS<br/>reviewed copy in /artifacts/povs")]
    O -.->|"rejected / unresolved → ingestion;<br/>no guarantee of corpus retention"| CORP
    SUB -.->|family + observed source frames| E
    E -->|deadline or termination| END["⑪ Shutdown<br/>cancel / join workers · collect completed reviews<br/>flush evidence · final coverage · stop fuzzers"]
    SUB -.->|pending evidence bundle| END
    END ==>|"BUG_CANDIDATE via official artifact exchange"| PATCH(["Patcher: separate component"])

    classDef start fill:#dbeafe,stroke:#1e3a8a,color:#0b1f4d;
    classDef engine fill:#ffedd5,stroke:#7c2d12,color:#3b1a06;
    classDef loop fill:#dcfce7,stroke:#14532d,color:#052e16;
    classDef llm fill:#f3e8ff,stroke:#581c87,color:#2a0a45;
    classDef oracle fill:#fee2e2,stroke:#7f1d1d,color:#450a0a;
    classDef done fill:#e2e8f0,stroke:#334155,color:#0f172a;
    class A,B,C start;
    class D,CAND,CORP,GEN engine;
    class E loop;
    class W llm;
    class O,SUB oracle;
    class END,PATCH done;
```

### ① Container start — one controller, not an all-day model conversation

**What happens.** Docker starts
[`entrypoint.sh`](../crs/crs-finder-claude-code/crs/entrypoint/entrypoint.sh). It selects an
entrypoint using `CRS_ENTRYPOINT` and replaces the shell with Python using `exec`.
[`run_crs.py`](../crs/crs-finder-claude-code/crs/entrypoint/run_crs.py) selects the supervised
path by default; its `main()` installs the termination handler, calls `runtime.boot()`, then
constructs `SupervisedFinderController` and runs its loop. This happens once per container.

**What is connected.** The evaluator supplies the harness name, target artifacts, environment,
and libCRS services. Python owns startup and shutdown; the model does not decide whether to
start the system. No LLM context exists at this point. The harness is a compiled executable
with a defined byte-input interface, not a worker that understands the target.

**Failure boundary.** An invalid entrypoint or missing harness prevents startup. The
supervised controller cannot repair a container that never reaches Python. The optional
legacy and subagent entrypoints are separate paths; their resumed conversations are not the
worker architecture described here.

### ② Boot — establish the target, storage, and replay authority

**What happens.** [`runtime.boot()`](../crs/crs-finder-claude-code/crs/src/runtime.py) starts a
monotonic run timer, initializes libCRS, and fetches supplied `DIFF`, `SEED`, and
`BUG_CANDIDATE` artifacts once. It downloads the original build to `/out` and source to
`/src`, configures Claude Code authentication, and hashes the designated harness binary into
a `build_id`. The default internal timer is **28,200 seconds**, leaving nominal headroom
inside an eight-hour external limit; boot time uses this same budget.

Python writes `/src/CLAUDE.md` from the standing-instructions template and installs local
tool skills. A skill is instructions for using a tool, such as fuzzing or coverage; it is not
a process. Authentication configuration does not prove that model access works; the startup
canaries in ③ test that separately.

**The actual storage connections.** With default paths:

- `/out/<harness>` and `/src/` are the built target and the source workers inspect.
- `/artifacts/candidates/<harness>/` holds untrusted possible crashing inputs. Confusingly,
  the Python field `ctx.pov_dir` points here, not to the official PoV output folder.
- `/artifacts/corpus/<harness>/` holds the accumulating fuzzer inputs.
- `/work/agent/state/` holds the area map, reach records, health, and usage state.
- `/work/agent/evidence/` holds the append-only ledger, replay snapshots, logs, and handoffs.
- `/artifacts/povs/` holds copies of inputs that passed local replay; official submission
  additionally requires a successful explicit libCRS call.

The replay thread starts **after the boot prerequisites succeed, before core services and
workers start**. A separate seed watcher registers the corpus for `SEED` exchange. There is
no automatic PoV-directory watcher: merely creating a file in `/artifacts/povs/` must not
submit unreviewed bytes. Claude transcripts are directed into the registered agent log area
so useful evidence can survive collection.

**Failure boundary.** Missing build or source is fatal. Optional input-fetch or log-registration
failures are logged and boot continues where possible. This boot fetch is not a continuous
subscription to new incoming evidence. A binary hash identifies the harness build; it does
not hash every source file or guarantee that two different targets can share a state directory
safely. Reuse state only for the intended run/build.

### ③ Start core services — build the search environment once

[`start_core_services()`](../crs/crs-finder-claude-code/crs/src/supervised_workflow.py) calls
these steps in order, each through an exception guard:

1. **Model canaries.** Send configured models a small capability prompt and record health
   and usage. This is a bounded model call, not a persistent agent. A passing canary does
   not prove that a later PoV task will avoid a refusal or account limit.
2. **Fuzzer startup.** Compute disjoint CPU sets and start the enabled native engines. With
   16 available CPUs and the default optional instances off, the plan is 10 libFuzzer CPUs,
   2 AFL CPUs, and 4 left out of the fuzzer allocation. That reservation leaves capacity
   for replay and tools; it does not itself pin every non-fuzzer subprocess to those 4 CPUs.
   Before the engines start, the project's own fuzzing assets in `/out` are picked up the
   way the organizer's runner does: `<harness>.options` (`max_len`, named dictionary), the
   `*.dict` it names or the single `*.dict` present, and `<harness>_seed_corpus.zip`
   ([`tools/common.py`](../crs/crs-finder-claude-code/crs/tools/common.py) `fuzz_assets`,
   `import_seed_corpus_zip`). libFuzzer gets `-dict`/`-max_len`, AFL gets `-x`.
3. **Starting corpus.** Stage supplied seeds and the small licensed, hash-checked local
   catalogue, screen them, and merge useful inputs. The supervisor also supplies boot seeds
   when starting fuzzers, so the engines need not wait for an LLM to create a first input.
4. **Initial coverage.** Execute inputs through the coverage tooling and save a report. This
   measurement is separate from ASan replay and cannot certify a crash.
5. **Areas and reconnaissance.** First pick the project root under `/src`
   ([`detect_project_root`](../crs/crs-finder-claude-code/crs/src/area_planner.py)):
   `CRS_PROJECT_DIR`, else `/src` itself when it carries build markers, else the child
   directory that references the harness, else the largest non-engine child. Every scan —
   area planning, reconnaissance, vulnerability scoring, grammar detection — walks only that
   directory while reporting paths relative to `/src`, and the fuzzing-engine checkouts the
   builder image leaves beside the project (`fuzztest/`, `centipede/`, `aflplusplus/`,
   `honggfuzz/`, `libfuzzer/`, `llvm-project/`) are excluded everywhere. Large files are
   scanned, not skipped (`CRS_RECON_MAX_FILE_BYTES`, default 16 MiB), with a bounded number of
   findings per file ranked by sink density. Create roughly 5–15 source investigation records
   plus a whole-harness fallback, then add source-risk signals and fixed CodeQL results if
   available.
   An area records files/functions, priority, signals, and status. It does not get its own
   permanent agent. Later coverage or replay can add more areas, up to the code's 64-area cap.
6. **Initial health record.** Save what started and what failed before entering the heartbeat.

**Failure boundary.** The guard records a component exception and continues with the next
startup step. AFL is optional in this sense: a missing AFL build leaves libFuzzer running.
Coverage or reconnaissance failure does not disable replay. These guards handle exceptions,
not an indefinitely hung operation; startup can take longer than a few seconds, particularly
for model probes and coverage. No first LLM search job starts until this method returns.

### ④ Always-on fuzzers — native programs do most executions

**What actually runs.** [`FuzzSupervisor`](../crs/crs-finder-claude-code/crs/src/fuzz_supervisor.py)
launches libFuzzer subprocesses, and AFL++ subprocesses when its build is available. They
mutate existing corpus bytes and execute the harness repeatedly without making model calls.
libFuzzer's fork mode and ignore-crash flags let the campaign continue after a child finds a
crash. A fuzzer's coverage counters are its own mutation feedback; the fuller reports in ⑤
serve source investigation and scheduling.

**Connections.** libFuzzer reloads shared corpus additions and writes artifacts such as
`crash-*`, `timeout-*`, and `oom-*` into candidate storage. AFL writes its own queue/crash
outputs; on a roughly **30-second poll cadence** the supervisor copies its crashes to the
candidate lane and hands new queue entries (bounded, content-deduplicated) to the corpus
manager, which screens and coverage-merges them like any other seed. Queue entries are
never copied raw into the shared corpus: that path produced a 59,639-file corpus in twelve
minutes in the v3 pcre2 runs. This differs from AFL's approximately one-minute internal
sibling-instance seed synchronization (`AFL_SYNC_TIME=1`). CmpLog is an instrumented binary
that exposes comparison operands to AFL, not an LLM solver; it is used when the build provides
the hooks and otherwise omitted.

**Lifetime and failures.** Campaign lifetime means Python intends to keep the engines alive
until shutdown, not that they can never pause or die. The heartbeat restarts a dead primary
libFuzzer unless deadline, disk, or replay pressure blocks restarting. AFL and optional side
instances have bounded restart attempts (five in the current supervisor). A replay backlog can
pause libFuzzer and optional side instances, but only as a short brake: the pause is released
when the backlog drains or after `CRS_RAW_BACKLOG_MAX_PAUSE_SECONDS` (default 300 s), whichever
comes first, and it never blocks a fuzzer restart or the LLM worker lane. AFL crash export
waits while pressure is active, so this is not a guarantee that every producer has been
stopped. Low disk prevents restarts but does not automatically stop an already-running main
fuzzer. Worker tool calls are refused permission to start/stop the campaign through the
normal fuzz-tool interface.

### ⑤ Heartbeat — read evidence, maintain services, and assign bounded jobs

**What actually runs.** The main Python thread executes `tick_once()`, then sleeps about
**2 seconds**. It is polling, not another agent and not an exact two-second real-time timer.
Within a tick it checks pressure, polls/restarts engines, processes encoder/generator outputs,
ingests worker seeds and reach updates, flushes corpus additions, refreshes coverage, reads
proof results, asks the scheduler for work, enriches task packets, launches/polls workers,
and persists state and health. The replay thread and fuzzer subprocesses continue independently.

**How the search decisions connect.**
[`FinderScheduler`](../crs/crs-finder-claude-code/crs/src/scheduler.py) walks prioritized areas
in passes. Changed code, source-risk signals, incomplete coverage, and known families affect
priority; none proves a bug. Found areas are normally set aside, then revisited every third
pass or on escalation. The nominal 20-slot task mix is 1 generator / 7 source / 12 coverage
jobs for a full target, or 1 / 9 / 10 for a delta target, with special encoder, reach, and
stuck-assist jobs substituted as appropriate. A stalled pass with no new family escalates
the next one. The scheduler adds one whole-harness job near the end, rather than concluding
that unnamed code is safe.

**Coverage and progress.**
[`CoverageManager`](../crs/crs-finder-claude-code/crs/src/coverage_manager.py) takes a report
at boot, about every **1,200 seconds**, on forced growth/escalation, and at shutdown. The
corpus is replayed through the coverage build in chunks (default 400 inputs, explicit RSS
limit); a failing chunk is bisected so only the inputs that crash, exit or hang are skipped
and the rest still produce a profile. A failed snapshot backs off (interval × 2ⁿ, capped)
instead of being retried on every tick. Its frontier ranks reached but incompletely covered
files; a recent input covering an area's files can become the worker's starting seed. No
measured line-count increase for **900 seconds** is treated as a plateau **only while a
successful snapshot less than two intervals old exists**; otherwise the plateau is unknown
and nothing (stuck-assist, escalation, the opt-in self-stop) may act on it. That is a trigger
to try another approach, not proof of safety or of a bug.

**Current limits that matter.** The tick invokes generator execution, corpus screening/merging,
coverage collection, and closest-input probes synchronously. Those can extend a tick well
beyond two seconds. The independent fuzzers and gate survive that delay, but scheduling and
health refresh wait. Exception guards do not make those operations asynchronous. Also, the
scheduler can return several tasks and mark their areas/reach records assigned, while
`WorkerRunner.launch_or_poll()` launches only the first and retains no queue for the rest.
Therefore, a scheduled/visited area is not proof that a worker ran, and an unlaunched reach
task can remain marked active. A durable launch queue or acknowledgement before assignment
would address this; **that recovery is unimplemented in this path**. Use actual worker logs
to establish which investigations happened.

### ⑥ Candidate directory — a file-based queue of claims, not accepted bugs

**What it is.** A candidate is the exact byte file to feed the designated harness. It may
come from a fuzzer crash, a worker's hypothesis, or corpus screening of generated inputs.
A JSON sidecar may describe the suspected source site and bug mechanism. That description
is untrusted; the gate can create a minimal claim if the sidecar is absent or malformed.
The input must be runnable by the original harness; instructions saying "first edit the
target" or a crash only on a worker-modified build do not establish an acceptable PoV.

**How a producer hands it off.** Write a private `.partial`/`.tmp` file, then atomically rename
the completed bytes into `/artifacts/candidates/<harness>/`. The gate skips partials,
metadata, hidden files, and directories. It waits until size/mtime/ctime are unchanged across
successive scans, then snapshots regular, bounded-size, non-symlink files. The default
maximum is **16 MiB**. Hashing the snapshot identifies bytes regardless of the producer's
filename. Two models writing the same final filename can still overwrite each other;
unique producer/task filenames are needed, and the gate can review only versions it observes.

**What follows.** The gate considers authored candidates before raw fuzzer artifacts so a
crash flood does not bury focused inputs. This is ordering within a scan, not preemption of
a replay already running. Files are not a durable transactional message broker: noticing
an input, reviewing it, submitting it, and recording an acknowledgement are separate steps.
Their replay logs and ledger status are how we distinguish them.

### ⑦ Generators and encoders — reusable code multiplies a worker's work

**Generator lifecycle.** A `seed-generator` worker writes a Python module with
`generate(rnd) -> bytes` or `mutate(rnd, seed) -> bytes`, then creates its `.py.done` marker
last. [`GeneratorManager`](../crs/crs-finder-claude-code/crs/src/generator_manager.py) validates
imports/calls, executes a trial batch, and moves the module to `accepted/` or `rejected/`.
Accepted modules run again on an approximately **60-second batch cadence**, with a changing
deterministic random seed. The default is **20 outputs per execution**, up to **1 MiB per
output**; thousands are cumulative output over repeated batches, not one enormous model reply.
The LLM pays to write/improve the program, not separately to invent every emitted input.

**Execution boundary.** Default execution uses bubblewrap isolation plus CPU, memory, file,
and descriptor limits, and a 15-second subprocess timeout. Missing bubblewrap rejects that
lane instead of silently running unsandboxed. The explicit `resource` mode has resource
limits but does not provide equivalent filesystem/network isolation. Source filtering alone
is not a complete Python security sandbox. Generator executions are short-lived Python
subprocesses; no LLM context is involved in emitting their outputs.

**Encoder lifecycle.**
[`EncoderManager`](../crs/crs-finder-claude-code/crs/src/encoder_manager.py) accepts one reusable
`encode(fields) -> bytes` module per harness with 1–20 example field dictionaries. It helps
later workers preserve framing, lengths, checksums, and message sequences. Acceptance means
its examples executed and passed the ingestion pipeline, not that every possible encoding
is correct or that the harness supports a real interactive protocol session. For stateful
targets, the harness must actually interpret the emitted bytes as the required sequence.

**Outputs and feedback.**
[`CorpusManager`](../crs/crs-finder-claude-code/crs/src/corpus_manager.py) stages and hash-deduplicates
inputs, screens them before libFuzzer merging, routes observed crashes to candidates, and
parks slow/OOM inputs separately. Coverage-based merging retains selected non-crashing seeds;
it does not retain every tested byte file forever. A screening/merge failure can leave inputs
pending, and screening's fallback to merging may miss a crash the merger skips. Generator
records expose errors and coverage deltas to later generator workers; scripts retire after
execution caps or poor output/error ratios. The current `successes` counter counts newly
staged inputs, not proven new bugs or coverage gains. Although the router exposes a
`generator-fix` lane, the supervised scheduler currently assigns revisions as `seed-generator`
jobs; automatic repair by a different model is not established by that configuration alone.

### ⑧ LLM workers — bounded tool-using sessions, with memory stored outside them

**What a worker is in reality.**
[`WorkerRunner`](../crs/crs-finder-claude-code/crs/src/worker_runner.py) submits a job to a
Python thread pool. The pool thread runs
[`run_recorded_claude()`](../crs/crs-finder-claude-code/crs/src/claude_node.py), which launches
`claude -p` as a separate process, sends the prompt, and records streaming events. **Single-shot
means one assigned investigation/session, not one model response**: the session can contain
multiple model turns and source reads, shell commands, debugger calls, and tool results.
The controller has not launched a permanent nested Claude Code subagent to own an area.

**Start, finish, and concurrency.** The base capacity is **4** concurrent workers, plus one
per five open areas up to **6**, while the model canaries are healthy and the cost ceiling
has headroom (`CRS_WORKERS_BASE`, `CRS_MAX_WORKERS`, `CRS_AREAS_PER_WORKER`). The replay
backlog and fuzzer liveness deliberately do not gate this lane. Everything the scheduler
hands out is launched in the same tick, up to the pool size. A task's default time slice is
**1,800 seconds**, capped by remaining run time. A worker can finish earlier; timeout or
cancellation kills its Claude process group, but a session that produced output before its
slice ended is recorded as `completed` with `timed_out: true` — its seeds, reach notes and
last summary are kept and its streamed token usage is metered. A policy refusal can trigger
one fallback session using the remaining task time, and transient endpoint/rate failures
have bounded retries. These are new proposer attempts; no retry can declare a candidate valid.
The scheduler does not track an active-worker area lock, so its breadth policy should not be
read as a hard guarantee that concurrent workers can never revisit the same area.

**Exactly what goes into context.** The stable role instructions are supplied as the system
prefix; `CLAUDE.md` and installed skills provide standing tool rules. The changing user-prompt
tail is a JSON `WorkerTaskPacket`: task ID/type, area, remaining budget, output paths, found
family IDs, latest coverage summary, closest-input path, source excerpts, up to two matching
playbooks, and relevant reach/generator/encoder/crash-review data. The packet carries paths
to inputs and evidence; the worker reads those files when needed instead of receiving all
logs and input bytes in the prompt. It can investigate more source using tools.

**Context management has three distinct parts.**

1. **Bound the starting material.**
   [`SourceContextRetriever`](../crs/crs-finder-claude-code/crs/src/context_retriever.py) defaults
   to 3 files, roughly 160 lines per excerpt, and a 32 KiB excerpt-text allowance; a crash
   review uses an 8 KiB text allowance. Definitions and nearby caller/callee references are
   lightweight textual hints, not a complete call graph. This allowance is not a cap on the
   whole JSON packet: metadata, duplicated definition fields, and other fields add bytes.
   Byte limits are also not token counts. Full transcripts stay on disk.
2. **Start each new job clean.** The supervised worker call does not pass a `resume_session_id`,
   so the next worker does not inherit the previous session's conversation. This prevents
   history growing across an entire eight-hour run. The stable prefix is intended to permit
   provider caching, but cache hits depend on actual provider behavior and usage records.
   Cached tokens still count as context; caching saves processing/cost, not window space.
3. **Carry selected progress through files.** Areas, family records, inputs, source reviews,
   and `ReachRecord` updates survive outside the model. A reach note records the suspected
   sink, closest input, coverage/debug evidence, unsatisfied conditions, controlled fields,
   attempted transformations, and next objective. The controller validates/ingests it and
   includes it in a later reach-to-exploit task. The next worker resumes the investigation
   from that evidence, not from the previous model's private reasoning.

**What we do not currently guarantee.** A long, tool-heavy worker can still fill its own
context. This path has a wall-clock bound, but no controller-enforced token/message cap,
total-packet token budget, explicit compaction threshold, or reliable "checkpoint before
context full" hook. Nor does it summarize every ordinary worker's failed hypotheses into
the next task automatically. Any CLI-internal compaction is outside these Python controls.
For stronger recovery, add bounded packets/tool output, periodic structured checkpoints,
and a token/turn-triggered restart; **these are unimplemented controls, not existing behavior**.
Fresh sessions help only if useful progress was written before a failure.

**The actual cross-worker connections.** Workers publish candidate files, seed files,
generator/encoder modules, reach-update JSON, and optional source-review JSON. Python
ingests these; final prose alone is not a durable handoff. One current path mismatch matters:
the scheduler's default seed output is `/work/agent/worker-seeds/<task-id>/`, while the
heartbeat scans `/work/agent/state/worker-seeds/`. Such files are not automatically ingested
through that scan; successful explicit seed-tool use is a separate route. Aligning the paths
is an **unimplemented integration fix**. A reach note marked `exploited` means a candidate
was produced, not that the gate accepted a PoV.

**Cost nuance.** Admission checks stop new model work once recorded spend reaches the ceiling;
fuzzing and replay continue. The worker path does not reserve the remaining shared dollars
atomically or pass a per-call `max_budget_usd`. Concurrent calls can overshoot the local
admission threshold. The evidence ledger records each model attempt, whereas the worker's
cost-ledger update uses the final returned result; earlier retries/refusal attempts can be
omitted from that total. Provider usage is needed to verify a hard spend claim (§10).

### ⑨ Replay gate — ordinary Python tests exact bytes on the original build

**Is it running nonstop?**
[`Promoter.start()`](../crs/crs-finder-claude-code/crs/src/promotion.py) creates a daemon thread
named `candidate-promoter` inside the controller process. It scans, then waits roughly
one second, until deadline/cancellation. When idle it waits; it makes no model calls. Its
memory is Python bookkeeping (hashes, processed files, counters), not conversational context.
One gate thread reviews candidates serially. Two replays of one slow input can occupy it
for several minutes, while fuzzers and workers keep producing files.

**One candidate, step by step.** Raw fuzzer artifacts are first executed once in-container on
the original build (`CRS_LOCAL_TRIAGE`): only a sanitizer finding continues to the sidecar
steps below, while `exit()` calls, clean exits, timeouts and out-of-memory results are
recorded and grouped locally with no sidecar round-trip. In the v3 sqlite3 runs 180+ of ~190
raw artifacts per run were `fuzz target exited`. Authored candidates always take the full path.

1. Snapshot the stable file, enforce path/type/size checks, compute SHA-256, and store the
   reviewed bytes as `/work/agent/evidence/proofs/<digest>/input.bin`. Reading those same
   bytes again prevents a later producer edit from changing what was tested/submitted.
2. Invoke `libCRS run-pov <snapshot> <response-dir> --harness <harness>` without a
   `--rebuild-id`. The runner sidecar selects the original build. This is a client request
   to execute the target; the gate itself does not reason about exploitation or run a
   patched target. Default replay timeout is **180 seconds per attempt**, further capped
   by remaining run time.
3. Read runner return codes, sanitizer logs, and project frames. Save each attempt's
   client logs and response files. A clean exit is `rejected`; missing responses, launch
   errors, resource exhaustion, and unsupported diagnostics are `unresolved`. A bare
   nonzero exit or model claim is insufficient. The current classifier accepts non-leak,
   non-OOM AddressSanitizer findings; it is not a universal detector of every security bug.
4. If the first replay is accepted, replay the same snapshot again. Require matching crash
   class and precise signature where available (fault location, access information, and
   project frames). A clean second run or changed signature becomes `unresolved`.
5. If both match, time remains, and submission succeeds, mark `submitted` and write the
   official reviewed copy. No LLM source interpretation can overturn this replay decision.

**Duplicates, pressure, and uncertainty.** Byte-identical inputs are not repeatedly reviewed.
A precise signature cap defaults to one submitted variant; subsequent inputs can be marked
duplicate after their first matching replay. Coarse family similarity only steers scheduling.
Even a precise stack-based signature is a proxy for identity, not mathematical proof that
two inputs have the same root cause. Local consistency does not replace the evaluator's
final verdict. Two cleanly repeated crashes also do not prove that a bug generalizes to
other inputs or survives a different environment.

At **256** outstanding raw artifacts the gate can pause primary libFuzzer; at **64** it resumes
it, avoiding repeated pause/resume toggling, and it resumes regardless after 300 s. The count
uses the same file filter as the review scan, so `*.claim.json` sidecars, hidden and partial
files never count as pending work — the phantom that kept every v3 fuzzer paused from minute
~20 onward. Slow-unit families have a bounded replay allowance and their bytes can be
preserved as deferred. These controls bound some noise; they do not eliminate all queues or
resource pressure.

**Important recovery limit.** The current gate marks a digest processed before replay and
marks the file version processed after review. An infrastructure failure, inconsistent
second run, or artifact-exchange failure does **not** automatically place that same digest
on a retry queue in this process. Saving an unresolved input as a corpus seed is not a retry
of its proof. A status-aware replay/submission retry queue would address transient failures;
it is **unimplemented here**. Likewise, cancellation/deadline can prevent a just-reproduced
input from being promoted. "Never discard a reproducing crash" means model opinions and
coarse clustering cannot veto it; it does not promise deadline-free submission.

### ⑩ Submit and feedback — accepted input, durable evidence, and another search angle

**What counts as submission.** The gate atomically writes `/artifacts/povs/<digest>.bin`
from its reviewed bytes, then explicitly calls `crs.submit(DataType.POV, snapshot)`.
The immutable evidence snapshot is the submitted source. If exchange raises an error,
status is `unresolved`, even if the official copy exists; counting PoV-directory files
alone overstates successful submissions. Successful exchange can also archive bytes under
`/work/agent/povs/<harness>/` for collection. `submitted` means locally replayed and handed
to the exchange, not a proven competition score.

**How it changes the next task.** The gate appends facts to `evidence/ledger.jsonl`; the
heartbeat ingests submitted records, adds previously unnamed source areas from real crash
frames, records the family, and adjusts area priority. An available worker can additionally
write a bounded source review. Python validates its candidate ID and schema, records the
mechanism as a hypothesis, and marks it `consistent`, `ambiguous`, `contradictory`, or
`unknown`. That may widen/reorder subsequent search and enrich the handoff; it cannot revoke
the PoV. Source review can be absent or late, and submission does not wait for it.

**What happens to failures.** The heartbeat attempts to stage rejected/unresolved input files
for corpus reuse. Screening still decides whether they are crash candidates, deferred
slow inputs, or mergeable seeds, and coverage merging may discard non-increasing seeds.
Thus a failed hypothesis can help the fuzzer without becoming a reported vulnerability.
Keeping siblings as separate proof inputs while linking their possible shared cause gives
the Patcher context without treating a guessed cause as a deduplication verdict.

### ⑪ Shutdown and Patcher handoff — cancel producers, preserve completed evidence

**What triggers it.** The supervised stop check tests the internal wall-clock budget. Model
cost exhaustion disables new model work but does not end the native search. External
termination also leads through `finally` cleanup when the process can handle the signal;
an abrupt kill cannot guarantee that cleanup runs. A timer is not proof that all bugs were
found, and a termination signal does not by itself reveal the evaluator's reason.

**Actual cleanup order.**
[`drain_and_shutdown()`](../crs/crs-finder-claude-code/crs/src/supervised_workflow.py) calls
`WorkerRunner.close()`, which sets cancellation, cancels pending futures, and joins workers.
Active Claude process groups are stopped; workers are not granted unlimited time to finish
their investigations. It polls completed results, merges available source reviews, flushes
pending evidence handoffs, requests final coverage, records replay backlog/fuzzer state,
stops engines, and writes `state/stopping_record.json`. Finally `ctx.close()` stops producers
again defensively, cancels/joins the promoter, and attempts another evidence flush. Final
coverage and evidence flushing are best-effort operations, not extra guaranteed time after
the evaluator deadline. The gate does not promise to replay its entire backlog at shutdown.

**What the Patcher receives.** PoV bytes travel as `DataType.POV`; one finalized JSON evidence
bundle per submitted PoV travels separately as `DataType.BUG_CANDIDATE`. A bundle includes
input/build-associated replay evidence, observed manifestation and signature, uncertain
source-mechanism hypotheses and references, reconciliation status, debugger/evidence paths,
and possible sibling PoVs. Paths identify evidence in the run; a path string alone is not
a portable attachment, so the collector/handoff must make the referenced files available.
The official CRC-Evaluate/OSS-CRS exchange owns delivery to the separate Patcher component.
The Finder does not start it as its child agent or use Git as the handoff.

**What survives and what does not.** Replays, input bytes, JSON state, source reviews, usage,
and transcripts are files that can be collected using
[`collect-submission.sh`](../scripts/collect-submission.sh) into `submissions/<target>/e2e-<run-id>/`.
A dead model's unwritten thoughts do not survive. Reusing durable files helps resume an
investigation, but loading area records is not full recovery of pending futures, assignments,
unresolved replay retries, or every crash window. In particular, interrupted source/evidence
handoffs should be checked against the exchange ledger rather than assumed complete.

### Following one input through all the connections

Suppose a length-parser area looks promising. The heartbeat chooses a coverage worker and
attaches a recent input, source excerpts, and the area's coverage report. The worker uses
an accepted encoder to preserve framing while changing a length field. If it only reaches
the suspect copy, it saves the input plus a reach note naming the remaining constraint;
a later reach-to-exploit worker starts fresh with that note. If a mutation appears to crash,
the worker saves candidate bytes. The replay thread snapshots them and runs the original
harness twice. A consistent ASan finding plus successful libCRS exchange becomes a PoV;
the heartbeat records the family and explores another angle. An optional source review and
the replay facts become the Patcher bundle. A non-crashing input can instead improve the
corpus and give the native fuzzer a better starting point. No stage needs another worker's
entire chat to do this.

**How to assess the nuances honestly.** The code implements isolation of ordinary component
exceptions, bounded calls, replay-based acceptance, and file-backed progress. It does not
prove exhaustive search, complete context recovery, exactly-once exchange, or resilience to
every infrastructure failure. The specific unimplemented controls above come from inspecting
this path; they are not measured recall losses. Existing unit tests exercise individual
contracts. Live effectiveness and recovery need the matched trials in §16, with worker-launch
logs, replay outcomes, health, coverage timestamps, provider usage, and collected artifacts
as evidence. A label such as "active", "visited", "exploited", or "submitted" must be read
according to the stage that wrote it.

---

## 4. Boot and the Python control plane

The launcher ([`entrypoint.sh`](../crs/crs-finder-claude-code/crs/entrypoint/entrypoint.sh))
chooses a Python entry file so the mode can change from configuration without rebuilding the
image; [`run_crs.py`](../crs/crs-finder-claude-code/crs/entrypoint/run_crs.py) starts the
supervised controller.
[`runtime.boot()`](../crs/crs-finder-claude-code/crs/src/runtime.py#L197) does the one-time
setup and, importantly, starts the replay gate before the controller begins so nothing that
crashes is ever unjudged.

[`SupervisedFinderController`](../crs/crs-finder-claude-code/crs/src/supervised_workflow.py) is
the Python owner. Its loop is just *start the services, then `while not done: tick; sleep 2s`*
([`run_until_deadline`](../crs/crs-finder-claude-code/crs/src/supervised_workflow.py#L302)), and
one [`tick_once`](../crs/crs-finder-claude-code/crs/src/supervised_workflow.py#L114) is the
ten-step checklist from §3. Every step is wrapped in a guard so a failure in one component is
recorded, that component is marked degraded, and the rest keep running. This
"one part fails, the others keep working" property is an **idea from** Atlanta's design of
independent modules, which proved more resilient than a single fragile pipeline.

---

## 5. Always-on fuzzing

[`FuzzSupervisor`](../crs/crs-finder-claude-code/crs/src/fuzz_supervisor.py) owns the fuzzers'
whole life. It starts libFuzzer at boot and never stops it; it restarts it if it dies unless
the deadline, low disk, or a replay backlog say to wait. The environment is marked so that the
runtime owns the fuzzer lifecycle: even if a worker calls the fuzz tool it can add seeds but
cannot start or stop the campaign — which is why the fuzzer runs the full budget instead of
stopping when a model decides it is "done." The plain always-on fuzzer on every core is an
**idea from** Atlanta's fuzzer, which runs a plain fuzzer on every available core
([UniAFL input generation](https://github.com/Team-Atlanta/aixcc-afc-atlantis/blob/8a2b41329515dcdbd201a106cd4f25a7569c1969/example-crs-webservice/crs-multilang/uniafl/src/msa/stage/input_gen.rs));
we chose it because 75% of C bugs are reachable this way.

libFuzzer runs in fork mode so a single crash never stops the campaign: it keeps running with
`-fork=<n>`, `-reload=1` (picking up seeds added live), and `-ignore_crashes=1
-ignore_timeouts=1 -ignore_ooms=1 -detect_leaks=0`
([`fuzzer.py`](../crs/crs-finder-claude-code/crs/tools/fuzzer.py)). Matching how the evaluator
reproduces and accepts a crash is **not** done with libFuzzer flags; it is enforced at the
replay gate, which accepts only the memory-crash classes the evaluator accepts and excludes
timeouts, out-of-memory and leak-only reports (§11) — so a crash promoted while fuzzing maps
cleanly to one the evaluator will accept.

**A second engine, fail-open.** AFL++ runs beside libFuzzer on its own cores. On 16 cores the
split is about **10 for libFuzzer, 2 for AFL, and 4 reserved** for replay, coverage, and the
LLM tools — computed as one non-overlapping plan
([`start_all`](../crs/crs-finder-claude-code/crs/src/fuzz_supervisor.py#L130)) after testing
showed the two engines could otherwise fight for the same cores. AFL is *fail-open*: a missing
or crashed AFL is recorded and libFuzzer keeps running untouched. When the target's AFL build yields a CmpLog-instrumented binary, AFL runs it with the `-c`
flag; **CmpLog** gets past "magic value" and checksum checks that stump plain mutation. This is
fail-open — a target whose build produces no CmpLog hooks is recorded and AFL keeps running
without it. Its crashes and queue flow into the shared corpus on each status poll. Running
CmpLog with the `-c` flag is
**code ported from** Atlanta's
[fuzzer launcher](https://github.com/Team-Atlanta/aixcc-afc-atlantis/blob/8a2b41329515dcdbd201a106cd4f25a7569c1969/example-crs-webservice/crs-userspace/microservices/fuzzer_manager/run_fuzzer):
we kept the CmpLog invocation and dropped their multi-machine orchestration because we run one
harness on one machine.

Two optional side instances exist for measurement — a libFuzzer "value-profile" instance and,
in delta mode, a libFuzzer focused on the changed function with a small dictionary built from
the diff — both off by default and each on its own cores. If crashes ever pile up faster than
the gate can replay them, the fuzzer is paused at a high-water mark and resumed when the
backlog drains, so nothing is lost
([`promotion.py`](../crs/crs-finder-claude-code/crs/src/promotion.py#L729)).

---

## 6. The corpus — keep every useful input

[`CorpusManager`](../crs/crs-finder-claude-code/crs/src/corpus_manager.py) keeps every
coverage-increasing input from every source — starting seeds, the offline catalogue, worker
outputs, generator outputs, even failed PoV attempts — and feeds them to the fuzzer. Keeping
*every tested input* is **code ported from** Theori's `seed_hook`
([their PoV producer](https://github.com/theori-io/aixcc-asc-archive/blob/c08805a25697a942424d643cd3c765416aa5462f/crs/src/crs/agents/pov_producer.py)):
we adopted it because those inputs are format-valid and reach deep code, exactly what the
fuzzer needs as a starting point. Before merging, each new input is run once
([`screen_pending`](../crs/crs-finder-claude-code/crs/src/corpus_manager.py#L128)) so a
crashing one becomes a candidate instead of being silently dropped by the merge, and slow or
memory-hungry inputs are parked aside.

The merge itself is run in bounded batches (`CRS_MERGE_BATCH`, default 200) with an explicit
`-rss_limit_mb` (`CRS_MERGE_RSS_LIMIT_MB`, default 8192) and a per-unit timeout; a failing
batch is handed back to the pending set and the next attempt waits (300 s doubling to 30 min)
rather than re-running the same failing command every tick. On a cadence
(`CRS_CORPUS_MINIMIZE_SECONDS`, default 1800) once the live corpus holds 5,000+ units, a
background minimization writes the coverage-minimal subset beside the corpus and archives the
rest — never deletes — so merge and coverage keep loading a small set while libFuzzer keeps
its in-memory corpus. In the v3 runs the un-batched merge died of memory on every call
(exit 71), so no generator, worker or encoder seed ever reached the fuzzer.

At boot a small, **license-checked, hash-verified, format-matched** local catalogue is loaded
and the normal coverage merge keeps only what raises coverage
([`import_offline_corpus`](../crs/crs-finder-claude-code/crs/src/corpus_manager.py#L61)). A
format-valid starting corpus skips millions of pointless executions — an **idea from** the
study's observation that five teams did this — kept deliberately small and local so it never
becomes a network or provenance risk.

---

## 7. Coverage — the sense of where we are

[`CoverageManager`](../crs/crs-finder-claude-code/crs/src/coverage_manager.py) measures how
much code the corpus reaches. Because a full measurement is expensive, Python owns the
schedule: a snapshot at boot, roughly every 20 minutes, whenever the corpus grows, and before
shutdown. Each snapshot produces a **frontier** — the reached-but-incompletely-covered files,
ranked by how much is still missed — which is used to reprioritise areas and to pick the
*closest existing input* to hand a worker aiming at a given area. If coverage has not grown
for about 15 minutes, that "plateau" triggers escalation and the stuck-fuzzer assist. Steering
by coverage this way is an **idea from** Buttercup's coverage-biased
[function selector](https://github.com/trailofbits/afc-buttercup/blob/93ff9f4d21784f26a2acc038e46c8dafdaf1f88e/seed-gen/src/buttercup/seed_gen/function_selector.py).

---

## 8. The map, reconnaissance, and the scheduler — decisions made live

**Harness-reachable code leads the first pass (2026-11-03).** In full mode the
harness is the only ground truth about what input bytes can reach. The files it
`#include`s and the files that define the functions it calls become
`harness-callee` areas (priority 150-170 in full mode, 110+ in delta mode so diff
hunks keep precedence), and their first visit is a `source-hypothesis` task
rather than a coverage-gap task. The same files feed a harness-derived
dictionary (keyword-, identifier- and dot-command-like string literals appended
to the shipped `.dict`). Under an `undefined` trial, reconnaissance and ranking
use the `integer-arithmetic` sink class, the only one that sanitizer can observe.

**The map.** [`DiscoveryState`](../crs/crs-finder-claude-code/crs/src/discovery_state.py) is an
**append-only** list of areas: at boot
[`plan_areas`](../crs/crs-finder-claude-code/crs/src/area_planner.py#L144) splits the reachable
code into 5–15 areas ordered *changed code first, then memory/parser code, then least-covered*,
and [`recon.py`](../crs/crs-finder-claude-code/crs/src/recon.py) scans the source (and runs a
fixed CodeQL query if a database exists) for risky calls that become extra signals. Append-only
matters because testing showed an agent naming three areas, working one, and declaring the rest
safe — so an area is now never deleted, only reprioritised. The area map with weighted job odds
is an **idea from** Buttercup's
[seed-generation bot](https://github.com/trailofbits/afc-buttercup/blob/93ff9f4d21784f26a2acc038e46c8dafdaf1f88e/seed-gen/src/buttercup/seed_gen/seed_gen_bot.py),
simplified to a plain append-only list with no external database. Changed features (macros,
config checks, parser modes, flags) each become their own area — an **idea from** Theori's
commit-first triage — used only to *prioritise*, never as proof.

**The scheduler is where real-time decisions happen.** Each tick,
[`choose_work`](../crs/crs-finder-claude-code/crs/src/scheduler.py#L89) runs **search passes**:
one sweep over every open area, least-visited first and then highest priority, so every open
area receives its first visit before any area receives a second and a loud area cannot starve
the rest (in the v3 sqlite3 runs two files took 29 of 35 tasks while the file holding a missed
CPV was never visited). The engagement boost an area can accumulate is capped
(`CRS_ENGAGEMENT_TOTAL_CAP`, default 20). An area that already produced a
submitted bug is set aside so effort moves to *different* kinds of bugs, but it is revisited
every third pass so sibling bugs in the same function are not starved. A pass that ends
**stuck (coverage plateaued, no new bug)** makes the next pass *escalate* — reopen the
set-aside areas, allow new generator programs, switch the reasoning workers to a different
model, and refresh coverage. It hands out a fixed mix of worker types (roughly one seed
worker, then discovery and coverage workers) and inserts a reach-to-exploit worker whenever a
"reached but did not crash" note is waiting. Crucially,
[the stop check](../crs/crs-finder-claude-code/crs/src/scheduler.py#L135) is true **only when
the time budget is spent** — the Finder never stops itself early, because the number of hidden
bugs is unknown and the evaluator already ends the run once everything is found. The plateau
heuristics that ended five of the six v3 runs two hours after their last crash family remain
available behind `CRS_SELF_STOP=true` (off for qualification), and whichever reason ends the
run is written to `stopping_record.json` as `internal_budget_exhausted`, `self_stop_*` or
`external_stop`. Near the end a final whole-harness sweep pulls in code no area named, so an
unlisted bug is still covered.

---

## 9. The LLM workers, and how their limited context is managed

This is the part most people ask about, so it is spelled out fully.

**One bounded worker session, fresh context, file-backed progress.** Each worker is one headless
Claude Code session ([`run_recorded_claude`](../crs/crs-finder-claude-code/crs/src/claude_node.py#L177) inside
[`WorkerRunner`](../crs/crs-finder-claude-code/crs/src/worker_runner.py#L38)). Each new assignment starts without resuming the previous conversation; within a job, tool
turns still accumulate and can fill its context. Selected progress is shared through files
and task packets, not inherited chat history. The time bound does not enforce a token cap
or guarantee a checkpoint before termination; see ⑧ in §3 for the implemented limits. The
default is three workers at once, scaling toward five (never past a hard cap) **only when every
gauge agrees** — enough open areas to justify it, cost headroom, a short replay backlog, a
healthy fuzzer, and a passing canary — and extra workers spread across areas, never pile onto
one bug. This "recreate the worker with fresh context on a bound" approach is **code ported
from** Theori's PoV producer, which recycled its worker every ~20k tokens / 25 messages / 30
minutes ([their `RESCHEDULE` logic](https://github.com/theori-io/aixcc-asc-archive/blob/c08805a25697a942424d643cd3c765416aa5462f/crs/src/crs/agents/pov_producer.py));
we kept the bounded-and-restart idea but drive the bound from a Python time budget rather than
in-conversation counters.

**How a worker's context is filled — two deliberate parts.** The **fixed prefix** (the
instructions: its role, the tool rules, the "you do not decide validity" rule, the output
format) is loaded from [roles](../crs/crs-finder-claude-code/crs/roles) /
[agents](../crs/crs-finder-claude-code/crs/agents) and is identical for every worker of the
same type, so the model provider's automatic caching can reuse it and parallel workers do not
re-pay for it. All the *changing* data goes in a **task packet at the very end** — the area,
the time budget, which bug families are already found, a compact coverage summary, the closest
known input, retrieved source excerpts, and a matching playbook — because putting the volatile
part last is what keeps the cache valid.

**What gets attached to a job, and why:**

- **Focused source context** ([`context_retriever.py`](../crs/crs-finder-claude-code/crs/src/context_retriever.py)):
  the relevant code plus the type/macro definitions it uses, its callers, and where lengths and
  allocation sizes come from. This is an **idea from** Atlanta's context-engineering findings,
  which reported that on one target the agent compiled far more often *with* a needed type
  definition in context than without it — so we always attach that provenance.
- **A small playbook** ([`playbooks.py`](../crs/crs-finder-claude-code/crs/src/playbooks.py)):
  at most two short notes matched to the suspected bug class, never one giant prescriptive
  prompt, because a huge prescriptive prompt was found to *hurt* discovery.
- **Concrete numbers** ([`symbolic.py`](../crs/crs-finder-claude-code/crs/src/symbolic.py)): a
  time-limited solver (Z3) or a direct boundary calculation for length/overflow conditions,
  plus values pulled from AFL's CmpLog log. This is only the cheap tier; full symbolic
  execution was deliberately skipped because it produced very few crashes at high cost.

**The specialised workers:**

- **Generator workers** don't write one input; they write a small Python program that emits
  many inputs, which the fuzzer then runs for free
  ([`generator_manager.py`](../crs/crs-finder-claude-code/crs/src/generator_manager.py)). Python
  validates the program (safe imports only, run in a locked-down sandbox with CPU/memory/file
  limits), tries 20 sample inputs, sends crashing ones to the gate and coverage-adding ones to
  the corpus, lets the model improve it a few times from coverage feedback, sends the *fixing*
  work to a different model than the *writing*, and retires a program that errors too often or
  produces too little. This is the biggest LLM-side multiplier and is **code ported from**
  Atlanta's generator system — their
  [generator agent](https://github.com/Team-Atlanta/aixcc-afc-atlantis/blob/8a2b41329515dcdbd201a106cd4f25a7569c1969/example-crs-webservice/crs-multilang/blob-gen/multilang-llm-agent/mlla/agents/generator_agent/README.md)
  and the execute-then-fix loop and retire thresholds from
  [libDeepGen](https://github.com/Team-Atlanta/aixcc-afc-atlantis/blob/8a2b41329515dcdbd201a106cd4f25a7569c1969/example-crs-webservice/crs-userspace/libs/libDeepGen/libDeepGen/engine.py) —
  where we kept the loop and thresholds but dropped their Redis/NFS/Kubernetes and Docker-per-run
  machinery because we run one harness in one container.
- **Encoder workers** build, once per harness, a small helper that turns fields into valid bytes
  for stateful or structured formats (magic bytes, length fields, checksums, nested records,
  protocol message sequences), which later workers reuse
  ([`encoder_manager.py`](../crs/crs-finder-claude-code/crs/src/encoder_manager.py)). This targets
  the protocol/stateful targets our testing missed (libssh2, tmux), where raw byte mutation
  stalls, and is **code ported from** Theori's buffer-generating and commit-first seed helpers
  ([their seed generator](https://github.com/theori-io/aixcc-asc-archive/blob/c08805a25697a942424d643cd3c765416aa5462f/crs/src/crs/agents/seeds.py)).
- **Reach-to-exploit workers** take an input that *reached* a suspected bug spot without
  crashing and reason *backward* from the spot to the input fields needed to trip it, updating a
  durable note that a later worker can resume
  ([`reach-exploit`](../crs/crs-finder-claude-code/crs/agents/reach-exploit.md)). Splitting
  "reach" from "exploit" is an **idea from** Theori's separate reachability, dynamic-debug, and
  branch-flipping [agents](https://github.com/theori-io/aixcc-asc-archive/tree/c08805a25697a942424d643cd3c765416aa5462f/crs/src/crs/agents);
  it helped most on hard, structured, and changed-code targets, and we need only the "make it
  crash" rung, not a full exploit.
- **Stuck-assist** fires only after coverage measurably stalls, giving the model one uncovered
  branch plus the closest input — an **idea from** Atlanta's
  [corpus observer](https://github.com/Team-Atlanta/aixcc-afc-atlantis/blob/8a2b41329515dcdbd201a106cd4f25a7569c1969/example-crs-webservice/crs-userspace/microservices/c_llm/corpus_observer.py).
- **GDB / debug evidence** can back a "reached here" note (branch values, controlling bytes,
  allocation vs. access size, object lifetime) but never establishes that a crash is real —
  that stays with replay.

**Two standing rules.** No prompt ever asks a worker to argue itself out of a hypothesis and
there is no LLM "disprove" stage — the only refuter is the replay gate — because a
self-doubting finder censors real bugs (that 22% filter drop again). And any scoring or
matching the LLM does may only *reorder* work; it may never drop a candidate, block replay, or
declare two crashes the same bug. Theori needed heavy LLM scoring to survive massive
static-analysis noise ([their scoring app](https://github.com/theori-io/aixcc-afc-archive/blob/3144be4f1e524040a3451335c0463998a90f4bee/crs/app/app.py));
we generate far less noise (corpus/fuzzer-first) and keep spare budget, so we rank but never
drop before a real run.

---

## 10. Models, refusals, and cost

[`ModelRouter`](../crs/crs-finder-claude-code/crs/src/model_router.py) picks a model per worker
type, tests each with a startup canary, and routes around refusals. The design lets the
offensive PoV lane use a less-restrictive model, the analysis lane use a stronger reasoning
model, and generator *repair* go to a different model than generator *writing*; a second model
is only ever a proposer, never a judge — this matters because some provided keys can refuse
security work ([SUPPORTED_MODELS.md](https://github.com/Secure-Reasoning-Lab/CRC-CSAW/blob/50d96ea261ed22c05b8796a24f917978e77a633a/SUPPORTED_MODELS.md)).
As configured today
([`configs/finder-claude-code.yaml`](../configs/finder-claude-code.yaml)) the generation,
reasoning, offensive, and generator-repair lanes all run GLM-5.3 (served by the team gateway
for the offensive PoV work that the provider cyber-safeguards refuse on Claude), with GLM-5.3
also as the refusal/rate-limit fallback — Claude Opus 4.8 cannot be the Finder's fallback here
because those same safeguards refuse the offensive work; the per-lane routing stays as
configurable knobs.
The OAuth profile ([`configs/finder-claude-code-oauth.yaml`](../configs/finder-claude-code-oauth.yaml))
stays on Claude because that path authenticates directly to Anthropic, where GLM is not served.

A model that refuses, is rate-limited, or hits a hard error is rested (a refusal ~30 minutes, a
rate limit backing off, an unreachable/erroring gateway backing off harder, other failures
~15 minutes) and retried later, never disabled for the whole run; a worker that hits a policy
refusal is immediately retried on the fallback for its remaining time
([`worker_runner.py`](../crs/crs-finder-claude-code/crs/src/worker_runner.py#L70)). Resting on a
plain gateway failure — not just on refusals and rate limits — is what stops the run from
relaunching doomed workers into a dead endpoint for hours; the failure instead surfaces in the
health record ([`model_router.py`](../crs/crs-finder-claude-code/crs/src/model_router.py)).
Testing showed the fallback path matters: runs that could route around a refusal (libjpeg, xz)
went on to find the bug, while single-worker runs that could not (lcms, libexif) ended at zero. Every model call is
metered into one ledger ([`cost_ledger.py`](../crs/crs-finder-claude-code/crs/src/cost_ledger.py));
at the **$50** ceiling the controller stops *starting new* model work but lets in-flight replays
finish and never aborts a submitted PoV.

---

## 11. The replay gate — the only judge

**Submission identity is the crash site (2026-11-03).** CRSBench matches a PoV
to a CPV by patch replay — crash on the base build, no crash on the all-patched
build, crash on the build that keeps only CPV *N* — never by stack frames. Two
inputs that fault at the same sanitizer class and file:line therefore receive
the same verdict whatever call path led there, so the gate submits one input per
`harness + class + file:line + access direction` and records further variants
as duplicates (frames and access width stay in the evidence). Distinct sites are
always submitted: under the scoring rule a missed CPV costs roughly twenty times
what an inaccurate PoV costs. Any `<X>Sanitizer:` headline parses, so a memory
fault under an `undefined` trial is a family with a location, not a bare crash.

[`Promoter`](../crs/crs-finder-claude-code/crs/src/promotion.py) runs on its own thread and is
the sole authority on whether a crash is real. *Why replay at all, if the fuzzer already
crashed?* Because a fuzzer crash and a model belief are both claims: scoring needs the crash to
reproduce on the vulnerable build, and a single crash can be a fluke, infrastructure noise, or
a timeout. Replaying twice with the same crash class and code frames is the cheapest local
stand-in for what the evaluator does. For each candidate it:

1. **Snapshots the exact bytes** with protection against symlinks and against the file changing
   during the read, so the input an agent submitted cannot be swapped between review and
   submission. Only Python writes reviewed blobs to the official PoV directory; a malformed
   artifact would count against accuracy.
2. **Runs it on the original build, twice** and reads the result the way the evaluator does
   ([`classify`](../crs/crs-finder-claude-code/crs/src/promotion.py#L48)): it accepts every
   memory-crash class the evaluator accepts, and classifies by the sanitizer's own line even
   when a launcher also printed a misleading "not found" or "timed out"; timeouts, out-of-memory,
   and leak-only reports are excluded because they also crash the fixed build and would score as
   inaccurate. Testing showed the earlier stricter reading probably lost a real libpng crash,
   which is why the reading is now the evaluator's.
3. **Submits immediately** if both runs give the same crash class and code frames — and never
   discards a crash that reproduces.

**Two ways of naming a crash** ([`candidate_claims.py`](../crs/crs-finder-claude-code/crs/src/candidate_claims.py)):
a **precise identity** (crash class + faulting file:line + access type/size + code frames) used
only to avoid submitting the *same* bug twice, and a **coarse cluster** (top function, call
path, allocation/lifetime, parser state, source area) used only to *steer* the search. The
coarse one can never merge two reproducing crashes into one submission — this split exists
because the study's Shadowsocks case had five distinct heap overflows in one function that a
coarse function-level match had collapsed into one, and testing showed our own dedup safely
suppressed hundreds of true duplicates without losing a real bug. Every candidate also gets a
machine-readable sidecar and a handoff bundle so later audit and the Patcher can understand it,
and proof files are written so the evaluator's collector can actually read them.

---

## 12. Understanding a crash after the fact — annotate, never judge

Once a PoV is submitted, a worker that is already running may do a **bounded source check**:
does the observed crash symptom match what the source code suggests is happening? This is an
**idea from** a research finding that a sanitizer's immediate description can differ from the
true upstream cause and mislead later fixing
([SAN2PATCH §5.2](https://www.usenix.org/system/files/usenixsecurity25-kim-youngjoon.pdf)) — the
*idea* that symptom and cause can disagree is theirs; the way we use it is ours. The check
records only whether the two are *consistent*, *unclear*, or *in conflict*
([`reconcile`](../crs/crs-finder-claude-code/crs/src/candidate_claims.py#L144)) and uses that for
exactly two things: to steer later search (an unclear or conflicting result widens the search
toward callers and length/lifetime provenance instead of merging the crash into the found
family) and to enrich the Patcher handoff. It can never retract, validate, or reject a PoV —
execution stays the only judge.

---

## 13. Ending the run and handing off to the Patcher

When the budget is spent (or the evaluator ends the run because everything was found),
[`drain_and_shutdown`](../crs/crs-finder-claude-code/crs/src/supervised_workflow.py#L276)
cancels and joins workers, merges completed source checks, and requests final coverage,
and writes **one finalized evidence bundle per submitted PoV** — each separating the hard
replay facts from the uncertain source interpretation, and listing sibling PoVs that likely
share a cause as *context*, not as a merge. Those bundles are handed to the **Patcher** through
the official channel ([`flush_evidence_handoffs`](../crs/crs-finder-claude-code/crs/src/promotion.py#L567)),
and that is where the Finder's job ends. A machine-readable stopping record is written too —
reason, time left, cost, open and closed areas, bug families found, whether coverage plateaued,
fuzzer health, and any component failures — so a reviewer can prove *why* the run ended and that
the fuzzer and coverage actually ran.

---

## 14. Staying alive for eight hours

[`HealthMonitor`](../crs/crs-finder-claude-code/crs/src/health.py) writes a full status record
about every 60 seconds (free disk and memory, fuzzer liveness and progress, replay queue depth,
active workers, model health, cost, last coverage growth, open areas, found families, and any
errors). On low disk it skips generator batches and blocks fuzzer restarts; model admission currently
checks model health and cost, not disk pressure. A dead primary fuzzer is restarted when
pressure permits. Shutdown cancellation can interrupt a worker or replay; persisted files
remain, but draining every pending input is not guaranteed (see §3, ⑤, ⑨, and ⑪). These guards exist because testing showed a long
single-machine run can die silently — one run filled 318 GB of disk.

---

## 15. Non-goals — what was deliberately left out

No Kubernetes, no Java support, no separate static-analysis report format, no fan-out of many
patch agents, and **no full symbolic-execution engine** (it produced very few crashes at high
cost in the finalists' data; only the cheap solver tier is kept). There is **no LLM step that
discards a candidate**, **no submission decided by clustering**, and **no design a single model
refusal can kill** — each of these is a lesson from the strategy analysis in
[FINDER-STRATEGY-REVIEW.md](../FINDER-STRATEGY-REVIEW.md).

---

## 16. What is built, and what still needs matched trials

The system above is implemented and the Python controller is the default path; the focused
local test suite passes. What is *not* yet settled is **effectiveness**: several parts — the
second fuzzer engine, the generator and encoder lanes, the reach-to-exploit lane, the offline
corpus, the extra fuzzer instances — are in place but their contribution has not been proven
by matched trials against plain-fuzzer controls on the targets our earlier testing
highlighted (shadowsocks, tmux, libssh2, rpn-calculator). One boundary is not ours to close:
web tools are withheld from every worker and generated code is sandboxed, but a worker's
general shell could still reach the network if the container allowed it, so an airtight
no-network guarantee must be enforced and tested by the execution environment. Per-component
build state is tracked in [FINDER-IMPLEMENTATION-HANDOFF.md](FINDER-IMPLEMENTATION-HANDOFF.md),
and the run-log findings behind the numbers here are in [CURRENT-LIMITS.md](../CURRENT-LIMITS.md).

---

## 17. Open questions for Team Theori

These questions come from reading Theori's blogs and code and reviewing our own tests.
The source notes are for our preparation. Questions about what they use now are open
questions, not assumptions that their AIxCC setup has stayed the same.

### Finding bugs

**Q1:** Your blog mentioned that Infer produced many false alarms, and you used LLM
scores and another agent to filter them. We use scores to decide what to try first,
but avoid rejecting a finding just on the model's opinion. Have you found a better
way to filter these reports since then? Was Infer still worth using?

*Sources:* [RoboDuck: bug filtering](https://theori.io/blog/aixcc-and-roboduck-63447)
and our §§9–11. Theori filters reports before generating PoVs; our replay checks inputs.

**Q2:** Did your fuzzers ever find crashes that looked like vulnerabilities but weren't
useful findings? We recently read about this in a paper, and we now replay our inputs
to check them. How common was this for you, and what checks helped?

*Sources:* our replay design in §11 and [crash-classifier audit](../CURRENT-LIMITS.md).
The paper mentioned in the discussion has not been identified here.

**Q3:** Your blog said LLMs found bugs that traditional tools missed. Roughly how many
of your real bugs came from LLMs, fuzzing, and Infer? We mostly keep fuzzing running
and use LLMs to help it. Based on what you've learned since, would you rely on
each method differently?

*Sources:* [RoboDuck: bug finding](https://theori.io/blog/aixcc-and-roboduck-63447)
and our §§1 and 5. A bug found by more than one method may not have a single attribution.

### Patching

**Q4:** We read that your patching can start before a PoV exists. What does the agent
work from at that point: the bug report, the code, or something else? How do you
check the fix before a crashing input is available?

*Sources:* [RoboDuck: patch generation](https://theori.io/blog/aixcc-and-roboduck-63447).
Their patch and PoV generation can begin in parallel; PoVs later provide verification.

**Q5:** We pass the crashing input and our notes about the cause to the Patcher,
but we're aware that stopping one crash might not fix the whole bug. Did you run
into this? What helped you tell whether a patch fixed the cause or just that input?

*Sources:* our §§12–13 and [RoboDuck: patch verification](https://theori.io/blog/aixcc-and-roboduck-63447).

### Running and improving the system

**Q6:** Did you run into problems during the actual competition that hadn't appeared
in your tests? We've had runs stopped by model refusals and account limits, and
some stages exited with almost no logs. What would you test earlier if you were
preparing again?

*Sources:* [retained run failures](../PLAN.md), our §§10 and 14, and
[RoboDuck: support-code lessons](https://theori.io/blog/aixcc-and-roboduck-63447).
The causes of the poorly logged Patcher failures remain unproven.

**Q7:** We saw that one Python program coordinated your agents and tools. We do
something similar, but keep fuzzing and crash checks running even when the model
isn't working, because our early agents sometimes never started the fuzzer.
What was hardest to keep working together? Would you organize it differently now?

*Sources:* [RoboDuck: orchestration](https://theori.io/blog/aixcc-and-roboduck-63447),
our §§3–5, and [earlier run analysis](../PLAN.md).

**Q8:** We saw that you restarted PoV agents after they had used a certain amount of
time or context. We do something similar and give the next agent notes from the
previous attempt. How did you decide when to restart and what to keep? Do newer
models still need this?

*Sources:* [semifinal PoV producer](https://github.com/theori-io/aixcc-asc-archive/blob/c08805a25697a942424d643cd3c765416aa5462f/crs/src/crs/agents/pov_producer.py)
and our §§3 and 9. Our time bound does not guarantee a saved checkpoint.

**Q9:** Your agents had their own tools for reading and searching code. We're using
Claude Code and giving it the code and definitions we think it needs. Did your
custom tools make a big difference compared with letting the agent use shell
commands? Would you still build them with today's coding agents?

*Sources:* [Theori's toolset lessons](https://theori.io/blog/building-effective-llm-agents-63446)
and our §9.

**Q10:** We noticed that you fed inputs from failed PoV attempts back to the fuzzer.
We borrowed that idea, but mostly keep inputs that reach new code. Did inputs
that added no new coverage still help you find bugs later? Are we losing something
useful by leaving those out?

*Sources:* [semifinal PoV producer](https://github.com/theori-io/aixcc-asc-archive/blob/c08805a25697a942424d643cd3c765416aa5462f/crs/src/crs/agents/pov_producer.py)
and our §6. This asks about a possible loss; it is not established by our tests.

**Q11:** We saw that your agents helped the fuzzer reach code it was missing.
We also ask an agent for help when coverage stops growing, but reaching more
code doesn't always mean finding more bugs. How did you decide whether an
attempt was getting closer to a bug or just taking more time?

*Sources:* [RoboDuck: coverage-guided fuzzing](https://theori.io/blog/aixcc-and-roboduck-63447)
and our §§7–9.

**Q12:** We liked your reusable helpers for turning input fields into bytes the
harness can read. We're trying something similar for targets like libssh2 and
tmux, where a valid input may need several steps. How did you test that these
helpers worked properly without limiting the kinds of bugs the agents could find?

*Sources:* [RoboDuck: input encoders](https://theori.io/blog/aixcc-and-roboduck-63447),
our §9, and [earlier stateful-target trials](../PLAN.md).
Those missed bugs do not by themselves prove an input-format problem.

**Q13:** We saw that you grouped crashes using their stack traces and sometimes
patches. We're trying to avoid submitting the same bug repeatedly without
accidentally grouping different bugs together. How did you tell the difference
when you didn't have a patch yet? Did any cases make you change your approach?

*Sources:* [RoboDuck: crash triage](https://theori.io/blog/aixcc-and-roboduck-63447)
and our §11.

**Q14:** We saw that you used models such as Sonnet and o3 for PoV generation.
We've had some models refuse these tasks, even in our authorized tests.
Which models would you trust for this work now? Has your choice changed since
AIxCC, and what would you test before relying on one for a full run?

*Sources:* our [archive model analysis](../FINDER-STRATEGY-REVIEW.md), §10, and
[Theori's model-specific lessons](https://theori.io/blog/building-effective-llm-agents-63446).
Choices must fit the competition's permitted models and provider policies.

**Q15:** We noticed that you had different models try to make the same bug crash.
We usually give our agents different areas to investigate so we can cover
more bugs. When did using several models on one bug help enough to justify
the extra cost? Would you still do it that way now?

*Sources:* [RoboDuck: parallel PoV producers](https://theori.io/blog/aixcc-and-roboduck-63447)
and our §§8–9. Their competition rewarded lower latency differently from ours.

**Q16:** We've added several ideas from your system, but a better run doesn't tell
us which change actually helped. How did you test whether a new component was
worth keeping? With only a few runs available, what would you compare first,
and which logs would you look at?

*Sources:* our §16, [implementation handoff](FINDER-IMPLEMENTATION-HANDOFF.md), and
[retained run analysis](../PLAN.md).

**Q17:** Your blog described building around LLMs because the system could improve
as models got better. We're currently building around fuzzing, with LLMs helping
where it gets stuck. Has your experience since AIxCC changed how you'd balance
the two? What would you reconsider first if you were entering another competition?

*Sources:* [Theori's agent-design rationale](https://theori.io/blog/building-effective-llm-agents-63446)
and our §§1 and 15–16.
