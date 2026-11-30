"""Regression tests for the defects measured in the 2026-11 v3 sqlite3/pcre2 runs.

Each test pins one finding from docs/RUN-ANALYSIS-2026-11-v3-sqlite3-pcre2.md:
the phantom replay backlog (A), the dead corpus pipeline (B), coverage never
re-measured (C), the self-stop (D), scheduler starvation (E), reconnaissance
scoped to /src instead of the project (F), ignored project fuzzing assets (G),
worker time slices that discarded real work (H), and UBSan readiness (I).
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace

from crs.src import claude_node, corpus_manager, fuzz_supervisor
from crs.src.area_planner import TOOLCHAIN_DIRS, _bounded_source_paths, detect_project_root
from crs.src.candidate_claims import normalize_ubsan_kind, parse_manifestation, replay_signature
from crs.src.candidates import EvidenceLedger
from crs.src.claude_node import ClaudeResult
from crs.src.corpus_manager import CorpusManager
from crs.src.coverage_manager import CoverageManager
from crs.src.discovery_state import DiscoveryState
from crs.src.fuzz_supervisor import FuzzSupervisor
from crs.src.health import HealthMonitor
from crs.src.limits import Budget
from crs.src.promotion import Promoter, candidate_file, classify
from crs.src.recon import ReconManager
from crs.src.scheduler import FinderScheduler
from crs.src.supervised_workflow import SupervisedFinderController
from crs.src.worker_runner import WorkerRunner
from crs.tools import afl
from crs.tools import coverage as coverage_tool
from crs.tools.common import (find_dictionary, fuzz_assets, import_seed_corpus_zip,
                              read_fuzzer_options)

ASAN = ("ERROR: AddressSanitizer: heap-buffer-overflow on address 0x123\n"
        "#0 0x123 in parse /src/parser.c:2:1\n")
# libFuzzer's report for a target that calls exit(): rc 77, no sanitizer diagnostic.
EXITED = ("==7== ERROR: libFuzzer: fuzz target exited\n"
          "    #0 0x1 in __sanitizer_print_stack_trace\n"
          "    #1 0x2 in fuzzer::PrintStackTrace()\n"
          "    #2 0x3 in fuzzer::Fuzzer::ExitCallback()\n")
UBSAN = ("/src/pcre2/src/pcre2_compile.c:9683:14: runtime error: signed integer overflow: "
         "9 * 65054 cannot be represented in type 'int'\n"
         "    #0 0x5 in get_branchlength /src/pcre2/src/pcre2_compile.c:9683:14\n"
         "    #1 0x6 in pcre2_compile_8 /src/pcre2/src/pcre2_compile.c:10405:3\n")


def area(area_id, filename, function, priority):
    return {"id": area_id, "kind": "source-file", "harness": "h", "files": [filename],
            "functions": [function], "priority": priority, "signals": [], "status": "open"}


def make_gate(tmp_path, monkeypatch, *, outcomes=None, triage=None, **env):
    monkeypatch.setenv("CRS_MAX_VARIANTS_PER_SIGNATURE", "1")
    monkeypatch.setenv("CRS_MAX_UNSUPPORTED_VARIANTS_PER_SIGNATURE", "1")
    for key, value in env.items():
        monkeypatch.setenv(key, str(value))
    candidates = tmp_path / "candidates"
    candidates.mkdir(exist_ok=True)
    submitted, runs = [], []
    outcomes = iter(outcomes or [(1, ASAN)] * 8)

    def runner(argv, **_kwargs):
        runs.append(argv)
        retcode, logs = next(outcomes)
        Path(argv[3], "retcode").write_text(str(retcode))
        Path(argv[3], "stderr.log").write_text(logs)
        return subprocess.CompletedProcess(argv, retcode % 256, "", "")

    gate = Promoter(
        candidates=candidates, official=tmp_path / "povs", evidence=tmp_path / "evidence",
        harness="parse", build_id="b", ledger=EvidenceLedger(tmp_path / "ledger.jsonl"),
        submit=lambda path: submitted.append(path.read_bytes()), budget=Budget(60),
        runner=runner, triage=triage,
    )
    return gate, candidates, submitted, runs


# --- A: phantom replay backlog ------------------------------------------------

def test_claim_sidecar_is_not_pending_backlog(tmp_path, monkeypatch):
    gate, candidates, _, _ = make_gate(tmp_path, monkeypatch, triage=lambda p: None)
    crash = candidates / "crash-deadbeef"
    crash.write_bytes(b"x")
    assert gate.raw_backlog() == 1
    info = crash.lstat()
    gate.processed_raw[crash] = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    assert gate.raw_backlog() == 0
    (candidates / "crash-deadbeef.claim.json").write_text("{}")
    (candidates / ".crash-partial.partial").write_bytes(b"x")
    assert gate.raw_backlog() == 0
    assert not candidate_file(candidates / "crash-deadbeef.claim.json", candidates)
    assert candidate_file(crash, candidates)


def test_reviewing_a_raw_crash_leaves_no_phantom_behind(tmp_path, monkeypatch):
    gate, candidates, submitted, _ = make_gate(tmp_path, monkeypatch, triage=lambda p: None)
    (candidates / "crash-1").write_bytes(b"one")
    gate.scan()  # stability observation
    gate.scan()  # review
    assert submitted == [b"one"]
    assert (candidates / "crash-1.claim.json").exists()
    assert gate.raw_backlog() == 0


def test_pause_is_released_after_max_pause_even_if_the_count_is_wrong(tmp_path, monkeypatch):
    gate, candidates, _, _ = make_gate(
        tmp_path, monkeypatch, triage=lambda p: None, CRS_RAW_BACKLOG_HIGH_WATER=2,
        CRS_RAW_BACKLOG_LOW_WATER=1, CRS_RAW_BACKLOG_MAX_PAUSE_SECONDS=10,
    )
    calls = []
    monkeypatch.setattr("crs.tools.fuzzer.pause", lambda h: calls.append("pause") or True)
    monkeypatch.setattr("crs.tools.fuzzer.resume", lambda h: calls.append("resume") or True)
    for index in range(3):
        (candidates / f"crash-{index}").write_bytes(bytes([index]))
    gate.update_backpressure()
    assert gate.raw_backpressure_paused
    gate.update_backpressure()
    assert calls == ["pause"]  # not drained yet, still within the allowed pause
    gate.raw_backpressure_paused_at -= 11
    gate.update_backpressure()
    assert not gate.raw_backpressure_paused
    assert calls[-1] == "resume"
    assert gate.ledger.records[-1]["action"] == "resume-forced"


def test_default_triage_is_skipped_when_the_build_is_not_present(tmp_path, monkeypatch):
    gate, _, _, _ = make_gate(tmp_path, monkeypatch)
    assert gate._default_triage(tmp_path / "nothing") is None


# --- Local triage of raw artifacts -------------------------------------------

def test_exit_crashes_are_resolved_locally_without_sidecar_replay(tmp_path, monkeypatch):
    gate, candidates, submitted, runs = make_gate(tmp_path, monkeypatch, triage=lambda p: (77, EXITED))
    first_path, second_path = candidates / "crash-a", candidates / "crash-b"
    first_path.write_bytes(b"a")
    second_path.write_bytes(b"b")
    first = gate.review(first_path)
    second = gate.review(second_path)
    assert runs == []
    assert first["status"] == "unresolved" and first["reason"].startswith("local triage")
    assert second["status"] == "duplicate" and "bare-crash" in second["reason"]
    assert gate.triage_counts["resolved_locally"] == 2
    assert submitted == []


def test_sanitizer_findings_still_get_two_sidecar_replays(tmp_path, monkeypatch):
    gate, candidates, submitted, runs = make_gate(tmp_path, monkeypatch, triage=lambda p: (1, ASAN))
    (candidates / "crash-a").write_bytes(b"a")
    assert gate.review(candidates / "crash-a")["status"] == "submitted"
    assert len(runs) == 2 and submitted == [b"a"]
    assert gate.triage_counts["replayed"] == 1


def test_authored_candidates_bypass_local_triage(tmp_path, monkeypatch):
    gate, candidates, submitted, runs = make_gate(tmp_path, monkeypatch, triage=lambda p: (0, "clean"))
    (candidates / "poc-1").write_bytes(b"p")
    assert gate.review(candidates / "poc-1")["status"] == "submitted"
    assert len(runs) == 2 and submitted == [b"p"]


def test_a_throwing_triage_falls_back_to_the_gate(tmp_path, monkeypatch):
    def broken(_path):
        raise OSError("no sandbox")
    gate, candidates, submitted, runs = make_gate(tmp_path, monkeypatch, triage=broken)
    (candidates / "crash-a").write_bytes(b"a")
    assert gate.review(candidates / "crash-a")["status"] == "submitted"
    assert len(runs) == 2


# --- Worker lane: capacity, time slices, usage (A knock-on, H) ----------------

def test_default_capacity_covers_a_full_area_map(tmp_path, monkeypatch):
    # Unmetered (no allocator): one worker per open area, up to the pool size.
    monkeypatch.delenv("CRS_MAX_WORKERS", raising=False)
    ctx = SimpleNamespace(source_dir=tmp_path, agent_work_dir=tmp_path, ledger=None)
    runner = WorkerRunner(ctx, "prefix")
    try:
        assert runner.capacity(open_areas=29, models_ok=True) == 6
        assert runner.capacity(open_areas=3, models_ok=True) == 3
    finally:
        runner.close()


def test_timed_out_worker_with_output_is_kept_as_completed(tmp_path):
    def fake_runner(prompt, **kwargs):
        return ClaudeResult(is_error=True, timed_out=True, text="found a frontier",
                            assistant_texts=["found a frontier"],
                            usage={"input_tokens": 10, "output_tokens": 4000})

    ctx = SimpleNamespace(source_dir=tmp_path, agent_work_dir=tmp_path,
                          ledger=SimpleNamespace(append=lambda record: None))
    runner = WorkerRunner(ctx, "prefix", runner=fake_runner)
    results = []
    try:
        task = {"id": "task-1", "worker_type": "source-hypothesis", "area_id": "a",
                "budget_seconds": 5, "output_paths": {"worker_seeds": str(tmp_path / "worker-seeds")}}
        runner.launch_or_poll([task])
        deadline = time.time() + 10
        while not results and time.time() < deadline:
            results = runner.launch_or_poll([])
            time.sleep(0.05)
    finally:
        runner.close()
    assert results and results[0]["status"] == "completed"
    assert results[0]["timed_out"] is True
    assert results[0]["model_summary"] == "found a frontier"
    assert results[0]["usage"]["output_tokens"] == 4000


def test_streamed_usage_survives_a_killed_session(monkeypatch, tmp_path):
    usage = {"input_tokens": 100, "output_tokens": 10, "cache_read_input_tokens": 5,
             "cache_creation_input_tokens": 0}
    events = [
        {"type": "system", "subtype": "init", "session_id": "s1"},
        {"type": "assistant", "session_id": "s1", "message": {"id": "m1", "role": "assistant",
            "content": [{"type": "text", "text": "working"}], "usage": usage}},
        # Same message id again (one event per content block): must not double count.
        {"type": "assistant", "session_id": "s1", "message": {"id": "m1", "role": "assistant",
            "content": [{"type": "tool_use", "id": "t", "name": "Bash", "input": {}}], "usage": usage}},
        {"type": "assistant", "session_id": "s1", "message": {"id": "m2", "role": "assistant",
            "content": [{"type": "text", "text": "more"}],
            "usage": {"input_tokens": 200, "output_tokens": 20}}},
    ]
    fake = tmp_path / "claude"
    fake.write_text("#!/usr/bin/env python3\nimport json, sys, time\n"
                    + "".join(f"print(json.dumps({event!r}), flush=True)\n" for event in events)
                    + "time.sleep(30)\n")
    fake.chmod(0o755)
    with monkeypatch.context() as context:
        context.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
        result = claude_node.run_claude_p("go", timeout=2)
    assert result.timed_out and result.is_error
    assert result.usage == {"input_tokens": 300, "output_tokens": 30,
                            "cache_read_input_tokens": 5, "cache_creation_input_tokens": 0}
    assert result.num_turns == 2
    assert result.text == "more"


# --- E: scheduler breadth, engagement cap, single re-queue --------------------

def test_every_area_is_visited_before_any_area_is_revisited(tmp_path):
    state = DiscoveryState(tmp_path / "state", "h", tmp_path)
    state.areas = [area(f"a{i}", f"f{i}.c", f"fn{i}", 200.0 if i == 0 else 60.0 - i)
                   for i in range(8)]
    scheduler = FinderScheduler(state, Budget(10_000))
    order = [scheduler.choose_work(capacity=1)[0]["area_id"] for _ in range(8)]
    assert sorted(order) == sorted(item["id"] for item in state.areas)
    assert order[0] == "a0"
    assert scheduler.choose_work(capacity=1)[0]["area_id"] == "a0"
    visits = {item["id"]: int(item.get("visits", 0)) for item in state.areas}
    assert visits["a0"] == 2 and all(count == 1 for key, count in visits.items() if key != "a0")
    state.persist()
    reloaded = DiscoveryState(tmp_path / "state", "h", tmp_path)
    assert {item["id"]: item.get("visits") for item in reloaded.areas}["a0"] == 2


def test_engagement_boost_is_capped_cumulatively(tmp_path):
    state = DiscoveryState(tmp_path / "state", "h", tmp_path)
    state.areas = [area("a", "t.c", "fn", 100.0)]
    scheduler = FinderScheduler(state, Budget(3600))
    scheduler.engagement_total_cap = 20.0
    for index in range(10):
        scheduler._apply_engagement_signal({"task_id": f"t{index}", "area_id": "a",
            "status": "completed", "give_up": False, "usage": {"output_tokens": 50000}})
    assert state.areas[0]["priority"] == 120.0
    assert state.areas[0]["engagement_boost"] == 20.0


def test_cheap_tier_failures_are_not_deferred_twice(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_MODEL_CASCADE", "true")
    state = DiscoveryState(tmp_path / "state", "h", tmp_path)
    state.areas = [area("a", "t.c", "fn", 80.0)]
    scheduler = FinderScheduler(state, Budget(3600))
    scheduler.observe_results([{
        "task_id": "t1", "status": "failed", "error": "timeout: killed at the slice",
        "model_tier": "cheap", "artifacts": [], "evidence": [], "progress_outcomes": [],
        "task_packet": {"worker_type": "coverage-reach", "area_id": "a"},
    }])
    assert len(scheduler.deferred_tasks) == 0
    assert len(scheduler._escalations) == 1


def test_escalation_tier_failure_is_deferred_only_once(tmp_path, monkeypatch):
    monkeypatch.delenv("CRS_MODEL_CASCADE", raising=False)
    state = DiscoveryState(tmp_path / "state", "h", tmp_path)
    state.areas = [area("a", "t.c", "fn", 80.0)]
    scheduler = FinderScheduler(state, Budget(3600))
    failure = {"task_id": "t1", "status": "failed", "error": "timeout: worker did not finish",
               "artifacts": [], "evidence": [],
               "task_packet": {"worker_type": "coverage-reach", "area_id": "a"}}
    scheduler.observe_results([failure])
    scheduler.observe_results([dict(failure, task_id="t2")])
    assert len(scheduler.deferred_tasks) == 1


# --- C: coverage backoff and unknown plateau -----------------------------------

def test_coverage_failure_backs_off_and_plateau_becomes_unknown(tmp_path, monkeypatch):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "seed").write_bytes(b"x")
    monkeypatch.setattr("crs.src.coverage_manager.corpus_dir", lambda _h: corpus)
    attempts = []

    def failing(harness, _corpus, *, out_dir):
        attempts.append(out_dir)
        raise SystemExit("coverage replay failed: out-of-memory")

    monkeypatch.setattr("crs.src.coverage_manager.coverage.generate", failing)
    manager = CoverageManager("parse", tmp_path / "cov")
    manager.interval = 60
    manager.plateau_seconds = 0
    manager.initial_snapshot()
    assert manager.failures == 1
    assert manager.is_plateau() and not manager.plateau_known()
    manager.maybe_snapshot("cadence")
    manager.maybe_snapshot("cadence")
    assert len(attempts) == 1  # backed off instead of retrying every tick
    assert manager.summarize_for_worker("a")["stale"] is True

    def ok(harness, _corpus, *, out_dir):
        out_dir.mkdir(parents=True, exist_ok=True)
        report = out_dir / f"{harness}.coverage.txt"
        report.write_text("r")
        (out_dir / f"{harness}.coverage.json").write_text(json.dumps(
            {"totals": {"lines": {"covered": 1, "count": 2}}, "files": []}))
        return report

    monkeypatch.setattr("crs.src.coverage_manager.coverage.generate", ok)
    manager.maybe_snapshot("forced", force=True)
    assert manager.failures == 0 and manager.plateau_known()
    assert manager.summarize_for_worker("a")["stale"] is False


def test_chunked_coverage_replay_skips_only_the_crashing_inputs(tmp_path, monkeypatch):
    script = tmp_path / "cov.py"
    script.write_text(
        "import os, sys, pathlib\n"
        "files = [a for a in sys.argv[1:] if not a.startswith('-')]\n"
        "for f in files:\n"
        "    if b'BAD' in pathlib.Path(f).read_bytes():\n"
        "        sys.exit(1)\n"
        "pathlib.Path(os.environ['LLVM_PROFILE_FILE']).write_bytes(b'prof')\n")
    harness = tmp_path / "harness"
    harness.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
    harness.chmod(harness.stat().st_mode | stat.S_IEXEC)
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    for index in range(7):
        (corpus / f"in{index}").write_bytes(b"BAD" if index == 3 else b"ok%d" % index)
    monkeypatch.setenv("CRS_COVERAGE_CHUNK", "4")
    out = tmp_path / "out"
    out.mkdir()
    profraws, skipped = coverage_tool._collect_profiles(harness, corpus, out_dir=out, harness="h",
                                                        budget=Budget(60))
    assert skipped == 1
    assert len(profraws) >= 2
    assert all(path.read_bytes() == b"prof" for path in profraws)


# --- B: corpus pipeline --------------------------------------------------------

def _corpus(tmp_path, monkeypatch):
    live = tmp_path / "corpus"
    live.mkdir(exist_ok=True)
    monkeypatch.setattr(corpus_manager, "corpus_dir", lambda _h: live)

    def no_build(_h):
        raise SystemExit("no build here")

    monkeypatch.setattr(corpus_manager, "_harness_binary", no_build)
    return live


def test_merge_failure_restores_pending_and_backs_off(tmp_path, monkeypatch):
    _corpus(tmp_path, monkeypatch)
    monkeypatch.setenv("CRS_MERGE_BATCH", "2")
    calls = []

    def failing(_h, batch):
        calls.append(sorted(p.name for p in Path(batch).iterdir()))
        raise RuntimeError("seed merge failed (71)")

    monkeypatch.setattr(corpus_manager.fuzzer, "add_seeds", failing)
    manager = CorpusManager("h", tmp_path / "state")
    for index in range(5):
        (tmp_path / f"in{index}").write_bytes(b"seed-%d" % index)
    manager.import_generator_outputs([tmp_path / f"in{index}" for index in range(5)])
    assert manager.flush_pending() == 0
    assert len(calls) == 1 and len(calls[0]) == 2
    assert manager.merge_failures == 1 and manager.pending_count() == 5
    assert "seed merge failed" in manager.last_flush_error
    assert manager.flush_pending() == 0 and len(calls) == 1  # inside the backoff window
    assert manager.last_flush_error is None
    manager.merge_backoff_until = 0.0
    merged = []
    monkeypatch.setattr(corpus_manager.fuzzer, "add_seeds",
                        lambda _h, batch: merged.append(len(list(Path(batch).iterdir()))) or 2)
    manager.flush_pending()
    assert merged == [2] and manager.pending_count() == 3 and manager.merge_failures == 0


def test_live_corpus_minimization_runs_in_background_when_due(tmp_path, monkeypatch):
    live = _corpus(tmp_path, monkeypatch)
    (live / "a").write_bytes(b"a")
    monkeypatch.setenv("CRS_CORPUS_MINIMIZE_MIN_FILES", "1")
    monkeypatch.setenv("CRS_CORPUS_MINIMIZE_SECONDS", "60")
    called = []
    monkeypatch.setattr(corpus_manager.fuzzer, "minimize_live_corpus",
                        lambda h: called.append(h) or (1, 1))
    manager = CorpusManager("h", tmp_path / "state")
    assert manager.maybe_minimize() is True
    manager._minimize_thread.join(5)
    assert called == ["h"] and manager.last_minimize_result == (1, 1)
    assert manager.maybe_minimize() is False


def test_merge_flags_carry_an_explicit_rss_limit(monkeypatch):
    from crs.tools import fuzzer
    monkeypatch.setenv("CRS_MERGE_RSS_LIMIT_MB", "4096")
    flags = fuzzer._merge_flags()
    assert "-rss_limit_mb=4096" in flags and "-timeout=25" in flags


def test_afl_queue_entries_are_batched_and_deduped(tmp_path, monkeypatch):
    out = tmp_path / "afl-out" / "h"
    (out / "main" / "queue").mkdir(parents=True)
    (out / "sec1" / "queue").mkdir(parents=True)
    monkeypatch.setattr(afl, "AFL_OUT_ROOT", tmp_path / "afl-out")
    (out / "main" / "queue" / "id:000000").write_bytes(b"same")
    (out / "sec1" / "queue" / "id:000000").write_bytes(b"same")
    (out / "main" / "queue" / "id:000001").write_bytes(b"other")
    seen: set[str] = set()
    assert len(afl.new_queue_entries("h", seen, limit=1)) == 1
    assert len(afl.new_queue_entries("h", seen, limit=10)) == 1
    assert afl.new_queue_entries("h", seen) == []


# --- G: project fuzzing assets ------------------------------------------------

def test_project_dictionary_options_and_seed_archive_are_discovered(tmp_path):
    build = tmp_path / "out"
    build.mkdir()
    (build / "customfuzz3.options").write_text("[libfuzzer]\nmax_len = 4096\ntimeout_exitcode=0\n")
    (build / "sql.dict").write_text('keyword_SELECT="SELECT"\n')
    with zipfile.ZipFile(build / "customfuzz3_seed_corpus.zip", "w") as archive:
        archive.writestr("a.sql", "SELECT 1;")
        archive.writestr("b.sql", "SELECT 2;")
        archive.writestr("dir/", "")
    assets = fuzz_assets(build, "customfuzz3")
    assert assets["dict"] == build / "sql.dict" and assets["max_len"] == 4096
    assert read_fuzzer_options(build, "customfuzz3")["timeout_exitcode"] == "0"
    corpus = tmp_path / "corpus"
    assert import_seed_corpus_zip(build, "customfuzz3", corpus) == 2
    assert import_seed_corpus_zip(build, "customfuzz3", corpus) == 0
    (build / "other.dict").write_text("x\n")
    assert find_dictionary(build, "customfuzz3") is None  # two dictionaries, none named
    (build / "customfuzz3.options").write_text("[libfuzzer]\ndict = sql.dict\n")
    assert find_dictionary(build, "customfuzz3") == build / "sql.dict"
    assert fuzz_assets(tmp_path / "missing", "h") == {"dict": None, "max_len": None, "options": {}}


def test_supervisor_feeds_the_project_dictionary_to_both_engines(tmp_path, monkeypatch):
    build = tmp_path / "out"
    build.mkdir()
    (build / "h.dict").write_text("x\n")
    (build / "h.options").write_text("[libfuzzer]\nmax_len=2048\n")
    monkeypatch.setattr(fuzz_supervisor, "resolve_build_dir", lambda variant, explicit: build)
    monkeypatch.setattr(fuzz_supervisor, "corpus_dir", lambda h: tmp_path / "corpus")
    monkeypatch.setattr(fuzz_supervisor, "available_cpus", lambda: list(range(16)))
    starts = {}

    def lib_start(harness, **kwargs):
        starts["lib"] = kwargs
        return 0

    def afl_start(harness, **kwargs):
        starts["afl"] = kwargs
        return 0

    monkeypatch.setattr(fuzz_supervisor.fuzzer, "start", lib_start)
    monkeypatch.setattr(fuzz_supervisor.afl, "start", afl_start)
    supervisor = FuzzSupervisor("h", use_afl=True)
    supervisor.start_all()
    assert starts["lib"]["dict_path"] == build / "h.dict" and starts["lib"]["max_len"] == 2048
    assert starts["afl"]["dict_path"] == build / "h.dict"


# --- F: project scoping -------------------------------------------------------

def test_project_root_prefers_the_harness_directory_over_engine_checkouts(tmp_path, monkeypatch):
    src = tmp_path / "src"
    for index in range(30):
        path = src / "fuzztest" / "centipede" / f"f{index}.cc"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("int request;")
    (src / "sqlite3" / "test").mkdir(parents=True)
    (src / "sqlite3" / "test" / "customfuzz3.c").write_text('#include "sqlite3.h"\nint LLVMFuzzerTestOneInput(){}')
    (src / "sqlite3" / "sqlite3.c").write_text("int x;")
    (src / "aflplusplus").mkdir()
    (src / "aflplusplus" / "afl-fuzz.c").write_text("int customfuzz3;")
    (src / "build.sh").write_text("")
    assert detect_project_root(src, "customfuzz3") == src / "sqlite3"
    assert detect_project_root(src, "nomatch") == src / "sqlite3"  # largest non-engine child
    paths = list(_bounded_source_paths(src))
    assert paths and not any("fuzztest" in str(p) or "aflplusplus" in str(p) for p in paths)
    monkeypatch.setenv("CRS_PROJECT_DIR", str(src / "sqlite3" / "test"))
    assert detect_project_root(src, "customfuzz3") == src / "sqlite3" / "test"
    monkeypatch.delenv("CRS_PROJECT_DIR")
    (src / "configure").write_text("")
    assert detect_project_root(src, "customfuzz3") == src


def test_engine_checkouts_are_toolchain_files():
    is_toolchain = DiscoveryState._is_toolchain_file
    assert is_toolchain("fuzztest/centipede/blob_file.cc")
    assert is_toolchain("honggfuzz/libhfuzz/x.c")
    assert is_toolchain("llvm-project/compiler-rt/x.c")
    assert not is_toolchain("sqlite3/bld/sqlite3.c")
    assert not is_toolchain("src/wafl/parser.c")
    assert {"fuzztest", "centipede", "honggfuzz"} <= TOOLCHAIN_DIRS


def test_recon_scans_large_files_and_ranks_dangerous_files_first(tmp_path):
    src = tmp_path / "src"
    project = src / "proj"
    project.mkdir(parents=True)
    big = "int f(){\n" + "  strcpy(a,b);\n" * 20 + "}\n" + ("// pad\n" * 60000)
    assert len(big) > 256 * 1024
    (project / "amalgam.c").write_text(big)
    (project / "aaa_small.c").write_text("void g(){ malloc(1); }\n")
    recon = ReconManager(src, tmp_path / "state", "b", codeql_db=tmp_path / "no", harness="h",
                         project_dir=project)
    findings = recon.run()
    files = [item["file"] for item in findings]
    assert files[0] == "proj/amalgam.c"
    assert files.count("proj/amalgam.c") <= recon.max_findings_per_file
    assert "proj/aaa_small.c" in files
    scores = recon.score_vulnerability_patterns()
    assert scores["proj/amalgam.c"] > scores["proj/aaa_small.c"]


def test_grammar_comes_from_the_project_not_engine_sources(tmp_path, monkeypatch):
    src = tmp_path / "src"
    project = src / "sqlite3"
    (project / "test").mkdir(parents=True)
    (project / "test" / "customfuzz3.c").write_text(
        '#include "sqlite3.h"\nint LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n){return 0;}\n')
    engine = src / "fuzztest" / "centipede"
    engine.mkdir(parents=True)
    for index in range(10):
        (engine / f"r{index}.cc").write_text("// http request regex pcre\n")
    recon = ReconManager(src, tmp_path / "state", "b", codeql_db=tmp_path / "no",
                         harness="customfuzz3", project_dir=project)
    recon.detect_format([])
    assert recon.format_grammar == "sql"
    # Without an explicit project directory the harness source's includes decide.
    recon2 = ReconManager(src, tmp_path / "state2", "b", codeql_db=tmp_path / "no",
                          harness="customfuzz3")
    recon2.detect_format([])
    assert recon2.format_grammar == "sql"
    monkeypatch.setenv("CRS_FORMAT_GRAMMAR", "json")
    recon2.detect_format([])
    assert recon2.format_grammar == "json"


# --- I: UBSan readiness --------------------------------------------------------

def test_ubsan_findings_get_a_class_a_location_and_a_signature():
    assert normalize_ubsan_kind(
        "signed integer overflow: 9 * 65054 cannot be represented in type 'int'"
    ) == "ubsan-signed-integer-overflow"
    assert classify(1, UBSAN)[:2] == ("reproduced", "ubsan-signed-integer-overflow")
    assert classify(0, UBSAN)[0] == "reproduced"
    manifestation = parse_manifestation(UBSAN)
    assert manifestation["sanitizer_class"] == "ubsan-signed-integer-overflow"
    assert manifestation["faulting_location"] == "/src/pcre2/src/pcre2_compile.c:9683"
    assert manifestation["faulting_function"] == "get_branchlength"
    signature = replay_signature(manifestation, "pcre2_fuzzer")
    assert signature and signature["sanitizer_class"].startswith("ubsan-")
    bare = parse_manifestation("x.c:4:2: runtime error: index 5 out of bounds for type 'int [4]'")
    assert bare["sanitizer_class"] == "ubsan-index-out-of-bounds-for-type"
    assert bare["faulting_location"] == "x.c:4"


# --- D and controller wiring ---------------------------------------------------

def _make_controller(tmp_path, scheduler, coverage):
    ctx = SimpleNamespace(agent_work_dir=tmp_path, seeds=[], diffs=[], budget=Budget(30),
                          ledger=SimpleNamespace(records=[]))
    areas = [{"id": "a", "status": "open"}]
    pieces = {
        "fuzzers": SimpleNamespace(start_all=lambda: None, poll=lambda: None, stop=lambda: None,
                                   snapshot=lambda: {"libfuzzer": {"alive": True}}),
        "corpus": SimpleNamespace(import_boot_seeds=lambda seeds: 0, import_worker_seeds=lambda s: 0,
                                  import_failed_pov_attempt=lambda path: True, flush_pending=lambda: 0),
        "coverage": coverage,
        "state": SimpleNamespace(areas=areas, found_families=[], reach_records=[],
                                 create_initial_areas=lambda diffs: None, mark_found=lambda f: None,
                                 persist=lambda: None, open_areas=lambda: areas),
        "scheduler": scheduler,
        "workers": SimpleNamespace(active_count=lambda: 0, launch_or_poll=lambda tasks: [],
                                   close=lambda: None),
        "health": SimpleNamespace(write_record=lambda *args: None,
                                  record_error=lambda name, exc: None, errors=[]),
    }
    return SupervisedFinderController(ctx, components=pieces, tick_seconds=0)


def test_unknown_plateau_never_reaches_the_scheduler_and_stop_reason_is_honest(tmp_path):
    seen = []

    class Scheduler:
        stop_reason = ""

        def choose_work(self, active, **kwargs):
            seen.append(kwargs.get("plateau"))
            return []

        def should_stop(self):
            return False

    coverage = SimpleNamespace(latest={}, initial_snapshot=lambda: {},
                               maybe_snapshot=lambda *args, **kwargs: {},
                               is_plateau=lambda: True, plateau_known=lambda: False)
    controller = _make_controller(tmp_path, Scheduler(), coverage)
    controller.start_core_services()
    controller.tick_once()
    assert seen == [False]
    controller.drain_and_shutdown()
    record = json.loads((tmp_path / "state" / "stopping_record.json").read_text())
    assert record["reason"] == "external_stop" and record["stop_reason"] == ""
    controller.scheduler.stop_reason = "self_stop_plateau"
    controller.drain_and_shutdown()
    record = json.loads((tmp_path / "state" / "stopping_record.json").read_text())
    assert record["reason"] == "self_stop_plateau"


def test_health_record_exposes_pipeline_liveness(tmp_path, monkeypatch):
    monkeypatch.setattr("crs.src.health.shutil.disk_usage",
                        lambda _path: SimpleNamespace(free=10**12, used=1))
    coverage = SimpleNamespace(latest={}, failures=3, plateau_known=lambda: False)
    corpus = SimpleNamespace(merge_failures=2, pending_count=lambda: 7)
    promoter = SimpleNamespace(raw_backlog=lambda: 0, triage_counts={"resolved_locally": 9})
    monitor = HealthMonitor(tmp_path, SimpleNamespace(snapshot=lambda: {}), None,
                            coverage=coverage, corpus=corpus, promoter=promoter)
    record = monitor.write_record(force=True)
    assert record["coverage_failures"] == 3 and record["coverage_stale"] is True
    assert record["corpus_merge_failures"] == 2 and record["corpus_pending"] == 7
    assert record["local_triage"] == {"resolved_locally": 9}


# --- Research-backed additions (2026): targeted fuzzing slot, coverage report hand-off ---

def test_focus_slot_replaces_value_profile_and_returns_to_it(tmp_path, monkeypatch):
    starts, stopped = [], []
    supervisor = FuzzSupervisor("h", use_afl=False, state_root=tmp_path)
    supervisor.plan = {"libfuzzer": [0, 1], "afl": [], "sides": {
        "value-profile": ([2, 3], ["-use_value_profile=1"], None)}}
    monkeypatch.setattr(supervisor, "_start_side",
                        lambda name, cpus, extra, dictionary=None, corpus=None:
                        starts.append((name, tuple(cpus), tuple(extra), corpus)))
    monkeypatch.setattr(supervisor, "_stop_side", lambda name: stopped.append(name))
    assert supervisor.focus("get_branchlength") is True
    assert supervisor.focus_function == "get_branchlength"
    assert starts[-1][0] == "target-focus" and starts[-1][1] == (2, 3)
    assert "-focus_function=get_branchlength" in starts[-1][2] and "-use_value_profile=1" in starts[-1][2]
    assert starts[-1][3] is not None and Path(starts[-1][3]).is_dir()  # private near-miss corpus
    assert "value-profile" in stopped
    assert supervisor.focus("get_branchlength") is False  # unchanged target: no restart churn
    assert supervisor.focus(None) is True
    assert supervisor.focus_function is None and starts[-1][0] == "value-profile"
    assert supervisor.snapshot()["focus_function"] is None
    # No side slot planned (small machines): focusing is a no-op, never an error.
    bare = FuzzSupervisor("h", use_afl=False)
    bare.plan = {"libfuzzer": [0], "afl": [], "sides": {}}
    assert bare.focus("fn") is False


def test_controller_aims_the_focus_slot_at_the_best_open_reach_record(tmp_path):
    aimed = []

    class Fuzzers:
        def start_all(self): pass
        def poll(self): pass
        def stop(self): pass
        def snapshot(self): return {"libfuzzer": {"alive": True}}
        def focus(self, function):
            aimed.append(function)
            return True

    class Scheduler:
        stop_reason = ""
        def choose_work(self, active, **kwargs): return []
        def should_stop(self): return False

    coverage = SimpleNamespace(latest={}, initial_snapshot=lambda: {},
                               maybe_snapshot=lambda *args, **kwargs: {},
                               is_plateau=lambda: False)
    controller = _make_controller(tmp_path, Scheduler(), coverage)
    controller.fuzzers = Fuzzers()
    controller.ctx.harness = "customfuzz3"
    controller.state.reach_records = [{"id": "r1", "area_id": "a", "status": "open",
                                       "target_function": "shell_error_context"}]
    controller.state.open_reach_records = lambda: [controller.state.reach_records[0]]
    controller.state.areas[0]["functions"] = ["rot13func"]
    controller.focus_seconds = 60
    controller.tick_once()
    controller.tick_once()  # inside the cadence: no re-aim
    assert aimed == ["shell_error_context"]
    controller.state.open_reach_records = lambda: []
    controller._last_focus_at = float("-inf")
    controller.tick_once()
    assert aimed[-1] == "rot13func"
    controller.state.areas[0]["functions"] = []
    controller._last_focus_at = float("-inf")
    controller.tick_once()
    assert aimed[-1] is None


def test_worker_coverage_summary_points_at_the_annotated_report(tmp_path):
    manager = CoverageManager("parse", tmp_path / "cov")
    manager.latest = {"id": "3", "path": "/work/agent/coverage_snapshots/0003-cadence/parse.coverage.txt",
                      "covered": 1, "total": 2, "frontier": []}
    assert manager.summarize_for_worker("a")["report"].endswith("parse.coverage.txt")


def test_large_amalgamation_gets_an_area_and_is_resolvable(tmp_path, monkeypatch):
    """sqlite3.c (~9 MB) must become an area AND be readable by workers.

    The area map skipped files over 2 MiB and the context retriever rejected
    them, so for SQLite — whose whole engine is one amalgamation — workers were
    never aimed at the code that holds the bugs. Both bounds now reach 16 MiB.
    """
    from crs.src import area_planner
    from crs.src.context_retriever import SourceContextRetriever

    for key in ("CRS_AREA_MAX_FILE_BYTES", "CRS_AREA_SCAN_BYTES", "CRS_SOURCE_READ_MAX_BYTES",
                "CRS_RECON_MAX_FILE_BYTES", "CRS_PROJECT_DIR"):
        monkeypatch.delenv(key, raising=False)
    src = tmp_path / "src"
    proj = src / "sqlite3"
    proj.mkdir(parents=True)
    (src / "aflplusplus").mkdir()
    (src / "aflplusplus" / "afl.c").write_text("int main(void){return 0;}\n")
    deep = ("static int pad(void){return 0;}\n" * 140000
            + "int sqlite3VdbeExec(void *p){\n  memcpy(dst, src, nByte);\n  return 0;\n}\n"
            + "static int tail(void){return 1;}\n" * 140000)
    (proj / "sqlite3.c").write_text(deep)
    (proj / "ossfuzz.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, long n){sqlite3VdbeExec(0);return 0;}\n")
    assert (proj / "sqlite3.c").stat().st_size > 8 * 1024 * 1024

    root = area_planner.detect_project_root(src, "ossfuzz")
    assert root.name == "sqlite3"
    areas = area_planner.plan_areas("ossfuzz", src, None, project_dir=root)
    files = {f for area in areas for f in area["files"]}
    assert any(f.endswith("sqlite3.c") for f in files)

    retriever = SourceContextRetriever(src)
    excerpts = retriever.retrieve({"files": ["sqlite3/sqlite3.c"], "functions": ["sqlite3VdbeExec"]})
    assert excerpts, "worker got no source for the amalgamation"
    assert "sqlite3VdbeExec" in excerpts[0]["text"]
    assert len(excerpts[0]["text"].encode()) <= retriever.max_bytes
