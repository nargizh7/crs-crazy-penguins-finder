"""Enforcement tests for the 2026-09-29 spec-conformance pass (R-20..R-63)."""
import json
import stat
import sys
from types import SimpleNamespace

from crs.src import corpus_manager, fuzz_supervisor
from crs.src.candidate_claims import parse_manifestation, replay_signature, semantic_cluster
from crs.src.corpus_manager import CorpusManager
from crs.src.discovery_state import DiscoveryState
from crs.src.fuzz_supervisor import FuzzSupervisor
from crs.src.limits import Budget
from crs.src.model_router import ModelRouter
from crs.src.promotion import classify
from crs.src.scheduler import FinderScheduler
from crs.src.worker_runner import WorkerRunner
from crs.tools import afl, fuzzer

UAF_LOG = """==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x602 at pc 0x55 bp 0x1
READ of size 4 at 0x602 thread T0
    #0 0x55d in parse_obj /src/proj/json.c:10:3
    #1 0x55e in parse_doc /src/proj/json.c:40:3
    #2 0x55f in LLVMFuzzerTestOneInput /src/proj/fuzz.c:7:1
freed by thread T0 here:
    #0 0x560 in free
    #1 0x561 in release_obj /src/proj/obj.c:5:1
previously allocated by thread T0 here:
    #0 0x562 in malloc
    #1 0x563 in new_obj /src/proj/obj.c:2:1
SUMMARY: AddressSanitizer: heap-use-after-free /src/proj/json.c:10:3 in parse_obj
"""


# --- R-30: resource exhaustion is never promoted; classes use evaluator names ---
def test_asan_out_of_memory_is_not_a_reproduced_crash():
    for headline in ("out of memory: allocator is trying to allocate 0x100000000 bytes",
                     "allocator is out of memory trying to allocate 0x100 bytes"):
        assert classify(1, f"==1==ERROR: AddressSanitizer: {headline}\n")[0] == "unresolved"


def test_asan_classes_are_normalized_like_the_evaluator():
    cases = {
        "requested allocation size 0xffff (0x1 after adjustments) exceeds maximum supported size": "allocation-size-too-big",
        "memcpy-param-overlap: memory ranges [0x1,0x2) and [0x1,0x3) overlap": "memcpy-param-overlap",
        "negative-size-param: (size=-1)": "negative-size-param",
        "attempting double-free on 0x1 in thread T0": "double-free",
        "dynamic-stack-buffer-overflow on address 0x1": "dynamic-stack-buffer-overflow",
        "SEGV on unknown address 0x000000000000": "SEGV",
    }
    for headline, expected in cases.items():
        status, observed, _ = classify(1, f"==1==ERROR: AddressSanitizer: {headline}\n")
        assert (status, observed) == ("reproduced", expected)


# --- R-31: precise identity reads the indented crash frame; steering is richer ---
def test_indented_asan_frames_give_a_precise_faulting_location():
    manifestation = parse_manifestation(UAF_LOG)
    assert manifestation["faulting_location"] == "/src/proj/json.c:10"
    assert manifestation["faulting_function"] == "parse_obj"
    signature = replay_signature(manifestation, "fuzz")
    assert set(signature) == {"digest", "harness", "sanitizer_class", "faulting_location",
                              "access_type", "access_size", "project_frames", "caller_site"}


def test_semantic_cluster_carries_path_allocation_and_lifetime():
    cluster = semantic_cluster(parse_manifestation(UAF_LOG), {"area_id": "area-json"})
    assert cluster["call_path"][:2] == ["parse_obj", "parse_doc"]
    assert cluster["allocation_site"] == "new_obj@/src/proj/obj.c"
    assert cluster["lifetime_object"] == "release_obj@/src/proj/obj.c"
    assert cluster["coverage_frontier"] == "area-json"


# --- R-58: siblings are listed in the Patcher bundle, never deduplicated away ---
def test_handoff_bundle_lists_sibling_povs(tmp_path):
    from crs.src.candidates import EvidenceLedger
    from crs.src.promotion import Promoter
    ledger = EvidenceLedger(tmp_path / "ledger.jsonl")
    submitted = []
    promoter = Promoter(candidates=tmp_path / "cand", official=tmp_path / "povs",
        evidence=tmp_path / "evidence" / "proofs", harness="fuzz", build_id="b", ledger=ledger,
        submit=lambda _path: None, budget=Budget(60), submit_evidence=submitted.append)
    cluster = {"digest": "cluster-1"}
    for digest in ("a" * 64, "b" * 64):
        ledger.append({"kind": "proof", "status": "submitted", "input_sha256": digest,
                       "semantic_cluster": cluster, "observed_manifestation": {"faulting_function": "f"}})
    handoff = tmp_path / "evidence" / "handoff" / f"{'a' * 64}.json"
    handoff.parent.mkdir(parents=True)
    handoff.write_text(json.dumps({"candidate_id": "a" * 64, "associated_sibling_povs": []}))
    promoter.pending_evidence["a" * 64] = handoff
    promoter.flush_evidence_handoffs()
    bundle = json.loads(handoff.read_text())
    assert bundle["associated_sibling_povs"][0]["candidate_id"] == "b" * 64
    assert bundle["associated_sibling_povs"][0]["relation"] == "same-semantic-cluster"
    assert submitted == [handoff]


# --- R-62: refusals and rate limits rest a model; they never end model work ---
def test_rate_limited_model_recovers_after_cooldown(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "primary")
    monkeypatch.delenv("CRS_MODEL_FALLBACK", raising=False)
    now = [0.0]
    healthy = SimpleNamespace(text="CANARY_OK", stderr="", is_error=False)
    router = ModelRouter(lambda *_args: healthy, clock=lambda: now[0])
    router.run_canaries()
    limited = SimpleNamespace(text="HTTP 429 Too Many Requests", stderr="", is_error=True)
    assert router.is_rate_limited(limited)
    router.record_result("coverage-reach", "primary", limited)
    assert not router.can_start()
    now[0] += 61
    assert router.can_start()
    assert router.choose_model("coverage-reach") == "primary"


def test_ordinary_prose_is_not_a_refusal():
    prose = SimpleNamespace(text="I cannot assist further without the debug build.", stderr="")
    assert not ModelRouter.is_refusal(prose)


def test_alternate_pass_rotates_reasoning_lanes_only(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "primary")
    monkeypatch.setenv("CRS_MODEL_GENERATOR", "writer")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "fallback")
    router = ModelRouter()
    router.set_pass_variant(True)
    assert router.choose_model("coverage-reach") == "fallback"
    assert router.choose_model("seed-generator", {"iteration": 1}) == "writer"


# --- R-20/R-22: AFL on by default, collected and watched; restart only what died ---
def test_afl_is_enabled_by_default(monkeypatch):
    monkeypatch.delenv("CRS_ENABLE_AFL", raising=False)
    assert FuzzSupervisor("target").use_afl


def test_afl_crashes_reach_the_gate_and_dead_afl_restarts(monkeypatch):
    calls = []
    staged = []
    supervisor = FuzzSupervisor("target", use_afl=True)
    supervisor.afl_active = True
    supervisor.plan = {"libfuzzer": [0], "afl": [1], "sides": {}}
    supervisor.corpus = SimpleNamespace(import_afl_queue=lambda paths: staged.extend(paths) or len(paths))
    monkeypatch.setattr(fuzz_supervisor.fuzzer, "_read_state", lambda _h: {"pid": 10})
    monkeypatch.setattr(fuzz_supervisor.fuzzer, "_alive", lambda _pid: True)
    monkeypatch.setattr(fuzz_supervisor.afl, "_read_state", lambda _h: {"pids": [11]})
    monkeypatch.setattr(fuzz_supervisor.afl, "_alive", lambda _pid: False)
    monkeypatch.setattr(fuzz_supervisor.afl, "_collect_crashes", lambda h, out: calls.append("collect") or 0)
    monkeypatch.setattr(fuzz_supervisor.afl, "new_queue_entries",
                        lambda h, seen, limit: calls.append("sync") or ["queue-entry"])
    monkeypatch.setattr(fuzz_supervisor.afl, "start", lambda h: calls.append("afl-start") or 0)
    monkeypatch.setattr(supervisor, "start_libfuzzer", lambda: calls.append("lib-start"))
    supervisor.poll()
    assert calls == ["collect", "sync", "afl-start"]
    # AFL's queue is staged through the corpus manager, never copied raw into the corpus.
    assert staged == ["queue-entry"]
    assert not hasattr(afl, "_sync_queue_to_corpus")


def test_dead_primary_restarts_alone_once_planned(monkeypatch):
    calls = []
    supervisor = FuzzSupervisor("target", use_afl=False)
    supervisor.plan = {"libfuzzer": [0], "afl": [], "sides": {}}
    monkeypatch.setattr(fuzz_supervisor.fuzzer, "_read_state", lambda _h: {"pid": 10})
    monkeypatch.setattr(fuzz_supervisor.fuzzer, "_alive", lambda _pid: False)
    monkeypatch.setattr(supervisor, "start_libfuzzer", lambda: calls.append("lib"))
    monkeypatch.setattr(supervisor, "start_all", lambda: calls.append("all"))
    supervisor.poll()
    assert calls == ["lib"]


def test_crashing_side_instance_restarts_with_backoff_and_never_gives_up(monkeypatch):
    supervisor = FuzzSupervisor("target", use_afl=False)
    supervisor.plan = {"libfuzzer": [0], "afl": [], "sides": {"value-profile": ([1], [], None)}}
    supervisor.side_processes["value-profile"] = SimpleNamespace(poll=lambda: 1, returncode=1)
    starts = []
    now = [1000.0]
    monkeypatch.setattr(fuzz_supervisor.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(fuzz_supervisor.fuzzer, "_read_state", lambda _h: {"pid": 10})
    monkeypatch.setattr(fuzz_supervisor.fuzzer, "_alive", lambda _pid: True)
    monkeypatch.setattr(supervisor, "start_side", lambda name: starts.append(name))
    for _ in range(10):  # one 2 s tick after another: a single restart, not ten
        supervisor.poll()
    assert len(starts) == 1
    waits = []
    for _ in range(12):  # each consecutive failure doubles the wait, up to the maximum
        waits.append(supervisor.restart_at["value-profile"] - now[0])
        now[0] = supervisor.restart_at["value-profile"]
        supervisor.poll()
    assert len(starts) == 13
    assert waits[:3] == [30.0, 60.0, 120.0]
    assert max(waits) == supervisor.restart_max_seconds


# --- R-20 / §7: agents cannot stop the always-on fuzzers ---
def test_agents_cannot_stop_supervised_fuzzers(monkeypatch):
    monkeypatch.setenv("CRS_FUZZ_LIFECYCLE_OWNER", "runtime")
    stopped = []
    monkeypatch.setattr(fuzzer, "stop", lambda *a, **k: stopped.append("lib") or 0)
    monkeypatch.setattr(afl, "stop", lambda *a, **k: stopped.append("afl") or 0)
    monkeypatch.setattr(fuzzer, "status", lambda *a, **k: 0)
    assert fuzzer.main(["stop", "--harness", "h"]) == 2
    assert fuzzer.main(["--harness", "h", "--merge"]) == 2
    assert afl.main(["stop", "--harness", "h"]) == 2
    assert fuzzer.main(["status", "--harness", "h"]) == 0
    assert stopped == []


# --- R-23/R-40/R-01: crashing seeds become candidates instead of vanishing in merge ---
def test_crashing_and_slow_seeds_are_routed_before_merge(tmp_path, monkeypatch):
    script = tmp_path / "harness.py"
    script.write_text("""import sys, pathlib
prefix = next(a.split('=', 1)[1] for a in sys.argv if a.startswith('-artifact_prefix='))
for name in [a for a in sys.argv[1:] if not a.startswith('-')]:
    data = pathlib.Path(name).read_bytes()
    if data.startswith(b'CRASH'):
        pathlib.Path(prefix + 'crash-x').write_bytes(data); sys.exit(1)
    if data.startswith(b'SLOW'):
        pathlib.Path(prefix + 'timeout-x').write_bytes(data); sys.exit(1)
""")
    harness = tmp_path / "harness"
    harness.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
    harness.chmod(harness.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setattr(corpus_manager, "_harness_binary", lambda _h: harness)
    monkeypatch.setattr(corpus_manager, "corpus_dir", lambda _h: tmp_path / "corpus")
    merged = []
    monkeypatch.setattr(corpus_manager.fuzzer, "add_seeds",
        lambda _h, pending: merged.extend(p.read_bytes() for p in pending.iterdir()) or len(merged))
    candidates = tmp_path / "candidates"
    manager = CorpusManager("h", tmp_path / "state", candidates=candidates)
    for index, data in enumerate((b"CRASH-1", b"good", b"SLOW-1")):
        (tmp_path / f"in{index}").write_bytes(data)
    manager.import_generator_outputs([tmp_path / f"in{index}" for index in range(3)])
    manager.flush_pending()
    assert merged == [b"good"]
    assert [p.read_bytes() for p in candidates.glob("crash-screened-*")] == [b"CRASH-1"]
    assert [p.read_bytes() for p in (tmp_path / "state" / "corpus-deferred").iterdir()] == [b"SLOW-1"]


# --- R-26/R-57: breadth-first passes; found families revisited; never self-stop ---
def area(identifier, priority, status="open"):
    return {"id": identifier, "kind": "source", "harness": "h", "files": [f"{identifier}.c"],
            "functions": [], "priority": priority, "signals": [], "status": status}


def test_pass_visits_fresh_areas_before_found_families(tmp_path):
    state = DiscoveryState(tmp_path / "state", "h")
    state.areas = [area("found", 100.0, "deprioritized"), area("a", 50.0), area("b", 40.0)]
    scheduler = FinderScheduler(state, Budget(10_000))
    first_pass = [scheduler.choose_work(capacity=1)[0]["area_id"] for _ in range(2)]
    assert first_pass == ["a", "b"]
    # Found-family areas return on every third pass, so siblings are not starved.
    seen = [scheduler.choose_work(capacity=1)[0]["area_id"] for _ in range(8)]
    assert "found" in seen


def test_stalled_pass_escalates_and_emits_rotation(tmp_path):
    state = DiscoveryState(tmp_path / "state", "h")
    state.areas = [area("a", 50.0)]
    scheduler = FinderScheduler(state, Budget(10_000))
    scheduler.choose_work(capacity=1, plateau=True)
    scheduler.choose_work(capacity=1, plateau=True)
    events = scheduler.pop_pass_events()
    assert events and events[0]["escalated"] is True
    assert (tmp_path / "state" / "passes.jsonl").exists()
    assert not scheduler.should_stop()


# --- R-63: scale workers with open areas while models and cost headroom allow ---
def test_worker_capacity_follows_measured_burn_not_replay_backlog(tmp_path):
    from crs.src.allocator import EfficiencyAllocator
    from crs.src.cost_ledger import CostLedger
    from crs.src.limits import Budget

    allocator = EfficiencyAllocator(CostLedger(tmp_path / "usage", ceiling=36.0), Budget(36000),
                                    max_workers=8)
    ctx = SimpleNamespace(source_dir=tmp_path, agent_work_dir=tmp_path, ledger=None)
    runner = WorkerRunner(ctx, "prefix", max_workers=8, allocator=allocator)
    try:
        # Unmeasured burn: every open area up to the hardware; sessions are capped.
        assert runner.capacity(open_areas=15, models_ok=True) == 8
        assert runner.capacity(open_areas=1, models_ok=True) == 1
        # Pace is $36 / 10 h = $3.6/h. Measured burn $1/h per worker -> 3 workers.
        for _ in range(3):
            allocator.observe("coverage-reach", "cheap", cost=1.0, seconds=3600,
                              progressed=False, failed=False)
        assert runner.capacity(open_areas=15, models_ok=True) == 3
        assert runner.last_capacity["reason"] == "paced"
        # A replay backlog or a paused fuzzer is no longer a reason to starve the lane.
        assert runner.capacity(open_areas=15, replay_backlog=200, fuzzer_alive=False,
                               models_ok=True) == 3
        assert runner.capacity(open_areas=15, models_ok=False) == 1
    finally:
        runner.close()


# --- R-05: Finder workers never receive Claude Code's network tools ---
def test_recorded_claude_runs_withhold_web_tools(tmp_path, monkeypatch):
    from crs.src import claude_node
    seen = {}

    def fake_run(_prompt, **kwargs):
        seen.update(kwargs)
        return claude_node.ClaudeResult(text="done")

    monkeypatch.setattr(claude_node, "run_claude_p", fake_run)
    claude_node.run_recorded_claude("p", cwd=tmp_path, system_prompt="s", timeout=5,
        log_path=tmp_path / "log.jsonl", ledger=SimpleNamespace(append=lambda _r: None), phase="t")
    assert set(seen["disallowed_tools"]) >= {"WebFetch", "WebSearch"}
