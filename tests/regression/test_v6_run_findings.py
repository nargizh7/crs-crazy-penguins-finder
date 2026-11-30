"""Regression tests for the V6 qualification run (2026-11-06, 0/5 CPVs).

Evidence: submissions/crsbench-qualification-v6/. Each test replays one failure
the run logs prove, against the code that is meant to prevent it.
"""
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from crs.src import claude_node
from crs.src.allocator import EfficiencyAllocator, budget_exhausted
from crs.src.claude_node import ClaudeResult, run_recorded_claude
from crs.src.cost_ledger import CostLedger
from crs.src.discovery_state import DiscoveryState
from crs.src.health import process_stats
from crs.src.limits import Budget
from crs.src.model_router import ModelRouter
from crs.src.promotion import candidate_file
from crs.src.recon import ReconManager
from crs.src.scheduler import FinderScheduler
from crs.src.worker_runner import WorkerRunner, _salvage_summary
from crs.tools import gen

LITELLM_BUDGET_429 = ("API Error: Request rejected (429) · Budget has been exceeded! "
                      "Key=key (sk-...urs5) Current cost: 50.79884799999999, Max budget: 50.0")
REPO_ROOT = Path(__file__).resolve().parents[2]


def _allocator(tmp_path, *, budget=50.0, seconds=28200.0, spend_probe=None):
    return EfficiencyAllocator(CostLedger(tmp_path / "usage", ceiling=budget), Budget(seconds),
                               spend_probe=spend_probe, max_workers=6)


# --- the $50 key was spent in 32 minutes and nobody noticed -------------------

def test_litellm_budget_rejection_is_final_not_a_rate_limit(tmp_path):
    assert budget_exhausted(LITELLM_BUDGET_429)
    allocator = _allocator(tmp_path)
    assert allocator.can_start()
    allocator.note_result_text(LITELLM_BUDGET_429)
    assert allocator.exhausted and not allocator.can_start()
    assert allocator.allocation("coverage-reach", "cheap", slice_seconds=1800, concurrency=2) == 0.0
    router = ModelRouter()
    rejected = SimpleNamespace(text=LITELLM_BUDGET_429, stderr="", is_error=True)
    assert router.is_budget_exhausted(rejected)
    assert not router.is_rate_limited(rejected)
    router.record_result("coverage-reach", "anthropic/claude-sonnet-4-6", rejected)
    assert "anthropic/claude-sonnet-4-6" not in router.health  # not blamed on the model


def test_key_spend_from_litellm_overrides_an_undercounting_ledger(tmp_path):
    spend = [12.0]
    allocator = _allocator(tmp_path, spend_probe=lambda: spend[0])
    allocator.refresh()
    assert allocator.spent == 12.0 and allocator.money_left() == 38.0
    spend[0] = 50.8
    allocator._probe_at = float("-inf")
    assert not allocator.can_start()
    assert "LiteLLM key spend" in allocator.exhausted_reason


def test_budget_rejection_is_not_retried_and_retry_costs_are_summed(tmp_path, monkeypatch):
    ledger = SimpleNamespace(records=[], append=lambda record: ledger.records.append(record))
    calls = []

    def fake_run(_prompt, **kwargs):
        calls.append(kwargs.get("max_budget_usd"))
        if len(calls) == 1:  # a long session that ends on a transient 429
            return ClaudeResult(text="API Error: 429 rate limit", is_error=True,
                                total_cost_usd=30.84, num_turns=210,
                                usage={"input_tokens": 10_156_033, "output_tokens": 24_854},
                                assistant_texts=["found the overflow at line 9665"])
        return ClaudeResult(text=LITELLM_BUDGET_429, is_error=True, total_cost_usd=0.0)

    monkeypatch.setattr(claude_node, "run_claude_p", fake_run)
    result = run_recorded_claude("p", cwd=tmp_path, system_prompt="s", timeout=600,
                                 log_path=tmp_path / "w.jsonl", ledger=ledger, phase="x",
                                 retry_backoff_seconds=0, max_budget_usd=40.0)
    assert len(calls) == 2  # the budget rejection ends the loop; no third attempt
    assert calls == [40.0, pytest.approx(40.0 - 30.84)]
    assert result.total_cost_usd == pytest.approx(30.84)  # V6 recorded $0 here
    assert result.usage["input_tokens"] == 10_156_033
    assert result.assistant_texts == ["found the overflow at line 9665"]
    assert result.attempts == 2


# --- no per-task cap: one Sonnet session took 61% of the trial ---------------

def test_spend_ahead_of_the_straight_line_pace_waits(tmp_path):
    allocator = _allocator(tmp_path, budget=50.0, seconds=28200.0)
    assert allocator.can_start()
    allocator.ledger.record(worker_id="w", task_type="t", model="m", fresh_tokens=0,
                            cache_read_tokens=0, cache_write_tokens=0, reported_cost=10.0,
                            estimated_litellm_cost=0, refusal=False, success=True)
    # $10 at minute 0 is far above the line ($0 + one ~$1.4 share): wait, not exhausted.
    assert not allocator.can_start() and not allocator.exhausted
    allocator.set_run_seconds(28200.0 * 4)  # the same spend late in a longer run is fine
    assert allocator.can_start()


def test_each_task_gets_a_paced_share_and_concurrency_follows_burn(tmp_path):
    allocator = _allocator(tmp_path, budget=50.0, seconds=28200.0)
    assert allocator.capacity(open_areas=36) == 6  # unmeasured: every area, up to the hardware
    share = allocator.allocation("reach-exploit", "escalation", slice_seconds=1800, concurrency=2)
    assert share == pytest.approx(50.0 / (2 * 28200 / 1800), rel=0.01)  # ~$1.60, not $30
    # Uncached Sonnet in V6 burned ~$126/h per worker; pace is ~$6.4/h -> one worker.
    for _ in range(3):
        allocator.observe("reach-exploit", "escalation", cost=30.84, seconds=883.6,
                          progressed=False, failed=False)
    assert allocator.capacity(open_areas=36) == 1
    # A task never receives more than the money that is left.
    assert allocator.allocation("x", "cheap", slice_seconds=28200, concurrency=1) <= 50.0


def test_task_allocation_reaches_claude_code_and_trims_unused_tools(tmp_path):
    allocator = _allocator(tmp_path)
    seen = {}

    def runner(_prompt, **kwargs):
        seen.update(kwargs)
        return ClaudeResult(text="done", usage={}, total_cost_usd=0.4, num_turns=8)

    ctx = SimpleNamespace(source_dir=tmp_path, agent_work_dir=tmp_path,
                          ledger=SimpleNamespace(append=lambda _r: None))
    worker = WorkerRunner(ctx, "role", runner=runner, cost_ledger=allocator.ledger,
                          allocator=allocator)
    try:
        worker._run({"id": "t1", "worker_type": "reach-exploit", "area_id": "a",
                     "budget_seconds": 1800, "output_paths": {}})
    finally:
        worker.close()
    assert 0 < seen["max_budget_usd"] <= 50.0
    assert {"Task", "Workflow", "CronCreate", "WebFetch"} <= set(seen["disallowed_tools"])
    assert allocator.ledger.spent == pytest.approx(0.4)
    assert allocator.min_useful_usd() == pytest.approx(0.4 / 8 * 10)


def test_exhausted_budget_starts_no_model_session(tmp_path):
    allocator = _allocator(tmp_path)
    allocator.mark_exhausted("test")
    called = []
    ctx = SimpleNamespace(source_dir=tmp_path, agent_work_dir=tmp_path,
                          ledger=SimpleNamespace(append=lambda _r: None))
    worker = WorkerRunner(ctx, "role", runner=lambda *_a, **_k: called.append(1),
                          allocator=allocator)
    try:
        with pytest.raises(RuntimeError, match="budget exhausted"):
            worker._run({"id": "t1", "worker_type": "coverage-reach", "area_id": "a",
                         "budget_seconds": 60, "output_paths": {}})
    finally:
        worker.close()
    assert called == []


def test_budget_failures_are_not_requeued(tmp_path):
    state = DiscoveryState(tmp_path / "state", "parse")
    state.create_initial_areas([])
    scheduler = FinderScheduler(state, Budget(600))
    scheduler.observe_results([{"task_id": "t1", "status": "failed", "artifacts": [],
                                "evidence": [], "error": "model budget exhausted (429)",
                                "task_packet": {"worker_type": "coverage-reach",
                                                "area_id": "area-0001"}}])
    assert not scheduler.deferred_tasks


def test_measured_yield_decides_cheap_versus_strong(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_MODEL_CASCADE", "true")
    allocator = _allocator(tmp_path)
    state = DiscoveryState(tmp_path / "state", "parse")
    state.create_initial_areas([])
    scheduler = FinderScheduler(state, Budget(28200))
    scheduler.allocator = allocator
    # Every lane, reach-exploit included, starts on the cheap tier.
    assert scheduler._assign_tier({"id": "t1", "worker_type": "reach-exploit",
                                   "area_id": "a"})["model_tier"] == "cheap"
    for _ in range(3):
        allocator.observe("reach-exploit", "cheap", cost=2.0, seconds=900, progressed=False,
                          failed=False)
        allocator.observe("reach-exploit", "escalation", cost=2.0, seconds=900, progressed=True,
                          failed=False)
    assert not allocator.prefers_cheap("reach-exploit")
    assert scheduler._assign_tier({"id": "t2", "worker_type": "reach-exploit",
                                   "area_id": "b"})["model_tier"] == "escalation"
    assert allocator.prefers_cheap("seed-generator")


# --- cut-off sessions lost their reasoning -----------------------------------

def test_session_cut_off_by_budget_keeps_its_last_reasoning():
    result = ClaudeResult(text=LITELLM_BUDGET_429, is_error=True,
                          assistant_texts=["(max - 1) * lastitemlength overflows at 9665",
                                           LITELLM_BUDGET_429])
    summary = _salvage_summary(result)
    assert "9665" in summary and "Budget has been exceeded" not in summary


# --- fuzzers died on process exhaustion --------------------------------------

def test_init_reaper_passes_exit_status_and_signals(tmp_path):
    reaper = REPO_ROOT / "crs" / "entrypoint" / "init_reaper.py"
    done = subprocess.run([sys.executable, str(reaper), "sh", "-c", "sleep 0.1 & exit 3"],
                          timeout=30)
    assert done.returncode == 3
    killed = subprocess.run([sys.executable, str(reaper), "sh", "-c", "kill -TERM $$"],
                            timeout=30)
    assert killed.returncode == 128 + 15
    entrypoint = (REPO_ROOT / "crs" / "entrypoint" / "entrypoint.sh").read_text()
    assert 'exec python3 "${EP_DIR}/init_reaper.py" python3 "$script"' in entrypoint


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs /proc and prctl")
def test_init_reaper_collects_orphaned_zombies(tmp_path):
    reaper = REPO_ROOT / "crs" / "entrypoint" / "init_reaper.py"
    # Each orphan exits after its parent; only a subreaper can wait for it.
    script = ("import os,subprocess,time\n"
              "for _ in range(20): subprocess.Popen(['sh','-c','(sleep 0.2 &) ; exit 0'])\n"
              "time.sleep(1.5)\n"
              "me=str(os.getppid())\n"
              "z=[p for p in os.listdir('/proc') if p.isdigit() and open(f'/proc/{p}/stat').read()"
              ".rsplit(')',1)[1].split()[:2]==['Z',me]]\n"
              "raise SystemExit(len(z))\n")
    done = subprocess.run([sys.executable, str(reaper), sys.executable, "-c", script], timeout=30)
    assert done.returncode == 0


def test_health_records_process_pressure():
    stats = process_stats()
    assert stats["threads"] >= 1
    assert {"pids_current", "pids_max", "zombies", "mem_available"} <= set(stats)


# --- recon aimed workers at comment lines and unlinked files -----------------

def test_recon_ignores_comments_and_spreads_targets(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    header = "/*\n** The author disclaims copyright. May you share freely, never taking\n" \
             "** more than you give. free software; free(you) in a comment.\n*/\n"
    body = "".join(f"static void fn{i}(char *p) {{\n  char *q = malloc(8);\n  free(q);\n}}\n"
                   for i in range(30))
    (source / "amalgamation.c").write_text(header + '#define FREE(x) free(x)\n' + body)
    findings = ReconManager(source, tmp_path / "state", "b", codeql_db=tmp_path / "none").run()
    lines = {item["line"] for item in findings if item["file"] == "amalgamation.c"}
    assert lines and min(lines) > 5  # nothing from the comment or the #define
    symbols = [item["symbol"] for item in findings if item["file"] == "amalgamation.c"]
    assert all(symbol.startswith("fn") for symbol in symbols)
    assert len(set(symbols)) == len(symbols)  # one per function, across the file
    assert max(int(s[2:]) for s in symbols) > 10  # not only the top of the file


def test_areas_outside_the_harness_binary_are_closed(tmp_path):
    state = DiscoveryState(tmp_path / "state", "customfuzz3")
    base = {"harness": "customfuzz3", "functions": [], "priority": 60.0, "signals": [],
            "status": "open"}
    state.areas = [
        {**base, "id": "engine", "kind": "harness-callee", "files": ["sqlite3/bld/sqlite3.c"]},
        {**base, "id": "jim", "kind": "recon-source", "files": ["sqlite3/autosetup/jimsh0.c"]},
        {**base, "id": "lemon", "kind": "recon-source", "files": ["sqlite3/tool/lemon.c"]},
        {**base, "id": "whole", "kind": "whole-harness", "files": []},
    ]
    assert state.close_unlinked_areas(["/src/sqlite3/bld/sqlite3.c",
                                       "/src/sqlite3/test/customfuzz3.c"]) == 2
    status = {area["id"]: area["status"] for area in state.areas}
    assert status == {"engine": "open", "jim": "closed", "lemon": "closed", "whole": "open"}
    # A report whose paths match nothing is a format problem: close nothing.
    other = DiscoveryState(tmp_path / "state2", "h")
    other.areas = [{**base, "id": "a", "kind": "recon-source", "files": ["proj/a.c"]}]
    assert other.close_unlinked_areas(["/elsewhere/b.c"]) == 0


def test_label_sidecars_are_not_replayed_as_inputs(tmp_path):
    assert not candidate_file(tmp_path / ("a" * 64 + ".label"), tmp_path)
    assert candidate_file(tmp_path / ("a" * 64), tmp_path)
    assert candidate_file(tmp_path / "poc.sql", tmp_path)


# --- all 20 generators/encoders were rejected after their sessions ended -----

def test_crs_gen_rejects_before_staging_and_stages_valid_modules(tmp_path, capsys):
    pending = tmp_path / "pending"
    bad = tmp_path / "bad.py"
    bad.write_text("import os\nclass Gen:\n    def run(self): return b''\n")
    assert gen.main([str(bad), "--work-dir", str(pending)]) == 2
    assert "REJECTED" in capsys.readouterr().err
    assert not pending.exists() or not list(pending.iterdir())
    good = tmp_path / "good.py"
    good.write_text("import random\n\ndef generate(rnd):\n    return b'SELECT 1;'\n")
    assert gen.main([str(good), "--work-dir", str(pending)]) == 0
    assert (pending / "good.py.done").exists()
    encoder = tmp_path / "enc.py"
    encoder.write_text("def encode(fields):\n    return b''\n")
    assert gen.main([str(encoder), "--encoder"]) == 0


# --- the Opus route returned empty truncated replies all run -----------------

def test_truncated_empty_reply_marks_the_route_down_with_growing_backoff(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "anthropic/claude-opus-4-6")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "anthropic/claude-sonnet-4-6")
    now = [0.0]
    router = ModelRouter(clock=lambda: now[0])
    broken = SimpleNamespace(
        text="API Error: Claude's response exceeded the 64000 output token maximum. To "
             "configure this behavior, set the CLAUDE_CODE_MAX_OUTPUT_TOKENS environment variable.",
        stderr="", is_error=True)
    assert router.is_endpoint_down(broken)
    waits = []
    for _ in range(3):
        router.record_result("reach-exploit", "anthropic/claude-opus-4-6", broken)
        waits.append(router.health["anthropic/claude-opus-4-6"]["retry_at"] - now[0])
    assert waits == [900, 1800, 3600]
    assert router.choose_model("reach-exploit") == "anthropic/claude-sonnet-4-6"


# --- the supervisor kept scheduling for 7.5 h after the budget ran out -------

def test_supervisor_tick_after_budget_exhaustion_fuzzes_only(tmp_path):
    from tests.test_supervised_workflow import make_controller

    controller, calls, pieces = make_controller(tmp_path)
    allocator = _allocator(tmp_path)
    controller.allocator = allocator
    pieces["health"].model_work_allowed = allocator.can_start
    controller.health = pieces["health"]
    controller.start_core_services()
    controller.tick_once()
    assert ("schedule", 0) in calls.values  # budget left: model work is scheduled
    calls.values.clear()
    allocator.note_result_text(LITELLM_BUDGET_429)
    controller.tick_once()
    assert "fuzz-poll" in calls.values and "corpus-flush" in calls.values
    assert not any(isinstance(item, tuple) and item[0] == "schedule" for item in calls.values)
    record = (tmp_path / "state" / "llm-budget-exhausted.json").read_text()
    assert "budget exceeded" in record


def test_session_cap_reserves_one_turn_for_claude_codes_after_turn_check(tmp_path):
    allocator = _allocator(tmp_path)
    allocator.observe_turns(0.30, 1)  # measured $0.30 per turn
    # A $1.00 share becomes a $0.70 cap: three turns ($0.90) pass the check, the
    # fourth would cross it, so the session ends at <= $1.00 instead of $1.20.
    assert allocator.session_cap(1.0) == pytest.approx(0.70)
    assert allocator.session_cap(0.40) == pytest.approx(0.20)


# --- V3 lesson kept: cheap spend must not starve the worker lane -------------

def test_cheap_burn_scales_to_one_worker_per_area_up_to_hardware(tmp_path):
    allocator = _allocator(tmp_path, budget=50.0, seconds=28200.0)
    # V3: one worker for 90% of the run while spending <13% of the budget.
    for _ in range(3):  # a DeepSeek-like burn of ~$0.50 per worker-hour
        allocator.observe("coverage-reach", "cheap", cost=0.25, seconds=1800,
                          progressed=False, failed=False)
    assert allocator.capacity(open_areas=29) == 6  # the hardware ceiling, not 1
    assert allocator.capacity(open_areas=3) == 3   # never more than one per open area


# --- mixed line-up: no single provider can eat the budget --------------------

def test_per_model_cap_clamps_an_expensive_provider(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_MODEL_BUDGET_CAPS", "claude:0.35,glm:0.45")
    allocator = _allocator(tmp_path, budget=50.0, seconds=28200.0)
    # Nothing spent yet: a Claude task may take up to 35% of $50 = $17.50, but the
    # fair share is smaller, so the share wins.
    share = allocator.allocation("source-hypothesis", "escalation", slice_seconds=1800,
                                 concurrency=4, model="anthropic/claude-sonnet-4-6")
    assert 0 < share <= 17.5
    # Claude already at its ceiling -> no more for Claude, but DeepSeek is uncapped.
    allocator.ledger.record(worker_id="w", task_type="source-hypothesis",
        model="anthropic/claude-sonnet-4-6", fresh_tokens=0, cache_read_tokens=0,
        cache_write_tokens=0, reported_cost=17.5, estimated_litellm_cost=0,
        refusal=False, success=True)
    assert allocator.allocation("source-hypothesis", "escalation", slice_seconds=1800,
                                concurrency=4, model="anthropic/claude-sonnet-4-6") == 0.0
    assert allocator.model_cap_remaining("deepseek/deepseek-v4.1-flash") == float("inf")
    assert allocator.snapshot()["model_cap_spent"]["claude"] == 17.5


def test_capped_model_degrades_to_cheap_instead_of_dropping_the_task(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_MODEL_BUDGET_CAPS", "glm:0.45")
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "zai-org/GLM-5.3")
    monkeypatch.setenv("CRS_MODEL_CHEAP", "deepseek/deepseek-v4.1-flash")

    class _Clock:
        t = 20000.0  # ~70% through the run, so $22.5 spent is under the pace line

    class _Budget:
        def remaining(self, cap): return max(0.0, min(cap, 28200.0 - _Clock.t))
        def expired(self): return _Clock.t >= 28200.0

    allocator = EfficiencyAllocator(CostLedger(tmp_path / "usage", ceiling=50.0), _Budget(),
                                    clock=lambda: _Clock.t, max_workers=6)
    allocator.set_run_seconds(28200.0)
    allocator.observe_turns(0.001, 1)  # cheap turn price, small min-useful
    allocator.ledger.record(worker_id="w", task_type="reach-exploit", model="zai-org/GLM-5.3",
        fresh_tokens=0, cache_read_tokens=0, cache_write_tokens=0, reported_cost=22.5,
        estimated_litellm_cost=0, refusal=False, success=True)  # GLM at its 45% ceiling
    seen = []

    def runner(_prompt, **kwargs):
        seen.append(kwargs["model"])
        return ClaudeResult(text="done", usage={}, total_cost_usd=0.01, num_turns=4)

    ctx = SimpleNamespace(source_dir=tmp_path, agent_work_dir=tmp_path,
                          ledger=SimpleNamespace(append=lambda _r: None))
    worker = WorkerRunner(ctx, "role", runner=runner, router=ModelRouter(),
                          cost_ledger=allocator.ledger, allocator=allocator)
    try:
        worker.last_capacity = {"capacity": 4}
        worker._run({"id": "t1", "worker_type": "reach-exploit", "area_id": "a",
                     "budget_seconds": 1800, "output_paths": {}})
    finally:
        worker.close()
    # GLM was capped out, so the task ran on the cheap model rather than being dropped.
    assert seen == ["deepseek/deepseek-v4.1-flash"]


def _load_endpoint_checker():
    import importlib.util
    path = REPO_ROOT.parent.parent / "scripts" / "check-llm-endpoint.py"
    spec = importlib.util.spec_from_file_location("endpoint_checker", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_pre_run_gate_rejects_claude_on_the_openai_path():
    chk = _load_endpoint_checker()
    good = [{"alias": "anthropic/claude-sonnet-4-6", "provider": "anthropic", "model": "claude-sonnet-4-6"},
            {"alias": "anthropic/claude-sonnet-4-6-openai", "provider": "openai", "model": "claude-sonnet-4-6"},
            {"alias": "zai-org/GLM-5.3", "provider": "openai", "model": "zai-org/GLM-5.3"}]
    assert chk.claude_openai_route_violations(good) == []
    bad = [{"alias": "anthropic/claude-sonnet-4-6", "provider": "openai", "model": "claude-sonnet-4-6"}]
    assert chk.claude_openai_route_violations(bad) == ["anthropic/claude-sonnet-4-6"]
    assert chk.cache_reads("anthropic", '{"usage":{"cache_read_input_tokens":6720}}') == 6720
    assert chk.cache_reads("openai", '{"usage":{"prompt_tokens_details":{"cached_tokens":6720}}}') == 6720
    assert chk.cache_reads("anthropic", '{"usage":{}}') is None


# --- a killed finder must not leave an empty log (2026-11-07 silent 0-byte run) ---

def test_runner_image_and_entrypoint_force_unbuffered_output():
    repo = REPO_ROOT  # crs/crs-finder-claude-code
    dockerfile = (repo / "oss-crs" / "dockerfiles" / "runner.Dockerfile").read_text()
    assert "PYTHONUNBUFFERED=1" in dockerfile
    entrypoint = (repo / "crs" / "entrypoint" / "entrypoint.sh").read_text()
    assert "PYTHONUNBUFFERED=1" in entrypoint


def test_main_configures_line_buffered_logging_and_an_early_banner():
    src = (REPO_ROOT / "crs" / "src" / "supervised_workflow.py").read_text()
    main_body = src.split("def main(", 1)[1]
    # force=True so the controller's logging always wins, line-buffering so a
    # SIGKILL keeps the lines, and a startup banner emitted before boot().
    assert "force=True" in main_body
    assert "line_buffering=True" in main_body
    banner = main_body.index("Finder starting:")
    assert banner < main_body.index("runtime.boot()")
