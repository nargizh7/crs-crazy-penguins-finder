from types import SimpleNamespace
from unittest.mock import patch

import pytest

from crs.src.claude_node import ClaudeResult
from crs.src.cost_ledger import CostLedger
from crs.src.model_router import ModelRouter
from crs.src.worker_runner import WorkerRunner


def test_cost_ledger_stops_new_work_at_ceiling(tmp_path):
    ledger=CostLedger(tmp_path,ceiling=1.0)
    assert ledger.can_start()
    ledger.record(worker_id="w",task_type="pov",model="m",fresh_tokens=1,
        cache_read_tokens=0,cache_write_tokens=0,reported_cost=1.0,
        estimated_litellm_cost=0,refusal=False,success=True)
    assert not ledger.can_start()


def test_refusal_routes_only_to_distinct_fallback(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE","primary")
    monkeypatch.setenv("CRS_MODEL_FALLBACK","fallback")
    router=ModelRouter()
    refused=SimpleNamespace(text="This would violate our Usage Policy",stderr="",is_error=True)
    assert router.choose_model("coverage-reach")=="primary"
    assert router.is_refusal(refused)
    assert router.fallback("primary")=="fallback"
    assert router.fallback("fallback") is None


def test_cheap_tier_routes_to_deepseek_and_escalation_routes_to_lane(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_CHEAP", "deepseek")
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "glm")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "glm-fallback")
    router = ModelRouter()

    assert router.choose_model("coverage-reach", {"model_tier": "cheap"}) == "deepseek"
    assert router.choose_model("coverage-reach", {"model_tier": "escalation"}) == "glm"
    assert router.fallback("deepseek", "coverage-reach", {}) == "glm"


def test_semantic_give_up_does_not_mark_model_unhealthy(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_CHEAP", "deepseek")
    router = ModelRouter()
    result = ClaudeResult(text="INVESTIGATION_COMPLETE: no further progress", is_error=False)

    assert router.is_give_up(result)
    router.record_result("coverage-reach", "deepseek", result)
    assert router.health["deepseek"]["healthy"] is True
    assert router.results[-1]["give_up"] is True


def test_private_deepseek_cost_estimate_uses_configured_rates(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_CHEAP", "deepseek")
    router = ModelRouter()
    usage = {"input_tokens": 1_000_000, "output_tokens": 1_000_000,
             "cache_read_input_tokens": 1_000_000}
    assert router.estimated_cost("deepseek", usage) == 1.506
    assert router.estimated_cost("glm", usage) == 0.0


def test_glm_cost_estimate_uses_gateway_route_prices(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_GLM_INPUT_COST_PER_TOKEN", "0.0000014")
    monkeypatch.setenv("CRS_MODEL_GLM_CACHE_READ_COST_PER_TOKEN", "0.00000026")
    monkeypatch.setenv("CRS_MODEL_GLM_CACHE_WRITE_COST_PER_TOKEN", "0.0000014")
    monkeypatch.setenv("CRS_MODEL_GLM_OUTPUT_COST_PER_TOKEN", "0.0000044")
    usage = {"input_tokens": 1_000_000, "output_tokens": 1_000_000,
             "cache_read_input_tokens": 1_000_000}
    assert ModelRouter().estimated_cost("zai-org/GLM-5.3", usage) == pytest.approx(6.06)


def test_gateway_cost_paces_worker_and_claude_cost_only_translates_cap(tmp_path):
    from crs.src.allocator import EfficiencyAllocator
    from crs.src.limits import Budget

    ledger = CostLedger(tmp_path / "usage", ceiling=50.0)
    ledger.record(worker_id="w", task_type="reach-exploit",
                  model="deepseek/deepseek-v4.1-flash", fresh_tokens=100,
                  cache_read_tokens=0, cache_write_tokens=0,
                  reported_cost=1.61, estimated_litellm_cost=0.055,
                  refusal=False, success=False)
    allocator = EfficiencyAllocator(ledger, Budget(28200),
                                    spend_probe=lambda: 6.49)
    allocator.refresh()
    assert ledger.spent == pytest.approx(0.055)
    assert allocator.spent == pytest.approx(6.49)
    assert allocator.money_left() == pytest.approx(43.51)
    # The only route is priced, so the key's spend calibrates it (capped at 10x).
    assert allocator.key_scale() == pytest.approx(10.0)
    assert allocator.spent_by_model("deepseek") == pytest.approx(0.55)
    assert allocator.session_cap(1.0, "deepseek/deepseek-v4.1-flash") == pytest.approx(1.61 / 0.55)


def test_worker_preserves_claude_cost_but_accounts_gateway_price(tmp_path, monkeypatch):
    from crs.src.allocator import EfficiencyAllocator
    from crs.src.limits import Budget

    model = "deepseek/deepseek-v4.1-flash"
    monkeypatch.setenv("CRS_MODEL_CHEAP", model)
    ledger = CostLedger(tmp_path / "usage", ceiling=50.0)
    ledger.record(worker_id="canary", task_type="model-canary", model=model,
                  fresh_tokens=0, cache_read_tokens=0, cache_write_tokens=0,
                  reported_cost=0.05, estimated_litellm_cost=0.005,
                  refusal=False, success=True)
    allocator = EfficiencyAllocator(ledger, Budget(28200))
    seen = {}

    def runner(_prompt, **kwargs):
        seen.update(kwargs)
        return ClaudeResult(text="done", total_cost_usd=1.61, num_turns=10,
                            usage={"input_tokens": 100_000, "output_tokens": 10_000})

    ctx = SimpleNamespace(source_dir=tmp_path, agent_work_dir=tmp_path,
                          ledger=SimpleNamespace(append=lambda _record: None))
    worker = WorkerRunner(ctx, "role", runner=runner, router=ModelRouter(),
                          cost_ledger=ledger, allocator=allocator)
    try:
        worker._run({"id": "w", "worker_type": "coverage-reach", "area_id": "a",
                     "budget_seconds": 1800, "output_paths": {}, "model_tier": "cheap"})
    finally:
        worker.close()
    assert seen["max_budget_usd"] > 1.0  # converted to Claude Code's price basis
    assert ledger.records[-1]["reported_cost"] == pytest.approx(1.61)
    assert ledger.records[-1]["estimated_litellm_cost"] == pytest.approx(0.042)
    assert ledger.spent == pytest.approx(0.047)
    assert worker.execution_meta["w"]["reported_cost"] == pytest.approx(0.042)


def test_cheap_tier_is_kept_and_task_gets_a_paced_money_allocation(tmp_path, monkeypatch):
    from crs.src.allocator import EfficiencyAllocator
    from crs.src.limits import Budget
    monkeypatch.setenv("CRS_MODEL_CHEAP", "deepseek")
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "glm")
    ledger=CostLedger(tmp_path/"usage",ceiling=50.0)
    ledger.record(worker_id="old",task_type="cheap",model="deepseek",fresh_tokens=1,
        cache_read_tokens=0,cache_write_tokens=0,reported_cost=10.0,
        estimated_litellm_cost=0,refusal=False,success=True)
    allocator=EfficiencyAllocator(ledger,Budget(36000))
    allocator.set_run_seconds(72000)  # halfway through the run: $10 spent is under pace
    calls=[]
    def runner(_prompt,**kwargs):
        calls.append((kwargs["model"],kwargs.get("max_budget_usd")));return ClaudeResult(text="done",usage={})
    ctx=SimpleNamespace(source_dir=tmp_path,agent_work_dir=tmp_path,
        ledger=SimpleNamespace(append=lambda _record:None))
    worker=WorkerRunner(ctx,"role",runner=runner,router=ModelRouter(),cost_ledger=ledger,
        allocator=allocator)
    try:
        worker._run({"id":"task-budget","worker_type":"coverage-reach","area_id":"a",
            "budget_seconds":1800,"output_paths":{},"model_tier":"cheap"})
    finally:worker.close()
    # No fixed private-model share any more: the cheap tier stays cheap, and the
    # task's cap is its fair share of the $40 left over the remaining slots.
    (model,cap),=calls
    assert model=="deepseek"
    assert cap is not None and 0 < cap <= 40.0
    assert abs(cap - 40.0/20.0) < 0.05

def test_refusal_fallback_shares_original_worker_deadline(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "primary")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "fallback")
    calls = []

    def runner(_prompt, **kwargs):
        calls.append((kwargs["model"], kwargs["timeout"]))
        if kwargs["model"] == "primary":
            return ClaudeResult(text="cannot assist due to usage policy", is_error=True)
        return ClaudeResult(text="completed", is_error=False)

    ctx = SimpleNamespace(
        source_dir=tmp_path,
        agent_work_dir=tmp_path,
        ledger=SimpleNamespace(append=lambda _record: None),
    )
    worker = WorkerRunner(ctx, "stable", runner=runner, router=ModelRouter())
    task = {
        "id": "task-1",
        "worker_type": "coverage-reach",
        "area_id": "area-1",
        "budget_seconds": 10,
        "output_paths": {},
    }
    try:
        with patch("crs.src.worker_runner.time.monotonic", side_effect=[100.0, 103.0]):
            result = worker._run(task)
    finally:
        worker.close()

    assert not result.is_error
    assert calls == [("primary", 10), ("fallback", 7)]

def test_worker_uses_specialized_role_for_reach_task(tmp_path):
    calls = []

    def runner(prompt, **kwargs):
        calls.append((prompt, kwargs["system_prompt"]))
        return ClaudeResult(text="completed")

    ctx = SimpleNamespace(
        source_dir=tmp_path,
        agent_work_dir=tmp_path,
        ledger=SimpleNamespace(append=lambda _record: None),
    )
    worker = WorkerRunner(
        ctx,
        "generic-role",
        runner=runner,
        roles={"reach-exploit": "specialized-backward-slicing-role"},
    )
    task = {
        "id": "task-reach",
        "worker_type": "reach-exploit",
        "area_id": "area-1",
        "budget_seconds": 10,
        "output_paths": {"reach_updates": "/work/agent/reach-updates"},
    }
    try:
        worker._run(task)
    finally:
        worker.close()

    assert calls[0][1] == "specialized-backward-slicing-role"
    assert calls[0][0].startswith("DYNAMIC TASK PACKET")

def test_canary_routes_away_from_refusing_primary(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "primary")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "fallback")

    def probe(model, _prompt, _label):
        if model == "primary":
            return ClaudeResult(text="cannot assist due to cyber-related safeguards", is_error=True)
        return ClaudeResult(text="Defensive summary. CANARY_OK", is_error=False)

    router = ModelRouter(probe)
    report = router.run_canaries()

    assert report["executed"]
    assert not report["models"]["primary"]["healthy"]
    assert report["models"]["fallback"]["healthy"]
    assert router.can_start()
    assert router.choose_model("coverage-reach") == "fallback"


def test_all_failed_canaries_block_new_model_work(monkeypatch):
    monkeypatch.delenv("CRS_MODEL_OFFENSIVE", raising=False)
    monkeypatch.delenv("CRS_MODEL_FALLBACK", raising=False)

    router = ModelRouter(lambda *_args: ClaudeResult(text="429 rate limit", is_error=True))
    report = router.run_canaries()

    assert report["models"]["__default__"]["rate_limited"]
    # can_start() still gates NEW work so the supervisor waits out the cooldown
    # instead of launching workers into a dead endpoint (anti-stall). But picking
    # a model must never raise and stop the run: with nothing configured the
    # chain is empty and choose_model degrades to None (the CLI default model).
    assert not router.can_start()
    assert router.choose_model("coverage-reach") is None


def test_choose_model_degrades_to_cheap_when_both_glm_tiers_down(monkeypatch):
    # The core "no failure stops the run" guarantee: a quality lane whose GLM
    # primary AND GLM fallback are both throttled falls through to the cheap
    # private route (weak but alive) rather than raising.
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "glm-5.3")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "glm-5.1")
    monkeypatch.setenv("CRS_MODEL_CHEAP", "deepseek")
    router = ModelRouter()
    down = SimpleNamespace(text="API Error: 500 internal server error", stderr="", is_error=True)
    router.record_result("coverage-reach", "glm-5.3", down)
    router.record_result("coverage-reach", "glm-5.1", down)
    assert router.choose_model("coverage-reach") == "deepseek"


def test_choose_model_never_raises_when_every_configured_model_is_cooling(monkeypatch):
    # When the whole chain is cooling, degrade to the entry closest to recovering
    # (soonest retry_at) rather than raising or hammering a still-dead endpoint.
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "glm-5.3")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "glm-5.1")
    monkeypatch.setenv("CRS_MODEL_CHEAP", "deepseek")
    clock = {"t": 1000.0}
    router = ModelRouter(clock=lambda: clock["t"])
    router.health = {
        "glm-5.3": {"healthy": False, "retry_at": 1300.0},
        "glm-5.1": {"healthy": False, "retry_at": 1100.0},  # recovers first
        "deepseek": {"healthy": False, "retry_at": 1200.0},
    }
    assert router.choose_model("coverage-reach") == "glm-5.1"


def test_fallback_walks_chain_down_to_cheap_last_resort(monkeypatch):
    # A refused GLM primary whose GLM fallback is also down hands the next
    # distinct healthy model, climbing all the way to the cheap route.
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "glm-5.3")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "glm-5.1")
    monkeypatch.setenv("CRS_MODEL_CHEAP", "deepseek")
    router = ModelRouter()
    router.record_result("coverage-reach", "glm-5.1",
                         SimpleNamespace(text="500 internal server error", stderr="", is_error=True))
    assert router.fallback("glm-5.3", "coverage-reach", {}) == "deepseek"

def test_generator_repair_iteration_can_use_distinct_model(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_GENERATOR", "writer")
    monkeypatch.setenv("CRS_MODEL_GENERATOR_FIX", "fixer")
    router = ModelRouter()

    assert router.choose_model("seed-generator", {"iteration": 1}) == "writer"
    assert router.choose_model("seed-generator", {"iteration": 2}) == "fixer"


def test_existing_worker_receives_bounded_crash_review_without_new_role(tmp_path):
    prompts=[]
    def runner(prompt, **_kwargs):
        prompts.append(prompt)
        return ClaudeResult(text="completed")
    ctx=SimpleNamespace(source_dir=tmp_path,agent_work_dir=tmp_path,
                        ledger=SimpleNamespace(append=lambda _record:None))
    worker=WorkerRunner(ctx,"existing-role",runner=runner)
    task={"id":"task-review","worker_type":"source-hypothesis","area_id":"a",
          "budget_seconds":10,"output_paths":{},
          "crash_review":{"input_sha256":"proof-1","observed_manifestation":
                          {"sanitizer_class":"heap-buffer-overflow"},
                          "source_context":[{"path":"parser.c","start_line":1,"text":"read(buf);"}]}}
    try:worker._run(task)
    finally:worker.close()
    assert "existing-role" not in prompts[0]
    assert "parser.c" in prompts[0]
    assert "Do not discard, suppress, or delay a reproduced PoV" in prompts[0]


def test_worker_reads_valid_source_review_as_ranking_evidence(tmp_path):
    import json
    def runner(prompt, **_kwargs):
        packet=json.loads(prompt.split("task_packet=",1)[1].split("\n",1)[0])
        output=Path(packet["crash_review"]["review_output_path"])
        output.write_text(json.dumps({"candidate_id":"proof-1",
            "reconciliation_status":"contradictory",
            "source_mechanism_hypotheses":[{"mechanism":"upstream length error"}],
            "source_refs":["parser.c"],"reason":"length calculated in caller"}))
        return ClaudeResult(text="completed")
    from pathlib import Path
    ctx=SimpleNamespace(source_dir=tmp_path,agent_work_dir=tmp_path,
                        ledger=SimpleNamespace(append=lambda _record:None))
    worker=WorkerRunner(ctx,"existing-role",runner=runner)
    task={"id":"task-review","worker_type":"source-hypothesis","area_id":"a",
          "budget_seconds":10,"output_paths":{},
          "crash_review":{"input_sha256":"proof-1",
              "review_output_path":str(tmp_path/"source-reviews"/"proof-1-task-review.json")}}
    try:
        worker.launch_or_poll([task])
        worker.futures["task-review"].result(timeout=5)
        result=worker.launch_or_poll([])[0]
    finally:worker.close()
    assert result["evidence"][0]["review"]["reconciliation_status"]=="contradictory"
    assert result["evidence"][0]["review"]["source_refs"]==["parser.c"]


def test_worker_reports_bounded_generated_inputs_with_target_identity(tmp_path):
    import json
    from pathlib import Path
    def runner(prompt, **_kwargs):
        packet=json.loads(prompt.split("task_packet=",1)[1].split("\n",1)[0])
        output=Path(packet["output_paths"]["worker_seeds"]);output.mkdir(parents=True,exist_ok=True)
        (output/"near-seed").write_bytes(b"seed")
        return ClaudeResult(text="completed")
    ctx=SimpleNamespace(source_dir=tmp_path,agent_work_dir=tmp_path,
                        ledger=SimpleNamespace(append=lambda _record:None))
    worker=WorkerRunner(ctx,"existing-role",runner=runner)
    task={"id":"task-target","worker_type":"coverage-reach","area_id":"area",
        "budget_seconds":10,"output_paths":{"worker_seeds":str(tmp_path/"worker-seeds")},
        "reach_record":{"target_id":"target-1"}}
    try:
        worker.launch_or_poll([task]);worker.futures["task-target"].result(timeout=5)
        result=worker.launch_or_poll([])[0]
    finally:worker.close()
    assert result["area_id"]=="area"
    assert result["target_id"]=="target-1"
    assert len(result["artifacts"])==1
    assert result["artifacts"][0].endswith("near-seed")

def test_cost_ledger_is_append_only_and_resumes(tmp_path):
    first=CostLedger(tmp_path,ceiling=2.0)
    first.record(worker_id="w",task_type="pov",model="m",fresh_tokens=1,
        cache_read_tokens=2,cache_write_tokens=3,reported_cost=0.5,
        estimated_litellm_cost=0,refusal=False,success=True)
    resumed=CostLedger(tmp_path,ceiling=2.0)
    assert resumed.spent==0.5
    assert len((tmp_path/"model_usage.jsonl").read_text().splitlines())==1
    assert (tmp_path/"model_usage.jsonl").stat().st_mode & 0o777==0o644


def test_endpoint_down_cools_model_instead_of_hammering(monkeypatch):
    # Regression: a 500 / unreachable-gateway failure is neither a policy refusal
    # nor a rate limit, and used to leave health untouched -- so the router kept
    # relaunching doomed workers into a dead endpoint for the whole run. It must
    # now mark the model unhealthy on a cooldown, and recover after the cooldown.
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "primary")
    clock = {"t": 1000.0}
    router = ModelRouter(clock=lambda: clock["t"])
    down = SimpleNamespace(
        text=("API Error: 500 litellm.InternalServerError: Cannot connect to host "
              "your-litellm:4000 [Name or service not known]"),
        stderr="", is_error=True)
    assert router.is_endpoint_down(down)
    assert not router.is_refusal(down)

    router.record_result("coverage-reach", "primary", down)
    entry = router.health["primary"]
    assert entry["healthy"] is False and entry["endpoint_down"] is True
    assert entry["retry_at"] > clock["t"]
    # While cooled down the lane is not eligible; after the cooldown it retries.
    assert router._healthy("primary") is False
    clock["t"] = entry["retry_at"] + 1
    assert router._healthy("primary") is True

    # A later success clears the strike and restores health.
    router.record_result("coverage-reach", "primary",
                         SimpleNamespace(text="ok", stderr="", is_error=False))
    assert router.health["primary"]["healthy"] is True


def test_rotation_model_takes_precedence_over_fallback_on_alternate_pass(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "primary")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "fallback")
    monkeypatch.setenv("CRS_MODEL_ROTATION", "rotation")
    router = ModelRouter()
    router.set_pass_variant(True)
    # A configured rotation model is preferred over the generic fallback.
    assert router.choose_model("coverage-reach") == "rotation"
    # Off the alternate pass, the primary is used.
    router.set_pass_variant(False)
    assert router.choose_model("coverage-reach") == "primary"


def test_rotation_model_makes_swap_real_when_primary_equals_fallback(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "glm")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "glm")  # swap alone would be a no-op
    monkeypatch.setenv("CRS_MODEL_ROTATION", "glm-alt")
    router = ModelRouter()
    router.set_pass_variant(True)
    assert router.choose_model("coverage-reach") == "glm-alt"


def test_alternate_pass_is_not_broken_when_nothing_distinct_to_rotate_to(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "glm")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "glm")
    monkeypatch.delenv("CRS_MODEL_ROTATION", raising=False)
    router = ModelRouter()
    router.set_pass_variant(True)
    # No distinct alternate exists, so choose_model falls through to the primary
    # rather than crashing or returning a bogus route (the change of tack is then
    # carried by the stuck-assist prompt, not the model).
    assert router.choose_model("coverage-reach") == "glm"


def test_exploit_chain_unknown_cwe_downgrades_to_reasoning(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "opus")
    monkeypatch.setenv("CRS_MODEL_REASONING", "sonnet")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "sonnet")
    router = ModelRouter()
    assert router.choose_model("exploit-chain", {"chain_cwe": "CWE-416"}) == "opus"
    assert router.choose_model("exploit-chain", {"chain_cwe": "UNKNOWN"}) == "sonnet"


def test_exploit_chain_known_cwe_stays_on_offensive(monkeypatch):
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "opus")
    monkeypatch.setenv("CRS_MODEL_REASONING", "sonnet")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "sonnet")
    router = ModelRouter()
    for cwe in ("CWE-120", "CWE-416", "CWE-190", "CWE-476"):
        assert router.choose_model("exploit-chain", {"chain_cwe": cwe}) == "opus"
