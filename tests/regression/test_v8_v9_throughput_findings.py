"""Regression tests for the V7/V8 final-round runs and the V9 libexif run.

Evidence: submissions/crsbench-v8-final-round/afc-libexif-delta-02/ (0/1 CPV in
7h 51m; the key was at $6.41 while the Finder counted $50.99, one worker
"paced", 30 of 32 sessions ended error_max_budget_usd) and
submissions/crsbench-v9-final-round/afc-libexif-delta-02/ (1/1 CPV at 31 min;
two probe workers, the first slot spent on an Olympus reach record outside the
diff, the Fuji diff task that crashed in 10 minutes started at minute 19).
Each test replays one of those measurements against the code meant to fix it.
"""
import time
from unittest.mock import patch

import pytest

from crs.src.allocator import EfficiencyAllocator
from crs.src.cost_ledger import CostLedger
from crs.src.discovery_state import DiscoveryState
from crs.src.limits import Budget
from crs.src.scheduler import FinderScheduler

DEEPSEEK = "deepseek/deepseek-v4.1-flash"
GLM = "zai-org/GLM-5.3"
# V8 libexif model_usage.jsonl totals: (sessions, Claude Code dollars, gateway estimate).
V8_DEEPSEEK = (18, 28.4739, 0.9425)
V8_GLM = (16, 22.5178, 0.0)  # GLM had no configured prices in V8
V8_KEY_SPEND = 6.410795


def _v8_ledger(tmp_path):
    ledger = CostLedger(tmp_path / "usage", ceiling=50.0)
    for model, (sessions, reported, estimated) in ((DEEPSEEK, V8_DEEPSEEK), (GLM, V8_GLM)):
        for _ in range(sessions):
            ledger.record(worker_id="w", task_type="reach-exploit", model=model,
                          fresh_tokens=0, cache_read_tokens=0, cache_write_tokens=0,
                          reported_cost=reported / sessions,
                          estimated_litellm_cost=estimated / sessions,
                          refusal=False, success=False)
    return ledger


# --- V8: an unpriced route was counted at Claude Code's prices ---------------

def test_v8_unpriced_route_is_counted_at_key_spend_not_claude_prices(tmp_path):
    allocator = EfficiencyAllocator(_v8_ledger(tmp_path), Budget(28200),
                                    spend_probe=lambda: V8_KEY_SPEND, max_workers=6)
    # Before the key is read, the old (Claude-priced) count is all there is.
    assert allocator.spent == pytest.approx(0.9425 + 22.5178)
    allocator.refresh()
    glm_actual = V8_KEY_SPEND - 0.9425
    assert allocator.unpriced_ratio() == pytest.approx(22.5178 / glm_actual)
    assert allocator.spent == pytest.approx(V8_KEY_SPEND)
    assert allocator.money_left() == pytest.approx(50.0 - V8_KEY_SPEND)
    assert allocator.spent_by_model("glm") == pytest.approx(glm_actual)
    # The GLM cap is converted into Claude Code dollars at the measured ratio
    # instead of 1:1, which ended its V8 sessions after ~$1.40 of real work.
    assert allocator.session_cap(1.0, GLM) == pytest.approx(allocator.unpriced_ratio())
    assert allocator.snapshot()["unpriced_price_ratio"] == pytest.approx(4.118, rel=1e-3)


def test_v8_key_spend_still_floors_an_undercounting_ledger(tmp_path):
    # V6: the ledger read $11.93 while the key was at $50.80. The key still wins.
    ledger = CostLedger(tmp_path / "usage", ceiling=50.0)
    ledger.record(worker_id="w", task_type="t", model=DEEPSEEK, fresh_tokens=0,
                  cache_read_tokens=0, cache_write_tokens=0, reported_cost=11.93,
                  estimated_litellm_cost=11.93, refusal=False, success=True)
    allocator = EfficiencyAllocator(ledger, Budget(28200), spend_probe=lambda: 50.80)
    allocator.refresh()
    assert allocator.spent == pytest.approx(50.80)
    assert allocator.exhausted


def test_v8_lagging_key_reading_does_not_inflate_the_ratio(tmp_path):
    # Just after boot the key may not yet include the canaries; no calibration then.
    ledger = CostLedger(tmp_path / "usage", ceiling=50.0)
    ledger.record(worker_id="canary", task_type="model-canary", model=GLM, fresh_tokens=0,
                  cache_read_tokens=0, cache_write_tokens=0, reported_cost=0.21,
                  estimated_litellm_cost=0.0, refusal=False, success=True)
    allocator = EfficiencyAllocator(ledger, Budget(28200), spend_probe=lambda: 0.01)
    allocator.refresh()
    assert allocator.unpriced_ratio() == 1.0
    assert allocator.spent == pytest.approx(0.21)


def test_v8_paced_capacity_uses_real_burn_not_claude_burn(tmp_path):
    allocator = EfficiencyAllocator(_v8_ledger(tmp_path), Budget(28200),
                                    spend_probe=lambda: V8_KEY_SPEND, max_workers=6)
    allocator.refresh()
    ratio = allocator.unpriced_ratio()
    # V8 health-latest.json: $31.35 per worker-hour at Claude prices -> capacity 1.
    # The same GLM sessions at key prices burn ~$1.36/h against a ~$5.6/h pace.
    for _ in range(3):
        allocator.observe("reach-exploit", "escalation", cost=1.40 / ratio, seconds=900,
                          progressed=False, failed=False)
    assert allocator.capacity(open_areas=36) == 4
    assert allocator.last_capacity["reason"] == "paced"


# --- V9: two probe workers held the Fuji diff for 19 minutes -----------------

def test_v9_probe_lane_starts_every_open_area_up_to_the_hardware(tmp_path):
    allocator = EfficiencyAllocator(CostLedger(tmp_path / "usage", ceiling=50.0),
                                    Budget(28200), max_workers=6)
    assert allocator.capacity(open_areas=36) == 6
    assert allocator.last_capacity["reason"] == "probe"
    assert allocator.capacity(open_areas=3) == 3
    # The money at risk in one slice does not grow with the worker count: each
    # session's cap is its share, and the share divides by the concurrency.
    one = allocator.allocation("reach-exploit", "cheap", slice_seconds=1800, concurrency=1)
    six = allocator.allocation("reach-exploit", "cheap", slice_seconds=1800, concurrency=6)
    assert 6 * six == pytest.approx(one)


def _libexif_areas():
    def area(area_id, kind, path, priority):
        return {"id": area_id, "kind": kind, "harness": "exif_from_data_fuzzer",
                "files": [path], "functions": [], "priority": priority,
                "signals": [], "status": "open"}

    # The V9 areas.json ranks: canon diff 132, fuji diff 122, test-only diffs 122,
    # and the Olympus source file (not in the diff) 91.
    return [
        area("canon", "delta-function", "libexif/canon/exif-mnote-data-canon.c", 132.0),
        area("makefile", "delta-function", "test/Makefile.am", 122.0),
        area("test-value", "delta-function", "test/test-value.c", 122.0),
        area("fuji", "delta-function", "libexif/fuji/exif-mnote-data-fuji.c", 122.0),
        area("olympus", "source-file", "libexif/olympus/exif-mnote-data-olympus.c", 91.0),
    ]


def _reach(area_id):
    now = time.time()
    return {
        "id": f"reach-{area_id}", "area_id": area_id,
        "target_file": "exif-mnote-data.c", "target_function": "load", "target_line": 1,
        "suspected_bug_class": "heap-buffer-overflow", "closest_input": "",
        "coverage_evidence": [], "debug_evidence": [], "unsatisfied_conditions": [],
        "controlled_fields": [], "input_transformations": [],
        "next_objective": "reach the exact target operation",
        "status": "open", "created_at": now, "updated_at": now,
    }


def test_v9_reach_record_outside_the_diff_waits_for_the_changed_code(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_DELTA_FOCUS_ROUNDS", "0")  # reach rules after the focus phase
    state = DiscoveryState(tmp_path / "state", "exif_from_data_fuzzer")
    state.areas = _libexif_areas()
    state.reach_records = [_reach("olympus")]
    scheduler = FinderScheduler(state, Budget(28200))

    tasks = scheduler.choose_work(active=0, capacity=2)

    assert {task["area_id"] for task in tasks} == {"canon", "fuji"}
    assert not any(task.get("reach_record") for task in tasks)
    # Once the changed production code has been visited the record is eligible.
    later = scheduler.choose_work(active=0, capacity=2)
    assert any(task.get("reach_record", {}).get("id") == "reach-olympus" for task in later)


def test_v9_reach_record_inside_the_diff_still_runs_first(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_DELTA_FOCUS_ROUNDS", "0")
    state = DiscoveryState(tmp_path / "state", "exif_from_data_fuzzer")
    state.areas = _libexif_areas()
    state.reach_records = [_reach("fuji")]
    scheduler = FinderScheduler(state, Budget(28200))

    tasks = scheduler.choose_work(active=0, capacity=2)

    assert tasks[0]["reach_record"]["id"] == "reach-fuji"
    assert {task["area_id"] for task in tasks} == {"fuji", "canon"}


def test_build_script_only_diff_is_not_changed_production_code():
    assert not FinderScheduler._changed_production(
        {"kind": "delta-function", "files": ["test/Makefile.am"]})
    assert not FinderScheduler._changed_production(
        {"kind": "delta-function", "files": ["CMakeLists.txt"]})
    assert FinderScheduler._changed_production(
        {"kind": "delta-function", "files": ["libexif/fuji/exif-mnote-data-fuji.c"]})
    assert not FinderScheduler._changed_production(
        {"kind": "source-file", "files": ["libexif/fuji/exif-mnote-data-fuji.c"]})


# --- Every run took 8 hours whether or not anything was left to find ---------

def test_stall_horizon_raises_the_task_share_and_the_pace(tmp_path):
    allocator = EfficiencyAllocator(CostLedger(tmp_path / "usage", ceiling=50.0),
                                    Budget(28200), max_workers=6)
    full = allocator.fair_share(1800, 6)
    allocator.horizon = lambda: 3 * 3600.0
    short = allocator.fair_share(1800, 6)
    assert short == pytest.approx(full * 28200 / (3 * 3600), rel=0.01)
    assert allocator.pace() == pytest.approx(50.0 / (3 * 3600), rel=0.01)
    assert allocator.snapshot()["seconds_left"] == pytest.approx(3 * 3600)


def test_scheduler_horizon_is_the_earlier_of_deadline_and_stall_stop(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_STALL_STOP_HOURS", "3")
    scheduler = FinderScheduler(DiscoveryState(tmp_path / "state", "fuzz", tmp_path),
                                Budget(28200))
    base = time.monotonic()
    scheduler.last_new_pov_at = base
    with patch("time.monotonic", return_value=base + 3600):
        assert scheduler.expected_remaining_seconds() == pytest.approx(2 * 3600, abs=1)
    monkeypatch.setenv("CRS_STALL_STOP_HOURS", "0")
    unlimited = FinderScheduler(DiscoveryState(tmp_path / "state2", "fuzz", tmp_path),
                                Budget(28200))
    assert unlimited.expected_remaining_seconds() == pytest.approx(28200, abs=5)
