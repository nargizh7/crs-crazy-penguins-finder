"""Regression tests for the priority inflation bug.

Bug: record_submission() added +10 to ALL non-matching areas per submission
with no per-area cap. After 10 CPVs, all 32 areas hit 150.0 ceiling.
Fix: Per-area submission_boost field, capped at CRS_MAX_SUBMISSION_BOOST.
"""

from crs.src.discovery_state import DiscoveryState
from crs.src.limits import Budget
from crs.src.scheduler import FinderScheduler


def area(area_id, filename, function, priority):
    return {
        "id": area_id,
        "kind": "source-file",
        "harness": "fuzz",
        "files": [filename],
        "functions": [function],
        "priority": priority,
        "signals": [],
        "status": "open",
    }


def test_submission_boost_capped_per_area(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0
    state.areas = [area("a", "a.c", "fn_a", 50.0), area("b", "b.c", "fn_b", 60.0)]

    for i in range(20):
        state.record_submission({
            "investigation_group": f"family-{i}",
            "semantic_cluster": {"source_area": "unrelated.c", "top_function": "x"},
        })

    assert state.areas[0].get("submission_boost", 0) <= 15.0
    assert state.areas[1].get("submission_boost", 0) <= 15.0
    assert state.areas[0]["priority"] <= 65.0
    assert state.areas[1]["priority"] <= 75.0


def test_submission_boost_preserves_discrimination(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0
    state.areas = [
        area("high", "high.c", "critical", 90.0),
        area("low", "low.c", "trivial", 30.0),
    ]

    for i in range(15):
        state.record_submission({
            "investigation_group": f"fam-{i}",
            "semantic_cluster": {"source_area": "other.c", "top_function": "other"},
        })

    high_pri = float(state.areas[0]["priority"])
    low_pri = float(state.areas[1]["priority"])
    assert high_pri > low_pri
    assert high_pri - low_pri >= 40.0


def test_zero_boost_config_is_noop(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.submission_neighbor_boost = 0.0
    state.max_submission_boost = 15.0
    state.areas = [area("a", "a.c", "fn", 50.0)]

    state.record_submission({
        "investigation_group": "fam-0",
        "semantic_cluster": {"source_area": "other.c", "top_function": "other"},
    })

    assert state.areas[0]["priority"] == 50.0
    assert state.areas[0].get("submission_boost", 0) == 0


def test_matched_area_deprioritized_unmatched_boosted(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0
    state.areas = [
        area("matched", "vuln.c", "vuln_fn", 80.0),
        area("other1", "other1.c", "fn1", 60.0),
        area("other2", "other2.c", "fn2", 40.0),
    ]

    state.record_submission({
        "investigation_group": "family-1",
        "semantic_cluster": {
            "source_area": "/vuln.c",
            "top_function": "vuln_fn",
            "reconciliation_status": "consistent",
        },
    })

    assert state.areas[0]["status"] == "deprioritized"
    assert state.areas[0]["priority"] == 0.0
    assert state.areas[1]["priority"] == 62.0
    assert state.areas[2]["priority"] == 42.0


def test_submission_boost_survives_persist_reload(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a", "a.c", "fn", 50.0)]

    state.record_submission({
        "investigation_group": "fam-0",
        "semantic_cluster": {"source_area": "other.c", "top_function": "other"},
    })

    state.persist()
    state2 = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    assert state2.areas[0].get("submission_boost") == 2.0
    assert state2.areas[0]["priority"] == 52.0


def test_submission_boost_never_decreases_priority(tmp_path):
    """If engagement pushed priority above 150, submission must not pull it down."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a", "a.c", "fn", 80.0)]

    scheduler = FinderScheduler(state, Budget(120))
    scheduler.engagement_max_boost = 10.0
    scheduler._apply_engagement_signal({
        "task_id": "t1", "area_id": "a", "status": "completed",
        "give_up": False, "usage": {"output_tokens": 50000},
    })

    priority_after_engagement = float(state.areas[0]["priority"])
    assert priority_after_engagement > 80.0

    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0
    state.record_submission({
        "investigation_group": "fam-0",
        "semantic_cluster": {"source_area": "other.c", "top_function": "other"},
    })

    assert float(state.areas[0]["priority"]) >= priority_after_engagement


def test_engagement_plus_submission_under_cap(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a", "a.c", "fn", 140.0)]

    scheduler = FinderScheduler(state, Budget(120))
    scheduler.engagement_max_boost = 10.0
    scheduler._apply_engagement_signal({
        "task_id": "t1", "area_id": "a", "status": "completed",
        "give_up": False, "usage": {"output_tokens": 50000},
    })

    assert state.areas[0]["priority"] <= 200.0

    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0
    for i in range(20):
        state.record_submission({
            "investigation_group": f"fam-{i}",
            "semantic_cluster": {"source_area": "other.c", "top_function": "other"},
        })

    assert state.areas[0]["priority"] <= 200.0
