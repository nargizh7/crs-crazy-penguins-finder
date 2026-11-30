"""Integration tests for full finder lifecycle scenarios.

These tests exercise multi-component interactions: discovery state + scheduler +
schema validation working together end-to-end.
"""

import time

from crs.src.discovery_state import DiscoveryState
from crs.src.limits import Budget
from crs.src.scheduler import FinderScheduler


def area(area_id, filename, function, priority, kind="source-file"):
    return {
        "id": area_id,
        "kind": kind,
        "harness": "fuzz",
        "files": [filename],
        "functions": [function],
        "priority": priority,
        "signals": [],
        "status": "open",
    }


def test_full_lifecycle_sqlite3_scenario(tmp_path):
    """Full SQLite3 benchmark: 32 areas, toolchain, 10 submissions."""
    state = DiscoveryState(tmp_path / "state", "customfuzz3", tmp_path)
    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0

    target_areas = [area(f"t{i}", f"sqlite3_part{i}.c", f"fn{i}", 50.0 + i * 2)
                    for i in range(26)]
    toolchain_areas = [
        area("tc0", "aflplusplus/afl-fuzz-init.c", "init", 90.0),
        area("tc1", "aflplusplus/libradamsa.c", "radamsa", 65.0),
        area("tc2", "aflplusplus/xxhash.h", "hash", 65.0),
        area("tc3", "afl-showmap.c", "showmap", 65.0),
        area("tc4", "compiler-rt/afl-compiler-rt.o.c", "rt", 65.0),
        area("tc5", "dlmalloc.c", "dlmalloc", 65.0),
    ]
    state.areas = target_areas + toolchain_areas

    closed = state.close_toolchain_areas()
    assert closed == 6
    assert len(state.open_areas()) == 26

    for i in range(10):
        state.record_submission({
            "investigation_group": f"cpv-{i}",
            "semantic_cluster": {
                "source_area": f"sqlite3_part{i}.c",
                "top_function": f"fn{i}",
                "reconciliation_status": "consistent",
            },
        })

    priorities = [float(a["priority"]) for a in state.open_areas()
                  if a["status"] != "deprioritized"]
    if priorities:
        assert max(priorities) - min(priorities) > 0
        assert max(priorities) < 150.0


def test_lifecycle_recon_to_scheduling(tmp_path):
    """Recon findings create areas that get scheduled immediately."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("existing", "main.c", "main", 50.0)]

    added = state.ingest_recon([
        {"id": "r1", "file": "parser.c", "line": 42,
         "symbol": "parse_input", "kind": "allocation-copy", "source": "source"},
        {"id": "r2", "file": "validator.c", "line": 100,
         "symbol": "validate", "kind": "input-length", "source": "source"},
    ])
    assert added == 2

    scheduler = FinderScheduler(state, Budget(3600))
    tasks = scheduler.choose_work(active=0, capacity=10)
    area_ids = {t["area_id"] for t in tasks}
    assert any(a["id"] in area_ids for a in state.areas if "parser.c" in a.get("files", []))


def test_lifecycle_replay_to_submission(tmp_path):
    """Replay creates area → engagement boosts it → submission deprioritizes it."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0
    state.areas = []

    state.ingest_replay({
        "observed_manifestation": {
            "project_frames": ["/src/vuln.c:100"],
        },
    })
    assert len(state.areas) == 1
    assert state.areas[0]["files"] == ["vuln.c"]

    scheduler = FinderScheduler(state, Budget(3600))
    scheduler.engagement_max_boost = 10.0
    scheduler._apply_engagement_signal({
        "task_id": "t1", "area_id": state.areas[0]["id"],
        "status": "completed", "give_up": False,
        "usage": {"output_tokens": 15000},
    })
    assert float(state.areas[0]["priority"]) > 90.0

    state.record_submission({
        "investigation_group": "vuln-family",
        "semantic_cluster": {
            "source_area": "vuln.c",
            "top_function": "",
            "reconciliation_status": "consistent",
        },
    })
    assert state.areas[0]["status"] == "deprioritized"


def test_lifecycle_coverage_vuln_scoring(tmp_path):
    """Coverage + vuln scoring combine in sort key."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [
        area("low_base", "a.c", "fn_a", 30.0),
        area("high_base", "b.c", "fn_b", 80.0),
    ]

    state.apply_vuln_scores({"a.c": 35.0})
    state.apply_coverage({
        "id": "cov1",
        "frontier": [{"file": "/src/a.c", "missed": 200, "percent": 10.0}],
    })

    sorted_areas = state.open_areas()
    assert sorted_areas[0]["id"] == "low_base"


def test_lifecycle_persist_and_reload_full_state(tmp_path):
    """All state fields survive persist → reload cycle."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a", "target.c", "fn", 50.0)]

    state.apply_vuln_scores({"target.c": 25.0})

    state.record_submission({
        "investigation_group": "fam-0",
        "semantic_cluster": {"source_area": "other.c", "top_function": "other"},
    })

    state.persist()

    state2 = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    assert state2.areas[0].get("vuln_score") == 25.0
    assert state2.areas[0].get("submission_boost") == 2.0
    assert state2.areas[0]["priority"] == 52.0
    assert state2.found_families == ["fam-0"]


def test_lifecycle_scheduler_pass_rotation(tmp_path):
    """Scheduler rotates through areas across passes."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area(f"a{i}", f"f{i}.c", f"fn{i}", 80.0 - i) for i in range(5)]

    scheduler = FinderScheduler(state, Budget(3600))

    all_visited = set()
    for _ in range(20):
        tasks = scheduler.choose_work(active=0, capacity=2)
        for t in tasks:
            all_visited.add(t["area_id"])

    assert len(all_visited) == 5


def test_lifecycle_reach_record_to_exploit(tmp_path):
    """Reach records progress from open → active → exploited."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a", "target.c", "fn", 80.0)]

    now = time.time()
    state.reach_records = [{
        "id": "r1", "area_id": "a", "target_file": "target.c",
        "target_function": "fn", "target_line": 42,
        "suspected_bug_class": "buffer-overflow",
        "closest_input": "", "coverage_evidence": [], "debug_evidence": [],
        "unsatisfied_conditions": [], "controlled_fields": [],
        "input_transformations": [], "next_objective": "reach target",
        "status": "open", "created_at": now, "updated_at": now,
        "target_reached": False, "distance": 10,
    }]

    scheduler = FinderScheduler(state, Budget(3600))
    tasks = scheduler.choose_work(active=0, capacity=5)
    reach_tasks = [t for t in tasks if t.get("reach_record")]
    assert len(reach_tasks) >= 1
    assert state.reach_records[0]["status"] == "active"

    state.record_submission({
        "investigation_group": "fam-0",
        "semantic_cluster": {
            "source_area": "target.c",
            "top_function": "fn",
            "reconciliation_status": "consistent",
        },
    })
    assert state.reach_records[0]["status"] == "exploited"


def test_lifecycle_deferred_tasks_retried(tmp_path):
    """Rate-limited tasks are deferred and retried next batch."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a", "target.c", "fn", 80.0)]

    scheduler = FinderScheduler(state, Budget(3600))

    scheduler.observe_results([{
        "task_id": "t1",
        "status": "failed",
        "error": "rate_limit: too many requests (429)",
        "task_packet": {
            "worker_type": "source-hypothesis",
            "area_id": "a",
        },
        "artifacts": [],
        "evidence": [],
    }])

    assert len(scheduler.deferred_tasks) == 1

    tasks = scheduler.choose_work(active=0, capacity=3)
    deferred_found = any(t["worker_type"] == "source-hypothesis" and t["area_id"] == "a"
                         for t in tasks)
    assert deferred_found
    assert len(scheduler.deferred_tasks) == 0
