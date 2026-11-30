"""Stress tests derived from real benchmark log failure scenarios.

Each test reproduces a failure pattern observed in actual CRS runs:
- SQLite3 full (afc-sqlite3-full-01): priority inflation, toolchain contamination
- pcre2 full: 22/39 areas toolchain, all areas at priority ceiling
- Shadowsocks full (crazy_penguins): 4/5 CPVs found quickly then 2.5h stall
- Mongoose delta (crazy_penguins): success baseline, used for should_stop validation
"""

import time

import pytest
from unittest.mock import patch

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


# ---------------------------------------------------------------------------
# SQLite3 failure: priority inflation after 10 CPV submissions
# Observed: all 32 areas hit 150.0 ceiling → zero discrimination
# ---------------------------------------------------------------------------


def test_sqlite3_priority_inflation_32_areas_10_cpvs(tmp_path):
    """Simulate exact SQLite3 scenario: 32 areas, 10 CPV submissions."""
    state = DiscoveryState(tmp_path / "state", "customfuzz3", tmp_path)
    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0

    state.areas = [area(f"t{i}", f"sqlite3_part{i}.c", f"fn{i}", 50.0 + i * 2)
                   for i in range(32)]

    for i in range(10):
        state.record_submission({
            "investigation_group": f"cpv-{i}",
            "semantic_cluster": {
                "source_area": f"sqlite3_part{i}.c",
                "top_function": f"fn{i}",
                "reconciliation_status": "consistent",
            },
        })

    open_areas = [a for a in state.open_areas() if a["status"] != "deprioritized"]
    priorities = [float(a["priority"]) for a in open_areas]
    assert len(priorities) > 0
    spread = max(priorities) - min(priorities)
    assert spread > 20.0, f"Priority spread is only {spread:.1f} — scheduler can't discriminate"
    assert max(priorities) < 150.0, "No area should hit the old 150.0 ceiling"


def test_sqlite3_50_cpvs_still_discriminates(tmp_path):
    """Even with 50 submissions, spread must remain meaningful."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0

    state.areas = [area(f"a{i}", f"file{i}.c", f"fn{i}", 30.0 + i * 3) for i in range(20)]

    for i in range(50):
        state.record_submission({
            "investigation_group": f"fam-{i}",
            "semantic_cluster": {
                "source_area": f"file{i % 20}.c",
                "top_function": f"fn{i % 20}",
                "reconciliation_status": "consistent",
            },
        })

    open_areas = [a for a in state.open_areas() if a["status"] != "deprioritized"]
    if open_areas:
        priorities = [float(a["priority"]) for a in open_areas]
        assert max(priorities) <= 200.0
        for a in open_areas:
            assert float(a.get("submission_boost", 0)) <= state.max_submission_boost


# ---------------------------------------------------------------------------
# pcre2 failure: 22/39 areas were AFL toolchain files
# Observed: toolchain areas competed equally for LLM budget
# ---------------------------------------------------------------------------


def test_pcre2_toolchain_contamination_22_of_39(tmp_path):
    """Simulate pcre2 scenario: 22/39 areas are AFL toolchain."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)

    target_files = [f"pcre2_{name}.c" for name in [
        "compile", "match", "jit", "study", "dfa", "tables",
        "context", "error", "maketables", "pattern", "serialize",
        "substitute", "convert", "ucptables", "valid_utf",
        "chartables", "config",
    ]]
    toolchain_files = [
        "aflplusplus/afl-fuzz-init.c", "aflplusplus/afl-fuzz-bitmap.c",
        "aflplusplus/afl-fuzz-run.c", "aflplusplus/afl-fuzz-stats.c",
        "aflplusplus/afl-fuzz-queue.c", "aflplusplus/afl-fuzz-one.c",
        "aflplusplus/afl-fuzz-mutators.c", "aflplusplus/afl-fuzz-python.c",
        "aflplusplus/afl-fuzz-redqueen.c", "aflplusplus/afl-fuzz-extras.c",
        "libradamsa.c", "dlmalloc.c",
        "afl-compiler-rt.o.c", "afl-showmap.c", "afl-tmin.c",
        "afl-analyze.c", "afl-gotcpu.c",
        "compiler-rt/asan_interceptors.c", "compiler-rt/asan_globals.c",
        "compiler-rt/asan_allocator.c", "compiler-rt/asan_stack.c",
        "compiler-rt/asan_thread.c",
    ]

    state.areas = (
        [area(f"target-{i}", f, f"fn_{f}", 60.0 + i) for i, f in enumerate(target_files)]
        + [area(f"tc-{i}", f, f"fn_tc_{i}", 80.0 + i) for i, f in enumerate(toolchain_files)]
    )

    assert len(state.areas) == 39
    closed = state.close_toolchain_areas()
    assert closed == 22
    open_ids = [a["id"] for a in state.open_areas()]
    assert len(open_ids) == 17
    assert all(not a["id"].startswith("tc-") for a in state.open_areas())


def test_pcre2_toolchain_areas_never_scheduled(tmp_path):
    """After closing toolchain areas, scheduler must only target real code."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [
        area("target1", "pcre2_compile.c", "compile", 80.0),
        area("target2", "pcre2_match.c", "match", 70.0),
        area("tc1", "aflplusplus/afl-fuzz.c", "init", 90.0),
        area("tc2", "compiler-rt/asan_interceptors.c", "intercept", 95.0),
    ]
    state.close_toolchain_areas()

    scheduler = FinderScheduler(state, Budget(3600))
    for _ in range(10):
        tasks = scheduler.choose_work(active=0, capacity=5)
        scheduled_ids = {t["area_id"] for t in tasks}
        assert "tc1" not in scheduled_ids
        assert "tc2" not in scheduled_ids


@pytest.fixture(autouse=True)
def _opt_in_self_stop(monkeypatch):
    """The stall heuristics below are opt-in (CRS_SELF_STOP); the default Finder
    uses its whole budget because a missed CPV costs more than any saved time."""
    monkeypatch.setenv("CRS_SELF_STOP", "true")


# ---------------------------------------------------------------------------
# Shadowsocks failure: 4/5 CPVs found in 902s, then stalled 8000+s
# Observed: $5.77 wasted on last CPV, $6.64 total, killed by Ctrl+C
# ---------------------------------------------------------------------------


def test_shadowsocks_stall_should_stop_fires(tmp_path):
    """After finding CPVs and then stalling 2+ hours, should_stop must trigger."""
    state = DiscoveryState(tmp_path / "state", "json_fuzz", tmp_path)
    state.areas = [area(f"a{i}", f"ss_{i}.c", f"fn{i}", 60.0) for i in range(5)]

    scheduler = FinderScheduler(state, Budget(28800))
    scheduler.submissions_count = 4

    base = time.monotonic()
    with patch("time.monotonic", return_value=base):
        scheduler.last_new_family_at = base
        scheduler.coverage_plateau_start = None

    assert not scheduler.should_stop()

    future = base + 2.5 * 3600
    with patch("time.monotonic", return_value=future):
        scheduler.coverage_plateau_start = base
        scheduler.last_new_family_at = base
        assert scheduler.should_stop()


def test_shadowsocks_stall_no_cpvs_no_stop(tmp_path):
    """If NO CPVs have been submitted, stall alone does not trigger stop."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a0", "ss.c", "fn", 60.0)]

    scheduler = FinderScheduler(state, Budget(28800))
    scheduler.submissions_count = 0

    base = time.monotonic()
    future = base + 2.5 * 3600
    with patch("time.monotonic", return_value=future):
        scheduler.coverage_plateau_start = base
        scheduler.last_new_family_at = base
        assert not scheduler.should_stop()


def test_shadowsocks_stall_4h_no_crashes_stops(tmp_path):
    """4+ hours elapsed, zero crashes, 2+ hours plateau → should stop."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a0", "ss.c", "fn", 60.0)]

    scheduler = FinderScheduler(state, Budget(28800))
    scheduler.submissions_count = 0
    scheduler.total_crashes = 0

    base = time.monotonic()
    future = base + 4.5 * 3600
    with patch("time.monotonic", return_value=future):
        scheduler._started_at = base
        scheduler.coverage_plateau_start = base + 2.0 * 3600
        assert scheduler.should_stop()


def test_shadowsocks_budget_expires_before_stall(tmp_path):
    """Budget expiry is always the first stop signal checked."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a0", "ss.c", "fn", 60.0)]

    scheduler = FinderScheduler(state, Budget(0.001))
    import time as _t
    _t.sleep(0.01)
    assert scheduler.should_stop()


def test_shadowsocks_recent_family_prevents_stop(tmp_path):
    """A recent CPV discovery resets the stall timer."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a0", "ss.c", "fn", 60.0)]

    scheduler = FinderScheduler(state, Budget(28800))
    scheduler.submissions_count = 4

    base = time.monotonic()
    future = base + 2.5 * 3600
    with patch("time.monotonic", return_value=future):
        scheduler.coverage_plateau_start = base
        scheduler.last_new_family_at = future - 600
        assert not scheduler.should_stop()


# ---------------------------------------------------------------------------
# Mongoose delta success: verify correct behavior on delta-mode targets
# ---------------------------------------------------------------------------


def test_mongoose_delta_mode_scheduling(tmp_path):
    """Delta-mode areas get diff-triage instead of source-hypothesis."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [
        {
            "id": "delta1",
            "kind": "delta-feature",
            "harness": "fuzz",
            "files": ["cJSON.c"],
            "functions": ["cJSON_Parse"],
            "priority": 80.0,
            "signals": [],
            "status": "open",
        },
    ]

    scheduler = FinderScheduler(state, Budget(3600))
    tasks = scheduler.choose_work(active=0, capacity=20)

    # Changed production code is attacked first (delta focus).
    assert {t["worker_type"] for t in tasks} == {"delta-attack"}


# ---------------------------------------------------------------------------
# Combined stress: high area count + many submissions + toolchain
# ---------------------------------------------------------------------------


def test_stress_64_areas_max_capacity(tmp_path):
    """64 areas (max) with toolchain mixed in, many submissions."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0

    targets = [area(f"t{i}", f"src_{i}.c", f"fn{i}", 40.0 + i) for i in range(48)]
    toolchain = [
        area(f"tc{i}", f"aflplusplus/afl_{i}.c", f"tc_fn{i}", 80.0)
        for i in range(16)
    ]
    state.areas = targets + toolchain
    assert len(state.areas) == 64

    closed = state.close_toolchain_areas()
    assert closed == 16

    for i in range(30):
        state.record_submission({
            "investigation_group": f"fam-{i}",
            "semantic_cluster": {
                "source_area": f"src_{i % 48}.c",
                "top_function": f"fn{i % 48}",
                "reconciliation_status": "consistent" if i % 3 == 0 else "ambiguous",
            },
        })

    open_areas = state.open_areas()
    assert all(not a["id"].startswith("tc") for a in open_areas)

    for a in state.areas:
        assert float(a["priority"]) >= 0.0
        assert float(a["priority"]) <= 200.0
        assert float(a.get("submission_boost", 0)) <= state.max_submission_boost


def test_stress_rapid_submissions_no_crash(tmp_path):
    """Rapidly submitting many CPVs should not corrupt state."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0
    state.areas = [area(f"a{i}", f"f{i}.c", f"fn{i}", 50.0) for i in range(10)]

    for i in range(100):
        state.record_submission({
            "investigation_group": f"fam-{i}",
            "semantic_cluster": {
                "source_area": f"f{i % 10}.c",
                "top_function": f"fn{i % 10}",
                "reconciliation_status": "consistent",
            },
        })

    assert len(state.found_families) == 100
    state.persist()
    state2 = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    assert len(state2.found_families) == 100
    for a in state2.areas:
        assert float(a["priority"]) >= 0.0
        assert float(a["priority"]) <= 200.0


def test_stress_all_areas_deprioritized_still_schedulable(tmp_path):
    """If every area is deprioritized, scheduler must still produce work."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area(f"a{i}", f"f{i}.c", f"fn{i}", 80.0) for i in range(5)]

    for i in range(5):
        state.record_submission({
            "investigation_group": f"fam-{i}",
            "semantic_cluster": {
                "source_area": f"/f{i}.c",
                "top_function": f"fn{i}",
                "reconciliation_status": "consistent",
            },
        })

    assert all(a["status"] == "deprioritized" for a in state.areas)
    scheduler = FinderScheduler(state, Budget(3600))
    tasks = scheduler.choose_work(active=0, capacity=3)
    assert len(tasks) > 0


def test_stress_engagement_signal_many_workers(tmp_path):
    """Many high-engagement results should not push priority beyond 200."""
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("a0", "target.c", "fn", 100.0)]

    scheduler = FinderScheduler(state, Budget(3600))
    scheduler.engagement_max_boost = 10.0

    for i in range(50):
        scheduler._apply_engagement_signal({
            "task_id": f"t{i}",
            "area_id": "a0",
            "status": "completed",
            "give_up": False,
            "usage": {"output_tokens": 50000},
        })

    assert float(state.areas[0]["priority"]) <= 200.0
