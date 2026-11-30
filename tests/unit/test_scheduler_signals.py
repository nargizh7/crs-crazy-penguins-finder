"""Unit tests for scheduler signal processing.

Covers engagement signal, should_stop logic, pass rotation,
and deferred task retry.
"""

import time
from unittest.mock import patch

import pytest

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


class TestEngagementSignal:
    def test_high_engagement_boosts_priority(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "target.c", "fn", 50.0)]
        scheduler = FinderScheduler(state, Budget(3600))

        scheduler._apply_engagement_signal({
            "task_id": "t1", "area_id": "a", "status": "completed",
            "give_up": False, "usage": {"output_tokens": 10000},
        })

        assert float(state.areas[0]["priority"]) > 50.0
        assert "high-engagement" in state.areas[0]["signals"]

    def test_give_up_no_boost(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "target.c", "fn", 50.0)]
        scheduler = FinderScheduler(state, Budget(3600))

        scheduler._apply_engagement_signal({
            "task_id": "t1", "area_id": "a", "status": "completed",
            "give_up": True, "usage": {"output_tokens": 50000},
        })

        assert float(state.areas[0]["priority"]) == 50.0

    def test_failed_status_no_boost(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "target.c", "fn", 50.0)]
        scheduler = FinderScheduler(state, Budget(3600))

        scheduler._apply_engagement_signal({
            "task_id": "t1", "area_id": "a", "status": "failed",
            "give_up": False, "usage": {"output_tokens": 50000},
        })

        assert float(state.areas[0]["priority"]) == 50.0

    def test_below_floor_no_boost(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "target.c", "fn", 50.0)]
        scheduler = FinderScheduler(state, Budget(3600))
        scheduler.engagement_token_floor = 3000

        scheduler._apply_engagement_signal({
            "task_id": "t1", "area_id": "a", "status": "completed",
            "give_up": False, "usage": {"output_tokens": 2000},
        })

        assert float(state.areas[0]["priority"]) == 50.0

    def test_cap_at_200(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "target.c", "fn", 195.0)]
        scheduler = FinderScheduler(state, Budget(3600))

        scheduler._apply_engagement_signal({
            "task_id": "t1", "area_id": "a", "status": "completed",
            "give_up": False, "usage": {"output_tokens": 50000},
        })

        assert float(state.areas[0]["priority"]) <= 200.0

    def test_closed_area_not_boosted(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "target.c", "fn", 50.0)]
        state.areas[0]["status"] = "closed"
        scheduler = FinderScheduler(state, Budget(3600))

        scheduler._apply_engagement_signal({
            "task_id": "t1", "area_id": "a", "status": "completed",
            "give_up": False, "usage": {"output_tokens": 50000},
        })

        assert float(state.areas[0]["priority"]) == 50.0


class TestShouldStop:
    @pytest.fixture(autouse=True)
    def _opt_in_self_stop(self, monkeypatch):
        # The heuristics below are opt-in; the default Finder only stops on budget.
        monkeypatch.setenv("CRS_SELF_STOP", "true")

    def test_self_stop_is_off_by_default(self, tmp_path, monkeypatch):
        monkeypatch.delenv("CRS_SELF_STOP", raising=False)
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "f.c", "fn", 50.0)]
        scheduler = FinderScheduler(state, Budget(28800))
        scheduler.submissions_count = 1
        base = time.monotonic()
        with patch("time.monotonic", return_value=base + 3 * 3600):
            scheduler.coverage_plateau_start = base
            scheduler.last_new_family_at = base
            assert not scheduler.should_stop()
            assert scheduler.stop_reason == ""

    def test_stall_stop_without_any_pov_is_independent_of_plateau_self_stop(
            self, tmp_path, monkeypatch):
        monkeypatch.setenv("CRS_SELF_STOP", "false")
        monkeypatch.setenv("CRS_STALL_STOP_HOURS", "3")
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        scheduler = FinderScheduler(state, Budget(28800))
        base = time.monotonic()
        scheduler.last_new_pov_at = base
        scheduler.total_crashes = 3
        scheduler.submissions_count = 1  # Submitted non-PoV evidence is not enough.

        with patch("time.monotonic", return_value=base + 3 * 3600 - 1):
            assert not scheduler.should_stop()
        with patch("time.monotonic", return_value=base + 3 * 3600):
            assert scheduler.should_stop()
            assert scheduler.stop_reason == "self_stop_no_submitted_pov"

    def test_each_new_pov_restarts_the_stall_clock(self, tmp_path, monkeypatch):
        monkeypatch.setenv("CRS_SELF_STOP", "false")
        monkeypatch.setenv("CRS_STALL_STOP_HOURS", "3")
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        scheduler = FinderScheduler(state, Budget(28800))
        base = time.monotonic()
        scheduler.last_new_pov_at = base
        with patch("time.monotonic", return_value=base + 3600):
            scheduler.record_new_pov_submission()
        with patch("time.monotonic", return_value=base + 3600 + 3 * 3600 - 1):
            assert not scheduler.should_stop()
        with patch("time.monotonic", return_value=base + 3600 + 3 * 3600):
            assert scheduler.should_stop()
            assert scheduler.stop_reason == "self_stop_no_new_pov"

    def test_stall_stop_waits_for_staged_crashes_to_replay(self, tmp_path, monkeypatch):
        monkeypatch.setenv("CRS_STALL_STOP_HOURS", "3")
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        scheduler = FinderScheduler(state, Budget(28800))
        base = time.monotonic()
        scheduler.last_new_pov_at = base
        pending = [True]
        scheduler.pending_work = lambda: pending[0]
        with patch("time.monotonic", return_value=base + 4 * 3600):
            assert not scheduler.should_stop()
            pending[0] = False
            assert scheduler.should_stop()

    def test_stall_clock_starts_after_boot(self, tmp_path, monkeypatch):
        monkeypatch.setenv("CRS_STALL_STOP_HOURS", "3")
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        scheduler = FinderScheduler(state, Budget(28800))
        base = time.monotonic()
        with patch("time.monotonic", return_value=base + 600):
            scheduler.set_effective_budget(28200)
        assert scheduler.last_new_pov_at == base + 600

    def test_legacy_no_pov_knob_still_sets_the_stall_stop(self, tmp_path, monkeypatch):
        monkeypatch.delenv("CRS_STALL_STOP_HOURS", raising=False)
        monkeypatch.setenv("CRS_NO_POV_STOP_HOURS", "2")
        scheduler = FinderScheduler(DiscoveryState(tmp_path / "state", "fuzz", tmp_path),
                                    Budget(28800))
        assert scheduler.stall_stop_hours == 2.0

    def test_stall_stop_disabled_by_default(self, tmp_path, monkeypatch):
        monkeypatch.setenv("CRS_SELF_STOP", "false")
        monkeypatch.delenv("CRS_STALL_STOP_HOURS", raising=False)
        monkeypatch.delenv("CRS_NO_POV_STOP_HOURS", raising=False)
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        scheduler = FinderScheduler(state, Budget(28800))
        base = time.monotonic()
        scheduler.last_new_pov_at = base

        with patch("time.monotonic", return_value=base + 7 * 3600):
            assert not scheduler.should_stop()

    def test_budget_expired(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "f.c", "fn", 50.0)]
        scheduler = FinderScheduler(state, Budget(0.001))
        import time as _t
        _t.sleep(0.01)
        assert scheduler.should_stop()

    def test_plateau_with_submissions(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "f.c", "fn", 50.0)]
        scheduler = FinderScheduler(state, Budget(28800))
        scheduler.submissions_count = 1

        base = time.monotonic()
        future = base + 3 * 3600
        with patch("time.monotonic", return_value=future):
            scheduler.coverage_plateau_start = base
            scheduler.last_new_family_at = base
            assert scheduler.should_stop()
            assert scheduler.stop_reason == "self_stop_plateau"

    def test_no_submissions_no_stop(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "f.c", "fn", 50.0)]
        scheduler = FinderScheduler(state, Budget(28800))
        scheduler.submissions_count = 0

        base = time.monotonic()
        future = base + 3 * 3600
        with patch("time.monotonic", return_value=future):
            scheduler.coverage_plateau_start = base
            scheduler.last_new_family_at = base
            assert not scheduler.should_stop()

    def test_4h_no_crashes_stops(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "f.c", "fn", 50.0)]
        scheduler = FinderScheduler(state, Budget(28800))
        scheduler.total_crashes = 0
        scheduler.submissions_count = 0

        base = time.monotonic()
        future = base + 4.5 * 3600
        with patch("time.monotonic", return_value=future):
            scheduler._started_at = base
            scheduler.coverage_plateau_start = base + 2 * 3600
            assert scheduler.should_stop()

    def test_recent_family_prevents_stop(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "f.c", "fn", 50.0)]
        scheduler = FinderScheduler(state, Budget(28800))
        scheduler.submissions_count = 3

        base = time.monotonic()
        future = base + 3 * 3600
        with patch("time.monotonic", return_value=future):
            scheduler.coverage_plateau_start = base
            scheduler.last_new_family_at = future - 600
            assert not scheduler.should_stop()


class TestDeferredTasks:
    def test_rate_limited_task_retried(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "target.c", "fn", 80.0)]
        scheduler = FinderScheduler(state, Budget(3600))

        scheduler.observe_results([{
            "task_id": "t1", "status": "failed",
            "error": "rate_limit: too many requests (429)",
            "task_packet": {"worker_type": "source-hypothesis", "area_id": "a"},
            "artifacts": [], "evidence": [],
        }])
        assert len(scheduler.deferred_tasks) == 1

        tasks = scheduler.choose_work(active=0, capacity=3)
        assert any(t["worker_type"] == "source-hypothesis" for t in tasks)

    def test_non_retryable_error_not_deferred(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "target.c", "fn", 80.0)]
        scheduler = FinderScheduler(state, Budget(3600))

        scheduler.observe_results([{
            "task_id": "t1", "status": "failed",
            "error": "schema validation failed",
            "task_packet": {"worker_type": "source-hypothesis", "area_id": "a"},
            "artifacts": [], "evidence": [],
        }])
        assert len(scheduler.deferred_tasks) == 0

    def test_timeout_error_is_retryable(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
        state.areas = [area("a", "target.c", "fn", 80.0)]
        scheduler = FinderScheduler(state, Budget(3600))

        scheduler.observe_results([{
            "task_id": "t1", "status": "failed",
            "error": "timeout: worker did not finish in time",
            "task_packet": {"worker_type": "coverage-reach", "area_id": "a"},
            "artifacts": [], "evidence": [],
        }])
        assert len(scheduler.deferred_tasks) == 1
