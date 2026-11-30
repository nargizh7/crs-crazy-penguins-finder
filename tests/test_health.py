import json
from types import SimpleNamespace

from crs.src.health import HealthMonitor


class Fuzzers:
    def snapshot(self):
        return {"libfuzzer": {"alive": True, "pid": 42}}


class State:
    found_families = ["family-1"]

    def open_areas(self):
        return [{"id": "area-1"}]


def test_health_history_records_pressure_backlog_models_and_cost(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "crs.src.health.shutil.disk_usage",
        lambda _path: SimpleNamespace(free=1024, used=4096),
    )
    router = SimpleNamespace(health={"model": {"healthy": False}}, can_start=lambda: False)
    cost = SimpleNamespace(spent=12.5, ceiling=20.0, can_start=lambda: True)
    promoter = SimpleNamespace(raw_backlog=lambda: 7)
    coverage = SimpleNamespace(latest={"last_growth_seconds_ago": 321.0})
    workers = SimpleNamespace(active_count=lambda: 2)
    monitor = HealthMonitor(
        tmp_path, Fuzzers(), workers, state=State(), router=router,
        cost_ledger=cost, promoter=promoter, coverage=coverage,
    )

    first = monitor.write_record(force=True)
    monitor.write_record(force=True)

    assert first["disk_pressure"] is True
    assert first["replay_queue"] == 7
    assert first["model_work_allowed"] is False
    assert first["cost_used"] == 12.5
    assert first["open_areas"] == 1
    assert len((tmp_path / "health.jsonl").read_text().splitlines()) == 2
    assert json.loads((tmp_path / "health-latest.json").read_text())["found_families"] == ["family-1"]
