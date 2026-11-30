import json
import time

from crs.src.discovery_state import DiscoveryState
from crs.src.limits import Budget
from crs.src.scheduler import FinderScheduler


def reach_record(**overrides):
    now = time.time()
    record = {
        "id": "reach-1",
        "area_id": "area-0001",
        "target_file": "src/parser.c",
        "target_function": "parse_record",
        "target_line": 42,
        "suspected_bug_class": "heap-buffer-overflow",
        "closest_input": "/work/corpus/seed-1",
        "coverage_evidence": ["/work/coverage/one.json"],
        "debug_evidence": [],
        "unsatisfied_conditions": ["length > allocation"],
        "controlled_fields": ["record.length"],
        "input_transformations": ["big-endian-u16"],
        "next_objective": "raise decoded length without extending payload",
        "status": "open",
        "created_at": now,
        "updated_at": now,
    }
    record.update(overrides)
    return record


def test_reach_record_is_validated_persisted_and_resumed(tmp_path):
    state = DiscoveryState(tmp_path / "state", "parse")
    state.create_initial_areas([])
    pending = tmp_path / "reach-updates"
    pending.mkdir()
    (pending / "reach-1.json").write_text(json.dumps(reach_record()))

    assert state.ingest_reach_updates(pending) == 1
    assert state.open_reach_records()[0]["target_function"] == "parse_record"
    assert json.loads((state.root / "reach_records.json").read_text())["items"][0]["id"] == "reach-1"

    resumed = DiscoveryState(state.root, "parse")
    assert resumed.open_reach_records()[0]["next_objective"].startswith("raise decoded")


def test_invalid_reach_record_is_quarantined(tmp_path):
    state = DiscoveryState(tmp_path / "state", "parse")
    pending = tmp_path / "reach-updates"
    pending.mkdir()
    (pending / "bad.json").write_text('{"id":"missing-required-fields"}')

    assert state.ingest_reach_updates(pending) == 0
    assert (pending / "bad.rejected").exists()
    assert state.reach_records == []


def test_scheduler_prioritizes_one_open_reach_record(tmp_path):
    state = DiscoveryState(tmp_path / "state", "parse")
    state.create_initial_areas([])
    state.reach_records = [reach_record()]
    scheduler = FinderScheduler(state, Budget(120))

    tasks = scheduler.choose_work(active=0)

    assert tasks[0]["worker_type"] == "reach-exploit"
    assert tasks[0]["reach_record"]["id"] == "reach-1"
    assert tasks[0]["output_paths"]["reach_updates"].endswith("reach-updates")
    assert state.reach_records[0]["status"] == "active"
    assert sum(task["worker_type"] == "reach-exploit" for task in tasks) == 1

def test_incomplete_reach_worker_is_reopened_for_retry(tmp_path):
    state = DiscoveryState(tmp_path / "state", "parse")
    state.create_initial_areas([])
    state.reach_records = [reach_record()]
    scheduler = FinderScheduler(state, Budget(120))
    task = scheduler.choose_work(active=0)[0]

    scheduler.observe_results([{
        "task_id": task["id"],
        "status": "failed",
        "artifacts": [],
        "evidence": [],
        "error": "worker stopped",
    }])

    assert state.reach_records[0]["status"] == "open"


def test_cheap_no_progress_requeues_only_that_task_for_escalation(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_MODEL_CASCADE", "true")
    monkeypatch.setenv("CRS_MODEL_ESCALATION_RESERVE_SECONDS", "0")
    state = DiscoveryState(tmp_path / "state", "parse")
    state.create_initial_areas([])
    state.reach_records = [reach_record(target_reached=False, target_id="target-1")]
    scheduler = FinderScheduler(state, Budget(120))
    cheap = scheduler.choose_work(active=0, capacity=1)[0]
    assert cheap["model_tier"] == "cheap"

    scheduler.observe_results([{
        "task_id": cheap["id"], "status": "completed", "worker_type": "coverage-reach",
        "area_id": "area-0001", "model": "deepseek", "model_tier": "cheap",
        "give_up": True, "progress_outcomes": ["no_progress"], "artifacts": [],
        "evidence": [], "error": None, "task_packet": cheap,
    }])
    # The single worker gives a first-visit area a turn before retrying the
    # same reach target at the stronger tier.
    breadth = scheduler.choose_work(active=0, capacity=1)[0]
    assert "reach_record" not in breadth
    escalated = scheduler.choose_work(active=0, capacity=1)[0]
    assert escalated["model_tier"] == "escalation"
    assert escalated["area_id"] == cheap["area_id"]
    assert escalated["prior_attempt"]["task_id"] == cheap["id"]
    assert (state.root / "model-cascade.json").is_file()


def test_two_unproductive_reach_workers_yield_to_other_areas(tmp_path):
    state = DiscoveryState(tmp_path / "state", "parse")
    state.areas = [
        {"id": f"area-{index}", "kind": "source", "harness": "parse",
         "files": [f"src/{index}.c"], "functions": [], "priority": 50 - index,
         "signals": [], "status": "open"}
        for index in range(3)
    ]
    state.reach_records = [reach_record(area_id="area-0", target_reached=True)]
    scheduler = FinderScheduler(state, Budget(10_000))

    for _ in range(2):
        focused = scheduler.choose_work(capacity=1)[0]
        assert focused.get("reach_record")
        scheduler.observe_results([{
            "task_id": focused["id"], "status": "completed",
            "worker_type": "reach-exploit", "area_id": "area-0",
            "progress_outcomes": ["no_progress"], "evidence": [],
        }])
        breadth = scheduler.choose_work(capacity=1)[0]
        assert "reach_record" not in breadth

    assert scheduler.pass_index == 0
    assert scheduler._reach_resume_pass["reach-1"] == 1
    assert "reach_record" not in scheduler.choose_work(capacity=1)[0]
    scheduler.choose_work(capacity=1)  # Finish the first breadth pass.
    assert scheduler.pass_index == 1
    assert scheduler.choose_work(capacity=1)[0]["reach_record"]["id"] == "reach-1"


def test_delta_first_pass_includes_production_changed_code_before_harness(tmp_path):
    state = DiscoveryState(tmp_path / "state", "parse")
    state.areas = [
        {"id": "harness", "kind": "harness-callee", "harness": "parse",
         "files": ["libexif/exif-entry.c"], "functions": [], "priority": 140,
         "signals": [], "status": "open"},
        {"id": "test-diff", "kind": "delta-function", "harness": "parse",
         "files": ["test/test-value.c"], "functions": [], "priority": 130,
         "signals": [], "status": "open"},
        {"id": "fuji-diff", "kind": "delta-function", "harness": "parse",
         "files": ["libexif/fuji/exif-mnote-data-fuji.c"], "functions": [],
         "priority": 120, "signals": [], "status": "open"},
    ]
    state.reach_records = [reach_record(area_id="harness", target_reached=True)]
    scheduler = FinderScheduler(state, Budget(10_000))

    # Two delta-focus rounds on the only changed production area, then breadth.
    for _ in range(2):
        task = scheduler.choose_work(capacity=1)[0]
        assert (task["area_id"], task["worker_type"]) == ("fuji-diff", "delta-attack")
        scheduler.observe_results([{"task_id": task["id"], "status": "completed",
                                    "worker_type": "delta-attack", "area_id": "fuji-diff",
                                    "evidence": []}])
    assert scheduler.choose_work(capacity=1)[0]["area_id"] == "harness"


def test_cascade_progress_classification_is_controller_owned():
    base={"status":"completed","give_up":False,"progress_outcomes":[],"evidence":[]}
    assert FinderScheduler._classify_result(base)[0]=="no_progress"
    assert FinderScheduler._classify_result({**base,"give_up":True})[0]=="give_up"
    assert FinderScheduler._classify_result({**base,"status":"failed"})[0]=="tool_failure"
    assert FinderScheduler._classify_result({**base,"progress_outcomes":["duplicate"]})[0]=="duplicate"
    assert FinderScheduler._classify_result({**base,"progress_outcomes":["closer"]})[0]=="progress"
    assert FinderScheduler._classify_result({**base,"evidence":[{"kind":"source_review"}]})[0]=="progress"

def test_malformed_resumed_state_is_quarantined_and_rebuilt(tmp_path):
    root = tmp_path / "state"
    root.mkdir()
    (root / "areas.json").write_text(json.dumps({
        "items": [{"id": "area-with-missing-fields"}],
    }))

    state = DiscoveryState(root, "parse")

    assert state.areas == []
    assert "areas" in state.load_errors
    assert (root / "areas.json.invalid").exists()

    state.create_initial_areas([])
    assert state.areas[0]["harness"] == "parse"
    assert (root / "areas.json").exists()


def test_persist_revalidates_controller_owned_state(tmp_path):
    state = DiscoveryState(tmp_path / "state", "parse")
    state.create_initial_areas([])
    state.areas[0]["priority"] = "not-a-number"

    import pytest
    with pytest.raises(ValueError, match="priority"):
        state.persist()

def test_generator_improvement_iterations_are_bounded_per_area(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_GENERATOR_IMPROVE_ITERATIONS", "2")
    state = DiscoveryState(tmp_path / "state", "parse")
    state.create_initial_areas([])
    scheduler = FinderScheduler(state, Budget(120))

    # Cover two complete 20-slot weighted cycles; generators occupy 5%.
    rounds = [scheduler.choose_work(active=0) for _ in range(14)]
    generator_tasks = [
        task for tasks in rounds for task in tasks
        if task["worker_type"] == "seed-generator"
    ]

    assert [task["iteration"] for task in generator_tasks] == [1, 2]


def test_exact_target_state_round_trips_and_drives_reach_then_exploit(tmp_path):
    state=DiscoveryState(tmp_path/"state","parse",tmp_path)
    state.create_initial_areas([])
    finding={"id":"target-1","kind":"allocation-copy","file":"src/parser.c",
        "line":42,"symbol":"parse_record","source":"source","operation":"memcpy(",
        "reason":"size controls a memory copy"}
    state.ingest_recon([finding])
    area=next(item for item in state.areas if item.get("target_locations"))
    state.apply_coverage({"id":"snap-1","frontier":[],"targets":[{
        "area_id":area["id"],"target_id":"target-1","file":"src/parser.c","line":42,
        "status":"approaching","reached":False,"nearest_reached_line":39,"distance":3,
        "snapshot_id":"snap-1","evidence":"coverage.txt"}]})

    resumed=DiscoveryState(state.root,"parse",tmp_path)
    record=resumed.open_reach_records()[0]
    assert record["target_function"]=="parse_record"
    assert record["coverage_snapshot_id"]=="snap-1"
    assert record["nearest_reached_line"]==39
    reach_task=FinderScheduler(resumed,Budget(120)).choose_work(active=0)[0]
    assert reach_task["worker_type"]=="coverage-reach"

    record["status"]="open"
    resumed.apply_coverage({"id":"snap-2","frontier":[],"targets":[{
        "area_id":area["id"],"target_id":"target-1","file":"src/parser.c","line":42,
        "status":"reached","reached":True,"nearest_reached_line":42,"distance":0,
        "snapshot_id":"snap-2","evidence":"coverage-2.txt"}]})
    exploit=FinderScheduler(resumed,Budget(120)).choose_work(active=0)[0]
    assert exploit["worker_type"]=="reach-exploit"


def test_repeated_no_progress_defers_target_without_stopping_breadth(tmp_path):
    state=DiscoveryState(tmp_path/"state","parse")
    state.create_initial_areas([])
    state.reach_records=[reach_record(target_id="target-1",target_reached=False,
        distance=5,nearest_reached_line=37,coverage_snapshot_id="1",
        blocking_hypotheses=[],attempts=[],outcomes=[],progress_state="unknown",
        no_progress_count=0)]
    result={"target_id":"target-1","input":"/tmp/seed","outcome":"no_progress",
        "nearest_reached_line":37,"distance":5,"evidence":"measurement"}

    state.record_target_attempt("area-0001",result)
    state.record_target_attempt("area-0001",result)

    assert state.reach_records[0]["status"]=="deferred"
    assert state.reach_records[0]["no_progress_count"]==2
    tasks=FinderScheduler(state,Budget(120)).choose_work(active=0)
    assert tasks and all(task["worker_type"]!="reach-exploit" for task in tasks)


def test_reach_update_rejects_unsafe_target_and_clears_stale_seed(tmp_path):
    state=DiscoveryState(tmp_path/"state","parse")
    pending=tmp_path/"pending";pending.mkdir()
    stale=reach_record(closest_input=str(tmp_path/"missing"))
    (pending/"stale.json").write_text(json.dumps(stale))
    unsafe=reach_record(id="unsafe",target_file="/outside/parser.c")
    (pending/"unsafe.json").write_text(json.dumps(unsafe))

    assert state.ingest_reach_updates(pending)==1
    assert state.reach_records[0]["closest_input"]==""
    assert (pending/"unsafe.rejected").exists()


def test_blocking_hypothesis_has_a_bounded_controller_schema():
    import pytest
    from crs.src.schemas import validate_record
    valid=reach_record(blocking_hypotheses=[{"condition":"type == 7",
        "controlled_fields":["record.type"],"source_refs":["parser.c:40"],
        "rationale":"dispatch reaches the target only for type 7","confidence":"medium"}],
        attempts=[],outcomes=[],progress_state="unknown",no_progress_count=0)
    assert validate_record("ReachRecord",valid)["blocking_hypotheses"][0]["condition"]=="type == 7"
    valid["blocking_hypotheses"][0]["confidence"]="certain"
    with pytest.raises(ValueError,match="confidence"):
        validate_record("ReachRecord",valid)


def test_unknown_target_falls_back_and_reached_target_is_not_demoted(tmp_path):
    state=DiscoveryState(tmp_path/"state","parse")
    state.areas=[{"id":"area","kind":"recon-source","harness":"parse",
        "files":["parser.c"],"functions":["parse"],"priority":80.0,
        "signals":[],"status":"open","target_locations":[{"id":"target-1",
        "file":"parser.c","line":42,"function":"parse","finding_kind":"allocation-copy"}]}]
    state.apply_coverage({"id":"1","frontier":[],"targets":[{"area_id":"area",
        "target_id":"target-1","status":"unknown","reached":None,
        "nearest_reached_line":None,"distance":None,"snapshot_id":"1","evidence":""}]})
    assert state.reach_records==[]
    state.apply_coverage({"id":"2","frontier":[],"targets":[{"area_id":"area",
        "target_id":"target-1","status":"reached","reached":True,
        "nearest_reached_line":42,"distance":0,"snapshot_id":"2","evidence":"coverage"}]})
    record=state.reach_records[0]
    state.record_target_attempt("area",{"target_id":"target-1","input":"seed",
        "outcome":"no_progress","nearest_reached_line":40,"distance":2,"evidence":"later"})
    assert record["target_reached"] is True
    assert record["status"]=="open"
    assert record["no_progress_count"]==0
    assert record["progress_state"]=="target_reached"
