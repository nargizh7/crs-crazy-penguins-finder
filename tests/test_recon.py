from crs.src.discovery_state import DiscoveryState
from crs.src.recon import ReconManager


def test_recon_is_bounded_cached_and_build_scoped(tmp_path):
    source=tmp_path/"source"
    source.mkdir()
    (source/"parse.c").write_text("void parse(void *p) { malloc(8); memcpy(p,p,8); }\n")
    state=tmp_path/"state"
    recon=ReconManager(source,state,"build-a",codeql_db=tmp_path/"absent-db")
    first=recon.run()
    assert first
    assert all(item["source"]=="source" for item in first)
    assert any(item["kind"]=="allocation-copy" for item in first)
    assert all(item["reason"] for item in first)
    assert all(item["operation"] for item in first)
    (source/"parse.c").write_text("void changed(void) { free(0); }\n")
    assert recon.run()==first
    second=ReconManager(source,state,"build-b",codeql_db=tmp_path/"absent-db").run()
    assert second!=first


def test_recon_appends_area_without_discarding_existing_one(tmp_path):
    state=DiscoveryState(tmp_path/"state","harness",tmp_path)
    state.areas=[{"id":"initial","kind":"source-file","harness":"harness",
                  "files":["initial.c"],"functions":[],"priority":100.0,
                  "signals":[],"status":"open"}]
    finding={"id":"find-1","kind":"allocation-copy","file":"new.c",
             "line":10,"symbol":"malloc(","source":"source"}
    assert state.ingest_recon([finding])==1
    assert {area["id"] for area in state.open_areas()} >= {"initial",state.areas[1]["id"]}
    assert state.ingest_recon([finding])==0
    assert len(state.areas)==2
    # "malloc(" is an operation fragment, not a function name; it is not recorded.
    assert state.areas[1]["functions"]==[]
    assert state.areas[1]["target_locations"][0]["line"]==10
    assert state.areas[1]["recon_findings"][0]["source"]=="source"


def test_replay_and_coverage_append_unlisted_areas(tmp_path):
    state=DiscoveryState(tmp_path/"state","harness",tmp_path)
    state.create_initial_areas([])
    original_ids={area["id"] for area in state.areas}
    replay={"observed_manifestation":{"faulting_location":"/src/other.c:20",
        "project_frames":["#N parse /src/other.c:20"]}}
    assert state.ingest_replay(replay)==1
    state.apply_coverage({"id":"1","frontier":[
        {"file":"/src/new.c","missed":10,"percent":40.0}]})
    assert original_ids.issubset({area["id"] for area in state.areas})
    assert any(area["files"]==["other.c"] for area in state.areas)
    assert any(area["files"]==["new.c"] for area in state.areas)


def test_whole_harness_task_is_reserved_until_after_initial_pass(tmp_path):
    from crs.src.limits import Budget
    from crs.src.scheduler import FinderScheduler
    state=DiscoveryState(tmp_path/"state","harness",tmp_path)
    state.create_initial_areas([])
    scheduler=FinderScheduler(state,Budget(120))
    first=scheduler.choose_work()
    second=scheduler.choose_work()
    assert all(task["area_id"]!="whole-harness" for task in first)
    assert any(task["area_id"]=="whole-harness" for task in second)
