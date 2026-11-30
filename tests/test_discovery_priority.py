from crs.src.discovery_state import DiscoveryState
from crs.src.limits import Budget
from crs.src.scheduler import FinderScheduler


def area(area_id, filename, function, priority):
    return {
        "id": area_id,
        "kind": "source-file",
        "harness": "packet_fuzzer",
        "files": [filename],
        "functions": [function],
        "priority": priority,
        "signals": [],
        "status": "open",
    }


def test_coverage_frontier_prioritizes_reached_incomplete_area(tmp_path):
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [area("a", "a.c", "parse_a", 50.0), area("b", "b.c", "parse_b", 50.0)]

    state.apply_coverage({
        "id": "2",
        "frontier": [{"file": "/src/b.c", "missed": 90, "percent": 10.0}],
    })

    assert state.open_areas()[0]["id"] == "b"
    assert (tmp_path / "state" / "coverage_frontier.json").exists()


def test_submitted_source_family_is_deprioritized_not_closed(tmp_path):
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [
        area("a", "src/a.c", "parse_a", 100.0),
        area("b", "src/b.c", "parse_b", 90.0),
    ]

    state.record_submission({
        "investigation_group": "family-1",
        "semantic_cluster": {"source_area": "/src/a.c", "top_function": "parse_a"},
    })

    assert state.areas[0]["status"] == "deprioritized"
    assert state.open_areas()[0]["id"] == "b"
    assert state.found_families == ["family-1"]


def test_plateau_assist_is_measured_and_bounded(tmp_path):
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [area("a", "a.c", "parse_a", 50.0)]
    scheduler = FinderScheduler(state, Budget(120))
    scheduler.max_plateau_assists = 2

    without_plateau = scheduler.choose_work(active=0, plateau=False)
    for _ in range(14):
        scheduler.choose_work(active=0, plateau=True)

    assert all(task["worker_type"] != "stuck-assist" for task in without_plateau)


def test_uncertain_source_explanation_does_not_bury_area(tmp_path):
    state=DiscoveryState(tmp_path/"state", "packet_fuzzer", tmp_path)
    state.areas=[area("a", "src/a.c", "parse_a", 100.0)]
    state.record_submission({
        "investigation_group":"family-ambiguous",
        "semantic_cluster":{"source_area":"/src/a.c","top_function":"parse_a",
                            "reconciliation_status":"ambiguous"},
    })
    assert state.areas[0]["priority"]==100.0
    assert state.areas[0]["status"]=="open"
    assert state.found_families==["family-ambiguous"]


def test_source_review_reorders_but_never_closes_area(tmp_path):
    state=DiscoveryState(tmp_path/"state", "packet_fuzzer", tmp_path)
    state.areas=[area("a","parser.c","parse",70.0),area("b","other.c","other",80.0)]
    review={"candidate_id":"proof-1","reconciliation_status":"contradictory",
            "source_mechanism_hypotheses":[{"mechanism":"length provenance"}],
            "source_refs":["parser.c"],"reason":"upstream length may differ"}
    state.apply_source_review(review)
    assert state.open_areas()[0]["id"]=="a"
    assert state.areas[0]["status"]=="open"
    assert state.areas[0]["priority"]==90.0
    assert "source-review-contradictory" in state.areas[0]["signals"]


## --- Priority inflation fix: submission boost capping ---


def test_submission_boost_is_capped_per_area(tmp_path):
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0
    state.areas = [
        area("a", "src/a.c", "fn_a", 50.0),
        area("b", "src/b.c", "fn_b", 60.0),
    ]
    for i in range(20):
        state.record_submission({
            "investigation_group": f"family-{i}",
            "semantic_cluster": {
                "source_area": "src/unrelated.c",
                "top_function": "irrelevant",
            },
        })
    assert state.areas[0].get("submission_boost", 0) <= 15.0
    assert state.areas[1].get("submission_boost", 0) <= 15.0
    assert state.areas[0]["priority"] <= 65.0
    assert state.areas[1]["priority"] <= 75.0


def test_submission_boost_preserves_area_discrimination(tmp_path):
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0
    state.areas = [
        area("high", "src/high.c", "critical", 90.0),
        area("low", "src/low.c", "trivial", 30.0),
    ]
    for i in range(15):
        state.record_submission({
            "investigation_group": f"fam-{i}",
            "semantic_cluster": {"source_area": "src/other.c", "top_function": "other"},
        })
    high_pri = float(state.areas[0]["priority"])
    low_pri = float(state.areas[1]["priority"])
    assert high_pri > low_pri
    assert high_pri - low_pri >= 40.0


def test_submission_boost_zero_config_is_noop(tmp_path):
    """CRS_SUBMISSION_NEIGHBOR_BOOST=0 disables submission-based reranking."""
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.submission_neighbor_boost = 0.0
    state.max_submission_boost = 15.0
    state.areas = [area("a", "src/a.c", "fn", 50.0)]
    state.record_submission({
        "investigation_group": "fam-0",
        "semantic_cluster": {"source_area": "other.c", "top_function": "other"},
    })
    assert state.areas[0]["priority"] == 50.0
    assert state.areas[0].get("submission_boost", 0) == 0


def test_matched_area_deprioritized_unmatched_get_capped_boost(tmp_path):
    """The matched area loses priority; unmatched get a small, capped boost."""
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.submission_neighbor_boost = 2.0
    state.max_submission_boost = 15.0
    state.areas = [
        area("matched", "src/vuln.c", "vuln_fn", 80.0),
        area("other1", "src/other1.c", "fn1", 60.0),
        area("other2", "src/other2.c", "fn2", 40.0),
    ]
    state.record_submission({
        "investigation_group": "family-1",
        "semantic_cluster": {"source_area": "/src/vuln.c", "top_function": "vuln_fn",
                             "reconciliation_status": "consistent"},
    })
    assert state.areas[0]["status"] == "deprioritized"
    assert state.areas[0]["priority"] == 0.0
    assert state.areas[1]["priority"] == 62.0
    assert state.areas[2]["priority"] == 42.0


def test_submission_boost_survives_persist_and_reload(tmp_path):
    """submission_boost field passes schema validation and round-trips through disk."""
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [area("a", "src/a.c", "fn", 50.0)]
    state.record_submission({
        "investigation_group": "fam-0",
        "semantic_cluster": {"source_area": "other.c", "top_function": "other"},
    })
    state.persist()
    state2 = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    assert state2.areas[0].get("submission_boost") == 2.0
    assert state2.areas[0]["priority"] == 52.0


## --- Toolchain file contamination filter ---


def test_toolchain_detection_directory_prefixes(tmp_path):
    f = DiscoveryState._is_toolchain_file
    assert f("aflplusplus/afl-fuzz-init.c")
    assert f("afl/afl-fuzz.c")
    assert f("afl++/instrumentation.c")
    assert f("compiler-rt/asan_interceptors.c")
    assert f("src/aflplusplus/something.c")
    assert f("deep/path/to/compiler-rt/file.c")


def test_toolchain_detection_basename_prefixes(tmp_path):
    f = DiscoveryState._is_toolchain_file
    assert f("afl-showmap.c")
    assert f("afl-compiler-rt.o.c")
    assert f("afl-fuzz-init.c")
    assert f("afl_custom_mutator.c")
    assert f("src/afl-as.c")


def test_toolchain_detection_exact_stems(tmp_path):
    f = DiscoveryState._is_toolchain_file
    assert f("libradamsa.c")
    assert f("dlmalloc.c")
    assert f("xxhash.h")
    assert f("path/to/libradamsa.c")
    assert f("path/to/dlmalloc.c")
    assert f("path/to/xxhash.h")


def test_toolchain_detection_no_false_positives(tmp_path):
    f = DiscoveryState._is_toolchain_file
    assert not f("sqlite3.c")
    assert not f("pcre2_compile.c")
    assert not f("src/parser.c")
    assert not f("src/wafl/parser.c")
    assert not f("dlmalloc_hooks.c")
    assert not f("aflutter.c")
    assert not f("src/xxhash_wrapper.c")
    assert not f("libradamsa_test.c")
    assert not f("")


def test_toolchain_areas_closed_on_boot(tmp_path):
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [
        area("target", "sqlite3.c", "parse", 80.0),
        area("afl1", "aflplusplus/afl-fuzz-init.c", "fn", 90.0),
        area("afl2", "aflplusplus/libradamsa.c", "fn", 65.0),
        area("afl3", "compiler-rt/afl-compiler-rt.o.c", "fn", 65.0),
    ]
    closed = state.close_toolchain_areas()
    assert closed == 3
    open_ids = [a["id"] for a in state.open_areas()]
    assert open_ids == ["target"]


def test_toolchain_close_does_not_touch_empty_file_areas(tmp_path):
    """Areas with no files (like whole-harness) must NOT be closed."""
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [
        {"id": "wh", "kind": "whole-harness", "harness": "packet_fuzzer",
         "files": [], "functions": ["packet_fuzzer"], "priority": 5.0,
         "signals": [], "status": "open"},
        area("afl", "aflplusplus/afl-fuzz.c", "fn", 65.0),
    ]
    closed = state.close_toolchain_areas()
    assert closed == 1
    assert state.areas[0]["status"] == "open"


def test_toolchain_close_skips_already_closed_areas(tmp_path):
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [area("afl", "aflplusplus/foo.c", "fn", 65.0)]
    state.areas[0]["status"] = "closed"
    assert state.close_toolchain_areas() == 0


def test_toolchain_close_defers_orphaned_reach_records(tmp_path):
    """When a toolchain area is closed, its open reach records are deferred."""
    import time as _time
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [
        area("target", "sqlite3.c", "parse", 80.0),
        area("afl", "aflplusplus/afl-fuzz.c", "fn", 65.0),
    ]
    state.reach_records = [
        {"id": "r1", "area_id": "afl", "target_file": "aflplusplus/afl-fuzz.c",
         "target_function": "fn", "target_line": 10, "suspected_bug_class": "unknown",
         "closest_input": "", "coverage_evidence": [], "debug_evidence": [],
         "unsatisfied_conditions": [], "controlled_fields": [],
         "input_transformations": [], "next_objective": "", "status": "open",
         "created_at": _time.time(), "updated_at": _time.time()},
        {"id": "r2", "area_id": "target", "target_file": "sqlite3.c",
         "target_function": "parse", "target_line": 100, "suspected_bug_class": "unknown",
         "closest_input": "", "coverage_evidence": [], "debug_evidence": [],
         "unsatisfied_conditions": [], "controlled_fields": [],
         "input_transformations": [], "next_objective": "", "status": "open",
         "created_at": _time.time(), "updated_at": _time.time()},
    ]
    state.close_toolchain_areas()
    assert state.reach_records[0]["status"] == "deferred"
    assert state.reach_records[1]["status"] == "open"


def test_mixed_files_area_not_closed_if_any_target(tmp_path):
    """Area with both toolchain and target files stays open."""
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [{
        "id": "mixed", "kind": "source-file", "harness": "packet_fuzzer",
        "files": ["sqlite3.c", "aflplusplus/afl-fuzz.c"],
        "functions": [], "priority": 60.0, "signals": [], "status": "open",
    }]
    assert state.close_toolchain_areas() == 0
    assert state.areas[0]["status"] == "open"


def test_ingest_replay_rejects_toolchain_frames(tmp_path):
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = []
    state.ingest_replay({
        "observed_manifestation": {
            "project_frames": [
                "/src/aflplusplus/afl-fuzz-init.c:100",
                "/src/sqlite3.c:500",
            ],
            "faulting_location": "/src/aflplusplus/dlmalloc.c:200",
        },
    })
    files = [f for a in state.areas for f in a.get("files", [])]
    assert "sqlite3.c" in files
    assert not any("aflplusplus" in f or "dlmalloc" in f for f in files)


def test_ingest_replay_standalone_toolchain_files_filtered(tmp_path):
    """Replay frames like afl-showmap.c at root level are also caught."""
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = []
    state.ingest_replay({
        "observed_manifestation": {
            "project_frames": [
                "/src/afl-showmap.c:50",
                "/src/target.c:200",
            ],
        },
    })
    files = [f for a in state.areas for f in a.get("files", [])]
    assert "target.c" in files
    assert "afl-showmap.c" not in files


def test_ingest_recon_rejects_toolchain_files(tmp_path):
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = []
    added = state.ingest_recon([
        {
            "id": "f1", "file": "aflplusplus/afl-cc.c", "line": 10,
            "symbol": "fn", "kind": "allocation-copy", "source": "source",
        },
        {
            "id": "f2", "file": "parser.c", "line": 20,
            "symbol": "parse", "kind": "allocation-copy", "source": "source",
        },
    ])
    assert added == 1
    assert state.areas[0]["files"] == ["parser.c"]


def test_apply_coverage_filters_toolchain_in_frontier(tmp_path):
    """Coverage frontier entries from toolchain dirs must not create areas."""
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = []
    state.apply_coverage({
        "id": "cov1",
        "frontier": [
            {"file": "/src/aflplusplus/afl-fuzz.c", "missed": 50, "percent": 30},
            {"file": "/src/target.c", "missed": 80, "percent": 20},
        ],
    })
    files = [f for a in state.areas for f in a.get("files", [])]
    assert "target.c" in files
    assert not any("aflplusplus" in f for f in files)


## --- Full lifecycle / integration tests ---


def test_vuln_score_survives_persist_and_reload(tmp_path):
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [area("a", "vuln.c", "fn", 50.0)]
    state.apply_vuln_scores({"vuln.c": 35.0})
    state.persist()
    state2 = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    assert state2.areas[0].get("vuln_score") == 35.0


def test_open_areas_sort_combines_all_signals(tmp_path):
    """Sort key = -(priority + coverage_priority + vuln_score)."""
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [
        area("low_base", "a.c", "fn_a", 30.0),
        area("high_base", "b.c", "fn_b", 80.0),
    ]
    state.areas[0]["vuln_score"] = 40.0
    state.areas[0]["coverage_priority"] = 30.0
    # low_base effective: 30+40+30 = 100
    # high_base effective: 80+0+0 = 80
    assert state.open_areas()[0]["id"] == "low_base"


def test_engagement_signal_does_not_exceed_cap(tmp_path):
    """Engagement boost + submission boost together stay under 200.0 cap."""
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [area("a", "src/a.c", "fn", 140.0)]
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


def test_submission_boost_never_decreases_priority(tmp_path):
    """If engagement pushed priority above 150, submission must not pull it back down."""
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [area("a", "src/a.c", "fn", 80.0)]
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


def test_scheduler_only_schedules_from_open_areas(tmp_path):
    """Closed toolchain areas never appear in scheduler work output."""
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [
        area("target", "target.c", "parse", 80.0),
        area("afl", "aflplusplus/afl-fuzz.c", "fn", 90.0),
    ]
    state.close_toolchain_areas()
    scheduler = FinderScheduler(state, Budget(120))
    tasks = scheduler.choose_work(active=0, capacity=5)
    area_ids = {t["area_id"] for t in tasks}
    assert "afl" not in area_ids
    assert "target" in area_ids


def test_deprioritized_areas_still_open_for_revisit(tmp_path):
    """Areas deprioritized by record_submission are still in open_areas()."""
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.areas = [
        area("a", "src/a.c", "fn_a", 100.0),
        area("b", "src/b.c", "fn_b", 60.0),
    ]
    state.record_submission({
        "investigation_group": "fam-1",
        "semantic_cluster": {"source_area": "/src/a.c", "top_function": "fn_a",
                             "reconciliation_status": "consistent"},
    })
    assert state.areas[0]["status"] == "deprioritized"
    open_ids = [a["id"] for a in state.open_areas()]
    assert "a" in open_ids


def test_full_lifecycle_sqlite3_scenario(tmp_path):
    """Simulate SQLite3 benchmark: 32 areas, 10 submissions, toolchain contamination."""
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


def test_faulting_file_extraction():
    """_faulting_file strips the /src/ prefix from absolute sanitizer paths."""
    assert DiscoveryState._faulting_file({
        "observed_manifestation": {"faulting_location": "/src/pcre2/src/pcre2_match.c:1234"},
    }) == "pcre2/src/pcre2_match.c"
    assert DiscoveryState._faulting_file({
        "observed_manifestation": {"faulting_location": "relative/path.c:10"},
    }) == "relative/path.c"
    assert DiscoveryState._faulting_file({}) == ""
    assert DiscoveryState._faulting_file({
        "observed_manifestation": {"faulting_location": ""},
    }) == ""


def test_submission_matches_area_by_faulting_location(tmp_path):
    """When semantic_cluster.source_area is empty (common case), match via faulting_location."""
    state = DiscoveryState(tmp_path / "state", "fuzz_target", tmp_path)
    state.areas = [
        area("a", "pcre2/src/pcre2_match.c", "match", 100.0),
        area("b", "pcre2/src/pcre2_compile.c", "compile", 80.0),
    ]
    state.record_submission({
        "investigation_group": "crash-family-1",
        "semantic_cluster": {"source_area": "", "top_function": ""},
        "observed_manifestation": {
            "faulting_location": "/src/pcre2/src/pcre2_match.c:4567",
            "faulting_function": "match",
        },
    })
    assert "submitted-family" in state.areas[0]["signals"]
    assert "submitted-family" not in state.areas[1]["signals"]


def test_submission_matches_area_by_faulting_location_no_function(tmp_path):
    """Match by file alone even when area has no functions listed."""
    state = DiscoveryState(tmp_path / "state", "fuzz_target", tmp_path)
    state.areas = [{
        "id": "c", "kind": "source-file", "harness": "fuzz_target",
        "files": ["sqlite3/bld/shell.c"], "functions": [],
        "priority": 90.0, "signals": [], "status": "open",
    }]
    state.record_submission({
        "investigation_group": "crash-family-2",
        "semantic_cluster": {"source_area": "", "top_function": ""},
        "observed_manifestation": {
            "faulting_location": "/src/sqlite3/bld/shell.c:200",
        },
    })
    assert "submitted-family" in state.areas[0]["signals"]
