from crs.src.area_planner import diff_areas, plan_areas, source_areas
from crs.src.discovery_state import DiscoveryState
from crs.src.limits import Budget
from crs.src.scheduler import FinderScheduler


def test_delta_feature_and_memory_sink_become_priority_area(tmp_path):
    diff = tmp_path / "change.diff"
    diff.write_text(
        "--- a/src/parser.c\n"
        "+++ b/src/parser.c\n"
        "@@ -10,2 +10,4 @@ parse_packet\n"
        "+#ifdef ENABLE_EXTENDED_MODE\n"
        "+memcpy(dst, src, packet_len);\n"
    )

    areas = diff_areas([diff], "packet_fuzzer")

    assert len(areas) == 1
    assert areas[0]["kind"] == "delta-feature"
    assert areas[0]["files"] == ["src/parser.c"]
    assert areas[0]["functions"] == ["parse_packet"]
    assert {"delta", "changed-feature-path", "memory-sink"} <= set(areas[0]["signals"])
    assert areas[0]["priority"] == 150.0


def test_source_planner_prefers_harness_parser_and_sink_files(tmp_path):
    (tmp_path / "driver.c").write_text(
        "int packet_fuzzer(const char *data) { return parse_packet(data); }\n"
    )
    (tmp_path / "parser.c").write_text(
        "void parse_packet(char *p) { char out[8]; memcpy(out, p, 16); }\n"
    )
    (tmp_path / "unrelated.c").write_text("int add(int a, int b) { return a+b; }\n")

    areas = source_areas(tmp_path, "packet_fuzzer")

    assert [area["files"][0] for area in areas] == ["driver.c", "parser.c"]
    assert "harness-reference" in areas[0]["signals"]
    assert "memory-sink" in areas[1]["signals"]


def test_area_plan_is_bounded_and_has_harness_fallback(tmp_path):
    for index in range(30):
        (tmp_path / f"parser_{index}.c").write_text(
            f"void parse_{index}(char *p) {{ memcpy(p, p+1, 4); }}\n"
        )

    assert len(plan_areas("fuzz", tmp_path, [])) <= 15
    fallback = plan_areas("fuzz", tmp_path / "missing", [])
    assert len(fallback) == 1
    assert fallback[0]["kind"] == "harness"

def test_changed_feature_area_routes_to_diff_triage_worker(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_DELTA_FOCUS_ROUNDS", "0")  # the post-focus routing
    diff = tmp_path / "change.diff"
    diff.write_text(
        "+++ b/src/parser.c\n"
        "@@ -1 +1 @@ parse_packet\n"
        "+#ifdef EXTENDED_MODE\n"
    )
    state = DiscoveryState(tmp_path / "state", "packet_fuzzer", tmp_path)
    state.create_initial_areas([diff])
    scheduler = FinderScheduler(state, Budget(120))

    tasks = scheduler.choose_work(active=0)

    assert state.areas[0]["kind"] == "delta-feature"
    assert any(task["worker_type"] == "diff-triage" for task in tasks)
