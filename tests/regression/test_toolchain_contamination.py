"""Regression tests for the toolchain file contamination bug.

Bug: ingest_replay() and ingest_recon() had no toolchain filter, so AFL++
files (afl-fuzz-init.c, libradamsa.c, etc.) created areas at priority 90.
In pcre2, 22/39 areas were toolchain. apply_coverage() had a filter but
the other two paths did not.
Fix: Three-tier _is_toolchain_file() + filters in all ingestion paths +
close_toolchain_areas() boot step + orphaned reach record deferral.
"""

import time as _time

from crs.src.discovery_state import DiscoveryState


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


# --- Three-tier detection ---


class TestToolchainDetection:
    def test_directory_prefixes(self):
        f = DiscoveryState._is_toolchain_file
        assert f("aflplusplus/afl-fuzz-init.c")
        assert f("afl/afl-fuzz.c")
        assert f("afl++/instrumentation.c")
        assert f("compiler-rt/asan_interceptors.c")
        assert f("src/aflplusplus/something.c")
        assert f("deep/path/to/compiler-rt/file.c")

    def test_basename_prefixes(self):
        f = DiscoveryState._is_toolchain_file
        assert f("afl-showmap.c")
        assert f("afl-compiler-rt.o.c")
        assert f("afl-fuzz-init.c")
        assert f("afl_custom_mutator.c")
        assert f("src/afl-as.c")

    def test_exact_stems(self):
        f = DiscoveryState._is_toolchain_file
        assert f("libradamsa.c")
        assert f("dlmalloc.c")
        assert f("xxhash.h")
        assert f("path/to/libradamsa.c")
        assert f("path/to/dlmalloc.c")
        assert f("path/to/xxhash.h")

    def test_no_false_positives(self):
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

    def test_windows_paths(self):
        f = DiscoveryState._is_toolchain_file
        assert f("aflplusplus\\afl-fuzz.c")
        assert f("compiler-rt\\asan_globals.c")

    def test_leading_dot_slash(self):
        f = DiscoveryState._is_toolchain_file
        assert f("./aflplusplus/afl-fuzz.c")
        assert f("./compiler-rt/file.c")
        assert not f("./src/parser.c")


# --- Area closing ---


def test_toolchain_areas_closed_on_boot(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [
        area("target", "sqlite3.c", "parse", 80.0),
        area("afl1", "aflplusplus/afl-fuzz-init.c", "fn", 90.0),
        area("afl2", "aflplusplus/libradamsa.c", "fn", 65.0),
        area("afl3", "compiler-rt/afl-compiler-rt.o.c", "fn", 65.0),
    ]
    closed = state.close_toolchain_areas()
    assert closed == 3
    assert [a["id"] for a in state.open_areas()] == ["target"]


def test_toolchain_close_empty_file_areas_safe(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [
        {"id": "wh", "kind": "whole-harness", "harness": "fuzz",
         "files": [], "functions": ["fuzz"], "priority": 5.0,
         "signals": [], "status": "open"},
        area("afl", "aflplusplus/afl-fuzz.c", "fn", 65.0),
    ]
    closed = state.close_toolchain_areas()
    assert closed == 1
    assert state.areas[0]["status"] == "open"


def test_toolchain_close_skips_already_closed(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [area("afl", "aflplusplus/foo.c", "fn", 65.0)]
    state.areas[0]["status"] = "closed"
    assert state.close_toolchain_areas() == 0


def test_toolchain_close_defers_orphaned_reach_records(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [
        area("target", "sqlite3.c", "parse", 80.0),
        area("afl", "aflplusplus/afl-fuzz.c", "fn", 65.0),
    ]
    now = _time.time()
    state.reach_records = [
        {"id": "r1", "area_id": "afl", "target_file": "aflplusplus/afl-fuzz.c",
         "target_function": "fn", "target_line": 10, "suspected_bug_class": "unknown",
         "closest_input": "", "coverage_evidence": [], "debug_evidence": [],
         "unsatisfied_conditions": [], "controlled_fields": [],
         "input_transformations": [], "next_objective": "", "status": "open",
         "created_at": now, "updated_at": now},
        {"id": "r2", "area_id": "target", "target_file": "sqlite3.c",
         "target_function": "parse", "target_line": 100, "suspected_bug_class": "unknown",
         "closest_input": "", "coverage_evidence": [], "debug_evidence": [],
         "unsatisfied_conditions": [], "controlled_fields": [],
         "input_transformations": [], "next_objective": "", "status": "open",
         "created_at": now, "updated_at": now},
    ]
    state.close_toolchain_areas()
    assert state.reach_records[0]["status"] == "deferred"
    assert state.reach_records[1]["status"] == "open"


def test_mixed_files_area_stays_open(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = [{
        "id": "mixed", "kind": "source-file", "harness": "fuzz",
        "files": ["sqlite3.c", "aflplusplus/afl-fuzz.c"],
        "functions": [], "priority": 60.0, "signals": [], "status": "open",
    }]
    assert state.close_toolchain_areas() == 0
    assert state.areas[0]["status"] == "open"


# --- Ingestion filters ---


def test_ingest_replay_rejects_toolchain_frames(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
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


def test_ingest_replay_standalone_toolchain_files(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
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
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
    state.areas = []
    added = state.ingest_recon([
        {"id": "f1", "file": "aflplusplus/afl-cc.c", "line": 10,
         "symbol": "fn", "kind": "allocation-copy", "source": "source"},
        {"id": "f2", "file": "parser.c", "line": 20,
         "symbol": "parse", "kind": "allocation-copy", "source": "source"},
    ])
    assert added == 1
    assert state.areas[0]["files"] == ["parser.c"]


def test_apply_coverage_filters_toolchain_frontier(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz", tmp_path)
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
