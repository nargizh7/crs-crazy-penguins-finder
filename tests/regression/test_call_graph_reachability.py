"""Deterministic reachability framing (2026-11-03).

The finder found a CPV only when the model reasoned out, unaided, which function
the harness could reach and how. These tests pin the model-independent layer
that hands the worker the route instead: a static caller/callee call graph with
BFS depth from the harness roots, target annotation, a focus slot that prefers a
statically-reachable site, and a worker prompt that spells out the route. The
indirect-call blind spot (a function registered only through a pointer) must
stay "unknown", never "unreachable".
"""
from __future__ import annotations

import time
from types import SimpleNamespace

from crs.src import call_graph as cg
from crs.src.supervised_workflow import SupervisedFinderController
from crs.src.worker_runner import _reachability_hint


def _tree(tmp_path, *, big_pad=0):
    src = tmp_path / "src"
    proj = src / "sqlite3"
    (proj / "test").mkdir(parents=True)
    (proj / "ext" / "misc").mkdir(parents=True)
    (proj / "bld").mkdir()
    (proj / "configure").write_text("")
    (proj / "test" / "customfuzz3.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, size_t n){\n"
        '  sqlite3 *db; sqlite3_open(":memory:", &db);\n'
        "  sqlite3_rot13_init(db, 0, 0);\n"
        "  run_script(db, (const char*)d);\n  return 0;\n}\n")
    (proj / "ext" / "misc" / "rot13.c").write_text(
        "static void rot13func(void *ctx, int argc, void **argv){\n"
        "  char zTemp[100];\n  helper_copy(zTemp);\n}\n"
        "int sqlite3_rot13_init(void *db, char **e, const void *a){\n"
        '  return create_fn(db, "rot13", rot13func);\n}\n')
    (proj / "bld" / "sqlite3.c").write_text(
        "int sqlite3_open(const char *f, void **db){ return 0; }\n"
        "int run_script(void *db, const char *z){ return sqlite3_exec(db, z); }\n"
        "int sqlite3_exec(void *db, const char *z){ return vdbe_step(db); }\n"
        "static int vdbe_step(void *db){ return json_each_column(db); }\n"
        "static int json_each_column(void *db){ char *p = 0; memcpy(p, db, 8); return 0; }\n"
        "static int create_fn(void *db, const char *n, void *f){ return 0; }\n"
        "static int helper_copy(char *b){ return 0; }\n"
        + "static int pad(void){ return 0; }\n" * big_pad)
    return src, proj


def test_call_graph_builds_depths_and_chains(tmp_path):
    src, proj = _tree(tmp_path)
    graph = cg.build_call_graph(src, proj)
    roots = cg.harness_roots(src, "customfuzz3", proj)
    assert {"run_script", "sqlite3_rot13_init", "sqlite3_open"} <= set(roots)
    depths = graph.reachable_depths(roots)
    assert depths["run_script"] == 0
    assert depths["sqlite3_exec"] == 1
    assert depths["json_each_column"] == 3
    assert graph.shortest_chain("json_each_column") == [
        "run_script", "sqlite3_exec", "vdbe_step", "json_each_column"]


def test_indirect_registration_is_unknown_not_unreachable(tmp_path):
    src, proj = _tree(tmp_path)
    graph = cg.build_call_graph(src, proj)
    graph.reachable_depths(cg.harness_roots(src, "customfuzz3", proj))
    # rot13func is only passed as a function pointer to create_fn; no static edge.
    assert graph.depth_of("rot13func") is None
    targets = [{"function": "rot13func", "file": "sqlite3/ext/misc/rot13.c", "line": 1},
               {"function": "json_each_column", "file": "sqlite3/bld/sqlite3.c", "line": 5}]
    cg.annotate_targets(targets, graph)
    assert targets[0]["reachable"] == "unknown"  # never a false "unreachable"
    assert "call_chain" not in targets[0]
    assert targets[1]["reachable"] is True
    assert targets[1]["call_chain"].startswith("run_script ->")
    assert targets[1]["call_depth"] == 3


def test_call_graph_scales_to_a_big_amalgamation(tmp_path):
    src, proj = _tree(tmp_path, big_pad=120000)
    assert (proj / "bld" / "sqlite3.c").stat().st_size > 3 * 1024 * 1024
    start = time.monotonic()
    graph = cg.build_call_graph(src, proj)
    assert time.monotonic() - start < 8.0
    graph.reachable_depths(cg.harness_roots(src, "customfuzz3", proj))
    assert graph.depth_of("json_each_column") == 3


def test_reachability_hint_spells_out_the_route():
    area = {"target_locations": [
        {"function": "deep", "file": "p/x.c", "line": 50, "reachable": True, "call_depth": 4,
         "call_chain": "harness -> a -> b -> c -> deep", "operation": "memcpy(dst, src, n)"},
        {"function": "shallow", "file": "p/y.c", "line": 9, "reachable": True, "call_depth": 1,
         "call_chain": "harness -> shallow", "finding_kind": "allocation-copy"},
        {"function": "unknown_site", "file": "p/z.c", "line": 3, "reachable": "unknown"},
    ]}
    hint = _reachability_hint(area)
    assert "PRECOMPUTED REACHABILITY" in hint
    # The shallowest reachable site leads.
    assert "shallow at p/y.c:9" in hint
    assert "harness -> shallow" in hint
    assert "other reachable sites: deep (depth 4)" in hint
    assert "unknown_site" not in hint
    assert _reachability_hint({"target_locations": [{"function": "x", "reachable": "unknown"}]}) == ""
    assert _reachability_hint({}) == ""


def test_controller_annotates_areas_and_focuses_on_a_reachable_site(tmp_path, monkeypatch):
    monkeypatch.delenv("CRS_PROJECT_DIR", raising=False)
    src, proj = _tree(tmp_path)
    controller = SupervisedFinderController.__new__(SupervisedFinderController)
    controller.ctx = SimpleNamespace(source_dir=src, harness="customfuzz3", agent_work_dir=tmp_path)
    controller.project_dir = proj
    controller.call_graph = None
    controller._focus_history = []
    controller.focus_seconds = 0
    controller._last_focus_at = float("-inf")
    area = {"id": "a", "kind": "recon-source", "harness": "customfuzz3",
            "files": ["sqlite3/bld/sqlite3.c"], "functions": [], "priority": 60.0,
            "signals": [], "status": "open",
            "target_locations": [
                {"id": "t1", "file": "sqlite3/bld/sqlite3.c", "line": 5, "function": "json_each_column"},
                {"id": "t2", "file": "sqlite3/ext/misc/rot13.c", "line": 1, "function": "rot13func"}]}
    controller.state = SimpleNamespace(
        areas=[area], mark_dirty=lambda: None, persist=lambda: None,
        open_areas=lambda: [area], open_reach_records=lambda: [])
    controller._safe = lambda _label, fn, *a, **k: fn(*a, **k)
    controller._annotate_reachability()
    assert controller.call_graph is not None
    t1 = next(t for t in area["target_locations"] if t["id"] == "t1")
    assert t1["reachable"] is True and t1["call_chain"].startswith("run_script ->")
    aimed = []
    controller.fuzzers = SimpleNamespace(
        focus=lambda fn, seeds=None: aimed.append(fn) or True,
        focus_stalled=lambda _s: False)
    controller.focus_seconds = 0
    controller.focus_stall_seconds = 900
    controller._rotate_focus()
    assert aimed == ["json_each_column"], "the statically reachable site is aimed at, not rot13func"


# --- crs-src facts tool -------------------------------------------------------
def test_crs_src_answers_chain_def_callers_reach(tmp_path, monkeypatch, capsys):
    from crs.tools import src_facts
    src, proj = _tree(tmp_path)
    graph = cg.build_call_graph(src, proj)
    graph.reachable_depths(cg.harness_roots(src, "customfuzz3", proj))
    graph_path = tmp_path / "call-graph.json"
    graph.save(graph_path)
    monkeypatch.setenv("CRS_SOURCE_DIR", str(src))

    assert src_facts.main(["chain", "json_each_column", "--graph", str(graph_path)]) == 0
    out = capsys.readouterr().out
    assert "harness -> run_script -> sqlite3_exec -> vdbe_step -> json_each_column" in out

    assert src_facts.main(["def", "json_each_column", "--graph", str(graph_path)]) == 0
    assert "sqlite3/bld/sqlite3.c" in capsys.readouterr().out

    assert src_facts.main(["callers", "vdbe_step", "--graph", str(graph_path)]) == 0
    assert "sqlite3_exec" in capsys.readouterr().out

    assert src_facts.main(["reach", "sqlite3/bld/sqlite3.c:5", "--graph", str(graph_path)]) == 0
    assert "json_each_column" in capsys.readouterr().out

    # Unknown name: nonzero exit, close-match suggestion, no traceback.
    assert src_facts.main(["def", "json_each_colum", "--graph", str(graph_path)]) == 2
    assert "Did you mean" in capsys.readouterr().err

    # Indirect-only function: chain is reported unknown, never a false route.
    assert src_facts.main(["chain", "rot13func", "--graph", str(graph_path)]) == 0
    assert "route unknown" in capsys.readouterr().out


def test_crs_src_without_a_graph_fails_with_a_message(tmp_path, monkeypatch, capsys):
    from crs.tools import src_facts
    monkeypatch.setenv("CRS_SOURCE_DIR", str(tmp_path / "nope"))
    assert src_facts.main(["chain", "x", "--graph", str(tmp_path / "missing.json")]) == 1
    assert "no call graph" in capsys.readouterr().err


# --- chain execution trace ----------------------------------------------------
def test_chain_execution_names_the_first_unreached_function():
    from crs.tools.coverage import chain_execution
    files = [{"name": "/src/p/x.c", "regions": [[10, 0, 40, 0, 3]], "segments": []}]
    spans = [("a", "p/x.c", 10, 40), ("b", "p/x.c", 100, 140), ("c", "p/x.c", 200, 240)]
    result = chain_execution(files, spans)
    assert result["executed"] == ["a"]
    assert result["first_unreached"] == "b"
    assert result["route"] == ["a", "b", "c"]
    # Whole route executed -> blocker is inside the last function.
    files2 = [{"name": "/src/p/x.c",
               "regions": [[10, 0, 40, 0, 1], [100, 0, 140, 0, 1], [200, 0, 240, 0, 1]], "segments": []}]
    assert chain_execution(files2, spans)["first_unreached"] is None


# --- directed per-candidate loop ----------------------------------------------
def test_focus_seeds_the_private_corpus_and_reports_new_finds(tmp_path):
    from crs.src.fuzz_supervisor import FuzzSupervisor
    sup = FuzzSupervisor("h", use_afl=False, state_root=tmp_path)
    sup.plan = {"libfuzzer": [0, 1], "afl": [], "sides": {
        "value-profile": ([2, 3], ["-use_value_profile=1"], None)}}
    sup._start_side = lambda *a, **k: None  # don't launch a real process
    sup._stop_side = lambda name: None
    near = tmp_path / "nearmiss.bin"
    near.write_bytes(b"A" * 32)
    assert sup.focus("get_branchlength", [near]) is True
    focus_dir = sup.focus_corpus
    assert focus_dir is not None and any(focus_dir.iterdir()), "near-miss seed copied into the slot"
    assert sup.focus_new_files() == [], "its own seed is not reported as a new find"
    (focus_dir / "discovered").write_bytes(b"B" * 16)
    fresh = sup.focus_new_files()
    assert [p.name for p in fresh] == ["discovered"]
    assert sup.focus_new_files() == [], "each find reported once"


def test_focus_stalled_tracks_last_growth(tmp_path):
    from crs.src.fuzz_supervisor import FuzzSupervisor
    sup = FuzzSupervisor("h", use_afl=False, state_root=tmp_path)
    assert sup.focus_stalled(900) is False  # no target
    sup.focus_function = "fn"
    sup.focus_growth_at = time.monotonic() - 1000
    sup.focus_edges_at = time.monotonic() - 1000
    assert sup.focus_stalled(900) is True
    sup.focus_growth_at = time.monotonic()
    sup.focus_edges_at = time.monotonic()
    assert sup.focus_stalled(900) is False


# --- CodeQL security findings become scheduler targets ------------------------
def test_codeql_security_findings_become_recon_targets(tmp_path):
    from crs.src.recon import ReconManager
    src = tmp_path / "src"
    proj = src / "p"
    proj.mkdir(parents=True)
    (proj / "Makefile").write_text("all:\n")
    (proj / "parse.c").write_text(
        "int helper(void){ return 0; }\n"
        "int parse_header(unsigned char *d, int n){\n"
        "  int i = d[n];\n"  # the flagged line (3)
        "  return i;\n}\n")
    manager = ReconManager(src, tmp_path / "state", "b", harness="h", project_dir=proj)
    rows = [{"rule": "cpp/unclear-array-index-validation", "file": "p/parse.c", "line": 3,
             "message": "array index may be out of bounds"}]
    recon = manager.codeql_findings_as_recon(rows)
    assert len(recon) == 1
    assert recon[0]["kind"] == "codeql-security"
    assert recon[0]["symbol"] == "parse_header", "enclosing function resolved from the line"
    assert recon[0]["file"] == "p/parse.c" and recon[0]["line"] == 3


def test_worker_env_blocks_nonessential_network(monkeypatch):
    import crs.src.claude_node as cn
    assert "WebFetch" in cn.NO_WEB_TOOLS and "WebSearch" in cn.NO_WEB_TOOLS
