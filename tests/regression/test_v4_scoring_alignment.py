"""Regressions for the 2026-11-03 cross-generation run review (v1 / v2 / v3).

Each test replays one measured loss against the scoring rule
`score = w * (2 * AM * F + 6 * P)`, `AM = 1 - (1 - A/(A+I))^4`:

- the evaluator matches a PoV to a CPV by patch replay, so call-path variants of
  one crash site only add inaccurate submissions (sqlite3 v1/v2/v3: 10/9/8);
- an `undefined` trial reports memory faults as a UBSan-runtime SEGV headline;
- the files a harness #includes or calls directly must lead the first pass
  (rot13.c was never an area in five sqlite3 runs);
- the shipped dictionary lacked the tokens both sqlite3 CPVs need and the custom
  harness had no seed archive while a sibling harness did;
- under `undefined` the only observable sink class is integer arithmetic;
- the targeted-fuzzing slot had no target on source-file areas;
- the trial sanitizer must follow the qualification set, not default to address.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

from crs.src import area_planner, recon
from crs.src.candidate_claims import parse_manifestation, replay_signature
from crs.src.candidates import EvidenceLedger
from crs.src.limits import Budget
from crs.src.promotion import Promoter, classify
from crs.src.scheduler import FinderScheduler
from crs.src.supervised_workflow import SupervisedFinderController
from crs.tools.common import import_seed_corpus_zip, seed_corpus_archives, write_dictionary

SAME_SITE_A = (
    "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x51a000001138\n"
    "READ of size 1 at 0x51a000001138 thread T0\n"
    "    #0 0x1 in jsonbPayloadSize /src/sqlite3/bld/sqlite3.c:210000:5\n"
    "    #1 0x2 in jsonTranslateBlobToPrettyText /src/sqlite3/bld/sqlite3.c:210500:3\n"
    "    #2 0x3 in jsonReturnParse /src/sqlite3/bld/sqlite3.c:211000:7\n"
)
SAME_SITE_B = (
    "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x51a000001140\n"
    "READ of size 4 at 0x51a000001140 thread T0\n"
    "    #0 0x1 in jsonbPayloadSize /src/sqlite3/bld/sqlite3.c:210000:5\n"
    "    #1 0x9 in jsonEachColumn /src/sqlite3/bld/sqlite3.c:215000:3\n"
    "    #2 0x8 in sqlite3VdbeExec /src/sqlite3/bld/sqlite3.c:90000:7\n"
)
OTHER_SITE = (
    "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x50300000104d\n"
    "READ of size 2 at 0x50300000104d thread T0\n"
    "    #0 0x1 in zipfileGetU16 /src/sqlite3/ext/misc/zipfile.c:300:5\n"
    "    #1 0x2 in zipfileGetEntry /src/sqlite3/ext/misc/zipfile.c:400:3\n"
)
UBSAN_SEGV = (
    "UndefinedBehaviorSanitizer:DEADLYSIGNAL\n"
    "==7==ERROR: UndefinedBehaviorSanitizer: SEGV on unknown address 0x000000000000\n"
    "    #0 0x1 in match /src/pcre2/src/pcre2_match.c:5793:7\n"
    "    #1 0x2 in pcre2_match_8 /src/pcre2/src/pcre2_match.c:7000:3\n"
)
UBSAN_OVERFLOW_THEN_SIGNAL = (
    "/src/pcre2/src/pcre2_compile.c:9654:33: runtime error: signed integer overflow: "
    "65054 * 44965 cannot be represented in type 'int'\n"
    "    #0 0x1 in get_branchlength /src/pcre2/src/pcre2_compile.c:9654:33\n"
    "UndefinedBehaviorSanitizer:DEADLYSIGNAL\n"
    "==7==ERROR: UndefinedBehaviorSanitizer: ABRT on unknown address\n"
)


# --- A. one submission per crash site (patch-replay verdict semantics) -----------
def test_signature_ignores_the_call_path_but_keeps_the_site():
    a = replay_signature(parse_manifestation(SAME_SITE_A), "customfuzz3")
    b = replay_signature(parse_manifestation(SAME_SITE_B), "customfuzz3")
    other = replay_signature(parse_manifestation(OTHER_SITE), "customfuzz3")
    assert a["digest"] == b["digest"], "same class + file:line must be one family"
    assert a["project_frames"] != b["project_frames"], "frames stay as evidence"
    assert a["digest"] != other["digest"]


def _gate(tmp_path, monkeypatch, outcomes):
    monkeypatch.setenv("CRS_MAX_VARIANTS_PER_SIGNATURE", "1")
    candidates = tmp_path / "candidates"
    candidates.mkdir()
    submitted, runs = [], []
    outcomes = iter(outcomes)

    def runner(argv, **_kwargs):
        runs.append(argv)
        retcode, logs = next(outcomes)
        Path(argv[3], "retcode").write_text(str(retcode))
        Path(argv[3], "stderr.log").write_text(logs)
        return subprocess.CompletedProcess(argv, retcode % 256, "", "")

    gate = Promoter(candidates=candidates, official=tmp_path / "povs", evidence=tmp_path / "ev",
                    harness="customfuzz3", build_id="b", ledger=EvidenceLedger(tmp_path / "l.jsonl"),
                    submit=lambda path: submitted.append(path.read_bytes()), budget=Budget(60),
                    runner=runner, triage=lambda _p: None)
    return gate, candidates, submitted


def test_call_path_variant_of_a_submitted_site_is_a_duplicate_not_a_submission(tmp_path, monkeypatch):
    gate, candidates, submitted = _gate(tmp_path, monkeypatch,
                                        [(1, SAME_SITE_A), (1, SAME_SITE_A), (1, SAME_SITE_B),
                                         (1, OTHER_SITE), (1, OTHER_SITE)])
    (candidates / "a.bin").write_bytes(b"json-a")
    (candidates / "b.bin").write_bytes(b"json-b")
    (candidates / "z.bin").write_bytes(b"zip")
    assert gate.review(candidates / "a.bin")["status"] == "submitted"
    variant = gate.review(candidates / "b.bin")
    assert variant["status"] == "duplicate"
    assert gate.review(candidates / "z.bin")["status"] == "submitted"
    assert submitted == [b"json-a", b"zip"]


# --- B. undefined-trial manifestations ----------------------------------------------
def test_ubsan_runtime_segv_is_a_classed_located_family():
    manifestation = parse_manifestation(UBSAN_SEGV)
    assert manifestation["sanitizer_class"] == "SEGV"
    assert manifestation["faulting_location"] == "/src/pcre2/src/pcre2_match.c:5793"
    assert replay_signature(manifestation, "pcre2_fuzzer") is not None
    assert classify(1, UBSAN_SEGV)[0] == "reproduced"


def test_runtime_error_before_a_deadly_signal_names_the_bug():
    manifestation = parse_manifestation(UBSAN_OVERFLOW_THEN_SIGNAL)
    assert manifestation["sanitizer_class"] == "ubsan-signed-integer-overflow"
    assert manifestation["faulting_location"].endswith("pcre2_compile.c:9654")


# --- C. harness-callee areas ------------------------------------------------------
def _sqlite_like_tree(tmp_path):
    src = tmp_path / "src"
    proj = src / "sqlite3"
    (proj / "test").mkdir(parents=True)
    (proj / "ext" / "misc").mkdir(parents=True)
    (proj / "bld").mkdir()
    (proj / "configure").write_text("#!/bin/sh\n")
    (proj / "test" / "customfuzz3.c").write_text(
        '#include "sqlite3.h"\n'
        "int shell_main(int, char**);\n"
        "int sqlite3_rot13_init(sqlite3*, char**, const void*);\n"
        "int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {\n"
        "  sqlite3 *db; sqlite3_open(\":memory:\", &db);\n"
        '  sqlite3_rot13_init(db, 0, 0);\n'
        '  char *argv[] = {"sqlite3", ":memory:"};\n'
        "  shell_main(2, argv);\n"
        '  run_script(db, "PRAGMA main.page_size");\n'
        "  return 0;\n}\n")
    shell = ("#include <stdio.h>\n" "static char *shell_error_context(const char *zSql, sqlite3 *db){\n"
             "  return 0;\n}\n" "int shell_main(\n  int argc,\n  char **argv\n){\n"
             '  if( strcmp(argv[1], ".import")==0 ) return 1;\n  return shell_error_context(0,0)!=0;\n}\n')
    (proj / "test" / "shell.c").write_text(shell)
    (proj / "bld" / "shell.c").write_text(shell)  # the build copies the generated file
    (proj / "ext" / "misc" / "rot13.c").write_text(
        "static void rot13func(sqlite3_context *ctx, int argc, sqlite3_value **argv){\n"
        "  char zTemp[100];\n}\n"
        "int sqlite3_rot13_init(sqlite3 *db, char **pzErrMsg, const sqlite3_api_routines *pApi){\n"
        '  return sqlite3_create_function(db, "rot13", 1, 0, 0, rot13func, 0, 0);\n}\n')
    (proj / "bld" / "sqlite3.c").write_text(
        "int sqlite3_open(const char *f, sqlite3 **db){ return 0; }\n"
        "int run_script(sqlite3 *db, const char *zSql){\n"
        '  const char *zKw = "GENERATED"; const char *zAlways = "ALWAYS";\n'
        "  memcpy(0, zSql, 1); return 0;\n}\n" + "static int pad(void){return 0;}\n" * 2000)
    (src / "aflplusplus").mkdir()
    (src / "aflplusplus" / "afl.c").write_text("int shell_main(int a, char **b){return 0;}\n")
    return src, proj


def test_files_the_harness_calls_or_includes_lead_the_area_map(tmp_path, monkeypatch):
    monkeypatch.delenv("CRS_PROJECT_DIR", raising=False)
    monkeypatch.setenv("SANITIZER", "address")
    src, proj = _sqlite_like_tree(tmp_path)
    root = area_planner.detect_project_root(src, "customfuzz3")
    assert root == proj
    areas = area_planner.plan_areas("customfuzz3", src, None, project_dir=root)
    callees = [a for a in areas if a["kind"] == "harness-callee"]
    files = {f for a in callees for f in a["files"]}
    assert "sqlite3/ext/misc/rot13.c" in files, "the 60-line extension the harness registers"
    assert any(f.endswith("shell.c") for f in files), "the shell the harness links"
    assert "sqlite3/bld/sqlite3.c" in files
    assert not any("aflplusplus" in f for f in files), "engine sources never qualify"
    assert sum(1 for f in files if f.endswith("shell.c")) == 1, "byte-identical copies collapse"
    rot13 = next(a for a in callees if a["files"] == ["sqlite3/ext/misc/rot13.c"])
    assert "sqlite3_rot13_init" in rot13["functions"]
    assert rot13["priority"] > max(a["priority"] for a in areas if a["kind"] == "source-file")
    assert areas[0]["kind"] == "harness-callee"


def test_an_included_source_file_is_a_callee_area(tmp_path):
    src = tmp_path / "src"
    proj = src / "p"
    proj.mkdir(parents=True)
    (proj / "Makefile").write_text("all:\n")
    (proj / "fuzz.c").write_text('#include "driver.c"\n#include "api.h"\n'
                                 "int LLVMFuzzerTestOneInput(const unsigned char *d, size_t n){return 0;}\n")
    (proj / "driver.c").write_text("int drive(void){ return 0; }\n")
    (proj / "api.h").write_text("int api(void);\n")
    areas = area_planner.harness_callee_areas(src, "fuzz", proj)
    assert [a["files"] for a in areas] == [["p/driver.c"]]
    assert areas[0]["signals"] == ["harness-include"]


def test_callee_detection_ignores_calls_and_prototypes():
    pattern = area_planner._definition_pattern(["shell_main"])
    assert pattern.search("int shell_main(int argc, char **argv){\n")
    assert pattern.search("SQLITE_API int shell_main(\n  int argc,\n  char **argv\n){\n")
    assert not pattern.search("  shell_main(argc, argv);\n")
    assert not pattern.search("int shell_main(int, char**);\n")


# --- D. dictionary and seeds ------------------------------------------------------
def test_harness_literals_feed_a_merged_dictionary(tmp_path):
    src, proj = _sqlite_like_tree(tmp_path)
    callees = area_planner.harness_callee_areas(src, "customfuzz3", proj)
    files = [f for a in callees for f in a["files"]]
    tokens = area_planner.harness_literal_tokens(src, "customfuzz3", proj, files=files)
    assert {"rot13", "GENERATED", "ALWAYS", ".import"} <= set(tokens)
    shipped = tmp_path / "sql.dict"
    shipped.write_text('"SELECT"\n"CREATE"\n')
    merged = write_dictionary(tmp_path / "merged.dict", tokens, base=shipped)
    lines = merged.read_text().splitlines()
    assert lines[:2] == ['"SELECT"', '"CREATE"']
    assert '"rot13"' in lines and '"GENERATED"' in lines
    assert len(lines) == len(set(lines))


def test_auto_dictionary_is_bounded_and_escapes():
    tokens = [f"tok{i}" for i in range(2000)] + ['say"hi']
    path = write_dictionary(Path(os.devnull).parent / "x" / "d.dict", ["a"], base=None, limit=5) \
        if False else None
    assert path is None
    out = write_dictionary(Path(os.environ.get("TMPDIR", "/tmp")) / "crs-test-dict" / "d.dict",
                           tokens, limit=50)
    lines = out.read_text().splitlines()
    assert len(lines) == 50
    out2 = write_dictionary(out, ['say"hi'], limit=5)
    assert '"say\\"hi"' in out2.read_text()


def test_sibling_seed_archive_is_imported_when_the_harness_has_none(tmp_path):
    build = tmp_path / "out"
    build.mkdir()
    with zipfile.ZipFile(build / "ossfuzz_seed_corpus.zip", "w") as archive:
        archive.writestr("a.test", "SELECT 1;")
        archive.writestr("b.test", "CREATE TABLE t(x);")
    assert [p.name for p in seed_corpus_archives(build, "customfuzz3")] == ["ossfuzz_seed_corpus.zip"]
    assert import_seed_corpus_zip(build, "customfuzz3", tmp_path / "corpus") == 2
    with zipfile.ZipFile(build / "customfuzz3_seed_corpus.zip", "w") as archive:
        archive.writestr("own", "PRAGMA x;")
    assert [p.name for p in seed_corpus_archives(build, "customfuzz3")] == ["customfuzz3_seed_corpus.zip"]


def test_fuzz_supervisor_merges_the_harness_dictionary(tmp_path, monkeypatch):
    from crs.src.fuzz_supervisor import FuzzSupervisor
    src, proj = _sqlite_like_tree(tmp_path)
    shipped = tmp_path / "sql.dict"
    shipped.write_text('"SELECT"\n')
    sup = FuzzSupervisor("customfuzz3", state_root=tmp_path / "state", source_dir=src, project_dir=proj)
    sup.assets = {"dict": shipped, "max_len": None}
    sup._merge_harness_dictionary()
    assert sup.auto_dict_tokens > 0
    merged = Path(sup.assets["dict"])
    assert merged.name == "merged-fuzzer.dict"
    text = merged.read_text()
    assert '"SELECT"' in text and '"rot13"' in text
    monkeypatch.setenv("CRS_AUTO_DICT", "false")
    sup2 = FuzzSupervisor("customfuzz3", state_root=tmp_path / "s2", source_dir=src, project_dir=proj)
    sup2.assets = {"dict": shipped}
    sup2._merge_harness_dictionary()
    assert sup2.assets["dict"] == shipped


# --- E. sanitizer-aware recon --------------------------------------------------------
def test_undefined_trial_scans_integer_arithmetic_sites(tmp_path, monkeypatch):
    monkeypatch.setenv("SANITIZER", "undefined")
    src = tmp_path / "src"
    proj = src / "pcre2" / "src"
    proj.mkdir(parents=True)
    (src / "pcre2" / "configure").write_text("")
    (proj / "pcre2_compile.c").write_text(
        "static int get_branchlength(uint32_t **pptrptr, int *errcodeptr){\n"
        "  int lastitemlength = 0, min = 0, max = 0;\n"
        "  if (lastitemlength != 0 && min != 0 && INT_MAX/lastitemlength < min - 1) return -1;\n"
        "  return lastitemlength * max;\n}\n")
    (proj / "pcre2_fuzzsupport.c").write_text("int LLVMFuzzerTestOneInput(const unsigned char*d,size_t n){return 0;}\n")
    manager = recon.ReconManager(src, tmp_path / "state", "b", harness="pcre2_fuzzer", project_dir=src / "pcre2")
    assert manager.sanitizer == "undefined"
    findings = manager._scan_source()
    kinds = {f["kind"] for f in findings if f["file"].endswith("pcre2_compile.c")}
    assert "integer-arithmetic" in kinds
    assert recon._vuln_score("x = count * width;", "undefined") > recon._vuln_score("x = count * width;", "address")
    monkeypatch.setenv("SANITIZER", "address")
    assert "integer-arithmetic" not in recon.calls_for(None)
    assert area_planner.sink_pattern("undefined") is area_planner.UBSAN_SINK_PATTERN
    assert area_planner.sink_pattern("address") is area_planner.SINK_PATTERN


def test_claude_md_tells_an_undefined_trial_what_it_can_see(tmp_path):
    from crs.src import prompts
    kwargs = dict(language="c", source_dir=tmp_path, build_dir=Path("/out"), work_dir=Path("/work"),
                  pov_dir=Path("/cand"), harness="pcre2_fuzzer", diffs=[], seeds=[], bug_candidates=[])
    undefined = prompts.build_claude_md(sanitizer="undefined", **kwargs)
    assert "NOT reported" in undefined and "INT_MAX" in undefined
    assert "harness-callee" in undefined, "full mode names the harness-reachable areas"
    address = prompts.build_claude_md(sanitizer="address", **kwargs)
    assert "NOT reported" not in address
    assert "harness-callee" in address


# --- F. scheduler and focus ---------------------------------------------------------
def test_first_visit_to_a_callee_area_is_a_hypothesis_task(tmp_path, monkeypatch):
    from crs.src.discovery_state import DiscoveryState
    monkeypatch.setenv("CRS_SELF_STOP", "false")
    state = DiscoveryState(tmp_path / "state", "h", tmp_path)
    state.areas = [
        {"id": "callee-1", "kind": "harness-callee", "harness": "h", "files": ["p/shell.c"],
         "functions": ["shell_main"], "priority": 150.0, "signals": ["harness-callee"],
         "status": "open"},
        {"id": "src-1", "kind": "source-file", "harness": "h", "files": ["p/x.c"],
         "functions": [], "priority": 60.0, "signals": [], "status": "open"},
    ]
    scheduler = FinderScheduler(state, Budget(3600))
    scheduler._kind_mode = False  # keep the forced cycle; _next_kind rebuilds it on a mode change
    scheduler._kind_cycle = iter(["coverage-reach"] * 6)
    by_area = {task["area_id"]: task["worker_type"] for task in scheduler.choose_work(capacity=2)}
    assert by_area["callee-1"] == "source-hypothesis", "first visit frames a hypothesis"
    assert by_area["src-1"] == "coverage-reach", "generic areas keep the planned kind"
    scheduler.observe_results([{"task_id": "task-000000", "status": "completed", "area_id": "callee-1"}])
    scheduler._kind_cycle = iter(["coverage-reach"] * 6)
    later = {task["area_id"]: task["worker_type"] for task in scheduler.choose_work(capacity=2)}
    assert later.get("callee-1", "coverage-reach") == "coverage-reach", "revisits follow the cycle"


def test_focus_slot_cycles_through_finding_sites(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_FOCUS_SECONDS", "0")
    aimed = []
    controller = SupervisedFinderController.__new__(SupervisedFinderController)
    controller.ctx = SimpleNamespace(harness="customfuzz3")
    controller.focus_seconds = 0
    controller._last_focus_at = float("-inf")
    area = {"id": "a", "kind": "recon-source", "files": ["sqlite3/test/shell.c"], "functions": [],
            "target_locations": [{"id": "t1", "file": "sqlite3/test/shell.c", "line": 2889,
                                  "function": "shell_error_context"},
                                 {"id": "t2", "file": "sqlite3/test/shell.c", "line": 100,
                                  "function": "shell_main"}]}
    controller.state = SimpleNamespace(open_areas=lambda: [area], open_reach_records=lambda: [])
    controller.fuzzers = SimpleNamespace(focus=lambda fn: aimed.append(fn) or True)
    for _ in range(3):
        controller._last_focus_at = float("-inf")
        controller._rotate_focus()
    assert aimed == ["shell_error_context", "shell_main", "shell_error_context"]


# --- G. trial sanitizer follows the qualification set --------------------------------
def test_trial_sanitizer_comes_from_the_qualification_set_then_meta(tmp_path):
    script = Path(__file__).resolve().parents[4] / "scripts" / "benchmark-sanitizers.py"
    spec = importlib.util.spec_from_file_location("benchmark_sanitizers", script)
    module = importlib.util.module_from_spec(spec)
    sys.modules["benchmark_sanitizers"] = module
    spec.loader.exec_module(module)
    tsv = tmp_path / "qualification_set.tsv"
    tsv.write_text("# benchmark\tmode\tharnesses\t[sanitizers]\n"
                   "afc-sqlite3-full-01\tfull\tcustomfuzz3\n"
                   "atlanta-pcre2-full-01\tfull\tpcre2_fuzzer\tundefined\n")
    meta = tmp_path / "meta.yaml"
    meta.write_text(json.dumps({"harness_files": [{"name": "h", "vulns": [
        {"vuln_keyword": "cpv_0", "povs": [{"id": "p", "sanitizer": "address"}]},
        {"vuln_keyword": "cpv_2", "povs": [{"id": "p", "sanitizer": "undefined"}]}]}]}))
    assert module.resolve("atlanta-pcre2-full-01", qualification_set=tsv, meta=meta) == ("undefined", "qualification-set")
    assert module.resolve("afc-sqlite3-full-01", qualification_set=tsv, meta=meta) == ("address", "qualification-set")
    assert module.resolve("afc-other-full-01", qualification_set=tsv, meta=meta) == ("address,undefined", "meta.yaml")
    assert module.resolve("afc-other-full-01", qualification_set=None, meta=None) == ("address", "default")
