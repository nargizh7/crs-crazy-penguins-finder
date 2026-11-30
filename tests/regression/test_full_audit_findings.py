"""Regression tests from the full audit of every archived Finder run (2026-11-08).

Evidence: submissions/crsbench-{qualification-v7,qualification-v8,v7-final-round,
v8-final-round,v9-final-round}/ and FINAL PREP/qualification-results/ (the graded
run). Each test replays one measured failure against the code meant to fix it.
"""
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from crs.src.discovery_state import DiscoveryState
from crs.src.limits import Budget
from crs.src.recon import FORMAT_BINARY, FORMAT_TEXT, ReconManager
from crs.src.scheduler import FinderScheduler
from crs.src.supervised_workflow import SupervisedFinderController


# --- every libexif, lcms and libcue prompt said "send regex patterns" --------

def _recon(tmp_path, harness, format_type):
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    recon = ReconManager(src, tmp_path / "state", "b", codeql_db=tmp_path / "no-db", harness=harness)
    recon.format_type = format_type
    return recon


def test_binary_exif_seeds_get_no_text_grammar(tmp_path):
    seeds = []
    for index in range(6):
        seed = tmp_path / f"seed-{index}"
        seed.write_bytes(b"\xff\xd8\xff\xe1Exif\x00\x00II*\x00(.)*+?" + bytes(range(64)))
        seeds.append(seed)
    recon = _recon(tmp_path, "exif_from_data_fuzzer", FORMAT_BINARY)
    assert recon._detect_grammar(seeds) == ""


def test_punctuation_in_text_seeds_is_not_a_regex_vote(tmp_path):
    # A cue sheet has quotes, dots and colons: the regex content pattern matched it.
    seeds = []
    for index in range(6):
        seed = tmp_path / f"cue-{index}"
        seed.write_text('FILE "a.wav" WAVE\nTRACK 01 AUDIO\nINDEX 01 00:00:00\n')
        seeds.append(seed)
    recon = _recon(tmp_path, "fuzz", FORMAT_TEXT)
    assert recon._detect_grammar(seeds) != "regex"


def test_a_regex_harness_is_still_named_by_its_harness(tmp_path):
    recon = _recon(tmp_path, "pcre2_fuzzer", FORMAT_TEXT)
    assert recon._detect_grammar([]) == "regex"


# --- reach records held almost every worker ----------------------------------

def _source_area(index):
    return {"id": f"area-{index}", "kind": "source-file", "harness": "fuzz",
            "files": [f"src/f{index}.c"], "functions": [], "priority": 100 - index,
            "signals": [], "status": "open"}


def _reach(index):
    now = time.time()
    return {"id": f"reach-{index}", "area_id": f"area-{index}", "target_file": f"src/f{index}.c",
            "target_function": "f", "target_line": 1, "suspected_bug_class": "overflow",
            "closest_input": "", "coverage_evidence": [], "debug_evidence": [],
            "unsatisfied_conditions": [], "controlled_fields": [], "input_transformations": [],
            "next_objective": "reach", "status": "open", "created_at": now, "updated_at": now}


def test_reach_records_hold_at_most_a_third_of_the_workers(tmp_path):
    # V7 pcre2: 26 of 31 tasks were reach-exploit on two files; the CPV was in a third.
    state = DiscoveryState(tmp_path / "state", "fuzz")
    state.areas = [_source_area(index) for index in range(12)]
    state.reach_records = [_reach(index) for index in range(6)]
    scheduler = FinderScheduler(state, Budget(28200))
    running = 0
    for _ in range(6):  # workers free up and are refilled one at a time
        running += sum(bool(task.get("reach_record"))
                       for task in scheduler.choose_work(active=0, capacity=6))
        assert len(scheduler._reach_tasks) <= 2
    assert running <= 2


# --- one model on every lane must not escalate forever -----------------------

def _cheap_result(task_id, attempt):
    return {"task_id": task_id, "status": "completed", "worker_type": "reach-exploit",
            "area_id": "area-0", "model_tier": "cheap", "model_attempt": attempt,
            "progress_outcomes": ["no_progress"], "evidence": [], "error": None,
            "task_packet": {}}


def test_an_escalated_attempt_is_not_escalated_again(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_MODEL_CASCADE", "true")
    state = DiscoveryState(tmp_path / "state", "fuzz")
    state.areas = [_source_area(0)]
    scheduler = FinderScheduler(state, Budget(28200))
    scheduler.observe_results([_cheap_result("t1", 1)])
    assert len(scheduler._escalations) == 1
    scheduler._escalations.clear()
    # The escalated re-run ran on the same DeepSeek model, so it reports "cheap".
    scheduler.observe_results([_cheap_result("t2", 2)])
    assert len(scheduler._escalations) == 0


# --- open-ended tasks waited for the last hours of an 8-hour deadline --------

def test_whole_harness_task_follows_the_stall_horizon(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_STALL_STOP_HOURS", "4.5")
    state = DiscoveryState(tmp_path / "state", "fuzz")
    state.areas = [_source_area(0), {**_source_area(1), "id": "whole", "kind": "whole-harness",
                                     "files": []}]
    scheduler = FinderScheduler(state, Budget(28200))
    scheduler._work_batches = 1
    base = time.monotonic()
    scheduler.last_new_pov_at = base
    with patch("time.monotonic", return_value=base + 4 * 3600):
        tasks = scheduler.choose_work(active=0, capacity=3)
    assert any(task["area_id"] == "whole" for task in tasks)


def _controller(pass_index, expected_remaining, elapsed):
    controller = SupervisedFinderController.__new__(SupervisedFinderController)
    calls = []
    controller._early_chains_enqueued = False
    controller._early_escalation_done = False
    controller._late_game_triggered = False
    controller.late_game_fraction = 0.75
    controller.focus_seconds = controller.focus_stall_seconds = 1800
    controller.boot_start = time.monotonic() - elapsed
    controller.ctx = SimpleNamespace(budget=Budget(28200 - elapsed))
    controller.scheduler = SimpleNamespace(
        pass_index=pass_index, expected_remaining_seconds=lambda: expected_remaining,
        force_escalated_pass=lambda: calls.append("escalate"))
    controller.corpus = SimpleNamespace()
    controller._enqueue_exploit_chain_tasks = lambda: calls.append("chains")
    return controller, calls


def test_exploit_chains_are_queued_once_the_first_pass_closes():
    # V7 pcre2's CPV came from an exploit-chain task queued at the 6 h late game.
    controller, calls = _controller(pass_index=1, expected_remaining=4 * 3600, elapsed=1800)
    controller._maybe_enter_late_game()
    controller._maybe_enter_late_game()
    assert calls == ["chains"]


def test_late_game_is_75_percent_of_the_expected_run_not_the_deadline():
    controller, calls = _controller(pass_index=0, expected_remaining=3600, elapsed=3.5 * 3600)
    controller._maybe_enter_late_game()
    assert controller._late_game_triggered and "escalate" in calls


# --- the graded qualification went over the $50 key twice -------------------

def _allocator(tmp_path, monkeypatch, margin):
    from crs.src.allocator import EfficiencyAllocator
    from crs.src.cost_ledger import CostLedger
    monkeypatch.setenv("CRS_COST_MARGIN_USD", margin)
    return EfficiencyAllocator(CostLedger(tmp_path / "usage", ceiling=50.0), Budget(28200),
                               max_workers=6)


def test_a_safety_margin_stays_below_the_key_wall(tmp_path, monkeypatch):
    # Graded libexif/freerdp ended at $50.69/$50.20: LiteLLM lets in-flight calls finish.
    allocator = _allocator(tmp_path, monkeypatch, "3")
    assert allocator.key_budget == 47.0
    assert allocator.money_left() == 47.0


def test_running_sessions_cannot_jointly_commit_past_the_budget(tmp_path, monkeypatch):
    allocator = _allocator(tmp_path, monkeypatch, "3")
    assert allocator.reserve("t1", 30.0)
    assert allocator.money_left() == 17.0
    assert not allocator.reserve("t2", 20.0)  # would allow $50 if both spent their cap
    assert allocator.reserve("t2", 17.0)
    assert allocator.money_left() == 0.0
    assert not allocator.can_start()
    allocator.release("t1")
    assert allocator.money_left() == 30.0
    assert allocator.snapshot()["reserved"] == 17.0


def test_worker_reserves_its_allocation_and_releases_it_when_done(tmp_path, monkeypatch):
    from crs.src.claude_node import ClaudeResult
    from crs.src.cost_ledger import CostLedger
    from crs.src.worker_runner import WorkerRunner
    allocator = _allocator(tmp_path, monkeypatch, "3")
    seen = {}

    def runner(_prompt, **kwargs):
        seen["reserved"] = sum(allocator.reservations.values())
        return ClaudeResult(text="done", total_cost_usd=0.1, num_turns=3, usage={})

    ctx = SimpleNamespace(source_dir=tmp_path, agent_work_dir=tmp_path,
                          ledger=SimpleNamespace(append=lambda _record: None))
    worker = WorkerRunner(ctx, "role", runner=runner,
                          cost_ledger=CostLedger(tmp_path / "u2", ceiling=50.0), allocator=allocator)
    try:
        worker.launch_or_poll([{"id": "w1", "worker_type": "coverage-reach", "area_id": "a",
                                "budget_seconds": 1800, "output_paths": {}}])
        for _ in range(200):
            if worker.futures["w1"].done():
                break
            time.sleep(0.01)
        worker.launch_or_poll([])
    finally:
        worker.close()
    assert seen["reserved"] > 0
    assert allocator.reservations == {}


# --- agents spent tool calls reverse-engineering rejected reach updates ------

def test_partial_reach_update_is_merged_and_a_rejection_says_why(tmp_path):
    import json
    state = DiscoveryState(tmp_path / "state", "fuzz")
    state.reach_records = [_reach(0)]
    pending = tmp_path / "reach-updates"
    pending.mkdir()
    # V7 pcre2 task-000026: blocking_hypotheses written as strings were rejected.
    (pending / "update.json").write_text(json.dumps({
        "id": "reach-0", "status": "blocked",
        "blocking_hypotheses": ["guard at line 636 is exact"]}))
    assert state.ingest_reach_updates(pending) == 1
    merged = state.reach_records[0]
    assert merged["status"] == "blocked" and merged["target_file"] == "src/f0.c"
    assert merged["blocking_hypotheses"][0]["condition"] == "guard at line 636 is exact"
    (pending / "bad.json").write_text(json.dumps({"id": "new", "status": "nonsense"}))
    assert state.ingest_reach_updates(pending) == 0
    assert (pending / "bad.rejected").exists()
    assert (pending / "bad.rejected.reason.txt").read_text().strip()


# --- V8 sqlite agents found the tampered files by hand; nothing used them ----

def _fossil_tree(tmp_path):
    import hashlib
    root = tmp_path / "src" / "sqlite3"
    (root / "src").mkdir(parents=True)
    (root / "ext" / "misc").mkdir(parents=True)
    files = {"src/expr.c": b"int expr(void){return 0;}\n",
             "ext/misc/rot13.c": b"if( nIn<sizeof(zTemp)-1 )\n",
             "src/btree.c": b"int btree(void){return 1;}\n",
             "main.mk": b"all:\n"}
    lines = []
    for name, content in files.items():
        (root / name).write_bytes(content)
        lines.append(f"F {name} {hashlib.sha3_256(content).hexdigest()}")
    (root / "manifest").write_text("C check-in\n" + "\n".join(lines) + "\nZ 0\n")
    (root / "src" / "expr.c").write_bytes(b"int expr(void){return 1;}\n")  # injected edits
    (root / "ext" / "misc" / "rot13.c").write_bytes(b"if( nIn<=sizeof(zTemp) )\n")
    (root / "main.mk").write_bytes(b"all: rot13\n")  # not code: ignored
    return tmp_path / "src"


def test_files_that_differ_from_the_fossil_manifest_are_found(tmp_path):
    from crs.src.tamper import find_tampered_files
    found = find_tampered_files(_fossil_tree(tmp_path))
    assert [item["file"] for item in found] == ["sqlite3/ext/misc/rot13.c", "sqlite3/src/expr.c"]
    assert {item["evidence"] for item in found} == {"fossil-manifest"}


def test_tampered_files_become_top_priority_areas(tmp_path):
    from crs.src.tamper import find_tampered_files
    source = _fossil_tree(tmp_path)
    state = DiscoveryState(tmp_path / "state", "customfuzz3", source)
    state.areas = [{**_source_area(0), "files": ["sqlite3/src/expr.c"], "priority": 60.0}]
    added = state.add_tampered_areas(find_tampered_files(source))
    assert added == 1  # rot13.c is new; expr.c raised the existing area
    expr = state.areas[0]
    assert expr["priority"] == 170.0 and "tampered-file:fossil-manifest" in expr["signals"]
    assert max(a["priority"] for a in state.areas) == 170.0


def test_prompt_lists_the_tampered_files(tmp_path):
    from crs.src import prompts
    text = prompts.build_claude_md(
        language="c", sanitizer="address", source_dir=tmp_path, build_dir=tmp_path,
        work_dir=tmp_path, harness="customfuzz3", pov_dir=tmp_path, diffs=[], seeds=[],
        bug_candidates=[], tampered_files=[{"file": "sqlite3/src/expr.c", "evidence": "fossil-manifest"}])
    assert "Files Changed From The Project's Own Record" in text
    assert "`sqlite3/src/expr.c` (fossil-manifest)" in text


# --- V10 libexif: half the workers ran off the diff; prompts were JSON dumps --

def _v10_libexif_areas():
    def area(area_id, kind, path, priority):
        return {"id": area_id, "kind": kind, "harness": "exif_from_data_fuzzer",
                "files": [path], "functions": [], "priority": priority,
                "signals": [], "status": "open"}
    return [
        area("canon", "delta-function", "libexif/libexif/canon/exif-mnote-data-canon.c", 132.0),
        area("fuji", "delta-function", "libexif/libexif/fuji/exif-mnote-data-fuji.c", 122.0),
        area("test-value", "delta-function", "test/test-value.c", 122.0),
        area("makefile", "delta-function", "test/Makefile.am", 122.0),
        area("olympus", "source-file", "libexif/libexif/olympus/exif-mnote-data-olympus.c", 91.0),
        area("entry", "harness-callee", "libexif/libexif/exif-entry.c", 116.0),
    ]


def test_delta_focus_puts_every_worker_on_changed_production_code(tmp_path):
    state = DiscoveryState(tmp_path / "state", "exif_from_data_fuzzer")
    state.areas = _v10_libexif_areas()
    state.reach_records = [_reach_on("olympus")]
    scheduler = FinderScheduler(state, Budget(28200))

    tasks = scheduler.choose_work(active=0, capacity=6)

    assert [t["worker_type"] for t in tasks] == ["delta-attack"] * 6
    assert sorted(t["area_id"] for t in tasks) == ["canon"] * 3 + ["fuji"] * 3
    # No free slot drifts off the diff while the agents run.
    assert scheduler.choose_work(active=6, capacity=6) == []
    # Finished attempts free their slots; the second round goes to the same code.
    scheduler.observe_results([{"task_id": t["id"], "status": "completed",
                                "worker_type": "delta-attack", "area_id": t["area_id"],
                                "evidence": []} for t in tasks])
    second = scheduler.choose_work(active=0, capacity=6)
    assert {t["area_id"] for t in second} == {"canon", "fuji"} and len(second) == 6
    scheduler.observe_results([{"task_id": t["id"], "status": "completed",
                                "worker_type": "delta-attack", "area_id": t["area_id"],
                                "evidence": []} for t in second])
    # After two rounds the normal search (including unchanged files) resumes.
    after = scheduler.choose_work(active=0, capacity=6)
    assert after and all(t["worker_type"] != "delta-attack" for t in after)


def _reach_on(area_id):
    record = _reach(0)
    record.update({"id": f"reach-{area_id}", "area_id": area_id})
    return record


def test_full_mode_has_no_delta_focus(tmp_path):
    state = DiscoveryState(tmp_path / "state", "fuzz")
    state.areas = [_source_area(index) for index in range(4)]
    tasks = FinderScheduler(state, Budget(28200)).choose_work(active=0, capacity=4)
    assert tasks and all(t["worker_type"] != "delta-attack" for t in tasks)


_LIBEXIF_DIFF = """diff --git a/libexif/canon/exif-mnote-data-canon.c b/libexif/canon/exif-mnote-data-canon.c
--- a/libexif/canon/exif-mnote-data-canon.c
+++ b/libexif/canon/exif-mnote-data-canon.c
@@ -214,3 +214,3 @@
-\tif (CHECKOVERFLOW(datao, buf_size, 2)) {
+\tif (CHECKOVERFLOW(n->offset, buf_size, 8)) {
diff --git a/libexif/fuji/exif-mnote-data-fuji.c b/libexif/fuji/exif-mnote-data-fuji.c
--- a/libexif/fuji/exif-mnote-data-fuji.c
+++ b/libexif/fuji/exif-mnote-data-fuji.c
@@ -163,3 +163,3 @@
-\tif (CHECKOVERFLOW(datao, buf_size, 12)) {
+\tif (CHECKOVERFLOW(n->offset, buf_size, 18)) {
diff --git a/test/test-value.c b/test/test-value.c
--- a/test/test-value.c
+++ b/test/test-value.c
@@ -1 +1 @@
-old
+new
"""


def test_attack_prompt_is_short_plain_text_with_the_hunk_and_reaching_inputs(tmp_path):
    from crs.src.delta import hunks_for
    from crs.src.worker_runner import _delta_attack_prompt
    diff = tmp_path / "ref.diff"
    diff.write_text(_LIBEXIF_DIFF)
    hunk = hunks_for([diff], ["libexif/libexif/fuji/exif-mnote-data-fuji.c"])
    assert "exif-mnote-data-fuji.c" in hunk and "canon" not in hunk and "test-value" not in hunk
    packet = {"id": "task-000001", "worker_type": "delta-attack", "area_id": "fuji",
              "budget_seconds": 900, "output_paths": {"worker_seeds": "/work/agent/worker-seeds"},
              "delta_hunk": hunk, "delta_files": ["libexif/libexif/fuji/exif-mnote-data-fuji.c"],
              "reaching_inputs": ["/artifacts/corpus/exif_from_data_fuzzer/fuji-1"]}
    prompt = _delta_attack_prompt(packet, "exif_from_data_fuzzer")
    assert "task_packet=" not in prompt and "recon_findings" not in prompt
    assert "/artifacts/corpus/exif_from_data_fuzzer/fuji-1" in prompt
    assert "/artifacts/candidates/exif_from_data_fuzzer" in prompt
    assert "CHECKOVERFLOW(n->offset, buf_size, 18)" in prompt
    # V10 task prompts were 640-1,900 words; this one, hunk included, is a fraction.
    assert len(prompt.split()) < 200


def test_delta_instructions_file_is_short_and_has_no_scan_lists(tmp_path):
    from crs.src import prompts
    text = prompts.build_claude_md(
        language="c", sanitizer="address", source_dir="/src", build_dir="/out", work_dir="/work/agent",
        harness="exif_from_data_fuzzer", pov_dir=tmp_path, diffs=[Path("/work/diffs/ref.diff")],
        seeds=[], bug_candidates=[], cert_c_findings=[{"rule": "ARR30-C"}],
        cert_c_summary={"ARR30-C": 189}, codeql_security_findings=[{"file": "x.c", "line": 1}])
    assert "CERT C" not in text and "CodeQL" not in text and "regex" not in text.lower()
    assert "/artifacts/candidates/exif_from_data_fuzzer" in text and "/work/diffs/ref.diff" in text
    assert len(text.split()) < 300  # the V10 delta file rendered to 705 words


def test_reaching_input_sample_reaches_past_the_newest_corpus_files(tmp_path, monkeypatch):
    from crs.src import coverage_manager
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    for index in range(200):
        path = corpus / f"in-{index:03d}"
        path.write_bytes(b"x")
        import os
        os.utime(path, (1000 + index, 1000 + index))
    seen = {}

    def per_input(harness, inputs, files, timeout):
        seen["inputs"] = [p.name for p in inputs]
        # Only old inputs reach the file (as with the 724 Fuji inputs).
        return {str(p): (5 if int(p.name[3:]) < 20 else 0) for p in inputs}

    monkeypatch.setattr(coverage_manager, "corpus_dir", lambda _h: corpus)
    monkeypatch.setattr(coverage_manager.coverage, "per_input_line_coverage", per_input)
    manager = coverage_manager.CoverageManager.__new__(coverage_manager.CoverageManager)
    manager.harness, manager.counter, manager._reaching = "h", 0, {}
    manager.reaching_samples, manager.reaching_seconds = 32, 90
    found = manager.reaching_inputs({"id": "fuji", "files": ["fuji.c"]})
    assert len(seen["inputs"]) <= 32
    assert any(int(name[3:]) < 20 for name in seen["inputs"])  # newest-6 sampling never saw these
    assert found and all(int(Path(p).name[3:]) < 20 for p in found)


def test_first_agents_launch_before_the_first_tick(monkeypatch):
    # V10 Mac: boot ended 03:56:03, the first tick's merge and coverage pass ran,
    # and the first agents only started at 03:58:20.
    controller = SupervisedFinderController.__new__(SupervisedFinderController)
    order = []
    controller.start_core_services = lambda: order.append("boot")
    controller._dispatch = lambda plateau: order.append(("dispatch", plateau))
    controller.tick_once = lambda: order.append("tick")
    controller.tick_seconds = 0
    controller.component_failures = {}
    stops = iter([False, True])
    controller.should_stop = lambda: next(stops)
    controller.drain_and_shutdown = lambda: order.append("drain")
    controller._safe = lambda _name, fn, *args, default=None, **kw: fn(*args, **kw)
    controller.run_until_deadline()
    assert order == ["boot", ("dispatch", False), "tick", "drain"]


# --- the remaining V9 gaps -------------------------------------------------

def test_round_one_is_short_and_agents_on_one_change_take_different_angles(tmp_path):
    from crs.src.scheduler import DELTA_ANGLES
    state = DiscoveryState(tmp_path / "state", "exif_from_data_fuzzer")
    state.areas = _v10_libexif_areas()
    scheduler = FinderScheduler(state, Budget(28200))
    first = scheduler.choose_work(active=0, capacity=6)
    assert {t["budget_seconds"] for t in first} == {600}  # V9 Canon task: 18.6 min
    fuji = [t["angle"] for t in first if t["area_id"] == "fuji"]
    assert sorted(fuji) == sorted(DELTA_ANGLES)  # three agents, three different ideas
    scheduler.observe_results([{"task_id": t["id"], "status": "completed",
                                "worker_type": "delta-attack", "area_id": t["area_id"],
                                "evidence": []} for t in first])
    assert {t["budget_seconds"] for t in scheduler.choose_work(active=0, capacity=6)} == {900}


def test_attack_prompt_names_the_angle_and_allows_an_early_reasoned_stop():
    from crs.src.worker_runner import _delta_attack_prompt
    prompt = _delta_attack_prompt({"id": "t", "budget_seconds": 600, "output_paths": {},
                                   "angle": "Later use: break the assumption."}, "h")
    assert "Your angle: Later use" in prompt and "stop early and say exactly why" in prompt


def test_estimate_is_calibrated_to_the_key_bill(tmp_path, monkeypatch):
    # V9 libexif: estimate $0.81 (all DeepSeek, priced) while LiteLLM billed $2.44.
    allocator = _allocator(tmp_path, monkeypatch, "0")
    for _ in range(3):
        allocator.ledger.record(worker_id="w", task_type="delta-attack",
                                model="deepseek/deepseek-v4.1-flash", fresh_tokens=0,
                                cache_read_tokens=0, cache_write_tokens=0, reported_cost=8.0,
                                estimated_litellm_cost=0.27, refusal=False, success=True)
    allocator.spend_probe = lambda: 2.44
    allocator.refresh()
    assert allocator.key_scale() == __import__("pytest").approx(2.44 / 0.81, rel=1e-3)
    assert allocator.local_spent == __import__("pytest").approx(2.44, rel=1e-3)
    # Caps in Claude Code units now buy one real dollar per allocated dollar.
    assert allocator.claude_price_ratio("deepseek/deepseek-v4.1-flash") == \
        __import__("pytest").approx(24.0 / 2.44, rel=1e-3)


def test_v9_evaluator_lag_is_after_the_pov_reached_its_folder():
    # Evidence for gap A-12: our file landed 2 s after staging; the evaluator
    # recorded it two minutes later, so the delay is not in the Finder.
    import json
    from datetime import datetime
    run = Path(__file__).resolve().parents[4] / "submissions/crsbench-v9-final-round/afc-libexif-delta-02/run-1"
    store = run / "finder/trial/povs/pov_store.json"
    if not store.exists():
        import pytest
        pytest.skip("V9 evidence not present in this checkout")
    meta = json.loads((run / "finder/trial/metadata.json").read_text())
    povs = json.loads(store.read_text())["povs"]
    pov = list(povs.values())[0] if isinstance(povs, dict) else povs[0]
    ts = lambda s: s if isinstance(s, (int, float)) else datetime.fromisoformat(str(s)).timestamp()
    assert (ts(pov["first_seen_ts"]) - ts(pov["file_mtime"])) > 60
    assert (ts(pov["file_mtime"]) - meta["run_start_time"]) / 60 < 29.4


def test_reaching_inputs_must_execute_the_changed_line(tmp_path, monkeypatch):
    # V10 run 3: ranking by lines covered anywhere in the Fuji file picked three
    # inputs with no Fuji maker note (they only ran its identify check).
    from crs.src import coverage_manager
    from crs.src.delta import changed_lines
    diff = tmp_path / "ref.diff"
    diff.write_text(_LIBEXIF_DIFF)
    assert changed_lines([diff], ["libexif/libexif/fuji/exif-mnote-data-fuji.c"]) == [163]
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    for name in ("identify-only", "fuji-maker-note"):
        (corpus / name).write_bytes(b"x")
    seen = {}

    def target(harness, inputs, file, line, timeout):
        seen["target"] = (file, line)
        return {str(p): {"reached": p.name == "fuji-maker-note", "distance": 0 if p.name == "fuji-maker-note" else 9}
                for p in inputs}

    monkeypatch.setattr(coverage_manager, "corpus_dir", lambda _h: corpus)
    monkeypatch.setattr(coverage_manager.coverage, "per_input_target_coverage", target)
    manager = coverage_manager.CoverageManager.__new__(coverage_manager.CoverageManager)
    manager.harness, manager.counter, manager._reaching = "h", 0, {}
    manager.reaching_samples, manager.reaching_seconds = 32, 30
    found = manager.reaching_inputs({"id": "fuji", "files": ["libexif/libexif/fuji/exif-mnote-data-fuji.c"]},
                                    lines=[166])
    assert seen["target"] == ("libexif/libexif/fuji/exif-mnote-data-fuji.c", 166)
    assert [Path(p).name for p in found] == ["fuji-maker-note"]


def test_a_solved_change_frees_its_workers_for_the_other_changes(tmp_path):
    # V10 run 3: the Fuji PoV (faulting in exif-utils.c, Fuji loader on the call
    # path) was submitted at 7.9 min; seven agents then re-crashed the same site.
    state = DiscoveryState(tmp_path / "state", "exif_from_data_fuzzer")
    state.areas = _v10_libexif_areas()
    for area in state.areas:
        if area["id"] == "fuji":
            area["functions"] = ["exif_mnote_data_fuji_load (ExifMnoteData *en,"]
        if area["id"] == "canon":
            area["functions"] = ["exif_mnote_data_canon_load (ExifMnoteData *ne,"]
    scheduler = FinderScheduler(state, Budget(28200))
    first = scheduler.choose_work(active=0, capacity=6)
    record = {"kind": "proof", "status": "submitted", "observed_manifestation": {
        "faulting_location": "/src/libexif/libexif/exif-utils.c:137",
        "call_path": ["exif_get_slong", "exif_get_long", "exif_mnote_data_fuji_load", "exif_data_load_data"]}}
    assert scheduler.mark_delta_solved(record, state.areas) == ["fuji"]
    scheduler.observe_results([{"task_id": t["id"], "status": "completed", "worker_type": "delta-attack",
                                "area_id": t["area_id"], "evidence": []} for t in first])
    nxt = scheduler.choose_work(active=0, capacity=6)
    assert {t["area_id"] for t in nxt} == {"canon"} and len(nxt) == 6
    # Once every changed area is solved, the normal search takes over.
    scheduler.mark_delta_solved({"observed_manifestation": {
        "call_path": ["exif_mnote_data_canon_load"]}}, state.areas)
    scheduler.observe_results([{"task_id": t["id"], "status": "completed", "worker_type": "delta-attack",
                                "area_id": t["area_id"], "evidence": []} for t in nxt])
    assert all(t["worker_type"] != "delta-attack" for t in scheduler.choose_work(active=0, capacity=6))


def test_delta_area_names_the_function_the_change_is_in(tmp_path):
    # libcue: git's @@ header says track_get_rem (the function before the hunk);
    # the changed line is inside track_set_index, which the hunk itself shows.
    from crs.src.area_planner import diff_areas
    diff = tmp_path / "ref.diff"
    diff.write_text(
        "diff --git a/cd.c b/cd.c\n--- a/cd.c\n+++ b/cd.c\n"
        "@@ -339,7 +339,7 @@ track_get_rem(const Track* track)\n"
        " \n void track_set_index(Track *track, int i, long ind)\n {\n"
        "-\tif (i < 0 || i > MAXINDEX) {\n+\tif (i > MAXINDEX) {\n"
        " \t\tfprintf(stderr, \"too many indexes\\n\");\n"
        "diff --git a/tests/server.py b/tests/server.py\n--- a/tests/server.py\n+++ b/tests/server.py\n"
        "@@ -1,2 +1,3 @@\n from x import (a,\n+def handler(self):\n")
    areas = {a["files"][0]: a["functions"] for a in diff_areas([diff], "fuzz")}
    assert areas["cd.c"] == ["void track_set_index(Track *track, int i, long ind)"]
    assert areas["tests/server.py"] == []  # the C-only rule leaves other languages alone
    state = DiscoveryState(tmp_path / "state", "fuzz")
    state.areas = [{"id": "cd", "kind": "delta-function", "harness": "fuzz", "files": ["cd.c"],
                    "functions": areas["cd.c"], "priority": 120, "signals": [], "status": "open"}]
    scheduler = FinderScheduler(state, Budget(28200))
    record = {"observed_manifestation": {"faulting_location": "/src/libcue/rem.c:68",
                                         "call_path": ["rem_free", "track_set_index"]}}
    assert scheduler.mark_delta_solved(record, state.areas) == ["cd"]


def test_code_changes_are_attacked_before_data_and_docs_are_skipped(tmp_path):
    # atlanta-file-delta-01: 3 C files and ~25 Magdir data files and a man page.
    def area(area_id, path):
        return {"id": area_id, "kind": "delta-function", "harness": "magic_fuzzer_loaddb",
                "files": [path], "functions": [], "priority": 120.0, "signals": [], "status": "open"}
    areas = [area("apprentice", "src/apprentice.c"), area("print", "src/print.c"),
             area("man", "doc/magic.man")] + [area(f"magdir{i}", f"magic/Magdir/f{i}") for i in range(20)]
    assert not FinderScheduler._changed_production(areas[2])
    state = DiscoveryState(tmp_path / "state", "magic_fuzzer_loaddb")
    state.areas = areas
    scheduler = FinderScheduler(state, Budget(28200))
    first = scheduler.choose_work(active=0, capacity=6)
    assert sorted(t["area_id"] for t in first) == ["apprentice"] * 3 + ["print"] * 3
    for _ in range(1):
        scheduler.observe_results([{"task_id": t["id"], "status": "completed", "worker_type": "delta-attack",
                                    "area_id": t["area_id"], "evidence": []} for t in first])
        first = scheduler.choose_work(active=0, capacity=6)
    scheduler.observe_results([{"task_id": t["id"], "status": "completed", "worker_type": "delta-attack",
                                "area_id": t["area_id"], "evidence": []} for t in first])
    # After two code rounds the data-file changes get their turn.
    later = scheduler.choose_work(active=0, capacity=6)
    assert later and all(t["area_id"].startswith("magdir") for t in later)


def test_full_mode_first_visits_hunt_bugs_and_generators_come_last(tmp_path):
    # V9 lcms postscript: the "regex" mix put six generators first; the harness's
    # own PostScript area got only generator tasks and the CPV came at 53 min.
    state = DiscoveryState(tmp_path / "state", "cms_postscript_fuzzer")
    state.areas = [{"id": f"a{i}", "kind": "harness-callee", "harness": "cms_postscript_fuzzer",
                    "files": [f"src/f{i}.c"], "functions": [], "priority": 100 - i,
                    "signals": [], "status": "open"} for i in range(6)]
    scheduler = FinderScheduler(state, Budget(28200))
    scheduler.format_grammar = "regex"  # the worst case: six generator slots per cycle
    first = scheduler.choose_work(active=0, capacity=6)
    assert len(first) == 6 and all(t["worker_type"] != "seed-generator" for t in first)
    assert {t["worker_type"] for t in first} <= {"source-hypothesis", "coverage-reach", "diff-triage"}


def test_reaching_probes_for_several_changed_areas_run_at_once(tmp_path):
    controller = SupervisedFinderController.__new__(SupervisedFinderController)
    controller.state = SimpleNamespace(areas=[{"id": f"a{i}", "files": [f"f{i}.c"]} for i in range(3)])
    controller.ctx = SimpleNamespace(diffs=[])
    controller._safe = lambda _n, fn, *a, default=None, **k: fn(*a, **k)
    calls = []

    def probe(area, lines=None):
        calls.append(area["id"])
        time.sleep(0.5)
        return []

    controller.coverage = SimpleNamespace(reaching_inputs=probe)
    tasks = [{"worker_type": "delta-attack", "area_id": f"a{i}"} for i in range(3)]
    started = time.monotonic()
    controller._prefetch_reaching_inputs(tasks)
    assert sorted(calls) == ["a0", "a1", "a2"]
    assert time.monotonic() - started < 1.2  # in parallel, not 1.5 s in sequence


def _large_data_diff(tmp_path):
    """A diff like atlanta-file-delta-01's: one code change, many data and doc files."""
    sections = ["diff --git a/src/apprentice.c b/src/apprentice.c\n--- a/src/apprentice.c\n"
                "+++ b/src/apprentice.c\n@@ -10,2 +10,3 @@ apprentice_sort(void)\n ctx\n+\tabort();\n ctx\n"]
    for index in range(20):
        name = f"magic/Magdir/fmt{index}"
        sections.append(f"diff --git a/{name} b/{name}\n--- a/{name}\n+++ b/{name}\n"
                        f"@@ -1,1 +1,2 @@\n 0 string x\n+0 string y{index}\n")
    sections.append("diff --git a/doc/magic.man b/doc/magic.man\n--- a/doc/magic.man\n"
                    "+++ b/doc/magic.man\n@@ -1,1 +1,2 @@ the file.\n .Dd\n+.Dd March\n")
    diff = tmp_path / "ref.diff"
    diff.write_text("".join(sections))
    return diff


def test_a_large_data_diff_still_plans_unchanged_source_files(tmp_path):
    from crs.src.area_planner import plan_areas
    source = tmp_path / "file"
    (source / "src").mkdir(parents=True)
    (source / "src" / "apprentice.c").write_text("int parse_magic(char *buf, size_t len) { return len; }\n")
    (source / "src" / "funcs.c").write_text(
        "int check_regex(char *pat, size_t len) { memcpy(pat, pat + 1, len); return parse(pat); }\n")
    areas = plan_areas("magic_fuzzer_loaddb", source, [_large_data_diff(tmp_path)])
    files = [path for area in areas for path in area["files"]]
    assert "src/funcs.c" in files
    assert not any(path.startswith("doc/") for path in files)
    assert sum(path.startswith("magic/Magdir/") for path in files) == 20


def test_data_file_changes_get_one_focused_visit_each(tmp_path):
    def area(index, path):
        return {"id": f"a{index}", "kind": "delta-function", "harness": "h", "files": [path],
                "functions": [], "priority": 120.0, "signals": [], "status": "open"}
    state = DiscoveryState(tmp_path / "state", "h")
    state.areas = [area(index, f"magic/Magdir/fmt{index}") for index in range(6)]
    scheduler = FinderScheduler(state, Budget(28200))
    first = scheduler.choose_work(active=0, capacity=6)
    assert [t["worker_type"] for t in first] == ["delta-attack"] * 6
    scheduler.observe_results([{"task_id": t["id"], "status": "completed", "worker_type": "delta-attack",
                                "area_id": t["area_id"], "evidence": []} for t in first])
    assert all(t["worker_type"] != "delta-attack" for t in scheduler.choose_work(active=0, capacity=6))


def test_a_diff_that_only_deletes_a_check_still_makes_a_delta_area(tmp_path):
    from crs.src.area_planner import diff_areas
    diff = tmp_path / "ref.diff"
    diff.write_text("diff --git a/src/av_parsers.c b/src/av_parsers.c\n--- a/src/av_parsers.c\n"
                    "+++ b/src/av_parsers.c\n@@ -4520,6 +4520,2 @@ u32 gf_mp3_bit_rate(u32 hdr)\n"
                    " \t}\n-\tif (bitRateIndex>14) {\n-\t\treturn 0;\n-\t}\n \treturn rate;\n")
    areas = diff_areas([diff], "fuzz_probe_analyze")
    assert [a["files"] for a in areas] == [["src/av_parsers.c"]]
    assert "memory-sink" in areas[0]["signals"]


def test_the_harness_name_finds_its_dissector_past_the_scan_limit(tmp_path, monkeypatch):
    from crs.src.area_planner import harness_tokens, source_areas
    monkeypatch.setenv("CRS_AREA_SCAN_MAX_FILES", "100")
    dissectors = tmp_path / "ws" / "epan" / "dissectors"
    dissectors.mkdir(parents=True)
    for index in range(150):
        (dissectors / f"packet-a{index:03d}.c").write_text("int parse(char *b, size_t len) { memcpy(b, b, len); }\n")
    (dissectors / "packet-telnet.c").write_text("static int dissect_telnet(tvbuff_t *tvb) { return 0; }\n")
    assert harness_tokens("handler_telnet") == {"telnet"}
    areas = source_areas(tmp_path / "ws", "handler_telnet", 5)
    assert areas[0]["files"] == ["epan/dissectors/packet-telnet.c"]
    assert "harness-name" in areas[0]["signals"]


def test_a_huge_diff_keeps_every_changed_file_and_visits_each_once(tmp_path):
    from crs.src.area_planner import plan_areas
    sections = []
    for index in range(40):
        name = f"src/http/mod{index:02d}.c"
        sections.append(f"diff --git a/{name} b/{name}\n--- a/{name}\n+++ b/{name}\n"
                        f"@@ -1,1 +1,2 @@ int f{index}(void)\n ctx\n+\tx += len{index};\n")
    sections.append("diff --git a/src/mail/pop3.c b/src/mail/pop3.c\n--- a/src/mail/pop3.c\n"
                    "+++ b/src/mail/pop3.c\n@@ -1,1 +1,2 @@ int user(void)\n ctx\n+\tx += len;\n")
    diff = tmp_path / "ref.diff"
    diff.write_text("".join(sections))
    areas = plan_areas("mail_request_harness", None, [diff])
    changed = [a for a in areas if a["kind"].startswith("delta")]
    assert len(changed) == 41
    assert changed[0]["files"] == ["src/mail/pop3.c"], "the harness's own subsystem leads"

    state = DiscoveryState(tmp_path / "state", "mail_request_harness")
    state.areas = areas
    scheduler = FinderScheduler(state, Budget(28200))
    seen = []
    for _ in range(8):
        tasks = scheduler.choose_work(active=0, capacity=6)
        if not tasks or tasks[0]["worker_type"] != "delta-attack":
            break
        seen += [t["area_id"] for t in tasks]
        scheduler.observe_results([{"task_id": t["id"], "status": "completed", "worker_type": "delta-attack",
                                    "area_id": t["area_id"], "evidence": []} for t in tasks])
    assert len(seen) == len(set(seen)) == 41, "one focused visit per changed file"


def _reached_source_area(area_id, path):
    # A changed production area is reached by construction (its reaching inputs
    # execute the change), so escalation needs no separate reach record.
    return {"id": area_id, "kind": "delta-function", "harness": "h", "files": [path],
            "functions": [], "priority": 120.0, "signals": ["delta"], "status": "open"}


def _strong_scheduler(tmp_path, monkeypatch, area):
    monkeypatch.setenv("CRS_MODEL_ESCALATION", "claude-sonnet-4-6")
    monkeypatch.setenv("CRS_ESCALATION_AFTER", "2")
    monkeypatch.setenv("CRS_ESCALATION_MAX_SESSIONS", "4")
    state = DiscoveryState(tmp_path / "state", "h")
    state.areas = [area]
    return FinderScheduler(state, Budget(28200))


def _miss(area_id):
    return {"task_id": "x", "status": "completed", "worker_type": "delta-attack",
            "area_id": area_id, "model_tier": "escalation", "progress_outcomes": [],
            "evidence": [], "task_packet": {"worker_type": "delta-attack", "area_id": area_id}}


def test_reached_code_escalates_to_the_strong_model_after_two_misses(tmp_path, monkeypatch):
    area = _reached_source_area("a1", "src/pcre2_compile.c")
    sched = _strong_scheduler(tmp_path, monkeypatch, area)
    sched.observe_results([_miss("a1")])
    assert not sched._strong_queue, "one miss is not enough"
    sched.observe_results([_miss("a1")])
    tasks = sched.choose_work(active=0, capacity=3)
    strong = [t for t in tasks if t.get("model_tier") == "strong"]
    assert len(strong) == 1 and strong[0]["area_id"] == "a1"


def test_a_crashed_area_is_never_escalated(tmp_path, monkeypatch):
    area = _reached_source_area("a1", "src/kex.c")
    sched = _strong_scheduler(tmp_path, monkeypatch, area)
    sched.crashed_areas.add("a1")
    sched.observe_results([_miss("a1"), _miss("a1"), _miss("a1")])
    assert not sched._strong_queue


def test_escalation_is_capped_per_trial(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_ESCALATION_MAX_SESSIONS", "1")
    area = _reached_source_area("a1", "src/a.c")
    state = DiscoveryState(tmp_path / "state", "h")
    area2 = _reached_source_area("a2", "src/b.c")
    state.areas = [area, area2]
    monkeypatch.setenv("CRS_MODEL_ESCALATION", "claude-sonnet-4-6")
    monkeypatch.setenv("CRS_ESCALATION_AFTER", "1")
    sched = FinderScheduler(state, Budget(28200))
    sched.observe_results([_miss("a1"), _miss("a2")])
    assert len(sched._strong_queue) == 1


def test_strong_tier_routes_to_the_escalation_model(monkeypatch):
    from crs.src.model_router import ModelRouter
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "deepseek/deepseek-v4.1-flash")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "deepseek/deepseek-v4.1-flash")
    monkeypatch.setenv("CRS_MODEL_ESCALATION", "claude-sonnet-4-6")
    router = ModelRouter(probe=lambda *a, **k: None)
    router.health = {}
    chain = router._ordered_candidates("coverage-reach", {"model_tier": "strong"})
    assert chain[0] == "claude-sonnet-4-6"
    assert router._ordered_candidates("coverage-reach", {})[0] == "deepseek/deepseek-v4.1-flash"


def test_without_an_escalation_model_nothing_escalates(tmp_path, monkeypatch):
    monkeypatch.delenv("CRS_MODEL_ESCALATION", raising=False)
    area = _reached_source_area("a1", "src/a.c")
    sched = _strong_scheduler(tmp_path, monkeypatch, area)
    monkeypatch.delenv("CRS_MODEL_ESCALATION", raising=False)
    sched.strong_model = ""
    sched.observe_results([_miss("a1"), _miss("a1"), _miss("a1")])
    assert not sched._strong_queue


def _model_env(text):
    import re
    return {k: v.strip() for k, v in re.findall(r"^\s*(CRS_MODEL_[A-Z_]+):\s*([^\s#]+)", text, re.M)}


def _litellm_priced_models(path):
    import yaml
    config = yaml.safe_load(open(path))
    priced = {}
    for item in config["model_list"]:
        mi = item.get("model_info", {}) or {}
        priced[item["model_name"]] = {
            "route": item["litellm_params"].get("model", ""),
            "in": mi.get("input_cost_per_token", 0) or 0,
            "out": mi.get("output_cost_per_token", 0) or 0,
        }
    return priced


def test_every_routable_model_is_served_and_priced_by_litellm():
    # Budget is enforced by LiteLLM via /key/info spend, computed from the prices
    # in litellm-config.yaml. A model the CRS can route to but that LiteLLM does
    # not price would read $0 spend and silently bypass the $50 wall.
    from pathlib import Path
    repo = Path(__file__).resolve().parents[4]
    priced = _litellm_priced_models(repo / "configs" / "litellm-config.yaml")
    model_value_keys = ("GENERATOR", "GENERATOR_FIX", "REASONING", "OFFENSIVE",
                        "FALLBACK", "ROTATION", "CHEAP", "ESCALATION")
    for cfg in ("configs/finder-claude-code.yaml",
                "crs/crs-finder-claude-code/oss-crs/crs.yaml"):
        env = _model_env((repo / cfg).read_text())
        referenced = {v for k, v in env.items()
                      if k.replace("CRS_MODEL_", "") in model_value_keys}
        assert referenced, f"{cfg}: no CRS_MODEL_* lane models found"
        for model in referenced:
            assert model in priced, f"{cfg}: {model} is routed but not served/priced in LiteLLM"
            assert priced[model]["in"] > 0 and priced[model]["out"] > 0, \
                f"{model} has no LiteLLM price: its spend would read $0"


def test_no_claude_route_uses_the_tool_breaking_openai_endpoint():
    # The openai/ chat-completions route mangles Claude Code tool histories
    # (the DeepSeek-via-openai 400 issue); every claude route must be anthropic/.
    from pathlib import Path
    repo = Path(__file__).resolve().parents[4]
    priced = _litellm_priced_models(repo / "configs" / "litellm-config.yaml")
    for name, info in priced.items():
        if "claude" in name.lower() or "claude" in info["route"].lower():
            assert info["route"].startswith("anthropic/"), \
                f"{name} routes via {info['route']}; Claude must use anthropic/"


# ---- Failure scenarios beyond the gathered logs: malformed/edge-case diffs ----

_RENAME_ONLY = ("diff --git a/src/old.c b/src/new.c\nsimilarity index 98%\n"
                "rename from src/old.c\nrename to src/new.c\n")
_BINARY = ("diff --git a/img.png b/img.png\nindex abc..def 100644\n"
           "GIT binary patch\nliteral 8\nzcmZQ)\n")
_NEW_FILE = ("diff --git a/src/brand.c b/src/brand.c\nnew file mode 100644\n"
             "index 0000000..abc\n--- /dev/null\n+++ b/src/brand.c\n"
             "@@ -0,0 +1,2 @@\n+int f(int n){ char b[8]; memcpy(b,&n,n); return 0; }\n+\n")
_DELETE = ("diff --git a/src/gone.c b/src/gone.c\ndeleted file mode 100644\n"
           "index abc..0000000\n--- a/src/gone.c\n+++ /dev/null\n"
           "@@ -1,2 +0,0 @@\n-int g(void){ return 1; }\n-\n")
_MODE = "diff --git a/build.sh b/build.sh\nold mode 100644\nnew mode 100755\n"


def _write(tmp_path, *chunks):
    diff = tmp_path / "ref.diff"
    diff.write_text("".join(chunks))
    return diff


def test_edge_case_diffs_never_crash_the_delta_planner(tmp_path):
    from crs.src.area_planner import diff_areas
    from crs.src.delta import changed_lines, hunks_for
    for name, chunk in [("rename", _RENAME_ONLY), ("binary", _BINARY),
                        ("new", _NEW_FILE), ("delete", _DELETE), ("mode", _MODE)]:
        diff = _write(tmp_path, chunk)
        areas = diff_areas([diff], "h")              # must not raise
        files = [a["files"][0] for a in areas]
        changed_lines([diff], files)                 # must not raise
        hunks_for([diff], files)                     # must not raise
        if name == "new":
            assert files == ["src/brand.c"], "a new source file is a delta area"
        if name in ("rename", "binary", "delete", "mode"):
            assert not areas, f"{name}: nothing attackable, so no delta area"


def test_a_devnull_side_never_becomes_an_area(tmp_path):
    # The removed side of a deletion is under +++ /dev/null; it must not plan an area.
    from crs.src.area_planner import diff_areas
    assert not any(a["files"] == ["/dev/null"] for a in diff_areas([_write(tmp_path, _DELETE)], "h"))


def test_a_real_code_change_survives_a_noisy_mixed_diff(tmp_path):
    from crs.src.area_planner import diff_areas
    real = ("diff --git a/src/parse.c b/src/parse.c\n--- a/src/parse.c\n+++ b/src/parse.c\n"
            "@@ -10,3 +10,4 @@ int parse(char *b, size_t n)\n ctx\n"
            "+\tmemcpy(dst, b, n);\n ctx\n")
    diff = _write(tmp_path, _RENAME_ONLY, _BINARY, real, _DELETE, _MODE)
    files = [a["files"][0] for a in diff_areas([diff], "h")]
    assert "src/parse.c" in files, "the genuine code change must still be planned amid noise"


def test_a_strong_attempt_that_misses_or_refuses_is_never_re_escalated(tmp_path, monkeypatch):
    # A Claude escalation session that still does not crash (or refuses) must not
    # queue another Claude session on the same area: bounded cost, no loop.
    area = _reached_source_area("a1", "src/x.c")
    sched = _strong_scheduler(tmp_path, monkeypatch, area)
    sched.observe_results([_miss("a1"), _miss("a1")])          # two default misses -> queued
    assert len(sched._strong_queue) == 1
    strong = sched.choose_work(active=0, capacity=3)[0]
    assert strong["model_tier"] == "strong"
    # The Claude session comes back a miss (or refusal): same area, strong tier.
    strong_miss = {"task_id": strong["id"], "status": "completed", "worker_type": "delta-attack",
                   "area_id": "a1", "model_tier": "strong", "refusal": True,
                   "progress_outcomes": [], "evidence": [],
                   "task_packet": {"worker_type": "delta-attack", "area_id": "a1"}}
    sched.observe_results([strong_miss, _miss("a1"), _miss("a1")])
    assert not sched._strong_queue, "a strong-tier result never re-escalates its own area"


def test_thread_exhaustion_at_launch_keeps_completed_results(tmp_path, monkeypatch):
    # libssh2 long run: "can't start new thread" with a 45k-seed backlog. A
    # submit() failure must not discard a crash that another worker just finished.
    from crs.src.claude_node import ClaudeResult
    from crs.src.cost_ledger import CostLedger
    from crs.src.worker_runner import WorkerRunner

    def runner(_prompt, **kwargs):
        return ClaudeResult(text="done", total_cost_usd=0.01, num_turns=1, usage={})

    ctx = SimpleNamespace(source_dir=tmp_path, agent_work_dir=tmp_path,
                          ledger=SimpleNamespace(append=lambda _r: None))
    worker = WorkerRunner(ctx, "role", runner=runner,
                          cost_ledger=CostLedger(tmp_path / "u", ceiling=50.0))
    try:
        worker.launch_or_poll([{"id": "w1", "worker_type": "coverage-reach", "area_id": "a",
                                "budget_seconds": 60, "output_paths": {}}])
        for _ in range(200):
            if worker.futures["w1"].done():
                break
            time.sleep(0.01)
        # Now the pool refuses new threads while a finished future awaits collection.
        monkeypatch.setattr(worker.pool, "submit",
                            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("can't start new thread")))
        completed = worker.launch_or_poll([{"id": "w2", "worker_type": "coverage-reach",
                                            "area_id": "b", "budget_seconds": 60, "output_paths": {}}])
        assert [r["task_id"] for r in completed] == ["w1"], "the finished worker's result survives"
        assert "w2" not in worker.futures, "the unlaunched task is left for a later tick"
    finally:
        worker.close()


def test_escalation_model_is_canaried_and_selected_when_healthy(monkeypatch):
    # Without a canary, _healthy() marks the un-probed escalation model unhealthy
    # once canaries have run, so strong-tier routing would silently drop to the
    # default model and Claude would never run. The canary must cover it.
    from crs.src.claude_node import ClaudeResult
    from crs.src.model_router import ModelRouter
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "deepseek/deepseek-v4.1-flash")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "deepseek/deepseek-v4.1-flash")
    monkeypatch.setenv("CRS_MODEL_CHEAP", "deepseek/deepseek-v4.1-flash")
    monkeypatch.setenv("CRS_MODEL_ESCALATION", "claude-sonnet-4-6")
    probed = []

    def probe(model, _prompt, _phase):
        probed.append(model)
        return ClaudeResult(text="CANARY_OK", total_cost_usd=0.001, num_turns=2,
                            usage={"cache_read_input_tokens": 10})

    router = ModelRouter(probe=probe)
    router.run_canaries()
    router.canaries_ran = True
    assert "claude-sonnet-4-6" in probed, "the escalation model must be canaried"
    assert router.choose_model("delta-attack", {"model_tier": "strong"}) == "claude-sonnet-4-6"


def test_an_unhealthy_escalation_model_falls_back_to_the_default(monkeypatch):
    from crs.src.claude_node import ClaudeResult
    from crs.src.model_router import ModelRouter
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "deepseek/deepseek-v4.1-flash")
    monkeypatch.setenv("CRS_MODEL_FALLBACK", "deepseek/deepseek-v4.1-flash")
    monkeypatch.setenv("CRS_MODEL_ESCALATION", "claude-sonnet-4-6")

    def probe(model, _prompt, _phase):
        if "claude" in model:
            return ClaudeResult(text="", is_error=True, stderr="529 overloaded")
        return ClaudeResult(text="CANARY_OK", total_cost_usd=0.001, num_turns=2,
                            usage={"cache_read_input_tokens": 10})

    router = ModelRouter(probe=probe)
    router.run_canaries()
    router.canaries_ran = True
    # Claude is down -> strong-tier routing degrades to the healthy default, no stall.
    assert router.choose_model("delta-attack", {"model_tier": "strong"}) == "deepseek/deepseek-v4.1-flash"


def test_claude_escalation_spend_is_token_priced_not_cc_reported(monkeypatch):
    # The per-model cap (claude:0.4) and pacing must use the LiteLLM token mapping
    # for Claude, not Claude Code's self-reported dollar figure.
    from crs.src.model_router import ModelRouter
    monkeypatch.setenv("CRS_MODEL_ESCALATION", "claude-sonnet-4-6")
    router = ModelRouter(probe=lambda *a, **k: None)
    usage = {"input_tokens": 1_000_000, "output_tokens": 1_000_000,
             "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}
    # 1M in @ $3/M + 1M out @ $15/M = $18 from the LiteLLM mapping.
    assert abs(router.estimated_cost("claude-sonnet-4-6", usage) - 18.0) < 1e-6
    assert router.estimated_cost("deepseek/deepseek-v4.1-flash", usage) >= 0.0


def test_strong_tier_gets_a_full_share_and_never_downgrades_to_cheap(tmp_path, monkeypatch):
    # Escalation must buy a real Claude session, not the unmeasured-arm floor, and
    # a strong task too small to afford Claude skips rather than silently running
    # the cheap model that already missed this code.
    from crs.src.allocator import EfficiencyAllocator
    from crs.src.cost_ledger import CostLedger
    from crs.src.limits import Budget
    monkeypatch.setenv("CRS_COST_MARGIN_USD", "0")
    alloc = EfficiencyAllocator(CostLedger(tmp_path / "u", ceiling=50.0), Budget(28200), max_workers=6)
    # Unmeasured strong tier -> full share (1.0), not the 0.5 floor.
    assert alloc.relative_weight("delta-attack", "strong") == 1.0

    from crs.src.claude_node import ClaudeResult
    from crs.src.worker_runner import WorkerRunner
    used = {}

    def runner(_prompt, **kwargs):
        used["model"] = kwargs.get("model")
        used["max_budget_usd"] = kwargs.get("max_budget_usd")
        return ClaudeResult(text="done", total_cost_usd=0.01, num_turns=1, usage={})

    class Router:
        cheap_model = "deepseek/deepseek-v4.1-flash"
        escalation_model = "claude-sonnet-4-6"
        def choose_model(self, _t, _p=None): return "claude-sonnet-4-6"
        def is_refusal(self, _r): return False
        def is_give_up(self, _r): return False
        def record_result(self, *a, **k): pass
        def estimated_cost(self, *a, **k): return 0.0
        def can_start(self): return True

    ctx = SimpleNamespace(source_dir=tmp_path, agent_work_dir=tmp_path,
                          ledger=SimpleNamespace(append=lambda _r: None))
    # A tiny fair-share allocation is floored up to CRS_ESCALATION_MIN_USD (the key
    # and claude cap leave plenty of headroom here), so Claude gets a real session.
    monkeypatch.setenv("CRS_ESCALATION_MIN_USD", "3.0")
    monkeypatch.setattr(alloc, "allocation", lambda *a, **k: 0.05)
    monkeypatch.setattr(alloc, "min_useful_usd", lambda: 0.3)
    worker = WorkerRunner(ctx, "role", runner=runner, router=Router(), allocator=alloc)
    try:
        worker.launch_or_poll([{"id": "s1", "worker_type": "delta-attack", "area_id": "a",
                                "model_tier": "strong", "budget_seconds": 1200, "output_paths": {}}])
        for _ in range(200):
            if worker.futures.get("s1") and worker.futures["s1"].done():
                break
            time.sleep(0.01)
        worker.launch_or_poll([])
    finally:
        worker.close()
    assert used.get("model") == "claude-sonnet-4-6", "escalation runs on the strong model"
    # session_cap of a $3 floor is well above the cap of the raw $0.05 fair share.
    assert (used.get("max_budget_usd") or 0) >= alloc.session_cap(3.0, "claude-sonnet-4-6") - 1e-6


def test_a_strong_task_skips_when_even_the_floor_exceeds_headroom(tmp_path, monkeypatch):
    # If the key / claude cap cannot afford a useful strong session, skip it (the
    # fuzzer / a later tick still cover the area) rather than run a stunted one.
    from crs.src.allocator import EfficiencyAllocator
    from crs.src.cost_ledger import CostLedger
    from crs.src.claude_node import ClaudeResult
    from crs.src.limits import Budget
    from crs.src.worker_runner import WorkerRunner
    monkeypatch.setenv("CRS_COST_MARGIN_USD", "0")
    monkeypatch.setenv("CRS_ESCALATION_MIN_USD", "3.0")
    alloc = EfficiencyAllocator(CostLedger(tmp_path / "u", ceiling=50.0), Budget(28200), max_workers=6)
    monkeypatch.setattr(alloc, "allocation", lambda *a, **k: 0.05)
    monkeypatch.setattr(alloc, "money_left", lambda: 0.1)       # key nearly spent
    monkeypatch.setattr(alloc, "model_cap_remaining", lambda m: 0.1)
    monkeypatch.setattr(alloc, "min_useful_usd", lambda: 0.3)
    used = {}
    def runner(_p, **k): used["model"] = k.get("model"); return ClaudeResult(text="x", total_cost_usd=0.01, num_turns=1, usage={})
    class Router:
        cheap_model = "deepseek/deepseek-v4.1-flash"; escalation_model = "claude-sonnet-4-6"
        def choose_model(self, _t, _p=None): return "claude-sonnet-4-6"
        def is_refusal(self, _r): return False
        def is_give_up(self, _r): return False
        def record_result(self, *a, **k): pass
        def estimated_cost(self, *a, **k): return 0.0
        def can_start(self): return True
    ctx = SimpleNamespace(source_dir=tmp_path, agent_work_dir=tmp_path, ledger=SimpleNamespace(append=lambda _r: None))
    worker = WorkerRunner(ctx, "role", runner=runner, router=Router(), allocator=alloc)
    try:
        worker.launch_or_poll([{"id": "s1", "worker_type": "delta-attack", "area_id": "a",
                                "model_tier": "strong", "budget_seconds": 1200, "output_paths": {}}])
        for _ in range(200):
            if worker.futures.get("s1") and worker.futures["s1"].done(): break
            time.sleep(0.01)
        worker.launch_or_poll([])
    finally:
        worker.close()
    assert used.get("model") != "deepseek/deepseek-v4.1-flash", "never silently downgrades to the cheap model"


def test_full_mode_code_area_escalates_without_a_coverage_reach_record(tmp_path, monkeypatch):
    # sqlite3 cpv_1 (test/shell.c enlargeAndAppend) was attacked twice then
    # deprioritized without a reach-record, so escalation skipped it. A code area
    # the Finder repeatedly attacks must now qualify.
    monkeypatch.setenv("CRS_MODEL_ESCALATION", "claude-sonnet-4-6")
    monkeypatch.setenv("CRS_ESCALATION_AFTER", "2")
    monkeypatch.setenv("CRS_ESCALATION_MAX_SESSIONS", "4")
    state = DiscoveryState(tmp_path / "state", "customfuzz3")
    state.areas = [{"id": "shell", "kind": "source-file", "harness": "customfuzz3",
                    "files": ["sqlite3/test/shell.c"], "functions": [], "priority": 50.0,
                    "signals": [], "status": "deprioritized"}]
    state.reach_records = []  # no coverage reach-record, as in the real run
    sched = FinderScheduler(state, Budget(28200))
    miss = {"task_id": "x", "status": "completed", "worker_type": "coverage-reach",
            "area_id": "shell", "model_tier": "escalation", "progress_outcomes": [],
            "evidence": [], "task_packet": {"worker_type": "coverage-reach", "area_id": "shell"}}
    sched.observe_results([dict(miss), dict(miss)])
    strong = [t for t in sched.choose_work(active=0, capacity=3) if t.get("model_tier") == "strong"]
    assert len(strong) == 1 and strong[0]["area_id"] == "shell"


def test_a_non_code_area_still_does_not_escalate(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_MODEL_ESCALATION", "claude-sonnet-4-6")
    monkeypatch.setenv("CRS_ESCALATION_AFTER", "2")
    state = DiscoveryState(tmp_path / "state", "h")
    state.areas = [{"id": "data", "kind": "source-file", "harness": "h",
                    "files": ["corpus/seed.bin"], "functions": [], "priority": 50.0,
                    "signals": [], "status": "open"}]
    sched = FinderScheduler(state, Budget(28200))
    miss = {"task_id": "x", "status": "completed", "worker_type": "coverage-reach",
            "area_id": "data", "model_tier": "escalation", "progress_outcomes": [],
            "evidence": [], "task_packet": {"worker_type": "coverage-reach", "area_id": "data"}}
    sched.observe_results([dict(miss), dict(miss), dict(miss)])
    assert not sched._strong_queue, "a non-code (data) area never escalates"


def test_a_coverage_saturated_code_area_is_escalated(tmp_path, monkeypatch):
    # sqlite3 cpv_1: test/shell.c was deprioritized by coverage saturation (not a
    # crash), so streaming misses stopped and it never escalated. A deprioritized,
    # visited code area must be picked up proactively.
    monkeypatch.setenv("CRS_MODEL_ESCALATION", "claude-sonnet-4-6")
    monkeypatch.setenv("CRS_ESCALATION_MAX_SESSIONS", "4")
    state = DiscoveryState(tmp_path / "state", "customfuzz3")
    state.areas = [
        {"id": "shell", "kind": "source-file", "harness": "customfuzz3",
         "files": ["sqlite3/test/shell.c"], "functions": ["enlargeAndAppend"],
         "priority": 70.0, "signals": [], "status": "deprioritized", "visits": 2},
        {"id": "data", "kind": "source-file", "harness": "customfuzz3",
         "files": ["corpus/x.bin"], "functions": [], "priority": 90.0, "signals": [],
         "status": "deprioritized", "visits": 3},  # non-code, must be skipped
    ]
    sched = FinderScheduler(state, Budget(28200))
    strong = [t for t in sched.choose_work(active=0, capacity=3) if t.get("model_tier") == "strong"]
    assert [t["area_id"] for t in strong] == ["shell"], "the saturated code area escalates, data does not"


def test_a_crashed_saturated_area_is_not_escalated(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_MODEL_ESCALATION", "claude-sonnet-4-6")
    state = DiscoveryState(tmp_path / "state", "h")
    state.areas = [{"id": "a", "kind": "source-file", "harness": "h", "files": ["src/a.c"],
                    "functions": [], "priority": 70.0, "signals": [], "status": "deprioritized",
                    "visits": 2}]
    sched = FinderScheduler(state, Budget(28200))
    sched.crashed_areas.add("a")
    strong = [t for t in sched.choose_work(active=0, capacity=3) if t.get("model_tier") == "strong"]
    assert not strong, "a saturated area that already crashed is never escalated"


def test_canary_only_runs_no_escalation_but_keeps_the_model_configured(tmp_path, monkeypatch):
    # Reserve paid Claude credits for the finals: canary-only verifies the model is
    # callable (run_canaries still probes it) but never runs an escalation session.
    monkeypatch.setenv("CRS_MODEL_ESCALATION", "claude-sonnet-4-6")
    monkeypatch.setenv("CRS_ESCALATION_AFTER", "2")
    monkeypatch.setenv("CRS_ESCALATION_CANARY_ONLY", "true")
    state = DiscoveryState(tmp_path / "state", "customfuzz3")
    state.areas = [
        {"id": "a", "kind": "delta-function", "harness": "customfuzz3", "files": ["src/a.c"],
         "functions": [], "priority": 120.0, "signals": ["delta"], "status": "open"},
        {"id": "sat", "kind": "source-file", "harness": "customfuzz3", "files": ["test/shell.c"],
         "functions": ["enlargeAndAppend"], "priority": 70.0, "signals": [],
         "status": "deprioritized", "visits": 2},
    ]
    sched = FinderScheduler(state, Budget(28200))
    assert sched.strong_model == "claude-sonnet-4-6", "the model stays configured (so it is canaried)"
    miss = {"task_id": "x", "status": "completed", "worker_type": "delta-attack", "area_id": "a",
            "model_tier": "escalation", "progress_outcomes": [], "evidence": [],
            "task_packet": {"worker_type": "delta-attack", "area_id": "a"}}
    sched.observe_results([dict(miss), dict(miss), dict(miss)])
    tasks = sched.choose_work(active=0, capacity=3)
    assert not any(t.get("model_tier") == "strong" for t in tasks), "no escalation session runs"
    assert not sched._strong_queue, "neither streaming nor saturated escalation queues anything"


def test_canary_set_still_includes_the_escalation_model_under_canary_only(monkeypatch):
    from crs.src.claude_node import ClaudeResult
    from crs.src.model_router import ModelRouter
    monkeypatch.setenv("CRS_MODEL_OFFENSIVE", "deepseek/deepseek-v4.1-flash")
    monkeypatch.setenv("CRS_MODEL_ESCALATION", "claude-sonnet-4-6")
    probed = []
    def probe(m, _p, _l): probed.append(m); return ClaudeResult(text="CANARY_OK", total_cost_usd=0.001, num_turns=2, usage={})
    ModelRouter(probe=probe).run_canaries()
    assert "claude-sonnet-4-6" in probed, "canary-only still verifies Claude is callable"


def test_harness_reachable_code_gets_an_area_even_without_a_sink(tmp_path):
    # A-23: a function deep on a reachable path (wireshark dissect_telnet,
    # systemd condition.c) must get an area from the call graph even if it scored
    # no sink and is not a direct harness callee.
    from crs.src.call_graph import CallGraph
    state = DiscoveryState(tmp_path / "state", "handler_telnet")
    state.areas = [{"id": "h", "kind": "harness", "harness": "handler_telnet",
                    "files": [], "functions": ["handler_telnet"], "priority": 100.0,
                    "signals": [], "status": "open"}]
    graph = CallGraph()
    graph.definitions = {
        "handler_telnet": ("fuzz/harness.c", 1, 5),
        "dissect_frame": ("epan/dissectors/packet-frame.c", 10, 40),
        "dissect_telnet": ("epan/dissectors/packet-telnet.c", 10, 90),  # the CPV site, depth 2
        "unrelated": ("epan/dissectors/packet-aim.c", 1, 9),  # not reachable
    }
    graph.edges = {"handler_telnet": {"dissect_frame"}, "dissect_frame": {"dissect_telnet"}}
    graph.reachable_depths(["handler_telnet"])
    added = state.add_reachable_areas(graph)
    files = {f for a in state.areas for f in a["files"]}
    assert "epan/dissectors/packet-telnet.c" in files, "the reachable CPV site gets an area"
    assert "epan/dissectors/packet-aim.c" not in files, "an unreachable file does not"
    assert added >= 1


def test_reachable_areas_skip_tests_and_toolchain_and_bound_count(tmp_path):
    from crs.src.call_graph import CallGraph
    state = DiscoveryState(tmp_path / "state", "h")
    state.areas = []
    graph = CallGraph()
    defs = {"root": ("src/main.c", 1, 5)}
    edges = {"root": set()}
    for i in range(40):
        fn = f"f{i}"; defs[fn] = (f"src/mod{i}.c", 1, 9); edges["root"].add(fn)
    defs["t"] = ("test/shelltest.c", 1, 9); edges["root"].add("t")        # test -> skipped
    defs["g"] = ("aflplusplus/x.c", 1, 9); edges["root"].add("g")          # toolchain -> skipped
    graph.definitions = defs; graph.edges = edges
    graph.reachable_depths(["root"])
    added = state.add_reachable_areas(graph, max_new=20)
    files = {f for a in state.areas for f in a["files"]}
    assert added <= 20, "the count is bounded"
    assert not any("test/" in f or "aflplusplus" in f for f in files)
