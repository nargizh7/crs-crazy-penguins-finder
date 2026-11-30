"""Tests for every verified gap from the 4-agent audit.

Each test targets one specific bug in the current code and should FAIL
before the fix is applied, then PASS after. Tests are grouped by the gap ID
from the architecture audit (KG = known gap, NG = new gap).
"""
from __future__ import annotations

import re
import time
from pathlib import Path

import pytest

from crs.src.recon import ReconManager, _GRAMMAR_PATTERNS
from crs.src.area_planner import _bounded_source_paths
from crs.src.promotion import classify
from crs.src.discovery_state import DiscoveryState
from crs.src.scheduler import FinderScheduler
from crs.src.limits import Budget
from crs.src.corpus_manager import validate_seed_format


# ---------------------------------------------------------------------------
# KG-1: Grammar detection checks basename(source_dir) instead of harness name
# ---------------------------------------------------------------------------

class TestKG1_GrammarDetection:
    """The grammar detector must use the harness name, not the source dir basename."""

    def test_detect_grammar_with_docker_source_dir(self, tmp_path):
        """When source_dir is /src (Docker layout), grammar should still be detected
        if the harness name contains a grammar keyword like 'pcre2_fuzzer'."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "pcre2_compile.c").write_text('#include "pcre2.h"\nvoid pcre2_compile() {}')
        recon = ReconManager(src, tmp_path / "state", "build-1",
                             codeql_db=tmp_path / "no-db", harness="pcre2_fuzzer")
        recon.detect_format([])
        assert recon.format_grammar == "regex", (
            f"Expected 'regex' for a pcre2 target, got '{recon.format_grammar}'. "
            "Grammar detection must use harness name, not source_dir basename."
        )

    def test_detect_grammar_harness_name_sql(self, tmp_path):
        """Harness named 'sqlite3_fuzzer' should detect 'sql' grammar."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "sqlite3.c").write_text("int sqlite3_open() { return 0; }")
        recon = ReconManager(src, tmp_path / "state", "build-1",
                             codeql_db=tmp_path / "no-db", harness="sqlite3_fuzzer")
        recon.detect_format([])
        assert recon.format_grammar == "sql", (
            f"Expected 'sql' for sqlite3 target, got '{recon.format_grammar}'."
        )

    def test_recon_manager_accepts_harness_parameter(self, tmp_path):
        """ReconManager must accept a 'harness' parameter."""
        src = tmp_path / "src"
        src.mkdir()
        try:
            ReconManager(src, tmp_path / "state", "build-1",
                         codeql_db=tmp_path / "no-db", harness="pcre2_fuzzer")
        except TypeError as e:
            pytest.fail(f"ReconManager must accept harness parameter: {e}")


# ---------------------------------------------------------------------------
# KG-2: AFL++ source pollution — no reachability filter
# ---------------------------------------------------------------------------

class TestKG2_SourcePollution:
    """Source scanning must exclude toolchain directories like aflplusplus/."""

    def test_bounded_source_paths_excludes_aflplusplus(self, tmp_path):
        """_bounded_source_paths should not yield files under aflplusplus/."""
        src = tmp_path / "src"
        (src / "pcre2").mkdir(parents=True)
        (src / "pcre2" / "compile.c").write_text("int main(){}")
        (src / "aflplusplus").mkdir(parents=True)
        (src / "aflplusplus" / "afl-cc.c").write_text("int main(){}")
        paths = list(_bounded_source_paths(src))
        afl_paths = [p for p in paths if "aflplusplus" in str(p)]
        assert len(afl_paths) == 0, (
            f"_bounded_source_paths yielded {len(afl_paths)} AFL++ files. "
            "Toolchain code must be excluded."
        )

    def test_recon_scan_excludes_aflplusplus(self, tmp_path):
        """ReconManager._scan_source should not produce findings from AFL++ code."""
        src = tmp_path / "src"
        (src / "pcre2").mkdir(parents=True)
        (src / "pcre2" / "parse.c").write_text("void parse() { malloc(8); }")
        (src / "aflplusplus").mkdir(parents=True)
        (src / "aflplusplus" / "afl-fuzz-init.c").write_text("void init() { malloc(16); free(0); }")
        recon = ReconManager(src, tmp_path / "state", "build-1", codeql_db=tmp_path / "no-db")
        findings = recon.run()
        afl_findings = [f for f in findings if "aflplusplus" in f.get("file", "")]
        assert len(afl_findings) == 0, (
            f"Recon produced {len(afl_findings)} findings from AFL++ code. "
            "Toolchain files must be excluded from source scanning."
        )


# ---------------------------------------------------------------------------
# KG-3: Area priority inflation — deprioritization only on crash
# ---------------------------------------------------------------------------

class TestKG3_AreaPriorityInflation:
    """Areas must be deprioritizable without requiring a crash."""

    def test_uncrashed_areas_reach_priority_cap(self, tmp_path):
        """After multiple submissions in OTHER areas, unrelated areas should not
        all inflate to the 200 cap."""
        state = DiscoveryState(tmp_path / "state", "harness", tmp_path)
        state.areas = [
            {"id": "target-area", "kind": "source-file", "harness": "harness",
             "files": ["target.c"], "functions": ["vuln"], "priority": 100.0,
             "signals": [], "status": "open"},
            {"id": "afl-area", "kind": "source-file", "harness": "harness",
             "files": ["aflplusplus/afl-cc.c"], "functions": [], "priority": 60.0,
             "signals": [], "status": "open"},
        ]
        # Simulate 15 crash submissions in target-area — afl-area should NOT reach 200
        for i in range(15):
            state.record_submission({
                "investigation_group": f"family-{i}",
                "semantic_cluster": {"source_area": "target.c", "top_function": "vuln"}
            })
        afl_area = next(a for a in state.areas if a["id"] == "afl-area")
        assert afl_area["priority"] < 200.0, (
            f"AFL area priority inflated to {afl_area['priority']}. "
            "Areas with no crashes should have bounded priority growth."
        )

    def test_area_can_be_closed_after_exhaustion(self, tmp_path):
        """There must be a mechanism to close/remove exhausted areas."""
        state = DiscoveryState(tmp_path / "state", "harness", tmp_path)
        state.areas = [
            {"id": "exhausted-area", "kind": "source-file", "harness": "harness",
             "files": ["dead.c"], "functions": [], "priority": 60.0,
             "signals": [], "status": "open"},
        ]
        # After exhaustion signal, area should be closeable
        if hasattr(state, "close_area"):
            state.close_area("exhausted-area")
            assert state.areas[0]["status"] == "closed"
        else:
            pytest.fail("DiscoveryState has no close_area method. "
                        "Areas cannot be permanently closed.")


# ---------------------------------------------------------------------------
# KG-4 + NG-3: Reach record infinite cycling / dead "exploited" state
# ---------------------------------------------------------------------------

class TestKG4_ReachRecordCycling:
    """Reach records must have a terminal state that is actually reachable."""

    def test_reach_records_can_be_set_to_exploited(self, tmp_path):
        """After a crash is submitted from an area, its reach records should
        transition to 'exploited'."""
        state = DiscoveryState(tmp_path / "state", "harness", tmp_path)
        state.areas = [
            {"id": "area-1", "kind": "source-file", "harness": "harness",
             "files": ["vuln.c"], "functions": ["vuln"], "priority": 100.0,
             "signals": [], "status": "open"},
        ]
        state.reach_records = [
            {"id": "reach-1", "area_id": "area-1", "target_id": "t1",
             "target_file": "vuln.c", "target_function": "vuln", "target_line": 42,
             "suspected_bug_class": "allocation-copy", "closest_input": "",
             "coverage_evidence": [], "debug_evidence": [], "unsatisfied_conditions": [],
             "controlled_fields": [], "input_transformations": [],
             "next_objective": "reach", "status": "open",
             "created_at": time.time(), "updated_at": time.time(),
             "blocking_hypotheses": [], "attempts": [], "outcomes": [],
             "progress_state": "unknown", "no_progress_count": 0},
        ]
        # Submit a crash from area-1
        state.record_submission({
            "investigation_group": "family-1",
            "semantic_cluster": {"source_area": "vuln.c", "top_function": "vuln"}
        })
        # The reach record should now be "exploited" (not still "open")
        record = state.reach_records[0]
        assert record["status"] == "exploited", (
            f"Reach record status is '{record['status']}' after crash submission. "
            "It should be 'exploited'. No code ever sets this status."
        )

    def test_exploited_status_set_somewhere_in_codebase(self):
        """Verify that at least one code path sets reach records to 'exploited'."""
        import crs.src.discovery_state as ds_module
        source = Path(ds_module.__file__).read_text()
        import crs.src.scheduler as sched_module
        source += Path(sched_module.__file__).read_text()
        assert '"exploited"' in source and '= "exploited"' in source, (
            "No code in discovery_state.py or scheduler.py ever sets "
            "a reach record's status to 'exploited'. This is dead schema state."
        )


# ---------------------------------------------------------------------------
# KG-5: UBSan rc=0 rejection
# ---------------------------------------------------------------------------

class TestKG5_UBSanRejection:
    """classify() must detect UBSan findings even when the process exits 0."""

    def test_ubsan_recoverable_with_rc0(self):
        """UBSan in recovery mode exits 0 but writes runtime error to stderr.
        classify() must detect this instead of returning 'rejected'."""
        status, bug_class, reason = classify(
            0, "path/to/file.c:42:15: runtime error: signed integer overflow: "
               "2147483647 + 1 cannot be represented in type 'int'"
        )
        assert status == "reproduced", (
            f"classify(rc=0, ubsan_log) returned '{status}'. "
            "Recoverable UBSan findings (rc=0) must be detected before the rc=0 rejection."
        )
        assert bug_class is not None and "ubsan" in bug_class.lower()

    def test_ubsan_abort_still_works(self):
        """Non-zero UBSan crashes must still be detected (regression check)."""
        status, bug_class, reason = classify(
            1, "path/to/file.c:42:15: runtime error: signed integer overflow"
        )
        assert status == "reproduced"
        assert "ubsan" in bug_class.lower()

    def test_clean_exit_still_rejected(self):
        """rc=0 with no UBSan output must still be rejected."""
        status, _, _ = classify(0, "program completed successfully")
        assert status == "rejected"


# ---------------------------------------------------------------------------
# NG-1: format_grammar missing from runtime metrics
# ---------------------------------------------------------------------------

class TestNG1_MetricsMissingGrammar:
    """write_runtime_metrics() must include format_grammar in its output."""

    def test_runtime_metrics_includes_format_grammar(self, tmp_path):
        """The metrics record must contain the format_grammar field."""
        # We can't easily instantiate SupervisedFinderController, so test
        # by checking the write_runtime_metrics source code
        import crs.src.supervised_workflow as sw
        source = Path(sw.__file__).read_text()
        # Find the write_runtime_metrics method and check it includes format_grammar
        metrics_match = re.search(r'def write_runtime_metrics.*?return record',
                                  source, re.DOTALL)
        assert metrics_match, "write_runtime_metrics not found"
        metrics_body = metrics_match.group()
        assert "format_grammar" in metrics_body, (
            "write_runtime_metrics() does not include format_grammar in its record. "
            "Post-run diagnosis of grammar detection failures is impossible without it."
        )


# ---------------------------------------------------------------------------
# NG-2: Telemetry double-computation
# ---------------------------------------------------------------------------

class TestNG2_TelemetryDoubleWrite:
    """_append_telemetry must not call write_runtime_metrics a second time."""

    def test_append_telemetry_does_not_call_write_runtime_metrics(self):
        """_append_telemetry should receive the record, not recompute it."""
        import crs.src.supervised_workflow as sw
        source = Path(sw.__file__).read_text()
        telemetry_match = re.search(
            r'def _append_telemetry\(self.*?\n(?=    def |\nclass |\Z)',
            source, re.DOTALL
        )
        assert telemetry_match, "_append_telemetry not found"
        body = telemetry_match.group()
        assert "write_runtime_metrics" not in body, (
            "_append_telemetry() calls write_runtime_metrics() again, "
            "duplicating the computation already done in _finish_tick(). "
            "It should receive the record as a parameter."
        )


# ---------------------------------------------------------------------------
# NG-5: Worker launch rate capped at 1 per tick
# ---------------------------------------------------------------------------

class TestNG5_WorkerLaunchRate:
    """Worker launcher should fill available capacity, not cap at 1 per tick."""

    def test_launch_cap_allows_burst(self):
        """The worker launcher should allow more than 1 launch per tick."""
        import crs.src.worker_runner as wr
        source = Path(wr.__file__).read_text()
        assert "launched >= 1" not in source and "launched>=1" not in source, (
            "worker_runner still caps launches at 1 per tick via 'launched >= 1'. "
            "This causes 10s ramp-up delays when capacity is available."
        )


# ---------------------------------------------------------------------------
# NG-6: Only timeout failures get re-queued
# ---------------------------------------------------------------------------

class TestNG6_NarrowRequeue:
    """Scheduler should re-queue retryable failures, not just timeouts."""

    def test_rate_limit_failure_is_requeued(self, tmp_path):
        """A model rate-limit failure should be re-queued, not lost."""
        state = DiscoveryState(tmp_path / "state", "harness", tmp_path)
        state.areas = [
            {"id": "area-1", "kind": "source-file", "harness": "harness",
             "files": ["test.c"], "functions": [], "priority": 100.0,
             "signals": [], "status": "open"},
        ]
        scheduler = FinderScheduler(state, Budget(3600))
        result = {
            "task_id": "task-001",
            "status": "failed",
            "error": "rate_limit_exceeded: 429 Too Many Requests",
            "task_packet": {"worker_type": "coverage-reach", "area_id": "area-1"},
        }
        scheduler.observe_results([result])
        assert len(scheduler.deferred_tasks) > 0, (
            "Rate-limit failure was not re-queued. Only 'timeout' errors "
            "are currently re-queued; other retryable failures are lost."
        )


# ---------------------------------------------------------------------------
# NG-7: Grammar pattern "pattern" matches almost any C code
# ---------------------------------------------------------------------------

class TestNG7_GrammarFalsePositive:
    """The 'regex' grammar pattern must not match generic C code."""

    def test_pattern_word_not_in_regex_name_pattern(self):
        """The word 'pattern' is too generic — it appears in nearly all C code.
        The regex name_pattern should use pcre|regex|regexp only."""
        regex_name_pattern = _GRAMMAR_PATTERNS["regex"][0]
        # "pattern" alone should not match — it's a common word
        assert not regex_name_pattern.search("pattern"), (
            "The regex grammar name_pattern matches the bare word 'pattern'. "
            "This causes false positives in the third fallback for any C code "
            "containing a variable or comment called 'pattern'."
        )

    def test_pcre_still_matches(self):
        """Legitimate regex keywords must still match."""
        regex_name_pattern = _GRAMMAR_PATTERNS["regex"][0]
        assert regex_name_pattern.search("pcre2_compile")
        assert regex_name_pattern.search("regex_engine")
        assert regex_name_pattern.search("regexp_match")


# ---------------------------------------------------------------------------
# NG-8: Coverage mixes target and AFL++ code
# ---------------------------------------------------------------------------

class TestNG8_CoveragePollution:
    """Coverage metrics should distinguish target code from toolchain code."""

    def test_coverage_frontier_excludes_afl(self, tmp_path):
        """apply_coverage should not create areas from aflplusplus frontier files."""
        state = DiscoveryState(tmp_path / "state", "harness", tmp_path)
        state.areas = []
        state.apply_coverage({
            "id": "1",
            "frontier": [
                {"file": "/src/pcre2/compile.c", "missed": 100, "percent": 50.0},
                {"file": "/src/aflplusplus/afl-cc.c", "missed": 50, "percent": 30.0},
            ]
        })
        afl_areas = [a for a in state.areas
                     if any("aflplusplus" in f for f in a.get("files", []))]
        assert len(afl_areas) == 0, (
            f"apply_coverage created {len(afl_areas)} areas from AFL++ coverage frontier. "
            "Coverage areas must be filtered to target code only."
        )


# ---------------------------------------------------------------------------
# Logging: Boot report
# ---------------------------------------------------------------------------

class TestBootReport:
    """A structured boot report must be generated at startup."""

    def test_boot_report_method_exists(self):
        """SupervisedFinderController must have a boot report mechanism."""
        import crs.src.supervised_workflow as sw
        source = Path(sw.__file__).read_text()
        assert "boot_report" in source or "boot-report" in source, (
            "No boot report mechanism in supervised_workflow.py. "
            "A structured boot report would catch grammar detection, "
            "area pollution, and format chain failures at startup."
        )


# ---------------------------------------------------------------------------
# Integration: Full grammar chain activation proof
# ---------------------------------------------------------------------------

class TestGrammarChainIntegration:
    """End-to-end: grammar detection → scheduler distribution → seed validation."""

    def test_regex_grammar_activates_full_chain(self, tmp_path):
        """When grammar is detected as 'regex', the entire chain must activate:
        1. Scheduler uses FORMAT_DISTRIBUTIONS["regex"]
        2. Corpus validates seeds as regex
        3. Workers get format_grammar in task packets
        """
        # Step 1: Grammar → scheduler distribution
        state = DiscoveryState(tmp_path / "state", "harness", tmp_path)
        state.create_initial_areas([])
        scheduler = FinderScheduler(state, Budget(3600),
                                    format_type="text", format_grammar="regex")
        tasks = scheduler.choose_work(capacity=20)
        gen_tasks = [t for t in tasks if t["worker_type"] == "seed-generator"]
        assert len(gen_tasks) >= 3, (
            f"With format_grammar='regex', expected ≥3 seed-generator tasks, "
            f"got {len(gen_tasks)}. FORMAT_DISTRIBUTIONS['regex'] gives gen_slots=6 "
            f"(capped by max_generator_iterations per area)."
        )

        # Step 2: Seed validation with regex grammar
        valid_regex = b"[a-z]+\\d{1,5}"
        invalid_regex = b"[unterminated"
        assert validate_seed_format(valid_regex, "regex") is True
        assert validate_seed_format(invalid_regex, "regex") is False

        # Step 3: Empty grammar skips validation (current bug behavior)
        assert validate_seed_format(invalid_regex, "") is True  # no validation

    def test_empty_grammar_produces_default_distribution(self, tmp_path):
        """When grammar is empty, scheduler falls back to gen_slots=1."""
        state = DiscoveryState(tmp_path / "state", "harness", tmp_path)
        state.create_initial_areas([])
        scheduler = FinderScheduler(state, Budget(3600),
                                    format_type="unknown", format_grammar="")
        tasks = scheduler.choose_work(capacity=20)
        gen_tasks = [t for t in tasks if t["worker_type"] == "seed-generator"]
        assert len(gen_tasks) <= 2, (
            f"With empty format_grammar, expected ≤2 seed-generator tasks, "
            f"got {len(gen_tasks)}. Default should be gen_slots=1."
        )


# ---------------------------------------------------------------------------
# NG-11: Worker-to-worker knowledge sharing via past summaries
# ---------------------------------------------------------------------------

class TestNG11_WorkerKnowledgeSharing:
    """Completed worker summaries should be available to subsequent workers."""

    def test_past_summaries_returns_area_filtered_results(self):
        from crs.src.worker_runner import WorkerRunner
        from unittest.mock import MagicMock
        ctx = MagicMock()
        ctx.agent_work_dir = Path("/tmp/test")
        runner = WorkerRunner(ctx, "prefix")
        runner.results = [
            {"task_id": "t1", "area_id": "a1", "model_summary": "found buffer overflow in parse()"},
            {"task_id": "t2", "area_id": "a2", "model_summary": "explored regex engine"},
            {"task_id": "t3", "area_id": "a1", "model_summary": "tried heap spray on alloc()"},
            {"task_id": "t4", "area_id": "a1", "model_summary": ""},
        ]
        summaries = runner.past_summaries("a1")
        assert len(summaries) == 2
        assert summaries[0] == "found buffer overflow in parse()"
        assert summaries[1] == "tried heap spray on alloc()"

    def test_past_summaries_respects_limit(self):
        from crs.src.worker_runner import WorkerRunner
        from unittest.mock import MagicMock
        ctx = MagicMock()
        ctx.agent_work_dir = Path("/tmp/test")
        runner = WorkerRunner(ctx, "prefix")
        runner.results = [
            {"task_id": f"t{i}", "area_id": "a1", "model_summary": f"summary {i}"}
            for i in range(10)
        ]
        summaries = runner.past_summaries("a1", limit=3)
        assert len(summaries) == 3
        assert summaries == ["summary 7", "summary 8", "summary 9"]


# ---------------------------------------------------------------------------
# AUDIT-2 GAP-1: Ledger re-scan inflates self-stop counters
# ---------------------------------------------------------------------------

class TestLedgerRescanFix:
    """The controller must only process each ledger record once."""

    def test_processed_ledger_index_advances(self):
        """_processed_ledger_idx should track how far we've scanned."""
        import crs.src.supervised_workflow as sw
        source = Path(sw.__file__).read_text()
        assert "_processed_ledger_idx" in source, (
            "No _processed_ledger_idx in supervised_workflow.py. "
            "Without it, record_new_submission() is called every tick for every "
            "previously-submitted record, making self-stop dead code."
        )
        assert "new_records" in source or "ledger.records[self._processed_ledger_idx" in source, (
            "Ledger scan must slice from _processed_ledger_idx, not iterate all records."
        )


# ---------------------------------------------------------------------------
# AUDIT-2 GAP-2: Transient submit failure permanently loses crash
# ---------------------------------------------------------------------------

class TestSubmitRetry:
    """A failed submit() must not permanently block the crash from re-review."""

    def test_done_set_cleared_on_submit_failure(self):
        """If submit() raises, the digest must be removed from self.done."""
        import crs.src.promotion as promo
        source = Path(promo.__file__).read_text()
        assert "done.discard(digest)" in source, (
            "No done.discard(digest) in promotion.py submit failure handler. "
            "A transient submit failure permanently blocks a valid crash."
        )


# ---------------------------------------------------------------------------
# AUDIT-3: Exhausted areas must eventually close
# ---------------------------------------------------------------------------

class TestAreaClosing:
    """Deprioritized+exhausted areas must close after timeout."""

    def test_exhausted_area_closes_after_timeout(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "harness", tmp_path)
        state.areas = [{"id": "a1", "kind": "source", "harness": "harness",
                        "files": ["test.c"], "functions": [], "priority": 10.0,
                        "signals": ["exhausted"], "status": "deprioritized",
                        "last_cpv_found_at": time.time() - 7200}]
        scheduler = FinderScheduler(state, Budget(3600))
        scheduler._close_exhausted_areas()
        assert state.areas[0]["status"] == "closed", (
            "Exhausted deprioritized area with last CPV >1h ago should be closed."
        )

    def test_non_exhausted_area_stays_open(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "harness", tmp_path)
        state.areas = [{"id": "a1", "kind": "source", "harness": "harness",
                        "files": ["test.c"], "functions": [], "priority": 50.0,
                        "signals": [], "status": "deprioritized",
                        "last_cpv_found_at": time.time() - 7200}]
        scheduler = FinderScheduler(state, Budget(3600))
        scheduler._close_exhausted_areas()
        assert state.areas[0]["status"] == "deprioritized", (
            "Deprioritized area without 'exhausted' signal should not be closed."
        )


# ---------------------------------------------------------------------------
# AUDIT-3: Default scheduler distribution is balanced
# ---------------------------------------------------------------------------

class TestSchedulerBalance:
    """Default distribution should not heavily favor coverage-reach."""

    def test_default_distribution_balanced(self, tmp_path):
        state = DiscoveryState(tmp_path / "state", "harness", tmp_path)
        state.create_initial_areas([])
        scheduler = FinderScheduler(state, Budget(3600),
                                    format_type="unknown", format_grammar="")
        tasks = scheduler.choose_work(capacity=20)
        coverage = len([t for t in tasks if t["worker_type"] == "coverage-reach"])
        source = len([t for t in tasks if t["worker_type"] == "source-hypothesis"])
        if source > 0:
            ratio = coverage / source
            assert ratio <= 2.0, (
                f"Coverage:source ratio is {ratio:.1f}:1 — too unbalanced. "
                f"Previous runs showed 5:1 wasted budget on coverage-reach."
            )
