"""Defects found by the 2026-11-03 pre-run audit; each was reproduced before the fix."""
import json
import os
import time
from pathlib import Path

import pytest

from crs.src.candidate_claims import parse_manifestation, replay_signature
from crs.src.candidates import EvidenceLedger
from crs.src.coverage_manager import CoverageManager
from crs.src.corpus_manager import CorpusManager
from crs.src.limits import Budget
from crs.src.promotion import Promoter
from crs.src.recon import ReconManager
from crs.src.supervised_workflow import SupervisedFinderController
from crs.tools import common
from crs.tools import coverage as coverage_tool
from crs.tools import fuzzer

MEMCPY_LOG = (
    "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2 bp 0x3 sp 0x4\n"
    "WRITE of size 9 at 0x1 thread T0\n"
    "    #0 0x55 in __asan_memcpy /src/llvm-project/compiler-rt/lib/asan/"
    "asan_interceptors_memintrinsics.cpp:63:3\n"
    "    #1 0x56 in {function} /src/p/{file}:{line}:5\n"
    "    #2 0x57 in LLVMFuzzerTestOneInput /src/p/h.c:9:3\n"
)


def test_interceptor_frames_do_not_merge_distinct_sites():
    first = parse_manifestation(MEMCPY_LOG.format(function="parse_a", file="a.c", line=10))
    second = parse_manifestation(MEMCPY_LOG.format(function="parse_b", file="b.c", line=99))
    assert first["faulting_location"] == "/src/p/a.c:10"
    assert first["faulting_function"] == "parse_a"
    assert replay_signature(first, "h")["digest"] != replay_signature(second, "h")["digest"]


def test_only_runtime_frames_still_yield_a_location():
    log = ("==1==ERROR: AddressSanitizer: stack-overflow on address 0x1\n"
           "    #0 0x55 in internal_memmove /src/llvm-project/compiler-rt/lib/x.h:48:10\n")
    assert parse_manifestation(log)["faulting_location"].startswith("/src/llvm-project/")


def test_missing_coverage_build_does_not_end_the_run(tmp_path, monkeypatch):
    def unavailable(_variant, _explicit):
        raise SystemExit("coverage build unavailable; rebuild the required variant")
    monkeypatch.setattr(coverage_tool, "resolve_build_dir", unavailable)
    manager = CoverageManager("h", tmp_path)
    assert manager.trace_chain(Path("/x"), [("f", "a.c", 1, 2)]) is None


class _OneBadTick(SupervisedFinderController):
    def __init__(self):
        self.component_failures = {}
        self.tick_seconds = 0
        self.ticks = 0
        self.drained = False

    def start_core_services(self):
        pass

    def should_stop(self):
        return self.ticks >= 2

    def drain_and_shutdown(self):
        self.drained = True

    def tick_once(self):
        self.ticks += 1
        if self.ticks == 1:
            raise KeyError("area")


def test_a_failed_tick_does_not_end_the_run():
    controller = _OneBadTick()
    controller.run_until_deadline()
    assert controller.ticks == 2 and controller.drained
    assert "tick" in controller.component_failures


def test_sigterm_still_ends_the_run():
    controller = _OneBadTick()
    controller.tick_once = lambda: (_ for _ in ()).throw(SystemExit("terminated by signal 15"))
    with pytest.raises(SystemExit):
        controller.run_until_deadline()
    assert controller.drained


def test_focus_skips_names_the_project_does_not_define():
    class Graph:
        definitions = {"exif_mnote_data_fuji_load": ("a.c", 1, 9)}

    class State:
        def open_reach_records(self):
            return [{"target_function": "memcpy"}]

        def open_areas(self):
            return [{"kind": "delta-function", "functions": ["calloc", "exif_mnote_data_fuji_load"]}]

    class Ctx:
        harness = "h"

    controller = SupervisedFinderController.__new__(SupervisedFinderController)
    controller.ctx, controller.state, controller.call_graph = Ctx(), State(), Graph()
    controller._focus_history = []
    assert controller._focus_candidate() == "exif_mnote_data_fuji_load"


def _promoter(root: Path, runner=None) -> tuple[Promoter, list]:
    (root / "evidence").mkdir(parents=True)
    submitted: list = []
    promoter = Promoter(candidates=root / "candidates", official=root / "official",
                        evidence=root / "evidence", harness="h", build_id="b",
                        ledger=EvidenceLedger(root / "ledger.jsonl"), submit=submitted.append,
                        budget=Budget(100), runner=runner, triage=lambda _path: None)
    return promoter, submitted


def test_claim_outside_the_diff_is_still_replayed(tmp_path):
    # curl cpv_0: patched in lib/dict.c, crashes in lib/mprintf.c.
    class Result:
        returncode, stdout, stderr = 1, "", ""

    def runner(command, timeout, cancel=None):
        response = Path(command[3])
        (response / "retcode").write_text("1")
        (response / "stderr.log").write_text(
            MEMCPY_LOG.format(function="formatf", file="lib/mprintf.c", line=894))
        return Result()

    promoter, submitted = _promoter(tmp_path, runner)
    diff = tmp_path / "d.diff"
    diff.write_text("--- a/lib/dict.c\n+++ b/lib/dict.c\n@@\n+x\n")
    promoter.set_diff_files([diff])
    candidate = promoter.candidates / "poc1"
    candidate.write_bytes(b"dict://x")
    (promoter.candidates / "poc1.claim.json").write_text(json.dumps(
        {"file": "lib/mprintf.c", "function": "formatf", "line": 894, "bug_class": "SEGV"}))
    assert promoter.review(candidate)["status"] == "submitted"
    assert len(submitted) == 1


def test_forced_resume_is_not_paused_again_immediately(tmp_path, monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(fuzzer, "pause", lambda _h: calls.append("pause") or True)
    monkeypatch.setattr(fuzzer, "resume", lambda _h: calls.append("resume") or True)
    monkeypatch.setenv("CRS_RAW_BACKLOG_HIGH_WATER", "4")
    monkeypatch.setenv("CRS_RAW_BACKLOG_LOW_WATER", "1")
    monkeypatch.setenv("CRS_RAW_BACKLOG_MAX_PAUSE_SECONDS", "10")
    promoter, _ = _promoter(tmp_path)
    for index in range(8):
        (promoter.candidates / f"crash-{index}").write_bytes(bytes([index]))
    promoter.update_backpressure()
    promoter.raw_backpressure_paused_at -= 11
    promoter.update_backpressure()
    promoter.update_backpressure()
    assert calls == ["pause", "resume"]
    # Cooling window after first forced resume is max_pause * 1.5 = 15s;
    # wait past that to allow re-pause.
    promoter.raw_backpressure_forced_at = time.monotonic() - 16
    promoter.update_backpressure()
    assert calls == ["pause", "resume", "pause"]


def test_binary_exif_harness_is_not_classified_as_xml(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    recon = ReconManager(source, tmp_path / "state", "b", harness="exif_from_data_fuzzer")
    assert recon._detect_grammar([]) != "xml"


def test_grammar_does_not_veto_the_coverage_merge(tmp_path, monkeypatch):
    # The pcre2 cpv_2 PoV and PCRE-only syntax such as (?|a) fail Python's re.compile.
    merged: list[list[str]] = []

    def add_seeds(_harness, batch):
        merged.append(sorted(path.read_bytes().decode() for path in Path(batch).iterdir()))
        return 1

    monkeypatch.setattr(fuzzer, "add_seeds", add_seeds)
    monkeypatch.setattr(common, "CORPUS_ROOT", tmp_path / "corpus")
    manager = CorpusManager("h", tmp_path / "state")
    manager.format_grammar = "regex"
    seed = tmp_path / "seed"
    seed.write_bytes(b"(?|a)(b)")
    manager.import_worker_seeds([seed])
    manager.flush_pending()
    assert merged == [["(?|a)(b)"]]


def test_afl_child_env_makes_ubsan_abort(tmp_path, monkeypatch):
    from crs.tools import afl

    class Process:
        pid = 4242

    captured = {}

    def popen(_command, **kwargs):
        captured["env"] = kwargs["env"]
        return Process()

    build = tmp_path / "build"
    build.mkdir()
    (build / "afl-fuzz").write_text("")
    (build / "h").write_text("")
    monkeypatch.setattr(afl.subprocess, "Popen", popen)
    monkeypatch.setattr(afl.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(afl, "AFL_RUNDIR", tmp_path / "run")
    monkeypatch.setattr(afl, "AFL_OUT_ROOT", tmp_path / "out")
    monkeypatch.setattr(common, "CORPUS_ROOT", tmp_path / "corpus")
    monkeypatch.setattr(common, "SEED_SRC", tmp_path / "no-seeds")
    monkeypatch.setenv("CRS_CANDIDATE_DIR", str(tmp_path / "candidates"))
    monkeypatch.setenv("CRS_AFL_CPUSET", "")
    monkeypatch.setenv("UBSAN_OPTIONS", "print_stacktrace=1:symbolize=1")
    afl.start("h", build_dir=build)
    options = captured["env"]["UBSAN_OPTIONS"].split(":")
    assert {"abort_on_error=1", "halt_on_error=1", "symbolize=0"} <= set(options)


# --- approved follow-ups: timeouts, route identity, primary reload ---
def _replaying(log, retcode=1):
    class Result:
        returncode, stdout, stderr = retcode, "", ""

    def runner(command, timeout, cancel=None):
        response = Path(command[3])
        (response / "retcode").write_text(str(retcode))
        (response / "stderr.log").write_text(log)
        return Result()
    return runner


TIMEOUT_LOG = ("==14== ERROR: libFuzzer: timeout after 25 seconds\n"
               "    #0 0x1 in __sanitizer_print_stack_trace /src/llvm-project/x.cpp:87:3\n"
               "    #5 0x2 in file_buffer /src/file/src/funcs.c:447:8\n"
               "SUMMARY: libFuzzer: timeout\n")


def test_deterministic_libfuzzer_timeout_is_submitted_and_capped(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_MAX_TIMEOUT_POVS_PER_HARNESS", "1")
    promoter, submitted = _promoter(tmp_path, _replaying(TIMEOUT_LOG, 70))
    first = promoter.candidates / "timeout-a"
    first.write_bytes(b"a")
    record = promoter.review(first)
    assert record["status"] == "submitted" and record["observed_crash_class"] == "libfuzzer-timeout"
    second = promoter.candidates / "timeout-b"
    second.write_bytes(b"b")
    assert promoter.review(second)["status"] == "duplicate"
    assert len(submitted) == 1


def test_timeout_frames_may_differ_between_replays(tmp_path):
    logs = iter((TIMEOUT_LOG, TIMEOUT_LOG.replace("file_buffer /src/file/src/funcs.c:447",
                                                  "other /src/file/src/print.c:9")))

    class Result:
        returncode, stdout, stderr = 70, "", ""

    def runner(command, timeout, cancel=None):
        response = Path(command[3])
        (response / "retcode").write_text("70")
        (response / "stderr.log").write_text(next(logs))
        return Result()

    promoter, submitted = _promoter(tmp_path, runner)
    candidate = promoter.candidates / "poc-hang"
    candidate.write_bytes(b"h")
    assert promoter.review(candidate)["status"] == "submitted"


def test_sidecar_wall_limit_counts_only_when_confirmed_locally(tmp_path):
    (tmp_path / "yes").mkdir()
    promoter, submitted = _promoter(tmp_path / "yes", _replaying("POV execution timed out", 124))
    promoter.triage = lambda _path: (70, TIMEOUT_LOG)
    candidate = promoter.candidates / "poc"
    candidate.write_bytes(b"x")
    assert promoter.review(candidate)["status"] == "submitted"
    (tmp_path / "no").mkdir()
    other, nothing = _promoter(tmp_path / "no", _replaying("POV execution timed out", 124))
    other.triage = lambda _path: (0, "")
    candidate = other.candidates / "poc"
    candidate.write_bytes(b"x")
    assert other.review(candidate)["status"] == "unresolved" and not nothing


HELPER_LOG = ("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2 bp 0x3 sp 0x4\n"
              "READ of size 1 at 0x1 thread T0\n"
              "    #0 0x1 in Stream_Read /src/p/stream.h:703:3\n"
              "    #1 0x2 in {caller} /src/p/{file}:{line}:3\n")


def test_shared_helper_keeps_callers_in_other_files_apart():
    gcc = parse_manifestation(HELPER_LOG.format(caller="gcc_read", file="gcc.c", line=1875))
    mcs = parse_manifestation(HELPER_LOG.format(caller="mcs_read", file="mcs.c", line=10))
    assert gcc["faulting_location"] == mcs["faulting_location"]
    assert replay_signature(gcc, "h")["digest"] != replay_signature(mcs, "h")["digest"]


def test_routes_inside_one_file_stay_one_identity():
    log = ("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2 bp 0x3 sp 0x4\n"
           "    #0 0x1 in jsonb /src/s/sqlite3.c:10:1\n    #1 0x2 in {c} /src/s/sqlite3.c:{l}:1\n")
    first = parse_manifestation(log.format(c="a", l=20))
    second = parse_manifestation(log.format(c="b", l=30))
    assert replay_signature(first, "h")["digest"] == replay_signature(second, "h")["digest"]


def test_routes_per_site_are_capped(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_MAX_CALLERS_PER_SITE", "2")
    logs = iter(HELPER_LOG.format(caller=f"f{i}", file=f"f{i}.c", line=i)
                for i in (1, 1, 2, 2, 3, 3))

    class Result:
        returncode, stdout, stderr = 1, "", ""

    def runner(command, timeout, cancel=None):
        response = Path(command[3])
        (response / "retcode").write_text("1")
        (response / "stderr.log").write_text(next(logs))
        return Result()

    promoter, submitted = _promoter(tmp_path, runner)
    statuses = []
    for name in ("a", "b", "c"):
        candidate = promoter.candidates / f"poc-{name}"
        candidate.write_bytes(name.encode())
        statuses.append(promoter.review(candidate)["status"])
    assert statuses == ["submitted", "submitted", "duplicate"]


def test_primary_restarts_only_for_merged_seeds_and_on_cadence(monkeypatch):
    from crs.src.fuzz_supervisor import FuzzSupervisor
    from crs.src import fuzz_supervisor as module

    events: list[str] = []
    monkeypatch.setattr(module.fuzzer, "_read_state", lambda _h: {"pid": 1234})
    monkeypatch.setattr(module.fuzzer, "_alive", lambda _pid: True)
    monkeypatch.setattr(module.fuzzer, "stop", lambda _h: events.append("stop"))
    monkeypatch.setattr(module.fuzzer, "start", lambda *_a, **_k: events.append("start") or 0)
    supervisor = FuzzSupervisor("h", primary_reload_seconds=60)
    supervisor.plan = {"libfuzzer": [0], "afl": [], "sides": {}}
    supervisor.primary_started_at = time.monotonic() - 120
    assert supervisor.reload_for_new_seeds() is False  # nothing new to load
    supervisor.note_external_seeds(3)
    assert supervisor.reload_for_new_seeds() is True
    assert events == ["stop", "start"]
    supervisor.note_external_seeds(1)
    assert supervisor.reload_for_new_seeds() is False  # just restarted


def test_afl_retries_on_the_plain_binary_after_an_exit(monkeypatch):
    from crs.src.fuzz_supervisor import FuzzSupervisor
    from crs.src import fuzz_supervisor as module

    monkeypatch.setenv("CRS_AFL_BUGPASS", "true")
    monkeypatch.setattr(module.afl, "_read_state", lambda _h: {})
    monkeypatch.setattr(module.afl, "_state_pids", lambda _s: [])
    monkeypatch.setattr(module.afl, "start", lambda *_a, **_k: 0)
    supervisor = FuzzSupervisor("h", use_afl=True)
    supervisor.afl_synced_at = time.monotonic()
    supervisor._poll_afl()
    assert os.environ["CRS_AFL_BUGPASS"] == "false"
