"""Execution scenarios replaying the shapes of the 2026-11 v3 sqlite3/pcre2 failures.

Unlike the unit regressions these drive several components together with the
same inputs the real runs produced: an `exit()` crash flood against the replay
gate, a 29-area map against the scheduler for a simulated four-hour window, and
a growing corpus against a merge that dies when it loads too many units.
"""
from __future__ import annotations

import stat
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

from crs.src import corpus_manager
from crs.src.candidates import EvidenceLedger
from crs.src.corpus_manager import CorpusManager
from crs.src.discovery_state import DiscoveryState
from crs.src.limits import Budget
from crs.src.promotion import Promoter
from crs.src.scheduler import FinderScheduler
from crs.tools import fuzzer

EXITED = ("==7== ERROR: libFuzzer: fuzz target exited\n"
          "    #0 0x1 in __sanitizer_print_stack_trace\n"
          "    #1 0x2 in fuzzer::PrintStackTrace()\n"
          "    #2 0x3 in fuzzer::Fuzzer::ExitCallback()\n")
ASAN = ("ERROR: AddressSanitizer: stack-buffer-overflow on address 0x1\n"
        "#0 0x1 in rot13func /src/sqlite3/ext/misc/rot13.c:57:3\n")


def _area(area_id, filename, priority, kind="source-file"):
    return {"id": area_id, "kind": kind, "harness": "customfuzz3", "files": [filename],
            "functions": [], "priority": priority, "signals": [], "status": "open"}


# ---------------------------------------------------------------------------
# sqlite3 runs: ~190 `exit()` artifacts in 20 minutes, one real crash among them.
# Old behaviour: every artifact cost a sidecar replay and a permanent phantom,
# libFuzzer was paused at minute ~20 and never resumed.
# ---------------------------------------------------------------------------

def test_exit_crash_flood_never_parks_the_fuzzer_and_the_real_crash_is_submitted(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_MAX_VARIANTS_PER_SIGNATURE", "1")
    monkeypatch.setenv("CRS_MAX_UNSUPPORTED_VARIANTS_PER_SIGNATURE", "1")
    monkeypatch.setenv("CRS_RAW_BACKLOG_HIGH_WATER", "64")
    monkeypatch.setenv("CRS_RAW_BACKLOG_LOW_WATER", "16")
    monkeypatch.setenv("CRS_REPLAY_WORKERS", "4")
    candidates = tmp_path / "candidates"
    candidates.mkdir()
    events = []
    monkeypatch.setattr(fuzzer, "pause", lambda h: events.append("pause") or True)
    monkeypatch.setattr(fuzzer, "resume", lambda h: events.append("resume") or True)
    sidecar_calls = []

    def runner(argv, **_kwargs):
        sidecar_calls.append(argv)
        Path(argv[3], "retcode").write_text("1")
        Path(argv[3], "stderr.log").write_text(ASAN)
        return subprocess.CompletedProcess(argv, 1, "", "")

    def triage(path):
        data = path.read_bytes()
        return (1, ASAN) if data == b"SELECT rot13('a'*100)" else (77, EXITED)

    submitted = []
    gate = Promoter(candidates=candidates, official=tmp_path / "povs", evidence=tmp_path / "evidence",
                    harness="customfuzz3", build_id="b", ledger=EvidenceLedger(tmp_path / "ledger.jsonl"),
                    submit=lambda path: submitted.append(path.read_bytes()), budget=Budget(600),
                    runner=runner, triage=triage)

    # Five bursts of 40 artifacts, the real crash hidden in the third burst.
    serial = 0
    for burst in range(5):
        for _ in range(40):
            serial += 1
            payload = b"SELECT rot13('a'*100)" if (burst == 2 and serial % 40 == 7) else b".quit %d" % serial
            (candidates / f"crash-{serial:04d}").write_bytes(payload)
        gate.scan()  # stability observation
        gate.scan()  # review burst
    gate.scan()
    gate.close()

    assert submitted == [b"SELECT rot13('a'*100)"]
    assert len(sidecar_calls) == 2  # only the sanitizer finding was replayed twice
    assert gate.raw_backlog() == 0
    assert not gate.raw_backpressure_paused
    # Any pause that happened was followed by a resume: the brake never became a stop.
    assert events.count("pause") == events.count("resume")
    statuses = [r["status"] for r in gate.ledger.records
                if r.get("kind") == "proof" and r.get("status") != "suspected"]
    assert statuses.count("submitted") == 1
    assert statuses.count("duplicate") == 198 and statuses.count("unresolved") == 1
    assert gate.triage_counts == {"resolved_locally": 199, "replayed": 1}


# ---------------------------------------------------------------------------
# sqlite3 run-2: 29 areas, 24 of 35 tasks on two files, shell.c never visited.
# ---------------------------------------------------------------------------

def test_every_area_of_the_sqlite3_map_is_visited_within_two_simulated_hours(tmp_path, monkeypatch):
    monkeypatch.delenv("CRS_MODEL_CASCADE", raising=False)
    state = DiscoveryState(tmp_path / "state", "customfuzz3", tmp_path)
    areas = [_area("source-file-json", "sqlite3/bld/tsrc/json.c", 200.0),
             _area("source-file-harness", "sqlite3/test/customfuzz3.c", 185.0)]
    areas += [_area(f"source-file-{i}", f"sqlite3/bld/tsrc/f{i}.c", 102.0 + i) for i in range(13)]
    areas += [_area("coverage-shell", "sqlite3/test/shell.c", 115.5, "coverage-source"),
              _area("coverage-amalgam", "sqlite3/bld/sqlite3.c", 114.0, "coverage-source")]
    areas += [_area(f"recon-{i}", f"sqlite3/ext/misc/e{i}.c", 62.0, "recon-source") for i in range(11)]
    state.areas = areas
    state.ensure_whole_harness_area()
    scheduler = FinderScheduler(state, Budget(5 * 3600))
    scheduler.engagement_total_cap = 20.0

    base = time.monotonic()
    visited_by_slot = []
    # Five concurrent workers, 20-minute slots, two hours.
    for slot in range(6):
        with patch("time.monotonic", return_value=base + slot * 1200):
            tasks = scheduler.choose_work(active=0, plateau=False, capacity=5)
            visited_by_slot.append([task["area_id"] for task in tasks])
            # The two "engaging" areas keep reporting deep engagement, as json.c did.
            for task in tasks:
                scheduler.observe_results([{"task_id": task["id"], "status": "completed",
                    "area_id": task["area_id"], "give_up": False, "artifacts": [], "evidence": [],
                    "usage": {"output_tokens": 50000 if task["area_id"] in
                              {"source-file-json", "source-file-harness"} else 1000}}])
    distinct = {area_id for slot in visited_by_slot for area_id in slot}
    # The whole-harness sweep is reserved for the end of the run by design.
    expected = {area["id"] for area in areas if area["kind"] != "whole-harness"}
    assert expected <= distinct, sorted(expected - distinct)
    assert "coverage-shell" in distinct
    counts = {area["id"]: int(area.get("visits", 0)) for area in state.areas}
    assert max(counts.values()) - min(count for key, count in counts.items() if key != "whole-harness") <= 1
    assert state.areas[0]["priority"] <= 200.0 and state.areas[0].get("engagement_boost", 0) <= 20.0


# ---------------------------------------------------------------------------
# pcre2 run-2: 59,639 corpus files; every -merge=1 died loading them (exit 71).
# A merge that can only load a bounded number of units must still drain the
# pending inputs when they are handed over in batches.
# ---------------------------------------------------------------------------

def test_pending_inputs_drain_through_bounded_merge_batches(tmp_path, monkeypatch):
    script = tmp_path / "harness.py"
    script.write_text(
        "import pathlib, shutil, sys\n"
        "args = [a for a in sys.argv[1:] if not a.startswith('-')]\n"
        "if '-merge=1' in sys.argv:\n"
        "    out, inp = pathlib.Path(args[0]), pathlib.Path(args[1])\n"
        "    units = [p for p in inp.iterdir() if p.is_file()]\n"
        "    if len(units) > 50:\n"
        "        sys.stderr.write('ERROR: libFuzzer: out-of-memory\\n'); sys.exit(71)\n"
        "    for p in units: shutil.copy(p, out / p.name)\n"
        "    sys.exit(0)\n"
        "sys.exit(0)\n")
    harness = tmp_path / "customfuzz3"
    harness.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
    harness.chmod(harness.stat().st_mode | stat.S_IEXEC)
    live = tmp_path / "corpus"
    live.mkdir()
    monkeypatch.setattr(corpus_manager, "_harness_binary", lambda _h: harness)
    monkeypatch.setattr(corpus_manager, "corpus_dir", lambda _h: live)
    monkeypatch.setattr(fuzzer, "corpus_dir", lambda _h: live)
    monkeypatch.setattr(fuzzer, "resolve_build_dir", lambda variant, explicit: tmp_path)
    monkeypatch.setattr(fuzzer, "seed_from_boot", lambda dst: 0)
    monkeypatch.setenv("CRS_MERGE_BATCH", "50")
    manager = CorpusManager("customfuzz3", tmp_path / "state")
    inputs = []
    for index in range(130):
        path = tmp_path / f"gen-{index:03d}"
        path.write_bytes(b"SELECT %d;" % index)
        inputs.append(path)
    manager.import_generator_outputs(inputs)
    merged = 0
    for _ in range(3):
        merged += manager.flush_pending()
    assert manager.merge_failures == 0
    assert manager.pending_count() == 0
    assert merged == 130 and len(list(live.iterdir())) == 130

    # The unbatched behaviour of the v3 runs fails against the same merge.
    monkeypatch.setenv("CRS_MERGE_BATCH", "1000")
    second = CorpusManager("customfuzz3", tmp_path / "state2")
    more = []
    for index in range(130, 200):
        path = tmp_path / f"gen-{index:03d}"
        path.write_bytes(b"SELECT %d;" % index)
        more.append(path)
    second.import_generator_outputs(more)
    assert second.flush_pending() == 0
    assert second.merge_failures == 1 and second.pending_count() == 70
    assert second.merge_backoff_until > time.monotonic()
