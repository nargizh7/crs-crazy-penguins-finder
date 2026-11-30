import json
import subprocess
import threading
import time
from pathlib import Path

from crs.src.candidates import EvidenceLedger
from crs.src.limits import Budget
from crs.src.promotion import Promoter, classify


ASAN = (
    "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x123\n"
    "#0 0x123 in parse /src/parser.c:2:1\n"
)


def make_promoter(tmp_path, monkeypatch, *, outcomes=None, backlog_high=64, backlog_low=16):
    monkeypatch.setenv("CRS_MAX_VARIANTS_PER_SIGNATURE", "1")
    monkeypatch.setenv("CRS_MAX_UNSUPPORTED_VARIANTS_PER_SIGNATURE", "1")
    monkeypatch.setenv("CRS_MAX_SLOW_REPLAYS_PER_FAMILY", "1")
    monkeypatch.setenv("CRS_RAW_BACKLOG_HIGH_WATER", str(backlog_high))
    monkeypatch.setenv("CRS_RAW_BACKLOG_LOW_WATER", str(backlog_low))
    candidates = tmp_path / "candidates"
    candidates.mkdir()
    submitted = []
    runs = []
    outcomes = iter(outcomes or [(1, ASAN)] * 4)

    def runner(argv, **_kwargs):
        runs.append(argv)
        retcode, logs = next(outcomes)
        Path(argv[3], "retcode").write_text(str(retcode))
        Path(argv[3], "stderr.log").write_text(logs)
        return subprocess.CompletedProcess(argv, retcode % 256, "", "")

    evidence_submitted = []
    evidence_submission_paths = []
    gate = Promoter(
        candidates=candidates,
        official=tmp_path / "povs",
        evidence=tmp_path / "evidence",
        archive=tmp_path / "archive",
        harness="parse",
        build_id="original",
        ledger=EvidenceLedger(tmp_path / "ledger.jsonl"),
        submit=lambda path: submitted.append(path.read_bytes()),
        budget=Budget(30),
        runner=runner,
        submit_evidence=lambda path: (evidence_submission_paths.append(path), evidence_submitted.append(json.loads(path.read_text()))),
    )
    gate.evidence_submissions = evidence_submitted
    gate.evidence_submission_paths = evidence_submission_paths
    return gate, candidates, submitted, runs


def test_first_signature_variant_submits_and_equivalent_variant_is_capped(
    tmp_path, monkeypatch
):
    gate, candidates, submitted, runs = make_promoter(tmp_path, monkeypatch)
    first = candidates / "first.bin"
    first.write_bytes(b"one")
    second = candidates / "second.bin"
    second.write_bytes(b"two")

    assert gate.review(first)["status"] == "submitted"
    duplicate = gate.review(second)

    assert duplicate["status"] == "duplicate"
    assert "variant cap reached" in duplicate["reason"]
    assert submitted == [b"one"]
    assert len(runs) == 3  # two proofs for the first input; one to classify duplicate


def test_signature_cap_survives_restart(tmp_path, monkeypatch):
    gate, candidates, submitted, _runs = make_promoter(tmp_path, monkeypatch)
    first = candidates / "first.bin"
    first.write_bytes(b"one")
    assert gate.review(first)["status"] == "submitted"

    resumed = Promoter(
        candidates=candidates,
        official=tmp_path / "povs-2",
        evidence=tmp_path / "evidence-2",
        archive=None,
        harness="parse",
        build_id="original",
        ledger=EvidenceLedger(tmp_path / "ledger.jsonl"),
        submit=lambda path: submitted.append(path.read_bytes()),
        budget=Budget(30),
        runner=gate.runner,
    )
    second = candidates / "second.bin"
    second.write_bytes(b"two")
    assert resumed.review(second)["status"] == "duplicate"
    assert submitted == [b"one"]


def test_deterministic_asan_fpe_submits_once_and_caps_equivalent_variants(
    tmp_path, monkeypatch
):
    fpe = ASAN.replace("heap-buffer-overflow", "FPE")
    gate, candidates, submitted, runs = make_promoter(
        tmp_path, monkeypatch, outcomes=[(1, fpe)] * 3
    )
    first = candidates / "first.bin"
    first.write_bytes(b"divide-by-zero-one")
    second = candidates / "second.bin"
    second.write_bytes(b"divide-by-zero-two")

    assert gate.review(first)["status"] == "submitted"
    assert gate.review(second)["status"] == "duplicate"
    assert submitted == [b"divide-by-zero-one"]
    assert len(runs) == 3


def test_different_signatures_can_each_submit(tmp_path, monkeypatch):
    other = ASAN.replace("parse /src/parser.c:2", "decode /src/decoder.c:7")
    gate, candidates, submitted, _runs = make_promoter(
        tmp_path, monkeypatch, outcomes=[(1, ASAN), (1, ASAN), (1, other), (1, other)]
    )
    for name, data in (("first.bin", b"one"), ("second.bin", b"two")):
        path = candidates / name
        path.write_bytes(data)
        assert gate.review(path)["status"] == "submitted"
    assert submitted == [b"one", b"two"]


def test_missing_project_frames_never_causes_false_dedup(tmp_path, monkeypatch):
    # Change 9: with fallback signatures, identical crash class + location correctly
    # deduplicates — the first submits, the second is a duplicate.
    no_frames = "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x123"
    gate, candidates, submitted, _runs = make_promoter(
        tmp_path,
        monkeypatch,
        outcomes=[(1, no_frames), (1, no_frames)] * 2,
    )
    first = candidates / "first.bin"
    first.write_bytes(b"one")
    result_first = gate.review(first)
    assert result_first["status"] == "submitted"
    assert "fallback" in result_first["signature_deduplication"]

    second = candidates / "second.bin"
    second.write_bytes(b"two")
    result_second = gate.review(second)
    assert result_second["status"] == "duplicate"
    assert submitted == [b"one"]


def test_classifier_rejects_non_memory_and_resource_failures():
    assert classify(1, ASAN)[0] == "reproduced"
    assert classify(1, ASAN.replace("heap-buffer-overflow", "FPE")) == (
        "reproduced", "FPE", "AddressSanitizer finding"
    )
    assert classify(0, ASAN)[0] == "rejected"
    assert classify(124, ASAN)[0] == "unresolved"
    # Change 8: bare signal crashes are now reproduced (not unresolved)
    assert classify(1, "Segmentation fault")[0] == "reproduced"


def test_leak_signature_variants_are_capped_after_classification(
    tmp_path, monkeypatch
):
    unsupported = ASAN.replace("heap-buffer-overflow", "leak")
    gate, candidates, submitted, runs = make_promoter(
        tmp_path, monkeypatch, outcomes=[(1, unsupported)] * 2
    )
    first = candidates / "crash-first"
    first.write_bytes(b"one")
    second = candidates / "crash-second"
    second.write_bytes(b"two")

    assert gate.review(first)["status"] == "unresolved"
    duplicate = gate.review(second)

    assert duplicate["status"] == "duplicate"
    assert duplicate["unsupported_diagnostic"] == "leak"
    assert "unsupported crash-signature variant cap reached" in duplicate["reason"]
    assert submitted == []
    assert len(runs) == 2


def test_scan_prioritizes_authored_candidates_over_raw_fuzzer_crashes(
    tmp_path, monkeypatch
):
    gate, candidates, submitted, _runs = make_promoter(tmp_path, monkeypatch)
    (candidates / "crash-0001").write_bytes(b"raw")
    (candidates / "poc1_targeted").write_bytes(b"authored")

    gate.scan()  # establish stable size/mtime observations
    gate.scan()

    assert submitted == [b"authored"]
    proofs = [record for record in gate.ledger.records if record.get("input_sha256")]
    assert proofs[0]["input"].endswith("poc1_targeted")
    assert proofs[-1]["input"].endswith("crash-0001")
    assert proofs[-1]["status"] == "duplicate"


def test_raw_backlog_pauses_and_resumes_fuzzer_with_hysteresis(tmp_path, monkeypatch):
    gate, candidates, _submitted, _runs = make_promoter(
        tmp_path, monkeypatch, backlog_high=2, backlog_low=1
    )
    calls = []
    monkeypatch.setattr(
        "crs.tools.fuzzer.pause", lambda harness: calls.append(("pause", harness)) or True
    )
    monkeypatch.setattr(
        "crs.tools.fuzzer.resume", lambda harness: calls.append(("resume", harness)) or True
    )

    first = candidates / "crash-one"
    second = candidates / "crash-two"
    first.write_bytes(b"one")
    second.write_bytes(b"two")
    gate.update_backpressure()
    assert gate.raw_backpressure_paused
    assert calls == [("pause", "parse")]

    for path in (first, second):
        info = path.lstat()
        gate.processed_raw[path] = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    gate.update_backpressure()
    assert not gate.raw_backpressure_paused
    assert calls[-1] == ("resume", "parse")


def test_scan_does_not_replay_unchanged_processed_raw_candidate(tmp_path, monkeypatch):
    gate, candidates, submitted, runs = make_promoter(tmp_path, monkeypatch)
    candidate = candidates / "crash-one"
    candidate.write_bytes(b"one")

    gate.scan()  # stability observation
    gate.scan()  # review and submit
    first_run_count = len(runs)
    gate.scan()  # unchanged processed artifact is skipped without re-hashing/replay

    assert submitted == [b"one"]
    assert len(runs) == first_run_count == 2


def test_slow_unit_family_is_capped_before_repeated_expensive_replay(tmp_path, monkeypatch):
    gate, candidates, submitted, runs = make_promoter(
        tmp_path, monkeypatch, outcomes=[(124, "timed out")]
    )
    first = candidates / "slow-unit-first"
    second = candidates / "slow-unit-second"
    first.write_bytes(b"a" * 80)
    second.write_bytes(b"b" * 80)

    first_result = gate.review(first)
    second_result = gate.review(second)

    assert first_result["status"] == "unresolved"
    assert second_result["status"] == "deferred"
    assert "replay-family cap reached" in second_result["reason"]
    assert len(runs) == 1
    assert submitted == []
    assert list(gate.deferred_slow.glob("*.bin"))


def test_missing_sidecar_is_repaired_and_bundle_is_written(tmp_path, monkeypatch):
    gate, candidates, submitted, _runs = make_promoter(tmp_path, monkeypatch)
    candidate = candidates / "targeted.bin"
    candidate.write_bytes(b"trigger")

    result = gate.review(candidate)

    assert result["status"] == "submitted"
    assert result["reconciliation_status"] == "unknown"
    claim = __import__("json").loads((candidates / "targeted.bin.claim.json").read_text())
    assert claim["candidate_id"] == result["input_sha256"]
    assert claim["replay_status"] == "submitted"
    bundle = __import__("json").loads(
        (Path(result["evidence"]) / "bundle.json").read_text()
    )
    assert bundle["observed_manifestation"]["sanitizer_class"] == "heap-buffer-overflow"
    assert bundle["reconciliation_status"] == "unknown"
    assert submitted == [b"trigger"]


def test_contradictory_source_claim_never_blocks_submission(tmp_path, monkeypatch):
    gate, candidates, submitted, _runs = make_promoter(tmp_path, monkeypatch)
    candidate = candidates / "targeted.bin"
    candidate.write_bytes(b"trigger")
    (candidates / "targeted.bin.claim.json").write_text(__import__("json").dumps({
        "file": "parser.c", "function": "parse", "line": 2,
        "bug_class": "use-after-free",
    }))

    result = gate.review(candidate)

    assert result["status"] == "submitted"
    assert result["reconciliation_status"] == "contradictory"
    assert result["observed_manifestation"]["sanitizer_class"] == "heap-buffer-overflow"
    assert submitted == [b"trigger"]

def test_source_review_updates_claim_and_stable_bundle_without_changing_verdict(tmp_path,monkeypatch):
    gate,candidates,submitted,_runs=make_promoter(tmp_path,monkeypatch)
    candidate=candidates/"targeted.bin";candidate.write_bytes(b"one")
    result=gate.review(candidate)
    digest=result["input_sha256"]
    assert next((tmp_path/"povs").iterdir()).stat().st_mode & 0o777==0o644
    review={"candidate_id":digest,"reconciliation_status":"consistent",
        "source_mechanism_hypotheses":[{"mechanism":"upstream length"}],
        "source_refs":["parser.c"],"reason":"source and replay agree"}
    gate.apply_source_review(review,"/work/agent/source-reviews/review.json")
    bundle=json.loads(next((tmp_path/"evidence"/digest).rglob("bundle.json")).read_text())
    assert bundle["replay_status"]=="submitted"
    assert bundle["reconciliation_status"]=="consistent"
    assert bundle["source_refs"]==["parser.c"]
    assert bundle["semantic_cluster"]["reconciliation_status"]=="consistent"
    assert submitted==[b"one"]
    assert gate.evidence_submissions==[]
    gate.flush_evidence_handoffs()
    assert gate.evidence_submissions[0]["candidate_id"]==digest
    assert gate.evidence_submission_paths[0].name == f"{digest}.json"


def test_pending_evidence_handoff_resumes_without_resubmitting_completed_one(tmp_path,monkeypatch):
    gate,candidates,_submitted,_runs=make_promoter(tmp_path,monkeypatch)
    candidate=candidates/"targeted.bin";candidate.write_bytes(b"one")
    result=gate.review(candidate);digest=result["input_sha256"]
    handoff=tmp_path/"handoff"/f"{digest}.json"
    assert handoff.is_file()

    resumed_submissions=[]
    resumed=Promoter(candidates=candidates,official=tmp_path/"povs-2",
        evidence=tmp_path/"evidence",archive=None,harness="parse",
        build_id="original",ledger=EvidenceLedger(tmp_path/"ledger.jsonl"),
        submit=lambda _path:None,budget=Budget(30),runner=gate.runner,
        submit_evidence=lambda path:resumed_submissions.append(path.name))
    resumed.flush_evidence_handoffs()
    resumed.flush_evidence_handoffs()

    assert resumed_submissions==[f"{digest}.json"]


def _make_concurrent_promoter(tmp_path, monkeypatch, *, workers, delay, sig_for):
    """Promoter whose replay runner sleeps and records peak concurrency, so a
    test can prove raw replays actually overlap instead of running serially."""
    monkeypatch.setenv("CRS_MAX_VARIANTS_PER_SIGNATURE", "1")
    monkeypatch.setenv("CRS_MAX_UNSUPPORTED_VARIANTS_PER_SIGNATURE", "1")
    monkeypatch.setenv("CRS_MAX_SLOW_REPLAYS_PER_FAMILY", "1")
    monkeypatch.setenv("CRS_REPLAY_WORKERS", str(workers))
    candidates = tmp_path / "candidates"
    candidates.mkdir()
    submitted = []
    submit_lock = threading.Lock()
    active = [0]
    peak = [0]
    active_lock = threading.Lock()

    def runner(argv, **_kwargs):
        with active_lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        try:
            time.sleep(delay)
            data = Path(argv[2]).read_bytes()
            Path(argv[3], "retcode").write_text("1")
            Path(argv[3], "stderr.log").write_text(sig_for(data))
            return subprocess.CompletedProcess(argv, 1, "", "")
        finally:
            with active_lock:
                active[0] -= 1

    def submit(path):
        with submit_lock:
            submitted.append(path.read_bytes())

    gate = Promoter(
        candidates=candidates,
        official=tmp_path / "povs",
        evidence=tmp_path / "evidence",
        archive=tmp_path / "archive",
        harness="parse",
        build_id="original",
        ledger=EvidenceLedger(tmp_path / "ledger.jsonl"),
        submit=submit,
        budget=Budget(60),
        runner=runner,
    )
    return gate, candidates, submitted, peak


def test_raw_replays_run_concurrently(tmp_path, monkeypatch):
    # Distinct signatures so each of the four raw crashes promotes; the point is
    # that their replays overlap on the worker pool rather than serializing.
    def sig_for(data):
        n = data.decode()
        return (
            f"ERROR: AddressSanitizer: heap-buffer-overflow on address 0x{n}\n"
            f"#0 0x1 in fn{n} /src/f{n}.c:{n}:1\n"
        )

    gate, candidates, submitted, peak = _make_concurrent_promoter(
        tmp_path, monkeypatch, workers=4, delay=0.2, sig_for=sig_for
    )
    for i in range(4):
        (candidates / f"crash-000{i}").write_bytes(str(i).encode())

    gate.scan()  # stability observation only
    gate.scan()  # dispatch + drain the batch concurrently
    gate.close()

    assert sorted(submitted) == [b"0", b"1", b"2", b"3"]
    assert peak[0] >= 2  # replays genuinely overlapped


def test_variant_cap_holds_under_concurrent_identical_signature(tmp_path, monkeypatch):
    # All four raw crashes share one signature but have distinct bytes (distinct
    # digests, so they are not deduped and all race on the variant cap). Exactly
    # one may promote; the rest must be capped as duplicates.
    def sig_for(_data):
        return (
            "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
            "#0 0x1 in parse /src/parser.c:2:1\n"
        )

    gate, candidates, submitted, _peak = _make_concurrent_promoter(
        tmp_path, monkeypatch, workers=4, delay=0.2, sig_for=sig_for
    )
    for i in range(4):
        (candidates / f"crash-000{i}").write_bytes(str(i).encode())

    gate.scan()  # stability observation only
    gate.scan()  # dispatch + drain the batch concurrently
    gate.close()

    assert len(submitted) == 1
    statuses = [
        r["status"] for r in gate.ledger.records
        if r.get("input_sha256") and r.get("action") == "original-build replay"
    ]
    assert statuses.count("submitted") == 1
    assert statuses.count("duplicate") == 3
