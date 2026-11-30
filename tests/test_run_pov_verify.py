import importlib.util
from pathlib import Path

from crs.src.promotion import classify


VERIFY_PATH = (
    Path(__file__).resolve().parents[1]
    / "crs"
    / "skills"
    / "run-pov"
    / "verify.py"
)
SPEC = importlib.util.spec_from_file_location("run_pov_verify", VERIFY_PATH)
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)

ASAN = "ERROR: AddressSanitizer: heap-buffer-overflow on address 0xdead"


def test_verdict_matches_runtime_classifier():
    for retcode, logs, data in (
        (1, ASAN, b"a"),
        (0, "", b""),
        (124, "timed out", b"z"),
        (137, "oom-kill", b"q"),
        (1, "ERROR: AddressSanitizer: attempting double-free", b"d"),
        (None, "", b"n"),
    ):
        expected = classify(retcode, logs)
        result = verify.verdict(retcode, logs, data)
        assert (result["status"], result["crash_class"], result["reason"]) == expected


def test_missing_claim_is_reported_next_to_candidate(tmp_path):
    candidate = tmp_path / "candidate.bin"
    candidate.write_bytes(b"bad")
    result = verify.verdict(1, ASAN, b"bad", candidate=candidate)
    assert result["claim_json_missing"] is True
    assert "candidate.bin.claim.json" in result["action_needed"]
