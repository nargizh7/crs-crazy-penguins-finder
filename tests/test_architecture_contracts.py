import json

import pytest

from crs.src.candidate_claims import parse_manifestation, replay_signature
from crs.src.schemas import SchemaError, atomic_write_json, validate_record
from crs.src.promotion import classify


ASAN_WITH_NOISE = """launcher: helper not found and timed out during cleanup
ERROR: AddressSanitizer: dynamic-stack-buffer-overflow on address 0x123
READ of size 8 at 0x123 thread T0
#0 0x123 in parse /src/parser.c:22:7
#1 0x456 in drive /src/driver.c:9:2
"""


def test_asan_manifestation_wins_over_misleading_launcher_text():
    assert classify(1, ASAN_WITH_NOISE) == (
        "reproduced", "dynamic-stack-buffer-overflow", "AddressSanitizer finding"
    )
    manifestation = parse_manifestation(ASAN_WITH_NOISE)
    assert manifestation["access_type"] == "READ"
    assert manifestation["access_size"] == 8
    assert manifestation["faulting_location"] == "/src/parser.c:22"
    assert len(manifestation["project_frames"]) == 2


def test_replay_signature_is_one_identity_per_crash_site():
    """Harness, class, file:line, direction and caller file decide; width and frames do not.

    The evaluator matches CPVs by patch replay, so a wider read of the same
    site or a different call path to it gets the same verdict (R-31 revised
    2026-11-03 after the sqlite3 runs submitted up to ten variants of one bug).
    """
    manifestation = parse_manifestation(ASAN_WITH_NOISE)
    first = replay_signature(manifestation, "parse")
    wider = replay_signature(dict(manifestation, access_size=16), "parse")
    other_path = replay_signature(dict(manifestation, project_frames=["#N in other /src/x.c:1"]), "parse")
    written = replay_signature(dict(manifestation, access_type="WRITE"), "parse")
    other_harness = replay_signature(manifestation, "other")
    assert first and wider and other_path and written and other_harness
    assert first["digest"] == wider["digest"] == other_path["digest"]
    assert len({first["digest"], written["digest"], other_harness["digest"]}) == 3
    assert first["access_size"] == 8 and len(first["project_frames"]) == 2


def test_candidate_claim_schema_rejects_missing_fields(tmp_path):
    with pytest.raises(SchemaError, match="CandidateClaim.harness is required"):
        validate_record("CandidateClaim", {"candidate_id": "x"})

    valid = {
        "candidate_id": "x", "harness": "parse", "producer": "agent",
        "area_id": "", "hypothesis_id": "", "source_refs": [],
        "format_profile_id": "", "generator_id": "", "input_size": 1, "created_at": 1.0,
        "expected_bug_class": "", "expected_sink": "", "replay_status": "pending",
        "replay_signature": None, "semantic_cluster": None, "claim_trace": "unknown",
        "coverage_snapshot_id": "", "debug_evidence_paths": [], "observed_manifestation": {},
        "source_mechanism_hypotheses": [], "reconciliation_status": "unknown",
        "reconciliation_evidence_paths": [], "notes": [],
    }
    path = tmp_path / "claim.json"
    atomic_write_json(path, valid, schema="CandidateClaim")
    assert json.loads(path.read_text()) == valid
    assert path.stat().st_mode & 0o777 == 0o644
    assert not list(tmp_path.glob("*.partial"))


def test_nonfinite_state_is_rejected():
    valid = {
        "timestamp": 1.0, "worker_id": "w", "task_type": "pov", "model": "m",
        "fresh_tokens": 1, "cache_read_tokens": 0, "cache_write_tokens": 0,
        "reported_cost": float("nan"), "estimated_litellm_cost": 0.0,
        "refusal": False, "success": True,
    }
    with pytest.raises(SchemaError, match="finite"):
        validate_record("ModelUsageRecord", valid)
