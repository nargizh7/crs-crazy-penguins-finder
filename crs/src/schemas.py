"""Validated JSON contracts for Python-owned Finder state.

The model may propose values, but only these validators write durable controller state.
Unknown fields are preserved for forward compatibility; required fields and enums are
checked before a record reaches disk.
"""
from __future__ import annotations

import json
import math
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class SchemaError(ValueError):
    """Raised when a Finder state record violates its contract."""


@dataclass(frozen=True)
class Field:
    types: tuple[type, ...]
    required: bool = True
    choices: frozenset[Any] | None = None

    def check(self, name: str, value: Any) -> None:
        if not isinstance(value, self.types) or isinstance(value, bool) and bool not in self.types:
            expected = "/".join(t.__name__ for t in self.types)
            raise SchemaError(f"{name} must be {expected}")
        if isinstance(value, float) and not math.isfinite(value):
            raise SchemaError(f"{name} must be finite")
        if self.choices is not None and value not in self.choices:
            raise SchemaError(f"{name} must be one of {sorted(self.choices)!r}")


def _f(*types: type, required: bool = True, choices=None) -> Field:
    return Field(types, required, frozenset(choices) if choices is not None else None)


SCHEMAS: dict[str, dict[str, Field]] = {
    "Area": {
        "id": _f(str), "kind": _f(str), "harness": _f(str), "files": _f(list),
        "functions": _f(list), "priority": _f(int, float), "signals": _f(list),
        "status": _f(str, choices={"open", "active", "deprioritized", "closed"}),
        "seed_config_proposals": _f(list, required=False),
        "recon_findings": _f(list, required=False),
        "target_locations": _f(list, required=False),
        "target_states": _f(dict, required=False),
        "coverage_priority": _f(int, float, required=False),
        "vuln_score": _f(int, float, required=False),
        "submission_boost": _f(int, float, required=False),
        "engagement_boost": _f(int, float, required=False),
        "visits": _f(int, required=False),
    },
    "Hypothesis": {
        "id": _f(str), "area_id": _f(str), "summary": _f(str),
        "status": _f(str, choices={"open", "active", "reproduced", "dynamically_unreachable", "deferred"}),
        "evidence": _f(list),
    },
    "ReachRecord": {
        "id": _f(str), "area_id": _f(str), "target_file": _f(str),
        "target_function": _f(str), "target_line": _f(int, type(None)),
        "suspected_bug_class": _f(str), "closest_input": _f(str),
        "coverage_evidence": _f(list), "debug_evidence": _f(list),
        "unsatisfied_conditions": _f(list), "controlled_fields": _f(list),
        "input_transformations": _f(list), "next_objective": _f(str),
        "status": _f(str, choices={"open", "active", "exploited", "blocked", "deferred"}),
        "created_at": _f(int, float), "updated_at": _f(int, float),
        "target_id": _f(str, required=False),
        "target_reached": _f(bool, type(None), required=False),
        "nearest_reached_line": _f(int, type(None), required=False),
        "distance": _f(int, type(None), required=False),
        "coverage_snapshot_id": _f(str, required=False),
        "blocking_hypotheses": _f(list, required=False),
        "attempts": _f(list, required=False),
        "outcomes": _f(list, required=False),
        "progress_state": _f(str, required=False, choices={"target_reached", "closer",
            "new_coverage_elsewhere", "no_progress", "measurement_unavailable", "unknown"}),
        "no_progress_count": _f(int, required=False),
    },
    "BlockingHypothesis": {
        "condition": _f(str), "controlled_fields": _f(list),
        "source_refs": _f(list), "rationale": _f(str),
        "confidence": _f(str, choices={"low", "medium", "high"}),
    },
    "SymbolicResult": {
        "condition": _f(str), "values": _f(list), "solver": _f(str,
            choices={"direct", "z3"}), "evidence": _f(list),
    },
    "ReconFinding": {
        "id": _f(str), "kind": _f(str, choices={"input-length", "allocation-copy",
            "ownership", "parser-dispatch", "signed-conversion", "integer-arithmetic",
            "cert-c", "codeql-security", "benchmark-hint"}),
        "file": _f(str), "line": _f(int), "symbol": _f(str),
        "source": _f(str, choices={"source", "codeql", "cert-c", "codeql-security", "benchmark-sarif"}),
        "operation": _f(str, required=False), "reason": _f(str, required=False),
    },
    "ReconSnapshot": {
        "build_id": _f(str), "query_sha256": _f(str), "findings": _f(list),
    },
    "SourceReview": {
        "candidate_id": _f(str), "reconciliation_status": _f(str,
            choices={"consistent", "ambiguous", "contradictory", "unknown"}),
        "source_mechanism_hypotheses": _f(list), "source_refs": _f(list),
        "reason": _f(str),
    },
    "CandidateClaim": {
        "candidate_id": _f(str), "harness": _f(str), "producer": _f(str),
        "area_id": _f(str), "hypothesis_id": _f(str),
        "source_refs": _f(list), "replay_status": _f(str),
        "format_profile_id": _f(str), "generator_id": _f(str),
        "input_size": _f(int), "created_at": _f(int, float),
        "expected_bug_class": _f(str), "expected_sink": _f(str),
        "replay_signature": _f(dict, type(None)),
        "semantic_cluster": _f(dict, type(None)), "claim_trace": _f(str),
        "coverage_snapshot_id": _f(str), "debug_evidence_paths": _f(list),
        "observed_manifestation": _f(dict), "source_mechanism_hypotheses": _f(list),
        "reconciliation_status": _f(str, choices={"consistent", "ambiguous", "contradictory", "unknown"}),
        "reconciliation_evidence_paths": _f(list), "notes": _f(list),
    },
    "ReplayResult": {
        "candidate_id": _f(str), "attempt": _f(int), "status": _f(str),
        "returncode": _f(int, type(None)), "duration": _f(int, float), "evidence": _f(str),
    },
    "ReplaySignature": {
        "digest": _f(str), "harness": _f(str), "sanitizer_class": _f(str),
        "faulting_location": _f(str), "access_type": _f(str), "access_size": _f(int, type(None)),
        "project_frames": _f(list),
    },
    "SemanticCluster": {
        "digest": _f(str), "top_function": _f(str), "source_area": _f(str),
        "mechanisms": _f(list), "reconciliation_status": _f(str),
    },
    "CorpusEvent": {
        "timestamp": _f(int, float), "source": _f(str), "path": _f(str),
        "outcome": _f(str), "coverage_increased": _f(bool),
    },
    "CoverageSnapshotSummary": {
        "id": _f(str), "timestamp": _f(int, float), "path": _f(str),
        "covered": _f(int), "total": _f(int), "frontier": _f(list),
    },
    "GeneratorRecord": {
        "id": _f(str), "status": _f(str), "path": _f(str), "executions": _f(int),
        "successes": _f(int), "errors": _f(int), "coverage_delta": _f(int, float),
    },
    "EncoderRecord": {
        "id": _f(str), "harness": _f(str), "status": _f(str), "path": _f(str),
        "examples": _f(int), "coverage_delta": _f(int, float),
        "error": _f(str, type(None)),
    },
    "WorkerTaskPacket": {
        "id": _f(str), "worker_type": _f(str), "area_id": _f(str),
        "budget_seconds": _f(int, float), "output_paths": _f(dict),
    },
    "WorkerResult": {
        "task_id": _f(str), "status": _f(str), "artifacts": _f(list),
        "evidence": _f(list), "error": _f(str, type(None)),
        "timed_out": _f(bool, required=False),
        "worker_type": _f(str, required=False), "area_id": _f(str, required=False),
        "target_id": _f(str, required=False),
        "model": _f(str, required=False), "model_tier": _f(str, required=False),
        "model_attempt": _f(int, required=False), "give_up": _f(bool, required=False),
        "usage": _f(dict, required=False), "reported_cost": _f(int, float, required=False),
        "claude_code_cost": _f(int, float, required=False),
        "agent_log": _f(str, required=False), "candidate_count": _f(int, required=False),
        "model_summary": _f(str, required=False),
        "progress_outcomes": _f(list, required=False), "task_packet": _f(dict, required=False),
        "refusal": _f(bool, required=False),
    },
    "HealthRecord": {
        "timestamp": _f(int, float), "free_disk": _f(int), "free_ram": _f(int),
        "fuzzers": _f(dict), "replay_queue": _f(int), "active_workers": _f(int),
        "component_errors": _f(dict),
    },
    "ModelUsageRecord": {
        "timestamp": _f(int, float), "worker_id": _f(str), "task_type": _f(str),
        "model": _f(str), "fresh_tokens": _f(int), "cache_read_tokens": _f(int),
        "cache_write_tokens": _f(int), "reported_cost": _f(int, float),
        "estimated_litellm_cost": _f(int, float), "refusal": _f(bool), "success": _f(bool),
    },
    "StoppingRecord": {
        "reason": _f(str), "deadline_remaining": _f(int, float),
        "cost_used": _f(int, float), "open_areas": _f(list),
        "closed_areas": _f(list), "found_families": _f(list),
        "coverage_plateau": _f(bool), "required_passes_completed": _f(bool),
        "fuzzer_health": _f(dict), "replay_queue": _f(int),
        "unresolved_reach_records": _f(list), "component_failures": _f(dict),
    },
    "RuntimeMetrics": {
        "build_id": _f(str), "proof_counts": _f(dict),
        "reach_to_exploit_seconds": _f(list), "coverage": _f(dict),
        "cache": _f(dict), "cost_used": _f(int, float),
        "fuzzers": _f(dict), "component_failures": _f(dict),
    },
    "ModelUsageSnapshot": {
        "records": _f(list), "spent": _f(int, float), "ceiling": _f(int, float),
    },
    "AreaState": {"items": _f(list)},
    "HypothesisState": {"items": _f(list)},
    "ReachRecordState": {"items": _f(list)},
    "FoundFamiliesState": {"items": _f(list)},
    "CoverageFrontier": {"items": _f(list), "snapshot_id": _f(str)},
    "OfflineCorpusSelection": {
        "format_hint": _f(str), "selected": _f(int), "staged": _f(int),
        "retained": _f(int, required=False), "catalog": _f(str),
    },
    "ArchitectureRequirementCoverage": {
        "version": _f(int), "generated_at": _f(int, float),
        "requirements": _f(dict),
    },
}


def validate_record(kind: str, data: dict[str, Any]) -> dict[str, Any]:
    if kind not in SCHEMAS:
        raise SchemaError(f"unknown Finder schema: {kind}")
    if not isinstance(data, dict):
        raise SchemaError(f"{kind} must be an object")
    schema = SCHEMAS[kind]
    for name, field in schema.items():
        if name not in data:
            if field.required:
                raise SchemaError(f"{kind}.{name} is required")
            continue
        field.check(f"{kind}.{name}", data[name])
    if kind == "ReconSnapshot":
        data = dict(data)
        data["findings"] = [validate_record("ReconFinding", item) for item in data["findings"]]
    if kind == "ReachRecord":
        data = dict(data)
        hypotheses = data.get("blocking_hypotheses", [])
        if len(hypotheses) > 8:
            raise SchemaError("ReachRecord.blocking_hypotheses must contain at most 8 items")
        data["blocking_hypotheses"] = [validate_record("BlockingHypothesis", item)
            for item in hypotheses]
        if len(data.get("attempts", [])) > 12 or len(data.get("outcomes", [])) > 12:
            raise SchemaError("ReachRecord attempts/outcomes must contain at most 12 items")
    nested={"AreaState":"Area","HypothesisState":"Hypothesis","ReachRecordState":"ReachRecord"}
    if kind in nested:
        data=dict(data);data["items"]=[validate_record(nested[kind],item) for item in data["items"]]
    if kind == "FoundFamiliesState" and any(not isinstance(item,str) for item in data["items"]):
        raise SchemaError("FoundFamiliesState.items must contain strings")
    if kind == "ArchitectureRequirementCoverage":
        _validate_architecture_coverage(data)
    # Round-trip with strict JSON settings before accepting it as durable state.
    json.dumps(data, allow_nan=False, sort_keys=True)
    return dict(data)


def _validate_architecture_coverage(data: dict[str, Any]) -> None:
    if data["version"] != 1:
        raise SchemaError("ArchitectureRequirementCoverage.version must be 1")
    for requirement_id, events in data["requirements"].items():
        if not isinstance(requirement_id, str) or not re.fullmatch(r"R-\d{2}(?:b)?", requirement_id):
            raise SchemaError("ArchitectureRequirementCoverage has an invalid requirement ID")
        if not isinstance(events, list) or not events:
            raise SchemaError(f"ArchitectureRequirementCoverage.{requirement_id} must be a nonempty list")
        for event in events:
            if not isinstance(event, dict) or set(event) != {"event", "module", "timestamp", "evidence_path"}:
                raise SchemaError(f"ArchitectureRequirementCoverage.{requirement_id} has an invalid event")
            for key in ("event", "module"):
                if not isinstance(event[key], str) or not event[key].strip():
                    raise SchemaError(f"ArchitectureRequirementCoverage.{requirement_id}.{key} must be nonempty")
            timestamp = event["timestamp"]
            if not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool) or not math.isfinite(timestamp):
                raise SchemaError(f"ArchitectureRequirementCoverage.{requirement_id}.timestamp must be finite")
            path = event["evidence_path"]
            if path is not None and (not isinstance(path, str) or not Path(path).is_absolute()):
                raise SchemaError(f"ArchitectureRequirementCoverage.{requirement_id}.evidence_path must be absolute or null")


def atomic_write_json(path: Path, data: dict[str, Any], *, schema: str | None = None) -> None:
    payload = validate_record(schema, data) if schema else dict(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".partial", dir=path.parent)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w") as stream:
            json.dump(payload, stream, allow_nan=False, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def load_json(path: Path, *, schema: str | None = None) -> dict[str, Any]:
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise SchemaError(f"{path} must contain an object")
    return validate_record(schema, data) if schema else data
