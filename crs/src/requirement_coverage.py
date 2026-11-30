"""Record successful Finder controller steps as run evidence."""
from __future__ import annotations

import time
from pathlib import Path

from crs.src.schemas import atomic_write_json, load_json

CONTROLLER_EVENTS = {
    "models.canary": ("R-60", "crs.src.model_router"),
    "fuzzers.start": ("R-20", "crs.src.fuzz_supervisor"),
    "fuzzers.poll": ("R-20", "crs.src.fuzz_supervisor"),
    "fuzzers.stop": ("R-20", "crs.src.fuzz_supervisor"),
    "corpus.boot": ("R-23", "crs.src.corpus_manager"),
    "coverage.boot": ("R-24", "crs.src.coverage_manager"),
    "coverage.tick": ("R-24", "crs.src.coverage_manager"),
    "coverage.final": ("R-24", "crs.src.coverage_manager"),
    "state.boot": ("R-25", "crs.src.discovery_state"),
    "state.coverage": ("R-25", "crs.src.discovery_state"),
    "state.persist": ("R-25", "crs.src.discovery_state"),
    "scheduler": ("R-26", "crs.src.scheduler"),
    "health.boot": ("R-50", "crs.src.health"),
    "health": ("R-50", "crs.src.health"),
    "workers": ("R-63", "crs.src.worker_runner"),
    "state.source_review": ("R-31", "crs.src.discovery_state"),
    "evidence.source_review": ("R-34", "crs.src.promotion"),
    "evidence.flush": ("R-58", "crs.src.promotion"),
}


class RequirementCoverage:
    """Write a bounded, validated, atomic event index under agent state."""

    def __init__(self, state_root: Path):
        self.path = state_root / "architecture_requirement_coverage.json"
        self.requirements: dict[str, list[dict]] = {}
        if self.path.exists():
            try:
                self.requirements = load_json(
                    self.path, schema="ArchitectureRequirementCoverage"
                )["requirements"]
            except (OSError, ValueError, TypeError):
                self.path.replace(
                    self.path.with_name(f"{self.path.name}.invalid-{time.time_ns()}")
                )

    def record(
        self, requirement_id: str, event: str, module: str,
        evidence_path: Path | None = None,
    ) -> None:
        evidence = str(evidence_path) if evidence_path is not None else None
        events = self.requirements.setdefault(requirement_id, [])
        if any(
            item["event"] == event and item["module"] == module
            and item["evidence_path"] == evidence for item in events
        ):
            return
        events.append({
            "event": event, "module": module, "timestamp": time.time(),
            "evidence_path": evidence,
        })
        payload = {
            "version": 1, "generated_at": time.time(),
            "requirements": self.requirements,
        }
        try:
            atomic_write_json(
                self.path, payload, schema="ArchitectureRequirementCoverage"
            )
        except Exception:
            events.pop()
            if not events:
                del self.requirements[requirement_id]
            raise

    def record_controller_step(self, name: str) -> None:
        definition = CONTROLLER_EVENTS.get(name)
        if definition is not None:
            requirement_id, module = definition
            self.record(requirement_id, name, module)
