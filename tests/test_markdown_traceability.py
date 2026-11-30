"""C04: changed Finder recommendation text must receive an explicit map review."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = ROOT / "docs/finder-gap-snapshot.json"
MAP = ROOT / "docs/finder-requirement-coverage.md"
KEYWORDS = re.compile(r"\b(?:gap|should|must|recommended|improvement|open|unimplemented|TODO)\b", re.I)
# README.md is no longer tracked here: it is a hand-curated doc and the gap/
# backlog text now lives in docs/CURRENT-GAPS.md.
TOP_LEVEL = (
    "docs/CURRENT-LIMITS.md", "docs/PLAN.md", "docs/FINDER-ARCHITECTURE.md",
    "docs/FINDER-STRATEGY-REVIEW.md", "docs/TUTORIALS-REVIEW.md",
    "docs/TUTORIALS-IMPLEMENTATION.md",
)
GROUPS = (
    "docs/CACHING AND SYMBOLIC REASONING",
    "crs/crs-finder-claude-code/tutorial",
    "crs/crs-finder-claude-code/crs/roles",
    "crs/crs-finder-claude-code/crs/agents",
    "crs/crs-finder-claude-code/crs/skills",
)


def tracked_sources() -> list[Path]:
    paths = [ROOT / name for name in TOP_LEVEL]
    for directory in GROUPS:
        paths.extend((ROOT / directory).rglob("*.md"))
    return sorted(path for path in paths if path.is_file())


def gap_fingerprint(path: Path) -> dict[str, object]:
    lines = path.read_text(errors="replace").splitlines()
    matches = [line.strip() for line in lines if KEYWORDS.search(line)]
    digest = hashlib.sha256("\n".join(matches).encode()).hexdigest()
    return {"sha256": digest, "gap_lines": len(matches)}


def current_snapshot() -> dict[str, dict[str, object]]:
    return {str(path.relative_to(ROOT)): gap_fingerprint(path) for path in tracked_sources()}


def test_new_or_changed_gap_text_requires_map_review():
    expected = json.loads(SNAPSHOT.read_text())
    current = current_snapshot()
    assert current == expected, (
        "Finder recommendation text changed. Review its R-nn/non-goal disposition in "
        "docs/finder-requirement-coverage.md, then refresh finder-gap-snapshot.json."
    )
    mapping = MAP.read_text()
    for name in TOP_LEVEL:
        assert Path(name).name in mapping
    for directory in GROUPS:
        assert Path(directory).name in mapping or directory in mapping
    assert re.search(r"R-\d{2}", mapping)
