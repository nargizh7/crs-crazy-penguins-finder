"""Small helpers for delta-mode tasks: the diff hunks that touch one file."""

from __future__ import annotations

from pathlib import Path

MAX_HUNK_CHARS = 6000


def _diff_sections(text: str) -> list[tuple[str, str]]:
    """(path after the change, section text) for each file in a unified diff."""
    sections, current, lines = [], "", []
    for line in text.splitlines(keepends=True):
        if line.startswith("diff --git "):
            if current:
                sections.append((current, "".join(lines)))
            parts = line.split()
            current = parts[-1][2:] if len(parts) >= 4 and parts[-1].startswith("b/") else parts[-1]
            lines = [line]
        elif current:
            lines.append(line)
    if current:
        sections.append((current, "".join(lines)))
    return sections


def _same_file(diff_path: str, area_path: str) -> bool:
    left = diff_path.replace("\\", "/").lstrip("./")
    right = area_path.replace("\\", "/").lstrip("./")
    return bool(left and right) and (left == right or right.endswith("/" + left) or left.endswith("/" + right))


def changed_lines(diff_paths, files) -> list[int]:
    """First new-file line of each hunk touching ``files`` (the lines that changed)."""
    import re
    lines = []
    for diff_path in diff_paths or []:
        try:
            text = Path(diff_path).read_text(errors="replace")
        except OSError:
            continue
        for path, section in _diff_sections(text):
            if not any(_same_file(path, str(name)) for name in files or []):
                continue
            for match in re.finditer(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", section, re.M):
                start, count = int(match.group(1)), int(match.group(2) or 1)
                # The first changed line, skipping the hunk's leading context.
                body = section[match.end():].split("\n@@", 1)[0].splitlines()[1:]
                offset = next((i for i, row in enumerate(r for r in body if not r.startswith("-"))
                               if row.startswith("+")), 0)
                lines.append(start + min(offset, max(0, count - 1)))
    return sorted(set(lines))


def hunks_for(diff_paths, files) -> str:
    """The diff text for ``files`` (area paths), bounded to MAX_HUNK_CHARS."""
    chosen = []
    for diff_path in diff_paths or []:
        try:
            text = Path(diff_path).read_text(errors="replace")
        except OSError:
            continue
        for path, section in _diff_sections(text):
            if any(_same_file(path, str(name)) for name in files or []):
                chosen.append(section)
    joined = "".join(chosen)
    if len(joined) > MAX_HUNK_CHARS:
        joined = joined[:MAX_HUNK_CHARS] + "\n[... diff truncated here by the Finder; read the full file at /work/diffs]\n"
    return joined
