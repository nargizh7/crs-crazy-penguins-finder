"""Find source files that differ from the project's own version-control record.

Full-mode targets carry no diff, but a checkout often records what its files
should be: a Fossil ``manifest`` lists every file's hash (SQLite), and a Git
work tree knows its committed state. A file that no longer matches is where
the code was changed. In the V8 sqlite run an agent found this way that six
files were modified, one of them holding the CPV the run had found at 4.25 h.
Only in-tree data is read; nothing is fetched or compared against an external copy.
"""

from __future__ import annotations

import hashlib
import logging
import subprocess
from pathlib import Path

logger = logging.getLogger("crs.tamper")

CODE_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".in", ".y", ".l", ".inc"}
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024


def _fossil_name(raw: str) -> str:
    """Undo Fossil's filename escapes (\\s space, \\n newline, \\\\ backslash)."""
    out, index = [], 0
    while index < len(raw):
        char = raw[index]
        if char == "\\" and index + 1 < len(raw):
            out.append({"s": " ", "n": "\n", "\\": "\\"}.get(raw[index + 1], raw[index + 1]))
            index += 2
            continue
        out.append(char)
        index += 1
    return "".join(out)


def fossil_changes(root: Path) -> list[str]:
    """Files whose content no longer matches the hash in ``root/manifest``."""
    manifest = root / "manifest"
    try:
        if not manifest.is_file() or manifest.stat().st_size > MAX_MANIFEST_BYTES:
            return []
        lines = manifest.read_text(errors="replace").splitlines()
    except OSError:
        return []
    changed = []
    for line in lines:
        parts = line.split(" ")
        if len(parts) < 3 or parts[0] != "F":
            continue
        name, expected = _fossil_name(parts[1]), parts[2].lower()
        digest = {40: hashlib.sha1, 64: hashlib.sha3_256}.get(len(expected))
        path = root / name
        if digest is None or ".." in Path(name).parts:
            continue
        try:
            if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
                continue
            actual = digest(path.read_bytes()).hexdigest()
        except OSError:
            continue
        if actual != expected:
            changed.append(name)
    return changed


def git_changes(root: Path, timeout: float = 30.0) -> list[str]:
    """Tracked files with uncommitted changes in the Git work tree at ``root``."""
    if not (root / ".git").exists():
        return []
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "diff", "--name-only", "HEAD"],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()] if result.returncode == 0 else []


def find_tampered_files(source_dir: Path, max_depth: int = 2) -> list[dict]:
    """Changed code files under ``source_dir`` (paths relative to it), with their evidence."""
    source_dir = Path(source_dir)
    roots = [source_dir]
    frontier = [source_dir]
    for _ in range(max_depth):
        nxt = []
        for directory in frontier:
            try:
                nxt.extend(child for child in directory.iterdir()
                           if child.is_dir() and not child.name.startswith("."))
            except OSError:
                continue
        roots.extend(nxt)
        frontier = nxt
    found: dict[str, dict] = {}
    for root in roots:
        for kind, names in (("fossil-manifest", fossil_changes(root)), ("git", git_changes(root))):
            for name in names:
                if Path(name).suffix.lower() not in CODE_SUFFIXES:
                    continue
                relative = str((root / name).relative_to(source_dir))
                found.setdefault(relative, {"file": relative, "evidence": kind})
    if found:
        logger.info("tampered files (differ from in-tree record): %s", ", ".join(sorted(found)))
    return sorted(found.values(), key=lambda item: item["file"])
