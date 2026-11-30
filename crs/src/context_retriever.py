"""Path-safe, bounded source provenance for Finder worker task packets."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from crs.src.limits import env_int

_FRAME_LOCATION = re.compile(r"/src/([^:\s]+):(\d+)")
_DEFINITION = re.compile(r"^\s*(?:#\s*define|typedef|struct|enum|static\s+const)\b")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z_0-9]{2,}")
_CALL = re.compile(r"\b([A-Za-z_][A-Za-z_0-9]*)\s*\(")


class SourceContextRetriever:
    def __init__(self, source_dir: Path, build_id: str = ""):
        self.source_dir = source_dir.resolve()
        self.build_id = build_id
        self.max_bytes = env_int("CRS_WORKER_SOURCE_CONTEXT_BYTES", 32768, 1024, 131072)
        self.max_files = env_int("CRS_WORKER_SOURCE_CONTEXT_FILES", 3, 1, 10)
        self.lines_each = env_int("CRS_WORKER_SOURCE_CONTEXT_LINES", 160, 20, 500)
        # Amalgamations (sqlite3.c ~9 MB) must be readable: a 2 MiB default made
        # _resolve reject them, so a worker aimed at that area got no source at
        # all. Only bounded snippets reach the prompt (max_bytes), so the file
        # size only governs the line cache, not the context payload.
        self.max_source_file_bytes = env_int("CRS_SOURCE_READ_MAX_BYTES", 16 * 1024 * 1024,
                                             1024, 64 * 1024 * 1024)
        self._cache: dict[tuple, list[str]] = {}
        self.cache_hits = 0
        self.cache_misses = 0

    def _resolve(self, name: str) -> Path | None:
        relative = Path(name.lstrip("/"))
        if ".." in relative.parts:
            return None
        unresolved = self.source_dir / relative
        try:
            candidate = unresolved.resolve()
            if not candidate.is_relative_to(self.source_dir) or not candidate.is_file():
                return None
            cursor = self.source_dir
            for part in relative.parts:
                cursor = cursor / part
                if cursor.is_symlink():
                    return None
            if candidate.stat().st_size > self.max_source_file_bytes:
                return None
        except OSError:
            return None
        return candidate

    def _lines(self, path: Path) -> list[str]:
        stat = path.stat()
        key = (self.build_id, str(path), stat.st_size, stat.st_mtime_ns)
        if key in self._cache:
            self.cache_hits += 1
        else:
            self.cache_misses += 1
            self._cache[key] = path.read_text(errors="replace").splitlines()
            if len(self._cache) > 32:
                self._cache.pop(next(iter(self._cache)))
        return self._cache[key]

    def _identity(self, path: Path) -> str:
        stat = path.stat()
        raw = f"{self.build_id}:{path.relative_to(self.source_dir)}:{stat.st_size}:{stat.st_mtime_ns}"
        return hashlib.sha256(raw.encode()).hexdigest()

    @staticmethod
    def _function_line(lines: list[str], functions: list[str]) -> int:
        for function in functions:
            token = function.split("(", 1)[0].split()[-1] if function.strip() else ""
            if not token:
                continue
            pattern = re.compile(rf"\b{re.escape(token)}\s*\(")
            for index, line in enumerate(lines):
                if pattern.search(line):
                    return index
        return 0

    def _excerpt(self, path: Path, center: int, remaining: int,
                 findings: list[dict] | None = None,
                 functions: list[str] | None = None) -> dict | None:
        try:
            lines = self._lines(path)
            if not lines:
                return None
            center = min(max(0, center), len(lines) - 1)
            start = max(0, center - self.lines_each // 4)
            selected = lines[start:start + self.lines_each]
            snippet = "\n".join(selected)
            used = set(_IDENT.findall(snippet))
            definitions = [f"{index + 1}: {line}" for index, line in enumerate(lines)
                           if _DEFINITION.search(line) and used.intersection(_IDENT.findall(line))][:8]
            related = []
            targets = [name.split("(", 1)[0].split()[-1] for name in (functions or []) if name.strip()][:3]
            calls = [name for name in _CALL.findall(snippet)
                     if name not in {"if", "for", "while", "switch", "sizeof", "return"}][:6]
            for index, line in enumerate(lines):
                if start <= index < start + len(selected):
                    continue
                if any(re.search(rf"\b{re.escape(name)}\s*\(", line) for name in targets + calls):
                    related.append(f"{index + 1}: {line}")
                    if len(related) >= 6:
                        break
            if definitions:
                snippet += "\n\nRelevant type/macro/constant definitions:\n" + "\n".join(definitions)
            if related:
                snippet += "\n\nNearby caller/callee references (hypotheses, not a call graph):\n" + "\n".join(related)
            payload = snippet.encode(errors="replace")[:remaining]
            if not payload:
                return None
            relative = str(path.relative_to(self.source_dir))
            provenance = [item for item in (findings or [])[:32]
                          if item.get("file") == relative][:8]
            return {"path": relative, "start_line": start + 1,
                    "text": payload.decode(errors="replace"),
                    "source_identity": self._identity(path),
                    "definitions": definitions,
                    "caller_callee_hypotheses": related,
                    "length_and_ownership_provenance": provenance,
                    "recon_findings": provenance}
        except OSError:
            return None

    def retrieve(self, area: dict, findings: list[dict] | None = None) -> list[dict]:
        excerpts: list[dict] = []
        remaining = self.max_bytes
        for name in area.get("files", [])[:self.max_files]:
            path = self._resolve(str(name))
            if path is None:
                continue
            try:
                precise=next((item for item in area.get("target_locations",[])
                    if str(item.get("file", ""))==str(name) and isinstance(item.get("line"),int)),None)
                center=(int(precise["line"])-1 if precise else self._function_line(self._lines(path),
                    [str(item) for item in area.get("functions", [])]))
            except OSError:
                continue
            excerpt = self._excerpt(path, center, remaining, findings,
                [str(item) for item in area.get("functions", [])])
            if excerpt is None:
                continue
            excerpts.append(excerpt)
            remaining -= len(excerpt["text"].encode())
            if remaining <= 0:
                break
        return excerpts

    def retrieve_for_crash(self, manifestation: dict) -> list[dict]:
        """Retrieve at most three observed source-frame neighborhoods."""
        locations = [str(manifestation.get("faulting_location") or "")]
        locations += [str(frame) for frame in manifestation.get("project_frames", [])]
        seen: set[str] = set()
        excerpts: list[dict] = []
        remaining = min(self.max_bytes, 8192)
        for location in locations:
            match = _FRAME_LOCATION.search(location)
            if not match or match.group(1) in seen:
                continue
            seen.add(match.group(1))
            path = self._resolve(match.group(1))
            if path is None:
                continue
            excerpt = self._excerpt(path, int(match.group(2)) - 1, remaining)
            if excerpt is None:
                continue
            excerpts.append(excerpt)
            remaining -= len(excerpt["text"].encode())
            if remaining <= 0 or len(excerpts) >= self.max_files:
                break
        return excerpts
