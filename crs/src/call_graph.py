"""Deterministic C/C++ call graph and harness reachability.

Why this exists (2026-11-03). The v1/v2/v3 runs show the finder found a CPV only
when the model reasoned out, unaided, which function the harness could reach and
how. The systems that find bugs regardless of model strength (FuzzingBrain V2,
ATLANTIS/BULLSEYE) do not ask the model that: they precompute caller/callee
edges and reachability from the fuzzer entry and hand the agent a located,
pre-framed experiment. FuzzingBrain V2's top static fact is exactly
``reached_by_fuzzers`` + ``call_depth`` by BFS from the harness.

This module builds that fact with a bounded single-pass scan (no compiler, no
CodeQL — CodeQL returned zero findings in every v3 run). It is a best-effort
over-approximation used only to *steer* the search and *frame* a worker's task;
it never decides what is a bug. Indirect calls are the known blind spot
(SeedSmith); a function registered only through a function pointer still gets an
area, it just will not appear on a static chain, so reachability is reported as
"unknown", never "unreachable".
"""
from __future__ import annotations

import os
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from crs.src.area_planner import (_bounded_source_paths, _C_KEYWORDS, _LIBC_CALLS,
                                   find_harness_source, harness_callees)

# A function definition: a line that names an identifier, closes its parameter
# list and opens a body. Parameter lists may wrap, so the body-open brace can be
# on a later line; we confirm it while scanning. Rejects calls and prototypes.
_DEFN = re.compile(r"^[ \t]*(?:[A-Za-z_][\w \t\*]*?[ \t\*])?([A-Za-z_]\w{2,})[ \t]*\(")
_CALL = re.compile(r"\b([A-Za-z_]\w{2,})[ \t]*\(")
_IGNORED = _C_KEYWORDS | _LIBC_CALLS


@dataclass
class CallGraph:
    definitions: dict[str, tuple[str, int, int]] = field(default_factory=dict)  # func -> (relpath, line, end_line)
    edges: dict[str, set[str]] = field(default_factory=dict)                    # func -> callees defined in-project
    _depth: dict[str, int] = field(default_factory=dict)
    roots: tuple[str, ...] = ()

    # --- persistence: the worker-side `crs-src` tool and the chain trace load this ---
    def to_json(self) -> dict:
        return {
            "version": 1,
            "roots": list(self.roots),
            "definitions": {name: list(where) for name, where in self.definitions.items()},
            "edges": {name: sorted(callees) for name, callees in self.edges.items() if callees},
            "depth": dict(self._depth),
        }

    @classmethod
    def from_json(cls, data: dict) -> "CallGraph":
        graph = cls()
        graph.roots = tuple(data.get("roots") or ())
        for name, where in (data.get("definitions") or {}).items():
            if isinstance(where, list) and len(where) >= 2:
                line = int(where[1])
                end = int(where[2]) if len(where) > 2 else line
                graph.definitions[name] = (str(where[0]), line, end)
        graph.edges = {name: set(callees) for name, callees in (data.get("edges") or {}).items()}
        graph._depth = {name: int(d) for name, d in (data.get("depth") or {}).items()}
        return graph

    def save(self, path: Path) -> None:
        import json
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.to_json(), sort_keys=True))
        tmp.replace(path)

    @classmethod
    def load(cls, path: Path) -> "CallGraph | None":
        import json
        try:
            return cls.from_json(json.loads(Path(path).read_text()))
        except (OSError, ValueError, TypeError):
            return None

    def callers_of(self, function: str) -> list[str]:
        return sorted(caller for caller, callees in self.edges.items() if function in callees)

    def span(self, function: str) -> tuple[str, int, int] | None:
        return self.definitions.get(function)

    def reachable_depths(self, roots: list[str]) -> dict[str, int]:
        """BFS depth of every project function from any root; absent = not statically reached."""
        self.roots = tuple(roots)
        depth: dict[str, int] = {}
        queue: deque[tuple[str, int]] = deque()
        for root in roots:
            if root in self.definitions and root not in depth:
                depth[root] = 0
                queue.append((root, 0))
        while queue:
            name, d = queue.popleft()
            for callee in sorted(self.edges.get(name, ())):
                if callee in self.definitions and callee not in depth:
                    depth[callee] = d + 1
                    queue.append((callee, d + 1))
        self._depth = depth
        return depth

    def depth_of(self, function: str) -> int | None:
        return self._depth.get(function)

    def shortest_chain(self, function: str) -> list[str]:
        """A shortest root->function path by names, or [] if not statically reached.

        Rebuilt from the recorded depths with a greedy predecessor walk; good
        enough to show the worker the route, not a verified trace.
        """
        if function not in self._depth:
            return []
        chain = [function]
        current = function
        guard = 0
        while self._depth.get(current, 0) > 0 and guard < 64:
            guard += 1
            target = self._depth[current] - 1
            prev = next((caller for caller, callees in sorted(self.edges.items())
                         if current in callees and self._depth.get(caller) == target), None)
            if prev is None:
                break
            chain.append(prev)
            current = prev
        return list(reversed(chain))


def _body_calls(lines: list[str], start: int, max_lines: int) -> tuple[set[str], int]:
    """Callees named between the body-open brace at/after `start` and its close.

    Brace-balanced, bounded to `max_lines`. Returns (callees, index after body).
    """
    calls: set[str] = set()
    depth = 0
    opened = False
    index = start
    limit = min(len(lines), start + max_lines)
    while index < limit:
        line = lines[index]
        for name in _CALL.findall(line):
            if name not in _IGNORED and not name.startswith(("LLVMFuzzer", "__")):
                calls.add(name)
        depth += line.count("{") - line.count("}")
        if "{" in line:
            opened = True
        if opened and depth <= 0:
            index += 1
            break
        index += 1
    return calls, index


def build_call_graph(source_dir: Path, project_dir: Path | None = None, *,
                     max_files: int | None = None, max_file_bytes: int | None = None,
                     max_functions: int = 40000, max_body_lines: int = 4000) -> CallGraph:
    """Single-pass, bounded call graph over project sources. Never raises on bad input."""
    graph = CallGraph()
    if source_dir is None or not Path(source_dir).exists():
        return graph
    source_dir = Path(source_dir)
    if max_file_bytes is None:
        max_file_bytes = int(os.getenv("CRS_CALLGRAPH_MAX_FILE_BYTES",
                                       os.getenv("CRS_RECON_MAX_FILE_BYTES", str(16 * 1024 * 1024))))
    if max_files is None:
        max_files = int(os.getenv("CRS_CALLGRAPH_MAX_FILES", "4000"))
    roots = [project_dir] if project_dir else None
    for path in _bounded_source_paths(source_dir, roots=roots, maximum=max_files):
        if path.suffix.lower() in {".h", ".hh", ".hpp"}:
            continue  # definitions live in .c/.cc; headers hold prototypes
        try:
            if path.stat().st_size > max_file_bytes:
                continue
            lines = path.read_text(errors="replace").splitlines()
        except OSError:
            continue
        try:
            relative = str(path.relative_to(source_dir))
        except ValueError:
            relative = str(path)
        index = 0
        n = len(lines)
        while index < n and len(graph.definitions) < max_functions:
            match = _DEFN.match(lines[index])
            name = match.group(1) if match else None
            # A definition opens a body within a few lines (param list may wrap);
            # a prototype ends in ';'. Peek ahead for the brace before the ';'.
            if name and name not in _IGNORED:
                window = "\n".join(lines[index:index + 6])
                brace = window.find("{")
                semi = window.find(";")
                if brace != -1 and (semi == -1 or brace < semi):
                    calls, nxt = _body_calls(lines, index, max_body_lines)
                    graph.definitions.setdefault(name, (relative, index + 1, max(index + 1, nxt)))
                    graph.edges.setdefault(name, set()).update(calls)
                    index = max(nxt, index + 1)
                    continue
            index += 1
    # Keep only edges that land on a function we actually have a definition for;
    # everything else is a library or indirect call and is not a static route.
    defined = set(graph.definitions)
    graph.edges = {fn: (callees & defined) for fn, callees in graph.edges.items()}
    return graph


def harness_roots(source_dir: Path, harness: str, project_dir: Path | None = None) -> list[str]:
    """The functions the harness calls directly — the BFS roots."""
    _path, text = find_harness_source(source_dir, harness, project_dir)
    return harness_callees(text) if text else []


def annotate_targets(targets: list[dict], graph: CallGraph) -> list[dict]:
    """Add `reachable`, `call_depth` and `call_chain` to each target that names a function.

    `reachable` is True (a static route exists), False stays unset — absence is
    "unknown", never "unreachable", because indirect calls are invisible here.
    """
    for target in targets:
        function = str(target.get("function") or "").strip()
        if not function:
            continue
        depth = graph.depth_of(function)
        if depth is None:
            target.setdefault("reachable", "unknown")
            continue
        target["reachable"] = True
        target["call_depth"] = depth
        chain = graph.shortest_chain(function)
        if chain:
            target["call_chain"] = " -> ".join(chain[:12])
    return targets
