"""crs-src — program facts for workers, from the Finder's static call graph.

Usage:
  crs-src def NAME            definition location and the function body (bounded)
  crs-src callers NAME        functions that call NAME (bounded)
  crs-src callees NAME        in-project functions NAME calls (bounded)
  crs-src chain NAME          shortest static route harness -> NAME, or "unknown"
  crs-src reach FILE:LINE     the function enclosing FILE:LINE and its route
  crs-src roots               the functions the harness calls directly

Why: the systems that find bugs regardless of model strength expose precomputed
caller/callee/reachability facts as narrow tools (FuzzingBrain V2's MCP tools;
Theori replaced generic shell access with read_definition/find_references after
one grep flooded 9 MB into a session). The graph is built once at boot by the
controller (`/work/agent/state/call-graph.json`); this CLI only reads it, so a
call costs milliseconds and never reads the whole tree into the context.
Output is capped; an ambiguous or unknown name gets a short error with the
nearest matches instead of silence. A route marked "unknown" means the static
graph could not place the function (indirect call); it is not "unreachable".
"""
from __future__ import annotations

import argparse
import difflib
import os
import sys
from pathlib import Path

from crs.src.call_graph import CallGraph, build_call_graph, harness_roots

DEFAULT_GRAPH = Path(os.environ.get("CRS_CALLGRAPH_PATH", "/work/agent/state/call-graph.json"))
SOURCE_DIR = Path(os.environ.get("CRS_SOURCE_DIR", "/src"))
MAX_LINES = int(os.environ.get("CRS_SRC_MAX_LINES", "60"))
MAX_ITEMS = int(os.environ.get("CRS_SRC_MAX_ITEMS", "30"))


def _load_graph(path: Path = DEFAULT_GRAPH) -> CallGraph | None:
    graph = CallGraph.load(path)
    if graph is not None and graph.definitions:
        return graph
    # No persisted graph (e.g. tool probe outside a run): build a bounded one.
    try:
        from crs.src.area_planner import detect_project_root
        harness = os.environ.get("OSS_CRS_TARGET_HARNESS", "")
        project = detect_project_root(SOURCE_DIR, harness) if SOURCE_DIR.exists() else None
        graph = build_call_graph(SOURCE_DIR, project)
        if harness:
            graph.reachable_depths(harness_roots(SOURCE_DIR, harness, project))
        return graph if graph.definitions else None
    except Exception:  # noqa: BLE001 - a tool must fail with a message, not a trace
        return None


def _suggest(graph: CallGraph, name: str) -> str:
    near = difflib.get_close_matches(name, list(graph.definitions), n=5, cutoff=0.6)
    return f" Did you mean: {', '.join(near)}?" if near else ""


def cmd_def(graph: CallGraph, name: str) -> int:
    where = graph.span(name)
    if where is None:
        print(f"crs-src: no definition for '{name}' in the project graph.{_suggest(graph, name)}",
              file=sys.stderr)
        return 2
    file, start, end = where
    depth = graph.depth_of(name)
    print(f"{name}: {file}:{start}-{end}" + (f"  (depth {depth} from the harness)" if depth is not None
                                              else "  (no static route from the harness; may be indirect)"))
    path = SOURCE_DIR / file
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        print("  (source not readable here)")
        return 0
    body = lines[start - 1:end]
    shown = body[:MAX_LINES]
    for offset, text in enumerate(shown, start):
        print(f"{offset:6d}: {text}")
    if len(body) > len(shown):
        print(f"  … {len(body) - len(shown)} more lines; use `sed -n '{start + len(shown)},{end}p' "
              f"{path}` for the rest")
    return 0


def cmd_callers(graph: CallGraph, name: str) -> int:
    if name not in graph.definitions:
        print(f"crs-src: unknown function '{name}'.{_suggest(graph, name)}", file=sys.stderr)
        return 2
    callers = graph.callers_of(name)
    if not callers:
        print(f"{name}: no in-project callers found (harness root, indirect call, or macro)")
        return 0
    for caller in callers[:MAX_ITEMS]:
        file, line, _end = graph.definitions.get(caller, ("?", 0, 0))
        depth = graph.depth_of(caller)
        print(f"  {caller}  {file}:{line}" + (f"  depth {depth}" if depth is not None else ""))
    if len(callers) > MAX_ITEMS:
        print(f"  … {len(callers) - MAX_ITEMS} more callers")
    return 0


def cmd_callees(graph: CallGraph, name: str) -> int:
    if name not in graph.definitions:
        print(f"crs-src: unknown function '{name}'.{_suggest(graph, name)}", file=sys.stderr)
        return 2
    callees = sorted(graph.edges.get(name, ()))
    if not callees:
        print(f"{name}: calls no in-project functions (leaf, or only library/indirect calls)")
        return 0
    for callee in callees[:MAX_ITEMS]:
        file, line, _end = graph.definitions.get(callee, ("?", 0, 0))
        print(f"  {callee}  {file}:{line}")
    if len(callees) > MAX_ITEMS:
        print(f"  … {len(callees) - MAX_ITEMS} more callees")
    return 0


def cmd_chain(graph: CallGraph, name: str) -> int:
    if name not in graph.definitions:
        print(f"crs-src: unknown function '{name}'.{_suggest(graph, name)}", file=sys.stderr)
        return 2
    chain = graph.shortest_chain(name)
    if not chain:
        print(f"{name}: route unknown — no static call path from the harness roots "
              f"({', '.join(graph.roots[:6]) or 'none'}). Reached through a function pointer or "
              "a registration table is likely; check who stores its address (crs-src callers "
              "shows direct calls only).")
        return 0
    print("harness -> " + " -> ".join(chain))
    for step in chain:
        file, line, _end = graph.definitions.get(step, ("?", 0, 0))
        print(f"  {step}  {file}:{line}")
    return 0


def cmd_reach(graph: CallGraph, location: str) -> int:
    if ":" not in location:
        print("crs-src: reach wants FILE:LINE", file=sys.stderr)
        return 2
    file, _, line_text = location.rpartition(":")
    try:
        line = int(line_text)
    except ValueError:
        print("crs-src: reach wants FILE:LINE", file=sys.stderr)
        return 2
    file = file.lstrip("./")
    enclosing = [name for name, (f, s, e) in graph.definitions.items()
                 if (f == file or f.endswith("/" + file)) and s <= line <= e]
    if not enclosing:
        print(f"{location}: no known function spans that line (header, macro, or outside the project)")
        return 0
    name = enclosing[0]
    print(f"{location} is inside {name}")
    return cmd_chain(graph, name)


def cmd_roots(graph: CallGraph, _unused: str = "") -> int:
    if not graph.roots:
        print("no harness roots recorded (graph built without a harness)")
        return 0
    for root in graph.roots[:MAX_ITEMS]:
        file, line, _end = graph.definitions.get(root, ("?", 0, 0))
        print(f"  {root}  {file}:{line}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="crs-src", description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["def", "callers", "callees", "chain", "reach", "roots"])
    ap.add_argument("name", nargs="?", default="")
    ap.add_argument("--graph", type=Path, default=DEFAULT_GRAPH)
    args = ap.parse_args(argv)
    graph = _load_graph(args.graph)
    if graph is None:
        print(f"crs-src: no call graph available (expected {args.graph}); facts unknown", file=sys.stderr)
        return 1
    if args.command != "roots" and not args.name:
        print(f"crs-src: {args.command} needs a name", file=sys.stderr)
        return 2
    handler = {"def": cmd_def, "callers": cmd_callers, "callees": cmd_callees,
               "chain": cmd_chain, "reach": cmd_reach, "roots": cmd_roots}[args.command]
    return handler(graph, args.name)


if __name__ == "__main__":
    raise SystemExit(main())
