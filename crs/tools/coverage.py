"""crs-coverage: coverage report for a corpus.

Replays the corpus through the coverage-instrumented harness, merges the raw
llvm profile, and emits an llvm-cov summary + line report.
"""

from __future__ import annotations

import argparse
import json
import hashlib
import os
import subprocess
import sys
from pathlib import Path

from crs.src.limits import Budget, bounded_run, env_int

from .common import (corpus_dir, have, require_harness, resolve_build_dir, run,
                     seed_from_boot)

# The target's coverage build may be instrumented by a different LLVM than the
# runner's default tools, and the profraw format is version-locked. Probe these
# llvm-profdata/llvm-cov variants and use the first that can read the profile.
_LLVM_SUFFIXES = ["", "-18", "-19", "-17", "-20", "-16", "-15"]


def _pick_llvm(profraw: Path, scratch: Path, execute):
    """Return (llvm-profdata, llvm-cov) able to read this profraw, or (None, None)."""
    for suf in _LLVM_SUFFIXES:
        profdata_tool, cov_tool = f"llvm-profdata{suf}", f"llvm-cov{suf}"
        if not have(profdata_tool) or not have(cov_tool):
            continue
        r = execute([profdata_tool, "merge", "-sparse", str(profraw), "-o", str(scratch)], check=False)
        if r.returncode == 0:
            return profdata_tool, cov_tool
    return None, None


def _generate_native(harness: str, corpus: Path, *, build_dir, out_dir: Path, timeout: int) -> Path:
    budget = Budget(timeout)
    def execute(argv, check=True):
        result = bounded_run(argv, timeout=budget.remaining(timeout), env=dict(os.environ))
        if check and result.returncode:
            raise SystemExit(f"coverage command failed ({result.returncode}): {result.stderr}")
        return result
    bd = resolve_build_dir("coverage", build_dir)
    hb = require_harness(bd, harness)
    out_dir.mkdir(parents=True, exist_ok=True)

    profdata = out_dir / f"{harness}.profdata"
    profdata.unlink(missing_ok=True)
    for stale in out_dir.glob(f"{harness}.*.profraw"):
        stale.unlink(missing_ok=True)
    profraws, skipped = _collect_profiles(hb, corpus, out_dir=out_dir, harness=harness,
                                          budget=budget)
    if not profraws:
        raise SystemExit("coverage replay produced no profile (is this a coverage build?)")
    if skipped:
        print(f"[crs-coverage] {skipped} corpus input(s) skipped (crash/exit/timeout in the "
              f"coverage build); profile covers the rest", file=sys.stderr)

    profdata_tool, cov_tool = _pick_llvm(profraws[0], profdata, execute)
    if profdata_tool is None:
        raise SystemExit(
            "no compatible llvm-profdata found for this profile version; "
            "install the llvm-NN matching the coverage build's clang"
        )
    assert cov_tool is not None  # paired with profdata_tool by _pick_llvm

    execute([profdata_tool, "merge", "-sparse", *map(str, profraws), "-o", str(profdata)])

    # Per-file + total numbers from JSON (robust vs. the wide, wrapping text table).
    files, totals = _cov_export(cov_tool, hb, profdata, execute=execute)
    # Annotate only PROJECT source the harness actually REACHED (covered > 0).
    # This is a reachability guard: a 0%-coverage file may be genuinely
    # unreachable from this harness, not a gap worth chasing — coverage can't
    # distinguish "not hit yet" from "can't be hit", so we don't surface it as a
    # target. Order by MISSED lines (count - covered) so the biggest reachable
    # gaps lead; fully-covered files sort to the bottom (missed = 0). (A full
    # `llvm-cov show` would also dump 0%-coverage files and system headers — noise.)
    gap_files = sorted(
        (f for f in files if f["covered"] > 0 and _is_project_src(f["name"])),
        key=lambda f: (f["count"] - f["covered"], -f["pct"]), reverse=True)

    full_report = execute([cov_tool, "report", str(hb), f"-instr-profile={profdata}"])

    # Annotate ALL reached project files (no cap) — biggest gap first.
    show_files = [f["name"] for f in gap_files]
    detail = execute([cov_tool, "show", str(hb), f"-instr-profile={profdata}",
                  "-format=text", "-use-color=0", *show_files]) \
        if show_files else None

    report_txt = out_dir / f"{harness}.coverage.txt"
    report_txt.write_text(
        (full_report.stdout or "")
        + "\n\n=== line annotations (reached project files, biggest gap first) ===\n"
        + (detail.stdout if detail else "(no reached project source)\n"))

    original = require_harness(resolve_build_dir("asan", None), harness)
    (out_dir / f"{harness}.coverage.json").write_text(json.dumps({
        "harness": harness, "build_id": hashlib.sha256(original.read_bytes()).hexdigest(),
        "files": files, "totals": totals, "status": "measured",
    }))
    _print_native_summary(harness, totals, gap_files)
    print(f"[crs-coverage] full report (summary + annotations) -> {report_txt}")
    return report_txt


def _corpus_inputs(corpus: Path, maximum: int) -> list[Path]:
    """Newest `maximum` regular corpus files (deterministic order)."""
    files = []
    for path in corpus.iterdir():
        try:
            if path.is_file() and not path.name.startswith("."):
                files.append((path.stat().st_mtime, path.name, path))
        except OSError:
            continue
    files.sort(key=lambda item: (-item[0], item[1]))
    return [item[2] for item in files[:maximum]]


def _collect_profiles(hb: Path, corpus: Path, *, out_dir: Path, harness: str,
                      budget: Budget) -> tuple[list[Path], int]:
    """Replay the corpus in chunks and keep every profile that was produced.

    One process over the whole corpus (`-runs=0 <dir>`) died in every v3 run: the
    default 2 GiB RSS limit, or a single input that exits or crashes, lost the
    whole measurement. Chunks are replayed with an explicit limit; a failing chunk
    is bisected so only the offending inputs are skipped.
    """
    chunk_size = env_int("CRS_COVERAGE_CHUNK", 400, 1, 100000)
    rss = env_int("CRS_COVERAGE_RSS_LIMIT_MB", 8192, 0, 262144)
    unit_timeout = env_int("CRS_COVERAGE_UNIT_TIMEOUT", 25, 1, 600)
    maximum = env_int("CRS_COVERAGE_MAX_INPUTS", 20000, 1, 10**7)
    inputs = _corpus_inputs(corpus, maximum)
    flags = [f"-rss_limit_mb={rss}", f"-timeout={unit_timeout}", "-detect_leaks=0",
             "-close_fd_mask=3"]
    profraws: list[Path] = []
    skipped = 0
    counter = 0

    def replay(files: list[Path]) -> bool:
        nonlocal counter
        counter += 1
        raw = out_dir / f"{harness}.{counter:05d}.profraw"
        try:
            result = bounded_run([hb, *map(str, files), *flags],
                                 timeout=max(1, budget.remaining(unit_timeout * len(files) + 30)),
                                 env={**os.environ, "LLVM_PROFILE_FILE": str(raw)})
        except subprocess.TimeoutExpired:
            raw.unlink(missing_ok=True)
            return False
        if result.returncode == 0 and raw.exists():
            profraws.append(raw)
            return True
        raw.unlink(missing_ok=True)
        return False

    pending: list[list[Path]] = [inputs[i:i + chunk_size] for i in range(0, len(inputs), chunk_size)]
    while pending:
        if budget.expired():
            skipped += sum(len(chunk) for chunk in pending)
            break
        chunk = pending.pop()
        if replay(chunk):
            continue
        if len(chunk) == 1:
            skipped += 1
            continue
        middle = len(chunk) // 2
        pending.append(chunk[:middle])
        pending.append(chunk[middle:])
    return profraws, skipped


# Coverage-mapping paths for the harness's own project live under /src; skip the
# toolchain/system headers that pad the report with `#define` noise.
_SYS_PREFIXES = ("/usr/", "/lib/", "/opt/", "/work/llvm", "/src/llvm-project")


def _is_project_src(path: str) -> bool:
    return bool(path) and not path.startswith(_SYS_PREFIXES)


def _cov_export(cov_tool: str, hb: Path, profdata: Path, *, timeout: int = 300, execute=None):
    """Return (per-file list, totals dict) via `llvm-cov export -summary-only`."""
    argv = [cov_tool, "export", str(hb), f"-instr-profile={profdata}"]
    r = execute(argv) if execute else run(argv, timeout=timeout)
    if r.returncode:
        raise SystemExit(f"llvm-cov export failed: {r.stderr}")
    try:
        data = json.loads(r.stdout or "{}")["data"][0]
    except (ValueError, KeyError, IndexError):
        raise SystemExit("llvm-cov returned missing or malformed coverage data")
    files = []
    for f in data.get("files", []):
        ln = (f.get("summary") or {}).get("lines") or {}
        files.append({"name": f.get("filename", ""),
                      "covered": ln.get("covered", 0), "count": ln.get("count", 0),
                      "pct": ln.get("percent", 0.0), "segments": f.get("segments", []),
                      "regions": f.get("regions", [])})
    return files, data.get("totals", {})


def _print_native_summary(harness: str, totals: dict, gap_files: list) -> None:
    ln = totals.get("lines", {}); rg = totals.get("regions", {}); fn = totals.get("functions", {})
    print(f"[crs-coverage] {harness}: lines {ln.get('percent', 0):.1f}% "
          f"({ln.get('covered', 0)}/{ln.get('count', 0)}), "
          f"regions {rg.get('percent', 0):.1f}%, functions {fn.get('percent', 0):.1f}%")
    print(f"[crs-coverage] {len(gap_files)} reached project file(s); biggest gaps "
          f"(reached, but most lines still missed):")
    for f in gap_files[:12]:
        rel = f["name"].split("/src/", 1)[-1]
        missed = f["count"] - f["covered"]
        print(f"    {rel:<46} {f['pct']:5.1f}%  ({missed} missed of {f['count']} lines)")
    print(f"[crs-coverage] full per-file table + line annotations for ALL "
          f"{len(gap_files)} reached file(s) in the report.")


def per_input_line_coverage(harness: str, inputs: list[Path], source_files: list[str], *,
                            build_dir=None, timeout: int = 60) -> dict[str, int]:
    """Covered lines in `source_files` for each input run alone (R-24 closest input).

    Bounded by `timeout` overall; inputs that crash or time out are skipped.
    """
    import tempfile
    budget = Budget(timeout)
    hb = require_harness(resolve_build_dir("coverage", build_dir), harness)
    wanted = [name.replace("\\", "/").lstrip("./") for name in source_files if name]
    scores: dict[str, int] = {}
    tools = (None, None)
    with tempfile.TemporaryDirectory(prefix="crs-closest-") as scratch:
        for index, path in enumerate(inputs):
            if budget.expired() or not wanted:
                break
            raw = Path(scratch) / f"{index}.profraw"
            data = Path(scratch) / f"{index}.profdata"
            try:
                run_result = bounded_run([hb, str(path)], timeout=max(1, budget.remaining(25)),
                                         env={**os.environ, "LLVM_PROFILE_FILE": str(raw)})
            except subprocess.TimeoutExpired:
                continue
            if run_result.returncode or not raw.exists():
                continue
            execute = lambda argv, check=True: bounded_run(argv, timeout=max(1, budget.remaining(60)))
            if tools[0] is None:
                tools = _pick_llvm(raw, data, execute)
                if tools[0] is None:
                    break
            try:
                if execute([tools[0], "merge", "-sparse", str(raw), "-o", str(data)]).returncode:
                    continue
                exported = execute([tools[1], "export", "-summary-only", str(hb), f"-instr-profile={data}"])
            except subprocess.TimeoutExpired:
                break
            try:
                files = json.loads(exported.stdout or "{}")["data"][0].get("files", [])
            except (ValueError, KeyError, IndexError):
                continue
            covered = 0
            for item in files:
                name = str(item.get("filename", ""))
                if any(name.endswith("/" + want) or name == want for want in wanted):
                    covered += int(((item.get("summary") or {}).get("lines") or {}).get("covered", 0))
            scores[str(path)] = covered
    return scores


def _matches_source(left: str, right: str) -> bool:
    left = left.replace("\\", "/").lstrip("./")
    right = right.replace("\\", "/").lstrip("./")
    return bool(left and right) and (left == right or left.endswith("/" + right)
                                    or right.endswith("/" + left))


def target_line_progress(files: list[dict], target_file: str,
                         target_line: int | None) -> dict:
    """Return compact reachability for one source target from llvm-cov export data.

    Coverage is steering evidence only. A covered region can mark a target as reached,
    but it never makes an input a PoV.
    """
    item = next((entry for entry in files
                 if _matches_source(str(entry.get("name", "")), target_file)), None)
    if item is None:
        return {"status": "unknown", "reached": None,
                "nearest_reached_line": None, "distance": None}
    if not isinstance(target_line, int) or target_line <= 0:
        reached = int(item.get("covered", 0)) > 0
        return {"status": "file-reached" if reached else "unreached", "reached": reached,
                "nearest_reached_line": None, "distance": None}

    ranges: list[tuple[int, int]] = []
    for region in item.get("regions", []):
        if not isinstance(region, list) or len(region) < 5:
            continue
        start, end, count = region[0], region[2], region[4]
        if isinstance(start, int) and isinstance(end, int) and isinstance(count, int) and count > 0:
            ranges.append((start, max(start, end)))
    # Some llvm-cov exports omit regions in summary-shaped fixtures. Segments still
    # provide conservative reached-line evidence.
    for segment in item.get("segments", []):
        if (isinstance(segment, list) and len(segment) >= 4 and
                isinstance(segment[0], int) and isinstance(segment[2], int) and
                segment[2] > 0 and bool(segment[3])):
            ranges.append((segment[0], segment[0]))
    if any(start <= target_line <= end for start, end in ranges):
        return {"status": "reached", "reached": True,
                "nearest_reached_line": target_line, "distance": 0}
    preceding = [min(end, target_line - 1) for start, end in ranges if start < target_line]
    nearest = max(preceding) if preceding else None
    return {"status": "approaching" if nearest is not None else "unreached",
            "reached": False, "nearest_reached_line": nearest,
            "distance": target_line - nearest if nearest is not None else None}


def per_input_target_coverage(harness: str, inputs: list[Path], target_file: str,
                              target_line: int | None, *, build_dir=None,
                              timeout: int = 60) -> dict[str, dict]:
    """Measure bounded per-input progress toward one exact source target."""
    import tempfile
    budget = Budget(timeout)
    hb = require_harness(resolve_build_dir("coverage", build_dir), harness)
    results: dict[str, dict] = {}
    tools = (None, None)
    with tempfile.TemporaryDirectory(prefix="crs-target-") as scratch:
        for index, path in enumerate(inputs):
            if budget.expired():
                break
            raw = Path(scratch) / f"{index}.profraw"
            data = Path(scratch) / f"{index}.profdata"
            try:
                run_result = bounded_run([hb, str(path)], timeout=max(1, budget.remaining(25)),
                    env={**os.environ, "LLVM_PROFILE_FILE": str(raw)})
            except subprocess.TimeoutExpired:
                continue
            if run_result.returncode or not raw.exists():
                continue
            execute = lambda argv: bounded_run(argv, timeout=max(1, budget.remaining(60)))
            if tools[0] is None:
                tools = _pick_llvm(raw, data, lambda argv, check=False: execute(argv))
                if tools[0] is None:
                    break
            try:
                if execute([tools[0], "merge", "-sparse", str(raw), "-o", str(data)]).returncode:
                    continue
                exported = execute([tools[1], "export", str(hb), f"-instr-profile={data}"])
            except subprocess.TimeoutExpired:
                break
            if exported.returncode:
                continue
            try:
                raw_files = json.loads(exported.stdout or "{}")["data"][0].get("files", [])
            except (ValueError, KeyError, IndexError):
                continue
            files = []
            for entry in raw_files:
                lines = (entry.get("summary") or {}).get("lines") or {}
                files.append({"name": entry.get("filename", ""),
                    "covered": int(lines.get("covered", 0)),
                    "regions": entry.get("regions", []), "segments": entry.get("segments", [])})
            progress = target_line_progress(files, target_file, target_line)
            progress["covered_lines_in_file"] = next((item["covered"] for item in files
                if _matches_source(str(item.get("name", "")), target_file)), 0)
            results[str(path)] = progress
    return results


def _export_input(hb: Path, path: Path, budget: Budget, tools: list | None = None):
    """Run one input on the coverage build and return (files, tools) from llvm-cov export."""
    import tempfile
    with tempfile.TemporaryDirectory(prefix="crs-trace-") as scratch:
        raw = Path(scratch) / "in.profraw"
        data = Path(scratch) / "in.profdata"
        try:
            run_result = bounded_run([hb, str(path)], timeout=max(1, budget.remaining(25)),
                                     env={**os.environ, "LLVM_PROFILE_FILE": str(raw)})
        except subprocess.TimeoutExpired:
            return None, tools
        if not raw.exists():
            return None, tools
        _ = run_result
        execute = lambda argv: bounded_run(argv, timeout=max(1, budget.remaining(60)))
        if not tools or tools[0] is None:
            tools = list(_pick_llvm(raw, data, lambda argv, check=False: execute(argv)))
            if tools[0] is None:
                return None, tools
        if execute([tools[0], "merge", "-sparse", str(raw), "-o", str(data)]).returncode:
            return None, tools
        exported = execute([tools[1], "export", str(hb), f"-instr-profile={data}"])
        if exported.returncode:
            return None, tools
        try:
            raw_files = json.loads(exported.stdout or "{}")["data"][0].get("files", [])
        except (ValueError, KeyError, IndexError):
            return None, tools
        files = [{"name": entry.get("filename", ""),
                  "covered": int(((entry.get("summary") or {}).get("lines") or {}).get("covered", 0)),
                  "regions": entry.get("regions", []), "segments": entry.get("segments", [])}
                 for entry in raw_files]
        return files, tools


def _function_executed(files: list[dict], file: str, start: int, end: int) -> bool:
    """True when any covered region/segment of `file` overlaps [start, end]."""
    item = next((entry for entry in files if _matches_source(str(entry.get("name", "")), file)), None)
    if item is None:
        return False
    for region in item.get("regions", []):
        if isinstance(region, list) and len(region) >= 5 and isinstance(region[4], int) and region[4] > 0:
            rs, re_ = region[0], region[2]
            if isinstance(rs, int) and isinstance(re_, int) and rs <= end and re_ >= start:
                return True
    for segment in item.get("segments", []):
        if (isinstance(segment, list) and len(segment) >= 4 and isinstance(segment[0], int)
                and isinstance(segment[2], int) and segment[2] > 0 and bool(segment[3])
                and start <= segment[0] <= end):
            return True
    return False


def chain_execution(files: list[dict], spans: list[tuple]) -> dict:
    """Pure: which route functions ran and the first that did not.

    `spans` are (function, file, start_line, end_line) in route order
    (harness-side first). Execution feedback instead of speculation: the
    answer a weak model needs after a candidate did not crash is "it never got
    past X", not another reading pass.
    """
    executed: list[str] = []
    first_unreached: str | None = None
    for function, file, start, end in spans:
        if _function_executed(files, str(file), int(start), int(end)):
            executed.append(str(function))
        elif first_unreached is None:
            first_unreached = str(function)
    return {"executed": executed, "first_unreached": first_unreached,
            "route": [str(s[0]) for s in spans]}


def trace_functions(harness: str, input_path: Path, spans: list[tuple], *,
                    build_dir=None, timeout: int = 90) -> dict | None:
    """Run one input on the coverage build and report route execution (see chain_execution)."""
    budget = Budget(timeout)
    hb = require_harness(resolve_build_dir("coverage", build_dir), harness)
    files, _tools = _export_input(hb, Path(input_path), budget)
    if files is None:
        return None
    result = chain_execution(files, spans)
    result["input"] = str(input_path)
    return result


def generate(harness: str, corpus: Path, *, build_dir=None,
             out_dir: Path = Path("/work/coverage-report"), timeout: int = 900) -> Path:
    """Run coverage over `corpus`; write report to out_dir; return its path."""
    return _generate_native(harness, corpus, build_dir=build_dir, out_dir=out_dir, timeout=timeout)


def _trace_cli(args) -> int:
    from crs.src.call_graph import CallGraph
    graph_path = Path(os.environ.get("CRS_CALLGRAPH_PATH", "/work/agent/state/call-graph.json"))
    graph = CallGraph.load(graph_path)
    if args.trace_functions:
        names = [n.strip() for n in args.trace_functions.split(",") if n.strip()]
    elif args.trace_target:
        if graph is None:
            print(f"crs-coverage: no call graph at {graph_path}; pass --trace-functions", file=sys.stderr)
            return 2
        names = graph.shortest_chain(args.trace_target) or [args.trace_target]
    else:
        print("crs-coverage: --trace-input needs --trace-target or --trace-functions", file=sys.stderr)
        return 2
    spans = []
    for name in names:
        where = graph.span(name) if graph is not None else None
        if where is None:
            print(f"  (no definition span for {name}; skipped)", file=sys.stderr)
            continue
        spans.append((name, where[0], where[1], where[2]))
    if not spans:
        print("crs-coverage: none of the functions have a known span", file=sys.stderr)
        return 2
    result = trace_functions(args.harness, args.trace_input, spans,
                             build_dir=args.build_dir, timeout=min(args.timeout, 300))
    if result is None:
        print("crs-coverage: trace failed (coverage build missing or input timed out) — unknown",
              file=sys.stderr)
        return 1
    print(f"input: {result['input']}")
    print("route: " + " -> ".join(result["route"]))
    print("executed: " + (" -> ".join(result["executed"]) or "(none of the route)"))
    print("first unreached: " + (result["first_unreached"] or "none — the whole route executed; "
                                                             "the blocker is inside the last function"))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="crs-coverage", description="Generate an llvm-cov coverage report for a corpus.")
    ap.add_argument("--harness", default=os.environ.get("OSS_CRS_TARGET_HARNESS"),
                    help="Harness binary name (default: $OSS_CRS_TARGET_HARNESS)")
    ap.add_argument("--corpus", type=Path, default=None,
                    help="Directory of inputs to replay (default: canonical "
                         "/artifacts/corpus/<harness>, seeded from boot seeds)")
    ap.add_argument("--build-dir", default=None, help="Dir with coverage harness (default: coverage build via libCRS)")
    ap.add_argument("--out-dir", type=Path, default=Path("/work/coverage-report"))
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--trace-input", type=Path, default=None,
                    help="Instead of a corpus report: run ONE input and say which functions on the "
                         "static route to --trace-target it executes, and the first it never reaches")
    ap.add_argument("--trace-target", default=None,
                    help="Function the route ends at (route = harness call chain from crs-src)")
    ap.add_argument("--trace-functions", default=None,
                    help="Comma-separated functions to check instead of a computed route")
    args = ap.parse_args(argv)
    if not args.harness:
        print("crs-coverage: no harness (pass --harness <H> or set $OSS_CRS_TARGET_HARNESS)",
              file=sys.stderr)
        return 2
    if args.trace_input is not None:
        return _trace_cli(args)

    corpus = args.corpus or corpus_dir(args.harness)
    # Make sure the pool reflects at least the boot seeds before measuring.
    seed_from_boot(corpus)
    if not corpus.exists() or not any(p.is_file() for p in corpus.iterdir()):
        print(f"corpus is empty: {corpus} — run `crs-fuzz start` "
              f"first, or pass --corpus <dir>", file=sys.stderr)
        return 2
    generate(args.harness, corpus, build_dir=args.build_dir, out_dir=args.out_dir, timeout=args.timeout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
