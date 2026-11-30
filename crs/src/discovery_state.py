"""Durable append-only discovery frontier."""

from __future__ import annotations
import json
import hashlib
import re
import time
from pathlib import Path
from crs.src.area_planner import plan_areas
from crs.src.limits import env_float, env_int
from crs.src.schemas import atomic_write_json, validate_record

# Fuzzing engines and their support code that share /src with the target on the
# oss-fuzz builder image. None of these can hold a CPV; in the v3 sqlite3 runs
# 11 of 29 areas were fuzztest/centipede files.
_TOOLCHAIN_DIR_PREFIXES = (
    "aflplusplus/", "afl/", "afl++/", "compiler-rt/", "fuzztest/", "centipede/",
    "honggfuzz/", "libfuzzer/", "llvm-project/",
)
_TOOLCHAIN_BASENAME_PREFIXES = ("afl-", "afl_")
_TOOLCHAIN_EXACT_STEMS = frozenset({"libradamsa", "dlmalloc", "xxhash"})


def _is_function_name(name: str) -> bool:
    """Recon symbols must name a function, not a fragment like "unsigned char)"."""
    return bool(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*(?:::[A-Za-z_~][A-Za-z_0-9]*)*", name or ""))


class DiscoveryState:
    def __init__(self, root: Path, harness: str, source_dir: Path | None = None,
                 project_dir: Path | None = None):
        self.root = root
        self.harness = harness
        self.source_dir = source_dir
        self.project_dir = project_dir
        self.areas = []
        self.hypotheses = []
        self.reach_records = []
        self.found_families = []
        self.load_errors = {}
        self._dirty = True
        self.exhaustion_mark_seconds = env_int("CRS_EXHAUSTION_MARK_SECONDS", 1800, 300, 14400)
        self.vuln_score_cap = env_float("CRS_VULN_SCORE_CAP", 40.0, 1.0, 200.0)
        self.submission_neighbor_boost = env_float("CRS_SUBMISSION_NEIGHBOR_BOOST", 2.0, 0.0, 20.0)
        self.max_submission_boost = env_float("CRS_MAX_SUBMISSION_BOOST", 15.0, 0.0, 100.0)
        root.mkdir(parents=True, exist_ok=True)
        self._load_existing()

    def _load_existing(self):
        schemas = {"areas": "Area", "hypotheses": "Hypothesis", "reach_records": "ReachRecord"}
        for name in ("areas", "hypotheses", "reach_records", "found_families"):
            path = self.root / f"{name}.json"
            if not path.exists():
                continue
            try:
                payload = json.loads(path.read_text())
                if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
                    raise ValueError("state wrapper needs an items list")
                items = payload["items"]
                if name in schemas:
                    items = [validate_record(schemas[name], item) for item in items]
                elif any(not isinstance(item, str) for item in items):
                    raise ValueError("found families must be strings")
                setattr(self, name, items)
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                self.load_errors[name] = str(exc)
                path.replace(path.with_suffix(path.suffix + ".invalid"))

    def create_initial_areas(self, diffs: list[Path] | None = None) -> None:
        path = self.root / "areas.json"
        if path.exists():
            self.ensure_whole_harness_area()
            self.persist()
            return
        self.areas = [
            validate_record("Area", area)
            for area in plan_areas(self.harness, self.source_dir, diffs,
                                   project_dir=self.project_dir)
        ]
        self.ensure_whole_harness_area()
        self.persist()

    def add_tampered_areas(self, tampered: list[dict]) -> int:
        """Put files that differ from the in-tree version record at the front.

        An existing area on the file is raised and tagged; otherwise a new area is
        created. Test-tree files rank below production code.
        """
        added = 0
        for item in tampered:
            file = str(item.get("file", ""))
            if not file or self._is_toolchain_file(file):
                continue
            is_test = any(part.lower() in {"test", "tests"} for part in file.split("/"))
            priority = 140.0 if is_test else 170.0
            signal = f"tampered-file:{item.get('evidence', 'record')}"
            existing = [a for a in self.areas if a.get("status") != "closed"
                        and any(self._file_matches(f, file) for f in a.get("files", []))]
            for area in existing:
                area["priority"] = max(float(area.get("priority", 0) or 0), priority)
                if signal not in area.setdefault("signals", []):
                    area["signals"].append(signal)
            if not existing:
                self.areas.append(validate_record("Area", {
                    "id": "tamper-" + hashlib.sha256(file.encode()).hexdigest()[:10],
                    "kind": "source-file", "harness": self.harness, "files": [file],
                    "functions": [], "priority": priority, "signals": [signal],
                    "status": "open",
                }))
                added += 1
            self._dirty = True
        if tampered:
            self.persist()
        return added

    def add_reachable_areas(self, graph, *, max_new: int = 20, max_depth: int = 14) -> int:
        """Give harness-reachable code its own areas, ranked by call-graph depth.

        Full-mode sink/name ranking surfaced the harness's direct callees but not
        functions deeper on a reachable path (A-23): wireshark `dissect_telnet`,
        systemd `condition.c`, nginx http filter modules. The call graph knows which
        functions the harness can actually reach; a file holding one is worth an
        area even if it scored no sink. Shallower (closer to the harness) ranks
        higher; the count is bounded so recon never floods the map.
        """
        depth = getattr(graph, "_depth", None) or {}
        definitions = getattr(graph, "definitions", None) or {}
        if not depth:
            return 0
        best: dict[str, tuple[int, str]] = {}   # file -> (shallowest depth, a function)
        for function, dist in depth.items():
            if dist is None or dist > max_depth:
                continue
            where = definitions.get(function)
            if not where:
                continue
            file = str(where[0])
            if (not file or self._is_toolchain_file(file)
                    or file.rsplit(".", 1)[-1].lower() not in {
                        "c", "cc", "cpp", "cxx", "h", "hh", "hpp", "inc", "in"}
                    or any(part.lower() in {"test", "tests"} for part in file.split("/"))):
                continue
            if file not in best or dist < best[file][0]:
                best[file] = (dist, function)
        added = 0
        for file, (dist, function) in sorted(best.items(), key=lambda kv: kv[1][0]):
            if added >= max_new:
                break
            priority = max(60.0, 150.0 - 6.0 * dist)
            existing = [a for a in self.areas if a.get("status") != "closed"
                        and any(self._file_matches(f, file) for f in a.get("files", []))]
            if existing:
                for area in existing:
                    area["priority"] = max(float(area.get("priority", 0) or 0), priority)
                    if "harness-reachable" not in area.setdefault("signals", []):
                        area["signals"].append("harness-reachable")
                continue
            self.areas.append(validate_record("Area", {
                "id": "reach-" + hashlib.sha256(file.encode()).hexdigest()[:10],
                "kind": "source-file", "harness": self.harness, "files": [file],
                "functions": [function], "priority": priority,
                "signals": ["harness-reachable", f"call-depth-{dist}"], "status": "open",
            }))
            added += 1
            self._dirty = True
        if added:
            self.persist()
        return added

    def mark_dirty(self) -> None:
        """Flag in-place edits made by the scheduler (visit counts) for persistence."""
        self._dirty = True

    def close_toolchain_areas(self) -> int:
        """Close areas whose files are all toolchain paths (AFL++, compiler-rt)."""
        closed = 0
        closed_ids: set[str] = set()
        for area in self.areas:
            if area["status"] == "closed":
                continue
            files = area.get("files", [])
            if files and all(self._is_toolchain_file(f) for f in files):
                area["status"] = "closed"
                if "toolchain-closed" not in area.get("signals", []):
                    area.setdefault("signals", []).append("toolchain-closed")
                closed_ids.add(area["id"])
                closed += 1
                self._dirty = True
        if closed_ids:
            for record in self.reach_records:
                if record["area_id"] in closed_ids and record["status"] in {
                    "open", "active", "deferred", "blocked",
                }:
                    record["status"] = "deferred"
                    record["updated_at"] = time.time()
            self.persist()
        return closed

    def ensure_whole_harness_area(self) -> None:
        if any(area["kind"] == "whole-harness" for area in self.areas):
            return
        self.areas.append(
            validate_record(
                "Area",
                {
                    "id": "whole-harness",
                    "kind": "whole-harness",
                    "harness": self.harness,
                    "files": [],
                    "functions": [self.harness],
                    "priority": 5.0,
                    "signals": ["unlisted-attack-guard"],
                    "status": "open",
                },
            )
        )
        self._dirty = True

    def ingest_replay(self, record: dict) -> int:
        manifestation = record.get("observed_manifestation") or {}
        paths = []
        for frame in manifestation.get("project_frames", []):
            match = re.search(r"/src/([^:\s]+):\d+", str(frame))
            if match:
                paths.append(match.group(1))
        location = str(manifestation.get("faulting_location") or "")
        match = re.match(r"/src/([^:\s]+):\d+", location)
        if match:
            paths.insert(0, match.group(1))
        added = 0
        for file in dict.fromkeys(paths[:4]):
            if self._is_toolchain_file(file):
                continue
            if ".." in Path(file).parts or any(
                self._file_matches(file, name)
                for area in self.areas
                for name in area.get("files", [])
            ):
                continue
            if len(self.areas) >= 64:
                break
            self.areas.append(
                validate_record(
                    "Area",
                    {
                        "id": "replay-" + hashlib.sha256(file.encode()).hexdigest()[:10],
                        "kind": "replay-source",
                        "harness": self.harness,
                        "files": [file],
                        "functions": [],
                        "priority": 90.0,
                        "signals": ["replay-discovered"],
                        "status": "open",
                    },
                )
            )
            self._dirty = True
            added += 1
        if added:
            self.persist()
        return added

    def mark_found(self, family: str) -> None:
        if family and family not in self.found_families:
            self.found_families.append(family)
            self._dirty = True

    @staticmethod
    def _is_toolchain_file(path: str) -> bool:
        normalized = path.replace("\\", "/").lstrip("./")
        for prefix in _TOOLCHAIN_DIR_PREFIXES:
            if normalized.startswith(prefix) or ("/" + prefix) in ("/" + normalized):
                return True
        basename = normalized.rsplit("/", 1)[-1]
        if any(basename.startswith(p) for p in _TOOLCHAIN_BASENAME_PREFIXES):
            return True
        stem = basename.rsplit(".", 1)[0] if "." in basename else basename
        return stem in _TOOLCHAIN_EXACT_STEMS

    @staticmethod
    def _file_matches(left: str, right: str) -> bool:
        left = left.replace("\\", "/").lstrip("./")
        right = right.replace("\\", "/").lstrip("./")
        return bool(left and right) and (
            left == right or left.endswith("/" + right) or right.endswith("/" + left)
        )

    @staticmethod
    def _faulting_file(record: dict) -> str:
        """Extract the faulting source file from a submission record.

        The manifestation stores absolute paths like /src/pcre2/src/file.c;
        area files are relative (pcre2/src/file.c). Strip the /src/ prefix
        so _file_matches can compare them.
        """
        manifestation = record.get("observed_manifestation") or {}
        location = str(manifestation.get("faulting_location") or "")
        file_part = location.split(":")[0] if location else ""
        if file_part.startswith("/src/"):
            file_part = file_part[5:]
        return file_part

    def record_submission(self, record: dict) -> None:
        family = str(record.get("investigation_group") or record.get("input_sha256") or "")
        already_found = family in self.found_families
        self.mark_found(family)
        if not family or already_found:
            return
        self._dirty = True
        cluster = record.get("semantic_cluster") or {}
        source_area = str(cluster.get("source_area") or "")
        top_function = str(cluster.get("top_function") or "")
        faulting_file = self._faulting_file(record)
        matched_area_ids = set()
        for area in self.areas:
            file_match = any(
                self._file_matches(source_area, item) for item in area.get("files", [])
            )
            if not file_match and faulting_file:
                file_match = any(
                    self._file_matches(faulting_file, item) for item in area.get("files", [])
                )
            function_match = bool(top_function and top_function in area.get("functions", []))
            if file_match or function_match:
                matched_area_ids.add(area["id"])
                status = cluster.get("reconciliation_status", "unknown")
                reduction = 80.0 if status == "consistent" else 20.0 if status == "unknown" else 0.0
                if reduction:
                    area["status"] = "deprioritized"
                    area["priority"] = max(0.0, float(area["priority"]) - reduction)
                signals = area.setdefault("signals", [])
                if "submitted-family" not in signals:
                    signals.append("submitted-family")
                area["last_cpv_found_at"] = time.time()
        for area in self.areas:
            if area["id"] not in matched_area_ids and area["status"] in {"open", "active"}:
                prior_boost = float(area.get("submission_boost", 0.0))
                if prior_boost < self.max_submission_boost:
                    added = min(self.submission_neighbor_boost, self.max_submission_boost - prior_boost)
                    area["priority"] = min(200.0, float(area["priority"]) + added)
                    area["submission_boost"] = round(prior_boost + added, 1)
        for area in self.areas:
            last_found = area.get("last_cpv_found_at")
            if (
                last_found
                and area["status"] == "deprioritized"
                and time.time() - last_found > self.exhaustion_mark_seconds
                and "exhausted" not in area.get("signals", [])
            ):
                area.setdefault("signals", []).append("exhausted")
        for reach in self.reach_records:
            if reach["area_id"] in matched_area_ids and reach["status"] in {
                "open",
                "active",
                "deferred",
                "blocked",
            }:
                reach["status"] = "exploited"
                reach["updated_at"] = time.time()

    def close_area(self, area_id: str) -> None:
        """Permanently close an area so it is no longer scheduled."""
        for area in self.areas:
            if area["id"] == area_id:
                area["status"] = "closed"
                self._dirty = True
                break

    def ingest_recon(self, findings: list[dict]) -> int:
        """Add newly observed source areas without deleting existing obligations."""
        added = 0
        for finding in findings:
            finding = validate_record("ReconFinding", finding)
            file = finding["file"]
            if not file or file.startswith("/") or ".." in Path(file).parts:
                continue
            if self._is_toolchain_file(file):
                continue
            matching = next(
                (
                    area
                    for area in self.areas
                    if any(self._file_matches(file, name) for name in area.get("files", []))
                ),
                None,
            )
            signal = f"recon-{finding['kind']}"
            target = {
                "id": finding["id"],
                "file": file,
                "line": finding["line"],
                "function": finding["symbol"],
                "finding_kind": finding["kind"],
                "source": finding["source"],
                "operation": finding.get("operation", "")[:160],
                "reason": finding.get("reason", "")[:512],
            }
            if not _is_function_name(finding["symbol"]):
                finding = {**finding, "symbol": ""}
                target["function"] = ""
            if matching:
                if signal not in matching.setdefault("signals", []):
                    matching["signals"].append(signal)
                if finding["symbol"] and finding["symbol"] not in matching.setdefault(
                    "functions", []
                ):
                    matching["functions"].append(finding["symbol"])
                if finding not in matching.setdefault("recon_findings", []):
                    matching["recon_findings"].append(finding)
                if not any(
                    item.get("id") == target["id"]
                    for item in matching.setdefault("target_locations", [])
                ):
                    matching["target_locations"].append(target)
                continue
            if len(self.areas) >= 64:
                break
            area = {
                "id": "recon-" + hashlib.sha256(file.encode()).hexdigest()[:10],
                "kind": "recon-source",
                "harness": self.harness,
                "files": [file],
                "functions": [finding["symbol"]] if finding["symbol"] else [],
                "priority": 80.0 if finding["source"] == "codeql" else 60.0,
                "signals": [signal],
                "status": "open",
                "recon_findings": [finding],
                "target_locations": [target],
                "target_states": {},
            }
            self.areas.append(validate_record("Area", area))
            self._dirty = True
            added += 1
        if findings:
            self.persist()
        return added

    def apply_source_review(self, review: dict) -> None:
        """Rank areas from a bounded, untrusted source review; never close one."""
        from crs.src.schemas import validate_record

        review = validate_record("SourceReview", review)
        self._dirty = True
        status = review["reconciliation_status"]
        if status == "unknown":
            return
        refs = [str(ref) for ref in review["source_refs"][:8] if isinstance(ref, str)]
        for area in self.areas:
            if not any(
                self._file_matches(ref, name) for ref in refs for name in area.get("files", [])
            ):
                continue
            shift = -20.0 if status == "consistent" else 20.0
            area["priority"] = max(0.0, min(200.0, float(area["priority"]) + shift))
            signal = f"source-review-{status}"
            if signal not in area.setdefault("signals", []):
                area["signals"].append(signal)
        self.persist()

    def close_unlinked_areas(self, linked_files: list[str]) -> int:
        """Close areas whose files are not compiled into the harness at all.

        The coverage export lists every source file in the binary. Code outside
        it (build tools, other-architecture JIT backends, test programs) cannot
        be reached by any input; in V6 those files took a third of the area map.
        Diff areas and areas without files are left alone.
        """
        if not linked_files:
            return 0
        candidates = [
            area for area in self.areas
            if area["status"] != "closed" and area.get("files")
            and not str(area.get("kind", "")).startswith("delta")
        ]
        linked_areas = [
            area for area in candidates
            if any(self._file_matches(linked, name)
                   for name in area["files"] for linked in linked_files)
        ]
        # A report whose paths match no area is a path-format problem, not proof
        # that nothing is linked: close nothing rather than empty the area map.
        if not linked_areas:
            return 0
        closed_ids: set[str] = set()
        for area in self.areas:
            files = area.get("files", [])
            if (area["status"] == "closed" or not files
                    or str(area.get("kind", "")).startswith("delta")):
                continue
            if any(self._file_matches(linked, name) for name in files for linked in linked_files):
                continue
            area["status"] = "closed"
            if "not-linked" not in area.setdefault("signals", []):
                area["signals"].append("not-linked")
            closed_ids.add(area["id"])
        if closed_ids:
            self._dirty = True
            for record in self.reach_records:
                if record["area_id"] in closed_ids and record["status"] in {
                    "open", "active", "deferred", "blocked",
                }:
                    record["status"] = "deferred"
                    record["updated_at"] = time.time()
        return len(closed_ids)

    def apply_coverage(self, summary: dict) -> None:
        frontier = summary.get("frontier") if isinstance(summary, dict) else None
        if not isinstance(frontier, list):
            return
        self._dirty = True
        linked = summary.get("linked_files")
        if isinstance(linked, list):
            self.close_unlinked_areas([str(item) for item in linked])
        atomic_write_json(
            self.root / "coverage_frontier.json",
            {"items": frontier, "snapshot_id": summary.get("id", "")},
            schema="CoverageFrontier",
        )
        for item in frontier[:20]:
            if not isinstance(item, dict):
                continue
            file = str(item.get("file", ""))
            if not file.startswith("/src/"):
                continue
            relative = file.removeprefix("/src/")
            if self._is_toolchain_file(relative):
                continue
            if ".." in Path(relative).parts or any(
                self._file_matches(relative, name)
                for area in self.areas
                for name in area.get("files", [])
            ):
                continue
            if len(self.areas) >= 64:
                break
            self.areas.append(
                validate_record(
                    "Area",
                    {
                        "id": "coverage-" + hashlib.sha256(relative.encode()).hexdigest()[:10],
                        "kind": "coverage-source",
                        "harness": self.harness,
                        "files": [relative],
                        "functions": [],
                        "priority": 65.0,
                        "signals": ["coverage-frontier"],
                        "status": "open",
                    },
                )
            )
        for area in self.areas:
            matches = [
                item
                for item in frontier
                if isinstance(item, dict)
                and any(
                    self._file_matches(str(item.get("file", "")), filename)
                    for filename in area.get("files", [])
                )
            ]
            if not matches:
                continue
            # Reached but incompletely covered code is an actionable frontier.
            # This only reorders work; it never closes an area or rejects input.
            missed = max(int(item.get("missed", 0)) for item in matches)
            percent = min(float(item.get("percent", 100.0)) for item in matches)
            area["coverage_priority"] = min(40.0, missed / 10.0) + max(
                0.0, (100.0 - percent) / 10.0
            )
            if "coverage-frontier" not in area["signals"]:
                area["signals"].append("coverage-frontier")
        for target in summary.get("targets", []) if isinstance(summary, dict) else []:
            if not isinstance(target, dict):
                continue
            area = next((item for item in self.areas if item["id"] == target.get("area_id")), None)
            if area is None:
                continue
            target_id = str(target.get("target_id", ""))
            if not target_id:
                continue
            state = {
                key: target.get(key)
                for key in (
                    "status",
                    "reached",
                    "nearest_reached_line",
                    "distance",
                    "snapshot_id",
                    "evidence",
                )
            }
            area.setdefault("target_states", {})[target_id] = state
            if target.get("status") in {"reached", "approaching"}:
                area["coverage_priority"] = max(
                    float(area.get("coverage_priority", 0.0)),
                    (
                        50.0
                        if target.get("reached")
                        else max(5.0, 40.0 - float(target.get("distance") or 40))
                    ),
                )
            # Unknown means the coverage artifact could not map this file/line.
            # Keep the target in area state but fall back to broad scheduling rather
            # than inventing a precise reach task with no dynamic evidence.
            if target.get("status") != "unknown":
                self._upsert_target_reach(area, target)
        if summary.get("targets"):
            self.persist()

    def _upsert_target_reach(self, area: dict, target: dict) -> None:
        """Persist Python-owned reachability for one exact static target."""
        target_id = str(target.get("target_id", ""))
        if not target_id:
            return
        record_id = "reach-" + hashlib.sha256(f"{area['id']}:{target_id}".encode()).hexdigest()[:16]
        current = next((item for item in self.reach_records if item["id"] == record_id), None)
        now = time.time()
        reached = target.get("reached") if isinstance(target.get("reached"), bool) else None
        if current is None:
            location = next(
                (item for item in area.get("target_locations", []) if item.get("id") == target_id),
                {},
            )
            current = {
                "id": record_id,
                "area_id": area["id"],
                "target_id": target_id,
                "target_file": str(location.get("file") or target.get("file") or ""),
                "target_function": str(location.get("function") or target.get("function") or ""),
                "target_line": (
                    location.get("line")
                    if isinstance(location.get("line"), int)
                    else target.get("line")
                ),
                "suspected_bug_class": str(location.get("finding_kind") or "unknown"),
                "closest_input": "",
                "coverage_evidence": [],
                "debug_evidence": [],
                "unsatisfied_conditions": [],
                "controlled_fields": [],
                "input_transformations": [],
                "next_objective": "reach the exact target operation",
                "status": "open",
                "created_at": now,
                "updated_at": now,
                "blocking_hypotheses": [],
                "attempts": [],
                "outcomes": [],
                "progress_state": "unknown",
                "no_progress_count": 0,
            }
            self.reach_records.append(current)
            self._dirty = True
        prior_distance = current.get("distance")
        prior_reached = current.get("target_reached")
        current["target_reached"] = reached
        current["nearest_reached_line"] = target.get("nearest_reached_line")
        current["distance"] = target.get("distance")
        current["coverage_snapshot_id"] = str(target.get("snapshot_id") or "")
        evidence = str(target.get("evidence") or "")
        if evidence and evidence not in current["coverage_evidence"]:
            current["coverage_evidence"].append(evidence)
            current["coverage_evidence"] = current["coverage_evidence"][-8:]
        if reached:
            if prior_reached is not True:
                if current.get("status") in {"deferred", "blocked"}:
                    current["status"] = "open"
                current["no_progress_count"] = 0
                current["progress_state"] = "target_reached"
            current["next_objective"] = (
                "test the suspected operation for a reproducible sanitizer crash"
            )
        elif target.get("status") == "unreached":
            current["next_objective"] = (
                "satisfy the next branch between the nearest reached line and target"
            )
        elif (
            target.get("distance") is not None
            and prior_distance is not None
            and target["distance"] < prior_distance
            and current.get("status") == "deferred"
        ):
            current["status"] = "open"
            current["no_progress_count"] = 0
            current["progress_state"] = "closer"
        current["updated_at"] = now
        self._dirty = True

    def record_target_attempt(self, area_id: str, result: dict) -> None:
        """Record measured worker input progress; steering evidence is never proof."""
        records = [
            item
            for item in self.reach_records
            if item["area_id"] == area_id and item["status"] in {"open", "active"}
        ]
        if not records:
            return
        target_id = str(result.get("target_id") or "")
        if target_id:
            exact = [item for item in records if item.get("target_id") == target_id]
            if exact:
                records = exact
        record = sorted(
            records, key=lambda item: (not bool(item.get("target_reached")), item["id"])
        )[0]
        outcome = str(result.get("outcome") or "measurement_unavailable")
        attempt = {
            "timestamp": time.time(),
            "input": str(result.get("input") or ""),
            "outcome": outcome,
            "nearest_reached_line": result.get("nearest_reached_line"),
            "distance": result.get("distance"),
            "evidence": str(result.get("evidence") or ""),
        }
        record.setdefault("attempts", []).append(attempt)
        record["attempts"] = record["attempts"][-12:]
        record.setdefault("outcomes", []).append(outcome)
        record["outcomes"] = record["outcomes"][-12:]
        record["updated_at"] = attempt["timestamp"]
        if record.get("target_reached") and outcome != "target_reached":
            # Once the exact operation is reached, a sibling seed that makes less
            # progress cannot demote or defer the exploit-stage obligation.
            self.persist()
            return
        record["progress_state"] = outcome
        if outcome in {"target_reached", "closer"}:
            record["closest_input"] = attempt["input"]
            record["nearest_reached_line"] = attempt["nearest_reached_line"]
            record["distance"] = attempt["distance"]
            record["target_reached"] = outcome == "target_reached"
            record["no_progress_count"] = 0
        elif outcome == "no_progress":
            record["no_progress_count"] = int(record.get("no_progress_count", 0)) + 1
            if record["no_progress_count"] >= 2:
                record["status"] = "deferred"
        self.persist()

    def apply_vuln_scores(self, scores: dict[str, float]) -> int:
        """Set vuln_score on areas whose files match the scored paths.

        The cap (CRS_VULN_SCORE_CAP, default 40) keeps vuln_score from
        dominating the sort.  Existing priority ranges: source areas 5-80,
        replay-discovered 90, coverage_priority 0-50.  A cap of 40 lets
        vuln_score meaningfully rerank peers without overriding coverage
        evidence.  Raise it for targets known to have dense unsafe-API
        source; lower it on targets where coverage signal is dominant.
        """
        applied = 0
        for area in self.areas:
            best = 0.0
            for file in area.get("files", []):
                for scored_file, score in scores.items():
                    if self._file_matches(file, scored_file):
                        best = max(best, score)
            if best > 0:
                area["vuln_score"] = round(min(best, self.vuln_score_cap), 1)
                applied += 1
                self._dirty = True
        if applied:
            self.persist()
        return applied

    def open_areas(self):
        areas = [a for a in self.areas if a["status"] in {"open", "active", "deprioritized"}]
        return sorted(
            areas,
            key=lambda area: (
                -(
                    float(area["priority"])
                    + float(area.get("coverage_priority", 0.0))
                    + float(area.get("vuln_score", 0.0))
                ),
                area["id"],
            ),
        )

    def open_reach_records(self):
        records = [r for r in self.reach_records if r["status"] in {"open", "active"}]
        return sorted(
            records,
            key=lambda item: (
                0 if item.get("target_reached") else 1,
                item.get("distance") if item.get("distance") is not None else 10**9,
                int(item.get("no_progress_count", 0)),
                item["id"],
            ),
        )

    def ingest_reach_updates(self, pending: Path) -> int:
        pending.mkdir(parents=True, exist_ok=True)
        accepted = 0
        for path in sorted(pending.glob("*.json")):
            try:
                record = validate_record("ReachRecord", self._complete_reach_update(
                    json.loads(path.read_text())))
                target_path = Path(record["target_file"])
                if target_path.is_absolute() or ".." in target_path.parts:
                    raise ValueError("unsafe target path")
                closest = Path(record["closest_input"]) if record.get("closest_input") else None
                if closest is not None and (not closest.is_file() or closest.is_symlink()):
                    record["closest_input"] = ""
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                # Say why next to the file: agents otherwise read controller source
                # to find out (V9 libexif task-000001: 17 of 122 tool calls).
                path.replace(path.with_suffix(".rejected"))
                try:
                    path.with_suffix(".rejected.reason.txt").write_text(f"{exc}\n")
                except OSError:
                    pass
                continue
            for index, current in enumerate(self.reach_records):
                if current["id"] == record["id"]:
                    self.reach_records[index] = record
                    break
            else:
                self.reach_records.append(record)
            self._dirty = True
            path.unlink()
            accepted += 1
        if accepted:
            self.persist()
        return accepted

    def _complete_reach_update(self, update: dict) -> dict:
        """Fill what an agent's update leaves out from the record it updates.

        Agents rewrite only the fields they changed and write blocking hypotheses
        as plain strings; both were rejected outright in V7-V9.
        """
        if not isinstance(update, dict):
            raise ValueError("a ReachRecord update must be a JSON object")
        current = next((r for r in self.reach_records if r.get("id") == update.get("id")), {})
        record = {**current, **update}
        now = time.time()
        record.setdefault("created_at", now)
        record["updated_at"] = now
        for field in ("coverage_evidence", "debug_evidence", "unsatisfied_conditions",
                      "controlled_fields", "input_transformations"):
            record.setdefault(field, [])
        for field in ("closest_input", "next_objective", "suspected_bug_class", "target_function"):
            record.setdefault(field, "")
        record.setdefault("target_line", None)
        record["blocking_hypotheses"] = [
            {"condition": item, "controlled_fields": [], "source_refs": [],
             "rationale": "", "confidence": "low"} if isinstance(item, str) else item
            for item in record.get("blocking_hypotheses", []) or []
        ]
        return record

    def persist(self) -> None:
        schemas = {"areas": "Area", "hypotheses": "Hypothesis", "reach_records": "ReachRecord"}
        validated: list[tuple[str, list]] = []
        for name, value in (
            ("areas", self.areas),
            ("hypotheses", self.hypotheses),
            ("reach_records", self.reach_records),
            ("found_families", self.found_families),
        ):
            checked = (
                [validate_record(schemas[name], item) for item in value]
                if name in schemas
                else list(value)
            )
            if name == "found_families" and any(not isinstance(item, str) for item in checked):
                raise ValueError("found families must be strings")
            validated.append((name, checked))
        if not self._dirty:
            return
        self.root.mkdir(parents=True, exist_ok=True)
        for name, checked in validated:
            wrapper = {
                "areas": "AreaState",
                "hypotheses": "HypothesisState",
                "reach_records": "ReachRecordState",
                "found_families": "FoundFamiliesState",
            }[name]
            atomic_write_json(self.root / f"{name}.json", {"items": checked}, schema=wrapper)
        self._dirty = False
