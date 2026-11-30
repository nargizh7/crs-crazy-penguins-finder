"""Breadth-first, evidence-gated work scheduling organised as search passes.

A pass visits every eligible open area once, highest priority first (R-25/R-26).
Areas that already produced a submitted crash family are held back so effort
moves to orthogonal families, but they are revisited on every third pass and on
escalated passes so sibling CPVs in the same function are not starved (R-31).
When a pass ends with coverage plateaued and no new crash family, the next pass is
escalated: set-aside areas reopen, generators may be rewritten, reasoning lanes
switch model, and coverage is refreshed. The budget and configured stop rules
bound the run.
"""

from __future__ import annotations
import collections
import hashlib
import itertools
import json
import os
import time
from crs.src.area_planner import CODE_SUFFIXES, DOC_SUFFIXES
from crs.src.limits import env_bool, env_float, env_int
from crs.src.schemas import atomic_write_json


# Different starting points for the agents attacking one change at once, so they
# do not all try the same idea (V9 libexif: one agent found the offset-desync
# trick; the others never tried it).

# Lanes whose repeated misses on code they reach justify one stronger-model attempt.
STRONG_WORKER_TYPES = frozenset({"delta-attack", "reach-exploit", "coverage-reach",
                                 "source-hypothesis", "exploit-chain"})

# Above this many changed code areas per worker, each changed file gets one focus visit.
LARGE_DIFF_AREAS_PER_WORKER = 3

DELTA_ANGLES = (
    "Boundary values: push the value the changed check guards to the exact edges"
    " (0, max, max+1, values that wrap) and run each.",
    "Later use: find where code after the change relies on what the old check"
    " guaranteed (an offset, length or index used further on) and break that assumption.",
    "Structure: make the input's structure inconsistent around the changed code"
    " (a repeated, nested, truncated or trailing record that leaves state out of step).",
)


class FinderScheduler:
    def __init__(self, state, budget, *, format_type="unknown", format_grammar=""):
        self.state = state
        self.budget = budget
        self._ids = itertools.count(1)
        self._reach_tasks = {}
        self._reach_no_progress = collections.Counter()
        # Delta focus: every worker attacks the changed production code first, a
        # bounded number per changed area, for this many rounds before breadth
        # search (V10 libexif: half of six workers ran on unchanged files).
        self.delta_focus_rounds = env_int("CRS_DELTA_FOCUS_ROUNDS", 2, 0, 10)
        self.delta_task_seconds = env_int("CRS_DELTA_TASK_SECONDS", 900, 120, 7200)
        # Round one is shorter: V9's Fuji task crashed in 8.4 min while the Canon
        # task spent 18.6 min concluding "unreachable"; round two sees that verdict.
        self.delta_first_round_seconds = env_int("CRS_DELTA_FIRST_ROUND_SECONDS", 600, 120, 7200)
        self._active_by_area = collections.Counter()
        self._delta_tasks: dict[str, str] = {}
        # Changed areas whose crash was already submitted; their workers move on.
        self.delta_solved: set[str] = set()
        # Any area a submitted PoV crashed in (delta or not): never escalated.
        self.crashed_areas: set[str] = set()
        # Stronger-model escalation (CRS_MODEL_ESCALATION, e.g. claude-sonnet-4-6):
        # one attempt on an area the default model has reached and attacked
        # CRS_ESCALATION_AFTER times without a crash, at most
        # CRS_ESCALATION_MAX_SESSIONS per trial. Off when no model is configured.
        self.strong_model = os.environ.get("CRS_MODEL_ESCALATION", "").strip()
        self.strong_after = env_int("CRS_ESCALATION_AFTER", 2, 1, 20)
        self.strong_max = env_int("CRS_ESCALATION_MAX_SESSIONS", 4, 0, 50)
        # Canary-only: the escalation model is still health-checked at boot (so we
        # confirm it is callable and good-to-go for the finals) but NO escalation
        # session is ever run, keeping the paid Claude credits for the real event.
        # The run stays DeepSeek-only. Set it for test runs; leave it off in finals.
        self.escalation_canary_only = env_bool("CRS_ESCALATION_CANARY_ONLY", False)
        self.strong_seconds = env_int("CRS_ESCALATION_SECONDS", 1200, 120, 7200)
        self._misses = collections.Counter()
        self._strong_queue = collections.deque()
        self._strong_areas: set[str] = set()
        self._strong_events = self.state.root / "escalations.jsonl"
        self._reach_resume_pass = {}
        self.generator_attempts = collections.Counter()
        self.max_generator_iterations = env_int("CRS_GENERATOR_IMPROVE_ITERATIONS", 4, 1, 5)
        self.round_seconds = env_int("CRS_ROUND_SECONDS", 1800, 60, 7200)
        self.revisit_every = env_int("CRS_FOUND_FAMILY_REVISIT_PASSES", 3, 1, 20)
        self._kind_cycle = iter(())
        self._kind_mode = None
        self.plateau_assists = 0
        self.max_plateau_assists = env_int("CRS_PLATEAU_ASSIST_MAX", 2, 0, 10)
        self._whole_harness_sent = False
        self._work_batches = 0
        self.pass_index = 0
        self.pass_visited = set()
        self.pass_escalated = False
        self.pass_started = time.monotonic()
        self.pass_found_at_start = len(state.found_families)
        self.completed_passes = []
        self.pass_events = []
        self._pass_plateau = False
        self.cascade_enabled = env_bool("CRS_MODEL_CASCADE", False)
        # Money, concurrency and the cheap/strong choice come from measured
        # efficiency (allocator.py); the supervisor attaches it. Without one the
        # cascade simply tries the cheap tier first on every lane.
        self.allocator = None
        self._cascade_attempts = collections.Counter()
        self._escalations = collections.deque()
        self._task_keys = {}
        self._cascade_state = self.state.root / "model-cascade.json"
        self._cascade_events = self.state.root / "model-cascade.jsonl"
        self.format_type = format_type
        self.format_grammar = format_grammar
        self.coverage_plateau_start: float | None = None
        self.last_new_family_at = time.monotonic()
        self.total_crashes = 0
        self.submissions_count = 0
        self.pov_submissions_count = 0
        self._started_at = time.monotonic()
        self.last_new_pov_at = self._started_at
        self.effective_budget_seconds: float = budget.remaining(10**9)
        self.deferred_tasks: collections.deque = collections.deque(maxlen=64)
        self.exhaustion_close_seconds = env_int("CRS_EXHAUSTION_CLOSE_SECONDS", 3600, 600, 28800)
        self.engagement_token_floor = env_int("CRS_ENGAGEMENT_TOKEN_FLOOR", 3000, 500, 50000)
        self.engagement_max_boost = env_float("CRS_ENGAGEMENT_MAX_BOOST", 10.0, 0.0, 50.0)
        # Cumulative cap per area: in the v3 runs repeated boosts pinned one file at
        # the 200 ceiling and the scheduler never left it.
        self.engagement_total_cap = env_float("CRS_ENGAGEMENT_TOTAL_CAP", 20.0, 0.0, 200.0)
        # Self-stop is off by default: a missed CPV costs more than any saved time,
        # and the plateau signal it depends on was permanently true in every v3 run.
        self.self_stop_enabled = env_bool("CRS_SELF_STOP", False)
        # Stall stop, independent of CRS_SELF_STOP: end the trial once this many
        # hours pass with no newly submitted PoV, counted from the start or from
        # the latest new PoV. In the all-DeepSeek qualification reruns every CPV
        # was found by 2.55 h and the three 8-hour trials found their last CPV
        # by 0.27 h. CRS_NO_POV_STOP_HOURS is the earlier, no-PoV-only name.
        legacy = env_float("CRS_NO_POV_STOP_HOURS", 0.0, 0.0, 24.0)
        self.stall_stop_hours = env_float("CRS_STALL_STOP_HOURS", legacy, 0.0, 24.0)
        # Set by the controller: True while staged crashes still await replay, so
        # a stall stop never discards a candidate that might be a PoV.
        self.pending_work = lambda: False
        self.stop_reason = ""
        # One deferred retry per (worker type, area); cheap-tier failures are already
        # re-queued by the cascade, so they must not be deferred a second time.
        self.max_task_retries = env_int("CRS_TASK_RETRIES", 1, 0, 5)
        self._retry_counts: collections.Counter = collections.Counter()
        # For binary targets: cap LLM seed-generator attempts; let fuzzers own mutation
        if format_type == "binary":
            self.max_generator_iterations = min(self.max_generator_iterations, 1)
        self._load_cascade_state()

    def _load_cascade_state(self):
        if not self.cascade_enabled:
            return
        try:
            data = json.loads(self._cascade_state.read_text())
            self._cascade_attempts.update(
                {str(k): int(v) for k, v in data.get("attempts", {}).items()}
            )
            self._escalations.extend(
                item for item in data.get("pending_escalations", []) if isinstance(item, dict)
            )
        except (OSError, ValueError, TypeError):
            pass

    def _persist_cascade(self, event=None):
        if not self.cascade_enabled:
            return
        atomic_write_json(
            self._cascade_state,
            {
                "attempts": dict(self._cascade_attempts),
                "pending_escalations": list(self._escalations),
                "updated_at": time.time(),
            },
        )
        if event:
            try:
                with self._cascade_events.open("a") as stream:
                    stream.write(json.dumps(event, sort_keys=True) + "\n")
            except OSError:
                pass

    @staticmethod
    def _cascade_key(task):
        return "|".join(
            (
                str(task.get("worker_type", "")),
                str(task.get("area_id", "")),
                str((task.get("reach_record") or {}).get("target_id", "")),
            )
        )

    @staticmethod
    def _classify_result(result):
        outcomes = set(result.get("progress_outcomes", []))
        progressed = bool(outcomes & {"target_reached", "closer", "new_coverage_elsewhere"}) or any(
            item.get("kind") == "source_review" for item in result.get("evidence", [])
        )
        outcome = (
            "tool_failure"
            if result.get("status") != "completed"
            else (
                "give_up"
                if result.get("give_up")
                else (
                    "progress"
                    if progressed
                    else "duplicate" if "duplicate" in outcomes else "no_progress"
                )
            )
        )
        return outcome, outcomes

    def _assign_tier(self, task, *, force_escalation=False):
        if not self.cascade_enabled:
            return task
        key = self._cascade_key(task)
        self._task_keys[task["id"]] = key
        # First attempt on any lane goes to the cheap tier unless that lane's
        # strong tier has measurably yielded more progress per dollar. A cheap
        # attempt without progress is re-queued once for escalation below.
        prefers_cheap = (
            self.allocator.prefers_cheap(task["worker_type"]) if self.allocator is not None else True
        )
        cheap = prefers_cheap and not force_escalation and self._cascade_attempts[key] == 0
        task["model_tier"] = "cheap" if cheap else "escalation"
        self._cascade_attempts[key] += 1
        task["model_attempt"] = self._cascade_attempts[key]
        packet_digest = hashlib.sha256(
            json.dumps(task, sort_keys=True, default=str).encode()
        ).hexdigest()
        self._persist_cascade(
            {
                "kind": "scheduled",
                "task_id": task["id"],
                "key": key,
                "model_tier": task["model_tier"],
                "attempt": task["model_attempt"],
                "input_evidence_digest": packet_digest,
                "timestamp": time.time(),
            }
        )
        task["input_evidence_digest"] = packet_digest
        return task

    def _pop_escalation(self):
        if not self._escalations:
            return None
        prior = self._escalations.popleft()
        task = {
            "id": f"task-{next(self._ids):06d}",
            "worker_type": prior["worker_type"],
            "area_id": prior["area_id"],
            "budget_seconds": min(self.round_seconds, self.budget.remaining(self.round_seconds)),
            "output_paths": self._outputs(),
            "prior_attempt": prior.get("summary", {}),
        }
        if prior.get("reach_record"):
            task["reach_record"] = prior["reach_record"]
        return self._assign_tier(task, force_escalation=True)

    def _outputs(self):
        root = self.state.root.parent
        return {
            "reach_updates": str(root / "reach-updates"),
            "worker_seeds": str(root / "worker-seeds"),
        }

    FORMAT_DISTRIBUTIONS = {
        "regex": {"generator": 6, "source": 8, "coverage": 6},
        "sql": {"generator": 5, "source": 9, "coverage": 6},
        "json": {"generator": 5, "source": 8, "coverage": 7},
        "binary": {"generator": 1, "source": 5, "coverage": 14},
    }

    def _next_kind(self):
        delta = any(area.get("kind", "").startswith("delta-") for area in self.state.areas)
        if self._kind_mode is not delta:
            self._kind_mode = delta
            self._kind_cycle = iter(())
        try:
            return next(self._kind_cycle)
        except StopIteration:
            dist = self.FORMAT_DISTRIBUTIONS.get(self.format_grammar)
            if dist:
                gen_slots = dist["generator"]
                source = dist["source"]
                coverage = dist["coverage"]
            elif self.format_type == "binary":
                gen_slots = 1
                source = 5
                coverage = 14
            else:
                source = 9 if delta else 8
                coverage = 12 if delta else 10
                gen_slots = 2
            hours_elapsed = (time.monotonic() - self._started_at) / 3600.0
            if hours_elapsed > 3.0:
                saved_gen = gen_slots - max(1, gen_slots // 2)
                saved_src = source - max(1, source // 2)
                gen_slots = max(1, gen_slots // 2)
                source = max(1, source // 2)
                coverage = coverage + saved_gen + saved_src
            elif hours_elapsed > 1.0:
                gen_slots = max(1, gen_slots)
            total = source + coverage
            # Generators go last in each cycle: V9 lcms postscript started with six
            # generator tasks (~19 min each) and its harness's own area got only
            # generators while the CPV waited for a reach task at minute 44.
            sequence = [
                (
                    "coverage-reach"
                    if (index + 1) * coverage // total > index * coverage // total
                    else "source-hypothesis"
                )
                for index in range(total)
            ]
            sequence.extend(["seed-generator"] * gen_slots)
            self._kind_cycle = iter(sequence)
            return next(self._kind_cycle)

    def _include_found(self) -> bool:
        return self.pass_escalated or (self.pass_index + 1) % self.revisit_every == 0

    def _eligible(self, areas):
        fresh = [area for area in areas if area["status"] != "deprioritized"]
        chosen = areas if self._include_found() or not fresh else fresh
        # Breadth first: every open area gets its first visit before any area gets
        # its second. On the first delta pass, investigate changed production code
        # before broad harness callees; test-only diffs retain their usual priority.
        def first_pass_rank(area):
            return 0 if self.pass_index == 0 and self._changed_production(area) else 2

        return sorted(chosen, key=lambda area: (int(area.get("visits", 0) or 0), first_pass_rank(area)))

    @staticmethod
    def _changed_production(area) -> bool:
        """A delta area whose files are not all test or build-script files."""
        if not str(area.get("kind", "")).startswith("delta-"):
            return False
        files = [str(path) for path in area.get("files", [])]
        support_only = files and all(
            any(part.lower() in {"test", "tests", "doc", "docs"} for part in path.split("/"))
            or path.rsplit("/", 1)[-1] in {"Makefile.am", "Makefile.in", "CMakeLists.txt",
                                           "meson.build", "configure.ac"}
            or path.rsplit(".", 1)[-1].lower() in DOC_SUFFIXES
            for path in files
        )
        return not support_only

    def _delta_focus_tasks(self, areas, active: int, capacity: int):
        """Attack tasks on changed production areas, or None once focus is over.

        Each changed area gets about capacity / n workers at a time and
        ``delta_focus_rounds`` such rounds; while any area still has rounds left
        no other work is scheduled, so a free slot never drifts off the diff.
        """
        if not self.delta_focus_rounds:
            return None
        targets = [area for area in areas if self._changed_production(area)
                   and area["id"] not in self.delta_solved]
        if not targets:
            return None
        # Code changes first; data-file changes (e.g. libmagic's Magdir entries) only
        # once the code changes are done. atlanta-file-delta-01 has 4 code areas and
        # 25 data/doc areas, which would otherwise split six workers 29 ways.
        # Data changes get one focused visit each: in the plan check, two rounds on
        # 21 Magdir files put the first agent on unchanged code (check_regex,
        # cpv_1) at round 13 instead of round 9.
        code = [area for area in targets if self._is_code(area)]
        rounds = 1
        if code:
            per_code = max(1, -(-capacity // len(code)))
            if any(int(a.get("visits", 0) or 0) < self.delta_focus_rounds * per_code for a in code):
                targets, rounds = code, self.delta_focus_rounds
                if len(code) > LARGE_DIFF_AREAS_PER_WORKER * capacity:
                    # asc-nginx-delta-01: 102 changed areas at two rounds each kept six
                    # workers in the focus phase for ~34 rounds. One visit per changed
                    # file (each prompt already carries every hunk of that file).
                    by_file = {}
                    for area in sorted(code, key=lambda a: -float(a.get("priority", 0) or 0)):
                        by_file.setdefault(tuple(area.get("files", [])), area)
                    targets, rounds = list(by_file.values()), 1
        per_area = max(1, -(-capacity // len(targets)))
        required = rounds * per_area
        remaining = [a for a in targets if int(a.get("visits", 0) or 0) < required]
        if not remaining:
            return None
        cap = max(1, -(-capacity // len(remaining)))
        tasks = []
        for _ in range(capacity - active):
            room = [a for a in remaining if self._active_by_area[a["id"]] < cap
                    and int(a.get("visits", 0) or 0) < required]
            if not room:
                break
            area = min(room, key=lambda a: (self._active_by_area[a["id"]],
                                            int(a.get("visits", 0) or 0),
                                            -float(a.get("priority", 0) or 0)))
            area["visits"] = int(area.get("visits", 0) or 0) + 1
            self.pass_visited.add(area["id"])
            self._active_by_area[area["id"]] += 1
            task_id = f"task-{next(self._ids):06d}"
            self._delta_tasks[task_id] = area["id"]
            seconds = self.delta_first_round_seconds if area["visits"] <= per_area else self.delta_task_seconds
            tasks.append({
                "id": task_id,
                "worker_type": "delta-attack",
                "area_id": area["id"],
                "angle": DELTA_ANGLES[(area["visits"] - 1) % len(DELTA_ANGLES)],
                "budget_seconds": min(seconds, self.budget.remaining(seconds)),
                "output_paths": self._outputs(),
                "search_pass": self.pass_index,
                "attempt": area["visits"],
            })
        if tasks:
            self._work_batches += 1
            mark_dirty = getattr(self.state, "mark_dirty", None)
            if mark_dirty:
                mark_dirty()
        return tasks

    def mark_delta_solved(self, record: dict, areas) -> list[str]:
        """Mark changed areas a submitted PoV belongs to, by call path or crash site.

        V10 libexif: after the Fuji crash was submitted at 7.9 min, seven more
        agents spent ~20 minutes re-crashing the same site. The crash faults in
        exif-utils.c, so the match uses the changed function on its call path.
        """
        manifestation = record.get("observed_manifestation") or {}
        cluster = record.get("semantic_cluster") or {}
        path = set(manifestation.get("call_path") or cluster.get("call_path") or [])
        site = str(manifestation.get("faulting_location") or "").split(":")[0]
        solved = []
        for area in areas:
            if not self._changed_production(area) or area["id"] in self.delta_solved:
                continue
            names = {str(f).split("(")[0].strip().split()[-1] for f in area.get("functions", []) if str(f).strip()}
            in_path = bool(names & path)
            at_site = bool(site) and any(str(site).endswith("/" + str(f).lstrip("./")) or str(f).endswith(
                str(site).lstrip("/").split("/", 1)[-1]) for f in area.get("files", []))
            if in_path or at_site:
                self.delta_solved.add(area["id"])
                solved.append(area["id"])
        self._mark_crashed(path, site, areas)
        return solved

    def _mark_crashed(self, path: set, site: str, areas) -> None:
        """Remember every area a submitted PoV crashed in, so none is escalated."""
        for area in areas:
            names = {str(f).split("(")[0].strip().split()[-1] for f in area.get("functions", []) if str(f).strip()}
            files = [str(f).lstrip("./") for f in area.get("files", [])]
            if (names & path) or (site and any(site.endswith("/" + f) or f.endswith(site.lstrip("/").split("/", 1)[-1])
                                               for f in files)):
                self.crashed_areas.add(area["id"])

    @staticmethod
    def _is_code(area) -> bool:
        return any(str(path).rsplit(".", 1)[-1].lower() in CODE_SUFFIXES for path in area.get("files", []))

    @staticmethod
    def _delta_ids(areas) -> set:
        return {area["id"] for area in areas if FinderScheduler._changed_production(area)}

    def _finish_pass(self, plateau: bool) -> None:
        """Close the current pass and decide whether the next one escalates."""
        new_families = len(self.state.found_families) - self.pass_found_at_start
        escalate = bool(plateau) and new_families <= 0
        record = {
            "pass": self.pass_index,
            "escalated": self.pass_escalated,
            "areas_visited": len(self.pass_visited),
            "new_families": new_families,
            "coverage_plateau": bool(plateau),
            "seconds": round(time.monotonic() - self.pass_started, 1),
            "next_escalated": escalate,
            "timestamp": time.time(),
        }
        self.completed_passes.append(record)
        try:
            with (self.state.root / "passes.jsonl").open("a") as stream:
                stream.write(json.dumps(record, sort_keys=True) + "\n")
        except OSError:
            pass
        self.pass_index += 1
        self.pass_visited = set()
        self.pass_escalated = escalate
        self.pass_started = time.monotonic()
        self.pass_found_at_start = len(self.state.found_families)
        if escalate:
            # A fresh angle: new generators, rotated reasoning models, refreshed coverage.
            self.generator_attempts.clear()
            self.plateau_assists = 0
        self.pass_events.append(
            {
                "kind": "pass-started",
                "pass": self.pass_index,
                "escalated": escalate,
                "alternate_models": escalate and self.pass_index % 2 == 1,
            }
        )

    def pop_pass_events(self):
        events, self.pass_events = self.pass_events, []
        return events

    def _next_area(self, areas, plateau: bool):
        for _ in range(2):
            eligible = [
                area for area in self._eligible(areas) if area["id"] not in self.pass_visited
            ]
            if eligible:
                area = eligible[0]  # least visited first, then open_areas() priority
                self.pass_visited.add(area["id"])
                area["visits"] = int(area.get("visits", 0) or 0) + 1
                mark_dirty = getattr(self.state, "mark_dirty", None)
                if mark_dirty:
                    mark_dirty()
                return area
            self._finish_pass(plateau)
        return areas[0]

    def choose_work(self, active: int = 0, *, plateau: bool = False, capacity: int = 3):
        all_areas = self.state.open_areas()
        areas = [area for area in all_areas if area.get("kind") != "whole-harness"] or all_areas
        if not areas or active >= capacity:
            return []
        # Stronger-model attempts take priority over another default-model visit:
        # each is one bounded session on code already reached and attacked without
        # a crash, so it pre-empts even the delta focus on that same area.
        self._queue_saturated_escalations()
        strong_tasks = []
        while self._strong_queue and len(strong_tasks) < capacity - active:
            strong = self._pop_strong()
            if strong:
                strong_tasks.append(strong)
        if strong_tasks:
            return strong_tasks
        focus = self._delta_focus_tasks(areas, active, capacity)
        if focus is not None:
            return focus
        tasks = []
        # Keep one slot for the ordinary first-visit pass. With only one worker,
        # alternate it with focused work; delta runs start with changed code.
        delta_first = self.pass_index == 0 and any(
            str(area.get("kind", "")).startswith("delta-")
            and area["id"] not in self.pass_visited for area in areas
        ) and not self._work_batches
        reserve_breadth = capacity - active > 1 or delta_first or self._work_batches % 2 == 1
        priority_limit = capacity - active - int(reserve_breadth)

        def priority_room():
            return len(tasks) < priority_limit

        deferred_this_round = 0
        while self.deferred_tasks and priority_room() and deferred_this_round < 2:
            deferred = self.deferred_tasks.popleft()
            deferred["id"] = f"task-{next(self._ids):06d}"
            tasks.append(self._assign_tier(deferred))
            deferred_this_round += 1
        while self._escalations and priority_room():
            tasks.append(self._pop_escalation())
        if (
            priority_room()
            and self._work_batches
            and not self._whole_harness_sent
            and self.expected_remaining_seconds() <= 2 * self.round_seconds
        ):
            whole = next((area for area in all_areas if area.get("kind") == "whole-harness"), None)
            if whole:
                tasks.append(
                    self._assign_tier(
                        {
                            "id": f"task-{next(self._ids):06d}",
                            "worker_type": "coverage-reach",
                            "area_id": whole["id"],
                            "budget_seconds": min(
                                self.round_seconds, self.budget.remaining(self.round_seconds)
                            ),
                            "output_paths": self._outputs(),
                        }
                    )
                )
                self._whole_harness_sent = True
        # Until every changed production area has had its first visit, a reach
        # record elsewhere must not take a slot from the diff (V9 libexif: an
        # Olympus record ran first while the Fuji change that held the CPV waited).
        unvisited_delta = {
            area["id"] for area in areas
            if self.pass_index == 0 and self._changed_production(area)
            and not int(area.get("visits", 0) or 0)
        }
        reach = next(
            (record for record in self.state.open_reach_records()
             if record["status"] == "open"
             and self.pass_index >= self._reach_resume_pass.get(record["id"], 0)
             and (not unvisited_delta or record.get("area_id") in self._delta_ids(areas))),
            None,
        )
        # Reach records come from static scan sites; agents called most of them
        # red herrings (V7 pcre2: 26 of 31 tasks on two files, the CPV in a third).
        # They may hold at most a third of the workers, so open-ended work runs.
        reach_room = len(self._reach_tasks) < max(1, capacity // 3)
        if reach and priority_room() and reach_room:
            reach["status"] = "active"
            self.state.persist()
            task_id = f"task-{next(self._ids):06d}"
            self._reach_tasks[task_id] = reach["id"]
            # Exact target coverage drives a two-stage lane. Unreached operations get
            # one focused reach task; once covered, the existing exploit worker tests
            # the operation for a reproducible sanitizer crash.
            worker_type = (
                "coverage-reach"
                if "target_reached" in reach and reach.get("target_reached") is not True
                else "reach-exploit"
            )
            tasks.append(
                self._assign_tier(
                    {
                        "id": task_id,
                        "worker_type": worker_type,
                        "area_id": reach["area_id"],
                        "budget_seconds": min(
                            self.round_seconds, self.budget.remaining(self.round_seconds)
                        ),
                        "output_paths": self._outputs(),
                        "reach_record": reach,
                    }
                )
            )
        # The re-steer interval (CRS_ROUND_SECONDS) is a re-planning cadence, not a limiter:
        # a long pass is closed so priorities and escalation are re-evaluated.
        if self.pass_visited and time.monotonic() - self.pass_started >= self.round_seconds:
            self._finish_pass(plateau)
        for _ in range(capacity - active - len(tasks)):
            kind = self._next_kind()
            occupied = {task["area_id"] for task in tasks}
            available = [area for area in areas if area["id"] not in occupied] or areas
            area = self._next_area(available, plateau)
            if (
                self.pass_index == 0
                and str(area.get("kind", "")).startswith("delta-")
                and area.get("visits", 0) == 1
            ):
                kind = "source-hypothesis"
            if (
                kind == "seed-generator"
                and self.generator_attempts[area["id"]] >= self.max_generator_iterations
            ):
                kind = "coverage-reach"
            task_kind = (
                "diff-triage"
                if kind == "source-hypothesis" and str(area.get("kind", "")).startswith("delta-")
                else kind
            )
            # The first visit to code the harness calls directly, or to a file with
            # a concrete static finding, is a hypothesis task: "what can go wrong
            # at this site" — not "fill an uncovered span". In the v3 sqlite3 runs
            # shell.c got eight coverage-gap tasks and no hypothesis task, and the
            # stale-error-offset bug in shell_error_context was never framed.
            first_visit = int(area.get("visits", 0) or 0) <= 1
            if (
                kind == "coverage-reach"
                and first_visit
                and (
                    area.get("kind") == "harness-callee"
                    or (area.get("kind") == "recon-source" and area.get("target_locations"))
                )
            ):
                task_kind = "source-hypothesis"
            if (
                kind == "seed-generator"
                and first_visit
                and area.get("kind") in {"harness-callee", "source-file", "recon-source"}
            ):
                # A code area's first visit looks for the bug; generators come later.
                kind = task_kind = "source-hypothesis"
            if (
                plateau
                and kind == "coverage-reach"
                and self.plateau_assists < self.max_plateau_assists
            ):
                task_kind = "stuck-assist"
                self.plateau_assists += 1
            task = {
                "id": f"task-{next(self._ids):06d}",
                "worker_type": task_kind,
                "area_id": area["id"],
                "budget_seconds": min(
                    self.round_seconds, self.budget.remaining(self.round_seconds)
                ),
                "output_paths": self._outputs(),
                "search_pass": self.pass_index,
                "escalated_pass": self.pass_escalated,
            }
            if kind == "seed-generator":
                self.generator_attempts[area["id"]] += 1
                task["iteration"] = self.generator_attempts[area["id"]]
            tasks.append(self._assign_tier(task))
        if tasks:
            self._work_batches += 1
        return tasks

    def release_generator_attempt(self, area_id):
        if self.generator_attempts[area_id] > 0:
            self.generator_attempts[area_id] -= 1

    def _close_exhausted_areas(self):
        """Close deprioritized areas that have been exhausted for >1h."""
        now = time.time()
        closed_any = False
        for area in self.state.areas:
            if area["status"] != "deprioritized":
                continue
            if "exhausted" not in area.get("signals", []):
                continue
            last_found = area.get("last_cpv_found_at", 0)
            if last_found and now - last_found > self.exhaustion_close_seconds:
                self.state.close_area(area["id"])
                closed_any = True
        if closed_any:
            self.state.persist()

    def _apply_engagement_signal(self, result: dict) -> None:
        """Boost area priority when a worker showed deep engagement without a crash.

        High output token usage with no give-up indicates the model found
        something worth investigating but couldn't construct a PoV — a positive
        signal for future scheduling (CrowdStrike GbVD guardrail-as-triage).

        Thresholds are configurable via CRS_ENGAGEMENT_TOKEN_FLOOR (default
        3000 — below this we consider the worker did routine work, not deep
        analysis) and CRS_ENGAGEMENT_MAX_BOOST (default 10.0 priority points —
        small enough to rerank among peers, not enough to dominate).
        """
        if result.get("give_up") or result.get("status") != "completed":
            return
        output_tokens = (result.get("usage") or {}).get("output_tokens", 0)
        if output_tokens < self.engagement_token_floor:
            return
        area_id = result.get("area_id", "")
        if not area_id:
            return
        for area in self.state.areas:
            if area["id"] != area_id:
                continue
            if area["status"] not in {"open", "active", "deprioritized"}:
                break
            prior = float(area.get("engagement_boost", 0.0) or 0.0)
            room = max(0.0, self.engagement_total_cap - prior)
            boost = min(self.engagement_max_boost, output_tokens / 2000.0, room)
            if boost <= 0:
                break
            area["priority"] = min(200.0, float(area["priority"]) + boost)
            area["engagement_boost"] = round(prior + boost, 2)
            signals = area.setdefault("signals", [])
            if "high-engagement" not in signals:
                signals.append("high-engagement")
            break

    def _observe_efficiency(self, result) -> None:
        if self.allocator is None:
            return
        outcome, _ = self._classify_result(result)
        # Measured progress only (target reached/closer, new coverage, a source
        # review); merely writing seeds is not progress until they add coverage.
        progressed = outcome == "progress"
        self.allocator.observe(
            str(result.get("worker_type", "")),
            str(result.get("model_tier", "") or "default"),
            cost=float(result.get("reported_cost", 0.0) or 0.0),
            seconds=float(result.get("elapsed_seconds", 0.0) or 0.0),
            progressed=progressed,
            failed=outcome == "tool_failure",
        )

    def _aimed(self, area_id: str, result) -> bool:
        """Is this a code area the Finder has deliberately, repeatedly attacked?

        A changed production area is reached by construction. Otherwise the signal
        is the Finder's own focus: a code area it has assigned attack tasks to is a
        reachable candidate it is pursuing. Requiring a coverage reach-record here
        was too strict in full mode — sqlite3's cpv_1 site (`test/shell.c`,
        `enlargeAndAppend`) was attacked twice then deprioritized without a
        reach-record, so it never escalated while an amalgamation callee did. A
        target_reached outcome or reach-record still counts.
        """
        area = next((a for a in self.state.areas if a.get("id") == area_id), None)
        if area is None:
            return False
        if self._changed_production(area) and self._is_code(area):
            return True
        if "target_reached" in set(result.get("progress_outcomes") or []):
            return True
        if any(r.get("area_id") == area_id and r.get("target_reached") is True
               for r in self.state.reach_records):
            return True
        # A code area the Finder itself keeps attacking (any status, including
        # deprioritized) is an escalation candidate; the per-trial cap bounds it.
        return bool(self._is_code(area) and str(result.get("worker_type")) in STRONG_WORKER_TYPES)

    def _note_miss(self, result) -> None:
        """Count a default-model miss on reached code; queue one strong attempt."""
        if not self.strong_model or not self.strong_max or self.escalation_canary_only:
            return
        area_id = str(result.get("area_id", ""))
        if (result.get("worker_type") not in STRONG_WORKER_TYPES or not area_id
                or result.get("model_tier") == "strong" or result.get("refusal")
                or area_id in self.crashed_areas or area_id in self.delta_solved
                or area_id in self._strong_areas or not self._aimed(area_id, result)):
            return
        self._misses[area_id] += 1
        if self._misses[area_id] < self.strong_after or len(self._strong_areas) >= self.strong_max:
            return
        self._strong_areas.add(area_id)
        task = result.get("task_packet") or {}
        self._strong_queue.append({"worker_type": result["worker_type"], "area_id": area_id,
                                   "reach_record": task.get("reach_record"),
                                   "misses": self._misses[area_id]})
        self._log_strong("queued", area_id=area_id, worker_type=result["worker_type"],
                         misses=self._misses[area_id])

    def _queue_saturated_escalations(self) -> None:
        """Escalate code the default model covered but never crashed.

        Streaming misses (_note_miss) stop arriving once coverage marks an area
        "consistent" and the scheduler deprioritises it — so a saturated CPV site
        (sqlite3 `test/shell.c` `enlargeAndAppend`) never reaches the 2-miss
        threshold. Coverage-saturated is not crashed: a deprioritised code area the
        Finder has actually visited is a prime, one-shot escalation target. Highest
        priority first; the per-trial cap still bounds the total.
        """
        if (not self.strong_model or self.escalation_canary_only
                or len(self._strong_areas) >= self.strong_max):
            return
        candidates = [
            area for area in self.state.areas
            if area.get("status") == "deprioritized" and self._is_code(area)
            and int(area.get("visits", 0) or 0) >= 1
            and area["id"] not in self._strong_areas
            and area["id"] not in self.crashed_areas
            and area["id"] not in self.delta_solved
        ]
        for area in sorted(candidates, key=lambda a: -float(a.get("priority", 0) or 0)):
            if len(self._strong_areas) >= self.strong_max:
                break
            self._strong_areas.add(area["id"])
            worker = "delta-attack" if self._changed_production(area) else "coverage-reach"
            self._strong_queue.append({"worker_type": worker, "area_id": area["id"],
                                       "reach_record": None,
                                       "misses": int(area.get("visits", 0) or 0)})
            self._log_strong("queued-saturated", area_id=area["id"],
                             visits=int(area.get("visits", 0) or 0))

    def _pop_strong(self):
        item = self._strong_queue.popleft()
        if item["area_id"] in self.crashed_areas or item["area_id"] in self.delta_solved:
            self._log_strong("dropped-solved", area_id=item["area_id"])
            return None
        task = {
            "id": f"task-{next(self._ids):06d}",
            "worker_type": item["worker_type"],
            "area_id": item["area_id"],
            "budget_seconds": min(self.strong_seconds, self.budget.remaining(self.strong_seconds)),
            "output_paths": self._outputs(),
            "model_tier": "strong",
            "prior_attempt": {"note": f"{item['misses']} earlier attempts on this code reached it"
                                      " but did not crash it; try a different approach."},
        }
        if item.get("reach_record"):
            task["reach_record"] = item["reach_record"]
        self._log_strong("dispatched", area_id=item["area_id"], task_id=task["id"],
                         worker_type=item["worker_type"])
        return task

    def _log_strong(self, kind: str, **fields) -> None:
        try:
            with self._strong_events.open("a") as stream:
                stream.write(json.dumps({"kind": kind, "model": self.strong_model,
                                         "timestamp": time.time(), **fields}) + "\n")
        except OSError:
            pass

    def observe_results(self, results):
        self._close_exhausted_areas()
        for result in results:
            self._note_miss(result)
            area_id = self._delta_tasks.pop(result.get("task_id"), None)
            if area_id and self._active_by_area[area_id] > 0:
                self._active_by_area[area_id] -= 1
            self._observe_efficiency(result)
            if result.get("status") == "failed" and result.get("error"):
                err_lower = str(result.get("error", "")).lower()
                retryable = "budget" not in err_lower and any(
                    kw in err_lower
                    for kw in ("timeout", "rate_limit", "429", "refusal", "refused", "connection")
                )
                task = result.get("task_packet", {})
                retry_key = (str(task.get("worker_type", "")), str(task.get("area_id", "")))
                cascade_requeues = (
                    self.cascade_enabled and result.get("model_tier") == "cheap"
                    and int(result.get("model_attempt", 1) or 1) < 2
                )
                if (retryable and not cascade_requeues
                        and self._retry_counts[retry_key] < self.max_task_retries):
                    self._retry_counts[retry_key] += 1
                    if task.get("worker_type") and task.get("area_id"):
                        self.deferred_tasks.append(
                            {
                                "worker_type": task["worker_type"],
                                "area_id": task["area_id"],
                                "budget_seconds": min(
                                    self.round_seconds, self.budget.remaining(self.round_seconds)
                                ),
                                "output_paths": self._outputs(),
                            }
                        )
            reach_id = self._reach_tasks.pop(result["task_id"], None)
            if reach_id:
                for record in self.state.reach_records:
                    if record["id"] == reach_id and record["status"] == "active":
                        record["status"] = "open"
                    if record["id"] == reach_id:
                        outcomes = set(result.get("progress_outcomes") or [])
                        progressed = bool(outcomes & {"closer", "new_coverage_elsewhere"}) or (
                            "target_reached" in outcomes and record.get("target_reached") is not True
                        )
                        self._reach_no_progress[reach_id] = (
                            0 if progressed else self._reach_no_progress[reach_id] + 1
                        )
                        if self._reach_no_progress[reach_id] >= 2:
                            self._reach_resume_pass[reach_id] = self.pass_index + 1
                            self._reach_no_progress[reach_id] = 0
            # An escalated attempt is never escalated again, even when the strong
            # lane is the same model as the cheap one and reports the cheap tier.
            if (self.cascade_enabled and result.get("model_tier") == "cheap"
                    and int(result.get("model_attempt", 1) or 1) < 2):
                outcome, outcomes = self._classify_result(result)
                self._persist_cascade(
                    {
                        "kind": "attempt-completed",
                        "task_id": result["task_id"],
                        "key": self._task_keys.pop(result["task_id"], ""),
                        "model": result.get("model"),
                        "model_tier": "cheap",
                        "model_attempt": result.get("model_attempt", 1),
                        "outcome": outcome,
                        "progress_outcomes": list(outcomes)[:8],
                        "reported_cost": result.get("reported_cost", 0.0),
                        "timestamp": time.time(),
                    }
                )
                if outcome != "progress":
                    task = result.get("task_packet", {})
                    self._escalations.append(
                        {
                            "worker_type": result.get("worker_type", "coverage-reach"),
                            "area_id": result.get("area_id", ""),
                            "reach_record": task.get("reach_record"),
                            "summary": {
                                "task_id": result["task_id"],
                                "model": result.get("model"),
                                "status": result.get("status"),
                                "give_up": bool(result.get("give_up")),
                                "progress_outcomes": list(outcomes)[:8],
                                "error": str(result.get("error") or "")[-500:],
                            },
                        }
                    )
                    self._escalations[-1]["summary"]["model_summary"] = str(
                        result.get("model_summary") or ""
                    )[-1000:]
                    self._persist_cascade(
                        {
                            "kind": "escalation-queued",
                            "task_id": result["task_id"],
                            "reason": outcome,
                            "timestamp": time.time(),
                        }
                    )
            elif self.cascade_enabled:
                self._task_keys.pop(result["task_id"], None)
        for result in results:
            self._apply_engagement_signal(result)
        if results:
            self.state.persist()
        if results:
            self._persist_cascade()

    def set_effective_budget(self, seconds: float) -> None:
        """Change 26: record effective budget after boot overhead."""
        self.effective_budget_seconds = seconds
        # The stall clock starts when the search starts, not before boot.
        if not self.pov_submissions_count:
            self.last_new_pov_at = time.monotonic()

    def update_plateau_state(self, plateau: bool) -> None:
        """Change 10/27: track plateau duration for self-stop decisions."""
        now = time.monotonic()
        if plateau:
            if self.coverage_plateau_start is None:
                self.coverage_plateau_start = now
        else:
            self.coverage_plateau_start = None

    def record_crash(self) -> None:
        """Change 27: increment total crash count."""
        self.total_crashes += 1

    def record_new_submission(self) -> None:
        """Change 10: track submission count and last new family time."""
        self.submissions_count += 1
        self.last_new_family_at = time.monotonic()

    def record_new_pov_submission(self) -> None:
        """Count only submitted proof inputs, not other submitted evidence."""
        self.pov_submissions_count += 1
        self.last_new_pov_at = time.monotonic()

    @property
    def hours_since_last_new_pov(self) -> float:
        return (time.monotonic() - self.last_new_pov_at) / 3600.0

    def expected_remaining_seconds(self) -> float:
        """Seconds until the deadline or the stall stop, whichever comes first."""
        left = self.budget.remaining(10**9)
        if self.stall_stop_hours > 0:
            stall_left = self.stall_stop_hours * 3600.0 - (time.monotonic() - self.last_new_pov_at)
            left = min(left, max(0.0, stall_left))
        return left

    @property
    def coverage_plateau_hours(self) -> float:
        if self.coverage_plateau_start is None:
            return 0.0
        return (time.monotonic() - self.coverage_plateau_start) / 3600.0

    @property
    def hours_since_last_new_family(self) -> float:
        return (time.monotonic() - self.last_new_family_at) / 3600.0

    @property
    def hours_elapsed(self) -> float:
        return (time.monotonic() - self._started_at) / 3600.0

    def should_stop(self) -> bool:
        """Budget expiry and the stall stop always stop.

        Plateau heuristics additionally require CRS_SELF_STOP=true.

        The v3 runs ended 2.05-2.26 h after the last new crash family with 1.7-5.6 h
        of budget left because the plateau term was permanently true; by default the
        run now uses its whole budget and the evaluator ends it once every CPV is in.
        """
        if self.budget.expired():
            self.stop_reason = self.stop_reason or "budget_expired"
            return True
        if (
            self.stall_stop_hours > 0
            and self.hours_since_last_new_pov >= self.stall_stop_hours
            and not self.pending_work()
        ):
            self.stop_reason = (
                "self_stop_no_new_pov" if self.pov_submissions_count else "self_stop_no_submitted_pov"
            )
            return True
        if not self.self_stop_enabled:
            return False
        if (
            self.coverage_plateau_hours >= 2.0
            and self.hours_since_last_new_family >= 2.0
            and self.submissions_count > 0
        ):
            self.stop_reason = "self_stop_plateau"
            return True
        if (
            self.hours_elapsed >= 4.0
            and self.total_crashes == 0
            and self.coverage_plateau_hours >= 2.0
        ):
            self.stop_reason = "self_stop_no_crashes"
            return True
        return False
