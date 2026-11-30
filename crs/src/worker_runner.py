"""Bounded independent Claude workers with stable-prefix task packets."""

from __future__ import annotations
import concurrent.futures
import json
import logging
import stat
import time
from pathlib import Path
from crs.src.claude_node import NO_WEB_TOOLS, run_recorded_claude
from crs.src.limits import env_float, env_int
from crs.src.schemas import validate_record

logger = logging.getLogger("crs.workers")

# Claude Code tools a Finder worker never needs. Every tool definition rides in
# every request, so unused ones are paid for on each turn; nested subagents
# (Task) multiply spend outside the task's allocation. Web tools stay withheld (R-05).
WORKER_DISALLOWED_TOOLS = (
    *NO_WEB_TOOLS,
    "Task", "TaskCreate", "TaskGet", "TaskList", "TaskOutput", "TaskStop", "TaskUpdate",
    "Workflow", "CronCreate", "CronDelete", "CronList", "ScheduleWakeup",
    "EnterWorktree", "ExitWorktree", "EnterPlanMode", "ExitPlanMode",
    "AskUserQuestion", "NotebookEdit",
)


def _reachability_hint(area: dict) -> str:
    """Spell out the precomputed route to the most-reachable finding site.

    Model-independence: the finder already computed, statically, that the harness
    can reach this function and by what path. A weak model should not have to
    re-derive reachability — it should start at the named site, confirm the route
    with the harness, and test the one condition. Absent for sites the static
    graph could not place (indirect calls); those stay "reason it out".
    """
    targets = [t for t in area.get("target_locations", []) if isinstance(t, dict)]
    reachable = [t for t in targets if t.get("reachable") is True and t.get("call_chain")]
    reachable.sort(key=lambda t: t.get("call_depth", 10**9))
    if not reachable:
        return ""
    best = reachable[0]
    where = f"{best.get('file', '?')}:{best.get('line', '?')}"
    what = best.get("operation") or best.get("finding_kind") or "the flagged operation"
    lines = [
        "PRECOMPUTED REACHABILITY (static, trust as a starting point, confirm by running the harness):",
        f"  site: {best.get('function', '?')} at {where} — {what}",
        f"  route from the harness: {best['call_chain']}",
        "  Start here: build an input that drives this route, run it through the harness,",
        "  and test whether the bound/overflow/lifetime condition at the site actually holds.",
    ]
    others = [t for t in reachable[1:4]]
    if others:
        lines.append("  other reachable sites: "
                     + "; ".join(f"{t.get('function', '?')} (depth {t.get('call_depth', '?')})"
                                 for t in others))
    return "\n".join(lines) + "\n"


def _salvage_summary(result) -> str:
    """Last reasoning a session produced, even when it was cut off.

    A session stopped by its allocation, a timeout or a provider error has no
    final answer, but its last assistant turns hold the hypothesis it was
    testing (V6: the PCRE2 lookbehind-overflow analysis died with its session).
    The next task on the area receives it as a prior summary.
    """
    text = str(result.text or "")
    failed_text = (
        not text
        or text.startswith("API Error")
        or bool(getattr(result, "allocation_spent", False))
    )
    if failed_text and getattr(result, "assistant_texts", None):
        tail = "\n".join(t for t in result.assistant_texts[-4:] if t and not t.startswith("API Error"))
        if tail:
            return ("[session ended before a final answer; last reasoning]\n" + tail)[-1500:]
    return text[-1000:]


def _delta_attack_prompt(packet: dict, harness: str) -> str:
    """Short plain-text task for one changed area: no JSON, scan lists or coverage dumps.

    V10 libexif task prompts were 640-1,900 words, mostly raw JSON of every memcpy a
    regex found; agents followed those hints off the diff.
    """
    harness = harness or "the harness"
    candidates = f"/artifacts/candidates/{harness}"
    seeds = (packet.get("output_paths") or {}).get("worker_seeds", "/work/agent/worker-seeds")
    reaching = packet.get("reaching_inputs") or []
    files = ", ".join(packet.get("delta_files") or []) or "the changed file"
    lines = [
        f"Task {packet['id']}: the change to {files} introduced a memory-safety bug that the",
        f"`{harness}` harness can reach. Make it crash.",
        "",
        "Changed code (unified diff):",
        "```diff",
        (packet.get("delta_hunk") or "(no hunk found; read /work/diffs)").rstrip(),
        "```",
        "",
    ]
    if reaching:
        lines.append("Corpus inputs that already execute this file (start from one of them):")
        lines.extend(f"- {path}" for path in reaching)
    else:
        lines.append(f"No measured input reaches this file yet; look in /artifacts/corpus/{harness} first.")
    lines += [
        "",
        f"Run an input: `/out/{harness} -runs=1 FILE` (ASan output means a crash).",
        f"Save every input you build under {seeds}. Save a crashing input to {candidates}",
        "as NAME.partial, then rename it to NAME, as soon as it crashes.",
    ]
    prior = packet.get("prior_worker_summaries") or []
    if prior:
        lines += ["", "Earlier attempts on this change concluded (do not repeat them):"]
        lines.extend(f"- {str(item).strip()[:600]}" for item in prior[-3:])
    if packet.get("angle"):
        lines += ["", f"Your angle: {packet['angle']}"]
    lines += ["", f"You have about {int(packet.get('budget_seconds', 900)) // 60} minutes. If you"
              " show the changed code cannot be reached or cannot go wrong, stop early and"
              " say exactly why, so the next attempt starts elsewhere."]
    return "\n".join(lines) + "\n"


class WorkerRunner:
    def __init__(
        self,
        ctx,
        stable_prefix: str,
        max_workers: int | None = None,
        runner=run_recorded_claude,
        router=None,
        cost_ledger=None,
        roles=None,
        allocator=None,
    ):
        self.ctx = ctx
        self.stable_prefix = stable_prefix
        self.runner = runner
        self.router = router
        self.cost_ledger = cost_ledger
        self.allocator = allocator
        self.roles = roles or {}
        self.max_workers = (
            max_workers
            or getattr(allocator, "max_workers", None)
            or env_int("CRS_MAX_WORKERS", 6, 1, 32)
        )
        self.last_capacity = {"capacity": 1, "reason": "start"}
        self.pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=self.max_workers, thread_name_prefix="finder-worker"
        )
        self.futures = {}
        self.results = []
        self.review_paths = {}
        self.review_candidates = {}
        self.task_packets = {}
        self.cancel = __import__("threading").Event()
        self.execution_meta = {}
        self.max_reported_artifacts = env_int("CRS_WORKER_MEASURE_INPUTS", 8, 1, 32)
        self.max_artifact_bytes = env_int(
            "CRS_WORKER_INPUT_MAX_BYTES", 4 * 1024 * 1024, 1, 64 * 1024 * 1024
        )
        self.rejected_seeds_total = 0

    def active_count(self):
        return sum(not f.done() for f in self.futures.values())

    def capacity(self, *, open_areas: int, models_ok: bool, **_ignored) -> int:
        """Concurrent worker count (R-63), set by measured efficiency.

        With an allocator the count is what measured burn per worker allows under
        the pace that spends the remaining budget at the deadline, at most one per
        open area and the hardware ceiling. Without one (unmetered spend) it is one
        worker per open area up to the pool size. The replay backlog and fuzzer
        liveness deliberately do not gate this lane: a paused or dead fuzzer is a
        reason for more directed reasoning, not less.
        """
        if not models_ok:
            self.last_capacity = {"capacity": 1, "open_areas": open_areas,
                                  "reason": "blocked: models_healthy"}
            return 1
        if self.allocator is not None:
            value = min(self.max_workers, self.allocator.capacity(open_areas=open_areas))
            self.last_capacity = dict(self.allocator.last_capacity, capacity=value)
            return value
        value = max(1, min(self.max_workers, int(open_areas)))
        self.last_capacity = {"capacity": value, "open_areas": open_areas, "reason": "unmetered"}
        return value

    def _run(self, task):
        packet = validate_record("WorkerTaskPacket", task)
        started = time.monotonic()
        started_wall = time.time()
        total_budget = max(1.0, float(packet["budget_seconds"]))
        generator_instruction = (
            f" If this is a seed-generator task, write the module to /tmp/{packet['id']}.py with a"
            " top-level `def generate(rnd):` (rnd is random.Random) or `def mutate(rnd, seed):` that"
            " returns bytes, importing only random/struct/zlib/json/math/binascii, then stage it with"
            f" `crs-gen /tmp/{packet['id']}.py`. crs-gen checks the module and prints the problem if"
            " it is rejected; fix it and run crs-gen again until it prints the staged path."
            if packet["worker_type"] == "seed-generator"
            else ""
        )
        if packet["worker_type"] == "input-encoder":
            generator_instruction = (
                f" Write the encoder module with a top-level `def encode(fields):` returning bytes and"
                f" its metadata under {packet['output_paths']['encoder_pending']}; check it with"
                " `crs-gen --encoder <module.py>` before creating the .py.done marker last."
            )
        role = self.roles.get(packet["worker_type"], self.stable_prefix)
        prompt = (_delta_attack_prompt(packet, getattr(self.ctx, "harness", "")) if packet["worker_type"] == "delta-attack" else
            f"DYNAMIC TASK PACKET\n"
            f"worker_type={packet['worker_type']} area_id={packet['area_id']} task_id={packet['id']}\n"
            f"task_packet={json.dumps(packet,sort_keys=True)}\n"
            + (
                "A confirmed PoV and bounded source excerpt are in crash_review. Compare the observed "
                "sanitizer behavior with the source operation and upstream length or lifetime provenance. "
                "Treat any root-cause explanation as a hypothesis, not a CPV verdict. Spend less effort "
                "on close variants if supported, but explore other paths when evidence is uncertain or "
                "contradictory. Do not discard, suppress, or delay a reproduced PoV. "
                "If you can support a source hypothesis, write a JSON object to "
                f"{packet.get('crash_review',{}).get('review_output_path','')} with fields "
                "candidate_id, reconciliation_status, source_mechanism_hypotheses, "
                "source_refs, and reason. Use unknown when uncertain; never invent evidence.\n"
                if packet.get("crash_review")
                else ""
            )
            + (
                "Review prior_worker_summaries in the task packet to avoid repeating earlier approaches. "
                if packet.get("prior_worker_summaries")
                else ""
            )
            + (
                f"EXPLOIT CHAIN TREE\n{packet['chain_prompt']}\n"
                "Walk this chain tree top-down against the source code. "
                "At each leaf, construct 3-5 precise inputs that trigger the condition. "
                if packet.get("chain_prompt")
                else ""
            )
            + _reachability_hint(packet.get("area") or {})
            + "Use the installed tools."
            + generator_instruction
            + " IMPORTANT: only write inputs to the candidate directory "
            "if they triggered a sanitizer crash, signal, or libFuzzer timeout during your testing. Non-crashing exploratory inputs belong "
            "in the seed/corpus area, never in the candidate directory. Do not decide whether a crash is valid."
            " This session has a fixed time and money allocation and can stop without warning:"
            " save every input you build to the worker_seeds path as soon as you create it, and"
            " stage a crashing input the moment it crashes, not at the end. Do not write summary or"
            " report files. Finish with at most 8 lines: the hypothesis, the site, what you tested,"
            " and what the next attempt should try."
        )
        if self.router and not self.router.can_start():
            raise RuntimeError("all configured model canaries failed")
        if self.allocator is not None and not self.allocator.can_start():
            raise RuntimeError("model budget exhausted")
        if self.allocator is None and self.cost_ledger and not self.cost_ledger.can_start():
            raise RuntimeError("model budget exhausted")
        model = self.router.choose_model(packet["worker_type"], packet) if self.router else None
        actual_tier = (
            "strong"
            if self.router and model and model == getattr(self.router, "escalation_model", None)
            else "cheap"
            if self.router and model == getattr(self.router, "cheap_model", None)
            else "escalation"
        )
        def _alloc(for_model):
            # The task's share of the remaining money, as a hard per-session cap that
            # Claude Code enforces itself (no single session can drain the trial),
            # clamped by this model's per-model ceiling in a mixed line-up.
            return self.allocator.allocation(
                packet["worker_type"], actual_tier, slice_seconds=total_budget,
                concurrency=max(1, int(self.last_capacity.get("capacity", 1) or 1)),
                model=for_model,
            )

        allocation = _alloc(model) if self.allocator is not None else None
        # A capped expensive model (e.g. Claude at its per-model ceiling) degrades to
        # the cheap model instead of dropping the task, so the work still happens.
        # Exception: a deliberate strong-tier escalation must use the strong model
        # or not run. Silently downgrading it to the cheap model would re-run the
        # exact lane that already missed this reached code twice, wasting the
        # scheduler's one escalation slot. Skip instead (the area stays for the
        # fuzzer / a later tick).
        cheap_model = getattr(self.router, "cheap_model", None) if self.router else None
        if actual_tier == "strong":
            # Escalation is a deliberate, bounded, high-value attempt: give it a real
            # budget so it can finish constructing a hard trigger. The live runs
            # showed Claude identifying the path (libssh2 re-keying double-free) or
            # working 44 turns (sqlite3) then stopping at ~$0.5-0.8 on money, well
            # under the per-model cap. Floor the session at CRS_ESCALATION_MIN_USD,
            # bounded by what the key and the claude cap still allow.
            if allocation is not None:
                floor = env_float("CRS_ESCALATION_MIN_USD", 3.0, 0.0)
                headroom = min(self.allocator.money_left(),
                               self.allocator.model_cap_remaining(model))
                allocation = min(max(allocation, floor), headroom)
                if allocation < self.allocator.min_useful_usd():
                    raise RuntimeError("escalation budget too small for the strong model")
        elif (allocation is not None and cheap_model and model != cheap_model
                and allocation < self.allocator.min_useful_usd()
                and self.allocator.model_cap_remaining(cheap_model) >= self.allocator.min_useful_usd()):
            model, actual_tier, allocation = cheap_model, "cheap", _alloc(cheap_model)
        if allocation is not None and allocation <= 0:
            raise RuntimeError("model budget exhausted")
        if allocation is not None and not self.allocator.reserve(packet["id"], allocation):
            raise RuntimeError("model budget exhausted")
        run_options = {"disallowed_tools": WORKER_DISALLOWED_TOOLS}
        if allocation is not None:
            run_options["max_budget_usd"] = self.allocator.session_cap(allocation, model)
        result = self.runner(
            prompt,
            cwd=self.ctx.source_dir,
            system_prompt=role,
            timeout=max(1, int(total_budget)),
            log_path=self.ctx.agent_work_dir / f"worker-{packet['id']}.jsonl",
            ledger=self.ctx.ledger,
            phase=packet["worker_type"],
            worker_id=packet["id"],
            area_id=packet["area_id"],
            model=model,
            cancel_event=self.cancel,
            **run_options,
        )
        refusal = bool(self.router and self.router.is_refusal(result))
        refused_estimated = 0.0
        if refusal:
            fallback = self.router.fallback(model, packet["worker_type"], packet)
            if fallback:
                remaining = total_budget - (time.monotonic() - started)
                if remaining < 1:
                    if self.router:
                        self.router.record_result(packet["worker_type"], model, result)
                    return result
                refused_cost = float(result.total_cost_usd or 0.0)
                refused_estimated = self.router.estimated_cost(model, result.usage or {})
                result = self.runner(
                    prompt,
                    cwd=self.ctx.source_dir,
                    system_prompt=role,
                    timeout=max(1, int(remaining)),
                    log_path=self.ctx.agent_work_dir / f"worker-{packet['id']}-fallback.jsonl",
                    ledger=self.ctx.ledger,
                    phase=packet["worker_type"],
                    worker_id=packet["id"],
                    area_id=packet["area_id"],
                    model=fallback,
                    cancel_event=self.cancel,
                    **{**run_options, **(
                        {"max_budget_usd": self.allocator.session_cap(
                            max(0.0, allocation - (refused_estimated or refused_cost)), fallback)}
                        if allocation is not None else {}
                    )},
                )
                # The refused attempt was billed too; keep it in this task's cost.
                result.total_cost_usd = float(result.total_cost_usd or 0.0) + refused_cost
                model = fallback
                actual_tier = (
                    "strong" if model == getattr(self.router, "escalation_model", None)
                    else "cheap" if model == getattr(self.router, "cheap_model", None)
                    else "escalation"
                )
        if self.router:
            self.router.record_result(packet["worker_type"], model, result)
        usage = result.usage or {}
        estimated = refused_estimated + (
            self.router.estimated_cost(model, usage)
            if self.router and hasattr(self.router, "estimated_cost")
            else 0.0
        )
        # Pace against the proxy's configured token prices. Claude Code's own
        # dollar figure uses a different price basis and remains in the ledger;
        # for a route with no configured prices it is converted at the ratio
        # calibrated from the key's spend (V8: GLM burn read $31/worker-hour).
        reported_cost = float(result.total_cost_usd or 0.0)
        ratio = self.allocator.unpriced_ratio() if self.allocator is not None else 1.0
        scale = self.allocator.key_scale() if self.allocator is not None else 1.0
        accounted_cost = estimated * scale if estimated else reported_cost / ratio
        if self.allocator is not None:
            self.allocator.note_result_text("\n".join((result.text or "", result.stderr or "")))
            self.allocator.observe_turns(accounted_cost, result.num_turns)
        if self.cost_ledger:
            self.cost_ledger.record(
                worker_id=packet["id"],
                task_type=packet["worker_type"],
                model=model or result.requested_model or "default",
                fresh_tokens=usage.get("input_tokens", 0) + usage.get("output_tokens", 0),
                cache_read_tokens=usage.get("cache_read_input_tokens", 0),
                cache_write_tokens=usage.get("cache_creation_input_tokens", 0),
                reported_cost=reported_cost,
                estimated_litellm_cost=estimated,
                refusal=refusal,
                success=not result.is_error,
            )
        self.execution_meta[packet["id"]] = {
            "model": model or result.requested_model or "default",
            "model_tier": actual_tier,
            "refusal": bool(refusal),
            "model_attempt": packet.get("model_attempt", 1),
            "give_up": bool(self.router and self.router.is_give_up(result)),
            "usage": result.usage or {},
            "reported_cost": accounted_cost,
            "claude_code_cost": reported_cost,
            "elapsed_seconds": max(0.0, time.time() - started_wall),
            "allocation_usd": allocation,
            "agent_log": str(self.ctx.agent_work_dir / f"worker-{packet['id']}.jsonl"),
            "model_summary": _salvage_summary(result),
        }
        return result

    def launch_or_poll(self, tasks=()):
        completed = []
        for task_id, future in list(self.futures.items()):
            if future.done():
                if self.allocator is not None and hasattr(self.allocator, "release"):
                    self.allocator.release(task_id)
                timed_out = False
                try:
                    result = future.result()
                    timed_out = bool(result.timed_out)
                    # A session killed at its time slice while mid-investigation did
                    # real work: its seeds, reach notes and last summary are kept and
                    # scored like any completed task instead of being discarded.
                    # The same holds for a session that spent its money allocation.
                    stopped_by_limit = timed_out or bool(getattr(result, "allocation_spent", False))
                    productive = stopped_by_limit and bool(result.assistant_texts or result.text)
                    status = "completed" if (not result.is_error or productive) else "failed"
                    error = None if productive else (result.stderr or None)
                except BaseException as exc:
                    status = "failed"
                    error = str(exc)
                evidence = []
                task = self.task_packets.pop(task_id, {})
                meta = self.execution_meta.pop(task_id, {})
                review_path = self.review_paths.pop(task_id, None)
                expected_candidate = self.review_candidates.pop(task_id, None)
                if status == "completed" and review_path is not None:
                    try:
                        info = review_path.lstat()
                        if stat.S_ISREG(info.st_mode) and info.st_size <= 16384:
                            review = validate_record(
                                "SourceReview", json.loads(review_path.read_text())
                            )
                            if review["candidate_id"] == expected_candidate:
                                evidence.append(
                                    {
                                        "kind": "source_review",
                                        "path": str(review_path),
                                        "review": review,
                                    }
                                )
                    except (OSError, ValueError, TypeError):
                        pass
                artifacts = []
                seed_root = task.get("output_paths", {}).get("worker_seeds")
                if seed_root:
                    root = Path(seed_root)
                    try:
                        for path in (sorted(root.iterdir()) if root.is_dir() else []):
                            info = path.lstat()
                            if (
                                stat.S_ISREG(info.st_mode)
                                and info.st_size <= self.max_artifact_bytes
                            ):
                                artifacts.append(str(path))
                                if len(artifacts) >= self.max_reported_artifacts:
                                    break
                    except OSError:
                        pass
                format_grammar = str(task.get("format_grammar", ""))
                if format_grammar and artifacts:
                    from crs.src.corpus_manager import validate_seed_format

                    valid = []
                    for a in artifacts:
                        try:
                            data = Path(a).read_bytes()
                            if validate_seed_format(data, format_grammar):
                                valid.append(a)
                            else:
                                logger.debug(
                                    "worker %s: rejected seed %s (wrong format)",
                                    task_id,
                                    Path(a).name,
                                )
                        except OSError:
                            valid.append(a)
                    rejected = len(artifacts) - len(valid)
                    if rejected:
                        logger.warning(
                            "worker %s: rejected %d/%d seeds (wrong format)",
                            task_id,
                            rejected,
                            len(artifacts),
                        )
                        self.rejected_seeds_total += rejected
                    artifacts = valid
                record = validate_record(
                    "WorkerResult",
                    {
                        "task_id": task_id,
                        "status": status,
                        "timed_out": timed_out,
                        "worker_type": str(task.get("worker_type", "")),
                        "area_id": str(task.get("area_id", "")),
                        "target_id": str((task.get("reach_record") or {}).get("target_id", "")),
                        "artifacts": artifacts,
                        "evidence": evidence,
                        "error": error,
                        "model": str(meta.get("model", "")),
                        "model_tier": str(meta.get("model_tier", task.get("model_tier", ""))),
                        "model_attempt": int(
                            meta.get("model_attempt", task.get("model_attempt", 1))
                        ),
                        "give_up": bool(meta.get("give_up", False)),
                        "refusal": bool(meta.get("refusal", False)),
                        "usage": dict(meta.get("usage", {})),
                        "reported_cost": float(meta.get("reported_cost", 0.0)),
                        "claude_code_cost": float(meta.get("claude_code_cost", 0.0)),
                        "elapsed_seconds": float(meta.get("elapsed_seconds", 0.0)),
                        "agent_log": str(meta.get("agent_log", "")),
                        "model_summary": str(meta.get("model_summary", "")),
                        "candidate_count": len(artifacts),
                        "progress_outcomes": [],
                        "task_packet": task,
                    },
                )
                self.results.append(record)
                completed.append(record)
                del self.futures[task_id]
        launched = 0
        for task in tasks:
            # Launch everything the scheduler handed out up to the pool size: a
            # scheduled-but-unlaunched task already counted as an area visit.
            if self.active_count() >= self.max_workers or launched >= self.max_workers:
                break
            seed_root = task.get("output_paths", {}).get("worker_seeds")
            if seed_root:
                seed_path = Path(seed_root) / task["id"]
                seed_path.mkdir(parents=True, exist_ok=True)
                task["output_paths"]["worker_seeds"] = str(seed_path)
            review = task.get("crash_review") or {}
            if review.get("review_output_path"):
                path = Path(review["review_output_path"])
                path.parent.mkdir(parents=True, exist_ok=True)
                self.review_paths[task["id"]] = path
                self.review_candidates[task["id"]] = review.get("input_sha256")
            self.task_packets[task["id"]] = dict(task)
            try:
                self.futures[task["id"]] = self.pool.submit(self._run, task)
            except RuntimeError as exc:
                # Thread exhaustion late in a long run ("can't start new thread":
                # seen with a 45k-seed corpus backlog). Stop launching this tick
                # but still RETURN the results already collected above, so a
                # completed crash is never discarded by this failure. The task is
                # unlaunched, so the scheduler will revisit the area next tick.
                self.task_packets.pop(task["id"], None)
                logger.warning("worker launch deferred (%s): %s", task["id"], exc)
                break
            launched += 1
        return completed

    def past_summaries(self, area_id: str, limit: int = 3) -> list[str]:
        """Return the last `limit` non-empty model summaries for `area_id`."""
        out = []
        for r in reversed(self.results):
            if r.get("area_id") == area_id and r.get("model_summary", "").strip():
                out.append(r["model_summary"])
                if len(out) >= limit:
                    break
        out.reverse()
        return out

    def close(self):
        self.cancel.set()
        self.pool.shutdown(wait=True, cancel_futures=True)
