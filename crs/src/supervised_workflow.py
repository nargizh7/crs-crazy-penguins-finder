#!/usr/bin/env python3
"""Python-supervised Finder controller; LLMs are bounded workers, not owners."""
from __future__ import annotations
import json
import logging
import os
import re
import sys
import time
from pathlib import Path
from crs.src import prompts
from crs.src.area_planner import detect_project_root
from crs.src.corpus_manager import CorpusManager
from crs.src.claude_node import run_recorded_claude
from crs.src.allocator import EfficiencyAllocator, default_spend_probe
from crs.src.cost_ledger import CostLedger
from crs.src.coverage_manager import CoverageManager
from crs.src.context_retriever import SourceContextRetriever
from crs.src.discovery_state import DiscoveryState
from crs.src.encoder_manager import EncoderManager
from crs.src.fuzz_supervisor import FuzzSupervisor
from crs.src.generator_manager import GeneratorManager
from crs.src.health import HealthMonitor
from crs.src.limits import env_bool, env_int
from crs.src.model_router import ModelRouter
from crs.src.playbooks import retrieve as retrieve_playbooks
from crs.src.symbolic import BranchSolver
from crs.src.requirement_coverage import RequirementCoverage
from crs.src.recon import ReconManager
from crs.src.scheduler import FinderScheduler
from crs.src.tamper import find_tampered_files
from crs.src.delta import changed_lines, hunks_for
from crs.src.schemas import atomic_write_json
from crs.src.exploit_chains import build_chain_prompt, select_trees
from crs.src.worker_runner import WorkerRunner

logger = logging.getLogger("crs.supervised")


class SupervisedFinderController:
    def __init__(self, ctx, *, tick_seconds: float = 2.0, components=None):
        self.ctx = ctx
        state_root = ctx.agent_work_dir / "state"
        # Worker shells inherit this: crs-fuzz/crs-afl then refuse start/stop (R-20).
        os.environ["CRS_FUZZ_LIFECYCLE_OWNER"] = "runtime"
        project_dir = None
        if components is None:
            # /src holds the project next to fuzzing-engine checkouts; every scan is
            # confined to the project while paths stay relative to /src.
            project_dir = detect_project_root(ctx.source_dir, ctx.harness)
            fuzzers = FuzzSupervisor(ctx.harness, diffs=tuple(ctx.diffs), state_root=state_root,
                                     source_dir=ctx.source_dir, project_dir=project_dir)
            state = DiscoveryState(state_root, ctx.harness, ctx.source_dir, project_dir=project_dir)
            corpus = CorpusManager(ctx.harness, state_root, fuzzers.use_afl, candidates=ctx.pov_dir)
            fuzzers.corpus = corpus
            coverage = CoverageManager(ctx.harness, ctx.agent_work_dir / "coverage_snapshots")
            generators = GeneratorManager(ctx.agent_work_dir / "generators", corpus, ctx.pov_dir)
            encoders = EncoderManager(ctx.agent_work_dir / "encoders", ctx.harness, corpus)
            scheduler = FinderScheduler(state, ctx.budget)
            context_retriever = SourceContextRetriever(ctx.source_dir, getattr(ctx, "build_id", ""))
            recon = ReconManager(
                ctx.source_dir, state_root, getattr(ctx, "build_id", ""), harness=ctx.harness,
                project_dir=project_dir,
            )
            role = prompts.load_role("pov-gen", harness=ctx.harness, source_dir=ctx.source_dir)
            cost_ledger = CostLedger(state_root)
            allocator = EfficiencyAllocator(cost_ledger, ctx.budget, spend_probe=default_spend_probe())

            def canary_probe(model, prompt, label):
                slug = (model or "default").replace("/", "_")
                result = run_recorded_claude(
                    prompt,
                    cwd=ctx.source_dir,
                    system_prompt="Defensive startup capability check.",
                    timeout=env_int("CRS_MODEL_CANARY_TIMEOUT", 120, 10, 600),
                    log_path=ctx.agent_work_dir / f"model-canary-{slug}.jsonl",
                    ledger=ctx.ledger,
                    phase="model-canary",
                    worker_id=f"canary-{slug}",
                    area_id="startup",
                    model=model,
                    max_retries=0,
                )
                usage = result.usage or {}
                estimated = router.estimated_cost(model, usage)
                cost_ledger.record(
                    worker_id=f"canary-{slug}",
                    task_type="model-canary",
                    model=model or result.requested_model or "default",
                    fresh_tokens=usage.get("input_tokens", 0) + usage.get("output_tokens", 0),
                    cache_read_tokens=usage.get("cache_read_input_tokens", 0),
                    cache_write_tokens=usage.get("cache_creation_input_tokens", 0),
                    reported_cost=result.total_cost_usd or 0,
                    estimated_litellm_cost=estimated,
                    refusal=ModelRouter.is_refusal(result),
                    success=not result.is_error,
                )
                # The canary is the first real price per turn on this route.
                allocator.observe_turns(estimated or result.total_cost_usd or 0.0, result.num_turns)
                allocator.note_result_text("\n".join((result.text or "", result.stderr or "")))
                return result

            router = ModelRouter(canary_probe)
            roles = {
                "input-encoder": prompts.load_agent(
                    "encoder-gen", harness=ctx.harness, source_dir=ctx.source_dir
                ),
                "seed-generator": prompts.load_agent(
                    "generator-gen", harness=ctx.harness, source_dir=ctx.source_dir
                ),
                "source-hypothesis": prompts.load_agent(
                    "pov-gen", harness=ctx.harness, source_dir=ctx.source_dir
                ),
                "diff-triage": prompts.load_agent(
                    "diff-triage", harness=ctx.harness, source_dir=ctx.source_dir
                ),
                "coverage-reach": prompts.load_agent(
                    "pov-gen-cov", harness=ctx.harness, source_dir=ctx.source_dir
                ),
                "stuck-assist": prompts.load_agent(
                    "stuck-assist", harness=ctx.harness, source_dir=ctx.source_dir
                ),
                "reach-exploit": prompts.load_agent(
                    "reach-exploit", harness=ctx.harness, source_dir=ctx.source_dir
                ),
                "exploit-chain": prompts.load_agent(
                    "exploit-chain", harness=ctx.harness, source_dir=ctx.source_dir
                ),
                "delta-attack": prompts.load_agent(
                    "delta-attack", harness=ctx.harness, source_dir=ctx.source_dir
                ),
            }
            scheduler.allocator = allocator
            # Money is paced over the time the run will really have, and a stall
            # stop waits for staged crashes to finish replay.
            allocator.horizon = scheduler.expected_remaining_seconds
            promoter = getattr(ctx, "promoter", None)
            if promoter is not None and hasattr(promoter, "raw_backlog"):
                scheduler.pending_work = lambda: promoter.raw_backlog(include_authored=True) > 0
            workers = WorkerRunner(ctx, role, router=router, cost_ledger=cost_ledger, roles=roles,
                                   allocator=allocator)
            health = HealthMonitor(
                state_root,
                fuzzers,
                workers,
                state=state,
                router=router,
                cost_ledger=cost_ledger,
                promoter=ctx.promoter,
                coverage=coverage,
                corpus=corpus,
                allocator=allocator,
            )
            components = {
                "fuzzers": fuzzers,
                "state": state,
                "corpus": corpus,
                "coverage": coverage,
                "scheduler": scheduler,
                "workers": workers,
                "health": health,
                "router": router,
                "cost_ledger": cost_ledger,
                "allocator": allocator,
                "generators": generators,
                "encoders": encoders,
                "context_retriever": context_retriever,
                "recon": recon,
            }
        self.__dict__.update(components)
        self.project_dir = project_dir
        if not hasattr(self, "router"):
            self.router = ModelRouter()
        if not hasattr(self, "cost_ledger"):
            self.cost_ledger = CostLedger(state_root)
        if not hasattr(self, "allocator"):
            self.allocator = None
        self._budget_exhaustion_recorded = False
        self.tick_seconds = tick_seconds
        self.component_failures = {}
        self.started = False
        self.encoder_tasks = set()
        self._encoder_failures = 0
        self._max_encoder_failures = env_int("CRS_MAX_ENCODER_FAILURES", 3, 1, 20)
        self._reviewed_crashes = set()
        self._imported_worker_seeds = set()
        self._imported_failed_inputs = set()
        self._processed_ledger_idx = 0
        self.recon_findings = []
        self.call_graph = None
        self._focus_history: list[str] = []
        # Directed slot: rotate early when it stops finding anything toward the site.
        self.focus_stall_seconds = env_int("CRS_FOCUS_STALL_SECONDS", 900, 60, 28800)
        self._last_trace_at = float("-inf")
        self.codeql_inject_after = env_int("CRS_CODEQL_INJECT_AFTER_SECONDS", 1200, 0, 28800)
        self.late_game_fraction = env_int("CRS_LATE_GAME_PERCENT", 75, 50, 95) / 100.0
        self._late_game_triggered = False
        self._early_chains_enqueued = False
        self.symbolic = BranchSolver()
        self.telemetry_log = ctx.agent_work_dir / "telemetry.jsonl"
        self.boot_start = time.monotonic()
        self.requirement_coverage = RequirementCoverage(state_root)
        # Targeted fuzzing cadence: how often the side slot is re-aimed at the
        # function the reasoning lane is currently closest to.
        self.focus_seconds = env_int("CRS_FOCUS_SECONDS", 1200, 60, 28800)
        self._last_focus_at = float("-inf")

    def _record_coverage(self, name, evidence_path=None):
        try:
            if evidence_path is None:
                self.requirement_coverage.record_controller_step(name)
            else:
                self.requirement_coverage.record(
                    "R-57", name, "crs.src.supervised_workflow", evidence_path
                )
        except Exception as exc:
            self.component_failures["requirement_coverage"] = str(exc)
            logger.warning("requirement coverage evidence unavailable: %s", exc)

    def _safe(self, name, call, *args, default=None, **kwargs):
        try:
            result = call(*args, **kwargs)
        except Exception as exc:
            self.component_failures[name] = str(exc)
            logger.exception("component %s degraded", name)
            if hasattr(self, "health"):
                self.health.record_error(name, exc)
            return default
        self._record_coverage(name)
        return result

    def start_core_services(self):
        self._safe("models.canary", self.router.run_canaries)
        self._safe("fuzzers.start", self.fuzzers.start_all)
        if hasattr(self.corpus, "use_afl") and hasattr(self.fuzzers, "afl_active"):
            self.corpus.use_afl = self.fuzzers.afl_active
        self._safe("corpus.boot", self.corpus.import_boot_seeds, self.ctx.seeds)
        offline = 0
        if hasattr(self.corpus, "import_offline_corpus"):
            offline = (
                self._safe("corpus.offline", self.corpus.import_offline_corpus, default=0) or 0
            )
        retained = self._safe("corpus.flush", self.corpus.flush_pending, default=0) or 0
        if offline and hasattr(self.corpus, "record_offline_retained"):
            self._safe("corpus.offline-retained", self.corpus.record_offline_retained, retained)
        self._safe("state.boot", self.state.create_initial_areas, self.ctx.diffs)
        # Full mode has no diff; files that no longer match the project's own
        # Fossil manifest or Git work tree stand in for one.
        self.tampered_files = []
        source_dir = getattr(self.ctx, "source_dir", None)
        if source_dir and not getattr(self.ctx, "diffs", None) and env_bool("CRS_TAMPER_SCAN", True):
            self.tampered_files = self._safe(
                "recon.tamper", find_tampered_files, source_dir, default=[]) or []
            if self.tampered_files and hasattr(self.state, "add_tampered_areas"):
                self._safe("state.tamper", self.state.add_tampered_areas, self.tampered_files)
        if hasattr(self, "recon"):
            findings = self._safe("recon.boot", self.recon.run, default=[]) or []
            self.recon_findings = findings
            if findings:
                self._safe("state.recon", self.state.ingest_recon, findings)
            # Enhanced recon: format detection, CERT C, CodeQL security
            seed_dirs = [s.parent for s in self.ctx.seeds[:1]] if self.ctx.seeds else []
            if not seed_dirs:
                corpus_dir = Path(f"/artifacts/corpus/{self.ctx.harness}")
                if corpus_dir.is_dir():
                    seed_dirs = [corpus_dir]
            fmt = (
                self._safe("recon.format", self.recon.detect_format, seed_dirs, default="unknown")
                or "unknown"
            )
            self._safe("recon.cert_c", self.recon.scan_cert_c, default=[])
            if hasattr(self.recon, "ingest_benchmark_hints"):
                hint_findings = (
                    self._safe("recon.benchmark_hints", self.recon.ingest_benchmark_hints, default=[])
                    or []
                )
                if hint_findings:
                    self._safe("state.benchmark_hints", self.state.ingest_recon, hint_findings)
                    logger.info("ingested %d benchmark SARIF hints as recon areas", len(hint_findings))
            # CodeQL runs off the boot path: fetch the build-output DB and run the
            # security suite in a thread; findings are ingested on a later tick.
            # On by default in every mode: its findings seed the breadth search after
            # the delta attack rounds. CRS_CODEQL_IN_DELTA=false skips it in delta runs.
            if getattr(self.ctx, "diffs", None) and not env_bool("CRS_CODEQL_IN_DELTA", True):
                logger.info("delta mode: CodeQL recon skipped")
            elif hasattr(self.recon, "start_codeql_background") and env_bool("CRS_CODEQL_BACKGROUND", True):
                self._safe("recon.codeql_start", self.recon.start_codeql_background, default=False)
            else:
                self._safe("recon.codeql_security", self.recon.scan_codeql_security, default=[])
            # Update scheduler with format awareness
            self.scheduler.format_type = fmt
            self.scheduler.format_grammar = getattr(self.recon, "format_grammar", "")
            if hasattr(self.corpus, "format_grammar"):
                self.corpus.format_grammar = getattr(self.recon, "format_grammar", "")
            if hasattr(self.health, "format_type"):
                self.health.format_type = fmt
                self.health.format_grammar = getattr(self.recon, "format_grammar", "")
            if fmt == "binary":
                self.scheduler.max_generator_iterations = min(
                    self.scheduler.max_generator_iterations, 1
                )
            if hasattr(self.state, "close_toolchain_areas"):
                closed = self._safe("state.toolchain_close", self.state.close_toolchain_areas, default=0)
                if closed:
                    logger.info("closed %d toolchain areas (AFL++/compiler-rt)", closed)
            vuln_scores = (
                self._safe("recon.vuln_scores", self.recon.score_vulnerability_patterns, default={})
                or {}
            )
            if vuln_scores:
                self._safe("state.vuln_scores", self.state.apply_vuln_scores, vuln_scores)
            if hasattr(self.recon, "scan_compiler_warnings"):
                warning_findings = (
                    self._safe(
                        "recon.compiler_warnings", self.recon.scan_compiler_warnings, default=[]
                    )
                    or []
                )
                if warning_findings:
                    self._safe("state.compiler_warnings", self.state.ingest_recon, warning_findings)
            # Regenerate CLAUDE.md with enriched recon data
            self._safe("recon.claude_md", self._regenerate_claude_md)
        # Deterministic reachability: label every finding site with its static
        # route from the harness, so a worker is handed "harness -> f1 -> sink"
        # instead of having to reason out whether the site is reachable at all.
        self._safe("state.reachability", self._annotate_reachability)
        if hasattr(self.coverage, "register_targets"):
            self._safe("coverage.targets", self.coverage.register_targets, self.state.areas)
        initial = self._safe("coverage.boot", self.coverage.initial_snapshot, default={}) or {}
        if initial and hasattr(self.state, "apply_coverage"):
            self._safe("state.coverage", self.state.apply_coverage, initial)
        self._safe("health.boot", self.health.write_record, True)
        boot_elapsed = time.monotonic() - self.boot_start
        effective_budget = self.ctx.budget.remaining(10**9)
        if hasattr(self.scheduler, "set_effective_budget"):
            self.scheduler.set_effective_budget(effective_budget)
        if getattr(self, "allocator", None) is not None:
            self.allocator.set_run_seconds(effective_budget)
        logger.info(
            "boot took %.0fs; effective fuzzing budget: %.0fs", boot_elapsed, effective_budget
        )
        # Structured boot report for post-run diagnostics
        from collections import Counter

        boot_report = {
            "timestamp": time.time(),
            "harness": getattr(self.ctx, "harness", ""),
            "source_dir": str(getattr(self.ctx, "source_dir", "")),
            "format_type": (
                getattr(self.recon, "format_type", "unknown")
                if hasattr(self, "recon")
                else "unknown"
            ),
            "format_grammar": (
                getattr(self.recon, "format_grammar", "") if hasattr(self, "recon") else ""
            ),
            "grammar_detection_input": (
                (
                    getattr(self.recon, "harness", "")
                    or os.path.basename(str(getattr(self.recon, "source_dir", "")))
                )
                if hasattr(self, "recon")
                else ""
            ),
            "areas_created": len(self.state.areas),
            "area_kinds": dict(Counter(a.get("kind", "") for a in self.state.areas)),
            "area_sources": dict(
                Counter(
                    (
                        "aflplusplus"
                        if any("aflplusplus" in f for f in a.get("files", []))
                        else "target"
                    )
                    for a in self.state.areas
                )
            ),
            "cert_c_findings": (
                len(getattr(self.recon, "cert_c_findings", [])) if hasattr(self, "recon") else 0
            ),
            "seeds_imported": len(getattr(self.ctx, "seeds", [])),
            "seeds_from_archive": int(getattr(self.fuzzers, "seeds_from_archive", 0) or 0),
            "auto_dict_tokens": int(getattr(self.fuzzers, "auto_dict_tokens", 0) or 0),
            "harness_callee_areas": sum(
                1 for a in self.state.areas if a.get("kind") == "harness-callee"
            ),
            "sanitizer": os.environ.get("SANITIZER", "address"),
            "fuzz_assets": {
                key: str(value) if value is not None else None
                for key, value in (getattr(self.fuzzers, "assets", {}) or {}).items()
                if key in {"dict", "max_len"}
            },
            "project_dir": str(self.project_dir or ""),
            "effective_budget_seconds": effective_budget,
            "boot_seconds": round(boot_elapsed, 1),
            "component_failures": dict(self.component_failures),
        }
        atomic_write_json(self.ctx.agent_work_dir / "state" / "boot_report.json", boot_report)
        if (
            self.ctx.diffs
            and getattr(self.ctx, "promoter", None)
            and hasattr(self.ctx.promoter, "set_diff_files")
        ):
            self.ctx.promoter.set_diff_files(self.ctx.diffs)
        self.started = True

    def _regenerate_claude_md(self):
        """Regenerate CLAUDE.md with enriched recon results (format, CERT C, CodeQL)."""
        from crs.tools.cert_c import CertCFinding
        from dataclasses import asdict

        try:
            high = [
                asdict(CertCFinding(**f))
                for f in self.recon.cert_c_findings
                if f.get("confidence") == "high"
                # Every run's top-12 list was fuzzing-engine code (fuzztest/centipede).
                and not DiscoveryState._is_toolchain_file(str(f.get("file", "")))
            ][:12]
        except Exception:
            high = []
        claude_md = prompts.build_claude_md(
            language=self.ctx.language,
            sanitizer=os.environ.get("SANITIZER", "address"),
            source_dir=self.ctx.source_dir,
            build_dir=Path("/out"),
            work_dir=self.ctx.agent_work_dir,
            harness=self.ctx.harness,
            pov_dir=self.ctx.pov_dir,
            diffs=self.ctx.diffs,
            seeds=self.ctx.seeds,
            bug_candidates=self.ctx.bug_candidates,
            format_type=self.recon.format_type,
            format_grammar=getattr(self.recon, "format_grammar", ""),
            cert_c_findings=self.recon.cert_c_findings,
            cert_c_summary=self.recon.cert_c_summary,
            cert_c_high=high,
            tampered_files=getattr(self, "tampered_files", []),
            codeql_security_findings=[
                f for f in self.recon.codeql_security_findings or []
                if not DiscoveryState._is_toolchain_file(
                    str(f.get("file", "") if isinstance(f, dict) else getattr(f, "file", ""))
                )
            ],
        )
        try:
            (self.ctx.source_dir / "CLAUDE.md").write_text(claude_md)
            (self.ctx.agent_work_dir / "agent_claude_md.md").write_text(claude_md)
            grammar = getattr(self.recon, "format_grammar", "")
            grammar_in_md = (
                "grammar" in claude_md.lower() and grammar in claude_md.lower()
                if grammar
                else False
            )
            logger.info(
                "CLAUDE.md regenerated (format=%s, grammar=%s, grammar_block_rendered=%s, cert_c=%d, codeql=%d)",
                self.recon.format_type,
                grammar or "none",
                grammar_in_md,
                len(self.recon.cert_c_findings),
                len(self.recon.codeql_security_findings),
            )
        except OSError as exc:
            logger.warning("Failed to regenerate CLAUDE.md: %s", exc)

    def tick_once(self):
        disk_pressure = (
            self._safe("health.disk", self.health.disk_pressure, default=False)
            if hasattr(self.health, "disk_pressure")
            else False
        )
        # A replay backlog is the gate's own bounded brake (promotion.py); it no
        # longer throttles LLM workers or blocks fuzzer restarts. Both of those
        # amplified a mis-counted backlog into whole-run stalls in the v3 runs.
        replay_pressure = bool(
            getattr(getattr(self.ctx, "promoter", None), "raw_backpressure_paused", False)
        )
        if hasattr(self.fuzzers, "set_restart_policy"):
            reason = (
                "deadline" if self.ctx.budget.expired()
                else "disk pressure" if disk_pressure else ""
            )
            self.fuzzers.set_restart_policy(bool(reason), reason)
        self._safe("fuzzers.poll", self.fuzzers.poll)
        if hasattr(self.fuzzers, "set_backpressure") and getattr(self.ctx, "promoter", None):
            self._safe("fuzzers.backpressure", self.fuzzers.set_backpressure, replay_pressure)
        encoded = (
            self._safe("encoders.tick", self.encoders.tick, default=0)
            if hasattr(self, "encoders")
            else 0
        )
        generated = (
            self._safe("generators.tick", self.generators.tick, default=0)
            if hasattr(self, "generators") and not disk_pressure
            else 0
        )
        worker_root = self.ctx.agent_work_dir / "state" / "worker-seeds"
        worker_seeds = (
            [
                path
                for path in worker_root.rglob("*")
                if path.is_file()
                and not path.is_symlink()
                and path not in self._imported_worker_seeds
            ]
            if worker_root.exists()
            else []
        )
        if worker_seeds and hasattr(self.corpus, "import_worker_seeds"):
            self._safe("corpus.worker", self.corpus.import_worker_seeds, worker_seeds, default=0)
            self._imported_worker_seeds.update(worker_seeds)
        corpus_growth = self._safe("corpus.flush", self.corpus.flush_pending, default=0)
        if hasattr(self.fuzzers, "reload_for_new_seeds"):
            self.fuzzers.note_external_seeds(corpus_growth)
            self._safe("fuzzers.reload", self.fuzzers.reload_for_new_seeds, default=False)
        if hasattr(self.corpus, "maybe_minimize"):
            self._safe("corpus.minimize", self.corpus.maybe_minimize, default=False)
        if hasattr(self.state, "ingest_reach_updates"):
            self._safe(
                "reach.ingest",
                self.state.ingest_reach_updates,
                self.ctx.agent_work_dir / "reach-updates",
            )
        if hasattr(self.coverage, "register_reach_records"):
            self.coverage.register_reach_records(self.state.reach_records)
        if hasattr(self.coverage, "register_targets"):
            self.coverage.register_targets(self.state.areas)
        if encoded or generated or corpus_growth:
            coverage_summary = self._safe(
                "coverage.tick",
                self.coverage.maybe_snapshot,
                "corpus-growth",
                force=True,
                default={},
            )
        else:
            coverage_summary = self._safe(
                "coverage.tick", self.coverage.maybe_snapshot, "cadence", default={}
            )
        if coverage_summary and hasattr(self.state, "apply_coverage"):
            self._safe("state.coverage", self.state.apply_coverage, coverage_summary)
        new_records = self.ctx.ledger.records[self._processed_ledger_idx :]
        self._processed_ledger_idx = len(self.ctx.ledger.records)
        for record in new_records:
            if record.get("kind") == "proof" and record.get("status") in {"rejected", "unresolved"}:
                failed = record.get("input")
                if (
                    failed
                    and failed not in self._imported_failed_inputs
                    and hasattr(self.corpus, "import_failed_pov_attempt")
                ):
                    path = Path(failed)
                    if path.is_file() and not path.is_symlink():
                        self._safe(
                            "corpus.failed-pov",
                            self.corpus.import_failed_pov_attempt,
                            path,
                            default=False,
                        )
                        self._imported_failed_inputs.add(failed)
            if record.get("status") == "submitted":
                if hasattr(self.state, "ingest_replay"):
                    self._safe("state.replay", self.state.ingest_replay, record)
                if hasattr(self.state, "record_submission"):
                    self.state.record_submission(record)
                else:
                    self.state.mark_found(
                        str(record.get("investigation_group", record.get("input_sha256", "")))
                    )
                if hasattr(self.scheduler, "record_new_submission"):
                    self.scheduler.record_new_submission()
                if record.get("kind") == "proof" and hasattr(
                    self.scheduler, "record_new_pov_submission"
                ):
                    self.scheduler.record_new_pov_submission()
                if record.get("kind") == "proof" and hasattr(self.scheduler, "mark_delta_solved"):
                    solved = self.scheduler.mark_delta_solved(record, self.state.areas)
                    if solved:
                        logger.info("delta areas solved by a submitted PoV: %s", ", ".join(solved))
            if record.get("kind") == "proof" and record.get("status") in {
                "submitted",
                "reproduced",
            }:
                if hasattr(self.scheduler, "record_crash"):
                    self.scheduler.record_crash()
        plateau = (
            self._safe("coverage.plateau", self.coverage.is_plateau, default=False)
            if hasattr(self.coverage, "is_plateau")
            else False
        )
        # A plateau is only a plateau when a recent measurement says so; a failed or
        # stale snapshot means "unknown", which must not trigger stuck-assist or stop.
        if plateau and hasattr(self.coverage, "plateau_known"):
            plateau = bool(
                self._safe("coverage.plateau_known", self.coverage.plateau_known, default=False)
            )
        if hasattr(self.scheduler, "update_plateau_state"):
            self.scheduler.update_plateau_state(plateau)
        self._dispatch(plateau)
        self._safe("fuzzers.focus", self._rotate_focus, default=None)
        self._safe("fuzzers.focus_merge", self._merge_focus_finds, default=0)
        self._safe("reach.trace", self._trace_best_reach, default=None)
        self._safe("recon.codeql_ingest", self._ingest_codeql_background, default=0)
        self._safe("coverage_gap.inject", self._inject_coverage_gap_seeds, default=0)
        self._safe("late_game", self._maybe_enter_late_game, default=None)
        self._finish_tick()

    def _dispatch(self, plateau: bool) -> None:
        """Choose work for free worker slots, enrich the task packets, launch them."""
        model_allowed = (
            self._safe("health.models", self.health.model_work_allowed, default=True)
            if hasattr(self.health, "model_work_allowed")
            else True
        )
        if not model_allowed:
            self._safe("allocator.exhausted", self._record_budget_exhaustion)
        capacity = self._safe("workers.capacity", self._worker_capacity, default=3) or 3
        tasks = (
            []
            if not model_allowed
            else (
                self._safe(
                    "scheduler",
                    self.scheduler.choose_work,
                    self.workers.active_count(),
                    plateau=plateau,
                    capacity=capacity,
                    default=[],
                )
                if hasattr(self.coverage, "is_plateau")
                else self._safe(
                    "scheduler",
                    self.scheduler.choose_work,
                    self.workers.active_count(),
                    capacity=capacity,
                    default=[],
                )
            )
        )
        if hasattr(self.scheduler, "pop_pass_events"):
            for event in self.scheduler.pop_pass_events():
                self._safe("scheduler.pass", self._start_search_pass, event)
        if (
            hasattr(self, "encoders")
            and self.encoders.needs_work()
            and not self.encoder_tasks
            and self._encoder_failures < self._max_encoder_failures
        ):
            encoder_task = next(
                (task for task in tasks if task["worker_type"] == "seed-generator"), None
            )
            if encoder_task:
                if hasattr(self.scheduler, "release_generator_attempt"):
                    self.scheduler.release_generator_attempt(encoder_task["area_id"])
                encoder_task["worker_type"] = "input-encoder"
                encoder_task["output_paths"] = {"encoder_pending": str(self.encoders.pending)}
                self.encoder_tasks.add(encoder_task["id"])
        summarize = getattr(self.coverage, "summarize_for_worker", lambda _area: {})
        closest = getattr(self.coverage, "closest_input_to", lambda _area: "")
        self._prefetch_reaching_inputs(tasks)
        for task in tasks:
            area = next((item for item in self.state.areas if item["id"] == task["area_id"]), {})
            if task["worker_type"] == "delta-attack":
                # Only what the attack needs: the hunk, inputs that reach it, and
                # what earlier attempts on it concluded. No scan or coverage dumps.
                task["delta_hunk"] = hunks_for(self.ctx.diffs, area.get("files", []))
                task["delta_files"] = list(area.get("files", []))
                task["reaching_inputs"] = self._safe(
                    "coverage.reaching", getattr(self.coverage, "reaching_inputs", lambda _a, **_k: []),
                    area, lines=changed_lines(self.ctx.diffs, area.get("files", [])), default=[]) or []
                if hasattr(self.workers, "past_summaries"):
                    prior = self.workers.past_summaries(task["area_id"])
                    if prior:
                        task["prior_worker_summaries"] = prior
                continue
            task_area = dict(area)
            reach_target = str((task.get("reach_record") or {}).get("target_id", ""))
            if reach_target:
                task_area["active_target_id"] = reach_target
                task_area["target_locations"] = sorted(
                    area.get("target_locations", []),
                    key=lambda item: item.get("id") != reach_target,
                )
            task["area"] = {
                key: value
                for key, value in task_area.items()
                if key not in {"recon_findings", "target_locations"}
            }
            task["area"]["recon_findings"] = task_area.get("recon_findings", [])[:8]
            task["area"]["target_locations"] = task_area.get("target_locations", [])[:8]
            playbook_area = dict(area)
            if task.get("reach_record"):
                playbook_area["signals"] = [
                    *playbook_area.get("signals", []),
                    task["reach_record"].get("suspected_bug_class", ""),
                ]
            task["playbooks"] = retrieve_playbooks(playbook_area)
            if task["worker_type"] == "stuck-assist" and not task.get("reach_record"):
                area_reaches = [
                    r for r in self.state.reach_records
                    if r["area_id"] == task["area_id"]
                    and r["status"] in {"open", "active"}
                ]
                if area_reaches:
                    best = sorted(
                        area_reaches,
                        key=lambda r: (
                            0 if r.get("target_reached") else 1,
                            r.get("distance") if r.get("distance") is not None else 10**9,
                        ),
                    )[0]
                    task["reach_record"] = best
            if task["worker_type"] in {"reach-exploit", "stuck-assist"} and task.get(
                "reach_record"
            ):
                cmplog = next(
                    (
                        Path(value)
                        for value in task["reach_record"].get("debug_evidence", [])
                        if "cmplog" in str(value).lower() and Path(value).is_file()
                    ),
                    None,
                )
                task["symbolic_proposals"] = self._safe(
                    "symbolic.propose",
                    self.symbolic.propose_mutations,
                    task["reach_record"],
                    cmplog,
                    default={},
                )
            task["found_families"] = list(self.state.found_families)
            if hasattr(self, "context_retriever"):
                task["source_context"] = self._safe(
                    "context.retrieve",
                    self.context_retriever.retrieve,
                    task_area,
                    self.recon_findings,
                    default=[],
                )
            if task["worker_type"] in {"source-hypothesis", "coverage-reach"} and hasattr(
                self, "context_retriever"
            ):
                for record in reversed(self.ctx.ledger.records):
                    if record.get("status") != "submitted":
                        continue
                    digest = record.get("input_sha256")
                    if not digest or digest in self._reviewed_crashes:
                        continue
                    manifestation = record.get("observed_manifestation") or {}
                    if not manifestation:
                        continue
                    excerpts = self._safe(
                        "context.crash",
                        self.context_retriever.retrieve_for_crash,
                        manifestation,
                        default=[],
                    )
                    if not excerpts:
                        continue
                    task["crash_review"] = {
                        "input_sha256": digest,
                        "review_output_path": str(
                            self.ctx.agent_work_dir
                            / "source-reviews"
                            / f"{digest}-{task['id']}.json"
                        ),
                        "observed_manifestation": manifestation,
                        "replay_evidence": [
                            run.get("evidence")
                            for run in record.get("runs", [])[:2]
                            if isinstance(run, dict) and run.get("evidence")
                        ],
                        "source_context": excerpts,
                        "reconciliation_status": record.get("reconciliation_status", "unknown"),
                    }
                    self._reviewed_crashes.add(digest)
                    break
            if task["worker_type"] in {
                "source-hypothesis", "coverage-reach", "stuck-assist",
                "reach-exploit", "diff-triage", "exploit-chain",
            }:
                vuln_score = area.get("vuln_score", 0.0)
                if vuln_score > 0:
                    task["vuln_hints"] = {
                        "score": vuln_score,
                        "guidance": (
                            "High vulnerability density in this area. "
                            "Focus on buffer overflows (strcpy/memcpy with "
                            "computed sizes), use-after-free, and integer "
                            "truncation at cast boundaries."
                            if vuln_score >= 15.0
                            else "Moderate vulnerability density. Check "
                            "bounds on copy operations and heap "
                            "allocation/free patterns."
                        ),
                    }
            if task["worker_type"] == "exploit-chain" and task.get("chain_cwe"):
                task["chain_prompt"] = build_chain_prompt(
                    task["chain_cwe"], harness=self.ctx.harness
                )
            if hasattr(self, "encoders") and self.encoders.script_path.exists():
                task["encoder_path"] = str(self.encoders.script_path)
            if task["worker_type"] == "seed-generator" and hasattr(self, "generators"):
                task["generator_feedback"] = self.generators.feedback()
            if hasattr(self.scheduler, "format_grammar") and self.scheduler.format_grammar:
                task["format_grammar"] = self.scheduler.format_grammar
            if hasattr(self.workers, "past_summaries"):
                prior = self.workers.past_summaries(task["area_id"])
                if prior:
                    task["prior_worker_summaries"] = prior
            task["coverage_summary"] = self._safe(
                "coverage.summary", summarize, task["area_id"], default={}
            )
            task["closest_input"] = self._safe(
                "coverage.closest", closest, task_area or task["area_id"], default=""
            )
            if hasattr(self.coverage, "focused_evidence"):
                task["target_evidence"] = self._safe(
                    "coverage.focused",
                    self.coverage.focused_evidence,
                    task_area or task["area_id"],
                    default={},
                )
        results = self._safe("workers", self.workers.launch_or_poll, tasks, default=[]) or []
        self._consume_worker_results(results)

    def _prefetch_reaching_inputs(self, tasks) -> None:
        """Run the reaching-input probes for all delta areas at once (results are cached).

        One after another they held the first dispatch ~30 s per changed area
        (V10 libexif: two areas, 64 s from boot to the first agents).
        """
        probe = getattr(self.coverage, "reaching_inputs", None)
        ids = list(dict.fromkeys(t["area_id"] for t in tasks if t["worker_type"] == "delta-attack"))
        if probe is None or len(ids) < 2:
            return
        by_id = {area["id"]: area for area in self.state.areas}
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(ids)) as pool:
            for area_id in ids:
                area = by_id.get(area_id, {})
                pool.submit(self._safe, "coverage.reaching", probe, area,
                            lines=changed_lines(self.ctx.diffs, area.get("files", [])), default=[])

    def _ingest_codeql_background(self) -> int:
        """Turn finished background CodeQL findings into areas/targets, once.

        Deferred by CRS_CODEQL_INJECT_AFTER_SECONDS so the scheduler works
        diff/recon areas first and easy CPVs are found at v4 speed.
        """
        take = getattr(getattr(self, "recon", None), "take_codeql_findings", None)
        if take is None:
            return 0
        elapsed = time.monotonic() - self.boot_start
        if elapsed < getattr(self, "codeql_inject_after", 1200):
            return 0
        findings = take() or []
        if not findings:
            return 0
        added = self.state.ingest_recon(findings) if hasattr(self.state, "ingest_recon") else 0
        self._safe("state.reachability", self._annotate_reachability)
        if hasattr(self.coverage, "register_targets"):
            self.coverage.register_targets(self.state.areas)
        self._safe("recon.claude_md", self._regenerate_claude_md)
        logger.info("CodeQL background scan: %d findings ingested, %d new areas", len(findings), added)
        return len(findings)

    def _annotate_reachability(self) -> None:
        """Build the harness call graph once and label every target with its route."""
        from crs.src import call_graph as cg

        source_dir = getattr(self.ctx, "source_dir", None)
        if source_dir is None:
            return
        graph = cg.build_call_graph(source_dir, self.project_dir)
        if not graph.definitions:
            self.call_graph = graph
            return
        roots = cg.harness_roots(source_dir, getattr(self.ctx, "harness", ""), self.project_dir)
        if not roots:
            # Exotic harnesses (wireshark fuzzshark, nginx pov_harness) hide the
            # entry from find_harness_source; fall back to the universal libFuzzer
            # entry and the harness name itself when they are in the graph.
            roots = [fn for fn in ("LLVMFuzzerTestOneInput", "LLVMFuzzerTestOneInputNoReturn",
                                   getattr(self.ctx, "harness", ""))
                     if fn and fn in graph.definitions]
        graph.reachable_depths(roots)
        self.call_graph = graph
        # Give harness-reachable code its own areas (A-23): sink/name ranking misses
        # functions deep on a reachable path. Only when the harness roots resolved.
        if roots and env_bool("CRS_REACHABLE_AREAS", True) and hasattr(self.state, "add_reachable_areas"):
            self._safe("state.reachable-areas", self.state.add_reachable_areas, graph)
        # Persist for the worker-side `crs-src` facts tool and the chain trace.
        try:
            graph.save(self.ctx.agent_work_dir / "state" / "call-graph.json")
        except (OSError, AttributeError) as exc:
            logger.warning("call graph not persisted: %s", exc)
        reachable = 0
        for area in self.state.areas:
            targets = area.get("target_locations")
            if targets:
                cg.annotate_targets(targets, graph)
                reachable += sum(1 for t in targets if t.get("reachable") is True)
        if hasattr(self.state, "mark_dirty"):
            self.state.mark_dirty()
        if hasattr(self.state, "persist"):
            self._safe("state.reachability.persist", self.state.persist)
        logger.info("call graph: %d functions, %d roots, %d finding-sites statically reachable",
                    len(graph.definitions), len(roots), reachable)

    def _focus_candidate(self) -> str | None:
        """The function the fuzzer should concentrate on right now, if any.

        Preference: the best open reach record (a worker reached or approached a
        suspected sink and recorded what blocks it), then a statically-reachable
        finding site the corpus has not covered yet, then any named function.
        Evidence from the reasoning lane steers the engine; it never decides what
        counts as a bug.
        """
        harness = str(getattr(self.ctx, "harness", ""))
        defined = getattr(getattr(self, "call_graph", None), "definitions", None)

        def usable(name) -> str:
            name = str(name or "").strip()
            if not name or name == harness or " " in name or "(" in name:
                return ""
            # Recon falls back to the call name (`memcpy`) when it cannot find the
            # enclosing function; -focus_function on a non-project symbol makes every
            # fork child exit 1, which leaves the slot idle.
            if defined and name not in defined:
                return ""
            return name

        candidates: list[str] = []
        reachable: list[str] = []

        def add(function, is_reachable=False):
            function = usable(function)
            if not function:
                return
            if function not in candidates:
                candidates.append(function)
            if is_reachable and function not in reachable:
                reachable.append(function)

        if hasattr(self.state, "open_reach_records"):
            for record in self.state.open_reach_records():
                add(record.get("target_function"))
        for area in self.state.open_areas():
            if area.get("kind") == "whole-harness":
                continue
            # Named functions first (harness callees, delta hunks), then the
            # functions static findings point at. Source-file areas name no
            # functions, so without the finding sites the slot idled on sqlite3.
            for function in area.get("functions", []):
                add(function)
            for item in area.get("target_locations", []):
                if isinstance(item, dict):
                    add(item.get("function"), item.get("reachable") is True)
        if not candidates:
            return None
        # A statically-reachable finding site is a better aim than an unproven
        # name: the directed instance has a real route to drive toward.
        history = getattr(self, "_focus_history", [])
        for function in reachable:
            if function not in history:
                return function
        history = getattr(self, "_focus_history", [])
        for function in candidates:
            if function not in history:
                return function
        return candidates[0]  # every candidate has had a turn; start the cycle again

    def _focus_seeds(self, function: str, *, limit: int = 64) -> list[Path]:
        """Near-miss inputs for `function`: reach-record inputs for it, then the newest worker seeds."""
        seeds: list[Path] = []
        if hasattr(self.state, "open_reach_records"):
            for record in self.state.open_reach_records():
                if str(record.get("target_function") or "") == function and record.get("closest_input"):
                    seeds.append(Path(str(record["closest_input"])))
        root = getattr(self.ctx, "agent_work_dir", None)
        if root is not None:
            worker_root = Path(root) / "state" / "worker-seeds"
            if worker_root.exists():
                try:
                    recent = sorted(
                        (p for p in worker_root.rglob("*") if p.is_file() and not p.is_symlink()),
                        key=lambda p: p.stat().st_mtime, reverse=True,
                    )
                except OSError:
                    recent = []
                seeds.extend(recent[:limit])
        return seeds[:limit]

    def _rotate_focus(self) -> None:
        if not hasattr(self.fuzzers, "focus"):
            return
        now = time.monotonic()
        stall_after = getattr(self, "focus_stall_seconds", 900)
        stalled = bool(getattr(self.fuzzers, "focus_stalled", lambda _s: False)(stall_after))
        if now - self._last_focus_at < self.focus_seconds and not stalled:
            return
        self._last_focus_at = now
        target = self._focus_candidate()
        history = getattr(self, "_focus_history", None)
        if history is None:
            history = self._focus_history = []
        if target:
            history.append(target)
            del history[:-12]
        seeds = self._focus_seeds(target) if target else []
        changed = self.fuzzers.focus(target, seeds) if seeds else self.fuzzers.focus(target)
        if changed:
            logger.info("targeted fuzzing slot now on %s (%d near-miss seeds%s)",
                        target or "value profiling", len(seeds), ", previous target stalled" if stalled else "")

    def _merge_focus_finds(self) -> int:
        """Inputs the directed slot discovered go through the normal corpus admission."""
        take = getattr(self.fuzzers, "focus_new_files", None)
        if take is None or not hasattr(self.corpus, "import_worker_seeds"):
            return 0
        fresh = take() or []
        if not fresh:
            return 0
        imported = int(self.corpus.import_worker_seeds(fresh) or 0)
        if imported >= 20 and hasattr(self.fuzzers, "reload_for_new_seeds"):
            self.fuzzers.note_external_seeds(imported)
            self._safe("fuzzers.urgent_reload", self.fuzzers.reload_for_new_seeds, default=False)
        return imported

    _coverage_gap_injected: bool = False

    def _inject_coverage_gap_seeds(self) -> int:
        """After the first coverage snapshot, queue targeted tasks for delta areas with <15% coverage.

        If an area's primary files barely appear in the coverage data, the fuzzer hasn't
        found seeds that reach the vulnerable code. Queue a focused seed-generator task
        that names the uncovered functions so the LLM crafts inputs to reach them.
        """
        if self._coverage_gap_injected:
            return 0
        elapsed = time.monotonic() - self.boot_start
        if elapsed < 300:
            return 0
        snapshot = getattr(self.coverage, "latest", {})
        if not snapshot or not snapshot.get("frontier"):
            return 0
        self._coverage_gap_injected = True
        frontier = {item["file"]: item for item in snapshot.get("frontier", [])}
        enqueued = 0
        for area in self.state.open_areas():
            if area.get("kind") not in {"delta-source", "delta-function"}:
                continue
            if "submitted-family" in area.get("signals", []):
                continue
            area_files = area.get("files", [])
            if not area_files:
                continue
            low_coverage = False
            gap_files = []
            for file_path in area_files:
                info = frontier.get(file_path)
                if info is None:
                    low_coverage = True
                    gap_files.append(file_path)
                elif info.get("total", 0) > 0 and info["covered"] / info["total"] < 0.15:
                    low_coverage = True
                    gap_files.append(file_path)
            if not low_coverage or not gap_files:
                continue
            budget_secs = min(
                self.scheduler.round_seconds,
                self.ctx.budget.remaining(self.scheduler.round_seconds),
            )
            if budget_secs < 30:
                break
            task = {
                "worker_type": "seed-generator",
                "area_id": area["id"],
                "budget_seconds": budget_secs,
                "output_paths": {
                    "worker_seeds": str(self.ctx.agent_work_dir / "state" / "worker-seeds"),
                },
                "coverage_gap_files": gap_files,
                "coverage_gap_hint": (
                    f"Coverage is very low (<15%) in {', '.join(gap_files[:3])}. "
                    f"Generate seeds that exercise the functions in these files. "
                    f"Read the source to identify entry conditions and craft minimal valid inputs."
                ),
            }
            self.scheduler.deferred_tasks.append(task)
            enqueued += 1
            logger.info("coverage-gap seed task for area %s (files: %s)", area["id"], ", ".join(gap_files[:3]))
            if enqueued >= 4:
                break
        return enqueued

    def _trace_best_reach(self) -> str | None:
        """Name the first chain function a reach record's input never executes.

        Execution feedback instead of more reasoning (PBFuzz `detect_deviation`,
        FuzzingBrain `trace_pov`): the stuck-assist and reach-exploit packets
        carry the reach record, so the divergence point reaches the worker.
        Rate-limited; one input per call.
        """
        graph = getattr(self, "call_graph", None)
        if graph is None or not hasattr(self.coverage, "trace_chain"):
            return None
        now = time.monotonic()
        if now - self._last_trace_at < env_int("CRS_TRACE_SECONDS", 600, 30, 28800):
            return None
        self._last_trace_at = now
        for record in self.state.open_reach_records():
            function = str(record.get("target_function") or "").strip()
            candidate = str(record.get("closest_input") or "")
            if not function or not candidate or record.get("target_reached"):
                continue
            chain = graph.shortest_chain(function)
            if not chain:
                continue
            spans = [(name, *graph.span(name)) for name in chain if graph.span(name)]
            result = self.coverage.trace_chain(Path(candidate), spans)
            if not result:
                return None
            divergence = result.get("first_unreached")
            record["divergence_function"] = divergence or ""
            record["chain_executed"] = result.get("executed", [])
            record["updated_at"] = time.time()
            if hasattr(self.state, "mark_dirty"):
                self.state.mark_dirty()
            logger.info("reach %s: input executes %s; first unreached on the route: %s",
                        record.get("id"), " -> ".join(result.get("executed", [])) or "nothing",
                        divergence or "none (route fully executed)")
            return divergence
        return None

    _early_escalation_done: bool = False

    def _maybe_early_escalate(self) -> None:
        """After 40% of the run, escalate unsolved delta areas to a stronger model.

        Hard-to-crack CPVs (protocol state machines, multi-step triggers) need the
        reasoning model sooner than the late-game 75% threshold. This fires once.
        """
        if self._early_escalation_done:
            return
        if not hasattr(self, "state") or self.state is None:
            return
        elapsed = time.monotonic() - self.boot_start
        remaining = self.ctx.budget.remaining(10**9)
        if hasattr(self.scheduler, "expected_remaining_seconds"):
            remaining = min(remaining, self.scheduler.expected_remaining_seconds())
        total = remaining + elapsed
        if total <= 0 or elapsed / total < 0.40:
            return
        open_delta = [a for a in self.state.open_areas()
                      if a.get("kind") in {"delta-source", "delta-function"}
                      and "submitted-family" not in a.get("signals", [])]
        if not open_delta:
            return
        self._early_escalation_done = True
        if hasattr(self.scheduler, "force_escalated_pass"):
            self.scheduler.force_escalated_pass()
        logger.info("early escalation at %.0f%%: %d unsolved delta area(s)",
                    elapsed / total * 100, len(open_delta))

    def _maybe_enter_late_game(self) -> None:
        """After 75% of the expected run: tighten rotation, force escalation, flush corpus.

        The expected end is the deadline or the scheduler's earlier stall stop, so
        a run that will stop at 3 h does not wait for 75% of eight hours.
        """
        self._maybe_early_escalate()
        if not self._early_chains_enqueued and getattr(self.scheduler, "pass_index", 0) >= 1:
            # Exploit-chain tasks found the V7 pcre2 CPV and the sqlite zipfile
            # crashes, but only from the 6 h late game; queue them once the first
            # breadth pass has closed.
            self._early_chains_enqueued = True
            self._enqueue_exploit_chain_tasks()
        if self._late_game_triggered:
            return
        elapsed = time.monotonic() - self.boot_start
        remaining = self.ctx.budget.remaining(10**9)
        if hasattr(self.scheduler, "expected_remaining_seconds"):
            remaining = min(remaining, self.scheduler.expected_remaining_seconds())
        total = remaining + elapsed
        if total <= 0 or elapsed / total < self.late_game_fraction:
            return
        self._late_game_triggered = True
        logger.info("late-game mode at %.0f%% budget (%.0fh elapsed)",
                    elapsed / total * 100, elapsed / 3600)
        self.focus_seconds = max(600, self.focus_seconds // 2)
        self.focus_stall_seconds = max(300, self.focus_stall_seconds // 2)
        if hasattr(self.scheduler, "force_escalated_pass"):
            self.scheduler.force_escalated_pass()
        elif hasattr(self.scheduler, "pass_events"):
            self.scheduler.pass_events.append({
                "pass": getattr(self.scheduler, "pass_index", 0) + 1,
                "escalated": True, "alternate_models": False,
            })
        if hasattr(self.corpus, "maybe_minimize"):
            self._safe("corpus.late_minimize", self.corpus.maybe_minimize, default=False)
        self._enqueue_exploit_chain_tasks()

    _CWE_PAT = re.compile(r"CWE-\d+", re.I)

    _CODEQL_CWE_MAP: dict[str, str] = {
        "cpp/buffer-overflow": "CWE-120",
        "cpp/overflow-buffer": "CWE-120",
        "cpp/unbounded-write": "CWE-787",
        "cpp/overflowing-write": "CWE-787",
        "cpp/tainted-allocation-size": "CWE-789",
        "cpp/integer-overflow": "CWE-190",
        "cpp/uncontrolled-arithmetic": "CWE-190",
        "cpp/null-dereference": "CWE-476",
        "cpp/use-after-free": "CWE-416",
        "cpp/double-free": "CWE-415",
        "cpp/uninitialized-local": "CWE-457",
        "cpp/format-string": "CWE-134",
        "cpp/command-line-injection": "CWE-78",
        "cpp/path-injection": "CWE-22",
        "cpp/tainted-format-string": "CWE-134",
        "cpp/overflow-destination": "CWE-122",
        "cpp/signed-overflow-check": "CWE-190",
        "cpp/division-by-zero": "CWE-369",
    }

    @classmethod
    def _extract_cwe(cls, area: dict) -> str:
        """Extract a CWE identifier from an area's recon findings, signals, or CodeQL rules."""
        for finding in area.get("recon_findings", []):
            if not isinstance(finding, dict):
                continue
            rule_id = str(finding.get("operation", ""))
            if rule_id in cls._CODEQL_CWE_MAP:
                return cls._CODEQL_CWE_MAP[rule_id]
            for field in ("operation", "reason", "rule"):
                text = str(finding.get(field, ""))
                match = cls._CWE_PAT.search(text)
                if match:
                    return match.group(0).upper()
        for signal in area.get("signals", []):
            if isinstance(signal, str):
                match = cls._CWE_PAT.search(signal)
                if match:
                    return match.group(0).upper()
        return ""

    _EXPLOIT_CHAIN_MAX_TASKS = 8
    _TARGET_AREA_KINDS = {
        "source-file", "harness-callee", "delta-source", "delta-function", "coverage-source",
    }

    def _enqueue_exploit_chain_tasks(self) -> None:
        """Enqueue exploit-chain tasks for stalled target areas (not fuzzer internals)."""
        from crs.src.discovery_state import DiscoveryState
        areas = self.state.open_areas()
        enqueued = 0
        for area in areas:
            if enqueued >= self._EXPLOIT_CHAIN_MAX_TASKS:
                break
            if area.get("kind") not in self._TARGET_AREA_KINDS:
                continue
            if "submitted-family" in area.get("signals", []):
                continue
            files = area.get("files", [])
            if files and all(DiscoveryState._is_toolchain_file(f) for f in files):
                continue
            cwe = self._extract_cwe(area)
            if not cwe and not area.get("recon_findings") and not area.get("vuln_score"):
                continue
            budget_secs = min(
                self.scheduler.round_seconds,
                self.ctx.budget.remaining(self.scheduler.round_seconds),
            )
            if budget_secs < 30:
                break
            root = self.state.root.parent
            task = {
                "worker_type": "exploit-chain",
                "area_id": area["id"],
                "budget_seconds": budget_secs,
                "output_paths": {
                    "reach_updates": str(root / "reach-updates"),
                    "worker_seeds": str(root / "worker-seeds"),
                },
                "chain_cwe": cwe or "UNKNOWN",
            }
            self.scheduler.deferred_tasks.append(task)
            enqueued += 1
            logger.info("exploit-chain task queued for area %s (CWE %s)", area["id"], cwe or "UNKNOWN")

    def _worker_capacity(self):
        if not hasattr(self.workers, "capacity"):
            return 3
        return self.workers.capacity(
            open_areas=len(self.state.open_areas()),
            models_ok=self.router.can_start() if hasattr(self.router, "can_start") else True,
        )

    def _record_budget_exhaustion(self) -> None:
        """Once the LLM key is spent, say so durably and keep fuzzing."""
        allocator = self.allocator
        if allocator is None or not allocator.exhausted or self._budget_exhaustion_recorded:
            return
        self._budget_exhaustion_recorded = True
        elapsed = time.monotonic() - self.boot_start
        record = {**allocator.snapshot(), "elapsed_seconds": round(elapsed, 1),
                  "deadline_remaining": self.ctx.budget.remaining(10**9), "timestamp": time.time()}
        atomic_write_json(self.ctx.agent_work_dir / "state" / "llm-budget-exhausted.json", record)
        logger.warning("LLM budget exhausted after %.0fs with %.0fs left; fuzzing-only from now on",
                       elapsed, record["deadline_remaining"])

    def _start_search_pass(self, event):
        """Apply a new search pass: rotate reasoning models and refresh the coverage map."""
        if hasattr(self.router, "set_pass_variant"):
            self.router.set_pass_variant(event.get("alternate_models", False))
        if event.get("escalated"):
            summary = self._safe(
                "coverage.pass",
                self.coverage.maybe_snapshot,
                "pass-escalation",
                force=True,
                default={},
            )
            if summary and hasattr(self.state, "apply_coverage"):
                self._safe("state.coverage", self.state.apply_coverage, summary)
        logger.info(
            "search pass %s started (escalated=%s)", event.get("pass"), event.get("escalated")
        )

    def _consume_worker_results(self, results):
        for result in results:
            progress_outcomes = result.setdefault("progress_outcomes", [])
            was_encoder = result["task_id"] in self.encoder_tasks
            self.encoder_tasks.discard(result["task_id"])
            if was_encoder and result.get("status") != "completed":
                self._encoder_failures += 1
                if self._encoder_failures >= self._max_encoder_failures:
                    logger.warning(
                        "input-encoder failed %d times; disabling encoder slot-stealing",
                        self._encoder_failures,
                    )
            area = next(
                (item for item in self.state.areas if item["id"] == result.get("area_id")), None
            )
            if area is not None and hasattr(self.coverage, "measure_generated_input"):
                for artifact in result.get("artifacts", [])[:8]:
                    path = Path(artifact)
                    if not path.is_file() or path.is_symlink():
                        continue
                    measured_area = dict(area)
                    active_target = str(result.get("target_id") or "")
                    if active_target:
                        measured_area["active_target_id"] = active_target
                    progress = (
                        self._safe(
                            "coverage.worker-input",
                            self.coverage.measure_generated_input,
                            measured_area,
                            path,
                            default={},
                        )
                        or {}
                    )
                    outcome = progress.get("outcome") or progress.get("progress_state")
                    if outcome and outcome not in progress_outcomes:
                        progress_outcomes.append(outcome)
                    if progress and hasattr(self.state, "record_target_attempt"):
                        self._safe(
                            "state.target-attempt",
                            self.state.record_target_attempt,
                            area["id"],
                            progress,
                        )
            for evidence in result.get("evidence", []):
                if evidence.get("kind") == "source_review":
                    if hasattr(self.state, "apply_source_review"):
                        self._safe(
                            "state.source_review",
                            self.state.apply_source_review,
                            evidence["review"],
                        )
                    if getattr(self.ctx, "promoter", None) and hasattr(
                        self.ctx.promoter, "apply_source_review"
                    ):
                        self._safe(
                            "evidence.source_review",
                            self.ctx.promoter.apply_source_review,
                            evidence["review"],
                            evidence.get("path", ""),
                        )
        if hasattr(self.scheduler, "observe_results"):
            self._safe("scheduler.results", self.scheduler.observe_results, results)
        return results

    def _finish_tick(self):
        self._safe("state.persist", self.state.persist)
        if hasattr(self.health, "rejected_seeds") and hasattr(self.workers, "rejected_seeds_total"):
            self.health.rejected_seeds = self.workers.rejected_seeds_total
        self._safe("health", self.health.write_record)
        record = self._safe("metrics", self.write_runtime_metrics, default={})
        if record:
            self._safe("telemetry", self._append_telemetry, record)

    def _append_telemetry(self, record):
        record = dict(record)
        record["tick_timestamp"] = time.time()
        with open(self.telemetry_log, "a") as f:
            f.write(json.dumps(record) + "\n")

    def write_runtime_metrics(self):
        proofs = [item for item in self.ctx.ledger.records if item.get("kind") == "proof"]
        counts = {
            status: sum(item.get("status") == status for item in proofs)
            for status in ("submitted", "rejected", "unresolved", "deferred")
        }
        context = getattr(self, "context_retriever", None)
        recon = getattr(self, "recon", None)
        usage = getattr(self.cost_ledger, "records", [])
        reaches = getattr(self.state, "reach_records", [])
        reach_to_exploit = [
            max(0.0, float(item["updated_at"]) - float(item["created_at"]))
            for item in reaches
            if item.get("status") == "exploited"
            and isinstance(item.get("created_at"), (int, float))
            and isinstance(item.get("updated_at"), (int, float))
        ]
        cache_read = sum(item.get("cache_read_tokens", 0) for item in usage)
        cache_write = sum(item.get("cache_write_tokens", 0) for item in usage)
        fresh = sum(item.get("fresh_tokens", 0) for item in usage)
        cache_total = fresh + cache_read + cache_write
        record = {
            "build_id": getattr(self.ctx, "build_id", ""),
            "proof_counts": counts,
            "reach_to_exploit_seconds": reach_to_exploit,
            "coverage": getattr(self.coverage, "latest", {}) or {},
            "cache": {
                "source_hits": getattr(context, "cache_hits", 0),
                "source_misses": getattr(context, "cache_misses", 0),
                "recon_hits": getattr(recon, "cache_hits", 0),
                "recon_misses": getattr(recon, "cache_misses", 0),
                "llm_cache_read_tokens": sum(item.get("cache_read_tokens", 0) for item in usage),
                "llm_cache_write_tokens": cache_write,
                "llm_cache_reuse_ratio": cache_read / cache_total if cache_total else 0.0,
            },
            "cost_used": (self.allocator.spent if self.allocator is not None
                          else getattr(self.cost_ledger, "spent", 0.0)),
            "allocator": self.allocator.snapshot() if self.allocator is not None else {},
            "fuzzers": self.fuzzers.snapshot(),
            "component_failures": self.component_failures,
            "format_type": (
                getattr(self.recon, "format_type", "unknown")
                if hasattr(self, "recon")
                else "unknown"
            ),
            "format_grammar": (
                getattr(self.recon, "format_grammar", "") if hasattr(self, "recon") else ""
            ),
            "cert_c_rules": (
                getattr(self.recon, "cert_c_summary", {}) if hasattr(self, "recon") else {}
            ),
            "codeql_security_count": (
                len(getattr(self.recon, "codeql_security_findings", []))
                if hasattr(self, "recon")
                else 0
            ),
        }
        atomic_write_json(
            self.ctx.agent_work_dir / "state" / "runtime-metrics.json",
            record,
            schema="RuntimeMetrics",
        )
        return record

    def should_stop(self):
        return self.scheduler.should_stop()

    def drain_and_shutdown(self):
        self._safe("workers.close", self.workers.close)
        final_results = (
            self._safe("workers.final_results", self.workers.launch_or_poll, [], default=[]) or []
        )
        self._consume_worker_results(final_results)
        if getattr(self.ctx, "promoter", None) and hasattr(
            self.ctx.promoter, "flush_evidence_handoffs"
        ):
            self._safe("evidence.flush", self.ctx.promoter.flush_evidence_handoffs)
        self._safe("coverage.final", self.coverage.maybe_snapshot, "shutdown", force=True)
        fuzzer_health = self._safe("fuzzers.snapshot", self.fuzzers.snapshot, default={})
        replay_queue = (
            self._safe("replay.backlog", self.ctx.promoter.raw_backlog, default=0)
            if getattr(self.ctx, "promoter", None) and hasattr(self.ctx.promoter, "raw_backlog")
            else 0
        )
        unresolved = [
            record["id"]
            for record in getattr(self.state, "reach_records", [])
            if record.get("status") != "exploited"
        ]
        coverage_plateau = (
            self._safe("coverage.plateau", self.coverage.is_plateau, default=False)
            if hasattr(self.coverage, "is_plateau")
            else False
        )
        coverage_ran = bool(getattr(self.coverage, "latest", {}))
        self._safe("fuzzers.stop", self.fuzzers.stop)
        # Name the real reason: budget, a scheduler self-stop (opt-in), or a stop
        # from outside the container. The old label blamed the evaluator for stops
        # the scheduler had decided itself.
        stop_reason = str(getattr(self.scheduler, "stop_reason", "") or "")
        if self.ctx.budget.expired():
            reason = "internal_budget_exhausted"
        elif stop_reason.startswith("self_stop"):
            reason = stop_reason
        else:
            reason = "external_stop"
        promoter = getattr(self.ctx, "promoter", None)
        record = {
            "reason": reason,
            "stop_reason": stop_reason,
            "project_dir": str(self.project_dir or ""),
            "local_triage": dict(getattr(promoter, "triage_counts", {}) or {}),
            "deadline_remaining": self.ctx.budget.remaining(10**9),
            "cost_used": (self.allocator.spent if self.allocator is not None
                          else self.cost_ledger.spent),
            "llm_budget_exhausted": bool(getattr(self.allocator, "exhausted", False)),
            "open_areas": [a["id"] for a in self.state.open_areas()],
            "closed_areas": [a["id"] for a in self.state.areas if a["status"] == "closed"],
            "found_families": self.state.found_families,
            "coverage_plateau": coverage_plateau,
            "required_passes_completed": bool(
                self.started and coverage_ran and getattr(self.scheduler, "completed_passes", [1])
            ),
            "search_passes": list(getattr(self.scheduler, "completed_passes", [])),
            "worker_capacity": dict(getattr(self.workers, "last_capacity", {}) or {}),
            "fuzzer_health": fuzzer_health,
            "replay_queue": replay_queue,
            "unresolved_reach_records": unresolved,
            "component_failures": self.component_failures,
            "proof_counts": {
                s: sum(
                    1
                    for r in self.ctx.ledger.records
                    if r.get("kind") == "proof" and r.get("status") == s
                )
                for s in (
                    "submitted",
                    "rejected",
                    "unresolved",
                    "deferred",
                    "duplicate",
                    "off-target",
                )
            },
        }
        atomic_write_json(
            self.ctx.agent_work_dir / "state" / "stopping_record.json",
            record,
            schema="StoppingRecord",
        )
        self._record_coverage(
            "stopping_record", self.ctx.agent_work_dir / "state" / "stopping_record.json"
        )

    def run_until_deadline(self):
        self.start_core_services()
        # Launch the first agents now rather than after the first tick's corpus
        # merge and coverage pass (V10 Mac: 2.3 minutes between boot and agents).
        self._safe("dispatch.boot", self._dispatch, False)
        try:
            while not self.should_stop():
                # Fuzzers and workers outlive one bad tick; only the budget or a
                # signal (SystemExit, deliberately not caught) ends the run.
                try:
                    self.tick_once()
                except Exception as exc:  # noqa: BLE001
                    self.component_failures["tick"] = str(exc)
                    logger.exception("controller tick failed; continuing")
                time.sleep(self.tick_seconds)
        finally:
            self.drain_and_shutdown()


def main():
    from crs.src import runtime

    # Line-buffer stdout/stderr so logs survive a SIGKILL at container teardown.
    # Without this (and PYTHONUNBUFFERED in the image) a killed finder leaves an
    # empty log and a silent death is undiagnosable (2026-11-07 run: 0 bytes).
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(line_buffering=True)
        except (AttributeError, ValueError):
            pass
    _lvl = getattr(logging, os.environ.get("CRS_LOG_LEVEL", "INFO").upper(), logging.INFO)
    logging.basicConfig(
        level=_lvl, stream=sys.stdout, force=True,
        format="%(asctime)s [%(name)s] %(levelname)s %(message)s"
    )
    # First line out: proves the process started and shows its lane line-up, so
    # even a boot that hangs or crashes leaves a record of what was launched.
    logger.info(
        "Finder starting: pid=%d harness=%s cheap=%s reasoning=%s offensive=%s budget_caps=%s",
        os.getpid(), os.environ.get("HARNESS") or os.environ.get("CRS_HARNESS", "?"),
        os.environ.get("CRS_MODEL_CHEAP", "?"), os.environ.get("CRS_MODEL_REASONING", "?"),
        os.environ.get("CRS_MODEL_OFFENSIVE", "?"), os.environ.get("CRS_MODEL_BUDGET_CAPS", ""),
    )
    sys.stdout.flush()
    runtime.install_sigterm_handler()
    ctx = runtime.boot()
    try:
        SupervisedFinderController(ctx).run_until_deadline()
    finally:
        ctx.close()


if __name__ == "__main__":
    main()
