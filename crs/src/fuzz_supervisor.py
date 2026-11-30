"""Python-owned, fail-open fuzzing lifecycle."""
from __future__ import annotations
import logging
import os
import re
import signal
import subprocess
import time
from pathlib import Path
from dataclasses import dataclass, field
from crs.src.limits import env_bool, env_int
from crs.tools import afl, fuzzer
from crs.tools.common import write_dictionary
from crs.tools.common import (available_cpus, candidate_output, corpus_dir, fuzz_assets,
    import_seed_corpus_zip, require_harness, resolve_build_dir, seed_from_boot, set_affinity)

logger=logging.getLogger("crs.fuzz_supervisor")

@dataclass
class FuzzSupervisor:
    harness: str
    # AFL++ is on by default (team decision 2026-09-29, spec R-22 amendment);
    # it stays fail-open, so a missing AFL build never stops libFuzzer.
    use_afl: bool = field(default_factory=lambda: env_bool("CRS_ENABLE_AFL", True))
    component_errors: dict[str,str] = field(default_factory=dict)
    started: bool = False
    diffs: tuple[Path, ...] = ()
    state_root: Path | None = None
    # Corpus manager that screens and coverage-merges AFL's queue; None means AFL
    # discoveries stay in AFL's own output directory (never copied raw into the corpus).
    corpus: object | None = None
    side_processes: dict[str, subprocess.Popen] = field(default_factory=dict)
    side_logs: dict[str, Path] = field(default_factory=dict)
    afl_active: bool = False
    side_paused: bool = False
    restart_blocked: bool = False
    restart_block_reason: str = ""
    plan: dict | None = None
    side_restarts: dict[str, int] = field(default_factory=dict)
    afl_restarts: int = 0
    afl_synced_at: float = 0.0
    afl_sync_seconds: float = 30.0
    afl_sync_limit: int = field(default_factory=lambda: env_int("CRS_AFL_SYNC_LIMIT", 300, 1, 100000))
    # Restarts never stop: each consecutive failure of a component doubles its
    # wait (30 s .. 30 min), and the count resets once it has stayed up. V6 left
    # AFL dead after five quick restarts and retried libFuzzer every 2 s tick
    # while process creation was failing.
    restart_base_seconds: float = field(default_factory=lambda: float(env_int("CRS_RESTART_BASE_SECONDS", 30, 1, 3600)))
    restart_max_seconds: float = field(default_factory=lambda: float(env_int("CRS_RESTART_MAX_SECONDS", 1800, 1, 7200)))
    restart_failures: dict[str, int] = field(default_factory=dict)
    restart_at: dict[str, float] = field(default_factory=dict)
    alive_since: dict[str, float] = field(default_factory=dict)
    # Project-shipped dictionary / options / seed corpus (oss-fuzz conventions).
    assets: dict = field(default_factory=dict)
    seeds_from_archive: int = 0
    # Where the project lives, for the harness-derived dictionary (CRS_AUTO_DICT):
    # keyword-like string literals from the harness and the files it reaches,
    # appended to the shipped dictionary. None disables it (tests, tool probes).
    source_dir: Path | None = None
    project_dir: Path | None = None
    auto_dict_tokens: int = 0
    _afl_seen: set = field(default_factory=set)
    # Targeted fuzzing: the value-profile side slot is re-pointed at the function the
    # reasoning lane is closest to (libFuzzer -focus_function). Per-candidate
    # targeted fuzzing was the highest-impact component in FuzzingBrain V2's
    # ablation (arXiv 2605.21779); the slot returns to value profiling when cleared.
    focus_function: str | None = None
    focus_started_at: float = 0.0
    focus_corpus: Path | None = None
    focus_growth_at: float = 0.0
    focus_edges_at: float = 0.0
    _focus_last_edges: int = 0
    _focus_seen: set = field(default_factory=set)
    # libFuzzer ignores -reload in fork mode: a running -fork=N parent never reads a file
    # added to its corpus directory. Restarting is the only way merged seeds reach it.
    primary_reload_seconds: int = field(default_factory=lambda: env_int("CRS_PRIMARY_RELOAD_SECONDS", 900, 60, 28800))
    primary_started_at: float = 0.0
    external_seeds_pending: int = 0

    def _focus_target(self) -> str | None:
        for diff in self.diffs[:4]:
            try:
                if diff.stat().st_size > 2_000_000:
                    continue
                for line in diff.read_text(errors="replace").splitlines():
                    if line.startswith("@@"):
                        match = re.search(r"([A-Za-z_][A-Za-z_0-9]*)\s*\(", line.split("@@")[-1])
                        if match:
                            return match.group(1)
            except OSError:
                continue
        return None

    def _delta_dictionary(self) -> Path | None:
        if self.state_root is None or not self.diffs:
            return None
        tokens = set()
        for diff in self.diffs[:4]:
            try:
                if diff.stat().st_size > 2_000_000:
                    continue
                for line in diff.read_text(errors="replace").splitlines():
                    if not line.startswith("+") or line.startswith("+++"):
                        continue
                    tokens.update(re.findall(r'"([A-Za-z_][A-Za-z_0-9.-]{2,31})"', line))
                    if len(tokens) >= 64:
                        break
            except OSError:
                continue
        if not tokens:
            return None
        path = self.state_root / "delta-fuzzer.dict"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join('"' + token + '"\n' for token in sorted(tokens)[:64]))
        return path

    def _start_side(self, name: str, cpus: list[int], extra: list[str], dictionary: Path | None = None,
                    corpus: Path | None = None) -> None:
        if not cpus or self.state_root is None:
            return
        current = self.side_processes.get(name)
        if current and current.poll() is None:
            return
        build = resolve_build_dir("asan", None)
        harness_binary = require_harness(build, self.harness)
        # A private corpus (the directed slot's near-miss seeds) is the write
        # target; the shared corpus is passed as an extra read-only dir in `extra`.
        corpus = corpus or corpus_dir(self.harness)
        output = candidate_output(self.harness, None)
        corpus.mkdir(parents=True, exist_ok=True)
        output.mkdir(parents=True, exist_ok=True)
        seed_from_boot(corpus)
        command = fuzzer._build_cmd(harness_binary, corpus, output, seconds=0,
            jobs=len(cpus), max_len=self.assets.get("max_len"),
            dict_path=dictionary or self.assets.get("dict"),
            extra=["-timeout=25", "-rss_limit_mb=2560", *extra])
        log_path = self.state_root / f"{name}-fuzzer.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("ab") as log:
            process = subprocess.Popen(command, stdout=log, stderr=log,
                stdin=subprocess.DEVNULL, start_new_session=True, close_fds=True,
                preexec_fn=lambda: set_affinity(cpus))
        self.side_processes[name] = process
        self.side_logs[name] = log_path

    def _restart_due(self, name: str) -> bool:
        return time.monotonic() >= self.restart_at.get(name, 0.0)

    def _note_restart(self, name: str) -> None:
        failures = self.restart_failures.get(name, 0) + 1
        self.restart_failures[name] = failures
        wait = min(self.restart_max_seconds, self.restart_base_seconds * 2 ** (failures - 1))
        self.restart_at[name] = time.monotonic() + wait
        self.alive_since.pop(name, None)

    def _note_alive(self, name: str) -> None:
        now = time.monotonic()
        since = self.alive_since.setdefault(name, now)
        if now - since >= self.restart_max_seconds:
            self.restart_failures.pop(name, None)

    def set_restart_policy(self, blocked: bool, reason: str = "") -> None:
        """Prevent watchdog restarts while deadline, disk, or replay pressure says no."""
        self.restart_blocked = bool(blocked)
        self.restart_block_reason = reason if blocked else ""

    def set_backpressure(self, paused: bool) -> None:
        """Mirror the primary fuzzer's replay-backlog pause on side instances."""
        if paused == self.side_paused:
            return
        for process in self.side_processes.values():
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGSTOP if paused else signal.SIGCONT)
                except ProcessLookupError:
                    continue
        self.side_paused = paused

    def _stop_sides(self) -> None:
        for process in self.side_processes.values():
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=5)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL)
        self.side_processes.clear()

    @staticmethod
    def _infer_grammar(harness: str, assets: dict) -> str:
        name = harness.lower()
        dict_name = str(assets.get("dict") or "").lower()
        if "sql" in name or "sql" in dict_name:
            return "sql"
        if "json" in name or "json" in dict_name:
            return "json"
        if "xml" in name or "xml" in dict_name or "html" in name:
            return "xml"
        if "regex" in name or "pcre" in name:
            return "regex"
        return ""

    def _load_project_assets(self) -> None:
        """Pick up the dictionary, options and seed corpus the project ships in /out."""
        try:
            build = resolve_build_dir("asan", None)
            self.assets = fuzz_assets(build, self.harness)
            self.seeds_from_archive = import_seed_corpus_zip(build, self.harness,
                                                             corpus_dir(self.harness))
        except BaseException as exc:
            self.component_errors["fuzz-assets"] = str(exc)
            logger.warning("project fuzzing assets unavailable: %s", exc)
            self.assets = self.assets or {}
        grammar = self._infer_grammar(self.harness, self.assets)
        self._merge_harness_dictionary(grammar=grammar)
        logger.info("fuzzing assets for %s: dict=%s max_len=%s seed_archive=%d auto_dict_tokens=%d grammar=%s",
            self.harness, self.assets.get("dict"), self.assets.get("max_len"),
            self.seeds_from_archive, self.auto_dict_tokens, grammar)

    @staticmethod
    def _protocol_dict_for(harness: str) -> Path | None:
        """Return the pre-baked protocol dictionary for this harness, if one exists."""
        root = Path(__file__).resolve().parents[2] / "corpora" / "dictionaries"
        name = harness.lower()
        for hint, terms in (("ssh", ("ssh",)), ("pcre2", ("pcre", "regex")),
                            ("sql", ("sql", "sqlite", "customfuzz")),
                            ("magic", ("magic", "file_magic", "loaddb"))):
            if any(term in name for term in terms):
                candidate = root / f"{hint}.dict"
                if candidate.is_file() and not candidate.is_symlink():
                    return candidate
        return None

    def _merge_harness_dictionary(self, grammar: str = "") -> None:
        """Append harness-reachable string literals to the shipped dictionary.

        sql.dict has no `rot13`, `GENERATED` or `json`; the shell and the
        extensions the harness registers name them as literals. The merged file
        feeds libFuzzer, both side slots and AFL. Advisory: any failure keeps the
        shipped dictionary.

        When `grammar` is set (e.g. "sql"), grammar-specific keyword extraction
        runs first so parser keywords are never lost to the limit.
        """
        if self.source_dir is None or self.state_root is None or not env_bool("CRS_AUTO_DICT", True):
            return
        try:
            from crs.src.area_planner import harness_callee_areas, harness_literal_tokens
            callees = harness_callee_areas(self.source_dir, self.harness, self.project_dir)
            files = [name for area in callees for name in area.get("files", [])]
            tokens = harness_literal_tokens(self.source_dir, self.harness, self.project_dir,
                                            files=files, grammar=grammar)
            base = self.assets.get("dict")
            # Layer: project dict → protocol dict → auto-extracted tokens
            protocol_dict = self._protocol_dict_for(self.harness)
            if protocol_dict is not None:
                proto_tokens = []
                for line in protocol_dict.read_text(errors="replace").splitlines():
                    stripped = line.strip()
                    if stripped and not stripped.startswith("#"):
                        proto_tokens.append(stripped)
                # Protocol dict entries go before auto-extracted tokens
                tokens = proto_tokens + tokens
                logger.info("protocol dictionary loaded: %s (%d entries)", protocol_dict.name, len(proto_tokens))
            if not tokens and not base:
                return
            merged = write_dictionary(self.state_root / "merged-fuzzer.dict", tokens, base=base)
            if merged is not None:
                self.assets["dict"] = merged
                self.auto_dict_tokens = len(tokens)
        except BaseException as exc:  # noqa: BLE001 - never block the engine on a dictionary
            self.component_errors["auto-dict"] = str(exc)
            logger.warning("harness dictionary unavailable: %s", exc)

    def _validate_prebaked_seeds(self) -> None:
        """Run afl-showmap on pre-baked protocol seeds to log which ones hit new edges."""
        catalog_path = Path(__file__).resolve().parents[2] / "corpora" / "catalog.json"
        if not catalog_path.is_file():
            return
        try:
            import json
            build = resolve_build_dir("asan", None)
            showmap = build / "afl-showmap"
            if not showmap.exists():
                import shutil
                showmap_which = shutil.which("afl-showmap")
                if not showmap_which:
                    return
                showmap = Path(showmap_which)
            hb = require_harness(build, self.harness)
            catalog = json.loads(catalog_path.read_text())
            corpora_root = catalog_path.parent
            harness_lc = self.harness.lower()
            baseline_edges: set[str] = set()
            for entry in catalog:
                tags = [t.lower() for t in entry.get("tags", [])]
                if not any(t in harness_lc for t in tags):
                    continue
                seed_path = corpora_root / entry["path"]
                if not seed_path.is_file():
                    continue
                out_map = self.state_root / f"showmap-{seed_path.name}.txt" if self.state_root else Path(f"/tmp/showmap-{seed_path.name}.txt")
                try:
                    result = subprocess.run(
                        [str(showmap), "-o", str(out_map), "-t", "5000", "-m", "none",
                         "--", str(hb)],
                        input=seed_path.read_bytes(), capture_output=True, timeout=10,
                        env={**os.environ, "ASAN_OPTIONS": "abort_on_error=1:symbolize=0",
                             "PATH": f"{build}:{os.environ.get('PATH', '')}"})
                    if out_map.is_file():
                        edges = set(out_map.read_text().splitlines())
                        new_edges = edges - baseline_edges
                        baseline_edges.update(edges)
                        logger.info("seed %s: %d edges (%d new)", seed_path.name, len(edges), len(new_edges))
                    else:
                        logger.warning("seed %s: showmap produced no output (rc=%d)", seed_path.name, result.returncode)
                except (subprocess.TimeoutExpired, OSError) as exc:
                    logger.warning("seed %s: showmap failed: %s", seed_path.name, exc)
        except BaseException as exc:
            logger.warning("seed validation skipped: %s", exc)

    def _protocol_seed_corpus(self) -> Path | None:
        """Build a dedicated corpus directory containing only pre-baked protocol seeds."""
        catalog_path = Path(__file__).resolve().parents[2] / "corpora" / "catalog.json"
        if not catalog_path.is_file() or self.state_root is None:
            return None
        try:
            import json
            catalog = json.loads(catalog_path.read_text())
            corpora_root = catalog_path.parent
            harness_lc = self.harness.lower()
            proto_corpus = self.state_root / "protocol-corpus"
            proto_corpus.mkdir(parents=True, exist_ok=True)
            count = 0
            for entry in catalog:
                tags = [t.lower() for t in entry.get("tags", [])]
                if not any(t in harness_lc for t in tags):
                    continue
                seed_path = corpora_root / entry["path"]
                if seed_path.is_file():
                    dst = proto_corpus / seed_path.name
                    if not dst.exists():
                        dst.write_bytes(seed_path.read_bytes())
                        count += 1
            if count > 0:
                logger.info("protocol seed corpus: %d seeds for %s", count, self.harness)
                return proto_corpus
        except BaseException as exc:
            logger.warning("protocol seed corpus unavailable: %s", exc)
        return None

    def start_all(self) -> None:
        """Plan disjoint CPU sets once, then start every configured engine (R-20/21/22)."""
        self._load_project_assets()
        self._validate_prebaked_seeds()
        cpus = available_cpus()
        reserve = min(4, max(1, len(cpus) // 4))
        afl_count = min(4, max(2, len(cpus) // 8)) if self.use_afl and len(cpus) >= 8 else 0
        self.afl_active = bool(afl_count)
        os.environ["CRS_FUZZ_ENGINES"] = "libfuzzer,afl" if self.afl_active else "libfuzzer"
        side_budget = max(0, len(cpus) - reserve - afl_count - 1)
        value_profile = env_bool("CRS_LIBFUZZER_VALUE_PROFILE", env_bool("CRS_ENABLE_VALUE_PROFILE", False))
        value_count = 2 if value_profile and side_budget >= 2 else 0
        side_budget -= value_count
        focus = self._focus_target() if env_bool("CRS_ENABLE_DELTA_FOCUS", False) else None
        focus_count = 2 if focus and side_budget >= 2 else 0
        proto_corpus = self._protocol_seed_corpus()
        proto_count = 1 if proto_corpus and side_budget - focus_count >= 1 else 0
        fuzz_count = max(1, len(cpus) - reserve - afl_count - value_count - focus_count - proto_count)
        libfuzzer_cpus = cpus[:fuzz_count]
        value_cpus = cpus[fuzz_count:fuzz_count + value_count]
        focus_cpus = cpus[fuzz_count + value_count:fuzz_count + value_count + focus_count]
        proto_cpus = cpus[fuzz_count + value_count + focus_count:fuzz_count + value_count + focus_count + proto_count]
        afl_cpus = cpus[fuzz_count + value_count + focus_count + proto_count:fuzz_count + value_count + focus_count + proto_count + afl_count]
        os.environ["CRS_LIBFUZZER_CPUSET"] = ",".join(map(str, libfuzzer_cpus))
        if afl_cpus:
            os.environ["CRS_AFL_CPUSET"] = ",".join(map(str, afl_cpus))
        else:
            os.environ.pop("CRS_AFL_CPUSET", None)
        self.plan = {"libfuzzer": libfuzzer_cpus, "afl": afl_cpus, "sides": {
            "value-profile": (value_cpus, ["-use_value_profile=1"], None),
            "delta-focus": (focus_cpus, [f"-focus_function={focus}"] if focus else [],
                            self._delta_dictionary() if focus_count else None),
            "protocol-seeds": (proto_cpus, [], self.assets.get("dict"), proto_corpus),
        }}
        self.start_libfuzzer()
        for name in self.plan["sides"]:
            self.start_side(name)
        if self.afl_active:
            self.start_afl()

    def _stop_side(self, name: str) -> None:
        process = self.side_processes.pop(name, None)
        if process is None or process.poll() is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=5)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def focus(self, function: str | None, seeds: list[Path] | None = None) -> bool:
        """Point the side slot at `function`, or give it back to value profiling.

        Per-candidate directed fuzzing (FuzzingBrain V2's highest-impact component,
        PBFuzz's "the fuzzer mutates while the LLM thinks"): the slot gets its own
        small corpus — the worker's near-miss inputs for this site — plus the
        shared corpus as read-only extra input, and `-focus_function` keeps it on
        the site. Near-miss seeds often do not add coverage, so the main corpus
        merge rejects them; here they are the starting material regardless.
        Returns whether anything changed. The slot's CPUs come from the plan, so
        the primary fuzzer and AFL are untouched.
        """
        if self.plan is None:
            return False
        cpus = self.plan["sides"].get("value-profile", ([], [], None))[0]
        if not cpus:
            return False
        function = (function or "").strip() or None
        if function == self.focus_function:
            if seeds:
                self._seed_focus_corpus(function, seeds)
            return False
        self._stop_side("target-focus")
        self.plan["sides"].pop("target-focus", None)
        self.side_restarts.pop("target-focus", None)
        if function is None:
            self.focus_function = None
            self.focus_corpus = None
            self.start_side("value-profile")
            return True
        self._stop_side("value-profile")
        focus_dir = self._focus_dir(function)
        self._seed_focus_corpus(function, seeds or [])
        focus_flags = [f"-focus_function={function}", "-use_value_profile=1"]
        try:  # the shared corpus is read as an extra input dir; skip if absent
            focus_flags.append(str(corpus_dir(self.harness)))
        except OSError:
            pass
        self.plan["sides"]["target-focus"] = (cpus, focus_flags, None, focus_dir)
        self.focus_function = function
        self.focus_corpus = focus_dir
        self.focus_started_at = time.monotonic()
        self.focus_growth_at = self.focus_started_at
        self.focus_edges_at = self.focus_started_at
        self._focus_last_edges = 0
        self._focus_seen = {p.name for p in focus_dir.iterdir() if p.is_file()}
        self.start_side("target-focus")
        return True

    def _focus_dir(self, function: str) -> Path:
        slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", function)[:80]
        path = (self.state_root or Path("/work/agent/state")) / "focus" / slug
        path.mkdir(parents=True, exist_ok=True)
        return path

    def _seed_focus_corpus(self, function: str, seeds: list[Path], *, limit: int = 64,
                           max_bytes: int = 1024 * 1024) -> int:
        """Copy near-miss inputs into the slot's private corpus (bounded, deduped)."""
        focus_dir = self._focus_dir(function)
        added = 0
        for path in list(seeds)[:limit]:
            try:
                path = Path(path)
                if not path.is_file() or path.is_symlink() or path.stat().st_size > max_bytes:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if not data:
                continue
            import hashlib
            name = hashlib.sha1(data).hexdigest()
            target = focus_dir / name
            if not target.exists():
                target.write_bytes(data)
                added += 1
                self._focus_seen.add(name)
        return added

    def focus_new_files(self, *, limit: int = 200) -> list[Path]:
        """Inputs the directed slot found since the last call (for the shared corpus merge)."""
        if not self.focus_corpus or not self.focus_corpus.is_dir():
            return []
        fresh: list[Path] = []
        try:
            for path in sorted(self.focus_corpus.iterdir(), key=lambda p: p.stat().st_mtime):
                if path.is_file() and path.name not in self._focus_seen:
                    self._focus_seen.add(path.name)
                    fresh.append(path)
                    if len(fresh) >= limit:
                        break
        except OSError:
            return fresh
        if fresh:
            self.focus_growth_at = time.monotonic()
        return fresh

    def focus_stalled(self, seconds: float) -> bool:
        """True when the slot produces no new files OR no new coverage edges."""
        if self.focus_function is None:
            return False
        now = time.monotonic()
        log = self.side_logs.get("target-focus")
        if log is not None:
            progress = self._log_progress(log)
            edges = progress.get("last_reported_edges", 0)
            if edges > self._focus_last_edges:
                self._focus_last_edges = edges
                self.focus_edges_at = now
        file_stalled = now - self.focus_growth_at >= seconds
        edge_stalled = now - self.focus_edges_at >= seconds * 0.6
        return file_stalled or edge_stalled

    def start_libfuzzer(self) -> None:
        try:
            result=fuzzer.start(self.harness, seconds=0, jobs=len(self.plan["libfuzzer"]),
                dict_path=self.assets.get("dict"), max_len=self.assets.get("max_len"),
                extra=["-timeout=25", "-rss_limit_mb=2560"])
            if result not in {0,1}: raise RuntimeError(f"libFuzzer start returned {result}")
            self.started=True
            self.primary_started_at=time.monotonic()
        except BaseException as exc:
            self.component_errors["libfuzzer"]=str(exc); logger.exception("libFuzzer start failed")

    def note_external_seeds(self, count: int) -> None:
        """Worker, generator or AFL inputs were merged into the shared corpus."""
        self.external_seeds_pending += max(0, int(count or 0))

    def reload_for_new_seeds(self) -> bool:
        """Restart the primary (and value-profile slot) so they load merged seeds.

        Bounded by CRS_PRIMARY_RELOAD_SECONDS. The corpus lives on disk and the targeted
        slot already restarts on every rotation, so only the merge pass is repeated.
        """
        if (self.plan is None or not self.external_seeds_pending or self.restart_blocked
                or self.side_paused
                or time.monotonic() - self.primary_started_at < self.primary_reload_seconds):
            return False
        state = fuzzer._read_state(self.harness)
        if not state or state.get("paused") or not fuzzer._alive(state.get("pid", -1)):
            return False
        logger.info("restarting libFuzzer to load %d merged seed(s)", self.external_seeds_pending)
        self.external_seeds_pending = 0
        fuzzer.stop(self.harness)
        self.start_libfuzzer()
        if "value-profile" in self.side_processes:
            self._stop_side("value-profile")
            self.start_side("value-profile")
        return True

    def start_side(self, name: str) -> None:
        entry = self.plan["sides"][name]
        allocated, flags, dictionary = entry[0], entry[1], entry[2]
        private_corpus = entry[3] if len(entry) > 3 else None
        if not allocated:
            return
        try:
            self._start_side(name, allocated, flags, dictionary, corpus=private_corpus)
        except (OSError, ValueError, RuntimeError) as exc:
            self.component_errors[name] = str(exc)
            logger.warning("%s side fuzzer unavailable: %s", name, exc)

    def start_afl(self) -> None:
        try:
            dictionary = self.assets.get("dict")
            if dictionary:
                afl.start(self.harness, dict_path=dictionary)
            else:
                afl.start(self.harness)
        except BaseException as exc:
            # Fail-open (R-22/R-51): record the error; libFuzzer keeps running.
            self.component_errors["afl"]=str(exc); logger.warning("AFL unavailable: %s",exc)

    def _afl_alive(self) -> bool:
        state = afl._read_state(self.harness)
        return any(afl._alive(pid) for pid in afl._state_pids(state))

    def _poll_afl(self) -> None:
        """Route AFL crashes to the replay gate and its queue into the shared corpus."""
        now = time.monotonic()
        if now - self.afl_synced_at >= self.afl_sync_seconds:
            self.afl_synced_at = now
            try:
                # Under replay backpressure leave crashes in AFL's own output dir;
                # they are collected, never lost, once the backlog drains.
                if not self.side_paused:
                    afl._collect_crashes(self.harness, None)
                # AFL's queue reaches the shared corpus only through the corpus
                # manager's screening + coverage merge, never as raw copies.
                if self.corpus is not None and hasattr(self.corpus, "import_afl_queue"):
                    entries = afl.new_queue_entries(self.harness, self._afl_seen,
                                                    limit=self.afl_sync_limit)
                    if entries:
                        self.corpus.import_afl_queue(entries)
            except BaseException as exc:
                self.component_errors["afl-sync"] = str(exc)
        if self._afl_alive():
            self._note_alive("afl")
            return
        if self.restart_blocked:
            self.component_errors["afl-restart"] = self.restart_block_reason or "restart blocked"
        elif self._restart_due("afl"):
            self.afl_restarts += 1
            self._note_restart("afl")
            # The bug-pass binary is the least-proven piece; retry on the plain build.
            os.environ["CRS_AFL_BUGPASS"] = "false"
            self.component_errors["afl"] = f"AFL exited; restart {self.afl_restarts}"
            self.start_afl()

    def poll(self) -> None:
        state=fuzzer._read_state(self.harness)
        alive=bool(state and fuzzer._alive(state.get("pid",-1)))
        if alive:
            self._note_alive("libfuzzer")
        else:
            self.started=False
            if self.restart_blocked:
                self.component_errors["libfuzzer-restart"] = self.restart_block_reason or "restart blocked"
            elif self.plan is None:
                self.start_all()
            elif self._restart_due("libfuzzer"):
                self.component_errors.pop("libfuzzer-restart", None)
                self._note_restart("libfuzzer")
                self.start_libfuzzer()
        for name, process in list(self.side_processes.items()):
            if process.poll() is None:
                self._note_alive(name)
                continue
            self.component_errors[name] = f"side fuzzer exited with {process.returncode}"
            if self.restart_blocked or self.plan is None or not self._restart_due(name):
                continue
            self.side_restarts[name] = self.side_restarts.get(name, 0) + 1
            self._note_restart(name)
            self.start_side(name)
        if self.afl_active:
            self._poll_afl()

    @staticmethod
    def _log_progress(path: Path | None) -> dict:
        if path is None or not path.is_file():
            return {}
        try:
            with path.open("rb") as stream:
                stream.seek(max(0, path.stat().st_size - 65536))
                tail = stream.read().decode(errors="replace")
        except OSError:
            return {}
        matches = re.findall(r"#(\d+).*?\bcov:\s*(\d+)", tail)
        corpus = re.findall(r"\bcorp:\s*(\d+)", tail)
        crashes = sorted(set(re.findall(r"ERROR: AddressSanitizer:\s*([^\s]+)", tail)))
        result = {"last_reported_corpus_units": int(corpus[-1]) if corpus else 0,
            "observed_crash_classes": crashes[:16]}
        if matches:
            executions, coverage = matches[-1]
            result.update(last_executions=int(executions), last_reported_edges=int(coverage))
        return result

    def snapshot(self) -> dict:
        state=fuzzer._read_state(self.harness) or {}
        primary_log = state.get("log")
        return {"libfuzzer":{"alive":bool(state and fuzzer._alive(state.get("pid",-1))),
            "pid":state.get("pid"),"paused":state.get("paused",False),
            **self._log_progress(Path(primary_log) if primary_log else None)},
            "afl_enabled":self.afl_active,
            "afl_alive":self._afl_alive() if self.afl_active else False,
            "afl_restarts":self.afl_restarts,
            "side_restarts":dict(self.side_restarts),
            "side_instances":{name:{"alive":process.poll() is None,
                "pid":process.pid,"paused":self.side_paused,
                "log":str(self.side_logs.get(name,"")),
                **self._log_progress(self.side_logs.get(name))}
                for name,process in self.side_processes.items()},
            "focus_function":self.focus_function,
            "restart_blocked":self.restart_blocked,
            "restart_block_reason":self.restart_block_reason,
            "errors":dict(self.component_errors)}

    def stop(self) -> None:
        self._stop_sides()
        try: fuzzer.stop(self.harness)
        except BaseException: logger.exception("libFuzzer stop failed")
        if self.afl_active:
            try: afl.stop(self.harness)
            except BaseException: logger.exception("AFL stop failed")
