"""Canonical corpus ingestion owned by the supervised controller."""
from __future__ import annotations
import hashlib
import json
import os
import logging
import re as _re
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from crs.src.limits import env_int
from crs.src.schemas import atomic_write_json
from crs.tools import afl, fuzzer
from crs.tools.common import corpus_dir, require_harness, resolve_build_dir


def validate_seed_format(data: bytes, grammar: str) -> bool:
    """Change 23: deterministic format validator for seed inputs.

    Returns True if the input matches the expected grammar, or if no grammar
    constraint applies. Zero LLM cost.
    """
    if not grammar:
        return True
    if grammar == "regex":
        try:
            text = data.decode("utf-8")
            _re.compile(text)
            return True
        except Exception:
            return False
    if grammar == "sql":
        try:
            text = data.decode("utf-8", errors="ignore").strip().upper()
            return text.startswith(
                ("SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "DROP",
                 "WITH", "EXPLAIN", "PRAGMA", "ATTACH", "BEGIN", "COMMIT"))
        except Exception:
            return False
    if grammar == "json":
        try:
            json.loads(data)
            return True
        except Exception:
            return False
    if grammar == "xml":
        try:
            import xml.etree.ElementTree as ET
            ET.fromstring(data)
            return True
        except Exception:
            return False
    return True

# libFuzzer names the artifact after what happened to the input it was running.
_ARTIFACT_KINDS = {"crash": "crash", "leak": "crash", "timeout": "deferred", "oom": "deferred",
    "slow-unit": "deferred"}


def _harness_binary(harness: str) -> Path:
    return Path(require_harness(resolve_build_dir("asan", None), harness))

logger=logging.getLogger("crs.corpus")

class CorpusManager:
    def __init__(self,harness:str,state_dir:Path,use_afl:bool=False,candidates:Path|None=None):
        self.harness=harness; self.state_dir=state_dir; self.use_afl=use_afl; self.candidates=candidates
        self.deferred=state_dir/"corpus-deferred"; self.screen_timeout=25
        self.pending=state_dir/"corpus-pending"; self.pending.mkdir(parents=True,exist_ok=True)
        self.events=state_dir/"corpus-events"; self.events.mkdir(parents=True,exist_ok=True); self.last_flush_error=None
        self.offline_selected=0;self.offline_staged=0
        # Change 23: format grammar for seed validation
        self.format_grammar:str=""
        self.rejected_seeds_dir=state_dir/"rejected-seeds"; self.format_rejections=0
        # Merges are bounded batches, back off after failures instead of retrying the
        # same failing command every tick (830 times in one v3 run), and the live
        # corpus is minimized on a cadence so merge/coverage never load tens of
        # thousands of units.
        self.batch=state_dir/"corpus-batch"
        self.merge_batch_base=env_int("CRS_MERGE_BATCH",200,1,100000)
        self.merge_batch=self.merge_batch_base
        self.merge_failures=0; self.merge_backoff_until=0.0; self.merge_backoff_base=300
        self.merge_pressure_batch=min(env_int("CRS_MERGE_PRESSURE_BATCH",50,1,1000), self.merge_batch_base)
        self.minimize_seconds=env_int("CRS_CORPUS_MINIMIZE_SECONDS",1800,0,86400)
        self.minimize_min_files=env_int("CRS_CORPUS_MINIMIZE_MIN_FILES",5000,1,10**7)
        self._last_minimize=float("-inf"); self._minimize_thread:threading.Thread|None=None
        self.last_minimize_result=None

    def _stage(self,path:Path,source:str)->Path|None:
        try: data=path.read_bytes()
        except OSError: return None
        if not data: return None
        digest=hashlib.sha256(data).hexdigest(); out=self.pending/digest
        created=not out.exists()
        if created: out.write_bytes(data)
        atomic_write_json(self.events/f"{time.time_ns()}-{digest[:12]}.json",{
            "timestamp":time.time(),"source":source,"path":str(path),
            "outcome":"pending","coverage_increased":False},schema="CorpusEvent")
        return out if created else None

    def import_boot_seeds(self,seeds:list[Path])->int:
        return sum(self._stage(p,"boot") is not None for p in seeds)
    def import_worker_seeds(self,paths:list[Path])->int:
        return sum(self._stage(p,"worker") is not None for p in paths)
    def import_generator_outputs(self,paths:list[Path])->int:
        return sum(self._stage(p,"generator") is not None for p in paths)
    def import_failed_pov_attempt(self,path:Path)->bool:
        return self._stage(path,"failed-pov") is not None
    def import_afl_queue(self,paths:list[Path])->int:
        return sum(self._stage(p,"afl") is not None for p in paths)
    def pending_count(self)->int:
        try:return sum(1 for p in self.pending.iterdir() if p.is_file())
        except OSError:return 0
    def infer_format_hint(self) -> str:
        name=self.harness.lower()
        for hint,terms in (("json",("json","jackson")),("xml",("xml","exif")),
                ("network-protocols",("http","nginx","curl","mongoose","ssh","socket"))):
            if any(term in name for term in terms):return hint
        return ""

    def import_offline_corpus(self, root: Path | None = None, *, format_hint: str = "") -> int:
        """Stage only small, licensed, harness/format-matched catalogue entries.

        The normal coverage merge in flush_pending decides what is retained.
        No remote download or implicit scan of private benchmark targets occurs.
        """
        root = root or Path(os.environ.get("CRS_OFFLINE_CORPUS_DIR", str(Path(__file__).resolve().parents[2]/"corpora")))
        format_hint = format_hint or self.infer_format_hint()
        manifest = root / "catalog.json"
        if root.is_symlink() or manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 65536:
            return 0
        try:
            entries = json.loads(manifest.read_text())
        except (OSError, ValueError):
            return 0
        if not isinstance(entries, list):
            return 0
        allowed = {"Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "CC0-1.0"}
        count = 0
        selected = 0
        total = 0
        for item in entries[:128]:
            if not isinstance(item, dict) or item.get("license") not in allowed:
                continue
            required={"source","format","size","coverage_achieved","minimized","last_benchmark_helped"}
            if not required.issubset(item) or not isinstance(item.get("minimized"),bool):
                continue
            if item.get("harness") not in {self.harness, "*"}:
                continue
            fmt = item.get("format")
            if format_hint and fmt not in {format_hint, "*"}:
                continue
            selected += 1
            relative = item.get("path")
            if not isinstance(relative, str) or not relative or Path(relative).is_absolute() or ".." in Path(relative).parts:
                continue
            path = root / relative
            if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
                continue
            try:
                if path.stat().st_size > 65536 or total + path.stat().st_size > 1048576:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            digest = item.get("sha256")
            if not isinstance(digest, str) or hashlib.sha256(data).hexdigest() != digest:
                continue
            if self._stage(path, f"offline:{item['license']}") is not None:
                count += 1
                total += len(data)
            if count >= 32:
                break
        self.offline_selected=selected;self.offline_staged=count
        atomic_write_json(self.state_dir/"offline-corpus-selection.json",
            {"format_hint":format_hint,"selected":selected,"staged":count,"catalog":str(manifest)},
            schema="OfflineCorpusSelection")
        logger.info("offline corpus selected=%d staged=%d format=%s",selected,count,format_hint)
        return count

    def record_offline_retained(self, retained:int) -> None:
        atomic_write_json(self.state_dir/"offline-corpus-selection.json",
            {"format_hint":self.infer_format_hint(),"selected":self.offline_selected,
             "staged":self.offline_staged,"retained":max(0,int(retained)),
             "catalog":str(Path(__file__).resolve().parents[2]/"corpora"/"catalog.json")},
            schema="OfflineCorpusSelection")
        logger.info("offline corpus selected=%d retained=%d",self.offline_selected,max(0,int(retained)))

    def screen_pending(self, files: list[Path]) -> list[Path]:
        """Run pending inputs once; crashes go to the replay gate, never into a merge.

        libFuzzer's -merge=1 is crash-resistant: it silently skips an input that
        crashes. Screening first keeps a crashing generator/worker input as a
        candidate (R-01/R-23/R-40) and parks slow or OOM inputs as deferred.
        """
        if self.candidates is None or not files:
            return files
        try:
            binary = _harness_binary(self.harness)
        except BaseException as exc:
            logger.warning("crash screening unavailable: %s", exc)
            return files
        remaining = list(files)
        for _ in range(16):  # bounded: each round removes the input that stopped the run
            if not remaining:
                break
            with tempfile.TemporaryDirectory(dir=self.state_dir) as scratch:
                command = [str(binary), f"-artifact_prefix={scratch}/", f"-timeout={self.screen_timeout}",
                    "-rss_limit_mb=2560", "-detect_leaks=0", *map(str, remaining)]
                try:
                    result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        stdin=subprocess.DEVNULL, timeout=min(900, 60 + self.screen_timeout * len(remaining)))
                except (subprocess.TimeoutExpired, OSError) as exc:
                    logger.warning("crash screening unavailable (%s); merge decides the batch", exc)
                    return remaining
                if result.returncode == 0:
                    return remaining
                artifacts = [path for path in Path(scratch).iterdir() if path.is_file()]
                if not artifacts:
                    return remaining  # a launch failure, not an input verdict
                for artifact in artifacts:
                    kind = next((value for prefix, value in _ARTIFACT_KINDS.items()
                        if artifact.name.startswith(prefix + "-")), "crash")
                    data = artifact.read_bytes()
                    digest = hashlib.sha256(data).hexdigest()
                    self._route_screened(data, digest, kind)
                    remaining = [path for path in remaining if path.name != digest]
        return remaining

    def _route_screened(self, data: bytes, digest: str, kind: str) -> None:
        if kind == "crash":
            self.candidates.mkdir(parents=True, exist_ok=True)
            target = self.candidates / f"crash-screened-{digest}"
            partial = self.candidates / f".crash-screened-{digest}.partial"
        else:
            self.deferred.mkdir(parents=True, exist_ok=True)
            target = self.deferred / digest
            partial = self.deferred / f".{digest}.partial"
        if not target.exists():
            partial.write_bytes(data); os.replace(partial, target)
        (self.pending / digest).unlink(missing_ok=True)
        atomic_write_json(self.events/f"{time.time_ns()}-{digest[:12]}.json",{
            "timestamp":time.time(),"source":"screen","path":str(target),
            "outcome":"candidate" if kind == "crash" else "deferred",
            "coverage_increased":False},schema="CorpusEvent")

    def maybe_minimize(self)->bool:
        """Start a background live-corpus minimization when it is due; never blocks the tick."""
        if self.minimize_seconds<=0:return False
        now=time.monotonic()
        if now-self._last_minimize<self.minimize_seconds:return False
        if self._minimize_thread is not None and self._minimize_thread.is_alive():return False
        corpus=corpus_dir(self.harness)
        try:count=sum(1 for p in corpus.iterdir() if p.is_file())
        except OSError:count=0
        if count<self.minimize_min_files and self.merge_failures==0:return False
        self._last_minimize=now
        def _run():
            try:
                self.last_minimize_result=fuzzer.minimize_live_corpus(self.harness)
                logger.info("live corpus minimized: %s",self.last_minimize_result)
            except BaseException as exc:
                self.last_minimize_result=("error",str(exc)[:300])
                logger.warning("live corpus minimization failed: %s",exc)
        self._minimize_thread=threading.Thread(target=_run,name="corpus-minimize",daemon=True)
        self._minimize_thread.start()
        return True

    def _note_merge_failure(self,exc:BaseException,now:float)->None:
        self.merge_failures+=1
        backoff=min(self.merge_backoff_base*2**(self.merge_failures-1),600)
        self.merge_backoff_until=now+backoff
        self.merge_batch=max(self.merge_pressure_batch, self.merge_batch//2)
        self.last_flush_error=str(exc)
        logger.warning("corpus merge deferred (%d failure(s); batch→%d, retry in %ds): %s",
            self.merge_failures,self.merge_batch,backoff,exc)

    def flush_pending(self)->int:
        self.last_flush_error=None
        now=time.monotonic()
        pending_count=self.pending_count()
        if now<self.merge_backoff_until:
            if pending_count<=self.merge_pressure_batch*10:
                return 0
            logger.info("pressure merge: %d pending overrides backoff",pending_count)
        files=[p for p in self.pending.iterdir() if p.is_file()]
        if not files:return 0
        batch_size=min(self.merge_batch, self.merge_pressure_batch) if pending_count>self.merge_pressure_batch*10 and self.merge_failures>0 else self.merge_batch
        def mtime(path:Path)->float:
            try:return path.stat().st_mtime
            except OSError:return 0.0
        # Screen only the batch about to merge. Screening the whole backlog every
        # tick (45,685 files in V5 PCRE2, one harness launch with every path as an
        # argument) made each tick's work grow with the backlog it was meant to drain.
        files=self.screen_pending(sorted(files,key=mtime)[:batch_size])
        if not files:return 0
        self.batch.mkdir(parents=True,exist_ok=True)
        for path in files:
            try:os.replace(path,self.batch/path.name)
            except OSError:continue
        before=sum(1 for p in corpus_dir(self.harness).iterdir() if p.is_file()) if corpus_dir(self.harness).exists() else 0
        try:
            after=fuzzer.add_seeds(self.harness,self.batch)
        except BaseException as exc:
            self._note_merge_failure(exc,now)
            for path in list(self.batch.iterdir()):
                try:os.replace(path,self.pending/path.name)
                except OSError:pass
            return 0
        if self.use_afl:
            # AFL only receives a copy for its sync queue; a failure there must not
            # undo or re-queue a libFuzzer merge that already succeeded.
            try:afl.add_seeds(self.harness,self.batch)
            except BaseException as exc:logger.warning("AFL seed injection skipped: %s",exc)
        self.merge_failures=0; self.merge_backoff_until=0.0
        if self.merge_batch<self.merge_batch_base:
            self.merge_batch=min(self.merge_batch*2, self.merge_batch_base)
        for path in list(self.batch.iterdir()):path.unlink(missing_ok=True)
        return max(0,after-before)
