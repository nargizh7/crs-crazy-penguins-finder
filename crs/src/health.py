"""Periodic health evidence, resource pressure, and component error registry."""
from __future__ import annotations
import json
import os
import shutil
import threading
import time
from pathlib import Path
from crs.src.limits import env_int
from crs.src.schemas import atomic_write_json,validate_record
def _read_int(path:str)->int|None:
    try:
        text=Path(path).read_text().strip()
    except OSError:
        return None
    return int(text) if text.isdigit() else None


def process_stats()->dict:
    """Process/thread/memory pressure as the container sees it.

    V6 lost every fuzzer to "Resource temporarily unavailable" with no record
    of how many processes existed; these counters make that diagnosable.
    MemAvailable (not MemFree) excludes reclaimable page cache.
    """
    stats={"threads":threading.active_count(),"pids_current":_read_int("/sys/fs/cgroup/pids.current"),
        "pids_max":_read_int("/sys/fs/cgroup/pids.max"),"processes":None,"zombies":None,
        "mem_available":None,"cgroup_memory_current":_read_int("/sys/fs/cgroup/memory.current"),
        "cgroup_memory_max":_read_int("/sys/fs/cgroup/memory.max")}
    try:
        entries=[entry for entry in os.listdir("/proc") if entry.isdigit()]
    except OSError:
        return stats
    zombies=0
    for entry in entries:
        try:
            # The state letter follows the parenthesised command name.
            if Path(f"/proc/{entry}/stat").read_text().rsplit(")",1)[1].split()[0]=="Z":zombies+=1
        except (OSError,IndexError):
            continue
    stats["processes"]=len(entries);stats["zombies"]=zombies
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):stats["mem_available"]=int(line.split()[1])*1024;break
    except (OSError,ValueError,IndexError):
        pass
    return stats


class HealthMonitor:
    def __init__(self,root:Path,fuzzers,workers=None,*,state=None,router=None,cost_ledger=None,promoter=None,coverage=None,corpus=None,allocator=None):
        self.root=root;self.fuzzers=fuzzers;self.workers=workers;self.state=state
        self.router=router;self.cost_ledger=cost_ledger;self.promoter=promoter;self.coverage=coverage;self.corpus=corpus
        self.allocator=allocator
        self.errors={};self.last=0.0;self.root.mkdir(parents=True,exist_ok=True)
        self.minimum_free_disk=env_int("CRS_MIN_FREE_DISK_GB",5,1,100)*1024**3
        self.format_type="unknown"
        self.format_grammar=""
        self.rejected_seeds=0
    def record_error(self,name:str,exc:BaseException)->None:self.errors[name]=str(exc)
    def disk_pressure(self)->bool:
        under_pressure=shutil.disk_usage(self.root).free<self.minimum_free_disk
        # Change 20: trigger corpus compaction on disk pressure
        if under_pressure and not getattr(self,"_compaction_attempted",False):
            self._compaction_attempted=True
            self._compact_on_pressure()
        elif not under_pressure:
            self._compaction_attempted=False
        return under_pressure
    def _compact_on_pressure(self)->None:
        """Change 20: prune non-promoted candidates older than 2h."""
        import time as _time
        cutoff=_time.time()-7200
        if self.promoter is None:return
        candidates=getattr(self.promoter,"candidates",None)
        if candidates is None or not candidates.exists():return
        pruned=0
        for path in candidates.iterdir():
            try:
                if path.is_file() and path.stat().st_mtime<cutoff:
                    digest=path.stem
                    if digest not in getattr(self.promoter,"done",set()):
                        path.unlink(missing_ok=True);pruned+=1
            except OSError:pass
        if pruned:
            import logging as _logging
            _logging.getLogger("crs.health").info("disk pressure compaction: pruned %d old candidates",pruned)
    def model_work_allowed(self)->bool:
        router_ok=self.router is None or self.router.can_start()
        if self.allocator is not None:
            return router_ok and self.allocator.can_start()
        cost_ok=self.cost_ledger is None or self.cost_ledger.can_start()
        return router_ok and cost_ok
    def _replay_queue(self)->int:
        if self.promoter is None or not hasattr(self.promoter,"raw_backlog"):return 0
        try:return int(self.promoter.raw_backlog())
        except BaseException as exc:
            self.record_error("replay.backlog",exc);return 0
    def write_record(self,force:bool=False)->dict:
        now=time.monotonic()
        if not force and now-self.last<60:return {}
        disk=shutil.disk_usage(self.root)
        try:pages=os.sysconf("SC_AVPHYS_PAGES");size=os.sysconf("SC_PAGE_SIZE")
        except (AttributeError,ValueError,OSError):pages,size=0,0  # not exposed on macOS
        latest=getattr(self.coverage,"latest",{}) or {}
        record={"timestamp":time.time(),"free_disk":disk.free,"free_ram":pages*size,
            "crs_disk_used":disk.used,"disk_pressure":disk.free<self.minimum_free_disk,
            "fuzzers":self.fuzzers.snapshot(),"replay_queue":self._replay_queue(),
            "active_workers":self.workers.active_count() if self.workers else 0,
            "worker_capacity":dict(getattr(self.workers,"last_capacity",{}) or {}),
            "model_health":dict(getattr(self.router,"health",{}) or {}),
            "model_work_allowed":self.model_work_allowed(),
            "cost_used":float(getattr(self.allocator,"spent",None) if self.allocator is not None else getattr(self.cost_ledger,"spent",0.0)),
            "cost_ledger_local":float(getattr(self.cost_ledger,"spent",0.0)),
            "allocator":self.allocator.snapshot() if self.allocator is not None else {},
            "process":process_stats(),
            "cost_ceiling":float(getattr(self.cost_ledger,"ceiling",0.0)),
            "last_coverage_increase_seconds":float(latest.get("last_growth_seconds_ago",0.0)),
            "open_areas":len(self.state.open_areas()) if self.state else 0,
            "found_families":list(getattr(self.state,"found_families",[]) or []),
            "component_errors":dict(self.errors),
            "format_type":self.format_type,
            "format_grammar":self.format_grammar,
            "rejected_seeds":self.rejected_seeds,
            # Pipeline liveness that the v3 post-mortem had to reconstruct from raw logs.
            "coverage_failures":int(getattr(self.coverage,"failures",0) or 0),
            "corpus_merge_failures":int(getattr(self.corpus,"merge_failures",0) or 0),
            "corpus_pending":int(getattr(self.corpus,"pending_count",lambda:0)() or 0),
            "local_triage":dict(getattr(self.promoter,"triage_counts",{}) or {})}
        if hasattr(self.coverage,"plateau_known"):
            record["coverage_stale"]=not self.coverage.plateau_known()
        record=validate_record("HealthRecord",record)
        atomic_write_json(self.root/"health-latest.json",record,schema="HealthRecord")
        with (self.root/"health.jsonl").open("a") as stream:
            stream.write(json.dumps(record,sort_keys=True)+"\n")
        self.last=now
        return record
