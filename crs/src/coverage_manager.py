"""Deterministic coverage cadence and compact summaries."""
from __future__ import annotations
import json
import logging
import time
from pathlib import Path
from crs.src.limits import env_int
from crs.src.schemas import atomic_write_json
from crs.tools import coverage
from crs.tools.common import corpus_dir

logger=logging.getLogger("crs.coverage_manager")
class CoverageManager:
    def __init__(self,harness:str,root:Path):
        self.harness=harness; self.root=root; self.interval=env_int("CRS_COVERAGE_INTERVAL_SECONDS",1200,60,7200)
        self.plateau_seconds=env_int("CRS_COVERAGE_PLATEAU_SECONDS",900,60,7200)
        self.last_at=0.0; self.last_growth_at=time.monotonic();self.previous_covered=-1
        # A failed snapshot backs off instead of being retried every 2 s tick (the v3
        # runs logged 793 identical failures), and plateau is only trusted while a
        # recent successful snapshot exists.
        self.failures=0; self.last_success_at:float|None=None; self._next_allowed=0.0
        self.counter=0; self.latest:dict={};self.closest_inputs={};self._probed={}
        self.closest_samples=env_int("CRS_CLOSEST_INPUT_SAMPLES",6,0,32)
        self.closest_seconds=env_int("CRS_CLOSEST_INPUT_SECONDS",30,5,300)
        self.reaching_samples=env_int("CRS_REACHING_INPUT_SAMPLES",32,2,256)
        self.reaching_seconds=env_int("CRS_REACHING_INPUT_SECONDS",30,10,600);self._reaching={}
        self.max_targets=env_int("CRS_COVERAGE_TARGETS",64,1,256)
        self.targets=[];self._best_progress={}
    def register_targets(self,areas:list[dict])->None:
        targets=[]
        for area in areas:
            for target in area.get("target_locations",[]):
                if not isinstance(target,dict) or not target.get("id") or not target.get("file"):continue
                line=target.get("line") if isinstance(target.get("line"),int) else None
                targets.append({"area_id":area["id"],"target_id":str(target["id"]),
                    "file":str(target["file"]),"line":line,
                    "function":str(target.get("function") or "")})
                if len(targets)>=self.max_targets:break
            if len(targets)>=self.max_targets:break
        self.targets=targets
    def initial_snapshot(self)->dict:return self.maybe_snapshot("boot",force=True)
    def maybe_snapshot(self,reason:str="cadence",force:bool=False)->dict:
        now=time.monotonic()
        if not force and (now-self.last_at<self.interval or now<self._next_allowed):return self.latest
        self.counter+=1; out=self.root/f"{self.counter:04d}-{reason}"
        try:
            report=coverage.generate(self.harness,corpus_dir(self.harness),out_dir=out)
            summary={"id":str(self.counter),"timestamp":time.time(),"path":str(report),
                "covered":0,"total":0,"frontier":[]}
            exported=out/f"{self.harness}.coverage.json"
            if exported.exists():
                data=json.loads(exported.read_text());lines=(data.get("totals") or {}).get("lines") or {}
                summary["covered"]=int(lines.get("covered",0));summary["total"]=int(lines.get("count",0))
                reached=[{"file":item.get("name",""),"covered":int(item.get("covered",0)),
                    "total":int(item.get("count",0)),"missed":int(item.get("count",0))-int(item.get("covered",0)),
                    "percent":float(item.get("pct",0.0))} for item in data.get("files",[])
                    if int(item.get("covered",0))>0 and int(item.get("count",0))>int(item.get("covered",0))]
                summary["frontier"]=sorted(reached,key=lambda item:item["missed"],reverse=True)[:20]
                # Every source file compiled into the harness binary, reached or not.
                # A file absent here is not linked, so no input can reach it.
                summary["linked_files"]=sorted({str(item.get("name","")) for item in data.get("files",[])
                    if item.get("name") and int(item.get("count",0))>0})
                for target in self.targets:
                    progress=coverage.target_line_progress(data.get("files",[]),target["file"],target["line"])
                    measured={**target,**progress,"snapshot_id":summary["id"],"evidence":str(report)}
                    summary.setdefault("targets",[]).append(measured)
                    if progress.get("distance") is not None:
                        progress_key=f"{target['area_id']}:{target['target_id']}"
                        current=self._best_progress.get(progress_key,{})
                        if current.get("distance") is None or progress["distance"]<current["distance"]:
                            self._best_progress[progress_key]=dict(progress)
            if summary["covered"]>self.previous_covered:
                self.last_growth_at=now
            self.previous_covered=max(self.previous_covered,summary["covered"])
            summary["last_growth_seconds_ago"]=max(0.0,now-self.last_growth_at)
            summary["plateau"]=self.is_plateau(now)
            atomic_write_json(out/"summary.json",summary,schema="CoverageSnapshotSummary")
            self.latest=summary; self.last_at=now; self.last_success_at=now
            self.failures=0; self._next_allowed=0.0
        except BaseException as exc:
            self.failures+=1; self.last_at=now
            backoff=min(self.interval*(2**min(self.failures-1,3)),7200)
            self._next_allowed=now+backoff
            logger.warning("coverage snapshot failed (%d consecutive; next attempt in %.0fs): %s",
                self.failures,backoff,str(exc)[:400])
        return self.latest
    def is_plateau(self,now:float|None=None)->bool:
        return (now if now is not None else time.monotonic())-self.last_growth_at>=self.plateau_seconds
    def plateau_known(self,now:float|None=None)->bool:
        """Whether is_plateau() rests on a recent successful measurement.

        Without this the controller read a permanently-true plateau from a boot-only
        snapshot and self-stopped two hours after the first crash (v3 analysis).
        """
        if self.last_success_at is None:return False
        return (now if now is not None else time.monotonic())-self.last_success_at<=2*self.interval
    def register_reach_records(self,records:list[dict])->None:
        for record in records:
            area=str(record.get("area_id",""));candidate=str(record.get("closest_input",""))
            target=str(record.get("target_id", ""))
            path=Path(candidate) if candidate else None
            if area and path is not None and path.is_file() and not path.is_symlink():
                self.closest_inputs[f"{area}:{target}" if target else area]=candidate
    def _target_for_area(self,area_id:str,target_id:str="")->dict|None:
        candidates=[item for item in self.targets if item["area_id"]==area_id]
        if not candidates:return None
        if target_id:
            selected=next((item for item in candidates if item["target_id"]==target_id),None)
            if selected is not None:return selected
        states={item.get("target_id"):item for item in self.latest.get("targets",[])}
        return min(candidates,key=lambda item:(
            0 if states.get(item["target_id"],{}).get("reached") else 1,
            states.get(item["target_id"],{}).get("distance")
                if states.get(item["target_id"],{}).get("distance") is not None else 10**9,
            item["target_id"]))
    def _probe_area(self,area)->dict:
        area_id=area if isinstance(area,str) else str(area.get("id",""))
        target_id="" if isinstance(area,str) else str(area.get("active_target_id", ""))
        target=self._target_for_area(area_id,target_id)
        closest_key=f"{area_id}:{target['target_id']}" if target else area_id
        key=(closest_key,self.counter)
        if key in self._probed:return self._probed[key]
        result={"path":"","status":"unknown","reached":None,
            "nearest_reached_line":None,"distance":None,"covered_lines_in_file":0}
        if self.closest_inputs.get(closest_key):
            result["path"]=self.closest_inputs[closest_key]
            self._probed[key]=result;return result
        files=[] if isinstance(area,str) else [str(name) for name in area.get("files",[])]
        if files and self.closest_samples:
            corpus=corpus_dir(self.harness)
            try:
                inputs=sorted((p for p in corpus.iterdir() if p.is_file() and not p.is_symlink()),
                    key=lambda p:p.stat().st_mtime,reverse=True)[:self.closest_samples] if corpus.is_dir() else []
                if inputs and target:
                    measured=coverage.per_input_target_coverage(self.harness,inputs,target["file"],
                        target["line"],timeout=self.closest_seconds)
                    ranked=[(path,value) for path,value in measured.items()]
                    if ranked:
                        path,value=min(ranked,key=lambda item:(
                            0 if item[1].get("reached") else 1,
                            item[1].get("distance") if item[1].get("distance") is not None else 10**9,
                            -int(item[1].get("covered_lines_in_file",0)),item[0]))
                        result={"path":path,**value,"target_id":target["target_id"]}
                elif inputs:
                    scores=coverage.per_input_line_coverage(self.harness,inputs,files,timeout=self.closest_seconds)
                    ranked=[item for item in scores.items() if item[1]>0]
                    if ranked:
                        path,score=max(ranked,key=lambda item:(item[1],item[0]))
                        result.update({"path":path,"status":"file-reached","reached":None,
                            "covered_lines_in_file":score})
            except BaseException as exc:
                logger.warning("closest-input probe failed for %s: %s",area_id,exc)
        self._probed[key]=result
        if result["path"]:self.closest_inputs[closest_key]=result["path"]
        return result
    def trace_chain(self,input_path:Path,spans:list[tuple])->dict|None:
        """Which functions of a static route one input executes (coverage build), bounded."""
        try:
            return coverage.trace_functions(self.harness,Path(input_path),spans,
                timeout=env_int("CRS_TRACE_TIMEOUT",90,10,600))
        # SystemExit too: a missing coverage build exits the tool helpers, and from the
        # controller tick that would end the whole run.
        except (Exception, SystemExit) as exc:  # noqa: BLE001 - advisory
            logger.warning("chain trace failed for %s: %s",input_path,str(exc)[:200])
            return None
    def reaching_inputs(self,area,limit:int=3,lines:list[int]|None=None)->list[str]:
        """Corpus inputs that execute an area's files, best first (delta attack tasks).

        Samples the newest inputs and an even spread of the rest: the newest six
        alone missed the 724 Fuji inputs in the V10 libexif corpus.
        """
        area_id=str(area.get("id","")); key=(area_id,self.counter)
        if key in self._reaching:return self._reaching[key]
        files=[str(name) for name in area.get("files",[])]
        corpus=corpus_dir(self.harness); found:list[str]=[]
        try:
            inputs=sorted((p for p in corpus.iterdir() if p.is_file() and not p.is_symlink()),
                key=lambda p:p.stat().st_mtime,reverse=True) if corpus.is_dir() else []
            samples=self.reaching_samples
            step=max(1,len(inputs)//max(1,samples//2))
            chosen=list(dict.fromkeys(inputs[:samples//2]+inputs[samples//2::step]))[:samples]
            if files and chosen and lines:
                # Inputs that execute the changed line itself. Counting lines anywhere
                # in the file picked non-Fuji inputs that only ran its identify check.
                measured=coverage.per_input_target_coverage(self.harness,chosen,files[0],lines[0],
                    timeout=self.reaching_seconds)
                found=[path for path,value in sorted(measured.items(),key=lambda item:(
                    0 if item[1].get("reached") else 1,
                    item[1].get("distance") if item[1].get("distance") is not None else 10**9,item[0]))
                    if value.get("reached")][:limit]
            elif files and chosen:
                scores=coverage.per_input_line_coverage(self.harness,chosen,files,timeout=self.reaching_seconds)
                found=[path for path,score in sorted(scores.items(),key=lambda item:(-item[1],item[0])) if score>0][:limit]
        except (Exception, SystemExit) as exc:  # noqa: BLE001 - advisory
            logger.warning("reaching-input probe failed for %s: %s",area_id,str(exc)[:200])
        self._reaching[key]=found
        return found
    def closest_input_to(self,area)->str:
        """Best starting input for an area: a reach record's input, else a measured probe.

        The probe runs a few recent corpus inputs alone through the coverage build and
        keeps the one covering the most lines of the area's files. It is cached per
        coverage snapshot and time-bounded so it never stalls the controller.
        """
        return str(self._probe_area(area).get("path") or "")
    def focused_evidence(self,area)->dict:
        area_id=area if isinstance(area,str) else str(area.get("id",""))
        target_id="" if isinstance(area,str) else str(area.get("active_target_id", ""))
        targets=[item for item in self.latest.get("targets",[]) if item.get("area_id")==area_id]
        if target_id:targets=sorted(targets,key=lambda item:item.get("target_id")!=target_id)
        return {"snapshot_id":str(self.latest.get("id", "")),"targets":targets[:8],
            "closest_input":self._probe_area(area)}
    def measure_generated_input(self,area:dict,path:Path)->dict:
        """Classify one worker seed's measured progress without treating it as a PoV."""
        area_id=str(area.get("id", ""));target=self._target_for_area(area_id,
            str(area.get("active_target_id", "")))
        result={"input":str(path),"outcome":"measurement_unavailable",
            "nearest_reached_line":None,"distance":None,"evidence":"",
            "target_id":target["target_id"] if target else ""}
        if target is None:return result
        try:
            measured=coverage.per_input_target_coverage(self.harness,[path],target["file"],
                target["line"],timeout=self.closest_seconds).get(str(path))
        except BaseException as exc:
            logger.warning("generated-input measurement failed for %s: %s",path,exc);return result
        if not measured:return result
        result.update({key:measured.get(key) for key in ("nearest_reached_line","distance")})
        result["evidence"]=str(self.latest.get("path") or
            f"coverage-snapshot:{self.counter}:target:{target['target_id']}")
        progress_key=f"{area_id}:{target['target_id']}"
        previous=self._best_progress.get(progress_key,{})
        if measured.get("reached"):
            outcome="target_reached"
        elif (measured.get("distance") is not None and
              (previous.get("distance") is None or measured["distance"]<previous["distance"])):
            outcome="closer"
        elif int(measured.get("covered_lines_in_file",0))>int(previous.get("covered_lines_in_file",0)):
            outcome="new_coverage_elsewhere"
        else:outcome="no_progress"
        result["outcome"]=outcome
        if outcome in {"target_reached","closer","new_coverage_elsewhere"}:
            self._best_progress[progress_key]=dict(measured)
            self.closest_inputs[f"{area_id}:{target['target_id']}"]=str(path)
        return result
    def summarize_for_worker(self,area_id:str)->dict:
        summary={key:self.latest.get(key) for key in ("id","timestamp","covered","total","plateau",
            "last_growth_seconds_ago") if key in self.latest}
        summary["targets"]=[item for item in self.latest.get("targets",[])
            if item.get("area_id")==area_id][:8]
        summary["frontier"]=self.latest.get("frontier",[])[:5]
        # The annotated line report lets a worker read uncovered spans together with
        # the covered code around them instead of re-deriving the frontier by hand.
        if self.latest.get("path"):summary["report"]=str(self.latest["path"])
        summary["stale"]=not self.plateau_known()
        if self.failures:summary["snapshot_failures"]=self.failures
        return summary
