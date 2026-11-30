"""Central in-run model usage and cost ceiling."""
from __future__ import annotations
import json,threading,time
from pathlib import Path
from crs.src.limits import env_float
from crs.src.schemas import atomic_write_json,validate_record
class CostLedger:
    def __init__(self,root:Path,ceiling:float|None=None):
        self.root=root;root.mkdir(parents=True,exist_ok=True);self.ceiling=ceiling if ceiling is not None else env_float("CRS_COST_CEILING_USD",50,0,50)
        self.path=root/"model_usage.jsonl";self.records=[];self.lock=threading.RLock()
        if self.path.is_file() and not self.path.is_symlink():
            try:
                for line in self.path.read_text(errors="replace").splitlines():
                    if line.strip():self.records.append(validate_record("ModelUsageRecord",json.loads(line)))
            except (OSError,ValueError,TypeError):
                self.records=[]
    @property
    def spent(self):return sum(float(r["estimated_litellm_cost"] or r["reported_cost"]) for r in self.records)
    def can_start(self,reserve:float=0.0):return self.spent+reserve<self.ceiling
    def record(self,**values):
        record={"timestamp":time.time(),"worker_id":str(values.get("worker_id","unknown")),
            "task_type":str(values.get("task_type","unknown")),"model":str(values.get("model","unknown")),
            "fresh_tokens":int(values.get("fresh_tokens",0) or 0),"cache_read_tokens":int(values.get("cache_read_tokens",0) or 0),
            "cache_write_tokens":int(values.get("cache_write_tokens",0) or 0),"reported_cost":float(values.get("reported_cost",0) or 0),
            "estimated_litellm_cost":float(values.get("estimated_litellm_cost",0) or 0),"refusal":bool(values.get("refusal",False)),"success":bool(values.get("success",False))}
        record=validate_record("ModelUsageRecord",record)
        with self.lock:
            with self.path.open("a") as stream:
                stream.write(json.dumps(record,allow_nan=False,sort_keys=True)+"\n")
                stream.flush()
            self.records.append(record)
            atomic_write_json(self.root/"model-usage-latest.json",
                {"records":self.records,"spent":self.spent,"ceiling":self.ceiling},
                schema="ModelUsageSnapshot")
        return record
