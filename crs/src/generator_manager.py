"""Validate and execute bounded LLM-authored structured-input generators."""
from __future__ import annotations
import ast,hashlib,json,logging,os,resource,shutil,subprocess,sys,tempfile,time
from pathlib import Path
from crs.src.limits import env_int
from crs.src.schemas import validate_record
logger=logging.getLogger("crs.generators")
_ALLOWED_IMPORTS={"random","struct","zlib","json","math","binascii"}
_BLOCKED_CALLS={"open","exec","eval","compile","__import__","input","breakpoint"}
class GeneratorValidationError(ValueError):pass


def validate_generator_source(path:Path)->None:
    """Static contract check shared by the generator lane and `crs-gen`."""
    try:
        tree=ast.parse(path.read_text())
    except SyntaxError as exc:
        raise GeneratorValidationError(f"syntax error: {exc}") from exc
    funcs={n.name for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))}
    if not funcs&{"generate","mutate"}:raise GeneratorValidationError("generator needs generate(rnd) or mutate(rnd, seed)")
    for node in ast.walk(tree):
        if isinstance(node,(ast.Import,ast.ImportFrom)):
            names=[a.name.split(".")[0] for a in node.names] if isinstance(node,ast.Import) else [(node.module or "").split(".")[0]]
            if any(name not in _ALLOWED_IMPORTS for name in names):raise GeneratorValidationError(f"disallowed import: {names}")
        if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id in _BLOCKED_CALLS:raise GeneratorValidationError(f"disallowed call: {node.func.id}")
class GeneratorManager:
    def __init__(self,root:Path,corpus_manager,candidates:Path|None=None):
        self.root=root;self.corpus=corpus_manager;self.candidates=candidates;self.pending=root/"pending";self.accepted=root/"accepted";self.rejected=root/"rejected";self.results=root/"generator-results.jsonl"
        for path in (self.pending,self.accepted,self.rejected):path.mkdir(parents=True,exist_ok=True)
        self.max_bytes=env_int("CRS_GENERATOR_MAX_OUTPUT_BYTES",1048576,1,16777216);self.test_blobs=env_int("CRS_GENERATOR_TEST_BLOBS",20,1,100);self.max_exec=env_int("CRS_GENERATOR_MAX_EXEC",10000,20,1000000);self.stats={};self.sandbox=os.environ.get("CRS_GENERATOR_SANDBOX","bwrap")
        # Each batch ends in a libFuzzer merge that re-executes the corpus, so accepted
        # generators run on a cadence rather than on every 2-second controller tick.
        self.batch_seconds=env_int("CRS_GENERATOR_BATCH_SECONDS",60,0,3600);self.last_batch_at=float("-inf")
        if self.sandbox not in {"bwrap","resource"}:raise ValueError("CRS_GENERATOR_SANDBOX must be bwrap or resource")
    def validate_source(self,path:Path)->None:validate_generator_source(path)
    @staticmethod
    def _limits():
        resource.setrlimit(resource.RLIMIT_CPU,(5,5));resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024*1024,32*1024*1024));resource.setrlimit(resource.RLIMIT_NOFILE,(32,32))
        # The runner is Linux, where the address-space cap is mandatory. macOS
        # development hosts cannot lower RLIMIT_AS, so only there is it skipped.
        if sys.platform.startswith("linux"):resource.setrlimit(resource.RLIMIT_AS,(256*1024*1024,256*1024*1024))
    def _execute(self,path:Path,out:Path,seed:int=1)->list[Path]:
        runner='''import importlib.util, pathlib, random, sys
sys.dont_write_bytecode=True;p=pathlib.Path(sys.argv[1]);o=pathlib.Path(sys.argv[2]);n=int(sys.argv[3]);m=int(sys.argv[4]);s=importlib.util.spec_from_file_location("candidate_generator",p);x=importlib.util.module_from_spec(s);s.loader.exec_module(x);r=random.Random(int(sys.argv[5]));seed=b""
for i in range(n):
 data=x.generate(r) if hasattr(x,"generate") else x.mutate(r,seed)
 if not isinstance(data,(bytes,bytearray)): raise TypeError("generator output must be bytes")
 data=bytes(data)
 if len(data)>m: raise ValueError("generator output too large")
 (o/f"seed-{i:04d}").write_bytes(data)
 seed=data
'''
        out.mkdir(parents=True,exist_ok=True)
        argv=[sys.executable,"-I","-c",runner,str(path),str(out),str(self.test_blobs),str(self.max_bytes),str(seed)]
        if self.sandbox=="bwrap":
            binary=shutil.which("bwrap")
            if not binary:raise GeneratorValidationError("bubblewrap is required for generator execution")
            argv=[binary,"--die-with-parent","--new-session","--unshare-all","--proc","/proc","--dev","/dev","--tmpfs","/tmp","--ro-bind","/usr","/usr","--ro-bind","/lib","/lib","--ro-bind",str(path),"/generator.py","--bind",str(out),"/out","--chdir","/tmp","/usr/bin/python3","-I","-c",runner,"/generator.py","/out",str(self.test_blobs),str(self.max_bytes),str(seed)]
            if Path("/lib64").exists():argv[argv.index("--ro-bind",argv.index("/lib")+1):argv.index("--ro-bind",argv.index("/lib")+1)]=["--ro-bind","/lib64","/lib64"]
        result=subprocess.run(argv,capture_output=True,text=True,timeout=15,preexec_fn=self._limits)
        if result.returncode:raise GeneratorValidationError((result.stderr or result.stdout)[-1000:])
        return sorted(p for p in out.iterdir() if p.is_file())
    def _stage_uncertain_candidates(self,paths,gid):
        if self.candidates is None:return
        self.candidates.mkdir(parents=True,exist_ok=True)
        for index,path in enumerate(paths):
            target=self.candidates/f"generator-{gid}-{index:04d}";partial=target.with_name(target.name+".partial")
            partial.write_bytes(path.read_bytes());os.replace(partial,target)
    def _record(self,data):
        record=validate_record("GeneratorRecord",data)
        with self.results.open("a") as stream:stream.write(json.dumps(record,sort_keys=True)+"\n")
    def feedback(self,limit:int=8):
        if not self.results.exists():return []
        records=[]
        for line in self.results.read_text().splitlines()[-limit:]:
            try:record=json.loads(line)
            except json.JSONDecodeError:continue
            if isinstance(record.get("error"),str):record["error"]=record["error"][-500:]
            records.append(record)
        return records
    def tick(self)->int:
        processed=0;newly_accepted=set()
        for marker in sorted(self.pending.glob("*.py.done")):
            script=marker.with_suffix("")
            gid=hashlib.sha256(script.read_bytes()).hexdigest()[:16] if script.exists() else marker.stem
            try:
                self.validate_source(script)
                with tempfile.TemporaryDirectory(dir=self.root) as td:
                    outputs=self._execute(script,Path(td),1);count=self.corpus.import_generator_outputs(outputs);coverage_delta=self.corpus.flush_pending() if hasattr(self.corpus,"flush_pending") else 0
                    if getattr(self.corpus,"last_flush_error",None):self._stage_uncertain_candidates(outputs,gid);raise GeneratorValidationError(f"harness coverage merge failed: {self.corpus.last_flush_error}")
                target=self.accepted/f"{gid}.py";os.replace(script,target);status="accepted";error=None;self.stats[gid]={"executions":self.test_blobs,"successes":count,"errors":0};newly_accepted.add(gid)
            except (OSError,SyntaxError,subprocess.SubprocessError,GeneratorValidationError) as exc:
                target=self.rejected/f"{gid}.py"
                if script.exists():os.replace(script,target)
                count=0;coverage_delta=0;status="rejected";error=str(exc)
            marker.unlink(missing_ok=True);self._record({"id":gid,"status":status,"path":str(target),"executions":self.test_blobs if status=="accepted" else 0,"successes":count,"errors":0 if status=="accepted" else 1,"coverage_delta":coverage_delta,"error":error,"timestamp":time.time()});processed+=1
        now=time.monotonic()
        if now-self.last_batch_at<self.batch_seconds:return processed
        self.last_batch_at=now
        for script in sorted(self.accepted.glob("*.py")):
            gid=script.stem
            if gid in newly_accepted:continue
            stats=self.stats.setdefault(gid,{"executions":0,"successes":0,"errors":0})
            if stats["executions"]>=self.max_exec:
                os.replace(script,self.rejected/f"{gid}-retired.py");self._record({"id":gid,"status":"retired","path":str(self.rejected/f"{gid}-retired.py"),"executions":stats["executions"],"successes":stats["successes"],"errors":stats["errors"],"coverage_delta":0});continue
            try:
                with tempfile.TemporaryDirectory(dir=self.root) as td:
                    outputs=self._execute(script,Path(td),stats["executions"]+1);count=self.corpus.import_generator_outputs(outputs);coverage_delta=self.corpus.flush_pending() if hasattr(self.corpus,"flush_pending") else 0
                    if getattr(self.corpus,"last_flush_error",None):self._stage_uncertain_candidates(outputs,gid);raise GeneratorValidationError(f"harness coverage merge failed: {self.corpus.last_flush_error}")
                stats["executions"]+=self.test_blobs;stats["successes"]+=count
            except (OSError,subprocess.SubprocessError,GeneratorValidationError):
                coverage_delta=0
                stats["executions"]+=self.test_blobs;stats["errors"]+=self.test_blobs
            total=max(1,stats["executions"]);bad=stats["errors"]/total>=0.5 or stats["successes"]/total<0.5
            status="retired" if total>=100 and bad else "active"
            result_path=script
            if status=="retired":result_path=self.rejected/f"{gid}-retired.py";os.replace(script,result_path)
            self._record({"id":gid,"status":status,"path":str(result_path),"executions":stats["executions"],"successes":stats["successes"],"errors":stats["errors"],"coverage_delta":coverage_delta})
        return processed
