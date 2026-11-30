import json
from pathlib import Path
from types import SimpleNamespace

from crs.src.limits import Budget
from crs.src.supervised_workflow import SupervisedFinderController


class Calls:
    def __init__(self): self.values=[]
    def add(self,value): self.values.append(value)

class Fuzzers:
    def __init__(self,calls): self.calls=calls
    def start_all(self): self.calls.add("fuzz-start")
    def poll(self): self.calls.add("fuzz-poll")
    def stop(self): self.calls.add("fuzz-stop")
    def snapshot(self): return {"libfuzzer":{"alive":True}}
class Corpus:
    def __init__(self,calls): self.calls=calls
    def import_boot_seeds(self,seeds): self.calls.add(("boot-seeds",tuple(seeds)))
    def import_worker_seeds(self,seeds): self.calls.add(("worker-seeds",tuple(seeds)))
    def import_failed_pov_attempt(self,path): self.calls.add(("failed-pov",path));return True
    def flush_pending(self): self.calls.add("corpus-flush")
class Coverage:
    def __init__(self,calls,fail=False): self.calls=calls;self.fail=fail;self.latest={"id":"1"}
    def initial_snapshot(self): self.calls.add("coverage-boot")
    def is_plateau(self):return True
    def maybe_snapshot(self,_reason,**_kwargs):
        self.calls.add("coverage-tick")
        if self.fail: raise RuntimeError("coverage unavailable")
class State:
    def __init__(self,calls): self.calls=calls;self.areas=[{"id":"a","status":"open"}];self.found_families=[];self.reach_records=[{"id":"reach-1","status":"open"}]
    def create_initial_areas(self,diffs): self.calls.add(("state-boot",tuple(diffs)))
    def mark_found(self,family): self.found_families.append(family)
    def persist(self): self.calls.add("state-persist")
    def open_areas(self): return self.areas
class Scheduler:
    def __init__(self,calls,tasks=None): self.calls=calls;self.tasks=tasks or []
    def choose_work(self,active,**_kwargs): self.calls.add(("schedule",active));return [dict(task) for task in self.tasks]
    def should_stop(self): return False
class Workers:
    def __init__(self,calls): self.calls=calls
    def active_count(self): return 0
    def launch_or_poll(self,tasks): self.calls.add(("workers",tuple(tasks)))
    def close(self): self.calls.add("workers-close")
class Health:
    def __init__(self,calls): self.calls=calls;self.errors=[]
    def write_record(self,*args): self.calls.add("health")
    def record_error(self,name,exc): self.errors.append((name,str(exc)))

def make_controller(tmp_path,fail_coverage=False):
    calls=Calls();ledger=SimpleNamespace(records=[])
    ctx=SimpleNamespace(agent_work_dir=tmp_path,seeds=[Path("seed")],diffs=[],budget=Budget(30),ledger=ledger)
    pieces={"fuzzers":Fuzzers(calls),"corpus":Corpus(calls),"coverage":Coverage(calls,fail_coverage),
        "state":State(calls),"scheduler":Scheduler(calls),"workers":Workers(calls),"health":Health(calls)}
    return SupervisedFinderController(ctx,components=pieces,tick_seconds=0),calls,pieces

def test_llm_silent_start_still_starts_fuzzing_and_advances_tick(tmp_path):
    controller,calls,_=make_controller(tmp_path)
    controller.start_core_services();controller.tick_once()
    assert calls.values[0]=="fuzz-start"
    assert "fuzz-poll" in calls.values
    assert "coverage-tick" in calls.values
    assert "state-persist" in calls.values
    evidence=json.loads((tmp_path/"state"/"architecture_requirement_coverage.json").read_text())
    assert {"R-20","R-24","R-25","R-26","R-63"}.issubset(evidence["requirements"])
    assert len(evidence["requirements"]["R-20"]) == 2
    assert evidence["requirements"]["R-20"][0]["event"] == "fuzzers.start"

def test_component_failure_is_recorded_without_stopping_other_ticks(tmp_path):
    controller,calls,pieces=make_controller(tmp_path,True)
    controller.start_core_services();controller.tick_once()
    assert ("coverage.tick","coverage unavailable") in pieces["health"].errors
    assert "state-persist" in calls.values
    assert any(value==("workers",()) for value in calls.values)
    evidence=json.loads((tmp_path/"state"/"architecture_requirement_coverage.json").read_text())
    assert {event["event"] for event in evidence["requirements"]["R-24"]} == {"coverage.boot"}
    assert "coverage.tick" not in {event["event"] for event in evidence["requirements"]["R-24"]}

def test_controller_schedules_encoder_once_before_seed_generator(tmp_path):
    controller,calls,pieces=make_controller(tmp_path)
    pieces["scheduler"].tasks=[{
        "id":"task-encoder",
        "worker_type":"seed-generator",
        "area_id":"a",
        "budget_seconds":60,
        "output_paths":{},
    }]

    class Encoder:
        pending=tmp_path/"encoders"/"pending"
        script_path=tmp_path/"encoders"/"accepted"/"parse.py"
        def tick(self):return 0
        def needs_work(self):return True

    controller.encoders=Encoder()
    controller.start_core_services()
    controller.tick_once()

    worker_calls=[value for value in calls.values if isinstance(value,tuple) and value[0]=="workers"]
    task=worker_calls[-1][1][0]
    assert task["worker_type"]=="input-encoder"
    assert task["output_paths"]["encoder_pending"].endswith("encoders/pending")
    assert controller.encoder_tasks=={"task-encoder"}


def test_shutdown_writes_measured_stopping_record(tmp_path):
    controller,calls,_=make_controller(tmp_path)
    controller.start_core_services()

    controller.drain_and_shutdown()

    record=json.loads((tmp_path/"state"/"stopping_record.json").read_text())
    assert record["coverage_plateau"] is True
    assert record["required_passes_completed"] is True
    assert record["unresolved_reach_records"]==["reach-1"]
    assert record["fuzzer_health"]["libfuzzer"]["alive"] is True
    assert calls.values.index("workers-close")<calls.values.index("fuzz-stop")
    evidence=json.loads((tmp_path/"state"/"architecture_requirement_coverage.json").read_text())
    assert evidence["requirements"]["R-57"][0]["evidence_path"] == str(tmp_path/"state"/"stopping_record.json")


def test_shutdown_consumes_final_source_review_before_evidence_handoff(tmp_path):
    controller,calls,pieces=make_controller(tmp_path)
    events=[]
    review={"candidate_id":"proof-1","reconciliation_status":"ambiguous",
        "source_mechanism_hypotheses":[{"mechanism":"length provenance"}],
        "source_refs":["parser.c"],"reason":"two upstream mechanisms remain"}

    class FinalWorkers(Workers):
        def __init__(self,calls): super().__init__(calls);self.closed=False;self.returned=False
        def close(self): self.closed=True;self.calls.add("workers-close")
        def launch_or_poll(self,tasks):
            self.calls.add(("workers",tuple(tasks)))
            if self.closed and not self.returned:
                self.returned=True
                return [{"task_id":"review-1","status":"completed","artifacts":[],
                         "evidence":[{"kind":"source_review","path":"review.json","review":review}],
                         "error":None}]
            return []

    class ReviewState(State):
        def apply_source_review(self,value): events.append(("state-review",value["candidate_id"]))

    class Promoter:
        raw_backlog=0
        def apply_source_review(self,value,path): events.append(("bundle-review",value["candidate_id"],path))
        def flush_evidence_handoffs(self): events.append(("handoff-flush",))

    controller.workers=FinalWorkers(calls)
    controller.state=ReviewState(calls)
    controller.ctx.promoter=Promoter()
    controller.drain_and_shutdown()

    assert events == [
        ("state-review","proof-1"),
        ("bundle-review","proof-1","review.json"),
        ("handoff-flush",),
    ]
    coverage=json.loads((tmp_path/"state"/"architecture_requirement_coverage.json").read_text())
    assert "R-31" in coverage["requirements"]
    assert "R-34" in coverage["requirements"]
    assert "R-58" in coverage["requirements"]


def test_confirmed_crash_is_reviewed_once_by_existing_worker(tmp_path):
    from crs.src.context_retriever import SourceContextRetriever
    controller,calls,pieces=make_controller(tmp_path)
    (tmp_path/"parser.c").write_text("int parse(void) { return 1; }\n")
    controller.context_retriever=SourceContextRetriever(tmp_path)
    controller.ctx.ledger.records=[{
        "status":"submitted","input_sha256":"proof-1",
        "observed_manifestation":{"sanitizer_class":"heap-buffer-overflow",
                                  "faulting_location":"/src/parser.c:1"},
    }]
    pieces["scheduler"].tasks=[{"id":"task-1","worker_type":"source-hypothesis",
        "area_id":"a","budget_seconds":60,"output_paths":{}}]
    controller.tick_once()
    first=[value for value in calls.values if isinstance(value,tuple) and value[0]=="workers"][-1][1][0]
    assert first["crash_review"]["input_sha256"]=="proof-1"
    assert first["crash_review"]["source_context"][0]["path"]=="parser.c"
    controller.tick_once()
    second=[value for value in calls.values if isinstance(value,tuple) and value[0]=="workers"][-1][1][0]
    assert "crash_review" not in second


def test_sigterm_exit_is_not_swallowed_by_component_wrapper(tmp_path):
    import pytest
    controller,_,_=make_controller(tmp_path)
    def interrupt():
        raise SystemExit("terminated by signal 15")
    with pytest.raises(SystemExit, match="signal 15"):
        controller._safe("interrupt", interrupt)

def test_worker_and_failed_candidate_inputs_return_to_corpus(tmp_path):
    controller,calls,_=make_controller(tmp_path)
    worker_seed=tmp_path/"state"/"worker-seeds"/"task-1"/"seed"
    worker_seed.parent.mkdir(parents=True);worker_seed.write_bytes(b"seed")
    failed=tmp_path/"failed-pov";failed.write_bytes(b"near miss")
    controller.ctx.ledger.records=[{"kind":"proof","status":"rejected","input":str(failed)}]
    controller.tick_once()
    assert any(isinstance(item,tuple) and item[0]=="worker-seeds" for item in calls.values)
    assert ("failed-pov",failed) in calls.values
    before=len([item for item in calls.values if isinstance(item,tuple) and item[0]=="worker-seeds"])
    controller.tick_once()
    after=len([item for item in calls.values if isinstance(item,tuple) and item[0]=="worker-seeds"])
    assert before==after==1


def test_target_worker_packet_is_focused_and_bounded(tmp_path):
    controller,calls,pieces=make_controller(tmp_path)
    targets=[{"id":f"target-{index}","file":"parser.c","line":10+index,
              "function":"parse","reason":f"reason-{index}"} for index in range(20)]
    pieces["state"].areas=[{"id":"a","status":"open","files":["parser.c"],
        "functions":["parse"],"signals":["recon-allocation-copy"],
        "target_locations":targets,"recon_findings":[{"id":str(i)} for i in range(20)]}]
    pieces["scheduler"].tasks=[{"id":"task-focus","worker_type":"coverage-reach",
        "area_id":"a","budget_seconds":60,"output_paths":{},
        "reach_record":{"target_id":"target-7","target_reached":False}}]
    class FocusedCoverage(Coverage):
        def summarize_for_worker(self,_area):return {"id":"1","targets":[{"target_id":"target-7"}]}
        def closest_input_to(self,_area):return "/artifacts/corpus/parse/near"
        def focused_evidence(self,area):
            return {"snapshot_id":"1","active_target_id":area["active_target_id"]}
    controller.coverage=FocusedCoverage(calls)

    controller.tick_once()

    task=[value for value in calls.values if isinstance(value,tuple) and value[0]=="workers"][-1][1][0]
    assert task["area"]["target_locations"][0]["id"]=="target-7"
    assert len(task["area"]["target_locations"])==8
    assert len(task["area"]["recon_findings"])==8
    assert task["target_evidence"]["active_target_id"]=="target-7"
    assert task["closest_input"].endswith("near")


def test_coverage_progress_is_recorded_but_never_submitted_as_a_pov(tmp_path):
    controller,_,pieces=make_controller(tmp_path)
    seed=tmp_path/"worker-seed";seed.write_bytes(b"near")
    observed=[]
    class MeasuringCoverage(Coverage):
        def measure_generated_input(self,_area,path):
            return {"target_id":"target-1","input":str(path),"outcome":"target_reached",
                "nearest_reached_line":42,"distance":0,"evidence":"coverage-only"}
    class RecordingState(State):
        def record_target_attempt(self,area,result):observed.append((area,result["outcome"]))
    class Promoter:
        def submit(self,*_args):raise AssertionError("coverage evidence must never submit a PoV")
    controller.coverage=MeasuringCoverage(pieces["state"].calls)
    controller.state=RecordingState(pieces["state"].calls)
    controller.ctx.promoter=Promoter()

    controller._consume_worker_results([{"task_id":"task","area_id":"a",
        "target_id":"target-1","status":"completed","artifacts":[str(seed)],
        "evidence":[],"error":None}])

    assert observed==[("a","target_reached")]
