import os
from crs.src import fuzz_supervisor
from crs.src.fuzz_supervisor import FuzzSupervisor
from crs.tools import fuzzer


def test_supervisor_assigns_disjoint_explicit_cpu_sets(monkeypatch):
    monkeypatch.setattr(fuzz_supervisor,"available_cpus",lambda:list(range(16)))
    starts=[]
    monkeypatch.setattr(fuzz_supervisor.fuzzer,"start",lambda harness,**kw: starts.append(("lib",harness,kw)) or 0)
    monkeypatch.setattr(fuzz_supervisor.afl,"start",lambda harness: starts.append(("afl",harness,{})) or 0)
    supervisor=FuzzSupervisor("target",use_afl=True)
    supervisor.start_all()
    lib={int(x) for x in os.environ["CRS_LIBFUZZER_CPUSET"].split(",")}
    afl={int(x) for x in os.environ["CRS_AFL_CPUSET"].split(",")}
    assert lib and afl and lib.isdisjoint(afl)
    assert len(lib)==10
    assert len(afl)==2
    assert starts[0][2]["jobs"]==len(lib)
    assert "-timeout=25" in starts[0][2]["extra"]


def test_fuzzer_honors_controller_cpuset(monkeypatch):
    monkeypatch.setenv("CRS_LIBFUZZER_CPUSET","2,3,7")
    monkeypatch.setenv("OSS_CRS_CPUSET","2-7")
    assert fuzzer._fuzz_cpus()==[2,3,7]


def test_invalid_controller_cpuset_is_rejected(monkeypatch):
    monkeypatch.setenv("CRS_LIBFUZZER_CPUSET","99")
    monkeypatch.setenv("OSS_CRS_CPUSET","0-7")
    try:
        fuzzer._fuzz_cpus()
    except ValueError as exc:
        assert "container affinity" in str(exc)
    else:
        raise AssertionError("invalid CPU assignment was accepted")


def test_optional_side_fuzzers_keep_primary_running_and_cores_disjoint(monkeypatch, tmp_path):
    monkeypatch.setattr(fuzz_supervisor,"available_cpus",lambda:list(range(16)))
    monkeypatch.setenv("CRS_LIBFUZZER_VALUE_PROFILE","true")
    monkeypatch.setenv("CRS_ENABLE_DELTA_FOCUS","true")
    diff=tmp_path / "ref.diff"
    diff.write_text('@@ -1 +1 @@ parse_packet(const char *buf)\n+if (mode == "JPEG")\n')
    starts=[]
    monkeypatch.setattr(fuzz_supervisor.fuzzer,"start",lambda harness,**kw: starts.append(("primary",kw)) or 0)
    monkeypatch.setattr(FuzzSupervisor,"_start_side",lambda self,name,cpus,extra,dictionary=None,corpus=None:
        starts.append((name,tuple(cpus),tuple(extra))))
    supervisor=FuzzSupervisor("target",use_afl=False,diffs=(diff,),state_root=tmp_path)
    supervisor.start_all()
    primary={int(x) for x in os.environ["CRS_LIBFUZZER_CPUSET"].split(",")}
    value=set(starts[1][1]);focus=set(starts[2][1])
    assert starts[0][0]=="primary"
    assert primary.isdisjoint(value) and primary.isdisjoint(focus) and value.isdisjoint(focus)
    assert "-use_value_profile=1" in starts[1][2]
    assert "-focus_function=parse_packet" in starts[2][2]
    assert (tmp_path / "delta-fuzzer.dict").exists()


def test_dead_primary_is_restarted_without_touching_submitted_proofs(monkeypatch):
    supervisor=FuzzSupervisor("target")
    calls=[]
    monkeypatch.setattr(fuzz_supervisor.fuzzer,"_read_state",lambda harness:{"pid":1234})
    monkeypatch.setattr(fuzz_supervisor.fuzzer,"_alive",lambda pid:False)
    monkeypatch.setattr(supervisor,"start_all",lambda:calls.append("restart"))
    supervisor.poll()
    assert calls==["restart"]


def test_fuzzer_progress_parser_is_bounded_and_optional(tmp_path):
    path=tmp_path / "fuzzer.log"
    path.write_text("#10 INITED cov: 12 ft: 40\n#120 NEW cov: 19 ft: 70\n")
    assert FuzzSupervisor._log_progress(path)=={"last_executions":120,"last_reported_edges":19,"last_reported_corpus_units":0,"observed_crash_classes":[]}
    assert FuzzSupervisor._log_progress(tmp_path / "missing")=={}

def test_watchdog_does_not_restart_during_controller_pressure(monkeypatch):
    supervisor=FuzzSupervisor("target")
    calls=[]
    monkeypatch.setattr(fuzz_supervisor.fuzzer,"_read_state",lambda harness:{"pid":1234})
    monkeypatch.setattr(fuzz_supervisor.fuzzer,"_alive",lambda pid:False)
    monkeypatch.setattr(supervisor,"start_all",lambda:calls.append("restart"))
    supervisor.set_restart_policy(True,"disk pressure")
    supervisor.poll()
    assert calls==[]
    supervisor.set_restart_policy(False)
    supervisor.poll()
    assert calls==["restart"]
