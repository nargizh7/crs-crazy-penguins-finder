import json

from crs.src.coverage_manager import CoverageManager
from crs.tools.coverage import target_line_progress


def test_coverage_snapshot_extracts_reached_source_frontier(tmp_path, monkeypatch):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "seed").write_bytes(b"x")
    monkeypatch.setattr("crs.src.coverage_manager.corpus_dir", lambda _harness: corpus)

    def generate(harness, _corpus, *, out_dir):
        out_dir.mkdir(parents=True)
        report = out_dir / f"{harness}.coverage.txt"
        report.write_text("report")
        (out_dir / f"{harness}.coverage.json").write_text(json.dumps({
            "totals": {"lines": {"covered": 30, "count": 100}},
            "files": [
                {"name": "/src/a.c", "covered": 10, "count": 60, "pct": 16.7},
                {"name": "/src/b.c", "covered": 20, "count": 40, "pct": 50.0},
                {"name": "/src/complete.c", "covered": 5, "count": 5, "pct": 100.0},
                {"name": "/src/unreached.c", "covered": 0, "count": 100, "pct": 0.0},
            ],
        }))
        return report

    monkeypatch.setattr("crs.src.coverage_manager.coverage.generate", generate)
    manager = CoverageManager("parse", tmp_path / "coverage")

    summary = manager.initial_snapshot()

    assert summary["covered"] == 30
    assert summary["total"] == 100
    assert [item["file"] for item in summary["frontier"]] == ["/src/a.c", "/src/b.c"]
    assert summary["frontier"][0]["missed"] == 50
    compact = manager.summarize_for_worker("area")
    assert compact["covered"] == summary["covered"]
    assert compact["frontier"] == summary["frontier"][:5]
    assert compact["targets"] == []


def test_plateau_uses_measured_growth_and_reach_input(tmp_path):
    manager = CoverageManager("parse", tmp_path / "coverage")
    manager.plateau_seconds = 60
    manager.last_growth_at = 100.0
    seed=tmp_path/"seed-1";seed.write_bytes(b"x")
    manager.register_reach_records([
        {"area_id": "parser", "closest_input": str(seed)},
    ])

    assert not manager.is_plateau(159.9)
    assert manager.is_plateau(160.0)
    assert manager.closest_input_to("parser").endswith("seed-1")


def test_exact_target_progress_distinguishes_reached_approaching_and_unknown():
    files = [{"name": "/src/parser.c", "covered": 9,
              "regions": [[10, 1, 15, 2, 4, 0, 0, 0]], "segments": []}]

    assert target_line_progress(files, "parser.c", 12)["status"] == "reached"
    approaching = target_line_progress(files, "parser.c", 20)
    assert approaching == {"status": "approaching", "reached": False,
                           "nearest_reached_line": 15, "distance": 5}
    assert target_line_progress(files, "other.c", 12)["status"] == "unknown"


def test_snapshot_records_each_registered_exact_target(tmp_path, monkeypatch):
    corpus = tmp_path / "corpus";corpus.mkdir();(corpus / "seed").write_bytes(b"x")
    monkeypatch.setattr("crs.src.coverage_manager.corpus_dir", lambda _harness: corpus)
    def generate(harness, _corpus, *, out_dir):
        out_dir.mkdir(parents=True);report=out_dir/f"{harness}.coverage.txt";report.write_text("report")
        (out_dir/f"{harness}.coverage.json").write_text(json.dumps({
            "totals":{"lines":{"covered":9,"count":30}},
            "files":[{"name":"/src/parser.c","covered":9,"count":30,"pct":30.0,
                      "regions":[[1,1,10,2,3,0,0,0]],"segments":[]}]}))
        return report
    monkeypatch.setattr("crs.src.coverage_manager.coverage.generate",generate)
    manager=CoverageManager("parse",tmp_path/"coverage")
    manager.register_targets([{"id":"area","target_locations":[
        {"id":"target","file":"parser.c","line":20,"function":"parse"}]}])

    summary=manager.initial_snapshot()

    assert summary["targets"][0]["status"]=="approaching"
    assert summary["targets"][0]["nearest_reached_line"]==10
    assert summary["targets"][0]["distance"]==10


def test_closest_seed_and_generated_input_use_target_distance(tmp_path, monkeypatch):
    corpus=tmp_path/"corpus";corpus.mkdir()
    far=corpus/"far";near=corpus/"near";far.write_bytes(b"a");near.write_bytes(b"b")
    monkeypatch.setattr("crs.src.coverage_manager.corpus_dir",lambda _harness:corpus)
    def measured(_harness,inputs,_file,_line,**_kwargs):
        values={str(far):{"status":"approaching","reached":False,"nearest_reached_line":5,
                          "distance":15,"covered_lines_in_file":5},
                str(near):{"status":"approaching","reached":False,"nearest_reached_line":18,
                           "distance":2,"covered_lines_in_file":8}}
        return {str(path):values[str(path)] for path in inputs}
    monkeypatch.setattr("crs.src.coverage_manager.coverage.per_input_target_coverage",measured)
    manager=CoverageManager("parse",tmp_path/"coverage")
    manager.counter=1;manager.targets=[{"area_id":"area","target_id":"target",
        "file":"parser.c","line":20,"function":"parse"}]
    area={"id":"area","files":["parser.c"],"active_target_id":"target"}

    assert manager.closest_input_to(area)==str(near)
    manager._best_progress["area:target"]={"distance":2,"covered_lines_in_file":8}
    reached=tmp_path/"reached";reached.write_bytes(b"c")
    def reaches(_harness,inputs,_file,_line,**_kwargs):
        return {str(inputs[0]):{"status":"reached","reached":True,
            "nearest_reached_line":20,"distance":0,"covered_lines_in_file":9}}
    monkeypatch.setattr("crs.src.coverage_manager.coverage.per_input_target_coverage",reaches)
    assert manager.measure_generated_input(area,reached)["outcome"]=="target_reached"


def test_generated_input_progress_classifies_all_non_crash_outcomes(tmp_path, monkeypatch):
    manager=CoverageManager("parse",tmp_path/"coverage")
    manager.targets=[{"area_id":"area","target_id":"target","file":"parser.c",
                      "line":20,"function":"parse"}]
    area={"id":"area","active_target_id":"target"};seed=tmp_path/"seed";seed.write_bytes(b"x")
    progress_key="area:target"

    def classify(value,baseline):
        manager._best_progress[progress_key]=baseline
        monkeypatch.setattr("crs.src.coverage_manager.coverage.per_input_target_coverage",
            lambda *_args,**_kwargs:{str(seed):value})
        return manager.measure_generated_input(area,seed)["outcome"]

    assert classify({"reached":False,"distance":3,"nearest_reached_line":17,
                     "covered_lines_in_file":7},{"distance":5,"covered_lines_in_file":7})=="closer"
    assert classify({"reached":False,"distance":5,"nearest_reached_line":15,
                     "covered_lines_in_file":9},{"distance":5,"covered_lines_in_file":7})=="new_coverage_elsewhere"
    assert classify({"reached":False,"distance":5,"nearest_reached_line":15,
                     "covered_lines_in_file":7},{"distance":5,"covered_lines_in_file":7})=="no_progress"
    monkeypatch.setattr("crs.src.coverage_manager.coverage.per_input_target_coverage",
        lambda *_args,**_kwargs:{})
    assert manager.measure_generated_input(area,seed)["outcome"]=="measurement_unavailable"
