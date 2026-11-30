import importlib.util
from pathlib import Path
import yaml


def test_matched_controls_change_only_entrypoint_and_experiment(tmp_path: Path):
    script = Path(__file__).resolve().parents[3] / "scripts" / "write-finder-control-configs.py"
    spec = importlib.util.spec_from_file_location("finder_controls", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    source = tmp_path / "base.yaml"
    base = {"experiment": {"name": "matched", "benchmarks": ["target"]},
        "runtime": {"run_timeout": 1800},
        "crs_compose": {"team-01-finder": {"additional_env": {"KEEP": "yes"}}}}
    source.write_text(yaml.safe_dump(base))
    paths = module.write_controls(source, tmp_path / "controls", "team-01-finder")
    assert len(paths) == 3
    configs = [yaml.safe_load(path.read_text()) for path in paths]
    assert {item["experiment"]["name"] for item in configs} == {
        "matched-supervised", "matched-fuzzer-only", "matched-fuzzer-offline-corpus"}
    assert all(item["runtime"] == base["runtime"] for item in configs)
    assert all(item["crs_compose"]["team-01-finder"]["additional_env"]["KEEP"] == "yes"
        for item in configs)
    assert configs[1]["crs_compose"]["team-01-finder"]["additional_env"]["CRS_ENTRYPOINT"] == "run_fuzzer_only"
    assert all("CRS_SUPERVISED_CONTROLLER" not in item["crs_compose"]["team-01-finder"]["additional_env"]
        for item in configs)
