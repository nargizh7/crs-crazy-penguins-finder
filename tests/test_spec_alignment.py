import re
import subprocess
from pathlib import Path


REPO = Path(__file__).resolve().parents[3]
SPEC = REPO / "docs" / "FINDER-ARCHITECTURE-SPEC.md"
HANDOFF = REPO / "docs" / "FINDER-IMPLEMENTATION-HANDOFF.md"
COVERAGE = REPO / "docs" / "finder-requirement-coverage.md"


def _spec_requirement_ids() -> set[str]:
    return set(re.findall(r"^### (R-[0-9]+b?)\b", SPEC.read_text(), re.MULTILINE))


def _table_requirement_ids(path: Path) -> set[str]:
    return {
        match.group(1)
        for line in path.read_text().splitlines()
        if (match := re.match(r"^\| (R-[0-9]+b?)\b", line))
    }


def test_every_spec_requirement_has_handoff_and_coverage_status():
    expected = _spec_requirement_ids()
    assert len(expected) == 53
    assert _table_requirement_ids(HANDOFF) == expected
    assert _table_requirement_ids(COVERAGE) == expected


def test_authoritative_handoff_does_not_hide_known_external_gaps():
    rows = {
        match.group(1): line
        for line in HANDOFF.read_text().splitlines()
        if (match := re.match(r"^\| (R-[0-9]+b?)\b", line))
    }
    assert "Partial" in rows["R-05"]
    assert "Implemented" in rows["R-61"]
    assert "execution deferred" in rows["R-56"]
    for requirement, row in rows.items():
        if requirement not in {"R-05", "R-56"}:
            assert "Implemented" in row, (requirement, row)


def test_supervised_controller_is_the_only_finder_path():
    component = REPO / "crs" / "crs-finder-claude-code"
    runner = (component / "crs" / "entrypoint" / "run_crs.py").read_text()
    manifest = (component / "oss-crs" / "crs.yaml").read_text()
    assert "from crs.src.supervised_workflow import main" in runner
    # The legacy single-agent / subagent paths and their switch are gone.
    assert "CRS_SUPERVISED_CONTROLLER" not in manifest
    assert "CRS_SUPERVISED_CONTROLLER" not in runner
    for legacy in ("single_agent_workflow.py", "subagent_workflow.py", "completion.py"):
        assert not (component / "crs" / "src" / legacy).exists()
    assert 'CRS_SELF_STOP: "false"' in manifest
    assert 'CRS_STALL_STOP_HOURS: "3"' in manifest
    assert 'CRS_STALL_STOP_HOURS: "3"' in (REPO / "configs" / "finder-claude-code.yaml").read_text()
    assert "CRS_NO_POV_STOP_HOURS" not in manifest
    assert "- undefined" in manifest


def test_offline_corpus_is_packaged_in_runner_image():
    component = REPO / "crs" / "crs-finder-claude-code"
    dockerfile = (component / "oss-crs" / "dockerfiles" / "runner.Dockerfile").read_text()
    assert "COPY corpora/ /opt/crs-finder-claude-code/corpora/" in dockerfile
    assert (component / "corpora" / "catalog.json").is_file()


def test_active_model_declarations_match_supplied_qualification_list():
    # Files that declare runtime models/auth for the evaluator. The campaign
    # launcher (run-benchmark-campaign.sh) is excluded: it retains harmless dead
    # OAuth branches that can never run (--auth-mode oauth is now rejected).
    active_paths = [
        REPO / "configs" / "finder-claude-code.yaml",
        REPO / "configs" / "patcher-claude-code.yaml",
        REPO / "configs" / "litellm-config.yaml",
        REPO / "crs" / "crs-finder-claude-code" / "oss-crs" / "crs.yaml",
        REPO / "crs" / "crs-patcher-claude-code" / "oss-crs" / "crs.yaml",
        REPO / "scripts" / "write-crsbench-patcher-config.sh",
    ]
    combined = "\n".join(path.read_text() for path in active_paths)
    assert "claude-haiku-4-6" not in combined
    assert "gpt-5.4-mini" not in combined
    # Patcher remains DeepSeek-only.
    for path in (active_paths[1], active_paths[4]):
        patcher_config = path.read_text()
        assert 'PATCHER_MODELS: "deepseek/deepseek-v4.1-flash"' in patcher_config
        assert "zai-org/GLM" not in patcher_config
    for unavailable in ("gpt-5-mini", "claude-sonnet-5",
                        "CLAUDE_CODE_OAUTH_TOKEN"):
        assert unavailable not in combined


def test_finder_lanes_are_deepseek_with_a_claude_escalation_route():
    api_profile = (REPO / "configs" / "finder-claude-code.yaml").read_text()
    manifest = (
        REPO / "crs" / "crs-finder-claude-code" / "oss-crs" / "crs.yaml"
    ).read_text()

    # DeepSeek runs every default lane (GLM almost never succeeded in the archived
    # runs). The Finder configures no Claude model.
    for profile in (api_profile, manifest):
        assert "zai-org/GLM" not in profile
        assert "CRS_MODEL_OFFENSIVE: deepseek/deepseek-v4.1-flash" in profile
        assert "CRS_MODEL_REASONING: deepseek/deepseek-v4.1-flash" in profile
        assert "CRS_MODEL_GENERATOR: deepseek/deepseek-v4.1-flash" in profile
        assert "CRS_MODEL_GENERATOR_FIX: deepseek/deepseek-v4.1-flash" in profile
        assert "CRS_MODEL_FALLBACK: deepseek/deepseek-v4.1-flash" in profile
        assert "CRS_MODEL_ROTATION: deepseek/deepseek-v4.1-flash" in profile
        assert "CRS_MODEL_CHEAP: deepseek/deepseek-v4.1-flash" in profile
        assert 'CRS_MODEL_CASCADE: "false"' in profile
        # DeepSeek only: no Claude escalation model or Claude budget cap.
        assert "CRS_MODEL_ESCALATION" not in profile
        assert "claude:" not in profile
    litellm = (REPO / "configs" / "litellm-config.yaml").read_text()
    import yaml
    config = yaml.safe_load(litellm)
    routes = {item["model_name"]: item for item in config["model_list"]}
    assert set(routes) == {
        "deepseek/deepseek-v4.1-flash", "claude-sonnet-4-6",
        "zai-org/GLM-5.3", "zai-org/GLM-5.2", "zai-org/GLM-5.1",
    }
    assert routes["deepseek/deepseek-v4.1-flash"]["litellm_params"]["api_key"] == "os.environ/DEEPSEEK_API_KEY"
    # Claude uses the anthropic/ route (the openai/ route breaks Claude Code tool
    # histories: see the DeepSeek deepseek-flash comment) and is priced so LiteLLM
    # meters its spend against the key budget.
    claude = routes["claude-sonnet-4-6"]
    assert claude["litellm_params"]["model"].startswith("anthropic/")
    assert claude["litellm_params"]["api_base"] == "os.environ/LITELLM_UPSTREAM_BASE_URL"
    assert claude["model_info"]["input_cost_per_token"] > 0
    assert claude["model_info"]["output_cost_per_token"] > 0
    for alias in ("zai-org/GLM-5.3", "zai-org/GLM-5.2", "zai-org/GLM-5.1"):
        assert routes[alias]["litellm_params"]["api_base"] == "os.environ/LITELLM_UPSTREAM_BASE_URL"
        assert routes[alias]["litellm_params"]["api_key"] == "os.environ/LITELLM_UPSTREAM_API_KEY"
    assert "ANTHROPIC_API_KEY" not in litellm
    assert litellm.count("input_cost_per_token") >= 5
    assert 'CRS_COST_CEILING_USD: "50"' in api_profile
    assert 'CRS_COST_CEILING_USD: "50"' in manifest


def test_retry_hygiene_archives_stale_failed_trial(tmp_path: Path):
    trial = tmp_path / "benchmark" / "trial-1"
    trial.mkdir(parents=True)
    (trial / ".fail").write_text("failed\n")
    (trial / "worker.log").write_text("old attempt\n")
    (trial / ".hidden-evidence").write_text("preserve me\n")

    script = REPO / "scripts" / "archive-failed-trials.sh"
    completed = subprocess.run(
        ["bash", str(script), str(tmp_path), "run-7"],
        check=True,
        capture_output=True,
        text=True,
    )

    archived = trial / "retries" / "attempt-run-7"
    assert "Archived earlier trial before rerun" in completed.stdout
    assert (archived / ".fail").read_text() == "failed\n"
    assert (archived / "worker.log").read_text() == "old attempt\n"
    assert (archived / ".hidden-evidence").read_text() == "preserve me\n"
    assert not (trial / ".fail").exists()


def test_retry_hygiene_archives_earlier_successful_trial(tmp_path: Path):
    # CRSBench skips any trial with a .success marker; a rerun must not re-report it.
    trial = tmp_path / "benchmark" / "trial-1"
    trial.mkdir(parents=True)
    (trial / ".success").write_text("ok\n")
    (trial / "metadata.json").write_text("{}\n")

    script = REPO / "scripts" / "archive-failed-trials.sh"
    subprocess.run(["bash", str(script), str(tmp_path), "run-9"], check=True,
                   capture_output=True, text=True)

    archived = trial / "retries" / "attempt-run-9"
    assert (archived / ".success").read_text() == "ok\n"
    assert (archived / "metadata.json").exists()
    assert not (trial / ".success").exists()


def test_campaign_refuses_to_record_a_skipped_trial():
    campaign = (REPO / "scripts" / "run-benchmark-campaign.sh").read_text()
    assert campaign.count("Skipping execution - found existing") == 2


def test_retry_hygiene_refuses_ambiguous_success_and_failure(tmp_path: Path):
    trial = tmp_path / "trial-1"
    trial.mkdir()
    (trial / ".fail").touch()
    (trial / ".success").touch()

    script = REPO / "scripts" / "archive-failed-trials.sh"
    completed = subprocess.run(
        ["bash", str(script), str(tmp_path), "run-8"],
        capture_output=True,
        text=True,
    )

    assert completed.returncode != 0
    assert "both .fail and .success" in completed.stderr
    assert (trial / ".fail").exists()
    assert (trial / ".success").exists()


def test_every_prompt_template_ships_in_the_package():
    # V10 run 2 crashed at boot: CLAUDE-delta.md.j2 existed in the source tree but
    # not in package-data, so the installed Finder could not find it.
    import fnmatch
    import tomllib
    component = REPO / "crs" / "crs-finder-claude-code"
    data = tomllib.loads((component / "pyproject.toml").read_text())
    patterns = data["tool"]["setuptools"]["package-data"]["crs"]
    crs_dir = component / "crs"
    needed = [p.relative_to(crs_dir).as_posix() for p in crs_dir.rglob("*")
              if p.suffix in {".j2", ".md"} and "__pycache__" not in p.parts
              and p.parent.name in {"crs", "agents", "roles", "playbooks"} | {d.name for d in (crs_dir / "skills").iterdir()}]
    missing = [name for name in needed if not any(fnmatch.fnmatch(name, pat) for pat in patterns)]
    assert missing == []
