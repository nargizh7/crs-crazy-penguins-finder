import json
import os
import time
from pathlib import Path

from crs.src import claude_node
from crs.src.claude_node import ClaudeResult


class Ledger:
    def __init__(self):
        self.records = []

    def append(self, record):
        self.records.append(record)


def test_retry_classification_reads_stderr_and_excludes_timeout():
    assert claude_node._is_retryable_error(
        ClaudeResult(is_error=True, stderr="HTTP 429 rate limit")
    )
    assert not claude_node._is_retryable_error(
        ClaudeResult(is_error=True, timed_out=True, stderr="HTTP 429")
    )
    assert not claude_node._is_retryable_error(
        ClaudeResult(is_error=True, text="Cyber Usage Policy")
    )


def test_retry_keeps_separate_logs(monkeypatch, tmp_path):
    calls = []
    results = iter(
        [
            ClaudeResult(is_error=True, stderr="503 overloaded", total_cost_usd=0),
            ClaudeResult(is_error=False, text="done", session_id="session-1"),
        ]
    )

    def fake_run(*args, **kwargs):
        calls.append(kwargs)
        return next(results)

    monkeypatch.setattr(claude_node, "run_claude_p", fake_run)
    monkeypatch.setattr(claude_node.time, "sleep", lambda _: None)
    ledger = Ledger()
    result = claude_node.run_recorded_claude(
        "prompt",
        cwd=tmp_path,
        system_prompt="role",
        timeout=60,
        log_path=tmp_path / "stream.jsonl",
        ledger=ledger,
        phase="test",
        retry_backoff_seconds=1,
        max_budget_usd=4,
    )

    assert not result.is_error
    assert Path(calls[0]["log_path"]).name == "stream.jsonl"
    assert Path(calls[1]["log_path"]).name == "stream-retry2.jsonl"
    assert len(ledger.records) == 2


def test_claude_cli_receives_resume_and_hard_budget(monkeypatch, tmp_path):
    argv_path = tmp_path / "argv.json"
    fake = tmp_path / "claude"
    event = {
        "type": "result",
        "result": "done",
        "is_error": False,
        "session_id": "session-1",
        "total_cost_usd": 0.25,
    }
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "open(os.environ['ARGV_PATH'], 'w').write(json.dumps(sys.argv[1:]))\n"
        f"print(json.dumps({event!r}))\n"
    )
    fake.chmod(0o755)
    with monkeypatch.context() as context:
        context.setenv("ARGV_PATH", str(argv_path))
        context.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
        result = claude_node.run_claude_p(
            "continue",
            timeout=5,
            resume_session_id="session-1",
            max_budget_usd=3.5,
        )

    argv = json.loads(argv_path.read_text())
    assert not result.is_error
    assert argv[argv.index("--resume") + 1] == "session-1"
    assert argv[argv.index("--max-budget-usd") + 1] == "3.500000"


def _auth_env(monkeypatch, tmp_path):
    # Redirect ~/.claude.json into a temp home and start from a clean auth slate.
    monkeypatch.setenv("HOME", str(tmp_path))
    for var in (
        "CLAUDE_CODE_OAUTH_TOKEN",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)


def test_litellm_proxy_clears_leaked_oauth_token(monkeypatch, tmp_path):
    # The competition path: a proxy is configured, but the personal OAuth token
    # leaked into the container. The proxy must win and the token must be cleared.
    _auth_env(monkeypatch, tmp_path)
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "leaked-personal-token")

    claude_node.configure_claude_env(
        {"llm_api_url": "http://litellm.oss-crs:4000", "llm_api_key": "organizer-key"}
    )

    assert os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "") == ""
    assert os.environ["ANTHROPIC_BASE_URL"] == "http://litellm.oss-crs:4000"
    assert os.environ["ANTHROPIC_AUTH_TOKEN"] == "organizer-key"
    assert os.environ["ANTHROPIC_API_KEY"] == ""


def test_litellm_proxy_used_when_no_oauth_token(monkeypatch, tmp_path):
    _auth_env(monkeypatch, tmp_path)

    claude_node.configure_claude_env(
        {"llm_api_url": "http://litellm.oss-crs:4000", "llm_api_key": "organizer-key"}
    )

    assert os.environ["ANTHROPIC_BASE_URL"] == "http://litellm.oss-crs:4000"
    assert os.environ["ANTHROPIC_AUTH_TOKEN"] == "organizer-key"


def test_oauth_mode_keeps_token_when_no_proxy_configured(monkeypatch, tmp_path):
    # --auth-mode oauth: no proxy in config, so the OAuth token is kept and no
    # proxy base URL is set.
    _auth_env(monkeypatch, tmp_path)
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "intended-oauth-token")

    claude_node.configure_claude_env({"llm_api_url": "", "llm_api_key": ""})

    assert os.environ["CLAUDE_CODE_OAUTH_TOKEN"] == "intended-oauth-token"
    assert "ANTHROPIC_BASE_URL" not in os.environ


def test_a_cli_that_prints_nothing_is_killed_early_and_retried(monkeypatch, tmp_path):
    # V10 atlanta-file task-000011: no output at all for a whole 602 s slot.
    fake = tmp_path / "claude"
    fake.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(30)\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("CRS_CLAUDE_STARTUP_SECONDS", "15")
    started = time.monotonic()
    result = claude_node.run_claude_p("go", timeout=25)
    assert time.monotonic() - started < 20
    assert result.startup_stalled and result.is_error and not result.timed_out
    assert claude_node._is_retryable_error(result)
