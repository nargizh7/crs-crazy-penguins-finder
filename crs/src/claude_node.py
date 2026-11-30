"""Headless Claude Code (`claude -p`) process adapter.

Runs one bounded, single-shot Claude Code invocation for a Finder worker,
parses the stream-json event log, enforces the process timeout, and records the
assistant's final answer plus usage. Plumbing (env/auth, .claude.json,
stream-json parsing, process-group timeout) mirrors the patterns in
~/post/crs-claude-code so the adapter behaves the same inside an oss-crs container.
"""

from __future__ import annotations

import json
import logging
import os
import re
import signal
import subprocess
import time
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

logger = logging.getLogger("crs.claude_node")

from crs.src.allocator import budget_exhausted
from crs.src.limits import env_int
DEFAULT_TIMEOUT = env_int("AGENT_TIMEOUT", 1800, 1)


# ---------------------------------------------------------------------------
# Environment / auth setup
# ---------------------------------------------------------------------------
def configure_claude_env(config: dict | None = None, source_dir: Path | None = None) -> None:
    """Configure Claude Code auth + on-disk config. Call once at startup.

    Auth precedence:
      1. config["llm_api_url"] + config["llm_api_key"] (LiteLLM proxy in front of
         the organizer key; only set in --auth-mode litellm) -> point Claude at
         the proxy via ANTHROPIC_BASE_URL/AUTH_TOKEN, and clear any leaked
         CLAUDE_CODE_OAUTH_TOKEN so the driver cannot silently use a personal
         Anthropic account instead of the organizer key.
      2. CLAUDE_CODE_OAUTH_TOKEN in the environment (no proxy configured, i.e.
         --auth-mode oauth) -> use OAuth.
      3. Otherwise leave the environment untouched (ANTHROPIC_API_KEY, etc.).
    """
    config = config or {}

    try:
        ver = subprocess.run(
            ["claude", "--version"], capture_output=True, text=True, timeout=10
        )
        logger.info("Claude Code CLI version: %s", ver.stdout.strip() or ver.stderr.strip())
    except Exception as e:  # noqa: BLE001 - informational only
        logger.warning("Failed to get Claude Code version: %s", e)

    os.environ["IS_SANDBOX"] = "1"

    oauth_token = os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "")
    llm_api_url = config.get("llm_api_url", "")
    llm_api_key = config.get("llm_api_key", "")
    if llm_api_url and llm_api_key:
        # A proxy is configured (LiteLLM in front of the organizer key), which
        # only happens in --auth-mode litellm. The proxy takes precedence and any
        # CLAUDE_CODE_OAUTH_TOKEN that leaked into the container (compose
        # passthrough, docker .env auto-load, a stray host export) is cleared, so
        # the driver cannot silently fall back to a personal Anthropic account.
        # An OAuth driver flatters results (a stronger model does the reasoning)
        # and reads $0 metered cost, masking how the finder actually performs on
        # the competition path. See docs/CURRENT-GAPS.md (organizer-key driver).
        if oauth_token:
            logger.warning(
                "CLAUDE_CODE_OAUTH_TOKEN is set but an LLM proxy is configured; "
                "ignoring the OAuth token so the driver uses the proxy (organizer key)"
            )
            os.environ.pop("CLAUDE_CODE_OAUTH_TOKEN", None)
        os.environ["ANTHROPIC_BASE_URL"] = llm_api_url
        os.environ["ANTHROPIC_AUTH_TOKEN"] = llm_api_key
        os.environ["ANTHROPIC_API_KEY"] = ""
        logger.info("Claude Code configured with LLM proxy: %s", llm_api_url)
    elif oauth_token:
        logger.info("CLAUDE_CODE_OAUTH_TOKEN found, using OAuth authentication")
    else:
        logger.warning("No CLAUDE_CODE_OAUTH_TOKEN or llm_api_url/key; Claude Code may not authenticate")

    # Pre-seed Claude's JSON config so it skips onboarding/trust prompts.
    projects: dict[str, Any] = {}
    if source_dir is not None:
        projects[str(source_dir)] = {
            "hasTrustDialogAccepted": True,
            "hasCompletedProjectOnboarding": True,
        }
    claude_config = {
        "numStartups": 0,
        "autoUpdaterStatus": "disabled",
        "userID": "-",
        "hasCompletedOnboarding": True,
        "lastOnboardingVersion": "1.0.0",
        "projects": projects,
    }
    claude_json = Path.home() / ".claude.json"
    claude_json.write_text(json.dumps(claude_config))
    claude_json.chmod(0o600)
    logger.info("Wrote Claude config to %s", claude_json)


# ---------------------------------------------------------------------------
# Running `claude -p` and parsing its stream-json event log
# ---------------------------------------------------------------------------
@dataclass
class ClaudeResult:
    """Outcome of a single `claude -p` invocation."""

    text: str = ""                      # final assistant answer (result event)
    is_error: bool = False
    returncode: int | None = None
    timed_out: bool = False
    session_id: str | None = None
    num_turns: int | None = None
    total_cost_usd: float | None = None
    duration_ms: int | float | None = None
    requested_model: str | None = None
    usage: dict[str, Any] | None = None
    model_usage: dict[str, Any] | None = None
    stderr: str = ""
    assistant_texts: list[str] = field(default_factory=list)  # every assistant turn
    # Claude Code's stop reason, e.g. "success", "error_max_turns" or
    # "error_max_budget_usd" (the per-task allocation was spent).
    subtype: str | None = None
    attempts: int = 1
    startup_stalled: bool = False       # killed: no output at all within the startup window

    @property
    def allocation_spent(self) -> bool:
        return self.subtype == "error_max_budget_usd"


def model_evidence(result: ClaudeResult, *, phase: str, prompt: str,
                   elapsed_seconds: float, **identity: Any) -> dict[str, Any]:
    """Small telemetry record for comparing model cost with verified outcomes."""
    return {
        "kind": "model", "phase": phase, "status": "failed" if result.is_error else "completed",
        "elapsed_seconds": elapsed_seconds, "prompt_chars": len(prompt),
        "output_chars": len(result.text), "returncode": result.returncode,
        "timed_out": result.timed_out, "session_id": result.session_id,
        "num_turns": result.num_turns, "total_cost_usd": result.total_cost_usd,
        "subtype": result.subtype,
        "provider_duration_ms": result.duration_ms, "requested_model": result.requested_model,
        "usage": result.usage,
        "model_usage": result.model_usage, **identity,
    }


_RETRYABLE_PATTERN = re.compile(
    r"\b429\b|\b503\b|\b529\b|rate.?limit|overloaded|temporarily unavailable",
    re.IGNORECASE,
)


def _is_retryable_error(result: ClaudeResult) -> bool:
    """Only transient capacity/rate-limit errors are worth retrying.

    A genuine timeout means the time budget is already spent, so retrying
    would only spend more of it. A content-safety block (e.g. a Cyber Usage
    Policy trip) is not transient - the same request will fail again, and
    retrying it is not an appropriate way to route around a safety
    classifier. An exhausted LiteLLM key budget also arrives as HTTP 429 but
    never clears during a trial. All three are deliberately excluded.
    """
    if result.startup_stalled:
        return True
    if result.timed_out or result.allocation_spent:
        return False
    if budget_exhausted("\n".join((result.text or "", result.stderr or ""))):
        return False
    return bool(_RETRYABLE_PATTERN.search("\n".join((result.text or "", result.stderr or ""))))


def _carry_attempt(previous: ClaudeResult | None, result: ClaudeResult) -> ClaudeResult:
    """Fold an earlier attempt into the latest one so nothing it cost is lost.

    V6 lost $30.84 of real spend because only the final retry's result (a $0
    rejection) reached the cost ledger.
    """
    if previous is None:
        return result
    result.total_cost_usd = (previous.total_cost_usd or 0.0) + (result.total_cost_usd or 0.0)
    if previous.usage or result.usage:
        merged = dict(previous.usage or {})
        for key in _USAGE_KEYS:
            try:
                merged[key] = (int(merged.get(key, 0) or 0)
                               + int((result.usage or {}).get(key, 0) or 0))
            except (TypeError, ValueError):
                pass
        result.usage = merged
    result.num_turns = ((previous.num_turns or 0) + (result.num_turns or 0)) or None
    result.assistant_texts = previous.assistant_texts + result.assistant_texts
    result.attempts = previous.attempts + 1
    return result


def _attempt_log_path(path: Path | str, attempt: int) -> Path:
    """Keep every retry transcript instead of overwriting the first failure."""
    path = Path(path)
    if attempt == 1:
        return path
    return path.with_name(f"{path.stem}-retry{attempt}{path.suffix}")


# Claude Code's built-in network tools; removed from every Finder worker (R-05).
NO_WEB_TOOLS = ("WebFetch", "WebSearch")

_USAGE_KEYS = ("input_tokens", "output_tokens", "cache_read_input_tokens",
               "cache_creation_input_tokens")


def run_recorded_claude(
    prompt: str,
    *,
    cwd: Path | str,
    system_prompt: str,
    timeout: int,
    log_path: Path | str,
    ledger: Any,
    phase: str,
    model: str | None = None,
    max_retries: int = 2,
    retry_backoff_seconds: float = 20.0,
    resume_session_id: str | None = None,
    max_budget_usd: float | None = None,
    cancel_event: threading.Event | None = None,
    disallowed_tools: Sequence[str] | None = NO_WEB_TOOLS,
    **identity: Any,
) -> ClaudeResult:
    """Run Claude and append a compact telemetry record per attempt.

    Web tools are withheld by default (R-05): no Finder worker may fetch
    solution content or benchmark hints from the network.

    Retries a bounded number of times, but only for transient capacity/
    rate-limit errors (see ``_is_retryable_error``), backing off between
    attempts and shrinking the timeout by what's already elapsed so a retry
    can never exceed the caller's original time budget.
    """
    attempt = 0
    remaining_cost = max_budget_usd
    previous: ClaudeResult | None = None
    while True:
        attempt += 1
        started = time.monotonic()
        current = run_claude_p(
            prompt,
            cwd=cwd,
            system_prompt=system_prompt,
            timeout=timeout,
            log_path=_attempt_log_path(log_path, attempt),
            model=model,
            resume_session_id=resume_session_id,
            max_budget_usd=remaining_cost,
            cancel_event=cancel_event,
            disallowed_tools=disallowed_tools,
        )
        elapsed = time.monotonic() - started
        attempt_cost = current.total_cost_usd or 0.0
        ledger.append(
            model_evidence(
                current,
                phase=phase,
                prompt=prompt,
                elapsed_seconds=elapsed,
                attempt=attempt,
                **identity,
            )
        )
        result = _carry_attempt(previous, current)
        previous = result
        if not result.is_error or attempt > max_retries or not _is_retryable_error(result):
            return result
        if remaining_cost is not None:
            # Capacity failures normally cost nothing. If the provider reports
            # usage, subtract it so retries share one hard call budget.
            remaining_cost -= attempt_cost
            if remaining_cost <= 0:
                return result
        wait = retry_backoff_seconds * attempt
        timeout = timeout - elapsed - wait
        if timeout <= 0:
            return result
        logger.warning(
            "Claude call failed with a transient error (attempt %d/%d), "
            "retrying in %.0fs: %s",
            attempt, max_retries + 1, wait, (result.text or "")[:200],
        )
        time.sleep(wait)


def _block_text(content: Any) -> str:
    """Flatten an Anthropic message ``content`` field (str or list of blocks)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(block.get("text", ""))
            elif isinstance(block, str):
                parts.append(block)
        return "".join(parts)
    return ""


def run_claude_p(
    prompt: str,
    *,
    cwd: Path | str | None = None,
    system_prompt: str | None = None,
    model: str | None = None,
    allowed_tools: Sequence[str] | None = None,
    disallowed_tools: Sequence[str] | None = None,
    skip_permissions: bool = True,
    extra_args: Sequence[str] | None = None,
    timeout: int | None = None,
    log_path: Path | str | None = None,
    resume_session_id: str | None = None,
    max_budget_usd: float | None = None,
    cancel_event: threading.Event | None = None,
) -> ClaudeResult:
    """Run Claude Code headlessly and return its final answer.

    Streams ``--output-format stream-json`` so each event is parsed as it
    arrives: assistant text is logged live and the terminal ``result`` event
    supplies the final answer plus cost/turn metadata. On timeout the whole
    process group is terminated. Usage is also accumulated from the streamed
    assistant events, so a session killed at its time slice still reports the
    tokens it consumed instead of zero.

    ``skip_permissions`` (default True) passes ``--dangerously-skip-permissions``
    so every tool runs unprompted. Set it False to actually enforce
    ``allowed_tools`` / ``disallowed_tools`` (e.g. to restrict the agent to a
    single tool) — disallowed tool calls are then auto-denied rather than run.
    """
    if timeout is None:
        timeout = DEFAULT_TIMEOUT
    requested_model = model or os.environ.get("ANTHROPIC_MODEL") or None
    if timeout <= 0:
        return ClaudeResult(is_error=True, timed_out=True, requested_model=requested_model)

    cmd: list[str] = [
        "claude",
        "-p",
        "--verbose",
        "--output-format", "stream-json",
    ]
    if skip_permissions:
        cmd += ["--dangerously-skip-permissions"]
    if system_prompt:
        cmd += ["--append-system-prompt", system_prompt]
    if model:
        cmd += ["--model", model]
    if resume_session_id:
        cmd += ["--resume", resume_session_id]
    if max_budget_usd is not None:
        if max_budget_usd <= 0:
            return ClaudeResult(
                is_error=True,
                requested_model=requested_model,
                session_id=resume_session_id,
                text="model cost budget exhausted",
            )
        cmd += ["--max-budget-usd", f"{max_budget_usd:.6f}"]
    if allowed_tools:
        cmd += ["--allowedTools", ",".join(allowed_tools)]
    if disallowed_tools:
        cmd += ["--disallowedTools", ",".join(disallowed_tools)]
    if extra_args:
        cmd += list(extra_args)

    result = ClaudeResult(requested_model=requested_model)
    raw_log = open(log_path, "w") if log_path else None

    try:
        child_env = os.environ.copy()
        # No network beyond the LiteLLM proxy during a scored run: no update
        # checks, telemetry or error reports from the CLI (organizer rule).
        child_env.setdefault("DISABLE_AUTOUPDATER", "1")
        child_env.setdefault("DISABLE_TELEMETRY", "1")
        child_env.setdefault("DISABLE_ERROR_REPORTING", "1")
        child_env.setdefault("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
        if model:
            # Keep Claude Code's own subagents on the selected tier. Without
            # this, the top-level --model may be DeepSeek while nested Task
            # calls silently consume the default GLM route.
            child_env["CLAUDE_CODE_SUBAGENT_MODEL"] = model
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=str(cwd) if cwd else None,
            env=child_env,
            start_new_session=True,
        )
    except FileNotFoundError:
        logger.error("`claude` CLI not found on PATH")
        result.is_error = True
        if raw_log:
            raw_log.close()
        return result

    # PIPE was requested for all three, so these are never None.
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    deadline = time.monotonic() + timeout if timeout else None
    timed_out = threading.Event()
    def expire():
        timed_out.set()
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    watchdog = threading.Timer(timeout, expire)
    watchdog.daemon = True
    watchdog.start()
    # V10 atlanta-file task-000011: the CLI printed nothing (no init event, no
    # session id) for its whole 602 s slot. A launch that has said nothing in
    # this window is killed and retried with the time that is left.
    first_output = threading.Event()
    stalled = threading.Event()
    def startup_expire():
        if not first_output.is_set():
            stalled.set()
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    startup_seconds = env_int("CRS_CLAUDE_STARTUP_SECONDS", 120, 15, 3600)
    startup_watchdog = threading.Timer(startup_seconds, startup_expire)
    startup_watchdog.daemon = True
    if timeout and startup_seconds < timeout:
        startup_watchdog.start()
    finished = threading.Event()
    def cancel_when_requested():
        while not finished.wait(0.2):
            if cancel_event is not None and cancel_event.is_set():
                try: os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError: pass
                return
    cancel_watcher = threading.Thread(target=cancel_when_requested, daemon=True)
    cancel_watcher.start()
    # Drain stderr concurrently: a full stderr pipe must not block stdout.
    stderr_chunks = []
    def drain_stderr():
        stderr_chunks.append(proc.stderr.read())
    stderr_reader = threading.Thread(target=drain_stderr, daemon=True)
    stderr_reader.start()
    saw_result = False
    # Streamed usage, de-duplicated per message id: Claude Code emits one
    # assistant event per content block and each carries the message's usage.
    streamed_usage = {key: 0 for key in _USAGE_KEYS}
    seen_messages: set[str] = set()

    try:
        proc.stdin.write(prompt)
        proc.stdin.close()

        for line in proc.stdout:
            first_output.set()
            if raw_log:
                raw_log.write(line)
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            etype = event.get("type")
            # Every event, not just the terminal "result", carries session_id
            # (confirmed from the very first "system" init event onward) -
            # capture it as soon as it appears so a mid-stream kill (e.g. the
            # timeout watchdog) still leaves a real session to resume from,
            # instead of losing all of that round's investigation.
            if event.get("session_id"):
                result.session_id = event["session_id"]
            if etype == "assistant":
                message = event.get("message", {}) or {}
                text = _block_text(message.get("content"))
                if text:
                    result.assistant_texts.append(text)
                    logger.info("[claude] %s", text)
                message_id = str(message.get("id") or "")
                usage = message.get("usage") or {}
                if message_id and message_id not in seen_messages and isinstance(usage, dict):
                    seen_messages.add(message_id)
                    for key in _USAGE_KEYS:
                        try:
                            streamed_usage[key] += int(usage.get(key, 0) or 0)
                        except (TypeError, ValueError):
                            pass
            elif etype == "result":
                saw_result = True
                result.text = event.get("result", "") or ""
                result.is_error = bool(event.get("is_error", False))
                result.subtype = event.get("subtype")
                result.num_turns = event.get("num_turns")
                result.total_cost_usd = event.get("total_cost_usd")
                result.duration_ms = event.get("duration_ms")
                usage = event.get("usage")
                model_usage = event.get("modelUsage")
                result.usage = usage if isinstance(usage, dict) else None
                result.model_usage = model_usage if isinstance(model_usage, dict) else None

            if deadline and time.monotonic() > deadline:
                raise subprocess.TimeoutExpired(cmd, timeout)

        proc.wait(timeout=deadline - time.monotonic() if deadline else None)
        result.returncode = proc.returncode
    except subprocess.TimeoutExpired:
        logger.warning("claude -p timed out (%ds); killing process group", timeout)
        result.timed_out = True
        result.is_error = True
        _kill_group(proc)
        result.returncode = proc.returncode
    except Exception as e:  # noqa: BLE001
        logger.error("Error running claude -p: %s", e)
        result.is_error = True
        _kill_group(proc)
    finally:
        finished.set()
        watchdog.cancel()
        startup_watchdog.cancel()
        _kill_group(proc)
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            stderr_reader.join(timeout=2)
            stderr = "".join(stderr_chunks)
            result.stderr = stderr
            if stderr and raw_log:
                raw_log.write(stderr)
            proc.stderr.close()
        if raw_log:
            raw_log.close()
    if timed_out.is_set():
        result.is_error = True
        result.timed_out = True
    elif stalled.is_set():
        result.is_error = True
        result.startup_stalled = True
        result.stderr = (result.stderr + "\n" if result.stderr else "") + "claude startup stall: no output"
    if not saw_result:
        result.is_error = True  # exit 0 without a terminal result is incomplete
    if result.returncode not in (0, None):
        result.is_error = True

    # Fall back to the last assistant turn if no terminal result event arrived,
    # and to the streamed per-message usage so killed sessions are still metered.
    if not result.text and result.assistant_texts:
        result.text = result.assistant_texts[-1]
    if result.usage is None and seen_messages:
        result.usage = dict(streamed_usage)
    if result.num_turns is None and seen_messages:
        result.num_turns = len(seen_messages)

    if result.returncode not in (0, None):
        logger.warning("claude -p exited rc=%s (is_error=%s)", result.returncode, result.is_error)
    return result


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        time.sleep(2)
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass
