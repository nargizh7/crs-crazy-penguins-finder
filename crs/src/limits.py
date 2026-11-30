"""Validated configuration and monotonic, cancellable subprocess limits."""
from __future__ import annotations

import os
import signal
import subprocess
import threading
import time


def env_int(name: str, default: int, minimum: int = 0, maximum: int = 86400) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def env_float(
    name: str,
    default: float,
    minimum: float = 0.0,
    maximum: float = 1000000.0,
) -> float:
    try:
        value = float(os.environ.get(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be a number") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name, "true" if default else "false").strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a boolean")


class Budget:
    def __init__(self, seconds: float):
        self.deadline = time.monotonic() + seconds if seconds else None

    def remaining(self, cap: float) -> float:
        return max(0.0, min(cap, self.deadline - time.monotonic())) if self.deadline else cap

    def expired(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline


def bounded_run(argv, *, timeout: float, cancel: threading.Event | None = None,
                cwd=None, env=None) -> subprocess.CompletedProcess:
    """Kill the whole child group on timeout, cancellation, or interruption."""
    if timeout <= 0 or (cancel and cancel.is_set()):
        raise subprocess.TimeoutExpired(argv, timeout)
    proc = subprocess.Popen([str(a) for a in argv], cwd=cwd, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            start_new_session=True)
    deadline = time.monotonic() + timeout
    completed = False
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or (cancel and cancel.is_set()):
                raise subprocess.TimeoutExpired(argv, timeout)
            try:
                stdout, stderr = proc.communicate(timeout=min(left, 0.2))
                completed = True
                return subprocess.CompletedProcess(argv, proc.returncode,
                                                   stdout.decode(errors="replace"),
                                                   stderr.decode(errors="replace"))
            except subprocess.TimeoutExpired:
                continue
    finally:
        if not completed:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.communicate(timeout=5)
