"""Minimal init for the Finder container: reap orphaned processes, forward signals.

The entrypoint used to `exec python3 <runner>.py`, which made the Finder PID 1.
PID 1 adopts every orphan in the container (children of Claude's Bash tool,
fuzzers and replays started in their own sessions), and the Finder never waited
for them, so finished processes stayed as zombies holding process slots. After
about five hours V6 could not start a fuzzer or a thread ("Resource temporarily
unavailable", "can't start new thread").

This process runs the real command as its only direct child, marks itself a
child subreaper so orphans land here even when it is not PID 1, reaps every
child that exits, forwards termination signals to the command, and exits with
the command's status.

Usage: python3 init_reaper.py <command> [args...]
"""
from __future__ import annotations

import ctypes
import os
import signal
import sys

PR_SET_CHILD_SUBREAPER = 36
FORWARDED = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGQUIT,
             signal.SIGUSR1, signal.SIGUSR2)


def become_subreaper() -> bool:
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0
    except (OSError, AttributeError):
        return False  # not Linux; orphans still reach PID 1 if this is PID 1


def exit_code(wait_status: int) -> int:
    code = os.waitstatus_to_exitcode(wait_status)
    return 128 - code if code < 0 else code


def run(argv: list[str]) -> int:
    become_subreaper()
    child = os.fork()
    if child == 0:
        try:
            os.execvp(argv[0], argv)
        except OSError as exc:
            print(f"[init] cannot exec {argv[0]}: {exc}", file=sys.stderr)
            os._exit(127)

    def forward(signum, _frame):
        try:
            os.kill(child, signum)
        except ProcessLookupError:
            pass

    for signum in FORWARDED:
        signal.signal(signum, forward)
    status = 0
    while True:
        try:
            pid, wait_status = os.wait()
        except ChildProcessError:
            return status
        if pid == child:
            # The workload is done; the container ends with it, taking any
            # remaining descendants along.
            return exit_code(wait_status)


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    return run(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
