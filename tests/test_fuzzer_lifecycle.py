import json
import signal

from crs.tools import fuzzer


def test_pause_and_resume_preserve_background_process_state(tmp_path, monkeypatch):
    monkeypatch.setattr(fuzzer, "FUZZ_RUNDIR", tmp_path)
    monkeypatch.setattr(fuzzer, "_alive", lambda _pid: True)
    signals = []
    monkeypatch.setattr(
        fuzzer.os, "killpg", lambda pid, sig: signals.append((pid, sig))
    )
    fuzzer._pidfile("target").write_text(json.dumps({"pid": 42, "started": 1}))

    assert fuzzer.pause("target")
    assert fuzzer._read_state("target")["paused"] is True
    assert fuzzer.resume("target")
    assert fuzzer._read_state("target")["paused"] is False
    assert signals == [(42, signal.SIGSTOP), (42, signal.SIGCONT)]
