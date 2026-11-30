import json

import pytest

from crs.src.encoder_manager import EncoderManager


@pytest.fixture(autouse=True)
def resource_only_test_sandbox(monkeypatch):
    monkeypatch.setenv("CRS_GENERATOR_SANDBOX", "resource")


class Corpus:
    def __init__(self, fail=False):
        self.outputs = []
        self.last_flush_error = None
        self.fail = fail

    def import_generator_outputs(self, paths):
        self.outputs.extend(path.read_bytes() for path in paths)
        return len(paths)

    def flush_pending(self):
        if self.fail:
            self.last_flush_error = "coverage merge failed"
            return 0
        self.last_flush_error = None
        return len(self.outputs)


def submit(manager, source, metadata):
    script = manager.pending / "task.py"
    script.write_text(source)
    script.with_suffix(".json").write_text(json.dumps(metadata))
    script.with_suffix(".py.done").touch()


def records(manager):
    return [json.loads(line) for line in manager.results.read_text().splitlines()]


def test_encoder_is_sandboxed_tested_and_reused_once(tmp_path):
    corpus = Corpus()
    manager = EncoderManager(tmp_path / "encoders", "parse", corpus)
    assert manager.needs_work()
    submit(
        manager,
        "import struct\ndef encode(fields):\n    return b'M' + struct.pack('>H', fields['length'])\n",
        {
            "examples": [{"length": 0}, {"length": 65535}],
            "format_features": ["magic", "big-endian length"],
            "evidence": ["src/parser.c:42"],
        },
    )

    assert not manager.needs_work()
    assert manager.tick() == 1

    assert not manager.needs_work()
    assert manager.script_path.exists()
    assert (manager.accepted / "parse.json").exists()
    assert corpus.outputs == [b"M\x00\x00", b"M\xff\xff"]
    assert records(manager)[0]["status"] == "accepted"
    assert records(manager)[0]["examples"] == 2


def test_encoder_rejects_unsafe_import(tmp_path):
    corpus = Corpus()
    manager = EncoderManager(tmp_path / "encoders", "parse", corpus)
    submit(
        manager,
        "import os\ndef encode(fields):\n    return b'x'\n",
        {"examples": [{}]},
    )

    assert manager.tick() == 1

    assert not manager.script_path.exists()
    assert list(manager.rejected.glob("*.py"))
    assert "disallowed import" in records(manager)[0]["error"]


def test_encoder_requires_successful_harness_merge(tmp_path):
    corpus = Corpus(fail=True)
    manager = EncoderManager(tmp_path / "encoders", "parse", corpus)
    submit(manager, "def encode(fields):\n    return b'valid'\n", {"examples": [{}]})

    assert manager.tick() == 1

    assert not manager.script_path.exists()
    assert records(manager)[0]["status"] == "rejected"
    assert "harness coverage merge failed" in records(manager)[0]["error"]
