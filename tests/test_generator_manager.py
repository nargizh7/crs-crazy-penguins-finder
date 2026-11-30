import json

from crs.src.generator_manager import GeneratorManager


import pytest


@pytest.fixture(autouse=True)
def resource_only_test_sandbox(monkeypatch):
    monkeypatch.setenv("CRS_GENERATOR_SANDBOX", "resource")
    monkeypatch.setenv("CRS_GENERATOR_BATCH_SECONDS", "0")


class Corpus:
    def __init__(self):
        self.outputs = []
        self.last_flush_error = None
        self.flush_calls = 0

    def import_generator_outputs(self, paths):
        self.outputs.extend(path.read_bytes() for path in paths)
        return len(paths)

    def flush_pending(self):
        self.flush_calls += 1
        return len(self.outputs)


def submit(manager: GeneratorManager, name: str, source: str) -> None:
    script = manager.pending / f"{name}.py"
    partial = script.with_suffix(".py.partial")
    partial.write_text(source)
    partial.replace(script)
    script.with_suffix(".py.done").touch()


def records(manager: GeneratorManager):
    return [json.loads(line) for line in manager.results.read_text().splitlines()]


def test_valid_generator_produces_bounded_corpus_seeds(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_GENERATOR_TEST_BLOBS", "20")
    corpus = Corpus()
    manager = GeneratorManager(tmp_path / "generators", corpus)
    submit(manager, "structured", "def generate(rnd):\n    return b'MAGIC' + rnd.randbytes(4)\n")

    assert manager.tick() == 1
    assert len(corpus.outputs) == 20
    assert all(blob.startswith(b"MAGIC") for blob in corpus.outputs)
    assert len(list(manager.accepted.glob("*.py"))) == 1
    assert not list(manager.pending.iterdir())
    assert records(manager)[0]["status"] == "accepted"
    assert records(manager)[0]["executions"] == 20


def test_disallowed_import_is_rejected_without_reaching_corpus(tmp_path):
    corpus = Corpus()
    manager = GeneratorManager(tmp_path / "generators", corpus)
    submit(manager, "unsafe", "import subprocess\ndef generate(rnd):\n    return b'x'\n")

    assert manager.tick() == 1
    assert corpus.outputs == []
    assert len(list(manager.rejected.glob("*.py"))) == 1
    assert "disallowed import" in records(manager)[0]["error"]


def test_non_bytes_and_oversized_outputs_are_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_GENERATOR_MAX_OUTPUT_BYTES", "8")
    corpus = Corpus()
    manager = GeneratorManager(tmp_path / "generators", corpus)
    submit(manager, "text", "def generate(rnd):\n    return 'not bytes'\n")
    submit(manager, "large", "def generate(rnd):\n    return b'A' * 9\n")

    assert manager.tick() == 2
    assert corpus.outputs == []
    assert len(list(manager.rejected.glob("*.py"))) == 2
    assert {record["status"] for record in records(manager)} == {"rejected"}


def test_generator_output_is_only_a_seed_not_a_pov(tmp_path):
    corpus = Corpus()
    manager = GeneratorManager(tmp_path / "generators", corpus)
    submit(manager, "candidate", "def generate(rnd):\n    return b'A' * 128\n")

    manager.tick()

    assert corpus.outputs == [b"A" * 128] * manager.test_blobs
    assert not (tmp_path / "povs").exists()
    assert not (tmp_path / "candidates").exists()

def test_accepted_generator_keeps_feeding_varied_batches(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_GENERATOR_TEST_BLOBS", "2")
    corpus = Corpus()
    manager = GeneratorManager(tmp_path / "generators", corpus)
    submit(manager, "ongoing", "def generate(rnd):\n    return rnd.randbytes(8)\n")

    manager.tick()
    first_batch = list(corpus.outputs)
    manager.tick()

    assert len(first_batch) == 2
    assert len(corpus.outputs) == 4
    assert corpus.outputs[2:] != first_batch
    assert records(manager)[-1]["status"] == "active"
    assert records(manager)[-1]["executions"] == 4


def test_generator_retires_at_configured_execution_cap(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_GENERATOR_TEST_BLOBS", "20")
    monkeypatch.setenv("CRS_GENERATOR_MAX_EXEC", "20")
    corpus = Corpus()
    manager = GeneratorManager(tmp_path / "generators", corpus)
    submit(manager, "bounded", "def generate(rnd):\n    return rnd.randbytes(8)\n")

    manager.tick()
    manager.tick()

    assert not list(manager.accepted.glob("*.py"))
    assert len(list(manager.rejected.glob("*-retired.py"))) == 1
    assert records(manager)[-1]["status"] == "retired"

def test_harness_merge_failure_routes_bytes_to_replay_candidates(tmp_path):
    class FailingCorpus(Corpus):
        def flush_pending(self):
            self.last_flush_error = "harness crashed during merge"
            return 0

    corpus = FailingCorpus()
    candidates = tmp_path / "candidates"
    manager = GeneratorManager(tmp_path / "generators", corpus, candidates)
    submit(manager, "crashing", "def generate(rnd):\n    return b'candidate' + rnd.randbytes(2)\n")

    assert manager.tick() == 1

    assert not list(manager.accepted.glob("*.py"))
    assert len(list(manager.rejected.glob("*.py"))) == 1
    assert len(list(candidates.glob("generator-*"))) == manager.test_blobs
    assert records(manager)[-1]["status"] == "rejected"
    assert "harness coverage merge failed" in records(manager)[-1]["error"]

def test_compact_feedback_exposes_prior_generator_failure(tmp_path):
    corpus = Corpus()
    manager = GeneratorManager(tmp_path / "generators", corpus)
    submit(manager, "broken", "def generate(rnd):\n    return 'text-not-bytes'\n")
    manager.tick()

    feedback = manager.feedback()

    assert feedback[-1]["status"] == "rejected"
    assert "must be bytes" in feedback[-1]["error"]
    assert len(feedback[-1]["error"]) <= 500


def test_accepted_generators_rerun_on_a_cadence_not_every_tick(tmp_path, monkeypatch):
    monkeypatch.setenv("CRS_GENERATOR_TEST_BLOBS", "2")
    monkeypatch.setenv("CRS_GENERATOR_BATCH_SECONDS", "3600")
    corpus = Corpus()
    manager = GeneratorManager(tmp_path / "generators", corpus)
    submit(manager, "paced", "def generate(rnd):\n    return rnd.randbytes(8)\n")

    manager.tick()  # validation batch, then the first cadence batch
    after_first = len(corpus.outputs)
    manager.tick()  # inside the cadence window: no re-run, no merge

    assert len(corpus.outputs) == after_first
