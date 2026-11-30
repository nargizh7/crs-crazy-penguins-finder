import hashlib
import json
from pathlib import Path

from crs.src.corpus_manager import CorpusManager


def test_offline_corpus_requires_license_harness_hash_and_small_file(tmp_path: Path):
    root = tmp_path / "catalogue"
    root.mkdir()
    good = root / "good.bin"
    good.write_bytes(b"JPEG seed")
    bad = root / "bad.bin"
    bad.write_bytes(b"bad seed")
    (root / "catalog.json").write_text(json.dumps([
        {"path": "good.bin", "harness": "jpeg_fuzzer", "format": "jpeg",
         "license": "MIT", "sha256": hashlib.sha256(good.read_bytes()).hexdigest(),
         "source":"fixture","size":9,"coverage_achieved":"per-run","minimized":True,"last_benchmark_helped":"fixture"},
        {"path": "bad.bin", "harness": "jpeg_fuzzer", "format": "jpeg",
         "license": "unknown", "sha256": hashlib.sha256(bad.read_bytes()).hexdigest(),
         "source":"fixture","size":8,"coverage_achieved":"per-run","minimized":True,"last_benchmark_helped":"fixture"},
    ]))
    manager = CorpusManager("jpeg_fuzzer", tmp_path / "state")
    assert manager.import_offline_corpus(root, format_hint="jpeg") == 1
    assert len(list(manager.pending.iterdir())) == 1
    assert manager.import_offline_corpus(root, format_hint="png") == 0


def test_offline_corpus_rejects_symlink_escape(tmp_path: Path):
    root = tmp_path / "catalogue"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.write_bytes(b"outside")
    (root / "linked").symlink_to(outside)
    (root / "catalog.json").write_text(json.dumps([
        {"path": "linked", "harness": "*", "format": "*",
         "license": "MIT", "sha256": hashlib.sha256(outside.read_bytes()).hexdigest()}
    ]))
    assert CorpusManager("h", tmp_path / "state").import_offline_corpus(root) == 0


def test_wildcard_format_seeds_import_without_a_format_hint(tmp_path: Path):
    """Seeds with format='*' must be imported even when no format hint is inferred."""
    root = tmp_path / "catalogue"
    root.mkdir()
    seed = root / "universal.bin"
    seed.write_bytes(b"pcre2 lookbehind")
    (root / "catalog.json").write_text(json.dumps([
        {"path": "universal.bin", "harness": "*", "format": "*",
         "license": "CC0-1.0", "sha256": hashlib.sha256(seed.read_bytes()).hexdigest(),
         "source": "fixture", "size": 16, "coverage_achieved": "per-run",
         "minimized": False, "last_benchmark_helped": "fixture"},
    ]))
    manager = CorpusManager("pcre2_fuzzer", tmp_path / "state")
    assert manager.import_offline_corpus(root) == 1
