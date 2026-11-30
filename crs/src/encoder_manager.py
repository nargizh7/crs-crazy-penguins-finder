"""Validate one reusable per-harness structured-input encoder."""
from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from crs.src.generator_manager import (
    GeneratorManager,
    GeneratorValidationError,
    _ALLOWED_IMPORTS,
    _BLOCKED_CALLS,
)
from crs.src.limits import env_int
from crs.src.schemas import validate_record


def validate_encoder_source(path: Path) -> None:
    """Static contract check shared by the encoder lane and `crs-gen --encoder`."""
    try:
        tree = ast.parse(path.read_text())
    except SyntaxError as exc:
        raise GeneratorValidationError(f"syntax error: {exc}") from exc
    if not any(isinstance(node, ast.FunctionDef) and node.name == "encode" for node in tree.body):
        raise GeneratorValidationError("encoder needs encode(fields)->bytes")
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = (
                [alias.name.split(".")[0] for alias in node.names]
                if isinstance(node, ast.Import)
                else [(node.module or "").split(".")[0]]
            )
            if any(name not in _ALLOWED_IMPORTS for name in names):
                raise GeneratorValidationError(f"disallowed import: {names}")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in _BLOCKED_CALLS:
                raise GeneratorValidationError(f"disallowed call: {node.func.id}")


class EncoderManager:
    def __init__(self, root: Path, harness: str, corpus_manager):
        self.root = root
        self.harness = harness
        self.corpus = corpus_manager
        self.pending = root / "pending"
        self.accepted = root / "accepted"
        self.rejected = root / "rejected"
        self.results = root / "encoder-results.jsonl"
        for path in (self.pending, self.accepted, self.rejected):
            path.mkdir(parents=True, exist_ok=True)
        self.max_bytes = env_int("CRS_ENCODER_MAX_OUTPUT_BYTES", 1048576, 1, 16777216)
        self.sandbox = os.environ.get("CRS_GENERATOR_SANDBOX", "bwrap")
        if self.sandbox not in {"bwrap", "resource"}:
            raise ValueError("CRS_GENERATOR_SANDBOX must be bwrap or resource")

    @property
    def script_path(self):
        return self.accepted / f"{self.harness}.py"

    def needs_work(self):
        return not self.script_path.exists() and not any(self.pending.glob("*.py.done"))

    def _validate_source(self, path: Path):
        validate_encoder_source(path)

    def _execute(self, script: Path, metadata: Path, out: Path):
        runner = """import importlib.util,json,pathlib,sys
sys.dont_write_bytecode=True
p=pathlib.Path(sys.argv[1]);meta=json.loads(pathlib.Path(sys.argv[2]).read_text());out=pathlib.Path(sys.argv[3]);maximum=int(sys.argv[4])
spec=importlib.util.spec_from_file_location("input_encoder",p);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
for index,fields in enumerate(meta["examples"]):
 data=module.encode(fields)
 if not isinstance(data,(bytes,bytearray)):raise TypeError("encode(fields) must return bytes")
 data=bytes(data)
 if len(data)>maximum:raise ValueError("encoder output too large")
 (out/f"encoded-{index:04d}").write_bytes(data)
"""
        out.mkdir(parents=True, exist_ok=True)
        argv = [sys.executable, "-I", "-c", runner, str(script), str(metadata), str(out), str(self.max_bytes)]
        if self.sandbox == "bwrap":
            binary = shutil.which("bwrap")
            if not binary:
                raise GeneratorValidationError("bubblewrap is required for encoder execution")
            argv = [
                binary, "--die-with-parent", "--new-session", "--unshare-all",
                "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib",
                "--ro-bind", str(script), "/encoder.py",
                "--ro-bind", str(metadata), "/encoder.json",
                "--bind", str(out), "/out", "--chdir", "/tmp",
                "/usr/bin/python3", "-I", "-c", runner,
                "/encoder.py", "/encoder.json", "/out", str(self.max_bytes),
            ]
            if Path("/lib64").exists():
                insert = argv.index("--ro-bind", argv.index("/lib") + 1)
                argv[insert:insert] = ["--ro-bind", "/lib64", "/lib64"]
        result = subprocess.run(
            argv, capture_output=True, text=True, timeout=15,
            preexec_fn=GeneratorManager._limits,
        )
        if result.returncode:
            raise GeneratorValidationError((result.stderr or result.stdout)[-1000:])
        return sorted(path for path in out.iterdir() if path.is_file())

    def _record(self, data):
        record = validate_record("EncoderRecord", data)
        with self.results.open("a") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")

    def tick(self):
        processed = 0
        for marker in sorted(self.pending.glob("*.py.done")):
            script = marker.with_suffix("")
            metadata = script.with_suffix(".json")
            digest = hashlib.sha256(
                script.read_bytes() + (metadata.read_bytes() if metadata.exists() else b"")
            ).hexdigest()[:16] if script.exists() else marker.stem
            coverage_delta = 0
            outputs_count = 0
            try:
                self._validate_source(script)
                info = json.loads(metadata.read_text())
                examples = info.get("examples")
                if not isinstance(examples, list) or not examples or len(examples) > 20:
                    raise GeneratorValidationError("encoder metadata needs 1..20 examples")
                if any(not isinstance(item, dict) for item in examples):
                    raise GeneratorValidationError("every encoder example must be an object")
                with tempfile.TemporaryDirectory(dir=self.root) as temporary:
                    outputs = self._execute(script, metadata, Path(temporary))
                    outputs_count = self.corpus.import_generator_outputs(outputs)
                    coverage_delta = self.corpus.flush_pending()
                    if getattr(self.corpus, "last_flush_error", None):
                        raise GeneratorValidationError(
                            f"harness coverage merge failed: {self.corpus.last_flush_error}"
                        )
                os.replace(script, self.script_path)
                os.replace(metadata, self.accepted / f"{self.harness}.json")
                status = "accepted"
                error = None
                result_path = self.script_path
            except (OSError, ValueError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
                result_path = self.rejected / f"{digest}.py"
                if script.exists():
                    os.replace(script, result_path)
                if metadata.exists():
                    os.replace(metadata, self.rejected / f"{digest}.json")
                status = "rejected"
                error = str(exc)
            marker.unlink(missing_ok=True)
            self._record({
                "id": digest,
                "harness": self.harness,
                "status": status,
                "path": str(result_path),
                "examples": outputs_count,
                "coverage_delta": coverage_delta,
                "error": error,
                "timestamp": time.time(),
            })
            processed += 1
        return processed
