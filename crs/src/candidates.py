"""The single shared evidence writer: only Python appends to this ledger."""
from __future__ import annotations

import json
import threading
from pathlib import Path


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def strict_json(text: str):
    def invalid(value):
        raise ValueError(f"invalid JSON constant: {value}")
    return json.loads(text, object_pairs_hook=_object, parse_constant=invalid)


class EvidenceLedger:
    """Only Python writes this append-only ledger; model reports are untrusted."""
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.RLock()
        self.records: list[dict] = []
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            for line in path.read_text().splitlines():
                try:
                    record = strict_json(line)
                    if isinstance(record, dict):
                        self.records.append(record)
                except ValueError:
                    continue  # interrupted trailing record is not evidence

    def append(self, record: dict) -> None:
        with self.lock:
            self.records.append(dict(record))
            with self.path.open("a") as stream:
                stream.write(json.dumps(record, allow_nan=False, sort_keys=True) + "\n")
                stream.flush()
