"""Deterministic, bounded retrieval of hypothesis-specific PoV guidance."""
from __future__ import annotations
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent / "playbooks"
_RULES = (
    ("heap-overflow", ("heap-buffer-overflow", "heap overflow", "oob write", "out-of-bound")),
    ("stack-overflow", ("stack-buffer-overflow", "stack overflow")),
    ("global-overflow", ("global-buffer-overflow", "global overflow")),
    ("use-after-free", ("use-after-free", "uaf")),
    ("double-free", ("double-free",)),
    ("invalid-free", ("invalid-free", "bad-free")),
    ("null-deref", ("null", "nullptr", "null pointer", "segv on unknown", "null deref")),
    ("integer-overflow", ("integer overflow", "undersized alloc", "allocation-copy")),
    ("signed-unsigned", ("signed", "unsigned", "conversion")),
    ("off-by-one", ("off-by-one", "off by one", "fence-post", "fencepost")),
    ("length-mismatch", ("length mismatch", "length-field", "input-length")),
    ("negative-size", ("negative size",)),
    ("memcpy-overlap", ("overlap",)),
    ("type-confusion", ("type confusion", "type-confusion", "tagged union", "variant")),
    ("resource-exhaustion", ("timeout", "redos", "catastrophic backtrack", "infinite loop", "resource exhaust", "denial of service")),
    ("format-string", ("format string", "printf", "format-string")),
    ("assertion-abort", ("abort", "assert", "sigabrt", "reachable assert")),
    ("divide-by-zero", ("divide by zero", "division by zero", "divide-by-zero")),
    ("uninitialized-read", ("uninitialized", "uninit", "msan")),
    ("stateful-lifetime", ("stateful", "second-call", "ownership")),
)

def retrieve(area: dict, *, limit: int = 2) -> list[dict[str, str]]:
    """Return at most two small playbooks, never a global mega-prompt."""
    signals = " ".join(str(value) for value in
        (area.get("kind", ""), *area.get("signals", []), *area.get("functions", []))).lower()
    result = []
    for slug, terms in _RULES:
        if not any(term in signals for term in terms):
            continue
        path = _ROOT / f"{slug}.md"
        if path.is_file() and path.stat().st_size <= 2048:
            result.append({"kind": slug, "text": path.read_text()})
        if len(result) >= max(0, min(limit, 2)):
            break
    return result
