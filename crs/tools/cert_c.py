"""Hardcoded SEI CERT C rule checks via regex pattern scanning.

Maps the 18 CERT C rules most relevant to CRSBench's top CWEs (CWE-122,
CWE-787, CWE-125, CWE-121, CWE-476, CWE-416) to deterministic grep patterns.
No LLM budget required.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


@dataclass(frozen=True)
class CertCFinding:
    rule: str
    cwe: str
    file: str
    line: int
    snippet: str
    confidence: str  # "high" | "medium" | "low"
    message: str


@dataclass(frozen=True)
class CertCRule:
    rule_id: str
    title: str
    cwes: tuple[str, ...]
    pattern: re.Pattern[str]
    message: str
    confidence: str = "medium"
    exclude: re.Pattern[str] | None = None


RULES: tuple[CertCRule, ...] = (
    # --- Array / buffer rules (heap & stack overflow) ---
    CertCRule(
        rule_id="ARR38-C",
        title="Guarantee that library functions do not form invalid pointers",
        cwes=("CWE-119", "CWE-122", "CWE-787"),
        pattern=re.compile(
            r"\b(?:memcpy|memmove|memset|memcmp|strncpy|strncat)\s*\("
        ),
        message="Unbounded memory operation — verify size argument is within allocation",
    ),
    CertCRule(
        rule_id="ARR30-C",
        title="Do not form or use out-of-bounds pointers or array subscripts",
        cwes=("CWE-119", "CWE-125", "CWE-787"),
        pattern=re.compile(
            r"\[[^]]*(?:[-+]|\bsizeof\b)[^]]*\]"
        ),
        message="Array subscript with arithmetic — verify index is in bounds",
        confidence="low",
    ),

    # --- String handling ---
    CertCRule(
        rule_id="STR31-C",
        title="Guarantee that storage for strings has sufficient space for data and null",
        cwes=("CWE-120", "CWE-122", "CWE-787"),
        pattern=re.compile(
            r"\b(?:strcpy|strcat|sprintf|gets)\s*\("
        ),
        message="Unbounded string copy — use bounded alternative or verify destination size",
        confidence="high",
    ),
    CertCRule(
        rule_id="STR32-C",
        title="Do not pass a non-null-terminated char sequence to a library function that expects a string",
        cwes=("CWE-170", "CWE-787"),
        pattern=re.compile(
            r"\bstrncpy\s*\([^;]*\)\s*;(?!\s*\w+\s*\[[^]]*\]\s*=\s*['\"]\\0['\"])"
        ),
        message="strncpy without explicit null termination of destination",
    ),

    # --- Memory management ---
    CertCRule(
        rule_id="MEM35-C",
        title="Allocate sufficient memory for an object",
        cwes=("CWE-122", "CWE-787", "CWE-131"),
        pattern=re.compile(
            r"\b(?:malloc|calloc|realloc)\s*\(\s*(?:sizeof\s*\([^)]+\)\s*[-+]|[a-zA-Z_]\w*\s*[-+*])"
        ),
        message="Allocation size involves arithmetic — verify no integer overflow or under-allocation",
    ),
    CertCRule(
        rule_id="MEM30-C",
        title="Do not access freed memory",
        cwes=("CWE-416",),
        pattern=re.compile(
            r"\bfree\s*\(\s*([a-zA-Z_]\w*)\s*\)"
        ),
        message="free() call — verify pointer is not used after this point (use-after-free risk)",
    ),
    CertCRule(
        rule_id="MEM34-C",
        title="Only free memory allocated dynamically",
        cwes=("CWE-590", "CWE-761"),
        pattern=re.compile(
            r"\bfree\s*\(\s*&"
        ),
        message="free() on address-of — may be freeing non-heap memory",
        confidence="high",
    ),
    CertCRule(
        rule_id="MEM33-C",
        title="Allocate and copy structures containing flexible array members dynamically",
        cwes=("CWE-122", "CWE-787"),
        pattern=re.compile(
            r"sizeof\s*\(\s*\*?\s*[a-zA-Z_]\w*\s*\)\s*\+\s*[a-zA-Z_]\w*"
        ),
        message="sizeof + variable pattern — may be flexible array member; verify allocation size",
        confidence="low",
    ),

    # --- Integer overflow / conversion ---
    CertCRule(
        rule_id="INT30-C",
        title="Ensure that unsigned integer operations do not wrap",
        cwes=("CWE-190", "CWE-191"),
        pattern=re.compile(
            r"\b(?:unsigned|size_t|uint(?:8|16|32|64)_t)\s+\w+\s*=[^;]*[-+*]"
        ),
        message="Unsigned integer arithmetic — verify no wraparound",
    ),
    CertCRule(
        rule_id="INT32-C",
        title="Ensure that operations on signed integers do not result in overflow",
        cwes=("CWE-190",),
        pattern=re.compile(
            r"\b(?:int|int(?:8|16|32|64)_t|ssize_t|long)\s+\w+\s*=[^;]*(?:<<|>>|\*\s*[a-zA-Z_])"
        ),
        message="Signed integer shift/multiply — verify no overflow",
    ),
    CertCRule(
        rule_id="INT31-C",
        title="Ensure that integer conversions do not result in lost or misinterpreted data",
        cwes=("CWE-192", "CWE-194", "CWE-195", "CWE-681"),
        pattern=re.compile(
            r"\(\s*(?:int|short|char|int8_t|int16_t|int32_t)\s*\)\s*(?:[a-zA-Z_]\w*)"
        ),
        message="Narrowing integer cast — verify value fits in target type",
    ),

    # --- Null pointer ---
    CertCRule(
        rule_id="EXP34-C",
        title="Do not dereference null pointers",
        cwes=("CWE-476",),
        pattern=re.compile(
            r"\b(?:malloc|calloc|realloc|strdup|fopen|getenv)\s*\([^)]*\)\s*;"
        ),
        message="Return value not checked for NULL before dereference",
        exclude=re.compile(r"if\s*\(|!=\s*NULL|==\s*NULL|\?\s*:"),
    ),

    # --- File / input ---
    CertCRule(
        rule_id="FIO37-C",
        title="Do not assume that fgets() or fgetws() returns a nonempty string",
        cwes=("CWE-241",),
        pattern=re.compile(r"\bfgets\s*\("),
        message="fgets() return — verify non-empty before use",
        confidence="low",
    ),

    # --- Environment / format string ---
    CertCRule(
        rule_id="ENV33-C",
        title="Do not call system()",
        cwes=("CWE-78",),
        pattern=re.compile(r"\bsystem\s*\("),
        message="system() call — potential command injection",
        confidence="high",
    ),
    CertCRule(
        rule_id="FIO30-C",
        title="Exclude user input from format strings",
        cwes=("CWE-134",),
        pattern=re.compile(
            r"\b(?:printf|fprintf|sprintf|snprintf|syslog)\s*\(\s*[a-zA-Z_]\w*\s*\)"
        ),
        message="Format function with variable as format string — format string vulnerability risk",
        confidence="high",
    ),

    # --- Signal / concurrency ---
    CertCRule(
        rule_id="SIG30-C",
        title="Call only asynchronous-safe functions within signal handlers",
        cwes=("CWE-479",),
        pattern=re.compile(r"\bsignal\s*\(\s*SIG"),
        message="Signal handler registered — verify only async-safe functions are called within it",
        confidence="low",
    ),

    # --- Preprocessor ---
    CertCRule(
        rule_id="PRE31-C",
        title="Avoid side effects in arguments to unsafe macros",
        cwes=("CWE-733",),
        pattern=re.compile(
            r"(?:MIN|MAX|ABS|CLAMP|SWAP|ARRAY_SIZE)\s*\([^)]*\+\+[^)]*\)"
        ),
        message="Macro argument with side effect (++) — may be evaluated multiple times",
        confidence="high",
    ),
)


def scan_file(path: Path, relative_to: Path | None = None) -> list[CertCFinding]:
    """Scan a single C/C++ source file for CERT C rule violations."""
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return []
    lines = text.splitlines()
    rel = str(path.relative_to(relative_to)) if relative_to else str(path)
    findings: list[CertCFinding] = []
    for number, line_text in enumerate(lines, 1):
        stripped = line_text.strip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        for rule in RULES:
            if not rule.pattern.search(line_text):
                continue
            if rule.exclude and rule.exclude.search(line_text):
                continue
            findings.append(CertCFinding(
                rule=rule.rule_id,
                cwe=rule.cwes[0],
                file=rel,
                line=number,
                snippet=stripped[:120],
                confidence=rule.confidence,
                message=rule.message,
            ))
    return findings


_TOOLCHAIN_DIRS = {"aflplusplus", "afl", "afl++", "compiler-rt"}


def scan_directory(
    source_dir: Path,
    *,
    extensions: Sequence[str] = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"),
    max_file_bytes: int = 262144,
    max_findings: int = 500,
    exclude_dirs: set[str] | None = None,
) -> list[CertCFinding]:
    """Scan all C/C++ files under source_dir for CERT C rule violations."""
    skip = _TOOLCHAIN_DIRS | (exclude_dirs or set())
    findings: list[CertCFinding] = []
    for path in sorted(source_dir.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if any(part in skip for part in path.relative_to(source_dir).parts):
            continue
        if path.suffix.lower() not in extensions:
            continue
        try:
            if path.stat().st_size > max_file_bytes:
                continue
        except OSError:
            continue
        findings.extend(scan_file(path, relative_to=source_dir))
        if len(findings) >= max_findings:
            return findings[:max_findings]
    return findings


def summarize(findings: list[CertCFinding]) -> dict[str, int]:
    """Return rule-id -> count mapping for a list of findings."""
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.rule] = counts.get(finding.rule, 0) + 1
    return counts


def high_confidence_findings(findings: list[CertCFinding]) -> list[CertCFinding]:
    """Filter to only high-confidence findings (most actionable for LLM workers)."""
    return [f for f in findings if f.confidence == "high"]
