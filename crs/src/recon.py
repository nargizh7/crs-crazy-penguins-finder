"""Bounded, reproducible boot reconnaissance for the supervised Finder.

Source scanning is always available. A fixed CodeQL call-site query enriches it when
an already-built local database exists; query failure never stops discovery.

Enhanced with:
- Format detection (text vs binary vs mixed) from seed corpus inspection
- CERT C static rule checks (hardcoded patterns, no LLM cost)
- CodeQL security-extended suite results (SARIF parsing)
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import os
import re
import shutil
import subprocess
from dataclasses import asdict
from pathlib import Path

import threading

from crs.src.area_planner import _bounded_source_paths
from crs.src.schemas import atomic_write_json, load_json, validate_record
from crs.tools.cert_c import scan_directory as cert_c_scan, high_confidence_findings, summarize as cert_c_summarize
from crs.tools.common import CODEQL_DB_LOCAL, CODEQL_DB_REMOTE, libcrs_download

logger = logging.getLogger("crs.recon")
CALLS = {
    "input-length": re.compile(r"\b(?:read|recv|fread|getline|strlen)\s*\("),
    "allocation-copy": re.compile(r"\b(?:malloc|calloc|realloc|memcpy|memmove|strcpy|strncpy)\s*\("),
    # A call, not the word: V6's top SQLite target was "free" in the licence
    # comment at sqlite3.c:46.
    "ownership": re.compile(r"\bfree\s*\(|\bdelete\s*(?:\[\s*\])?\s*[A-Za-z_(]"),
    "parser-dispatch": re.compile(r"\b(?:parse|decode|dispatch|handle|process)\w*\s*\("),
    "signed-conversion": re.compile(r"\b(?:unsigned|size_t|ssize_t|int(?:8|16|32|64)_t)\b.*(?:=|\()"),
}
# What an `undefined` trial can actually observe. oss-fuzz's UBSan build reports
# signed overflow, bad shifts, fixed-array bounds, divide-by-zero and null
# derefs; a heap over-read never surfaces. pcre2 `cpv_2` is a product of two
# repeat counts checked against INT_MAX with the wrong operand — arithmetic on
# length-like values is the sink class for that sanitizer.
INTEGER_ARITHMETIC = re.compile(
    r"\b(?:INT_MAX|INT_MIN|UINT_MAX|SIZE_MAX|LONG_MAX)\b"
    r"|<<\s*[A-Za-z_(]"
    r"|\b\w*(?:len|length|size|count|max|min|limit|repeat|width|height|stride|depth)\w*\s*[*+]\s*[A-Za-z_(\d]",
    re.I,
)


def calls_for(sanitizer: str | None) -> dict[str, re.Pattern]:
    """Recon call-site classes for the trial sanitizer."""
    if (sanitizer or os.getenv("SANITIZER", "address")) == "undefined":
        return {**CALLS, "integer-arithmetic": INTEGER_ARITHMETIC}
    return CALLS
QUERY = '''import cpp
from FunctionCall call
where call.getTarget().getName() in ["read", "recv", "fread", "getline",
  "malloc", "calloc", "realloc", "memcpy", "memmove", "strcpy", "strncpy", "free"]
select call, call.getTarget().getName()
'''
MAX_FINDINGS = 120


def _finding(kind: str, file: str, line: int, symbol: str, source: str,
             operation: str = "", reason: str = "") -> dict:
    key = f"{kind}:{file}:{line}:{symbol}:{source}"
    return validate_record("ReconFinding", {
        "id": hashlib.sha256(key.encode()).hexdigest()[:16],
        "kind": kind, "file": file, "line": line,
        "symbol": symbol, "source": source, "operation": operation,
        "reason": reason or f"{kind} operation selected by deterministic reconnaissance",
    })


_FUNCTION_DEFINITION = re.compile(
    r"^\s*(?:[A-Za-z_][A-Za-z_0-9\s*]*\s+)?([A-Za-z_][A-Za-z_0-9]*)\s*\([^;]*\)\s*\{"
)


_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]*(?:::[A-Za-z_~][A-Za-z_0-9]*)*")


def is_identifier(name: str) -> bool:
    return bool(name) and bool(_IDENTIFIER.fullmatch(name))


def mask_comments_and_strings(text: str) -> str:
    """Blank C/C++ comments and string/char literals, keeping line structure.

    Sink patterns then only match code. Newlines survive so line numbers and
    the original text stay aligned.
    """
    out = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            end = text.find("\n", i)
            end = n if end < 0 else end
            out.append(" " * (end - i))
            i = end
        elif ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append("".join("\n" if c == "\n" else " " for c in text[i:end]))
            i = end
        elif ch in "\"'":
            j = i + 1
            while j < n and text[j] != ch and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
            out.append(ch + " " * max(0, j - i - 2) + (text[j - 1] if j - 1 > i else ""))
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _enclosing_function(lines: list[str], index: int) -> str:
    """Best-effort enclosing C/C++ function, used only as scheduling provenance."""
    for candidate in reversed(lines[max(0, index - 120):index + 1]):
        match = _FUNCTION_DEFINITION.match(candidate)
        if match and match.group(1) not in {"if", "for", "while", "switch"}:
            return match.group(1)
    return ""


FORMAT_TEXT = "text"
FORMAT_BINARY = "binary"
FORMAT_MIXED = "mixed"
FORMAT_UNKNOWN = "unknown"

# Byte value thresholds for text/binary classification
_TEXT_PRINTABLE = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}  # printable ASCII + tab/LF/CR


def _classify_bytes(data: bytes) -> str:
    """Classify a byte sequence as text, binary, or mixed."""
    if not data:
        return FORMAT_UNKNOWN
    printable = sum(1 for b in data if b in _TEXT_PRINTABLE)
    ratio = printable / len(data)
    if ratio >= 0.95:
        return FORMAT_TEXT
    if ratio <= 0.30:
        return FORMAT_BINARY
    return FORMAT_MIXED


# Change 18: grammar subtype detection patterns
_GRAMMAR_PATTERNS = {
    "regex": (re.compile(r"regex|pcre|regexp"), re.compile(r"[(\[{\\|?*+.^$]")),
    "sql": (re.compile(r"sql|sqlite|postgres|mysql|query"), re.compile(r"(?i)\b(?:SELECT|INSERT|CREATE|ALTER)\b")),
    "json": (re.compile(r"json|jackson|cjson"), re.compile(r'^\s*[\[{]')),
    "xml": (re.compile(r"xml|svg|html|xslt"), re.compile(r"^\s*<")),
    "http": (re.compile(r"http|nginx|curl|mongoose|request"), re.compile(r"(?i)^(?:GET|POST|PUT|HEAD|HTTP)")),
    "csv": (re.compile(r"csv|tsv|delimited"), re.compile(r"^[^,\n]+(?:,[^,\n]+)+")),
    "config": (re.compile(r"config|ini|toml|yaml|conf"), re.compile(r"^\[.*\]|^\w+=\w+")),
}


_VULN_WEIGHT: dict[str, tuple[re.Pattern, float]] = {
    "unbounded_copy": (re.compile(r"\b(?:strcpy|strcat|sprintf|gets)\s*\("), 3.0),
    "bounded_copy": (re.compile(r"\b(?:memcpy|memmove|strncpy|snprintf)\s*\("), 1.5),
    "heap_ops": (re.compile(r"\b(?:malloc|calloc|realloc)\s*\("), 1.0),
    "free_ops": (re.compile(r"\bfree\s*\("), 1.5),
    "stack_buffer": (re.compile(r"\bchar\s+\w+\s*\[\s*\d+\s*\]"), 2.0),
    "integer_cast": (re.compile(r"\(\s*(?:int|short|char|unsigned)\s*\)"), 0.5),
}


def _vuln_score(content: str, sanitizer: str | None = None) -> float:
    """Density of dangerous C API patterns, each pattern capped at 10 hits.

    Under `undefined` the arithmetic sink class is weighted like an unbounded
    copy under ASan: it is the only class that trial can observe.
    """
    score = 0.0
    for _name, (pattern, weight) in _VULN_WEIGHT.items():
        score += min(len(pattern.findall(content)), 10) * weight
    if (sanitizer or os.getenv("SANITIZER", "address")) == "undefined":
        score += min(len(INTEGER_ARITHMETIC.findall(content)), 10) * 3.0
    return round(score, 1)


class ReconManager:
    def __init__(self, source_dir: Path, state_root: Path, build_id: str,
                 codeql_db: Path = CODEQL_DB_LOCAL, harness: str = "",
                 project_dir: Path | None = None):
        self.source_dir = source_dir.resolve()
        # Scans walk only the project checkout; paths stay relative to source_dir.
        self.project_dir = Path(project_dir).resolve() if project_dir else self.source_dir
        self.state_root = state_root
        self.build_id = build_id or "unknown"
        self.codeql_db = codeql_db
        self.harness = harness
        self.sanitizer = os.getenv("SANITIZER", "address")
        self.cache = state_root / "recon.json"
        # Amalgamations (sqlite3.c is 9 MB) and large shells hold the bugs; they
        # were skipped outright at the old 256 KiB cap.
        self.max_file_bytes = int(os.getenv("CRS_RECON_MAX_FILE_BYTES", str(16 * 1024 * 1024)))
        self.max_findings_per_file = int(os.getenv("CRS_RECON_MAX_FINDINGS_PER_FILE", "6"))
        self.cache_hits = 0
        self.cache_misses = 0
        self.format_type: str = FORMAT_UNKNOWN
        # Change 18: grammar subtype for format-specific scheduling/generation
        self.format_grammar: str = ""
        self.cert_c_findings: list[dict] = []
        self.cert_c_summary: dict[str, int] = {}
        self.codeql_security_findings: list[dict] = []
        # Background CodeQL (DB download + security suite) hand-off to the controller.
        self.codeql_thread: threading.Thread | None = None
        self.codeql_pending: list[dict] = []
        self.codeql_done = False
        # Change 12: compiler warning findings
        self.compiler_warning_findings: list[dict] = []

    def _project_paths(self):
        return _bounded_source_paths(self.source_dir, roots=[self.project_dir])

    def _read_source(self, path: Path) -> str | None:
        if path.is_symlink():
            return None
        try:
            if path.stat().st_size > self.max_file_bytes:
                return None
            return path.read_text(errors="replace")
        except OSError:
            return None

    def _scan_source(self) -> list[dict]:
        """Risky call sites, a bounded number per file, from the most dangerous files first.

        A global first-come cap let the alphabetically-first engine sources take
        every slot; ranking files by sink density keeps the budget on the target.
        """
        per_file: list[tuple[float, list[dict]]] = []
        calls = calls_for(self.sanitizer)
        for path in self._project_paths():
            text = self._read_source(path)
            if text is None:
                continue
            lines = text.splitlines()
            code = mask_comments_and_strings(text).splitlines()
            relative = str(path.relative_to(self.source_dir))
            hits: list[tuple[int, str, str]] = []
            for number, line in enumerate(code, 1):
                if line.lstrip().startswith("#"):
                    continue  # preprocessor: includes, guards, macro plumbing
                for kind, pattern in calls.items():
                    match = pattern.search(line)
                    if match:
                        hits.append((number, kind, match.group(0).strip()))
            found = self._spread(hits, lines, relative)
            if found:
                per_file.append((_vuln_score(text, self.sanitizer), found))
        per_file.sort(key=lambda item: -item[0])
        findings: list[dict] = []
        for _score, found in per_file:
            findings.extend(found)
            if len(findings) >= MAX_FINDINGS:
                break
        return findings[:MAX_FINDINGS]

    def _spread(self, hits, lines, relative) -> list[dict]:
        """Pick findings across the whole file, one per enclosing function first.

        Taking the first N hits pinned every target of a large file to its top
        (licence text and headers in an amalgamation).
        """
        limit = self.max_findings_per_file
        if not hits or limit <= 0:
            return []
        sample_size = min(len(hits), limit * 8)
        step = len(hits) / sample_size
        sample = [hits[int(index * step)] for index in range(sample_size)]
        distinct: list[dict] = []
        seen: set[str] = set()
        spare: list[dict] = []
        for number, kind, operation in sample:
            function = _enclosing_function(lines, number - 1)
            symbol = function if is_identifier(function) else ""
            finding = _finding(kind, relative, number, symbol, "source", operation=operation,
                               reason=f"source scan observed {operation} at {relative}:{number}")
            if symbol and symbol not in seen:
                seen.add(symbol)
                distinct.append(finding)
            else:
                spare.append(finding)
        # Evenly spaced over the file's distinct functions, then fill from the rest.
        if len(distinct) > limit:
            stride = len(distinct) / limit
            chosen = [distinct[int(index * stride)] for index in range(limit)]
        else:
            chosen = distinct + spare[:limit - len(distinct)]
        return sorted(chosen, key=lambda item: item["line"])

    def _scan_codeql(self) -> list[dict]:
        if not (self.codeql_db / "codeql-database.yml").is_file():
            return []
        binary = shutil.which("codeql") or "/opt/codeql/codeql"
        if not Path(binary).is_file():
            return []
        query_dir = self.state_root / "fixed-query"
        query_dir.mkdir(parents=True, exist_ok=True)
        (query_dir / "qlpack.yml").write_text(
            'name: crs/fixed-recon\nversion: 0.0.1\ndependencies:\n  codeql/cpp-all: "*"\n'
        )
        query = query_dir / "calls.ql"
        query.write_text(QUERY)
        bqrs = query_dir / "calls.bqrs"
        try:
            subprocess.run([binary, "query", "run", f"--database={self.codeql_db}",
                            "--threads=2", f"--output={bqrs}", "--", str(query)],
                           check=True, capture_output=True, text=True, timeout=90)
            decoded = subprocess.run([binary, "bqrs", "decode", "--format=csv",
                                      "--entities=string,url", str(bqrs)],
                                     check=True, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("fixed CodeQL recon unavailable: %s", exc)
            return []
        findings = []
        for row in csv.reader(io.StringIO(decoded.stdout)):
            if len(row) < 2:
                continue
            location = next((value for value in row if "/src/" in value), "")
            match = re.search(r"/src/(.+?):(\d+)", location)
            if not match:
                continue
            file, line = match.group(1), int(match.group(2))
            symbol = row[-1]
            kind = next((name for name, pattern in CALLS.items() if pattern.search(symbol + "(")),
                        "allocation-copy")
            findings.append(_finding(kind, file, line, symbol, "codeql", operation=symbol,
                reason=f"fixed CodeQL call-site query observed {symbol} at {file}:{line}"))
            if len(findings) >= MAX_FINDINGS:
                break
        return findings

    def detect_format(self, seed_dirs: list[Path] | None = None) -> str:
        """Classify target input format by inspecting seed corpus files.

        Examines up to 20 seed files. Also checks harness source for
        text-oriented calls (fgets/getline/sscanf) vs binary (fread/recv).
        """
        votes: list[str] = []

        # Check seed corpus files
        seed_paths: list[Path] = []
        if seed_dirs:
            for seed_dir in seed_dirs:
                if seed_dir.is_dir():
                    seed_paths.extend(
                        p for p in sorted(seed_dir.iterdir())
                        if p.is_file() and not p.is_symlink()
                    )
                elif seed_dir.is_file():
                    seed_paths.append(seed_dir)

        for path in seed_paths[:20]:
            try:
                data = path.read_bytes()[:4096]
                votes.append(_classify_bytes(data))
            except OSError:
                continue

        # Check harness source for I/O patterns
        text_io = re.compile(r"\b(?:fgets|getline|scanf|sscanf|fscanf|getchar|fgetc)\s*\(")
        binary_io = re.compile(r"\b(?:fread|recv|recvfrom|read)\s*\(")
        text_hits = 0
        binary_hits = 0
        for path in self._project_paths():
            content = self._read_source(path)
            if content is None:
                continue
            text_hits += len(text_io.findall(content))
            binary_hits += len(binary_io.findall(content))

        if text_hits > binary_hits * 2:
            votes.append(FORMAT_TEXT)
        elif binary_hits > text_hits * 2:
            votes.append(FORMAT_BINARY)

        if not votes:
            self.format_type = FORMAT_UNKNOWN
        else:
            counts = {FORMAT_TEXT: 0, FORMAT_BINARY: 0, FORMAT_MIXED: 0}
            for v in votes:
                if v in counts:
                    counts[v] += 1
            winner = max(counts, key=counts.get)  # type: ignore[arg-type]
            if counts[winner] == 0:
                self.format_type = FORMAT_UNKNOWN
            else:
                self.format_type = winner

        # Change 18: detect grammar subtype from harness name + seed content
        self.format_grammar = self._detect_grammar(seed_paths)
        logger.info("format detection: %s grammar=%s (from %d seed samples)",
                     self.format_type, self.format_grammar or "none", len(seed_paths))
        return self.format_type

    def _harness_source_text(self) -> str:
        """First 8 KiB of the harness source (by name, else the LLVMFuzzerTestOneInput file)."""
        harness_lower = (self.harness or "").lower()
        fallback = ""
        scanned = 0
        for path in self._project_paths():
            if harness_lower and harness_lower in path.name.lower():
                text = self._read_source(path)
                if text:
                    return text[:8192]
            if not fallback and scanned < 400:
                scanned += 1
                text = self._read_source(path)
                if text and "LLVMFuzzerTestOneInput" in text:
                    fallback = text[:8192]
        return fallback

    def _detect_grammar(self, seed_paths: list[Path]) -> str:
        """Classify the input grammar: override, harness name, project name, harness
        source, seeds, then a project-scoped source vote.

        The old fallback voted over the first 200 files under /src, which on the
        builder image are fuzzing-engine sources: the SQLite shell was told it was
        an HTTP target.
        """
        override = os.environ.get("CRS_FORMAT_GRAMMAR", "").strip().lower()
        if override:
            logger.info("grammar forced by CRS_FORMAT_GRAMMAR: %s", override)
            return override
        harness_lower = (self.harness or os.path.basename(str(self.source_dir))).lower()
        project_name = self.project_dir.name.lower() if self.project_dir != self.source_dir else ""
        logger.info("grammar detection: harness='%s' project='%s' source_dir='%s'",
                     harness_lower, project_name, self.source_dir)
        for label, text in (("harness name", harness_lower), ("project directory", project_name)):
            if not text:
                continue
            for grammar, (name_pattern, _content_pattern) in _GRAMMAR_PATTERNS.items():
                if name_pattern.search(text):
                    logger.info("grammar detected via %s: %s (pattern %s matched '%s')",
                                label, grammar, name_pattern.pattern, text)
                    return grammar
        harness_source = self._harness_source_text()
        if harness_source:
            includes = "\n".join(line for line in harness_source.splitlines()
                                 if line.lstrip().startswith("#include"))
            for grammar, (name_pattern, _content_pattern) in _GRAMMAR_PATTERNS.items():
                if name_pattern.search(includes.lower()):
                    logger.info("grammar detected via harness source includes: %s", grammar)
                    return grammar
        # Content votes cannot name a regex grammar: its pattern matches almost any
        # bytes (one '.' or '('), so libexif, lcms and libcue were all told to send
        # regex patterns. A binary format has no text grammar to vote for.
        if self.format_type == FORMAT_BINARY:
            logger.info("grammar detection: binary format, no text grammar")
            return ""
        content_grammars = {g: p for g, p in _GRAMMAR_PATTERNS.items() if g != "regex"}
        # Check seed content against grammar patterns
        if seed_paths:
            grammar_votes: dict[str, int] = {}
            for path in seed_paths[:10]:
                try:
                    content = path.read_bytes()[:2048].decode("utf-8", errors="replace")
                except OSError:
                    continue
                for grammar, (_name_pattern, content_pattern) in content_grammars.items():
                    if content_pattern.search(content):
                        grammar_votes[grammar] = grammar_votes.get(grammar, 0) + 1
            if grammar_votes:
                winner = max(grammar_votes, key=grammar_votes.get)  # type: ignore[arg-type]
                threshold = len(seed_paths[:10]) // 3
                if grammar_votes[winner] >= threshold:
                    logger.info("grammar detected via seed content: %s (%d votes, threshold %d)",
                                winner, grammar_votes[winner], threshold)
                    return winner
                logger.debug("seed content voting below threshold: %s (threshold %d)",
                             dict(grammar_votes), threshold)
        # Check project source contents — vote across files instead of returning first match
        source_votes: dict[str, int] = {}
        scanned = 0
        for path in self._project_paths():
            content = self._read_source(path)
            if content is None:
                continue
            content = content[:4096]
            for grammar, (name_pattern, _) in content_grammars.items():
                if name_pattern.search(content):
                    source_votes[grammar] = source_votes.get(grammar, 0) + 1
            scanned += 1
            if scanned >= 200:
                break
        if source_votes:
            winner = max(source_votes, key=source_votes.get)  # type: ignore[arg-type]
            threshold = max(3, scanned // 10)
            if source_votes[winner] >= threshold:
                logger.info("grammar detected via source voting: %s (%d/%d files)",
                            winner, source_votes[winner], scanned)
                return winner
            logger.debug("source voting below threshold: %s (threshold %d, scanned %d)",
                         dict(source_votes), threshold, scanned)
        logger.info("grammar detection: no grammar found (harness=%s, seeds=%d, sources_scanned=%d)",
                     self.harness, len(seed_paths), scanned)
        return ""

    def scan_cert_c(self) -> list[dict]:
        """Run hardcoded CERT C rule checks. No LLM cost."""
        # Use the same 16 MiB ceiling as the rest of recon: the 256 KiB default
        # skipped the sqlite3 amalgamation, so the CERT-C sink signal — a primary
        # hint fed to the workers — never covered the engine that holds the bugs.
        findings = cert_c_scan(self.source_dir, max_findings=500,
                               max_file_bytes=self.max_file_bytes)
        self.cert_c_findings = [asdict(f) for f in findings]
        self.cert_c_summary = cert_c_summarize(findings)
        high = [asdict(f) for f in high_confidence_findings(findings)]
        logger.info("CERT C scan: %d findings (%d high-confidence), rules: %s",
                     len(findings), len(high),
                     ", ".join(f"{k}:{v}" for k, v in sorted(self.cert_c_summary.items())))
        return self.cert_c_findings

    def ensure_codeql_db(self) -> bool:
        """Fetch the `codeql` build output through libCRS if it is not local yet.

        The database is produced by the codeql-build phase (free: it runs before
        `oss-crs run`), but only the agent's `crs-codeql` CLI ever downloaded it,
        so recon found no database and every v3 run recorded
        `codeql_security_count: 0`. libCRS is organizer-side infrastructure, not
        the internet, so this is allowed during a scored run.
        """
        if (self.codeql_db / "codeql-database.yml").is_file():
            return True
        if self.codeql_db != CODEQL_DB_LOCAL:
            return False
        try:
            fetched = libcrs_download(CODEQL_DB_REMOTE, CODEQL_DB_LOCAL)
        except Exception as exc:  # noqa: BLE001 - advisory
            logger.warning("CodeQL database download failed: %s", exc)
            return False
        return bool(fetched) and (self.codeql_db / "codeql-database.yml").is_file()

    def start_codeql_background(self, timeout: int | None = None) -> bool:
        """Download the DB and run the security suite off the boot path.

        The suite takes minutes on a 300k-line project; the boot must not wait
        for it. Results land in `codeql_pending` as ReconFinding dicts and the
        controller ingests them on a later tick.
        """
        if timeout is None:
            timeout = int(os.getenv("CRS_CODEQL_SECURITY_TIMEOUT", "1800"))
        if self.codeql_thread is not None:
            return False

        def work() -> None:
            try:
                if not self.ensure_codeql_db():
                    logger.info("CodeQL security scan skipped: no database")
                    return
                findings = self.scan_codeql_security(timeout=timeout)
                self.codeql_pending = self.codeql_findings_as_recon(findings)
                # The fixed call-site query is cheap once the DB is here.
                self.codeql_pending.extend(self._scan_codeql())
            except Exception as exc:  # noqa: BLE001 - never fail the run on recon
                logger.warning("background CodeQL scan failed: %s", exc)
            finally:
                self.codeql_done = True

        self.codeql_thread = threading.Thread(target=work, name="crs-codeql", daemon=True)
        self.codeql_thread.start()
        return True

    def take_codeql_findings(self) -> list[dict]:
        """Findings produced by the background scan, once; empty until it is done."""
        if not self.codeql_done or not self.codeql_pending:
            return []
        findings, self.codeql_pending = self.codeql_pending, []
        return findings

    def codeql_findings_as_recon(self, findings: list[dict]) -> list[dict]:
        """Turn SARIF rows into ReconFinding dicts so they become scheduler targets.

        Before this the security findings reached only the prompt; they never
        created areas or target locations, so no task was ever aimed at a
        `cpp/unclear-array-index-validation` site.
        """
        out: list[dict] = []
        cache: dict[str, list[str]] = {}
        for item in findings:
            file = str(item.get("file") or "").lstrip("./")
            line = int(item.get("line") or 0)
            if not file or line <= 0 or file.startswith("/"):
                continue
            if file not in cache:
                text = self._read_source(self.source_dir / file)
                cache[file] = text.splitlines() if text else []
            lines = cache[file]
            symbol = _enclosing_function(lines, line - 1) if lines else ""
            rule = str(item.get("rule") or "codeql")
            out.append(_finding("codeql-security", file, line, symbol, "codeql-security",
                                operation=rule[:160],
                                reason=f"{rule}: {str(item.get('message') or '')[:400]}"))
        return out

    def ingest_benchmark_hints(self) -> list[dict]:
        """Scan .aixcc/<harness>/*/hints/*.sarif for organizer-provided VDH hints.

        The benchmark ships SARIF hints at levels 1-5 per CPV; level 5 is the
        most specific (function + CWE + description). We parse all available
        levels and create high-priority recon findings so the scheduler aims
        fuzzing and workers at the hinted locations from the start.
        """
        aixcc = self.source_dir / ".aixcc" / self.harness
        if not aixcc.is_dir():
            aixcc = self.source_dir / ".aixcc"
            if not aixcc.is_dir():
                return []
        findings: list[dict] = []
        cache: dict[str, list[str]] = {}
        seen_locations: set[tuple[str, int]] = set()
        for sarif_path in sorted(aixcc.rglob("*.sarif")):
            if sarif_path.is_symlink() or sarif_path.stat().st_size > 1_000_000:
                continue
            for item in self._parse_sarif(sarif_path):
                file = str(item.get("file") or "").lstrip("./")
                line = int(item.get("line") or 0)
                if not file or line <= 0 or file.startswith("/"):
                    continue
                if (file, line) in seen_locations:
                    continue
                seen_locations.add((file, line))
                if file not in cache:
                    text = self._read_source(self.source_dir / file)
                    cache[file] = text.splitlines() if text else []
                lines = cache[file]
                symbol = _enclosing_function(lines, line - 1) if lines else ""
                rule = str(item.get("rule") or "benchmark-hint")
                msg = str(item.get("message") or "")
                findings.append(_finding(
                    "benchmark-hint", file, line, symbol, "benchmark-sarif",
                    operation=rule[:160],
                    reason=f"benchmark hint {rule}: {msg[:400]}",
                ))
        if findings:
            logger.info("benchmark SARIF hints: %d findings from %s", len(findings), aixcc)
        return findings

    def scan_codeql_security(self, timeout: int = 300) -> list[dict]:
        """Run CodeQL security-extended suite and parse SARIF results.

        Returns a list of dicts with rule, file, line, message.
        Falls back gracefully if CodeQL is unavailable.
        """
        if not (self.codeql_db / "codeql-database.yml").is_file():
            logger.info("CodeQL security scan skipped: no database")
            return []
        binary = shutil.which("codeql") or "/opt/codeql/codeql"
        if not Path(binary).is_file():
            logger.info("CodeQL security scan skipped: no codeql binary")
            return []

        out_dir = self.state_root / "codeql-security"
        out_dir.mkdir(parents=True, exist_ok=True)
        sarif = out_dir / "cpp-security-extended.sarif"

        if sarif.exists():
            logger.info("CodeQL security SARIF already exists, reusing")
        else:
            query_spec = "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls"
            cmd = [binary, "database", "analyze", str(self.codeql_db), query_spec,
                   "--format=sarifv2.1.0", f"--output={sarif}",
                   "--threads=2", "--rerun"]
            try:
                subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=timeout)
            except (OSError, subprocess.SubprocessError) as exc:
                logger.warning("CodeQL security-extended scan failed: %s", exc)
                return []

        findings = self._parse_sarif(sarif)
        self.codeql_security_findings = findings
        logger.info("CodeQL security-extended: %d findings", len(findings))
        return findings

    @staticmethod
    def _parse_sarif(sarif: Path) -> list[dict]:
        """Parse SARIF into a flat list of {rule, file, line, message}."""
        try:
            data = json.loads(sarif.read_text(errors="replace"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Could not parse SARIF %s: %s", sarif, exc)
            return []
        results: list[dict] = []
        for run_obj in data.get("runs", []):
            for res in run_obj.get("results", []):
                rule = res.get("ruleId", "unknown")
                msg_obj = res.get("message", {}) or {}
                msg = (msg_obj.get("text", "") or "").split("\n")[0][:200]
                locs = res.get("locations") or []
                file_str, line_num = "", 0
                if locs:
                    pl = (locs[0].get("physicalLocation") or {})
                    file_str = (pl.get("artifactLocation") or {}).get("uri", "")
                    line_num = (pl.get("region") or {}).get("startLine", 0)
                results.append({"rule": rule, "file": file_str, "line": line_num, "message": msg})
                if len(results) >= MAX_FINDINGS:
                    break
        return results

    def scan_compiler_warnings(self, timeout: int = 60) -> list[dict]:
        """Change 12: scan for compiler warnings via clang -fsyntax-only.

        Zero LLM cost, 5-60s. Produces recon findings in the same format as CodeQL.
        """
        binary = shutil.which("clang") or "/usr/bin/clang"
        if not Path(binary).is_file():
            return []
        findings: list[dict] = []
        for path in self._project_paths():
            if not path.suffix in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}:
                continue
            try:
                result = subprocess.run(
                    [binary, "-fsyntax-only", "-Wall", "-Wextra", "-Wconversion",
                     "-Wsign-conversion", "-Wformat-security", str(path)],
                    capture_output=True, text=True, timeout=timeout,
                )
                for line in (result.stderr or "").splitlines():
                    match = re.search(r"([^:\s]+):(\d+):\d+: warning: (.+?)(?:\s*\[-W[^\]]+\])?$", line)
                    if match:
                        file, line_num, msg = match.group(1), int(match.group(2)), match.group(3)
                        relative = str(Path(file).relative_to(self.source_dir)) if Path(file).is_relative_to(self.source_dir) else file
                        findings.append(_finding("compiler-warning", relative, line_num,
                            _enclosing_function([], 0), "compiler", operation=msg[:160],
                            reason=f"compiler warning: {msg[:200]}"))
                        if len(findings) >= MAX_FINDINGS:
                            break
            except (OSError, subprocess.SubprocessError):
                continue
            if len(findings) >= MAX_FINDINGS:
                break
        self.compiler_warning_findings = findings
        logger.info("compiler warning scan: %d findings", len(findings))
        return findings

    def score_vulnerability_patterns(self) -> dict[str, float]:
        """Score source files by density of dangerous C API patterns.

        Returns a mapping of relative file paths to aggregate vulnerability
        scores.  Used to boost area priority during coverage plateaus so the
        scheduler focuses remaining budget on the highest-probability files.
        """
        scores: dict[str, float] = {}
        for path in self._project_paths():
            content = self._read_source(path)
            if content is None:
                continue
            relative = str(path.relative_to(self.source_dir))
            score = _vuln_score(content, self.sanitizer)
            if score > 0:
                scores[relative] = score
        logger.info("vuln-pattern scoring: %d files scored (max %.1f)",
                     len(scores), max(scores.values()) if scores else 0.0)
        return scores

    def run(self) -> list[dict]:
        if self.cache.exists():
            try:
                cached = load_json(self.cache, schema="ReconSnapshot")
                if cached["build_id"] == self.build_id and cached["query_sha256"] == hashlib.sha256(QUERY.encode()).hexdigest():
                    self.cache_hits += 1
                    return cached["findings"]
            except (OSError, ValueError, TypeError):
                pass
        self.cache_misses += 1
        findings = self._scan_source() + self._scan_codeql()
        unique = {item["id"]: item for item in findings}
        result = list(unique.values())[:MAX_FINDINGS]
        atomic_write_json(self.cache, {"build_id": self.build_id,
                                          "query_sha256": hashlib.sha256(QUERY.encode()).hexdigest(),
                                          "findings": result}, schema="ReconSnapshot")
        return result
