"""Deterministic source and delta partitioning for the discovery frontier."""
from __future__ import annotations

import hashlib
import itertools
import os
import re
from pathlib import Path

SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"}
SINK_PATTERN = re.compile(
    r"\b(memcpy|memmove|strcpy|strncpy|sprintf|malloc|calloc|realloc|free)\b"
)
# The only sink class an `undefined` trial can observe: arithmetic on
# length-like values, shifts, and INT_MAX-style guards (see recon.INTEGER_ARITHMETIC).
UBSAN_SINK_PATTERN = re.compile(
    r"\b(?:INT_MAX|INT_MIN|UINT_MAX|SIZE_MAX|LONG_MAX)\b|<<\s*[A-Za-z_(]"
    r"|\b\w*(?:len|length|size|count|max|min|limit|repeat|width|height|stride|depth)\w*\s*[*+]\s*[A-Za-z_(\d]",
    re.I,
)


def sink_pattern(sanitizer: str | None = None) -> re.Pattern:
    """Sink regex for the trial sanitizer (env `SANITIZER` when not given)."""
    if (sanitizer or os.getenv("SANITIZER", "address")) == "undefined":
        return UBSAN_SINK_PATTERN
    return SINK_PATTERN
PARSER_PATTERN = re.compile(r"\b(parse|decode|read|load|dispatch|handle|process)\w*\b", re.I)
FEATURE_PATTERN = re.compile(
    r"^\+.*(?:#\s*(?:if|ifdef|ifndef)|getenv\s*\(|feature|config|mode|dispatch)",
    re.I,
)
REMOVED_CHECK = re.compile(r"^-\s*(?:if|while)\s*\(|\b(?:assert|return\s+-?\d|goto\s+\w+)")
DIFF_FILE = re.compile(r"^\+\+\+\s+(?:b/)?([^\t\n]+)")
HUNK = re.compile(r"^@@[^@]*@@\s*(.*)$")
# A C/C++ function definition starting in column 0 of a hunk line (after the
# diff marker). Git's @@ header names the function *before* the hunk, so a
# definition inside the hunk is the better name (libcue: header track_get_rem,
# change inside track_set_index).
C_LIKE_SUFFIXES = {"c", "cc", "cpp", "cxx", "h", "hh", "hpp", "y", "l", "inc"}
CODE_SUFFIXES = {"c", "cc", "cpp", "cxx", "h", "hh", "hpp", "inc", "y", "l", "in",
                 "java", "py", "go", "rs", "js", "ts"}
DOC_SUFFIXES = {"man", "md", "rst", "txt", "html", "texi", "1", "3", "5", "7", "8"}
# Unchanged source files planned even when a diff is large: a delta trial's CPV
# can sit in code the diff does not touch (atlanta-file cpv_1, check_regex).
MIN_SOURCE_AREAS = 5
FUNCTION_START = re.compile(r"^[ +](?!(?:if|for|while|switch|return|else|do|case)\b)"
                            r"[A-Za-z_][\w\s\*&:<>,]*?\b([A-Za-z_]\w*(?:::~?\w+)?)\s*\([^;]*$")


def _id(kind: str, key: str) -> str:
    return f"{kind}-{hashlib.sha256(key.encode()).hexdigest()[:10]}"


def _area(kind, harness, files, functions, priority, signals, key, proposals=None):
    return {
        "id": _id(kind, key),
        "kind": kind,
        "harness": harness,
        "files": sorted(set(files)),
        "functions": sorted(set(functions)),
        "priority": float(priority),
        "signals": sorted(set(signals)),
        "status": "open",
        "seed_config_proposals": list(proposals or [])[:16],
    }


def diff_areas(diffs: list[Path], harness: str) -> list[dict]:
    grouped = {}
    for diff in diffs:
        try:
            lines = diff.read_text(errors="replace").splitlines()
        except OSError:
            continue
        current_file = ""
        current_function = ""
        for line in lines:
            file_match = DIFF_FILE.match(line)
            if file_match:
                current_file = file_match.group(1)
                current_function = ""
                continue
            hunk_match = HUNK.match(line)
            if hunk_match:
                current_function = hunk_match.group(1).strip()
            elif (current_file.rsplit(".", 1)[-1].lower() in C_LIKE_SUFFIXES
                  and FUNCTION_START.match(line)):
                current_function = line[1:].strip()
            added = line.startswith("+") and not line.startswith("+++")
            # A deleted line is a change too: atlanta-gpac-delta-01's whole diff
            # removes one bounds check, and planned no delta area at all.
            removed = line.startswith("-") and not line.startswith("---")
            if current_file and current_file != "/dev/null" and (added or removed):
                key = (current_file, current_function or "<unknown>")
                item = grouped.setdefault(key, {"feature": False, "sinks": False, "proposals": []})
                if removed:
                    item["sinks"] |= bool(REMOVED_CHECK.search(line))
                    continue
                item["feature"] |= bool(FEATURE_PATTERN.search(line))
                item["sinks"] |= bool(SINK_PATTERN.search(line))
                tokens = re.findall(r'"([A-Za-z_][A-Za-z_0-9./-]{2,31})"|\b(0x[0-9A-Fa-f]+|[1-9][0-9]{1,9})\b', line)
                for token in tokens:
                    value = next((part for part in token if part), "")
                    if value and value not in item["proposals"]:
                        item["proposals"].append(value)
    areas = []
    for (filename, function), evidence in grouped.items():
        signals = ["delta"]
        priority = 120
        kind = "delta-function"
        if evidence["feature"]:
            signals.append("changed-feature-path")
            priority += 20
            kind = "delta-feature"
        if evidence["sinks"]:
            signals.append("memory-sink")
            priority += 10
        areas.append(_area(
            kind, harness, [filename], [] if function == "<unknown>" else [function],
            priority, signals, f"{filename}:{function}", evidence["proposals"],
        ))
    return sorted(areas, key=lambda area: (-area["priority"], area["id"]))


# Directories that never hold target code: VCS metadata, vendored JS, and the
# fuzzing engines the oss-fuzz builder image checks out next to the project.
TOOLCHAIN_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "BUILD_OUT_DIR",
    "aflplusplus", "afl", "afl++", "compiler-rt", "fuzztest", "centipede",
    "honggfuzz", "libfuzzer", "llvm-project",
})
_PROJECT_MARKERS = ("configure", "configure.ac", "CMakeLists.txt", "Makefile",
                    "Makefile.am", "meson.build", "autogen.sh", ".git")


def _bounded_source_paths(source_dir: Path, roots=None, maximum: int | None = None):
    """Yield source files under `roots` (default: `source_dir`), bounded and ordered.

    Paths stay absolute so callers can keep reporting them relative to
    `source_dir` (`/src`) — the base every crash frame and coverage path uses —
    while the walk itself is restricted to the project directory.
    """
    if maximum is None:
        maximum = max(100, int(os.getenv("CRS_AREA_SCAN_MAX_FILES", "4000")))
    inspected = 0
    for start in (list(roots) if roots else [source_dir]):
        for root, directories, filenames in os.walk(start):
            directories[:] = sorted(item for item in directories if item not in TOOLCHAIN_DIRS)
            for filename in sorted(filenames):
                path = Path(root) / filename
                if path.suffix.lower() not in SOURCE_SUFFIXES:
                    continue
                yield path
                inspected += 1
                if inspected >= maximum:
                    return


def detect_project_root(source_dir: Path, harness: str) -> Path:
    """Pick the directory under /src that holds the fuzzed project.

    On the oss-fuzz builder image /src contains the project checkout next to
    build scripts and engine checkouts (fuzztest, aflplusplus, ...). Scanning all
    of /src let engine sources win reconnaissance, grammar votes and area slots.
    Preference: CRS_PROJECT_DIR, then /src itself when it looks like a project,
    then the child directory that references the harness, then the largest child.
    """
    source_dir = Path(source_dir)
    override = os.getenv("CRS_PROJECT_DIR", "")
    if override and Path(override).is_dir():
        return Path(override)
    if any((source_dir / marker).exists() for marker in _PROJECT_MARKERS):
        return source_dir
    try:
        children = sorted(
            child for child in source_dir.iterdir()
            if child.is_dir() and child.name not in TOOLCHAIN_DIRS
            and not child.name.startswith(".")
        )
    except OSError:
        return source_dir
    best, best_key = None, None
    for child in children:
        files = 0
        references = 0
        for path in _bounded_source_paths(child, maximum=1500):
            files += 1
            if harness and harness in path.name:
                references += 3
            elif harness and files <= 400:
                try:
                    if harness in path.read_text(errors="replace")[:65536]:
                        references += 1
                except OSError:
                    continue
        key = (references > 0, references, files)
        if files and (best_key is None or key > best_key):
            best, best_key = child, key
    return best if best is not None else source_dir


# --- Harness-reachable code -------------------------------------------------
# In full mode the harness is the only ground truth about what input bytes can
# reach. The functions it calls and the sources it #includes (an oss-fuzz harness
# often pulls a whole shell or driver in) are the shortest path from input to
# project code, and extensions it registers are reachable even when no seed
# exercises them. sqlite3 `cpv_0` lives in ext/misc/rot13.c — a 60-line file
# with no sink density that generic ranking never surfaces; `cpv_1` is in the
# shell the harness links. Both files are named by the harness itself.
_C_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "return", "sizeof", "case", "else", "do",
    "goto", "typedef", "struct", "union", "enum", "defined", "static", "const",
    "assert", "likely", "unlikely", "alignof", "offsetof", "catch", "throw",
})
_LIBC_CALLS = frozenset({
    "memcpy", "memmove", "memset", "memcmp", "malloc", "calloc", "realloc", "free",
    "strlen", "strcpy", "strncpy", "strcmp", "strncmp", "strcat", "strchr", "strrchr",
    "strstr", "strdup", "strtol", "strtoul", "atoi", "printf", "fprintf", "sprintf",
    "snprintf", "puts", "fputs", "fopen", "fclose", "fread", "fwrite", "fflush",
    "exit", "abort", "getenv", "setenv", "unlink", "mkstemp", "write", "read",
    "close", "open", "fputc", "putchar", "isspace", "isdigit", "isalpha",
})
_CALL_SITE = re.compile(r"\b([A-Za-z_][A-Za-z_0-9]{3,})\s*\(")
_INCLUDE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.M)
# Identifier-, keyword- and dot-command-like literals (".import", "rot13", "GENERATED").
_LITERAL = re.compile(r'"([A-Za-z_.][A-Za-z0-9_.\-]{1,23})"')


def find_harness_source(source_dir: Path, harness: str, project_dir: Path | None = None,
                        *, limit: int = 65536) -> tuple[Path | None, str]:
    """The harness source (by name, else the first LLVMFuzzerTestOneInput file) and its head."""
    roots = [project_dir] if project_dir else None
    harness_lower = (harness or "").lower()
    fallback: tuple[Path | None, str] = (None, "")
    scanned = 0
    for path in _bounded_source_paths(source_dir, roots=roots):
        if path.suffix.lower() in {".h", ".hh", ".hpp"}:
            continue
        if harness_lower and harness_lower in path.name.lower():
            try:
                return path, path.read_text(errors="replace")[:limit]
            except OSError:
                continue
        if fallback[0] is None and scanned < 400:
            scanned += 1
            try:
                head = path.read_text(errors="replace")[:limit]
            except OSError:
                continue
            if "LLVMFuzzerTestOneInput" in head:
                fallback = (path, head)
    return fallback


def harness_callees(text: str, limit: int = 48) -> list[str]:
    """Identifiers the harness calls, in order of first appearance, minus C/libc noise."""
    names: list[str] = []
    for name in _CALL_SITE.findall(text or ""):
        if name in _C_KEYWORDS or name in _LIBC_CALLS or name.startswith(("LLVMFuzzer", "__")):
            continue
        if name not in names:
            names.append(name)
        if len(names) >= limit:
            break
    return names


def _definition_pattern(names: list[str]) -> re.Pattern:
    alternation = "|".join(re.escape(name) for name in names)
    # A definition starts a line (optionally after storage/return-type tokens),
    # names the function, closes its parameter list, and opens a body — never a
    # `;`-terminated call or prototype. Parameter lists may span lines.
    return re.compile(
        r"^[ \t]*(?:[A-Za-z_][\w\s\*]*?[\s\*])?(" + alternation + r")\s*\([^;{}]*\)\s*(?:\{|$)",
        re.M,
    )


def harness_callee_areas(source_dir: Path, harness: str, project_dir: Path | None = None,
                         *, harness_text: str | None = None, harness_path: Path | None = None,
                         limit: int = 8, max_file_bytes: int | None = None,
                         priority_base: float = 150.0) -> list[dict]:
    """Areas for the project files the harness #includes or whose functions it calls.

    `priority_base` places them: 150 in full mode (above the harness's own
    source-file area at 150 and every sink-ranked file), 110 in delta mode so the
    diff hunks (120+) keep the first pass.
    """
    if source_dir is None or not Path(source_dir).exists():
        return []
    source_dir = Path(source_dir)
    if harness_text is None:
        harness_path, harness_text = find_harness_source(source_dir, harness, project_dir)
    if not harness_text:
        return []
    if max_file_bytes is None:
        max_file_bytes = int(os.getenv("CRS_AREA_MAX_FILE_BYTES",
                                       os.getenv("CRS_RECON_MAX_FILE_BYTES", str(16 * 1024 * 1024))))
    roots = [project_dir] if project_dir else None
    areas: list[dict] = []
    seen: set[str] = set()
    bases = ([harness_path.parent] if harness_path else []) + [Path(project_dir or source_dir)]
    for include in _INCLUDE.findall(harness_text):
        if Path(include).suffix.lower() not in SOURCE_SUFFIXES - {".h", ".hh", ".hpp"}:
            continue
        for base in bases:
            candidate = (base / include)
            try:
                resolved = candidate.resolve()
                if not resolved.is_file() or not resolved.is_relative_to(source_dir.resolve()):
                    continue
            except OSError:
                continue
            relative = str(resolved.relative_to(source_dir.resolve()))
            if relative in seen:
                break
            seen.add(relative)
            areas.append(_area("harness-callee", harness, [relative], [], priority_base + 20,
                               ["harness-include"], f"callee:{relative}"))
            break
    names = harness_callees(harness_text)
    if names:
        pattern = _definition_pattern(names)
        counted: list[tuple[int, str, list[str], int]] = []
        identities: set[tuple[str, int]] = set()
        for path in _bounded_source_paths(source_dir, roots=roots):
            if harness_path is not None and path == harness_path:
                continue
            try:
                size = path.stat().st_size
                if size > max_file_bytes:
                    continue
                text = path.read_text(errors="replace")
            except OSError:
                continue
            found = sorted({match.group(1) for match in pattern.finditer(text)})
            if not found:
                continue
            identity = (path.name, size)
            if identity in identities:
                continue  # the same generated file copied to a second directory
            identities.add(identity)
            relative = str(path.relative_to(source_dir))
            if relative in seen:
                continue
            counted.append((len(found), relative, found, size))
        counted.sort(key=lambda item: (-item[0], item[1]))
        for count, relative, found, _size in counted[:limit]:
            seen.add(relative)
            areas.append(_area("harness-callee", harness, [relative], found[:8],
                               priority_base + 4 + min(16, 4 * (count - 1)), ["harness-callee"],
                               f"callee:{relative}"))
    return areas


_TK_KEYWORD = re.compile(r"\bTK_([A-Z][A-Z_]{1,23})\b")
_SQL_KEYWORD_IN_CASE = re.compile(
    r'case\s+TK_([A-Z][A-Z_]{1,23})\s*:', re.M)
_UPPER_KEYWORD = re.compile(r'"([A-Z][A-Z_]{2,23})"')


def _grammar_keyword_tokens(text: str, grammar: str) -> list[str]:
    """Extract language keywords the parser compares against.

    For SQL parsers: TK_GENERATED → "GENERATED", keyword table entries, and
    uppercase string literals that look like SQL reserved words. These are
    added before generic string literals so the dictionary covers the grammar
    even when the generic scan hits its limit on a large amalgamation.
    """
    if grammar not in ("sql", ""):
        return []
    tokens: list[str] = []
    seen: set[str] = set()
    for match in _TK_KEYWORD.finditer(text):
        word = match.group(1)
        if word not in seen and not word.startswith("_"):
            seen.add(word)
            tokens.append(word)
    for match in _UPPER_KEYWORD.finditer(text):
        word = match.group(1)
        if word not in seen:
            seen.add(word)
            tokens.append(word)
    return tokens[:400]


def harness_literal_tokens(source_dir: Path, harness: str, project_dir: Path | None = None,
                           *, files: list[str] | None = None, limit: int = 600,
                           max_file_bytes: int = 16 * 1024 * 1024,
                           grammar: str = "") -> list[str]:
    """Keyword-like string literals from the harness and the files it reaches.

    A fuzzer dictionary of the tokens the reachable parsers compare against
    (function names registered with the engine, dot-commands, keywords, magic
    strings). The shipped sql.dict has no `rot13`, `GENERATED` or `json`;
    libFuzzer's CMP tracing finds such tokens eventually, a dictionary makes
    them available from the first minute. Bounded and deterministic.

    Grammar-specific keywords (SQL TK_* tokens, uppercase reserved words) are
    extracted first so they are never lost to the limit on large amalgamations.
    """
    source_dir = Path(source_dir)
    tokens: list[str] = []
    seen: set[str] = set()

    def add_grammar(text: str) -> None:
        for token in _grammar_keyword_tokens(text, grammar):
            if token not in seen:
                seen.add(token)
                tokens.append(token)

    def add(text: str) -> None:
        for token in _LITERAL.findall(text):
            if token not in seen:
                seen.add(token)
                tokens.append(token)
            if len(tokens) >= limit:
                return

    _path, head = find_harness_source(source_dir, harness, project_dir)
    if grammar:
        add_grammar(head)
    add(head)
    for name in files or []:
        if len(tokens) >= limit:
            break
        path = source_dir / name
        try:
            if not path.is_file() or path.stat().st_size > max_file_bytes:
                continue
            text = path.read_text(errors="replace")
        except OSError:
            continue
        if grammar:
            add_grammar(text)
        add(text)
    return tokens[:limit]


# Harness-name words that say nothing about the code under test.
GENERIC_HARNESS_WORDS = frozenset({
    "fuzz", "fuzzer", "fuzzing", "harness", "handler", "test", "pov", "main", "one", "two",
    "three", "fdp", "fixed", "client", "server", "src", "lib", "libfuzzer", "ossfuzz",
})


def harness_tokens(harness: str) -> set[str]:
    """Words in a harness name that may name the code it drives.

    afc-wireshark-full-01's ``handler_telnet`` drives ``packet-telnet.c``;
    systemd's ``fuzz-catalog`` drives ``catalog.c``.
    """
    return {word for word in re.split(r"[^a-z0-9]+", harness.lower())
            if len(word) >= 3 and word not in GENERIC_HARNESS_WORDS and not word.isdigit()}


def name_matches(path: str, tokens: set[str]) -> int:
    stem = Path(path).name.lower().split(".", 1)[0]
    return len(tokens & set(re.split(r"[^a-z0-9]+", stem)))


def _name_matched_paths(source_dir: Path, roots, tokens: set[str], limit: int = 24) -> list[Path]:
    """Source files named after the harness, found by name alone.

    The scored walk stops at CRS_AREA_SCAN_MAX_FILES (4000); wireshark's
    ``epan/dissectors/packet-telnet.c`` lies past it.
    """
    if not tokens:
        return []
    found = []
    for start in (list(roots) if roots else [source_dir]):
        for root, directories, filenames in os.walk(start):
            directories[:] = sorted(item for item in directories if item not in TOOLCHAIN_DIRS)
            for filename in sorted(filenames):
                if Path(filename).suffix.lower() in SOURCE_SUFFIXES and name_matches(filename, tokens):
                    found.append(Path(root) / filename)
    # Most matched words first, so "zbee" + "zdp" beats a file named only "udp".
    found.sort(key=lambda path: -name_matches(path.name, tokens))
    return found[:limit]


def source_areas(source_dir: Path | None, harness: str, limit: int = 10,
                 project_dir: Path | None = None) -> list[dict]:
    if source_dir is None or not source_dir.exists():
        return []
    tokens = harness_tokens(harness)
    scored = []
    sinks = sink_pattern()
    sink_signal = "integer-arithmetic" if sinks is UBSAN_SINK_PATTERN else "memory-sink"
    identities: set[tuple[str, int]] = set()
    # Large upstream projects can contain hundreds of thousands of generated
    # files. Reconnaissance must not consume the discovery budget before the
    # fuzzer starts, so scan a deterministic, configurable prefix.
    roots = [project_dir] if project_dir else None
    # Single-file amalgamations (sqlite3.c is ~9 MB) hold the whole engine; a
    # 2 MiB skip here dropped them from the area map entirely, so workers were
    # never aimed at the code that holds the bugs. Include files up to the recon
    # ceiling, but score only a bounded prefix so a 10 MB file stays cheap and
    # does not materialise a multi-hundred-thousand-match regex list.
    max_file_bytes = int(os.getenv("CRS_AREA_MAX_FILE_BYTES",
                                   os.getenv("CRS_RECON_MAX_FILE_BYTES", str(16 * 1024 * 1024))))
    scan_bytes = max(65536, int(os.getenv("CRS_AREA_SCAN_BYTES", str(2 * 1024 * 1024))))
    for path in itertools.chain(_name_matched_paths(source_dir, roots, tokens),
                                _bounded_source_paths(source_dir, roots=roots)):
        try:
            size = path.stat().st_size
            if size > max_file_bytes:
                continue
            text = path.read_text(errors="replace")
        except OSError:
            continue
        # sqlite3's build copies the generated shell.c next to the harness; two
        # areas for byte-identical files would cost a slot and a worker visit.
        identity = (path.name, size)
        if identity in identities:
            continue
        identities.add(identity)
        probe = text if len(text) <= scan_bytes else text[:scan_bytes]
        score = 0
        signals = []
        if harness in probe or harness in path.name:
            score += 100
            signals.append("harness-reference")
        named = 0 if "harness-reference" in signals else name_matches(path.name, tokens)
        if named:
            score += min(120, 80 * named)
            signals.append("harness-name")
        sink_count = len(sinks.findall(probe))
        if sink_count:
            score += min(30, sink_count * 3)
            signals.append(sink_signal)
        parser_count = len(PARSER_PATTERN.findall(probe))
        if parser_count:
            score += min(20, parser_count)
            signals.append("parser-or-dispatch")
        if size > scan_bytes:
            # A large amalgamation is worth an area even if the scored prefix was
            # thin: it is where the engine lives.
            score += 40
            signals.append("amalgamation")
        if score:
            relative = str(path.relative_to(source_dir))
            scored.append((score, relative, signals))
    return [
        _area("source-file", harness, [filename], [], 50 + score, signals, filename)
        for score, filename, signals in sorted(scored, key=lambda item: (-item[0], item[1]))[:limit]
    ]


def _is_code(area: dict) -> bool:
    return any(str(path).rsplit(".", 1)[-1].lower() in CODE_SUFFIXES for path in area.get("files", []))


def _is_doc(area: dict) -> bool:
    files = [str(path) for path in area.get("files", [])]
    return bool(files) and all(
        path.rsplit(".", 1)[-1].lower() in DOC_SUFFIXES
        or any(part.lower() in {"doc", "docs"} for part in path.split("/")[:-1])
        for path in files)


def plan_areas(harness: str, source_dir: Path | None, diffs: list[Path] | None,
               project_dir: Path | None = None) -> list[dict]:
    """Delta areas, then harness-reachable files, then sink-ranked sources.

    Harness-callee areas (priority 140-160) sit between delta areas (120+) and
    source-file areas (50+); every open area is still visited once per pass
    (breadth-first), so they lead the first pass without starving the rest.
    """
    # A changed man page cannot crash the harness; data files (magic/Magdir)
    # can, but they do not take source-area slots from code.
    deltas = [area for area in diff_areas(list(diffs or []), harness) if not _is_doc(area)]
    code_deltas = sum(1 for area in deltas if _is_code(area))
    tokens = harness_tokens(harness)
    for area in deltas:
        # asc-nginx-delta-01 changes 194 files; mail_request_harness's bugs are in src/mail.
        if any(name_matches(path, tokens) or tokens & set(re.split(r"[^a-z0-9]+", path.lower()))
               for path in area["files"]):
            area["priority"] += 15
            area["signals"] = sorted(set(area["signals"]) | {"harness-name"})
    deltas.sort(key=lambda area: (-area["priority"], area["id"]))
    callees: list[dict] = []
    if source_dir is not None and os.getenv("CRS_HARNESS_CALLEE_AREAS", "true").lower() not in {"0", "false", "no"}:
        callees = harness_callee_areas(source_dir, harness, project_dir,
                                       priority_base=110.0 if deltas else 150.0)
    sources = source_areas(source_dir, harness, max(MIN_SOURCE_AREAS, 15 - code_deltas),
                           project_dir=project_dir)
    areas = list(deltas)
    for candidate in callees + sources:
        if any(set(candidate["files"]) & set(existing["files"]) for existing in areas):
            continue
        areas.append(candidate)
    if not areas:
        areas = [_area(
            "harness", harness, [], [harness], 100, ["harness-entry"], harness,
        )]
    # Every changed area stays; the cap only bounds the unchanged files around them
    # (asc-nginx-delta-01's 194-file diff lost ngx_mail_pop3_handler.c to the cut).
    return areas[:len(deltas) + max(MIN_SOURCE_AREAS, 15 - code_deltas) + min(8, len(callees))]
