"""Shared helpers for the runner tools."""

from __future__ import annotations

import configparser
import hashlib
import logging
import os
import shutil
import subprocess
import signal
import zipfile
from pathlib import Path

logger = logging.getLogger("crs.tools")


# --- Project fuzzing assets -------------------------------------------------
# oss-fuzz build scripts copy `<harness>.options`, `*.dict` and
# `<harness>_seed_corpus.zip` into $OUT. The organizer's own runner applies them;
# the v3 runs fuzzed SQLite without `sql.dict` and pcre2 without its dictionary.
def read_fuzzer_options(build_dir: Path | str, harness: str) -> dict[str, str]:
    """Return the `[libfuzzer]` section of `<harness>.options`, or {}."""
    path = Path(build_dir) / f"{harness}.options"
    if not path.is_file():
        return {}
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str  # type: ignore[assignment]
    try:
        parser.read_string(path.read_text(errors="replace"))
    except configparser.Error as exc:
        logger.warning("unreadable fuzzer options %s: %s", path, exc)
        return {}
    return dict(parser["libfuzzer"]) if parser.has_section("libfuzzer") else {}


def find_dictionary(build_dir: Path | str, harness: str,
                    options: dict[str, str] | None = None) -> Path | None:
    """The dictionary the project ships for this harness, if unambiguous."""
    build = Path(build_dir)
    if options is None:
        options = read_fuzzer_options(build, harness)
    named = options.get("dict")
    candidates = [build / named] if named else []
    candidates.append(build / f"{harness}.dict")
    for candidate in candidates:
        try:
            if candidate.is_file() and candidate.stat().st_size > 0:
                return candidate
        except OSError:
            continue
    try:
        dictionaries = sorted(p for p in build.glob("*.dict") if p.is_file() and p.stat().st_size > 0)
    except OSError:
        return None
    return dictionaries[0] if len(dictionaries) == 1 else None


def fuzz_assets(build_dir: Path | str, harness: str) -> dict:
    """Dictionary, max_len and raw options for `harness` from the build output."""
    options = read_fuzzer_options(build_dir, harness)
    max_len = None
    if "max_len" in options:
        try:
            max_len = int(options["max_len"])
        except ValueError:
            max_len = None
    return {"dict": find_dictionary(build_dir, harness, options), "max_len": max_len,
            "options": options}


def seed_corpus_archives(build_dir: Path | str, harness: str) -> list[Path]:
    """`<harness>_seed_corpus.zip` when it exists, else every sibling harness's archive.

    oss-fuzz projects ship one archive per harness, but a custom harness often
    has none while a sibling for the same input language does: sqlite3 ships
    `ossfuzz_seed_corpus.zip` (SQL) and nothing for `customfuzz3`, which parses
    the same SQL. Sibling seeds are a better start than an empty corpus; the
    coverage merge discards what the harness cannot use.
    """
    build = Path(build_dir)
    own = build / f"{harness}_seed_corpus.zip"
    if own.is_file():
        return [own]
    try:
        return sorted(p for p in build.glob("*_seed_corpus.zip") if p.is_file())
    except OSError:
        return []


def import_seed_corpus_zip(build_dir: Path | str, harness: str, dst: Path, *,
                           max_files: int = 5000, max_total_bytes: int = 64 * 1024 * 1024,
                           max_file_bytes: int = 1024 * 1024) -> int:
    """Unpack the seed archive(s) for `harness` into `dst` (sha1 names, bounded, deduped)."""
    archives = seed_corpus_archives(build_dir, harness)
    if not archives:
        return 0
    dst.mkdir(parents=True, exist_ok=True)
    existing = {p.name for p in dst.iterdir() if p.is_file()}
    added = total = 0
    for path in archives:
        try:
            with zipfile.ZipFile(path) as archive:
                for info in archive.infolist():
                    if info.is_dir() or info.file_size == 0 or info.file_size > max_file_bytes:
                        continue
                    if added >= max_files or total + info.file_size > max_total_bytes:
                        break
                    data = archive.read(info)
                    name = hashlib.sha1(data).hexdigest()
                    if name in existing:
                        continue
                    (dst / name).write_bytes(data)
                    existing.add(name)
                    added += 1
                    total += len(data)
        except (zipfile.BadZipFile, OSError) as exc:
            logger.warning("seed corpus archive %s unusable: %s", path, exc)
        if added >= max_files or total >= max_total_bytes:
            break
    if added:
        logger.info("imported %d seed(s) from %s into %s", added,
                    ", ".join(p.name for p in archives), dst)
    return added


def write_dictionary(path: Path, tokens: list[str], base: Path | None = None,
                     limit: int = 1000) -> Path | None:
    """Write a libFuzzer/AFL dictionary: the project's entries first, then `tokens`."""
    lines: list[str] = []
    seen: set[str] = set()
    if base is not None:
        try:
            for line in Path(base).read_text(errors="replace").splitlines():
                stripped = line.strip()
                if stripped and stripped not in seen:
                    seen.add(stripped)
                    lines.append(stripped)
        except OSError as exc:
            logger.warning("project dictionary %s unreadable: %s", base, exc)
    for token in tokens:
        escaped = token.replace("\\", "\\\\").replace('"', '\\"')
        entry = f'"{escaped}"'
        if entry not in seen:
            seen.add(entry)
            lines.append(entry)
        if len(lines) >= limit:
            break
    if not lines:
        return None
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n")
    return path


def candidate_output(harness: str, explicit=None) -> Path:
    if Path(harness).name != harness or harness in {".", ".."}:
        raise ValueError("harness must be a binary name")
    designated = os.environ.get("OSS_CRS_TARGET_HARNESS")
    if designated and designated != harness:
        raise ValueError("only the designated harness is in scope")
    root = Path(os.environ.get("CRS_CANDIDATE_DIR", "/artifacts/candidates")).resolve() / harness
    path = Path(explicit).resolve() if explicit else root
    official = Path("/artifacts/povs")
    if path.is_relative_to(official) or official.is_relative_to(path):
        raise ValueError("candidate storage must be separate from official PoVs")
    if not path.is_relative_to(root):
        raise ValueError(f"raw crashes must stay in the assigned candidate area: {root}")
    path.mkdir(parents=True, exist_ok=True)
    return path

# Where each build variant is downloaded to when not supplied explicitly, and
# the libCRS build-output path it is fetched from (must match crs.yaml outputs).
# Each variant maps to (build-output KEY, local download path). The key is the
# libCRS submit/download identifier (must match the compile_* scripts and the
# `outputs` in oss-crs/crs.yaml); keep keys flat (single token), not paths.
BUILD_VARIANTS = {
    "asan": ("build", Path("/out")),
    "debug": ("debug", Path("/work/debug-build")),
    "coverage": ("coverage", Path("/work/coverage-build")),
    "afl": ("afl", Path("/work/afl-build")),
}

# CodeQL database (a directory), submitted by the codeql-build phase under the
# `codeql` key and downloaded here for the crs-codeql tool.
CODEQL_DB_REMOTE = "codeql"
CODEQL_DB_LOCAL = Path("/work/codeql/db")


def have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


# --- CPU allocation ---------------------------------------------------------
# The container is pinned to a core set via the compose `cpuset` (exposed as
# OSS_CRS_CPUSET, e.g. "2-7"). We split it in half so the two fuzzing engines
# don't contend: crs-fuzz (libFuzzer) gets the FIRST half, crs-afl (AFL++) the
# SECOND half.
def _parse_cpuset(s: str) -> list[int]:
    cpus: list[int] = []
    for part in s.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            cpus.extend(range(int(lo), int(hi) + 1))
        else:
            cpus.append(int(part))
    return cpus


def available_cpus() -> list[int]:
    """CPUs this container may use: OSS_CRS_CPUSET if set, else process affinity."""
    s = os.environ.get("OSS_CRS_CPUSET", "").strip()
    if s:
        cpus = _parse_cpuset(s)
        if cpus:
            return sorted(set(cpus))
    try:
        return sorted(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        return list(range(os.cpu_count() or 1))


def configured_cpus(name: str, fallback: list[int]) -> list[int]:
    """Read an explicit controller-owned cpuset and reject overlap/out-of-scope cores."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return list(fallback)
    requested = sorted(set(_parse_cpuset(raw)))
    allowed = set(available_cpus())
    if not requested or not set(requested) <= allowed:
        raise ValueError(f"{name} must select CPUs from the container affinity")
    return requested


def split_cpus() -> tuple[list[int], list[int]]:
    """Partition the cores: (first half -> crs-fuzz, second half -> crs-afl).

    An odd extra core goes to crs-fuzz. With a single core, both halves share it.
    """
    cpus = available_cpus()
    if len(cpus) < 2:
        only = cpus or [0]
        return only, only
    half = (len(cpus) + 1) // 2
    return cpus[:half], cpus[half:]


def set_affinity(cpus) -> None:
    """Best-effort pin the current process to `cpus` (use as a preexec_fn)."""
    try:
        os.sched_setaffinity(0, set(cpus))
    except (AttributeError, OSError, ValueError):
        pass


def run(cmd, *, timeout=None, env=None, cwd=None, capture=True, cpus=None) -> subprocess.CompletedProcess:
    """Run a command, returning the CompletedProcess (never raises on non-zero)."""
    argv = [str(c) for c in cmd]
    logger.info("$ %s", " ".join(argv))
    proc = subprocess.Popen(
        argv,
        env={**os.environ, **(env or {})},
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True,
        start_new_session=True,
        preexec_fn=(lambda: set_affinity(cpus)) if cpus else None,
    )
    completed = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        completed = True
        return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
    finally:
        if not completed:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.communicate(timeout=5)


def libcrs_download(remote: str, dst: Path) -> bool:
    """Fetch a build output via libCRS. Returns False if unavailable (e.g. local)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    if not have("libCRS"):
        return False
    try:
        r = run(["libCRS", "download-build-output", remote, str(dst)], timeout=900)
        if r.returncode != 0:
            logger.warning("libCRS download-build-output %s -> rc=%s: %s", remote, r.returncode, r.stderr.strip())
            return False
        return True
    except Exception as e:  # noqa: BLE001
        logger.warning("libCRS download-build-output %s failed: %s", remote, e)
        return False


def libcrs_submit(data_type: str, path: Path) -> bool:
    """Submit a single file to oss-crs via `libCRS submit` (content-deduped)."""
    if not have("libCRS"):
        return False
    try:
        r = run(["libCRS", "submit", data_type, str(path)], timeout=120)
        if r.returncode != 0:
            logger.warning("libCRS submit %s %s -> rc=%s: %s",
                           data_type, path, r.returncode, (r.stderr or "").strip())
            return False
        return True
    except Exception as e:  # noqa: BLE001
        logger.warning("libCRS submit %s %s failed: %s", data_type, path, e)
        return False


def submit_files(data_type: str, directory: Path) -> int:
    """Submit every regular file directly under `directory`. Returns the count."""
    if not directory.exists():
        return 0
    n = 0
    for f in sorted(directory.iterdir()):
        if f.is_file() and not f.name.startswith("."):
            if libcrs_submit(data_type, f):
                n += 1
    return n


def _non_empty_dir(p: Path) -> bool:
    return p.is_dir() and any(p.iterdir())


# --- Corpus management ------------------------------------------------------
# One canonical, accumulating corpus per harness, so crs-fuzz and crs-coverage
# share state instead of each call guessing a directory:
#   * seeded from the boot seeds (SEED_SRC) on first use,
#   * grown by crs-fuzz (libFuzzer writes back only coverage-increasing inputs),
#   * read by crs-coverage as its default corpus,
#   * minimized on demand via `crs-fuzz --merge` (libFuzzer -merge=1).
# Crash reproducers are kept OUT of this pool — they go to the PoV dir.
CORPUS_ROOT = Path(os.environ.get("CRS_CORPUS_DIR", "/artifacts/corpus"))
SEED_SRC = Path(os.environ.get("CRS_SEED_DIR", "/work/seeds"))


def corpus_dir(harness: str) -> Path:
    """The canonical accumulating corpus directory for `harness` (created)."""
    d = CORPUS_ROOT / harness
    d.mkdir(parents=True, exist_ok=True)
    return d


def seed_from_boot(dst: Path) -> int:
    """Copy the boot seeds (SEED_SRC) into `dst`, content-deduped.

    Files are named by their SHA-1 — matching libFuzzer's own corpus naming — so
    this is idempotent (identical content maps to the same name) and never
    creates duplicates. Returns the number of files added.
    """
    if not SEED_SRC.exists():
        return 0
    dst.mkdir(parents=True, exist_ok=True)
    existing = {p.name for p in dst.iterdir() if p.is_file()}
    added = 0
    for f in sorted(SEED_SRC.rglob("*")):
        if not f.is_file() or f.name.startswith("."):
            continue
        try:
            name = hashlib.sha1(f.read_bytes()).hexdigest()
        except OSError:
            continue
        if name in existing:
            continue
        shutil.copyfile(f, dst / name)
        existing.add(name)
        added += 1
    if added:
        logger.info("seeded %d boot seed(s) from %s into %s", added, SEED_SRC, dst)
    return added


def resolve_build_dir(variant: str, explicit: str | os.PathLike | None) -> Path:
    """Return the directory holding a build variant's harness binaries.

    Order: explicit --build-dir, then a pre-existing local default, then a
    libCRS download. Instrumentation failures are explicit, never ASan fallback.
    """
    if explicit:
        return Path(explicit)

    remote, local = BUILD_VARIANTS[variant]
    if _non_empty_dir(local):
        return local
    if libcrs_download(remote, local) and _non_empty_dir(local):
        return local

    if variant != "asan":
        raise SystemExit(f"{variant} build unavailable; rebuild the required variant")
    return local


def harness_path(build_dir: Path, harness: str) -> Path:
    if Path(harness).name != harness or harness in {".", ".."}:
        raise ValueError("harness must be a binary name")
    return Path(build_dir) / harness


def require_harness(build_dir: Path, harness: str) -> Path:
    hb = harness_path(build_dir, harness)
    if not hb.exists():
        raise SystemExit(f"harness not found: {hb}")
    return hb


def symbolizer_env() -> dict:
    """ASAN/LLVM symbolizer env so crashes show symbolized frames."""
    env = {}
    sym = shutil.which("llvm-symbolizer")
    if sym:
        env["ASAN_SYMBOLIZER_PATH"] = sym
    return env
