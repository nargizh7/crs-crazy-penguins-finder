"""Prompt assets for the Finder's Claude Code workers.

CLAUDE.md is the single source of standing instructions. Its prose lives in the
editable Jinja2 template ``crs/CLAUDE.md.j2`` (workflow + tools + conditional
diff/seed/bug-candidate sections); ``build_claude_md()`` renders that template
with the per-run variables. It auto-loads from the agent's cwd and is inherited
by any Task sub-agents. ``load_role()`` / ``load_agent()`` supply the per-worker
system prefix and ``install_skills()`` drops the runner-tool skills into
.claude/skills/.

To change the agent's standing instructions, edit ``crs/CLAUDE.md.j2`` (plain
Markdown with a few ``{{ ... }}`` / ``{% ... %}`` placeholders) — not this file.
"""

from __future__ import annotations
import os

import logging
import shutil
from pathlib import Path
from typing import Sequence

import jinja2

logger = logging.getLogger("crs.prompts")

# This module lives in crs/src/, but the prompt ASSETS it renders/installs live at
# the crs/ package root (one level up): CLAUDE.md.j2, skills/, agents/, roles/.
_CRS_ROOT = Path(__file__).resolve().parent.parent

# Tool how-tos live as Claude Code skills (crs/skills/<name>/SKILL.md), installed
# into the agent's .claude/skills at run time so it discovers and invokes them.
_SKILLS_DIR = _CRS_ROOT / "skills"

# The editable CLAUDE.md template (crs/CLAUDE.md.j2, rendered by build_claude_md()).
_CLAUDE_MD_TEMPLATE = "CLAUDE.md.j2"
_CLAUDE_MD_DELTA_TEMPLATE = "CLAUDE-delta.md.j2"

# Per-worker-type prompts (crs/agents/<name>.md) that the supervised controller
# passes as the system prefix of each bounded `claude -p` worker session.
_AGENTS_DIR = _CRS_ROOT / "agents"

# The default role prompt (crs/roles/pov-gen.md) used when a worker type has no
# dedicated agent prompt.
_ROLES_DIR = _CRS_ROOT / "roles"


def load_role(name: str, *, harness: str, source_dir: Path | str) -> str:
    """Return the entrypoint role prompt crs/roles/<name>.md, placeholders filled."""
    path = _ROLES_DIR / f"{name}.md"
    return (path.read_text()
            .replace("{harness}", harness)
            .replace("{source_dir}", str(source_dir)))


def load_agent(name: str, *, harness: str, source_dir: Path | str) -> str:
    """Return a specialized worker prompt from crs/agents/<name>.md."""
    path = _AGENTS_DIR / f"{name}.md"
    return (path.read_text()
            .replace("{harness}", harness)
            .replace("{source_dir}", str(source_dir)))

def install_skills(source_dir: Path, harness: str) -> list[str]:
    """Copy crs/skills/* into source_dir/.claude/skills/, filling placeholders.

    Installs the runner-tool skills (codeql/coverage/fuzz/gdb) so `claude -p`
    discovers them as Agent Skills (run with cwd=source_dir). Returns the names
    installed.
    """
    target = Path(source_dir) / ".claude" / "skills"
    if not _SKILLS_DIR.exists():
        logger.warning("skills dir not found: %s", _SKILLS_DIR)
        return []
    installed: list[str] = []
    for skill_dir in sorted(_SKILLS_DIR.iterdir()):
        if not skill_dir.is_dir():
            continue
        name = skill_dir.name
        dest = target / name
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(skill_dir, dest)
        skill_md = dest / "SKILL.md"
        if skill_md.exists():
            content = (skill_md.read_text()
                       .replace("{harness}", harness)
                       .replace("{source_dir}", str(source_dir)))
            skill_md.write_text(content)
        installed.append(name)
    logger.info("Installed skills into %s: %s", target, ", ".join(installed))
    return installed


def md_inline(value: str) -> str:
    """Return a markdown-safe inline code span for an arbitrary string."""
    value = str(value)
    ticks = 1
    while "`" * ticks in value:
        ticks += 1
    fence = "`" * ticks
    return f"{fence}{value}{fence}"


# --- CLAUDE.md rendering ----------------------------------------------------
# The prose lives in crs/CLAUDE.md.j2 (edit that file). We render it with Jinja2,
# exposing `md_inline` as a filter so path lists become safe inline code spans.
_jinja_env = jinja2.Environment(
    loader=jinja2.FileSystemLoader(str(_CRS_ROOT)),
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
    autoescape=False,
)
_jinja_env.filters["md_inline"] = md_inline


def build_claude_md(
    *,
    language: str,
    sanitizer: str,
    source_dir: Path,
    build_dir: Path,
    work_dir: Path,
    harness: str,
    pov_dir: Path,
    diffs: Sequence[Path],
    seeds: Sequence[Path],
    bug_candidates: Sequence[Path],
    format_type: str = "unknown",
    format_grammar: str = "",
    cert_c_findings: Sequence[dict] | None = None,
    cert_c_summary: dict[str, int] | None = None,
    cert_c_high: Sequence[dict] | None = None,
    codeql_security_findings: Sequence[dict] | None = None,
    tampered_files: Sequence[dict] | None = None,
) -> str:
    """Render crs/CLAUDE.md.j2 into the per-run CLAUDE.md.

    All standing-instruction prose lives in the template; this function only
    supplies the per-run variables (paths, harness, language, and the
    diff/seed/bug-candidate evidence that drives the conditional sections,
    plus recon-enriched format/CERT-C/CodeQL data).
    """
    seed_dir = str(seeds[0].parent) if seeds else None
    # Delta runs get a short file: the long one's scan lists and tool rules pulled
    # DeepSeek agents off the diff (V10 libexif). CRS_COMPACT_DELTA_PROMPT=false
    # restores the full file.
    compact = bool(diffs) and os.environ.get("CRS_COMPACT_DELTA_PROMPT", "true").lower() != "false"
    template = _jinja_env.get_template(_CLAUDE_MD_DELTA_TEMPLATE if compact else _CLAUDE_MD_TEMPLATE)
    return template.render(
        language=language,
        sanitizer=sanitizer,
        source_dir=str(source_dir),
        build_dir=str(build_dir),
        work_dir=str(work_dir),
        harness=harness,
        pov_dir=str(pov_dir),
        diffs=[str(d) for d in diffs],
        seeds=[str(s) for s in seeds],
        seed_dir=seed_dir,
        bug_candidates=[str(b) for b in bug_candidates],
        format_type=format_type,
        format_grammar=format_grammar,
        cert_c_findings=cert_c_findings or [],
        cert_c_summary=cert_c_summary or {},
        cert_c_high=cert_c_high or [],
        codeql_security_findings=codeql_security_findings or [],
        tampered_files=tampered_files or [],
    )
