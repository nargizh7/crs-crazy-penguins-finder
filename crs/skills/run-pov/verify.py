#!/usr/bin/env python3
"""Deterministic child of the run-pov skill.

The run-pov skill (the parent) tells the agent *when* to verify; this script is
the deterministic *child* it runs so the verdict does not depend on the model
eyeballing an exit code or stderr. It replays a candidate through libCRS on the
original build and returns one structured verdict, reusing the exact same
classifier (`crs.src.promotion.classify`) the runtime promotion gate uses — so an
agent self-check and the gate can never disagree.

This is the Agent-Skills pattern of bundling an executable that Claude runs as a
tool for deterministic reliability
(https://www.anthropic.com/engineering/equipping-agents-for-the-real-world-with-agent-skills),
i.e. a skill as a re-usable semi-deterministic function
(https://news.ycombinator.com/item?id=49589914), and the lecture's rule that
correctness needs a deterministic check, not a prompt.

    python verify.py <candidate-file> [--harness H] [--response-dir DIR]

Prints JSON: {status, crash_class, reason, retcode, sha256, size}. `status` is
one of reproduced | rejected | unresolved (never a bare "it crashed").
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

try:  # installed in the runner image
    from crs.src.promotion import classify
except ModuleNotFoundError:  # local checkout / tests
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
    from crs.src.promotion import classify


def verdict(retcode: int | None, logs: str, data: bytes, candidate: Path | None = None) -> dict:
    """Pure, testable mapping from a replay result to a structured verdict."""
    status, crash_class, reason = classify(retcode, logs)
    result = {
        "status": status,
        "crash_class": crash_class,
        "reason": reason,
        "retcode": retcode,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }
    # A prompt instruction alone doesn't reliably get the claim sidecar
    # written (confirmed absent across every real run this was tried on) -
    # flagging it here, in the tool response the agent is already reading
    # right after staging this exact candidate, is a much stronger nudge
    # than a sentence read once at the start of a long session.
    if candidate is not None:
        claim_path = candidate.parent / f"{candidate.name}.claim.json"
        if not claim_path.exists():
            result["claim_json_missing"] = True
            result["action_needed"] = (
                f"Write {claim_path.name} now, alongside this candidate: a JSON "
                f"object with exactly file, function, line, bug_class for what "
                f"you believe this finding is. The promotion gate checks it "
                f"against what actually crashed."
            )
    return result


def replay(candidate: Path, harness: str, response_dir: Path) -> tuple[int | None, str]:
    """Run libCRS run-pov on the original build; return (retcode, combined logs)."""
    response_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["libCRS", "run-pov", str(candidate), str(response_dir), "--harness", harness],
        capture_output=True, text=True,
    )
    retcode_file = response_dir / "retcode"
    retcode: int | None = None
    if retcode_file.exists():
        try:
            retcode = int(retcode_file.read_text().strip())
        except ValueError:
            retcode = None
    logs = proc.stdout + proc.stderr
    for name in ("stderr.log", "stdout.log"):
        log = response_dir / name
        if log.exists():
            logs += "\n" + log.read_text(errors="replace")
    return retcode, logs


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic run-pov verdict.")
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--harness", default=os.environ.get("OSS_CRS_TARGET_HARNESS", ""))
    parser.add_argument("--response-dir", type=Path,
                        default=Path("/work") / "run-pov-verify")
    args = parser.parse_args(argv)
    if not args.harness:
        parser.error("harness is required (pass --harness or set OSS_CRS_TARGET_HARNESS)")
    data = args.candidate.read_bytes()
    retcode, logs = replay(args.candidate, args.harness, args.response_dir)
    result = verdict(retcode, logs, data, candidate=args.candidate)
    print(json.dumps(result, indent=2))
    # exit 0 only for a reproduced memory finding, so shell callers can branch.
    return 0 if result["status"] == "reproduced" else 1


if __name__ == "__main__":
    sys.exit(main())
