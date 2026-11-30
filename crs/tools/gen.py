"""CLI for checking, staging and inspecting bounded generator programs.

`crs-gen module.py` checks the module against the generator lane's contract
and stages it only when it passes; a rejection prints the reason and a minimal
template so the authoring session can fix it before it ends. In V6 all 16
LLM-written generators were rejected after their sessions had finished.
`crs-gen --encoder module.py` runs the encoder contract check without staging.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

GENERATOR_TEMPLATE = '''import random, struct

def generate(rnd):  # rnd is a random.Random instance
    return b"..."  # must return bytes

# or: def mutate(rnd, seed): return bytes(seed) + b"..."
'''
ENCODER_TEMPLATE = '''import struct

def encode(fields):  # fields is one dict from the metadata "examples" list
    return b"..."  # must return bytes
'''


def _check(path: Path, encoder: bool) -> str | None:
    from crs.src.encoder_manager import validate_encoder_source
    from crs.src.generator_manager import GeneratorValidationError, validate_generator_source

    try:
        (validate_encoder_source if encoder else validate_generator_source)(path)
    except (GeneratorValidationError, OSError) as exc:
        return str(exc)
    return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="crs-gen")
    parser.add_argument("script", type=Path, nargs="?")
    parser.add_argument("--work-dir", type=Path, default=Path("/work/agent/generators/pending"))
    parser.add_argument("--encoder", action="store_true",
                        help="check an encoder module (encode(fields)->bytes) without staging it")
    args = parser.parse_args(argv)
    if args.script is None:
        args.work_dir.mkdir(parents=True, exist_ok=True)
        print("\n".join(str(x) for x in sorted(args.work_dir.glob("*.done"))))
        return 0
    problem = _check(args.script, args.encoder)
    if problem:
        template = ENCODER_TEMPLATE if args.encoder else GENERATOR_TEMPLATE
        print(f"REJECTED {args.script}: {problem}\nExpected shape:\n{template}", file=sys.stderr)
        return 2
    if args.encoder:
        print(f"OK {args.script}")
        return 0
    args.work_dir.mkdir(parents=True, exist_ok=True)
    target = args.work_dir / args.script.name
    partial = target.with_name(target.name + ".partial")
    shutil.copy2(args.script, partial)
    os.replace(partial, target)
    marker = target.parent / f"{target.name}.done"
    marker_partial = marker.with_name(marker.name + ".partial")
    marker_partial.touch()
    os.replace(marker_partial, marker)
    print(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
