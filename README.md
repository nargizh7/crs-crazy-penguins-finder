# Crazy Penguins Finder CRS

Bug-finding CRS from the Crazy Penguins team (CRC@CSAW 2026 Finals). It
discovers crashing inputs (PoVs) in C/C++ and JVM targets by combining
LLM-guided source analysis with AFL++ fuzzing.

Built on the **Claude Code CLI** as the agent runtime (it plans, reads source,
edits files, and runs tools). The `final` configuration routes the agent to
**DeepSeek V4.1 Flash** through a LiteLLM proxy.

## Repository layout

- [`oss-crs/crs.yaml`](oss-crs/crs.yaml) — component manifest (type, build
  phases, resources) that OSS-CRS reads.
- [`crs/src/`](crs/src) — Python engine: per-task model routing, the agent
  driver, and the fuzzing supervisor.
- [`crs/entrypoint/`](crs/entrypoint) — container entrypoints; `run_crs.py` is
  the default.
- [`crs/agents/`](crs/agents) and [`crs/playbooks/`](crs/playbooks) — agent
  prompts and per-bug-class strategies.
- [`builder/`](builder) — compiles the target under AFL, coverage, debug, and
  CodeQL instrumentation.
- [`corpora/`](corpora) — seed inputs and fuzzing dictionaries.
- [`tests/`](tests) — unit, regression, integration, and stress tests.

## Usage with OSS-CRS

This CRS is registered in the
[OSS-CRS registry](https://github.com/ossf/oss-crs). To use it, reference
`crs-crazy-penguins-finder` in your compose file:

```yaml
crs-crazy-penguins-finder:
  cpuset: "0-11"
  memory: "64G"
```

Then run:

```bash
uv run oss-crs prepare --compose-file <compose-file>
uv run oss-crs build-target --compose-file <compose-file> --fuzz-proj-path <fuzz-proj-path>
uv run oss-crs run --compose-file <compose-file> --fuzz-proj-path <fuzz-proj-path> --target-harness <harness>
```

See the [OSS-CRS documentation](https://github.com/ossf/oss-crs) for details.
