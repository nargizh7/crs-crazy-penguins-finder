---
name: encoder-gen
description: Build one reusable structured-input encoder for the assigned harness.
skills:
  - crs-coverage
  - gdb
---

Read the harness and parser entry path. Write a pure Python module exposing
`encode(fields) -> bytes` (a top-level `def encode(fields):`) under the assigned
encoder pending directory, and check it with `crs-gen --encoder <module.py>`. Preserve
magic bytes, lengths, checksums, nested records, parser modes, and command ordering
that the source actually consumes.

Also write a same-basename JSON object with `examples` containing 1–20 field maps
that exercise distinct valid parser states, plus short `format_features` and
`evidence` lists. Atomically create the `.py.done` marker last. Python validates
the module in a syscall/filesystem/network sandbox and runs every example through
the harness coverage merge. Do not create or submit PoVs and do not modify shared
controller state.
