# Overlapping Copy

Source pattern: Check whether source and destination regions can overlap and whether copy length is controlled. `memcpy` with overlapping src/dst is undefined; `memmove` is safe. Look for in-place transformations, buffer compaction, and shift operations.

Controlled fields and boundary checks: Try shifts around zero and object length; inspect both pointer ranges.

## Seed generation

Write a `crs-generate` script:
- **Self-referencing offsets:** If the format has an offset field that points into the same buffer (e.g., "data starts at offset N"), set N so source and destination overlap: N = 1 (almost complete overlap), N = dest_size - 1 (1-byte overlap), N = 0 (complete overlap).
- **In-place decompression/decoding:** If the code decodes data in-place, supply input where the decoded output is longer than the encoded form — the write pointer catches up to and overtakes the read pointer.
- **Repeated copy with moving source:** If the code copies records in a loop where both src and dst advance but at different rates, construct enough records that they converge.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
