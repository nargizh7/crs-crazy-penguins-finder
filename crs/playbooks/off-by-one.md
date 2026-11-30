# Off-By-One

Source pattern: Compare loop bounds, allocation sizes, and index limits for ≤ vs < errors. Classic patterns: `for (i = 0; i <= n; i++)` writing n+1 elements into an n-element buffer, `malloc(strlen(s))` missing the +1 for NUL, and fence-post errors in pointer arithmetic.

Controlled fields and boundary checks: Try exact-boundary inputs: length = capacity, length = capacity+1, and length = capacity-1.

## Seed generation

Write a `crs-generate` script:
- **Exact-fit strings:** Produce a string whose length is exactly the destination buffer size, so `strcpy` writes the NUL terminator one byte past the buffer. Read the source to find the exact buffer size.
- **Count = limit:** If the code allocates `n` slots and loops `i <= n`, supply exactly `n+1` items so the loop writes one past.
- **Null terminator placement:** For formats where a NUL signals end-of-data, place the NUL at offset buffer_size - 1 (fits), buffer_size (off-by-one), and omit it entirely.
- **Nested group/bracket counting:** If the code counts open/close pairs (parentheses, brackets, XML tags), produce input with exactly `MAX_DEPTH` nesting — the counter reaching MAX_DEPTH may index past an array of size MAX_DEPTH.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
