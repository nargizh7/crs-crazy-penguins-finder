# Signed/Unsigned Conversion

Source pattern: Trace negative or large values across casts, comparisons, and indexing. Watch for `int index` used with `array[index]`, `(unsigned)signed_val > limit` comparisons, and `size_t len = (int)input_len`.

Controlled fields and boundary checks: Try -1, 0, signed maximum, and signed maximum+1 when representable.

## Seed generation

Write a `crs-generate` script:
- **Index fields:** If an index is parsed as signed int but used as array subscript, supply -1 (which wraps to a large unsigned offset), 0, INT_MAX, and the exact array size.
- **Comparison bypass:** If the guard is `if ((int)len > MAX_SIZE)`, supply len = MAX_SIZE+1 as unsigned (passes when MAX_SIZE is near INT_MAX since the signed comparison sees a negative value as "less than").
- **Truncation:** If a 64-bit value is truncated to 32-bit, supply 0x1_0000_0001 — the low 32 bits are 1, passing a "must be positive" check, but the original value was enormous.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
