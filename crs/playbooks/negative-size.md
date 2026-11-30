# Negative Size

Source pattern: Trace signed parsed lengths through conversion to size_t or pointer arithmetic. Look for `int len = read_int(input)` followed by `malloc(len)` or `memcpy(dst, src, len)` — when len is negative, the cast to size_t creates a huge value.

Controlled fields and boundary checks: Try negative one and minimum signed value; inspect converted size.

## Seed generation

Write a `crs-generate` script:
- **Binary length fields:** Write `0xFFFFFFFF` (-1 as signed 32-bit) into any 4-byte length field. Also try `0x80000000` (INT_MIN). For 16-bit fields: `0xFFFF` and `0x8000`.
- **Text-to-int paths:** If the parser reads a number from text (`atoi`, `strtol`), supply `-1`, `-2147483648`, and very large negatives.
- **Subtraction underflow:** If the code computes `remaining = total - consumed`, supply inputs where consumed > total so remaining goes negative. Set the total length field just below the sum of sub-element lengths.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
