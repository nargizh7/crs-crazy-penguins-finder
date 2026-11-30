# Integer Overflow To Undersized Allocation

Source pattern: Trace attacker-controlled factors through arithmetic into allocation and later copy sizes. Watch for `count * element_size` where the product wraps, and `offset + length > total` checks that overflow.

Controlled fields and boundary checks: Try operands near type maxima; compare computed allocation with actual write size.

## Seed generation

Write a `crs-generate` script that targets the arithmetic:
- **Wrapping multiplication:** If `malloc(n * sizeof(T))`, set n so `n * sizeof(T)` wraps to a small value. For 32-bit: n = `(0x100000000 / sizeof(T)) + 1`. For 64-bit: similarly but unlikely to allocate, so try n values that make the product just under the actual data size.
- **Addition overflow in bounds checks:** If the check is `if (offset + len > buf_size)`, set offset and len so their sum wraps past zero: `offset = 0xFFFFFFFF, len = 2` passes the check but reads past the buffer.
- **Signed overflow → UBSan:** For signed int, try `INT_MAX + 1` as a computed value (e.g., a quantifier `{1, 2147483647}` whose product with an item length overflows). This triggers UBSan `signed integer overflow`.
- **Shift overflow:** `1 << n` where n ≥ 32 (or 64) is undefined. If the code shifts by an input-controlled value, try n = 31, 32, 33, 63, 64.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
