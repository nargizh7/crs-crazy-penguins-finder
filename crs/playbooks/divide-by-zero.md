# Divide By Zero

Source pattern: Trace input-controlled values into divisors. Watch for: parsed counts used as `total / count`, stride/element-size fields in `offset / stride`, and normalized ratios where the denominator comes from input.

Controlled fields and boundary checks: Set the denominator field to 0 and also to -1 (INT_MIN / -1 is undefined).

## Seed generation

Write a `crs-generate` script:
- **Zero in denominator fields:** If the format has a "count", "stride", "block size", "samples per frame", or similar field used as a divisor, set it to 0.
- **Computed zero:** If the divisor is `a - b`, set a = b so the result is 0.
- **INT_MIN / -1:** This is signed integer overflow (undefined behavior, caught by UBSan). Supply both values where a signed division occurs.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
