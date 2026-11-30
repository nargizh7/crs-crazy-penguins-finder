# Type Confusion

Source pattern: Trace type tags, union fields, and polymorphic dispatch where the stored type can disagree with how it is read. Look for: tagged unions where the tag can be set to one type while the data is another, variant records, and `void*` casts without validation.

Controlled fields and boundary checks: Set the type tag to each valid type while keeping the data unchanged; try tag values outside the valid enum range.

## Seed generation

Write a `crs-generate` script:
- **Tag/data mismatch:** If the format has a type indicator (byte, enum, magic number) followed by typed data, set the tag to "type A" but fill the data with "type B" structure. E.g., tag says "integer" but data is a string pointer — the code reads 4 bytes as an address.
- **Out-of-range type tags:** Supply type values beyond the switch/case range. If valid types are 0-5, try 6, 255, -1. The default case may skip validation.
- **Union field reinterpretation:** If a union has a `float` member and an `int` member, supply data valid as float but meaningless as int (or vice versa), and trigger a code path that reads the wrong member.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
