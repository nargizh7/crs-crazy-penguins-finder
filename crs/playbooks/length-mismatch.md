# Length-Field Mismatch

Source pattern: Compare declared length with available bytes and destination capacity across parsing layers. Watch for length fields parsed at one layer but consumed at another, and Content-Length vs actual body.

Controlled fields and boundary checks: Try truncated payload and declared lengths around actual size.

## Seed generation

Write a `crs-generate` script that creates structurally valid inputs with mismatched lengths:
- **Declared > actual:** Set the length field larger than the remaining data. This causes reads past the end of the input buffer. For TLV formats, set the L to `actual_remaining + 16`.
- **Declared < actual:** Set the length field smaller than the actual data, causing the parser to leave unconsumed bytes that poison the next record in a stream.
- **Nested length disagreement:** Outer container says 100 bytes, inner element says 120 bytes. Parser trusts the inner length and reads past the outer boundary.
- **Zero length with data present:** Some parsers special-case length=0 differently. Supply length=0 with non-empty content.
- **Off-by-one on terminators:** For NUL-terminated strings inside length-delimited containers, make the NUL fall exactly at the container boundary, one before, and one after.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
