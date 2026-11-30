# Heap Overflow

Source pattern: Compare attacker-controlled count or length with allocated capacity; include terminators and multiplication overflow.

Controlled fields and boundary checks: Try zero, capacity-1, capacity, capacity+1; check the allocation size and write address.

## Seed generation

Write a `crs-generate` script that produces inputs targeting the allocation:
- **Length-prefixed fields:** Set declared length to `alloc_size + 1` while supplying that many bytes. For nested TLV/structs, overflow an inner length while keeping the outer container valid.
- **Strings near buffer boundaries:** Emit strings of exactly buffer size (no NUL room), size+1, and 2×size. Place multi-byte UTF-8 near the end — strlen ≠ byte-count is a frequent trigger.
- **Count × element_size:** If a count field controls `malloc(count * elem_sz)`, set count to `(UINT32_MAX / elem_sz) + 1` to wrap the product to a small allocation, then fill the full count of elements.
- **Realloc paths:** First record sets a small allocation; second record exceeds it. Ensure both records are valid enough that the parser reaches the realloc.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
