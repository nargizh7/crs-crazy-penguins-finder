# Resource Exhaustion / DoS / ReDoS

Source pattern: Trace algorithmic complexity: nested loops whose iteration count is input-controlled, regex patterns with catastrophic backtracking, recursive descent without depth limits, and hash collisions that degrade to O(n²). The sanitizer signal is a **timeout**, not a memory error.

Controlled fields and boundary checks: Try large counts, deep nesting, and pathological patterns.

## Seed generation

Write a `crs-generate` script:
- **Regex catastrophic backtracking (ReDoS):** If the code compiles user-supplied regex, supply patterns with cascading quantifiers: `(a+)+$`, `(a*)*b`, `.*+*+*+`. If a validator blocks repeated same-char quantifiers (`**`, `++`), use alternating operators (`*+`, `+*`, `?+`).
- **Deep nesting (stack exhaustion):** For recursive parsers, generate 100000+ levels of nesting in a loop. For XML: `<a>` × 100000 + `</a>` × 100000. For JSON: `[` × 100000 + `]` × 100000.
- **Quadratic blowup:** If the code appends to a string/list in a loop without pre-allocation, supply many small items. For hash tables, supply keys that hash to the same bucket.
- **Infinite loop:** If the code has a `while` loop bounded by a length field, supply length = 0 when the loop decrements it as unsigned (wraps to UINT_MAX).
- **Magic database ReDoS:** If the harness loads a magic database file, embed regex patterns with evil backtracking in a `regex`-type magic entry.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
