# Reachable Assertion / Abort

Source pattern: Find `assert()`, `abort()`, `__builtin_unreachable()`, and defensive checks that terminate the process on "impossible" conditions that an attacker can actually reach. ASan reports these as `SIGABRT` or `SEGV on unknown address`.

Controlled fields and boundary checks: Supply inputs that violate the programmer's assumption encoded in the assert.

## Seed generation

Write a `crs-generate` script:
- **Duplicate/collision inputs:** If an `abort()` is guarded by "this should never be equal" (e.g., duplicate entries in a sorted table), supply two identical records.
- **Enum exhaustion:** If a switch has a `default: abort()`, supply a value outside the handled range for the discriminant field.
- **Invariant violation:** If `assert(ptr != NULL)` guards a post-condition, trigger the allocation failure that makes ptr NULL (see null-deref). If `assert(len > 0)`, supply a zero-length input.
- **Comparison function contracts:** If a sort comparison function aborts on unexpected equality, supply elements that compare equal by the comparison's metric.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
