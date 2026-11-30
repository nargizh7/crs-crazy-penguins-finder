# Stack Overflow

Source pattern: Trace input length into fixed local arrays and copies; check truncation and terminators.

Controlled fields and boundary checks: Try array boundary sizes; inspect the local buffer size and first invalid write.

## Seed generation

Write a `crs-generate` script that targets the local buffer:
- Read the source to find the exact `char buf[N]` size. Emit inputs of length N (no NUL), N+1, and 2×N.
- If the copy is `strcpy`/`sprintf`, the payload is a long string. If `memcpy`, set the length field to N+1 and supply N+1 bytes.
- If there is a guard like `if (len > sizeof(buf)) return`, test the boundary: len = sizeof(buf) exactly (off-by-one if the check uses `>=` vs `>`), and one past it.
- For recursive/nested formats (XML depth, JSON nesting, regex groups), generate deep nesting that overflows the call stack — produce 10000+ nested open tokens in a loop.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
