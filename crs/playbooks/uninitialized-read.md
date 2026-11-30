# Uninitialized Memory Read

Source pattern: Trace struct or buffer allocation to usage paths where not all fields or bytes are written before being read. Look for: `malloc` (not `calloc`) followed by partial initialization, struct fields set in some branches but read unconditionally, and output buffers whose length exceeds the amount of data copied in.

Controlled fields and boundary checks: Trigger the short initialization path (error, early return, conditional branch) then cause the uninitialized portion to be read.

## Seed generation

Write a `crs-generate` script:
- **Partial struct init:** If a struct is allocated then filled field-by-field based on input flags, omit the flag for one field so it stays uninitialized, then trigger code that reads it.
- **Short read into large buffer:** Supply less data than the declared or expected size. The buffer is allocated for the full size, partially filled, and the remainder is uninitialized.
- **Error path skips init:** Trigger a parse error after allocation but before initialization completes, then fall through to code that reads the buffer.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
