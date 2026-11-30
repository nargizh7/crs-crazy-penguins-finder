# Second-Call Lifetime

Source pattern: Trace retained state between calls, resets, callbacks, and error cleanup. Look for init/shutdown cycles, session reuse, and functions that assume fresh state but get re-entered.

Controlled fields and boundary checks: Try two related inputs in one process; inspect state before the second call.

## Seed generation

Stateful bugs need the input to encode **multiple operations on the same object**. Write a `crs-generate` script that:
- **Protocol replay sequences:** Build valid-then-reset-then-replay message sequences. E.g., a complete handshake followed by a renegotiation that hits uncleared state from round 1.
- **Session reuse:** If the harness allocates a session once and processes multiple inputs (common in CLI harnesses), concatenate two payloads separated by the format's delimiter (newline, NUL, length prefix).
- **Error-recovery paths:** First input succeeds and sets state. Second input triggers an error that cleans up SOME state. Third input assumes everything was cleaned up but hits leftovers.
- **Configuration toggle:** If the code has modes (e.g., `set_option()` then `process()`), generate: set option A → process → set option B → process. State from A may leak into B's processing.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
