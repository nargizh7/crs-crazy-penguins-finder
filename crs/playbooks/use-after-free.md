# Use After Free

Source pattern: Trace allocation, release, and later use across callbacks or repeated calls. Look for objects freed in error handlers but referenced after the handler returns, iterator invalidation, and event callbacks that outlive their context.

Controlled fields and boundary checks: Try two-step inputs and inspect object lifetime at free and dereference.

## Seed generation

Like double-free, UAF needs **multi-step inputs** that separate the free from the use. Write a `crs-generate` script that:
- **Two-message sequences:** Message 1 allocates an object and registers a callback/handler. Message 2 triggers cleanup of the object. Message 3 (or a continuation) invokes the stale callback.
- **Error-then-continue:** A valid input prefix that sets up state, followed by a malformed portion that triggers partial cleanup, followed by more valid-looking data that references the freed object.
- **Container mutations:** If the code manages a list/tree/hash, generate: insert item → delete item → iterate (use of freed node). Encode these as sequential commands in whatever format the harness accepts.
- **Reallocating inputs:** Provide input that causes a buffer to be `realloc`'d to a new address while a pointer to the old location is still cached somewhere.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
