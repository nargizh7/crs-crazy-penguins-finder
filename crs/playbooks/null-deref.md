# NULL Pointer Dereference

Source pattern: Trace allocation or lookup return values through paths that skip the NULL check. Look for: malloc/calloc without NULL check, `find(key)` result used directly, optional struct members accessed unconditionally, and error handlers that receive NULL context pointers.

Controlled fields and boundary checks: Try empty inputs, missing required fields, and inputs that trigger allocation failure paths.

## Seed generation

Write a `crs-generate` script:
- **Missing/empty fields:** If the code expects a required field in the input (a key in JSON, a tag in binary TLV, an element in XML), omit it entirely. The lookup returns NULL, and code that dereferences it crashes.
- **Zero-length allocations:** Supply a count or size of 0 so `malloc(0)` returns NULL (implementation-defined). Follow with code that dereferences the result.
- **Error-path NULL:** Trigger a parse error early (malformed header, bad magic number) so that a context pointer is never initialized, then ensure the error handler tries to use it.
- **Optional-to-required:** If a struct has an optional sub-object, omit it so the pointer stays NULL, then trigger a code path that accesses it without checking.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
