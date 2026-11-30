# Invalid Free

Source pattern: Check whether a pointer is borrowed, interior, stack-owned, or allocated by a different owner. Look for `free(ptr + offset)`, `free(stack_local)`, and conditional allocations where only some paths actually malloc.

Controlled fields and boundary checks: Try paths that alter pointer origin; inspect allocation and free provenance.

## Seed generation

Write a `crs-generate` script:
- **Conditional allocation paths:** If the code does `if (flag) ptr = malloc(n); else ptr = buf;` then later always `free(ptr)`, generate input where `flag` is false — freeing a stack/static pointer.
- **Interior pointers:** If the code advances a pointer (`ptr += header_len`) then frees the advanced pointer, supply header_len > 0 so `free` receives a non-base address.
- **Ownership confusion:** If two code paths can both free the same pointer, supply input that exercises both (similar to double-free but the second free may be in a destructor or cleanup handler).

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
