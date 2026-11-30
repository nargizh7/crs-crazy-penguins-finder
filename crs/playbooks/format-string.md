# Format String

Source pattern: Trace user-controlled data into printf-family format arguments. Look for `printf(user_data)`, `syslog(priority, user_data)`, `snprintf(buf, sz, user_data)`, and any function that accepts a format string where the format is not a compile-time literal. Also check `err()`, `warn()`, logging macros, and custom printf wrappers.

Controlled fields and boundary checks: Supply `%s%s%s%s%s%n` and `%x` sequences in user-controlled fields.

## Seed generation

Write a `crs-generate` script:
- **Classic format strings:** Supply `%s%s%s%s%s%s%s%s` (crashes by reading stack garbage as pointers), `%n%n%n%n` (writes to stack addresses), `%99999x` (enormous output).
- **Embedded in valid structure:** If the input is structured (JSON, XML, binary), place the format string in a value field that gets passed to a logging or error-message function. E.g., a filename, username, error description, or comment field containing `%s%x%n`.
- **Width/precision abuse:** `%*d` reads an extra int from the stack. Supply many `%*d` sequences to walk up the stack.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
