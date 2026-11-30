# Double Free

Source pattern: Trace ownership changes and cleanup paths that can free the same pointer twice. Look for free() without NULL-assignment, error-path cleanup that re-enters a cleanup already done, and shared pointers released by both caller and callee.

Controlled fields and boundary checks: Try error and success transitions; inspect both free call sites.

## Seed generation

Double-frees almost always require **multi-step or stateful inputs** — a single flat payload rarely triggers both frees. Write a `crs-generate` script that:
- **Constructs a multi-phase conversation:** Phase 1 allocates and succeeds (sets the pointer). Phase 2 triggers the error path that frees it but doesn't NULL it. Phase 3 re-enters the same code path, hitting the dangling pointer.
- **Protocol handshakes:** If the harness implements a protocol (SSH, TLS, HTTP/2), build a valid multi-message sequence where a malformed message mid-stream triggers cleanup without full teardown. The key is: the input bytes must encode multiple sequential protocol messages, not just one.
- **Error injection at specific offsets:** Copy a valid seed from the corpus, then corrupt a specific field (e.g., truncate a length-prefixed value to make a copy fail) so the error path runs while prior state is still live.
- **Rekey / renegotiation / reconnect:** If the code has a "start over" path that reuses the session object, trigger it — the second init frees resources from the first without checking.

### SSH harness specifics (`ssh2_client_fuzzer`)
The harness sends fuzz data as **server responses** via a socketpair. Seeds must look like what an SSH server sends. Build seeds ≥ 2 KB:
1. Version banner: `SSH-2.0-X\r\n`
2. KEXINIT (type `\x14`): 16-byte cookie + algorithm name-lists + `\x00` (no first-kex-follows) + `\x00\x00\x00\x00` (reserved)
3. KEXDH_REPLY (type `\x1f`): host key blob + server DH public + signature
4. NEWKEYS (type `\x15`)
5. **Second KEXINIT** (rekey): repeat step 2 — this triggers the rekey path where the double-free lives
6. Corrupt the second KEXDH_REPLY so `_libssh2_copy_string` fails, leaving `session->server_hostkey` dangling

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
