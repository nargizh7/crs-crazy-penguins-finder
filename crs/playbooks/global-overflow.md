# Global Overflow

Source pattern: Trace indices and lengths into global arrays; distinguish static capacity from logical count. Look for `static char table[256]` accessed by `table[input_byte]` where the byte is signed, or fixed-size global buffers filled by unbounded input.

Controlled fields and boundary checks: Try index/count boundaries and inspect the actual global object bound.

## Seed generation

Write a `crs-generate` script:
- **Index-based:** If a global array is indexed by input, supply indices at and past the array bound. For `char` indices, supply bytes 0x7F (127), 0x80 (-128 signed), and 0xFF (255 or -1 signed).
- **Table overflow:** If the code fills a fixed global buffer from input, supply input longer than the buffer. If there's a static counter `count++` used as index, generate input with more items than the table capacity.
- **Static state accumulation:** If each call to the harness accumulates into a global (rare in fuzzing, but some harnesses reuse state), the first few inputs fill the buffer normally, and the last one overflows.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
