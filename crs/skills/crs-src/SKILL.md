---
name: crs-src
description: Ask the Finder's precomputed program facts — where a function is defined, who calls it, what it calls, and the static route from harness {harness} to it — instead of grepping the tree.
---

# Program facts, not grep

```bash
crs-src roots                 # functions the harness calls directly
crs-src chain FUNCTION        # harness -> ... -> FUNCTION (shortest static route)
crs-src def FUNCTION          # file:line-line and the body (first 60 lines)
crs-src callers FUNCTION      # who calls it
crs-src callees FUNCTION      # what it calls (in-project)
crs-src reach FILE:LINE       # enclosing function + its route
```

Start every site investigation with `crs-src chain` and `crs-src def`. The
graph was built at boot from the project sources; answers cost milliseconds and
are capped, so they never flood the context. A name that is unknown comes back
with close matches — pick one, do not guess.

A route reported as **unknown** means the static graph found no direct call
path (a function pointer, callback table, or macro is likely). That is not
"unreachable": find who stores the function's address, or use
`crs-coverage --trace-input FILE --trace-functions a,b,c` to see what an input
actually executes.

After a candidate input does not crash, do not re-read the code first: run
`crs-coverage --trace-input <file> --trace-target FUNCTION`. It names the first
function on the route the input never executes; fix that step, then retest.
