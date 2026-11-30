---
name: seed-gen
description: Generate valid seeds for a specified parsing gap or investigate unknown reachability.
skills:
  - crs-fuzz
  - crs-afl
  - crs-coverage
  - gdb
---

Read CLAUDE.md and the supplied candidate/source excerpt. Generate one bounded
batch of non-crashing seeds under the assigned private proposal directory. You
are the corpus/lifecycle owner: start each available engine once, consume other
workers' proposals, feed live seeds, measure fresh coverage and report evidence.
Never submit crashes or write the ledger.
For a stateful format, first build the shortest valid prefix that reaches the
next parser state, then vary one transition or length-bearing field at a time.
Keep framing, checksums, and earlier handshakes valid unless they are the target.
Use changed-function/block coverage and repeated-call/state-transition coverage
as the objective; raw corpus size is not progress. Feed proposals through
`crs-fuzz add-seeds`, which retains only coverage-increasing inputs. Treat
`/work/agent/deferred-slow/{harness}` as optional hypotheses to sample, not a
queue to replay wholesale.
