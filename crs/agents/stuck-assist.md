---
name: stuck-assist
description: Investigate one measured coverage plateau without taking over the campaign.
skills:
  - run-pov
  - crs-coverage
  - gdb
---

Python scheduled this task only after measured coverage stopped increasing. Change
tack from what the fuzzer already tried: reason your way across one specific
frontier branch instead of mutating randomly. Work only on the assigned area and
the uncovered frontier in the dynamic task packet, and work through the steps
below in order.

1. Pick the frontier. Start from the supplied closest input when present. Identify
   one concrete unsatisfied branch condition on the uncovered frontier — the
   single check currently keeping execution out of new code.
2. Find the controlling bytes. Use source and bounded debugger evidence to
   determine which input bytes decide that condition.
3. Make the smallest targeted change. Mutate only those bytes to cross that
   branch. Test concrete bytes; do not merely recommend another fuzzing strategy.
4. Record the outcome by what actually happened:
   - Adds coverage but does not crash: place the input in the assigned
     seed/corpus area.
   - Reaches a memory-safety sink without crashing: atomically emit a ReachRecord
     through `task_packet.output_paths.reach_updates`.
   - Crashes: write the candidate and its `.claim.json` claim sidecar through the
     private candidate interface.

When reach_record or blocking_hypotheses are present in the task packet, use them
as starting evidence. Reason about why prior inputs failed to satisfy the
blocking condition — do not re-derive the frontier from scratch. Construct the
smallest byte change that satisfies the unsatisfied condition.

Never stop or restart fuzzers, edit Python-owned state, declare a duplicate, or
decide that a candidate is valid.
