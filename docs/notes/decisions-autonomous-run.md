# Decisions of the autonomous run (2026-10-31)

Julian asked for a long run without questions: research, implement, and note the decisions here, section by
section. Branch `scale`, committed locally, nothing pushed. Real proofs stay skipped (executor and stand-in only),
as asked earlier. Numbers carry the usual labels: measured, derived, estimated.

## 1. Guest cycles
Goal: cut the cycles per transfer, since proving is what bounds throughput and machines (11.4 Metal-seconds per
transfer before this section). Profile first (`RISC0_PPROF_OUT`, `go tool pprof`), then remove the top item, then
profile again. All numbers are measured with `bridge/measure/guest_cycles.py` on identical inputs (transfers
between distinct accounts of a 16,000-account tree, D = 24); per transfer = (batch − empty batch) / m.

| Stage | Per transfer, m = 256 | m = 1,024 | Commit |
|---|---:|---:|---|
| Before the batch signature check | 463,459 | 467,593 | 94a46a2 |
| Batch signature check | 302,200 | 296,232 | 9c95028 |
| Level-by-level tree root | 135,260 | 125,448 | this section |
| lift_x hints, in-place MSM, limb digits | 61,384 | 54,166 | this section |

−82% at 1,024 transfers against 9c95028; −88% against 94a46a2. The empty batch stays at 49k cycles.

- **Tree root, level by level.** The old `AccountTree` kept a `BTreeMap` of nodes per level and recomputed the
  whole path of a leaf on every `set`: a transfer rehashed two full paths, a batch that touched one leaf several
  times rehashed it each time, and copying the maps showed up as memcpy. Now `set` only writes the leaf, and `root()`
  hashes the touched part once, level by level, taking the other child from the witness (binary search) or the empty
  subtree. The witness semantics are unchanged: nodes on touched paths are ignored as before, the root stays a
  function of the touched leaves and the off-path siblings, and the settle leaf still checks it against the head.
  `root()` runs twice per batch (old and new root). Decision: keep the witness format; the gain needed no input
  change. −58% on its own.
- **lift_x hints.** After the tree, the two BIP 340 lift_x square roots per signature were 41% of the guest
  (28.9k cycles each). The host now runs the batch natively once, records the y of every lifted point (each
  signature's R, each key's P at first use) and passes them as a second input frame; the guest checks y < p,
  y even and y² = x³ + 7 instead. Decisions:
  - A separate frame, not part of the batch input: the input format, `ledger.py` and the native runs stay as they
    are, and the hints are a prover-side aid only. `bridge-host exec <input> [hints]` takes wrong hints for tests.
  - Soundness: x has exactly one even y on the curve, so a hint either yields lift_x(x) or makes the batch check
    fail, which makes the guest panic (no receipt). It can never make a bad signature pass. Surplus hints are
    ignored, a missing one fails.
  - Forced requests keep the plain `verify_schnorr` with its square root: a request with an invalid key must be
    skipped, not fail the batch, and no hint exists for an x off the curve.
  - New difftest cases (HINT): odd y for R and for P, y off the curve, two hints swapped, one missing, none, a surplus
    one. The guest rejects all wrong ones while the native run accepts; 55/55 pass.
- **In-place MSM and limb digits.** The profile then showed memcpy at 35%: RISC Zero's affine points are 68 bytes and
  `add` returned them by value into a fresh identity, then into the bucket. `Pt::add`/`dbl` now write in place (one
  copy left, of the left operand), the buckets are allocated once, and the digits are cut from 64-bit limbs instead
  of a loop over 256 bits per scalar. −15% and −10%.
- **What is left** (profile at 256 transfers, 15.8M cycles): point additions 33%, memcpy 23% (mostly the remaining
  operand copy), SHA-256 9%, tree 13%. Further levers, not done: GLV (halves the 256-bit key scalars), a raw call to
  the bigint2 add without the operand copy (needs RISC Zero's blob, which the crate keeps private), and a bigger
  batch. Decision: stop here; the next large factor is the prover, not the guest.
- **Derived:** 54k cycles per transfer is 2.1 Metal-seconds on an M4 Pro (11.4 before, same seconds per cycle), so
  one machine proves about 41,000 transfers a day, and L1 parity (10.8 TPS) needs about 23 M4 Pros instead of 123.
