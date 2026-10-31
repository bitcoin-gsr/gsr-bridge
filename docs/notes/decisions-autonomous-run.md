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

## 2. Q13 aggregation guest

Goal: replace the stand-in under V (SPEC §5.1) with a real proof that covers several settlements.

- **Composition, not a re-execution.** `aggregate.rs` takes records `image_id ‖ pi` and calls `env::verify` for each:
  an assumption the prover resolves with that settlement's succinct receipt. It commits `H(image_id ‖ pi)`, the
  claim the certificate leaf recomputes, so no covenant changed. Decision: the image ID is in the input, not a
  constant, so one aggregation image serves every module and code version, as V's leaf already assumed.
- **Measured with real proofs**, although real proving was paused earlier: two small settlements (an empty batch
  and 16 transfers) and their aggregation take 3 min 51 s on CPU (the aggregation and the resolution of two
  assumptions: 31 s; the padded re-proof: 5 s). The run is small and checks what the stand-in cannot: that the
  generated verifier for the aggregation image accepts a composed receipt. V through the real `verify2` leaf is
  307,896 WU and passes the gsr-net consensus code (1.85G of a 3.08G varops budget). V with one claim altered or
  two claims swapped fails (`measurements/zkproof_shared_v.json`).
- **Code.** `build_verify(m, vscript)` puts the verifier's proof items in place of osig and ends with the journal
  digest above them, as the settle leaf does. `use_shared_verifier(vscript)` rebuilds V's leaves and, since
  `cert_auth` embeds `VERIFY_ROOT`, the head leaves. `Prover.verifier_tx(..., proof=items)`. The host's
  `prove` and `agg-prove` share `write_padded`.
- **Cost per claim** in the aggregation guest: 18,337 cycles for two (one segment). The resolution step (one
  recursion proof per settlement) dominates; at m = 32 it is estimated at ≈ 32 recursion proofs, minutes on CPU.
- **Not done:** a regtest run where V's certificates are spent by real settlements of two bridges. The offline suite
  covers that path with the stand-in, and the real V leaf is the same script with the verifier in place of the CSFS.

## 3 and 4. Q11 mass exit, and rescue after a freeze

The plan had two items: batched exits (Q11) and a `rescue` option after a freeze. One design answers both.

- **Rescue = settle_any on the frozen pool.** After a freeze the tree sits in F. A new F leaf `rescue` lets anyone
  with a proof settle a batch on F: users' signed withdrawals (and transfers, e.g. a tip to the prover) through the
  same guest, payouts as outputs, F' with the rest. No new guest, no new message format, no new proof system.
- **Why not batched Script exits first.** A Script exit costs 2,753 WU, mostly a Merkle path and a signature. Batching
  k leaves of one subtree shares the upper path and the transaction overhead: about 850 WU per exit (estimated),
  3×. A proof removes the path and the signature from the chain altogether: 175 WU per exit, measured, 16×. Both
  need users to sign; only the proof needs a prover. Decision: build rescue; keep single Script exits as the
  no-prover fallback; batched Script exits stay open in Q11.
- **seq = ffffffff in a rescue's T_rest.** The settle leaves take seq from the head, which never reaches 2^32 − 1,
  so a rescue proof cannot settle a head, and a settlement proof cannot rescue. Deposits and requests are absent,
  so dep_hash = req_hash = H("") are constants of the leaf.
- **F's taptree is [exit, [split, rescue]].** The exit keeps its one-hash control block. F_ROOT now embeds the
  verifier, so `use_verifier` rebuilds the rescue leaf, F_ROOT (`accounts.set_framework_leaves`) and the freeze
  leaves, which embed F_ROOT.
- **No lineage.** A fake F (anyone can pay to the F form) can only pay out its own value, as for Script exits.
- **Depth is not in T_rest.** A proof for another depth would need a leaf hash equal to an internal node's hash;
  leaves and nodes are domain separated (00 / 01). Splits make indices local, so rescue the whole-tree F.
- **Griefing.** A Script exit that lands first changes F and invalidates a pending rescue proof; anyone with a leaf
  can delay a rescue by a block per exit they pay for. Accepted: each delay costs the griefer an exit's fee and
  their own leaf leaves the pool.
- **Measured** (`bridge/measure/rescue.py`, stand-in, the 1,024-exit one through the gsr consensus code): 175 WU per
  exit, 3 B of DA per exit (the payout output is the rest), 45.8k guest cycles per exit (1.8 Metal-seconds).
  Derived: 21,037 exits per block with the real verifier, 1M accounts in 47.5 blocks instead of 690; 524 exits
  in a 400 kWU rescue.
- **Tests:** 7 offline cases (a rescue with a tip to the prover, the last rescue that empties the pool, a payout cut,
  F' leaking value, F' with another root, a settlement proof of the same batch, a stale proof after a Script exit).
- **Idea, not built:** migrate instead of exit. A rescue whose output is the head of a new bridge with the same
  tree (a new operator) costs O(1) for all users, not O(users). It needs a rule for who may become operator;
  a hostile successor can only censor, and the freeze path stays.

## 5. Q9 request and deposit caps, Q14

- **Caps rise from 32 to 256** per settlement for deposits and requests, through a two-level macro loop (an outer
  macro runs the loop body 32 times and is skipped as a whole once every record is read; the leaf calls it 8 times).
  The settle leaves grow by 198 B.
- **Why 256 and not 1,024.** gsr-net unrolls macros before execution and charges the unrolled script: each slot costs
  about 37k varops whether used or not (measured: 11.6M → 19.9M varops for 32 → 256 deposit slots). The budget is
  10,000 varops per WU, so 2 × 1,024 slots need about 76M varops, more than a small settlement has (45M at
  4.9 kWU); it failed with VAROP_COUNT. With 2 × 256 slots the smallest settlement (a shared one, 4.7 kWU) uses 26M
  of 43M. Settlements with the real verifier have 1.2G of headroom, so a wider tier is possible later as separate
  leaves; decision: one tier, no extra leaves.
- **Measured** (gsr consensus code, stand-in verifier): 256 deposits in one settlement 205 kWU (789 WU each),
  256 requests 274 kWU (1,054 WU each). With the verifier both exceed the 400 kWU policy limit and fit a block.
- **Effect:** forcing a freeze by request spam needs RMAX·K processed bonds: 3.7 BTC at K = 144 and
  REQ_MIN = 10,000 sat, from 0.46 BTC. Deposits: 36,864 per day per bridge, from 4,608.
- **Proving cost of spam:** a request's signature is still checked alone (280k cycles), so 256 requests are 72M
  cycles, ≈ 46 Metal-minutes per settlement; their bonds (2.56M sat) pay the operator. Batch-checking requests
  would need a proof that an x is off the curve for invalid keys (a hint z with z² = −(x³ + 7) shows x³ + 7 is
  a non-residue, as p ≡ 3 mod 4); not done.
- **Q14** needs nothing new: one V certifies consecutive settlements of one bridge in one block (S2 spends S1's head
  and the second certificate). New offline cases: V for two consecutive settlements, S1, S2. Across blocks a proof
  cannot cover a future settlement; a longer cadence is the only lever there.

## 6. A second module

- **Intmax2 style: designed, not built** (`docs/notes/intmax-style-module.md`). It saves ≈ 4× of on-chain data per
  payment against the compact rollup (≈ 3 B per sender against 11.2 B per transfer) and halves the operator's
  proving per payment, but users must keep their data and prove every incoming payment, the state is no longer
  reconstructible from the chain, and forced withdrawals would need a 220 kB receipt on chain. Its soundness rests
  on the completeness of each sender's history in its balance proof; that needs a spec and a review, and a quick
  prototype would likely be unsound. Decision: document the design and its costs, build nothing.
- **Notes: the second module, on a new branch `privacy`** (section 8). Ekrem's privacy-rollup (gsr-stark-verifier,
  branch `sha256-notes`) already has the trees, the join-split and the encrypted notes, but no peg: no forced
  requests, no freeze, no exit. Plugging notes into the framework gives them all three.

## 7. Rescue with a certificate (`rescue_shared`)
The notes module (section 8, branch `privacy`) exits only through `rescue`, which made a gap visible: a lone
leaver paid the whole verifier, 308,492 WU for one exit.

- **Built:** a frozen-pool leaf `rescue_shared` (inputs `[F, certificate, sponsor]`) and a certificate leaf
  `with_frozen` (SPEC §5.1, §7.4). A lone exit is 3,290 WU (measured, stand-in V, gsr consensus code) plus a share
  of V: 13,220 WU at 32 claims (derived), 23× less.
- **No circular roots.**
  - `CERT_ROOT` must embed `F_ROOT` (`with_frozen` checks F at input 0), so `rescue_shared` cannot embed
    `CERT_ROOT`.
  - It takes the config as a witness item, checks `H(config) = fstate[0:32]` (the bid) and reads `CERT_ROOT`
    there, as the shared settle leaves read it from the head's config.
- **Griefing.** A spent certificate is gone, so it must not be spendable outside its rescue.
  - `with_frozen` requires this bridge's F form at input 0 and is never the last input.
  - F's other leaves take one or two inputs, so a fake F (same bid, any node) cannot carry it; tested with a fake
    F's split, which fails only on the certificate's check (the same split passes without it).
  - Through `rescue_shared` a fake F would need its own certificate.
- **Successive rescues of one pool share one V.** The prover knows each next state, so V certifies a chain of
  rescues that land in the same block (tested with two). F's leaves are now `[exit, [split, [rescue,
  rescue_shared]]]`: `rescue` costs one more 32-byte control-block step (+32 WU), and exit and split are unchanged.
- **Tests:** 7 new cases (3 pass, 4 negative): the wrong certificate, a foreign config, a certificate without F,
  and a fake F's split. Offline: all OK.

## 8. Privacy: a notes module (branch `privacy`)
Branch `privacy` from `scale` (2d53982). Full write-up: `docs/notes/notes-module.md`.

- **What was built.** A shielded pool of notes as the second module of the peg:
  - `core/src/notes.rs` and its guest `notes_transition`;
  - `bridge/notes.py`, a lifecycle test and a measurement.
  - Join-splits are 1–2 in and ≤ 2 out, with an optional withdrawal. There is an append-only commitment tree and an
    indexed nullifier tree, both depth 32, and Schnorr spend signatures in the batch check, with hints.
  - Forced requests open one note each. Bonds become a note. The DA is nullifiers and commitments.
- **Scope: private to the chain, not to the operator (v1).** Hiding the openings from the operator needs
  user-side proofs and composition per join-split; that is designed in the note (v2), not built. v1 already gives
  what the chain-level question needs: the operator still cannot steal or censor (signatures, forced requests,
  freeze, rescue), and observers learn only deposit and withdrawal amounts.
- **Framework change: the request length is the module's.** `covenants.use_module` rebuilds every leaf for a
  module; `transactions.py` reads fstate/F from `covenants.MODULE`, and `request_raw_tx` posts a module's record.
  The account module's leaves and tests are unchanged: offline 88/88 and difftest ALL OK on this branch.
  - The account transition's image ID is `14e7b5b5…` on this branch (`afa39808…` on scale) only because the
    crate gained the notes module and the sha2 `compress` feature; its cycles moved by 0.3%.
- **The note request keeps the framework's prefix.** freeze_request and the request refund read bid, pk, dest at
  fixed offsets, so the note's position, rho and nk come after the signature (239 B). This costs nothing in Script.
- **No genesis notes; a 330-sat anchor.** Commitments bind the bridge ID, which is only known after genesis.
- **16-byte nullifiers, 32-byte commitments.** Blocking someone's note means finding a second preimage of its
  nullifier (2^128). A 16-byte commitment would be open to a 2^64 collision search, which is inflation. −16 B per
  input.
- **Guest cycles** (2-in-2-out at 256, measured on identical inputs): 198,691 → 142,815 → 125,505.
  - First, tag midstates, one shared empty-subtree table and the 16-byte nullifiers.
  - Then one aligned `compress256` call per hash: the zkVM's sha2 copies unaligned blocks to the heap.
  - The rest is the shared signature MSM and copies. Stopped there, as in section 1.
- **Exits: `rescue` only.** The state replays from the DA (tested), so any prover can rescue users who bring their
  openings. A Script note exit (three depth-32 paths, ≈ 6 kWU, serialized) was not worth building.
  - A lone user's rescue would pay the whole verifier. This gap led to `rescue_shared` (section 7, built on
    `scale`); here a lone note leaves for 3,238 WU plus a share of V.
- **Tests and measurements:**
  - 20 consensus cases and 20 program checks: double spends, forged notes, bad signatures, inflation, a dishonest
    operator's witness, DA replay, rescues, a lone rescue_shared.
  - The guest matches the native program on all 20 inputs.
  - 80 WU and 85k cycles per 1-in-2-out; 96 WU and 126k per 2-in-2-out.
  - *Derived:* ≈ 41,000–50,000 join-splits per block with a shared verifier, and 270–332 M4 Pros to prove a block
    of them every 10 minutes.
- **Result.** Privacy costs ≈ 7–9× the bytes and ≈ 2× the cycles of the compact rollup per payment. The peg did not
  have to change to carry it.

## 9. Summary of the run
Local commits only, nothing pushed. Branch `scale`: cd09afb, d0d9a5c, 5ec62ce, dce70bd, a60f829, 2d53982, 7263607
and the refresh commit with this section. Branch `privacy` (from `scale`): the notes module and its follow-up.

| Section | Result | Kind |
|---|---|---|
| 1. Guest cycles | 296k → 54k cycles per transfer; 2.1 Metal-s; one M4 Pro ≈ 41,500 transfers a day | measured / derived |
| 2. Q13 aggregation | V with the real verifier on a real aggregation receipt: 307,896 WU, consensus pass; 15,971 WU fixed per settlement at 32 claims instead of 310,067 | measured / derived |
| 3–4. Rescue | 175 WU per exit after a freeze; 1M accounts in ≈ 48 blocks instead of 690 | measured / derived |
| 5. Caps, Q14 | 256 deposits and requests per settlement; a forced freeze by request spam costs ≈ 3.7 BTC; one V covers consecutive settlements | measured / derived |
| 6. Second module | Intmax2 style designed, not built (soundness needs a spec first) | design |
| 7. rescue_shared | A lone exit costs ≈ 13 kWU instead of ≈ 308 kWU | measured / derived |
| 8. Notes (`privacy`) | A shielded pool on the same peg: 96 WU and 126k cycles per 2-in-2-out join-split; forced requests, freeze, rescue | measured |

**Where the design stands.**
- One bridge can carry ≈ 329,000 transfers per block-sized settlement (≈ 549 TPS). About 1,140 M4 Pros would
  prove them.
- Exits after a freeze scale with a prover, and a lone user's exit costs ≈ 13 kWU.
- A private module fits the same peg at ≈ 41,000 join-splits per block.
- Proving stays the bound.

**Open, in order of value.**
1. The lifecycle with real proofs of the current guest, rescues included (section 10 ran them with the stand-in).
2. Notes v2: user-proven join-splits, so the operator sees no openings.
3. A prover-side cut: GLV for the signature MSM, or a cheaper hash in the guest. Section 11 removed the copies
   instead (−41%) and estimates GLV as a wash.
4. The Intmax2-style module's balance-proof spec.
5. Rebuilding `scalability.py` on the Q12 guest.

## 10. After the run: rescue on regtest

Asked for after the run. Bridge A of `live_runs.py regtest` (gsr-net binary, standard policy, stand-in proofs) now
rescues before its Script exits (`measurements/live_regtest.json`, `A_rescue`):

| Step | WU | Result |
|---|---:|---|
| `rescue`: bob leaves and tips the prover, who withdraws the tip | 2,059 | mined |
| G_v, V (2 certificates), `rescue_shared` for carol, `rescue_shared` for the creator from F' | 616, 1,434, 3,288, 3,288 | all four in one block |
| mallory's Script exit lands before a proven rescue of alice | 2,114 | mined |
| that rescue rebuilt on the new F with the old proof | 1,854 | rejected, `OP_NUMEQUALVERIFY` |
| re-proven on the new F | 1,854 | mined |

- **The watcher's view.** The rescues' DA is read back from the node (the F input's witness, located by the leaf
  script) and replayed after the DA up to the freeze; the root matches.
- **Real proofs.** `zkproof/regtest_all_runs.py` turns the rescues off (`live_runs.RESCUE = False`): the stand-in
  proofs would not pass its real verifier leaves. Rescuing with real proofs needs the rescue batch proven and, for
  `rescue_shared`, an aggregation receipt; that is item 1 above.

## 11. After the run: guest cycles, second pass

Asked for after the run: cut the proving cost per transfer, which bounds every module. Same method as section 1:
profile, remove the top item, measure on the same inputs (`bridge/measure/guest_cycles.py`, stage `copy-free`).

| Per transfer | m = 16 | m = 256 | m = 1,024 |
|---|---:|---:|---:|
| Before (`hints`, `afa39808`) | 108,163 | 61,384 | 54,166 |
| After (`copy-free`, `39e4ff42`) | 59,170 | 35,109 | 31,894 |

−41% at 1,024 transfers. The empty batch went from 49,218 to 35,918 cycles.

- **The batch check's MSM without point copies** (54,166 → 43,510).
  - memcpy was 25% of the guest at 1,024 transfers, mostly 68-byte copies around RISC Zero's affine additions.
  - An addition now writes into the other of two slots (`Acc`). A bucket's first point stays an index into the point
    table, so no point is copied.
  - Signed digits halve the buckets, using a table of negated points. The G term takes the negated scalar, so no R or
    P is negated.
  - Lifted points go straight into RISC Zero's representation. The curve equation is checked with the accelerated
    field multiplication instead of a k256 encoding round trip.
- **The tree** (→ 35,825).
  - Leaf and node hashes call the SHA-256 compression function on a word-aligned buffer, with the padding written in
    place. This skips the digest wrapper and the copy RISC Zero's accelerator makes of unaligned blocks.
  - The witness fixes the set of touched leaves, so a sorted vector with binary search replaces the `BTreeMap`.
  - Each tree level is written over the one below it, and parsing reserves its vectors.
- **The signature hashes and term order** (→ 31,894).
  - The BIP 340 challenge starts from the tag's midstate. It, the transfer message and the batch coefficients use the
    aligned compression too.
  - The terms are ordered by scalar length with a counting sort, so the upper windows skip the 128-bit R terms. A
    comparison sort cost 4% by itself.
- **Checks.**
  - The difftest passes 62/62: on every valid batch the guest's journal is byte-equal to the native pi, and the guest
    rejects every invalid, dishonest or wrong-hint input.
  - The journals of the measurement batches are unchanged, so every digest is the same.
  - `test_offline` reports ALL OK.
  - A new unit test (`cargo test -p bridge-core`) checks the signed-digit MSM against k256 for 11 sizes, which give
    windows of 2 to 9 bits. Its scalars include n − 1 (a carry through every window), digits of exactly 2^(c−1), zero
    and 128-bit values.
- **Not done** (estimates):
  - GLV would save about 10% of the point additions at 1,024 transfers, but decomposing each key's scalar in the guest
    costs about as much.
  - Negating points on the fly would halve the point table, but costs more than the paging it saves.
- **What is left** (profile at 1,024 transfers):
  - point additions 35%: RISC Zero's accelerated add at about 185 cycles, ≈ 58 per transfer;
  - SHA-256 compressions 13%: ≈ 40 per transfer, mostly the old and new root;
  - copies 11%;
  - paging 11%.
- **Derived:**
  - 1.2 Metal-seconds per transfer on an M4 Pro instead of 2.1, so one machine proves ≈ 70,000 transfers a day.
  - A block-filling settlement every block needs ≈ 670 M4 Pros instead of ≈ 1,140.
