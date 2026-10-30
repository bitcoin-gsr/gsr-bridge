# Verifier size levers (Q15)

How far the bridge's STARK verifier can shrink, lever by lever. Measurement only: nothing in the bridge changed.
Numbers are in `measurements/verifier_levers.json`; the script is `bridge/measure/verifier_levers.py` with a
parameterized copy of Ekrem's generator, `bridge/measure/r0_variant.py` (commands in §8).

Labels: **measured** (run here), **synthetic** (measured, but on a witness of the right sizes that is not a valid
proof, see §1), **estimated** (our arithmetic, formula given), **cited** (source given). Weights are in WU, for the
bridge's settlement of an empty batch (`verifier_leaf.base_settlement`), the same transaction as the baseline.

Baseline (measured, `measurements/zkproof_v.json`, reproduced exactly here): RISC Zero v3.0.6 succinct verifier,
bound to `pi`, after `gsr anchor` + `gsr compress`: **309,820 WU** settlement (verifier 77,140 B, proof 227,724 B),
1.857 B of 3.095 B varops, varops floor 185,982 WU.

## Answer

Security columns: toy / FRI bits (§1) and Merkle collision bits. Floor: the varops floor of the setting (§1).

| Lever, setting | Settlement WU | Δ | Varops used / budget | Floor WU | Security | Prover change | Label |
|---|---:|---:|---:|---:|---|---|---|
| Today: 50 queries, 32-byte digests, blowup 4 | **309,820** | – | 1.857 / 3.095 B (60%) | 185,982 | 99.8 / 100 / 128 | – | measured |
| 1. gsr-tooling rerun (only `main` exists) | 309,820 | 0 | same | same | same | none | measured |
| 2. 26-byte digests | **284,183** | −25,637 | 1.857 / 2.839 B (65%) | 185,975 | 99.8 / 100 / 104 | truncated hash suite, new control ID and root | weight measured, varops synthetic |
| 3. Stwo (Ekrem's verifier, same tools) | ≈ 262,200 | ≈ −47,600 | 1.371 / 2.594 B alone in a leaf | ≈ 137,100 | 100 (Stwo's formula) | a whole new pipeline; none exists for our program | cited + estimated |
| 4a. 25 queries, nothing else | **204,533** | −105,287 | 1.281 / 2.043 B (63%) | 128,351 | **50** / 50 / 128 | **none** (the stock seal, cut) | measured, consensus pass |
| 4b. blowup 16, 25 queries | **222,449** | −87,371 | 1.336 / 2.222 B (60%) | 133,840 | 99.8 / 100 / 128 | `INV_RATE` fork, new control ID and root | synthetic |
| 5. ≈ 100 bits: 26 B, blowup 32, 14 queries + 30 grinding bits | **167,899** | −141,921 | 1.114 / 1.676 B (66%) | 111,638 | 99.8 / 100 / 104 | all three + grinding | synthetic + estimated grinding |
| 5. ≈ 128 bits (FRI): 32 B, blowup 32, 20 queries + 28 grinding bits | **209,967** | −99,853 | 1.273 / 2.097 B (61%) | 127,610 | 102.5 (cap) / 128 / 128 | `INV_RATE` fork + grinding | synthetic + estimated grinding |

- **Better tooling gives nothing.** gsr-tooling has no newer optimizer; the rerun reproduces 77,140 B exactly. Any
  macro encoding of this script stays above the LZ bound of 51,301 B (a loose bound: at most −25.8 kWU).
- **26-byte digests: −25.6 kWU, now measured** (the estimate was −25.6 kWU). The prover needs a new hash suite and
  control root, not a new circuit. Varops do not change.
- **Each query dropped saves 4,212 WU and 23.05 M varops, measured on real proofs, and needs no prover change**: a
  Q-query proof is the stock seal cut to its first Q queries. It costs 2 bits of conjectured security per query at
  blowup 4, so on its own it trades size for security.
- **A larger blowup keeps the security**: 25 queries at blowup 16 give the same 100 FRI bits as today's 50 at 4,
  for −87 kWU; at blowup 32, 20 queries give 100 bits for −100 kWU (209,942 WU, 32-byte digests). This needs a
  `risc0-zkp` build with another `INV_RATE` for the final proof only, and a new control root.
- **Smallest at ≈ 100 bits: 167.9 kWU** (−46%). **Smallest at 128 FRI bits: 210.0 kWU** (−32%); with no grinding
  242.0 kWU (blowup 32, 26 queries). But RISC Zero's own calculator caps this circuit at **102.5 bits** (the
  grand-product term over BabyBear⁴), so real 128-bit security is out of reach whatever the FRI parameters.
- **The floor falls with the queries, and weight still binds everywhere.** The ~186 kWU floor holds only at 50
  queries; the smallest ≈ 100-bit setting has a floor of 111.6 kWU and sits 56 kWU (50%) above it. There, the
  79 kB verifier script is 47% of the settlement, so the script (lever 1, via the generator) is the next lever.
- **Stwo is not smaller than RISC Zero with these levers.** Its verifier is already at large blowup (2^9), 8
  queries and 28 grinding bits; with the same tools it is ≈ 262 kWU in the settlement (estimated), ≈ 225 kWU with
  its own levers (cited), against 168–222 kWU above. And there is no Stwo prover for our program.

## 1. Method

- **Settlement weight is exact for every setting.** The real leaf (the bridge's image `2f5b61b0…6886`, bound to
  `pi`) is generated with the setting's parameters, compressed with gsr-tooling (anchor depth chosen by the tool) and
  put in the empty-batch settlement with a witness of exactly the setting's item sizes.
- **Varops, real proofs.** For 32-byte digests at blowup 4 the witness is a real proof. RISC Zero draws its FRI query
  positions one after another from the transcript, after every commitment, so the first Q queries of a stock
  50-query seal are exactly the seal a Q-query prover would emit. The twin leaf (privacy-rollup's committed receipt,
  as in `zkproof_v.json`) executes the whole settlement on that seal cut to Q queries: a consensus pass in gsr-net's
  vector runner. Cross-check on our own program: a receipt of the bridge guest (an earlier image, `812d9580…`,
  `bridge/zkproof/build/proofs/147e3c7a13be4a5e`) passes the verifier alone in a leaf at Q = 50 (306,999 WU,
  1.851 B varops) and at Q = 25 (201,712 WU, 1.275 B varops).
- **Varops, synthetic.** No prover exists for 26-byte digests or another blowup. The witness is the real seal re-cut
  to the setting's sizes (digests cut to 26 bytes; for blowup 8–32 the paths lengthened, the check row and the
  coefficients stretched with real words). The real leaf runs it with every `OP_VERIFY` of the verifier turned
  into `OP_DROP` (same byte count, same macro grammar, same unrolling charge), so it executes every operation a
  valid proof would. For blowups above 4 the check polynomial's split (bit-reversed segments, `z^blowup`) follows
  RISC Zero's code for 4; it cannot be checked against a real proof, but it decides which coefficients are combined,
  not how many operations run.
  At stock parameters the variant generator emits Ekrem's script and witness byte for byte (`selftest`).
  **Calibration** on the stock verifier (`calibrate`): on the real seal this reads 0.74 M varops
  (0.04%) below the real pass; with all Merkle caps altered, so that every challenge and query position differs,
  0.71 M below. Synthetic varops are therefore good to about 0.05%.
- **Security** is RISC Zero's own soundness calculator (`risc0/zkp/src/prove/soundness.rs`, v3.0.6), ported to
  Python for any queries, blowup and grinding, with the recursion circuit's parameters (po2 18, 12 accum, 23 code
  and 128 data columns). Three regimes:
  - *toy*: ethSTARK's toy-problem conjecture, the figure RISC Zero quotes ("97 bits" for its rv32im circuit; 99.8
    bits for this recursion proof);
  - *FRI*: query bits only, `Q · log2(blowup) + grinding`, Stwo's formula;
  - *proven*: list-decoding regime (Johnson bound).

  Digests add a separate bound: Merkle binding is collision resistance, 4 × digest bytes bits (104 for 26 bytes).
- **The varops floor** of a setting is `weight − (budget − varops) / 10,000`: the weight at which the budget would
  just cover the varops. It falls with fewer queries, since each query costs varops too.

## 2. Lever 1: better macro compression (measured)

- **No newer optimizer exists.** gsr-tooling has one branch, `main` at `6bafd3b`, locally and on GitHub
  (`bitcoin-gsr/gsr-tooling`, checked 2026-10-30). The binary in use (`gsr 0.1.0`, built 2026-10-20) matches it:
  the one later commit, `6bafd3b`, only adds `contrib/` (no change to `src/` or the manifests since `bf31cc4`).
- **Rerun, uncached, on the current verifier:** 160,837 B plain → 177,795 B anchored (8,479 reads rewritten, depth
  320 chosen of seven tried) → **77,140 B, byte for byte the baseline.** Anchoring 233 s, compression 79 s. Without
  anchoring: 91,477 B. **Gain: 0 WU.**
- **What is left for any macro encoding of this script** (`gsr info --bounds`): the LZ lower bound is 51,301 B.
  It ignores declaration headers and the 253-index limit, so no macro encoding gets below it and real ones stay
  well above; the most it could remove is 25.8 kWU. The tool's own evidence (its docs) is that its six search
  configurations end within 0.3% of each other.
- **Where more could come from: the generator, not the compressor.** `gsr near-duplicates` finds the largest
  remaining repeats differ only in a pushed stack depth, e.g. `DEPTH $1 SUB PICK DEPTH $2 SUB PICK` 800 times with
  565 distinct `$1` (~7.2 kB if the numbers agreed), `ROLL call0 $1 PICK DEPTH $2 SUB` 579 times (~3.9 kB). A
  generator that keeps the operands of repeated computations at fixed stack positions would turn these into
  repeats. Not attempted (it changes Ekrem's generator throughout); the bound above caps it.

This matters more after the proof-side levers: at 18 queries the verifier script is 78 kB of a 177 kWU settlement
(44%), against 25% today.

## 3. Lever 2: 26-byte digests

**Measured weight, synthetic varops** (setting Q 50, 26 B, blowup 4): **284,183 WU (−25,637)**, varops
1.857 B (unchanged, within the method's 0.05%), floor 185,975 WU. The verifier grows 57 B (77,197 B).

**What is truncated.** Every digest the verifier reads from the witness or computes for a commitment:

| Item | Count | Saved (6 B each) |
|---|---:|---:|
| Merkle path nodes per query: 4 trace trees × 15 levels + FRI 11 + 7 + 3 | 81 per query | 24,300 B at Q = 50 |
| Merkle caps: 4 trace + 3 FRI trees × 32 digests | 224 | 1,344 B |
| Control-ID inclusion path | 8 | 48 B |
| **Proof items** | | **25,692 B** (227,724 → 202,032) |

Also cut, but computed, not carried: leaf hashes, inner nodes, the cap roots, the control ID and the control root.
Not cut: the Fiat–Shamir pools (32-byte SHA-256; a commitment is zero-padded to 32 bytes when mixed in), the claim
and journal digests, and the inner (Poseidon2) control root in the output globals. In Script each hash gains
`<26> OP_LEFT` (3 bytes inside the query macro), and the cap offsets become `(pos >> levels) % 32 × 26`.

**What the prover must change.**
- A hash suite: SHA-256 truncated to 26 bytes for `hash_pair` (of two 26-byte children), `hash_elem_slice` and
  `hash_ext_elem_slice`, alongside Ekrem's `sha-256-padded` (`risc0/zkp/src/core/hash/sha_padded.rs` in
  risc0-stock). The outer proof's Merkle trees and transcript are computed by the host prover, not inside the
  circuit.
- **No new recursion circuit:** the identity program and the inner Poseidon2 pipeline are unchanged.
- **A new control ID and control root.** The control ID is the Merkle root of the identity program's code under
  the suite; the padded-suite patch already derives it with `program.compute_control_id(suite)` (`zkr.rs`), and the
  root of the allowed-ID tree follows.
- Engineering: small (one `HashFn` and its registration; the Script side is in `r0_variant.py`). Not built, so not
  proven end to end.

**Security.** Binding is collision resistance: 104 bits classically for 26 bytes (69 against a quantum collision
search, BHT), against 128 (85) for 32 bytes. Overall soundness stays at the toy model's 99.8 bits, since 104 >
99.8; for a 128-bit target the digests must stay at 32 bytes.

## 4. Lever 3: Stwo

**Measured (cited, `measurements/measure_verifier_tx.json`, field `stwo_c`).** Ekrem's Stwo verifier with the
same tools, alone in a leaf: 259,421 WU, 1.371 B of 2.594 B varops (53%), proof 224,896 B, script 33,941 B.
Its parameters are 8 queries, blowup 2^9 and 28 grinding bits: 100 bits by Stwo's formula
(`pow_bits + log_blowup × queries`, conjectured). Its varops floor is 137,123 WU (derived: weight − headroom / 10,000).

- **In the settlement (estimated).** The settlement around the RISC Zero verifier adds 2,821 WU to the bare
  verifier transaction (309,820 against 306,999 WU, measured in `zkproof_v.json` and
  `zkproof_old_root_check.json`). With the same overhead, Stwo would be about 262.2 kWU in the settlement, plus
  a few hashes to bind `pi` into its public inputs (not measured).
- **Its own proof-side levers (cited, VERIFIER_SIZE §C7, estimated):** 7 queries with 37 grinding bits and
  26-byte digests bring it to about 225 kWU.

**Does the verifier depend on the program?** Not when the proof is recursive. The verifier we measured checks
only BWS's last layer: a fixed `PlonkWithoutPoseidon` circuit (log size 17) with SHA-256 Merkle trees and a
SHA-256 channel, which itself verifies a `PlonkWithPoseidon` proof that verifies the layers above it. The
program enters as public inputs (273 in the fixture). Any program reduced to that last layer gets the same
script; only the public-input binding changes. Without recursion, an on-chain verifier for a per-program AIR
grows with the AIR's columns, constraints and lookup interactions. A zkVM AIR has hundreds of columns, so a
direct verifier would be far larger than the 400 kWU limit. The 259 kWU is therefore the size of a fixed final
layer, like RISC Zero's 306 kWU.

**What a Stwo prover for our ledger program would take.** None exists today; every route ends in building a
recursion pipeline down to a SHA-256 last layer like BWS's.

| Route | What exists (cited) | What is missing |
|---|---|---|
| BWS circle-Plonk DSL (the pipeline behind the measured verifier) | Recursion `PlonkWithPoseidon` → hybrid SHA-256/Poseidon31 → `PlonkWithoutPoseidon` with SHA-256; the base proof in the fixture is a small test circuit (`components/test_data/small_proof.bin`) | Our program as a circle-Plonk circuit: BIP 340 signatures (secp256k1) and SHA-256 Merkle updates written gate by gate in M31. Impractical. |
| Cairo on S-two (`stwo-cairo`, live on Starknet; S-two 2.0.0 in January 2026) | Proves Cairo programs; its verifier is written in Cairo, so proofs can be verified recursively | Rewrite the ledger in Cairo (secp256k1 and SHA-256 in software); a final layer that BWS's last layer (or a new one) can verify: upstream Stwo's Merkle hashers are Blake2s and Poseidon252 (the SHA-256 and Poseidon31 ones are in BWS's fork), and BWS's recursion only verifies its own Plonk proofs |
| RISC-V zkVM on Stwo (Nexus zkVM 3.0) | Proves RV32I Rust programs with Stwo; README: "experimental ... not currently recommended for production use" | Recursion to a constant-size proof (none found), then the SHA-256 last layer; our guest would run as is |

So Stwo saves about 48 kWU against today's RISC Zero verifier with the same tools (≈ 262 against 309.8 kWU,
estimated in the settlement), but costs a new proving pipeline. The RISC Zero levers in §5–6 go further (168–222
kWU at ≈ 100 bits) with changes that are parameters of the existing pipeline. Sources: Nexus README
(github.com/nexus-xyz/nexus-zkvm), StarkWare's S-two 2.0.0 post (starkware.co/blog/s-two-2-0-0-prover-for-developers),
the BWS sources vendored in gsr-stark-verifier (`recursive-stwo/vendor/`).

## 5. Lever 4: fewer queries, larger blowup

### Fewer queries at blowup 4 (measured, real proofs, consensus pass)

| Queries | Proof B | Verifier B | Settlement WU | Δ | Varops used / budget | Floor WU | Toy / proven bits |
|---:|---:|---:|---:|---:|---:|---:|---|
| 50 (today) | 227,724 | 77,140 | **309,820** | – | 1.857 / 3.095 B (60%) | 185,982 | 99.8 / 46.0 |
| 40 | 186,004 | 77,072 | **267,702** | −42,118 | 1.626 / 2.674 B (61%) | 162,930 | 80.0 / 38.2 |
| 30 | 144,284 | 77,008 | **225,588** | −84,232 | 1.396 / 2.253 B (62%) | 139,875 | 60.0 / 28.7 |
| 25 | 123,424 | 76,978 | **204,533** | −105,287 | 1.281 / 2.043 B (63%) | 128,351 | 50.0 / 23.9 |
| 20 | 102,564 | 76,938 | **183,468** | −126,352 | 1.165 / 1.832 B (64%) | 116,825 | 40.0 / 19.1 |

Every row is a consensus pass of the twin settlement on privacy-rollup's real seal cut to Q queries (vector runner
and gsr-meter, `final_stack_exact_true`); the weight is the real leaf's. Q = 50 reproduces `zkproof_v.json` exactly.

- **Per query: −4,212 WU and −23.05 M varops** (linear fit over the five rows, residuals ≤ 4 WU). That is 4,172 B
  of proof, 35 B of witness length prefixes and about 7 B of script (the query is one macro called Q times, so the
  verifier barely changes: 77,140 B at Q 50, 76,938 B at Q 20).
- **The floor falls too, by 2,305 WU per query**, so weight binds at every Q: settlement ≈ 99,239 + 4,212 · Q WU,
  floor ≈ 70,719 + 2,305 · Q WU (fitted). The fixed 99 kWU is the script (77 kB), the setup items (19 kB) and the
  settlement itself (3 kWU).
- **Prover change: none.** A Q-query proof is the stock seal cut to its first Q queries; the circuit, control ID and
  control root are the stock ones (the cross-check above verifies our own program's receipt at Q = 25).
- **Security: 2 bits per query** (toy and FRI; blowup 4). Q 25 gives 50 bits. To keep ~100 bits, the queries must be
  traded for grinding or a larger blowup, both prover changes.

### Larger blowup (synthetic)

| Blowup, queries | FRI bits | Bytes per query | Proof B | Verifier B | Settlement WU | Δ | Varops used / budget | Floor WU | Toy / proven bits |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 4, 50 (today) | 100 | 4,172 | 227,724 | 77,140 | **309,820** | – | 1.857 / 3.095 B | 185,982 | 99.8 / 46.0 |
| 8, 34 | 102 | 4,460 | 171,020 | 77,413 | **252,929** | −56,891 | 1.516 / 2.526 B | 151,877 | 101.2 / 43.0 |
| 16, 25 | 100 | 4,812 | 140,192 | 78,026 | **222,449** | −87,371 | 1.336 / 2.222 B | 133,840 | 99.8 / 39.5 |
| 32, 20 | 100 | 5,292 | 126,756 | 79,140 | **209,942** | −99,878 | 1.273 / 2.097 B | 127,608 | 99.8 / 36.0 |
| 8, 43 | 129 | 4,460 | 211,160 | 77,471 | **293,442** | −16,378 | 1.729 / 2.932 B | 173,220 | 102.5 / 43.0 |
| 16, 32 | 128 | 4,812 | 173,876 | 78,075 | **256,441** | −53,379 | 1.508 / 2.562 B | 151,042 | 102.5 / 39.5 |
| 32, 26 | 130 | 5,292 | 158,508 | 79,192 | **241,968** | −67,852 | 1.432 / 2.417 B | 143,460 | 102.5 / 36.0 |

32-byte digests throughout. Synthetic: weight exact, varops from the no-verify run (§1).

- **Bytes per query grow slowly with the blowup** (measured item sizes): 4,172 B at 4, 4,460 B at 8, 4,812 B at 16,
  5,292 B at 32 (one more Merkle level per doubling and a check row of 4 × blowup words), while each query buys
  log2(blowup) bits: 2,086 B per bit at 4, 1,487 at 8, 1,203 at 16, 1,058 at 32. The gain flattens: blowup 64
  would be about 1,005 B per bit (estimated from the item sizes) for twice the final-step proving work.
- **The verifier script grows a little** (77.4 kB at 8, 78.0 kB at 16, 79.0 kB at 32: longer paths, a longer check
  polynomial).

### Can RISC Zero's recursion pick these for the final proof?

Not as shipped: `QUERIES = 50` and `INV_RATE = 4` are crate-wide constants of `risc0-zkp` used by prover and verifier
alike, and the check-polynomial code hard-codes four segments (`remap = [0, 2, 1, 3]`, prover comment "convert the
degree 4*n check polynomial into 4 degree n polynomials"). But no different proof system is needed. The final
(identity) proof is the same STARK on the same recursion circuit; only its parameters change. The inner recursion
(lift/join, Poseidon2) keeps 50 queries at blowup 4: the recursion programs verify inner proofs with those
parameters, and nothing here touches them.

| Change | Prover | Control ID / root | Cost |
|---|---|---|---|
| Fewer queries (≤ 50) | none: send fewer queries | stock | security only |
| Grinding (g bits) | proof-of-work nonce before the query draw in `risc0-zkp`'s FRI prover and verifier (it has none today); on chain an 8-byte nonce item, one SHA-256 and a zero-bits check (estimated ≈ +25 WU, ≈ +20 k varops) | stock | 2^g SHA-256 per proof: 2^28 ≈ 0.5 s, 2^30 ≈ 2 s on 14 cores (estimated at ~4·10^7 hashes/s per core); 2^50 ≈ weeks, impractical |
| Blowup 8–32 | a `risc0-zkp` build with another `INV_RATE` for the final proof, the check split generalised (bit-reversed segments, `z^INV_RATE`; as in `r0_variant.py`) | new (the code commitment is over the larger domain) | final-step proving time and memory × blowup / 4 (LDE 2^21 … 2^23); the bridge would maintain this fork, as it does the padded suite |

The security ceiling: by RISC Zero's calculator, the grand-product (PLONK/PLOOKUP) term of the recursion circuit over
BabyBear⁴ caps the toy model at **102.5 bits** whatever the FRI parameters. **"128 bits" is out of reach for this
circuit**: the 128-bit settings below are 128 bits of *FRI query* security only, with the system still at ≤ 102.5.
Proven (list-decoding) security is 46 bits at the stock setting and lower at larger blowups (the proximity-gap term
grows with the domain): the field, not the queries, limits it.

## 6. Lever 5: the smallest combinations

Measured settings (the query part) plus, where grinding is used, the estimated check (+25 WU, +20 k varops).
"Above floor" is weight − floor: what bytes still cost beyond what the varops need.

| Combination | Settlement WU | Varops | Floor WU | Above floor | Toy / FRI / proven bits | Collision bits | Label |
|---|---:|---:|---:|---:|---|---:|---|
| Today | 309,820 | 1.857 B | 185,982 | 123,838 | 99.8 / 100 / 46.0 | 128 | measured |
| **≈ 100 bits** | | | | | | | |
| 26-byte digests | 284,183 | 1.857 B | 185,975 | 98,208 | 99.8 / 100 / 46.0 | 104 | synthetic |
| 26 B, 35 queries + 30 grinding bits (blowup 4) | 228,325 | 1.511 B | 151,393 | 76,932 | 99.8 / 100 / 46.5 | 104 | synthetic + est. |
| 26 B, blowup 8, 34 queries | 233,568 | 1.519 B | 152,213 | 81,355 | 101.2 / 102 / 43.0 | 104 | synthetic |
| 26 B, blowup 16, 25 queries | 206,846 | 1.338 B | 134,048 | 72,798 | 99.8 / 100 / 39.5 | 104 | synthetic |
| 26 B, blowup 16, 20 queries + 20 bits | 185,441 | 1.215 B | 121,731 | 63,710 | 99.8 / 100 / 39.5 | 104 | synthetic + est. |
| 26 B, blowup 16, 18 queries + 28 bits | 176,873 | 1.165 B | 116,807 | 60,066 | 99.8 / 100 / 39.5 | 104 | synthetic + est. |
| **26 B, blowup 32, 14 queries + 30 bits** | **167,899** | 1.114 B | 111,638 | 56,261 | 99.8 / 100 / 36.0 | 104 | synthetic + est. |
| **≈ 128 bits (FRI; the system stays ≤ 102.5)** | | | | | | | |
| blowup 8, 43 queries | 293,442 | 1.729 B | 173,220 | 120,222 | 102.5 / 129 / 43.0 | 128 | synthetic |
| blowup 16, 32 queries | 256,441 | 1.508 B | 151,042 | 105,399 | 102.5 / 128 / 39.5 | 128 | synthetic |
| blowup 32, 26 queries | 241,968 | 1.432 B | 143,460 | 98,508 | 102.5 / 130 / 36.0 | 128 | synthetic |
| blowup 16, 25 queries + 28 bits | 222,474 | 1.336 B | 133,842 | 88,632 | 102.5 / 128 / 39.5 | 128 | synthetic + est. |
| **blowup 32, 20 queries + 28 bits** | **209,967** | 1.273 B | 127,610 | 82,357 | 102.5 / 128 / 36.0 | 128 | synthetic + est. |

- **≈ 100 bits: 167.9 kWU**, 46% below today and 18 kWU below the old ~186 kWU floor. It needs all three prover
  changes (26-byte suite, blowup 32, 30 bits of grinding: about 2 s per proof). Blowup 16 with 18 queries and 28
  bits is 9 kWU larger for half the final-step proving work. Without grinding the best is 206.8 kWU (blowup 16,
  25 queries); without any blowup change, 228.3 kWU (35 queries and 30 bits of grinding).
- **≈ 128 FRI bits: 210.0 kWU** with grinding, 242.0 kWU without. 26-byte digests are excluded here (104-bit
  collision resistance). The label overstates the system: RISC Zero's calculator caps this circuit at 102.5 bits.
- **How close to the floor.** Each setting's own floor is 111.6–186.0 kWU; the smallest settings stay 56–60 kWU
  above it. The floor would bind only if the verifier script (78–79 kB here) shrank by that much, e.g. through a
  generator written for compression (§2: the LZ bound allows at most 25.8 kB less).
- **Not measured further:** blowup 64 (bytes per bit flatten, §5), 24/20-byte digests (below 100-bit collision
  resistance).

## 7. Not measured, and why

- **No valid proof for 26-byte digests, grinding or another blowup:** no such prover exists (risc0-zkp has no such
  suite or parameters) and building one is a prover fork, out of scope here. Weights are exact; varops are synthetic
  (§1). Grinding itself is estimated, not generated (§5).
- **Stwo for our program:** no prover exists (§4); its figures are cited.
- **A generator rewrite for compression** (§2): bounded, not attempted.
- **Merkle multiproofs** (cited ≈ 40% of path bytes for Plonky3-style pruning, `ekrem:next-verifiers.md:51`): the
  shared nodes depend on query positions known only at run time, which straight-line Script cannot exploit without a
  verifier that branches per proof. A cheaper relative: a 64-entry cap at Q = 50 saves (50 − 32) × 7 × 32 = 4,032 B
  (estimated; RISC Zero's cap rule is in its Merkle code); below 32 queries the 32-entry cap is already optimal.
- **A smaller final circuit** (cited, VERIFIER_SIZE §C2): a new circuit.

## 8. Reproduce

All from the checkout root; caches in `bridge/build/levers/` (gitignored). Uncached, each setting takes 3–8 min
(gsr anchor tries seven depths); the whole sweep about an hour on 14 cores.

```
python3 bridge/measure/verifier_levers.py selftest     # r0_variant.py == Ekrem's generator at stock parameters (script and witness)
python3 bridge/measure/verifier_levers.py compress     # lever 1: gsr anchor + compress rerun, bounds, near-duplicates
python3 bridge/measure/verifier_levers.py calibrate    # the no-verify method against a real pass
python3 bridge/measure/verifier_levers.py security     # soundness table (RISC Zero's calculator)
python3 bridge/measure/verifier_levers.py config Q D R # one setting, e.g. `config 25 32 4` (queries, digest bytes, blowup)
python3 bridge/measure/verifier_levers.py sweep        # every setting of §5–6 (or a few: `sweep 18,26,16 14,26,32`)
python3 bridge/measure/verifier_levers.py combos       # §6: settings + the estimated grinding check
python3 bridge/measure/verifier_levers.py crosscheck bridge/zkproof/build/proofs/147e3c7a13be4a5e 50 25
python3 bridge/measure/verifier_levers.py summary --md # the table rows
```

The script builds a standalone copy of `bridge/zkproof/core` for the program's native runner (the zkproof workspace's
relative risc0 path breaks in a git worktree), sets up the capnp shim itself, and finds `core/` and `projects/` by
walking up from the checkout. The image ID defaults to the bridge's at 2026-10-30 (`BRIDGE_IMAGE_ID` overrides).
