# Verifier size (workstream C)

References to `REPORT`, `docs/reviews/` and `docs/notes/` point to the research record at tag `research-record`
(git a460d2c). The account rollup (`ledger.py`, `zkproof/`, its runs and measurements) is in the gsr-rollup
repository, which uses this one as a submodule.

Labels: **measured** (run here, command in §7), **estimated** (our model, formula given),
**cited** (file or source given). All weights are for gsr-net consensus
(BIP 440 v0.3.0 varops, budget = 10,000 × weight − 500,000 per 0xc2 input). Weights do not depend on the build;
varops and pass/fail do. The ports of Ekrem's verifiers (`measurements/stark_verifier.json`) ran on gsr
`2154bf5514`; the bridge's settlements on the consensus code of gsr `de56746` (DECISIONS D-16).

The bridge's verifier is RISC Zero's v3.0.6 succinct verifier (Ekrem's generator; gsr-rollup's `rollup/zkproof/verifier.py`), the one
verifier with a real proof of our program (D-14). Ekrem's Stwo verifier is measured for comparison only (§C7).

## Answer

- **The bridge's verifier (measured).** RISC Zero's verifier, bound to `pi` and compressed with gsr-tooling, runs
  inside the settlement (D-3):
  - **306,605 WU** of a 309,975 WU settlement with an empty batch;
  - 1.857 B of 3.097 B varops (60%) on a real seal.

  One settlement may fill a 4 MWU block, so ≈ 3.69 MWU are left for the batch (≈ 90 kWU under gsr-net's 400 kWU
  relay limit, which the settlement also meets). The settle leaf unrolls to 3.39 MB of the 4 MB consensus limit
  for a 0xc2 leaf. As a separate verifier transaction (before D-3) the same verifier was mined on regtest under
  standard policy with real receipts (REPORT §5).
  **Weight binds, not varops.**
- **How it got there (measured).** Ekrem's RISC Zero verifier, ported to gsr-net, is 390,426 WU alone in a leaf.
  gsr-tooling's `gsr anchor` + `gsr compress` take it to **306,605 WU (−21%)** without touching the proof.
  - `gsr anchor` makes deep `PICK`/`ROLL` reads address the stack from the bottom, so they repeat.
  - `gsr compress` extracts the repeats into macros; the script it writes unrolls to exactly its input.
- **With prover-side changes (estimated):** 26-byte Merkle digests ≈ −25.6 kWU; each query dropped (traded for
  grinding) ≈ −4.2 kWU. Both need a new RISC Zero recursion circuit. The varops floor is ≈ 185k WU.
- **Extension-field opcodes do not shrink a weight-bound verifier.**
  - Measured packed Script kernels:
    - BabyBear⁴ / KoalaBear⁴: 69 B and 70,164 varops.
    - QM31: 131 B and 113,102 varops.
  - All of them beat the generic `OP_FIELD_MUL` draft pricing (441k and 589k varops, cited) by 5–6×.
  - Behind a macro, a kernel already costs 2 committed bytes per call, so an opcode saves no weight. Upper bound: ≤ 7% for RISC Zero (estimated).
  - Dedicated small-field pricing (≈ 3k varops, estimated) lowers the varops floor. That matters only once the weight approaches the floor.
- **Pairing opcodes would make the verifier ~165× smaller** (Groth16 with BN254 opcodes: 1,865 WU, cited), at the price of a trusted setup and no post-quantum security. They are excluded by P4 and kept as a reference only.
- **Stwo (comparison, §C7).** Ekrem's Stwo verifier with the same tools is 259,421 WU alone in a leaf (−15% against RISC Zero),
  but it verifies a fixed upstream proof, not our program.

## C1. Where the bytes are (measured)

The first column runs Ekrem's committed receipt (its own statement) through the verifier as ported, alone in a leaf
(`measurements/measure_verifier_tx.json`); the second is the bridge's settlement of an empty batch, with the verifier
bound to `pi` and compressed (`measurements/zkproof_v.json`; varops from the twin on a real seal,
gsr-rollup's `rollup/zkproof/README.md`).

| | RISC Zero as ported, alone | **Bridge settlement** (`gsr anchor` + `gsr compress`, bound to `pi`) |
|---|---:|---:|
| Weight | 390,426 | **309,975** (verifier 306,605) |
| Proof items (witness, unchanged) | 227,724 B (762 items) | same |
| ↳ of which per-query | 50 × 4,172 = 208,600 B (seal) | same |
| Verifier script | 160,600 B | 77,140 B (settle leaf 79,001 B in all) |
| ↳ macro declarations | 13,356 B (14) | 14,777 B (678) |
| ↳ main script | 147,244 B | 62,363 B |
| Varops used / budget | 1.767 B / 3.904 B (45%) | 1.857 B / 3.097 B (60%) |
| ↳ unrolling charge | 223.7 M | 286.2 M |
| Unrolled script (4 MB limit) | 3,361,215 B (84%) | 3,391,691 B (85%) |
| Varops floor (varops / 10,000) | 177k WU | 186k WU |

`gsr anchor` rewrote 8,479 reads at depth ≥ 320 (`<d> PICK` → `OP_DEPTH <H−d> OP_SUB OP_PICK`, H fixed by the
763 witness items). That adds 16,958 B to the unrolled script but lets `gsr compress` share the routing across
queries: 91,477 B with `compress` alone, 77,140 B with both. The tool chose the depth by trying seven
(`measurements/zkproof_v.json`, field `verifier_real`).

Committed script bytes by role, as ported (static histogram, measured; `measurements/stark_verifier.json`, field `histogram`):

| Role | RISC Zero |
|---|---:|
| PICK/ROLL with index pushes | 58.8% |
| field arithmetic (with operand pushes) | 17.1% |
| OP_CALLMACRO references | 10.8% |
| SHA256 | 0.25% |

**Reading.** About 74% of the settlement's weight is proof data and 25% is script. The script was
mostly operand routing (PICK/ROLL), repeated for every query and every constraint. That is what
anchoring plus compression removes. Hashing and field arithmetic take few committed bytes.

## C2. Levers

| Lever | Effect | Label | Cost / caveat |
|---|---|---|---|
| **`gsr anchor` + `gsr compress`** (gsr-tooling @ 6bafd3b) | verifier 390,426 → 306,605 WU (−21%) | measured (consensus pass on a real seal) | unrolling charge 223.7 M → 286.2 M varops; within budget |
| Our own greedy macro compressor (superseded 2026-10-30, `compress.py` in git at 068d104) | the then verifier transaction V 390,994 → 331,795 WU (−15%) | measured | — |
| Truncated digests (32 → 26 B; ≥ 104-bit collision resistance for a 100-bit target) | −25.6 kWU (Merkle paths and caps are 136,768 B of the seal, cited) | estimated | new recursion circuit with a truncated hasher; one OP_LEFT per hash inside a macro (≈ 0 committed bytes) |
| Fewer queries, traded for grinding | ≈ −4.2 kWU per query dropped (4,172 B of seal per query) | estimated from the measured per-query bytes | RISC Zero's recursion circuit has no grinding today; conjectured FRI soundness |
| Merkle multiproof dedup | up to −40% of path bytes claimed for Plonky3-style pruning (cited, ekrem:next-verifiers.md:51) | cited | prover format change |
| Smaller final wrapper circuit | "the only lever that touches all four phases at once" (cited, risc0-verifier-sizing.md:157-162) | cited | new circuit |
| Multi-transaction verification (split the verifier into k transactions carrying a state hash) | lifts the 4 MB unrolled-script limit of one leaf | not needed: the settle leaf unrolls to 85% of it | k × fixed overhead; more race surface |

The varops floor (≈ 186k WU) is below today's verifier, so weight still binds after the prover-side levers.
Going much lower needs a smaller final circuit; from there, arithmetic and hashing prices start to matter (C3).

## C3. Extension-field kernels and field opcodes (measured unless labelled)

`field_kernels.py` (removed on 2026-10-30; in git at 068d104), `measurements/field_kernels.json`. Each kernel was checked against a Python reference on 27 inputs,
including all coefficients = p − 1. Varops are the maximum over those inputs.

| Field | Kernel | Bytes | Varops | Via macro (2 B per call) |
|---|---|---:|---:|---:|
| 31-bit base (any) | `MUL <p> MOD` | 7 | 6,286 | 8,342 |
| BabyBear⁴ (x⁴ = 11) | naive (16 MUL via PICK) | 146 | 204,016 | 245,180 |
| BabyBear⁴ | **packed** (one 36 B × 36 B MUL, 72-bit slots) | **69** | **70,164** | 85,268 |
| KoalaBear⁴ (x⁴ = 3) | naive | 146 | 203,976 | 245,140 |
| KoalaBear⁴ | **packed** | **69** | **70,164** | 85,268 |
| QM31 (u⁴ = 4u² − 5) | naive | 211 | 283,048 | 338,460 |
| QM31 | **packed** (two folds, offset keeps slots ≥ 0) | **131** | **113,102** | 137,654 |
| BabyBear⁴ / KoalaBear⁴ | `OP_FIELD_MUL`, generic draft pricing | ~3 | ~441,000 | measured 2026-10-12 on the field-opcode branch `core/gsr/gsr-groth16-field-ops` (our survey note, removed 2026-10-30, in git at e38061b) |
| QM31 | `OP_FIELD_MUL`, generic draft pricing | ~3 | ~589,000 | cited (same) |

- QM31 is written in the power basis of u (i = u² − 2). Stwo's tower basis
  `(a + b·i) + (c + d·i)·u` converts linearly at the boundary. The QM31 packed kernel is new.
  It needs a second fold because u⁴ has two terms, and an offset of `(35p², 10p², 5p², 0)`
  keeps every slot non-negative under unsigned arithmetic.
- **Do extension-field opcodes help?**
  1. *Weight* (the binding limit): no. A kernel behind a macro is 2 committed bytes per call. An opcode needs ≥ 2 bytes (descriptor pick + opcode).
     - Upper bound on savings: remove all arithmetic bytes, i.e. 17.1% of RISC Zero's committed script as ported. That is ≤ 7% of its weight (estimated).
  2. *Varops*: under the generic draft pricing (441k / 589k), the opcode is 5–6× **more** expensive than packed Script.
  3. **Dedicated small-field pricing.** A native Fp⁴ multiply priced by the BIP 440 primitives would cost about 3.2k varops (estimated):
     - BASE 300 + 2 × READ(16) 764 + MUL(16,16) 1,260 + WRITE(16) 912.
     - That is ~22× cheaper than packed Script.
     - It would lower the varops floor. That matters only once the proof shrinks to near the floor.
  4. **Small fields need their own benchmarked profile.** Only BN254 has a calibrated profile on the field-ops branch; the generic price carries a 10× scale factor (`GENERIC_MULTIPLICATION_COST_SCALE`, cited). For 31-bit extension fields, plain 0xc2 Script with packing is the better deal today.

## C4. Pairing reference (cited; not usable under P4)

| Verifier | Weight | Varops | Source |
|---|---:|---:|---|
| BN254 Groth16, plain GSR Script (flat macros) | 243,900 WU | 2.44 B | cited (`zk/groth16/main/BITCOIN_GSR_STATS.md:24-36`) |
| BN254 Groth16, generic field opcodes | 61,791 WU | 598 M | cited (`zk/groth16/field-ops/GROTH16_NO_NEW_OPCODE_OPTIMIZATION_RESEARCH.md`) |
| BN254 Groth16, 16 BN254-specific opcodes | **1,865 WU** | 18.2 M | cited (`core/gsr/gsr-groth16-field-ops/GROTH16_FIELD_OPS_LOG.md:11-16`) |
| SP1 → Groth16 withdrawal, plain GSR, regtest | 334,846 WU | 2.88 B | cited (`zk/groth16/field-ops/tools/coins-sp1/WITHDRAWAL_MILESTONE.md:123-129`) |
| coins-gsr-v1 (SP1 → Groth16) per transition | 337–343 kWU | 3.33–3.35 B | `docs/notes/coins-gsr-v1-and-l2-ideas.md` §0 |

These were measured on older cost schedules. A STARK → Groth16 wrap with BN254
opcodes would make the verifier about 165× smaller than the bridge's, but:
- it needs a circuit-specific trusted setup, which violates P4;
- it is broken by a quantum adversary (pairings);
- it adds a wrap prover.

Pairing opcodes are therefore the strongest size lever and the one the trust
definition rules out.

## C5. Amortization (derived from measured weights; gsr-rollup `rollup/measure/amortize.py`)

Inputs (measured):
- settlement S with the RISC Zero verifier, empty batch: 309,975 WU (the verifier 306,605 WU of it; with the
  stand-in, 3,370 WU).
- marginal costs inside S:

  | Item | WU each |
  |---|---:|
  | deposit | +772 |
  | request | +1,049 |
  | transfer to a new account (DA) | +49 |
  | withdrawal (its P2TR payout output) | +173 |

Settlement fixed cost: 310.0k WU. One settlement may fill a 4 MWU block, leaving ≈ 3.69 MWU for the batch;
gsr-net's 400 kWU relay limit leaves ≈ 90 kWU (D-3).

| Transfers per settlement | WU per transfer | vB per transfer |
|---:|---:|---:|
| 10 | 31,047 | 7,762 |
| 100 | 3,149 | 787 |
| 1,000 | 359 | 90 |
| 1,839 (fills the 400 kWU relay limit) | 218 | 54 |
| 75,404 (fills a 4 MWU block) | 53 | 13 |

- **Deposit.** The user's deposit transaction is 616 WU. The settlement adds 772 WU plus a share of the fixed cost.
- **Withdrawal.** About 173 WU each (its output in S), plus a share of the fixed cost.
- **Several bridges.** Each bridge settles with its own proof. One proof for several bridges or settlements needs
  the two-transaction design (`docs/notes/two-transaction-settlement.md`).
- **Floor.** A plain on-chain payment is ≈ 440 WU, so the bridge's per-transfer footprint falls below an L1 payment
  at about 790 transfers per settlement (derived); a block-filling settlement reaches 53 WU per transfer.

## C6. Decision table

| Option | Verifier weight | Varops (used / budget) | Relay-standard? | Prover | Trust | PQ | Status |
|---|---:|---:|---|---|---|---|---|
| RISC Zero as ported (alone in a leaf) | 390,426 WU | 1.77 B / 3.90 B | yes | RISC Zero + padded SHA suite | none beyond STARK | yes (hash-only) | measured |
| **RISC Zero, `gsr anchor` + `gsr compress`, bound to `pi`, in the settlement** | **306,605 WU** | 1.86 B / 3.10 B | **yes** (consensus pass on a real seal; mined on regtest as V before D-3) | same; proves our program | same | yes | **measured; chosen** (D-14, D-23) |
| + 26-byte digests | ≈ 281k WU | ≈ 1.85 B | yes | new recursion circuit | same | yes | estimated |
| + dedicated small-field opcodes | ≤ −7% | lower | — | same | same | yes | estimated |
| + generic field opcodes | ± 0 WU | higher (5–6×) | — | same | same | yes | estimated (kernels measured) |
| Stwo, `gsr anchor` + `gsr compress` (§C7, alone in a leaf) | 259,421 WU | 1.37 B / 2.59 B | yes (< 400k) | no prover for our program | same | yes | measured (fixture proof) |
| Groth16 wrap, generic field opcodes | 61,791 WU | 0.60 B | yes | STARK + Groth16 wrap | **trusted setup** | **no** | cited; rejected (P4) |
| Groth16 wrap, BN254 opcodes | 1,865 WU | 0.02 B | yes | same | **trusted setup** | **no** | cited; rejected (P4) |

## C7. Stwo, for comparison (measured; fixture proof only)

Ekrem's recursive Stwo verifier (Circle STARK over M31; 8 queries, blowup 2^9, 28 grinding bits; about 100-bit
conjectured) checks a fixed upstream proof bundle. No statement of ours is bound to it, and we have no Stwo
prover for our program: that needs a Stwo circuit for the transition program, or a Stwo-based zkVM, plus the
recursion down to a SHA-256 final proof.

| | Stwo as ported | Stwo, `gsr anchor` + `gsr compress` |
|---|---:|---:|
| Weight, alone in a leaf | 364,611 WU | **259,421 WU** |
| Proof items | 224,896 B (56 items) | same |
| Verifier script | 139,129 B | 33,941 B (548 macros, 11,559 B) |
| Varops used / budget | 1.31 B / 3.65 B (36%) | 1.37 B / 2.59 B (53%) |
| Unrolled script | 1,054,095 B | 1,055,531 B |

- With the same tools, Stwo's verifier is ≈ 47 kWU (15%) lighter than RISC Zero's, mostly because its script is
  smaller (33.9 kB against 77.3 kB) at about the same proof size.
- Stwo's security is `pow_bits + log_blowup × queries`, so 7 queries with 37 grinding bits (−16,264 B) and
  26-byte digests (≈ −18 kB) would bring it to ≈ 225k WU (estimated; needs a re-proved final layer).
- Our earlier compressor gave 269,701 WU (D-23, superseded).
- Stwo's arithmetic is ≤ 1.0% of its committed script, so field opcodes save ≤ 2% of its weight (estimated).

## 7. Reproduce

From the repository root:

```
python3 verifier_size/port.py measure                # ported verifiers, consensus
python3 verifier_size/measure_verifier_tx.py measure # Ekrem's verifiers alone in a leaf (stwo, risc0 as ported; stwo_c compressed) -> measurements/measure_verifier_tx.json
# in gsr-rollup: the rollup's settlement with the verifier (real and twin), and C5
python3 rollup/zkproof/verifier_leaf.py measure   # -> measurements/zkproof_v.json
python3 rollup/measure/amortize.py                # -> measurements/amortization.json
```

`gsr anchor` and `gsr compress` run through `gsrlib.gsr_compress` (gsr-tooling at `projects/gsr-tooling`, override
with `GSR_TOOL`), cached in `bridge/build/verifiers/` and gsr-rollup's `rollup/zkproof/build/`. Uncached, anchoring tries seven depths: about
3–5 minutes per verifier on 14 cores.
