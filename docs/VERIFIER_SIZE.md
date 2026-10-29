# Verifier size (workstream C)

Labels: **measured** (run here, command in §7), **estimated** (our model, formula given),
**cited** (file or source given). All weights are for gsr-net consensus
(gsr `2154bf5514`, BIP 440 v0.3.0 varops, budget = 10,000 × weight − 500,000 per 0xc2 input).

## Answer

- **Today (measured).** Ekrem's two STARK verifiers, ported to gsr-net:
  - Stwo: 364,611 WU.
  - RISC Zero: 390,426 WU.

  Both are standard on gsr-net (`testmempoolaccept`). **Weight binds, varops do not**: they use 36% and 45% of the budget.
- **Below today's size without touching the proof (measured).** Extracting repeated instruction sequences into more reusable macros leaves the unrolled script byte-identical:
  - Stwo: **269,125 WU** (−26%).
  - RISC Zero: **331,219 WU** (−15%).
  - The verifier transaction V with the compressed Stwo verifier is 269,701 WU. It is accepted by gsr-net `testmempoolaccept` and mined on regtest with standard policy.
- **With prover-side changes (estimated):**
  - 7 queries with 37 grinding bits and 26-byte Merkle digests take Stwo to about 235k WU.
  - The varops floor is about 133k WU.
- **Extension-field opcodes do not shrink a weight-bound verifier.**
  - Measured packed Script kernels:
    - BabyBear⁴ / KoalaBear⁴: 69 B and 70,164 varops.
    - QM31: 131 B and 113,102 varops.
  - All of them beat the generic `OP_FIELD_MUL` draft pricing (441k and 589k varops, cited) by 5–6×.
  - Behind a macro, a kernel already costs 2 committed bytes per call, so an opcode saves no weight. Upper bound: ≤ 2% for Stwo and ≤ 7% for RISC Zero (estimated).
  - Dedicated small-field pricing (≈ 3k varops, estimated) would lower the varops floor by at most ~18% (Stwo). That matters only once the weight approaches the floor.
- **Pairing opcodes would make the verifier ~140× smaller** (Groth16 with BN254 opcodes: 1,865 WU, cited), at the price of a trusted setup and no post-quantum security. They are excluded by P4 and kept as a reference only.

## C1. Where the bytes are (measured)

| | Stwo | Stwo, compressed | RISC Zero | RISC Zero, compressed |
|---|---:|---:|---:|---:|
| Weight (standalone spend) | 364,611 | **269,125** | 390,426 | **331,219** |
| Proof items (witness, unchanged) | 224,896 B (56 items) | 224,896 B | 227,724 B (762 items) | 227,724 B |
| ↳ of which per-query | 8 × 16,264 = 130,112 B | same | 50 × 4,172 = 208,600 B (seal) | same |
| Tapscript | 139,129 B | 43,645 B | 160,600 B | 101,393 B |
| ↳ macro declarations | 5,638 B (128) | 15,546 B (600) | 13,356 B (14) | 19,695 B (526) |
| ↳ main script | 133,491 B | 28,099 B | 147,244 B | 81,698 B |
| Varops used / budget | 1.306 B / 3.646 B (36%) | 1.328 B / 2.691 B (49%) | 1.767 B / 3.904 B (45%) | 1.793 B / 3.312 B (54%) |
| ↳ unrolling charge | 220.9 M | 242.5 M | 223.7 M | 249.4 M |
| Unrolled script (4 MB limit) | 1,054,095 B | identical | 3,361,215 B (84%) | identical |
| Varops floor (varops / 10,000) | 131k WU | 133k WU | 177k WU | 179k WU |

Committed script bytes by role, before compression (static histogram, measured; `stark_verifier/README.md`):

| Role | Stwo | RISC Zero |
|---|---:|---:|
| PICK/ROLL with index pushes | 50.4% | 58.8% |
| OP_CALLMACRO references | 38.3% | 10.8% |
| field arithmetic (with operand pushes) | 1.0% | 17.1% |
| SHA256 | 0.4% | 0.25% |

**Reading.** About 60% of the weight is proof data and 40% is script. The script is
mostly operand routing (PICK/ROLL) and macro references. Hashing and field
arithmetic take almost no committed bytes. The main script was straight-line, so the same routing
patterns repeat for every query and every constraint. That is what compression removes.

## C2. Levers

| Lever | Effect | Label | Cost / caveat |
|---|---|---|---|
| **Macro compression of the main script** (greedy repeated-sequence extraction, most-called macros at 1-byte indices) | Stwo −95,486 WU (−26%); RISC Zero −59,207 WU (−15%) | measured (`compress.py`; unrolled script identical; consensus pass) | +21.6 M / +25.7 M varops of unrolling charge; within budget |
| Fewer queries, more grinding (Stwo: security = pow_bits + log_blowup × q, conjectured) | q 8 → 7 with pow 28 → 37: −16,264 B proof ≈ −16k WU; q → 6 with pow 46: −32.5k WU | estimated from the measured per-query proof bytes | prover grinds 2^37 (seconds–minutes on a GPU) or 2^46 (≈ hours); conjectured FRI soundness; per-query script bytes are already shared by macros |
| Higher blowup (2^9 → 2^10, q 8 → 7, pow 30) | ≈ −11.6 kWU (−16,264 B plus +1 Merkle level per query path, ≈ 21 trees × 32 B per query) | estimated | prover 2× slower |
| Truncated digests (32 → 26 B; ≥ 104-bit collision resistance for a 100-bit target) | Stwo: −12 to −20 kWU if digests are 50–80% of per-query bytes; RISC Zero: −25.6 kWU (Merkle paths and caps are 136,768 B of the seal, cited) | estimated | needs a re-proved final layer with a truncated hasher; one OP_LEFT per hash inside a macro (≈ 0 committed bytes) |
| Merkle multiproof dedup | RISC Zero: up to −40% of path bytes claimed for Plonky3-style pruning (cited, ekrem:next-verifiers.md:51); Stwo's decommitments are already batched | cited | prover format change |
| Smaller final wrapper circuit | "the only lever that touches all four phases at once" (cited, risc0-verifier-sizing.md:157-162) | cited | new circuit |
| PICK/ROLL scheduling (register allocation in the generator) | part of the 50–59% routing share; compression already removes repeated patterns | not quantified | generator change |
| Multi-transaction verification (split V into k standard transactions carrying a state hash) | removes the 400 kWU ceiling | not needed: V already fits | k × fixed overhead; more race surface |

**Combined estimate for Stwo.** 269,125 (measured) − 16,264 (q = 7, pow 37) − ~18,000 (26-byte digests) ≈ **235k WU**.
This is still above the 133k WU varops floor. Going much lower needs a smaller final circuit. A ≈ 100 kB proof plus a ≈ 40 kB script
would hit the varops floor. From there, arithmetic and hashing prices start to matter (C3).

## C3. Extension-field kernels and field opcodes (measured unless labelled)

`bridge/field_kernels.py`. Each kernel was checked against a Python reference on 27 inputs,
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
| BabyBear⁴ / KoalaBear⁴ | `OP_FIELD_MUL`, generic draft pricing | ~3 | ~441,000 | cited (`docs/notes/local-zk-verifiers.md` §0b, FOC branch) |
| QM31 | `OP_FIELD_MUL`, generic draft pricing | ~3 | ~589,000 | cited (same) |

- QM31 is written in the power basis of u (i = u² − 2). Stwo's tower basis
  `(a + b·i) + (c + d·i)·u` converts linearly at the boundary. The QM31 packed kernel is new.
  It needs a second fold because u⁴ has two terms, and an offset of `(35p², 10p², 5p², 0)`
  keeps every slot non-negative under unsigned arithmetic.
- **Do extension-field opcodes help?**
  1. *Weight* (the binding limit): no. A kernel behind a macro is 2 committed bytes per call. An opcode needs ≥ 2 bytes (descriptor pick + opcode).
     - Upper bound on savings: remove all arithmetic bytes, i.e. 1.0% of Stwo's committed script and 17.1% of RISC Zero's. That is ≤ 2% and ≤ 7% of their weights (estimated).
  2. *Varops*: under the generic draft pricing (441k / 589k), the opcode is 5–6× **more** expensive than packed Script.
  3. **Dedicated small-field pricing.** A native Fp⁴ multiply priced by the BIP 440 primitives would cost about 3.2k varops (estimated):
     - BASE 300 + 2 × READ(16) 764 + MUL(16,16) 1,260 + WRITE(16) 912.
     - That is ~22× cheaper than packed Script.
     - Stwo's arithmetic is about 8,667 mul + 15,747 add + 10,562 sub (cited dynamic counts). At the measured 6,286 / 5,538 / 9,042 varops per M31 mul / add / sub, that is ≤ 240 M varops, ≤ 18% of the total (estimated upper bound, since Stwo reduces lazily).
     - A cheap opcode would lower the varops floor from ~133k to ~110k WU. That matters only once the proof shrinks to near the floor.
  4. **Small fields need their own benchmarked profile.** Only BN254 has a calibrated profile on the field-ops branch; the generic price carries a 10× scale factor (`GENERIC_MULTIPLICATION_COST_SCALE`, cited). For 31-bit extension fields, plain 0xc2 Script with packing is the better deal today.

## C4. Pairing reference (cited; not usable under P4)

| Verifier | Weight | Varops | Source |
|---|---:|---:|---|
| BN254 Groth16, plain GSR Script (flat macros) | 243,900 WU | 2.44 B | `docs/notes/local-zk-verifiers.md` §0a (MN/BITCOIN_GSR_STATS.md:24-36) |
| BN254 Groth16, generic field opcodes | 61,791 WU | 598 M | same (FO/GROTH16_NO_NEW_OPCODE_OPTIMIZATION_RESEARCH.md) |
| BN254 Groth16, 16 BN254-specific opcodes | **1,865 WU** | 18.2 M | same (FOC/GROTH16_FIELD_OPS_LOG.md:11-16) |
| SP1 → Groth16 withdrawal, plain GSR, regtest | 334,846 WU | 2.88 B | same (WITHDRAWAL_MILESTONE.md:123-129) |
| coins-gsr-v1 (SP1 → Groth16) per transition | 337–343 kWU | 3.33–3.35 B | `docs/notes/coins-gsr-v1-and-l2-ideas.md` §0 |

These were measured on older cost schedules. A STARK → Groth16 wrap with BN254
opcodes would make V about 140× smaller than the compressed Stwo verifier, but:
- it needs a circuit-specific trusted setup, which violates P4;
- it is broken by a quantum adversary (pairings);
- it adds a wrap prover.

Pairing opcodes are therefore the strongest size lever and the one the trust
definition rules out.

## C5. Amortization (derived from measured weights; `bridge/amortize.py`)

Inputs (measured):
- verifier transaction V: m = 1 / 4 certificates per V.
  - compressed Stwo: 269,701 / 270,752 WU;
  - compressed RISC Zero: 331,795 / 332,846 WU.
- base settlement S: 4,455 WU.
- marginal costs inside S:

  | Item | WU each |
  |---|---:|
  | deposit | +800 |
  | request | +926 |
  | transfer to a new account (DA) | +49 |
  | withdrawal | +50, plus ≈ 310 for its share of withdrawal-tree expansion (2,197 WU per 8 payouts) |

Settlement fixed cost = V/m + S_base: 274k WU (m = 1) or **72k WU (m = 4)** with compressed Stwo.

| Transfers per settlement | WU per transfer, m = 1 | WU per transfer, m = 4 | vB per transfer, m = 4 |
|---:|---:|---:|---:|
| 10 | 27,461 | 7,260 | 1,815 |
| 100 | 2,790 | 770 | 193 |
| 1,000 | 323 | 121 | 30 |
| 10,000 | 76 | 56 | 14 |

- **Deposit.** The user's deposit transaction is 616 WU (154 vB). The settlement adds 800 WU plus a share of the fixed cost.
- **Withdrawal.** About 360 WU each, plus a share of the fixed cost.
- **Several bridges.** m certificates in one V can serve m different bridges (verify2/verify4 leaves, different `bridge_id` in each c_j), so small bridges can share one proof.
- **Floor.** At high batch sizes the DA (48 B per changed account) dominates. A plain on-chain payment is ≈ 110 vB, so the bridge's per-transfer footprint falls below an L1 payment at about 300+ transfers per settlement (m = 4).

## C6. Decision table

| Option | V weight | Varops (used / budget) | Standard? | Prover | Trust | PQ | Status |
|---|---:|---:|---|---|---|---|---|
| Stwo as ported | 365,179 WU (V, m = 1) | 1.31 B / 3.65 B | yes (gsr-net accept) | Stwo recursive (exists) | none beyond STARK | yes (hash-only) | measured |
| **Stwo, macro-compressed** | **269,701 WU** | 1.33 B / 2.70 B | **yes** (gsr-net accept, regtest standard policy) | same | same | yes | **measured; chosen** (D-23) |
| RISC Zero as ported | 390,994 WU | 1.77 B / 3.91 B | yes | RISC Zero + padded SHA suite | same | yes | measured |
| RISC Zero, macro-compressed | 331,795 WU | 1.80 B / 3.32 B | yes (< 400k) | same | same | yes | measured |
| Stwo compressed + q = 7 / pow 37 + 26-B digests | ≈ 235k WU | ≈ 1.3 B | yes | re-proved final layer | same | yes | estimated |
| + generic field opcodes | ± 0 WU | higher (5–6×) | — | same | same | yes | estimated (kernels measured) |
| + dedicated small-field opcodes | −0 to −2% (Stwo), ≤ −7% (RISC Zero) | ≤ −18% | — | same | same | yes | estimated |
| Groth16 wrap, generic field opcodes | 61,791 WU | 0.60 B | yes | STARK + Groth16 wrap | **trusted setup** | **no** | cited; rejected (P4) |
| Groth16 wrap, BN254 opcodes | 1,865 WU | 0.02 B | yes | same | **trusted setup** | **no** | cited; rejected (P4) |

## 7. Reproduce

All commands are run from `bridge/`:

```
python3 stark_verifier/port.py measure        # ported verifiers, consensus
python3 stark_verifier/compress.py stwo risc0 # compression, writes measurements/verifier_compressed.json + *_compressed_script.hex
python3 measure_verifier_tx.py measure                    # V with each verifier, m = 1, 2, 4 -> measurements/real_v.json
python3 measure_verifier_tx.py gsrnet-accept stwo_c       # gsr-net testmempoolaccept of V (funding only; V never broadcast)
python3 measure_verifier_tx.py regtest stwo_c             # mine V on a private regtest node (standard policy)
python3 field_kernels.py                           # C3 kernels -> measurements/kernels.json
python3 amortize.py                          # C5 -> measurements/amortization.json
```
