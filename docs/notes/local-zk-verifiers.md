# Local ZK verifiers, field arithmetic and varops tooling (survey)

Date: 2026-10-12. This is a read-only survey for workstream C (C1–C4). Nothing
under `core/gsr/` was modified; binaries there were only executed
(`bitcoin-util evalscript`, which writes nothing).

Every number carries one of three labels:
- **[cited: path:line]**: taken from a file.
- **[measured here]**: run during this survey against a local `bitcoin-util
  evalscript`. Section 8 reproduces the method and the kernel bytes.
- **[derived]**: computed from cited code, with the formula shown.

Path keys:

| Key | Path |
| --- | --- |
| `GN` | `/Users/julian/Code/bitcoin/core/gsr/gsr-net` |
| `G` | `/Users/julian/Code/bitcoin/core/gsr/gsr` |
| `FOC` | `/Users/julian/Code/bitcoin/core/gsr/gsr-groth16-field-ops` (node branch with field opcodes) |
| `FO` | `/Users/julian/Code/bitcoin/zk/groth16/field-ops` (Rust verifier repo) |
| `MN` | `/Users/julian/Code/bitcoin/zk/groth16/main` |
| `BT` | `/Users/julian/Code/bitcoin/zk/groth16/bitcoinkernel-tracer` |
| `S` | `/Users/julian/Code/bitcoin/zk/stark` |
| `GPV` | `S/gsr-plonk-verifier/crates/bitcoin-circle-stark` |
| `BIPF` | `/Users/julian/Code/bitcoin/bips/bip-unknown-field-arithmetic.md` |
| `B2` | `/Users/julian/Code/bitcoin/zk/bitvmGsr/experiments/phase2-primitives` |

---

## 0. Headline numbers for C1–C4

### 0a. Reference verifiers (BN254 Groth16 and STARK)

| Quantity | Value | Source |
| --- | ---: | --- |
| **"~100k WU" reference**: BN254 Groth16 using only Liam's five generic field opcodes, nested macros, provisional charges | 64,572 WU serialized → **99,732 WU effective** (35,156 B padding item); 997,311,086 varops; 45.392 ms (later 35.67 ms) | [cited: FO/LIAM_EXACT_GSR_BENCHMARK.md:3-11], [cited: BIPF:48-53], [cited: FO/GROTH16_VARIANT_BENCHMARK_MATRIX.md:28] |
| same, earlier run without descriptor-state charges | 97,438 WU effective, 974,377,086 varops | [cited: FO/LIAM_EXACT_GSR_BENCHMARK.md:24-33] |
| best generic-field-op Groth16 (Liam ops plus the Miller-endpoint G2 subgroup check) | **61,791 WU**, no padding; 598,434,764 varops; 24,294 B script; 20.58 ms | [cited: FO/GROTH16_NO_NEW_OPCODE_OPTIMIZATION_RESEARCH.md:14-16,182-186], [cited: FO/GROTH16_VARIANT_BENCHMARK_MATRIX.md:29] |
| Groth16 with 16 BN254-specific opcodes (Miller product, residue check, …) | 1,865 WU; 18,203,657 varops; 792 B script | [cited: FOC/GROTH16_FIELD_OPS_LOG.md:11-16,26-28] |
| Groth16 in plain GSR Script (no field opcodes), flat macros, Miller endpoint | 107,018 WU logical → **243,900 WU funded**; 2,438,994,398 varops | [cited: MN/BITCOIN_GSR_STATS.md:24-36] |
| SP1 Groth16 withdrawal on regtest (plain GSR) | 334,846 WU; 2,884,893,855 arithmetic varops | [cited: FO/tools/coins-sp1/WITHDRAWAL_MILESTONE.md:123-129] |
| **Circle-STARK (stwo Fibonacci-PLONK, LOG_N_ROWS=5, 8 queries) in one 0xc2 tx, mined on regtest** | 133,718 WU; 59,502 B covenant script (macro); 455,159,392 varops for the macro script, 415,418,648 raw (gsr `ed908e3371`, may be stale) | [cited: GPV/BENCHMARKS.md:1127-1143] |
| RISC Zero succinct STARK on GSR (external, ekrembal) | 388,398 WU, 2.08B varops | [cited: projects/gsr-trustless-bridge/BRIEF.md §3 "External"] |

### 0b. Extension-field kernels (31-bit fields)

| Kernel | Bytes | Varops | Source |
| --- | ---: | ---: | --- |
| 31-bit `a*b mod p`: `OP_MUL <p> OP_MOD`, gsr-net | 7 | 6,286 | [measured here]; [derived] 2,860 + 1,156 + 2,270 |
| F_p^4 multiply, **naive** (16 `OP_MUL`, lazy reduction, operands via `OP_PICK`), BabyBear / KoalaBear, gsr-net | 122 | 183,824 / 182,552 | [measured here] |
| F_p^4 multiply, **Kronecker-packed** (one 36B×36B `OP_MUL`, 72-bit slots), BabyBear and KoalaBear, gsr-net | **69** | **70,164** (max over 20 inputs, including all coefficients = p−1) | [measured here] |
| same packed kernel under the FOC branch's older schedule | 69 | 80,391 | [measured here] |
| same naive kernel under the FOC schedule | 122 | 180,615 / 179,999 | [measured here] |
| `OP_FIELD_MUL`, BabyBear^4 / KoalaBear^4 descriptor (29 B), warm, FOC | ~3 if the descriptor is picked | ~441,000 (445,381 measured including 2DUP, descriptor push and DROP) | [measured here]; [derived] 441,448 |
| `OP_FIELD_MUL`, QM31 tower descriptor (38 B), FOC | ~3 | ~589,000 (593,426 measured including overhead) | [measured here]; [derived] 589,466 |
| `OP_FIELD_MUL`, base field (31-bit) | ~3 | ~37,000 (40,744 with overhead) | [measured here]; [derived] 36,934 |
| `OP_FIELD_ADD`, F_p^4 | ~3 | ~23,000 (26,981 with overhead) | [measured here]; [derived] 23,048 |

**Key finding for C2 [derived from 0b].** Under the provisional *generic*
schedule, one `OP_FIELD_MUL` on a 31-bit quartic costs about 5.5× the varops of
the packed Script kernel on the same branch (441k vs 80k). It costs about 6.3×
the packed kernel on gsr-net (70k).

At 10,000 varops per WU, per F_p^4 multiply:
- **Field opcode:** about 44 WU of compute and a few bytes, so it is
  compute-bound.
- **Packed Script inline:** 69 B against 7 WU of compute, so it is byte-bound
  at about 69 WU.
- **Packed Script behind reusable macros** (a few bytes per call): compute-bound
  at about 7 WU.

So with macros, plain 0xc2 Script beats the generic field opcode for 31-bit
extension fields by roughly 6×. The generic price carries an explicit 10×
factor, `GENERIC_MULTIPLICATION_COST_SCALE{10}` [cited:
FOC/src/script/generic_field.cpp:806]. Only BN254 has a recognized, separately
benchmarked profile [cited: FOC/src/script/generic_field.cpp:1041-1043],
[cited: BIPF:278-282]. A BabyBear, KoalaBear or QM31 profile would need its own
benchmark before the opcode could be competitive.

---

## 1. Varops schedule on gsr-net (BIP 440 as implemented)

`GN` is `gsr` HEAD `2154bf5514` plus four `contrib:` commits: public signet
deployment, explorer, faucet/playground and web fallback (`git log`).
`merge-base --is-ancestor 2154bf5514 HEAD` is true, and none of the four
commits touches `src/script`. Consensus code on gsr-net is therefore identical
to branch `gsr`.

Cost primitives [cited: GN/src/script/varops.h]. W(n) is n rounded up to a
multiple of 8.

| Primitive | Formula | Line |
| --- | --- | --- |
| BASE (every opcode) | 300 | 24 |
| READ(n) | 350 + 2·W(n) | 26 |
| WRITE(n) | 800 + 7·W(n) | 29 |
| ARITH(n) | 200 + 3·W(n) | 31 |
| MOVE(k) | 200 + 23·k | 34 |
| MUL(n ≥ m) | 700 + W(n) + 18·W(m) + W(n)·W(m) | 38-42 |
| DIV/MOD(n, m) | 1150 + 60·q + 11·W(m) + q·W(m), where q = max(0, W(n) − W(m)) | 45-57 |
| HASH(n) | 50 + 40·H(n), where H = n + 72 rounded down to a multiple of 64 | 60-62 |
| SIGCHECK | 500,000 | 65 |
| OP_TX select(k) | 1550 + 620·k | 71 |
| Budget | 10,000 varops per WU | 196-202 |

Opcode charges [cited: GN/src/script/interpreter.cpp]:
- `OP_MUL` charges BASE + 2·READ + MUL + **WRITE(W(n1) + W(n2))**. The write
  covers the full product span and is charged before multiplying (1934-1947).
- `OP_DIV` and `OP_MOD` trim trailing zero bytes, then charge BASE + 2·READ +
  DIV. The result is pushed **in place, with no WRITE** (1949-1966).
- So a 4B×4B `OP_MUL` costs 300 + 732 + 916 + 912 = 2,860, and an 8B-by-4B
  `OP_MOD` costs 300 + 732 + 1,238 = 2,270 [derived; confirmed in §8].
- The test vectors in `GN/src/test/data/varops.json` agree: for example
  READ(1) = 366, WRITE(9) = 912 and BASE = 300.

BIP 441 byte operations, useful for packing [cited: bips/bip-0441.md:181-203]:
- `OP_LEFT` costs BASE + READ(offset). Truncation is free and the operation is
  safe on short inputs.
- `OP_SUBSTR` costs BASE + 2·READ + ARITH(result). It truncates and never fails
  on out-of-range input.
- `OP_RIGHT` costs BASE + READ + ARITH(result).
- `OP_CAT` costs BASE + WRITE(n1 + n2) (178).
- Numbers are unsigned little-endian of arbitrary length, and arithmetic
  outputs are minimal [cited: bips/bip-0441.md:28,109,135,375-376].

Transaction budget [cited: GN/src/script/interpreter.cpp:3051-3081]:
- The budget is the transaction weight × 10,000, after removing the weight of
  inputs that do not fund it (funding classes at 3022-3044).
- One SIGCHECK (500,000) is subtracted per `WEIGHT_LESS_COMMITMENT` input
  (3077-3080). The vectors say the input's "weight funds the budget, less one
  SIGCHECK for its commitment check" (`GN/src/test/data/varops.json`,
  "Transaction budget").
- The budget is shared by all 0xc2 inputs of a transaction [cited:
  GN/test/functional/feature_tapleaf_0xc2.py:668-760].

Opcode bytes on gsr-net [cited: GN/src/script/script.h]:

| Opcode | Byte | Line |
| --- | --- | --- |
| OP_CAT | 0x7e | 147 |
| OP_SUBSTR, OP_LEFT, OP_RIGHT | 0x7f, 0x80, 0x81 | 148-150 |
| OP_INVERT, OP_AND, OP_OR, OP_XOR | 0x83–0x86 | 154-157 |
| OP_2MUL, OP_2DIV | 0x8d, 0x8e | 166-167 |
| OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_MOD | 0x93–0x97 | 173-177 |
| OP_LSHIFT/UPSHIFT, OP_RSHIFT/DOWNSHIFT | 0x98, 0x99 | 178-179 |
| OP_TWEAKADD | 0xbe | 225 |
| OP_TX | 0xbf | 228 |
| OP_CHECKSIGFROMSTACK | 0xcc | 231 |
| OP_BYTEREV | 0xcf | 234 |
| OP_MACRO, OP_CALLMACRO | 0xd0, 0xd1 | 237-238 |

OP_SUCCESS handling is in `IsTapleaf0xC2OpSuccess` [cited:
GN/src/script/script.cpp:389-423]. Unlisted bytes, including 0xd4–0xda, fall
through to `IsOpSuccess` and remain free for a field-opcode soft fork.

### 1a. `/Users/julian/Code/bitcoin/varop-calibration-*.json`

There are four files, all with schema `varop-calibration-v1` and model
`read-write-arith-v1`. All four come from one AMD Ryzen 9 9950X running
Windows 11 with Clang 23.1.2 and SHA-NI (fields `machine`, `normalization`).

| File | `head` | `status` | Epochs (ref/prim) | T_pre (s) | varops/ns | primitive samples |
| --- | --- | --- | --- | ---: | ---: | ---: |
| `-3epoch` | add72a8f7e | quick run | 3/3 | 1.6592 | 24.11 | 27,699 |
| `-full` | aceaec55cb (= gsr-merge HEAD) | single-machine | 5/7 | 1.6350 | 24.46 | 64,666 |
| `-full-2` | 1be4628bae | single-machine | 5/7 | 1.6390 | 24.41 | 64,666 |
| `-full-3` | 1be4628bae | single-machine | 5/7 | 1.6406 | 24.38 | 64,666 |

Top-level keys:
- `producer_manifest`: 2,052 probes (kind, items, bytes).
- `opcode_compositions`: 78 rows, each with opcode, "candidate formula",
  coefficients used and cost-test status ("exact budget verified (k successful
  cases)"). Examples: `OP_MUL = BASE + READ(n1) + READ(n2) + MUL(n, m) +
  WRITE(W(n1)+W(n2))`; `OP_MOD = BASE + READ + READ + DIV(n, m) + WRITE(out)`.
  Note that gsr-net no longer charges that WRITE for `OP_MOD`.
- `normalization`: budget 40,000,000,000, local pre-v2 worst seconds,
  varops/ns.
- `reference`: 87 pre-GSR summary cases plus raw rows. The worst case is an
  `OP_CHECKSIGADD` loop of 240,004 B at about 1.64 s, roughly 80,600 Schnorr
  equivalents.
- `primitive_samples`: rows of `{probe, repetitions, epoch, ns_per_execution,
  normalized_varops_per_execution}`. Probe families are ARITH, WRITE, READ,
  `MULCORE/<bytes>`, `DIVCORE/<bytes>`, H1/H160/H256, MOVE, SIG, SELECT
  (OP_TX), UNROLL (macros) and F (control flow).
- Also: `conditions` (epoch-noise gate 0.015), `source_sha256` of the hashed
  sources, `bench` and binary hashes.

These files hold **raw timings, not fitted prices**. Fitting and acceptance
live in `/Users/julian/Code/bitcoin/data/varopsData/`:
- Commands: `src/run_calibration.py`, `src/fit_calibrations.py`,
  `src/render_joint_calibration.py`.
- Method: fit each primitive so that a full budget takes 0.9 × T_pre, take the
  cheapest formula covering every machine, round, then check that complete
  scripts stay below T_pre [cited: data/varopsData/README.md "Method" 1-7].
- The current dataset is seven machines × three runs,
  `data/2026-10-08-three-runs-seven-machines` [cited: README "Machines"].
- For C2, the `MULCORE/<bytes>` and `DIVCORE/<bytes>` samples give real ns cost
  by operand size, which is exactly what packed arithmetic stresses.

---

## 2. Measuring a script's varops on gsr-net without broadcasting

**No RPC reports varops.** `grep -i varops GN/src/rpc GN/src/policy` finds
nothing, and `testmempoolaccept` only returns allowed, vsize/weight and
reject-reason (used at GN/test/functional/feature_tapleaf_0xc2.py:596-601).

### 2a. `bitcoin-util evalscript` (best for kernels)

Request, as JSON on stdin:

`{"protocol":1,"sigversion":"tapleaf_0xc2","script":"<hex>","stack":["<hex>",...],"varops_budget":N}`

- The output contains `success`, `error`, `stack-after` and
  `varops-budget-remaining`. Varops used = N − remaining [cited:
  GN/src/bitcoin-util.cpp:50,253-325; field at 321].
- There is no transaction context. Every non-empty signature fails (242-251),
  and OP_TX fails with TX_CONTEXT [cited: gsr-projects/README.md:276-280].
- Binaries: `GN/build/bin/bitcoin-util` (built Oct 10 22:41, after HEAD at
  22:40) and `G/build/bin/bitcoin-util`. For example, `OP_1` alone costs 1,156
  = BASE + WRITE(1) [measured here].
- **Gotcha:** the FOC branch's evaluator only accepts
  `"sigversion":"tapscript_v2"` [cited: FOC/src/bitcoin-util.cpp:261-262]. Both
  Rust harnesses hard-code `"tapscript_v2"`: [cited: FO/src/test_util.rs:94,131]
  and [cited: GPV/src/tests_utils/gsr.rs:56]. Both default to `G`'s binary
  (FO via `GROTH16_BITCOIN_UTIL`, GPV via `PLONK_BITCOIN_UTIL`, gsr.rs:13,37).
  Against the current `G`/`GN` binaries they fail until they send
  `tapleaf_0xc2`, or until they are pointed at the FOC binary.

### 2b. test_bitcoin vector runner (complete spends with a transaction budget)

- Run `BIP441_VECTORS_FILL=<dir> test_bitcoin
  --run_test=tapleaf_0xc2_vector_tests`. It reads `<dir>/<name>.json` and
  writes `<name>.filled.json` with `budget`, `varops` and `error` fields
  [cited: GN/src/test/tapleaf_0xc2_vector_tests.cpp:577-586; fields 254-256;
  script runner 315-362; transaction budget 388-392].
- It also asserts that one varop less fails with VAROP_COUNT (366-375).
- **`GN/build/bin/test_bitcoin` is stale.** It was built Sep 12 and only lists
  old `tapscript_v2_*` suites. Use `G/build/bin/test_bitcoin` instead (Oct 10,
  has `tapleaf_0xc2_vector_tests`, same consensus code), or the gsr-review /
  gsr-merge builds.

### 2c. Regtest functional test

- File: `GN/test/functional/feature_tapleaf_0xc2.py`. Helpers:
  `fund_tapleaf_0xc2` (545-574), `control_block` (576-579), `spending_tx`
  (581-594), `submit_and_mine` (596-601).
- Results are pass/fail only. To bracket varops, pad witness weight until the
  spend passes; see the weight-padding helper at 629-636.
- Test-framework constants [cited:
  GN/test/functional/test_framework/script.py:38,261-274]:
  `LEAF_VERSION_0XC2 = 0xc2`, `OP_TWEAKADD`, `OP_TX`, `OP_CHECKSIGFROMSTACK`,
  `OP_BYTEREV`, `OP_MACRO`, `OP_CALLMACRO`.
- Older harnesses import `LEAF_VERSION_TAPSCRIPT_V2`, which no longer exists
  (seen in bitvmGsr, B2/gsr_regtest_primitives.py:44).

### 2d. Timing (wall clock, not varops)

- `bench_varops` (`--opcodes`, `--case-filter`, `--verify-costs`,
  `--shape-search`, `--program-search`, `--file`) is in `G/build/bin`,
  gsr-review, gsr-merge and gsr-full. It is not in gsr-net's build.
- FO has a custom timing harness, `FO/tools/bench_gsr_script.cpp`, invoked as
  `--input FILE --epochs N`. It times a script against 80k Schnorr checks and
  prints a per-opcode varops profile (lines 84-87, 218-226, 296-349, per the
  survey agent).

### 2e. bitcoinkernel-tracer (`BT`)

- Per-opcode stack trace via `-DENABLE_SCRIPT_TRACE` [cited:
  BT/libbitcoinkernel-sys/bitcoin/src/kernel/bitcoinkernel.h:2076-2125].
- It has **no varops field**, no `OP_MACRO` and no `OP_FIELD_*`. The kernel
  calls the unmetered `VerifyScript` [cited: BT/.../bitcoinkernel.cpp:698-703],
  so it is not useful for varops.

### 2f. Built binaries per checkout under core/gsr

| Checkout | Branch / HEAD | bitcoind | test_bitcoin | bench_* | Notes |
| --- | --- | --- | --- | --- | --- |
| gsr-net | gsr-net 46a5634405 (Oct 10) | current | **stale (Sep 12)** | none | bitcoin-util current; evalscript `tapleaf_0xc2` |
| gsr | gsr 2154bf5514 (Oct 10) | yes | current | bench_bitcoin, bench_varops, bench_varops_primitives | same consensus as gsr-net |
| gsr-review | 8fc67aa14c (Oct 6) | yes | yes | bench_varops (+primitives) | dirty `src/test/data/varops.json` |
| gsr-merge | detached aceaec55cb (Oct 7) | yes | yes | bench_varops (+primitives) | head of `-full.json` calibration |
| gsr-full | 3099e91144 (Sep 25, "WIP: varops calibration") | yes | yes | many, incl. bench_varops_candidate, bench_gsr_script | dirty |
| gsr-groth16-field-ops (FOC) | fff6562d80 (Aug 26) + **uncommitted field opcodes** | Aug 30 | Sep 11 | bench_bitcoin, bench_varops | bitcoin-util Sep 11 21:53 (newer than all field sources); evalscript `tapscript_v2` |
| gsr-amount-aggregation-study, gsr-core, gsr-inquisition | older | yes | yes | yes | pre-rename |
| inquisitionGsr-optimize-mul-div | val64-advanced-mul-div-algorithms | yes | yes | bench_varops | mul/div algorithm experiments |
| gsr-fuzz | | – | test_bitcoin only | – | |
| calib-2dc5b6b0cb, gsr-fuzz-corpora, local-ci, inquisitionGsr-ctv-finalized-psbt | | none | none | none | |

---

## 3. Field-opcode node branch (FOC)

**State of the code.** The field opcodes are **uncommitted** working-tree
changes on top of `fff6562d80` ("script: add reusable Tapscript v2 macros").
- Modified: interpreter.cpp, script.h, varops.h, bench_varops.cpp,
  tapscript_v2_tests.cpp.
- Untracked: `src/script/bn254_field.{h,cpp}` (2,525 lines) and
  `src/script/generic_field.{h,cpp}` (1,302 lines).

**Older cost schedule.** The branch predates the 0xC2 rename and the current
BIP 440 schedule:
- a flat `COST_PER_OPCODE = 1,250`, with 3,000 or 4,000 for some opcodes such
  as `OP_MUL`/`OP_MOD` [cited: FOC/src/script/varops.h:22-53];
- older primitive constants (97-113).

**Opcode bytes** [cited: FOC/src/script/script.h:222-257]:
- BN254 fixed-tower opcodes:
  - 0xc0–0xc4: MUL, PACKED_MUL, ADD, SUB, NEG
  - 0xc5: MILLER
  - 0xc6: G1_MSMVERIFY
  - 0xc7: G2_SUBGROUPVERIFY
  - 0xc8: MILLERPRODUCT
  - 0xc9, 0xca: FP12POW, FP12FROBENIUS
  - 0xcd, 0xce: FP12RESIDUEVERIFY, FP12INVERSE
  - 0xd0, 0xd1: G1CURVEVERIFY, G1MSM
  - 0xd2, 0xd3: FP12PACK, FP12UNPACK
- Generic packed field tower: OP_FIELD_ADD 0xd4, NEG 0xd5, MUL 0xd6, LIFT 0xd7,
  FROB 0xd8, SQUARE 0xd9, SCALE 0xda. Dispatch is at
  FOC/src/script/interpreter.cpp:2405-2420.
- In FOC, OP_MACRO is 0xbb, OP_CALLMACRO 0xbc and OP_TX 0xbd. **FOC's 0xd0/0xd1
  collide with gsr-net's macro opcodes**; 0xd4–0xda do not collide.

**Generic cost model** [cited: FOC/src/script/generic_field.cpp]:

| Charge | Formula | Lines |
| --- | --- | --- |
| Descriptor, fast compare | 1,000 + 2·L | 784-787 |
| Descriptor, hash lookup | 1,000 + 50·L | 779-782 |
| Descriptor, first parse | 10,000 + 200·L | 789-792 |
| Operand canonicality | 500 + 20·B | 794-797 |
| Base Montgomery multiply | 1,000 + 1,000·words², words = ceil(limb_bytes/8); 2,000 for 31-bit fields | 799-803 |
| FMUL | 10 × (350·traversal_bytes + base_mul · base_mults) | 805-806, 995-1013 |
| FADD / FNEG | 100·E_m + 4,500·D_m | 1025-1030 |
| Recognized BN254 FMUL, by level | 2k / 4k / 58k / 120k | 1041 |
| Recognized BN254 square | 12k / 24k / 70k / 200k | 1042 |
| Recognized BN254 Frobenius, per step | 1k / 5k / 20k / 48k | 1043 |

- The FMUL traversal counts Karatsuba-style dense products plus reduction folds
  (845-913).
- Zero, one and small constants (±1..±16, registered at 734-739) incur no
  base-multiply charge, but their traversal bytes are still charged.

**Derived FMUL costs:**
- **BabyBear^4**, F_p[X]/(X^4 − 11) (KoalaBear uses X^4 − 3, same cost):
  traversal = 16 + 10·4 + 3·4 = 68 B, with 10 base multiplies.
  10 · (68·350 + 10·2,000) = 438,000. Adding canonicality 1,140, fast lookup
  (L = 29) 1,058 and the opcode charge 1,250 gives **441,448**.
- **QM31**, M31[i]/(i²+1)[u]/(u² − (2+i)): 116 traversal bytes and 9 base
  multiplies give 586,000 + 1,140 + 1,076 + 1,250 = **589,466**.
- Both match the measurements in §0b.

**The draft BIP (BIPF):**
- It keeps five opcodes: FADD, FNEG, FMUL, FLIFT and FFROB. SUB, SQUARE and
  SCALE were dropped because the seven-opcode verifier was only about 15%
  faster [cited: BIPF:55-59,63-71].
- Elements are packed little-endian Montgomery limbs. The level is inferred
  from byte length, and there is no inversion [cited: BIPF:135-165,363-365].
- The worked example is KoalaBear F_p → F_p^4 → F_p^8 (X^4 − 3, Y² − X), with
  a ~40-byte descriptor and 32-byte elements [cited: BIPF:322-345].
- The schedule is provisional. The worst cases (Fp6 multiply at a 1.721 s
  median, Fp12 Frobenius at 1.730 s) sit just below the ~1.8 s existing-script
  worst case [cited: BIPF:284-302].

**FOC log** [cited: FOC/GROTH16_FIELD_OPS_LOG.md]:
- The measured path runs from 310,122 WU (Script only, flat macros) down to
  95,919 WU, using native Fp/Fp2/Fp12 arithmetic plus computed hints (35-47).
- A four-pair Miller product costs 13,600,000 varops, at a 2.439 s full-block
  median (72-77).
- The measurement tool is that branch's `bitcoin-util evalscript` (3-5).

---

## 4. BN254 Groth16 repos (`zk/groth16/*`)

### 4a. field-ops (`FO`)

**Repository.**
- Rust crate on branch `generic-field-ops-research`, toolchain
  nightly-2024-11-06.
- It writes Script with the `script!` DSL from the gsr-plonk-verifier crates.
- Cargo features (FO/Cargo.toml:6-18):

| Feature | Backend |
| --- | --- |
| default | pure GSR (`src/dsl/bn254_gsr`) |
| `experimental-opcodes` | BN254-specific (`src/dsl/bn254`) plus generic field (`src/dsl/bn254_generic`) |
| `liam-exact` | only the five Liam opcodes |

**Script generation.**
- The script is generated from tests: `write_liam_exact_benchmark_fixtures`
  (FO/src/dsl/bn254_generic/verifier.rs:6148-6237) writes evaluator requests
  `liam-exact-{inline,flat,nested}.json`.
- Macro compression is done by `compile_monolithic_{flat,nested}_macros`
  (FO/src/dsl/bn254_generic/stats.rs:857-913).

**Verifier structure** (FO/GROTH16_RESEARCH_SUMMARY.md:10-18,26-27):
1. Validate the inputs and proof points.
2. Compute the MSM `vk_x` in Script.
3. Check that B is in the G2 subgroup, later through the Miller endpoint
   relation.
4. Evaluate the four-pair Miller product. Lines for proof point B are computed
   at runtime; the fixed γ/δ lines come from a 34,176 B hash-committed table in
   the witness.
5. Replace the final exponentiation with witnessed residues.

The generic backend uses no pairing opcode.

**Descriptor.** The BN254 descriptor is 711 bytes. It is kept at the bottom of
the stack and fetched with `OP_DEPTH 2 OP_SUB OP_PICK` (FO/src/dsl/bn254/generic_field.rs:87-158).

**Execution census, best generic** (FO/GROTH16_OPCODE_CENSUS.md:5-19,38-62):
- 283,705 executed instructions: 55.5% stack manipulation, 25.7% pushes, and
  10,536 field ops.
- Field ops by type: MUL 4,465, ADD 3,763, NEG 2,305, FROB 3.

**Lesson for C2 [derived].** At FOC's flat charge of 1,250 per opcode, stack
shuffling alone is at least 355M of the 593M varops. Opcode count, not field
arithmetic, dominates generic-field-op verifiers.

**Phase times, Liam nested before endpoint reuse** (FO/GROTH16_VERIFICATION_TIME_RESEARCH.md:173-183):

| Phase | Time | Share |
| --- | ---: | ---: |
| G2 subgroup walk | 19.47 ms | 42.6% |
| Runtime proof-B Miller lines | 18.48 ms | 40.4% |
| Prepared verification-key lines | 4.57 ms | |
| `vk_x` MSM | 1.47 ms | |

**How it was measured.**
- Via `bitcoin-util evalscript` (FO/src/test_util.rs:80-151) and the
  `bench_gsr_script` timer, on an Apple M4 Pro.
- Transaction weight is modelled for a 1-input/1-output P2TR transaction.
  Script and witness bytes are exact (FO/BITCOIN_GSR_STATS.md:242-244).
- The field-op verifier was never sent through `testmempoolaccept`. Only the
  pure-GSR SP1 verifier was mined on regtest
  (FO/tools/coins-sp1/WITHDRAWAL_MILESTONE.md:123-129).

**Reusable code for 31-bit fields:**
- Pure-GSR Fp add, sub, neg, mul and square with a cached modulus
  (FO/src/dsl/bn254_gsr/fp.rs:50-56,115-172).
- Canonicality check (85-93) and witnessed inverse (180-190).
- Karatsuba Fp2 (FO/src/dsl/bn254_gsr/fp2.rs:140-179).
- Descriptor builder, Montgomery encode/decode and pack/unpack
  (FO/src/dsl/bn254/generic_field.rs:43-69,87-139,333-355).

### 4b. Sibling repos

**main (`MN`)** is the pure-GSR verifier (no field opcodes) and uses gsr-full's
bitcoin-util [cited: MN/src/test_util.rs:13-14].

| Metric | Value |
| --- | ---: |
| Inline script | 1,792,681 B |
| Flat-macro script | 66,420 B |
| Witness | 916 items / 39,260 B |
| Logical weight | 107,018 WU |
| Varops | 2,438,994,398 |
| Funded weight | 243,900 WU |

Source: [cited: MN/BITCOIN_GSR_STATS.md:24-36]. Runtime is 85.4 ms (54-59).

**alex-kernel** is a worktree of main on branch `codex/alex-rust-backend`, with
uncommitted kernel-spend tests. No numbers are recorded, and the kernel lacks
the BIP 440 budget (AK/TODO.md:3).

**bitcoinkernel-tracer** is a fork of rust-bitcoinkernel on branch
`gsr-tracer` that adds an opcode trace callback. It has no varops (§2e). Run it
with `cargo run --bin scripttrace --features script-trace`
(BT/examples/README.md:8-10).

**cashscript** is mr-zwets/groth16_cashscript: BCH Groth16 verifiers in op-cost
units. The smallest BN254 verifier uses 11 inputs, 86,950 B and 68.49M op-cost
(CS/verifiers.md:36). It also has a lazy-reduction tower
(CS/singleton/bn254/lib/README.md:34-39).

---

## 5. STARK repos (`zk/stark/*`)

### 5a. Repositories

All are Rust 2021. The two verifier repos pin nightly-2024-11-06. Every repo
has a populated `target/`; gsr-plonk-verifier's is 1.4 GB.

| Repo | Branch | What it is |
| --- | --- | --- |
| gsr-plonk-verifier | `main` (72 commits, no remote) | Monorepo vendoring all 7 GSR crates with path patches (S/gsr-plonk-verifier/Cargo.toml:21-52; PROVENANCE.md:5-13). **Most current.** |
| bitcoin-circle-stark | `optimize-gsr-cm31-cleanup` (dirty) | jmoik fork of the BWS Circle-STARK verifier |
| rust-bitcoin-m31 | `gsr` | legacy M31/CM31/QM31 gadgets |
| dsl | `gsr` | constraint-system-to-Script compiler; M31 code was moved out in e6f986a |
| covenants-gadgets | `gsr` | covenant gadgets |
| bitcoin-simulator | `gsr` | SQLite ledger simulator; 0xc2 enables OP_MUL/OP_MOD (S/bitcoin-simulator/src/spending_requirements.rs:188-203) |
| rust-bitcoin-scriptexec | `gsr` | Script interpreter |
| rust-bitcoin-script | `gsr` | `script!` macro |

**No BabyBear or KoalaBear code exists anywhere** in these repos.

### 5b. GSR-native M31, CM31 and QM31 gadgets (reuse for C2)

All in `GPV/src/dsl/primitives/`:

| Operation | Implementation | Location |
| --- | --- | --- |
| M31 mul | `OP_MUL <p> OP_MOD` | m31.rs:191-197 |
| M31 add | `OP_ADD <p> OP_MOD` | |
| Inverse | hint, multiply, assert 1 | m31.rs:165-172; cm31.rs:162-171; qm31.rs:343-351 |
| CM31 mul | 4 `OP_MUL` and 2 `OP_MOD`; adds p² to keep the real part nonnegative | cm31.rs:181-199 |
| QM31 mul | **schoolbook**, 4 CM31 multiplies, "smaller than Karatsuba" under GSR | qm31.rs:204-223 |

- Hand-counted sizes [survey agent estimate]: about 7 B per M31 mul and about
  42 B per CM31 mul.
- **No per-op GSR size or varops table exists.** The kernel numbers in §0b are
  the first.

### 5c. Legacy (no OP_MUL) sizes, upstream README

These are [cited: S/rust-bitcoin-m31/README.md:9-30]. M31 mul is 1,060 B,
CM31 mul 3,277 B and QM31 mul 10,126 B. QM31 add is 84 B and QM31
mul-by-constant is about 7,187 B. Before the Belove Bist optimization, M31 mul
was 1,415 B and QM31 mul 13,321 B (41-42).

### 5d. Full verifier sizes

**Merged single transaction, current** [cited: GPV/BENCHMARKS.md:1127-1143]:

| Metric | Value |
| --- | ---: |
| Raw script | 159,989 B |
| Opcodes | 130,810 |
| Hints | 5,795 |
| Max stack | 5,806 |
| Raw varops | 415,418,648 |
| Macro script | 59,334 B |
| Macro varops | 455,159,392 |
| Witness elements | 5,800 |
| Transaction | 133,718 WU |

- The transaction was mined on regtest.
- It is byte-bound: its budget is 1.34B varops against the 455M used.
- The varops numbers come from backend gsr `ed908e3371`. They jumped about
  11.5× from the gsr-full backend with no script change, so they **may be
  stale** against `2154bf5514`.
- Earlier stage: 160,453 B, 234,898 WU, 35.9M varops (gsr-full); with OP_TX
  plus 96 macros, 129,633 WU (GPV/BENCHMARKS.md:627-635,1089-1100).
- Opcode counts in the Aug-11 transaction: SHA256 9,753, CAT 7,910, MOD 7,302,
  MUL 7,064 (S/gsr-plonk-verifier/data/tx-1.txt:18-23).

**72-transaction split with OP_MUL** (`S/bitcoin-circle-stark/scripts/assume-op-mul/`):
- 72 scripts, 462,636 B in total, largest 21,930 B.
- Per query: FRI folding 9,101 B and about 47.5 KB in total, × 8 queries
  (survey agent, from the hex files).
- The older OP_CAT-only split was 3.93 MB
  (S/bitcoin-circle-stark/scripts/README.md:8-11).

### 5e. How to run

Commands (from `S/gsr-plonk-verifier/`):

`cargo test -p bitcoin-circle-stark test_integration_gsr_raw -- --nocapture` and `test_integration_gsr_macros`

- These use evalscript. They need `PLONK_BITCOIN_UTIL` pointing at a binary
  that accepts `tapscript_v2` (FOC), or a one-line change to `tapleaf_0xc2` for
  `G`/`GN` (§2a).
- `./run_demo.sh regtest` runs the end-to-end demo against `G`'s bitcoind
  (GPV/run_demo.sh:10-48).
- The legacy `test_integration` uses jmoik's rust-bitcoin-scriptexec `gsr`
  branch. It has OP_MUL/OP_MOD behind flags, operands capped at 8 bytes, **no
  varops, no OP_TX, no macros** and OP_DIV/shifts/SUBSTR disabled
  (S/rust-bitcoin-scriptexec/src/lib.rs:80-84,626-628,1065-1089;
  utils.rs:107-123). It is therefore unsuitable for packed big-number
  arithmetic. Use evalscript.

---

## 6. bitvmGsr, scriptExperiments, biguint-bend

- **bitvmGsr** (`/Users/julian/Code/bitcoin/zk/bitvmGsr`, `main`, da3fc85) is
  a measurement workspace, not a port; its submodules are not initialized.
  - The only GSR field kernel is BN254 `<a> <b> OP_MUL <p> OP_MOD`
    (B2/src/main.rs:702-714). The regtest spend was a 102-byte script at 501 WU
    (B2/results/2026-06-03-23c6cdf-57e59a5ac1-phase2-gsr-regtest.csv:6).
  - Its varops model in `mul_cost`/`div_cost` (B2/src/main.rs:742-748) is
    **obsolete**, about 12× below the current schedule. Do not reuse it.
  - Legacy BitVM `FqMulHinted` is 67,744 B, 1,761 µs
    (B2/results/…-phase2-primitives.csv:2-9).
  - A `bench_varops` sweep on an M4 Pro (…-phase2-gsr-core-bench-varops.csv)
    gives full-block times: 4B MUL template 0.179 s at 0.88% of the budget
    (line 190), 64B MUL 0.237 s at 48.6% (line 151), and 64B-by-4B MOD 0.408 s
    at 13.7% (line 79). This is an old schedule.
- **scriptExperiments** holds an OP_CAT vault demo, a CTV pool and Python
  `bitcoin-cli` helpers. `p2shScriptorVarops.py` is a stub. Nothing relevant.
- **biguint-bend** is a Bend-language formal specification and proof of BIP 441
  number encoding and `OP_ADD` (main.bend, LAWS.bend, PROOF.bend). It has no
  MUL/MOD and no costs. It is a possible base for proving a packed kernel
  correct.

---

## 7. Implications for C1–C4

**C1.**
- The STARK in-repo reference is 133,718 WU (byte-bound, 455M varops) for a
  toy-sized stwo proof: LOG_N_ROWS=5, 8 queries, pow 20, blowup 2^10.
- Hashing (SHA256/CAT) and the per-query Merkle and FRI work dominate the
  opcode count.
- A realistic bridge circuit with more queries scales roughly linearly in
  queries.

**C2.**
- The packed kernel (one big `OP_MUL`) gives about 70k varops and 69 B per
  F_p^4 multiply on gsr-net, against 183k / 122 B for the naive kernel.
- Generic `OP_FIELD_MUL` costs about 441k for F_p^4 and about 589k for QM31.
- QM31 can use the same single-variable packing: it is isomorphic to
  M31[u]/(u^4 − 4u² + 5), because i = u² − 2 gives i² = −1. The fold has a
  subtraction, so add a multiple of p or use p − 5, which needs wider slots.
  [derived; not measured]

**C3.**
- In plain-Script verifiers, opcode count and stack shuffling dominate (55% of
  Groth16 instructions).
- Under the current schedule (BASE 300 rather than FOC's 1,250), plain Script
  is relatively cheaper than in all FOC-era numbers. Rerun FO and GPV on `G`
  before comparing.

**C4.**
- The Groth16 reference row is 99,732 WU effective; the newer best generic
  result is 61,791 WU.
- Both were measured on FOC's older base schedule, with the recognized BN254
  profile.

---

## 8. Reproducing the [measured here] numbers

Scripts were run from the session scratchpad
(`/private/tmp/claude-501/-Users-julian-Code-bitcoin/5b5decdd-3580-4e00-b5f6-977fa90c9f95/scratchpad/varops/`:
`probe.py`, `ext4_naive.py`, `ext4_packed.py`, `fieldop_probe.py`,
`qm31_fmul.py`). That directory is ephemeral, so the essentials follow.

**Method.**
- Call `GN/build/bin/bitcoin-util evalscript` with budget 10^10. Varops used =
  10^10 − remaining.
- Kernel cost = full(kernel + `<expected> OP_EQUAL`) minus baseline(`<expected>
  OP_EQUAL` with the expected value as the stack input).
- Numbers are minimal unsigned little-endian. For FOC, use
  `"sigversion":"tapscript_v2"`.

**Packed F_p^4 kernel.**
- Stack in: A, B, each packed as Σ a_i·2^(72i). Stack out: C packed the same
  way.
- Slot width: t_k < 4p² < 2^64, and t_k + W·t_{k+4} < 12·2^64 < 2^72. No
  carries cross slots.

```
OP_MUL OP_DUP <36> OP_LEFT OP_SWAP <36> <255> OP_SUBSTR <W> OP_MUL OP_ADD      # D = low4 + W*high3
OP_DUP <9> OP_LEFT <p> OP_MOD OP_SWAP                                         # c0
OP_DUP <9> <9> OP_SUBSTR <p> OP_MOD OP_SWAP                                   # c1
OP_DUP <18> <9> OP_SUBSTR <p> OP_MOD OP_SWAP                                  # c2
<27> <9> OP_SUBSTR <p> OP_MOD                                                 # c3
(<72> OP_LSHIFT OP_ADD) x3                                                    # repack
```

Kernel hex (69 B):
- BabyBear (W = 11):
  `95760124807c012401ff7f5b95937659800401000078977c7659597f0401000078977c760112597f0401000078977c011b597f040100007897014898930148989301489893`
- KoalaBear (W = 3):
  `95760124807c012401ff7f539593765980040100007f977c7659597f040100007f977c760112597f040100007f977c011b597f040100007f97014898930148989301489893`

Correctness was checked by `OP_EQUAL` against a Python reference on 20 inputs
per field, including all coefficients = p − 1. The output is a packed number,
so chained multiplies need no unpacking.

**Naive kernel.** For each k: Σ_{i+j=k} `<d> OP_PICK <d> OP_PICK OP_MUL
(OP_ADD)`. If high terms exist, add (Σ high) `<W> OP_MUL OP_ADD`. Finish with
`<p> OP_MOD`. Inputs are 8 separate 4-byte items.

**Primitive costs on gsr-net [measured here].** Each figure is the script
total minus the trailing `OP_DROP OP_1` (1,456).

| Operation | Varops |
| --- | ---: |
| `OP_MUL` 4B×4B | 2,860 |
| `OP_MUL` 8B×8B | 2,860 |
| `OP_MUL` 16B×16B | 3,348 |
| `OP_MUL` 32B×32B | 4,708 |
| `OP_MUL` 64B×64B | 8,964 |
| `OP_MUL` 128B×128B | 23,620 |
| `OP_MUL` 256B×256B | 77,508 |
| `OP_MOD` 8B by 4B | 2,270 |
| `OP_MOD` 16B by 4B | 2,830 |
| `OP_MOD` 32B by 4B | 3,950 |
| `OP_MOD` 64B by 4B | 6,190 |
| `OP_MOD` 128B by 4B | 10,670 |
| `OP_MOD` 64B by 32B | 5,638 |
| `OP_MOD` 128B by 64B | 11,174 |

A 32-byte multiply costs only 1.6× a 4-byte one while carrying 8× the data.
That is why packing pays.
