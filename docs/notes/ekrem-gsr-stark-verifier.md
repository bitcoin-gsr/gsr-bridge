# Notes: ekrembal/gsr-stark-verifier (STARK verifiers on GSR + privacy rollup)

Read-only analysis, 2026-10-12. Nothing in the external repo was built or run.

**Sources and citation convention**

- `ekrem:<path>:<line>`: main branch checkout, commit `e555d6c` (2026-09-30), at
  `scratchpad/ext/gsr-stark-verifier`.
- `ekrem:privacy-rollup/...`: the PR #13 checkout, commit `56554aa` (2026-10-06), at
  `scratchpad/ext/gsr-stark-verifier-pr13`. PR #13 also changes a few shared files. Those are cited as
  `ekrem(pr13):<path>:<line>`.
- **[derived]**: a number I computed myself, not one stated in the repo. It comes either from parsing the
  committed `reports/spend.hex` transactions with my own scratch parser (kept outside the repo) or from
  arithmetic on cited values. Every other number is quoted from the cited location.
- Both checkouts pin the `bitcoin` submodule to `jmoik/bitcoin` branch `gsr-full`, commit
  `d2799052604eb138c5a79acf88514a0c8b07f4ef` (ekrem:.gitmodules, `git ls-tree HEAD bitcoin`). The submodule
  is not initialized in either clone, so node source claims below come from the repo's own docs.

---

## 0. One-paragraph summary

The repo verifies two fixed-statement STARKs, each in **one standard Taproot (leaf 0xc2) spend** on activated
regtest at node `d279905`:

- **RISC Zero v3.0.6 succinct receipt:** 388,398 WU and 2,083,395,104 of 3,883,980,000 varops.
- **Recursive Stwo (Circle-STARK) bundle:** 370,387 WU and 1,399,895,948 of 3,703,870,000 varops.

In both, **transaction weight is the binding limit**. Varops runs at 38–54% of budget. For RISC Zero the
cumulative invoked function-body bytes are second, at 3,231,577 of 4,000,000 (80.8%). The RISC Zero proof
is the stock recursion circuit, re-proven under a new FIPS-padded SHA-256 hash suite so `OP_SHA256` can
recompute every digest.

PR #13 adds a join-split privacy rollup:

- One NUMS P2TR UTXO with a single 0xc2 leaf: `PUSH32 <state_root> 1 CSV DROP || 159,229-byte verifier
  suffix`.
- The `apply_batch` RISC Zero receipt is bound to the spending transaction by `OP_TX` digests of the
  inputs, the outputs and the input-0 annex.
- Batch data (nullifiers and ciphertexts) travels in the annex.
- No signatures are checked, so anyone holding a valid receipt can settle.
- There is no forced exit, freeze or upgrade path.
- Annex-bearing spends are nonstandard on the pinned node.

The verifier scripts use the jmoik opcode map (`OP_TX` 0xbd, `OP_MULTI` 0xbf, `OP_DEFINE` 0xbb,
`OP_INVOKE` 0xbc), so they cannot be replayed byte-for-byte on gsr-net (`OP_TX` 0xbf). See section 6.

---

## 1. Byte and weight breakdown of each settlement transaction

### 1a. RISC Zero succinct receipt, fixed statement (one input, one output)

Headline (ekrem:risc0-succinct/README.md:7-16, ekrem:risc0-succinct/reports/cost-report.json:2-16):

| Item | Value | Source |
|---|---:|---|
| Transaction weight | 388,398 WU | cost-report.json:7 |
| Varops used / budget | 2,083,395,104 / 3,883,980,000 (53.6%) | cost-report.json:8-9; ekrem:README.md:21-23 |
| Script (tapleaf) | 158,572 B | cost-report.json:2 |
| Witness stack items / payload | 762 / 227,724 B | cost-report.json:3-4 |
| Seal | 222,668 B | ekrem:risc0-succinct/README.md:18 |
| DEEP quotient hints (untrusted, checked) | 4,800 B | ekrem:risc0-succinct/README.md:18,31 |
| Control-ID inclusion path | 256 B | ekrem:risc0-succinct/README.md:18 |
| Control block | 33 B, `c350929b…3ac0` (leaf 0xc2 with parity bit set; NUMS key) | ekrem:risc0-succinct/reports/regtest-acceptance.json:8-10 |
| Annex | none | [derived] |
| SHA-256 calls / input bytes | 4,712 / 364,876 | cost-report.json:10-11 |
| Function calls / invoked body bytes | 15,553 / 3,231,577 (limit 4,000,000) | cost-report.json:12-13 |
| Function definitions | 14 (limit 256) | ekrem:risc0-succinct/README.md:12 |
| Peak entries / live payload / largest element | 2,666 / 347,208 B / 16,384 B | cost-report.json:14-16 |
| Mined txid | `f4c37902…d67f`, vsize 97,100 | regtest-acceptance.json:27-31,42-44 |

Exact serialization, parsed from ekrem:risc0-succinct/reports/spend.hex **[derived]**:

- **Non-witness bytes:** 94 B, so 376 WU. Version 2, 1 input with empty scriptSig and nSequence 0,
  1 output of 4,999,800,000 sat paying back to the same P2TR, locktime 0.
- **Witness:** 388,022 B. That is 2 (marker and flag) + 3 (item count 764) + 1,688 (length prefixes,
  including 5 for the script and 1 for the control block) + 227,724 (stack) + 158,572 (script) + 33
  (control). Total 376 + 388,022 = 388,398 WU. The txid recomputes to `f4c37902…`.
- **Witness layout:** 12 setup items followed by 50 queries × 15 items
  (ekrem:risc0-succinct/tools/generate.py:41-48, :877-895).
  - Setup items total 19,124 B: out 132, ctrl_index 0 B (index 0), ctrl_path 256, four trace Merkle
    tops of 1,024 each, coeff 10,544, three FRI tops of 1,024 each, final polynomial 1,024.
  - Each query is 4,172 B: rows accum 48, code 92, data 512, check 64; four trace paths of 480; hints 96;
    FRI rows of 3×256; FRI paths 352, 224 and 96.
  - **Merkle authentication paths take 2,592 B per query, 129,600 B in total (58% of the seal).** Opened
    rows take 1,484 B per query, 74,200 B in total. The seven 32-digest Merkle caps take 7,168 B.
- **Script:** a 13,113 B prologue defining 14 functions, then a 145,459 B main body. The largest function is
  fid 200, the per-query body, at 11,462 B, invoked 50 times. The other 13 bodies are 49–224 B (fid 1 is
  224 B) [derived]. The repo's projection gives a 226-byte `ext_mul` body
  (ekrem:research/risc0/kernels/kernels.txt:15).

Covenant variant: the same verifier plus an `OP_TX` read of the outputs as the journal. It measures
388,641 WU; 2,085,001,847 of 3,886,410,000 varops; a 158,815 B script; 4,715 SHA-256 calls; and
3,231,577 invoked bytes. It was mined as txid `bc5d49b6…ed0a`. A spend to an output 1 sat smaller was
rejected (ekrem:risc0-succinct/README.md:69; ekrem:risc0-succinct/reports/covenant.json:8-19,42-72).

### 1b. Recursive Stwo (one input, one output)

Headline (ekrem:recursive-stwo/README.md:7-19; ekrem:recursive-stwo/reports/cost-report.json:65-66):

| Item | Value | Source |
|---|---:|---|
| Transaction weight | 370,387 WU | recursive-stwo/README.md:9 |
| Varops used / budget | 1,399,895,948 / 3,703,870,000 (37.8%) | README.md:10; ekrem:README.md:21-23 |
| Script | 144,905 B | README.md:17 |
| Witness payload | 224,896 B in 56 items | README.md:17 [item count derived] |
| Control block | `c250929b…3ac0` | ekrem:recursive-stwo/reports/regtest-acceptance.json:10 |
| SHA-256 calls / input bytes | 9,491 / 513,141 | README.md:19 |
| Function calls / invoked bytes / definitions | 26,625 / 973,854 / 128 | README.md:11-12,19 |
| Peak entries / payload / element | 1,481 / 234,614 B / 4,096 B | README.md:13-15 |
| M31 operations | 8,667 mul, 15,747 add, 10,562 sub, 52 neg | README.md:19 |
| Weight headroom | 29,613 WU | README.md:108 |
| Mined txid | `82b81efb…dc25`, vsize 92,597 | regtest-acceptance.json:27-31,42-44 |

Parsed from ekrem:recursive-stwo/reports/spend.hex **[derived]**:

- **Totals:** 94 B non-witness (376 WU) plus 370,011 B of witness. The witness is 2 + 1 + 174 (prefixes)
  + 224,896 + 144,905 + 33.
- **Witness sections** (named in cost-report.json:6-20):
  - delegation: 22 items, 89,032 B
  - final_global: 2 items, 5,752 B
  - 8 query groups: 4 items and 16,264 B each, 130,112 B in total
  - Items are at most 4,096 B (README.md:86).
- **Script:** a 5,887 B prologue (128 function bodies totalling 5,374 B, fids 0–127), then a 139,018 B main
  body. The 26,625 static `OP_INVOKE` sites equal the dynamic calls, so the code is straight-line.

### 1c. Privacy-rollup settlement (PR #13)

| Item | Deposit with one join-split | Empty batch | Source |
|---|---:|---:|---|
| Weight | 392,001 WU | 389,240 WU | ekrem:privacy-rollup/reports/regtest.json:134,173 |
| Varops / budget | 2,095,600,656 / 3,918,340,000 (53.5%) | 2,095,433,301 / 3,892,400,000 (53.8%) | regtest.json:136-137,175-176 |
| Annex | 2,743 B | 151 B | regtest.json:135,174 |
| Invoked bytes / peak entries | 3,231,577 / 2,666 | same | regtest.json:138-139 |
| Leaf script | 159,229 B (prefix and suffix) | same | regtest.json:6; ekrem:privacy-rollup/README.md:69 |
| Seal | 222,668 B (55,667 words) regardless of batch | same | ekrem:privacy-rollup/reports/zk-joinsplit.md:60 |
| testmempoolaccept | `bad-witness-nonstandard` (annex) | `missing-inputs` (predecessor unconfirmed) | regtest.json:150-156,189-194 |

- **Empty-batch weight reconstruction [derived].** 376 (non-witness, 1 in / 1 out) + 2 + 3 + 1,690
  (prefixes) + 227,724 (seal, hints, ctrl path) + 32 (new_root witness item) + 159,229 (script) + 33
  (control) + 151 (annex) = 389,240. This matches exactly.
- **Witness order** (ekrem:privacy-rollup/tools/rollup_covenant.py:144-146): the 762 verifier items, then
  `new_root`, the script, the control block and the annex.
- **Deposit delta.** The deposit settlement is +2,761 WU, described as "the annex and the funding input"
  (zk-joinsplit.md:65). Arithmetic check [derived]: 2,592 annex + 2 prefix + 167 for the P2WSH funding
  input = 2,761.
- **Varops budget for mixed inputs.** The budget is 10,000 × eligible weight. Eligible weight excludes
  non-v2 inputs (ekrem:privacy-rollup/tools/rollup_covenant.py:165-176). Here 3,918,340,000 / 10,000 =
  391,834, which is 167 WU less than the tx weight: the P2WSH funding input is excluded [derived].
- **Annex growth.** Empty is 151 B; each transaction adds 2 × 32 + 2 × (32 + 1,232) = 2,592 B
  (ekrem:privacy-rollup/spec/encoding.md:28).
- **Batch size vs weight [derived].** `MAX_BATCH_TRANSACTIONS` = 8 (ekrem:privacy-rollup/crates/
  protocol-types/src/lib.rs:21). A full 8-transaction batch is about 389,240 + 20,736 = 409,976 WU before
  funding inputs and withdrawal outputs. That is over the 400,000 standard limit. Only about 4
  transactions fit under 400k: 399,608 WU before funding and withdrawal outputs. The policy point is moot
  today, because annex spends are nonstandard anyway.

### 1d. Which limit binds

- **Weight binds.**
  - Stwo uses 92.6% of 400k [derived]. The README says "The 400,000 WU limit remains the tightest
    resource" (ekrem:recursive-stwo/README.md:108).
  - RISC Zero uses 97.1% [derived].
  - The rollup uses 97.3% (empty) and 98.0% (deposit) [derived].
  - The repo's general argument: "a SHA-256-based verifier is bound by transaction weight, not by the
    execution budget" (ekrem:next-verifiers.md:39).
- **Varops does not bind.** RISC Zero uses 53.6% and Stwo 37.8% (ekrem:README.md:23). Each witness byte
  funds 10,000 varops (ekrem:research/gsr-primitive-costs.txt:36-38).
- **Invoked function-body bytes are second for RISC Zero:** 3,231,577 of 4,000,000, 80.8% [derived]
  (ekrem:README.md:24). The projection had already warned that `ext_mul` alone would use 2,623,182
  (ekrem:risc0-verifier-sizing.md:250-252).
- **Stack element size is far from binding:** the largest element is 16,384 B (RISC Zero) or 4,096 B
  (Stwo), against 4,000,000 (ekrem:README.md:29).
- **Stack entries:** 2,666 and 1,481 against 32,768. **Live payload:** 347,208 B and 234,614 B against
  8,000,000 (ekrem:README.md:27-28).
- **Script size:** v2 has no separate script-size limit. Original tapscript had already dropped the
  10,000-byte limit (ekrem:gsr-opcodes.md:77). The script is "Included in weight" (ekrem:README.md:30).
- **Limits on the pinned branch** (ekrem:gsr-opcodes.md:44-53; ekrem:potential-starks.md:15-23):
  - element 4,000,000 B
  - 32,768 stack + altstack entries, counting function definitions
  - 8,000,000 B live payload
  - 4,000,000 cumulative invoked body bytes
  - 256 function IDs
  - varops = 10,000 × eligible weight
  - `OP_SHA1` and `OP_RIPEMD160` keep a 520-byte limit
  - basic opcode 1,250 varops; hashing 50 per byte; copying 3 per byte; a signature 500,000
    (ekrem:gsr-opcodes.md:67-70)

---

## 2. Proof-system parameters

### 2a. RISC Zero (the on-chain verified layer)

- **Circuit.** `RECURSION:rev1v1`, proof system `RISC0_STARK:v1__`
  (ekrem:risc0-succinct/README.md:3). The tap set has 643 taps and the `poly_ext` constraint program has
  12,359 steps (README.md:22).
- **Field.** BabyBear, P = 2013265921 (ekrem:risc0-succinct/tools/babybear.py:2). The degree-4 extension
  reduces by x^4 = −11, so NBETA = P − 11 (babybear.py:5; ekrem:risc0-verifier-sizing.md:188-189).
- **FRI and queries.**
  - `QUERIES = 50`, `INV_RATE = 4` (blowup 4), `FRI_FOLD = 16`, `FRI_MIN_DEGREE = 256`
    (ekrem:risc0-succinct/tools/reference.py:20-23); po2 = 18 (README.md:5).
  - Evaluation domain 2^20 (1,048,576), 3 FRI rounds, final degree 64
    (ekrem:research/risc0/fri-structure.txt:1-2).
- **Grinding / PoW.** None appears anywhere in the RISC Zero code or docs. A grep for
  grind/pow/proof-of-work found nothing [derived].
- **Hash.** `sha-256-padded`, a new suite added by the repo's patch. It is FIPS SHA-256 for pair
  hashes, slice hashes and the Fiat–Shamir RNG (ekrem:risc0-verifier-sizing.md:24-36). Stock RISC Zero
  "sha-256" is raw compression and cannot be recomputed by `OP_SHA256` (ekrem:risc0-measurement.md:84-94).
  The padded suite changes neither the circuit nor the 222,668 B seal size (risc0-verifier-sizing.md:46-57).
- **Merkle trees** (ekrem:research/risc0/fri-structure.txt:4-11):
  - Every tree has a 32-digest top (cap); trace trees have path length 15.
  - accum: 12 columns; code: 23; data: 128; check: 16.
  - FRI rounds: 64 columns each, with path lengths 11, 7 and 3.
  - Hash counts: 217 setup pairs, 81 path pairs per query, 4,363 digest pairs and 355 slice hashes in
    total (fri-structure.txt:13-16).
- **Security.** About 97 conjectured bits, as in stock RISC Zero (ekrem:risc0-succinct/README.md:97;
  ekrem:risc0-measurement.md:98-103).
- **Recursion stack.**
  - RV32IM segments are lifted and joined with the Poseidon2 recursion pipeline
    (`lift`/`join`/`resolve` assert Poseidon2 inputs).
  - That aggregate is re-proven by the identity recursion program under the padded suite
    (ekrem:risc0-measurement.md:20-25,77-82). The padded identity control ID is `a71e992a…f062`
    (ekrem:risc0-verifier-sizing.md:38-41).
  - The rollup adds `resolve_zk` and `identity_zk` (section 4).
  - The receipt size is fixed: 3 and 18 segments both give a 222,668 B seal
    (ekrem:risc0-measurement.md:27-34).
- **Native verifier arithmetic** (ekrem:risc0-verifier-sizing.md:65-71): 687,360 mul, 480,016 add,
  31,644 sub and 300 extension inversions.
- **Prover time and hardware.**
  - The verifier fixture is a 3-segment BusyLoop. The `gsr_measure` test that proves it took 78.25 s
    (ekrem:research/risc0/three-segment-run.txt:25), or 90.88 s including the padded run
    (ekrem:research/risc0/padded-suite-run.txt:115). The 18-segment run took 499.40 s
    (eighteen-segment-run.txt:16). The host is not stated (the path is `/home/ubuntu`).
  - Rollup measurements were taken on an Intel Xeon Platinum 8375C with 8 vCPU, AVX-512, 31 GiB RAM and
    no GPU (ekrem:privacy-rollup/reports/zk-joinsplit.md:3). The padded-SHA identity wrapper alone took
    6.3–6.8 s (ekrem:privacy-rollup/reports/regtest.json:125,164).

### 2b. Recursive Stwo

- **Field.** M31, with CM31 (i² = −1) and QM31 (u² = 2 + i), the degree-4 secure field
  (ekrem:recursive-stwo/README.md:76-77).
- **Two proofs in the bundle** (ekrem:recursive-stwo/crates/gsr-verifier/src/lib.rs:30-41,91-92,124-126):
  - `hybrid_hash.bin`: PlonkWithPoseidon over `Sha256Poseidon31MerkleHasher`, log sizes 15/15,
    `FriConfig::new(7, 9, 8)`.
  - `bitcoin_proof.bin` (final): PlonkWithoutPoseidon over `Sha256MerkleHasher`, log size 17,
    `FriConfig::new(0, 9, 8)`.
  - Both use `pow_bits: 28`.
  - The arguments are (log_last_layer_degree_bound, log_blowup_factor, n_queries)
    (ekrem:recursive-stwo/vendor/bws-stwo/crates/prover/src/core/fri.rs:62). So the blowup is 2^9 = 512,
    with **8 queries** and **28 grinding bits** (README.md:92).
- **Security [derived].** Stwo's own formula is `pow_bits + log_blowup × n_queries`
  (vendor/bws-stwo/crates/prover/src/core/pcs/mod.rs:37-38; fri.rs:76-78), giving 28 + 9 × 8 =
  **100 bits** conjectured. The repo does not state this number.
- **Public inputs.** 273 delegated public inputs (lib.rs:140; README.md:21).
- **Recursion.** Poseidon stays in the offchain pipeline. The bundle is the upstream fixture; no
  application proof is bound (README.md:21; ekrem:README.md:46).
- **Upstream origin.** The upstream BWS verifier ran as **175 stages**
  (ekrem:recursive-stwo/README.md:69). The vendored demo directory holds 175 raw transactions plus
  `script.md`, which broadcasts them one by one on a signet
  (ekrem:recursive-stwo/vendor/bws-bitcoin/demo/script.md:1-40). The GSR port merges all 175 stages into
  one spend (README.md:69).
- **Prover time.** None in the repo; the proofs are imported fixtures.

### 2c. OpenVM (measured only, no verifier)

- **Stack.** v2.0.2, SWIRL/WHIR, BabyBear with a degree-4 extension, Poseidon2 (width 16, rate 8)
  (ekrem:recursive-proof-system-decision.md:27-37). About 100-bit security (ekrem:openvm-measurement.md:53).
- **Proof size and hashing.** A 35-segment proof is 315,319 B raw canonical and needs 14,737 Poseidon2
  permutations to verify (ekrem:openvm-measurement.md:11-22).
- **Prover time.** 636.2 s for 35 segments and 51.3 s for one segment, CPU only
  (ekrem:research/openvm/multi-segment-run.txt:1; single-segment-run.txt:1).

---

## 3. How the verifier is laid out, opcodes, node, measurement

- **Layout.**
  - **Single spend, single input, single leaf.** The NUMS internal key `50929b74…3ac0` is Core's
    `XOnlyPubKey::NUMS_H`, the leaf version is 0xc2, and the output pays back to the same P2TR
    (ekrem:recursive-stwo/tools/transaction.py:7-14; ekrem:recursive-stwo/README.md:88).
  - **No multi-transaction split.** The upstream Stwo verifier needed 175 stages; this port uses one.
  - **Witness structure.** The whole proof sits on the witness stack; the script consumes every item at
    an exact size and ends with exactly `01` (cleanstack) (ekrem:risc0-succinct/README.md:29;
    ekrem:recursive-stwo/README.md:84).
- **Opcode byte numbering** (jmoik `gsr-full` @ d279905, ekrem:gsr-opcodes.md:9-15;
  ekrem:risc0-succinct/tools/gsr.py:10-22):

  | Opcode | Byte |
  |---|---|
  | `OP_TX` | **0xbd** |
  | `OP_TWEAKADD` | 0xbe |
  | `OP_MULTI` | **0xbf** |
  | `OP_DEFINE` | 0xbb |
  | `OP_INVOKE` | 0xbc |
  | `OP_CHECKSIGFROMSTACK` | 0xcc |
  | `OP_BYTEREV` | 0xcf |

  - Restored opcodes: CAT, SUBSTR, LEFT, RIGHT, INVERT, AND, OR, XOR, 2MUL, 2DIV, MUL, DIV, MOD,
    LSHIFT, RSHIFT (ekrem:gsr-opcodes.md:26-36).
  - Arithmetic is arbitrary-length unsigned little-endian; subtraction underflow fails
    (ekrem:gsr-opcodes.md:40).
  - `OP_1NEGATE`, `OP_NEGATE` and `OP_ABS` become OP_SUCCESS (gsr-opcodes.md:42). The single byte 0x81
    therefore cannot be pushed minimally and is built as 0x80 + 1 (ekrem:risc0-succinct/tools/gsr.py:63-75).
- **GSR-only opcodes executed, RISC Zero verifier** (ekrem:risc0-succinct/reports/cost-report.json:84-103):

  | Opcode | Dynamic count |
  |---|---:|
  | OP_CAT | 10,061 |
  | OP_SUBSTR | 19,430 |
  | OP_LEFT | 18 |
  | OP_AND | 45,306 |
  | OP_OR | 403 |
  | OP_XOR | 10 |
  | OP_2DIV | 758 |
  | OP_MUL | 72,522 |
  | OP_MOD | 4,002 |
  | OP_LSHIFT | 238 |
  | OP_RSHIFT | 42,685 |
  | OP_DEFINE | 14 |
  | OP_INVOKE | 15,553 |
  | **OP_MULTI** | **1,565** |

  - `OP_MULTI` is followed by `OP_ADD` at 631 static sites and `OP_DROP` at 3 [derived from the script].
  - The packed arithmetic needs big integers: extension elements are held as four 96-bit lanes in one
    integer (ekrem:risc0-succinct/README.md:35-38).
  - No OP_TX, CSFS or TWEAKADD in the fixed-statement verifier.
  - The covenant demo adds one `OP_TX` with selector `00 01 00 02 00 03`
    (ekrem:risc0-succinct/tools/generate.py:45,531-532).
- **GSR-only opcodes executed, Stwo verifier** (ekrem:recursive-stwo/reports/cost-report.json:142-160):

  | Opcode | Dynamic count |
  |---|---:|
  | OP_CAT | 9,079 |
  | OP_SUBSTR | 10,998 |
  | OP_LEFT | 10,820 |
  | OP_RIGHT | 2,784 |
  | OP_AND | 176 |
  | OP_MUL | 8,667 |
  | OP_MOD | 35,214 |
  | OP_DEFINE | 128 |
  | OP_INVOKE | 26,625 |
  | OP_BYTEREV | 2 |

  There is **no OP_MULTI and no OP_TX** [derived from the script].
- **Rollup covenant opcodes.** Six `OP_TX` sites, one `OP_TWEAKADD`, and `OP_CHECKSEQUENCEVERIFY` (0xb2)
  (ekrem:privacy-rollup/tools/rollup_covenant.py:62-112; ekrem(pr13):risc0-succinct/tools/gsr.py:19).
- **Node.**
  - `jmoik/bitcoin` branch `gsr-full` at d279905, mainnet `NEVER_ACTIVE` (ekrem:.gitmodules;
    ekrem:gsr-opcodes.md:3).
  - Regtest activation uses `-vbparams=script_restoration:0:3999999999`
    (ekrem:recursive-stwo/tools/regtest-demo.py:22). BIP9 activates at height 432
    (ekrem:risc0-succinct/reports/regtest-acceptance.json:12-24).
  - The node version string is `/Satoshi:31.99.0/` (regtest-acceptance.json:4).
- **Measurement method.**
  - `gsr-meter` is an observationally instrumented **copy** of Core's `EvalTapscriptV2Impl`, linked
    against the pinned Core static libraries (ekrem:recursive-stwo/tools/build-harness.py:7-38).
  - Core itself recomputes weight and budget from the serialized transaction and spent outputs; the
    meter aborts if the budget differs (ekrem:recursive-stwo/harness/meter.cpp:44-60).
  - Acceptance is then checked independently on the uninstrumented node with `testmempoolaccept`,
    followed by mining (regtest-demo.py:44-47).
- **Commands.**
  - RISC Zero: `bash recursive-stwo/tools/build.sh`, then `python3 generate.py`, `measure.py`,
    `differential.py`, `regtest-demo.py <bundle>` (ekrem:risc0-succinct/README.md:49-57).
  - Stwo: `bash tools/build.sh`, `bash tools/test.sh`, `cargo run --locked -- regtest-demo`
    (ekrem:recursive-stwo/README.md:27-33).
  - The research kernels use `bitcoin-util evalscript` (ekrem:research/risc0/kernels/README.md:22-31;
    ekrem:risc0-succinct/tools/gsr.py:229-236).
  - On main the meter forced `m_annex_present=false` (ekrem:recursive-stwo/harness/meter.cpp:38). PR #13
    adds annex handling (ekrem(pr13):recursive-stwo/harness/meter.cpp:65-66).
- **Validation.**
  - RISC Zero: 264 intermediate values match the native verifier, and 34 negative cases are rejected by
    native, reference and Script (ekrem:risc0-succinct/README.md:42-45).
  - Stwo: 31,605 intermediate checks match and 397 negative cases are rejected
    (ekrem:recursive-stwo/README.md:94-95).

---

## 4. Privacy rollup (PR #13): full design

### State UTXO and leaf

- **One P2TR output** with the NUMS internal key and exactly one 0xc2 leaf
  (ekrem:privacy-rollup/spec/bitcoin-binding.md:3-10):
  `leaf(root) = PUSH32 <state_root> 1 OP_CHECKSEQUENCEVERIFY OP_DROP || suffix`.
- **What the suffix embeds.** The suffix is identical for every state. It embeds the rollup id, the
  `apply_batch` image id, the padded-SHA control root/ID, and the complete succinct verifier.
- **State root is carried as a 32-byte push** at the start of the leaf. The successor leaf is derived by
  splicing `new_root` into the script's own bytes, read with `OP_TX`
  (ekrem:privacy-rollup/tools/rollup_covenant.py:73-97,134-142).
- **State.** `RollupState { rollup_id, protocol_version, batch_number, commitment_root,
  commitment_count, nullifier_root, nullifier_next_index, anchor_history_commitment,
  data_history_commitment, backing_sats }`, with
  `state_root = tagged("gsr-privacy-rollup/state", encode(state))`
  (ekrem:privacy-rollup/spec/protocol.md:21-34).
  - Commitment tree: depth 32, Poseidon2 over BN254.
  - Nullifier tree: depth-32 indexed tree over SHA-256.
  - Anchor history: the last 64 roots.
  - Data history: a hash chain of batch bodies.
  - `backing_sats` equals the UTXO value.
- **Identity.** `rollup_id` is a tagged hash of the descriptor
  `{protocol_version, genesis_nonce, image_id, internal_key, seed_sats}`. The genesis transaction must
  spend `genesis_nonce` (protocol.md:9-17).

### OP_TX selectors used

The table is from ekrem:privacy-rollup/spec/bitcoin-binding.md:14-21 and
ekrem:privacy-rollup/tools/rollup_covenant.py:38-43.

| Check | Selector |
|---|---|
| Runs as input 0 | `00 00 01 00 00 00` (current index) `== 0` |
| Single leaf under NUMS | `00 00 68 00 00 00` (leaf hash, internal key, taptree root): root == leaf hash and key == NUMS |
| Own tapscript, used to derive the successor | `00 01 04 00 00 00` (collate, current script). The script assumes a 5-byte `0xfe`+u32 CompactSize prefix (rollup_covenant.py:44) |
| Successor | `TWEAKADD(NUMS, TapTweak(NUMS ‖ TapLeaf(0xc2 ‖ leaf(new_root))))` must equal output 0's scriptPubKey bytes, read from the outputs blob at offset 8, length 35 (rollup_covenant.py:84-97) |
| Inputs digest | `00 07 00 20 3f 00`: collate, version, locktime, and for all inputs: txid, vout, amount, spk, scriptSig, sequence |
| Outputs digest | `00 01 00 02 00 03`: collate, all outputs, amount and spk (the BIP 341 `sha_outputs` preimage) |
| Annex digest | `00 00 02 00 00 00`: current input's annex |

**Selector format.** Byte 0 is 0; then tx-wide flags, current-input flags, `(in_scope<<4)|out_scope`,
input fields, output fields. This matches the OP_TX draft v0.2.0 layout used by our own
`prototype/gsrlib.py:50-68` bit for bit [derived comparison]. The byte layout of each returned
serialization still needs checking on gsr-net.

### Journal and claim

- **Journal (196 B):** `protocol_version ‖ rollup_id ‖ old_root ‖ new_root ‖ SHA256(inputs preimage) ‖
  SHA256(outputs preimage) ‖ SHA256(annex)` (ekrem:privacy-rollup/spec/encoding.md:31-36).
- **How the claim is built.** The script computes the `ReceiptClaim` for the fixed image with
  `Halted(0)`, empty input and no assumptions, then verifies the receipt
  (ekrem:privacy-rollup/spec/bitcoin-binding.md:23-26). Hooks were added to the generator for this
  (ekrem(pr13):risc0-succinct/tools/generate.py:86-97,591,877).
- **Everything the guest reads is a preimage of a script-recomputed digest**, so "the guest's view of the
  transaction is the transaction" (bitcoin-binding.md:28-32).

### Transactions: deposit, withdrawal, transfer

- **One join-split per transaction.** Each user transaction is a 2-in/2-out join-split plus
  `ExternalData` (protocol.md:45-50). The balance equation is
  `in0 + in1 + deposit = out0 + out1 + withdrawal + fee`.
- **Deposit.**
  - The user declares 1–4 funding outpoints and optional change (≥ 330 sat dust).
  - Settlement inputs are `[rollup, funding..]` in declaration order.
  - Each funding set pays exactly `deposit + change`.
  - (ekrem:privacy-rollup/crates/state-transition/src/lib.rs:141-151,242-280;
    ekrem:privacy-rollup/crates/protocol-types/src/lib.rs:20-22)
- **Withdrawal.** `withdrawal_sats ≥ 330` to a user scriptPubKey of at most 64 B. It becomes settlement
  output 1.. in order (state-transition/src/lib.rs:152-160,281-302).
- **Transfer.** A join-split with no deposit and no withdrawal.
- **Fees.**
  - F = Σ fee_sats. An optional reward output R ≥ dust goes to the settler; the miner fee is M = F − R.
  - `Σin − Σout = M`.
  - New backing = old + deposits − withdrawals − F ≥ dust (state-transition/src/lib.rs:285-315;
    protocol.md:61-66).
- **Settlement transaction rules.** Version 2, locktime 0; input 0 has sequence 1, an empty scriptSig and
  amount = backing_sats; outputs are `[successor, withdrawals.., changes.., reward?]`
  (protocol.md:56-67; state-transition/src/lib.rs:234-316).
- **Batches.** Up to 8 transactions. An empty batch is valid (protocol.md:54,69).

### User ZK receipts

- **What the user proves.** The `joinsplit` RISC Zero guest, which commits only the canonical
  `JoinSplitPublic` (ekrem:privacy-rollup/methods/guest/src/bin/joinsplit.rs:10-14).
- **What the user releases.** Only an `identity_zk` seal, from a ZK prover mode added to `risc0-zkp`
  (ekrem:privacy-rollup/reports/zk-joinsplit.md:24-30):
  - fresh padding
  - salted leaves
  - `INV_RATE+1` randomized quotient pieces
  - an FRI mask
- **ZK argument.** A proof sketch, statistical in the ROM, giving about q·2^-120. It has not been
  reviewed (ekrem:privacy-rollup/spec/zero-knowledge.md:1-26).
- **Composition into the batch.**
  - The operator calls `add_assumption`.
  - `apply_batch` calls `env::verify(JOINSPLIT_ID, statement)` per transaction.
  - A new `resolve_zk.zkr` discharges each assumption. It is added to the control root: `a54dc85a…` →
    `5edc9538…5b01`.
  - (ekrem:privacy-rollup/methods/guest/src/bin/apply_batch.rs:15-22; zk-joinsplit.md:29-30)
- **User-side cost.** 2,877,102 cycles in 3 segments; 332 s wall with about 9.7 GB RSS; a 276,262 B
  receipt (zk-joinsplit.md:49-52).
- **Settlement-side cost.**
  - One join-split: 14,055,695 cycles in 15 segments, 1,487 s. That splits into segments 1,188 s,
    lift/join 282 s, `resolve_zk` 9.6 s and padded identity 6.8 s.
  - Empty batch: 40,396 cycles, 26 s (zk-joinsplit.md:55-57).
  - Estimate, not measured: n × 14M cycles and about n × 25 min (zk-joinsplit.md:67-69).
- **Earlier ProveKit/WHIR (BN254 R1CS) user-proof path.** 38,819 constraints; a 32,656 + 600,480 B
  proof; 1.2B guest cycles to verify; a 4.53 h settlement proof. Kept only for reference
  (ekrem:privacy-rollup/README.md:58-70; zk-joinsplit.md:62-64).

### Data availability

- **Annex contents.** Every nullifier and ciphertext is in the input-0 annex, which the journal binds
  (ekrem:privacy-rollup/spec/security-model.md:31).
- **Annex format.** `0x50 ‖ "GSRP" ‖ 0x01 ‖ old_root ‖ new_root ‖ BatchBody`. Ciphertexts are 1,232 B
  (ML-KEM-768 + XChaCha20-Poly1305) (ekrem:privacy-rollup/spec/encoding.md:18-28;
  ekrem:privacy-rollup/spec/protocol.md:38-43).
- **Replay.** Scanners replay annexes from genesis. The regtest run rebuilt the operator state from chain
  annexes alone (`replay_matches: true`) and survived a reorg rollback and restore
  (ekrem:privacy-rollup/reports/regtest.json:113-117).
- **Relay.** Annex spends are **nonstandard** under the pinned node's policy, so settlements need an
  annex-aware relay policy or direct submission to miners (ekrem:privacy-rollup/spec/bitcoin-binding.md:39-46).

### Sequencing, who can settle, races

- **Cadence.** `1 CSV` on the leaf means at most one settlement per block, enforced by consensus
  (protocol.md:73-74). A same-block second settlement was rejected `bad-txns-nonfinal`
  (regtest.json:39).
- **No signature or operator key in the covenant.** "There is no other leaf and the key path is
  unspendable" (bitcoin-binding.md:25-26). **Anyone** who proves a valid `apply_batch` receipt for the
  current state can settle [derived from the script; the repo does not say "permissionless" outright].
- **Operator role.** The operator CLI is a convenience. It checks ZK receipts, reserves nullifiers and
  funding, builds batches, and selects greedily by fee
  (ekrem:privacy-rollup/operator/src/main.rs:6-17,47-54; ekrem:privacy-rollup/crates/mempool/src/lib.rs:1-7).
- **Races [derived].**
  - Each receipt binds the predecessor outpoint (inputs digest) and old_root. Competing provers race, and
    the losers must re-prove.
  - Settlement proving of a one-tx batch takes about 25 min on 8 vCPU (zk-joinsplit.md:56), against
    10-minute blocks. An adversary who can get empty batches mined every block could starve slower
    provers. Empty batches cost about 26 s to prove (zk-joinsplit.md:57) but pay no miner fee
    (bitcoin-binding.md:44-46), so this attack needs miner cooperation.
  - A user's own join-split receipt survives competing batches, as long as its anchor stays inside the
    64-batch window and before its expiry (state-transition/src/lib.rs:128-134). The wallet sets
    expiry = batch + 10 (ekrem:privacy-rollup/crates/wallet-core/src/bin/pr-wallet.rs:70).
- **Fee bumping [derived].** Output 0 is the covenant, so CPFP is possible only through the optional
  reward output. Empty batches have F = 0 and therefore no reward output; the miner fee is 0.
- **Covenant copies.** Anyone can create a copy of the covenant UTXO. It is a self-funded fork that
  wallets ignore by following the outpoint chain from genesis (security-model.md:33-38).

### Exits, freeze, upgrade

- **There is no forced exit, escape hatch, timeout path, or freeze mechanism.** A grep for
  escape/forced/emergency/freeze/timeout found none [derived].
- **The only exit is a withdrawal join-split** included in a proven batch. Because settlement is
  permissionless, a user can self-sequence:
  1. Run the scanner from the annexes.
  2. Prove the joinsplit (332 s, about 9.7 GB).
  3. Prove `apply_batch` (about 25 min, 8 vCPU).
  4. Get a nonstandard, annex-bearing transaction mined.

  That is the de facto unilateral exit. Its time bound depends on winning races and on miner access
  [derived].
- **No upgrade path.** The image is hard-coded, and the successor keeps the identical suffix. Changing the
  guest needs a new descriptor and rollup id, and "Actual migration of existing funds requires an
  explicitly designed and reviewed mechanism" (ekrem:privacy-rollup/reports/full-proof-covenant-binding.md:37-44).

### What is trusted (from ekrem:privacy-rollup/spec/security-model.md:5-17)

- RISC Zero RV32IM, recursion and padded identity soundness, at about 97 bits. The padded suite patch is
  not upstream.
- The new ZK mode and `resolve_zk.zkr`: unaudited and not upstream.
- Poseidon2 over BN254, SHA-256, and ML-KEM-768 + XChaCha20-Poly1305 for confidentiality.
- GSR `OP_TX` semantics at the pinned commit.
- Liveness additionally requires some prover and some miner willing to take nonstandard annex
  transactions [derived].

### What is missing (security-model.md:40-49; bitcoin-binding.md:39-46)

- Proving cost was measured on one 8-vCPU CPU host only. Multi-transaction batches are estimated, not run.
- Operator gaps: funding coins come from `funding.json`, not RPC. Nothing is signed or broadcast; the demo
  signs and mines everything itself. Cadence is not tracked.
- **Deposit funding inputs are P2WSH(OP_TRUE) in the demo** (ekrem:privacy-rollup/tools/regtest_demo.py:53-54,
  100-101). The protocol for users signing funding inputs into an operator-built settlement is not
  specified [derived].
- Annex relay policy.
- A fee source for empty batches.
- External review of the circuit, adapter, guest, covenant and wallet.
- A full 8-transaction batch exceeds 400k WU with this verifier [derived, section 1c].

### Regtest results (ekrem:privacy-rollup/reports/regtest.json)

- **Genesis.** txid `bb1a8703…a4da`, rollup_id `1ec75c6b…3122`, covenant script 159,229 B (lines 2-8).
- **Settlement 1** (one deposit join-split). txid `3b8ce9aa…c588`, 392,001 WU, annex 2,743 B,
  2,095,600,656 varops (lines 119-157).
- **Settlement 2** (empty batch). txid `be521a6d…f960`, 389,240 WU, annex 151 B, 2,095,433,301 varops
  (lines 158-195).
- **Final state.** batch 2, backing 119,300 sat, UTXO `60f96470…52be:0`, spk matches the covenant
  (lines 90-112).
- **Script-level negatives rejected (12):** redirected successor, successor for the witness root, value
  −1, extra output, altered annex, sequence 2, locktime 1, version 3, another batch's receipt, tampered
  seal, another guest's receipt, truncated witness (lines 40-89).
- **Consensus negatives (4):** rollup input at index 1, extra funding input, control-block key, control-
  block parity (lines 21-38).
- **Raw settlement hex is not saved.** It is popped from the report (ekrem:privacy-rollup/tools/
  regtest_demo.py:331-332).

### Fit against our brief's trustless criteria [my assessment]

- **Safety:** good. No key can move funds.
- **Bounded freeze:** not guaranteed. No forced-inclusion timer exists; censorship is mitigated only by
  permissionless self-proving.
- **Unilateral exit:** possible in principle via self-proving, but unbounded under racing and griefing,
  and dependent on miners accepting nonstandard transactions.
- **DA:** on-chain via the annex, so an archival node is needed.
- **No trusted setup:** yes.

---

## 5. Levers to shrink the verifier (quantitative)

### Script-side packing (measured kernels, then a measured verifier)

- **Scalar pricing** of every BabyBear operation gives 8,386,531,106 varops (209.66% of a 4B spend)
  (ekrem:risc0-verifier-sizing.md:117-131; ekrem:research/risc0/fri-costs.txt:10-22).
- **Packed kernels** project 1,586,610,518 (40% of a spend), about 5.3× less
  (risc0-verifier-sizing.md:228-240; ekrem:research/risc0/kernels/projection.txt:36-44).
- **The real verifier** came in at 2,083,395,104, i.e. glue of about 1.31× the projection [derived].
- **Kernel unit costs** (risc0-verifier-sizing.md:204-216; kernels.txt:1-15):

  | Kernel | Varops |
  |---|---:|
  | ext mul, scalar model | 216,304 |
  | ext mul, packed (single-point ext gains only 3.4×) | 64,078 |
  | ext mul via OP_INVOKE | 70,006 |
  | constant × 50-lane vector (scalar 676,100) | 32,976 |
  | Barrett reduction, 50 lanes | 77,905 |
  | seal rearrangement transpose | 54,454,954 |

- **Packed projection by phase** (projection.txt:36-44):

  | Phase | Varops |
  |---|---:|
  | setup | 273.5M |
  | constraint | 499.8M (largest; single-point) |
  | invoke | 65.2M |
  | final poly | 52.0M |
  | rearrange | 54.5M |
  | DEEP | 144.9M |
  | FRI | 444.4M |
  | hash | 52.3M |

- **Next lever named for constraint evaluation:** deferring reductions across sums of products
  (risc0-verifier-sizing.md:252-255).

### Proof-side levers (unquantified, ranked by the repo)

- **A smaller final wrapper circuit.** A purpose-built final layer with a small tap set and small po2 is
  "the only lever that touches all four phases at once" (risc0-verifier-sizing.md:157-162). It is now
  framed as headroom, not a prerequisite (risc0-verifier-sizing.md:174-175).
- **Witness-supplied intermediates.** Inversions are only about 3%: 300 extension inversions ≈ 22,500 muls
  (risc0-verifier-sizing.md:163-167). The implemented DEEP hints replace per-query inversions with
  multiplications, at a cost of 4,800 witness bytes (ekrem:risc0-succinct/README.md:31).
- **Fewer queries or larger folds.** These touch only the per-query half, about 95.8M varops per query
  under scalar pricing (4.79B for 50). The fixed part is 3.56B, which is 89% of a spend
  (risc0-verifier-sizing.md:149-153,168-170). The repo's rule: "Query counts and blowup factors must not
  be reduced to make a candidate fit" (ekrem:next-verifiers.md:120).

### Function-body limit

- `ext_mul` (226 B body) × 11,607 calls = 2,623,182 of 4,000,000 invoked bytes. Keeping constants on the
  stack instead costs `OP_PICK`s (risc0-verifier-sizing.md:250-252; projection.txt:51).
- A 200 B body invoked 20,000 times hits the cap by itself (ekrem:potential-starks.md:123).

### Hash choice (the dominant screen)

- **Primitive costs** (ekrem:research/gsr-primitive-costs.txt:6-13; ekrem:next-verifiers.md:19-35):

  | Primitive | Varops |
  |---|---:|
  | SHA-256 Merkle parent | 5,892 |
  | Poseidon2 (31-bit field, width 16) | 10,769,698 (~1,800×) |
  | Keccak-f | 11,688,672 |
  | BLAKE3 | 4,084,192 |
  | BLAKE2s (10 rounds) | 5,834,560 |
  | Tip5 | 25,042,400 |
  | RPO | 34,871,088 |

- RISC Zero Poseidon2 vs padded SHA-256 verification hashing: 2,013.40× (ekrem:research/risc0/
  gsr-risc0-costs.txt:21). Stock Poseidon2 hashing is 61.3B varops, 1,532.80% of a spend
  (gsr-risc0-costs.txt:17).
- OpenVM: 14,737 Poseidon2 permutations ≈ 158.7B varops, 39.7× a spend (161× with glue). The same shape
  with SHA-256 would be 86.8M, 2.2% (ekrem:openvm-measurement.md:30-34,44). Its 315,319 B proof alone
  uses 79% of the weight (openvm-measurement.md:46).
- The outer layer must use FIPS-padded SHA-256, not `p3-sha256` compression (ekrem:next-verifiers.md:53).
  The target is ≤200 KB raw proof, preferably 150 KB (ekrem:openvm-measurement.md:50-53).
- `OP_2 OP_MULTI OP_SHA256` on two children costs 6,966, against 5,892 for `CAT SHA256`. **OP_MULTI is
  not cheaper here** (ekrem:potential-starks.md:111-117).

### Field size and witness economics

- A 32-byte mulmod costs 15,004 varops, a 4-byte one 7,720 (1.9×). "Field size is almost free"
  (ekrem:next-verifiers.md:28-31,37).
- One witness byte buys 10,000 varops. A SHA-256 parent spends 1.84% of what its 32-byte digest funds
  (ekrem:research/gsr-primitive-costs.txt:36-40).
- Glue calibration: only 25% of Stwo's varops are arithmetic, hashing and invocation; multiply primitive
  rows by about 4.05× (gsr-primitive-costs.txt:30-34; ekrem:next-verifiers.md:17).

### Proof-size candidates (external claims, not GSR-measured)

- Plonky3 Merkle multiproof pruning: about 40% smaller example proofs (ekrem:next-verifiers.md:51).
- WHIR (OpenVM) has a low query count. PSE reports 54,436 B of calldata for a 2^22 opening at 100 bits
  (ekrem:potential-starks.md:99).
- Lattice Jolt / Akita: under 100 KB, 128-bit Module-SIS; a 16 B mulmod is 9,580 varops
  (ekrem:next-verifiers.md:69-75).
- Binius64: 250–500 KiB (next-verifiers.md:93).
- Ligerito: 255 KiB (next-verifiers.md:101).
- BWS Stwo fork defaults: 1,024× blowup, 8 queries, 20 PoW bits (ekrem:potential-starks.md:83).

### Engineering targets

- At most 300,000 WU for the complete transaction (ekrem:potential-starks.md:41;
  ekrem:next-verifiers.md:116).

### Extension-field or pairing opcodes

- **No document proposes or mentions extension-field, field-arithmetic or pairing opcodes.** All
  extension arithmetic is done in Script:
  - BabyBear quartic as packed 96-bit lanes (ekrem:risc0-succinct/README.md:35-38).
  - CM31/QM31 routines for Stwo (ekrem:recursive-stwo/README.md:77).
- The only elliptic-curve mentions are envelope and assumption caveats (ekrem:next-verifiers.md:103-105,123).
- **Rough target for an extension-field opcode [derived from projection.txt rows].**
  - Single-point extension arithmetic (setup 273.5M + constraint 499.8M + invoke 65.2M) ≈ 838.5M, about
    53% of the 1.587B packed projection. This is the region a native extension-multiply opcode would
    target.
  - The measured verifier executes 72,522 `OP_MUL`s (cost-report.json:95).

---

## 6. Running these scripts on a different GSR node (gsr-net, OP_TX = 0xbf)

### Fixtures available

| Path | Size on disk | Content |
|---|---:|---|
| ekrem:risc0-succinct/reports/spend.hex | 776,233 B (hex) → 388,116 B tx | Complete mined spend. 762-item witness + 158,572 B script (sha256 `dfe0ed09…bb45`) + control `c3 50929b…`. The spent output is the same P2TR as output 0 (`5120 03ccc3cb…4709`), value 5,000,000,000 sat [derived: 4,999,800,000 + 200,000 fee, ekrem:recursive-stwo/tools/transaction.py:11] |
| ekrem:recursive-stwo/reports/spend.hex | 740,211 B (hex) → 370,105 B tx | Complete mined spend. 56 items + 144,905 B script (sha256 `bf1d3cdf…be17`). Spent spk = output spk `5120 1e3cca06…03ce`; spent value 625,000,000 sat [derived] |
| ekrem:recursive-stwo/reports/mined-transaction-execution.json | 27,620 B | Instrumented replay of that exact transaction, per stage |
| ekrem:recursive-stwo/profiles/bws-v1.json | 1,542,457 B | Frozen compiled profile, including the script hex |
| ekrem:risc0-succinct/fixtures/seal.bin, receipt.json, circuit.json | 222,668 / 1,799 / 248,647 B | Inputs to `generate.py` (regenerates script + witness in pure Python). The hint computation uses the Python reference verifier; generation itself does not appear to call the node [derived from generate.py main, :898-920] |
| ekrem:risc0-succinct/fixtures/covenant-seal.bin, covenant-receipt.json | 222,668 / 1,885 B | Covenant demo receipt. **No spend hex is committed** |
| ekrem:privacy-rollup/fixtures/full-joinsplit/{seal.bin, receipt.json, journal.bin} | 222,668 / 2,191 / 196 B | Frozen settlement receipt. Its transaction uses placeholder scripts (full-proof-covenant-binding.md:3-8) |
| ekrem:privacy-rollup/fixtures/apply-batch/receipt-template.json | 2,191 B | Image `00eb5e47…e50f`, control root `ad38413a…`, inner root `5edc9538…` |

**No rollup settlement hex is committed.**

### Why byte-for-byte replay fails on gsr-net

Observed with a read-only grep of `gsr-net/src/script/script.h`:

- gsr-net defines `OP_TWEAKADD` 0xbe, `OP_TX` 0xbf, CSFS 0xcc and `OP_BYTEREV` 0xcf.
- It has `MAX_TAPLEAF_0XC2_UNROLLED_SIZE` = 4,000,000, a 32,768 stack limit, 4,000,000 B elements and
  8,000,000 B total.
- **No `OP_DEFINE`/`OP_INVOKE`/`OP_MULTI` symbol exists anywhere in gsr-net `src/script/`.** That is a
  name grep only. I did not inspect gsr-net's macro mechanism; further reads under core/gsr were denied.

Consequences:

1. **RISC Zero script.** Its 0xbf bytes are `OP_MULTI` (634 static sites: 631 `MULTI ADD` and 3
   `MULTI DROP`, executed 1,565 times). On gsr-net 0xbf means `OP_TX`. Each `n OP_MULTI OP_ADD` must be
   expanded to n−1 `OP_ADD`s and each `MULTI DROP` to `2DROP`/`DROP` chains.
2. **Data bytes collide.** The raw transaction contains 1,595 0xbf bytes and 855 0xbd bytes, mostly inside
   pushdata [derived]. **A naive byte substitution corrupts the script.** Rewriting must be pushdata-aware
   and must also descend into the `OP_DEFINE` body pushes, which are code.
3. **Function calls.** `OP_DEFINE`/`OP_INVOKE` (0xbb/0xbc) must be re-lowered to whatever reusable-macro
   encoding gsr-net uses:
   - RISC Zero: 14 bodies, 15,553 calls, 3,231,577 invoked bytes.
   - Stwo: 128 bodies, 26,625 calls, 973,854 invoked bytes.
   - Inlining is not an option under the weight limit: it would make the RISC Zero script about 3.4 MB
     [derived: 145,459 main body + 3,231,577 invoked].
4. **Stwo is the easier port.** It has no `OP_TX` and no `OP_MULTI`; it uses `OP_BYTEREV` twice. It needs
   only DEFINE/INVOKE re-lowering and the same unsigned big-number arithmetic semantics.
5. **Covenant and rollup scripts.** Their `OP_TX` (0xbd) moves to 0xbf. The 6-byte selector bit layout
   matches our gsrlib's OP_TX draft v0.2.0. Still to verify:
   - each returned serialization, e.g. the CompactSize-prefixed tapscript the rollup slices at fixed
     offsets (ekrem:privacy-rollup/tools/rollup_covenant.py:44-45,77-84)
   - annex handling
6. **Witnesses are reusable as-is.** The fixed-statement verifiers do not bind the transaction, so the
   witness items are pure proof data. Only the script changes, and with it the tapleaf, address and
   control-block parity. The covenant demo's journal fixes the outputs, not the input address, so a new
   funding address also works (ekrem:risc0-succinct/README.md:93).
7. **Semantics to diff between gsr-full@d279905 and gsr-net:**
   - varops cost functions. All numbers above use jmoik `varops.h` (ekrem:next-verifiers.md:9).
   - the invoked-body vs unrolled-size accounting
   - unsigned `Val64` arithmetic, including underflow failure
   - SUBSTR/LEFT clipping
   - shift growth
   - MINIMALDATA, including the 0x81 workaround (gsr.py:63-75)
   - OP_SUCCESS classes. The jmoik v2 set is gsr.py:22-27.
8. **The meter depends on jmoik internals.** It patches `EvalTapscriptV2Impl`, `function_state`,
   `varops_budget.Spend(varcost)` and `GetTransactionVaropsBudget`
   (ekrem:recursive-stwo/tools/build-harness.py:7-38; ekrem:recursive-stwo/harness/meter.cpp:53-60). For
   gsr-net, measure with gsr-net's own vector runner instead, as our `prototype/gsrlib.py` already does.

**Minimal replay recipe [proposal].**

1. Parse `spend.hex` to get the stack, script and control block.
2. Tokenize the script, recursing into DEFINE bodies.
3. Remap or expand the opcodes as above, and re-lower functions to gsr-net macros.
4. Rebuild the P2TR with NUMS + 0xc2.
5. Fund it on gsr-net regtest. The shared gsr-net signet has `blockmaxweight=5200`, so it cannot mine a
   390k WU transaction (`prototype/gsrlib.py:6-10`).
6. Spend with the original witness items plus the new script and control block.
7. Compare varops and weight against the numbers in section 1.
