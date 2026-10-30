# zkproof/: the ledger transition proven with RISC Zero, verified in V

This folder holds the side system's state-transition program in Rust (`core/`), proves each batch with RISC Zero, and builds the verifier transaction V that checks the receipt on chain. No oracle key is involved. Until 2026-10-30 it was `prototype/guest/` ("guest" is RISC Zero's term for the proven program).

**Origin**
- **Written here:** the program (`core/`; `bridge/ledger.py::run_program` runs it natively, the guest in `methods/guest/` proves it), the prover CLI (`host/`) and the Python around it. Until 2026-10-30 `ledger.py` had its own Python copy of the program, kept byte-identical by `difftest.py`.
- **From gsr-stark-verifier's `risc0-succinct/tools`** (imported read-only from the local checkout): V's verifier script generator and covenant-mode claim builder.
- **From gsr-tooling** (`projects/gsr-tooling` @ 6bafd3b): `gsr anchor` and `gsr compress`, which shrink the generated verifier (`bridge/gsrlib.py::gsr_compress`).
- **RISC Zero:** v3.0.6 with gsr-stark-verifier's `risc0-v3.0.6.patch`, checked out at `projects/risc0-stock`. The guest uses RISC Zero's sha2, k256 and crypto-bigint forks.

**Status (2026-10-30)**
- Q1 is closed on regtest.
- V pins RISC Zero's stock inner control root `a54dc85a…1f56`. No local recursion program, such as privacy-rollup's `resolve_zk`, is under it.
- Every regtest run proves its batches for real.
- The guest's image ID does not depend on where the folders sit (see "Reproducible image ID").

## Results (measured 2026-10-30, Apple M4 Pro, CPU only)

**One batch, full lifecycle** (`regtest_one_batch.py`, → `measurements/zkproof_regtest.json`)

| | Result |
|---|---|
| Proof | 676,851 cycles, 1 segment, **89.0 s** wall: segment 74.9 s, lift/join 8.7 s, `identity_sha256_padded` 5.4 s. Peak memory 9.8 GB. Verified natively. |
| Receipt | Seal 222,668 B. Claim `728a44bf…9a03`. Inner control root `a54dc85a…1f56`, as predicted: the leaf regenerated from the receipt equals the one committed at genesis. |
| V (m = 1) | **307,575 WU**. 1,853,289,947 of 3,075,250,000 varops (60.3%). Mined at height 114 under standard policy. |
| Altered V | **All 3 rejected**, by mempool and consensus (`OP_VERIFY`): the receipt with another `th`; the receipt as `verify2`; a receipt made under the old root `5edc9538…5b01`. |
| Lifecycle | S1 (h 115) → withdrawal-tree expansion pays bob → `freeze_timeout` after T_freeze → users rebuild the tree from DA → 4 exits (h 122–125), including `exit_owner` for alice. |

**All scenarios with real proofs** (`regtest_all_runs.py` → `measurements/zkproof_live_*.json`)

These are `live_runs.py`'s fallback, censorship-forced freeze, reorg and mass-exit scenarios, with a real proof in every V:
- 7 proofs, 23–180 s each (542 s of proving in a 577 s run). All 7 V weigh 307,575 WU, used 1.853B of 3.075B varops, and were mined.
- Every attack transaction was rejected, as in the stand-in run. Every other transaction has the same weight.
- The covenant copy's V, which carries a valid proof of the fake transition, is mined; its settlement is rejected by the lineage check.
- The mass exit: 65 exits in one block (145,512 WU), none refused.

| Proof | Cycles (segments) | Wall | Peak memory |
|---|---:|---:|---:|
| A batch 1 (2 deposits, 1 transfer, 1 withdrawal) | 676,426 (1) | 89.2 s | 9.7 GB |
| A batch 2 (forced request, fallback settler) | 409,946 (1) | 49.9 s | 5.0 GB |
| B batch 1 | 675,250 (1) | 88.5 s | 9.7 GB |
| B covenant copy's batch | 62,682 (1) | 22.9 s | 1.25 GB |
| B competing batch | 62,807 (1) | 22.7 s | 1.25 GB |
| R batch 1 | 677,807 (1) | 88.7 s | 9.8 GB |
| M batch 1 (64-account tree) | 1,595,862 (2) | 180.2 s | 9.8 GB |

Only the gsr-net run keeps the stand-in: a real V does not fit gsr-net's 3,200 WU blocks.

**Other checks**

| | Result |
|---|---|
| Differential test (`difftest.py`, native run vs guest executor) | **31/31 pass**:<br>• 14 valid batches: the guest's journal equals the native pi values;<br>• 12 invalid batches: both reject;<br>• 5 inputs only a dishonest prover could give: the guest rejects all of them. |
| Guest cycles | 674,653 for the lifecycle batch S1; 8.9 M (10 segments) for 12 deposits, 5 transfers, 17 withdrawals and 5 requests; 25.5 M (26 segments) for 70 withdrawals. About 0.32 M per BIP 340 verification. |
| Image ID | `812d95807c1ab65d7e58c6cffa0acccbd92b4860047dc898c81c6de4a3540401` (since 2026-10-30, when the program started returning the DA blob to the native caller; before: `1c456dc1…924b`) |
| V leaf (`verifier_leaf.py measure` → `measurements/zkproof_v.json`) | m = 1: 307,543 WU, leaf 77,382 B; m = 2: 307,894 WU; m = 4: 308,598 WU. On a real seal (the twin, below): 1,853,313,384 varops; unrolled script 3,378,671 B (84% of 4 MB). V in the runs weighs 32 WU more because the control block carries one more branch hash. |
| Old root (`verifier_leaf.py old-root` → `measurements/zkproof_old_root_check.json`) | The first run's receipt (2026-10-20, root `5edc9538`, kept in `fixtures/receipt-5edc9538/`) passes the old leaf (control: 1,853,356,063 varops). It fails both the same leaf with only the root changed and the current leaf, at the output-globals check 3,028 B into the verifier. |

## How the proof is bound to V

The guest commits `journal = pi_1 ‖ … ‖ pi_m`, where `pi_j = H(bridge_id_j ‖ th_j) = H(c_j)` (SPEC §4.6). V already computes `PI = H(H(c_1) ‖ … ‖ H(c_m))` (SPEC §5.1). That value is `SHA-256(journal)`, the journal digest inside RISC Zero's `ReceiptClaim`.

So V **derives the claim digest from PI**:
- it uses the covenant-mode claim builder; that costs two tagged hashes;
- no journal goes in the witness.

```
claim = H(H("risc0.ReceiptClaim") ‖ 0^32 ‖ IMAGE_ID ‖ post_halted ‖ H(H("risc0.Output") ‖ PI ‖ 0^32 ‖ 0200) ‖ 0^8 ‖ 0400)
```

The verifier requires the seal's output globals to equal this claim. `IMAGE_ID`, the control ID, the padded-suite control root and the inner control root are leaf constants.

**Leaf layout** (gsr-net Tapleaf 0xc2):
1. macro declarations (verifier, then bridge);
2. the PI prefix (6m + 6 B): computes PI, moves `psig, c_j, ppk` to the altstack, and leaves PI as the verifier's one extra item;
3. the verifier main, anchored and compressed by gsr-tooling (`gsr anchor`, `gsr compress`);
4. `DROP FROMALT×(m+2)`;
5. the certificate-output checks and the prover `CHECKSIG`, unchanged from `covenants.build_verify`.

**The twin** measured varops before our own receipt existed. It is the same generator with privacy-rollup's committed `full-joinsplit` receipt constants, plus that receipt's journal digest pushed after PI is computed and dropped. The real leaf differs only in 32-byte constants and the missing push/drop: it is 35 B smaller.

## Reproducible image ID

The genesis config commits to V's leaf, and the leaf embeds the image ID, so the ID must not depend on the build machine. Two mechanisms ensure that:
- **`methods/remap-rustc.sh`**, set by `methods/build.rs` for the guest build only. It maps cargo's home to `/cargo`, so no `/Users/...` path reaches the ELF.
- **`methods/guest/vendor/`** holds relative symlinks to the guest's two path dependencies (`bridge-core` and the risc0 checkout). Cargo hashes a path dependency into symbol names relative to the workspace root only when it lies inside it.

Checked: a copy of this folder built in another directory produced the same image ID.

Still assumed: the same toolchain (`rust-toolchain.toml`, the RISC Zero toolchain) and the same layout next to `projects/risc0-stock`.

## Files

| File | |
|---|---|
| `core/src/lib.rs` | The program (`run_program`): account sum tree, transfers, withdrawals, requests, deposits, withdrawal tree (DATATWEAK/TAPTWEAK in k256), DA blob, T_rest, th, pi; input parser. `consts.rs` holds `N_W` and `W_ROOT`, checked against `covenants.py`. |
| `core/examples/ledger.rs` | Native run: prints T_rest, th, pi, the DA blob and the request results. `ledger.py::run_program` calls it (and builds it on first use). |
| `methods/guest` | The guest: `journal(input)` → `commit_slice`. |
| `methods/build.rs`, `remap-rustc.sh`, `guest/vendor/` | Reproducible image ID (above). |
| `host/src/main.rs` | `bridge-host id \| exec <input> \| prove <input> <out>`. `prove` runs segments → lift/join → `identity_sha256_padded`, verifies natively, and writes `receipt.json`, `seal.bin`, `journal.bin` and `stats.json`. |
| `difftest.py` | Differential test: native run against the guest (executor) → `measurements/zkproof_difftest.json` |
| `verifier_leaf.py` | Builds and measures V's leaf (real and twin), and runs the old-root check |
| `regtest_one_batch.py` | Two-phase regtest run with one real receipt |
| `regtest_all_runs.py` | `live_runs.py`'s regtest scenarios with a real proof in every V |
| `fixtures/receipt-5edc9538/` | The first run's receipt (old inner root), which V must reject |
| `risc0-skip-metal.patch` | Applied to `projects/risc0-stock`: lets the build skip Metal kernels with `RISC0_SKIP_METAL=1` (CPU-only proving). It touches no recursion program. |
| `risc0-metal.patch`, `METAL.md` | Branch `metal`: proving on the Apple GPU, 2.4× faster. The host builds against `projects/risc0-metal` (risc0-stock plus this patch), the guest still against risc0-stock. See `METAL.md`. |

## Commands

```sh
cd bridge/zkproof
cargo build --release -p bridge-host && cargo build --release -p bridge-core --examples   # Metal if available (METAL.md)
python3 difftest.py                    # ~10 s, executor only
python3 verifier_leaf.py measure       # ~1 min with gsr anchor/compress cached in build/, ~9 min without
python3 verifier_leaf.py old-root      # old receipt against old and stock-root leaves
python3 regtest_one_batch.py prepare   # genesis committing to the real verify leaves, 2 deposits, input.bin
/usr/bin/time -l target/release/bridge-host prove build/regtest-real/input.bin build/regtest-real/receipt 2> build/regtest-real/prove-time.txt
python3 regtest_one_batch.py finish    # V → 3 altered V rejected → S1 → W expansion → freeze_timeout → DA replay → exits
python3 regtest_all_runs.py            # live_runs's regtest scenarios, one proof per V (cached in build/proofs/)
```

The regtest nodes are private (gsr-net binary, `-acceptnonstdtxn=0`): ports 28843/28844 for `regtest_one_batch.py`, 28943/28944 for `regtest_all_runs.py`.

**capnp.** The gsr and gsr-net `bitcoin-cli` and `test_bitcoin` builds link Homebrew's capnp 1.2.0, which Homebrew has replaced with 1.5.0. Neither uses IPC here, so the runs set `DYLD_LIBRARY_PATH=$PWD/build/capnp-shim`: 1.2.0-named symlinks to the 1.5.0 dylibs. The old-root control reproduces the 2026-10-20 varops exactly under the shim.

`finish` stops early if any of these fails:
- the receipt's image is not this guest's;
- its journal is not pi;
- the leaf regenerated from the real receipt is not the leaf the genesis config committed to. That catches a wrong control-root prediction.

## Differences from ledger.py

Every difference makes the guest stricter, and only for inputs that `ledger.py` never builds, because it owns its tree:
- Leaf indices must be strictly ascending and below 2^D.
- Account keys must be distinct.
- Deposit and request records must be exactly 100 and 175 B. The settlement leaf enforces the same sizes.
- The input may not have trailing bytes.

Python exceptions (KeyError, overflow) are rejections in the guest. BIP 340 is written out on k256 arithmetic, because k256's `schnorr::Signature` also rejects r = 0 and s = 0, which BIP 340 allows.

## What remains

1. **Q2 audit items found here**:
   - **Phantom leaves in the ledger.** `ledger.AccountTree.set` accepts an index ≥ 2^D. Such a leaf counts in `total()` but not in the root. Harmless in `ledger.py`, but a guest without the range check would let a prover hide balance. The guest checks the range.
   - **New script code to review:** the PI prefix and `BridgeStatement`.
   - **Toolchain pinning.** The image ID no longer depends on paths, but other machines must use the same toolchains; a containerised build would pin them.
2. **Scaling, not needed for the PoC.** The guest rebuilds the whole tree from all leaves, which costs n·D hashes. At D = 24 and 1 M accounts that is infeasible. Production needs Merkle-path witnesses and an index for `by_pk` lookups.
