# zkproof/: the ledger transition proven with RISC Zero, verified in the settlement

This folder holds the side system's state-transition program in Rust (`core/`), proves each batch with RISC Zero, and supplies the verifier that the settle leaves run to check the receipt on chain (D-3). No oracle key is involved. Until 2026-10-30 it was `prototype/guest/` ("guest" is RISC Zero's term for the proven program).

**Origin**
- **Written here:** the program (`core/`; `bridge/ledger.py::run_program` runs it natively, the guest in `methods/guest/` proves it), the prover CLI (`host/`) and the Python around it. Until 2026-10-30 `ledger.py` had its own Python copy of the program, kept byte-identical by `difftest.py`.
- **From gsr-stark-verifier's `risc0-succinct/tools`** (imported read-only from the local checkout): the verifier script generator and covenant-mode claim builder.
- **From gsr-tooling** (`projects/gsr-tooling` @ 6bafd3b): `gsr anchor` and `gsr compress`, which shrink the generated verifier (`bridge/gsrlib.py::gsr_compress`).
- **RISC Zero:** v3.0.6 with gsr-stark-verifier's `risc0-v3.0.6.patch`, checked out at `projects/risc0-stock`. The guest uses RISC Zero's sha2, k256 and crypto-bigint forks.

**Status (2026-10-30)**
- Q1 is closed on regtest, with the verifier in a separate transaction V at the time. Since D-3 the verifier runs inside the settlement; it passes consensus there on a real seal (below), and the regtest runs are to be redone.
- The verifier pins RISC Zero's stock inner control root `a54dc85a…1f56`. No local recursion program, such as privacy-rollup's `resolve_zk`, is under it.
- Every regtest run proves its batches for real.
- The guest's image ID does not depend on where the folders sit (see "Reproducible image ID").

## Results (measured 2026-10-30, Apple M4 Pro, CPU only)

**The settlement with the real verifier** (`verifier_leaf.py measure` → `measurements/zkproof_v.json`)

| | Result |
|---|---|
| Settlement of an empty batch, real leaf | **310,066 WU** (309,820 on `main`); settle leaf 79,165 B, of which the verifier is 77,140 B |
| The same with the twin leaf, on a real seal | 310,101 WU. Consensus pass: 1,873,089,258 of 3,098,210,000 varops (60.5%); unrolled script 3,474,041 B (87% of 4 MB) |
| The same with the stand-in | 3,427 WU, so the verifier adds 306,639 WU |

**Earlier runs, with the verifier in a separate transaction V** (before D-3; to be redone with the verifier in the settlement)

*One batch, full lifecycle* (`regtest_one_batch.py`, → `measurements/zkproof_regtest.json`)

| | Result |
|---|---|
| Proof | 676,851 cycles, 1 segment, **89.0 s** wall: segment 74.9 s, lift/join 8.7 s, `identity_sha256_padded` 5.4 s. Peak memory 9.8 GB. Verified natively. |
| Receipt | Seal 222,668 B. Claim `728a44bf…9a03`. Inner control root `a54dc85a…1f56`, as predicted: the leaf regenerated from the receipt equals the one committed at genesis. |
| V (m = 1) | **307,575 WU**. 1,853,289,947 of 3,075,250,000 varops (60.3%). Mined at height 114 under standard policy. |
| Altered V | **All 3 rejected**, by mempool and consensus (`OP_VERIFY`): the receipt with another `th`; the receipt as `verify2`; a receipt made under the old root `5edc9538…5b01`. |
| Lifecycle | S1 (h 115) → `freeze_timeout` after T_freeze → users rebuild the tree from DA → 4 exits (h 122–125): alice's owner-signed exit, and 3 signature-free exits by a watcher (that leaf was removed on 2026-10-30, D-32; to be rerun). |

*All scenarios with real proofs* (`regtest_all_runs.py` → `measurements/zkproof_live_*.json`)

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

Only the gsr-net run keeps the stand-in: a real settlement does not fit gsr-net's 3,200 WU blocks.

**Other checks**

| | Result |
|---|---|
| Differential test (`difftest.py`, native run vs guest executor) | **62/62 pass** (branch `scale`):<br>• 42 recorded and synthetic batches: for a valid one the guest's journal equals the native pi; an invalid one both reject, with the same reason (6 of them against the batch signature check: one bad signature among 12, two swapped, s = n, r = 0, r = p, a bad withdrawal signature);<br>• 10 witnesses only a dishonest prover could give: both reject;<br>• 8 sets of lift_x hints for a valid batch: the honest ones and a surplus one pass; odd y for R or P, y off the curve, two swapped, one missing or none make the guest reject;<br>• 2 witnesses both accept but that change `old_root`, so the settle leaf refuses them. |
| Guest cycles | 1.75 M (2 segments) for 12 deposits, 5 transfers, 17 withdrawals and 5 requests (7.5 M before the batch signature check); 1.77 M (2 segments) for 70 withdrawals (20.6 M). A transfer between distinct accounts of a 16,000-account tree: 59k in a batch of 16, 32k in a batch of 1,024 (459k and 468k before the batch check; `measure/guest_cycles.py` has every stage). A request's signature is still checked alone, ≈ 0.28 M. |
| Image ID | `39e4ff42f8a5a72c14003a7a983eab5317da97e9a2470f28af3e5f39d5e00df5` on branch `scale` (MSM without point copies, hashes on the compression function); before it, `afa39808…2e04` (level-by-level tree root, lift_x hints, in-place MSM), `c4124b5e…af0d` (batch signature check), `55377c4d…0063` (Q5: diff-encoded DA) and `d61af668…768b` (Q12: the input is the touched part of the tree). On `main`: `2f5b61b0…6886` (D-3: one batch per proof, journal = pi). The proofs above were made under `812d9580…0401`; in between, `54b76fb4…a84a` (D-33); before, `1c456dc1…924b` |
| Old root (`verifier_leaf.py old-root` → `measurements/zkproof_old_root_check.json`) | The first run's receipt (2026-10-20, root `5edc9538`, kept in `fixtures/receipt-5edc9538/`), each verifier alone in a leaf: it passes the old verifier (control: 1,851,205,189 varops) and fails both the same verifier with only the root changed and the current one, at the output-globals check early in the verifier (`OP_VERIFY`). |

## How the proof is bound to the settlement

The guest commits `journal = pi`, where `pi = H(bridge_id ‖ th)` (SPEC §4.6). The settle leaf computes `pi` from the transaction and hashes it: `jd = SHA-256(pi)` is the journal digest inside RISC Zero's `ReceiptClaim`.

So the leaf **derives the claim digest from jd**:
- it uses the covenant-mode claim builder; that costs two tagged hashes;
- no journal goes in the witness.

```
claim = H(H("risc0.ReceiptClaim") ‖ 0^32 ‖ IMAGE_ID ‖ post_halted ‖ H(H("risc0.Output") ‖ jd ‖ 0^32 ‖ 0200) ‖ 0^8 ‖ 0400)
```

The verifier requires the seal's output globals to equal this claim. `IMAGE_ID`, the control ID, the padded-suite control root and the inner control root are leaf constants.

**Leaf layout** (gsr-net Tapleaf 0xc2; `covenants.build_settle`):
1. macro declarations (verifier, then settlement);
2. the settlement checks (SPEC §4.6), which consume their own witness items and leave `jd` alone above the proof items;
3. the verifier main, anchored and compressed by gsr-tooling (`gsr anchor`, `gsr compress`), which reads the proof items from the bottom of the stack and leaves `01`.

`covenants.use_verifier(vscript)` builds the head leaves around a verifier (`verifier_leaf.real_verifier(image_id)`), and with them the deposit and request leaves, which embed `HEAD_ROOT`. `Bridge.proof_items(tr)` supplies the witness items: the stand-in signature by default, the receipt's items in the real runs.

**The twin** measured varops before our own receipt existed. It is the same generator with privacy-rollup's committed `full-joinsplit` receipt constants, plus that receipt's journal digest pushed after `jd` is computed and dropped. It executes the whole settlement on a real seal. The real leaf differs only in 32-byte constants and the missing push/drop: it is 35 B smaller.

## Reproducible image ID

The head's settle leaves embed the image ID, and every head's scriptPubKey commits to them from genesis on, so the ID must not depend on the build machine. Two mechanisms ensure that:
- **`methods/remap-rustc.sh`**, set by `methods/build.rs` for the guest build only. It maps cargo's home to `/cargo`, so no `/Users/...` path reaches the ELF.
- **`methods/guest/vendor/`** holds relative symlinks to the guest's two path dependencies (`bridge-core` and the risc0 checkout). Cargo hashes a path dependency into symbol names relative to the workspace root only when it lies inside it.

Checked: a copy of this folder built in another directory produced the same image ID.

Still assumed: the same toolchain (`rust-toolchain.toml`, the RISC Zero toolchain) and the same layout next to `projects/risc0-stock`.

## Files

| File | |
|---|---|
| `core/src/lib.rs` | The program (`run_program`): account sum tree, transfers, withdrawals, requests, deposits, payouts (`wd_hash`), DA blob (diff-encoded, SPEC §8), T_rest, th, pi; input parser. |
| `core/examples/ledger.rs` | Native run: prints T_rest, th, pi, the DA blob and the request results. `ledger.py::run_program` calls it (and builds it on first use). |
| `methods/guest` | The guest: `journal(input, hints)` (= pi of one batch) → `commit_slice`. `src/bin/aggregate.rs`: the Q13 aggregation guest (SPEC §5.1), `env::verify` per record `image_id ‖ pi`, journal `h_1 ‖ … ‖ h_m`. |
| `methods/build.rs`, `remap-rustc.sh`, `guest/vendor/` | Reproducible image ID (above). |
| `host/src/main.rs` | `bridge-host id \| exec <input> [hints] \| hints <input> \| prove <input> <out> \| agg-id \| agg-exec <claims> \| agg-prove <out> <input>...`. `agg-prove` proves each settlement (succinct), then the aggregation with them as assumptions, and writes its padded receipt. `exec` and `prove` compute the lift_x hints natively. `prove` runs segments → lift/join → `identity_sha256_padded`, verifies natively, and writes `receipt.json`, `seal.bin`, `journal.bin` and `stats.json`. |
| `difftest.py` | Differential test: native run against the guest (executor) → `measurements/zkproof_difftest.json` |
| `verifier_leaf.py` | The verifier for an image (`real_verifier`); measures the settlement with it (real and twin), runs V (Q13) through the real `verify_m` leaf on an aggregation receipt (`shared-v`) and runs the old-root check |
| `regtest_one_batch.py` | Two-phase regtest run with one real receipt |
| `regtest_all_runs.py` | `live_runs.py`'s regtest scenarios with a real proof in every settlement |
| `fixtures/receipt-5edc9538/` | The first run's receipt (old inner root), which the verifier must reject |
| `risc0-skip-metal.patch` | Applied to `projects/risc0-stock`: lets the build skip Metal kernels with `RISC0_SKIP_METAL=1` (CPU-only proving). It touches no recursion program. |

## Commands

```sh
cd bridge/zkproof
RISC0_SKIP_METAL=1 cargo build --release -p bridge-host && cargo build --release -p bridge-core --examples
python3 difftest.py                    # ~10 s, executor only
python3 verifier_leaf.py measure       # ~1 min with gsr anchor/compress cached in build/, ~9 min without
python3 verifier_leaf.py old-root      # old receipt against the old and the stock-root verifier
python3 regtest_one_batch.py prepare   # genesis with the real verifier in the settle leaves, 2 deposits, input.bin
/usr/bin/time -l target/release/bridge-host prove build/regtest-real/input.bin build/regtest-real/receipt 2> build/regtest-real/prove-time.txt
python3 regtest_one_batch.py finish    # 2 altered settlements rejected → S1 with the receipt (pays bob) → freeze_timeout → DA replay → exits
python3 regtest_all_runs.py            # live_runs's regtest scenarios, one proof per settlement (cached in build/proofs/)
```

The regtest nodes are private (gsr-net binary, `-acceptnonstdtxn=0`): ports 28843/28844 for `regtest_one_batch.py`, 28943/28944 for `regtest_all_runs.py`.

**capnp.** The gsr and gsr-net `bitcoin-cli` and `test_bitcoin` builds link Homebrew's capnp 1.2.0, which Homebrew has replaced with 1.5.0. Neither uses IPC here, so the runs set `DYLD_LIBRARY_PATH=$PWD/build/capnp-shim`: 1.2.0-named symlinks to the 1.5.0 dylibs. The old-root control reproduces the 2026-10-20 varops exactly under the shim.

`finish` stops early if any of these fails:
- the receipt's image is not this guest's;
- its journal is not pi;
- the verifier regenerated from the real receipt is not the one in the settle leaves since genesis. That catches a wrong control-root prediction.

## The input: only the touched part of the tree (Q12)

The operator (`accounts.encode`) gives the program:
- the leaves a batch touches, with their old values (zeros for a slot a new account takes);
- the non-empty siblings off their paths (`accounts.witness`);
- the index credited by every deposit, every transfer and the bond credit (`accounts.plan`).

The program (`AccountTree::from_witness`) recomputes every touched path after placing the siblings, so the old root is
a function of the touched leaves and the off-path siblings. The settle leaf checks that root against the head.
Cycles grow with the batch, not with the tree (`measure/compact_rollup.py`).

**What the program checks.**
- Touched indices and siblings are strictly ascending and in range.
- A credit goes to the account of that key or to an empty slot ("credit to another key" is a rejection).
- Every account an operation reads is in the witness.
- Deposit and request records are exactly 100 and 179 B. The settlement leaf enforces the same sizes.
- The input has no trailing bytes.

**What it cannot check any more.** A key may hold a second account if the operator credits it to a new slot. That
only splits the owner's balance over two leaves: exits sign `bal ‖ nonce`, review 2b I-1. Forced requests therefore
name their account index (SPEC §4.5).

Python exceptions (KeyError, overflow) are rejections in the guest. BIP 340 is written out on k256 arithmetic, because k256's `schnorr::Signature` also rejects r = 0 and s = 0, which BIP 340 allows.

**Batch signature check.** Transfer and withdrawal signatures are checked together after their loops
(`verify_schnorr_batch`): with a_1 = 1 and 128-bit a_i from a hash of every (key, message, signature), one
multi-scalar multiplication checks (Σ a_i s_i)·G − Σ a_i·R_i − Σ a_i e_i·P_i = 0, with one term per key (Pippenger,
on RISC Zero's accelerated affine points in the guest and k256 natively). A batch with an invalid signature passes
with probability about 2^-127 for each input the prover tries. A failing batch is rejected and names the first
signature that fails alone, as before. Requests keep the single check, since each is honoured or rejected by
itself.

**lift_x hints.** The host runs the batch natively first (`bridge_core::hints`) and passes the y coordinate of every
point the batch check lifts (each signature's R, each key's P at first use) as a second input frame. The guest checks
y < p, y even and y² = x³ + 7 instead of taking a square root. x has exactly one such y, so a wrong hint can only make
the guest reject. With the level-by-level tree root (`AccountTree::root` hashes the touched part once) and in-place
point additions, a transfer cost 54k cycles in a batch of 1,024 instead of 296k
(`docs/notes/decisions-autonomous-run.md`, section 1).

**No copies.** Section 11 of the same note brings it to 32k.
- The MSM's additions alternate between two slots, and a bucket's first point stays an index, so no 68-byte point is
  copied.
- Digits are signed, and the G term carries the negated scalar.
- The tree and signature hashes call the SHA-256 compression function on word-aligned buffers.
- The touched leaves are a sorted vector.
- `cargo test -p bridge-core` checks the MSM against k256.

## What remains

1. **Q2 audit items found here**:
   - **Phantom leaves in the ledger.** `ledger.AccountTree.set` accepts an index ≥ 2^D. Such a leaf counts in `total()` but not in the root. Harmless in `ledger.py`, but a guest without the range check would let a prover hide balance. The guest checks the range.
   - **New script code to review:** the settle leaf's `pi` binding (`covenants.build_settle`) and `BridgeStatement`.
   - **Toolchain pinning.** The image ID no longer depends on paths, but other machines must use the same toolchains; a containerised build would pin them.
2. **Scaling: done on `scale` (Q12).** The guest takes Merkle-path witnesses and operator-chosen credit indices; see above.
