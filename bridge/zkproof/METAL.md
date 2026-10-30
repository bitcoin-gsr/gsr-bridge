# Proving on the Apple GPU (branch `metal`)

This branch lets `bridge-host` prove on the Apple GPU through Metal. `main` stays CPU-only and minimal. On an
Apple M4 Pro it is **2.4–2.5× faster end to end** (regtest-real batch: 89.2 s → 37.3 s). The receipts are the same
kind as on the CPU: the image ID (the same as `main`'s), the inner control root `a54dc85a…1f56` and V's leaf
don't change.

RISC Zero v3.0.6 has no Metal prover any more: upstream removed rv32im's Metal HAL (3699ed15, #2952) and disabled
the recursion one (b9bfc8ad, #3114). `risc0-metal.patch` adds it back on top of risc0-zkp's Metal HAL, which is
still there. No new Metal kernel was written.

## Setup

```sh
cd projects
xcodebuild -downloadComponent MetalToolchain        # once, 704.6 MB; only needed to build
rsync -a risc0-stock/ risc0-metal/                  # risc0-stock's tree, uncommitted changes included
patch -d risc0-metal -p1 < gsr-trustless-bridge/bridge/zkproof/risc0-metal.patch
cd gsr-trustless-bridge/bridge/zkproof
cargo build --release -p bridge-host && cargo build --release -p bridge-core --examples
target/release/bridge-host id                       # the same as main's build
```

The host (`risc0-zkvm`, `risc0-zkp`) and `risc0-build` come from `projects/risc0-metal`. Both must come from the same
tree: otherwise Cargo sees two `risc0-*` path packages with the same version. The guest still builds from
`projects/risc0-stock` (`methods/guest/vendor/*`, the remap root in `methods/build.rs`), which is why the image ID
is unchanged. Redo the `rsync` and `patch` whenever risc0-stock changes.

## Which prover runs

| Mac | Prover |
|---|---|
| Apple Silicon, built with the Metal Toolchain | Metal |
| Built without it (Command Line Tools only, or Xcode without the component) | CPU; the build prints a warning |
| Built with `RISC0_SKIP_METAL=1` | CPU |
| No GPU with tier-2 argument buffers (some VMs) | CPU |
| Intel, Linux | CPU (nothing changes) |

- **`RISC0_PROVER_HAL=cpu`** forces the CPU prover in a Metal build. `stats.json` records the prover as `"hal"`.
- **`RISC0_METAL_TIMING=1`** prints the steps that still run on the CPU.
- **Installing the toolchain after a CPU-only build** needs `cargo clean -p risc0-sys` once: Cargo can't see the
  toolchain appear.
- **A binary built with the toolchain** runs on Metal on any Apple Silicon Mac. The kernels are embedded, and the
  Metal framework ships with macOS.

## What the patch changes (8 files, against risc0-stock's tree)

- **`circuit/rv32im/src/prove/hal/metal.rs` (new).** Segments on `MetalHalPoseidon2`. NTT/LDE, Merkle commits and
  FRI run on the GPU. `witgen`, `accum` and `eval_check` call the unchanged CPU kernels on the Metal buffers' host
  pointers (shared storage, unified memory).
- **`circuit/recursion/src/prove/hal/metal.rs` (rewritten).** Same design. It covers `poseidon2` (lift/join),
  `sha-256` and `sha-256-padded`. `poseidon_254` (Groth16 only) stays on the CPU.
- **`zkp/src/hal/metal.rs`.**
  - Adds `MetalHashPaddedSha256`. The `sha-256-padded` suite has no Metal kernel, so its Merkle hashing runs on
    the CPU (rayon) over the shared buffers.
  - Adds `is_available()` (the kernels are in the build, and the GPU qualifies) and `selected()` (also honours
    `RISC0_PROVER_HAL`).
- **`prove/mod.rs`, `hal/mod.rs` of both circuits.** Pick Metal when `selected()`, the CPU HAL otherwise.
- **`build_kernel/src/lib.rs`.** Builds an empty Metal library, i.e. the CPU-only prover, when `xcrun metal`
  is missing, as `RISC0_SKIP_METAL` already does.

## Timings

Apple M4 Pro (14 cores, 48 GB), macOS 15.8.2, Xcode 26.0.1, on AC power, 2026-10-30, for the program with image
`1c456dc1…`. One run each on an idle machine: no other `bridge-host`, and at least 85 % idle before each run. `cpu` is the same binary with `RISC0_PROVER_HAL=cpu`. `main`'s
CPU-only binary was within 0.1–5 % of `cpu`.

| input | user / total cycles | segments | cpu | **metal** | speed-up | user CPU, cpu → metal |
|---|---|---|---|---|---|---|
| `31d68055…` B fake | 62,668 / 2^17 | 1 | 22.70 s | **9.62 s** | 2.36× | 280 → 96 s |
| `5e77b21c…` live-run batch | 407,344 / 2^19 | 1 | 49.84 s | **20.95 s** | 2.38× | 626 → 208 s |
| regtest-real | 679,377 / 2^20 | 1 | 89.20 s | **37.27 s** | 2.39× | 1130 → 399 s |
| `7ce5e25f…` B batch 1 | 680,829 / 2^20 | 1 | 88.72 s | **37.14 s** | 2.39× | 1129 → 399 s |
| `99cd9ed8…` M batch 1 (mass exit) | 1,601,561 / 2^21 | 2 | 180.84 s | **73.16 s** | 2.47× | 2310 → 769 s |

- **By stage.** Segments 2.4×, lift + join 3.6–3.8×, `identity_sha256_padded` 5.1 → 3.6 s.
- **Rechecked on this branch** (image `812d9580…`, on battery in Low Power Mode, so about 1.7× slower overall):
  `6e4b0eb5…` (62,682 cycles) 39.16 s CPU → 15.40 s Metal (2.54×), with the same claim digest.
- **Memory.** Peak footprint is about the same (regtest-real: 9.75 GB CPU, 9.97 GB Metal).
- **Where the Metal time goes.** 25.1 s of a 31.3 s 2^20 segment is rv32im `eval_check`, still on the CPU. The GPU
  part (NTT, Merkle, FRI) is roughly 10× faster than on the CPU.

## Correctness

- **Native verification.** Every proof ends with `bridge-host`'s native verification of the padded receipt.
- **Same receipts.** Per input, the Metal and CPU receipts have the same claim digest, journal, seal size (222,668 B),
  `sha-256-padded` control root and inner control root. Seals differ run to run in both modes (ZK randomness).
- **V's leaf (regtest-real, measure only).** Rechecked with this branch's build (image `812d9580…`, on battery):
  - The verify1 leaf generated from the Metal receipt is byte-equal to the predicted one (77,382 B).
  - V with the real certificate passes gsr-net's vector runner and gsr-meter: 307,543 WU, varops 1.853 B of 3.075 B.
  - V with another certificate fails `OP_VERIFY`.
  - The same held for image `1c456dc1…` (331,676 WU), for both Metal and CPU receipts.
  - To recheck end to end, run `regtest_one_batch.py` with a Metal build.
- **Not done.** No buffer-by-buffer CPU/Metal differential test (`DualHal`), and no RISC Zero test suite run on the
  Metal HAL. A wrong Metal result can only give a proof that fails verification, never a wrong proof that passes.

## Caveats

- **Not reviewed upstream.** The CPU kernels write into Metal buffers through raw pointers. That is sound only
  because every buffer uses shared storage and `MetalHal` waits for each dispatch.
- **One Metal prover per process at a time.** `MetalHal::new` takes a process-wide lock.
- **Hash counters.** gsr's hash counters miss GPU-hashed Merkle rows. Verification is unaffected.
- **Upkeep.** Every RISC Zero version bump needs the patch ported again.

## Next steps

1. **rv32im `eval_check` on Metal.** It is 80 % of a Metal segment. Zirgen emits it for CUDA
   (`rv32im-sys/kernels/cuda/eval_check_*.cu`). Estimated about 6× overall, not measured.
2. **A Metal kernel for `sha-256-padded` Merkle hashing.** It would save about 1–2 s of the 3.6 s identity step.
3. **Recursion `eval_check` on Metal**, about 1.5 s per lift, join or identity call.
