# GSR trustless bridge

Research into a trustless BTC bridge built on the GSR soft-fork proposal:
- BIP 440 varops and BIP 441 (Tapleaf 0xc2);
- OP_TX, OP_TWEAKADD and OP_CHECKSIGFROMSTACK;
- reusable macros.

A side system (an account ledger) settles on Bitcoin through covenant UTXOs. Every batch is proven with a STARK, and the proof is verified in Script. If the operator disappears or censors, users exit with Script-only Merkle proofs.

The answer and its evidence are in [docs/REPORT.md](docs/REPORT.md).

## Throughput (branch `scale`)

One bridge settles at most once per block, and its settlement may fill the 4 MWU block: 400 kWU per transaction is a
policy limit, and GSR's 0xc2 leaves take stack elements of up to 4 MB. The verifier takes 310 kWU and 10 kWU stay free
for the coinbase; the remaining 3.68 MWU carry the batch's on-chain data. A stand-in settlement of that size passes the
gsr consensus code (3.68 MB of data, 154M of a 36.8B varops budget; 3.99 MWU with the real verifier).

| Per block, one settlement | Data WU per transfer | Transfers | TPS | M4 Pros to prove it (Metal) |
|---|---:|---:|---:|---:|
| Transfers between existing accounts | 11.2 | ≈ 329,000 | ≈ 549 | ≈ 670 |
| Transfers to a new account | 43.1 | ≈ 85,400 | ≈ 142 | ≈ 210 |
| Before Q5 (48 B per changed account) | 98 | ≈ 37,600 | ≈ 63 | |
| Bitcoin L1 payments | 616 | 6,493 | 10.8 | |

- **Measured:**
  - On-chain data: 5.6 B per changed existing account and 37 B per new one, at 1 WU per byte.
  - Guest cycles per transfer in a batch of 1,024: 32k, independent of the number of accounts (Q12). Before, they were
    54k without the copy-free MSM, 296k without the level-by-level tree root and the lift_x hints, and 468k without
    the batch signature check. See
  `measurements/compact_rollup.json` and `measurements/guest_cycles.json`.
- **Derived:** transfers per block, TPS and machines. Proving is the bound: about 1.2 s per transfer on an M4 Pro with
  Metal, so one machine proves about 70,500 transfers a day.
- **Under the 400 kWU policy limit:** 8,066 transfers per block (13 TPS).
- **Exits scale with a prover.** After a freeze, anyone with a proof can settle a batch of signed withdrawals on the
  frozen pool (`rescue`, SPEC §7.4): 175 WU per exit, so 1M accounts leave in ≈ 48 blocks. Without a prover each
  Script exit is 2,753 WU, ≈ 1,450 per block, 690 blocks for 1M accounts (Q11). A lone leaver can rescue with a
  certificate of a shared verifier transaction (`rescue_shared`): ≈ 13 kWU instead of ≈ 308 kWU.

What `scale` changed against `main`, step by step, and how many provers each load needs:
`docs/notes/scalability-improvements.md`.

## Privacy (branch `privacy`)

A second module on the same peg: a shielded pool of notes (join-splits, indexed nullifier tree). The chain sees
16-byte nullifiers and note commitments only; the operator still sees openings (v1). A 2-in-2-out join-split is
96 WU and 126k guest cycles, so ≈ 41,000 per block with a shared verifier (*derived*); forced requests, freezes
and `rescue` work as for accounts. See `docs/notes/notes-module.md`.

## Layout

| Path | What it is |
|---|---|
| [docs/REPORT.md](docs/REPORT.md) | The answer: properties, what stays trusted, prototype runs, costs, scorecard |
| [docs/SPEC.md](docs/SPEC.md) | Byte-level design of gsr-bridge/v1 |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Design decisions, rejected alternatives, threats addressed |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Attack matrix (T-, D-, M-, L- IDs) |
| [docs/VERIFIER_SIZE.md](docs/VERIFIER_SIZE.md) | Verifier size and varops: measured, estimated, cited |
| [docs/OPEN_QUESTIONS.md](docs/OPEN_QUESTIONS.md) | Open questions, ranked |
| [docs/WG_SUMMARY.md](docs/WG_SUMMARY.md) | Two-page summary for the working group |
| [docs/BRIEF.md](docs/BRIEF.md) | The original research brief |
| `docs/reviews/` | Adversarial reviews (rounds 1, 2, 2b, fix verification); their regression cases are in `bridge/runs/test_offline.py` |
| `docs/notes/` | Research notes on Ekrem's verifiers, comparable systems and two design alternatives |
| [bridge/](bridge/README.md) | The implementation: covenant scripts, the ledger (side system), transactions, end-to-end runs |
| [bridge/zkproof/](bridge/zkproof/README.md) | The ledger transition proven with RISC Zero (Rust), and the settlement with the real verifier bound to the proof |
| [bridge/stark_verifier/](bridge/stark_verifier/README.md) | Ekrem's STARK verifiers (RISC Zero, Stwo) ported to gsr-net Script, for measurement |
| [wallet/](wallet/README.md) | A local web playground: Alice, Bob and the operator on a private regtest node, with the test stand-in or real RISC Zero proofs |
| `measurements/` | JSON results cited in the docs |

## Where the code comes from

| Code | Origin |
|---|---|
| `bridge/*.py` | Written here. Built on Bitcoin Core's functional-test framework (`test_framework`) from the gsr-net tree (`core/gsr/gsr-net/test/functional`), imported read-only. Consensus measurements run gsr's `test_bitcoin` vector runner. |
| `bridge/stark_verifier/` | Converts the committed verifier spends of [ekrembal/gsr-stark-verifier](https://github.com/ekrembal/gsr-stark-verifier) @ e555d6c (Stwo and RISC Zero) from jmoik gsr-full @ d279905 to gsr-net. The proof data is copied byte for byte; the converter is written here. |
| `bridge/zkproof/core`, `methods/guest` | Written here: the side-system program in Rust. The guest proves it; `bridge/ledger.py::run_program` runs it natively. |
| Verifier compression | gsr-tooling (`projects/gsr-tooling` @ 6bafd3b): `gsr anchor` + `gsr compress`, called by `bridge/gsrlib.py::gsr_compress`. |
| `bridge/zkproof` verifier | The verifier generator and covenant-mode claim builder come from gsr-stark-verifier's `risc0-succinct/tools` (`generate.py`), imported read-only from the local checkout (8ce0bde at the time of the runs). The `pi` binding (`BridgeStatement`, `covenants.build_settle`) is written here. |
| `bridge/zkproof` prover | RISC Zero v3.0.6 with gsr-stark-verifier's `risc0-succinct/risc0-v3.0.6.patch`, checked out at `projects/risc0-stock`. It uses RISC Zero's sha2, k256 and crypto-bigint forks. `Cargo.lock` started from gsr-stark-verifier's `privacy-rollup/prover`. |
| `bridge/zkproof` twin fixture | privacy-rollup's committed `full-joinsplit` receipt (in gsr-stark-verifier), used only to measure varops before our own receipt existed. |
| `docs/notes/` | Notes on external projects, each citing its sources, and on two design alternatives (`withdrawal-tree.md`, `two-transaction-settlement.md`). |

## Running

Requirements, all used read-only:
- the gsr and gsr-net builds under `core/gsr/`;
- gsr-stark-verifier, for `risc0-succinct/tools` and `gsr-meter`;
- `projects/risc0-stock`, for `bridge/zkproof`.

```sh
python3 bridge/runs/test_offline.py        # 89 consensus cases + 6 program checks, no node
python3 bridge/runs/live_runs.py regtest    # end-to-end on a private regtest node (test stand-in verifier)
```

The real-proof runs are in [bridge/zkproof/README.md](bridge/zkproof/README.md).

The gsr/gsr-net `bitcoin-cli` and `test_bitcoin` builds link Homebrew's capnp 1.2.0, which Homebrew has replaced with 1.5.0. Until they are rebuilt, run with:

```sh
export DYLD_LIBRARY_PATH=$PWD/bridge/zkproof/build/capnp-shim
```

## Renamed on 2026-10-30

The reviews in `docs/reviews/` were written before the rename and use the old names.

| Old | New |
|---|---|
| `prototype/` | `bridge/` |
| `prototype/guest/` | `bridge/zkproof/` |
| `prototype/verifier_port/` | `bridge/stark_verifier/` |
| `bridge.py` | `covenants.py` |
| `sidesys.py` | `ledger.py` |
| `txs.py` | `transactions.py` |
| `sbuild.py` | `script_builder.py` |
| `run_live.py` | `runs/live_runs.py` |
| `real_v.py` | `measure/measure_verifier_tx.py` |
| `kernels.py` | `field_kernels.py` (removed on 2026-10-30; in git at 068d104) |
| `verify_optx.py` | `check_optx_opcode.py` (removed on 2026-10-30; in git at 068d104) |
| `guest/v_leaf.py`, `regtest_real.py`, `live_real.py` | `zkproof/verifier_leaf.py`, `regtest_one_batch.py`, `regtest_all_runs.py` |
| `exit_owner` (the signature-free `exit` was removed, D-32) | `exit` |
| `Tree`, `Reject`, `HeadPos`, `Frozen`, `Net`, `B` | `AccountTree`, `BatchRejected`, `Head`, `FrozenPool`, `Network`, `ScriptBuilder` |
| `measurements/guest_*.json` | `measurements/zkproof_*.json` |
| `measurements/real_v.json`, `kernels.json`, `verifier_port.json` | `measure_verifier_tx.json`, `field_kernels.json`, `stark_verifier.json` |
| `bridge/test_offline.py`, `live_runs.py` | `bridge/runs/` |
| `bridge/measure_costs.py`, `amortize.py`, `measure_verifier_tx.py` | `bridge/measure/` |
| root `*.md`, `round1/`, `round2/`, `notes/` | `docs/`, `docs/reviews/round1/`, `docs/reviews/round2/`, `docs/notes/` |
