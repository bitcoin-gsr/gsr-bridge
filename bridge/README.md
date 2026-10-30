# bridge/: the gsr-bridge/v1 implementation

Written here in Python, on Bitcoin Core's functional-test framework from the gsr-net tree
(`core/gsr/gsr-net/test/functional`, imported read-only). Every leaf is Tapleaf 0xc2 for gsr-net
(OP_TX = 0xbf). The scripts only run the binaries under `core/gsr/`; they never modify them. `gsrlib.py` finds
`core/` and the sibling checkouts in `projects/` from this repository's location; environment variables override
each (`GSRNET_DIR`, `GSR_TEST_BITCOIN`, `GSR_STARK_VERIFIER`, `RISC0_STOCK`, `GSR_TOOL`). Scratch data goes to
`bridge/build/` (ignored by git).

The side system is the ledger in `ledger.py`; its state-transition program is Rust (`zkproof/core`), which
`ledger.run_program` runs natively. `covenants.py` holds the Bitcoin scripts that enforce its
commitments, and `transactions.py` builds the transactions. The run scripts play the operator: they build
batches and call `ledger.run_program`.

| Library | What it does |
|---|---|
| `gsrlib.py` | OP_TX selectors, DATATWEAK/TAPTWEAK fragments, key helpers, node wrappers (`GSRNET`, private `Regtest` with standard policy), consensus measurement through gsr's `test_bitcoin` vector runner (`measure_txs`) |
| `script_builder.py` | Symbolic-stack script builder: names instead of PICK indices, IF bodies checked to keep the stack, macros |
| `covenants.py` | All covenant leaves (SPEC §4–§7) and spk/taptree helpers. `python3 covenants.py` prints leaf sizes |
| `ledger.py` | Side system, Python side: account sum-tree, L2 messages, payouts, DA replay, public input T. `run_program` runs the Rust program (`zkproof/core`, the code the guest proves) natively; `prove()` is the stand-in prover |
| `transactions.py` | Transaction builders and the `Bridge` object that tracks the head; frozen pool (exit, split) |

| Runs (`runs/`) | What it does |
|---|---|
| `test_offline.py` | 62 consensus cases (lifecycle, attacks, review regressions, positive controls) and 6 program checks → `measurements/offline_lifecycle.json` |
| `live_runs.py` | `regtest`: full lifecycle, fallback, censorship-forced freeze, attacks, reorg, mass exit. `gsrnet`: the operator-gone path on gsr-net |

| Measurements (`measure/`) | What it does |
|---|---|
| `measure_costs.py` | Settlement and exit weights vs parameters → `measurements/cost_model.json` |
| `amortize.py` | Derived batch capacity, per-transfer costs and minimum exitable balance → `measurements/amortization.json` |
| `measure_verifier_tx.py` | Ekrem's ported verifiers alone in a leaf, on their own proofs (`stwo` and `risc0` as ported; `stwo_c` after `gsr anchor` + `gsr compress`): consensus measurement, gsr-net `testmempoolaccept`, regtest mining → `measurements/measure_verifier_tx.json` |

| Folder | What it holds |
|---|---|
| `stark_verifier/` | Ekrem's STARK verifiers (ekrembal/gsr-stark-verifier @ e555d6c) converted to gsr-net Script (`port.py`, `convert.py`, `checks.py`); results in `measurements/stark_verifier.json`. `measure/measure_verifier_tx.py` compresses them with gsr-tooling |
| `zkproof/` | Q1: the program in Rust and as a RISC Zero guest (differential test native vs guest), the real verifier in the settle leaves, bound to `pi` (stock control root), and the regtest runs with real receipts: `regtest_one_batch.py` (one batch) and `regtest_all_runs.py` (`live_runs.py`'s regtest scenarios, one proof per settlement) (`zkproof/README.md`) |

`ledger.prove()` and the settle leaves `covenants.py` builds by default are a stand-in verifier: an oracle signature over
`pi`, checked inside the settlement (SPEC §5, D-14). Its keys are derived from public strings, so it trusts anyone with this
code. `runs/test_offline.py` and `runs/live_runs.py` use it. `covenants.use_verifier(vscript)` builds the leaves around the
real RISC Zero verifier instead, as the regtest runs in `zkproof/` do (`measurements/zkproof_regtest.json`,
`measurements/zkproof_live_*.json`). Only the gsr-net run still needs the stand-in, because a real settlement (≈ 310 kWU)
does not fit gsr-net's 3,200 WU blocks.
