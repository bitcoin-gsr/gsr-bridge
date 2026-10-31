# bridge/: the gsr-bridge/v1 implementation

Written here in Python, on Bitcoin Core's functional-test framework from the gsr-net tree
(`core/gsr/gsr-net/test/functional`, imported read-only). Every leaf is Tapleaf 0xc2 for gsr-net
(OP_TX = 0xbf). The scripts only run the binaries under `core/gsr/`; they never modify them. `gsrlib.py` finds
`core/` and the sibling checkouts in `projects/` from this repository's location; environment variables override
each (`GSRNET_DIR`, `GSR_TEST_BITCOIN`, `GSR_STARK_VERIFIER`, `RISC0_STOCK`, `GSR_TOOL`). Scratch data goes to
`bridge/build/` (ignored by git).

The bridge is `covenants.py` (the Bitcoin scripts) and `transactions.py` (the transactions and the side-system
interface, `docs/INTERFACE.md`); neither knows the side system. `covenants.use_side_system(REQ_LEN, vscript)`
builds the leaves for one. The side system here is the account rollup in `ledger.py`; its state-transition program
is Rust (`zkproof/core`), which `ledger.run_program` runs natively. The run scripts play the operator: they build
batches and call `ledger.run_program`.

| Library | What it does |
|---|---|
| `gsrlib.py` | OP_TX selectors, DATATWEAK/TAPTWEAK fragments, key helpers, node wrappers (`GSRNET`, private `Regtest` with standard policy), consensus measurement through gsr's `test_bitcoin` vector runner (`measure_txs`) |
| `script_builder.py` | Symbolic-stack script builder: names instead of PICK indices, IF bodies checked to keep the stack, macros |
| `covenants.py` | All covenant leaves (SPEC §4–§6) and spk/taptree helpers. `python3 covenants.py [REQ_LEN]` prints leaf sizes |
| `transactions.py` | Transaction builders and the `Bridge` object that tracks the head; the deposit record, `Transition` (T_rest, pi) and the stand-in prover |
| `verifier.py` | The RISC Zero verifier for a guest image (`real_verifier`), bound to `pi` (SPEC §5): Ekrem's generator, then `gsr anchor` and `gsr compress` |
| `ledger.py` | The account rollup, Python side: account sum-tree, L2 messages, the request record, DA replay. `run_program` runs the Rust program (`zkproof/core`, the code the guest proves) natively |

| Runs (`runs/`) | What it does |
|---|---|
| `test_offline.py` | The bridge on the toy side system (`toy.py`): 23 consensus cases (lifecycle, all three settle leaves, attacks, review regressions, refunds) → `measurements/offline_bridge.json` |
| `test_rollup.py` | The account rollup through the bridge: 4 consensus cases and 6 program checks → `measurements/offline_rollup.json` |
| `live_runs.py` | `regtest`: lifecycle, fallback, the operator gone (everyone exits in one forced settlement), censorship (`settle_forced`), attacks, reorg |

| Measurements (`measure/`) | What it does |
|---|---|
| `measure_costs.py` | Settlement weights vs batch contents → `measurements/cost_model.json` |
| `amortize.py` | Derived batch capacity and per-transfer costs → `measurements/amortization.json` |
| `measure_verifier_tx.py` | Ekrem's ported verifiers alone in a leaf, on their own proofs (`stwo` and `risc0` as ported; `stwo_c` after `gsr anchor` + `gsr compress`): consensus measurement, gsr-net `testmempoolaccept`, regtest mining → `measurements/measure_verifier_tx.json` |

| Folder | What it holds |
|---|---|
| `stark_verifier/` | Ekrem's STARK verifiers (ekrembal/gsr-stark-verifier @ e555d6c) converted to gsr-net Script (`port.py`, `convert.py`, `checks.py`); results in `measurements/stark_verifier.json`. `measure/measure_verifier_tx.py` compresses them with gsr-tooling |
| `zkproof/` | Q1: the program in Rust and as a RISC Zero guest (differential test native vs guest), the real verifier in the settle leaves, bound to `pi` (stock control root), and the regtest run with a real receipt, `regtest_one_batch.py` (`zkproof/README.md`) |

`transactions.prove()` and the settle leaves `covenants.use_side_system` builds without a verifier are a stand-in: an oracle signature over
`pi`, checked inside the settlement (SPEC §5, D-14). Its keys are derived from public strings, so it trusts anyone with this
code. The suites in `runs/` use it. `covenants.use_side_system(REQ_LEN, vscript)` builds the leaves around the
real RISC Zero verifier instead, as `zkproof/regtest_one_batch.py` does (`measurements/zkproof_regtest.json`).
