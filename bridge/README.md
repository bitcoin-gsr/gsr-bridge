# bridge/: the gsr-bridge/v1 implementation

Written here in Python, on Bitcoin Core's functional-test framework from the gsr-net tree
(`core/gsr/gsr-net/test/functional`, imported read-only). Every leaf is Tapleaf 0xc2 for gsr-net
(OP_TX = 0xbf). The scripts only run the binaries under `core/gsr/`; they never modify them. `gsrlib.py` finds
`core/` and the sibling checkouts in `projects/` from this repository's location; environment variables override
each (`GSRNET_DIR`, `GSR_TEST_BITCOIN`, `GSR_STARK_VERIFIER`, `RISC0_STOCK`, `GSR_TOOL`). Scratch data goes to
`bridge/build/` (ignored by git).

The bridge is `covenants.py` (the Bitcoin scripts) and `transactions.py` (the transactions and the side-system
interface, `docs/INTERFACE.md`); neither knows the side system. `covenants.use_side_system(REQ_LEN, vscript)`
builds the leaves for one; `verifier.py` makes `vscript` from a guest's image ID.

| Library | What it does |
|---|---|
| `gsrlib.py` | OP_TX selectors, DATATWEAK/TAPTWEAK fragments, key helpers, node wrappers (`GSRNET`, private `Regtest` with standard policy), consensus measurement through gsr's `test_bitcoin` vector runner (`measure_txs`) |
| `script_builder.py` | Symbolic-stack script builder: names instead of PICK indices, IF bodies checked to keep the stack, macros |
| `covenants.py` | All covenant leaves (SPEC §4–§6) and spk/taptree helpers. `python3 covenants.py [REQ_LEN]` prints leaf sizes |
| `transactions.py` | Transaction builders and the `Bridge` object that tracks the head; the deposit record, `Transition` (T_rest, pi) and the stand-in prover |
| `verifier.py` | The RISC Zero verifier for a guest image (`real_verifier`), bound to `pi` (SPEC §5): Ekrem's generator, then `gsr anchor` and `gsr compress` |

| Tests (`tests/`) | What it does |
|---|---|
| `example_side_system.py` | An example side system: balances, deposits and forced withdrawals, no transfers (`REQ_LEN = 72`) |
| `test_offline.py` | The bridge on the example side system: 23 consensus cases (lifecycle, all three settle leaves, attacks, review regressions, refunds) → `measurements/offline_bridge.json` |

The measurements of Ekrem's ported verifiers for VERIFIER_SIZE.md are in `../verifier_size/`, outside the bridge.

`transactions.prove()` and the settle leaves `covenants.use_side_system` builds without a verifier are a stand-in: an
oracle signature over `pi`, checked inside the settlement (SPEC §5, D-14). Its keys are derived from public strings,
so it trusts anyone with this code. `tests/test_offline.py` uses it. With `vscript = verifier.real_verifier(image_id)`
the leaves carry the real RISC Zero verifier; gsr-rollup's `regtest_one_batch.py` settles that way with a real
receipt.
