# bridge/: the gsr-bridge/v1 implementation

Written here in Python, on Bitcoin Core's functional-test framework from the gsr-net tree
(`core/gsr/gsr-net/test/functional`, imported read-only). Every leaf is Tapleaf 0xc2 for gsr-net
(OP_TX = 0xbf). The scripts only run the binaries under `core/gsr/`; they never modify them. The generic GSR
helpers (script builder, OP_TX selectors, nodes, consensus measurement) are in [`../gsrlib/`](../gsrlib/README.md),
which finds `core/` and the sibling checkouts from this repository's location. Scratch data goes to `bridge/build/`
(ignored by git).

The bridge is `covenants.py` (the Bitcoin scripts) and `transactions.py` (the transactions and the side-system
interface, `docs/INTERFACE.md`); neither knows the side system. `covenants.use_side_system(REQ_LEN, vscript)`
sets one, and `covenants.Instance` builds one bridge's leaves around the side system's verifier `vscript`
(INTERFACE.md); the bridge knows no proof system.

| Module | What it does |
|---|---|
| `covenants.py` | All covenant leaves (SPEC §4–§6) and spk/taptree helpers. `python3 covenants.py [REQ_LEN]` prints leaf sizes |
| `transactions.py` | Transaction builders, the `Bridge` object that tracks the head and the shared `Prover` (V); the deposit record, `Transition` (T_rest, pi) and the stand-in prover |

| Tests (`tests/`) | What it does |
|---|---|
| `example_side_system.py` | An example side system: balances, deposits and forced withdrawals, no transfers (`REQ_LEN = 72`) |
| `test_offline.py` | The bridge on the example side system: 51 consensus cases (lifecycle, all six settle leaves, the shared verifier transaction V, attacks, review regressions, refunds) → `measurements/offline_bridge.json` |

The measurements of Ekrem's ported verifiers for VERIFIER_SIZE.md are in `../verifier_size/`, outside the bridge.

`transactions.prove()` and the settle leaves built without a verifier are a stand-in: an
oracle signature over `pi`, checked inside the settlement (SPEC §5, D-14). Its keys are derived from public strings,
so it trusts anyone with this code. `tests/test_offline.py` uses it. With a real `vscript` the leaves carry a real
verifier: gsr-rollup's RISC Zero verifier (`rollup/zkproof/verifier.py`), with which its `regtest_one_batch.py`
settles through all three settle leaves on real receipts.
