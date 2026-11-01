# gsrlib/: generic helpers for GSR scripts

Python helpers for writing, running and measuring Tapleaf 0xc2 scripts on gsr-net (BIP 440 varops, BIP 441,
OP_TX, OP_TWEAKADD, OP_CHECKSIGFROMSTACK, reusable macros). Nothing here knows the bridge: `bridge/` imports it,
and it could move to its own repository as it is.

| Module | What it does |
|---|---|
| `__init__.py` | Bitcoin Core's functional-test framework from the gsr-net tree (imported read-only); paths to `core/gsr/` and the sibling checkouts; byte helpers (`sha`, `num`, `u32`, `u64`); OP_TX selector encoding (`sel`, draft v0.2.0); DATATWEAK/TAPTWEAK script fragments and their Python twins (`datatweak`, `taproot_tweak`, `form_spk`); 0xc2 taptrees (`c2tree`, `leaf_witness`); key-path signing and transactions; node wrappers (`GSRNET`, private `Regtest` with standard policy, `fund`); consensus measurement through gsr's `test_bitcoin` vector runner (`measure_txs`); gsr-tooling's `gsr anchor` + `gsr compress` (`gsr_compress`) |
| `script_builder.py` | Symbolic-stack script builder: names instead of PICK indices, IF bodies checked to keep the stack, macros |
| `fragments.py` | Script pieces on the builder: common OP_TX selectors (`S_*`), the DATATWEAK/TAPTWEAK/P2TR macros, substrings, sizes, minimal numbers, input index and counts, and `own_key_check` (data committed in the input's internal key) |

**Finding things.** `ROOT` is the nearest ancestor that holds `core/gsr` (the repository sits in `projects/`, or
deeper as a submodule). Environment variables override each path: `GSR_BITCOIN_ROOT`, `GSRNET_DIR`,
`GSR_TEST_BITCOIN`, `GSR_STARK_VERIFIER`, `GSR_TOOL`. The repository root must be on `sys.path`;
`bridge/covenants.py` puts it there.
