# gsr-bridge

A trustless BTC bridge for any side system, built on the GSR soft-fork proposal:
- BIP 440 varops and BIP 441 (Tapleaf 0xc2);
- OP_TX, OP_TWEAKADD and OP_CHECKSIGFROMSTACK;
- reusable macros.

All bridged BTC sits in one covenant UTXO, the head. It moves only through a settlement that carries a proof of
the side system's transition, checked in Script by the side system's verifier (≈ 310 kWU with the RISC Zero
verifier gsr-rollup uses). The bridge checks the proof and the value arithmetic, nothing else: it never reads the
side system's state and knows no proof system, so any side system that brings a Script verifier for its program
can use it ([docs/INTERFACE.md](docs/INTERFACE.md)).

Exits are proof-only. A user who wants out posts a request UTXO. The operator settles it; if it does not, anyone
with a prover settles it once it is `K` blocks old (`settle_forced`), and anyone may settle at all after `T_op`
blocks without a settlement (`settle_any`). Deposits nobody collects, and requests nobody settles, go back to
their owners.

## Branch `scale`

`main` is the minimal bridge; `scale` adds what makes it cheaper per settlement. The difference is
`git diff main..scale`.

| Change | What it does |
|---|---|
| Shared verifier transaction V (SPEC §5.1, D-40) | One aggregation proof in V certifies up to 32 settlements of any bridges; each settlement spends a 330-sat certificate instead of carrying its own ≈ 307 kWU verifier. Adds `program_id` to the side-system interface and `CERT_ROOT` to the config |

## Layout

| Path | What it is |
|---|---|
| [docs/INTERFACE.md](docs/INTERFACE.md) | What a side system must provide and follow |
| [docs/SPEC.md](docs/SPEC.md) | Byte-level design of gsr-bridge/v1 |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Attack matrix (T-, D-, M-, L-, G- IDs) |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Design decisions and rejected alternatives; D-34 is proof-only exits |
| [docs/VERIFIER_SIZE.md](docs/VERIFIER_SIZE.md) | Verifier size and varops: measured, estimated, cited |
| [bridge/](bridge/README.md) | The implementation: covenant scripts, transactions, an example side system and the tests |
| [gsrlib/](gsrlib/README.md) | Generic GSR helpers the bridge is written with: script builder, OP_TX selectors and script pieces, nodes, consensus measurement. Knows nothing about the bridge |
| [verifier_size/](verifier_size/README.md) | Not part of the bridge: Ekrem's STARK verifiers (RISC Zero, Stwo) ported to gsr-net Script and measured alone in a leaf, for VERIFIER_SIZE.md |
| `measurements/` | JSON results cited in the docs |

**Side systems.** The account rollup, with its RISC Zero guest, live runs, real-proof run and a web wallet, is the
gsr-rollup repository, which uses this one as a submodule. The bridge's own tests run on `bridge/tests/example_side_system.py`.

**History.** Until 2026-10-31 this repository held the bridge and the rollup together, and a stopped bridge froze
so that users left with Script-only Merkle exits. That design, its research report, the adversarial reviews and
the notes are at tag `research-record` (git a460d2c).

## Where the code comes from

| Code | Origin |
|---|---|
| `bridge/*.py`, `gsrlib/` | Written here. Built on Bitcoin Core's functional-test framework (`test_framework`) from the gsr-net tree (`core/gsr/gsr-net/test/functional`), imported read-only. Consensus measurements run gsr's `test_bitcoin` vector runner. |
| `verifier_size/` | Converts the committed verifier spends of [ekrembal/gsr-stark-verifier](https://github.com/ekrembal/gsr-stark-verifier) @ e555d6c (Stwo and RISC Zero) from jmoik gsr-full @ d279905 to gsr-net. The proof data is copied byte for byte; the converter is written here. |

## Running

Requirements, all used read-only: the gsr and gsr-net builds under `core/gsr/`; for `verifier_size/`, also
gsr-stark-verifier and gsr-tooling.

```sh
python3 bridge/tests/test_offline.py       # the bridge on the example side system: 51 consensus cases, no node
python3 bridge/covenants.py 72             # leaf sizes for REQ_LEN = 72
```

The gsr/gsr-net `bitcoin-cli` and `test_bitcoin` builds link Homebrew's capnp 1.2.0, which Homebrew has replaced
with 1.5.0. Until they are rebuilt, run with 1.2.0-named symlinks to the 1.5.0 dylibs:

```sh
mkdir -p bridge/build/capnp-shim && for l in capnp capnp-rpc kj kj-async; do ln -sf /opt/homebrew/opt/capnp/lib/lib$l.1.5.0.dylib bridge/build/capnp-shim/lib$l.1.2.0.dylib; done
export DYLD_LIBRARY_PATH=$PWD/bridge/build/capnp-shim
```
