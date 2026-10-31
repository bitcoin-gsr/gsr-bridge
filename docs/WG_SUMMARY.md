# Working-group summary: trustless BTC bridge with GSR

> **Superseded in part (2026-10-31, D-34).** Exits are now proof-only: the freezes, the frozen pool and its Script
> exits were removed, and `settle_forced` lets anyone settle a request that is `K` blocks old. The bridge no longer
> reads the side system's state ([INTERFACE.md](INTERFACE.md)). What this file says about freezes, Script exits,
> splits and mass exits describes the design before that change (git a460d2c); the rest stands.

Two TODOs, two answers. Details: `REPORT.md`, `SPEC.md`, `VERIFIER_SIZE.md`.
Labels: measured (here, on gsr-net consensus/policy), estimated, cited.

## Bottom line

A trustless bridge is buildable with GSR primitives:
- BIP 440 varops, BIP 441 (Tapleaf 0xc2), OP_TX, OP_TWEAKADD, CSFS, reusable macros;
- STARK proofs, so no trusted setup.

**Yes, if** the verifier script and the side-system program are correct, and users can reach one archival node for witness data. The operator holds only bounded liveness power: it can delay a user by at most `K` blocks, after which anyone can freeze the bridge and every user exits with a Script-only proof. No key can move user funds.

Residuals outside the brief's allowed assumptions:
- secp256k1 DL (not post-quantum);
- miners not censoring for `K` blocks.

The side-system program was proven with RISC Zero and the receipt verified on regtest with no oracle key, then in a separate verifier transaction (307,575 WU, mined under standard policy). The verifier now runs inside the settlement: 309,820 WU for an empty batch, passing consensus on a real seal (REPORT §1; the regtest runs are to be redone).

Every leaf, deposit, withdrawal, fallback settlement, censorship-forced freeze and operator-gone exit ran either:
- on gsr-net, where it fit its 3.2 kWU blocks; or
- on a standard-policy regtest node from the same binary.

Three independent adversarial reviews were run:
- Round 1 found 3 freeze/griefing bugs and no theft.
- Round 2 found that a third party could capture a request bond (demonstrated).
- Round 2b, a review of the round-2 fixes, found that a sub-dust leaf could trap its last co-tenant in a frozen output under standard policy (demonstrated), plus witness-padding and hardening items.

All findings are fixed and tested.

## TODO 1: bridge and side-system design (aggregation, sequencing, UTXO races)

**State and lineage.**
- One head UTXO; its internal key commits to `bridge_id ‖ account root ‖ seq` (68 B).
- The script tree is fixed. Successors are built with `OP_TX CURRENT_TAPTREE_ROOT` and two OP_TWEAKADDs.
- Copies are rejected by parent/grandparent reflection back to the genesis outpoint. The grandparent is parsed forward with an AND mask, which proves empty scriptSigs.

**Aggregation: one settlement transaction per batch.**
- The settlement S runs the STARK verifier in its own leaf, on the proof of `pi = H(bridge_id ‖ H(T))`, where T binds old/new root, values, deposits, requests, withdrawals and the DA hash.
- No separate verifier transaction, certificate or prover key (D-3).

| | Measured |
|---|---|
| S, empty batch (RISC Zero, gsr-compressed) | 309,820 WU; consensus pass on a real seal |
| Per item in S | + 800 per deposit + 1,049 per request + 49 per new-account transfer + 173 per withdrawal |

Effects (derived):
- About 90 kWU remain under the 400 kWU limit: up to 32 deposits and 32 requests, about 1,840 transfers to new accounts or 400 withdrawals from distinct accounts.
- Two unconfirmed settlements of one bridge exceed the 404 kWU mempool cluster: one settlement per block per bridge, and at most 32 forced requests per block.
- A full settlement costs ≈ 217 WU of L1 footprint per transfer.
- The earlier two-transaction design chained settlements and shared one proof across up to 4 bridges (`docs/notes/two-transaction-settlement.md`).

**Sequencing.**
- The operator can settle any time (`settle_op`, CSFS over `pi`).
- Anyone can settle `T_op` blocks after the last settlement (`settle_any`, CSV on the head input).
- Forced inclusion is by **request UTXOs**: if a request with bond ≥ `REQ_MIN` is not consumed within `K` blocks, anyone freezes the head (`freeze_request`). Nobody settling for `T_freeze` blocks also freezes it.
- All timers are **relative** to the head UTXO. The head is spent only by settlements and freezes, so nobody can set or extend them. Round 1 found that an absolute height taken from nLockTime let anyone disable or trigger the timers.

**UTXO races.**
- Proofs bind roots, records and `seq`, never outpoints, so:
  - a settlement survives reorgs: rebuild and rebroadcast without re-proving (measured: S1 reconfirmed after `invalidateblock`);
  - conflicting batches from one state cannot both land (measured: stale and rebased competing proofs rejected).
- **Deposits and requests are separate, identity-bound UTXOs**, collected by the settlement and never folded into the head. User actions therefore never spend the head and never make in-flight proofs stale.
  - Deposits have a refund floor `R_FLOOR`.
  - Requests can be refunded after `2K`, so no bond is ever locked.
- Fees: a sponsor input at the last index pays them. Deposits and requests refuse that index, so neither can be hijacked as a fee input.
- Fallback settlements race on the head; the losers lose their proving work but pay no fees (D-8, Q8).

**Exit when everything else fails.**
- Frozen pool = Merkle-sum account tree.
- `exit` is signed by the owner and takes the fee from the balance, so a user with no L1 coin can exit. Its signature binds `bal ‖ nonce`, not the frozen outpoint, so anyone can rebuild it after other exits, and a watcher can submit one the owner pre-signed.
- The program keeps every balance at 0 or ≥ 330 sat, so no exit or split ever creates a dust output that would make it non-standard.
- `split` parallelises.

| Exit property | Measured / derived |
|---|---|
| Exit size at depth 24 | 2,753 WU (fee from the balance) |
| Minimum exitable balance at 500 sat/vB | 344,500 sat |
| Mass exit | 64 exits in one block (129,374 WU; stand-in run with the current code) |
| 1M accounts | ≈ 700 full blocks (estimated) |
| Forced-exit time bound | `K + 3δ` blocks (≈ 1 day at defaults) |

## TODO 2: shrink the verifier; do extension-field or pairing opcodes help?

| | Weight | Label |
|---|---:|---|
| Ekrem's RISC Zero verifier, ported, alone in a leaf | 390,426 WU | measured, standard |
| **The bridge's verifier with `gsr anchor` + `gsr compress`** (gsr-tooling; bound to `pi`), in the settlement | **306,605 WU (−21%)** | measured, consensus pass on a real seal |
| + 26-byte Merkle digests | ≈ 281k WU | estimated (needs a new recursion circuit) |
| Varops floor (varops / 10,000) | ≈ 186k WU | measured varops |
| Stwo with the same tools (fixture proof only, no prover for our program) | 259,421 WU | measured, comparison |
| Groth16, BN254 opcodes / generic field ops / plain GSR | 1,865 / 61,791 / 243,900 WU | cited; trusted setup, not PQ |

- **Why it shrinks.**
  - Weight binds, not varops: 60% of the budget is used after compression.
  - About 74% of the settlement's weight is proof bytes; the rest is script, and the ported script was 59% PICK/ROLL routing.
  - The routing repeats per query and per constraint. `gsr anchor` makes deep reads address the stack from the bottom so they repeat exactly; `gsr compress` moves the repeats into ~670 macros, at +300 varops per substituted instruction.
- **Extension-field opcodes: no material gain.**
  - Packed 0xc2 Script kernels already beat the generic draft opcode by 5–6× in varops:

    | Kernel | Bytes | Varops | Generic opcode (cited) |
    |---|---:|---:|---:|
    | BabyBear⁴ / KoalaBear⁴ | 69 | 70,164 | ~441k |
    | QM31 | 131 | 113,102 | ~589k |

  - A kernel behind a macro costs 2 committed bytes per call, so an opcode saves ≤ 7% of the RISC Zero verifier's weight (upper bound).
  - **Small fields need dedicated pricing.** Native cost-based pricing (≈ 3k varops per Fp⁴ multiply, estimated) would cut varops by ≤ 18%. That helps only after the proof shrinks to near the varops floor.
- **Pairing opcodes: decisive on size, excluded on trust.** A Groth16 wrap would be ~165× smaller, but it needs a trusted setup and is not post-quantum.

**Recommendation.**
- Keep STARKs.
- Compress verifiers with gsr-tooling (`gsr anchor` + `gsr compress`).
- Pursue the proof-side levers (truncated digests, queries vs grinding, a smaller final circuit).
- Stwo's verifier is 15% lighter with the same tools; it becomes an option once our program can be proven with Stwo.
- Treat field opcodes as a later varops optimisation, not a size fix.
