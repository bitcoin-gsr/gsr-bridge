# Working-group summary: trustless BTC bridge with GSR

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

The side-system program was proven with RISC Zero and the receipt verified inside V on regtest, with no oracle key: V weighs 307,575 WU and was mined under standard policy (REPORT §1).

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

**Aggregation: verify once, settle cheaply.**
- A separate verifier transaction V runs the STARK verifier once and mints up to 4 certificate outputs.
- Each certificate covers one public input `pi = H(bridge_id ‖ H(T))`, where T binds old/new root, values, deposits, requests, withdrawals and the DA hash.
- The settlement S spends head + certificate and authenticates the certificate by reflecting V and V's parent.

| | Measured |
|---|---|
| V (RISC Zero, gsr-compressed, real receipt of our program) | 307,543 WU (m = 1), 308,598 WU (m = 4); mined on regtest |
| S | 4,455 WU + 800 per deposit + 926 per request + 49 per new-account transfer |

Effects:
- One proof serves several sequential settlements, or several bridges.
- Settlements stay small, so they chain and share no mempool cluster with the 77 kvB V.
- At m = 4 and 1,000 transfers per settlement, each transfer costs ≈ 33 vB of L1 footprint (derived).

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
- Fees: a sponsor input at the last index pays them. Deposits, requests and certificates refuse that index, so none can be hijacked as a fee input.
- Fallback races waste a V for the losers, an economic cost only (D-8, Q8).

**Exit when everything else fails.**
- Frozen pool = Merkle-sum account tree.
- `exit` pays `bal` to `5120 ‖ pk` without a signature, so watchers can exit for offline users.
- `exit_owner` takes the fee from the balance, so a user with no L1 coin can exit. Its signature binds `bal ‖ nonce`, not the frozen outpoint, so anyone can rebuild it after other exits.
- The program keeps every balance at 0 or ≥ 330 sat, so no exit or split ever creates a dust output that would make it non-standard.
- `split` parallelises.

| Exit property | Measured / derived |
|---|---|
| Exit size at depth 24 | 697 vB (`exit_owner`, fee from the balance) / 743 vB (sponsored `exit`) |
| Minimum exitable balance at 500 sat/vB | 348,500 sat |
| Mass exit | 65 exits in one block (145,512 WU) |
| 1M accounts | ≈ 700 full blocks (estimated) |
| Forced-exit time bound | `K + 3δ` blocks (≈ 1 day at defaults) |

## TODO 2: shrink the verifier; do extension-field or pairing opcodes help?

| | Weight | Label |
|---|---:|---|
| V with Ekrem's RISC Zero verifier, ported | 390,994 WU | measured, standard |
| **V with `gsr anchor` + `gsr compress`** (gsr-tooling; same proof) | **307,723 WU (−21%)**; the bridge's V, bound to PI: 307,543 WU | measured, consensus pass on a real seal; mined on regtest |
| + 26-byte Merkle digests | ≈ 282k WU | estimated (needs a new recursion circuit) |
| Varops floor (varops / 10,000) | ≈ 185k WU | measured varops |
| Stwo with the same tools (fixture proof only, no prover for our program) | 259,997 WU | measured, comparison |
| Groth16, BN254 opcodes / generic field ops / plain GSR | 1,865 / 61,791 / 243,900 WU | cited; trusted setup, not PQ |

- **Why it shrinks.**
  - Weight binds, not varops: 60% of the budget is used after compression.
  - About 74% of V's weight is proof bytes; the rest is script, and the ported script was 59% PICK/ROLL routing.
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
