# A generic BTC peg with pluggable side systems

Branch `scale`. **The bridge is the trustless BTC peg; each side system plugs into it as a module.**
Side systems that keep data client-side, such as Shielded CSV and Intmax2, have no trustless peg of their
own. Numbers are estimates unless marked *measured*.

## Frame

- **What is shared and what each module brings.**

| Framework: shared, reviewed once | Module: one per side system |
|---|---|
| Deposit, request and payout covenants; the settle leaf (verifier, `pi = H(bridge_id ‖ H(T_rest))`, values, `wd_hash`, `da_hash`); freezes; lineage | Guest program (sets the image ID); the exit and split leaves of the frozen output F, reading the native state; the on-chain data format |

- **Fixed at genesis.** The settle leaves embed the image ID, so a bridge never changes its side system; a new
  system means a new instance. A live swap would need an upgrade leaf with an exit window, otherwise whoever
  swaps could take the pool. This is documented, not built.
- **One instance per system.** Losses stay isolated. Q13's shared verifier amortizes the fixed cost; a later
  shared settlement could move BTC between systems atomically.
- **A standard exit tree is optional.** It is a Merkle-sum tree of claimable balances beside the native
  state. It pays off for one reviewed exit leaf shared by several modules, or for modules whose state
  cannot be exited in Script, such as Shielded CSV and Intmax2. Its cheapest form is a keyless pool leaf.
- **Framework option `rescue`** (built, SPEC §7.4). After a freeze, anyone may post more proven transitions on
  the frozen pool, which pay signed withdrawals out of the side system's state. It costs the verifier once per
  batch and 175 WU per exit (*measured* with the stand-in), against 2,753 WU per Script exit.

## Module interface

`covenants.use_module(module)` switches the side system and rebuilds every leaf around the current verifier
(`use_verifier(vscript, image_id)`, with the module guest's image). The account rollup (`accounts.py`) is the default.
A module provides:

| Name | What the framework does with it |
|---|---|
| `REQ_LEN` | Length of a forced request record. The settle leaves, `with_head`, `freeze_request` and `refund` check it |
| `FSTATE_LEN`, `fstate(bid, root, D)` | The frozen output's state. The freezes build exactly `bid ‖ root ‖ module byte` (65 B); `rescue` reads the root at `[32:64]` and carries `[64:]` into F' |
| `f_spk`, `f_info`, `F_ROOT`, `set_framework_leaves(extra)` | F's scriptPubKey and leaves; the framework adds `rescue` and `rescue_shared` |
| `genesis_blob(tree)` | The genesis DA, published in the genesis transaction |
| `TREE_DMAX` | Upper bound of the config's module byte (`C_D`) |

Fixed by the framework, whatever the module:
- **Config** (177 B, `bid = H(config)`): genesis outpoint ‖ operator key ‖ T_op ‖ T_freeze ‖ K ‖ module byte ‖
  `DEP_ROOT` ‖ `REQ_ROOT` ‖ `CERT_ROOT`. **Head state**: `bid ‖ root(32) ‖ seq u32`; the root is opaque to Script.
- **Deposit record** (100 B): `bid ‖ recipient(32, the module's) ‖ refund_pk ‖ R u32`.
- **Request record**: `req[0:32] = bid`; `req[32:64]` is the refund key (`refund` after 2K); `req[76]` is
  `dest_len ≤ 34` and `req[77:77 + dest_len]` the destination that `freeze_request` returns the bond to. The rest is
  the module's. The program must honour or deterministically reject every request a settlement spends.
- **The guest's journal** is `pi = H(bid ‖ H(T_rest))` (SPEC §4.6); a rescue has `seq = ffffffff` and empty
  deposit and request hashes. Payouts must be standard and at least 330 sat.

## Side systems

| Module | On-chain WU per payment | What users carry | Exit after a freeze |
|---|---:|---|---|
| Account rollup (*measured*) | 2 × 49; 0 for repeat payments | Keys | Script exit, 2,753 WU, parallel |
| Compact rollup (*measured*) | 2 × 5.6, or 5.6 + 37 to a new account; 0 for repeats | Keys | Same as accounts |
| Notes (join-split, nullifiers) | 16–32 | Notes and paths, ≈ 0.5 kB each; sender delivers | Script `note_exit` (≈ 6 kWU, ≈ 60 per block), or `rescue` |
| Shielded CSV (*measured*, branch `shielded-csv`) | 48 per transaction (its nullifier), which pays up to 14 coins; + 6 per burn | Account state and keys, a 222,668 B receipt per coin received, the bridge's DA replayed from the chain | `rescue` or `rescue_shared` only |
| Intmax2 style | ≈ 4 per sender, plus 32 B per block | Balance proof; signs the root after its inclusion proof | `rescue` only |

- **For scale, the compact rollup comes first.** It needs nothing from users. Only the Intmax2 style is
  clearly smaller per payment.
- **Notes and Shielded CSV buy privacy, not bytes.**
- **Exits differ by module.** The bridge is generic, its exit guarantee is not: it is only as strong as the
  module's on-chain data.
- **The fixed cost matters for small batches.** At about 11 WU per payment the verifier (306,639 WU) is 77% of a
  400 kWU settlement, but 8% of a block-sized one; 400 kWU is policy, and a 3.68 MB-DA settlement passes consensus
  (*measured*). Q13–Q15 address the fixed cost.
- **Proving is the limit.** A transfer is 54k cycles (468k before the batch signature check, 296k before the
  level-by-level tree root and the lift_x hints), 2.1 s on an M4 Pro with Metal, so a block-sized settlement
  (≈ 329,000 transfers) every block needs about 1,140 of them (*measured* cycles, derived machines). Point
  additions of the batch check are now the largest part (≈ 33%), then copies (23%) and the tree (13%).

## Build order

1. **Module boundary** (done). The framework is `covlib.py`, `covenants.py`, `peg.py` and `transactions.py`. The
   account rollup is `accounts.py` plus `zkproof/core`. Every leaf script is byte-identical to before.
2. **Compact rollup** (done, `measurements/compact_rollup.json`).
   - Q12: the guest takes only the touched leaves; cycles no longer grow with the number of accounts.
   - Q5: diff-encoded data; 920 → 8,066 transfers per 400 kWU settlement, ≈ 329,000 per block-sized one.
3. **Q13**, the shared verifier (`measurements/shared_verifier.json`): 32 settlements share one V, so each pays
   15,971 WU of fixed cost instead of 310,067. The aggregation guest is built and V ran with a real receipt
   (`measurements/zkproof_shared_v.json`).
4. **`rescue`** (done, SPEC §7.4, `measurements/rescue.json`): 175 WU per exit after a freeze.
5. **A second module.** The Intmax2 style is designed, not built (`docs/notes/intmax-style-module.md`). Notes
   go on branch `privacy`.
   - Notes would follow Ekrem's `sha256-notes` branch: join-split 148k cycles, 26 s on the CPU (*measured*
     there).
   - 16-byte nullifiers.
   - Senders sign each settlement's output root after receiving their paths.

**Q15**, verifier size, is measured separately: `docs/notes/verifier-size-levers.md`.

**Sources.** Shielded CSV (ePrint 2025/068); Intmax2 (ePrint 2023/1082); L2Beat, Intmax; StarkEx
data-availability docs.
