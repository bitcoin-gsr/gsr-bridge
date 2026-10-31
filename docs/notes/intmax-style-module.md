# An Intmax2-style module for the peg (design, not built)

Branch `scale`. A side system in the style of Intmax2 (ePrint 2023/1082) as a module of the generic peg
(`docs/notes/client-side.md`). The chain carries, per block, the root of the block's transaction tree and the IDs of
its senders; recipients, amounts and balances stay with the users, who keep a recursive balance proof each.
Numbers are estimates unless marked *measured*.

## What changes against the compact rollup

| | Compact rollup (built) | Intmax2 style |
|---|---|---|
| On chain per payment | 5.6 B per changed account, so 11.2 B per transfer (*measured*) | ≈ 3 B per sender (an ID gap), whatever the number of recipients, plus 32 B per block |
| Operator's proof per payment | 32k cycles: one signature in the batch check, two tree updates (*measured*) | ≈ 25k cycles: one signature in the batch check, no balance tree |
| Users | hold keys | hold their balance proof and every incoming payment's data; prove each update |
| State reconstructible from the chain | yes (DA replay) | no: only the senders and roots are public |
| Exit after a freeze | Script exit or `rescue` | `rescue` only, with the user's own balance proof |
| Forced withdrawal | a 179 B request | the withdrawal proof must reach the chain or the operator: a receipt is ≈ 220 kB |

## In the framework

- **Module state** (the root in T_rest): `H(blocks ‖ ids ‖ withdrawn ‖ deposits)`, with `blocks` a hash chain of
  `(tx_root, H(sender ids))`, `ids` a tree from account IDs to keys, `withdrawn` the nullifiers of withdrawals and
  `deposits` the deposit records. The pool value is T_rest's value, as now.
- **Settlement guest**, per batch:
  - registers new keys and gives each an ID (the key is posted once, 32 B);
  - checks each sender's signature over `(bridge_id, block number, tx_root)` in one batch check (the lift_x hints
    apply);
  - appends the block to `blocks`;
  - verifies each withdrawal by composition (`env::verify` on the user's balance-proof receipt, as the Q13
    aggregation guest does), records its nullifier and pays it out;
  - credits deposits into `deposits`, which users then claim in their balance proofs.
- **On-chain data** per block: `tx_root`, the sender ID gaps (varints) and new keys.
- **User guest (balance proof)**, recursive. State `(key, balance, last block processed, history commitment)`.
  Receiving needs the sender's balance proof at the sending block, the payment's path in `tx_root`, and the
  block in `blocks`. Sending moves the proof past every block that lists the sender.
- **The hard part is completeness of the sender's history.** A balance proof must account for every block that
  lists its sender, otherwise a sender could sign two blocks and show each recipient a proof that ignores the
  other. The guest must walk the sender's appearances in `blocks` (a per-ID index of blocks, or a scan of the
  sender lists between proof updates). This is where Intmax2's security argument lives, and it needs a written
  spec and a review before code.
- **Withdrawals and rescue.** A withdrawal is a balance-proof claim the settlement guest verifies; after a freeze,
  `rescue` (SPEC §7.4) runs the same guest on the frozen pool. Users who lost their data cannot leave, as in
  Shielded CSV.
- **Forced withdrawals.** A request cannot carry a 220 kB receipt. Either the request commits to the claim and the
  user posts the receipt in a witness under censorship (≈ 220 kWU, paid by the user), or users rely on the freeze
  and `rescue`.

## Throughput (estimated)

- A block-filling settlement with the verifier shared (Q13, ≈ 16 kWU) carries ≈ (4 MWU − 26 kWU) / 3 WU ≈ 1.3M
  senders per block; each sender may pay many recipients.
- Operator proving at ≈ 25k cycles per sender is ≈ 1 Metal-second per sender (the guest's measured 0.92M cycles per
  35.4 s segment), against the compact rollup's 1.2 s per transfer. The estimate predates the copy-free MSM, which
  would lower it too.
- Each recipient proves one balance-proof update per incoming payment: a recursion step plus a few Merkle paths,
  seconds to tens of seconds on a laptop with RISC Zero (not measured here), and a zero-knowledge receipt if the
  proof leaves the device.

## Decision

Not built on this run. On chain it saves ≈ 4× per payment against the compact rollup, which already fits ≈ 329,000
transfers in a block. Proving is the bound today, and this design moves part of it to users rather than removing
it. Its soundness rests on the balance-proof history argument, which should be specified and reviewed before any
code; a quick prototype would invite a broken one. It becomes attractive with multi-recipient payments, users who
prove on their own devices, and a forced-withdrawal path that does not need a 220 kB witness.
