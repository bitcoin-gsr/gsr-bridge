# Withdrawal tree: an alternative to direct payouts

The bridge pays each withdrawal as its own output of the settlement S (D-33). The alternative is a CTV-like tree:
S commits all payouts in one output, and later transactions deliver them. It was implemented and measured; the
last commit with it is f88ed93. This note keeps the design and its costs in case it is needed.

## Design

- **One output in S.** S paid one output W worth `wd_total`. Its scriptPubKey was
  `form(N_wtree, k u8 ‖ h_out, W_ROOT)`, where `h_out` is the hash of the OP_TX COLLATE serialization of the k
  outputs W may be spent into. T carried `k ‖ h_out` (33 B) and `wd_total`.
- **The `expand` leaf** (the only leaf under `W_ROOT`) required:
  - a key check, W at input 0, and `n_in = 2` (W plus a fee sponsor);
  - `n_out = k + 1`, with outputs 0 .. k−1 hashing to `h_out`;
  - `OUT_TOTAL − change ≥ own value` (D-26; relaxed from `=` to `≥` by D-30, so anyone can top up an under-funded node).
- **The program built the tree** bottom-up, 8 outputs per node. An internal output paid the child node's W
  scriptPubKey, which the program derived with DATATWEAK and TAPTWEAK on k256.
- **The DA blob carried the layout** breadth-first, `k u8 ‖ (amount u64 ‖ spk_len u8 ‖ spk)*` per node, so anyone
  could rebuild every expansion transaction.
- **Anyone could expand any node.** A user only needed the nodes on their own path: 1 transaction for up to 8
  payouts, 2 for up to 64, 3 for up to 512.

## Costs

Measured weights (`measurements/cost_model.json` at f88ed93, and after D-33; both with the certificate input
that S had before D-3, so S is ≈ 1.2 kWU lighter now):

| Withdrawals | S with the tree | Expansions | Total | Direct payouts (D-33) |
|---:|---:|---:|---:|---:|
| 1 | 5,173 WU | 993 WU | 6,166 WU | 5,075 WU |
| 8 | 5,620 WU | 2,197 WU | 7,817 WU | 6,423 WU |
| 64 | 8,380 WU | 9 × 2,197 WU | 28,153 WU | 16,055 WU |

Each extra withdrawal costs about 49 WU in S plus about 314 WU of expansion, against 172 WU (P2TR) or 124 WU (P2WPKH)
paid directly. Both designs also pay 48 WU of DA for each changed account.

## When the tree pays off

- **Only in bursts.** It helps when the operator is honest and online, many users withdraw at once, and fees are
  high. In S a withdrawal from its own account takes about 97 WU with the tree (49 WU plus 48 WU of DA) and about
  221 WU paid directly. A settlement has ≈ 90 kWU of room next to the verifier, and a bridge settles once per block
  (D-3), so about 930 against about 400 withdrawals leave the bridge per block (estimated). The expansions wait for
  low fees.
- **More block space in total.** Over the whole withdrawal the tree costs about 411 WU against about 221 WU, before
  the settlement's fixed cost.
- **No help when the operator fails.** If the operator is gone or cheating, users leave through freeze and exit,
  which never used the tree.
- **Costs beyond weight:**
  - W holds exactly the payout amounts, so every expansion needs an outside fee input. A user without L1 coins has
    to wait for someone else to pay.
  - The design needs one more leaf, two review fixes (D-26, D-30), and key tweaks in the program. The tweaks
    accounted for 25.5 M guest cycles for 70 withdrawals, against 20.6 M without the tree.

A hybrid design would pay directly up to a cap and put the rest into a tree. It would keep both code paths, in the
program and in S.
