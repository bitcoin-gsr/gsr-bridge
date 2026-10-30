# Scalability: throughput, users and settlement cadence

Numbers from `measurements/scalability.json` (`python3 bridge/measure/scalability.py`).

- **Measured:** guest cycles in execute mode, depth 24 unless noted.
- **Measured elsewhere:** settlement and exit weights, and proving time on an Apple M4 Pro.
- **Derived:** everything else.
- The base-layer reference is a 1-input, 2-output P2TR key-path payment: 616 WU, the bridge's own deposit
  transaction.

## Answer

- **Throughput: about 1.4–2.8× the base layer for each unit of block space**, not orders of magnitude.
  - One bridge settles at most once per block. It does 920–1,840 transfers per block (1.5–3.1 TPS) and uses
    10% of a block.
  - The base layer does 10.8 TPS if it uses the whole block for payments.
  - The verifier takes 77% of a full settlement.
  - Beyond that, the gain comes only from netting: the data written on chain (DA) is one 48-byte record per
    account that changed during the settlement window, not one per transfer.
- **Users: the current guest limits a bridge to about 41,000 accounts per M4 Pro (Metal) at a daily
  settlement.** The guest rebuilds the whole account tree in every proof, at 54,300 cycles per account.
  - A guest that takes Merkle witnesses for the touched accounts only would remove this limit (not built).
  - The next limits after that are the tree size (2^24 = 16.7M accounts) and the cost of a mass exit:
    1M accounts need 688 full blocks.
- **Cadence: settle between every block and every 144 blocks.**
  - An empty settlement costs 77,455 vB.
  - A settlement beats base-layer fees per transfer only above about 550–600 transfers.
  - With a guest that takes witnesses, proving a full settlement of two-party transfers every block takes about
    22 M4 Pros (Metal).

## 1. Throughput

### On chain (one bridge)

| | Value | Source |
|---|---:|---|
| Empty settlement (verifier 306,605 WU) | 309,820 WU | measured |
| Room under the 400 kWU standard limit | 90,180 WU | derived |
| Per changed account (one DA record) | 49 WU | measured fit |
| Changed accounts per settlement | 1,840 | derived |
| Transfers per block, each changing 2 accounts / 1 account | 920 / 1,840 | derived |
| Transfers per second (one settlement per block, D-3) | 1.53 / 3.07 | derived |
| Withdrawals per block (from distinct accounts) | 406 | derived |
| Deposits per block (DMAX) | 32 (4,608 per day); 256 on `scale` (36,864 per day) | parameter |

- **What counts on chain.** DA is the set of changed leaves (`changed` in `core/src/lib.rs`). Signatures and
  transfers stay off chain, so one account changed by 50 transfers in one settlement still costs 49 WU.
- **What the transfer counts assume.**
  - The first count is payments between distinct users: each payment changes two accounts that nothing else
    changes in that window.
  - The second count is a payment where one side is already changed anyway, such as an exchange paying out
    from one account.
  - Repeat payments among active accounts cost nothing more on chain. Only proving limits them.

### Against the base layer

| | Base layer | Bridges |
|---|---:|---:|
| WU per payment | 616 | 435 (2 accounts changed) / 217 (1 account), in a full settlement |
| Whole block | 6,493 payments, 10.8 TPS | 10 full settlements: 15.3 / 30.7 TPS |
| Fee per payment at 10 sat/vB | 1,540 sat | 1,087 sat (full settlement, 2 accounts changed) |
| Break-even transfers per settlement | — | 598 (2 accounts) / 546 (1 account) |

- **Why the gain is small.** The marginal cost is 12.6× better: 49 WU per account against 616 WU per payment.
  But the 309,820 WU fixed cost leaves only 90 kWU of room per settlement, and a bridge settles at most once
  per block.
- **Levers** (estimated, none built):

| Lever | Effect |
|---|---|
| DA diff encoding (Q5) | For an existing account, the 48-byte record (idx 4, pk 32, bal 8, nonce 4) shrinks to about 12 B: index, balance, nonce delta. About 4× the accounts per settlement. |
| Two-transaction settlement (`two-transaction-settlement.md`) | Settlements chain within the 404 kWU cluster. About 386 kWU of room per bridge per block instead of 90 kWU: about 4× per bridge, about 2.4× per unit of block space (V with m = 4). |
| Smaller verifier | Stwo with the same tools: 259,421 WU, about +52% room, but there is no Stwo prover for this program. 26-byte digests: −25.6 kWU, about +28% room. |
| More bridges (shards) | Linear, up to 10 per block. Moving funds between bridges goes through L1. |

## 2. Proving

Proving time per 2^20-cycle segment, lift and join included, on an Apple M4 Pro:

- CPU: 87.4 s, measured (2-segment proof).
- Metal: 35.4 s, from the 2.47× measured on the metal branch.
- One segment holds about 922k user cycles.

| Guest cost | Cycles | Source |
|---|---:|---|
| Per account in the tree, every proof (D = 16 / 24 / 32) | 36k / 54k / 65k | measured |
| Per transfer between existing accounts (0.32M is the BIP 340 check) | 379k | measured |
| Per withdrawal | 321k | measured |
| Extra per new account, per account already in the tree (free-index scan) | 245 | measured (4.2M per new account at 16k accounts) |

### The current guest rebuilds the whole tree

The guest's input is every leaf, and `AccountTree::from_leaves` re-inserts each one. A proof therefore costs
54k cycles per account even for an empty batch:

| Accounts | Segments | CPU | Metal |
|---:|---:|---:|---:|
| 1,000 | 59 | 1.4 h | 0.6 h |
| 16,000 | 942 | 23 h | 9.3 h |
| 100,000 | 5,889 | 143 h | 58 h |
| 1,000,000 | 58,885 | 60 days | 24 days |

Accounts one M4 Pro can carry:

| Settlement interval | CPU | Metal |
|---|---:|---:|
| Every block | 116 | 287 |
| Every 144 blocks (`T_op`, K) | 16,787 | 41,448 |
| Every 1,008 blocks (`T_freeze`) | 117,515 | 290,137 |

- **Scaling with machines.** Segments prove in parallel, so the limit scales linearly with the number of
  machines.
- **This is a prototype shortcut, not a protocol limit.** A guest that takes the touched leaves with their
  Merkle paths costs O(changed accounts · D), independent of the number of accounts.
- **Creating an account.** Pick the free index outside the guest and check it is empty in the guest.

### A guest that takes witnesses (estimated)

- A transfer costs about 0.38M cycles: 14.6 machine-seconds on Metal (35.9 on CPU).
- A full settlement of 920 two-party transfers is about 349M cycles: 3.7 h on one M4 Pro (Metal).
  - Settling one every block needs about 22 M4 Pros (Metal).
- **Netting.** Repeat transfers among active accounts add no on-chain weight, so beyond 1,840 changed accounts
  per settlement, proving binds first: about 0.07 TPS per M4 Pro on Metal.
- **Cost driver.** The BIP 340 check is 84% of a transfer's cycles.

## 3. Users

- **Tree.** 2^D accounts: 16.7M at the default D = 24.
- **Mass exit.** An exit is 2,753 WU at D = 24 (+40 WU per level). Splits are 1,576 WU each and make subtrees
  independent.

| Accounts | Full blocks to exit all |
|---:|---:|
| 10,000 | 7 |
| 100,000 | 69 |
| 1,000,000 | 688 (about 4.8 days of every block) |
| 16,777,216 (full tree) | 11,547 |

- **No exit deadline.** The frozen pool does not expire, so a long mass exit costs time and fees, not funds.
- **Exit fee per account.** 689 / 6,890 / 34,450 sat at 1 / 10 / 50 sat/vB. Balances below that are not worth
  exiting at that fee rate.
- **Onboarding.**
  - Deposits are capped at 32 per settlement: 4,608 per day per bridge.
  - Faster: one bulk deposit, then L2 transfers to new accounts, up to 1,840 new accounts per block on chain.
    The current guest then pays its free-index scan for each one.

## 4. Cadence

- **Bounds.**
  - At most one settlement per block. Two unconfirmed settlements exceed the cluster limit.
  - At least every 144 blocks to keep the operator's exclusivity (`T_op`) and to answer forced requests (K).
  - Before each deposit's refund delay R.
  - At least every 1,008 blocks, or anyone can freeze (`T_freeze`).
- **Fees.** An empty settlement is 77,455 vB.

| Fee rate | Per settlement | Every block, per day | Every 6 blocks, per day | Daily |
|---:|---:|---:|---:|---:|
| 1 sat/vB | 77,455 | 11.2M | 1.9M | 77,455 |
| 10 sat/vB | 774,550 | 111.5M | 18.6M | 774,550 |
| 50 sat/vB | 3.87M | 557.7M | 92.9M | 3.87M |

(sat)

- **Fee per transfer at 10 sat/vB**, each transfer changing 2 accounts:

| Transfers per settlement | Fee per transfer | Against the base layer (1,540 sat) |
|---:|---:|---|
| 10 | 77,700 sat | 50× more |
| 100 | 7,990 sat | 5× more |
| 600 | 1,536 sat | equal |
| 920 (full) | 1,087 sat | 0.7× |

- **Policy.**
  - Settle when the batch is full (1,840 changed accounts) or a deadline approaches (K, R, `T_op`), whichever
    comes first.
  - Below about 600 transfers per settlement, users pay more per transfer than on the base layer. The bridge then
    buys trust-minimised custody with a Script-only exit, not cheaper payments.
