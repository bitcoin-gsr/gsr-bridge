# The GSR bridge, step by step

An explainer for the walkthrough video (`out/bridge-walkthrough.mp4`, made by `run_demo.py` and `render.py`). The
video is a real run on a private regtest node with the GSR soft fork (Tapleaf 0xc2, `OP_TX`) and a RISC Zero
proof. Every transaction in it was built, broadcast and mined, and every number below is measured in that run.

This is the design of branch `scale-monolith` (commit c66db2f), with freezes and a frozen pool. On main, exits
without the operator are forced settlements instead (gsr-bridge D-34), and the config holds only the deposit and
request roots (D-38).

## The parties

- **Alice** has an ordinary L1 wallet with 1,000,000 sats.
- **Bob** has nothing on L1: no wallet and no coin, only a key pair for the bridge (his L2 key).
- **The Operator** runs the bridge, proves batches and pays the fees of its settlements.
- **A watchtower** can be anyone. It only appears when the Operator is gone.
- Bridge parameters: tree depth D = 8 (up to 256 accounts), `T_op` = 144, `T_freeze` = 1,008 and K = 144 blocks.

## The head and its state

- **One output holds all the bridge's funds:** the head, a P2TR output.
- **The state** is `bridge_id ‖ root ‖ seq`, where `root` is the root of the account tree and `seq` counts
  settlements.
- **The state is not stored in the output.** It is tweaked into the taproot internal key,
  `N + H(N ‖ H(state))·G`. Nobody knows the discrete log of that key, so the head can only be spent through its
  script leaves, and every spend must reveal the state that matches the key.
- **Each settlement spends the head and creates the next one,** committing to the new root and `seq + 1`.

## The head's script leaves

- **`settle_op`:** the Operator settles a batch with a proof and a signature. With the RISC Zero verifier inside,
  the leaf is 79,165 B.
- **`settle_any`:** anyone with a proof settles once the head is `T_op` blocks old, if the Operator stalls
  (79,159 B).
- **`freeze_timeout`:** the dead man's switch. Anyone can freeze the head once it is `T_freeze` blocks old (271 B).
- **`freeze_request`:** anyone can freeze when a forced-withdrawal request with a bond of at least `REQ_MIN` has
  waited K blocks without being settled (777 B). The bond goes back to the request's own destination.
- **Shared-verifier variants** of the two settle leaves settle through a certificate from a separate verifier
  transaction instead of carrying the verifier themselves.

## Bridge ID and lineage

- **`bridge_id = H(config)`,** where config = genesis outpoint ‖ operator key ‖ `T_op` ‖ `T_freeze` ‖ K ‖ D ‖
  `DEP_ROOT` ‖ `REQ_ROOT` ‖ `CERT_ROOT`. In the run it is `f24fb7fc…ecaa19`.
- **The genesis outpoint makes the ID unique:** only one transaction can ever spend it.
- **Lineage stops covenant copies.** Every settlement checks its parent and grandparent transactions back to the
  genesis outpoint. Anyone can create an output that looks like a head, but it fails this check, so it cannot
  collect deposits or pose as this bridge.
- **Genesis publishes the first state.** The genesis transaction's OP_RETURN (37 B) holds the first account: the
  Operator's 10,000 sats. With it, the tree's whole history is on chain.

## Deposits: collect or refund

- **A deposit is its own covenant output.** It waits next to the head; it does not touch it.
- **The deposit record** (100 B) is `bridge_id ‖ recipient L2 key ‖ refund key ‖ R`, with R = 144 blocks here.
  It is tweaked into the deposit's internal key, as the state is for the head.
- **`collect`** (250 B) can only be spent in a settlement whose first input is this bridge's head.
- **`refund`** (76 B) gives the depositor the coins back with their signature after R blocks (CSV), if no
  settlement collects the deposit.
- **Off-chain, the deposit counts at once.** The Operator credits it in its next batch, so Alice can spend her
  200,000 sats right away. On L1 nothing changes until that batch is settled.

## Off-chain transfers and joining without an L1 coin

- **A transfer is a signed message, not a transaction.** Alice signs
  `H(tag ‖ bridge_id ‖ from index ‖ to key ‖ amount ‖ nonce)` with her L2 key (BIP 340 Schnorr) and hands it to
  the Operator.
- **The receiver needs only a key.** Bob's key has no leaf in the tree, so the transfer creates his account
  (leaf 2). He joins without ever owning an L1 coin.
- **A transfer can spend a deposit from the same batch.** The batch holds Alice's deposit first, then her
  50,000-sat transfer to Bob, and leads to the new root `4e18404b…324297`.
- **Until it is settled, a transfer is only a promise.** The head on L1 still commits to the old root.

## Proving and the public output

- **The ledger program** runs inside the RISC Zero zkVM (image `39e4ff42…e00df5`). It checks the deposit records,
  each signature and nonce and every balance, and computes the new root.
- **Its public output is one hash,** `pi = H(bridge_id ‖ th)`, where
  `th = H(old root ‖ new root ‖ old value ‖ new value ‖ seq ‖ deposits ‖ requests ‖ withdrawals ‖ withdrawal total ‖ H(DA) ‖ beneficiary)`.
- **The cost of this batch:** 305,948 user cycles in 1 segment, proved in 58 s on the CPU with 10 threads.
- **The proof travels in the witness** as 762 items, 227,724 B.

## Settlement

- **One L1 transaction** spends the head, the batch's deposits and an Operator coin for the fee.
- **The head input's witness** carries the proof items, the Operator's signature over `pi`, the DA blob (the
  changed accounts, 75 B), the deposit records, the beneficiary, the withdrawal total and hash, the new root, the
  lineage items, the config and the state.
- **The script recomputes `pi`** from the witness and from the transaction itself (`OP_TX`), then verifies the
  proof against it. A proof of any other batch fails.
- **The new head is pinned:** output 0 must commit to `bridge_id ‖ new root ‖ seq 1`, holding old value +
  deposits − withdrawals.
- **Each deposit input** spends through `collect` (483 B of witness), which only checks it is spent beside this
  bridge's head.
- **Measured:** 310,892 WU, a fee of 77,724 sats, and 1,876,396,500 of 3,105,620,000 varops (60%). Almost all of
  the weight is the proof and the verifier script.
- **Result:** head #1 holds 210,000 sats under the new root, so Bob's 50,000 sats are now committed on L1.

## Freeze: the dead man's switch

- **The Operator disappears,** and no more settlements come.
- **The head's age is its timer.** `freeze_timeout` sets the head input's nSequence to `T_freeze` = 1,008 blocks
  (CSV, BIP 68), about one week. Only settlements and freezes spend the head, so its age is the time since the
  last settlement.
- **Too early is refused.** A freeze at age 500 was rejected as non-BIP68-final.
- **After 1,008 blocks anyone can freeze.** The watchtower adds one small coin for the fee: 1,432 WU and 359 sats.
  Bob could post it himself with any coin.
- **The frozen pool:**
  - It is a P2TR output with the head's whole value (210,000 sats), its internal key tweaked by
    `H(bridge_id ‖ root ‖ depth)`.
  - It commits to the last settled root, so no balance can change any more.
  - Its leaves are `exit` (963 B), `split` (416 B), `rescue` and `rescue_shared`. `split` lets anyone divide the
    pool into its two subtrees. `rescue` lets anyone with a proof settle signed withdrawals from it.

## Rebuilding the tree from L1 data

- **To exit, Bob needs his leaf and its Merkle path,** and he gets both from the chain alone.
- **He replays the history:** the genesis OP_RETURN (37 B), then each settlement's DA blob (75 B, witness item 763
  of the head input).
- **The replayed root matches the pool:** it is `4e18404b…324297`, the root the frozen pool commits to.
- **Bob's leaf:** index 2, 50,000 sats, nonce 0, with a Merkle path of 8 siblings. Nothing came from the
  Operator.

## Unilateral exit

- **Bob signs an exit** with the same L2 key: `H(tag ‖ bridge_id ‖ fee ‖ balance ‖ nonce ‖ destination script)`.
  His destination is a taproot address of his own.
- **The transaction has one input,** the frozen pool. Bob adds no coin; the fee comes out of his balance.
- **The `exit` leaf checks:**
  - his leaf and Merkle path against the pool's root, and his signature;
  - with `OP_TX`, the outputs: output 0 is the pool with Bob's leaf zeroed (value − 50,000), and output 1 pays
    50,000 − 600 = 49,400 sats to his destination.
- **Measured:** 2,114 WU, a fee of 600 sats, and 5,531,832 of 20,640,000 varops. The witness is 520 B plus the
  963 B exit script.
- **Anyone else can leave the same way.** Alice and the Operator exit from what remains, in any order. The
  signature does not bind the pool's outpoint, so anyone can rebuild a pre-signed exit against the latest pool
  after others have exited.

## Who needs what

| Party | Needs | Paid in this run |
|---|---|---|
| Alice | One L1 coin for the deposit | 200 sats of fee |
| Bob | Only his L2 key: no L1 wallet, no coin, not even for fees | 600 sats, from his bridge balance, to exit |
| Operator | Fee coins for genesis and each settlement, and a prover | 77,928 sats |
| Watchtower (anyone) | One coin for the freeze | 359 sats |
