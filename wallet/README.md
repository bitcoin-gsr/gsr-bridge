# wallet/: a local playground for the bridge

One page to play with gsr-bridge/v1 on a private regtest node, with three parties: Alice, Bob and the Operator.

```sh
python3 wallet/server.py            # then open http://localhost:8742 (--port to change)
```

It needs only the Python standard library and the gsr-net `bitcoind` (`core/gsr/gsr-net/build/bin`, used read-only). It
talks to the node over JSON-RPC, so it does not need `bitcoin-cli` or the capnp shim. In the desktop app, the
`wallet` entry in `.claude/launch.json` starts it.

Each start is a new chain. The server wipes `wallet/regtest-data/` and starts `bitcoind` on rpc 29143 / p2p 29144. It
mines 110 blocks, funds the Operator and creates the bridge (genesis, with the Operator's own 10,000 sat account). All
state is in memory. Stopping the server stops the node.

## What the page shows

| Pane | What you can do |
|---|---|
| Alice, Bob: on-chain | Create a wallet (a bitcoind wallet), fund it from the miner (+1,000,000 sats) and send to the other party |
| Alice, Bob: off-chain | Their account in the bridge's account tree: balance now and after the next settlement. **Deposit** moves L1 coins into a deposit covenant output, and the first deposit opens the account. **Pay** is an off-chain transfer. **Withdraw** pays out to a new address of the party's L1 wallet |
| Operator | **Real proof (RISC Zero)** picks the verifier (see below). The head (seq, value, root, confirmations of the head output) and the pending batch, with the root and value it would produce. **Settle batch on L1** runs `ledger.run_program` on the batch and broadcasts G_v → V → S (and the withdrawal-tree expansion, if there are withdrawals) |
| Blocks | **Mine block** in the header. Each block shows its transactions, weight and which of this app's transactions it confirmed |
| Transactions | Every transaction the app sent, with its weight (WU) and confirmations |

Settlements go to the mempool, and **Mine block** confirms them. Off-chain balances update as soon as the settlement
is accepted. The head shows "mempool" until it confirms.

## Verifier: stand-in or RISC Zero

The bridge config commits to its V leaves at genesis, so the verifier is fixed per bridge. Flipping the toggle creates
a new bridge on the same chain. L1 wallets stay, and off-chain balances start over.

- **Stand-in** (default): V checks an oracle signature over PI (`Bridge.verifier_tx`, `ledger.prove`). Settlement is
  instant.
- **RISC Zero**: the config commits to the real verify1/2/4 leaves of the current guest image
  (`regtest_one_batch.real_leaves`, `install_leaves`). Building them runs `gsr anchor` and `gsr compress` through
  `verifier_leaf`, which caches the result in `bridge/zkproof/build/`: under a second with the cache, several minutes of
  full CPU without it. **Settle** proves the batch with `bridge-host prove` in a
  background thread, CPU only. It takes about 24 s for deposits only, 52 s with one transfer, and 40 s more per extra
  signature (measured in this UI: 32 s for two deposits, 87 s for one transfer, including V's witness). The Operator
  card shows a timer. Alice and Bob keep transacting meanwhile, and their actions go into the
  next batch, which builds on the batch being proven. Then V is built from the receipt (`regtest_one_batch.real_v`,
  307,575 WU in our run). Two unconfirmed real V exceed the mempool cluster limit (101,000 vB), so a proven batch
  waits until the previous settlement's V has confirmed: mine a block when the card asks. If proving fails, the batch
  goes back in front of the queue and the error is shown. Inputs, receipts and prover logs are kept in
  `wallet/regtest-data/proofs/`.

## How it maps to the bridge code

`server.py` drives the same calls as `bridge/runs/live_runs.py` (`lifecycle`, `prove_and_verify`):

- the bridge is `transactions.Bridge(D=8, T_op=144, T_freeze=1008, K=144)`. The Operator's L1 coins are a
  `transactions.Wallet` that pays for genesis, G_v and the settlement sponsor input;
- a deposit is `ledger.make_dep` (R = 144) paid to `covenants.dep_spk` from the user's bitcoind wallet;
- L2 keys are `covenants.key("L2 alice")` etc. The page plays both users' wallets. Transfers and withdrawals are kept as
  intents and signed in program order (deposits, transfers, withdrawals) against the projected tree. Each one is
  checked by running the whole batch through `ledger.run_program` before it is accepted, so an overdraft or a dust
  balance is refused at once;
- settlement is `vspk_funding_tx` → `verifier_tx` (stand-in) or `regtest_one_batch.real_v` → `settle_tx(mode="op")`.
  The three are checked together with `testmempoolaccept`, then broadcast; then `Bridge.advance`. The prover input is
  `ledger.encode([(bid, tree, old_value, seq, batch)])`, as in `zkproof/regtest_all_runs.py`;
- the RISC Zero path imports `bridge/zkproof` (`regtest_one_batch`, `verifier_leaf`) on first use, and
  through `regtest_one_batch` also `live_runs`.

Not exposed: forced withdrawal requests, deposit refunds, `settle_any`, freezing and exits (see `bridge/runs/live_runs.py`).
