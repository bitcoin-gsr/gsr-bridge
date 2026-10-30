#!/usr/bin/env python3
"""Offline cost model inputs (all measured with gsr consensus code via the vector runner):

1. settlement S weight/varops vs number of deposits d and requests r (stand-in V)
2. DA bytes and S weight vs number of changed accounts
3. withdrawal-tree expansion weight vs fan-out k
4. exit weight vs account-tree depth D (8, 16, 24, 32) and split weight
Writes measurements/cost_model.json.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # bridge/

import covenants  # noqa: E402
import ledger  # noqa: E402
import transactions  # noqa: E402
from gsrlib import HERE, measure_txs, sha  # noqa: E402
from test_framework.key import sign_schnorr  # noqa: E402
from transactions import Utxo  # noqa: E402


def wallet(n):
    w = transactions.Wallet("cm " + n)
    for k in range(400):
        w.coins.append(Utxo(sha(f"{n}-{k}".encode()).hex(), 0, 5_000_000, bytes(w.spk)))
    return w


def l2(n):
    return covenants.key("cm L2 " + n)


def settle_case(D, d, r, n_transfers=0, n_wd=0):
    ws = {n: wallet(n) for n in ("creator", "users", "sponsor", "funder")}
    b = transactions.Bridge(D, 3, 6, 4)
    t0 = ledger.AccountTree(D)
    t0.set(0, l2("creator")[1], 10_000, 0)
    g, _ = b.genesis(ws["creator"], t0, height=100)
    deps, dus = [], []
    for j in range(d):
        tx, _, dep = b.deposit_tx(ws["users"], l2(f"u{j}")[1], 50_000, R=10)
        u = transactions.utxo_of(tx, 0)
        deps.append((u.outpoint36, u.value, dep))
        dus.append(u)
    # pre-fund accounts for transfers/withdrawals/requests directly in the genesis tree of a second bridge state
    reqs, rus = [], []
    batch = ledger.Batch(deposits=deps, beneficiary=l2("op")[1])
    t1, tr = ledger.run_program(b.bid, b.head.tree, b.head.utxo.value, 0, batch)
    gv, _ = b.vspk_funding_tx(ws["funder"], 50_000)
    V, _ = b.verifier_tx(gv, [b.bid + tr.th()], ws["funder"].spk)
    S, Ss, adv = b.settle_tx(tr, V, gv, 0, dus, [], ws["sponsor"], height=101, new_tree=t1)
    if r == 0 and n_transfers == 0 and n_wd == 0:
        return S, Ss, tr
    b.advance(S, *adv)
    # second settlement with r requests, transfers and withdrawals among the deposited accounts
    batch2 = ledger.Batch(beneficiary=l2("op")[1])
    tree = b.head.tree
    accts = [tree.by_pk[l2(f"u{j}")[1]] for j in range(d)]
    for j in range(r):
        i = accts[j % len(accts)]
        pk = tree.leaves[i][0]
        sk = l2(f"u{j % len(accts)}")[0]
        nonce = sum(1 for (_, _, rq) in reqs if rq[32:64] == pk)
        tx, _, req = b.request_tx(ws["users"], sk, pk, 1_000, nonce, bytes(ws["users"].spk), bond=1_000)
        u = transactions.utxo_of(tx, 0)
        reqs.append((u.outpoint36, u.value, req))
        rus.append(u)
    batch2.requests = reqs
    nonces = {}
    for j in range(n_transfers):
        a = accts[j % len(accts)]
        to = l2(f"new{j}")[1]
        n = nonces.get(a, tree.leaves[a][2] + sum(1 for (_, _, rq) in reqs if rq[32:64] == tree.leaves[a][0]))
        sk = l2(f"u{accts.index(a)}")[0]
        batch2.transfers.append((a, to, ledger.DUST, n, sign_schnorr(sk, ledger.transfer_msg(b.bid, a, to, ledger.DUST, n), aux=bytes(32))))
        nonces[a] = n + 1
    for j in range(n_wd):
        a = accts[j % len(accts)]
        n = nonces.get(a, tree.leaves[a][2] + sum(1 for (_, _, rq) in reqs if rq[32:64] == tree.leaves[a][0]))
        sk = l2(f"u{accts.index(a)}")[0]
        dest = bytes(ws["users"].spk)
        batch2.withdrawals.append((a, 1_000, dest, n, sign_schnorr(sk, ledger.withdraw_msg(b.bid, a, 1_000, dest, n), aux=bytes(32))))
        nonces[a] = n + 1
    t2, tr2 = ledger.run_program(b.bid, tree, b.head.utxo.value, b.head.seq, batch2)
    gv, _ = b.vspk_funding_tx(ws["funder"], 50_000)
    V, _ = b.verifier_tx(gv, [b.bid + tr2.th()], ws["funder"].spk)
    S, Ss, _ = b.settle_tx(tr2, V, gv, 0, [], rus, ws["sponsor"], height=110, new_tree=t2)
    return S, Ss, tr2


def exit_case(D, n_acc=4):
    ws = {n: wallet(n) for n in ("creator", "sponsor")}
    b = transactions.Bridge(D, 3, 6, 4)
    t0 = ledger.AccountTree(D)
    step = max(1, (2 ** D) // n_acc)
    for k in range(n_acc):
        t0.set(k * step, l2(f"x{k}")[1], 10_000 + k, 0)
    g, _ = b.genesis(ws["creator"], t0, height=100)
    FZ, FZs, _ = b.freeze_timeout_tx(ws["sponsor"], height=200)
    fz = transactions.FrozenPool(b.bid, t0.copy(), {(D, 0): transactions.utxo_of(FZ, 0)})
    E, Es, _ = transactions.exit_tx(fz, 0, ws["sponsor"])
    SP, SPs = transactions.split_tx(fz, D, 0, ws["sponsor"])
    EO, EOs, _ = transactions.exit_owner_tx(fz, 0, l2("x0")[0], bytes(ws["sponsor"].spk), 1_000)
    return [(FZ, FZs), (E, Es), (SP, SPs), (EO, EOs)]


def main():
    out = {"settle_vs_deposits": [], "settle_vs_requests": [], "settle_vs_transfers": [], "settle_vs_withdrawals": [],
           "exit_vs_depth": [], "w_expand_vs_k": []}
    items, keys = [], []
    for d in (0, 1, 2, 4, 8, 16, 32):
        S, Ss, tr = settle_case(8, max(d, 0), 0)
        items.append((S, Ss))
        keys.append(("settle_vs_deposits", {"d": d, "da_bytes": len(tr.da)}))
    for r in (1, 2, 4, 8, 16, 32):
        S, Ss, tr = settle_case(8, 4, r)
        items.append((S, Ss))
        keys.append(("settle_vs_requests", {"r": r, "da_bytes": len(tr.da)}))
    for n in (1, 10, 50, 100):
        S, Ss, tr = settle_case(10, 4, 0, n_transfers=n)
        items.append((S, Ss))
        keys.append(("settle_vs_transfers", {"transfers_to_new_accounts": n, "da_bytes": len(tr.da)}))
    for n in (1, 8, 9, 64):
        S, Ss, tr = settle_case(10, 4, 0, n_wd=n)
        items.append((S, Ss))
        keys.append(("settle_vs_withdrawals", {"withdrawals": n, "da_bytes": len(tr.da)}))
        # expansion of the root node
        ws = wallet("wx")
        node = tr.wtree
        X, Xs = transactions.w_expand_tx(transactions.utxo_of(S, 1), node, ws)
        items.append((X, Xs))
        keys.append(("w_expand_vs_k", {"withdrawals": n, "root_k": len(node.outs)}))
    for D in (8, 16, 20, 24, 32):
        for (tx, sp), kind in zip(exit_case(D), ("freeze_timeout", "exit", "split", "exit_owner")):
            items.append((tx, sp))
            keys.append(("exit_vs_depth", {"D": D, "kind": kind}))
    res = measure_txs(items)
    for (tx, sp), (k, meta), r in zip(items, keys, res):
        row = {**meta, "weight": tx.get_weight(), "vsize": tx.get_vsize(), "n_in": len(tx.vin), "n_out": len(tx.vout),
               "varops": r.get("varops"), "budget": r.get("budget"), "error": r.get("error")}
        out[k].append(row)
        print(k, row, flush=True)
    out["note"] = "Stand-in V; S weights exclude V. Measured with gsr test_bitcoin (consensus), offline."
    (HERE.parent / "measurements/cost_model.json").write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
