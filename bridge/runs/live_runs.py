#!/usr/bin/env python3
"""Live end-to-end runs of gsr-bridge/v1 (stand-in verifier in the settlement, everything else real).

zkproof/regtest_all_runs.py runs the regtest scenario below with a real RISC Zero proof in every settlement
instead (measurements/zkproof_live_*.json); only the gsr-net run needs the stand-in, since a real settlement does
not fit gsr-net's 3,200 WU blocks.

  python3 live_runs.py regtest   full lifecycle + adversarial runs on a private regtest node
                                (gsr-net binary, 0xc2 active): mined, reorged, mass exit
  python3 live_runs.py gsrnet    the operator-gone path on the shared gsr-net signet, limited to
                                transactions that fit its 3,200 WU of block space

Every transaction is recorded with txid, weight, vsize, varops/budget (gsr consensus code via the
vector runner), the block it confirmed in, and the network. Output: measurements/live_<net>.json.
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # bridge/
import accounts  # noqa: E402
import covenants  # noqa: E402
import ledger  # noqa: E402
import peg  # noqa: E402
import transactions  # noqa: E402
from gsrlib import (BUILD, COIN, GSRNET, GSRNET_WALLET, HERE, Regtest, fund, measure_tx, p2tr_key_spk, sha)  # noqa: E402
from test_framework.key import sign_schnorr  # noqa: E402

SCRATCH = BUILD / "live"
LOG = []
RESCUE = True   # Bridge A's rescues use stand-in proofs; zkproof/regtest_all_runs.py turns them off


def l2(n):
    return covenants.key("L2 " + n)


OWNERS = ["creator", "alice", "bob", "carol", "mallory", "operator-beneficiary"] + [f"user{k}" for k in range(64)]
_SK = {}


def owner_exit(fz, idx, fee=600):
    """The owner's signed exit to their own BIP 86 address; the fee comes out of the balance (SPEC §7.3)."""
    if not _SK:
        _SK.update({l2(n)[1]: l2(n)[0] for n in OWNERS})
    pk, bal, _ = fz.tree.leaves[idx]
    return transactions.exit_tx(fz, idx, _SK[pk], bytes(p2tr_key_spk(pk)), min(fee, bal - ledger.DUST))


class Network:
    def __init__(self, node, wallet, mine):
        self.node, self.wallet, self.mine_fn = node, wallet, mine

    def height(self):
        return self.node.height()

    def mine(self, n=1):
        if self.mine_fn:
            self.mine_fn(n)
        else:
            h = self.height()
            self.node.wait_height(h + n)

    def fund_wallet(self, w, n, sats):
        for _ in range(n):
            txid, vout, val = fund(self.node, w.spk, sats, self.wallet)
            w.coins.append(transactions.Utxo(txid, vout, val, bytes(w.spk)))

    def send(self, label, tx, spent, expect_ok=True, mine=True, give_back=None, **extra):
        m = measure_tx(tx, spent)
        acc = self.node.accept(tx)[0]
        rec = {"label": label, "txid": tx.txid_hex, "weight": tx.get_weight(), "vsize": tx.get_vsize(),
               "varops": m.get("varops"), "varops_budget": m.get("budget"), "consensus_error": m.get("error"),
               "accepted": acc.get("allowed"), "reject": acc.get("reject-reason"), "network": self.node.name, **extra}
        if expect_ok:
            assert acc.get("allowed"), (label, acc, m)
            self.node.send(tx, maxburn=0)
            if mine:
                self.mine(1)
                rec["height"] = self.node.wait_conf(tx.txid_hex)
        else:
            assert not acc.get("allowed"), (label, "unexpectedly accepted")
            if give_back is not None:
                give_back.coins.append(transactions.input_utxo(tx, spent, len(tx.vin) - 1))
        LOG.append(rec)
        print(f"  {'+' if expect_ok else '-'} {label[:66]:66} {rec['weight']:7} WU  varops {rec['varops']}  "
              f"{'h=' + str(rec.get('height')) if expect_ok else 'rejected: ' + str(rec['reject'])[:60]}", flush=True)
        return rec


def build_people(net, n_extra=0):
    ws = {}
    for n in ("creator", "alice", "bob", "carol", "sponsor", "mallory", "watcher"):
        ws[n] = transactions.Wallet("L1 " + n)
    return ws


# ---------------------------------------------------------------------------
def lifecycle(net, D=8, prefix="A"):
    ws = build_people(net)
    for n, w in ws.items():
        net.fund_wallet(w, 6, 1_000_000)
    net.mine(1)
    A, Bk, C, OPB = l2("alice"), l2("bob"), l2("carol"), l2("operator-beneficiary")
    bridge = transactions.Bridge(D, T_op=3, T_freeze=6, K=4, operator_label=f"operator {prefix}")
    tree0 = ledger.AccountTree(D)
    tree0.set(0, l2("creator")[1], 10_000, 0)
    g, gs = bridge.genesis(ws["creator"], tree0, height=net.height())
    bridge.head.born = net.send(f"{prefix} genesis", g, gs)["height"]
    ws["creator"].coins.append(transactions.utxo_of(g, 2))

    # deposits (one well-formed for alice, one for bob, one malformed for another bridge id)
    d1, d1s, dep1 = bridge.deposit_tx(ws["alice"], A[1], 200_000, R=5)
    net.send(f"{prefix} deposit alice 200k", d1, d1s, mine=False)
    d2, d2s, dep2 = bridge.deposit_tx(ws["bob"], Bk[1], 150_000, R=5)
    net.send(f"{prefix} deposit bob 150k", d2, d2s, mine=False)
    d3, d3s, dep3 = bridge.deposit_tx(ws["carol"], C[1], 50_000, R=5, bid=sha(b"some other bridge"))
    bridge.d3_height = net.send(f"{prefix} malformed deposit (wrong bridge id)", d3, d3s)["height"]
    for w, t in ((ws["alice"], d1), (ws["bob"], d2), (ws["carol"], d3)):
        w.coins.append(transactions.utxo_of(t, 1))
    du1, du2, du3 = transactions.utxo_of(d1, 0), transactions.utxo_of(d2, 0), transactions.utxo_of(d3, 0)

    # batch 1
    batch = ledger.Batch(deposits=[(du1.outpoint36, du1.value, dep1), (du2.outpoint36, du2.value, dep2)], beneficiary=OPB[1])
    tmp = bridge.head.tree.copy()
    for op, amt, dep in batch.deposits:
        ledger.credit(tmp, dep[32:64], amt)
    ia, ib = tmp.by_pk[A[1]], tmp.by_pk[Bk[1]]
    batch.transfers.append((ia, C[1], 50_000, 0, sign_schnorr(A[0], ledger.transfer_msg(bridge.bid, ia, C[1], 50_000, 0), aux=bytes(32))))
    bob_dest = bytes(ws["bob"].spk)
    batch.withdrawals.append((ib, 30_000, bob_dest, 0, sign_schnorr(Bk[0], ledger.withdraw_msg(bridge.bid, ib, 30_000, bob_dest, 0), aux=bytes(32))))
    t1, tr1 = ledger.run_program(bridge.bid, bridge.head.tree, bridge.head.utxo.value, bridge.head.seq, batch)
    h = net.height()
    S1, S1s, adv1 = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=h, mode="op", new_tree=t1)
    head_before = bridge.head
    r = net.send(f"{prefix} S1 settlement (operator; 2 deposits, 1 transfer, 1 withdrawal paying bob 30k)", S1, S1s, da_bytes=len(tr1.da))
    bridge.advance(S1, *adv1)
    bridge.head.born = r["height"]
    ws["sponsor"].coins.append(transactions.utxo_of(S1, len(S1.vout) - 1))
    bridge.history.append(tr1.da)

    # malformed deposit can't be collected; refund after R
    rf, rfs = bridge.refund_tx(du3, dep3, ws["carol"], R=5)
    net.send(f"{prefix} refund of malformed deposit too early (CSV)", rf, rfs, expect_ok=False)
    return ws, bridge, (A, Bk, C, OPB), (head_before, tr1, t1, du1, du2), (rf, rfs)


def rescues(net, ws, bridge, fz, das):
    """Rescue on Bridge A's frozen pool (SPEC §7.4), mined:
      * `rescue` with its own verifier: bob leaves and tips the prover 2,000, who withdraws it;
      * one shared verifier V certifies two lone `rescue_shared` exits (carol, then the creator); G_v, V and both
        rescues confirm in one block, the second spending the first's F';
      * mallory's Script exit lands before a proven rescue of alice: rebuilt on the new F, the old proof fails; the
        re-proven rescue passes.
    The rescues' DA is read back from the node and replayed onto das (the DA up to the freeze)."""
    bid, D = bridge.bid, bridge.D
    sk_of = {l2(n)[1]: l2(n)[0] for n in OWNERS + ["rescuer"]}
    R = l2("rescuer")
    ws["prover"] = transactions.Wallet("L1 prover")
    net.fund_wallet(ws["prover"], 2, 1_000_000)
    net.fund_wallet(ws["sponsor"], 4, 1_000_000)
    net.mine(1)
    idx = {n: fz.tree.by_pk[l2(n)[1]] for n in ("alice", "bob", "carol", "creator", "mallory")}
    leaves = accounts.f_info(bid, fz.tree.root()[0], D).leaves

    def wd(t, i, amt, n, dest=None):
        pk = t.leaves[i][0]
        dest = dest or bytes(p2tr_key_spk(pk))
        return i, amt, dest, n, sign_schnorr(sk_of[pk], ledger.withdraw_msg(bid, i, amt, dest, n), aux=bytes(32))

    def leave(t, i):
        _, bal, n = t.leaves[i]
        return ledger.Batch(beneficiary=R[1], withdrawals=[wd(t, i, bal, n)])

    def prove(t, value, b):
        return ledger.run_program(bid, t, value, covenants.RESCUE_SEQ, b)

    def chain_da(tx):
        """A watcher's view: the DA item of a rescue's F input, from the confirmed transaction."""
        w = [bytes.fromhex(x) for x in net.node.cli("getrawtransaction", tx.txid_hex, "1")["vin"][0]["txinwitness"]]
        if w[-2] == bytes(leaves["rescue"].script):
            return w[-8]
        assert w[-2] == bytes(leaves["rescue_shared"].script)
        return w[0]

    # rescue with its own verifier (stand-in): bob tips the prover, both leave
    t, ib = fz.tree, idx["bob"]
    pk, bal, n = t.leaves[ib]
    b1 = ledger.Batch(beneficiary=R[1])
    b1.transfers.append((ib, R[1], 2_000, n, sign_schnorr(sk_of[pk], ledger.transfer_msg(bid, ib, R[1], 2_000, n), aux=bytes(32))))
    tmp = t.copy()
    ledger.credit(tmp, R[1], 2_000)
    b1.withdrawals += [wd(t, ib, bal - 2_000, n + 1), wd(tmp, tmp.by_pk[R[1]], 2_000, 0, bytes(ws["sponsor"].spk))]
    t1, tr1 = prove(t, fz.utxos[(D, 0)].value, b1)
    X1, X1s = transactions.rescue_tx(fz, tr1, ws["sponsor"])
    net.send("A rescue: bob leaves and tips the prover 2,000, who withdraws it; own verifier, F' keeps the rest", X1, X1s,
             da_bytes=len(tr1.da))
    transactions.apply_rescue(fz, X1, t1)

    # one V certifies two lone rescues; G_v, V and both rescue_shared spends land in one block
    t2, tr2 = prove(fz.tree, fz.utxos[(D, 0)].value, leave(fz.tree, idx["carol"]))
    t3, tr3 = prove(t2, tr2.new_value, leave(t2, idx["creator"]))
    pv = transactions.Prover("rescue prover A")
    claims = [(covenants.claim(peg.pi_of(bid, tr.th())), covenants.CERT_ROOT) for tr in (tr2, tr3)]
    gv, gvs = pv.funding_tx(ws["prover"], 50_000)
    net.send("A G_v funds the shared verifier output", gv, gvs, mine=False)
    V, Vs = pv.verifier_tx(gv, claims, ws["prover"].spk)
    net.send("A V certifies the next two rescues of the pool (stand-in verifier)", V, Vs, mine=False)
    X2, X2s = transactions.rescue_tx(fz, tr2, ws["sponsor"], cert=(V, gv, 0, pv.pk), config=bridge.config)
    net.send("A rescue_shared: carol leaves alone with V's first certificate", X2, X2s, mine=False, da_bytes=len(tr2.da))
    transactions.apply_rescue(fz, X2, t2)
    X3, X3s = transactions.rescue_tx(fz, tr3, ws["sponsor"], cert=(V, gv, 1, pv.pk), config=bridge.config)
    net.send("A rescue_shared: the creator leaves alone from F' with the second certificate", X3, X3s, da_bytes=len(tr3.da))
    transactions.apply_rescue(fz, X3, t3)
    heights = {net.node.wait_conf(x.txid_hex) for x in (gv, V, X2, X3)}
    assert len(heights) == 1, heights

    # a watcher rebuilds the pool's state from the chain: DA up to the freeze, then the rescues' DA
    rebuilt = ledger.replay_da(D, das + [chain_da(x) for x in (X1, X2, X3)])
    assert rebuilt.root() == t3.root(), "rescue DA replay mismatch"

    # a Script exit lands first: the pending rescue's proof is stale on the new F
    ia = idx["alice"]
    b4 = ledger.Batch(beneficiary=R[1], withdrawals=[wd(fz.tree, ia, 100_000, fz.tree.leaves[ia][2])])
    _, tr4 = prove(fz.tree, fz.utxos[(D, 0)].value, b4)
    E, Es, res = owner_exit(fz, idx["mallory"])
    net.send("A mallory's Script exit lands before a proven rescue of alice", E, Es)
    transactions.apply_exit(fz, E, res)
    X4e, X4es = transactions.rescue_tx(fz, tr4, ws["sponsor"])
    stale = net.send("A rescue rebuilt on the new F with the proof made before the exit (stale)", X4e, X4es,
                     expect_ok=False, give_back=ws["sponsor"])
    t4, tr4 = prove(fz.tree, fz.utxos[(D, 0)].value, b4)
    X4, X4s = transactions.rescue_tx(fz, tr4, ws["sponsor"])
    net.send("A rescue re-proven on the new F: alice withdraws 100,000 and keeps the rest", X4, X4s, da_bytes=len(tr4.da))
    transactions.apply_rescue(fz, X4, t4)
    return {"rescue_WU": X1.get_weight(), "V_WU": V.get_weight(), "rescue_shared_WU": [X2.get_weight(), X3.get_weight()],
            "v_and_rescue_shared_height": heights.pop(), "da_replay_from_chain_matches": True,
            "stale_rescue_reject": stale["reject"], "rescue_reproven_WU": X4.get_weight()}


def scenario_regtest():
    rt = Regtest(SCRATCH / "regtest", rpcport=28443, port=28444)
    rt.start()
    net = Network(rt, rt.wallet, rt.mine)
    out = {}
    try:
        print("== Bridge A: lifecycle, fallback settlement, operator disappears, freeze_timeout, rescue, exits")
        ws, bridge, keys, s1ctx, refund = lifecycle(net, D=8, prefix="A")
        A, Bk, C, OPB = keys
        # forced request by carol, processed by a third party via settle_any T_op blocks after S1 (CSV on the head)
        rq, rqs, req = bridge.request_tx(ws["carol"], C[0], C[1], 20_000, 0, bytes(ws["carol"].spk), bond=covenants.REQ_MIN)
        net.send(f"A forced withdrawal request (carol 20k, bond {covenants.REQ_MIN})", rq, rqs, mine=False)
        ru = transactions.utxo_of(rq, 0)
        batch2 = ledger.Batch(requests=[(ru.outpoint36, ru.value, req)], beneficiary=l2("mallory")[1])
        t2, tr2 = ledger.run_program(bridge.bid, bridge.head.tree, bridge.head.utxo.value, bridge.head.seq, batch2)
        S2e, S2es, _ = bridge.settle_tx(tr2, [], [ru], ws["mallory"], height=net.height(), mode="any", new_tree=t2)
        net.send(f"A settle_any {net.height() + 1 - bridge.head.born} blocks after S1 (< T_op = 3; BIP 68)", S2e, S2es,
                 expect_ok=False, give_back=ws["mallory"])
        rt.mine(max(0, bridge.head.born + bridge.T_op - 1 - net.height()))
        h = net.height()
        S2, S2s, adv2 = bridge.settle_tx(tr2, [], [ru], ws["mallory"], height=h, mode="any", new_tree=t2)
        r2 = net.send("A S2 fallback settlement by a third party, T_op blocks after S1 (forced request honoured, pays carol 20k)", S2, S2s,
                      da_bytes=len(tr2.da))
        bridge.advance(S2, *adv2)
        bridge.head.born = r2["height"]
        # refund of the malformed deposit after R
        rt.mine(max(0, bridge.d3_height + 5 - 1 - net.height()))
        net.send("A refund of malformed deposit after R=5", *refund)
        # operator disappears: nobody settles; freeze T_freeze blocks after the last settlement
        rt.mine(max(0, bridge.head.born + bridge.T_freeze - 2 - net.height()))
        FZe, FZes, _ = bridge.freeze_timeout_tx(ws["watcher"], height=net.height())
        net.send(f"A freeze_timeout {net.height() + 1 - bridge.head.born} blocks after S2 (< T_freeze = 6; BIP 68)", FZe,
                 FZes, expect_ok=False, give_back=ws["watcher"])
        rt.mine(1)
        h = net.height()
        FZ, FZs, fst = bridge.freeze_timeout_tx(ws["watcher"], height=h)
        net.send("A freeze_timeout by a watcher (operator gone)", FZ, FZs)
        # users rebuild the tree from DA only (no operator data)
        rebuilt = ledger.replay_da(bridge.D, [bridge.genesis_da, s1ctx[1].da, tr2.da])
        assert rebuilt.root() == bridge.head.tree.root(), "DA replay mismatch"
        out["A_da_replay_root_matches"] = True
        fz = transactions.FrozenPool(bridge.bid, rebuilt, {(bridge.D, 0): transactions.utxo_of(FZ, 0)})
        if RESCUE:
            out["A_rescue"] = rescues(net, ws, bridge, fz, [bridge.genesis_da, s1ctx[1].da, tr2.da])
        # exits: every owner left signs; the fee comes out of the balance, so nobody needs an L1 coin
        ia_final = fz.tree.by_pk[A[1]]
        for idx in sorted(i for i in fz.tree.leaves if fz.tree.leaves[i][1]):
            if idx == ia_final:
                E, Es, res = transactions.exit_tx(fz, idx, A[0], bytes(ws["alice"].spk), 1_000)
                net.send(f"A exit: alice exits {fz.tree.leaves[idx][1]} to her L1 wallet, fee from balance", E, Es)
            else:
                E, Es, res = owner_exit(fz, idx)
                net.send(f"A exit account {idx} (bal {fz.tree.leaves[idx][1]}) to its owner's address", E, Es)
            transactions.apply_exit(fz, E, res)
        out["A_exits_complete"] = not fz.utxos

        print("== Bridge B: operator censors a forced request -> freeze_request; covenant copy; competing settlement; reorg")
        ws, bridge, keys, s1ctx, refund = lifecycle(net, D=8, prefix="B")
        A, Bk, C, OPB = keys
        head_before, tr1, t1, du1, du2 = s1ctx
        # covenant copy: mallory creates a fake head with the same config and tries to collect a real deposit
        dd, dds, depd = bridge.deposit_tx(ws["carol"], C[1], 60_000, R=50)
        net.send("B deposit carol 60k", dd, dds)
        ws["carol"].coins.append(transactions.utxo_of(dd, 1))
        ddu = transactions.utxo_of(dd, 0)
        fake_tree = ledger.AccountTree(bridge.D)
        fake_tree.set(0, l2("mallory")[1], 100_000, 0)
        fake_state = covenants.head_state(bridge.bid, fake_tree.root()[0], 0)
        mcoin = ws["mallory"].take()
        fg = transactions.mk([(mcoin, 0xffffffff)], [(100_000, covenants.head_info(fake_state).scriptPubKey), (0, ws["mallory"].spk)])
        transactions.finalize(fg, [mcoin.txout()], ws["mallory"], 0, 1.0, lambda t: None)
        net.send("B covenant copy: fake head with the real config", fg, [mcoin.txout()])
        ws["mallory"].coins.append(transactions.utxo_of(fg, 1))
        fb = transactions.Bridge(bridge.D, 3, 6, 4)
        fb.config, fb.bid = bridge.config, bridge.bid
        fb.op_sk, fb.op_pk = bridge.op_sk, bridge.op_pk     # even with the operator key
        fb.head = transactions.Head(fake_state, transactions.utxo_of(fg, 0), fg, None, b"", fake_tree, 0, 0)
        ftree, ftr = ledger.run_program(fb.bid, fake_tree, 100_000, 0, ledger.Batch(deposits=[(ddu.outpoint36, ddu.value, depd)], beneficiary=OPB[1]))
        h = net.height()
        FS, FSs, _ = fb.settle_tx(ftr, [ddu], [], ws["mallory"], height=h, mode="op", new_tree=ftree)
        net.send("B covenant copy collects carol's deposit (lineage must reject)", FS, FSs, expect_ok=False, give_back=ws["mallory"])
        # competing settlement: a second, proven batch from the same old state, after S1 confirmed
        alt = ledger.Batch(deposits=[(du1.outpoint36, du1.value, tr1.dep_blob[0:100])], beneficiary=OPB[1])
        t1b, tr1b = ledger.run_program(bridge.bid, head_before.tree, head_before.utxo.value, head_before.seq, alt)
        cur = bridge.head
        bridge.head = head_before
        h = net.height()
        try:
            Sb, Sbs, _ = bridge.settle_tx(tr1b, [du1], [], ws["sponsor"], height=h, mode="op", new_tree=t1b)
        finally:
            bridge.head = cur
        net.send("B stale competing settlement on the spent head", Sb, Sbs, expect_ok=False, give_back=ws["sponsor"])
        # rebuilt on the current head: its proof binds the old root and seq, so it fails
        bridge_cur = bridge.head
        Sc, Scs, _ = bridge.settle_tx(tr1b, [], [], ws["sponsor"], height=h, mode="op", new_tree=t1b)
        net.send("B competing proof rebased onto the new head (old root/seq bound)", Sc, Scs, expect_ok=False, give_back=ws["sponsor"])

        # censorship: carol posts a forced request; operator ignores it; after K blocks carol freezes
        rq, rqs, req = bridge.request_tx(ws["carol"], C[0], C[1], 40_000, 0, bytes(ws["carol"].spk), bond=covenants.REQ_MIN)
        net.send("B forced request (carol 40k) ignored by the operator", rq, rqs)
        ru = transactions.utxo_of(rq, 0)
        # review H-1: a version-1 transaction would skip BIP 68; the leaf refuses it
        F1, F1s, _ = bridge.freeze_request_tx(ru, req, ws["mallory"], age=4, version=1)
        net.send("B freeze_request in a version-1 tx right away (H-1)", F1, F1s, expect_ok=False, give_back=ws["mallory"])
        # review M-2: a dust request cannot force a freeze
        rqd, rqds, reqd = bridge.request_tx(ws["mallory"], l2("mallory")[0], l2("mallory")[1], 1, 0,
                                            bytes(ws["mallory"].spk), bond=covenants.REQ_MIN - 1)
        net.send("B dust request by mallory (bond below REQ_MIN)", rqd, rqds)
        ws["mallory"].coins.append(transactions.utxo_of(rqd, 1))
        rt.mine(bridge.K)   # carol's request ages, so the attempt at age 3 fails on the K check, not on BIP 68
        F9, F9s, _ = bridge.freeze_request_tx(ru, req, ws["carol"], age=3)
        net.send("B freeze_request with age 3 < K", F9, F9s, expect_ok=False, give_back=ws["carol"])
        # copy tries to destroy the request
        FR, FRs, _ = fb.freeze_request_tx(ru, req, ws["mallory"], age=4)
        rt.mine(3)
        net.send("B covenant copy consumes carol's request (lineage must reject)", FR, FRs, expect_ok=False, give_back=ws["mallory"])
        Fd, Fds, _ = bridge.freeze_request_tx(transactions.utxo_of(rqd, 0), reqd, ws["mallory"], age=4)
        net.send("B freeze_request with the dust request after K (M-2)", Fd, Fds, expect_ok=False, give_back=ws["mallory"])
        # a third party (watcher) freezes with carol's request; the bond goes back to carol (round-2 review H-1)
        FQ, FQs, fst = bridge.freeze_request_tx(ru, req, ws["watcher"], age=4)
        assert FQ.vout[1].scriptPubKey == bytes(ws["carol"].spk) and FQ.vout[1].nValue == ru.value
        net.send("B freeze_request by a watcher after K=4 blocks; bond returned to the request's destination", FQ, FQs)
        # review M-1: a request left over after the freeze is refunded to the requester after 2K blocks
        hrd = net.node.wait_conf(rqd.txid_hex)
        RFe, RFes = bridge.req_refund_tx(transactions.utxo_of(rqd, 0), reqd, l2("mallory")[0], bytes(ws["mallory"].spk))
        if net.height() + 1 < hrd + 2 * bridge.K:
            net.send(f"B request refund {net.height() + 1 - hrd} blocks after posting (< 2K = 8; BIP 68)", RFe, RFes,
                     expect_ok=False)
        rt.mine(max(0, hrd + 2 * bridge.K - 1 - net.height()))
        net.send("B post-freeze request bond refunded to the requester after 2K (M-1)", RFe, RFes)
        fz = transactions.FrozenPool(bridge.bid, ledger.replay_da(bridge.D, [bridge.genesis_da, tr1.da]), {(bridge.D, 0): transactions.utxo_of(FQ, 0)})
        assert fz.tree.root() == bridge.head.tree.root()
        ic = fz.tree.by_pk[C[1]]
        E, Es, res = owner_exit(fz, ic)
        net.send("B carol exits her full balance from the frozen pool", E, Es)
        transactions.apply_exit(fz, E, res)

        print("== Bridge B2: reorg of a settlement")
        ws2, bridge2, keys2, s1ctx2, _ = lifecycle(net, D=8, prefix="R")
        s1 = [r for r in LOG if r["label"].startswith("R S1")][-1]
        blk = rt.cli("getblockhash", str(s1["height"]))
        rt.cli("invalidateblock", blk)
        in_mempool = s1["txid"] in rt.cli("getrawmempool")
        h_after = rt.height()
        rt.mine(2)
        conf = rt.wait_conf(s1["txid"])
        out["reorg"] = {"invalidated_block": blk, "s1_back_in_mempool": in_mempool, "height_after_invalidate": h_after,
                        "s1_reconfirmed_height": conf}
        print("  reorg:", out["reorg"])

        print("== Mass exit: 64 accounts, split into 4 subtrees, exits submitted as mempool chains")
        out["mass_exit"] = mass_exit(net, rt)
    finally:
        out["log"] = LOG
        (HERE.parent / "measurements/live_regtest.json").write_text(json.dumps(out, indent=1) + "\n")
        rt.stop()


def mass_exit(net, rt, n_acc=64, D=8):
    ws = build_people(net)
    for n in ("creator", "watcher"):
        net.fund_wallet(ws[n], 1, 20_000_000)
    rt.mine(1)
    # watcher fan-out: many sponsor coins
    big = ws["watcher"].take()
    fan = transactions.mk([(big, 0xffffffff)], [(50_000, ws["watcher"].spk)] * 150 + [(0, ws["watcher"].spk)])
    transactions.finalize(fan, [big.txout()], ws["watcher"], 0, 1.0, lambda t: None)
    net.send("M fan-out of sponsor coins", fan, [big.txout()])
    ws["watcher"].coins = [transactions.utxo_of(fan, i) for i in range(150)]
    tree0 = ledger.AccountTree(D)
    for k in range(n_acc):
        tree0.set(k * (2 ** D // n_acc), l2(f"user{k}")[1], 20_000 + 1000 * k, 0)
    bridge = transactions.Bridge(D, T_op=1, T_freeze=2, K=4, operator_label="operator M")
    g, gs = bridge.genesis(ws["creator"], tree0, height=net.height())
    net.send("M genesis with 64 funded accounts", g, gs)
    rt.mine(2)
    FZ, FZs, _ = bridge.freeze_timeout_tx(ws["watcher"], height=rt.height())
    net.send("M freeze_timeout", FZ, FZs)
    fz = transactions.FrozenPool(bridge.bid, tree0.copy(), {(D, 0): transactions.utxo_of(FZ, 0)})
    # split twice -> 4 subtrees (each split is its own tx; children independent)
    for lvl, i in ((D, 0),):
        SP, SPs = transactions.split_tx(fz, lvl, i, ws["watcher"])
        net.send(f"M split ({lvl},{i})", SP, SPs)
        transactions.apply_split(fz, lvl, i, SP)
    for i in (0, 1):
        SP, SPs = transactions.split_tx(fz, D - 1, i, ws["watcher"])
        net.send(f"M split ({D - 1},{i})", SP, SPs, mine=False)
        transactions.apply_split(fz, D - 1, i, SP)
    rt.mine(1)
    # submit every exit as unconfirmed chains (one chain per subtree) until the mempool refuses
    pending = sorted(fz.tree.leaves)
    blocks = []
    while pending:
        submitted, refused = [], 0
        for idx in list(pending):
            E, Es, res = owner_exit(fz, idx)
            acc = rt.accept(E)[0]
            if not acc.get("allowed"):
                refused += 1
                reason = acc.get("reject-reason") or acc.get("package-error")
                continue
            rt.send(E)
            m = measure_tx(E, Es)
            LOG.append({"label": f"M exit {idx}", "txid": E.txid_hex, "weight": E.get_weight(), "vsize": E.get_vsize(),
                        "varops": m.get("varops"), "varops_budget": m.get("budget"), "network": "regtest"})
            transactions.apply_exit(fz, E, res)
            pending.remove(idx)
            submitted.append(E.get_weight())
        mp = rt.cli("getmempoolinfo")
        rt.mine(1)
        blocks.append({"exits_in_block": len(submitted), "weight_sum": sum(submitted), "refused_this_round": refused,
                       "mempool_bytes": mp["bytes"]})
        print(f"  block: {len(submitted)} exits, {sum(submitted)} WU, refused {refused}", flush=True)
    ws_all = [r for r in LOG if r["label"].startswith("M exit")]
    return {"accounts": n_acc, "depth": D, "subtrees": 4, "blocks": blocks,
            "avg_exit_weight": sum(r["weight"] for r in ws_all) / len(ws_all)}


# ---------------------------------------------------------------------------
def scenario_gsrnet():
    """Operator-gone path on gsr-net (blocks carry at most 3,200 WU of transactions)."""
    node = GSRNET
    net = Network(node, GSRNET_WALLET, None)
    D = 8
    ws = build_people(net)
    for n in ("creator", "alice", "watcher"):
        net.fund_wallet(ws[n], 2, 300_000)
    node.wait_conf(ws["watcher"].coins[-1].txid)
    print("== gsr-net: genesis with 3 funded accounts; deposit + refund; S (stand-in verifier) checked; operator gone")
    tree0 = ledger.AccountTree(D)
    for k, n in enumerate(("alice", "bob", "carol")):
        tree0.set(k, l2(n)[1], 30_000 + 10_000 * k, 0)
    bridge = transactions.Bridge(D, T_op=3, T_freeze=6, K=4, operator_label="operator gsrnet")
    g, gs = bridge.genesis(ws["creator"], tree0, height=node.height())
    bridge.head.born = net.send("N genesis (3 funded accounts, 120k)", g, gs)["height"]
    d1, d1s, dep1 = bridge.deposit_tx(ws["alice"], l2("alice")[1], 20_000, R=3)
    net.send("N deposit alice 20k (operator will never collect it)", d1, d1s)
    du1 = transactions.utxo_of(d1, 0)
    # the operator would settle like this; S is checked by gsr-net policy but cannot be mined (7 kWU > 3.2 kWU)
    batch = ledger.Batch(deposits=[(du1.outpoint36, du1.value, dep1)], beneficiary=l2("alice")[1])
    t1, tr1 = ledger.run_program(bridge.bid, bridge.head.tree, bridge.head.utxo.value, bridge.head.seq, batch)
    S1, S1s, _ = bridge.settle_tx(tr1, [du1], [], ws["watcher"], height=node.height(), mode="op", new_tree=t1)
    rec = {"label": "N S1 settlement (testmempoolaccept only; exceeds gsr-net block space)", "txid": S1.txid_hex,
           "weight": S1.get_weight(), "vsize": S1.get_vsize(), "testmempoolaccept": node.accept(S1)[0],
           **measure_tx(S1, S1s), "network": "gsr-net"}
    LOG.append(rec)
    print("  S1 testmempoolaccept on gsr-net:", rec["testmempoolaccept"].get("allowed"), rec["weight"], "WU")
    ws["watcher"].coins.append(transactions.input_utxo(S1, S1s, len(S1.vin) - 1))
    # operator disappears. depositor refunds after R; watcher freezes after T_freeze; users exit
    node.wait_height(bridge.head.born + bridge.T_freeze - 1)   # CSV: freeze allowed T_freeze blocks after genesis
    rf, rfs = bridge.refund_tx(du1, dep1, ws["alice"], R=3)
    net.send("N alice refunds her uncollected deposit after R", rf, rfs)
    FZ, FZs, _ = bridge.freeze_timeout_tx(ws["watcher"], height=node.height())
    net.send("N freeze_timeout by a watcher", FZ, FZs)
    fz = transactions.FrozenPool(bridge.bid, tree0.copy(), {(D, 0): transactions.utxo_of(FZ, 0)})
    for idx in sorted(fz.tree.leaves):
        E, Es, res = owner_exit(fz, idx)
        net.send(f"N exit account {idx} (bal {fz.tree.leaves[idx][1]})", E, Es)
        transactions.apply_exit(fz, E, res)
    out = {"log": LOG, "exits_complete": not fz.utxos}
    (HERE.parent / "measurements/live_gsrnet.json").write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    {"regtest": scenario_regtest, "gsrnet": scenario_gsrnet}[sys.argv[1]]()
