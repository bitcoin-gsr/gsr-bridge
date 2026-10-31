#!/usr/bin/env python3
"""Offline end-to-end check of gsr-bridge/v1 with gsr-net's consensus code.

Builds every transaction of a full lifecycle in memory (no node), then validates
each spend with the vector runner (GetTransactionVaropsBudget + VerifyScript, the
same code consensus runs) and prints weight / varops. Also runs negative cases.
"""
import dataclasses
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # bridge/
import accounts  # noqa: E402
import covenants  # noqa: E402
import ledger  # noqa: E402
import peg  # noqa: E402
import transactions  # noqa: E402
from gsrlib import sha, measure_txs, num, HERE, CTxOut  # noqa: E402
from transactions import Utxo  # noqa: E402

D = 8
results = []
cases = []   # (label, tx, spent, expect)


def add(label, tx, spent, expect="pass"):
    cases.append((label, tx, spent, expect))


def fake_coin(w, value, tag):
    w.coins.append(Utxo(sha(tag.encode()).hex(), 0, value, bytes(w.spk)))


def wallets():
    ws = {}
    for n in ("creator", "alice", "bob", "carol", "sponsor", "funder", "mallory"):
        ws[n] = transactions.Wallet("L1 " + n)
        for k in range(30):
            fake_coin(ws[n], 2_000_000, f"{n}-{k}")
    return ws


def l2key(n):
    return covenants.key("L2 " + n)


def review2c(prog):
    """Review 2c regressions: idx bits above the depth (I-3) and the version pin (I-2) at subtree depths 0, 3
    and 8; the residual of I-1; a 1-sat credit in an earlier batch before a full-balance forced request."""
    from test_framework.key import sign_schnorr
    bid = sha(b"review2c-bid-b")
    keys = {i: covenants.key(f"2c L2 {i}") for i in (0, 5, 7, 8, 200, 255)}
    tree = ledger.AccountTree(D)
    for i, b in {0: 1000, 5: 4000, 7: 2500, 8: 7000, 200: 330, 255: 9000}.items():
        tree.set(i, keys[i][1], b, 3 + i)

    def frozen_at(lvl, i):
        h, s = tree.subtree(lvl, i)
        u = Utxo(sha(b"2c-f-%d-%d" % (lvl, i)).hex(), 0, s, bytes(covenants.f_spk(bid, h, lvl)))
        return transactions.FrozenPool(bid, tree.copy(), {(lvl, i): u})

    dest = b"\x00\x14" + b"\x33" * 20

    def exit_idx(lvl, i, idx, wit_idx=None):
        E, Es, _ = transactions.exit_tx(frozen_at(lvl, i), idx, keys[idx][0], dest, 0)
        if wit_idx is not None:
            E.wit.vtxinwit[0].scriptWitness.stack[-4] = num(wit_idx)
        return E, Es

    for label, args, expect in (("d=8 idx=255", (D, 0, 255), "pass"), ("d=8 idx=0", (D, 0, 0), "pass"),
                                ("d=8 idx=7+2^8", (D, 0, 7, 7 + (1 << D)), "VERIFY"),
                                ("d=8 idx=7+2^30", (D, 0, 7, 7 + (1 << 30)), "VERIFY"),
                                ("d=3 local=7", (3, 0, 7), "pass"), ("d=3 local=15", (3, 0, 7, 15), "VERIFY"),
                                ("d=3 (i=1) idx=8 local=0", (3, 1, 8), "pass"),
                                ("d=0 local=0", (0, 200, 200), "pass"), ("d=0 local=1", (0, 200, 200, 1), "VERIFY")):
        add(f"{'' if expect == 'pass' else 'NEG '}2c exit {label}", *exit_idx(*args), expect)
    for lvl, i, idx in ((0, 255, 255), (3, 0, 5), (D, 0, 8)):
        for v in (1, 3):
            E, Es = exit_idx(lvl, i, idx)
            E.version = v
            add(f"NEG 2c exit d={lvl} version {v}", E, Es, "NUMEQUALVERIFY")
    p2tr = b"\x51\x20" + b"\x44" * 32
    add("2c exit fee=bal-330 (largest fee leaving a standard output)",
        *transactions.exit_tx(frozen_at(D, 0), 5, keys[5][0], p2tr, 4000 - ledger.DUST)[:2])
    E, Es, _ = transactions.exit_tx(frozen_at(D, 0), 5, keys[5][0], p2tr, 300)
    E.nLockTime, E.vin[0].nSequence = 123, 7
    add("2c exit with locktime/nSequence changed (unsigned, informational)", E, Es)

    # residual of I-1: identical (pk, bal, nonce) leaves at two indices share one exit signature
    bid_c = sha(b"review2c-bid-c")
    A = covenants.key("2c alice")
    tc = ledger.AccountTree(D)
    tc.set(0, A[1], 5000, 2)
    tc.set(5, A[1], 5000, 2)
    h, s = tc.root()
    fz = transactions.FrozenPool(bid_c, tc, {(D, 0): Utxo(sha(b"2c-c").hex(), 0, s, bytes(covenants.f_spk(bid_c, h, D)))})
    dest_c = b"\x00\x14" + b"\x55" * 20
    E0, E0s, _ = transactions.exit_tx(fz, 0, A[0], dest_c, 400)
    E5, E5s, _ = transactions.exit_tx(fz, 5, A[0], dest_c, 400)
    E5.wit.vtxinwit[0].scriptWitness.stack[0] = E0.wit.vtxinwit[0].scriptWitness.stack[0]
    add("2c exit at index 0", E0, E0s)
    add("2c residual I-1: index 0's signature reused for an identical leaf at index 5", E5, E5s)

    # a 1-sat credit in an earlier batch must not flip a later full-balance forced request to "rejected"
    bid_a = sha(b"review2c-bid")
    V, M, OPB = covenants.key("2c victim"), covenants.key("2c mallory"), covenants.key("2c operator-beneficiary")
    ta = ledger.AccountTree(D)
    ta.set(0, V[1], 10_000, 0)
    ta.set(1, M[1], 10_000, 0)
    rq = (b"\x22" * 36, covenants.REQ_MIN, ledger.make_request(bid_a, V[0], V[1], 10_000, 0, b"\x51\x20" + b"\x11" * 32, 0))
    tm = (1, V[1], 1, 0, sign_schnorr(M[0], ledger.transfer_msg(bid_a, 1, V[1], 1, 0), aux=bytes(32)))
    t1, _ = ledger.run_program(bid_a, ta, 20_000, 0, ledger.Batch(transfers=[tm], beneficiary=OPB[1]))
    _, tr = ledger.run_program(bid_a, t1, 20_000, 1, ledger.Batch(requests=[rq], beneficiary=OPB[1]))
    prog.append({"check": "1-sat credit in an earlier batch before a full-balance forced request: still honoured",
                 "ok": tr.request_results == ["honoured"] and tr.wd_total == 10_001})


def rescue_cases(ws, bid, tree, fu, sk_of):
    """Q11 rescue (SPEC §7.4): a proof-based batch exit from the whole-tree frozen output fu, permissionless."""
    from test_framework.key import sign_schnorr
    seq = covenants.RESCUE_SEQ
    R = l2key("rescuer")
    dest = bytes(ws["sponsor"].spk)

    def batch_for(t, leavers, tip_from=None):
        """Every leaver withdraws its whole balance; tip_from pays the rescuer 2,000 sat, which it withdraws too."""
        b = ledger.Batch(beneficiary=R[1])
        nonce = {i: t.leaves[i][2] for i in t.leaves}
        if tip_from is not None:
            pk, _, n = t.leaves[tip_from]
            b.transfers.append((tip_from, R[1], 2_000, n, sign_schnorr(sk_of[pk], ledger.transfer_msg(bid, tip_from, R[1], 2_000, n),
                                                                        aux=bytes(32))))
            nonce[tip_from] += 1
            t2 = t.copy()
            ledger.credit(t2, R[1], 2_000)
            ir = t2.by_pk[R[1]]
            b.withdrawals.append((ir, 2_000, dest, 0, sign_schnorr(R[0], ledger.withdraw_msg(bid, ir, 2_000, dest, 0), aux=bytes(32))))
        for i in leavers:
            pk, bal, _ = t.leaves[i]
            bal -= 2_000 if i == tip_from else 0
            b.withdrawals.append((i, bal, dest, nonce[i], sign_schnorr(sk_of[pk], ledger.withdraw_msg(bid, i, bal, dest, nonce[i]),
                                                                       aux=bytes(32))))
        return b

    accts = sorted(tree.leaves)
    for k in range(8):
        fake_coin(ws["sponsor"], 1_000_000, f"rescue-{k}")
    fz = lambda t, u: transactions.FrozenPool(bid, t.copy(), {(D, 0): u})   # noqa: E731
    b1 = batch_for(tree, accts[1:3], tip_from=accts[1])
    t1, tr1 = ledger.run_program(bid, tree, fu.value, seq, b1)
    X1, X1s = transactions.rescue_tx(fz(tree, fu), tr1, ws["sponsor"])
    add("rescue: 2 accounts leave and tip the prover, who leaves too; one proof, F' keeps the rest (Q11)", X1, X1s)
    X1p, X1ps = transactions.rescue_tx(fz(tree, fu), tr1, ws["sponsor"])
    X1p.vout[1].nValue -= 1_000
    X1p.vout[-1].nValue += 1_000
    ws["sponsor"].sign_input(X1p, X1ps, 1)
    add("NEG rescue payout cut by 1,000 sat, moved to the sponsor change", X1p, X1ps, "EQUALVERIFY")
    X1f, X1fs = transactions.rescue_tx(fz(tree, fu), tr1, ws["sponsor"])
    X1f.vout[0].nValue -= 1_000
    X1f.vout[-1].nValue += 1_000
    ws["sponsor"].sign_input(X1f, X1fs, 1)
    add("NEG rescue leaks 1,000 sat from F'", X1f, X1fs, "NUMEQUALVERIFY")
    X1r, X1rs = transactions.rescue_tx(fz(tree, fu), dataclasses.replace(tr1, new_root=sha(b"other root")), ws["sponsor"],
                                       proof=[peg.prove(peg.pi_of(bid, tr1.th()))])
    add("NEG rescue whose F' carries another root", X1r, X1rs, "SCHNORR_SIG")
    _, tr0 = ledger.run_program(bid, tree, fu.value, 0, b1)
    X1s0, X1s0s = transactions.rescue_tx(fz(tree, fu), tr1, ws["sponsor"], proof=[peg.prove(peg.pi_of(bid, tr0.th()))])
    add("NEG rescue with the proof of the same batch as a settlement (seq 0)", X1s0, X1s0s, "SCHNORR_SIG")
    # a Script exit lands first: the proof no longer matches the frozen output's root
    fe = fz(tree, fu)
    pk0 = tree.leaves[accts[0]][0]
    E, _, res = transactions.exit_tx(fe, accts[0], sk_of[pk0], dest, 500)
    transactions.apply_exit(fe, E, res)
    X2, X2s = transactions.rescue_tx(fe, tr1, ws["sponsor"])
    add("NEG rescue after a Script exit changed F (stale proof; F's value no longer matches first)", X2, X2s, "NUMEQUALVERIFY")
    # the last rescue empties the pool: no F'
    b3 = batch_for(tree, accts)
    t3, tr3 = ledger.run_program(bid, tree, fu.value, seq, b3)
    assert tr3.new_value == 0
    X3, X3s = transactions.rescue_tx(fz(tree, fu), tr3, ws["sponsor"])
    add(f"rescue: all {len(accts)} accounts leave, no F' (Q11)", X3, X3s)
    return X1, X3


def rescue_shared_cases(ws, bridge, tree, fu, sk_of):
    """rescue_shared (Q11 with Q13): rescues settled with certificates of one verifier transaction V. V certifies two
    successive rescues of one frozen pool, which land in the same block; a lone leaver pays a share of V."""
    from test_framework.key import sign_schnorr
    mk, bid, seq = transactions.mk, bridge.bid, covenants.RESCUE_SEQ
    dest = bytes(ws["sponsor"].spk)
    for k in range(6):
        fake_coin(ws["sponsor"], 1_000_000, f"rescue-shared-{k}")

    def leave(t, i):
        pk, bal, n = t.leaves[i]
        return ledger.Batch(beneficiary=l2key("rescuer")[1], withdrawals=[
            (i, bal, dest, n, sign_schnorr(sk_of[pk], ledger.withdraw_msg(bid, i, bal, dest, n), aux=bytes(32)))])
    accts = sorted(tree.leaves)
    t1, tr1 = ledger.run_program(bid, tree, fu.value, seq, leave(tree, accts[1]))
    t2, tr2 = ledger.run_program(bid, t1, tr1.new_value, seq, leave(t1, accts[2]))
    pv = transactions.Prover("rescue prover")
    claims = [(covenants.claim(peg.pi_of(bid, tr.th())), covenants.CERT_ROOT) for tr in (tr1, tr2)]
    gv, gvs = pv.funding_tx(ws["funder"], 50_000)
    V, Vs = pv.verifier_tx(gv, claims, ws["funder"].spk)
    add("rescue_shared: V certifies two successive rescues of one frozen pool", V, Vs)
    fz1 = transactions.FrozenPool(bid, tree.copy(), {(D, 0): fu})
    X1, X1s = transactions.rescue_tx(fz1, tr1, ws["sponsor"], cert=(V, gv, 0, pv.pk), config=bridge.config)
    add("rescue_shared: one account leaves with V's first certificate", X1, X1s)
    Xw, Xws = transactions.rescue_tx(fz1, tr1, ws["sponsor"], cert=(V, gv, 1, pv.pk), config=bridge.config)
    add("NEG rescue_shared with the certificate of the next rescue", Xw, Xws, "EQUALVERIFY")
    other = bytearray(bridge.config)
    other[0] ^= 1
    Xc, Xcs = transactions.rescue_tx(fz1, tr1, ws["sponsor"], cert=(V, gv, 0, pv.pk), config=bytes(other))
    add("NEG rescue_shared with another bridge's config (another CERT_ROOT)", Xc, Xcs, "EQUALVERIFY")
    transactions.apply_rescue(fz1, X1, t1)
    X2, X2s = transactions.rescue_tx(fz1, tr2, ws["sponsor"], cert=(V, gv, 1, pv.pk), config=bridge.config)
    add("rescue_shared: the next account leaves from F' with the second certificate (same block)", X2, X2s)
    # the certificate's with_frozen leaf: only beside this bridge's frozen output at input 0, never last
    cert = transactions.utxo_of(V, 0)
    fst = accounts.fstate(bid, tree.root()[0], D)
    c1, c2 = ws["mallory"].take(), ws["mallory"].take()
    Cx = mk([(c1, 0xffffffff), (cert, 0xffffffff), (c2, 0xffffffff)], [(10_000, ws["mallory"].spk)])
    Cxs = [c1.txout(), cert.txout(), c2.txout()]
    Cx.wit.vtxinwit[1].scriptWitness.stack = covenants.leaf_witness(covenants.cert_info(claims[0][0]), "with_frozen",
                                                                    fst, tr1.th())
    ws["mallory"].sign_input(Cx, Cxs, 0)
    ws["mallory"].sign_input(Cx, Cxs, 2)
    add("NEG rescue certificate spent without the frozen output at input 0", Cx, Cxs, "EQUALVERIFY")
    # a fake F (same bid, any node) split with the certificate as its second input: F's 2-input leaves leave it last
    ft = ledger.AccountTree(D)
    ft.set(0, l2key("mallory")[1], 10_000, 0)
    fnode = ft.root()[0]
    mc = ws["mallory"].take()
    fg = mk([(mc, 0xffffffff)], [(10_000, accounts.f_spk(bid, fnode, D)), (0, ws["mallory"].spk)])
    transactions.finalize(fg, [mc.txout()], ws["mallory"], 0, 1.0, lambda t: None)
    fF = transactions.utxo_of(fg, 0)
    (L, sL), (R, sR) = ft.subtree(D - 1, 0), ft.subtree(D - 1, 1)
    G = mk([(fF, 0xffffffff), (cert, 0xffffffff)], [(sL, accounts.f_spk(bid, L, D - 1)), (100, ws["mallory"].spk)])
    Gs = [fF.txout(), cert.txout()]
    ffst = accounts.fstate(bid, fnode, D)
    G.wit.vtxinwit[0].scriptWitness.stack = covenants.leaf_witness(accounts.f_info(bid, fnode, D), "split", L, R,
                                                                   num(sL), num(sR), ffst)
    G.wit.vtxinwit[1].scriptWitness.stack = covenants.leaf_witness(covenants.cert_info(claims[0][0]), "with_frozen",
                                                                   ffst, tr1.th())
    add("NEG a fake F's split takes a real rescue certificate", G, Gs, "VERIFY")


def shared_verifier(ws):
    """Q13: two bridges settle with certificates from one verifier transaction V (SPEC §5.4)."""
    mk = transactions.mk
    pv = transactions.Prover("q13 prover")
    bridges, trs = [], []
    for n in ("q13a", "q13b"):
        b = transactions.Bridge(D, T_op=3, T_freeze=6, K=4, operator_label=n + " operator")
        t0 = ledger.AccountTree(D)
        t0.set(0, l2key(n)[1], 50_000, 0)
        g, gs = b.genesis(ws["creator"], t0)
        t1, tr = ledger.run_program(b.bid, b.head.tree, b.head.utxo.value, 0, ledger.Batch(beneficiary=l2key(n)[1]))
        bridges.append(b)
        trs.append((t1, tr))
    (qa, qb), ((ta, tra), (tb, trb)) = bridges, trs
    claims = [(qa.claim(tra), covenants.CERT_ROOT), (qb.claim(trb), covenants.CERT_ROOT)]
    gv, gvs = pv.funding_tx(ws["funder"], 50_000)
    add("Q13 G_v funds the verifier output (key path)", gv, gvs)
    V, Vs = pv.verifier_tx(gv, claims, ws["funder"].spk)
    add("Q13 V certifies 2 settlements of 2 bridges (stand-in verifier)", V, Vs)
    Sa, Sas, _ = qa.settle_tx(tra, [], [], ws["sponsor"], height=110, mode="op", new_tree=ta, cert=(V, gv, 0, pv.pk))
    add("Q13 S of bridge A with its certificate (settle_op_shared)", Sa, Sas)
    Sb, Sbs, _ = qb.settle_tx(trb, [], [], ws["sponsor"], height=110, mode="any", new_tree=tb, cert=(V, gv, 1, pv.pk))
    add("Q13 S of bridge B with its certificate (settle_any_shared, third party)", Sb, Sbs)
    # negative cases
    Sx, Sxs, _ = qa.settle_tx(tra, [], [], ws["sponsor"], height=110, mode="op", new_tree=ta, cert=(V, gv, 1, pv.pk))
    add("NEG Q13 S of bridge A with bridge B's certificate", Sx, Sxs, "EQUALVERIFY")
    fcoin = ws["mallory"].take()
    fakeV = mk([(fcoin, 0xffffffff)], [(covenants.CERT_VALUE, covenants.cert_spk(claims[0][0])), (0, ws["mallory"].spk)])
    transactions.finalize(fakeV, [fcoin.txout()], ws["mallory"], 0, 1.0, lambda t: None)
    Sf, Sfs, _ = qa.settle_tx(tra, [], [], ws["sponsor"], height=110, mode="op", new_tree=ta, cert=(fakeV, gv, 0, pv.pk))
    add("NEG Q13 certificate paid by a plain wallet transaction, not V", Sf, Sfs, "EQUALVERIFY")
    gv2, _ = pv.funding_tx(ws["funder"], 50_000)
    Vf, Vfs = pv.verifier_tx(gv2, [claims[0], (sha(b"forged claim"), covenants.CERT_ROOT)], ws["funder"].spk,
                             osig=peg.prove(sha(claims[0][0] + claims[1][0])))
    add("NEG Q13 V certifies a claim the proof does not cover", Vf, Vfs, "SCHNORR_SIG")
    gv3, _ = pv.funding_tx(ws["funder"], 50_000)
    Vg, Vgs = pv.verifier_tx(gv3, claims, ws["funder"].spk)
    Vg.vout[0].nValue -= 1
    Vg.vout[-1].nValue += 1
    add("NEG Q13 V pays a certificate 1 sat short", Vg, Vgs, "NUMEQUALVERIFY")
    # a certificate is spent only beside its bridge's head at input 0, and never last (review H-3)
    cert = transactions.utxo_of(V, 0)
    wcoin, wcoin2 = ws["mallory"].take(), ws["mallory"].take()
    Cx = mk([(wcoin, 0xffffffff), (cert, 0xffffffff), (wcoin2, 0xffffffff)], [(10_000, ws["mallory"].spk)])
    Cxs = [wcoin.txout(), cert.txout(), wcoin2.txout()]
    Cx.wit.vtxinwit[1].scriptWitness.stack = covenants.leaf_witness(
        covenants.cert_info(claims[0][0]), "with_head", qa.head.state, qa.bid, tra.th())
    ws["mallory"].sign_input(Cx, Cxs, 0)
    ws["mallory"].sign_input(Cx, Cxs, 2)
    add("NEG Q13 certificate spent without its bridge's head at input 0", Cx, Cxs, "EQUALVERIFY")
    # otherwise a valid freeze_timeout of a fake head (same bid, any root), with the certificate as its second input
    fake_root = sha(b"fake root")
    fake_state = covenants.head_state(qa.bid, fake_root, 0)
    mcoin = ws["mallory"].take()
    fake_g = mk([(mcoin, 0xffffffff)], [(10_000, covenants.head_info(fake_state).scriptPubKey), (0, ws["mallory"].spk)])
    transactions.finalize(fake_g, [mcoin.txout()], ws["mallory"], 0, 1.0, lambda t: None)
    fh = transactions.utxo_of(fake_g, 0)
    H3 = mk([(fh, qa.T_freeze), (cert, 0xffffffff)], [(10_000, covenants.f_spk(qa.bid, fake_root, D)), (0, ws["mallory"].spk)],
            locktime=200)
    H3s = [fh.txout(), cert.txout()]
    H3.wit.vtxinwit[0].scriptWitness.stack = covenants.leaf_witness(covenants.head_info(fake_state), "freeze_timeout",
                                                                    qa.config, fake_state)
    H3.wit.vtxinwit[1].scriptWitness.stack = covenants.leaf_witness(
        covenants.cert_info(claims[0][0]), "with_head", fake_state, qa.bid, tra.th())
    add("NEG Q13 H-3 a fake head's freeze_timeout takes a real certificate", H3, H3s, "VERIFY")
    # Q14: one V covers two consecutive settlements of one bridge; S2 spends S1's head in the same block
    qc = transactions.Bridge(D, T_op=3, T_freeze=6, K=4, operator_label="q14 operator")
    t0 = ledger.AccountTree(D)
    t0.set(0, l2key("q14")[1], 50_000, 0)
    qc.genesis(ws["creator"], t0)
    t1, tr1 = ledger.run_program(qc.bid, t0, qc.head.utxo.value, 0, ledger.Batch(beneficiary=l2key("q14")[1]))
    t2, tr2 = ledger.run_program(qc.bid, t1, tr1.new_value, 1, ledger.Batch(beneficiary=l2key("q14")[1]))
    gv4, gv4s = pv.funding_tx(ws["funder"], 50_000)
    V4, V4s = pv.verifier_tx(gv4, [(qc.claim(tr1), covenants.CERT_ROOT), (qc.claim(tr2), covenants.CERT_ROOT)],
                             ws["funder"].spk)
    add("Q14 V certifies two consecutive settlements of one bridge", V4, V4s)
    S1c, S1cs, adv = qc.settle_tx(tr1, [], [], ws["sponsor"], height=110, mode="op", new_tree=t1, cert=(V4, gv4, 0, pv.pk))
    add("Q14 S1 with the first certificate", S1c, S1cs)
    qc.advance(S1c, *adv)
    S2c, S2cs, _ = qc.settle_tx(tr2, [], [], ws["sponsor"], height=110, mode="op", new_tree=t2, cert=(V4, gv4, 1, pv.pk))
    add("Q14 S2 spends S1's head and the second certificate (same block)", S2c, S2cs)


def main():
    ws = wallets()
    A, Bk, C, OPB = l2key("alice"), l2key("bob"), l2key("carol"), l2key("operator-beneficiary")
    bridge = transactions.Bridge(D, T_op=3, T_freeze=6, K=4)
    tree0 = ledger.AccountTree(D)
    tree0.set(0, l2key("creator")[1], 10_000, 0)
    g, gs = bridge.genesis(ws["creator"], tree0)
    add("genesis (key path)", g, gs)

    # deposits
    d1, d1s, dep1 = bridge.deposit_tx(ws["alice"], A[1], 200_000, R=5)
    d2, d2s, dep2 = bridge.deposit_tx(ws["bob"], Bk[1], 150_000, R=5)
    du1, du2 = transactions.utxo_of(d1, 0), transactions.utxo_of(d2, 0)
    # batch 1: collect, transfer alice->carol, bob withdraws 30k to L1
    batch = ledger.Batch(deposits=[(du1.outpoint36, du1.value, dep1), (du2.outpoint36, du2.value, dep2)],
                     beneficiary=OPB[1])
    t_after_dep = bridge.head.tree.copy()
    for op, amt, dep in batch.deposits:
        ledger.credit(t_after_dep, dep[32:64], amt)
    ia, ib = t_after_dep.by_pk[A[1]], t_after_dep.by_pk[Bk[1]]
    from test_framework.key import sign_schnorr
    batch.transfers.append((ia, C[1], 50_000, 0, sign_schnorr(A[0], ledger.transfer_msg(bridge.bid, ia, C[1], 50_000, 0), aux=bytes(32))))
    bob_dest = bytes(ws["bob"].spk)
    batch.withdrawals.append((ib, 30_000, bob_dest, 0, sign_schnorr(Bk[0], ledger.withdraw_msg(bridge.bid, ib, 30_000, bob_dest, 0), aux=bytes(32))))
    t1, tr1 = ledger.run_program(bridge.bid, bridge.head.tree, bridge.head.utxo.value, bridge.head.seq, batch)
    S1, S1s, adv1 = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=110, mode="op", new_tree=t1)
    add("S1 settlement (operator, 2 deposits, 1 withdrawal paid as output 1)", S1, S1s)
    # the payouts are pinned by wd_hash (SPEC §6)
    fake_coin(ws["sponsor"], 1_000_000, "neg-s1-payout")
    S1p, S1ps, _ = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=110, mode="op", new_tree=t1)
    S1p.vout[1].nValue -= 1_000
    S1p.vout[-1].nValue += 1_000
    ws["sponsor"].sign_input(S1p, S1ps, len(S1p.vin) - 1)
    add("NEG S1 payout cut by 1,000 sat, moved to the sponsor change", S1p, S1ps, "EQUALVERIFY")
    # defence in depth (as round-2 I-1): a program bug whose payouts fall short of wd_total cannot leak to the change
    bug = dataclasses.replace(tr1, wd_total=tr1.wd_total + 1_000, new_value=tr1.new_value - 1_000)
    fake_coin(ws["sponsor"], 1_000_000, "neg-s1-bug")
    S1b, S1bs, _ = bridge.settle_tx(bug, [du1, du2], [], ws["sponsor"], height=110, mode="op", new_tree=t1)
    add("NEG S1 under a program bug: payouts 1,000 sat short of wd_total", S1b, S1bs, "NUMEQUALVERIFY")
    head0 = bridge.head
    bridge.advance(S1, *adv1)

    # batch 2: carol forced request (honoured) + a bogus request (rejected); fallback settle_any
    ic = t1.by_pk[C[1]]
    rq, rqs, req = bridge.request_tx(ws["carol"], C[0], C[1], 20_000, 0, bytes(ws["carol"].spk), bond=1_000)
    ru = transactions.utxo_of(rq, 0)
    batch2 = ledger.Batch(requests=[(ru.outpoint36, ru.value, req)], beneficiary=OPB[1])
    t2, tr2 = ledger.run_program(bridge.bid, bridge.head.tree, bridge.head.utxo.value, bridge.head.seq, batch2)
    assert tr2.request_results == ["honoured"], tr2.request_results
    S2, S2s, adv2 = bridge.settle_tx(tr2, [], [ru], ws["mallory"], height=110 + 3, mode="any", new_tree=t2)
    add("S2 settlement (fallback settle_any by a third party, 1 forced request)", S2, S2s)
    # settle_any too early must fail (CSV on the head input: nSequence < T_op)
    S2e, S2es, _ = bridge.settle_tx(tr2, [], [ru], ws["mallory"], height=110 + 2, mode="any", new_tree=t2,
                                    head_nseq=bridge.T_op - 1)
    add("NEG settle_any before T_op", S2e, S2es, "UNSATISFIED_LOCKTIME")
    bridge.advance(S2, *adv2)

    # freeze after timeout and exits
    FZ, FZs, fst = bridge.freeze_timeout_tx(ws["sponsor"], height=113 + 6)
    add("freeze_timeout", FZ, FZs)
    FZe, FZes, _ = bridge.freeze_timeout_tx(ws["sponsor"], height=113 + 5, head_nseq=bridge.T_freeze - 1)
    add("NEG freeze_timeout too early", FZe, FZes, "UNSATISFIED_LOCKTIME")
    fz = transactions.FrozenPool(bridge.bid, bridge.head.tree.copy(), {(D, 0): transactions.utxo_of(FZ, 0)})
    tree_frozen = fz.tree
    # split the root once (parallel exits), then exits
    SP, SPs = transactions.split_tx(fz, D, 0, ws["sponsor"])
    add("split (root -> 2 subtrees)", SP, SPs)
    transactions.apply_split(fz, D, 0, SP)
    accts = sorted(fz.tree.leaves)
    exits = []
    sk_of = {l2key(n)[1]: l2key(n)[0] for n in ("creator", "alice", "bob", "carol", "operator-beneficiary", "mallory")}
    for idx in accts:
        E, Es, res = transactions.exit_tx(fz, idx, sk_of[fz.tree.leaves[idx][0]], bytes(ws["sponsor"].spk), 500)
        add(f"exit account {idx} (bal {fz.tree.leaves[idx][1]})", E, Es)
        exits.append((idx, E))
        transactions.apply_exit(fz, E, res)
    rescue_cases(ws, bridge.bid, tree_frozen, transactions.utxo_of(FZ, 0), sk_of)
    rescue_shared_cases(ws, bridge, tree_frozen, transactions.utxo_of(FZ, 0), sk_of)

    # ---------------- negative cases ----------------
    # N1: covenant copy: fake head (same config, fake state) collecting a real deposit
    from covenants import head_state, head_info
    fake_tree = ledger.AccountTree(D)
    fake_tree.set(0, l2key("mallory")[1], 1_000_000, 0)
    fake_state = head_state(bridge.bid, fake_tree.root()[0], 0)
    fake_info = head_info(fake_state)
    mk = transactions.mk
    mcoin = ws["mallory"].take()
    fake_g = mk([(mcoin, 0xffffffff)], [(1_000_000, fake_info.scriptPubKey), (0, ws["mallory"].spk)])
    transactions.finalize(fake_g, [mcoin.txout()], ws["mallory"], 0, 1.0, lambda t: None)
    fb = transactions.Bridge(D, 3, 6, 4)
    fb.config, fb.bid = bridge.config, bridge.bid
    fb.head = transactions.Head(fake_state, transactions.utxo_of(fake_g, 0), fake_g, None, b"", fake_tree, 0, 0)
    d3, d3s, dep3 = bridge.deposit_tx(ws["carol"], C[1], 100_000, R=5)
    du3 = transactions.utxo_of(d3, 0)
    fbatch = ledger.Batch(deposits=[(du3.outpoint36, du3.value, dep3)], beneficiary=OPB[1])
    ft, ftr = ledger.run_program(fb.bid, fake_tree, 1_000_000, 0, fbatch)
    S3, S3s, _ = fb.settle_tx(ftr, [du3], [], ws["mallory"], height=200, mode="any", new_tree=ft)
    add("NEG covenant copy collects a real deposit (lineage)", S3, S3s, "EQUALVERIFY")

    # N2: a proof of another transition (stand-in verifier: the oracle signed a different pi)
    bridge2 = transactions.Bridge(D, 3, 6, 4)
    bridge2.config, bridge2.bid, bridge2.head = bridge.config, bridge.bid, head0
    S4, S4s, _ = bridge2.settle_tx(tr1, [du1, du2], [], ws["mallory"], height=110, mode="any", new_tree=t1,
                                   proof=bridge2.proof_items(tr2))
    add("NEG settlement with the proof of another transition", S4, S4s, "SCHNORR_SIG")

    # N3: deposit used as the sponsor (last input) of a settlement: deposit leaf refuses the last index
    # N4: operator signature by someone else
    bridge3 = transactions.Bridge(D, 3, 6, 4, operator_label="mallory-as-operator")
    bridge3.config, bridge3.bid, bridge3.head = bridge.config, bridge.bid, head0
    S5, S5s, _ = bridge3.settle_tx(tr1, [du1, du2], [], ws["mallory"], height=110, mode="op", new_tree=t1)
    add("NEG settle_op with a non-operator signature", S5, S5s, "SCHNORR_SIG")

    # N5: double exit: replay the first exit's witness against the post-exit frozen output is impossible
    # (different internal key); instead try exiting an already-exited account from the current frozen state
    # N7: the owner signs an exit claiming a larger balance
    fz2 = transactions.FrozenPool(bridge.bid, tree_frozen.copy(), {(D, 0): transactions.utxo_of(FZ, 0)})
    pk7, bal7, n7 = fz2.tree.leaves[accts[1]]
    E7, E7s, res7 = transactions.exit_tx(fz2, accts[1], sk_of[pk7], bytes(ws["sponsor"].spk), 500)
    st = E7.wit.vtxinwit[0].scriptWitness.stack
    st[5] = num(bal7 + 1)
    st[0] = sign_schnorr(sk_of[pk7], sha(covenants.EXIT_TAG + bridge.bid + covenants.u64(500) + covenants.u64(bal7 + 1)
                                        + covenants.u32(n7) + bytes(ws["sponsor"].spk)), aux=bytes(32))
    add("NEG exit with inflated balance", E7, E7s, "EQUALVERIFY")
    # N8: settlement withdrawing more than the proof says (out1 amount changed)
    S6, S6s, _ = bridge2.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=110, mode="op", new_tree=t1)
    S6.vout[0].nValue -= 1000
    S6.vout[-1].nValue += 1000
    ws["sponsor"].sign_input(S6, S6s, len(S6s) - 1)
    add("NEG settlement leaks 1,000 sat from the head", S6, S6s, "NUMEQUALVERIFY")
    # N9: freeze_request with a young request (nSequence < K)
    rq9, _, req9 = bridge.request_tx(ws["carol"], C[0], C[1], 5_000, 1, bytes(ws["carol"].spk), bond=covenants.REQ_MIN)
    F9, F9s, _ = bridge.freeze_request_tx(transactions.utxo_of(rq9, 0), req9, ws["carol"], age=3)
    add("NEG freeze_request before K blocks", F9, F9s, "VERIFY")
    F10, F10s, _ = bridge.freeze_request_tx(transactions.utxo_of(rq9, 0), req9, ws["carol"], age=4)
    add("freeze_request after K blocks (lineage through S2,S1)", F10, F10s)

    # ---------------- round-1 review regressions ----------------
    # H-1: version-1 transaction (BIP 68 not enforced) must not pass the age check
    F11, F11s, _ = bridge.freeze_request_tx(transactions.utxo_of(rq9, 0), req9, ws["carol"], age=4, version=1)
    add("NEG H-1 freeze_request in a version-1 tx", F11, F11s, "VERIFY")
    # M-2: a dust request cannot force a freeze
    rq12, _, req12 = bridge.request_tx(ws["mallory"], l2key("mallory")[0], l2key("mallory")[1], 1, 0,
                                       bytes(ws["mallory"].spk), bond=covenants.REQ_MIN - 1)
    F12, F12s, _ = bridge.freeze_request_tx(transactions.utxo_of(rq12, 0), req12, ws["mallory"], age=4)
    add("NEG M-2 freeze_request with a bond below REQ_MIN", F12, F12s, "VERIFY")
    # M-1: request bond refund after 2K blocks (and not before)
    RF, RFs = bridge.req_refund_tx(transactions.utxo_of(rq9, 0), req9, C[0], bytes(ws["carol"].spk))
    add("request refund after 2K blocks (requester's L2 key)", RF, RFs)
    RFe, RFes = bridge.req_refund_tx(transactions.utxo_of(rq9, 0), req9, C[0], bytes(ws["carol"].spk), age=2 * bridge.K - 1)
    add("NEG request refund before 2K blocks", RFe, RFes, "UNSATISFIED_LOCKTIME")
    RFm, RFms = bridge.req_refund_tx(transactions.utxo_of(rq9, 0), req9, l2key("mallory")[0], bytes(ws["mallory"].spk))
    add("NEG request refund signed by someone else", RFm, RFms, "SCHNORR_SIG")
    # M-4: a deposit with R below R_FLOOR is not collectable
    d13, _, dep13 = bridge.deposit_tx(ws["alice"], A[1], 50_000, R=covenants.R_FLOOR - 1)
    du13 = transactions.utxo_of(d13, 0)
    b13 = ledger.Batch(deposits=[(du13.outpoint36, du13.value, dep13)], beneficiary=OPB[1])
    t13, tr13 = ledger.run_program(bridge2.bid, head0.tree, head0.utxo.value, head0.seq, b13)
    S13, S13s, _ = bridge2.settle_tx(tr13, [du13], [], ws["sponsor"], height=110, mode="op", new_tree=t13)
    add("NEG M-4 settlement collects a deposit with R < R_FLOOR", S13, S13s, "VERIFY")
    d13c, _, dep13c = bridge.deposit_tx(ws["alice"], A[1], 50_000, R=covenants.R_FLOOR)
    du13c = transactions.utxo_of(d13c, 0)
    b13c = ledger.Batch(deposits=[(du13c.outpoint36, du13c.value, dep13c)], beneficiary=OPB[1])
    t13c, tr13c = ledger.run_program(bridge2.bid, head0.tree, head0.utxo.value, head0.seq, b13c)
    S13c, S13cs, _ = bridge2.settle_tx(tr13c, [du13c], [], ws["sponsor"], height=110, mode="op",
                                       new_tree=t13c)
    add("control: the same settlement with R = R_FLOOR passes", S13c, S13cs)
    # L-1: zero-padded balance in an exit witness (wtxid malleation) is refused
    E14, E14s, _ = transactions.exit_tx(fz2, accts[1], sk_of[pk7], bytes(ws["sponsor"].spk), 500)
    E14.wit.vtxinwit[0].scriptWitness.stack[5] += b"\x00"
    add("NEG L-1 exit with a zero-padded balance", E14, E14s, "EQUALVERIFY")
    # L-3: exiting a zero balance is refused (it would only churn the frozen outpoint)
    fz3 = transactions.FrozenPool(bridge.bid, tree_frozen.copy(), {(D, 0): transactions.utxo_of(FZ, 0)})
    empty = next(i for i in range(2 ** D) if i not in fz3.tree.leaves)
    fz3.tree.leaves[empty] = (A[1], 0, 0)
    E15, E15s, _ = transactions.exit_tx(fz3, empty, A[0], bytes(ws["alice"].spk), 0)
    add("NEG L-3 exit of a zero balance", E15, E15s, "VERIFY")

    # ---------------- round-2 review regressions ----------------
    # R2 H-1: a third party freezes with carol's request; the bond must go back to carol, not into the freezer's change
    F20, F20s, _ = bridge.freeze_request_tx(transactions.utxo_of(rq9, 0), req9, ws["mallory"], age=4)
    assert F20.vout[1].scriptPubKey == bytes(ws["carol"].spk)   # the request's destination
    add("freeze_request by a third party returns the bond to the requester", F20, F20s)
    F21, F21s, _ = bridge.freeze_request_tx(transactions.utxo_of(rq9, 0), req9, ws["mallory"], age=4)
    F21.vout[1].scriptPubKey = bytes(ws["mallory"].spk)
    ws["mallory"].sign_input(F21, F21s, 2)
    add("NEG R2-H-1 freezer redirects the bond to itself", F21, F21s, "EQUALVERIFY")
    F22, F22s, _ = bridge.freeze_request_tx(transactions.utxo_of(rq9, 0), req9, ws["mallory"], age=4)
    F22.vout[-1].nValue += F22.vout[1].nValue
    del F22.vout[1]
    ws["mallory"].sign_input(F22, F22s, 2)
    add("NEG R2-H-1 bond swept into the freezer's change (round-1 shape)", F22, F22s, "EQUALVERIFY")
    # R2 L-1: exit, fee paid from the balance, no sponsor input
    fz4 = transactions.FrozenPool(bridge.bid, tree_frozen.copy(), {(D, 0): transactions.utxo_of(FZ, 0)})
    ia2 = fz4.tree.by_pk[A[1]]
    alice_dest = bytes(ws["alice"].spk)
    EO, EOs, _ = transactions.exit_tx(fz4, ia2, A[0], alice_dest, 700)
    add("exit: alice exits to her own address, fee from her balance, no sponsor", EO, EOs)
    EO1, EO1s, _ = transactions.exit_tx(fz4, ia2, A[0], alice_dest, 700)
    EO1.vout[-1].scriptPubKey = bytes(ws["mallory"].spk)
    add("NEG exit output redirected (signature covers dest)", EO1, EO1s, "EQUALVERIFY")
    EO2, EO2s, _ = transactions.exit_tx(fz4, ia2, A[0], alice_dest, 700)
    EO2.vout[-1].nValue -= 1000
    add("NEG exit pays less than bal - fee (extra fee)", EO2, EO2s, "NUMEQUALVERIFY")
    EO3, EO3s, _ = transactions.exit_tx(fz4, ia2, l2key("mallory")[0], bytes(ws["mallory"].spk), 700)
    add("NEG exit signed by someone else", EO3, EO3s, "SCHNORR_SIG")

    # ---------------- round-2b review regressions ----------------
    prog = []
    # 2b M-1: the program keeps every balance at 0 or >= DUST, so no frozen output can carry a dust remainder
    def rejects(fn):
        try:
            fn()
            return False
        except ledger.BatchRejected:
            return True
    ia1, a_bal = t1.by_pk[A[1]], t1.leaves[t1.by_pk[A[1]]][1]
    a_n = t1.leaves[ia1][2]
    bt = ledger.Batch(beneficiary=OPB[1])
    bt.transfers.append((ia1, l2key("mallory")[1], a_bal - 1, a_n,
                         sign_schnorr(A[0], ledger.transfer_msg(bridge.bid, ia1, l2key("mallory")[1], a_bal - 1, a_n), aux=bytes(32))))
    prog.append({"check": "transfer leaving the sender with 1 sat is rejected",
                 "ok": rejects(lambda: ledger.run_program(bridge.bid, t1, S1.vout[0].nValue, 1, bt))})
    bt2 = ledger.Batch(beneficiary=OPB[1])
    bt2.transfers.append((ia1, l2key("mallory")[1], 1, a_n,
                          sign_schnorr(A[0], ledger.transfer_msg(bridge.bid, ia1, l2key("mallory")[1], 1, a_n), aux=bytes(32))))
    prog.append({"check": "transfer creating a 1-sat account is rejected",
                 "ok": rejects(lambda: ledger.run_program(bridge.bid, t1, S1.vout[0].nValue, 1, bt2))})
    bt3 = ledger.Batch(beneficiary=OPB[1])
    adest = bytes(ws["alice"].spk)
    bt3.withdrawals.append((ia1, a_bal - 100, adest, a_n,
                            sign_schnorr(A[0], ledger.withdraw_msg(bridge.bid, ia1, a_bal - 100, adest, a_n), aux=bytes(32))))
    t3w, tr3w = ledger.run_program(bridge.bid, t1, S1.vout[0].nValue, 1, bt3)
    prog.append({"check": "withdrawal that would leave 100 sat pays out the whole balance",
                 "ok": tr3w.wd_total == a_bal and t3w.leaves[ia1][1] == 0})
    rqd, _, reqd = bridge.request_tx(ws["alice"], A[0], A[1], a_bal - 1, a_n, adest, bond=covenants.REQ_MIN)
    rud = transactions.utxo_of(rqd, 0)
    td, trd = ledger.run_program(bridge.bid, t1, S1.vout[0].nValue, 1,
                             ledger.Batch(requests=[(rud.outpoint36, rud.value, reqd)], beneficiary=OPB[1]))
    prog.append({"check": "forced request that would leave 1 sat is honoured with the whole balance",
                 "ok": trd.request_results == ["honoured"] and trd.wd_total == a_bal and td.leaves[ia1][1] == 0})
    # fix review: a 1-sat credit to the requester must not flip a forced full-balance request to "rejected"
    rqf, _, reqf = bridge.request_tx(ws["alice"], A[0], A[1], a_bal, a_n, adest, bond=covenants.REQ_MIN)
    ruf = transactions.utxo_of(rqf, 0)
    ic1 = t1.by_pk[C[1]]
    cn = t1.leaves[ic1][2]
    bf = ledger.Batch(requests=[(ruf.outpoint36, ruf.value, reqf)], beneficiary=OPB[1])
    bf.transfers.append((ic1, A[1], 1, cn, sign_schnorr(C[0], ledger.transfer_msg(bridge.bid, ic1, A[1], 1, cn), aux=bytes(32))))
    tf, trf = ledger.run_program(bridge.bid, t1, S1.vout[0].nValue, 1, bf)
    prog.append({"check": "1-sat credit before a full-balance forced request: still honoured, pays bal + 1",
                 "ok": trf.request_results == ["honoured"] and trf.wd_total == a_bal + 1 and tf.leaves[ia1][1] == 0})
    # 2b L-1: in the genesis base case the six grandparent items must be empty
    def pad_lineage(tx, P, which=2):
        st = tx.wit.vtxinwit[0].scriptWitness.stack
        k = st.index(transactions.nowit(P))
        st[k + which] = b"\x00" * 64
    S7, S7s, _ = bridge2.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=110, mode="op", new_tree=t1)
    pad_lineage(S7, head0.P)
    add("NEG 2b-L-1 genesis-case settlement with a padded lineage item", S7, S7s, "EQUALVERIFY")
    F23, F23s, _ = bridge2.freeze_request_tx(transactions.utxo_of(rq9, 0), req9, ws["carol"], age=4)
    add("control: genesis-case freeze_request (empty lineage items)", F23, F23s)
    F24, F24s, _ = bridge2.freeze_request_tx(transactions.utxo_of(rq9, 0), req9, ws["carol"], age=4)
    pad_lineage(F24, head0.P, which=6)
    add("NEG 2b-L-1 genesis-case freeze_request with a padded gstate", F24, F24s, "EQUALVERIFY")
    # 2b I-1: the exit signature binds bal and nonce (the round-2 message no longer verifies)
    EO4, EO4s, _ = transactions.exit_tx(fz4, ia2, A[0], alice_dest, 700)
    old = sha(covenants.EXIT_TAG + fz4.bid + covenants.u64(700) + alice_dest)
    EO4.wit.vtxinwit[0].scriptWitness.stack[0] = sign_schnorr(A[0], old, aux=bytes(32))
    add("NEG 2b-I-1 exit signed over the round-2 message (no bal/nonce)", EO4, EO4s, "SCHNORR_SIG")
    # 2b I-2: exit pins the version
    EO5, EO5s, _ = transactions.exit_tx(fz4, ia2, A[0], alice_dest, 700)
    EO5.version = 3
    add("NEG 2b-I-2 exit re-wrapped as a v3 (TRUC) transaction", EO5, EO5s, "NUMEQUALVERIFY")
    # 2b I-3: index bits above the depth are refused
    EO6, EO6s, _ = transactions.exit_tx(fz4, ia2, A[0], alice_dest, 700)
    st6 = EO6.wit.vtxinwit[0].scriptWitness.stack
    st6[-4] = num(ia2 + (12345 << D))
    add("NEG 2b-I-3 exit with index bits above the depth", EO6, EO6s, "VERIFY")
    review2c(prog)
    shared_verifier(ws)

    res = measure_txs([(tx, sp) for _, tx, sp, _ in cases])
    ok_all = True
    rows = []
    for (label, tx, sp, expect), r in zip(cases, res):
        got = r.get("error", "pass")
        ok = got == expect or (expect != "pass" and got != "pass" and expect == "ANY")
        ok_all &= ok
        row = {"case": label, "expect": expect, "got": got, "ok": ok, "weight": tx.get_weight(), "vsize": tx.get_vsize(),
               "varops": r.get("varops"), "budget": r.get("budget"), "n_in": len(tx.vin), "n_out": len(tx.vout)}
        rows.append(row)
        print(f"{'ok' if ok else 'XX'} {label[:70]:70} {got:22} {tx.get_weight():7} WU {str(r.get('varops')):>11} / {r.get('budget')}")
    # policy port (2b M-1 test advice): every passing transaction has only standard, non-dust outputs
    for (label, tx, sp, expect), row in zip(cases, rows):
        if expect == "pass":
            bad = [o.nValue for o in tx.vout if o.scriptPubKey[:1] != b"\x6a" and o.nValue < ledger.DUST]
            row["dust_outputs"] = bad
            if bad:
                ok_all = False
                print(f"XX dust output in {label}: {bad}")
    for c in prog:
        ok_all &= c["ok"]
        print(f"{'ok' if c['ok'] else 'XX'} program: {c['check']}")
    out = {"leaf_sizes": covenants.leaf_sizes(), "cases": rows, "program_checks": prog, "all_ok": ok_all}
    (HERE.parent / "measurements").mkdir(exist_ok=True)
    (HERE.parent / "measurements/offline_lifecycle.json").write_text(json.dumps(out, indent=1) + "\n")
    print("ALL OK" if ok_all else "MISMATCH")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
