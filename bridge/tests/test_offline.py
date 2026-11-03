#!/usr/bin/env python3
"""Offline check of the bridge with gsr-net's consensus code, on the example side system (example_side_system.py).

Builds every transaction of a lifecycle in memory (no node), then validates each spend with the vector runner
(GetTransactionVaropsBudget + VerifyScript, the same code consensus runs) and prints weight / varops. Also runs
negative cases. The verifier is the stand-in (an oracle signature over pi).
"""
import dataclasses
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # bridge/
import covenants  # noqa: E402
import example_side_system as side  # noqa: E402

covenants.use_side_system(side.REQ_LEN)
import transactions  # noqa: E402
from gsrlib import CScript, CTxOut, OP_1, OP_DROP, leaf_witness, sha, sign_schnorr, measure_txs, state_node, taproot_construct, LEAF_VERSION_0XC2  # noqa: E402
from transactions import Utxo, utxo_of  # noqa: E402

REPO = Path(__file__).resolve().parents[2]

cases = []   # (label, tx, spent, expect)


def add(label, tx, spent, expect="pass"):
    cases.append((label, tx, spent, expect))


def fake_coin(w, value, tag):
    w.coins.append(Utxo(sha(tag.encode()).hex(), 0, value, bytes(w.spk)))


def wallets():
    ws = {}
    for n in ("creator", "alice", "bob", "carol", "sponsor", "mallory"):
        ws[n] = transactions.Wallet("L1 " + n)
        for k in range(40):
            fake_coin(ws[n], 2_000_000, f"{n}-{k}")
    return ws


def acct(n):
    return covenants.key("example " + n)[1]


def recs(*utxos_items):
    return [(u.outpoint36, u.value, item) for u, item in utxos_items]


def low_root_instance(which, gen, operator_pk, root0):
    """An Instance in which the root of tree `which` (0 head, 1 deposit, 2 request, 3 certificate) has its top bit clear, and in
    which the genesis head and the next one for side root root0 can still be built (their state nodes sort below
    the head tree's root), so the first settlement fails by the settle leaf's check and nothing else."""
    honest = covenants.sorted_above_nodes
    for skip in range(64):
        calls = []

        def pick(leaves_with):
            calls.append(0)
            if len(calls) - 1 != which:
                return honest(leaves_with)
            low = [(lv, covenants.c2tree(lv).merkle_root) for lv in map(leaves_with, range(64))]
            return [(lv, r) for lv, r in low if not r[0] & 0x80][skip]
        covenants.sorted_above_nodes = pick
        try:
            inst = covenants.Instance(gen, operator_pk, 3, 4)
        finally:
            covenants.sorted_above_nodes = honest
        roots = (inst.head_root, inst.dep_root, inst.req_root, inst.cert_root)
        assert [bool(r[0] & 0x80) for r in roots] == [k != which for k in range(4)]
        if all(state_node(covenants.TAG_HEAD, sha(covenants.head_state(inst.bid, root0, seq))) < inst.head_root
               for seq in (0, 1)):
            return inst


def main():
    ws = wallets()
    A, B, C, OPB = acct("alice"), acct("bob"), acct("carol"), acct("beneficiary")
    bridge = transactions.Bridge(T_op=3, K=4)
    bal0 = {acct("creator"): 10_000}
    g, gs = bridge.genesis(ws["creator"], side.root(bal0), 10_000, side.state_bytes(bal0), side=bal0)
    add("genesis (key path)", g, gs)
    head0 = bridge.head
    R = 2 * bridge.T_op         # the shortest deposit refund delay a settlement accepts
    for bad in ({"T_op": 1 << 31 | 3}, {"K": 40_000}):
        try:
            covenants.Instance(bytes(36), bridge.op_pk, **{"T_op": 3, "K": 4, **bad})
            raise AssertionError(f"Instance accepted {bad}")
        except ValueError:
            pass
    try:
        covenants.use_side_system(covenants.REQ_PREFIX - 1)
        raise AssertionError("use_side_system accepted a request record shorter than its prefix")
    except ValueError:
        pass

    # S1: the operator collects two deposits
    d1, d1s, dep1 = bridge.deposit_tx(ws["alice"], A, 200_000, R=R)
    d2, d2s, dep2 = bridge.deposit_tx(ws["bob"], B, 150_000, R=R)
    du1, du2 = utxo_of(d1, 0), utxo_of(d2, 0)
    bal1, tr1, _ = side.run(bridge.bid, bal0, 0, recs((du1, dep1), (du2, dep2)), [], OPB)
    S1, S1s, adv1 = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=110, side=bal1)
    add("S1 settle_op: 2 deposits", S1, S1s)
    S1l, S1ls, _ = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=110, side=bal1)
    S1l.vout[0].nValue -= 1000
    S1l.vout[-1].nValue += 1000
    ws["sponsor"].sign_input(S1l, S1ls, len(S1ls) - 1)
    add("NEG settlement leaks 1,000 sat from the head", S1l, S1ls, "NUMEQUALVERIFY")
    op2 = transactions.Bridge(3, 4, operator_label="mallory-as-operator")
    op2.inst, op2.bid, op2.head = bridge.inst, bridge.bid, head0
    S1m, S1ms, _ = op2.settle_tx(tr1, [du1, du2], [], ws["mallory"], height=110)
    add("NEG settle_op with a non-operator signature", S1m, S1ms, "SCHNORR_SIG")
    S1p, S1ps, _ = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=110)
    st = S1p.wit.vtxinwit[0].scriptWitness.stack
    st[st.index(transactions.nowit(head0.P)) + 6] = b"\x00" * 64
    add("NEG genesis-case settlement with a padded grandparent state (review 2b L-1)", S1p, S1ps, "EQUALVERIFY")
    S1q, S1qs, _ = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=110)
    st = S1q.wit.vtxinwit[0].scriptWitness.stack
    st[st.index(transactions.nowit(head0.P)) + 5] += b"\x00"
    add("NEG genesis-case settlement whose genesis pieces are not genesis", S1q, S1qs, "EQUALVERIFY")
    # the head's state is a node of its script tree: the leaf checks it, and the root of its leaves, against the
    # input's Merkle root
    S1h, S1hs, _ = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=110)
    st = S1h.wit.vtxinwit[0].scriptWitness.stack
    st[st.index(bridge.inst.head_root)] = bridge.inst.dep_root
    add("NEG settlement with another root for the head's leaves", S1h, S1hs, "EQUALVERIFY")
    S1t, S1ts, _ = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=110)
    st = S1t.wit.vtxinwit[0].scriptWitness.stack
    st[st.index(head0.state)] = covenants.head_state(bridge.bid, sha(b"another root"), 0)
    add("NEG settlement that claims another state for the head", S1t, S1ts, "EQUALVERIFY")
    S1c, S1cs, _ = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=110)
    S1c.vout[-1].scriptPubKey = CScript(bytes([0x6a, 33]) + bytes(33))
    ws["sponsor"].sign_input(S1c, S1cs, len(S1cs) - 1)
    add("NEG change scriptPubKey of 35 B (P is carried into the next two settlements)", S1c, S1cs, "VERIFY")
    # deposits with R below 2·T_op are never collectable (review M-4), whichever leaf spends them
    for Rd, expect in ((R - 1, "VERIFY"), (R, "pass")):
        d, _, dep = bridge.deposit_tx(ws["carol"], C, 50_000, R=Rd)
        du = utxo_of(d, 0)
        _, tr, _ = side.run(bridge.bid, bal0, 0, recs((du, dep)), [], OPB)
        S, Ss, _ = bridge.settle_tx(tr, [du], [], ws["sponsor"], height=110)
        add(f"{'NEG' if expect != 'pass' else 'control:'} settlement collects a deposit with R = {Rd} "
            f"(2·T_op = {R})", S, Ss, expect)
    d, _, dep = bridge.deposit_tx(ws["carol"], C, 50_000, R=1 << 31 | R)
    du = utxo_of(d, 0)
    _, tr, _ = side.run(bridge.bid, bal0, 0, recs((du, dep)), [], OPB)
    S, Ss, _ = bridge.settle_tx(tr, [du], [], ws["sponsor"], height=110)
    add("NEG settlement collects a deposit with R = 2^31 | 2·T_op (refundable at once: BIP 68's disable flag)",
        S, Ss, "VERIFY")
    # genesis is parsed at the first settlement: an input with a scriptSig (a P2SH-wrapped segwit coin) would
    # make every later settlement fail, after this one had collected deposits
    gb = transactions.Bridge(T_op=3, K=4)
    gcoin = ws["creator"].take()
    gb.inst = covenants.Instance(gcoin.outpoint36, gb.op_pk, 3, 4)
    gb.bid = gb.inst.bid
    gst = covenants.head_state(gb.bid, side.root(bal0), 0)
    gtx = transactions.mk([(gcoin, 0xffffffff)], [(10_000, gb.inst.head_info(gst).scriptPubKey), (0, ws["creator"].spk)])
    gtx.vin[0].scriptSig = CScript([bytes.fromhex("0020") + bytes(32)])
    gb.head = transactions.Head(gst, utxo_of(gtx, 0), gtx, None, b"", 0, 0, bal0)
    d, _, dep = gb.deposit_tx(ws["carol"], C, 50_000, R=R)
    du = utxo_of(d, 0)
    _, tr, _ = side.run(gb.bid, bal0, 0, recs((du, dep)), [], OPB)
    S, Ss, _ = gb.settle_tx(tr, [du], [], ws["sponsor"], height=110)
    add("NEG first settlement of a genesis with a scriptSig (P2SH-wrapped segwit coin)", S, Ss, "EQUALVERIFY")
    # a genesis head with the right script tree under another internal key (its creator could spend it by key path)
    # fails at the first settlement, not at the second (review 5)
    kb = transactions.Bridge(T_op=3, K=4)
    kcoin = ws["creator"].take()
    kb.inst = covenants.Instance(kcoin.outpoint36, kb.op_pk, 3, 4)
    kb.bid = kb.inst.bid
    kst = covenants.head_state(kb.bid, side.root(bal0), 0)
    honest = kb.inst.head_info(kst)

    def c2(item):
        return [c2(i) for i in item] if isinstance(item, list) else (*item, LEAF_VERSION_0XC2)
    keyed = taproot_construct(ws["creator"].pk, [c2(kb.inst.head_leaves), lambda _: state_node(covenants.TAG_HEAD, sha(kst))])
    assert keyed.merkle_root == honest.merkle_root and keyed.scriptPubKey != honest.scriptPubKey
    ktx = transactions.mk([(kcoin, 0xffffffff)], [(10_000, keyed.scriptPubKey), (0, ws["creator"].spk)])
    kb.head = transactions.Head(kst, utxo_of(ktx, 0), ktx, None, b"", 0, 0, bal0)
    kb.head_info = lambda: keyed
    _, tr, _ = side.run(kb.bid, bal0, 0, [], [], OPB)
    S, Ss, _ = kb.settle_tx(tr, [], [], ws["sponsor"], height=110)
    add("NEG first settlement of a genesis whose head has another internal key", S, Ss, "EQUALVERIFY")
    # an instance in which the root of one tree has its top bit clear fails at the first settlement, whichever tree it
    # is, before a state node can sort above that root and lock the output it is in
    for k, tree in enumerate(("head", "deposit", "request", "certificate")):
        lb = transactions.Bridge(T_op=3, K=4)
        lcoin = ws["creator"].take()
        lb.inst = low_root_instance(k, lcoin.outpoint36, lb.op_pk, side.root(bal0))
        lb.bid = lb.inst.bid
        lst = covenants.head_state(lb.bid, side.root(bal0), 0)
        ltx = transactions.mk([(lcoin, 0xffffffff)], [(10_000, lb.inst.head_info(lst).scriptPubKey), (0, ws["creator"].spk)])
        lb.head = transactions.Head(lst, utxo_of(ltx, 0), ltx, None, b"", 0, 0, bal0)
        _, tr, _ = side.run(lb.bid, bal0, 0, [], [], OPB)
        S, Ss, _ = lb.settle_tx(tr, [], [], ws["sponsor"], height=110)
        add(f"NEG first settlement of an instance whose {tree} tree's root has its top bit clear", S, Ss, "EQUALVERIFY")
    bridge.advance(S1, *adv1)

    # S2: after T_op without a settlement anyone settles; alice's request is honoured, mallory's rejected
    rqa = side.make_request(bridge.bid, A, 20_000)
    rqm = side.make_request(bridge.bid, acct("mallory"), 1_000_000)
    ra, ras = bridge.request_tx(ws["alice"], rqa, bond=1_000)
    rm, rms = bridge.request_tx(ws["mallory"], rqm, bond=1_000)
    rua, rum = utxo_of(ra, 0), utxo_of(rm, 0)
    bal2, tr2, res2 = side.run(bridge.bid, bal1, 1, [], recs((rua, rqa), (rum, rqm)), OPB)
    assert res2 == [True, False] and tr2.payouts == [(20_000, b"\x51\x20" + A)]
    S2, S2s, adv2 = bridge.settle_tx(tr2, [], [rua, rum], ws["mallory"], height=113, mode="any", side=bal2)
    add("S2 settle_any by a third party after T_op: 1 request honoured, 1 rejected", S2, S2s)
    S2e, S2es, _ = bridge.settle_tx(tr2, [], [rua, rum], ws["mallory"], height=112, mode="any",
                                    head_nseq=bridge.T_op - 1)
    add("NEG settle_any before T_op", S2e, S2es, "UNSATISFIED_LOCKTIME")
    S2c, S2cs, _ = bridge.settle_tx(tr2, [], [rua, rum], ws["sponsor"], height=113)
    S2c.vout[1].scriptPubKey = ws["sponsor"].spk
    ws["sponsor"].sign_input(S2c, S2cs, len(S2cs) - 1)
    add("NEG payout redirected to the sponsor (outputs no longer match wd_hash)", S2c, S2cs, "EQUALVERIFY")
    # a program that pays out less than it takes from the head cannot leak the difference to the change
    bug = dataclasses.replace(tr2, wd_total=tr2.wd_total + 1_000, new_value=tr2.new_value - 1_000)
    S2b, S2bs, _ = bridge.settle_tx(bug, [], [rua, rum], ws["sponsor"], height=113)
    add("NEG program bug: head lowered by 1,000 sat more than the payouts carry", S2b, S2bs, "NUMEQUALVERIFY")
    b2 = transactions.Bridge(3, 4)
    b2.inst, b2.bid, b2.head = bridge.inst, bridge.bid, head0
    S2x, S2xs, _ = b2.settle_tx(tr1, [du1, du2], [], ws["mallory"], height=110, mode="any",
                                proof=b2.proof_items(tr2))
    add("NEG settlement with the proof of another transition", S2x, S2xs, "SCHNORR_SIG")
    bridge.advance(S2, *adv2)

    # S3: the operator censors bob's request; K blocks later anyone settles it (proof-only exit)
    d3, _, dep3 = bridge.deposit_tx(ws["carol"], C, 100_000, R=R)
    du3 = utxo_of(d3, 0)
    rqb = side.make_request(bridge.bid, B, 150_000)
    rb, _ = bridge.request_tx(ws["bob"], rqb, bond=covenants.REQ_MIN)
    rub = utxo_of(rb, 0)
    bal3, tr3, res3 = side.run(bridge.bid, bal2, 2, recs((du3, dep3)), recs((rub, rqb)), OPB)
    assert res3 == [True]
    S3, S3s, adv3 = bridge.settle_tx(tr3, [du3], [rub], ws["mallory"], height=120, mode="forced", side=bal3)
    add("S3 settle_forced by a third party: bob's K-block-old request, plus a deposit (lineage through S2, S1)", S3, S3s)
    S3y, S3ys, _ = bridge.settle_tx(tr3, [du3], [rub], ws["mallory"], height=120, mode="forced", req_age=bridge.K - 1)
    add("NEG settle_forced with a request younger than K", S3y, S3ys, "VERIFY")
    for bit, what in ((22, "time-based"), (31, "disabled")):
        S3t, S3ts, _ = bridge.settle_tx(tr3, [du3], [rub], ws["mallory"], height=120, mode="forced",
                                        req_age=1 << bit | bridge.K)
        add(f"NEG settle_forced with a {what} request lock (nSequence bit {bit}, low bits = K)", S3t, S3ts, "VERIFY")
    S3v, S3vs, _ = bridge.settle_tx(tr3, [du3], [rub], ws["mallory"], height=120, mode="forced", version=1)
    add("NEG settle_forced in a version-1 tx (BIP 68 not enforced; review H-1)", S3v, S3vs, "VERIFY")
    rqs = side.make_request(bridge.bid, B, 1_000)
    rs, _ = bridge.request_tx(ws["mallory"], rqs, bond=covenants.REQ_MIN - 1)
    rus = utxo_of(rs, 0)
    _, trs, _ = side.run(bridge.bid, bal2, 2, [], recs((rus, rqs)), OPB)
    S3s_, S3ss, _ = bridge.settle_tx(trs, [], [rus], ws["mallory"], height=120, mode="forced")
    add("NEG settle_forced with a bond below REQ_MIN (review M-2)", S3s_, S3ss, "VERIFY")
    _, tr0, _ = side.run(bridge.bid, bal2, 2, recs((du3, dep3)), [], OPB)
    S3n, S3ns, _ = bridge.settle_tx(tr0, [du3], [], ws["mallory"], height=120, mode="forced")
    S3n.vin[-1].nSequence = bridge.K       # an aged sponsor sits where the first request would be
    ws["mallory"].sign_input(S3n, S3ns, len(S3ns) - 1)
    add("NEG settle_forced without a request (aged sponsor at the first request index)", S3n, S3ns, "VERIFY")
    bridge.advance(S3, *adv3)

    # Shared verifier (SPEC §5.1): one V certifies the claims of two bridges, two of them consecutive settlements of
    # one bridge, and pays each a certificate; each settlement spends its certificate instead of carrying a proof
    other = transactions.Bridge(T_op=3, K=4, operator_label="operator 2")
    obal0 = {acct("creator"): 20_000}
    og, ogs = other.genesis(ws["creator"], side.root(obal0), 20_000, side.state_bytes(obal0), side=obal0)
    add("second bridge: genesis", og, ogs)
    d7, _, dep7 = bridge.deposit_tx(ws["alice"], A, 60_000, R=R)
    du7 = utxo_of(d7, 0)
    bal4, trA, _ = side.run(bridge.bid, bal3, 3, recs((du7, dep7)), [], OPB)
    d6, _, dep6 = other.deposit_tx(ws["bob"], B, 70_000, R=R)
    du6 = utxo_of(d6, 0)
    obal1, trB1, _ = side.run(other.bid, obal0, 0, recs((du6, dep6)), [], OPB)
    rqo = side.make_request(other.bid, B, 30_000)
    ro, _ = other.request_tx(ws["bob"], rqo, bond=covenants.REQ_MIN)
    ruo = utxo_of(ro, 0)
    obal2, trB2, reso = side.run(other.bid, obal1, 1, [], recs((ruo, rqo)), OPB)
    assert reso == [True]
    prover = transactions.Prover()
    Gv, Gvs = prover.funding_tx(ws["sponsor"], 50_000)
    add("prover funds a VSPK (G_v)", Gv, Gvs)
    CR, CRo = bridge.inst.cert_root, other.inst.cert_root    # each bridge has its own certificate root
    foreign = (sha(b"a claim of another bridge"), sha(b"its certificate root"))
    claims = [(bridge.claim(trA), CR), (other.claim(trB1), CRo), (other.claim(trB2), CRo), foreign]
    V, Vs = prover.verifier_tx(Gv, claims, ws["sponsor"].spk)
    add("V (verify4): 4 claims of 3 bridges, 4 certificates", V, Vs)
    cert = lambda vout: (V, Gv, vout, prover.pk)  # noqa: E731
    for m in (1, 32):
        Vk, Vks = prover.verifier_tx(Gv, [(sha(b"claim %d" % j), CR) for j in range(m)], ws["sponsor"].spk)
        add(f"V (verify{m}): {m} certificate{'s' if m > 1 else ''}", Vk, Vks)
    Vb, Vbs = prover.verifier_tx(Gv, claims, ws["sponsor"].spk, proof=[transactions.prove(sha(b"another journal"))])
    add("NEG V with the proof of another journal", Vb, Vbs, "SCHNORR_SIG")
    vinfo = covenants.v_info(prover.pk)

    def resign_v(tx, spent, sk):
        tx.wit.vtxinwit[0].scriptWitness.stack[1] = sign_schnorr(
            sk, transactions.script_sighash(tx, spent, 0, vinfo, "verify4"), aux=bytes(32))
    Vm, Vms = prover.verifier_tx(Gv, claims, ws["mallory"].spk)
    resign_v(Vm, Vms, covenants.key("mallory")[0])
    add("NEG V signed by someone other than the prover", Vm, Vms, "SCHNORR_SIG")
    Vv, Vvs = prover.verifier_tx(Gv, claims, ws["sponsor"].spk)
    Vv.vout[0].nValue += 1
    Vv.vout[-1].nValue -= 1
    resign_v(Vv, Vvs, prover.sk)
    add("NEG V pays a certificate other than CERT_VALUE", Vv, Vvs, "NUMEQUALVERIFY")

    SA, SAs, advA = bridge.settle_tx(trA, [du7], [], ws["mallory"], height=125, mode="any", side=bal4, cert=cert(0))
    add("SA settle_any_shared: a deposit, with V's certificate instead of a proof", SA, SAs)
    SAo, SAos, _ = bridge.settle_tx(trA, [du7], [], ws["mallory"], height=125, mode="any")
    add("control: SA's transition with its own (stand-in) proof, settle_any", SAo, SAos)
    SAx, SAxs, _ = bridge.settle_tx(trA, [du7], [], ws["sponsor"], height=125, cert=cert(1))
    add("NEG shared settlement with another settlement's certificate", SAx, SAxs, "EQUALVERIFY")
    # a forged certificate: mallory pays the certificate output herself, from a coin that is no VSPK
    mc = ws["mallory"].take()
    Gm = transactions.mk([(mc, 0xffffffff)], [(40_000, ws["mallory"].spk), (0, ws["mallory"].spk)])
    transactions.finalize(Gm, [mc.txout()], ws["mallory"], 0, 1.0, lambda t: None)
    F = transactions.mk([(utxo_of(Gm, 0), 0xffffffff)],
                        [(covenants.CERT_VALUE, bridge.inst.cert_spk(bridge.claim(trA))), (0, ws["mallory"].spk)])
    transactions.finalize(F, [utxo_of(Gm, 0).txout()], ws["mallory"], 0, 1.0, lambda t: None)
    SAf, SAfs, _ = bridge.settle_tx(trA, [du7], [], ws["mallory"], height=125, cert=(F, Gm, 0, ws["mallory"].pk))
    add("NEG forged certificate (paid by a transaction that spends no VSPK)", SAf, SAfs, "EQUALVERIFY")
    # the prover puts an unproven claim's certificate on V's change, which V's leaf does not check
    trA2 = dataclasses.replace(trA, beneficiary=acct("mallory"))
    V2, _ = prover.verifier_tx(Gv, [foreign], bridge.inst.cert_spk(bridge.claim(trA2)))
    SAc, SAcs, _ = bridge.settle_tx(trA2, [du7], [], ws["mallory"], height=125, cert=(V2, Gv, 1, prover.pk))
    add("NEG shared settlement with a certificate on V's change (an unproven claim)", SAc, SAcs, "VERIFY")
    # nobody can burn a certificate: it is spent only beside a head at input 0
    mc2, mc3, hA = ws["mallory"].take(), ws["mallory"].take(), bridge.claim(trA)
    Bc = transactions.mk([(mc2, 0xffffffff), (utxo_of(V, 0), 0xffffffff), (mc3, 0xffffffff)], [(0, ws["mallory"].spk)])
    Bcs = [mc2.txout(), utxo_of(V, 0).txout(), mc3.txout()]

    def bwit(t):
        t.wit.vtxinwit[1].scriptWitness.stack = transactions.leaf_witness(bridge.inst.cert_info(hA), "with_head",
                                                                         bridge.head.state, hA)
        ws["mallory"].sign_input(t, Bcs, 0)
    transactions.finalize(Bc, Bcs, ws["mallory"], 2, 1.0, bwit)
    add("NEG certificate spent without its settlement (no head at input 0)", Bc, Bcs, "EQUALVERIFY")
    bridge.advance(SA, *advA)
    SB1, SB1s, advB1 = other.settle_tx(trB1, [du6], [], ws["sponsor"], height=125, side=obal1, cert=cert(1))
    add("SB1 settle_op_shared: the second bridge, same V", SB1, SB1s)
    other.advance(SB1, *advB1)
    SB2, SB2s, advB2 = other.settle_tx(trB2, [], [ruo], ws["mallory"], height=129, mode="forced", side=obal2,
                                       cert=cert(2))
    add("SB2 settle_forced_shared: the next settlement of that bridge, same V", SB2, SB2s)
    other.advance(SB2, *advB2)
    _, trB3, _ = side.run(other.bid, obal2, 2, [], [], OPB)
    SB3, SB3s, _ = other.settle_tx(trB3, [], [], ws["sponsor"], height=130)
    add("SB3 settle_op after two shared settlements (grandparent SB1 spent a certificate)", SB3, SB3s)

    # D-35: S must parse as the grandparent of a later settlement (§4.3): at most PMAX payouts, and a sponsor with an
    # empty scriptSig. Crafted transitions (the stand-in signs any pi) exercise the leaves, not a side system.
    def crafted(n_payouts):
        h = bridge.head
        pays = [(transactions.DUST, b"\x51\x20" + sha(b"payout %d" % i)) for i in range(n_payouts)]
        total = sum(a for a, _ in pays)
        return transactions.Transition(h.state[32:64], sha(b"crafted %d" % h.seq), h.utxo.value, h.utxo.value - total,
                                       h.seq, sha(b""), sha(b""),
                                       sha(transactions.payouts_blob(pays)) if pays else bytes(32), total, b"", OPB,
                                       pays, b"", b"")
    PMAX = covenants.PMAX
    assert bridge.head.utxo.value > (PMAX + 2) * transactions.DUST
    S5x, S5xs, _ = bridge.settle_tx(crafted(PMAX + 1), [], [], ws["sponsor"], height=130)
    add(f"NEG {PMAX + 1} payouts: 253 outputs would not parse as a later grandparent (D-35)", S5x, S5xs, "VERIFY")
    S5l, S5ls, _ = bridge.settle_tx(crafted(0), [], [], ws["sponsor"], height=130)
    S5ls[-1] = CTxOut(S5ls[-1].nValue, CScript([OP_DROP, OP_1]))   # a legacy sponsor coin, spent with a scriptSig
    S5l.vin[-1].scriptSig = CScript([OP_1])
    S5l.wit.vtxinwit[-1].scriptWitness.stack = []
    add("NEG sponsor with a non-empty scriptSig: S would not parse as a later grandparent (D-35)", S5l, S5ls, "EQUALVERIFY")
    S5, S5s, adv5 = bridge.settle_tx(crafted(PMAX), [], [], ws["sponsor"], height=130)
    add(f"settlement with PMAX = {PMAX} payouts (252 outputs)", S5, S5s)
    bridge.advance(S5, *adv5)
    S6, S6s, adv6 = bridge.settle_tx(crafted(0), [], [], ws["sponsor"], height=131)
    add("next settlement (parent: the PMAX-payout settlement)", S6, S6s)
    bridge.advance(S6, *adv6)
    S7, S7s, adv7 = bridge.settle_tx(crafted(0), [], [], ws["sponsor"], height=132)
    add("the one after (grandparent: the PMAX-payout settlement, 252 outputs)", S7, S7s)
    bridge.advance(S7, *adv7)

    # covenant copy: a fake head under the same leaves collects a real deposit (lineage)
    mal = {acct("mallory"): 1_000_000}
    fake_state = covenants.head_state(bridge.bid, side.root(mal), 0)
    mcoin = ws["mallory"].take()
    fake_g = transactions.mk([(mcoin, 0xffffffff)], [(1_000_000, bridge.inst.head_info(fake_state).scriptPubKey),
                                                      (0, ws["mallory"].spk)])
    transactions.finalize(fake_g, [mcoin.txout()], ws["mallory"], 0, 1.0, lambda t: None)
    fb = transactions.Bridge(3, 4)
    fb.inst, fb.bid = bridge.inst, bridge.bid
    fb.head = transactions.Head(fake_state, utxo_of(fake_g, 0), fake_g, None, b"", 0, 0)
    d4, _, dep4 = bridge.deposit_tx(ws["carol"], C, 100_000, R=R)
    du4 = utxo_of(d4, 0)
    _, trf, _ = side.run(fb.bid, mal, 0, recs((du4, dep4)), [], OPB)
    S4, S4s, _ = fb.settle_tx(trf, [du4], [], ws["mallory"], height=200, mode="any")
    add("NEG covenant copy collects a real deposit (lineage)", S4, S4s, "EQUALVERIFY")

    # refunds: a deposit after R, a request bond after 2K (review M-1). No signature: anyone sends the refund, with
    # a sponsor for the fee; the leaf runs as input 0 and pins output 0 to the record's refund script (D-43)
    carol, mallory = bytes(ws["carol"].spk), bytes(ws["mallory"].spk)
    RD, RDs = bridge.refund_tx(du4, dep4, carol, ws["mallory"], R=R)
    add("deposit refund after R, sent by a third party", RD, RDs)
    RDe, RDes = bridge.refund_tx(du4, dep4, carol, ws["sponsor"], R=R - 1)
    add("NEG deposit refund before R", RDe, RDes, "UNSATISFIED_LOCKTIME")
    RDo, RDos = bridge.refund_tx(du4, dep4, mallory, ws["mallory"], R=R)
    add("NEG deposit refund paid to another script", RDo, RDos, "EQUALVERIFY")

    def resign(tx, spent, w):
        w.sign_input(tx, spent, len(spent) - 1)
        return tx, spent
    RDl, RDls = bridge.refund_tx(du4, dep4, carol, ws["mallory"], R=R)
    RDl.vout[0].nValue -= 1
    RDl.vout[1].nValue += 1
    add("NEG deposit refund that pays 1 sat less than the deposit", *resign(RDl, RDls, ws["mallory"]), "EVAL_FALSE")
    RDx, RDxs = bridge.refund_tx(du4, dep4, carol, ws["mallory"], R=R)
    RDx.vout.reverse()
    add("NEG deposit refund whose refund output is not output 0", *resign(RDx, RDxs, ws["mallory"]), "EQUALVERIFY")
    # a refund is input 0. Otherwise two refunds to one script would both count output 0, and the second coin
    # would leave as change
    d5, _, dep5 = bridge.deposit_tx(ws["carol"], C, 60_000, R=R)
    du5 = utxo_of(d5, 0)
    sp = ws["sponsor"].take(2_000)
    RD2 = transactions.mk([(du4, R), (du5, R), (sp, transactions.NONFINAL)],
                          [(max(du4.value, du5.value), carol), (min(du4.value, du5.value) + 1_500, ws["mallory"].spk)])
    RD2s = [du4.txout(), du5.txout(), sp.txout()]
    for j, dep in enumerate((dep4, dep5)):
        RD2.wit.vtxinwit[j].scriptWitness.stack = leaf_witness(bridge.inst.dep_info(dep), "refund", dep)
    add("NEG two deposit refunds, one refund output, the other deposit to mallory: the second is not input 0",
        *resign(RD2, RD2s, ws["sponsor"]), "NUMEQUALVERIFY")
    # a record is a node of its output's script tree: the control block must end in it
    dep4m = transactions.make_dep(bridge.bid, C, mallory, R)
    RDm, RDms = bridge.refund_tx(du4, dep4m, mallory, ws["mallory"], R=R)
    add("NEG deposit refund to another script: another record with its node in the control block", RDm, RDms,
        "WITNESS_PROGRAM_MISMATCH")
    RDn, RDns = bridge.refund_tx(du4, dep4m, mallory, ws["mallory"], R=R)
    RDn.wit.vtxinwit[0].scriptWitness.stack[-1] = leaf_witness(bridge.inst.dep_info(dep4), "refund")[-1]
    add("NEG deposit refund to another script: another record under the deposit's control block", RDn, RDns, "EQUALVERIFY")
    rqc = side.make_request(bridge.bid, C, 5_000, refund_spk=carol)
    rc, _ = bridge.request_tx(ws["carol"], rqc, bond=covenants.REQ_MIN)
    ruc = utxo_of(rc, 0)
    RF, RFs = bridge.req_refund_tx(ruc, rqc, carol, ws["mallory"])
    add("request bond refund after 2K blocks, sent by a third party", RF, RFs)
    RFe, RFes = bridge.req_refund_tx(ruc, rqc, carol, ws["sponsor"], age=2 * bridge.K - 1)
    add("NEG request bond refund before 2K blocks", RFe, RFes, "UNSATISFIED_LOCKTIME")
    RFm, RFms = bridge.req_refund_tx(ruc, rqc, mallory, ws["mallory"])
    add("NEG request bond refund paid to another script", RFm, RFms, "EQUALVERIFY")
    # review 6: a refundable deposit or bond as the sponsor of a settlement, which pays its refund script at the
    # sponsor's index. Without the index check the head's payout satisfies the refund leaf and the change takes
    # the coin. Three payouts, so the stand-in transition is one no proof of the example program exists for; the
    # leaves do not know that
    other = transactions.Bridge(T_op=3, K=4, operator_label="operator of another instance")
    other.genesis(ws["creator"], side.root(bal0), 10_000, side.state_bytes(bal0), side=bal0)
    d6, _, dep6 = other.deposit_tx(ws["carol"], C, 60_000, R=R)
    h, pays = bridge.head, [(70_000, carol)]
    trp = transactions.Transition(h.state[32:64], sha(b"a state"), h.utxo.value, h.utxo.value - 70_000, h.seq, sha(b""),
                                  sha(b""), sha(transactions.payouts_blob(pays)), 70_000, b"", OPB, pays, b"", b"")
    SP, SPs, _ = bridge.settle_tx(trp, [], [], ws["sponsor"], height=140)
    add("control: a settlement that pays carol 70k at output 1", SP, SPs)
    for what, coin, info, rec, age in (("deposit", du5, bridge.inst.dep_info(dep5), dep5, R),
                                       ("request bond", ruc, bridge.inst.req_info(rqc), rqc, 2 * bridge.K),
                                       ("deposit to another instance", utxo_of(d6, 0), other.inst.dep_info(dep6), dep6, R)):
        ST = transactions.mk([(h.utxo, SP.vin[0].nSequence), (coin, age)],
                             [(o.nValue, o.scriptPubKey) for o in SP.vout[:-1]] + [(coin.value - 1_000, ws["mallory"].spk)])
        ST.wit.vtxinwit[0].scriptWitness.stack = SP.wit.vtxinwit[0].scriptWitness.stack
        ST.wit.vtxinwit[1].scriptWitness.stack = leaf_witness(info, "refund", rec)
        add(f"NEG carol's refundable {what} as the sponsor of that settlement, its value to mallory", ST,
            [SPs[0], coin.txout()], "NUMEQUALVERIFY")

    res = measure_txs([(tx, sp) for _, tx, sp, _ in cases])
    ok_all = True
    rows = []
    for (label, tx, sp, expect), r in zip(cases, res):
        got = r.get("error", "pass")
        ok = got == expect
        # policy: every passing transaction has only non-dust outputs (OP_RETURN aside)
        dust = [o.nValue for o in tx.vout if o.scriptPubKey[:1] != b"\x6a" and o.nValue < transactions.DUST]
        ok &= expect != "pass" or not dust
        ok_all &= ok
        rows.append({"case": label, "expect": expect, "got": got, "ok": ok, "weight": tx.get_weight(),
                     "varops": r.get("varops"), "budget": r.get("budget"), "n_in": len(tx.vin), "n_out": len(tx.vout)})
        print(f"{'ok' if ok else 'XX'} {label[:80]:80} {got:22} {tx.get_weight():7} WU "
              f"{str(r.get('varops')):>11} / {r.get('budget')}")
    out = {"side_system": "example (tests/example_side_system.py)", "req_len": covenants.REQ_LEN, "leaf_sizes": bridge.inst.leaf_sizes(),
           "cases": rows, "all_ok": ok_all}
    (REPO / "measurements").mkdir(exist_ok=True)
    (REPO / "measurements/offline_bridge.json").write_text(json.dumps(out, indent=1) + "\n")
    print(f"{len(cases)} cases:", "ALL OK" if ok_all else "MISMATCH")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
