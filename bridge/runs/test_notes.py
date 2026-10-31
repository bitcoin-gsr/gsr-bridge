#!/usr/bin/env python3
"""Offline check of the notes module (branch `privacy`, docs/notes/notes-module.md) on gsr-bridge/v1.

A lifecycle with the framework's covenants switched to the notes module (covenants.use_module): genesis, deposits
into notes, join-splits with a withdrawal, forced requests (honoured and rejected), a 2-in-2-out join-split, a
freeze, two rescues on the frozen pool and a lone one with a shared verifier's certificate (`rescue_shared`),
freeze_request and the request refund at REQ_LEN 239. Every spend is checked
with gsr-net's consensus code (the vector runner), with the stand-in verifier. Then the program's refusals (double
spends, bad signatures, inflation, forged notes, a dishonest operator's witness), the DA replay, and every program
input run again in the guest (`bridge-host notes-exec`, executor only) against the native result.
Writes measurements/notes_lifecycle.json.

  python3 bridge/runs/test_notes.py
"""
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
BRIDGE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BRIDGE)]
import covenants  # noqa: E402
import notes  # noqa: E402
import transactions  # noqa: E402
from gsrlib import HERE, measure_txs, sha  # noqa: E402
import peg  # noqa: E402
from peg import DUST, BatchRejected  # noqa: E402
from transactions import Utxo, utxo_of  # noqa: E402

covenants.use_module(notes)
D = notes.DEPTH
HOST = BRIDGE / "zkproof/target/release/bridge-host"
CASES = BRIDGE / "zkproof/build/cases/notes"
cases, prog, inputs = [], [], []

_native = notes.native


def recording(raw):
    out = _native(raw)
    inputs.append((raw, out))
    return out


notes.native = recording


def add(label, tx, spent, expect="pass"):
    cases.append((label, tx, spent, expect))


def check(label, ok, **extra):
    prog.append({"check": label, "ok": bool(ok), **extra})


def fake_coin(w, value, tag):
    w.coins.append(Utxo(sha(tag.encode()).hex(), 0, value, bytes(w.spk)))


def wallets():
    ws = {}
    for n in ("creator", "alice", "bob", "carol", "dave", "sponsor", "mallory"):
        ws[n] = transactions.Wallet("L1 notes " + n)
        for k in range(20):
            fake_coin(ws[n], 2_000_000, f"notes {n}-{k}")
    return ws


def rho(tag):
    return sha(b"rho " + tag.encode())


def rejects(label, bid, st, value, seq, batch, want, **kw):
    """The program refuses the batch with `want` in its error."""
    try:
        if kw:
            raw, _ = notes.encode(bid, st, value, seq, batch, **kw)
            out = notes.native(raw)
            err = None if out["ok"] else out["error"]
        else:
            notes.run_program(bid, st, value, seq, batch)
            err = None
    except BatchRejected as e:
        err = str(e)
    check(f"refused: {label}", err is not None and want in err, error=err)


def main():
    ws = wallets()
    A, B, C, Dv, M, OP = (notes.user_key(n) for n in ("alice", "bob", "carol", "dave", "mallory", "operator"))
    bridge = transactions.Bridge(D, T_op=3, T_freeze=6, K=4)
    g, gs = bridge.genesis(ws["creator"], notes.NotesState())
    add("genesis (key path, 330-sat anchor, empty trees)", g, gs)
    bid = bridge.bid
    das = [(b"", bridge.genesis_da, bridge.head.utxo.value)]

    def settle(tr, deps, reqs, wallet, mode, new_state, height):
        S, Ss, adv = bridge.settle_tx(tr, deps, reqs, ws[wallet], height=height, mode=mode, new_tree=new_state)
        return S, Ss, adv

    # ---- batch 1: two deposits into notes; alice pays carol; bob withdraws 30k and pays alice
    na, nb = notes.Note(200_000, A, rho("a0"), 0), notes.Note(150_000, B, rho("b0"), 1)
    d1, d1s, dep1 = bridge.deposit_tx(ws["alice"], na.cm(bid), na.value, R=5)
    d2, d2s, dep2 = bridge.deposit_tx(ws["bob"], nb.cm(bid), nb.value, R=5)
    add("deposit (alice, commitment in the record)", d1, d1s)
    du1, du2 = utxo_of(d1, 0), utxo_of(d2, 0)
    nc, na2 = notes.Note(50_000, C, rho("c0"), 2), notes.Note(150_000, A, rho("a1"), 3)
    nab, nb2 = notes.Note(100_000, A, rho("a2"), 4), notes.Note(20_000, B, rho("b1"), 5)
    bob_dest = bytes(ws["bob"].spk)
    b1 = notes.Batch(deposits=[(du1.outpoint36, du1.value, dep1, na.out()[1:]),
                               (du2.outpoint36, du2.value, dep2, nb.out()[1:])],
                     joinsplits=[notes.joinsplit(bid, [na], [nc.out(), na2.out()]),
                                 notes.joinsplit(bid, [nb], [nab.out(), nb2.out()], wd=30_000, dest=bob_dest)])
    st0 = bridge.head.tree
    s1, tr1 = notes.run_program(bid, st0, bridge.head.utxo.value, bridge.head.seq, b1)
    check("batch 1: DA is 2 nullifiers and 4 commitments (162 B)", len(tr1.da) == 2 + 2 * 16 + 4 * 32, da=len(tr1.da))
    S1, S1s, adv1 = settle(tr1, [du1, du2], [], "sponsor", "op", s1, 110)
    add("S1 settlement (operator; 2 deposits, 2 join-splits, 1 withdrawal)", S1, S1s)
    S1p, S1ps, _ = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=110, mode="op", new_tree=s1)
    S1p.vout[1].nValue -= 1_000
    S1p.vout[-1].nValue += 1_000
    ws["sponsor"].sign_input(S1p, S1ps, len(S1p.vin) - 1)
    add("NEG S1 withdrawal cut by 1,000 sat", S1p, S1ps, "EQUALVERIFY")
    das.append((tr1.dep_blob, tr1.da, tr1.new_value))
    bridge.advance(S1, *adv1)

    # ---- program refusals, on the state after batch 1
    v1, q1 = bridge.head.utxo.value, bridge.head.seq
    nd_ = notes.Note(10_000, Dv, rho("x"))
    rejects("double spend in one batch", bid, s1, v1, q1, notes.Batch(joinsplits=[
        notes.joinsplit(bid, [nc], [nd_.out(), notes.Note(40_000, C, rho("x1")).out()]),
        notes.joinsplit(bid, [nc], [notes.Note(50_000, Dv, rho("x2")).out()])]), "nullifier present")
    rejects("double spend across batches (alice's deposit note again)", bid, s1, v1, q1,
            notes.Batch(joinsplits=[notes.joinsplit(bid, [na], [notes.Note(200_000, A, rho("x3")).out()])]),
            "nullifier present")
    rejects("unsigned join-split", bid, s1, v1, q1,
            notes.Batch(joinsplits=[notes.joinsplit(bid, [nc], [notes.Note(50_000, M, rho("x4")).out()], sign=False)]),
            "bad join-split signature")
    stolen = notes.Note(nc.value, notes.Key(M.sk, C.pk, C.nk), nc.rho, nc.pos)   # mallory knows carol's opening
    rejects("carol's note signed by mallory", bid, s1, v1, q1,
            notes.Batch(joinsplits=[notes.joinsplit(bid, [stolen], [notes.Note(50_000, M, rho("x5")).out()])]),
            "bad join-split signature")
    rejects("inflation (50k in, 50,001 out)", bid, s1, v1, q1,
            notes.Batch(joinsplits=[notes.joinsplit(bid, [nc], [notes.Note(50_001, C, rho("x6")).out()])]),
            "value not conserved")
    rejects("forged note (carol's position, 1 BTC)", bid, s1, v1, q1,
            notes.Batch(joinsplits=[notes.joinsplit(bid, [notes.Note(100_000_000, C, nc.rho, nc.pos)],
                                                    [notes.Note(100_000_000, C, rho("x7")).out()])]),
            "note not in the tree")
    rejects("carol's note with another nullifier key (a second nullifier)", bid, s1, v1, q1,
            notes.Batch(joinsplits=[notes.joinsplit(bid, [notes.Note(nc.value, notes.Key(C.sk, C.pk, M.nk), nc.rho, nc.pos)],
                                                    [notes.Note(50_000, C, rho("x8")).out()])]),
            "note not in the tree")
    rejects("withdrawal below dust", bid, s1, v1, q1,
            notes.Batch(joinsplits=[notes.joinsplit(bid, [nc], [notes.Note(50_000 - 100, C, rho("x9")).out()],
                                                    wd=100, dest=bob_dest)]), "non-standard withdrawal")
    rejects("three inputs", bid, s1, v1, q1,
            notes.Batch(joinsplits=[notes.joinsplit(bid, [nc, na2, nab], [notes.Note(300_000, A, rho("xa")).out()])]),
            "join-split shape")
    d9, _, dep9 = bridge.deposit_tx(ws["dave"], nd_.cm(bid), 20_000, R=5)
    rejects("deposit whose record commits to another note", bid, s1, v1, q1,
            notes.Batch(deposits=[(utxo_of(d9, 0).outpoint36, 20_000, dep9, nd_.out()[1:])]), "deposit commitment")
    low = s1.low(nc.nf(bid))
    rejects("operator gives a wrong low leaf (skips the interval check)", bid, s1, v1, q1,
            notes.Batch(joinsplits=[notes.joinsplit(bid, [nc], [notes.Note(50_000, Dv, rho("xb")).out()])]),
            "nullifier present or wrong low leaf", lows=[[(low + 1) % s1.nf_count]])

    # ---- batch 2 (settle_any by a third party): forced requests at REQ_LEN 239
    carol_dest, alice_dest = bytes(ws["carol"].spk), bytes(ws["alice"].spk)
    rq_c, rq_cs, req_c = bridge.request_raw_tx(ws["carol"], notes.make_request(bid, nc, carol_dest), 1_000)
    rq_m, _, req_m = bridge.request_raw_tx(ws["mallory"], notes.make_request(
        bid, notes.Note(nb2.value, M, nb2.rho, nb2.pos), bytes(ws["mallory"].spk)), covenants.REQ_MIN)
    rq_a, _, req_a = bridge.request_raw_tx(ws["alice"], notes.make_request(bid, na, alice_dest), 1_000)
    add("request (carol, 239 B record)", rq_c, rq_cs)
    ru = [utxo_of(t, 0) for t in (rq_c, rq_m, rq_a)]
    bond = notes.Note(7_000, OP, rho("bond2"))
    b2 = notes.Batch(requests=[(u.outpoint36, u.value, q) for u, q in zip(ru, (req_c, req_m, req_a))],
                     benef=bond.out()[1:])
    s2, tr2 = notes.run_program(bid, s1, bridge.head.utxo.value, bridge.head.seq, b2)
    check("requests: carol honoured, mallory's (bob's note, mallory's key) and alice's (spent note) rejected",
          tr2.request_results == ["honoured", "rejected", "rejected"], got=tr2.request_results)
    check("the bond note is T_rest's beneficiary", tr2.beneficiary == bond.cm(bid))
    honest_low = s1.low(nc.nf(bid))
    wrong = next(i for i in range(s1.nf_count) if i != honest_low)
    rejects("operator claims carol's fresh nullifier is spent (aux at another leaf)", bid, s1,
            bridge.head.utxo.value, bridge.head.seq, b2, "nullifier present or wrong low leaf",
            auxs=[wrong, *notes.plan(bid, s1, b2)[4][1:]])
    S2e, S2es, _ = bridge.settle_tx(tr2, [], ru, ws["mallory"], height=113, mode="any", new_tree=s2,
                                    head_nseq=bridge.T_op - 1)
    add("NEG settle_any before T_op", S2e, S2es, "UNSATISFIED_LOCKTIME")
    S2, S2s, adv2 = settle(tr2, [], ru, "mallory", "any", s2, 113)
    add("S2 settlement (settle_any; 3 forced requests, 1 honoured; bond note)", S2, S2s)
    das.append((tr2.dep_blob, tr2.da, tr2.new_value))
    bridge.advance(S2, *adv2)
    bond.pos = s2.cm_count - 1

    # ---- batch 3: a 2-in-2-out join-split (alice merges two notes, pays dave)
    nd, na3 = notes.Note(240_000, Dv, rho("d0"), bond.pos + 1), notes.Note(10_000, A, rho("a3"), bond.pos + 2)
    b3 = notes.Batch(joinsplits=[notes.joinsplit(bid, [na2, nab], [nd.out(), na3.out()])])
    s3, tr3 = notes.run_program(bid, s2, bridge.head.utxo.value, bridge.head.seq, b3)
    S3, S3s, adv3 = settle(tr3, [], [], "sponsor", "op", s3, 120)
    add("S3 settlement (one 2-in-2-out join-split)", S3, S3s)
    check("2-in-2-out DA is 98 B (2 nullifiers, 2 commitments, 2 counts)", len(tr3.da) == 98, da=len(tr3.da))
    das.append((tr3.dep_blob, tr3.da, tr3.new_value))
    bridge.advance(S3, *adv3)

    # ---- DA replay: the state from the chain alone
    st = notes.NotesState(0)
    for dep_blob, da, value in das[1:]:
        notes.apply_da(st, dep_blob, da, value)
    check("DA replay from genesis rebuilds the head's state root", st.root()[0] == bridge.head.tree.root()[0])

    # ---- forced request -> freeze_request; request refund
    rq9, _, req9 = bridge.request_raw_tx(ws["bob"], notes.make_request(bid, nb2, bob_dest), covenants.REQ_MIN)
    u9 = utxo_of(rq9, 0)
    F9, F9s, _ = bridge.freeze_request_tx(u9, req9, ws["bob"], age=3)
    add("NEG freeze_request before K blocks", F9, F9s, "VERIFY")
    F10, F10s, _ = bridge.freeze_request_tx(u9, req9, ws["bob"], age=4)
    add("freeze_request after K blocks (239 B request)", F10, F10s)
    RF, RFs = bridge.req_refund_tx(u9, req9, B.sk, bob_dest)
    add("request refund after 2K blocks (the note's key)", RF, RFs)
    RFm, RFms = bridge.req_refund_tx(u9, req9, M.sk, bytes(ws["mallory"].spk))
    add("NEG request refund signed by someone else", RFm, RFms, "SCHNORR_SIG")

    # ---- freeze after timeout; rescue: dave withdraws all, bob withdraws 15k and keeps 5k
    FZ, FZs, fst = bridge.freeze_timeout_tx(ws["sponsor"], height=126)
    add("freeze_timeout (F = notes state root)", FZ, FZs)
    fz = transactions.FrozenPool(bid, bridge.head.tree.copy(), {(D, 0): utxo_of(FZ, 0)})
    dave_dest = bytes(ws["dave"].spk)
    nb3 = notes.Note(5_000, B, rho("b3"), fz.tree.cm_count)
    rb = notes.Batch(joinsplits=[notes.joinsplit(bid, [nd], [], wd=240_000, dest=dave_dest),
                                 notes.joinsplit(bid, [nb2], [nb3.out()], wd=15_000, dest=bob_dest)])
    seq = covenants.RESCUE_SEQ
    fs1, rtr = notes.run_program(bid, fz.tree, fz.utxos[(D, 0)].value, seq, rb)
    X, Xs = transactions.rescue_tx(fz, rtr, ws["sponsor"])
    add("rescue 1 (2 withdrawals, 1 change note; F' keeps the rest)", X, Xs)
    Xp, Xps = transactions.rescue_tx(fz, rtr, ws["sponsor"])
    Xp.vout[1].nValue -= 1_000
    Xp.vout[-1].nValue += 1_000
    ws["sponsor"].sign_input(Xp, Xps, 1)
    add("NEG rescue payout cut by 1,000 sat", Xp, Xps, "EQUALVERIFY")
    _, wrong_seq = notes.run_program(bid, fz.tree, fz.utxos[(D, 0)].value, bridge.head.seq, rb)
    Xq, Xqs = transactions.rescue_tx(fz, wrong_seq, ws["sponsor"])
    add("NEG rescue with a head settlement's proof (seq != ffffffff)", Xq, Xqs, "SCHNORR_SIG")
    transactions.apply_rescue(fz, X, fs1)
    rb2 = notes.Batch(joinsplits=[notes.joinsplit(bid, [na3], [], wd=10_000, dest=alice_dest)])
    fs2, rtr2 = notes.run_program(bid, fz.tree, fz.utxos[(D, 0)].value, seq, rb2)
    X2, X2s = transactions.rescue_tx(fz, rtr2, ws["sponsor"])
    add("rescue 2 on F' (alice's 10k)", X2, X2s)
    rejects("rescue: dave's note again", bid, fs1, fz.utxos[(D, 0)].value, seq,
            notes.Batch(joinsplits=[notes.joinsplit(bid, [nd], [], wd=240_000, dest=dave_dest)]), "nullifier present")
    transactions.apply_rescue(fz, X2, fs2)
    check("after the rescues F' holds the anchor, bob's 5k and the 7k bond note",
          fz.utxos[(D, 0)].value == notes.ANCHOR + 5_000 + 7_000, value=fz.utxos[(D, 0)].value)
    # a lone leaver: bob's 5k change note by rescue_shared, with a certificate of a shared V (Q13)
    rb3 = notes.Batch(joinsplits=[notes.joinsplit(bid, [nb3], [], wd=5_000, dest=bob_dest)])
    fs3, rtr3 = notes.run_program(bid, fz.tree, fz.utxos[(D, 0)].value, seq, rb3)
    pv = transactions.Prover("notes rescue prover")
    gv, _ = pv.funding_tx(ws["creator"], 50_000)
    V, Vs = pv.verifier_tx(gv, [(covenants.claim(peg.pi_of(bid, rtr3.th())), covenants.CERT_ROOT),
                                (sha(b"another bridge's claim"), covenants.CERT_ROOT)], ws["creator"].spk)
    add("V certifies bob's rescue and another bridge's claim", V, Vs)
    X3, X3s = transactions.rescue_tx(fz, rtr3, ws["sponsor"], cert=(V, gv, 0, pv.pk), config=bridge.config)
    add("rescue_shared: bob's 5k note alone, with V's certificate", X3, X3s)
    X3w, X3ws = transactions.rescue_tx(fz, rtr3, ws["sponsor"], cert=(V, gv, 1, pv.pk), config=bridge.config)
    add("NEG rescue_shared with another claim's certificate", X3w, X3ws, "EQUALVERIFY")

    # ---- consensus
    res = measure_txs([(tx, sp) for _, tx, sp, _ in cases])
    ok_all, rows = True, []
    for (label, tx, sp, expect), r in zip(cases, res):
        got = r.get("error", "pass")
        ok = got == expect
        ok_all &= ok
        rows.append({"case": label, "expect": expect, "got": got, "ok": ok, "weight": tx.get_weight(),
                     "varops": r.get("varops"), "budget": r.get("budget")})
        print(f"{'ok' if ok else 'XX'} {label[:72]:72} {got:22} {tx.get_weight():7} WU {str(r.get('varops')):>11} / {r.get('budget')}")
        if expect == "pass":
            bad = [o.nValue for o in tx.vout if o.scriptPubKey[:1] != b"\x6a" and o.nValue < DUST]
            if bad:
                ok_all = False
                print(f"XX dust output in {label}: {bad}")

    # ---- native vs guest on every program input
    CASES.mkdir(parents=True, exist_ok=True)
    image = subprocess.run([str(HOST), "notes-id"], capture_output=True, text=True, check=True).stdout.strip()
    guest = []
    for k, (raw, nat) in enumerate(inputs):
        p = CASES / f"notes{k:02d}.bin"
        p.write_bytes(raw)
        r = subprocess.run([str(HOST), "notes-exec", str(p)], capture_output=True, text=True)
        g_ = json.loads(r.stdout.strip().splitlines()[-1])
        same = g_["ok"] == nat["ok"] and (not nat["ok"] or g_["journal"] == nat["pi"])
        guest.append({"input": p.name, "bytes": len(raw), "native_ok": nat["ok"], "guest_ok": g_["ok"], "same": same,
                      "cycles_user": g_.get("cycles_user"), "error": nat.get("error")})
    check(f"guest (image {image[:8]}) agrees with the native program on all {len(guest)} inputs",
          all(x["same"] for x in guest))
    for c in prog:
        ok_all &= c["ok"]
        print(f"{'ok' if c['ok'] else 'XX'} program: {c['check']}" + ("" if c["ok"] else f"  {c}"))
    leaves = {"settle_op": len(covenants.SETTLE_OP), "settle_any": len(covenants.SETTLE_ANY),
              "freeze_request": len(covenants.FREEZE_REQUEST), "req_with_head": len(covenants.REQ_WITH_HEAD),
              "req_refund": len(covenants.REQ_REFUND), "f_rescue": len(covenants.RESCUE)}
    out = {"module": "notes", "image_id": image, "leaf_sizes": leaves, "cases": rows, "program_checks": prog,
           "guest": guest, "all_ok": ok_all}
    (HERE.parent / "measurements/notes_lifecycle.json").write_text(json.dumps(out, indent=1) + "\n")
    print("ALL OK" if ok_all else "MISMATCH")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
