#!/usr/bin/env python3
"""Offline check of the Shielded CSV module (branch `shielded-csv`, docs/notes/shielded-csv.md) on gsr-bridge/v1.

A lifecycle with the framework's covenants switched to the module (covenants.use_module): genesis, deposits minted
to two accounts, payments and a burn, forced nullifiers and a forced burn certified by a shared verifier V (honoured
and rejected), the operator claiming its fees and bonds, a freeze, a rescue and a lone rescue_shared, freeze_request
and the request refund at REQ_LEN 407. Every spend is checked with gsr-net's consensus code (the vector runner),
with the stand-in verifier in the settlement. Then the programs' refusals (the client step's and the settlement's:
double spends, inflation, forged and unfinalized coins, stolen fees and mints, a dishonest operator's witness,
replays), a reorg that voids a transaction (the no-op), the DA replay, and every program input run again in the
guests (`csv-host exec-step`, `exec-settle`, executor only) against the native result.
Writes measurements/shielded_csv_offline.json.

  python3 bridge/runs/test_shielded.py
"""
import copy
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
BRIDGE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BRIDGE)]
import covenants  # noqa: E402
import shielded as S  # noqa: E402
import transactions  # noqa: E402
import csv_wallet  # noqa: E402
import peg  # noqa: E402
from gsrlib import HERE, measure_txs, sha  # noqa: E402
from peg import DUST, BatchRejected  # noqa: E402
from transactions import Utxo, nowit, utxo_of  # noqa: E402
from test_framework.key import sign_schnorr  # noqa: E402

covenants.use_module(S)
HOST = BRIDGE / "zkproof/target/release/csv-host"
CASES = BRIDGE / "zkproof/build/cases/shielded"
cases, prog, settle_inputs, step_inputs = [], [], [], []

_native, _run_step = S.native, S.run_step


def recording_native(raw):
    out = _native(raw)
    settle_inputs.append((raw, out))
    return out


def recording_step(raw):
    out = _run_step(raw)
    step_inputs.append((raw, out))
    return out


S.native, S.run_step = recording_native, recording_step


def add(label, tx, spent, expect="pass"):
    cases.append((label, tx, spent, expect))


def check(label, ok, **extra):
    prog.append({"check": label, "ok": bool(ok), **extra})


def reset(w, held):
    """A wallet back to no account, holding these coins (a test going back to an earlier root)."""
    w.states, w.confirmed, w.dropped, w.next_key, w.held, w.mints = [], -1, [], 1, list(held), []


def fake_coin(w, value, tag):
    w.coins.append(Utxo(sha(tag.encode()).hex(), 0, value, bytes(w.spk)))


def l1_wallets():
    ws = {}
    for n in ("creator", "alice", "bob", "carol", "dave", "sponsor", "mallory"):
        ws[n] = transactions.Wallet("L1 csv " + n)
        for k in range(20):
            fake_coin(ws[n], 2_000_000, f"csv {n}-{k}")
    return ws


def settle_error(bid, st, value, seq, batch, **kw):
    try:
        if kw:
            out = S.native(S.encode(bid, st, value, seq, batch, **kw)[0])
            return None if out["ok"] else out["error"]
        S.run_program(bid, st, value, seq, batch)
        return None
    except BatchRejected as e:
        return str(e)


def rejects(label, bid, st, value, seq, batch, want, **kw):
    err = settle_error(bid, st, value, seq, batch, **kw)
    check(f"settlement refuses: {label}", err is not None and want in err, error=err)


def step_rejects(label, raw, want):
    out = S.run_step(raw)
    check(f"step refuses: {label}", not out["ok"] and want in out["error"], error=out.get("error"))


def needs_forged_receipt(label, raw, real):
    """The step runs natively, but one of the receipts it needs is for an out root no step produced."""
    out = S.run_step(raw)
    claims = [bytes.fromhex(j) for _, j in out.get("claims", [])]
    check(f"step needs a receipt nobody has: {label}", out["ok"] and any(j not in real for j in claims),
          error=out.get("error"))


def main():
    ws = l1_wallets()
    ids = json.loads(subprocess.run([str(HOST), "ids"], capture_output=True, text=True, check=True).stdout)
    STEP = bytes.fromhex(ids["csv_step"])
    bridge = transactions.Bridge(0, T_op=3, T_freeze=6, K=4)
    g, gs = bridge.genesis(ws["creator"], S.CsvState(STEP, covenants.VERIFY_ROOT))
    add("genesis (330-sat anchor, empty module root)", g, gs)
    bid = bridge.bid
    W = {n: csv_wallet.Wallet(n, bid, STEP, prover="native") for n in ("alice", "bob", "carol", "dave", "operator", "mallory")}
    real = set()          # journals of the steps that exist (each has a receipt when proven)
    chain = []            # (deps, bonds, da, beneficiary, value) of each settlement, for the replay

    def pay(w, st, outs, fee, **kw):
        nf, coins, fee_h, _ = W[w].pay(st, outs, fee, **kw)
        real.add(S.journal(STEP, W[w].pending["held"].out_root))
        return nf, coins, fee_h

    def settle(tr, deps, reqs, wallet, mode, new_state, height, label, bonds=()):
        S_, Ss, adv = bridge.settle_tx(tr, deps, reqs, ws[wallet], height=height, mode=mode, new_tree=new_state)
        add(label, S_, Ss)
        chain.append(([(u.outpoint36, u.value, tr.dep_blob[100 * j:100 * (j + 1)]) for j, u in enumerate(deps)],
                      list(bonds), tr.da, tr.beneficiary, tr.new_value))
        bridge.advance(S_, *adv)
        for w in W.values():
            w.scan(new_state)
            w.confirm(new_state)
        return S_, Ss

    # ---- batch 1: two deposits, minted to alice's and bob's addresses
    d1, d1s, dep1 = bridge.deposit_tx(ws["alice"], W["alice"].address(), 200_000, R=5)
    d2, d2s, dep2 = bridge.deposit_tx(ws["bob"], W["bob"].address(), 150_000, R=5)
    add("deposit (alice; the record's recipient is her address)", d1, d1s)
    du1, du2 = utxo_of(d1, 0), utxo_of(d2, 0)
    ben1 = W["operator"].address()
    b1 = S.Batch(deposits=[(du1.outpoint36, du1.value, dep1), (du2.outpoint36, du2.value, dep2)], beneficiary=ben1)
    s0 = bridge.head.tree
    s1, tr1 = S.run_program(bid, s0, bridge.head.utxo.value, bridge.head.seq, b1)
    check("batch 1: two mints, DA is the two empty counts (2 B)", s1.mint_count == 2 and len(tr1.da) == 2, da=len(tr1.da))
    settle(tr1, [du1, du2], [], "sponsor", "op", s1, 110, "S1 settlement (operator; 2 deposits minted)")

    # ---- batch 2: alice pays carol 50k (new account from her mint), bob burns 30k to his L1 address
    bob_dest, alice_dest, dave_dest = (bytes(ws[n].spk) for n in ("bob", "alice", "dave"))
    nfA, (coinAC,), feeA = pay("alice", s1, [(W["carol"].address(), 50_000)], 1_000)
    W["carol"].receive(coinAC)
    nfB, (coinB,), feeB = pay("bob", s1, [(S.burn_address(bid, bob_dest), 30_000)], 1_000)
    burnB = S.BurnIn(30_000, coinB.idx, coinB.partial, bob_dest, coinB.path)
    check("the operator's check passes alice's and bob's hand-offs", S.vet_handoff(bid, s1, nfA, feeA, None, feeA.out_root) == []
          and S.vet_handoff(bid, s1, nfB, feeB, burnB, feeB.out_root) == [])
    vets = [("a forged signature", S.vet_handoff(bid, s1, (nfA[0], bytes(64), nfA[2]), feeA, None, feeA.out_root), "signature"),
            ("a burn to a non-standard destination", S.vet_handoff(bid, s1, nfB, feeB, S.replace(burnB, dest=b"\x6a\x01\x00"),
                                                                    feeB.out_root), "non-standard burn"),
            ("a burn below dust", S.vet_handoff(bid, s1, nfB, feeB, S.replace(burnB, amount=DUST - 1), feeB.out_root),
             "non-standard burn"),
            ("a fee label that is not in the receipt's out root", S.vet_handoff(bid, s1, nfA, feeA, None, feeB.out_root),
             "not in the receipt's out root"),
            ("bob's fee handed with alice's nullifier", S.vet_handoff(bid, s1, nfA, feeB, None, feeB.out_root),
             "not this nullifier's transaction's"),
            ("a nullifier key in a pending forced request", S.vet_handoff(bid, s1, nfA, feeA, None, feeA.out_root,
                                                                            taken={S.key_id(nfA[0])}), "already used")]
    for label, bad, want in vets:
        check(f"the operator's check refuses {label}", any(want in b for b in bad), problems=bad)
    ben2 = W["operator"].address()
    b2 = S.Batch(nullifiers=[nfA, nfB], burns=[burnB], beneficiary=ben2)
    s2, tr2 = S.run_program(bid, s1, bridge.head.utxo.value, bridge.head.seq, b2)
    check("batch 2: two nullifiers (48 B each) and one burn (6 B): DA 104 B", len(tr2.da) == 104, da=len(tr2.da))
    check("batch 2 pays bob's burn: 30k to his L1 address", tr2.payouts == [(30_000, bob_dest)], payouts=tr2.payouts)
    check("batch 2 verifies bob's step receipt (one claim)", tr2.claims == [(STEP, S.journal(STEP, coinB.out_root))])
    S2p, S2ps, _ = bridge.settle_tx(tr2, [], [], ws["sponsor"], height=111, mode="op", new_tree=s2)
    S2p.vout[1].nValue -= 1_000
    S2p.vout[-1].nValue += 1_000
    ws["sponsor"].sign_input(S2p, S2ps, len(S2p.vin) - 1)
    add("NEG S2 burn payout cut by 1,000 sat", S2p, S2ps, "EQUALVERIFY")
    settle(tr2, [], [], "sponsor", "op", s2, 111, "S2 settlement (operator; 2 payments, bob's burn paid)")
    for f in (feeA, feeB):
        W["operator"].receive(S.replace(f, rand=W["operator"].rands[ben2]))
    check("carol's coin is final after S2 (nullifier in the tree, root in the history)", W["carol"].final(s2, coinAC))
    check("alice's and bob's new states are final", W["alice"].state is not None and W["bob"].state is not None)
    check("balances: alice 149k, carol 50k, bob 119k", (W["alice"].balance(s2), W["carol"].balance(s2), W["bob"].balance(s2))
          == (149_000, 50_000, 119_000))
    w2 = csv_wallet.Wallet.from_json(json.loads(json.dumps(W["alice"].to_json())))
    check("the wallet file (JSON) round-trips alice's account", w2.state == W["alice"].state and w2.balance(s2) == 149_000
          and w2.to_json() == W["alice"].to_json())
    check("receivers see no empty slot: an empty slot is a hash of the sender's randomness, so a path shows nothing "
          "of how many coins the transaction has", not set(coinAC.path) & set(S.EMPTY[:S.OUT_DEPTH])
          and S.ZERO not in S.step_input(STEP, s1, W["alice"].A, S.IdxTree(), S.Step(("new", W["alice"].A), [],
                                                                                      sha(b"k"), [], 0, sha(b"r")))[3][0])

    # ---- the settlement's refusals, on s2
    v2, q2 = bridge.head.utxo.value, bridge.head.seq
    rejects("alice's nullifier published again", bid, s2, v2, q2, S.Batch(nullifiers=[nfA], beneficiary=ben2), "key present")
    twin = W["alice"]
    nfX, _, _ = pay("alice", s2, [(W["dave"].address(), 10_000)], 0, rand=sha(b"twin 1"))
    twin.drop_pending()
    nfY, _, _ = pay("alice", s2, [(W["mallory"].address(), 10_000)], 0, rand=sha(b"twin 2"))
    twin.drop_pending()
    rejects("double spend: two transactions of alice's one state in a batch", bid, s2, v2, q2,
            S.Batch(nullifiers=[nfX, nfY], beneficiary=ben2), "nullifier 1: key present")
    rejects("a nullifier signed by someone else (mallory, for alice's key)", bid, s2, v2, q2,
            S.Batch(nullifiers=[(nfX[0], sign_schnorr(W["mallory"].key(0)[0], S.nullify_msg(bid, nfX[2]), aux=bytes(32)), nfX[2])],
                    beneficiary=ben2), "bad nullifier signature")
    rejects("a nullifier signed for another bridge", bid, s2, v2, q2,
            S.Batch(nullifiers=[(nfX[0], sign_schnorr(twin.key(twin.k)[0], S.nullify_msg(sha(b"other"), nfX[2]), aux=bytes(32)), nfX[2])],
                    beneficiary=ben2), "bad nullifier signature")
    rejects("bob's burn paid again", bid, s2, v2, q2, S.Batch(burns=[burnB], beneficiary=ben2), "key present")
    nfC, (coinC,), _ = pay("carol", s2, [(S.burn_address(bid, bytes(ws["carol"].spk)), 20_000)], 0)
    W["carol"].drop_pending()
    burnC = S.BurnIn(20_000, coinC.idx, coinC.partial, bytes(ws["carol"].spk), coinC.path)
    rejects("a burn whose nullifier is not published", bid, s2, v2, q2, S.Batch(burns=[burnC], beneficiary=ben2),
            "burn's nullifier missing")
    check("the same burn passes with its nullifier in the batch's DA",
          settle_error(bid, s2, v2, q2, S.Batch(nullifiers=[nfC], burns=[burnC], beneficiary=ben2)) is None)
    raw_more, _ = S.encode(bid, s2, v2, q2, S.Batch(nullifiers=[nfC], burns=[S.replace(burnC, amount=25_000)], beneficiary=ben2))
    out_more = S.native(raw_more)
    check("a burn of 20k claimed as 25k needs a receipt nobody has (the label's out root differs)",
          out_more["ok"] and bytes.fromhex(out_more["claims"][0][1]) not in real)
    rejects("a burn to a non-standard destination", bid, s2, v2, q2,
            S.Batch(nullifiers=[nfC], burns=[S.replace(burnC, dest=b"\x6a\x01\x00")], beneficiary=ben2), "non-standard burn")
    rejects("operator gives a wrong low leaf for a nullifier", bid, s2, v2, q2, S.Batch(nullifiers=[nfC], beneficiary=ben2),
            "wrong low leaf", lows=[(s2.nf.low(S.key_id(nfC[0])) + 1) % s2.nf.count])
    rejects("operator names the wrong leaf as a burn's nullifier", bid, s2, v2, q2,
            S.Batch(nullifiers=[nfC], burns=[burnC], beneficiary=ben2), "burn's nullifier missing", burn_locs=[1])

    # ---- the client step's refusals, on s2 (carol holds her 50k coin, alice her state)
    C, A = W["carol"], W["alice"]

    def raw_of(w, st, step, spent=None):
        return S.step_input(STEP, st, w.A, w.spent if spent is None else spent, step)[0]
    ca = C.address()
    step_rejects("inflation: 50k in, 50,001 out", raw_of(C, s2, S.Step(("new", C.A), [coinAC], C.key(1)[1], [(0, ca, 50_001)], 0, sha(b"i"))),
                 "outputs exceed inputs")
    stolen = S.replace(coinAC, rand=sha(b"guess"))
    needs_forged_receipt("mallory spends carol's coin (her own account, a guessed randomness)",
                         raw_of(W["mallory"], s2, S.Step(("new", W["mallory"].A), [stolen], W["mallory"].key(1)[1],
                                                        [(0, W["mallory"].address(), 50_000)], 0, sha(b"m"))), real)
    needs_forged_receipt("a forged coin (1 BTC, carol's address)", raw_of(C, s2, S.Step(
        ("new", C.A), [S.replace(coinAC, amount=100_000_000)], C.key(1)[1], [(0, ca, 100_000_000)], 0, sha(b"f"))), real)
    try:
        S.step_input(STEP, s1, C.A, C.spent, S.Step(("new", C.A), [coinAC], C.key(1)[1], [(0, ca, 50_000)], 0, sha(b"u")))
        unfinal = False
    except (KeyError, AssertionError):
        unfinal = True
    check("a coin before its settlement has no nullifier path (the wallet cannot build the step)", unfinal)
    fake_fin = S.step_input(STEP, s2, C.A, C.spent, S.Step(("new", C.A), [coinAC], C.key(1)[1], [(0, ca, 50_000)], 0, sha(b"v")))[0]
    loc = s2.nf.index[S.pad(coinAC.partial.id)]
    off = fake_fin.find(S.u32(loc) + s2.nf.open[loc][0]) + 36
    bad = fake_fin[:off] + b"\xff" * 32 + fake_fin[off + 32:]
    step_rejects("a coin with a forged nullifier leaf (its next pointer changed)", bad, "nullifier not in the root")
    sib = fake_fin.rfind(s2.nf.t.witness([loc])[0][2])
    step_rejects("a coin with a forged sibling in the nullifier multi-proof", fake_fin[:sib] + bytes(32) + fake_fin[sib + 32:],
                 "nullifier not in the root")
    # the coin spent twice by one account: carol spends it, then again from her new state
    nfC1, _, _ = pay("carol", s2, [(ca, 49_000)], 1_000)
    s3x, _ = S.run_program(bid, s2, v2, q2, S.Batch(nullifiers=[nfC1], beneficiary=ben2))
    C.confirm(s3x)
    twice = C._key(s3x, coinAC) in C._spent_keys() and all(csv_wallet.coin_id(h) != csv_wallet.coin_id(coinAC) for h in C.unspent(s3x))
    step_rejects("carol's coin spent a second time (in her spent set)", S.step_input(
        STEP, s3x, C.A, C.spent, S.Step(("state", C.state), [coinAC], C.key(C.k + 1)[1], [], 0, sha(b"w")))[0], "key present")
    sp_raw = S.step_input(STEP, s3x, C.A, S.IdxTree(), S.Step(("state", C.state), [coinAC], C.key(C.k + 1)[1], [], 0, sha(b"w")))[0]
    step_rejects("carol's coin spent a second time (an empty spent set instead of hers)", sp_raw, "spent set witness")
    check("her wallet drops the coin (its key is in her spent set)", twice)
    reset(C, [coinAC])   # back to s2 for the lifecycle
    # the wallet's acceptance of a coin: the label recomputed from the coin's fields must be in the out root the
    # receipt proves (here the native stand-in for csv-host verify-step: the journal is one a step produced)
    verify = csv_wallet.verify_receipt
    csv_wallet.verify_receipt = lambda receipt, j: j in real

    def wallet_refuses(label, f, want):
        try:
            f()
            err = None
        except csv_wallet.WalletError as e:
            err = str(e)
        check(f"wallet refuses: {label}", err is not None and want in err, error=err)
    wallet_refuses("carol's 50k coin claimed as 1 BTC", lambda: C.receive(S.replace(coinAC, amount=100_000_000), "receipt"),
                   "the receipt does not prove this coin")
    wallet_refuses("the coin at another index than its slot", lambda: C.receive(
        S.replace(coinAC, idx=(coinAC.idx + 1) % S.MAX_COINS), "receipt"), "malformed coin")
    wallet_refuses("carol's coin handed to mallory", lambda: W["mallory"].receive(coinAC, "receipt"), "not to one of")
    check("the same coin received twice counts once", C.receive(coinAC, "receipt") is False and C.balance(s2) == 50_000)
    csv_wallet.verify_receipt = verify
    step_rejects("a fee label claimed by carol (the fee address is the operator's)", raw_of(C, s2, S.Step(
        ("new", C.A), [S.replace(feeA, rand=sha(b"carol"))], C.key(1)[1], [(0, ca, 1_000)], 0, sha(b"x"))), "fee for another account")
    mintA = S.Mint(du1.outpoint36, du1.value, sha(b"guess"), 0)
    step_rejects("alice's mint claimed by mallory", raw_of(W["mallory"], s2, S.Step(
        ("new", W["mallory"].A), [mintA], W["mallory"].key(1)[1], [(0, ca, 1_000)], 0, sha(b"y"))), "mint not in the root")
    step_rejects("alice's mint spent again by alice", raw_of(A, s2, S.Step(
        ("state", A.state), [S.Mint(du1.outpoint36, du1.value, A.mints[0].rand, 0)], A.key(A.k + 1)[1], [], 0, sha(b"z"))),
        "key present")
    step_rejects("a nullifier key reused for the next state", raw_of(A, s2, S.Step(
        ("state", A.state), [], A.key(A.k)[1], [], 0, sha(b"k"))), "nullifier key reused")
    step_rejects("a noop of alice's state while its root is in the history", raw_of(A, s2, S.Step(
        ("noop", ([A.state], None)), [], A.key(A.k + 1)[1], [], 0, sha(b"n")), spent=S.IdxTree()), "t's root is in the history")

    # ---- batch 3 (settle_any): forced requests at REQ_LEN 407
    Dv = W["dave"]
    nfCD, (coinCD,), _ = pay("carol", s2, [(Dv.address(), 20_000)], 500)
    Dv.receive(coinCD)
    nfAB, (coinAB,), _ = pay("alice", s2, [(S.burn_address(bid, alice_dest), 40_000)], 0)
    nfBB, (coinBB,), _ = pay("bob", s2, [(S.burn_address(bid, bob_dest), 15_000)], 0)   # forced in batch 4
    a_pk = ws["alice"].pk
    rq = []

    def req_tx(wallet, req, bond):
        t, ts, r = bridge.request_raw_tx(ws[wallet], req, bond)
        return t, ts, r
    r_carol = S.nullify_request(bid, ws["carol"].pk, nfCD[0], nfCD[1], nfCD[2])
    t1, t1s, _ = req_tx("carol", r_carol, 6_000)
    add("request: carol forces her nullifier (407 B record)", t1, t1s)
    r_mal = S.nullify_request(bid, ws["mallory"].pk, nfCD[0], bytes(64), sha(b"mallory's commitment"))
    t2, _, _ = req_tx("mallory", r_mal, covenants.REQ_MIN)
    r_alice_nf = S.nullify_request(bid, a_pk, nfAB[0], nfAB[1], nfAB[2])
    t3, _, _ = req_tx("alice", r_alice_nf, covenants.REQ_MIN)
    # alice's forced burn: a shared verifier V certifies her burn step's claim; V's change is the request
    pv = transactions.Prover("alice's prover")
    cr = S.reclaim_root(a_pk)
    h = sha(STEP + S.journal(STEP, coinAB.out_root))
    r_burn = S.burn_request(bid, a_pk, alice_dest, 40_000, coinAB.idx, coinAB.partial, coinAB.path, 0, None, pv.pk, 0, cr)
    gv, gvs = pv.funding_tx(ws["alice"], 8_000)
    add("G_v (alice funds her verifier key)", gv, gvs)
    V, Vs = pv.verifier_tx(gv, [(h, cr)], covenants.req_spk(r_burn))
    add("V certifies alice's burn step; its change is the forced burn request", V, Vs)
    # replays and junk
    gv2, _ = pv.funding_tx(ws["alice"], 8_000)
    V2, _ = pv.verifier_tx(gv2, [(h, cr)], covenants.req_spk(r_burn[:111] + r_burn[111:]))
    r_junk = S.burn_request(bid, ws["mallory"].pk, bytes(ws["mallory"].spk), 40_000, coinAB.idx, coinAB.partial, coinAB.path, 0,
                            None, pv.pk, 0, cr)
    cj = utxo_of(t2, 1)          # a burn request created by an ordinary transaction (mallory's change), not by V
    t_junk = transactions.mk([(cj, 0xffffffff)], [(covenants.REQ_MIN, covenants.req_spk(r_junk)), (0, ws["mallory"].spk)])
    transactions.finalize(t_junk, [cj.txout()], ws["mallory"], 0, 1.0, lambda t: None)
    r_wrongcr = S.burn_request(bid, a_pk, alice_dest, 40_000, coinAB.idx, coinAB.partial, coinAB.path, 0, None, pv.pk, 0, sha(b"cr"))
    gv3, _ = pv.funding_tx(ws["alice"], 8_000)
    V3, _ = pv.verifier_tx(gv3, [(h, cr)], covenants.req_spk(r_wrongcr))
    r_replay = r_alice_nf
    t4, _, _ = req_tx("alice", r_replay, covenants.REQ_MIN)
    reqs = [
        (t1, r_carol, None), (t2, r_mal, None), (t3, r_alice_nf, None),
        (V, r_burn, (nowit(V), b"", nowit(gv))),
        (t_junk, r_junk, (nowit(t_junk), b"", nowit(t2))), (V3, r_wrongcr, (nowit(V3), b"", nowit(gv3))),
        (V2, r_burn, (nowit(V2), b"", nowit(gv2))), (t4, r_replay, None),
    ]
    rus, b3reqs = [], []
    for t, r, chain_ in reqs:
        vout = len(t.vout) - 1 if t in (V, V2, V3) else 0
        u = utxo_of(t, vout)
        rus.append(u)
        b3reqs.append((u.outpoint36, u.value, r, chain_))
    ben3 = W["operator"].address()
    b3 = S.Batch(requests=b3reqs, beneficiary=ben3)
    s3, tr3 = S.run_program(bid, s2, bridge.head.utxo.value, bridge.head.seq, b3)
    want = ["honoured", "rejected", "honoured", "honoured", "rejected", "rejected", "rejected", "rejected"]
    check("requests: carol's and alice's nullifiers and alice's forced burn honoured; a bad signature, a burn not "
          "created by V, a wrong certificate root, the burn again and the nullifier again rejected",
          tr3.request_results == want, got=tr3.request_results)
    check("the forced burn is paid: 40k to alice's L1 address", tr3.payouts == [(40_000, alice_dest)], payouts=tr3.payouts)
    check("the bonds are one mint to the beneficiary", s3.mints[-1] == (bytes(36), sum(u.value for u in rus), ben3))
    rejects("operator claims carol's fresh nullifier is present (aux at another leaf)", bid, s2, bridge.head.utxo.value,
            bridge.head.seq, S.Batch(requests=b3reqs[:1], beneficiary=ben3), "wrong low leaf",
            auxs=[dict(nf=1, burn=0, log=None)])
    rejects("operator hands a wrong V for the forced burn", bid, s2, bridge.head.utxo.value, bridge.head.seq,
            S.Batch(requests=[(b3reqs[3][0], b3reqs[3][1], r_burn, (nowit(V2), b"", nowit(gv2)))], beneficiary=ben3),
            "X is not the request's transaction")
    S3e, S3es, _ = bridge.settle_tx(tr3, [], rus, ws["mallory"], height=113, mode="any", new_tree=s3, head_nseq=bridge.T_op - 1)
    add("NEG settle_any before T_op", S3e, S3es, "UNSATISFIED_LOCKTIME")
    settle(tr3, [], rus, "mallory", "any", s3, 113, "S3 settlement (settle_any; 8 forced requests, 3 honoured, 1 burn paid)",
           bonds=[u.value for u in rus])
    check("dave's coin from carol is final after S3 (her forced nullifier)", Dv.final(s3, coinCD))

    # ---- batch 4: the operator claims both fees and the bonds, and burns them to its L1 address
    Op = W["operator"]
    op_dest = bytes(ws["sponsor"].spk)
    total_op = Op.balance(s3)
    nfO, (coinO,), _ = pay("operator", s3, [(S.burn_address(bid, op_dest), total_op)], 0)
    ben4 = Op.address()
    # bob forces a burn made against s2 (its root is leaf 2 of the log now), by a transaction T that spends V's change
    pvb = transactions.Prover("bob's prover")
    crb = S.reclaim_root(ws["bob"].pk)
    hb = sha(STEP + S.journal(STEP, coinBB.out_root))
    r_bb = S.burn_request(bid, ws["bob"].pk, bob_dest, 15_000, coinBB.idx, coinBB.partial, coinBB.path, s3.epoch_of[coinBB.partial.r_init],
                          0, pvb.pk, 0, crb)
    gvb, _ = pvb.funding_tx(ws["bob"], 8_000)
    Vb, Vbs = pvb.verifier_tx(gvb, [(hb, crb)], ws["bob"].spk)
    add("V certifies bob's burn step; its change goes to bob", Vb, Vbs)
    cv = utxo_of(Vb, 1)
    Tb = transactions.mk([(cv, 0xffffffff)], [(covenants.REQ_MIN, covenants.req_spk(r_bb)), (0, ws["bob"].spk)])
    transactions.finalize(Tb, [cv.txout()], ws["bob"], 0, 1.0, lambda t: None)
    add("T: bob spends V's change into the forced burn request", Tb, [cv.txout()])
    tnb, _, _ = bridge.request_raw_tx(ws["bob"], S.nullify_request(bid, ws["bob"].pk, *nfBB), covenants.REQ_MIN)
    ru4 = [utxo_of(tnb, 0), utxo_of(Tb, 0)]
    b4 = S.Batch(nullifiers=[nfO], burns=[S.BurnIn(total_op, coinO.idx, coinO.partial, op_dest, coinO.path)],
                 requests=[(ru4[0].outpoint36, ru4[0].value, S.nullify_request(bid, ws["bob"].pk, *nfBB), None),
                           (ru4[1].outpoint36, ru4[1].value, r_bb, (nowit(Tb), nowit(Vb), nowit(gvb)))], beneficiary=ben4)
    s4, tr4 = S.run_program(bid, s3, bridge.head.utxo.value, bridge.head.seq, b4)
    check("the operator's fees (2k) and bonds come out as one burn", total_op == 2_000 + sum(u.value for u in rus)
          and tr4.payouts[0] == (total_op, op_dest), total=total_op)
    check("bob's forced burn via T (r_init leaf 2 of the log) is honoured and paid 15k",
          tr4.request_results == ["honoured", "honoured"] and tr4.payouts[1] == (15_000, bob_dest), got=tr4.request_results)
    r_bad_k = r_bb[:330] + S.u32(1) + r_bb[334:]
    check("the same burn naming the wrong log index is rejected", S.run_program(bid, s3, bridge.head.utxo.value,
          bridge.head.seq, S.replace(b4, requests=[b4.requests[0], (b4.requests[1][0], b4.requests[1][1], r_bad_k,
                                                                      b4.requests[1][3])]))[1].request_results
          == ["honoured", "rejected"])
    settle(tr4, [], ru4, "sponsor", "op", s4, 120, "S4 settlement (the operator burns its fees and bonds; bob's forced burn)",
           bonds=[u.value for u in ru4])

    # ---- a reorg voids dave's transaction: the no-op
    vA = bridge.head.utxo.value
    nfDx, (coinDx,), _ = pay("dave", s4, [(C.address(), 5_000)], 0)
    sA, _ = S.run_program(bid, s4, vA, bridge.head.seq, S.Batch(nullifiers=[nfDx], beneficiary=ben4))
    Dv.confirm(sA)
    t_state = Dv.state                         # the state dave's next transaction t spends; t works against sA
    nfT, (coinT,), _ = pay("dave", sA, [(C.address(), 3_000)], 0)
    S1 = Dv.pending["held"]                    # t's new state
    sB, _ = S.run_program(bid, s4, vA, bridge.head.seq, S.Batch(nullifiers=[nfDx], beneficiary=sha(b"other settler")))
    check("the fork: two settlements of the same batch with different beneficiaries give different roots",
          sA.root() != sB.root())
    sB2, _ = S.run_program(bid, sB, vA, bridge.head.seq + 1, S.Batch(nullifiers=[nfT], beneficiary=ben4))
    check("in history B t's nullifier is published but its root is not: dave's wallet does not take t's state",
          not Dv.confirm(sB2))
    step_rejects("carol spends dave's 3k coin from t (t's root is not in this history)", S.step_input(
        STEP, sB2, C.A, S.IdxTree(), S.Step(("new", C.A), [S.replace(coinT, rand=C.rands[coinT.addr])], C.key(1)[1],
                                            [(0, ca, 3_000)], 0, sha(b"t")))[0], "root not in the history")
    step_rejects("dave spends t's state normally", S.step_input(
        STEP, sB2, Dv.A, Dv._tree(Dv.pending["keys"]), S.Step(("state", S1), [], Dv.key(Dv.k + 2)[1], [], 0, sha(b"t2")))[0],
        "root not in the history")
    rolled = copy.deepcopy(Dv)
    rolled.confirm(sB)
    check("in history B before t's nullifier is republished, t is void and unpublished: the wallet rolls back to "
          "the state t spent", rolled.status(sB)[0] == "ready" and rolled.state == t_state and rolled.balance(sB) == 15_000,
          status=rolled.status(sB), bal=rolled.balance(sB))
    noop_raw = S.step_input(STEP, sB2, Dv.A, Dv.spent, S.Step(("noop", ([S1], t_state)), [], Dv.key(Dv.k + 2)[1], [], 0,
                                                              sha(b"noop")))[0]
    step_rejects("the no-op where t's nullifier is not published (history B before it)",
                 noop_raw.replace(sB2.root_obj().enc(), sB.root_obj().enc()), "nullifier path")
    pre_noop = Dv.k
    nfN = Dv.noop(sB2)[0]
    out_noop = step_inputs[-1][1]
    noop_at = {"no-op over one void transaction": len(step_inputs) - 1}
    check("dave proves the no-op in history B: his balance is the one before t (15k), with t's 3k back",
          out_noop["ok"] and out_noop["bal"] == t_state.essence.bal == 15_000 and Dv.k == pre_noop + 1,
          error=out_noop.get("error"), bal=out_noop.get("bal"))
    sB3, _ = S.run_program(bid, sB2, vA, bridge.head.seq + 2, S.Batch(nullifiers=[nfN], beneficiary=ben4))
    check("the no-op's nullifier settles, and dave's wallet takes the no-op's state", Dv.confirm(sB3)
          and Dv.balance(sB3) == 15_000, bal=Dv.balance(sB3))

    # ---- a reorg replaces two settlements in a row (sA and the next): bob's two transactions are void but
    # republished, and his first void state is not final, so only a no-op over both gets his balance back
    Bx = copy.deepcopy(W["bob"])
    S0, bal0 = Bx.state, Bx.balance(s4)
    nf1 = Bx.pay(sA, [(C.address(), 1_000)], 0)[0]
    xA2, _ = S.run_program(bid, sA, vA, bridge.head.seq + 1, S.Batch(nullifiers=[nf1], beneficiary=ben4))
    Bx.confirm(xA2)
    nf2 = Bx.pay(xA2, [(C.address(), 1_000)], 0)[0]
    xA3, _ = S.run_program(bid, xA2, vA, bridge.head.seq + 2, S.Batch(nullifiers=[nf2], beneficiary=ben4))
    Bx.confirm(xA3)
    S1x, S2x = Bx.states[-2]["held"], Bx.states[-1]["held"]
    yB2, _ = S.run_program(bid, sB, vA, bridge.head.seq + 1, S.Batch(nullifiers=[nf1, nf2], beneficiary=sha(b"watcher")))
    check("history B republishes both of bob's transactions, whose roots it does not have",
          Bx.status(yB2)[0] == "noop" and not Bx.final(yB2, S1x) and not Bx.final(yB2, S2x), status=Bx.status(yB2))
    step_rejects("the one-level no-op back to bob's first void state (it is not final)", S.step_input(
        STEP, yB2, Bx.A, Bx._tree(Bx.states[-2]["keys"]), S.Step(("noop", ([S2x], S1x)), [], Bx.key(Bx.next_key)[1], [],
                                                                 0, sha(b"n1")))[0], "root not in the history")
    nfN2 = Bx.noop(yB2)[0]
    out_n2 = step_inputs[-1][1]
    noop_at["no-op over two void transactions"] = len(step_inputs) - 1
    check("bob's no-op over both void transactions goes back to his state before them",
          out_n2["ok"] and out_n2["bal"] == S0.essence.bal, error=out_n2.get("error"))
    yB3, _ = S.run_program(bid, yB2, vA, bridge.head.seq + 2, S.Batch(nullifiers=[nfN2], beneficiary=ben4))
    check("the no-op settles; bob's balance is the one before the two transactions", Bx.confirm(yB3)
          and Bx.balance(yB3) == bal0, bal=Bx.balance(yB3), want=bal0)

    # ---- DA replay: the module root from the chain alone
    st = S.CsvState(STEP, covenants.VERIFY_ROOT)
    for deps, bonds, da, ben, value in chain:
        st = S.apply_da(st, bid, deps, bonds, da, ben, value)
    check("DA replay from genesis rebuilds the head's module root", st.root() == bridge.head.tree.root())
    check("genesis DA names the step image and VERIFY_ROOT (66 B)", len(bridge.genesis_da) == 66
          and bridge.genesis_da[:32] == STEP)

    # ---- forced request -> freeze_request; request refund
    r9 = S.nullify_request(bid, ws["bob"].pk, nfC[0], nfC[1], nfC[2])
    rq9, _, _ = bridge.request_raw_tx(ws["bob"], r9, covenants.REQ_MIN)
    u9 = utxo_of(rq9, 0)
    F9, F9s, _ = bridge.freeze_request_tx(u9, r9, ws["bob"], age=3)
    add("NEG freeze_request before K blocks", F9, F9s, "VERIFY")
    F10, F10s, _ = bridge.freeze_request_tx(u9, r9, ws["bob"], age=4)
    add("freeze_request after K blocks (407 B request)", F10, F10s)
    RF, RFs = bridge.req_refund_tx(u9, r9, ws["bob"].sk, bob_dest)
    add("request refund after 2K blocks (the record's refund key)", RF, RFs)
    RFm, RFms = bridge.req_refund_tx(u9, r9, ws["mallory"].sk, bytes(ws["mallory"].spk))
    add("NEG request refund signed by someone else", RFm, RFms, "SCHNORR_SIG")

    # ---- freeze after timeout; rescue: dave and alice burn, a rescuer pays both
    FZ, FZs, _ = bridge.freeze_timeout_tx(ws["sponsor"], height=126)
    add("freeze_timeout (F = the module root)", FZ, FZs)
    fz = transactions.FrozenPool(bid, bridge.head.tree.copy(), {(0, 0): utxo_of(FZ, 0)})
    sf = fz.tree
    reset(Dv, [coinCD])
    nfD, (coinD,), _ = pay("dave", sf, [(S.burn_address(bid, dave_dest), 20_000)], 0)
    A.drop_pending()
    nfA2, (coinA2,), _ = pay("alice", sf, [(S.burn_address(bid, alice_dest), 9_000)], 0)
    seq = covenants.RESCUE_SEQ
    rb = S.Batch(nullifiers=[nfD, nfA2], burns=[S.BurnIn(20_000, coinD.idx, coinD.partial, dave_dest, coinD.path),
                                              S.BurnIn(9_000, coinA2.idx, coinA2.partial, alice_dest, coinA2.path)],
                 beneficiary=sha(b"rescuer"))
    fs1, rtr = S.run_program(bid, sf, fz.utxos[(0, 0)].value, seq, rb)
    X, Xs = transactions.rescue_tx(fz, rtr, ws["sponsor"])
    add("rescue 1 (two burns paid from F; F' keeps the rest)", X, Xs)
    Xp, Xps = transactions.rescue_tx(fz, rtr, ws["sponsor"])
    Xp.vout[1].nValue -= 1_000
    Xp.vout[-1].nValue += 1_000
    ws["sponsor"].sign_input(Xp, Xps, 1)
    add("NEG rescue payout cut by 1,000 sat", Xp, Xps, "EQUALVERIFY")
    _, wrong_seq = S.run_program(bid, sf, fz.utxos[(0, 0)].value, bridge.head.seq, rb)
    Xq, Xqs = transactions.rescue_tx(fz, wrong_seq, ws["sponsor"])
    add("NEG rescue with a head settlement's proof (seq != ffffffff)", Xq, Xqs, "SCHNORR_SIG")
    transactions.apply_rescue(fz, X, fs1)
    rejects("rescue: dave's burn again", bid, fs1, fz.utxos[(0, 0)].value, seq,
            S.Batch(burns=rb.burns[:1], beneficiary=sha(b"rescuer")), "key present")
    # a lone leaver by rescue_shared: bob burns 10k, the rescue certified by a shared V
    nfBo, (coinBo,), _ = pay("bob", fs1, [(S.burn_address(bid, bob_dest), 10_000)], 0)
    rb2 = S.Batch(nullifiers=[nfBo], burns=[S.BurnIn(10_000, coinBo.idx, coinBo.partial, bob_dest, coinBo.path)],
                  beneficiary=sha(b"rescuer"))
    fs2, rtr2 = S.run_program(bid, fs1, fz.utxos[(0, 0)].value, seq, rb2)
    pv2 = transactions.Prover("csv rescue prover")
    gvr, _ = pv2.funding_tx(ws["creator"], 50_000)
    Vr, Vrs = pv2.verifier_tx(gvr, [(covenants.claim(peg.pi_of(bid, rtr2.th())), covenants.CERT_ROOT),
                                    (sha(b"another bridge's claim"), covenants.CERT_ROOT)], ws["creator"].spk)
    add("V certifies bob's rescue and another bridge's claim", Vr, Vrs)
    X3, X3s = transactions.rescue_tx(fz, rtr2, ws["sponsor"], cert=(Vr, gvr, 0, pv2.pk), config=bridge.config)
    add("rescue_shared: bob's 10k burn alone, with V's certificate", X3, X3s)
    X3w, X3ws = transactions.rescue_tx(fz, rtr2, ws["sponsor"], cert=(Vr, gvr, 1, pv2.pk), config=bridge.config)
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
    guest = []
    for kind, inputs in (("settle", settle_inputs), ("step", step_inputs)):
        for k, (raw, nat) in enumerate(inputs):
            p = CASES / f"{kind}{k:03d}.bin"
            p.write_bytes(raw)
            r = subprocess.run([str(HOST), f"exec-{kind}", str(p)], capture_output=True, text=True)
            g_ok = r.returncode == 0
            g_ = json.loads(r.stdout.strip().splitlines()[-1]) if g_ok else {}
            want_j = nat.get("pi") if kind == "settle" else nat.get("journal")
            same = g_ok == nat["ok"] and (not nat["ok"] or g_["journal"] == want_j)
            guest.append({"input": p.name, "bytes": len(raw), "native_ok": nat["ok"], "guest_ok": g_ok, "same": same,
                          "cycles_user": g_.get("cycles_user"), "cycles_total": g_.get("cycles_total"),
                          "error": nat.get("error")})
    check(f"guests (step {ids['csv_step'][:8]}, settle {ids['csv_settle'][:8]}) agree with the native programs on all "
          f"{len(guest)} inputs", all(x["same"] for x in guest), bad=[x["input"] for x in guest if not x["same"]])
    for c in prog:
        ok_all &= c["ok"]
        print(f"{'ok' if c['ok'] else 'XX'} program: {c['check']}" + ("" if c["ok"] else f"  {c}"))
    leaves = {"settle_op": len(covenants.SETTLE_OP), "settle_any": len(covenants.SETTLE_ANY),
              "freeze_request": len(covenants.FREEZE_REQUEST), "req_with_head": len(covenants.REQ_WITH_HEAD),
              "req_refund": len(covenants.REQ_REFUND), "f_rescue": len(covenants.RESCUE),
              "f_rescue_shared": len(covenants.RESCUE_SHARED)}
    noops = {k: {f: guest[len(settle_inputs) + i][f] for f in ("cycles_user", "cycles_total")} for k, i in noop_at.items()}
    out = {"module": "shielded-csv", "image_ids": ids, "req_len": S.REQ_LEN, "leaf_sizes": leaves, "cases": rows,
           "program_checks": prog, "guest": guest, "noop_cycles": noops, "all_ok": ok_all}
    (HERE.parent / "measurements/shielded_csv_offline.json").write_text(json.dumps(out, indent=1, default=lambda b: b.hex()) + "\n")
    print("ALL OK" if ok_all else "MISMATCH")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
