#!/usr/bin/env python3
"""The Shielded CSV module (docs/notes/shielded-csv.md) on regtest with real RISC Zero proofs and no oracle key.

Every client step is proven (`csv-host prove-step`) and handed to its receiver, who verifies the receipt; every
settlement and the rescue are proven (`csv-host prove-settle`) and verified on chain by the settle and rescue leaves
around the real verifier for the settlement image (verifier_leaf.real_verifier); the forced burn's claim is certified
by a shared verifier transaction V around the real verifier for the aggregation image, with an aggregation proof
over the burn's step receipt (`csv-host agg-prove`). All on a private regtest node (gsr-net binary, 0xc2 active,
standard policy):

  genesis; deposits minted to alice and bob (S1); alice pays carol, bob burns to his L1 address (S2, the burn's step
  verified in the settlement guest); the operator stops settling: carol forces her nullifier for a payment to dave,
  alice forces a burn certified by V, and a third party settles both after T_op (S3, settle_any); T_freeze blocks
  without a settlement, freeze_timeout; dave burns the coin from carol, bob burns his state and a coin from alice
  (a step that resolves two receipts), and a rescuer pays both from F (rescue).
  erin uses the wallet CLI (csv_wallet.py) throughout: her deposit is minted in S1; she builds chain.json from the
  node (`chain`) and syncs, pays carol through the JSON hand-offs (the operator checks hers with vet_handoff before
  S2), receives a coin from alice (`receive`), and at the end rebuilds F''s module root from the node alone.

  RAYON_NUM_THREADS=10 python3 bridge/zkproof/regtest_shielded.py

Proofs are cached in bridge/zkproof/build/csv-proofs by input; node ports 29043/29044. Writes
measurements/shielded_csv_regtest.json, and the mined settlements in the wallet CLI's format to
bridge/zkproof/build/regtest-shielded/chain.json.
"""
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "runs")]
import verifier_leaf  # noqa: E402  (puts risc0-succinct/tools and bridge/ on sys.path)
import covenants  # noqa: E402
import shielded as S  # noqa: E402
import csv_wallet  # noqa: E402
import live_runs  # noqa: E402
import transactions  # noqa: E402
from gsrlib import BIN, Regtest, sha  # noqa: E402
from test_framework.messages import CTransaction, from_hex  # noqa: E402

HOST = HERE / "target/release/csv-host"
PROOFS = HERE / "build/csv-proofs"
OUT = HERE.parent.parent / "measurements/shielded_csv_regtest.json"
AGG_ID = bytes.fromhex("9862e642cac941f0d9923100122f3217cf5e76b05bf761cc982918007df6d55d")
PROVED = []


def run(cmd, d):
    t = time.time()
    p = subprocess.run(["/usr/bin/time", "-l", *map(str, cmd)], capture_output=True, text=True)
    (d / "prove.log").write_text(p.stdout + p.stderr)
    if p.returncode:
        raise RuntimeError(f"{cmd[0]} failed in {d}: {p.stderr[-2000:]}")
    peak = next((int(x.split()[0]) for x in p.stderr.splitlines() if "peak memory footprint" in x), None)
    (d / "wall.json").write_text(json.dumps({"wall_seconds": time.time() - t, "peak_memory_bytes": peak}))


def prove_settle(raw, receipts, label):
    """A settlement or rescue proof (cached by input): its padded receipt and seal."""
    d = PROOFS / ("settle-" + hashlib.sha256(raw).hexdigest()[:16])
    if not (d / "receipt.json").exists():
        d.mkdir(parents=True, exist_ok=True)
        (d / "input.bin").write_bytes(raw)
        run([HOST, "prove-settle", d / "input.bin", d, *receipts], d)
    PROVED.append({"label": label, "dir": d.name, **json.loads((d / "stats.json").read_text()),
                   **json.loads((d / "wall.json").read_text())})
    return json.loads((d / "receipt.json").read_text()), (d / "seal.bin").read_bytes()


def prove_agg(step_dirs, label):
    d = PROOFS / ("agg-" + hashlib.sha256("".join(map(str, step_dirs)).encode()).hexdigest()[:16])
    if not (d / "receipt.json").exists():
        d.mkdir(parents=True, exist_ok=True)
        run([HOST, "agg-prove", d, *step_dirs], d)
    PROVED.append({"label": label, "dir": d.name, **json.loads((d / "stats.json").read_text()),
                   **json.loads((d / "wall.json").read_text())})
    return json.loads((d / "receipt.json").read_text()), (d / "seal.bin").read_bytes()


def items(receipt, seal, vscript):
    gen, vs, _ = verifier_leaf.verifier(verifier_leaf.BridgeStatement(receipt))
    assert vs == vscript, "receipt constants differ from the verifier in the leaves"
    return verifier_leaf.g.build_witness(gen, receipt, seal)


def raw_tx(net, txid_hex):
    """A mined transaction's non-witness serialization, from the node (-txindex): what the settler hands the guest
    for a forced burn."""
    return from_hex(CTransaction(), net.node.cli("getrawtransaction", txid_hex)).serialize_without_witness()


class Cli:
    """A wallet driven through csv_wallet.py's CLI, as a user would."""

    def __init__(self, path, node_cli):
        self.path, self.node_cli = path, node_cli
        for p in (path, path.with_name(path.stem + ".chain.json")):
            p.unlink(missing_ok=True)
        subprocess.run(["rm", "-rf", str(path.with_name(path.stem + ".receipts"))], check=True)

    def __call__(self, *a):
        r = subprocess.run([sys.executable, str(HERE.parent / "csv_wallet.py"), str(self.path), *map(str, a)],
                           capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(f"csv_wallet.py {a[0]}: {r.stderr[-1500:]}")
        out = r.stdout.strip().splitlines()[-1]
        return json.loads(out) if out[:1] in "{[" else out

    def sync(self, d, genesis):
        self("chain", genesis, d / "chain.json", *self.node_cli)
        return self("sync", d / "chain.json", 1)


def main():
    ids = json.loads(subprocess.run([str(HOST), "ids"], capture_output=True, text=True, check=True).stdout)
    STEP, SETTLE = bytes.fromhex(ids["csv_step"]), bytes.fromhex(ids["csv_settle"])
    t0 = time.time()
    v_settle = verifier_leaf.real_verifier(SETTLE)
    v_agg = verifier_leaf.real_verifier(AGG_ID)
    covenants.use_module(S)
    covenants.use_verifier(v_settle, SETTLE)
    covenants.use_shared_verifier(v_agg)
    print(f"verifiers: settle {len(v_settle)} B, aggregate {len(v_agg)} B ({time.time() - t0:.0f} s)", flush=True)

    d = HERE / "build/regtest-shielded"
    rt = Regtest(d / "regtest", rpcport=29043, port=29044)
    rt.start()
    net = live_runs.Network(rt, rt.wallet, rt.mine)
    try:
        ws = live_runs.build_people(net)
        ws["dave"] = transactions.Wallet("L1 dave")
        for w in ws.values():
            net.fund_wallet(w, 8, 1_000_000)
        net.mine(1)
        bridge = transactions.Bridge(0, T_op=3, T_freeze=6, K=4, operator_label="operator csv")
        g, gs = bridge.genesis(ws["creator"], S.CsvState(STEP, covenants.VERIFY_ROOT), height=net.height())
        bridge.head.born = net.send("genesis (empty module root; settle and rescue leaves with the real verifier)", g, gs)["height"]
        bid = bridge.bid
        W = {n: csv_wallet.Wallet(n, bid, STEP, prover="real") for n in ("alice", "bob", "carol", "dave", "operator")}
        mined = [(g.txid_hex, False)]
        erin = Cli(d / "erin.json", [str(BIN / "bitcoin-cli"), "-datadir=" + rt.datadir, *rt.chain_args])
        erin("new", "erin", bid.hex(), STEP.hex())
        erin_addr = bytes.fromhex(erin("address"))

        def settle(tr, deps, reqs, receipts, mode, new_state, label, wallet="sponsor"):
            receipt, seal = prove_settle(tr.raw, receipts, label)
            assert receipt["journal"] == sha(bid + tr.th()).hex()
            S_, Ss, adv = bridge.settle_tx(tr, deps, reqs, ws[wallet], height=net.height(), mode=mode, new_tree=new_state,
                                           proof=items(receipt, seal, v_settle))
            r = net.send(label, S_, Ss, da_bytes=len(tr.da))
            bridge.advance(S_, *adv)
            bridge.head.born = r["height"]
            ws[wallet].coins.append(transactions.utxo_of(S_, len(S_.vout) - 1))
            mined.append((S_.txid_hex, False))
            for w in W.values():
                w.scan(new_state)
                w.confirm(new_state)
            return S_

        # ---- S1: two deposits, minted to alice's and bob's addresses
        d1, d1s, dep1 = bridge.deposit_tx(ws["alice"], W["alice"].address(), 200_000, R=5)
        net.send("deposit alice 200k (recipient: her address)", d1, d1s, mine=False)
        d2, d2s, dep2 = bridge.deposit_tx(ws["bob"], W["bob"].address(), 150_000, R=5)
        net.send("deposit bob 150k", d2, d2s, mine=False)
        d3, d3s, dep3 = bridge.deposit_tx(ws["carol"], erin_addr, 100_000, R=5)
        net.send("deposit erin 100k (her CLI wallet's address)", d3, d3s)
        for w, t in ((ws["alice"], d1), (ws["bob"], d2), (ws["carol"], d3)):
            w.coins.append(transactions.utxo_of(t, 1))
        du = [transactions.utxo_of(t, 0) for t in (d1, d2, d3)]
        b1 = S.Batch(deposits=[(u.outpoint36, u.value, dep) for u, dep in zip(du, (dep1, dep2, dep3))],
                     beneficiary=W["operator"].address())
        s1, tr1 = S.run_program(bid, bridge.head.tree, bridge.head.utxo.value, bridge.head.seq, b1)
        settle(tr1, du, [], [], "op", s1, "S1 settlement (operator; 3 deposits minted; real proof)")
        e1 = erin.sync(d, g.txid_hex)
        assert e1["root"] == s1.root()[0].hex() and erin("balance")["balance"] == 100_000, (e1, erin("balance"))

        # ---- S2: alice pays carol 50k; bob burns 30k to his L1 address (his step verified in the settlement)
        bob_dest, alice_dest, dave_dest = (bytes(ws[n].spk) for n in ("bob", "alice", "dave"))
        erin_addr2 = bytes.fromhex(erin("address"))
        nfA, (coinAC, coinAE), feeA, rA = W["alice"].pay(s1, [(W["carol"].address(), 50_000), (erin_addr2, 5_000)], 1_000)
        csv_wallet.handoffs(W["alice"], d / "alice-to-erin", nfA, [coinAE], feeA, rA)
        nfB, (coinB,), feeB, rB = W["bob"].pay(s1, [(S.burn_address(bid, bob_dest), 30_000)], 1_000)
        W["carol"].receive(coinAC, rA)
        erin("pay", W["carol"].address().hex(), 20_000, 500, d / "erin-pay")
        # the operator checks erin's hand-off before it publishes her nullifier; carol takes her coin
        ho = json.loads((d / "erin-pay/for-operator.json").read_text())
        nfE, feeE = csv_wallet.nullifier_of(ho["nullifier"]), csv_wallet.held_of(ho["fee"])
        rE = csv_wallet.write_receipt(d / "operator.receipts", ho["receipt"])
        assert S.vet_handoff(bid, s1, nfE, feeE, None, feeE.out_root) == [] and \
            csv_wallet.verify_receipt(rE, S.journal(STEP, feeE.out_root)), "erin's hand-off"
        cj = json.loads((d / "erin-pay/coin.json").read_text())
        coinEC = csv_wallet.held_of(cj["coin"])
        assert W["carol"].receive(coinEC, csv_wallet.write_receipt(d / "carol.receipts", cj["receipt"]))
        ben2 = W["operator"].address()
        b2 = S.Batch(nullifiers=[nfA, nfB, nfE], burns=[S.BurnIn(30_000, coinB.idx, coinB.partial, bob_dest, coinB.path)],
                     beneficiary=ben2)
        s2, tr2 = S.run_program(bid, s1, bridge.head.utxo.value, bridge.head.seq, b2)
        S2 = settle(tr2, [], [], [rB], "op", s2, "S2 settlement (operator; 3 nullifiers, bob's burn paid 30k; real proof)")
        assert S2.vout[1].nValue == 30_000 and bytes(S2.vout[1].scriptPubKey) == bob_dest
        for f, r in ((feeA, rA), (feeB, rB), (feeE, rE)):
            W["operator"].receive(f, r)
        assert W["carol"].final(s2, coinAC) and W["carol"].final(s2, coinEC)
        assert erin("receive", d / "alice-to-erin/coin.json")["amount"] == 5_000
        e2 = erin.sync(d, g.txid_hex)
        assert e2["status"] == "ready" and erin("balance")["balance"] == 100_000 - 20_500 + 5_000, (e2, erin("balance"))

        # ---- the operator stops settling: carol forces her nullifier (a payment to dave), alice forces a burn
        nfCD, (coinCD,), _, rC = W["carol"].pay(s2, [(W["dave"].address(), 20_000)], 0)
        W["dave"].receive(coinCD, rC)
        rq_c = S.nullify_request(bid, ws["carol"].pk, *nfCD)
        tq, tqs, _ = bridge.request_raw_tx(ws["carol"], rq_c, 6_000)
        net.send("request: carol forces her nullifier (407 B record)", tq, tqs)
        ws["carol"].coins.append(transactions.utxo_of(tq, 1))
        # alice's burn step also pays bob 10k, which he spends with his state in the rescue (a two-receipt step)
        nfAB, (coinAB, coinAb), _, rAB = W["alice"].pay(s2, [(S.burn_address(bid, alice_dest), 40_000),
                                                             (W["bob"].address(), 10_000)], 0)
        W["bob"].receive(coinAb, rAB)
        rq_an = S.nullify_request(bid, ws["alice"].pk, *nfAB)
        ta, tas, _ = bridge.request_raw_tx(ws["alice"], rq_an, 6_000)
        net.send("request: alice forces her burn step's nullifier", ta, tas)
        ws["alice"].coins.append(transactions.utxo_of(ta, 1))
        pv = transactions.Prover("alice's prover")
        cr = S.reclaim_root(ws["alice"].pk)
        rq_ab = S.burn_request(bid, ws["alice"].pk, alice_dest, 40_000, coinAB.idx, coinAB.partial, coinAB.path, 0, None,
                               pv.pk, 0, cr)
        agg_r, agg_s = prove_agg([rAB.parent], "aggregation over alice's burn step (V's proof)")
        h = sha(STEP + S.journal(STEP, coinAB.out_root))
        assert agg_r["journal"] == h.hex()
        gv, gvs = pv.funding_tx(ws["alice"], 100_000)     # V's fee (about 77k vB at 1 sat/vB) comes out of it
        net.send("G_v: alice funds her verifier key", gv, gvs)
        V, Vs = pv.verifier_tx(gv, [(h, cr)], covenants.req_spk(rq_ab), proof=items(agg_r, agg_s, v_agg))
        net.send("V: certifies alice's burn step (real aggregation proof); its change is the forced burn request", V, Vs)
        net.mine(bridge.T_op)
        ru = [transactions.utxo_of(tq, 0), transactions.utxo_of(ta, 0), transactions.utxo_of(V, len(V.vout) - 1)]
        chain_v = (raw_tx(net, V.txid_hex), b"", raw_tx(net, gv.txid_hex))
        reqs = [(ru[0].outpoint36, ru[0].value, rq_c, None), (ru[1].outpoint36, ru[1].value, rq_an, None),
                (ru[2].outpoint36, ru[2].value, rq_ab, chain_v)]
        b3 = S.Batch(requests=reqs, beneficiary=sha(b"watcher's address"))
        s3, tr3 = S.run_program(bid, s2, bridge.head.utxo.value, bridge.head.seq, b3)
        assert tr3.request_results == ["honoured"] * 3, tr3.request_results
        S3 = settle(tr3, [], ru, [], "any", s3, "S3 settlement (settle_any after T_op by a watcher; 2 forced nullifiers, "
                    "alice's forced burn paid 40k; real proof)", wallet="watcher")
        assert S3.vout[1].nValue == 40_000 and bytes(S3.vout[1].scriptPubKey) == alice_dest
        assert W["dave"].final(s3, coinCD) and W["bob"].final(s3, coinAb)

        # ---- no settlement for T_freeze blocks: freeze, then a rescue pays dave's and bob's burns from F
        net.mine(bridge.T_freeze)
        FZ, FZs, _ = bridge.freeze_timeout_tx(ws["sponsor"], height=net.height())
        net.send("freeze_timeout (F holds the module root)", FZ, FZs)
        fz = transactions.FrozenPool(bid, bridge.head.tree.copy(), {(0, 0): transactions.utxo_of(FZ, 0)})
        nfD, (coinD,), _, rD = W["dave"].pay(fz.tree, [(S.burn_address(bid, dave_dest), 20_000)], 0)
        nfBo, (coinBo,), _, rBo = W["bob"].pay(fz.tree, [(S.burn_address(bid, bob_dest), 25_000)], 0, spend_all=True)
        assert len(W["bob"].stats[-1]["resolve_seconds"]) == 2, "bob's burn spends his state and alice's coin"
        rb = S.Batch(nullifiers=[nfD, nfBo], burns=[S.BurnIn(20_000, coinD.idx, coinD.partial, dave_dest, coinD.path),
                                                   S.BurnIn(25_000, coinBo.idx, coinBo.partial, bob_dest, coinBo.path)],
                     beneficiary=sha(b"rescuer's address"))
        fs1, rtr = S.run_program(bid, fz.tree, fz.utxos[(0, 0)].value, covenants.RESCUE_SEQ, rb)
        receipt, seal = prove_settle(rtr.raw, [rD, rBo], "rescue: dave's and bob's burns")
        X, Xs = transactions.rescue_tx(fz, rtr, ws["sponsor"], proof=items(receipt, seal, v_settle))
        net.send("rescue: dave's 20k and bob's 25k burns paid from F, F' keeps the rest (real proof)", X, Xs,
                 da_bytes=len(rtr.da))
        assert sorted((o.nValue, bytes(o.scriptPubKey)) for o in X.vout[1:3]) == sorted([(20_000, dave_dest),
                                                                                       (25_000, bob_dest)])
        transactions.apply_rescue(fz, X, fs1)
        mined.append((X.txid_hex, True))

        # ---- a user's recovery path: the module root from the node alone (erin's CLI: chain, then sync)
        e3 = erin.sync(d, g.txid_hex)
        chain = json.loads((d / "chain.json").read_text())
        assert [x["txid"] for x in chain["settlements"]] == [t for t, _ in mined[1:]] and chain["frozen"]
        assert e3["root"] == fz.tree.root()[0].hex() and csv_wallet.replay(chain, bid).root() == fz.tree.root(), "replay differs"
        print(f"  erin's CLI rebuilds F' (module root and value) from the node; {d / 'chain.json'}", flush=True)
        steps = [dict(label=w.name, **s) for w in W.values() for s in w.stats]
        steps += [dict(label="erin (CLI)", **s) for s in json.loads((d / "erin.json").read_text())["stats"]]
        out = {"module": "shielded-csv", "image_ids": ids, "aggregation_image_id": AGG_ID.hex(),
               "verifier_bytes": {"settle": len(v_settle), "aggregate": len(v_agg)}, "transactions": live_runs.LOG,
               "settlement_proofs": PROVED, "step_proofs": steps, "replay_ok": True, "network": "regtest",
               "prover": {"machine": "Apple M4 Pro, CPU", "rayon_threads": os.environ.get("RAYON_NUM_THREADS", "all")}}
        OUT.write_text(json.dumps(out, indent=1) + "\n")
        print(f"wrote {OUT}")
    finally:
        rt.stop()


if __name__ == "__main__":
    main()
