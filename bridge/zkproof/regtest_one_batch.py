#!/usr/bin/env python3
"""gsr-bridge/v1 on regtest with the REAL RISC Zero verifier in V (no oracle key anywhere).

The proof covers the batch's deposit outpoints, which exist only once the deposits are on chain, so the run
has two phases around one proving step:

  python3 bridge/zkproof/regtest_one_batch.py prepare [DIR]
      fresh private regtest (gsr-net binary, 0xc2 active, -acceptnonstdtxn=0); the bridge's config commits to
      the real verify leaves (verify1/2/4 = verifier_leaf.build_leaf for this guest image); genesis, two deposits
      (mined); batch 1 = collect both deposits, alice -> carol 50k, bob withdraws 30k; runs ledger and the
      guest in the executor (journals must match); writes DIR/input.bin and DIR/state.pkl; stops the node.

  /usr/bin/time -l bridge/zkproof/target/release/bridge-host prove DIR/input.bin DIR/receipt 2> DIR/prove-time.txt

  python3 bridge/zkproof/regtest_one_batch.py finish [DIR]
      restarts the node; checks the receipt (image ID, journal = pi, padded suite, and that the leaf generated
      from it equals the committed verify1 leaf); G_v; V with the receipt (standard policy, mined); three altered
      V rejected (another th, another m, a receipt made under the old control root 5edc9538);
      S1 settlement (operator); withdrawal-tree expansion (pays bob);
      T_freeze blocks without a settlement; freeze_timeout; users rebuild the tree from chain data (DA);
      exit_owner for alice, sponsored exits for every other account. -> measurements/zkproof_regtest.json

DIR defaults to bridge/zkproof/build/regtest-real. Node ports 28843/28844.
"""
import json
import pickle
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verifier_leaf  # noqa: E402  (puts risc0-succinct/tools and bridge/ on sys.path)
import covenants  # noqa: E402
import difftest  # noqa: E402
import live_runs  # noqa: E402
import ledger  # noqa: E402
import transactions  # noqa: E402
from gsrlib import Regtest, leaf_witness, sha, sign_schnorr  # noqa: E402

HOST = HERE / "target/release/bridge-host"
OUT = HERE.parent.parent / "measurements/zkproof_regtest.json"
GV_VALUE = 150_000      # V pays ≈ 83k sat at 1 sat/vB


def real_leaves(img):
    """verify1/2/4 for this image, from the predicted statement (constants of the current prover checkout)."""
    stmt = verifier_leaf.BridgeStatement(verifier_leaf.statement_receipt(img, sha(b"example journal")))
    _, vscript, _ = verifier_leaf.verifier(stmt)
    return vscript, {m: verifier_leaf.build_leaf(vscript, m) for m in (1, 2, 4)}


def install_leaves(leaves):
    """Point covenants.py's V tree (used by make_config, vspk, v_info) at the real leaves."""
    covenants.VERIFY1, covenants.VERIFY2, covenants.VERIFY4 = leaves[1], leaves[2], leaves[4]
    covenants.VERIFY_LEAVES = [("verify1", leaves[1]), [("verify2", leaves[2]), ("verify4", leaves[4])]]
    covenants.VERIFY_ROOT = covenants.c2tree(covenants.N_VER, covenants.VERIFY_LEAVES).merkle_root
    return covenants.VERIFY_ROOT


def node(d):
    return Regtest(d / "regtest", rpcport=28843, port=28844)


def image_id():
    return bytes.fromhex(subprocess.run([str(HOST), "id"], capture_output=True, text=True, check=True).stdout.strip())


# ---------------------------------------------------------------------------------------------
def prepare(d):
    d.mkdir(parents=True, exist_ok=True)
    img = image_id()
    _, leaves = real_leaves(img)
    root = install_leaves(leaves)
    rt = node(d)
    rt.start()
    net = live_runs.Network(rt, rt.wallet, rt.mine)
    try:
        ws = live_runs.build_people(net)
        for w in ws.values():
            net.fund_wallet(w, 6, 1_000_000)
        net.mine(1)
        A, Bk, C, OPB = live_runs.l2("alice"), live_runs.l2("bob"), live_runs.l2("carol"), live_runs.l2("operator-beneficiary")
        bridge = transactions.Bridge(8, T_op=3, T_freeze=6, K=4, operator_label="operator R")
        tree0 = ledger.AccountTree(8)
        tree0.set(0, live_runs.l2("creator")[1], 10_000, 0)
        g, gs = bridge.genesis(ws["creator"], tree0, height=net.height())
        assert bridge.config[177:209] == root
        bridge.head.born = net.send("genesis (config commits to the real verify leaves)", g, gs)["height"]
        ws["creator"].coins.append(transactions.utxo_of(g, 2))
        d1, d1s, dep1 = bridge.deposit_tx(ws["alice"], A[1], 200_000, R=5)
        net.send("deposit alice 200k", d1, d1s, mine=False)
        d2, d2s, dep2 = bridge.deposit_tx(ws["bob"], Bk[1], 150_000, R=5)
        net.send("deposit bob 150k", d2, d2s)
        for w, t in ((ws["alice"], d1), (ws["bob"], d2)):
            w.coins.append(transactions.utxo_of(t, 1))
        du1, du2 = transactions.utxo_of(d1, 0), transactions.utxo_of(d2, 0)
        batch = ledger.Batch(deposits=[(du1.outpoint36, du1.value, dep1), (du2.outpoint36, du2.value, dep2)], beneficiary=OPB[1])
        tmp = bridge.head.tree.copy()
        for _, amt, dep in batch.deposits:
            ledger.credit(tmp, dep[32:64], amt)
        ia, ib = tmp.by_pk[A[1]], tmp.by_pk[Bk[1]]
        batch.transfers.append((ia, C[1], 50_000, 0, sign_schnorr(A[0], ledger.transfer_msg(bridge.bid, ia, C[1], 50_000, 0), aux=bytes(32))))
        bob_dest = bytes(ws["bob"].spk)
        batch.withdrawals.append((ib, 30_000, bob_dest, 0,
                                  sign_schnorr(Bk[0], ledger.withdraw_msg(bridge.bid, ib, 30_000, bob_dest, 0), aux=bytes(32))))
        args = (bridge.bid, bridge.head.tree, bridge.head.utxo.value, bridge.head.seq, batch)
        t1, tr1 = ledger.run_program(*args)
        pi = ledger.pi_of(bridge.bid, tr1.th())
        (d / "input.bin").write_bytes(difftest.encode([args]))
        ex = json.loads(subprocess.run([str(HOST), "exec", str(d / "input.bin")], capture_output=True, text=True,
                                       check=True).stdout.strip().splitlines()[-1])
        assert ex["ok"] and ex["journal"] == pi.hex(), ex
        state = {"bridge": bridge, "ws": ws, "batch": batch, "t1": t1, "tr1": tr1, "du": (du1, du2), "image_id": img,
                 "verify_root": root, "keys": (A, Bk, C, OPB), "log": live_runs.LOG, "exec": ex}
        (d / "state.pkl").write_bytes(pickle.dumps(state))
        print(json.dumps({"image_id": img.hex(), "pi": pi.hex(), "cycles_user": ex["cycles_user"],
                          "segments": ex["segments"], "input": str(d / "input.bin")}))
        print(f"\nnext:  {HOST} prove {d / 'input.bin'} {d / 'receipt'}\nthen:  python3 {__file__} finish {d}")
    finally:
        rt.stop()


# ---------------------------------------------------------------------------------------------
def real_v(bridge, gv, cs, items, change_spk):
    """V spending G_v's VSPK through the real verify_m leaf: proof items, psig, c_1..c_m, ppk."""
    m, leaf = len(cs), f"verify{len(cs)}"
    vs = transactions.utxo_of(gv, 0)
    info = covenants.v_info(bridge.pv_pk)
    tx = transactions.mk([(vs, 0xFFFFFFFF)], [*[(covenants.CERT_VALUE, covenants.cert_spk(sha(c))) for c in cs], (0, change_spk)])
    spent = [vs.txout()]

    def wit(t):
        psig = sign_schnorr(bridge.pv_sk, transactions.script_sighash(t, spent, 0, info, leaf), aux=bytes(32))
        t.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, leaf, *items, psig, *cs, bridge.pv_pk)
    wit(tx)
    tx.vout[-1].nValue = vs.value - covenants.CERT_VALUE * m - (int(tx.get_vsize()) + 1)
    wit(tx)
    return tx, spent


def prove_time(path):
    """Wall clock, CPU and peak memory of the proving step, from `/usr/bin/time -l` (macOS) output."""
    if not path.exists():
        return None
    t = path.read_text()
    real, user = (float(x) for x in re.search(r"([\d.]+) real\s+([\d.]+) user", t).groups())
    peak = re.search(r"(\d+)\s+peak memory footprint", t)
    return {"wall_seconds": real, "user_cpu_seconds": user, "peak_memory_bytes": int(peak.group(1)) if peak else None,
            "machine": "Apple M4 Pro, CPU only (RISC0_SKIP_METAL)"}


def finish(d):
    st = pickle.loads((d / "state.pkl").read_bytes())
    bridge, ws, tr1, t1 = st["bridge"], st["ws"], st["tr1"], st["t1"]
    A, Bk, C, OPB = st["keys"]
    live_runs.LOG[:] = st["log"]
    img = st["image_id"]
    assert image_id() == img, "the guest was rebuilt since prepare: its image ID changed"
    vscript, leaves = real_leaves(img)
    assert install_leaves(leaves) == st["verify_root"]
    rdir = d / "receipt"
    receipt = json.loads((rdir / "receipt.json").read_text())
    seal = (rdir / "seal.bin").read_bytes()
    pi = ledger.pi_of(bridge.bid, tr1.th())
    c1 = bridge.bid + tr1.th()
    assert receipt["claim"]["pre"] == img.hex() and receipt["journal"] == pi.hex(), "receipt is not for this batch"
    # the leaf generated from the real receipt must be the one the bridge committed to at genesis
    stmt = verifier_leaf.BridgeStatement(receipt)
    gen, vscript_r, _ = verifier_leaf.verifier(stmt)
    assert verifier_leaf.build_leaf(vscript_r, 1) == leaves[1], "receipt constants differ from the predicted statement"
    items = verifier_leaf.g.build_witness(gen, receipt, seal)
    out = {"image_id": img.hex(), "pi": pi.hex(), "receipt_claim": receipt["claim_digest"],
           "control_root": receipt["control_root"], "inner_control_root": receipt["inner_control_root"],
           "stats": json.loads((rdir / "stats.json").read_text()) if (rdir / "stats.json").exists() else None,
           "proving": prove_time(d / "prove-time.txt")}
    rt = node(d)
    rt.start(fresh=False)
    net = live_runs.Network(rt, rt.wallet, rt.mine)
    try:
        gv, gvs = bridge.vspk_funding_tx(ws["funder"], GV_VALUE)
        net.send("G_v (VSPK funding, real verify leaves)", gv, gvs, mine=False)
        # binding: the same receipt with another certificate, or as an m = 2 V, is rejected
        bad = bridge.bid + sha(b"another transition")
        Vx, Vxs = real_v(bridge, gv, [bad], items, ws["funder"].spk)
        net.send("NEG V with the receipt but another certificate (th)", Vx, Vxs, expect_ok=False)
        Vy, Vys = real_v(bridge, gv, [c1, c1], items, ws["funder"].spk)
        net.send("NEG V with the receipt as verify2 (PI over two certificates)", Vy, Vys, expect_ok=False)
        if verifier_leaf.OLD.exists():
            # a valid receipt made under the old inner control root 5edc9538 (resolve_zk) with its own certificate
            r_old, seal_old, _, c_old = verifier_leaf.old_receipt()
            items_old = verifier_leaf.g.build_witness(verifier_leaf.verifier(verifier_leaf.BridgeStatement(r_old))[0], r_old, seal_old)
            Vz, Vzs = real_v(bridge, gv, [c_old], items_old, ws["funder"].spk)
            net.send("NEG V with a receipt made under the old control root 5edc9538", Vz, Vzs, expect_ok=False)
        V1, V1s = real_v(bridge, gv, [c1], items, ws["funder"].spk)
        out["V"] = net.send("V verifier tx: RISC Zero receipt of the bridge transition (no oracle)", V1, V1s)
        ws["funder"].coins.append(transactions.utxo_of(V1, 1))
        du1, du2 = st["du"]
        S1, S1s, adv1 = bridge.settle_tx(tr1, V1, gv, 0, [du1, du2], [], ws["sponsor"], height=net.height(), mode="op",
                                         new_tree=t1)
        r = net.send("S1 settlement (operator; 2 deposits, 1 transfer, 1 withdrawal)", S1, S1s, da_bytes=len(tr1.da))
        bridge.advance(S1, *adv1)
        bridge.head.born = r["height"]
        ws["sponsor"].coins.append(transactions.utxo_of(S1, len(S1.vout) - 1))
        X1, X1s = transactions.w_expand_tx(transactions.utxo_of(S1, 1), tr1.wtree, ws["bob"])
        net.send("withdrawal-tree expansion (pays bob 30k)", X1, X1s)
        # the operator stops: T_freeze blocks after S1 anyone freezes
        rt.mine(max(0, bridge.head.born + bridge.T_freeze - 1 - net.height()))
        FZ, FZs, _ = bridge.freeze_timeout_tx(ws["watcher"], height=net.height())
        net.send("freeze_timeout by a watcher (operator gone)", FZ, FZs)
        rebuilt = ledger.replay_da(bridge.D, [bridge.genesis_da, tr1.da])
        assert rebuilt.root() == bridge.head.tree.root(), "DA replay mismatch"
        out["da_replay_root_matches"] = True
        fz = transactions.FrozenPool(bridge.bid, rebuilt, {(bridge.D, 0): transactions.utxo_of(FZ, 0)})
        ia = fz.tree.by_pk[A[1]]
        for idx in sorted(fz.tree.leaves):
            bal = fz.tree.leaves[idx][1]
            if idx == ia:
                E, Es, res = transactions.exit_owner_tx(fz, idx, A[0], bytes(ws["alice"].spk), 1_000)
                net.send(f"exit_owner: alice exits {bal}, fee from her balance", E, Es)
            else:
                E, Es, res = transactions.exit_tx(fz, idx, ws["watcher"])
                net.send(f"exit account {idx} (bal {bal}) via watcher", E, Es)
                ws["watcher"].coins.append(transactions.utxo_of(E, len(E.vout) - 1))
            transactions.apply_exit(fz, E, res)
        out["exits_complete"] = not fz.utxos
        chk = OUT.parent / "zkproof_old_root_check.json"
        if chk.exists():
            out["old_root_check"] = json.loads(chk.read_text())
        out["transactions"] = live_runs.LOG
        OUT.write_text(json.dumps(out, indent=1, default=str) + "\n")
        print("done ->", OUT)
    finally:
        rt.stop()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    target = Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "build/regtest-real"
    {"prepare": prepare, "finish": finish}.get(cmd, lambda _: sys.exit(__doc__))(target)
