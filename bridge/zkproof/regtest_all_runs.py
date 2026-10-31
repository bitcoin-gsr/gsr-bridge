#!/usr/bin/env python3
"""live_runs.py's regtest scenarios with a real RISC Zero proof in every settlement (no oracle key).

live_runs.scenario_regtest runs unchanged, with these substitutions:
  * the settle leaves carry the real verifier (covenants.use_verifier), so every bridge has it from genesis and
    no stand-in leaf exists;
  * ledger.run_program records each batch's inputs under bridge_id ‖ th;
  * Bridge.proof_items proves the batch behind a transition (bridge-host prove, cached by input hash) and returns
    the receipt's witness items;
  * mass_exit first settles one proven batch (1 deposit, 1 transfer), so the exits leave a proven state
    (live_runs's mass exit freezes the genesis state and has no settlement);
  * its own node directory and ports (28943/28944); its JSON goes to measurements/zkproof_live_*.json.

  python3 bridge/zkproof/regtest_all_runs.py
"""
import copy
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "runs")]
import regtest_one_batch  # noqa: E402  (imports verifier_leaf, which sets sys.path)
import verifier_leaf  # noqa: E402
import covenants  # noqa: E402
import live_runs  # noqa: E402
import ledger  # noqa: E402
import transactions  # noqa: E402
from gsrlib import Regtest  # noqa: E402
from test_framework.key import sign_schnorr  # noqa: E402

BUILD = HERE / "build"
LIVE = BUILD / "live"
PROOFS = BUILD / "proofs"
MEAS = HERE.parent.parent / "measurements"
RECORD, PROVED = {}, []
RUN_PROGRAM, SEND = ledger.run_program, live_runs.Network.send
VSCRIPT = None


def run_program(bid, tree, old_value, seq, batch):
    t, tr = RUN_PROGRAM(bid, tree, old_value, seq, batch)
    RECORD[bid + tr.th()] = (bid, tree.copy(), old_value, seq, copy.deepcopy(batch))
    return t, tr


def prove(raw):
    d = PROOFS / hashlib.sha256(regtest_one_batch.image_id() + raw).hexdigest()[:16]   # a rebuilt guest is a new key
    if not (d / "receipt.json").exists():
        d.mkdir(parents=True, exist_ok=True)
        (d / "input.bin").write_bytes(raw)
        t = time.time()
        p = subprocess.run(["/usr/bin/time", "-l", str(regtest_one_batch.HOST), "prove", str(d / "input.bin"), str(d)],
                           capture_output=True, text=True)
        (d / "prove.log").write_text(p.stdout + p.stderr)
        if p.returncode:
            raise RuntimeError(f"prove failed for {d.name}: {p.stderr[-2000:]}")
        wall = time.time() - t
        peak = next((int(x.split()[0]) for x in p.stderr.splitlines() if "peak memory footprint" in x), None)
        (d / "wall.json").write_text(json.dumps({"wall_seconds": wall, "peak_memory_bytes": peak}))
    receipt = json.loads((d / "receipt.json").read_text())
    seal = (d / "seal.bin").read_bytes()
    if all(r["proof_dir"] != d.name for r in PROVED):      # a settlement rebuilt for a negative case reuses its proof
        row = {"label": None, "proof_dir": d.name, **json.loads((d / "stats.json").read_text()),
               **json.loads((d / "wall.json").read_text()), "seal_bytes": len(seal),
               "inner_control_root": receipt["inner_control_root"]}
        PROVED.append(row)
        print(f"  proof {d.name}: {row['cycles_user']} cycles, {row['segments']} seg, {row['wall_seconds']:.0f} s", flush=True)
    return receipt, seal


def proof_items(self, tr):
    """Real proof: prove the batch behind tr (journal pi) and return the receipt's witness items."""
    receipt, seal = prove(ledger.encode(*RECORD[self.bid + tr.th()]))
    assert receipt["journal"] == ledger.pi_of(self.bid, tr.th()).hex()
    gen, vscript, _ = verifier_leaf.verifier(verifier_leaf.BridgeStatement(receipt))
    assert vscript == VSCRIPT, "receipt constants differ from the verifier in the settle leaves"
    return verifier_leaf.g.build_witness(gen, receipt, seal)


def send(self, label, *a, **k):
    """The first accepted settlement after a new proof names it."""
    if k.get("expect_ok", True) and PROVED and PROVED[-1]["label"] is None and " S" in label:
        PROVED[-1]["label"] = label
    return SEND(self, label, *a, **k)


def mass_exit(net, rt, n_acc=64, D=8):
    """live_runs.mass_exit with one proven settlement (1 deposit, 1 transfer) between genesis and the freeze."""
    ws = live_runs.build_people(net)
    for n in ("creator", "watcher"):
        net.fund_wallet(ws[n], 1, 20_000_000)
    for n in ("alice", "sponsor"):
        net.fund_wallet(ws[n], 2, 1_000_000)
    rt.mine(1)
    big = ws["watcher"].take()
    fan = transactions.mk([(big, 0xffffffff)], [(50_000, ws["watcher"].spk)] * 150 + [(0, ws["watcher"].spk)])
    transactions.finalize(fan, [big.txout()], ws["watcher"], 0, 1.0, lambda t: None)
    net.send("M fan-out of sponsor coins", fan, [big.txout()])
    ws["watcher"].coins = [transactions.utxo_of(fan, i) for i in range(150)]
    tree0 = ledger.AccountTree(D)
    for k in range(n_acc):
        tree0.set(k * (2 ** D // n_acc), live_runs.l2(f"user{k}")[1], 20_000 + 1000 * k, 0)
    bridge = transactions.Bridge(D, T_op=1, T_freeze=2, K=4, operator_label="operator M")
    g, gs = bridge.genesis(ws["creator"], tree0, height=net.height())
    bridge.head.born = net.send("M genesis with 64 funded accounts", g, gs)["height"]
    A = live_runs.l2("alice")
    d1, d1s, dep1 = bridge.deposit_tx(ws["alice"], A[1], 50_000, R=5)
    net.send("M deposit alice 50k", d1, d1s)
    du1 = transactions.utxo_of(d1, 0)
    u0, u1 = live_runs.l2("user0"), live_runs.l2("user1")
    batch = ledger.Batch(deposits=[(du1.outpoint36, du1.value, dep1)], beneficiary=live_runs.l2("operator-beneficiary")[1])
    batch.transfers.append((0, u1[1], 5_000, 0, sign_schnorr(u0[0], ledger.transfer_msg(bridge.bid, 0, u1[1], 5_000, 0), aux=bytes(32))))
    t1, tr1 = ledger.run_program(bridge.bid, bridge.head.tree, bridge.head.utxo.value, bridge.head.seq, batch)
    S1, S1s, adv = bridge.settle_tx(tr1, [du1], [], ws["sponsor"], height=net.height(), mode="op", new_tree=t1)
    r = net.send("M S1 settlement (proven; 1 deposit, 1 transfer)", S1, S1s, da_bytes=len(tr1.da))
    bridge.advance(S1, *adv)
    bridge.head.born = r["height"]
    rt.mine(max(0, bridge.head.born + bridge.T_freeze - 1 - net.height()))
    FZ, FZs, _ = bridge.freeze_timeout_tx(ws["watcher"], height=rt.height())
    net.send("M freeze_timeout", FZ, FZs)
    rebuilt = ledger.replay_da(D, [bridge.genesis_da, tr1.da])
    assert rebuilt.root() == t1.root(), "DA replay mismatch"
    fz = transactions.FrozenPool(bridge.bid, rebuilt, {(D, 0): transactions.utxo_of(FZ, 0)})
    SP, SPs = transactions.split_tx(fz, D, 0, ws["watcher"])
    net.send(f"M split ({D},0)", SP, SPs)
    transactions.apply_split(fz, D, 0, SP)
    for i in (0, 1):
        SP, SPs = transactions.split_tx(fz, D - 1, i, ws["watcher"])
        net.send(f"M split ({D - 1},{i})", SP, SPs, mine=False)
        transactions.apply_split(fz, D - 1, i, SP)
    rt.mine(1)
    pending, blocks = sorted(fz.tree.leaves), []
    while pending:
        submitted, refused = [], 0
        for idx in list(pending):
            E, Es, res = live_runs.owner_exit(fz, idx)
            if not rt.accept(E)[0].get("allowed"):
                refused += 1
                continue
            rt.send(E)
            m = live_runs.measure_tx(E, Es)
            live_runs.LOG.append({"label": f"M exit {idx}", "txid": E.txid_hex, "weight": E.get_weight(), "vsize": E.get_vsize(),
                           "varops": m.get("varops"), "varops_budget": m.get("budget"), "network": "regtest"})
            transactions.apply_exit(fz, E, res)
            pending.remove(idx)
            submitted.append(E.get_weight())
        rt.mine(1)
        blocks.append({"exits_in_block": len(submitted), "weight_sum": sum(submitted), "refused_this_round": refused})
        print(f"  block: {len(submitted)} exits, {sum(submitted)} WU, refused {refused}", flush=True)
    ex = [r for r in live_runs.LOG if r["label"].startswith("M exit")]
    return {"accounts": len(ex), "depth": D, "subtrees": 4, "blocks": blocks, "da_replay_root_matches": True,
            "exits_complete": not fz.utxos, "avg_exit_weight": sum(r["weight"] for r in ex) / len(ex)}


def main():
    global VSCRIPT
    img = regtest_one_batch.image_id()
    VSCRIPT = verifier_leaf.real_verifier(img)
    root = covenants.use_verifier(VSCRIPT)
    ledger.run_program = run_program
    transactions.Bridge.proof_items = proof_items
    live_runs.mass_exit, live_runs.Network.send = mass_exit, send
    live_runs.RESCUE = False                  # Bridge A's rescues carry stand-in proofs
    live_runs.SCRATCH = LIVE
    live_runs.HERE = LIVE / "bridge"           # scenario_regtest writes HERE.parent / measurements/live_regtest.json
    (LIVE / "measurements").mkdir(parents=True, exist_ok=True)
    live_runs.Regtest = lambda d, rpcport, port: Regtest(d, rpcport=28943, port=28944)
    t0 = time.time()
    try:
        live_runs.scenario_regtest()
    finally:
        raw = LIVE / "measurements/live_regtest.json"
        out = json.loads(raw.read_text()) if raw.exists() else {"log": live_runs.LOG}
        common = {"image_id": img.hex(), "head_root": root.hex(), "inner_control_root": PROVED[0]["inner_control_root"]
                  if PROVED else None, "seconds_total": time.time() - t0}
        full = {**common, **out, "proofs": PROVED}
        (MEAS / "zkproof_live_regtest.json").write_text(json.dumps(full, indent=1, default=str) + "\n")
        runs = {"fallback": ("A", ["A_da_replay_root_matches", "A_exits_complete"]),
                "freeze_request": ("B", []), "reorg": ("R", ["reorg"]), "mass_exit": ("M", ["mass_exit"])}
        for name, (pfx, keys) in runs.items():
            sel = {"log": [r for r in out.get("log", []) if r["label"].startswith(pfx + " ")],
                   "proofs": [p for p in PROVED if (p["label"] or "").startswith(pfx + " ")]}
            sel.update({k: out[k] for k in keys if k in out})
            (MEAS / f"zkproof_live_{name}.json").write_text(json.dumps({**common, **sel}, indent=1, default=str) + "\n")
        print("->", MEAS / "zkproof_live_regtest.json")


if __name__ == "__main__":
    main()
