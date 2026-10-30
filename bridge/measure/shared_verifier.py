#!/usr/bin/env python3
"""Q13: one verifier transaction V shared by m bridges, against each bridge running the verifier in its own settlement.

Measured (gsr consensus code, offline, stand-in verifier): G_v, V with m claims and the m certificate settlements S
(empty batches), for m = 1, 2, 4, 8, 16, 32. Derived: V with the real verifier (V + the verifier's weight from
zkproof_v.json; the aggregation proof is a succinct receipt like the bridge's, so its verifier is the same size),
the fixed cost per settlement and how many bridges can settle in one block.
Writes measurements/shared_verifier.json.

  DYLD_LIBRARY_PATH=bridge/zkproof/build/capnp-shim python3 bridge/measure/shared_verifier.py
"""
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
BRIDGE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BRIDGE), str(BRIDGE / "measure")]
import covenants  # noqa: E402
import ledger  # noqa: E402
import transactions  # noqa: E402
from gsrlib import measure_txs  # noqa: E402
from measure_costs import l2, wallet  # noqa: E402

M = BRIDGE.parent / "measurements"
BLOCK_WEIGHT = 4_000_000


def case(m):
    """m bridges with one account each settle an empty batch with certificates from one V."""
    ws = {n: wallet(n) for n in ("creator", "sponsor", "funder")}
    pv = transactions.Prover("sv prover")
    bridges = []
    for j in range(m):
        b = transactions.Bridge(24, 3, 6, 4, operator_label=f"sv operator {j}")
        t0 = ledger.AccountTree(24)
        t0.set(0, l2(f"sv{j}")[1], 50_000, 0)
        b.genesis(ws["creator"], t0, height=100)
        t1, tr = ledger.run_program(b.bid, b.head.tree, b.head.utxo.value, 0, ledger.Batch(beneficiary=l2("op")[1]))
        bridges.append((b, t1, tr))
    gv, gvs = pv.funding_tx(ws["funder"], 100_000)
    V, Vs = pv.verifier_tx(gv, [(b.claim(tr), covenants.CERT_ROOT) for b, _, tr in bridges], ws["funder"].spk)
    items = [(gv, gvs), (V, Vs)]
    for j, (b, t1, tr) in enumerate(bridges):
        S, Ss, _ = b.settle_tx(tr, [], [], ws["sponsor"], height=101, new_tree=t1, cert=(V, gv, j, pv.pk))
        items.append((S, Ss))
    solo, solos, _ = bridges[0][0].settle_tx(bridges[0][2], [], [], ws["sponsor"], height=101, new_tree=bridges[0][1])
    items.append((solo, solos))
    res = measure_txs(items)
    assert all("error" not in r for r in res), res
    S = [tx.get_weight() for tx, _ in items[2:-1]]
    row = {"m": m, "G_v_WU": gv.get_weight(), "V_standin_WU": V.get_weight(), "V_standin_varops": res[1]["varops"],
           "S_shared_WU": {"min": min(S), "max": max(S)}, "S_shared_varops_max": max(r["varops"] for r in res[2:-1]),
           "S_solo_standin_WU": solo.get_weight()}
    print(" ", row, flush=True)
    return row


def main():
    zv = json.loads((M / "zkproof_v.json").read_text())
    verifier_wu = zv["real_settle"]["weight"] - zv["standin_settle"]["weight"]
    rows = [case(m) for m in covenants.VERIFY_MS]
    derived = []
    for r in rows:
        m = r["m"]
        v_real = r["V_standin_WU"] + verifier_wu
        solo = r["S_solo_standin_WU"] + verifier_wu
        per = (r["G_v_WU"] + v_real) / m + r["S_shared_WU"]["max"]
        derived.append({"m": m, "V_real_WU": v_real, "fixed_WU_per_settlement_shared": round(per),
                        "fixed_WU_per_settlement_solo": solo, "saving": round(solo / per, 1),
                        "bridges_settling_per_block_shared": int(BLOCK_WEIGHT // per),
                        "bridges_settling_per_block_solo": BLOCK_WEIGHT // solo})
        print(" ", derived[-1], flush=True)
    out = {"label": "G_v, V and S weights measured (gsr consensus, stand-in verifier, empty batches); V with the real "
                    "verifier and the per-settlement figures derived (verifier weight from zkproof_v.json)",
           "verifier_WU": verifier_wu, "leaf_sizes": {k: v for k, v in covenants.leaf_sizes().items()
                                                       if k.startswith(("verify", "cert", "settle"))},
           "measured": rows, "derived": derived}
    (M / "shared_verifier.json").write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
