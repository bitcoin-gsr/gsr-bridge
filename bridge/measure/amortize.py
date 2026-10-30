#!/usr/bin/env python3
"""Workstream C5 / REPORT §7: amortized costs from measured transaction weights (no new measurements).

Inputs: measurements/zkproof_v.json (the bridge's V: RISC Zero verifier bound to PI, m = 1, 2, 4 certificates),
measurements/measure_verifier_tx.json (only the compressed Stwo V, for comparison), measurements/cost_model.json (settlement S,
withdrawal-tree expansion, exits).
Output: measurements/amortization.json and a printed table. Everything here is derived
arithmetic on measured weights; fee rates are inputs.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # bridge/
from gsrlib import HERE  # noqa: E402

M = HERE.parent / "measurements"


def fit(rows, xkey):
    """Least-squares slope/intercept of weight vs x."""
    xs = [r[xkey] for r in rows]
    ys = [r["weight"] for r in rows]
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
    return b, my - b * mx


def main():
    zv = json.loads((M / "zkproof_v.json").read_text())
    rv = json.loads((M / "measure_verifier_tx.json").read_text())
    vs = {"risc0 (bridge V)": {m: zv[f"real_m{m}"]["weight"] for m in (1, 4)},
          "stwo_c (comparison)": {m: rv[f"stwo_c_m{m}"]["weight"] for m in (1, 4)}}
    cm = json.loads((M / "cost_model.json").read_text())
    per_dep, s_base = fit(cm["settle_vs_deposits"], "d")
    per_req, _ = fit(cm["settle_vs_requests"], "r")
    per_tx, _ = fit(cm["settle_vs_transfers"], "transfers_to_new_accounts")
    per_wd, _ = fit(cm["settle_vs_withdrawals"], "withdrawals")
    w8 = next(r for r in cm["w_expand_vs_k"] if r["root_k"] == 8)["weight"]
    exits = {r["D"]: r for r in cm["exit_vs_depth"] if r["kind"] == "exit"}
    owner = {r["D"]: r for r in cm["exit_vs_depth"] if r["kind"] == "exit_owner"}
    out = {"inputs": {"S_base_WU": round(s_base), "S_per_deposit_WU": round(per_dep), "S_per_request_WU": round(per_req),
                      "S_per_transfer_new_account_WU": round(per_tx), "S_per_withdrawal_WU": round(per_wd),
                      "W_expand_k8_WU": w8, "W_expand_per_withdrawal_WU": round(w8 / 8 * 8 / 7)},
           "label": "derived from measured weights (zkproof_v.json, measure_verifier_tx.json, cost_model.json)"}
    rows = []
    for v, weights in vs.items():
        for m, V in weights.items():
            fixed = V / m + s_base          # per settlement: share of V plus the base settlement
            for n in (10, 100, 1000, 10000):
                # n L2 transfers to existing accounts settle with ~per_tx each (DA) + fixed share
                rows.append({"verifier": v, "m": m, "V_WU": V, "fixed_per_settlement_WU": round(fixed),
                             "transfers_per_settlement": n, "WU_per_transfer": round(fixed / n + per_tx, 1),
                             "vB_per_transfer": round((fixed / n + per_tx) / 4, 1)})
    out["per_transfer"] = rows
    fee_rows = []
    for D in (20, 24, 32):
        e = exits[D]
        for f in (1, 10, 100, 500):
            o = owner[D]
            fee_rows.append({"D": D, "exit_vsize": e["vsize"], "exit_owner_vsize": o["vsize"], "feerate_sat_vb": f,
                             "min_exitable_sat_exit_owner": o["vsize"] * f, "sponsored_exit_fee_sat": e["vsize"] * f})
    out["min_exitable_balance"] = fee_rows
    (M / "amortization.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out["inputs"]))
    for r in rows:
        print(r)
    for r in fee_rows:
        print(r)


if __name__ == "__main__":
    main()
