#!/usr/bin/env python3
"""Workstream C5 / REPORT §7: amortized costs and batch capacity from measured transaction weights (no new
measurements).

Inputs: measurements/zkproof_v.json (an empty settlement with the RISC Zero verifier and with the stand-in),
measurements/measure_verifier_tx.json (only the compressed Stwo verifier, for comparison),
measurements/cost_model.json (settlement S per item, exits).
Output: measurements/amortization.json and a printed table. Everything here is derived arithmetic on measured
weights; fee rates are inputs.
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


MAX_STANDARD_TX_WEIGHT = 400_000
DA_PER_ACCOUNT = 48


def main():
    zv = json.loads((M / "zkproof_v.json").read_text())
    rv = json.loads((M / "measure_verifier_tx.json").read_text())
    # the verifier's share of a settlement: real minus stand-in settlement (RISC Zero), or the verifier alone (Stwo)
    vs = {"risc0 (bridge)": zv["real_settle"]["weight"] - zv["standin_settle"]["weight"],
          "stwo_c (comparison)": rv["stwo_c"]["weight"]}
    cm = json.loads((M / "cost_model.json").read_text())
    per_dep, s_base = fit(cm["settle_vs_deposits"], "d")
    per_req, _ = fit(cm["settle_vs_requests"], "r")
    per_tx, _ = fit(cm["settle_vs_transfers"], "transfers_to_new_accounts")
    per_wd, _ = fit(cm["settle_vs_withdrawals"], "withdrawals")
    exits = {r["D"]: r for r in cm["exit_vs_depth"] if r["kind"] == "exit"}
    out = {"inputs": {"S_base_WU": round(s_base), "S_per_deposit_WU": round(per_dep), "S_per_request_WU": round(per_req),
                      "S_per_transfer_new_account_WU": round(per_tx), "S_per_withdrawal_WU": round(per_wd),
                      "verifier_WU": vs},
           "label": "derived from measured weights (zkproof_v.json, measure_verifier_tx.json, cost_model.json)"}
    rows, cap = [], {}
    for v, V in vs.items():
        fixed = V + s_base          # per settlement: the verifier plus the base settlement
        room = MAX_STANDARD_TX_WEIGHT - fixed
        cap[v] = {"fixed_per_settlement_WU": round(fixed), "room_WU": round(room),
                  "deposits": int(room // per_dep), "requests": int(room // per_req),
                  "transfers_to_new_accounts": int(room // per_tx),
                  "withdrawals_from_distinct_accounts": int(room // (per_wd + DA_PER_ACCOUNT))}
        for n in (10, 100, 1000, cap[v]["transfers_to_new_accounts"]):
            # n L2 transfers settle with ~per_tx each (DA) + fixed share
            rows.append({"verifier": v, "V_WU": V, "fixed_per_settlement_WU": round(fixed),
                         "transfers_per_settlement": n, "WU_per_transfer": round(fixed / n + per_tx, 1)})
    out["capacity_per_settlement"] = cap
    out["per_transfer"] = rows
    fee_rows = []
    for D in (20, 24, 32):
        e = exits[D]
        for f in (1, 10, 100, 500):
            fee_rows.append({"D": D, "exit_weight": e["weight"], "feerate_sat_vb": f, "min_exitable_sat": e["vsize"] * f})
    out["min_exitable_balance"] = fee_rows
    (M / "amortization.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out["inputs"]))
    print(json.dumps(cap))
    for r in rows:
        print(r)
    for r in fee_rows:
        print(r)


if __name__ == "__main__":
    main()
