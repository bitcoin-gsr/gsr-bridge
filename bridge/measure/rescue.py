#!/usr/bin/env python3
"""Rescue (Q11, SPEC §7.4) against Script exits: a batch of m withdrawals settled on the frozen pool with one proof.

For m users who each withdraw their whole balance to a P2TR output, in a frozen tree of 16,000 accounts (D = 24):
- the rescue transaction with the stand-in verifier (weight measured; the m = 1,024 one checked with the gsr
  consensus code), and the guest's cycles for the same batch (`bridge-host exec`, executor only);
- derived: the weight with the real verifier (+ its measured overhead, measurements/zkproof_v.json), WU per exit,
  exits per block, blocks to empty a pool of 1M accounts, proving time per exit.
Script exits (SPEC §7.3) cost 2,753 WU each at D = 24 (measurements/cost_model.json).
Writes measurements/rescue.json.

  DYLD_LIBRARY_PATH=bridge/zkproof/build/capnp-shim python3 bridge/measure/rescue.py
"""
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
BRIDGE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BRIDGE), str(BRIDGE / "zkproof"), str(BRIDGE / "runs"), str(BRIDGE / "measure")]
import covenants  # noqa: E402
import difftest as dt  # noqa: E402
import ledger  # noqa: E402
import measure_costs  # noqa: E402
import transactions  # noqa: E402
from gsrlib import measure_tx, sha  # noqa: E402
from test_framework.key import sign_schnorr  # noqa: E402

M = BRIDGE.parent / "measurements"
CASES = BRIDGE / "zkproof/build/cases/rescue"
D, FILLER, BAL = 24, 16_000, 100_000
BLOCK_WEIGHT, COINBASE = 4_000_000, 10_000
SCRIPT_EXIT_WU = 2_753


def case(m):
    bid = sha(b"rescue measure")
    users = [dt.k(f"rescue{j}") for j in range(m)]
    t = ledger.AccountTree(D)
    for i in range(FILLER):
        t.set(i, sha(b"filler" + i.to_bytes(4, "little")), 10_000, 0)
    b = ledger.Batch(beneficiary=dt.BENEF)
    for j, (sk, pk) in enumerate(users):
        i = FILLER + j
        t.set(i, pk, BAL, 0)
        d = dt.dest("tr", f"rescue{j}")
        b.withdrawals.append((i, BAL, d, 0, sign_schnorr(sk, ledger.withdraw_msg(bid, i, BAL, d, 0), aux=bytes(32))))
    return bid, t, b


def measure(m, ws):
    bid, t, b = case(m)
    value = t.total()
    raw = ledger.encode(bid, t, value, covenants.RESCUE_SEQ, b)
    p = CASES / f"rescue{m}.bin"
    p.write_bytes(raw)
    g = dt.run([str(dt.HOST), "exec", str(p)])
    assert g["ok"], g
    t2, tr = ledger.run_program(bid, t, value, covenants.RESCUE_SEQ, b)
    assert tr.wd_total == m * BAL and len(tr.payouts) == m
    fu = transactions.Utxo(sha(b"rescue F %d" % m).hex(), 0, value, bytes(covenants.f_spk(bid, t.root()[0], D)))
    fz = transactions.FrozenPool(bid, t.copy(), {(D, 0): fu})
    X, Xs = transactions.rescue_tx(fz, tr, ws["sponsor"])
    row = {"exits": m, "cycles_user": g["cycles_user"], "segments": g["segments"], "da_bytes": len(tr.da),
           "standin_weight": X.get_weight()}
    if m == max(SIZES):
        r = measure_tx(X, Xs)
        assert "error" not in r, r
        row["standin_varops"], row["standin_budget"] = r["varops"], r["budget"]
    print(" ", row, flush=True)
    return row


SIZES = (16, 256, 1024)


def main():
    CASES.mkdir(parents=True, exist_ok=True)
    ws = {"sponsor": measure_costs.wallet("sponsor")}
    rows = [measure(m, ws) for m in SIZES]
    zv = json.loads((M / "zkproof_v.json").read_text())
    sc = json.loads((M / "scalability.json").read_text())
    verifier_wu = zv["real_settle"]["weight"] - zv["standin_settle"]["weight"]
    lo, hi = rows[0], rows[-1]
    per_exit_wu = (hi["standin_weight"] - lo["standin_weight"]) / (hi["exits"] - lo["exits"])
    fixed_real = hi["standin_weight"] + verifier_wu - per_exit_wu * hi["exits"]
    per_exit_cycles = (hi["cycles_user"] - lo["cycles_user"]) / (hi["exits"] - lo["exits"])
    seg_s, cps = sc["proving"]["seconds_per_segment"], sc["proving"]["user_cycles_per_segment"]
    per_block = int((BLOCK_WEIGHT - COINBASE - fixed_real) // per_exit_wu)
    metal_s = per_exit_cycles / cps * seg_s["metal"]
    derived = {
        "verifier_overhead_WU": verifier_wu,
        "fixed_WU_with_real_verifier": round(fixed_real),
        "WU_per_exit": round(per_exit_wu, 1),
        "exits_per_block_consensus": per_block,
        "exits_per_400kWU_rescue": int((400_000 - fixed_real) // per_exit_wu),
        "script_exit_WU": SCRIPT_EXIT_WU,
        "script_exits_per_block": (BLOCK_WEIGHT - COINBASE) // SCRIPT_EXIT_WU,
        "blocks_to_exit_1M_accounts": {"rescue": round(1_000_000 / per_block, 1),
                                       "script_exits": round(1_000_000 / ((BLOCK_WEIGHT - COINBASE) // SCRIPT_EXIT_WU), 1)},
        "cycles_per_exit": round(per_exit_cycles),
        "metal_seconds_per_exit": round(metal_s, 2),
        "m4_pros_to_prove_a_full_block_of_exits_every_block": round(per_block * metal_s / 600),
        "metal_hours_for_1M_exits": round(1_000_000 * metal_s / 3600),
    }
    out = {"label": "rescue weights measured with the stand-in verifier (the largest checked with gsr consensus code); "
                    "cycles measured (bridge-host exec); the rest derived",
           "tree": {"D": D, "accounts": FILLER + max(SIZES)}, "by_exits": rows, "derived": derived}
    (M / "rescue.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(derived, indent=1))


if __name__ == "__main__":
    main()
