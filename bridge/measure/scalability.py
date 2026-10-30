#!/usr/bin/env python3
"""Scalability study (docs/notes/scalability.md): throughput, users and settlement cadence of one bridge, against
base-layer payments.

Measured here: guest cycles (`bridge-host exec`, executor only) vs accounts in the tree, tree depth and batch items.
Measured elsewhere and read: settlement and exit weights (zkproof_v.json, cost_model.json), proving time per segment
on an Apple M4 Pro CPU (zkproof_live_regtest.json), the size of a base-layer payment (live_regtest.json: a deposit,
1 P2TR key-path input, 2 outputs). Everything else is derived arithmetic. Writes measurements/scalability.json.

  python3 bridge/measure/scalability.py      (after `RISC0_SKIP_METAL=1 cargo build --release` in bridge/zkproof)
"""
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
BRIDGE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BRIDGE), str(BRIDGE / "zkproof"), str(BRIDGE / "runs")]
import difftest as dt  # noqa: E402
import ledger  # noqa: E402
from gsrlib import sha  # noqa: E402

M = BRIDGE.parent / "measurements"
CASES = BRIDGE / "zkproof/build/cases/scalability"
MAX_STANDARD_TX_WEIGHT, BLOCK_WEIGHT, BLOCK_S = 400_000, 4_000_000, 600
T_OP, T_FREEZE, K, DMAX = 144, 1_008, 144, 32       # SPEC §10 defaults
METAL_SPEEDUP = 2.47     # 2-segment proof, CPU 180.84 s -> Metal 73.16 s (metal branch, bridge/zkproof/METAL.md)
FEERATES = (1, 10, 50)


def scenario(D, n, users=()):
    """A tree of n filler accounts (no keys needed) plus signing users, and an empty batch."""
    s = dt.Scenario(f"scal D{D} n{n} u{len(users)}", D=D)
    leaves = {i: (sha(b"filler" + i.to_bytes(4, "little")), 10_000, 0) for i in range(n)}
    leaves.update({n + j: (u[1], 10_000_000, 0) for j, u in enumerate(users)})
    for t in (s.tree, s.t):
        t.leaves, t.by_pk = dict(leaves), {pk: i for i, (pk, _, _) in leaves.items()}
    s.old_value = sum(b for _, b, _ in leaves.values())
    return s


def execute(s, label):
    p = CASES / f"{label}.bin"
    p.write_bytes(ledger.encode(*s.bridge()))
    g = dt.run([str(dt.HOST), "exec", str(p)])
    assert g["ok"], label
    print(f"  {label:28} {g['cycles_user']:>12,} cycles {g['segments']:>5} segments", flush=True)
    return {"case": label, "cycles_user": g["cycles_user"], "segments": g["segments"]}


def measure_cycles():
    CASES.mkdir(parents=True, exist_ok=True)
    users = [dt.k(f"scal{j}") for j in range(64)]
    acc = {n: execute(scenario(24, n), f"D24_accounts{n}") for n in (0, 1_000, 4_000, 16_000)}
    depth = {D: execute(scenario(D, 1_000), f"D{D}_accounts1000") for D in (16, 32)}
    items = {}
    for n in (1_000, 16_000):
        base = scenario(24, n, users[:16])
        items[n, "base"] = execute(base, f"D24_{n}_base")
        for kind in ("transfer_existing", "transfer_new"):
            s = scenario(24, n, users[:16])
            for j in range(16):
                to = users[(j + 1) % 16][1] if kind == "transfer_existing" else dt.k(f"scal new {j}")[1]
                s.transfer(users[j], to, 1_000)
            items[n, kind] = execute(s, f"D24_{n}_{kind}16")
    s = scenario(24, 1_000, users[:16])
    for j in range(16):
        s.withdraw(users[j], 5_000, dt.dest("tr", f"scal w{j}"))
    items[1_000, "withdrawal"] = execute(s, "D24_1000_withdrawal16")
    s = scenario(24, 1_000, users[:16])
    for j in range(DMAX):
        s.deposit(dt.k(f"scal dep {j}")[1], 50_000, f"scal dep {j}")
    items[1_000, "deposit"] = execute(s, "D24_1000_deposit32")

    per = lambda n, kind, m=16: (items[n, kind]["cycles_user"] - items[n, "base"]["cycles_user"]) / m  # noqa: E731
    per_account = (acc[16_000]["cycles_user"] - acc[1_000]["cycles_user"]) / 15_000
    new_extra = (per(16_000, "transfer_new") - per(1_000, "transfer_new")) / 15_000   # free-index scan, per account
    model = {
        "per_account_in_tree_D24": round(per_account),
        "per_account_in_tree_by_D": {D: round(r["cycles_user"] / 1_000) for D, r in
                                     {16: depth[16], 24: acc[1_000], 32: depth[32]}.items()},
        "per_transfer_existing": round(per(16_000, "transfer_existing")),
        "per_new_account_scan_per_account_in_tree": round(new_extra),
        "per_transfer_new_at_16k_accounts": round(per(16_000, "transfer_new")),
        "per_withdrawal": round(per(1_000, "withdrawal")),
        "per_deposit_new_key_at_1k_accounts": round(per(1_000, "deposit", DMAX)),
        "user_cycles_per_segment": round(acc[16_000]["cycles_user"] / acc[16_000]["segments"]),
    }
    rows = list(acc.values()) + list(depth.values()) + list(items.values())
    return rows, model


def main():
    rows, cyc = measure_cycles()
    zv = json.loads((M / "zkproof_v.json").read_text())
    cm = json.loads((M / "cost_model.json").read_text())
    am = json.loads((M / "amortization.json").read_text())["inputs"]
    live = json.loads((M / "live_regtest.json").read_text())["log"]
    proofs = json.loads((M / "zkproof_live_regtest.json").read_text())["proofs"]

    # ---- weights (measured) ----
    settle = zv["real_settle"]["weight"]
    room = MAX_STANDARD_TX_WEIGHT - settle
    per_upd, per_wd, per_dep = am["S_per_transfer_new_account_WU"], am["S_per_withdrawal_WU"], am["S_per_deposit_WU"]
    payment = next(r["weight"] for r in live if r["label"].startswith("A deposit"))
    exits = {r["D"]: r["weight"] for r in cm["exit_vs_depth"] if r["kind"] == "exit"}
    split = next(r["weight"] for r in cm["exit_vs_depth"] if r["kind"] == "split")

    # ---- L1: one bridge, one settlement per block (D-3) ----
    upd = room // per_upd
    l1 = {"settlement_empty_WU": settle, "room_WU": room, "WU_per_changed_account": per_upd,
          "changed_accounts_per_settlement": upd,
          "transfers_per_block": {"two_new_accounts_each": upd // 2, "one_new_account_each": upd},
          "transfers_per_second": {"two_new_accounts_each": round(upd // 2 / BLOCK_S, 2),
                                   "one_new_account_each": round(upd / BLOCK_S, 2)},
          "withdrawals_per_block": room // (per_wd + per_upd), "deposits_per_block": min(DMAX, room // per_dep),
          "deposits_per_day": min(DMAX, room // per_dep) * 144}
    pays = BLOCK_WEIGHT // payment
    bridges = BLOCK_WEIGHT // MAX_STANDARD_TX_WEIGHT
    base = {"payment_WU": payment, "payments_per_block": pays, "payments_per_second": round(pays / BLOCK_S, 1),
            "full_settlements_per_block": bridges,
            "all_blocks_to_bridges_transfers_per_second": {
                "two_new_accounts_each": round(bridges * (upd // 2) / BLOCK_S, 1),
                "one_new_account_each": round(bridges * upd / BLOCK_S, 1)},
            "WU_per_transfer_full_settlement": {"two_new_accounts_each": round(MAX_STANDARD_TX_WEIGHT / (upd // 2)),
                                                "one_new_account_each": round(MAX_STANDARD_TX_WEIGHT / upd)},
            "breakeven_transfers_per_settlement": {"two_new_accounts_each": round(settle / (payment - 2 * per_upd)),
                                                   "one_new_account_each": round(settle / (payment - per_upd))}}

    # ---- proving (M4 Pro): seconds per 2^20-cycle segment, lift/join included, from the 2-segment proof ----
    two = max(proofs, key=lambda p: p["segments"])
    cpu_seg = (two["segment_proving_seconds"] + two["lift_join_seconds"]) / two["segments"]
    seg_s = {"cpu": round(cpu_seg, 1), "metal": round(cpu_seg / METAL_SPEEDUP, 1)}
    cps = cyc["user_cycles_per_segment"]
    hours = lambda cycles, hal: round(cycles / cps * seg_s[hal] / 3600, 2)  # noqa: E731
    tree = {n: {"cycles": cyc["per_account_in_tree_D24"] * n, "segments": round(cyc["per_account_in_tree_D24"] * n / cps),
                "hours_cpu": hours(cyc["per_account_in_tree_D24"] * n, "cpu"),
                "hours_metal": hours(cyc["per_account_in_tree_D24"] * n, "metal")}
            for n in (1_000, 16_000, 100_000, 1_000_000)}
    max_acc = {f"settle_every_{b}_blocks": {hal: int(b * BLOCK_S / seg_s[hal] * cps / cyc["per_account_in_tree_D24"])
                                            for hal in seg_s} for b in (1, T_OP, T_FREEZE)}
    tx = cyc["per_transfer_existing"]
    full = (upd // 2) * tx           # a full settlement of two-party transfers, without the tree (witness guest)
    proving = {"seconds_per_segment": seg_s, "user_cycles_per_segment": cps,
               "current_guest_tree_rebuild_D24": tree, "current_guest_max_accounts_per_machine": max_acc,
               "per_transfer": {"cycles": tx, "machine_seconds_cpu": round(tx / cps * seg_s["cpu"], 1),
                                "machine_seconds_metal": round(tx / cps * seg_s["metal"], 1)},
               "full_settlement_two_party_transfers": {"transfers": upd // 2, "cycles": full,
                                                       "hours_cpu": hours(full, "cpu"), "hours_metal": hours(full, "metal"),
                                                       "machines_metal_to_settle_every_block":
                                                           round(full / cps * seg_s["metal"] / BLOCK_S)}}

    # ---- users: mass exit after a freeze (no deadline: the frozen pool does not expire) ----
    e = exits[24]
    users = {"exit_WU_by_D": exits, "split_WU": split, "exits_per_full_block_D24": BLOCK_WEIGHT // e,
             "mass_exit_full_blocks_D24": {n: round(n * e / BLOCK_WEIGHT) for n in (10_000, 100_000, 1_000_000, 2 ** 24)},
             "exit_fee_sat_D24": {f: (e + 3) // 4 * f for f in FEERATES}}

    # ---- cadence: fee per settlement and per transfer ----
    vb = (settle + 3) // 4
    cadence = {"bounds_blocks": {"at_most_one_per": 1, "settle_any_after": T_OP, "request_deadline": K,
                                 "freeze_timeout_after": T_FREEZE},
               "fee_per_empty_settlement_sat": {f: vb * f for f in FEERATES},
               "fee_per_day_sat": {f"every_{b}_blocks": {f: vb * f * 144 // b for f in FEERATES} for b in (1, 6, 144)},
               "fee_per_transfer_sat_at_10_sat_vb": {n: round((settle / n + 2 * per_upd) / 4 * 10)
                                                     for n in (10, 100, 600, upd // 2)},
               "base_layer_payment_fee_sat_at_10_sat_vb": (payment + 3) // 4 * 10}

    out = {"label": "guest cycles measured (bridge-host exec, D = 24 unless noted); weights and proving times measured "
                    "elsewhere; the rest derived",
           "cycles_measured": rows, "cycles_model": cyc, "l1_one_bridge": l1, "base_layer": base,
           "proving": proving, "users": users, "cadence": cadence}
    (M / "scalability.json").write_text(json.dumps(out, indent=1) + "\n")
    for k in ("cycles_model", "l1_one_bridge", "base_layer", "proving", "users", "cadence"):
        print(k, json.dumps(out[k]))


if __name__ == "__main__":
    main()
