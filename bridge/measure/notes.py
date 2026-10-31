#!/usr/bin/env python3
"""Notes module (branch `privacy`): on-chain bytes and guest cycles per join-split.

A state of FILL commitments and FILL/2 nullifiers (both trees of depth 32), then batches of m join-splits of one shape
(1-in-2-out: a payment with change; 2-in-2-out: a payment that merges two notes). For each batch: the DA bytes (each
a witness byte of the settlement, so 1 WU), and the guest's cycles (`bridge-host notes-exec`, executor only).
Derived: WU and cycles per join-split, join-splits per block next to the verifier (real, alone or shared, Q13), and
Metal proving time per join-split (measurements/scalability.json: seconds per segment).
Writes measurements/notes_module.json.

  python3 bridge/measure/notes.py [label]
"""
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
BRIDGE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BRIDGE)]
import notes  # noqa: E402
from gsrlib import sha  # noqa: E402

M = BRIDGE.parent / "measurements"
HOST = BRIDGE / "zkproof/target/release/bridge-host"
CASES = BRIDGE / "zkproof/build/cases/notes_measure"
FILL = 4_096
SIZES = (1, 16, 64, 256)
BLOCK_WEIGHT, COINBASE = 4_000_000, 10_000
bid = sha(b"notes measure")


def filled():
    st = notes.NotesState()
    for i in range(FILL):
        st.append(sha(b"filler cm %d" % i))
    for i in range(FILL // 2):
        st.insert(sha(b"filler nf %d" % i)[:notes.NF_LEN] + bytes(32 - notes.NF_LEN))
    return st


def batch(st, m, n_in):
    """m join-splits, each spending n_in fresh notes of one owner into a payment and change."""
    st = st.copy()
    b = notes.Batch()
    for j in range(m):
        k = notes.user_key(f"measure {j}")
        ins = []
        for x in range(n_in):
            n = notes.Note(50_000, k, sha(b"rho %d %d" % (j, x)))
            n.pos = st.append(n.cm(bid))
            ins.append(n)
        pay = notes.Note(30_000 * n_in, notes.user_key("payee"), sha(b"pay %d" % j))
        chg = notes.Note(20_000 * n_in, k, sha(b"chg %d" % j))
        b.joinsplits.append(notes.joinsplit(bid, ins, [pay.out(), chg.out()]))
    st.value += 50_000 * n_in * m
    return st, b


def run(st, b, tag):
    raw, _ = notes.encode(bid, st, st.value, 7, b)
    nat = notes.native(raw)
    assert nat["ok"], nat
    p = CASES / f"{tag}.bin"
    p.write_bytes(raw)
    r = subprocess.run([str(HOST), "notes-exec", str(p)], capture_output=True, text=True, check=True)
    g = json.loads(r.stdout.strip().splitlines()[-1])
    assert g["ok"] and g["journal"] == nat["pi"], g
    return {"da_bytes": len(bytes.fromhex(nat["da"])), "input_bytes": len(raw), "cycles_user": g["cycles_user"],
            "segments": g["segments"]}


def main():
    label = sys.argv[1] if len(sys.argv) > 1 else "current"
    CASES.mkdir(parents=True, exist_ok=True)
    base = filled()
    image = subprocess.run([str(HOST), "notes-id"], capture_output=True, text=True, check=True).stdout.strip()
    zv = json.loads((M / "zkproof_v.json").read_text())
    sv = json.loads((M / "shared_verifier.json").read_text())
    sc = json.loads((M / "scalability.json").read_text())
    verifier_wu = zv["real_settle"]["weight"]
    shared_wu = next(d for d in sv["derived"] if d["m"] == 32)["fixed_WU_per_settlement_shared"]
    seg_s, cps = sc["proving"]["seconds_per_segment"]["metal"], sc["proving"]["user_cycles_per_segment"]
    empty = run(base, notes.Batch(), "empty")
    out = {"label": "DA bytes and guest cycles measured (bridge-host notes-exec, executor); the rest derived",
           "image_id": image, "variant": label, "state": {"commitments": FILL, "nullifiers": FILL // 2 + 1},
           "empty_batch": empty, "shapes": {}}
    for n_in in (1, 2):
        rows = []
        for m in SIZES:
            st, b = batch(base, m, n_in)
            r = run(st, b, f"js{n_in}x{m}")
            r["joinsplits"] = m
            rows.append(r)
            print(f"  {n_in}-in-2-out x{m}: {r}", flush=True)
        lo, hi = rows[0], rows[-1]
        per_cyc = (hi["cycles_user"] - lo["cycles_user"]) / (hi["joinsplits"] - lo["joinsplits"])
        per_wu = (hi["da_bytes"] - lo["da_bytes"]) / (hi["joinsplits"] - lo["joinsplits"])
        metal = per_cyc / cps * seg_s
        per_block = {k: int((BLOCK_WEIGHT - COINBASE - fixed) // per_wu)
                     for k, fixed in (("verifier_alone", verifier_wu), ("verifier_shared_32", shared_wu))}
        out["shapes"][f"{n_in}-in-2-out"] = {
            "by_size": rows, "WU_per_joinsplit": round(per_wu, 1), "cycles_per_joinsplit": round(per_cyc),
            "metal_seconds_per_joinsplit": round(metal, 2), "joinsplits_per_block": per_block,
            "m4_pros_for_a_block_of_joinsplits_every_10_min": round(per_block["verifier_shared_32"] * metal / 600)}
    (M / "notes_module.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({k: {x: y for x, y in v.items() if x != "by_size"} for k, v in out["shapes"].items()}, indent=1))


if __name__ == "__main__":
    main()
