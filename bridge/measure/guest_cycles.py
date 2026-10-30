#!/usr/bin/env python3
"""Guest cycles per transfer, stage by stage, on identical inputs.

Runs each given `bridge-host` (one per stage of the guest, label=path) on the batch inputs that compact_rollup.py
writes (m transfers between distinct accounts of a 16,000-account tree, D = 24) and profiles the last one on 256
transfers (RISC0_PPROF_OUT, read with `go tool pprof`). Writes measurements/guest_cycles.json.

Stages measured on 2026-10-31 (each host built with `RISC0_SKIP_METAL=1 cargo build --release` at that state):
  before-batch = 94a46a2, batch-check = 9c95028, lazy-root = 9c95028 + the level-by-level root,
  hints = the lift_x hints, the in-place MSM and its limb digits (the commit that adds this script)

  python3 bridge/measure/guest_cycles.py before-batch=<host> batch-check=<host> lazy-root=<host> hints=<host>
"""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from batch_verify import BRIDGE, CASES, M, SIZES, profile  # noqa: E402


def cycles(host, case, env=None):
    import os
    out = subprocess.run([str(host), "exec", str(CASES / f"D24_N16000_{case}.bin")], capture_output=True, text=True,
                         check=True, env={**os.environ, **(env or {})})
    return json.loads(out.stdout)["cycles_user"]


def main():
    stages = [(a.split("=", 1)[0], Path(a.split("=", 1)[1]).resolve()) for a in sys.argv[1:]]
    ids = {k: subprocess.run([str(h), "id"], capture_output=True, text=True).stdout.strip() for k, h in stages}
    base = {k: cycles(h, "batchbase") for k, h in stages}
    rows = []
    for m in SIZES:
        row = {"transfers": m}
        for k, h in stages:
            c = cycles(h, f"batch{m}")
            row[k] = {"cycles": c, "per_transfer": round((c - base[k]) / m)}
        rows.append(row)
        print(" ", m, {k: row[k]["per_transfer"] for k, _ in stages}, flush=True)
    pb = BRIDGE / "zkproof/build/guest256.pb"
    cycles(stages[-1][1], "batch256", {"RISC0_PPROF_OUT": str(pb)})
    out = {"label": "guest cycles (bridge-host exec, executor) on identical inputs; per transfer = (batch - empty) / m",
           "stages": [k for k, _ in stages], "image_ids": ids, "empty_batch": base, "by_batch_size": rows,
           f"profile_{stages[-1][0]}_256_transfers": profile(pb)}
    (M / "guest_cycles.json").write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
