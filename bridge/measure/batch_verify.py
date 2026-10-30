#!/usr/bin/env python3
"""Batch signature check: guest cycles before and after, on identical inputs.

Runs the guest before batching (built from commit 94a46a2, path given) and the current one on the batch inputs that
compact_rollup.py writes (m transfers between distinct accounts of a 16,000-account tree, D = 24), and profiles the
current guest on 256 transfers (RISC0_PPROF_OUT, read with `go tool pprof`). Writes measurements/batch_verify.json.

  git worktree add --detach ../gsr-trustless-bridge-bvbase 94a46a2   # then, in its bridge/zkproof:
  RISC0_SKIP_METAL=1 cargo build --release
  python3 bridge/measure/batch_verify.py ../gsr-trustless-bridge-bvbase/bridge/zkproof/target/release/bridge-host
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

BRIDGE = Path(__file__).resolve().parents[1]
M = BRIDGE.parent / "measurements"
CASES = BRIDGE / "zkproof/build/cases/compact"
NEW = BRIDGE / "zkproof/target/release/bridge-host"
SIZES = (16, 64, 256, 1024)


def run(host, case, env=None):
    out = subprocess.run([str(host), "exec", str(CASES / f"D24_N16000_{case}.bin")], capture_output=True, text=True,
                         check=True, env={**os.environ, **(env or {})})
    return json.loads(out.stdout)


def profile(pb):
    """Flat share of the guest's top cost centres."""
    top = subprocess.run(["go", "tool", "pprof", "-top", "-nodecount=12", str(pb)], capture_output=True, text=True,
                         check=True).stdout
    total = int(re.search(r"of (\d+) total", top).group(1))
    rows = {}
    for line in top.splitlines():
        m = re.match(r"\s*(\d+)\s+[\d.]+%\s+[\d.]+%\s+(\d+)\s+[\d.]+%\s+(.+)$", line)
        if m:
            name = re.sub(r"\[[0-9a-f]+\]", "", m.group(3))[:90]
            rows[name] = {"flat": int(m.group(1)), "cum": int(m.group(2))}
    return {"total_cycles": total, "top": rows}


def main():
    old = Path(sys.argv[1]).resolve()
    ids = {k: subprocess.run([str(h), "id"], capture_output=True, text=True).stdout.strip() for k, h in (("old", old), ("new", NEW))}
    base = {k: run(h, "batchbase")["cycles_user"] for k, h in (("old", old), ("new", NEW))}
    rows = []
    for m in SIZES:
        c = {k: run(h, f"batch{m}")["cycles_user"] for k, h in (("old", old), ("new", NEW))}
        per = {k: round((c[k] - base[k]) / m) for k in c}
        rows.append({"transfers": m, "cycles_old": c["old"], "cycles_new": c["new"], "per_transfer_old": per["old"],
                     "per_transfer_new": per["new"], "saving": round(1 - per["new"] / per["old"], 3)})
        print(" ", rows[-1], flush=True)
    pb = BRIDGE / "zkproof/build/batch256.pb"
    run(NEW, "batch256", {"RISC0_PPROF_OUT": str(pb)})
    out = {"label": "guest cycles (bridge-host exec, executor) on identical inputs; per transfer = (batch - empty) / m",
           "image_ids": ids, "empty_batch": base, "by_batch_size": rows, "profile_new_256_transfers": profile(pb)}
    (M / "batch_verify.json").write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
