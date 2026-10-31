"""Phase 0 spikes of the Shielded CSV module (docs/notes/shielded-csv.md) -> measurements/shielded_csv_spikes.json.

Spike A: one client step in RISC Zero (`csv-spike step`): execute, prove the segment, lift, resolve one assumption
per previous step, a succinct receipt at the end. A chain s0a, s0b (no assumptions) -> s1 (two: the previous
state and one coin, a payment) -> s2 (one); s1x is s1 with a BIP 340 check in the step. Peak memory from
/usr/bin/time -l. Spike B: cycles of a Poseidon-Goldilocks permutation in the guest (`csv-spike poseidon`).

    python3 measure/shielded_csv_spikes.py [--metal <csv-spike binary built against projects/risc0-metal>]

The CPU binary is bridge/zkproof/target/release/csv-spike (build with RISC0_SKIP_METAL=1). Each `step` prints one
JSON line; the times are wall clock on an otherwise idle machine.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ZK = Path(__file__).resolve().parents[1] / "zkproof"
OUT = Path(__file__).resolve().parents[2] / "measurements/shielded_csv_spikes.json"
NODES = 320          # tree nodes a payment's init step hashes (see the note, §1)


def run(binary, *args, env=None):
    r = subprocess.run(["/usr/bin/time", "-l", str(binary), *map(str, args)], capture_output=True, text=True, env=env,
                       check=True)
    peak = int(re.search(r"(\d+)\s+peak memory footprint", r.stderr).group(1))
    return {**json.loads(r.stdout.strip().splitlines()[-1]), "peak_memory_bytes": peak}


def chain(binary, out, env):
    out.mkdir(parents=True, exist_ok=True)
    res = {}
    for name, schnorr, prevs in (("s0a", 0, []), ("s0b", 0, []), ("s1", 0, ["s0a", "s0b"]), ("s2", 0, ["s1"]),
                                 ("s1x", 1, ["s0a", "s0b"])):
        res[name] = run(binary, "step", out / name, NODES, schnorr, *(out / p for p in prevs), env=env)
        print(name, res[name]["total_seconds"], file=sys.stderr)
    return res


def main():
    cpu = ZK / "target/release/csv-spike"
    metal = Path(sys.argv[sys.argv.index("--metal") + 1]) if "--metal" in sys.argv else None
    env = {**os.environ, "RISC0_SKIP_METAL": "1"}
    m = {"step_image_id": subprocess.run([str(cpu), "id"], capture_output=True, text=True, check=True).stdout.strip(),
         "nodes": NODES, "machine": "Apple M4 Pro (14 cores, 48 GB)"}
    m["exec"] = [json.loads(subprocess.run([str(cpu), "exec", n, s, k], capture_output=True, text=True, check=True).stdout)
                 for n, s, k in (("0", "0", "0"), ("320", "0", "0"), ("320", "0", "1"), ("320", "0", "2"),
                                 ("320", "1", "2"), ("0", "1", "0"), ("640", "0", "2"))]
    m["poseidon"] = [json.loads(subprocess.run([str(cpu), "poseidon", n], capture_output=True, text=True,
                                               check=True).stdout) for n in ("1", "10", "100")]
    m["cpu"] = chain(cpu, ZK / "build/spikes/cpu", env)
    if metal:
        m["metal"] = chain(metal, ZK / "build/spikes/metal", {**os.environ})
    OUT.write_text(json.dumps(m, indent=1) + "\n")
    print(f"wrote {OUT}", file=sys.stderr)


if __name__ == "__main__":
    main()
