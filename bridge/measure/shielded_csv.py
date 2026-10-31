#!/usr/bin/env python3
"""Measurements of the Shielded CSV module (docs/notes/shielded-csv.md), into measurements/shielded_csv.json.

* Guest cycles of the client step by shape (`csv-host exec-step`, the executor): a new account from a mint, from
  coins, a state with a received coin, a state alone, many coins in and out, the operator's fee.
* Guest cycles of the settlement by content (`csv-host exec-settle`): n DA nullifiers, n operator burns, n deposits;
  the fixed cost and the cost of each.
* On-chain bytes: DA per payment and per burn, the request record, the genesis blob; payments per 4 MWU block.
* With --prove NAME=BINARY (repeatable, e.g. cpu=zkproof/target/release/csv-host and metal=<csv-host built against
  branch metal's prover>): the wall time and peak memory of a step from a mint, a payment step (a state and a
  received coin, so two receipts to resolve) and a settlement of 16 nullifiers.
* The proofs of the regtest lifecycle (measurements/shielded_csv_regtest.json), when it has run.

  RAYON_NUM_THREADS=10 python3 bridge/measure/shielded_csv.py [--prove NAME=BINARY]...
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
BRIDGE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BRIDGE)]
import csv_wallet  # noqa: E402
import peg  # noqa: E402
import shielded as S  # noqa: E402
from covlib import u32  # noqa: E402
from gsrlib import sha  # noqa: E402

HOST = BRIDGE / "zkproof/target/release/csv-host"
MEAS = BRIDGE.parent / "measurements"
TMP = Path(tempfile.mkdtemp(prefix="csv-measure-"))
BLOCK_WU = 4_000_000
NULLIFIER_DA, BURN_DA = 48, 6


def exec_(kind, raw):
    p = TMP / f"{kind}-{sha(raw).hex()[:16]}.bin"
    p.write_bytes(raw)
    out = subprocess.run([str(HOST), f"exec-{kind}", str(p)], capture_output=True, text=True, check=True).stdout
    g = json.loads(out.strip().splitlines()[-1])
    return {k: g[k] for k in ("cycles_user", "cycles_paging", "cycles_total", "segments", "assumptions")} | {"input_bytes": len(raw)}


def prove(host, kind, raw, out, receipts=()):
    out.mkdir(parents=True, exist_ok=True)
    (out / "input.bin").write_bytes(raw)
    t = time.time()
    p = subprocess.run(["/usr/bin/time", "-l", str(host), f"prove-{kind}", str(out / "input.bin"), str(out),
                        *map(str, receipts)], capture_output=True, text=True)
    wall = time.time() - t
    if p.returncode:
        raise RuntimeError(f"prove-{kind} failed: {p.stderr[-1500:]}")
    peak = next(int(x.split()[0]) for x in p.stderr.splitlines() if "peak memory footprint" in x)
    return json.loads((out / "stats.json").read_text()) | {"wall_s": round(wall, 1), "peak_memory_bytes": peak}


class Run:
    """A module state and its wallets (native steps), with every step input kept by label."""

    def __init__(self, step_id):
        self.step_id = step_id
        self.bid = sha(b"shielded csv measurement")
        self.st = S.CsvState(step_id, sha(b"vroot"))
        self.seq = 0
        self.W = {}
        self.inputs = {}
        self.op = self.wallet("operator")
        self.ben = self.op.address()

    def wallet(self, name):
        self.W[name] = csv_wallet.Wallet(name, self.bid, self.step_id, prover="native")
        return self.W[name]

    def deposits(self, pairs):
        return [(sha(f"deposit {self.seq} {k}".encode()) + u32(0), amount, peg.make_dep(self.bid, addr, bytes(32), 5))
                for k, (addr, amount) in enumerate(pairs)]

    def settle(self, b):
        b.beneficiary = self.ben
        self.st, tr = S.run_program(self.bid, self.st, self.st.value, self.seq, b)
        self.seq += 1
        self.ben = self.op.address()
        for w in self.W.values():
            w.scan(self.st)
            w.confirm(self.st)
        return tr

    def pay(self, label, w, outs, fee=0):
        raws = []
        run_step = S.run_step
        S.run_step = lambda raw: raws.append(raw) or run_step(raw)
        try:
            nf, coins, fee_h, _ = self.W[w].pay(self.st, outs, fee, spend_all=True)   # the shape names every input
        finally:
            S.run_step = run_step
        if label:
            self.inputs[label] = raws[0]
        return nf, coins, fee_h


def step_shapes(r):
    A, B, C, D = (r.wallet(n) for n in ("alice", "bob", "carol", "dave"))
    r.settle(S.Batch(deposits=r.deposits([(A.address(), 200_000), (B.address(), 100_000)])))
    nfA, (cAB,), feeA = r.pay("new account from 1 mint; 1 coin out and a fee", "alice", [(B.address(), 30_000)], 500)
    nfB, (cBC,), _ = r.pay("new account from 1 mint; 1 coin out", "bob", [(C.address(), 10_000)])
    ben = r.ben
    r.settle(S.Batch(nullifiers=[nfA, nfB]))
    B.receive(cAB)
    C.receive(cBC)
    r.op.receive(S.replace(feeA, rand=r.op.rands[ben]))
    outs8 = [(D.address(), 1_000 + k) for k in range(8)]
    nfA2, coins8, _ = r.pay("state alone; 8 coins out", "alice", outs8)
    nfB2, _, _ = r.pay("state and 1 received coin (a payment); 1 coin out and a fee", "bob", [(C.address(), 5_000)], 300)
    nfC, _, _ = r.pay("new account from 1 coin; 1 coin out", "carol", [(A.address(), 2_000)])
    nfO, _, _ = r.pay("new account from 1 fee label (the operator); 1 coin out", "operator", [(A.address(), 100)])
    r.settle(S.Batch(nullifiers=[nfA2, nfB2, nfC, nfO]))
    for c in coins8:
        D.receive(c)
    r.pay("new account from 8 coins; 1 coin out", "dave", [(A.address(), 8_000)])
    D.drop_pending()
    r.pay("new account from 8 coins; 14 coins out", "dave", [(A.address(), 100 + k) for k in range(S.MAX_COINS)])
    D.drop_pending()
    rows = {}
    for label, raw in r.inputs.items():
        rows[label] = exec_("step", raw)
        print(f"step  {label:66} {rows[label]['cycles_user']:>8} user {rows[label]['cycles_paging']:>7} paging "
              f"{rows[label]['cycles_total']:>8} total", flush=True)
    return rows


def settlement_costs(r, n=64):
    ws = [r.wallet(f"m{k}") for k in range(n)]
    r.settle(S.Batch(deposits=r.deposits([(w.address(), 50_000) for w in ws])))
    made = []
    for w in ws:
        dest = bytes([0x51, 0x20]) + sha(w.name.encode())
        nf, (c,), _ = r.pay(None, w.name, [(S.burn_address(r.bid, dest), 40_000)])
        made.append((nf, S.BurnIn(40_000, c.idx, c.partial, dest, c.path)))
    rows = {}

    def row(label, **kw):
        raw, _ = S.encode(r.bid, r.st, r.st.value, r.seq, S.Batch(beneficiary=r.ben, **kw))
        r.inputs[label] = raw
        rows[label] = exec_("settle", raw)
        print(f"settle {label:65} {rows[label]['cycles_user']:>9} user {rows[label]['cycles_total']:>9} total", flush=True)
        return rows[label]["cycles_user"]
    base = row("empty batch (the bond mint and the log append)")
    row("1 nullifier", nullifiers=[m[0] for m in made[:1]])
    row("2 nullifiers", nullifiers=[m[0] for m in made[:2]])
    nf16 = row("16 nullifiers", nullifiers=[m[0] for m in made[:16]])
    nf64 = row("64 nullifiers", nullifiers=[m[0] for m in made])
    b16 = row("16 nullifiers and their 16 burns", nullifiers=[m[0] for m in made[:16]], burns=[m[1] for m in made[:16]])
    d16 = row("16 deposits", deposits=r.deposits([(sha(f"addr {k}".encode()), 20_000) for k in range(16)]))
    marginal = {"fixed": base, "per_nullifier": round((nf64 - nf16) / 48), "per_burn": round((b16 - nf16) / 16),
                "per_deposit": round((d16 - base) / 16)}
    print("marginal user cycles", marginal, flush=True)
    return rows, marginal


def proofs(r, hosts):
    out = {}
    for name, host in hosts:
        d = TMP / name
        a = prove(host, "step", r.inputs["new account from 1 mint; 1 coin out and a fee"], d / "a")
        a2 = prove(host, "step", r.inputs["new account from 1 mint; 1 coin out"], d / "a2")
        # bob's payment spends his state (from a2) and alice's coin (from a)
        b = prove(host, "step", r.inputs["state and 1 received coin (a payment); 1 coin out and a fee"], d / "b",
                  [d / "a/receipt.bin", d / "a2/receipt.bin"])
        s = prove(host, "settle", r.inputs["16 nullifiers"], d / "s")
        out[name] = {"step from 1 mint": a, "payment step (2 assumptions)": b, "settlement of 16 nullifiers": s,
                     "rayon_threads": os.environ.get("RAYON_NUM_THREADS", "all")}
        for k, v in list(out[name].items())[:3]:
            print(f"{name:6} {k:30} {v['wall_s']:>7} s  {v['peak_memory_bytes'] / 2**30:5.1f} GiB", flush=True)
    return out


def main():
    hosts = [tuple(a.split("=", 1)) for i, a in enumerate(sys.argv) if i and sys.argv[i - 1] == "--prove"]
    ids = json.loads(subprocess.run([str(HOST), "ids"], capture_output=True, text=True, check=True).stdout)
    r = Run(bytes.fromhex(ids["csv_step"]))
    steps = step_shapes(r)
    settle, marginal = settlement_costs(r)
    res = {
        "image_ids": ids,
        "step_cycles": steps,
        "settlement_cycles": settle,
        "settlement_marginal_user_cycles": marginal,
        "bytes": {"da_per_payment": NULLIFIER_DA, "da_per_operator_burn": BURN_DA, "da_counts": 2,
                  "request_record": S.REQ_LEN, "genesis_blob": len(S.genesis_blob(S.CsvState(r.step_id, sha(b"vroot"))))},
        "payments_per_block": {"da_only": BLOCK_WU // NULLIFIER_DA,
                               "note": "witness bytes weigh 1 WU each: a 4 MWU block of DA alone; the settlement "
                                       "transaction's other weight is in measurements/shielded_csv_offline.json"},
    }
    old = MEAS / "shielded_csv.json"
    if not hosts and old.exists():
        res["proofs"] = json.loads(old.read_text()).get("proofs")
    if hosts:
        res["proofs"] = proofs(r, hosts)
    reg = MEAS / "shielded_csv_regtest.json"
    if reg.exists():
        res["regtest_proofs"] = json.loads(reg.read_text()).get("proofs")
    old.write_text(json.dumps(res, indent=1) + "\n")
    print("wrote measurements/shielded_csv.json")


if __name__ == "__main__":
    main()
