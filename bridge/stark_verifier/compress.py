#!/usr/bin/env python3
"""Workstream C2 lever: shrink the committed verifier script with more reusable macros.

The ported verifiers (port.py) already use macros for arithmetic, but their main scripts are
straight-line code: the per-query work is written out once per query. This tool extracts
repeated instruction sequences from the main script into new OP_MACRO declarations
(greedy, longest windows first, cost-aware), orders all declarations topologically with
the most-called macros first (indices < 253 take a 1-byte CompactSize), and checks that
the unrolled script is byte-identical to the original. The proof items are unchanged, so
the spend is the same computation with fewer committed bytes.

  python3 compress.py [stwo|risc0 ...]     writes measurements/verifier_compressed.json

Consensus weight and varops are measured with the gsr test_bitcoin vector runner
(gsrlib.measure_tx). The unrolling charge grows by 300 varops per substituted instruction.
"""
import json
import sys
import time
from collections import defaultdict
from heapq import heappush, heappop
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
from gsrlib import COIN, CScript, NUMS, c2tree, measure_tx  # noqa: E402
import convert  # noqa: E402
import port  # noqa: E402
from tapscript import compact, read_compact, tokenize  # noqa: E402

N_MACRO, N_CALLMACRO = 0xD0, 0xD1
OUT_JSON = HERE.parent.parent / "measurements/verifier_compressed.json"


def split(script):
    """-> (list of body bytes, main bytes)."""
    i, bodies = 0, []
    while i < len(script) and script[i] == N_MACRO:
        L, j = read_compact(script, i + 1)
        bodies.append(script[j:j + L])
        i = j + L
    return bodies, script[i:]


def tokens(code):
    """Instruction tokens: ('T', bytes) for an instruction, ('M', idx) for OP_CALLMACRO idx."""
    out, p = [], 0
    while p < len(code):
        if code[p] == N_CALLMACRO:
            idx, q = read_compact(code, p + 1)
            out.append(("M", idx))
            p = q
            continue
        _, _, _, ln = next(tokenize(code, p, len(code)))
        out.append(("T", bytes(code[p:p + ln])))
        p += ln
    return out


class Compressor:
    def __init__(self, script, min_saving=1):
        bodies, main = split(script)
        self.n_old = len(bodies)
        self.ids, self.toks = {}, []           # token -> int id, id -> token
        self.old_bodies = [[self.tid(t) for t in tokens(b)] for b in bodies]
        self.seqs = {"main": [self.tid(t) for t in tokens(main)]}
        self.new = []                          # new macro names in creation order
        self.min_saving = min_saving

    def tid(self, t):
        if t not in self.ids:
            self.ids[t] = len(self.toks)
            self.toks.append(t)
        return self.ids[t]

    def cost(self, i):
        t = self.toks[i]
        return len(t[1]) if t[0] == "T" else 2    # call cost estimate during search

    # -- search ------------------------------------------------------------
    def best_window(self, L):
        B1, M1 = 1_000_003, (1 << 61) - 1
        powL = pow(B1, L, M1)
        groups = defaultdict(list)
        costs = [self.cost(i) for i in range(len(self.toks))]
        for name, s in self.seqs.items():
            n = len(s)
            if n < L:
                continue
            h = 0
            for k in range(L):
                h = (h * B1 + s[k] + 1) % M1
            groups[h].append((name, 0))
            for k in range(L, n):
                h = (h * B1 + s[k] + 1 - (s[k - L] + 1) * powL) % M1
                groups[h].append((name, k - L + 1))
        best = None
        for occ in groups.values():
            if len(occ) < 2:
                continue
            name0, p0 = occ[0]
            w = tuple(self.seqs[name0][p0:p0 + L])
            wbytes = sum(costs[i] for i in w)
            # non-overlapping exact matches
            cnt, last = 0, {}
            for name, p in occ:
                if p < last.get(name, -1):
                    continue
                if tuple(self.seqs[name][p:p + L]) != w:
                    continue
                cnt += 1
                last[name] = p + L
            if cnt < 2:
                continue
            saving = cnt * (wbytes - 2) - (wbytes + 1 + len(compact(wbytes)))
            if saving >= self.min_saving and (best is None or saving > best[0]):
                best = (saving, w, cnt)
        return best

    def replace(self, w, mid):
        L = len(w)
        for name, s in self.seqs.items():
            out, k = [], 0
            while k < len(s):
                if s[k] == w[0] and tuple(s[k:k + L]) == w:
                    out.append(mid)
                    k += L
                else:
                    out.append(s[k])
                    k += 1
            self.seqs[name] = out

    def run(self, lengths=(1024, 768, 512, 384, 256, 192, 128, 96, 64, 48, 40, 32, 28, 24, 20, 16, 14, 12, 10, 8, 7, 6, 5,
                           4, 3, 2), log=print):
        t0 = time.time()
        for L in lengths:
            while True:
                b = self.best_window(L)
                if not b:
                    break
                saving, w, cnt = b
                name = f"n{len(self.new)}"
                mid = self.tid(("N", name))
                self.replace(w, mid)
                self.seqs[name] = list(w)
                self.new.append(name)
            log(f"  L={L:5}: {len(self.new)} new macros, main {len(self.seqs['main'])} tokens, {time.time() - t0:.0f}s")

    # -- assembly ------------------------------------------------------------
    def assemble(self):
        """Topological order (dependencies first), most-referenced first among ready macros."""
        nodes = [("M", i) for i in range(self.n_old)] + [("N", n) for n in self.new]
        body = {("M", i): self.old_bodies[i] for i in range(self.n_old)}
        body.update({("N", n): self.seqs[n] for n in self.new})
        refs = defaultdict(int)
        deps = {v: set() for v in nodes}
        for seq_owner, seq in [(None, self.seqs["main"])] + [(v, body[v]) for v in nodes]:
            for i in seq:
                t = self.toks[i]
                if t[0] in ("M", "N"):
                    refs[t] += 1
                    if seq_owner is not None:
                        deps[seq_owner].add(t)
        users = defaultdict(set)
        indeg = {v: len(deps[v]) for v in nodes}
        for v in nodes:
            for d in deps[v]:
                users[d].add(v)
        heap, order = [], []
        for v in nodes:
            if indeg[v] == 0:
                heappush(heap, (-refs[v], str(v), v))
        while heap:
            _, _, v = heappop(heap)
            order.append(v)
            for u in users[v]:
                indeg[u] -= 1
                if indeg[u] == 0:
                    heappush(heap, (-refs[u], str(u), u))
        assert len(order) == len(nodes), "cycle"
        index = {v: k for k, v in enumerate(order)}

        def enc(seq):
            out = bytearray()
            for i in seq:
                t = self.toks[i]
                if t[0] == "T":
                    out += t[1]
                else:
                    out += bytes([N_CALLMACRO]) + compact(index[t])
            return bytes(out)
        decls = b"".join(bytes([N_MACRO]) + compact(len(enc(body[v]))) + enc(body[v]) for v in order)
        return decls + enc(self.seqs["main"]), {"declarations": len(order), "new_macros": len(self.new),
                                                "decl_bytes": len(decls)}


MIN_SAVINGS = (8, 12, 16, 24, 32, 48)


def compress(name, log=print):
    """Greedy extraction for several minimum-saving thresholds; keep the smallest script."""
    d = port.load(name)
    orig = d["script"]
    best = None
    for ms in MIN_SAVINGS:
        c = Compressor(orig, min_saving=ms)
        c.run(log=lambda *a: None)
        cand, st = c.assemble()
        log(f"{name}: min_saving {ms:2}: {len(cand)} B ({st['new_macros']} new macros)")
        if best is None or len(cand) < len(best[0]):
            best = (cand, {**st, "min_saving": ms})
    new, st = best
    u0, _ = convert.unroll(orig)
    u1, _ = convert.unroll(new)
    assert u0 == u1, "unrolled scripts differ"
    t0, t1 = convert.decode_gsrnet(orig), convert.decode_gsrnet(new)
    # spends: same proof items, new tapscript
    d2 = dict(d)
    d2["script"] = new
    d2["info"] = c2tree(NUMS, [("verifier", CScript(new))])
    rows = {}
    for label, dd in (("original", d), ("compressed", d2)):
        tx, spent = port.build(dd, "11" * 32, 0, 10 * COIN)
        m = measure_tx(tx, spent)
        rows[label] = {"script_bytes": len(dd["script"]), "weight": tx.get_weight(), "vsize": tx.get_vsize(),
                       "varops": m.get("varops"), "budget": m.get("budget"), "error": m.get("error"),
                       "proof_item_bytes": sum(len(x) for x in d["items"]),
                       "unrolled_bytes": (t0 if label == "original" else t1)["unrolled_bytes"],
                       "unroll_charge_varops": (t0 if label == "original" else t1)["unroll_charge_varops"]}
        log(f"  {label:10} script {rows[label]['script_bytes']:7} B  weight {rows[label]['weight']:7} WU  "
            f"varops {rows[label]['varops']} / {rows[label]['budget']}  {rows[label]['error'] or 'pass'}")
    return {"verifier": name, **st, "unrolled_identical": True, **rows,
            "weight_saved": rows["original"]["weight"] - rows["compressed"]["weight"],
            "label": "measured: python3 bridge/stark_verifier/compress.py (gsr test_bitcoin vector runner)"}, new


def main():
    names = sys.argv[1:] or ["stwo", "risc0"]
    res = json.loads(OUT_JSON.read_text()) if OUT_JSON.exists() else {}
    for n in names:
        r, new = compress(n)
        res[n] = r
        (HERE.parent.parent / f"measurements/{n}_compressed_script.hex").write_text(new.hex() + "\n")
        OUT_JSON.write_text(json.dumps(res, indent=1) + "\n")


if __name__ == "__main__":
    main()
