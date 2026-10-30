#!/usr/bin/env python3
"""A parameterized copy of Ekrem's RISC Zero verifier generator, for measuring proof-side size levers (Q15).

Copied from gsr-stark-verifier `risc0-succinct/tools/generate.py` (MIT, commit 8ce0bde) and changed only to take
three parameters (`Params`); with the defaults it emits byte for byte the original script and witness
(`verifier_levers.py selftest` checks this):

  queries   FRI queries the verifier checks (stock: 50). The seal's queries are sampled one after another from the
            transcript, so the first Q queries of a stock 50-query seal are exactly a Q-query proof: the variant
            verifies a real seal truncated to Q queries.
  digest    Merkle digest bytes (stock: 32). A d-byte suite is SHA-256 truncated to d bytes for leaves, Merkle
            parents (SHA-256 of two d-byte children) and the commitments mixed into the transcript (zero-padded to
            32 bytes there); the transcript's pools stay 32 bytes. No such prover exists, so the witness is a real
            seal with every digest cut to d bytes: right sizes, wrong values (see `build_witness`).
  inv_rate  Reed-Solomon blowup (stock: 4). Changes the LDE domain (2^(18 + log2 inv_rate)), the Merkle path
            lengths, the check polynomial's split (4 * inv_rate columns, bit-reversed segments) and the DEEP point
            of the check combo (z^inv_rate). No such prover exists; the witness is synthetic (right sizes).

The original description follows.

Generate the Tapscript v2 verifier for a RISC Zero v3.0.6 succinct receipt under the padded SHA-256 suite.

The script is specialized to the recursion circuit (RECURSION:rev1v1, po2 18) and to one statement: the
control ID (code root), the control root it must be a leaf of, the inner control root and the claim digest in the
output globals.
Everything else -- the seal, the control-ID inclusion proof and per-query DEEP quotient hints -- is witness.

All field values are packed: an extension element is four 96-bit lanes of one integer (see packed.py). Row
values are kept in RISC Zero's Montgomery (R-scaled) form; every check is linear in them, so the R factor is
carried through instead of being removed.
"""
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gsrlib import SV  # noqa: E402
sys.path.insert(0, str(SV / "risc0-succinct/tools"))

import babybear as bb  # noqa: E402
import packed as pk  # noqa: E402
import reference as ref  # noqa: E402
import witness as wit  # noqa: E402
from babybear import P  # noqa: E402
from field import FN_SPREAD, Field, norm  # noqa: E402
from generate import Statement  # noqa: E402,F401  (the statement classes are shared with the original)
from gsr import Asm, Script, V, assemble, renumber_calls  # noqa: E402

FN_QUERY = 200
PO2 = 18
TRACE_TOP = 32
FRI_ROUNDS = 3
FINAL_DEGREE = 64
OUT_WORDS = 33
MASK_SHORT = 528
CHECK_COMBO = 5
SEAL_QUERIES = ref.QUERIES   # queries in a stock seal (50)
SEAL_DIGEST = 32


class Params:
    """queries, digest bytes, Reed-Solomon blowup (inv_rate); derived: domains, path lengths, check size."""

    def __init__(self, queries: int = 50, digest: int = 32, inv_rate: int = 4) -> None:
        assert inv_rate in (4, 8, 16, 32) and 16 <= digest <= 32 and 1 <= queries
        self.queries, self.digest, self.inv_rate = queries, digest, inv_rate
        self.log_rate = inv_rate.bit_length() - 1
        self.domain_po2 = PO2 + self.log_rate                                    # 20 at blowup 4
        self.trace_levels = self.domain_po2 - 5                                  # cap of 32 = 2^5 digests
        self.fri_leaf_po2 = [self.domain_po2 - 4 * (r + 1) for r in range(FRI_ROUNDS)]   # [16, 12, 8]
        self.fri_levels = [x - 5 for x in self.fri_leaf_po2]                    # [11, 7, 3]
        self.check_size = 4 * inv_rate
        self.remap = [int(format(i, f"0{self.log_rate}b")[::-1], 2) for i in range(inv_rate)]  # [0, 2, 1, 3]
        self.pool_steps = -(-queries // 8) - 1                                  # 8 positions per 32-byte pool

    @property
    def stock(self) -> bool:
        return (self.queries, self.digest, self.inv_rate) == (SEAL_QUERIES, SEAL_DIGEST, 4)

    def coeff_words(self, taps) -> int:
        return 4 * (taps.num_taps + self.check_size)

    def mask_long(self, taps) -> int:
        return max(10560, -(-4 * self.coeff_words(taps) // 8) * 8)

    def trunc(self) -> list:
        """Ops after a SHA256 that cut the digest to `digest` bytes (none for 32)."""
        return [] if self.digest == 32 else [self.digest, "LEFT"]

    def label(self) -> str:
        return f"q{self.queries}_d{self.digest}_r{self.inv_rate}"
QUERY_ITEMS = ["accum", "accum_path", "code", "code_path", "data", "data_path", "check", "check_path",
               "hints", "fri0", "fri0_path", "fri1", "fri1_path", "fri2", "fri2_path"]
# OP_TX selector: collate, all outputs, amount + scriptPubKey. The result is the concatenation of the serialized
# outputs (u64 LE amount, compact-size scriptPubKey), i.e. the BIP 341 `sha_outputs` preimage.
OUTPUTS_SELECTOR = bytes([0x00, 0x01, 0x00, 0x02, 0x00, 0x03])
CLAIM_OUT = 16
SETUP_ITEMS = ["out", "ctrl_index", "ctrl_path", "code_top", "data_top", "accum_top", "check_top", "coeff",
               "fri_top0", "fri_top1", "fri_top2", "final"]


def word_mask(n_words: int, sel) -> int:
    return sum(0xFFFFFFFF << (32 * i) for i in range(n_words) if sel(i))


class Rng:
    """The padded SHA-256 transcript: pool0/pool1 digests on the stack."""

    def __init__(self, a: Asm, pool0: bytes, pool1: bytes, digest: int = 32) -> None:
        self.a, self.digest = a, digest
        self.p0 = a.push(pool0, V("pool0"))
        self.p1 = a.push(pool1, V("pool1"))
        self.used = 0

    def step(self) -> None:
        a = self.a
        a.roll(self.p0)
        a.pick(self.p1)
        p0 = a.op("CAT", 2, V()).op("SHA256", 1, V("pool0")).top()
        a.pick(p0)
        a.roll(self.p1)
        self.p1 = a.op("CAT", 2, V()).op("SHA256", 1, V("pool1")).top()
        self.p0, self.used = p0, 0

    def mix(self, digest: V) -> None:
        a = self.a
        a.roll(self.p0)
        a.roll(digest)
        a.push(bytes(32 - self.digest) + b"\x01")   # a d-byte digest is zero-padded to the pool's 32 bytes
        a.op("CAT", 2, V()).op("XOR", 2, V())
        a.push(32)
        self.p0 = a.op("LEFT", 2, V("pool0")).top()
        self.step()

    def word(self) -> V:
        if self.used == 8:
            self.step()
        a = self.a
        a.pick(self.p0)
        a.push(4 * self.used)
        a.push(4)
        self.used += 1
        return a.op("SUBSTR", 3, V("w", 1 << 32)).top()

    def elem(self) -> V:
        a = self.a
        acc = self.word()
        for _ in range(5):
            w = self.word()
            a.roll(acc)
            a.push(32)
            a.op("LSHIFT", 2, V())
            a.roll(w)
            acc = a.op("ADD", 2, V()).top()
        a.push(P)
        return a.op("MOD", 2, V("elem", P)).top()

    def ext(self) -> V:
        a = self.a
        es = [self.elem() for _ in range(4)]
        a.roll(es[3])
        for k in (2, 1, 0):
            a.push(pk.W)
            a.op("LSHIFT", 2, V())
            a.roll(es[k])
            a.op("ADD", 2, V())
        a.st[-1] = V("ext", P, True)
        return a.top()


class Gen:
    def __init__(self, statement: Statement, circuit: dict, params: Params | None = None) -> None:
        self.stmt = statement
        self.circuit = circuit
        self.p = params or Params()
        self.taps = ref.TapSet(circuit)
        self.layout = wit.Layout(self.taps)
        self.layout.rows["check"] = self.p.check_size
        self.layout.coeff_words = self.p.coeff_words(self.taps)
        self.used: dict[int, list | Script] = {}

    # ---- shared emitters (work on any Asm) ----
    @staticmethod
    def size_check(a: Asm, v: V, n: int) -> None:
        a.pick(v)
        a.raw(assemble(["SIZE", "NIP", n, "NUMEQUAL", "VERIFY"]), 1)

    @staticmethod
    def range_check(a: Asm, v: V, masks: dict) -> None:
        """Every little-endian u32 word of `v` is < P: add 2^32-P to even (resp. odd) words in isolation and
        require no carry into the neighbouring word."""
        a.pick(v)
        a.pick(masks["me"])
        a.op("AND", 2, V())
        a.pick(masks["ce"])
        a.op("ADD", 2, V())
        a.pick(masks["mo"])
        a.op("AND", 2, V())
        a.pick(v)
        a.pick(masks["mo"])
        a.op("AND", 2, V())
        a.pick(masks["co"])
        a.op("ADD", 2, V())
        a.pick(masks["me"])
        a.op("AND", 2, V())
        a.raw(assemble(["OR", 0, "NUMEQUAL", "VERIFY"]), 2)

    def top_root(self, a: Asm, top: V, n: int) -> V:
        d, cut = self.p.digest, self.p.trunc()
        level = []
        for i in range(n // 2):
            a.pick(top)
            a.push(2 * d * i)
            a.push(2 * d)
            a.op("SUBSTR", 3, V())
            level.append(a.raw(assemble(["SHA256", *cut]), 1, V("h")).top())
        while len(level) > 1:
            nxt = []
            for j in range(0, len(level), 2):
                a.roll(level[j])
                a.roll(level[j + 1])
                nxt.append(a.raw(assemble(["CAT", "SHA256", *cut]), 2, V("h")).top())
            level = nxt
        return level[0]

    def merkle(self, a: Asm, row: V, path: V, levels: int, bits: list[V], top: V, toff: V) -> None:
        d, cut = self.p.digest, self.p.trunc()
        a.pick(row)
        a.raw(assemble(["SHA256", *cut]), 1, V("cur"))
        for k in range(levels):
            a.pick(path)
            a.push(d * k)
            a.push(d)
            a.op("SUBSTR", 3, V())
            a.pick(bits[k])
            a.raw(assemble(["IF", "SWAP", "ENDIF", "CAT", "SHA256", *cut]), 3, V("cur"))
        a.pick(top)
        a.pick(toff)
        a.push(d)
        a.op("SUBSTR", 3, V())
        a.raw(assemble(["EQUAL", "VERIFY"]), 2)

    @staticmethod
    def column(a: Asm, x: V, stride: int, i: int, consts: dict) -> V:
        """Extension element from words (i, i+stride, i+2 stride, i+3 stride) of `x`, packed into 96-bit lanes:
        mask the four words, then one multiplication moves word j from bit 32*stride*j to 3G + 96 j."""
        a.pick(x)
        if i:
            a.push(32 * i)
            a.op("RSHIFT", 2, V())
        a.pick(consts[f"mcol{stride}"])
        a.op("AND", 2, V())
        a.pick(consts[f"ccol{stride}"])
        a.op("MUL", 2, V())
        a.push(3 * (32 * stride - pk.W))
        a.op("RSHIFT", 2, V())
        a.pick(consts["mask4"])
        return a.op("AND", 2, V("col", P, True)).top()

    @staticmethod
    def column_consts(stride: int) -> tuple[int, int]:
        g = 32 * stride - pk.W
        mcol = sum(0xFFFFFFFF << (32 * stride * j) for j in range(4))
        ccol = sum(1 << (g * (3 - j)) for j in range(4))
        return mcol, ccol

    # ---- constraint evaluation (poly_ext), one straight-line block in the main script ----
    def poly_ext(self, f: Field, eval_u: list, out_vals: dict, mix: list[V], poly_mix: V) -> V:
        block = self.circuit["poly_ext"]["block"]
        fp: list = []
        mx: list = []
        pows = {1: poly_mix}

        def powmix(e: int) -> V:
            if e not in pows:
                h = e // 2
                pows[e] = f.mul(powmix(h), powmix(e - h))
            return pows[e]

        def prep(i: int, limit: int) -> None:
            v = fp[i]
            if isinstance(v, V) and v.bound > limit:
                fp[i] = f.reduce(v, consume=False)

        def scaled(term, e: int):
            """poly_mix^e * term."""
            if e == 0:
                return term
            if isinstance(term, V) and term.ext and term.bound > pk.MUL_IN_BOUND:
                term = f.reduce(term, consume=False)
            return f.mul(powmix(e), term)

        def add_tot(tot, term):
            if isinstance(tot, int) and tot == 0:
                return term
            return f.add(tot, term)

        for step in block:
            op = step[0]
            if op == "Const":
                fp.append(norm(step[1]))
            elif op == "ConstExt":
                fp.append(norm(tuple(step[1:5])))
            elif op == "Get":
                fp.append(eval_u[step[1]])
            elif op == "GetGlobal":
                fp.append(out_vals[step[2]] if step[1] == 0 else mix[step[2]])
            elif op in ("Add", "Sub", "Mul"):
                x, y = fp[step[1]], fp[step[2]]
                cx, cy = not isinstance(x, V), not isinstance(y, V)
                if cx and cy:
                    fx, fy = bb_ext(x), bb_ext(y)
                    r = bb.add(fx, fy) if op == "Add" else bb.sub(fx, fy) if op == "Sub" else bb.mul(fx, fy)
                    fp.append(norm(r))
                    continue
                if op == "Add":
                    fp.append(y if cx and x == 0 else x if cy and y == 0 else f.add(x, y))
                elif op == "Sub":
                    fp.append(x if cy and y == 0 else f.sub(x, y))
                else:
                    if (cx and x == 0) or (cy and y == 0):
                        fp.append(0)
                    elif cx and x == 1:
                        fp.append(y)
                    elif cy and y == 1:
                        fp.append(x)
                    else:
                        if isinstance(x, V) and isinstance(y, V) and x.ext and y.ext:
                            prep(step[1], pk.MUL_IN_BOUND)
                            prep(step[2], pk.MUL_IN_BOUND)
                        elif isinstance(x, V) and isinstance(y, V):
                            if x.bound * y.bound >= 1 << 95:
                                prep(step[1] if x.bound >= y.bound else step[2], 1 << 35)
                        fp.append(f.mul(fp[step[1]], fp[step[2]]))
            elif op == "True":
                mx.append((0, 0))
            elif op == "AndEqz":
                tot, e = mx[step[1]]
                term = fp[step[2]]
                if not (isinstance(term, int) and term == 0):
                    tot = add_tot(tot, scaled(term, e))
                mx.append((tot, e + 1))
            elif op == "AndCond":
                tot, e = mx[step[1]]
                itot, ie = mx[step[3]]
                cond = fp[step[2]]
                if not (isinstance(itot, int) and itot == 0) and not (isinstance(cond, int) and cond == 0):
                    t = itot if (isinstance(cond, int) and cond == 1) else f.mul(cond, itot)
                    tot = add_tot(tot, scaled(t, e))
                mx.append((tot, e + ie))
            else:
                raise ValueError(op)
        tot = mx[self.circuit["poly_ext"]["ret"]][0]
        assert isinstance(tot, V)
        return tot

    # ---- the per-query function body ----
    def query_body(self, persist: list[V], pv: dict) -> tuple[Script, list[V]]:
        items = {n: V(n) for n in QUERY_ITEMS}
        p = self.p
        pos = V("pos", 1 << p.domain_po2)
        a = Asm([items[n] for n in reversed(QUERY_ITEMS)] + persist + [pos])
        f = Field(a, inline=False, used=self.used)
        taps = self.taps

        # position-derived values
        a.pick(pos)
        bits = []
        for _ in range(p.trace_levels):
            b = V("bit", 2)
            a.raw(assemble(["DUP", 1, "AND", 0, "ADD", "SWAP", "2DIV"]), 1, b, V("p"))
            bits.append(b)
        a.op("DROP", 1)

        def derived(ops: list, tag: str, bnd: int = 1 << p.domain_po2) -> V:
            a.pick(pos)
            a.raw(assemble(ops), 1, V(tag, bnd))
            return a.top()

        def cap_offset(levels: int, tag: str) -> V:
            """Byte offset of the query's entry in a 32-digest cap: (pos >> levels) % 32 * digest."""
            if p.digest == 32:
                sh = levels - 5
                ops = ([sh, "RSHIFT"] if sh > 0 else [1 << -sh, "MUL"] if sh < 0 else []) + [992, "AND"]
            else:
                ops = ([levels, "RSHIFT"] if levels else []) + [31, "AND", p.digest, "MUL"]
            return derived(ops, tag)

        toff = cap_offset(p.trace_levels, "toff")
        fri_toff = [cap_offset(p.fri_levels[r], f"t{r}") for r in range(FRI_ROUNDS)]
        quot = [derived([p.fri_leaf_po2[0], "RSHIFT"], "q0")]
        quot += [derived([p.fri_leaf_po2[r], "RSHIFT", 15, "AND"], f"q{r}") for r in (1, 2)]
        windows = -(-p.domain_po2 // 4)
        nib = {(0, 4): derived([4, "MUL", 60, "AND"], "n0")}
        for k in range(1, windows):
            nib[(k, 4)] = derived([4 * k - 2, "RSHIFT", 60, "AND"], f"n{k}")
        # Partial top windows of pos mod 2^bits (only when bits is not a multiple of 4, i.e. blowup != 4, 16 ...)
        for bits_r in [p.fri_leaf_po2[r] for r in range(FRI_ROUNDS)]:
            k, w = bits_r // 4, bits_r % 4
            if w and (k, w) not in nib:
                mask = ((1 << w) - 1) * 4
                nib[(k, w)] = derived(([4, "MUL"] if k == 0 else [4 * k - 2, "RSHIFT"]) + [mask, "AND"], f"n{k}.{w}")
        a.drop(pos)

        def power(base: int, nbits: int, tag: str, top_bits_free: bool = False) -> V:
            """base^(pos mod 2^nbits) from 4-bit windows; top_bits_free: pos < 2^nbits, so no mask is needed."""
            acc: V | None = None
            for k in range(-(-nbits // 4)):
                w = min(4, nbits - 4 * k)
                table = b"".join(struct.pack("<I", pow(base, v << (4 * k), P)) for v in range(1 << w))
                a.push(table)
                a.pick(nib[(k, 4 if top_bits_free else w)])
                a.push(4)
                a.op("SUBSTR", 3, V("t", P))
                if acc is not None:
                    a.raw(assemble(["MUL", P, "MOD"]), 2, V(tag, P))
                acc = a.top()
            assert acc is not None
            return acc

        x = power(bb.ROU_FWD[p.domain_po2], p.domain_po2, "x", top_bits_free=True)
        s_r = [power(bb.ROU_REV[p.fri_leaf_po2[r] + 4], p.fri_leaf_po2[r], f"s{r}") for r in range(FRI_ROUNDS)]
        xf = power(bb.ROU_FWD[p.fri_leaf_po2[-1]], p.fri_leaf_po2[-1], "xf")
        for v in nib.values():
            a.drop(v)

        # trace and check rows
        rows = {}
        for g in ("accum", "code", "data", "check"):
            row = a.roll(items[g])
            self.size_check(a, row, 4 * self.layout.rows[g])
            self.range_check(a, row, pv["masks"])
            path = a.roll(items[g + "_path"])
            self.size_check(a, path, p.digest * p.trace_levels)
            self.merkle(a, row, path, p.trace_levels, bits, pv[g + "_top"], toff)
            a.drop(path)
            rows[g] = row
        groups = {ref.GROUP_ACCUM: "accum", ref.GROUP_CODE: "code", ref.GROUP_DATA: "data"}

        # tot_c = sum over registers of mix^r * row value
        members: list[list[tuple[int, str, int]]] = [[] for _ in range(CHECK_COMBO + 1)]
        for r, reg in enumerate(taps.regs):
            members[reg["combo"]].append((r, groups[reg["group"]], reg["offset"]))
        for i in range(p.check_size):
            members[CHECK_COMBO].append((taps.reg_count + i, "check", i))
        tot = []
        for c in range(CHECK_COMBO + 1):
            terms = []
            for r, g, off in members[c]:
                a.pick(rows[g])
                a.push(4 * off)
                a.push(4)
                a.op("SUBSTR", 3, V("w", P))
                if r:
                    a.pick(pv["mixpow"][r])
                    a.op("MUL", 2, V("mw", pk.REDUCED * P, True))
                terms.append(a.top())
            tot.append(f.reduce(f.sum(terms)))
        for g in rows:
            a.drop(rows[g])

        xp = [1, x]
        for _ in range(6):
            xp.append(f.reduce(f.mul(xp[-1], x)))

        hints = a.roll(items["hints"])
        self.size_check(a, hints, 16 * (CHECK_COMBO + 1))
        self.range_check(a, hints, pv["masks"])
        qv = []
        for c in range(CHECK_COMBO + 1):
            a.pick(hints)
            a.push(16 * c)
            a.push(16)
            a.op("SUBSTR", 3, V())
            qv.append(f.fn(FN_SPREAD, pk.spread_ops(), 1, V("q", 1 << 32, True)))
        a.drop(hints)

        # q_c * D_c(x) == tot_c - U_c(x)
        for c in range(CHECK_COMBO + 1):
            dco = pv["dcoef"][c]
            n = len(dco)
            terms = [f.fetch(dco[0])]
            for j in range(1, n):
                terms.append(f.mul(dco[j], xp[j]))
            terms.append(f.fetch(xp[n]))
            d = f.reduce(f.sum(terms))
            cu = pv["cu"][c]
            terms = [f.fetch(cu[0])]
            for k in range(1, len(cu)):
                terms.append(f.mul(cu[k], xp[k]))
            u = f.sum(terms)
            e = f.mul(qv[c], d, cy=True)
            e = f.add(e, u, True, True)
            e = f.sub(e, tot[c], True, True)
            f.canon(e)
            a.raw(assemble([0, "NUMEQUAL", "VERIFY"]), 1)
        for v in qv:
            a.roll(v)
        goal = f.reduce(f.sum(qv))

        # FRI rounds
        for r in range(FRI_ROUNDS):
            row = a.roll(items[f"fri{r}"])
            self.size_check(a, row, 256)
            self.range_check(a, row, pv["masks"])
            path = a.roll(items[f"fri{r}_path"])
            self.size_check(a, path, p.digest * p.fri_levels[r])
            self.merkle(a, row, path, p.fri_levels[r], bits, pv[f"fri_top{r}"], fri_toff[r])
            a.drop(path)
            gc = f.canon(goal)
            cols = [self.column(a, row, 16, i, pv) for i in range(16)]
            a.pick(quot[r])
            a.raw(assemble([15, "SWAP", "SUB", "PICK"]), 1, V("dq"))
            a.pick(gc)
            a.raw(assemble(["NUMEQUAL", "VERIFY"]), 2)
            y = f.reduce(f.mul(pv["rmix"][r], s_r[r]))
            lvl, ys, w = cols, y, bb.ROU_REV[4]
            while len(lvl) > 1:
                n = len(lvl) // 2
                nxt = []
                for i in range(n):
                    e = f.add(lvl[i], lvl[i + n])
                    o = f.sub(lvl[i], lvl[i + n], True, True)
                    if i:
                        o = f.mul(o, pow(w, i, P), True)
                    t = f.mul(ys, o, cy=True)
                    nxt.append(f.add(e, t, True, True))
                lvl = nxt
                if n > 1:
                    ys = f.mul(ys, ys)
                w = w * w % P
            goal = f.reduce(f.mul(lvl[0], pow(16, P - 2, P), True))
            a.drop(row)

        # final polynomial at xf
        xfp = [1, xf]
        for _ in range(FINAL_DEGREE - 2):
            xfp.append(f.reduce(f.mul(xfp[-1], xf)))
        terms = [f.fetch(pv["final"][0])]
        for k in range(1, FINAL_DEGREE):
            terms.append(f.mul(pv["final"][k], xfp[k]))
        fx = f.canon(f.sum(terms))
        f.canon(goal)
        a.roll(fx)
        a.raw(assemble(["NUMEQUAL", "VERIFY"]), 2)

        for name in QUERY_ITEMS:
            assert not a.has(items[name]), name
        above = len(a.st) - len(persist)
        assert a.st[:len(persist)] == persist
        a.s.drop_n(above)
        a.st = list(persist)
        return a.s, persist

    # ---- setup: transcript, commitments, constraint check, per-proof constants ----
    def covenant(self, m: Asm) -> V:
        """Return the claim digest, with the spending transaction's serialized outputs as journal, as packed
        output-global words."""
        st = self.stmt
        jd = st.journal_digest(m)

        m.push(st.output_head)
        m.roll(jd)
        m.op("CAT", 2, V())
        m.push(st.output_tail)
        m.op("CAT", 2, V())
        m.op("SHA256", 1, V())
        m.push(st.claim_head)
        m.raw(assemble(["SWAP", "CAT"]), 2, V())
        m.push(st.claim_tail)
        m.op("CAT", 2, V())
        claim = m.op("SHA256", 1, V("claim")).top()
        # Claim digest half i (u16 LE) lands in output global CLAIM_OUT + i as a Montgomery word.
        acc = None
        for i in range(16):
            m.pick(claim)
            m.push(2 * i)
            m.push(2)
            m.op("SUBSTR", 3, V())
            m.push(bb.R)
            word = m.raw(assemble(["MUL", P, "MOD", 32 * (CLAIM_OUT + i), "LSHIFT"]), 2, V()).top()
            if acc is not None:
                m.roll(acc)
                m.roll(word)
                word = m.op("ADD", 2, V()).top()
            acc = word
        m.drop(claim)
        assert acc is not None
        return acc

    def generate(self, plan: dict[int, int] | None = None, pool: list[int] | None = None) -> tuple[Script, dict]:
        """Emit the verifier. Pass the `info["accesses"]` of a first call as `plan` to emit liveness-optimized code."""
        taps, circuit, p = self.taps, self.circuit, self.p
        d, cut = p.digest, p.trunc()
        mask_long = p.mask_long(taps)
        V.serial = 0
        self.used = {}
        q_items = [[V(f"q{q}.{n}") for n in QUERY_ITEMS] for q in range(p.queries)]
        s_items = {n: V(n) for n in SETUP_ITEMS}
        base = [v for q in reversed(range(p.queries)) for v in reversed(q_items[q])]
        x_items = {n: V(n) for n in self.stmt.extra_items}
        heads = [V(n) for n in self.stmt.head_names]
        m = Asm(base + [s_items[n] for n in reversed(SETUP_ITEMS)] + list(x_items.values()) + heads, plan)
        f = Field(m, inline=False, used=self.used, pool=pool)
        self.stmt.prologue(m, x_items, heads)
        prologue_len = len(m.s.code)

        # range-check masks
        masks = {}
        for name, pattern in (("me", b"\xff" * 4 + bytes(4)), ("mo", bytes(4) + b"\xff" * 4),
                              ("ce", struct.pack("<I", (1 << 32) - P) + bytes(4)),
                              ("co", bytes(4) + struct.pack("<I", (1 << 32) - P))):
            m.push(pattern)
            size = len(pattern)
            while size < mask_long:
                m.raw(assemble(["DUP", "CAT"]), 1, V())
                size *= 2
            m.push(mask_long)
            masks[name] = m.op("LEFT", 2, V(name + "L")).top()
        short = {}
        for name in masks:
            m.pick(masks[name])
            m.push(MASK_SHORT)
            short[name] = m.op("LEFT", 2, V(name)).top()

        rng_host = ref.Rng()
        for info in (ref.PROOF_SYSTEM_INFO, circuit["circuit_info"].encode()):
            h = ref.sha(ref.words_bytes([bb.to_mont(b) for b in info] + [0] * (16 - len(info))))
            rng_host.mix(h[:d] + bytes(32 - d))
        rng = Rng(m, rng_host.pool0, rng_host.pool1, d)

        def commit_bytes(v: V) -> None:
            m.pick(v)
            rng.mix(m.raw(assemble(["SHA256", *cut]), 1, V("d")).top())

        claim_words = self.covenant(m) if self.stmt.covenant else None

        # output globals and po2
        out = m.roll(s_items["out"])
        self.size_check(m, out, 4 * OUT_WORDS)
        self.range_check(m, out, masks)
        commit_bytes(out)
        m.pick(out)
        m.push(4 * (OUT_WORDS - 1))
        m.push(4)
        m.op("SUBSTR", 3, V())
        m.raw(assemble([PO2, "NUMEQUAL", "VERIFY"]), 1)
        fixed = self.stmt.fixed_out()
        bound = set(fixed) | (set(range(CLAIM_OUT, CLAIM_OUT + 16)) if claim_words else set())
        m.pick(out)
        m.push(word_mask(OUT_WORDS, lambda i: i in bound))
        m.op("AND", 2, V())
        m.push(sum(bb.to_mont(v) << (32 * i) for i, v in fixed.items()))
        if claim_words:
            m.roll(claim_words)
            m.op("ADD", 2, V())
        m.raw(assemble(["NUMEQUAL", "VERIFY"]), 2)
        out_vals: dict[int, int | V] = dict(fixed)
        for i in range(circuit["output_size"]):
            if i not in fixed:
                m.pick(out)
                m.push(4 * i)
                m.push(4)
                m.op("SUBSTR", 3, V())
                m.push(bb.R_INV)
                out_vals[i] = m.raw(assemble(["MUL", P, "MOD"]), 2, V(f"out{i}", P)).top()
        m.drop(out)

        # trace commitments; the code root must be a leaf of the control root
        tops = {}
        for g in ("code", "data", "accum", "check"):
            t = m.roll(s_items[g + "_top"])
            self.size_check(m, t, d * TRACE_TOP)
            root = self.top_root(m, t, TRACE_TOP)
            tops[g] = t
            if g == "code":
                m.pick(root)
                m.push(self.stmt.control_id[:d])
                m.raw(assemble(["EQUAL", "VERIFY"]), 2)
                idx = m.roll(s_items["ctrl_index"])
                path = m.roll(s_items["ctrl_path"])
                self.size_check(m, path, d * 8)
                cur = m.pick(root)
                for k in range(8):
                    m.roll(cur)
                    m.pick(path)
                    m.push(d * k)
                    m.push(d)
                    m.op("SUBSTR", 3, V())
                    m.pick(idx)
                    cur = m.raw(assemble([1, "AND", 0, "ADD", "IF", "SWAP", "ENDIF", "CAT", "SHA256", *cut]), 3,
                                V("cur")).top()
                    m.roll(idx)
                    idx = m.op("2DIV", 1, V("idx")).top()
                m.drop(path)
                m.roll(idx)
                m.raw(assemble([0, "NUMEQUAL", "VERIFY"]), 1)
                m.roll(cur)
                m.push(self.stmt.control_root[:d])
                m.raw(assemble(["EQUAL", "VERIFY"]), 2)
            rng.mix(root)
            if g == "data":
                mix = [rng.elem() for _ in range(circuit["mix_size"])]
            elif g == "accum":
                poly_mix = rng.ext()
            elif g == "check":
                z = rng.ext()

        coeff = m.roll(s_items["coeff"])
        self.size_check(m, coeff, 4 * self.layout.coeff_words)
        self.range_check(m, coeff, masks)
        commit_bytes(coeff)
        n_coeff = self.layout.coeff_words // 4
        raw = []
        for c in range(0, n_coeff, 16):
            k = min(16, n_coeff - c)
            m.pick(coeff)
            m.push(16 * c)
            m.push(16 * k)
            chunk = m.op("SUBSTR", 3, V("chunk")).top()
            for e in range(k):
                m.pick(chunk)
                m.push(16 * e)
                m.push(16)
                m.op("SUBSTR", 3, V())
                raw.append(f.fn(FN_SPREAD, pk.spread_ops(), 1, V("coef", P, True)))
            m.drop(chunk)
        m.drop(coeff)

        # eval_u: coefficient j of a register's polynomial is raw_j * R^-1, evaluated at z * back_one^back
        zp: list = [None, z]
        for _ in range(max(6, p.inv_rate - 1)):
            zp.append(f.mul(zp[-1], z))
        zr = [bb.R_INV] + [f.reduce(f.mul(zp[j], bb.R_INV)) for j in range(1, max(7, p.inv_rate))]
        back_one = bb.ROU_REV[PO2]
        eval_u: list[V] = []
        off = 0
        for reg in taps.regs:
            coefs = [f.mul(raw[off + j], zr[j]) for j in range(reg["size"])]
            for back in reg["backs"]:
                terms = [f.fetch(coefs[0])]
                for j in range(1, reg["size"]):
                    c = pow(back_one, back * j, P)
                    terms.append(f.fetch(coefs[j]) if c == 1 else f.mul(coefs[j], c))
                eval_u.append(f.sum(terms))
            off += reg["size"]

        result = self.poly_ext(f, eval_u, out_vals, mix, poly_mix)

        nt = taps.num_taps
        s_k = []
        for k in range(4):
            # check polynomial: inv_rate segments (bit-reversed), each an extension element (4 columns)
            terms = [f.mul(raw[nt + p.inv_rate * k], bb.R_INV)]
            for i, rmi in enumerate(p.remap):
                if i:
                    terms.append(f.mul(raw[nt + rmi + p.inv_rate * k], zr[i]))
            s_k.append(f.sum(terms))
        terms = [f.fetch(s_k[0])]
        for k in range(1, 4):
            terms.append(f.mul(s_k[k], tuple(1 if j == k else 0 for j in range(4))))
        check = f.sum(terms)
        zz = f.reduce(f.mul(z, 3))
        for _ in range(PO2):
            zz = f.mul(zz, zz)
        zz = f.add(zz, P - 1)
        check = f.canon(f.mul(check, zz, True, True))
        f.canon(result)
        m.raw(assemble(["NUMEQUAL", "VERIFY"]), 2)
        z4 = f.mul(zp[2], zp[2])        # z^inv_rate, the DEEP point of the check combo
        for _ in range(p.log_rate - 2):
            z4 = f.mul(z4, z4)
        f.canon(z4, consume=False)
        m.raw(assemble([pk.W, "RSHIFT", "VERIFY"]), 1)

        # FRI batching constants
        fri_mix = rng.ext()
        mixpow = [1, fri_mix]
        for _ in range(taps.reg_count + p.check_size - 2):
            mixpow.append(f.mul(mixpow[-1], fri_mix))
        cu_terms: list[list[tuple[int, int]]] = [[] for _ in range(taps.tot_combo_backs + 1)]
        off = 0
        for r, reg in enumerate(taps.regs):
            for i in range(reg["size"]):
                cu_terms[taps.combo_begin[reg["combo"]] + i].append((r, off + i))
            off += reg["size"]
        for i in range(p.check_size):
            cu_terms[taps.tot_combo_backs].append((taps.reg_count + i, off + i))
        cu_flat = []
        for terms_k in cu_terms:
            terms = [f.fetch(raw[ci]) if r == 0 else f.mul(mixpow[r], raw[ci]) for r, ci in terms_k]
            cu_flat.append(f.reduce(f.sum(terms)))
        cu = [cu_flat[taps.combo_begin[c]:taps.combo_begin[c + 1]] for c in range(taps.combos_count)]
        cu.append([cu_flat[taps.tot_combo_backs]])

        dcoef = []
        for c in range(taps.combos_count):
            poly: list = [1]
            for back in taps.combo(c):
                root = f.reduce(f.mul(z, pow(back_one, back, P)))
                nxt: list = []
                for j in range(len(poly) + 1):
                    hi = poly[j - 1] if j >= 1 else None
                    lo = None
                    if j < len(poly):
                        lo = root if (isinstance(poly[j], int) and poly[j] == 1) else f.mul(root, poly[j])
                    if lo is None:
                        nxt.append(hi)
                    elif hi is None:
                        nxt.append(f.reduce(f.sub(0, lo)))
                    else:
                        nxt.append(f.reduce(f.sub(hi, lo)))
                poly = nxt
            dcoef.append(poly[:-1])
        dcoef.append([f.reduce(f.sub(0, z4))])

        rmix = []
        for r in range(FRI_ROUNDS):
            t = m.roll(s_items[f"fri_top{r}"])
            self.size_check(m, t, d * 32)
            rng.mix(self.top_root(m, t, 32))
            tops[f"fri_top{r}"] = t
            rmix.append(rng.ext())
        final = m.roll(s_items["final"])
        self.size_check(m, final, 16 * FINAL_DEGREE)
        self.range_check(m, final, masks)
        commit_bytes(final)
        consts = {}
        for stride in (16, 64):
            mc, cc = self.column_consts(stride)
            consts[f"mcol{stride}"] = m.push(mc, V(f"mcol{stride}"))
            consts[f"ccol{stride}"] = m.push(cc, V(f"ccol{stride}"))
        consts["mask4"] = m.push(pk.EXT_MASK4, V("mask4"))
        final_c = [self.column(m, final, 64, k, consts) for k in range(FINAL_DEGREE)]
        m.drop(final)

        blob = m.pick(rng.p0)
        for _ in range(p.pool_steps):
            rng.step()
            m.roll(blob)
            m.pick(rng.p0)
            blob = m.op("CAT", 2, V("posblob")).top()

        # compact everything the queries need into a fixed persistent block
        pv = {"masks": short, "mixpow": mixpow, "cu": cu, "dcoef": dcoef, "rmix": rmix, "final": final_c,
              "mcol16": consts["mcol16"], "ccol16": consts["ccol16"], "mask4": consts["mask4"]}
        pv.update({g + "_top": tops[g] for g in ("code", "data", "accum", "check")})
        pv.update({f"fri_top{r}": tops[f"fri_top{r}"] for r in range(FRI_ROUNDS)})
        keep: list = list(short.values()) + [consts["mcol16"], consts["ccol16"], consts["mask4"]]
        keep += [tops[k] for k in ("code", "data", "accum", "check")] + [tops[f"fri_top{r}"] for r in range(3)]
        keep += mixpow[1:] + cu_flat + [v for d in dcoef for v in d] + rmix + final_c + [blob]
        assert all(isinstance(v, V) for v in keep)
        for v in reversed(keep):
            m.pick(v)
            m.op("TOALTSTACK", 1)
        region = len(m.st) - len(base)
        m.s.drop_n(region)
        m.st = list(base)
        copies = []
        for v in keep:
            m.s.op("FROMALTSTACK")
            m.st.append(v)
            copies.append(v)
        persist = list(m.st[len(base):])
        m.active = False

        body, _ = self.query_body(persist, pv)
        self.used[FN_QUERY] = body

        for q in range(p.queries):
            m.pick(blob)
            m.push(4 * q)
            m.push(4)
            m.op("SUBSTR", 3, V())
            m.push((1 << p.domain_po2) - 1)
            m.raw(assemble(["AND", 0, "ADD"]), 2, V("pos"))
            m.call(FN_QUERY, 1)
            block = q_items[q]
            nb = len(m.st) - len(persist)
            assert all(v in block for v in m.st[nb - len(block):nb])
            del m.st[nb - len(block):nb]
        assert m.st == persist
        m.s.drop_n(len(persist))
        m.s.int(1)

        index = {fid: i for i, fid in enumerate(sorted(self.used))}
        decls = Script()
        sizes = {}
        for fid in sorted(self.used):
            body_ops = self.used[fid]
            code = body_ops if isinstance(body_ops, Script) else assemble(body_ops)
            decls.macro(renumber_calls(bytes(code.code), index))
            sizes[fid] = len(code.code)
        # Macro declarations must open the script; the statement's head follows them.
        head = self.stmt.head()
        main = Script()
        main.code = bytearray(renumber_calls(bytes(head.code + m.s.code), index))
        script = Script().extend(decls).extend(main)
        info = {"functions": {fid: sizes[fid] for fid in self.used}, "decl_len": len(decls.code),
                # main-script byte range holding the head and the statement prologue (see compress.protect)
                "head_prologue": (0, len(head.code) + prologue_len),
                "query_body_bytes": len(body.code), "persist": len(persist), "accesses": m.accesses,
                "pool": f.pool_candidates()}
        return script, info


def bb_ext(c) -> tuple:
    return c if isinstance(c, tuple) else bb.e(c)


def stock_layout(gen: Gen) -> "wit.Layout":
    """The layout of a stock seal (blowup 4), whatever the variant's parameters."""
    return wit.Layout(gen.taps)


def prover_hints(gen: Gen, receipt: dict, seal: bytes) -> list[bytes]:
    """Per-query DEEP quotient hints for a stock seal the reference verifier accepts (all 50 queries)."""
    trace: dict = {}
    ref.verify_receipt(receipt, seal, trace)
    return wit.deep_hints(wit.split_seal(seal, stock_layout(gen)), trace, gen.taps)


def cut_digests(blob: bytes, d: int) -> bytes:
    """A concatenation of 32-byte digests, each cut to its first d bytes."""
    assert len(blob) % 32 == 0
    return b"".join(blob[i:i + d] for i in range(0, len(blob), 32))


def stretch(blob: bytes, n: int) -> bytes:
    """blob repeated (cyclically) to n bytes: synthetic data of the right size made of real (canonical) words."""
    return (blob * (-(-n // len(blob))))[:n]


def build_witness(gen: Gen, receipt: dict, seal: bytes, hints: list[bytes] | None = None) -> list[bytes]:
    """Witness stack, bottom first; queries deepest (query 0 just below the setup items). `hints` lets tests
    pair any seal (including a rejected one) with chosen hints.

    From a stock seal: the first `queries` queries (a real proof for the verifier when digest is 32 and inv_rate is
    4); otherwise every digest cut to `digest` bytes and, for inv_rate > 4, each path lengthened, the check row and
    the coefficients stretched to their sizes with real words (the witness of a real proof would have these sizes,
    not these values)."""
    p = gen.p
    if hints is None:
        hints = prover_hints(gen, receipt, seal)
    split = wit.split_seal(seal, stock_layout(gen))
    proof = receipt["control_inclusion_proof"]
    d, extra = p.digest, p.log_rate - 2
    setup = {"out": split["out"], "ctrl_index": int(proof["index"]).to_bytes(4, "little").rstrip(b"\0"),
             "ctrl_path": cut_digests(b"".join(bytes.fromhex(x) for x in proof["digests"]), d),
             "code_top": split["code_top"], "data_top": split["data_top"], "accum_top": split["accum_top"],
             "check_top": split["check_top"], "coeff": stretch(split["coeff"], 4 * gen.layout.coeff_words),
             "final": split["final"]}
    for r in range(FRI_ROUNDS):
        setup[f"fri_top{r}"] = split["fri_top"][r]
    for k in ("code_top", "data_top", "accum_top", "check_top", "fri_top0", "fri_top1", "fri_top2"):
        setup[k] = cut_digests(setup[k], d)
    stack = []
    for q in reversed(range(p.queries)):
        items = dict(split["queries"][q], hints=hints[q])
        items["check"] = stretch(items["check"], 4 * p.check_size)
        for k in [n for n in QUERY_ITEMS if n.endswith("_path")]:
            items[k] = cut_digests(stretch(items[k], len(items[k]) + 32 * extra), d)
        stack += [items[n] for n in reversed(QUERY_ITEMS)]
    stack += [setup[n] for n in reversed(SETUP_ITEMS)]
    return stack
