"""Script pieces for Tapleaf 0xc2 covenants, on top of script_builder: OP_TX selectors, the DATATWEAK/TAPTWEAK
macros, and small checks (substrings, sizes, minimal numbers, input index and counts, own internal key).

They know nothing about any particular covenant. A leaf makes one `Ctx` (its macro set) and passes it to the
pieces that use macros.
"""
from gsrlib import *  # noqa: F401,F403
from gsrlib import sel, CURRENT, SINGLE, RANGE
from gsrlib.script_builder import macro

# OP_TX selectors
S_IKEY = sel(cur=CUR_IKEY)
S_ROOT = sel(cur=CUR_ROOT)
S_IDX = sel(cur=CUR_INDEX)
S_NIN = sel(tx=IN_COUNT)
S_NOUT = sel(tx=OUT_COUNT)
S_VER = sel(tx=TX_VERSION)
S_CUR_AMT = sel(in_scope=CURRENT, inp=I_AMOUNT)
S_CUR_PREVTXID = sel(in_scope=CURRENT, inp=I_TXID)
S_CUR_PREVIDX = sel(in_scope=CURRENT, inp=I_VOUT)
S_IN_SPK = sel(in_scope=SINGLE, inp=I_SPK)            # <i>
S_IN_AMT = sel(in_scope=SINGLE, inp=I_AMOUNT)         # <i>
S_IN_OUTPOINT = sel(tx=COLLATE, in_scope=SINGLE, inp=I_TXID | I_VOUT)  # <i> -> 36 bytes
S_IN_SEQ = sel(in_scope=SINGLE, inp=I_SEQ)            # <i>
S_IN_SCRIPTSIG = sel(in_scope=SINGLE, inp=I_SCRIPTSIG)  # <i>
S_OUT_SPK = sel(out_scope=SINGLE, out=O_SPK)          # <i>
S_OUT_AMT = sel(out_scope=SINGLE, out=O_AMOUNT)       # <i>
S_OUTS_RANGE = sel(tx=COLLATE, out_scope=RANGE, out=O_AMOUNT | O_SPK)  # <start> <count>
S_OUT_TOTAL = sel(tx=OUT_TOTAL)


class Ctx:
    """Per-script macro set."""

    def __init__(self):
        self.macros = []
        self.cache = {}

    def m(self, name, n_in, outs, build):
        if name not in self.cache:
            self.cache[name] = macro(self.macros, name, n_in, outs, build)
        return self.cache[name]


def M_DT(cx):
    # [N d] -> [K]
    return cx.m("DT", 2, ["K"], lambda b: b.op(bytes(CScript(DATATWEAK)), 2, ["K"]))


def M_TT(cx):
    # [P r] -> [Q]
    return cx.m("TT", 2, ["Q"], lambda b: b.op(bytes(CScript(TAPTWEAK)), 2, ["Q"]))


def M_FORM(cx):
    # [N d R] -> [spk]
    dt, tt = M_DT(cx), M_TT(cx)

    def build(b):
        b.rename("in0", "N").rename("in1", "d").rename("in2", "R")
        b.call(dt, ["N", "d"], ["K"])
        b.call(tt, ["K", "R"], ["Q"])
        b.push(P2TR_PREFIX, "pfx").top("Q").op(OP_CAT, 2, ["spk"])
    return cx.m("FORM", 3, ["spk"], build)


def M_U64(cx):
    # [x] -> [x as u64]
    return cx.m("U64", 1, ["u"], lambda b: b.push(bytes(8), "z").op(OP_CAT, 2, ["c"]).push(8, "e").op(OP_LEFT, 2, ["u"]))


def M_U32(cx):
    return cx.m("U32", 1, ["u"], lambda b: b.push(bytes(4), "z").op(OP_CAT, 2, ["c"]).push(4, "e").op(OP_LEFT, 2, ["u"]))


def substr(b, src, off, ln, out):
    """out = src[off:off+ln] (src kept)."""
    b.pick(src, as_="_s")
    b.push(off, "_o").push(ln, "_l").op(OP_SUBSTR, 3, [out])
    return b


def size_eq(b, name, n):
    b.pick(name, as_="_x")
    b.op(OP_SIZE, 1, ["_x", "_sz"])
    b.drop("_x")
    b.push(n, "_n").op(OP_EQUALVERIFY, 2)
    return b


def optx(b, selector, out, operands=()):
    """Push operands (ints or names), then selector, OP_TX -> out."""
    n = 0
    for o in operands:
        if isinstance(o, int):
            b.push(o, f"_op{n}")
        else:
            b.pick(o, as_=f"_op{n}")
        n += 1
    b.push(selector, "_sel").op(OP_TX, n + 1, [out])
    return b


def eqv(b, a, c):
    return b.verify_equal(a, c)


def numeq(b, a, c):
    b.top(a, c).op(OP_NUMEQUALVERIFY, 2)
    return b


def canon(b, name, max_len=8):
    """name is a minimally encoded number of at most max_len bytes (review L-1: no zero padding by third parties)."""
    b.pick(name, as_="_c").op(OP_SIZE, 1, ["_c", "_sz"]).push(max_len + 1, "_mx").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)
    b.op(OP_DUP, 1, ["_c", "_c2"]).push(0, "_z").op(OP_ADD, 2, ["_c2"]).op(OP_EQUALVERIFY, 2)
    return b


def ge_verify(b, a, value):
    """a >= value (a consumed)."""
    b.top(a).push(value, "_v").op(OP_GREATERTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
    return b


def check_index(b, lo, hi_from_end=None, exact=None):
    """lo ≤ my index (≤ n_in − hi_from_end); or my index == exact."""
    optx(b, S_IDX, "_idx")
    if exact is not None:
        b.push(exact, "_e").top("_idx", "_e").op(OP_NUMEQUALVERIFY, 2)
        return b
    if hi_from_end is not None:
        b.pick("_idx", as_="_i2").push(hi_from_end, "_h").op(OP_ADD, 2, ["_ih"])
        optx(b, S_NIN, "_nin")
        b.top("_ih", "_nin").op(OP_LESSTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
    b.push(lo, "_lo").top("_idx", "_lo").op(OP_GREATERTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
    return b


def check_count(b, selector, n_name_or_int):
    optx(b, selector, "_cnt")
    if isinstance(n_name_or_int, int):
        b.push(n_name_or_int, "_want")
        b.top("_cnt", "_want")
    else:
        b.top("_cnt", n_name_or_int)
    b.op(OP_NUMEQUALVERIFY, 2)
    return b


def own_key_check(b, cx, N, data_name):
    """DATATWEAK(N, H(data)) == current internal key (data kept)."""
    b.pick(data_name, as_="_d").op(OP_SHA256, 1, ["_h"])
    b.push(N, "_N").top("_h")
    b.call(M_DT(cx), ["_N", "_h"], ["_K"])
    optx(b, S_IKEY, "_ik")
    eqv(b, "_K", "_ik")
    return b
