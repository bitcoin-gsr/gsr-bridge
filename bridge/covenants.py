"""gsr-bridge/v1: covenant scripts and transaction templates (reference for SPEC.md).

Every leaf is Tapleaf 0xc2 on gsr-net (OP_TX = 0xbf). Leaves are built with the
symbolic-stack builder in script_builder.py, so each PICK/ROLL index is derived from
names. Witness items are listed bottom-to-top (the last item is on top when the
script starts).
"""
from gsrlib import *  # noqa: F401,F403
from gsrlib import sel, NONE, CURRENT, ALL, SINGLE, RANGE
from script_builder import ScriptBuilder, macro, push_bytes, push_num, num as bnum

# ---------------------------------------------------------------------------
# Constants
TAG_PREFIX = b"gsr-bridge/v1/"


def base_key(name):
    return datatweak(NUMS, TAG_PREFIX + name.encode())


N_HEAD, N_FROZEN, N_DEP, N_REQ, N_CERT, N_VER, N_W = (base_key(n) for n in
                                                        ("head", "frozen", "deposit", "request", "cert", "verifier", "wtree"))
ORACLE_SK, ORACLE_PK = key("proof-oracle (stand-in for the STARK verifier)")
P2A_SPK = bytes.fromhex("51024e73")
CERT_VALUE = 330
MIN_DEP = 10_000
REQ_MIN = 5_000          # minimum bond of a request that can force a freeze (review M-2)
assert REQ_MIN >= CERT_VALUE   # >= 330: the returned bond output of freeze_request must not be dust (review 2b I-6)
R_FLOOR = 3              # minimum deposit refund delay in blocks (review M-4; production: >= 2*T_op)
DMAX = 32                # deposits per settlement handled by the (macro) loop
RMAX = 32                # requests per settlement
TREE_DMAX = 32           # maximum account-tree depth handled by the exit loop
NIN_MAX_LOG2 = 7         # grandparent parse supports up to 2^7 = 128 inputs
MASK_UNIT = b"\xff" * 36 + b"\x00" + b"\xff" * 4

CONFIG_LEN = 209
STATE_LEN = 68           # bid || root || seq (review H-2: no absolute timer in the state)
DEP_LEN = 100
REQ_LEN = 175
FSTATE_LEN = 65

# Offsets in config
C_GEN = (0, 36)
C_OPK = (36, 32)
C_TOP = (68, 4)
C_TFR = (72, 4)
C_K = (76, 4)
C_D = (80, 1)
C_DEPROOT = (81, 32)
C_REQROOT = (113, 32)
C_CERTROOT = (145, 32)
C_VERROOT = (177, 32)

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
S_IN_TXID = sel(in_scope=SINGLE, inp=I_TXID)          # <i>
S_IN_VOUT = sel(in_scope=SINGLE, inp=I_VOUT)          # <i>
S_IN_SEQ = sel(in_scope=SINGLE, inp=I_SEQ)            # <i>
S_OUT_SPK = sel(out_scope=SINGLE, out=O_SPK)          # <i>
S_OUT_AMT = sel(out_scope=SINGLE, out=O_AMOUNT)       # <i>
S_OUTS_RANGE = sel(tx=COLLATE, out_scope=RANGE, out=O_AMOUNT | O_SPK)  # <start> <count>
S_OUT_TOTAL = sel(tx=OUT_TOTAL)


def u32(n):
    return n.to_bytes(4, "little")


def u64(n):
    return n.to_bytes(8, "little")


def form_spk(N, data, root):
    return P2TR_PREFIX + taproot_tweak(datatweak(N, data), root)


def taproot_tweak(P, root):
    t = TaggedHash("TapTweak", P + root)
    return tweak_add_pubkey(P, t)[0]


# ---------------------------------------------------------------------------
# Common script pieces (builder level)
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


def own_key_check_raw(b, cx, N, data_name):
    """DATATWEAK(N, data) == current internal key (data kept, not hashed)."""
    b.pick(data_name, as_="_d")
    b.push(N, "_N").top("_d")
    b.call(M_DT(cx), ["_N", "_d"], ["_K"])
    optx(b, S_IKEY, "_ik")
    eqv(b, "_K", "_ik")
    return b


def head_input0_check(b, cx, hstate_name):
    """Input 0's prevout spk == form(N_head, H(hstate), HEAD_ROOT) (hstate kept)."""
    b.pick(hstate_name, as_="_hs").op(OP_SHA256, 1, ["_h"])
    b.push(N_HEAD, "_N").top("_h").push(HEAD_ROOT, "_R")
    b.call(M_FORM(cx), ["_N", "_h", "_R"], ["_spk"])
    optx(b, S_IN_SPK, "_in0spk", operands=(0,))
    eqv(b, "_spk", "_in0spk")
    return b


# ---------------------------------------------------------------------------
# Withdrawal-tree node (W)
def build_w_expand():
    cx = Ctx()
    b = ScriptBuilder(["kh"], cx.macros)
    size_eq(b, "kh", 33)
    own_key_check_raw(b, cx, N_W, "kh")
    check_index(b, 0, exact=0)
    check_count(b, S_NIN, 2)
    substr(b, "kh", 0, 1, "k")
    b.pick("k", as_="k1").op(OP_1ADD, 1, ["k+1"])
    check_count(b, S_NOUT, "k+1")
    # defence in depth (round-2 review I-1): outputs 0..k-1 carry exactly this node's value
    optx(b, S_OUT_TOTAL, "_tot")
    optx(b, S_OUT_AMT, "_chg", operands=("k",))
    b.top("_tot", "_chg").op(OP_SUB, 2, ["_sum"])
    optx(b, S_CUR_AMT, "_v")
    b.top("_sum", "_v").op(OP_GREATERTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)   # >=: a sponsor may top up (2b I-4)
    b.push(0, "_st").top("k").push(S_OUTS_RANGE, "_sel").op(OP_TX, 3, ["outs"]).op(OP_SHA256, 1, ["hout"])
    substr(b, "kh", 1, 32, "h")
    eqv(b, "hout", "h")
    b.finish()
    return b.script()


W_EXPAND = build_w_expand()
W_TREE = c2tree(N_W, [("expand", W_EXPAND)])
W_ROOT = W_TREE.merkle_root


def w_spk(kh):
    return form_spk(N_W, kh, W_ROOT)


# ---------------------------------------------------------------------------
# Account tree (shared with ledger.py)
def leaf_hash(pk, bal, nonce):
    return sha(b"\x00" + pk + u64(bal) + u32(nonce))


EMPTY_LEAF = leaf_hash(bytes(32), 0, 0)


def node_hash(L, R, sL, sR):
    return sha(b"\x01" + L + R + u64(sL) + u64(sR))


# ---------------------------------------------------------------------------
# Frozen pool (F)
def fstate(bid, node, depth):
    return bid + node + bytes([depth])


EXIT_TAG = TAG_PREFIX + b"exit"


def build_f_exit(owner=False):
    """Witness (bottom..top): sibs, pk, bal, nonce, idx, fstate.
    owner=True (`exit_owner`): sig, dest, fee, sibs, pk, bal, nonce, idx, fstate. The owner signs
    H("gsr-bridge/v1/exit" || bridge_id || fee u64 || bal u64 || nonce u32 || dest_spk); the transaction has no other input, pays
    bal - fee to dest and leaves exactly fee as the transaction fee (round-2 review L-1)."""
    cx = Ctx()
    u64m = M_U64(cx)
    u32m = M_U32(cx)

    def step(bb):
        # in: sibs oh os nh ns idx lvl  -> out: same names, one level up
        bb.rename("in0", "sibs").rename("in1", "oh").rename("in2", "os").rename("in3", "nh").rename("in4", "ns")
        bb.rename("in5", "idx").rename("in6", "lvl")
        # sibling hash and sum at 40*lvl
        bb.pick("lvl", as_="l1").push(40, "_40").op(OP_MUL, 2, ["off"])
        bb.pick("sibs", as_="_s").pick("off", as_="off'").push(32, "_32").op(OP_SUBSTR, 3, ["sh"])
        bb.pick("sibs", as_="_s").top("off").push(32, "_32").op(OP_ADD, 2, ["off2"]).push(8, "_8").op(OP_SUBSTR, 3, ["ss8"])
        # bit and next idx
        bb.pick("idx", as_="i1").push(2, "_2").op(OP_MOD, 2, ["bit"])
        bb.top("idx").push(2, "_2").op(OP_DIV, 2, ["idx2"])
        # sums as u64 (old, new)
        bb.pick("os", as_="os'")
        bb.call(u64m, ["os'"], ["os8"])
        bb.pick("ns", as_="ns'")
        bb.call(u64m, ["ns'"], ["ns8"])

        def parent(bb, h, s8, out):
            # bit==0: H(01||h||sh||s8||ss8) else H(01||sh||h||ss8||s8)
            bb.pick("bit", as_="b1")

            def left(bx):
                pass
            bb.top("b1").op(OP_IF, 1)
            # bit 1: current is right child
            st_before = list(bb.s)
            bb.push(b"\x01", "_p").pick("sh", as_="_a").op(OP_CAT, 2, ["_c"]).pick(h, as_="_b").op(OP_CAT, 2, ["_c2"])
            bb.pick("ss8", as_="_x").op(OP_CAT, 2, ["_c3"]).pick(s8, as_="_y").op(OP_CAT, 2, ["_c4"])
            bb.op(OP_SHA256, 1, [out])
            bb.opc(OP_ELSE)
            bb.s = list(st_before)
            bb.push(b"\x01", "_p").pick(h, as_="_a").op(OP_CAT, 2, ["_c"]).pick("sh", as_="_b").op(OP_CAT, 2, ["_c2"])
            bb.pick(s8, as_="_x").op(OP_CAT, 2, ["_c3"]).pick("ss8", as_="_y").op(OP_CAT, 2, ["_c4"])
            bb.op(OP_SHA256, 1, [out])
            bb.opc(OP_ENDIF)

        parent(bb, "oh", "os8", "oh2")
        parent(bb, "nh", "ns8", "nh2")
        # new sums
        bb.top("os").pick("ss8", as_="ss8'").push(0, "_z").op(OP_ADD, 2, ["ssn"]).op(OP_ADD, 2, ["os2"])
        bb.top("ns").pick("ss8", as_="ss8'").push(0, "_z").op(OP_ADD, 2, ["ssn"]).op(OP_ADD, 2, ["ns2"])
        for n in ("oh", "nh", "os8", "ns8", "sh", "ss8", "bit"):
            bb.drop(n)
        bb.top("lvl").op(OP_1ADD, 1, ["lvl2"])
        # order: sibs oh os nh ns idx lvl
        bb.top("sibs", "oh2", "os2", "nh2", "ns2", "idx2", "lvl2")
    stepm = cx.m("STEP", 7, ["sibs", "oh", "os", "nh", "ns", "idx", "lvl"], step)

    b = ScriptBuilder((["sig", "dest", "fee"] if owner else []) + ["sibs", "pk", "bal", "nonce", "idx", "fstate"], cx.macros)
    size_eq(b, "fstate", FSTATE_LEN)
    size_eq(b, "pk", 32)
    if owner:
        canon(b, "fee")
        b.pick("dest", as_="_d").op(OP_SIZE, 1, ["_d", "_sz"]).drop("_d").push(43, "_mx").op(OP_LESSTHAN, 2, ["_ok"])
        b.op(OP_VERIFY, 1)
        # CSFS(sig, H(tag || bid || fee u64 || dest), pk)
        b.push(EXIT_TAG, "_t")
        substr(b, "fstate", 0, 32, "_bid")
        b.op(OP_CAT, 2, ["_m"]).pick("fee", as_="_f")
        b.call(u64m, ["_f"], ["_f8"])
        b.top("_m", "_f8").op(OP_CAT, 2, ["_m"])
        b.pick("bal", as_="_bl")
        b.call(u64m, ["_bl"], ["_b8"])
        b.top("_m", "_b8").op(OP_CAT, 2, ["_m"])
        b.pick("nonce", as_="_nc")
        b.call(u32m, ["_nc"], ["_n4"])
        b.top("_m", "_n4").op(OP_CAT, 2, ["_m"])
        b.pick("dest", as_="_d").op(OP_CAT, 2, ["_m"]).op(OP_SHA256, 1, ["_msg"])
        b.pick("pk", as_="_pk")
        b.top("sig", "_msg", "_pk").op(OP_CHECKSIGFROMSTACK, 3, ["_ok"]).op(OP_VERIFY, 1)
    canon(b, "bal")
    canon(b, "nonce", 4)
    canon(b, "idx", 4)
    b.pick("bal", as_="_b").op(OP_0NOTEQUAL, 1, ["_ok"]).op(OP_VERIFY, 1)   # no empty-leaf exits (review L-3)
    own_key_check(b, cx, N_FROZEN, "fstate")
    substr(b, "fstate", 64, 1, "depth")
    b.pick("depth", as_="d1").push(TREE_DMAX, "_mx").op(OP_LESSTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
    # |sibs| == 40*depth
    b.pick("sibs", as_="_s").op(OP_SIZE, 1, ["_s", "_sz"]).drop("_s")
    b.pick("depth", as_="d2").push(40, "_40").op(OP_MUL, 2, ["_w"]).op(OP_NUMEQUALVERIFY, 2)
    # old leaf
    b.push(b"\x00", "_p").pick("pk", as_="pk'").op(OP_CAT, 2, ["_c"])
    b.pick("bal", as_="bal'")
    b.call(u64m, ["bal'"], ["bal8"])
    b.top("_c", "bal8").op(OP_CAT, 2, ["_c2"])
    b.pick("nonce", as_="nonce'")
    b.call(u32m, ["nonce'"], ["n4"])
    b.top("_c2", "n4").op(OP_CAT, 2, ["_c3"]).op(OP_SHA256, 1, ["oh"])
    b.pick("bal", as_="os").push(0, "_z").op(OP_ADD, 2, ["os"])  # normalised
    b.push(EMPTY_LEAF, "nh").push(0, "ns")
    b.top("idx").push(0, "lvl")
    b.top("sibs", "oh", "os", "nh", "ns", "idx", "lvl")
    for i in range(TREE_DMAX):
        b.pick("lvl", as_="l'").pick("depth", as_="d'").op(OP_LESSTHAN, 2, ["go"])
        b.if_("go", lambda bb: bb.call(stepm, ["sibs", "oh", "os", "nh", "ns", "idx", "lvl"],
                                       ["sibs", "oh", "os", "nh", "ns", "idx", "lvl"]))
    # old root must equal fstate.node
    substr(b, "fstate", 32, 32, "node")
    eqv(b, "oh", "node")
    b.top("idx").op(OP_NOT, 1, ["_ok"]).op(OP_VERIFY, 1)    # no index bits above depth (review 2b I-3)
    b.drop("sibs").drop("lvl")
    # value checks
    optx(b, S_CUR_AMT, "value")
    b.pick("os", as_="os'").pick("value", as_="v'").op(OP_NUMEQUALVERIFY, 2)   # root sum == UTXO value
    b.pick("value", as_="v'").pick("bal", as_="bal'").op(OP_SUB, 2, ["rem"])  # fails if bal > value
    check_index(b, 0, exact=0)
    if owner:
        check_count(b, S_NIN, 1)                  # no sponsor: the fee comes out of bal
        optx(b, S_VER, "_ver")
        b.push(2, "_2").top("_ver", "_2").op(OP_NUMEQUALVERIFY, 2)   # unsigned field fixed (review 2b I-2)
        b.top("dest").op(OP_DUP, 1, ["userspk", "_d2"]).drop("_d2")
        b.pick("bal", as_="_b").pick("fee", as_="_f").op(OP_SUB, 2, ["pay"])   # fails if fee > bal
    else:
        check_count(b, S_NIN, 2)
        b.push(P2TR_PREFIX, "_p").pick("pk", as_="pk'").op(OP_CAT, 2, ["userspk"])
        b.pick("bal", as_="pay")
    n_extra = 0 if owner else 1                   # sponsor change output
    b.pick("rem", as_="rem'").op(OP_0NOTEQUAL, 1, ["hasrem"])

    def with_rem(bb):
        check_count(bb, S_NOUT, 2 + n_extra)
        substr(bb, "fstate", 0, 32, "bid")
        bb.top("bid").pick("nh", as_="nh'").op(OP_CAT, 2, ["_c"]).pick("depth", as_="d'").op(OP_CAT, 2, ["fs2"])
        bb.top("fs2").op(OP_SHA256, 1, ["_h"]).push(N_FROZEN, "_N").top("_h")
        optx(bb, S_ROOT, "_R")
        bb.call(M_FORM(cx), ["_N", "_h", "_R"], ["_spk"])
        optx(bb, S_OUT_SPK, "_o0", operands=(0,))
        eqv(bb, "_spk", "_o0")
        optx(bb, S_OUT_AMT, "_a0", operands=(0,))
        bb.pick("rem", as_="rem'")
        numeq(bb, "_a0", "rem'")
        optx(bb, S_OUT_SPK, "_o1", operands=(1,))
        bb.pick("userspk", as_="u'")
        eqv(bb, "_o1", "u'")
        optx(bb, S_OUT_AMT, "_a1", operands=(1,))
        bb.pick("pay", as_="pay'")
        numeq(bb, "_a1", "pay'")

    def last(bb):
        check_count(bb, S_NOUT, 1 + n_extra)
        optx(bb, S_OUT_SPK, "_o0", operands=(0,))
        bb.pick("userspk", as_="u'")
        eqv(bb, "_o0", "u'")
        optx(bb, S_OUT_AMT, "_a0", operands=(0,))
        bb.pick("pay", as_="pay'")
        numeq(bb, "_a0", "pay'")
    b.if_("hasrem", with_rem, last)
    b.finish()
    return b.script()


def build_f_split():
    """Witness: L, R, sL, sR, fstate."""
    cx = Ctx()
    u64m = M_U64(cx)
    b = ScriptBuilder(["L", "R", "sL", "sR", "fstate"], cx.macros)
    size_eq(b, "fstate", FSTATE_LEN)
    size_eq(b, "L", 32)
    size_eq(b, "R", 32)
    canon(b, "sL")
    canon(b, "sR")
    own_key_check(b, cx, N_FROZEN, "fstate")
    substr(b, "fstate", 64, 1, "depth")
    b.pick("depth", as_="d'").push(1, "_1").op(OP_GREATERTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
    b.push(b"\x01", "_p").pick("L", as_="L'").op(OP_CAT, 2, ["_c"]).pick("R", as_="R'").op(OP_CAT, 2, ["_c"])
    b.pick("sL", as_="sL'")
    b.call(u64m, ["sL'"], ["sL8"])
    b.top("_c", "sL8").op(OP_CAT, 2, ["_c"])
    b.pick("sR", as_="sR'")
    b.call(u64m, ["sR'"], ["sR8"])
    b.top("_c", "sR8").op(OP_CAT, 2, ["_c"]).op(OP_SHA256, 1, ["node2"])
    substr(b, "fstate", 32, 32, "node")
    eqv(b, "node2", "node")
    optx(b, S_CUR_AMT, "value")
    b.pick("sL", as_="a").pick("sR", as_="c").op(OP_ADD, 2, ["sum"])
    numeq(b, "sum", "value")
    b.pick("sL", as_="a").push(0, "_z").op(OP_ADD, 2, ["a"]).op(OP_0NOTEQUAL, 1, ["nzL"])
    b.pick("sR", as_="a").push(0, "_z").op(OP_ADD, 2, ["a"]).op(OP_0NOTEQUAL, 1, ["nzR"])
    check_index(b, 0, exact=0)
    check_count(b, S_NIN, 2)
    b.pick("nzL", as_="_a").pick("nzR", as_="_b").op(OP_ADD, 2, ["_n"]).op(OP_1ADD, 1, ["_n1"])
    check_count(b, S_NOUT, "_n1")
    b.top("depth").op(OP_1SUB, 1, ["d2"]).push(b"\x00", "_z").op(OP_CAT, 2, ["d2"]).push(1, "_1").op(OP_LEFT, 2, ["d2"])
    substr(b, "fstate", 0, 32, "bid")
    b.push(0, "oi")
    for child, s, nz in (("L", "sL", "nzL"), ("R", "sR", "nzR")):
        def body(bb, child=child, s=s):
            bb.pick("bid", as_="_b").pick(child, as_="_c").op(OP_CAT, 2, ["_x"]).pick("d2", as_="_d").op(OP_CAT, 2, ["_fs"])
            bb.op(OP_SHA256, 1, ["_h"]).push(N_FROZEN, "_N").top("_h")
            optx(bb, S_ROOT, "_R")
            bb.call(M_FORM(cx), ["_N", "_h", "_R"], ["_spk"])
            optx(bb, S_OUT_SPK, "_o", operands=("oi",))
            eqv(bb, "_spk", "_o")
            optx(bb, S_OUT_AMT, "_a", operands=("oi",))
            bb.pick(s, as_="_s")
            numeq(bb, "_a", "_s")
            bb.top("oi").op(OP_1ADD, 1, ["oi"])
        b.top("oi")
        b.pick(nz, as_="go")
        b.if_("go", body)
    b.finish()
    return b.script()


F_EXIT = build_f_exit()
F_EXIT_OWNER = build_f_exit(owner=True)
F_SPLIT = build_f_split()
F_LEAVES = [("exit", F_EXIT), [("split", F_SPLIT), ("exit_owner", F_EXIT_OWNER)]]
F_TREE = c2tree(N_FROZEN, F_LEAVES)
F_ROOT = F_TREE.merkle_root


def f_spk(bid, node, depth):
    return form_spk(N_FROZEN, sha(fstate(bid, node, depth)), F_ROOT)


def f_info(bid, node, depth):
    return c2tree(datatweak(N_FROZEN, sha(fstate(bid, node, depth))), F_LEAVES)


# ---------------------------------------------------------------------------
# Head
def parse_grandparent(b, cx, pieces, prefix, expect_q_builder):
    """Shared grandparent parse (SPEC §4.3 step 4). pieces = names of g_head5,g_ins,g_nout,g_out0,g_rest.
    Leaves the stack unchanged except it consumes nothing (works on copies) and verifies; returns name of txid."""
    h5, ins, nout, out0, rest = pieces
    # txid of G
    b.pick(h5, as_="_g").pick(ins, as_="_x").op(OP_CAT, 2, ["_g"]).pick(nout, as_="_x").op(OP_CAT, 2, ["_g"])
    b.pick(out0, as_="_x").op(OP_CAT, 2, ["_g"]).pick(rest, as_="_x").op(OP_CAT, 2, ["_g"]).op(OP_HASH256, 1, [prefix + "txid"])
    size_eq(b, h5, 5)
    substr(b, h5, 4, 1, "_nin")
    b.pick("_nin", as_="_n'").push(0xfd, "_fd").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)
    b.pick(ins, as_="_x").op(OP_SIZE, 1, ["_x", "_sz"]).drop("_x")
    b.pick("_nin", as_="_n'").push(41, "_41").op(OP_MUL, 2, ["_want"]).op(OP_NUMEQUALVERIFY, 2)
    # mask
    b.push(MASK_UNIT, "_m")
    for _ in range(NIN_MAX_LOG2):
        b.op(OP_DUP, 1, ["_m", "_m2"]).op(OP_CAT, 2, ["_m"])
    b.top("_nin").push(41, "_41").op(OP_MUL, 2, ["_ml"])
    b.top("_m", "_ml").op(OP_LEFT, 2, ["_mask"])
    b.pick(ins, as_="_x").op(OP_AND, 2, ["_and"])
    b.pick(ins, as_="_x")
    eqv(b, "_and", "_x")
    size_eq(b, nout, 1)
    b.pick(nout, as_="_x").push(0xfd, "_fd").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)
    size_eq(b, out0, 43)
    substr(b, out0, 8, 3, "_pfx")
    b.push(bytes.fromhex("225120"), "_w")
    eqv(b, "_pfx", "_w")
    substr(b, out0, 11, 32, prefix + "Q")
    expect_q_builder(b)   # pushes prefix+"Qwant"
    eqv(b, prefix + "Q", prefix + "Qwant")
    return prefix + "txid"


def lineage(b, cx, names):
    """SPEC §4.3. names: P, g5, gi, gn, go, gr, gstate, gen (36 B), bid. Consumes the lineage items."""
    P, g5, gi, gn, go, gr, gstate, gen, bid = names
    b.pick(P, as_="_p").op(OP_HASH256, 1, ["_ptxid"])
    optx(b, S_CUR_PREVTXID, "_curtx")
    eqv(b, "_ptxid", "_curtx")
    optx(b, S_CUR_PREVIDX, "_curvout")
    b.push(0, "_0").top("_curvout", "_0").op(OP_NUMEQUALVERIFY, 2)
    substr(b, P, 4, 1, "_pn")
    b.top("_pn").push(0xfd, "_fd").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)
    substr(b, P, 5, 36, "pprev")
    b.pick("pprev", as_="_pp").pick(gen, as_="_gen").op(OP_EQUAL, 2, ["isbase"]).op(OP_NOT, 1, ["notbase"])

    def notbase(bb):
        substr(bb, "pprev", 32, 4, "_v")
        bb.push(bytes(4), "_z")
        eqv(bb, "_v", "_z")

        def qwant(bx):
            bx.pick(gstate, as_="_gs")
            bx.op(OP_SIZE, 1, ["_gs", "_gsz"]).push(STATE_LEN, "_72").op(OP_EQUALVERIFY, 2)
            substr(bx, gstate, 0, 32, "_gb")
            bx.pick(bid, as_="_b")
            eqv(bx, "_gb", "_b")
            bx.top("_gs").op(OP_SHA256, 1, ["_h"]).push(N_HEAD, "_N").top("_h")
            bx.call(M_DT(cx), ["_N", "_h"], ["_K"])
            optx(bx, S_ROOT, "_R")
            bx.call(M_TT(cx), ["_K", "_R"], ["gQwant"])
        t = parse_grandparent(bb, cx, (g5, gi, gn, go, gr), "g", qwant)
        substr(bb, "pprev", 0, 32, "_gt")
        eqv(bb, t, "_gt")
    def base(bb):
        # genesis parent: the grandparent items are unused and must be empty, so nobody can pad them (review 2b L-1)
        for n in (g5, gi, gn, go, gr, gstate):
            size_eq(bb, n, 0)
    b.if_("notbase", notbase, base)
    for n in ("pprev", P, g5, gi, gn, go, gr, gstate):
        b.drop(n)
    return b


def cert_auth(b, cx, names):
    """SPEC §5.3. names: V, v5, vi, vn, vo, vr, prover_pk, verroot. Consumes them."""
    V, v5, vi, vn, vo, vr, ppk, verroot = names
    b.pick(V, as_="_v").op(OP_HASH256, 1, ["_vtxid"])
    optx(b, S_IN_TXID, "_in1tx", operands=(1,))
    eqv(b, "_vtxid", "_in1tx")
    substr(b, V, 4, 1, "_n")
    b.push(b"\x01", "_one")
    eqv(b, "_n", "_one")
    substr(b, V, 41, 1, "_ss")
    b.push(b"\x00", "_zz")
    eqv(b, "_ss", "_zz")
    substr(b, V, 37, 4, "_gvv")
    b.push(bytes(4), "_z4")
    eqv(b, "_gvv", "_z4")
    substr(b, V, 46, 1, "_vnout")
    optx(b, S_IN_VOUT, "_c", operands=(1,))
    b.top("_c").op(OP_1ADD, 1, ["_c1"]).top("_vnout").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)

    def qwant(bx):
        bx.pick(ppk, as_="_pk")
        bx.op(OP_SIZE, 1, ["_pk", "_s"]).push(32, "_32").op(OP_EQUALVERIFY, 2)
        bx.push(N_VER, "_N").top("_pk")
        bx.call(M_DT(cx), ["_N", "_pk"], ["_K"])
        bx.pick(verroot, as_="_R")
        bx.call(M_TT(cx), ["_K", "_R"], ["vQwant"])
    t = parse_grandparent(b, cx, (v5, vi, vn, vo, vr), "v", qwant)
    substr(b, V, 5, 32, "_gvt")
    eqv(b, t, "_gvt")
    for n in (V, v5, vi, vn, vo, vr, ppk):
        b.drop(n)
    return b


def head_prologue(b, cx):
    """state/config checks; leaves bid on stack."""
    size_eq(b, "state", STATE_LEN)
    size_eq(b, "config", CONFIG_LEN)
    own_key_check(b, cx, N_HEAD, "state")
    b.pick("config", as_="_c").op(OP_SHA256, 1, ["_ch"])
    substr(b, "state", 0, 32, "bid")
    b.pick("bid", as_="bid'")
    eqv(b, "_ch", "bid'")
    return b


def freeze_output_checks(b, cx, n_out=2):
    """out0 = F(bid, root, D) with value == head value; n_out as given."""
    check_count(b, S_NOUT, n_out)
    substr(b, "state", 32, 32, "root")
    substr(b, "config", C_D[0], 1, "D")
    b.pick("bid", as_="_b").top("root").op(OP_CAT, 2, ["_x"]).top("D").op(OP_CAT, 2, ["_fs"])
    b.op(OP_SHA256, 1, ["_h"]).push(N_FROZEN, "_N").top("_h").push(F_ROOT, "_R")
    b.call(M_FORM(cx), ["_N", "_h", "_R"], ["_spk"])
    optx(b, S_OUT_SPK, "_o0", operands=(0,))
    eqv(b, "_spk", "_o0")
    optx(b, S_OUT_AMT, "_a0", operands=(0,))
    optx(b, S_CUR_AMT, "_v")
    numeq(b, "_a0", "_v")
    return b


def build_freeze_timeout():
    cx = Ctx()
    b = ScriptBuilder(["config", "state"], cx.macros)
    head_prologue(b, cx)
    # relative timer on the head input itself (review H-2): the head is spent only by settlements and freezes,
    # so its age is the time since the last settlement. CSV also requires tx version >= 2.
    substr(b, "config", C_TFR[0], 4, "tf")
    b.op(OP_CHECKSEQUENCEVERIFY, 1, ["tf"]).drop("tf")
    check_index(b, 0, exact=0)
    check_count(b, S_NIN, 2)
    freeze_output_checks(b, cx)
    b.finish()
    return b.script()


LINEAGE_ITEMS = ["P", "g5", "gi", "gn", "go", "gr", "gstate"]


def build_freeze_request():
    cx = Ctx()
    b = ScriptBuilder([*LINEAGE_ITEMS, "req", "config", "state"], cx.macros)
    head_prologue(b, cx)
    substr(b, "config", C_GEN[0], 36, "gen")
    lineage(b, cx, [*LINEAGE_ITEMS, "gen", "bid"])
    b.drop("gen")
    check_index(b, 0, exact=0)
    check_count(b, S_NIN, 3)
    size_eq(b, "req", REQ_LEN)
    substr(b, "req", 0, 32, "rb")
    b.pick("bid", as_="bid'")
    eqv(b, "rb", "bid'")
    b.push(P2TR_PREFIX, "_p")
    substr(b, "req", 32, 32, "_pk")
    b.op(OP_CAT, 2, ["rspk_out"])            # 0x5120 || req.pk: where the bond goes
    b.top("req").op(OP_SHA256, 1, ["rh"]).push(N_REQ, "_N").top("rh")
    substr(b, "config", C_REQROOT[0], 32, "_R")
    b.call(M_FORM(cx), ["_N", "rh", "_R"], ["rspk"])
    optx(b, S_IN_SPK, "_i1", operands=(1,))
    eqv(b, "rspk", "_i1")
    # the request must carry at least REQ_MIN (review M-2)
    optx(b, S_IN_AMT, "_ra", operands=(1,))
    ge_verify(b, "_ra", REQ_MIN)
    # age >= K from input 1 nSequence (BIP 68): bit 31 and bit 22 clear, low 16 bits >= K.
    # BIP 68 is enforced only for tx version >= 2 (review H-1)
    optx(b, S_VER, "_ver")
    ge_verify(b, "_ver", 2)
    optx(b, S_IN_SEQ, "seq", operands=(1,))
    b.pick("seq", as_="_s").push(1 << 31, "_b31").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)
    b.pick("seq", as_="_s").push(1 << 22, "_d").op(OP_DIV, 2, ["_q"]).push(2, "_2").op(OP_MOD, 2, ["_bit"]).op(OP_NOT, 1, ["_ok"]).op(OP_VERIFY, 1)
    b.top("seq").push(1 << 16, "_m").op(OP_MOD, 2, ["age"])
    substr(b, "config", C_K[0], 4, "K")
    b.top("age", "K").op(OP_GREATERTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
    # out1 returns the whole request UTXO to the requester's key (round-2 review H-1: otherwise the bond
    # flows into the freezer's change, and anyone may freeze)
    optx(b, S_OUT_SPK, "_o1", operands=(1,))
    eqv(b, "rspk_out", "_o1")
    optx(b, S_OUT_AMT, "_a1", operands=(1,))
    optx(b, S_IN_AMT, "_bond", operands=(1,))
    numeq(b, "_a1", "_bond")
    freeze_output_checks(b, cx, n_out=3)
    b.finish()
    return b.script()


SETTLE_ITEMS = ["da", "req_blob", "dep_blob", "benef", "wd_total", "wd_kh", "new_root",
                "V", "v5", "vi", "vn", "vo", "vr", "ppk", *LINEAGE_ITEMS, "config", "state"]


def build_settle(mode):
    """mode 'op': operator CSFS over pi; 'any': after T_op blocks without settlement."""
    cx = Ctx()
    u64m, u32m = M_U64(cx), M_U32(cx)
    start = (["opsig"] if mode == "op" else []) + SETTLE_ITEMS
    b = ScriptBuilder(start, cx.macros)
    head_prologue(b, cx)
    substr(b, "config", C_GEN[0], 36, "gen")
    lineage(b, cx, [*LINEAGE_ITEMS, "gen", "bid"])
    b.drop("gen")
    substr(b, "config", C_VERROOT[0], 32, "verroot")
    cert_auth(b, cx, ["V", "v5", "vi", "vn", "vo", "vr", "ppk", "verroot"])
    b.drop("verroot")
    check_index(b, 0, exact=0)
    # counts
    b.pick("dep_blob", as_="_x").op(OP_SIZE, 1, ["_x", "dsz"]).drop("_x")
    b.pick("dsz", as_="_d").push(DEP_LEN, "_L").op(OP_MOD, 2, ["_r"]).op(OP_NOT, 1, ["_ok"]).op(OP_VERIFY, 1)
    b.top("dsz").push(DEP_LEN, "_L").op(OP_DIV, 2, ["nd"])
    b.pick("req_blob", as_="_x").op(OP_SIZE, 1, ["_x", "rsz"]).drop("_x")
    b.pick("rsz", as_="_d").push(REQ_LEN, "_L").op(OP_MOD, 2, ["_r"]).op(OP_NOT, 1, ["_ok"]).op(OP_VERIFY, 1)
    b.top("rsz").push(REQ_LEN, "_L").op(OP_DIV, 2, ["nr"])
    b.pick("nd", as_="_a").push(DMAX, "_m").op(OP_LESSTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
    b.pick("nr", as_="_a").push(RMAX, "_m").op(OP_LESSTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
    b.pick("nd", as_="_a").pick("nr", as_="_b").op(OP_ADD, 2, ["_s"]).push(3, "_3").op(OP_ADD, 2, ["_want"])
    check_count(b, S_NIN, "_want")
    substr(b, "config", C_DEPROOT[0], 32, "deproot")
    substr(b, "config", C_REQROOT[0], 32, "reqroot")

    def items_loop(blob, n, root, N, L, recs, total, jmax, tag):
        """Loop over the deposit or request records. One iteration is a macro (identical stack each time), so
        the leaf grows by ~8 bytes per extra slot instead of the whole body."""
        b.push(b"", recs).push(0, total).push(0, "j")
        ins = ["blob", "n", "recs", "total", "j", "bid", "root"] + (["nd"] if tag == "req" else [])

        def mbody(bb):
            for k, nm in enumerate(ins):
                bb.rename(f"in{k}", nm)
            bb.pick("j", as_="_j").pick("n", as_="_n").op(OP_LESSTHAN, 2, ["go"])

            def body(bx):
                bx.pick("j", as_="_j").push(L, "_L").op(OP_MUL, 2, ["_off"])
                bx.pick("blob", as_="_b").top("_off").push(L, "_L").op(OP_SUBSTR, 3, ["item"])
                substr(bx, "item", 0, 32, "_ib")
                bx.pick("bid", as_="_bb")
                eqv(bx, "_ib", "_bb")
                # input index: deposits start at 2, requests follow the deposits
                bx.pick("j", as_="_j").push(2, "_2").op(OP_ADD, 2, ["_ix"])
                if tag == "req":
                    bx.pick("nd", as_="_nd").op(OP_ADD, 2, ["_ix"])
                bx.pick("item", as_="_it").op(OP_SHA256, 1, ["_h"]).push(N, "_N").top("_h").pick("root", as_="_R")
                bx.call(M_FORM(cx), ["_N", "_h", "_R"], ["_spk"])
                bx.pick("_ix", as_="_i")
                bx.push(S_IN_SPK, "_sel").op(OP_TX, 2, ["_ispk"])
                eqv(bx, "_spk", "_ispk")
                bx.pick("_ix", as_="_i").push(S_IN_AMT, "_sel").op(OP_TX, 2, ["_amt"])
                if tag == "dep":
                    bx.pick("_amt", as_="_a").push(MIN_DEP, "_m").op(OP_GREATERTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
                bx.top("total").pick("_amt", as_="_a").op(OP_ADD, 2, ["total"])
                bx.top("_ix").push(S_IN_OUTPOINT, "_sel").op(OP_TX, 2, ["_op"])
                bx.top("_amt")
                bx.call(u64m, ["_amt"], ["_a8"])
                bx.top("_op", "_a8").op(OP_CAT, 2, ["_r"]).top("item").op(OP_CAT, 2, ["_r"])
                bx.top("recs", "_r").op(OP_CAT, 2, ["recs"])
                bx.top("j").op(OP_1ADD, 1, ["j"])
                bx.top(*ins)
            bb.if_("go", body)
            for nm in ins[5:]:
                bb.drop(nm)
            bb.top("blob", "n", "recs", "total", "j")
        lm = cx.m("LOOP_" + tag, len(ins), ["blob", "n", "recs", "total", "j"], mbody)
        for _ in range(jmax):
            b.pick("bid", as_="_bid").pick(root, as_="_root")
            extra = []
            if tag == "req":
                b.pick("nd", as_="_nd")
                extra = ["_nd"]
            b.call(lm, [blob, n, recs, total, "j", "_bid", "_root", *extra], [blob, n, recs, total, "j"])
        b.drop("j")

    items_loop("dep_blob", "nd", "deproot", N_DEP, DEP_LEN, "drecs", "dsum", DMAX, "dep")
    items_loop("req_blob", "nr", "reqroot", N_REQ, REQ_LEN, "rrecs", "rsum", RMAX, "req")
    for n in ("dep_blob", "req_blob", "deproot", "reqroot", "nd", "nr"):
        b.drop(n)
    b.top("drecs").op(OP_SHA256, 1, ["dep_hash"])
    b.top("rrecs").op(OP_SHA256, 1, ["req_hash"])
    canon(b, "wd_total")
    # values
    optx(b, S_CUR_AMT, "oldv")
    b.pick("oldv", as_="_o").top("dsum").op(OP_ADD, 2, ["_t"]).top("rsum").op(OP_ADD, 2, ["_t"])
    b.pick("wd_total", as_="_w").push(0, "_z").op(OP_ADD, 2, ["_w"]).op(OP_SUB, 2, ["newv"])
    # new state and out0
    size_eq(b, "new_root", 32)
    substr(b, "state", 64, 4, "seq4")
    b.pick("seq4", as_="_s").op(OP_1ADD, 1, ["_s1"])
    b.call(u32m, ["_s1"], ["seq4n"])
    b.pick("bid", as_="_b").pick("new_root", as_="_r").op(OP_CAT, 2, ["_x"])
    b.top("seq4n").op(OP_CAT, 2, ["st2"]).op(OP_SHA256, 1, ["_h"]).push(N_HEAD, "_N").top("_h")
    optx(b, S_ROOT, "_R")
    b.call(M_FORM(cx), ["_N", "_h", "_R"], ["_spk"])
    optx(b, S_OUT_SPK, "_o0", operands=(0,))
    eqv(b, "_spk", "_o0")
    optx(b, S_OUT_AMT, "_a0", operands=(0,))
    b.pick("newv", as_="_n")
    numeq(b, "_a0", "_n")
    # withdrawal output
    b.pick("wd_total", as_="_w").push(0, "_z").op(OP_ADD, 2, ["_w"]).op(OP_0NOTEQUAL, 1, ["haswd"])

    def wd(bb):
        check_count(bb, S_NOUT, 3)
        size_eq(bb, "wd_kh", 33)
        bb.push(N_W, "_N").pick("wd_kh", as_="_k").push(W_ROOT, "_R")
        bb.call(M_FORM(cx), ["_N", "_k", "_R"], ["_spk"])
        optx(bb, S_OUT_SPK, "_o1", operands=(1,))
        eqv(bb, "_spk", "_o1")
        optx(bb, S_OUT_AMT, "_a1", operands=(1,))
        bb.pick("wd_total", as_="_w")
        numeq(bb, "_a1", "_w")

    def nowd(bb):
        check_count(bb, S_NOUT, 2)
        bb.pick("wd_kh", as_="_k").push(bytes(33), "_z")
        eqv(bb, "_k", "_z")
    b.if_("haswd", wd, nowd)
    # T_rest
    b.top("da").op(OP_SHA256, 1, ["da_hash"])
    substr(b, "state", 32, 32, "old_root")
    b.top("old_root", "new_root").op(OP_CAT, 2, ["T"])
    b.top("oldv")
    b.call(u64m, ["oldv"], ["o8"])
    b.top("T", "o8").op(OP_CAT, 2, ["T"])
    b.top("newv")
    b.call(u64m, ["newv"], ["n8"])
    b.top("T", "n8").op(OP_CAT, 2, ["T"]).top("seq4").op(OP_CAT, 2, ["T"])
    b.top("dep_hash").op(OP_CAT, 2, ["T"]).top("req_hash").op(OP_CAT, 2, ["T"]).top("wd_kh").op(OP_CAT, 2, ["T"])
    b.top("wd_total")
    b.call(u64m, ["wd_total"], ["w8"])
    b.top("T", "w8").op(OP_CAT, 2, ["T"]).top("da_hash").op(OP_CAT, 2, ["T"])
    size_eq(b, "benef", 32)
    b.top("benef").op(OP_CAT, 2, ["T"]).op(OP_SHA256, 1, ["th"])
    b.pick("bid", as_="_b").top("th").op(OP_CAT, 2, ["c"]).op(OP_SHA256, 1, ["pi"])
    # cert scriptPubKey at input 1
    b.push(N_CERT, "_N").pick("pi", as_="_pi")
    substr(b, "config", C_CERTROOT[0], 32, "_R")
    b.call(M_FORM(cx), ["_N", "_pi", "_R"], ["_cspk"])
    optx(b, S_IN_SPK, "_i1", operands=(1,))
    eqv(b, "_cspk", "_i1")
    # authorisation
    if mode == "op":
        substr(b, "config", C_OPK[0], 32, "opk")
        b.top("opsig", "pi", "opk").op(OP_CHECKSIGFROMSTACK, 3, ["_ok"]).op(OP_VERIFY, 1)
    else:
        # T_op blocks since the head was created (relative, review H-2)
        substr(b, "config", C_TOP[0], 4, "top")
        b.op(OP_CHECKSEQUENCEVERIFY, 1, ["top"]).drop("top")
    b.finish()
    return b.script()


SETTLE_OP = build_settle("op")
SETTLE_ANY = build_settle("any")
FREEZE_TIMEOUT = build_freeze_timeout()
FREEZE_REQUEST = build_freeze_request()
HEAD_LEAVES = [[("settle_op", SETTLE_OP), ("settle_any", SETTLE_ANY)],
               [("freeze_timeout", FREEZE_TIMEOUT), ("freeze_request", FREEZE_REQUEST)]]
HEAD_ROOT = c2tree(N_HEAD, HEAD_LEAVES).merkle_root


def head_state(bid, root, seq):
    return bid + root + u32(seq)


def head_info(state):
    return c2tree(datatweak(N_HEAD, sha(state)), HEAD_LEAVES)


# ---------------------------------------------------------------------------
# Deposits, requests, certificates (embed HEAD_ROOT)
def build_with_head(N, item_len, idx_lo, extra=None):
    cx = Ctx()
    b = ScriptBuilder(["hstate", "item"], cx.macros)
    size_eq(b, "item", item_len)
    size_eq(b, "hstate", STATE_LEN)
    own_key_check(b, cx, N, "item")
    substr(b, "item", 0, 32, "_ib")
    substr(b, "hstate", 0, 32, "_hb")
    eqv(b, "_ib", "_hb")
    head_input0_check(b, cx, "hstate")
    check_index(b, idx_lo, hi_from_end=2)
    if extra:
        extra(b)
    b.finish()
    return b.script()


def dep_min(b):
    optx(b, S_CUR_AMT, "_a")
    b.push(MIN_DEP, "_m").op(OP_GREATERTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
    # refund delay R_FLOOR <= R <= 0xffff: block-based, no disable/type flags (review M-4)
    substr(b, "item", 96, 4, "_R")
    b.pick("_R", as_="_R2")
    ge_verify(b, "_R2", R_FLOOR)
    b.top("_R").push(0x10000, "_m").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)


def build_dep_refund():
    cx = Ctx()
    b = ScriptBuilder(["sig", "dep"], cx.macros)
    size_eq(b, "dep", DEP_LEN)
    own_key_check(b, cx, N_DEP, "dep")
    substr(b, "dep", 96, 4, "R")
    b.op(OP_CHECKSEQUENCEVERIFY, 1, ["R"]).drop("R")
    substr(b, "dep", 64, 32, "rpk")
    b.drop("dep")
    b.top("sig", "rpk").op(OP_CHECKSIG, 2, ["ok"])
    return b.script()


DEP_COLLECT = build_with_head(N_DEP, DEP_LEN, 2, dep_min)
DEP_REFUND = build_dep_refund()
DEP_LEAVES = [("collect", DEP_COLLECT), ("refund", DEP_REFUND)]
DEP_ROOT = c2tree(N_DEP, DEP_LEAVES).merkle_root

def build_req_refund():
    """Witness: sig, config, req. After 2K blocks the requester (L2 key in req) takes the bond back, so bonds are
    never locked by a freeze (review M-1). By then the request was settled or made the head freezable."""
    cx = Ctx()
    b = ScriptBuilder(["sig", "config", "req"], cx.macros)
    size_eq(b, "req", REQ_LEN)
    size_eq(b, "config", CONFIG_LEN)
    own_key_check(b, cx, N_REQ, "req")
    substr(b, "config", C_K[0], 4, "_K")
    b.top("_K").push(2, "_2").op(OP_MUL, 2, ["_d"]).op(OP_CHECKSEQUENCEVERIFY, 1, ["_d"]).drop("_d")
    b.top("config").op(OP_SHA256, 1, ["_ch"])
    substr(b, "req", 0, 32, "_rb")
    eqv(b, "_ch", "_rb")
    substr(b, "req", 32, 32, "_pk")
    b.drop("req")
    b.top("sig", "_pk").op(OP_CHECKSIG, 2, ["ok"])
    return b.script()


REQ_WITH_HEAD = build_with_head(N_REQ, REQ_LEN, 1)
REQ_REFUND = build_req_refund()
REQ_LEAVES = [("with_head", REQ_WITH_HEAD), ("refund", REQ_REFUND)]
REQ_ROOT = c2tree(N_REQ, REQ_LEAVES).merkle_root


def build_cert_with_head():
    cx = Ctx()
    b = ScriptBuilder(["hstate", "bid", "th"], cx.macros)
    size_eq(b, "bid", 32)
    size_eq(b, "th", 32)
    size_eq(b, "hstate", STATE_LEN)
    b.pick("bid", as_="_b").top("th").op(OP_CAT, 2, ["c"]).op(OP_SHA256, 1, ["pi"])
    own_key_check_raw(b, cx, N_CERT, "pi")
    b.drop("pi")
    substr(b, "hstate", 0, 32, "_hb")
    eqv(b, "bid", "_hb")
    head_input0_check(b, cx, "hstate")
    check_index(b, 1, exact=1)
    # never the last input (review H-3): a fake head's freeze_timeout (2 inputs) cannot consume the cert
    check_index(b, 1, hi_from_end=2)
    b.finish()
    return b.script()


CERT_WITH_HEAD = build_cert_with_head()
CERT_LEAVES = [("with_head", CERT_WITH_HEAD)]
CERT_ROOT = c2tree(N_CERT, CERT_LEAVES).merkle_root


def dep_spk(dep):
    return form_spk(N_DEP, sha(dep), DEP_ROOT)


def dep_info(dep):
    return c2tree(datatweak(N_DEP, sha(dep)), DEP_LEAVES)


def req_spk(req):
    return form_spk(N_REQ, sha(req), REQ_ROOT)


def req_info(req):
    return c2tree(datatweak(N_REQ, sha(req)), REQ_LEAVES)


def cert_spk(pi):
    return form_spk(N_CERT, pi, CERT_ROOT)


def cert_info(pi):
    return c2tree(datatweak(N_CERT, pi), CERT_LEAVES)


# ---------------------------------------------------------------------------
# Verifier output (VSPK); stand-in verifier = CSFS by ORACLE_PK over PI
def build_verify(m, stand_in=True, verifier_script=None):
    """Witness: prover_sig, [proof items...], oracle_sig (stand-in), c_1..c_m, prover_pk."""
    cx = Ctx()
    cs = [f"c{j}" for j in range(m)]
    b = ScriptBuilder(["psig", "osig", *cs, "ppk"], cx.macros)
    size_eq(b, "ppk", 32)
    own_key_check_raw(b, cx, N_VER, "ppk")
    for c in cs:
        size_eq(b, c, 64)
    b.push(b"", "acc")
    for j, c in enumerate(cs):
        b.pick(c, as_="_c").op(OP_SHA256, 1, [f"pc{j}"])
        b.pick(f"pc{j}", as_="_p")
        b.top("acc", "_p").op(OP_CAT, 2, ["acc"])
    b.top("acc").op(OP_SHA256, 1, ["PI"])
    # ---- STARK_VERIFY(PI): stand-in ----
    b.top("osig", "PI").push(ORACLE_PK, "_opk").op(OP_CHECKSIGFROMSTACK, 3, ["_ok"]).op(OP_VERIFY, 1)
    # ------------------------------------
    check_count(b, S_NIN, 1)
    check_count(b, S_NOUT, m + 1)
    for j in range(m):
        b.push(N_CERT, "_N").top(f"pc{j}").push(CERT_ROOT, "_R")
        b.call(M_FORM(cx), ["_N", f"pc{j}", "_R"], ["_spk"])
        optx(b, S_OUT_SPK, "_o", operands=(j,))
        eqv(b, "_spk", "_o")
        optx(b, S_OUT_AMT, "_a", operands=(j,))
        b.push(CERT_VALUE, "_cv")
        numeq(b, "_a", "_cv")
    for c in cs:
        b.drop(c)
    b.top("psig", "ppk").op(OP_CHECKSIG, 2, ["ok"])
    return b.script()


VERIFY1 = build_verify(1)
VERIFY2 = build_verify(2)
VERIFY4 = build_verify(4)
VERIFY_LEAVES = [("verify1", VERIFY1), [("verify2", VERIFY2), ("verify4", VERIFY4)]]
VERIFY_ROOT = c2tree(N_VER, VERIFY_LEAVES).merkle_root


def vspk(ppk):
    return form_spk(N_VER, ppk, VERIFY_ROOT)


def v_info(ppk):
    return c2tree(datatweak(N_VER, ppk), VERIFY_LEAVES)


# ---------------------------------------------------------------------------
# Config
def make_config(gen_txid_hex, gen_vout, operator_pk, T_op, T_freeze, K, D):
    # relative timers are CSV operands: block-based, below 2^16 (the request refund waits 2K)
    assert 0 < T_op < T_freeze < 1 << 16 and 0 < K and 2 * K < 1 << 16 and D <= TREE_DMAX
    return (bytes.fromhex(gen_txid_hex)[::-1] + u32(gen_vout) + operator_pk + u32(T_op) + u32(T_freeze) + u32(K)
            + bytes([D]) + DEP_ROOT + REQ_ROOT + CERT_ROOT + VERIFY_ROOT)


def leaf_sizes():
    return {"settle_op": len(SETTLE_OP), "settle_any": len(SETTLE_ANY), "freeze_timeout": len(FREEZE_TIMEOUT),
            "freeze_request": len(FREEZE_REQUEST), "dep_collect": len(DEP_COLLECT), "dep_refund": len(DEP_REFUND),
            "req_with_head": len(REQ_WITH_HEAD), "req_refund": len(REQ_REFUND), "cert_with_head": len(CERT_WITH_HEAD), "verify1": len(VERIFY1),
            "verify2": len(VERIFY2), "verify4": len(VERIFY4), "w_expand": len(W_EXPAND), "f_exit": len(F_EXIT),
            "f_exit_owner": len(F_EXIT_OWNER), "f_split": len(F_SPLIT)}


if __name__ == "__main__":
    import json
    print(json.dumps(leaf_sizes(), indent=1))
