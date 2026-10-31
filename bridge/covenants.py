"""gsr-bridge/v1: covenant scripts and transaction templates (reference for SPEC.md).

Every leaf is Tapleaf 0xc2 on gsr-net (OP_TX = 0xbf). Leaves are built with the
symbolic-stack builder in script_builder.py, so each PICK/ROLL index is derived from
names. Witness items are listed bottom-to-top (the last item is on top when the
script starts).
"""
from gsrlib import *  # noqa: F401,F403
from gsrlib import sel, NONE, CURRENT, ALL, SINGLE, RANGE
from script_builder import Macro, ScriptBuilder, macro, push_bytes, push_num, split_decls, num as bnum

# ---------------------------------------------------------------------------
# Constants
TAG_PREFIX = b"gsr-bridge/v1/"


def base_key(name):
    return datatweak(NUMS, TAG_PREFIX + name.encode())


N_HEAD, N_DEP, N_REQ = (base_key(n) for n in ("head", "deposit", "request"))
ORACLE_SK, ORACLE_PK = key("proof-oracle (stand-in for the STARK verifier)")
MIN_DEP = 10_000
REQ_MIN = 5_000          # minimum bond of a request that can force a settlement (review M-2)
R_FLOOR = 3              # minimum deposit refund delay in blocks (review M-4; production: >= 2*T_op)
DMAX = 32                # deposits per settlement handled by the (macro) loop
RMAX = 32                # requests per settlement
NIN_MAX_LOG2 = 7         # grandparent parse supports up to 2^7 = 128 inputs
MASK_UNIT = b"\xff" * 36 + b"\x00" + b"\xff" * 4

CONFIG_LEN = 140
STATE_LEN = 68           # bid || root || seq (review H-2: no absolute timer in the state)
DEP_LEN = 100
REQ_PREFIX = 64          # bid || refund_pk; the side system defines the rest of the request record
REQ_LEN = None           # the side system's request length, set by use_side_system()

# Offsets in config
C_GEN = (0, 36)
C_OPK = (36, 32)
C_TOP = (68, 4)
C_K = (72, 4)
C_DEPROOT = (76, 32)
C_REQROOT = (108, 32)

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


def head_input0_check(b, cx, hstate_name):
    """Input 0's prevout spk == form(N_head, H(hstate), HEAD_ROOT) (hstate kept)."""
    b.pick(hstate_name, as_="_hs").op(OP_SHA256, 1, ["_h"])
    b.push(N_HEAD, "_N").top("_h").push(HEAD_ROOT, "_R")
    b.call(M_FORM(cx), ["_N", "_h", "_R"], ["_spk"])
    optx(b, S_IN_SPK, "_in0spk", operands=(0,))
    eqv(b, "_spk", "_in0spk")
    return b


# ---------------------------------------------------------------------------
# Head
def parse_grandparent(b, cx, pieces, prefix, expect_q_builder):
    """Grandparent parse (SPEC §4.3 step 4). pieces = names of g_head5,g_ins,g_nout,g_out0,g_rest.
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


LINEAGE_ITEMS = ["P", "g5", "gi", "gn", "go", "gr", "gstate"]


def old_request_check(b, idx):
    """Input idx is a request of this bridge at least K blocks old with a bond of at least REQ_MIN (settle_forced).
    The age is input idx's nSequence (BIP 68): tx version >= 2 (BIP 68 is not enforced for version 1, review H-1),
    bit 31 and bit 22 clear (enabled, block-based), low 16 bits >= K. Uses config; idx is consumed."""
    optx(b, S_IN_AMT, "_ra", operands=(idx,))
    ge_verify(b, "_ra", REQ_MIN)
    optx(b, S_VER, "_ver")
    ge_verify(b, "_ver", 2)
    b.top(idx).push(S_IN_SEQ, "_sel").op(OP_TX, 2, ["seq"])
    b.pick("seq", as_="_s").push(1 << 31, "_b31").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)
    b.pick("seq", as_="_s").push(1 << 22, "_d").op(OP_DIV, 2, ["_q"]).push(2, "_2").op(OP_MOD, 2, ["_bit"]).op(OP_NOT, 1, ["_ok"]).op(OP_VERIFY, 1)
    b.top("seq").push(1 << 16, "_m").op(OP_MOD, 2, ["age"])
    substr(b, "config", C_K[0], 4, "K")
    b.top("age", "K").op(OP_GREATERTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
    return b


SETTLE_ITEMS = ["da", "req_blob", "dep_blob", "benef", "wd_total", "wd_hash", "new_root", *LINEAGE_ITEMS, "config", "state"]


def build_settle(mode, vscript=None):
    """mode 'op': operator CSFS over pi; 'any': anyone, after T_op blocks without settlement; 'forced': anyone, if
    the first request input is at least K blocks old with a bond of at least REQ_MIN (proof-only exits, SPEC §4.6).
    vscript: the compressed RISC Zero verifier (bridge/zkproof/verifier_leaf.py). Its proof items sit below the
    settlement items, and it ends the leaf with pi's SHA-256 (the journal digest) as its one extra item on top.
    None: stand-in, CSFS(osig, pi, ORACLE_PK) with osig as the bottom witness item."""
    cx = Ctx()
    if vscript is not None:
        bodies, vmain = split_decls(vscript)
        for k, body in enumerate(bodies):     # the verifier's macros come first, the settlement's follow
            mm = Macro(f"v{k}", body, 0, 0)
            mm.index = k
            cx.macros.append(mm)
    u64m, u32m = M_U64(cx), M_U32(cx)
    start = (["osig"] if vscript is None else []) + (["opsig"] if mode == "op" else []) + SETTLE_ITEMS
    b = ScriptBuilder(start, cx.macros)
    head_prologue(b, cx)
    substr(b, "config", C_GEN[0], 36, "gen")
    lineage(b, cx, [*LINEAGE_ITEMS, "gen", "bid"])
    b.drop("gen")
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
    b.pick("nd", as_="_a").pick("nr", as_="_b").op(OP_ADD, 2, ["_s"]).push(2, "_2").op(OP_ADD, 2, ["_want"])
    check_count(b, S_NIN, "_want")
    if mode == "forced":
        # nr >= 1, so input nd + 1 is a request (the request loop checks its form); otherwise it would be the sponsor
        b.pick("nr", as_="_r")
        ge_verify(b, "_r", 1)
        b.pick("nd", as_="_d").op(OP_1ADD, 1, ["ri"])
        old_request_check(b, "ri")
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
                # input index: deposits start at 1, requests follow the deposits
                bx.pick("j", as_="_j").op(OP_1ADD, 1, ["_ix"])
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
    # withdrawal payouts: outputs 1..k, pinned by wd_hash; the last output is the sponsor change
    b.pick("wd_total", as_="_w").push(0, "_z").op(OP_ADD, 2, ["_w"]).op(OP_0NOTEQUAL, 1, ["haswd"])

    def wd(bb):
        size_eq(bb, "wd_hash", 32)
        optx(bb, S_NOUT, "_no")
        bb.pick("_no", as_="_k").push(2, "_2").op(OP_SUB, 2, ["_k"])
        bb.push(1, "_st").top("_k").push(S_OUTS_RANGE, "_sel").op(OP_TX, 3, ["_outs"]).op(OP_SHA256, 1, ["_h"])
        bb.pick("wd_hash", as_="_wh")
        eqv(bb, "_h", "_wh")
        # defence in depth (as round-2 I-1): the payouts carry exactly wd_total
        optx(bb, S_OUT_TOTAL, "_tot")
        bb.top("_no").op(OP_1SUB, 1, ["_ci"]).push(S_OUT_AMT, "_sel").op(OP_TX, 2, ["_chg"])
        bb.top("_tot", "_chg").op(OP_SUB, 2, ["_s"]).pick("newv", as_="_n").op(OP_SUB, 2, ["_s"])
        bb.pick("wd_total", as_="_w")
        numeq(bb, "_s", "_w")

    def nowd(bb):
        check_count(bb, S_NOUT, 2)
        bb.pick("wd_hash", as_="_k").push(bytes(32), "_z")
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
    b.top("dep_hash").op(OP_CAT, 2, ["T"]).top("req_hash").op(OP_CAT, 2, ["T"]).top("wd_hash").op(OP_CAT, 2, ["T"])
    b.top("wd_total")
    b.call(u64m, ["wd_total"], ["w8"])
    b.top("T", "w8").op(OP_CAT, 2, ["T"]).top("da_hash").op(OP_CAT, 2, ["T"])
    size_eq(b, "benef", 32)
    b.top("benef").op(OP_CAT, 2, ["T"]).op(OP_SHA256, 1, ["th"])
    b.pick("bid", as_="_b").top("th").op(OP_CAT, 2, ["c"]).op(OP_SHA256, 1, ["pi"])
    # authorisation
    if mode == "op":
        substr(b, "config", C_OPK[0], 32, "opk")
        b.pick("pi", as_="_pi")
        b.top("opsig", "_pi", "opk").op(OP_CHECKSIGFROMSTACK, 3, ["_ok"]).op(OP_VERIFY, 1)
    elif mode == "any":
        # T_op blocks since the head was created (relative, review H-2)
        substr(b, "config", C_TOP[0], 4, "top")
        b.op(OP_CHECKSEQUENCEVERIFY, 1, ["top"]).drop("top")
    # STARK_VERIFY: the proof's journal is pi
    if vscript is None:
        b.top("osig", "pi").push(ORACLE_PK, "_opk").op(OP_CHECKSIGFROMSTACK, 3, ["_ok"]).op(OP_VERIFY, 1)
        b.finish()
        return b.script()
    b.top("pi").op(OP_SHA256, 1, ["jd"])
    b.opc(OP_TOALTSTACK)
    b.s.pop()
    b.finish(keep_true=False)
    b.opc(OP_FROMALTSTACK)
    b.raw(vmain)                              # leaves exactly 01
    return b.script()


def head_state(bid, root, seq):
    return bid + root + u32(seq)


def head_info(state):
    return c2tree(datatweak(N_HEAD, sha(state)), HEAD_LEAVES)


# ---------------------------------------------------------------------------
# Deposits and requests (embed HEAD_ROOT)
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


DEP_REFUND = build_dep_refund()

def build_req_refund():
    """Witness: sig, config, req. After 2K blocks the requester (refund_pk = req[32:64]) takes the bond back, so a
    bond is never locked (review M-1). By then the request was settled, or anyone could have settled it."""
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


def use_side_system(req_len, vscript=None):
    """Build every leaf for one side system: its request length and the verifier of its program (None: the
    stand-in). Both are constants of the bridge instance (SPEC §3): the head leaves embed the verifier, and the
    deposit and request leaves embed HEAD_ROOT, so the config, and with it bridge_id, commits to them."""
    global REQ_LEN, SETTLE_OP, SETTLE_ANY, SETTLE_FORCED, HEAD_LEAVES, HEAD_ROOT, DEP_COLLECT, DEP_LEAVES, DEP_ROOT
    global REQ_WITH_HEAD, REQ_REFUND, REQ_LEAVES, REQ_ROOT
    assert REQ_PREFIX <= req_len
    REQ_LEN = req_len
    SETTLE_OP, SETTLE_ANY, SETTLE_FORCED = (build_settle(m, vscript) for m in ("op", "any", "forced"))
    HEAD_LEAVES = [("settle_op", SETTLE_OP), [("settle_any", SETTLE_ANY), ("settle_forced", SETTLE_FORCED)]]
    HEAD_ROOT = c2tree(N_HEAD, HEAD_LEAVES).merkle_root
    DEP_COLLECT = build_with_head(N_DEP, DEP_LEN, 1, dep_min)
    DEP_LEAVES = [("collect", DEP_COLLECT), ("refund", DEP_REFUND)]
    DEP_ROOT = c2tree(N_DEP, DEP_LEAVES).merkle_root
    REQ_WITH_HEAD, REQ_REFUND = build_with_head(N_REQ, REQ_LEN, 1), build_req_refund()
    REQ_LEAVES = [("with_head", REQ_WITH_HEAD), ("refund", REQ_REFUND)]
    REQ_ROOT = c2tree(N_REQ, REQ_LEAVES).merkle_root
    return HEAD_ROOT


def dep_spk(dep):
    return form_spk(N_DEP, sha(dep), DEP_ROOT)


def dep_info(dep):
    return c2tree(datatweak(N_DEP, sha(dep)), DEP_LEAVES)


def req_spk(req):
    return form_spk(N_REQ, sha(req), REQ_ROOT)


def req_info(req):
    return c2tree(datatweak(N_REQ, sha(req)), REQ_LEAVES)


# ---------------------------------------------------------------------------
# Config
def make_config(gen_txid_hex, gen_vout, operator_pk, T_op, K):
    # relative timers are CSV operands: block-based, below 2^16 (the request refund waits 2K)
    assert 0 < T_op < 1 << 16 and 0 < K and 2 * K < 1 << 16
    return bytes.fromhex(gen_txid_hex)[::-1] + u32(gen_vout) + operator_pk + u32(T_op) + u32(K) + DEP_ROOT + REQ_ROOT


def leaf_sizes():
    return {"settle_op": len(SETTLE_OP), "settle_any": len(SETTLE_ANY), "settle_forced": len(SETTLE_FORCED),
            "dep_collect": len(DEP_COLLECT), "dep_refund": len(DEP_REFUND), "req_with_head": len(REQ_WITH_HEAD),
            "req_refund": len(REQ_REFUND)}


if __name__ == "__main__":
    import json
    import sys
    use_side_system(int(sys.argv[1]) if len(sys.argv) > 1 else REQ_PREFIX)
    print(json.dumps(leaf_sizes(), indent=1))
