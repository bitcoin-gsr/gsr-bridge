"""gsr-bridge/v1: covenant scripts and transaction templates (reference for SPEC.md).

Every leaf is Tapleaf 0xc2 on gsr-net (OP_TX = 0xbf). Leaves are built with gsrlib's symbolic-stack builder and
script pieces (`gsrlib/`, the repository's generic GSR helpers), so each PICK/ROLL index is derived from names.
Witness items are listed bottom-to-top (the last item is on top when the script starts).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the repository root, which holds gsrlib/
from gsrlib import *  # noqa: E402,F401,F403
from gsrlib.fragments import (  # noqa: E402
    S_CUR_AMT, S_CUR_PREVIDX, S_CUR_PREVTXID, S_IN_AMT, S_IN_OUTPOINT, S_IN_SCRIPTSIG, S_IN_SEQ, S_IN_SPK, S_IN_TXID,
    S_IN_VOUT, S_NIN, S_NOUT, S_OUT_AMT, S_OUT_SPK, S_OUT_TOTAL, S_OUTS_RANGE, S_ROOT, S_VER, Ctx, M_DT, M_FORM, M_LE,
    M_TT, check_count, check_index, eqv, ge_verify, numeq, optx, own_key_check, own_key_check_raw, size_eq, substr)
from gsrlib.script_builder import Macro, ScriptBuilder, split_decls  # noqa: E402

# ---------------------------------------------------------------------------
# Constants
TAG_PREFIX = b"gsr-bridge/v1/"


def base_key(name):
    return datatweak(NUMS, TAG_PREFIX + name.encode())


def key(label):
    """A key pair derived from a public label (prototype keys: anyone with the label has the secret)."""
    s = sha(("gsr-bridge key / " + label).encode())
    return s, compute_xonly_pubkey(s)[0]


N_HEAD, N_DEP, N_REQ, N_CERT, N_VER = (base_key(n) for n in ("head", "deposit", "request", "cert", "verifier"))
ORACLE_SK, ORACLE_PK = key("proof-oracle (stand-in for the STARK verifier)")
MIN_DEP = 10_000
REQ_MIN = 5_000          # minimum bond of a request that can force a settlement (review M-2)
DMAX = 32                # deposits per settlement handled by the (macro) loop
RMAX = 32                # requests per settlement
PMAX = 250               # payouts per settlement: S must parse as a later grandparent, whose output count is one byte (D-35)
CERT_VALUE = 330         # a certificate of the shared verifier transaction V (SPEC §5.1)
NIN_MAX_LOG2 = 7         # grandparent parse supports up to 2^7 = 128 inputs
MAX_CHANGE_SPK = 34      # the sponsor's change: P carries it into the next two settlements' witnesses
MASK_UNIT = b"\xff" * 36 + b"\x00" + b"\xff" * 4

CONFIG_LEN = 96          # DEP_ROOT || REQ_ROOT || CERT_ROOT (D-4)
STATE_LEN = 68           # bid || root || seq (review H-2: no absolute timer in the state)
DEP_LEN = 100
REQ_PREFIX = 64          # bid || refund_pk; the side system defines the rest of the request record
REQ_LEN = None           # the side system's request length, set by use_side_system()
PROGRAM_ID = None        # the side system's program as the shared verifier's claims name it, set by use_side_system()

# Offsets in config
C_DEPROOT = (0, 32)
C_REQROOT = (32, 32)
C_CERTROOT = (64, 32)


def head_input0_check(b, cx, hstate_name, head_root):
    """Input 0's prevout spk == form(N_head, H(hstate), head_root) (hstate kept)."""
    b.pick(hstate_name, as_="_hs").op(OP_SHA256, 1, ["_h"])
    b.push(N_HEAD, "_N").top("_h").push(head_root, "_R")
    b.call(M_FORM(cx), ["_N", "_h", "_R"], ["_spk"])
    optx(b, S_IN_SPK, "_in0spk", operands=(0,))
    eqv(b, "_spk", "_in0spk")
    return b


# ---------------------------------------------------------------------------
# Head
def tx_pieces(b, pieces, out):
    """SPEC §4.3 step 4: a transaction given in pieces (names of its first 5 bytes, inputs, output count, output 0
    and the rest) whose inputs all have an empty scriptSig, with a one-byte output count and a P2TR output 0. Works
    on copies; leaves the transaction, the pieces concatenated, as out."""
    h5, ins, nout, out0, rest = pieces
    b.pick(h5, as_="_g").pick(ins, as_="_x").op(OP_CAT, 2, ["_g"]).pick(nout, as_="_x").op(OP_CAT, 2, ["_g"])
    b.pick(out0, as_="_x").op(OP_CAT, 2, ["_g"]).pick(rest, as_="_x").op(OP_CAT, 2, [out])
    # version and input count; every input has an empty scriptSig (the mask keeps all but the scriptSig byte)
    size_eq(b, h5, 5)
    substr(b, h5, 4, 1, "_nin")
    b.pick("_nin", as_="_n'").push(0xfd, "_fd").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)
    b.pick(ins, as_="_x").op(OP_SIZE, 1, ["_x", "_sz"]).drop("_x")
    b.pick("_nin", as_="_n'").push(41, "_41").op(OP_MUL, 2, ["_want"]).op(OP_NUMEQUALVERIFY, 2)
    b.push(MASK_UNIT, "_m")
    for _ in range(NIN_MAX_LOG2):
        b.op(OP_DUP, 1, ["_m", "_m2"]).op(OP_CAT, 2, ["_m"])
    b.top("_nin").push(41, "_41").op(OP_MUL, 2, ["_ml"])
    b.top("_m", "_ml").op(OP_LEFT, 2, ["_mask"])
    b.pick(ins, as_="_x").op(OP_AND, 2, ["_and"])
    b.pick(ins, as_="_x")
    eqv(b, "_and", "_x")
    # one-byte output count; output 0 is a P2TR
    size_eq(b, nout, 1)
    b.pick(nout, as_="_x").push(0xfd, "_fd").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)
    size_eq(b, out0, 43)
    substr(b, out0, 8, 3, "_pfx")
    b.push(bytes.fromhex("225120"), "_w")
    eqv(b, "_pfx", "_w")
    return out


def parse_grandparent(b, cx, pieces, prefix, qwant):
    """tx_pieces, and output 0's key is qwant(b) (which pushes prefix + "Qwant"). Returns the name of the txid it
    leaves on the stack."""
    tx = tx_pieces(b, pieces, prefix + "X")
    substr(b, pieces[3], 11, 32, prefix + "Q")
    qwant(b)
    eqv(b, prefix + "Q", prefix + "Qwant")
    b.top(tx).op(OP_HASH256, 1, [prefix + "txid"])
    return prefix + "txid"


def lineage(b, cx, names):
    """SPEC §4.3. names: P, g5, gi, gn, go, gr, gstate, gen (36 B), bid. Consumes the lineage items.
    The pieces g5 ‖ gi ‖ gn ‖ go ‖ gr are the grandparent G or, when P is the genesis transaction, P itself. Both
    must parse as a grandparent, so a genesis that the second settlement could not parse fails at the first one,
    before it collects anything."""
    P, g5, gi, gn, go, gr, gstate, gen, bid = names
    b.pick(P, as_="_p").op(OP_HASH256, 1, ["_ptxid"])
    optx(b, S_CUR_PREVTXID, "_curtx")
    eqv(b, "_ptxid", "_curtx")
    optx(b, S_CUR_PREVIDX, "_curvout")
    b.push(0, "_0").top("_curvout", "_0").op(OP_NUMEQUALVERIFY, 2)
    substr(b, P, 4, 1, "_pn")
    b.top("_pn").push(0xfd, "_fd").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)
    substr(b, P, 5, 36, "pprev")
    tx_pieces(b, (g5, gi, gn, go, gr), "X")
    b.pick("pprev", as_="_pp").pick(gen, as_="_gen").op(OP_EQUAL, 2, ["isbase"]).op(OP_NOT, 1, ["notbase"])

    def notbase(bb):
        # P spends output 0 of the grandparent G, an earlier settlement of this bridge (SPEC §4.3 step 4), whose
        # output 0 is the head of gstate under this HEAD_ROOT
        substr(bb, "pprev", 32, 4, "_v")
        bb.push(bytes(4), "_z")
        eqv(bb, "_v", "_z")
        substr(bb, go, 11, 32, "gQ")
        bb.pick(gstate, as_="_gs")
        bb.op(OP_SIZE, 1, ["_gs", "_gsz"]).push(STATE_LEN, "_72").op(OP_EQUALVERIFY, 2)
        substr(bb, gstate, 0, 32, "_gb")
        bb.pick(bid, as_="_b")
        eqv(bb, "_gb", "_b")
        bb.top("_gs").op(OP_SHA256, 1, ["_h"]).push(N_HEAD, "_N").top("_h")
        bb.call(M_DT(cx), ["_N", "_h"], ["_K"])
        optx(bb, S_ROOT, "_R")
        bb.call(M_TT(cx), ["_K", "_R"], ["gQwant"])
        eqv(bb, "gQ", "gQwant")
        bb.pick("X", as_="_x").op(OP_HASH256, 1, ["gtxid"])
        substr(bb, "pprev", 0, 32, "_gt")
        eqv(bb, "gtxid", "_gt")

    def base(bb):
        # P is the genesis transaction: the pieces are P itself, and gstate is unused and must be empty, so nobody
        # can pad it (review 2b L-1)
        bb.pick("X", as_="_x").pick(P, as_="_p")
        eqv(bb, "_x", "_p")
        size_eq(bb, gstate, 0)
    b.if_("notbase", notbase, base)
    for n in ("X", "pprev", P, g5, gi, gn, go, gr, gstate):
        b.drop(n)
    return b


V_ITEMS = ["V", "v5", "vi", "vn", "vo", "vr", "ppk"]


def cert_auth(b, cx, cix):
    """SPEC §5.1: the certificate at input cix was paid by a verifier transaction V whose only input spends output 0
    of G_v, a VSPK (of any prover key ppk), and is not V's last output (the change, which V's leaf leaves free).
    Witness items V_ITEMS: V (non-witness serialization), G_v's pieces and ppk. Consumes them and cix."""
    b.pick("V", as_="_v").op(OP_HASH256, 1, ["_vtxid"])
    optx(b, S_IN_TXID, "_ctx", operands=(cix,))
    eqv(b, "_vtxid", "_ctx")
    for off, ln, want in ((4, 1, b"\x01"), (37, 4, bytes(4)), (41, 1, b"\x00")):   # one input, G_v:0, no scriptSig
        substr(b, "V", off, ln, "_f")
        b.push(want, "_w")
        eqv(b, "_f", "_w")
    substr(b, "V", 46, 1, "_vnout")
    optx(b, S_IN_VOUT, "_c", operands=(cix,))
    b.top("_c").op(OP_1ADD, 1, ["_c1"]).top("_vnout").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)

    def qwant(bx):
        size_eq(bx, "ppk", 32)
        bx.push(N_VER, "_N").pick("ppk", as_="_pk")
        bx.call(M_DT(cx), ["_N", "_pk"], ["_K"])
        bx.push(VERIFY_ROOT, "_R")
        bx.call(M_TT(cx), ["_K", "_R"], ["vQwant"])
    t = parse_grandparent(b, cx, ("v5", "vi", "vn", "vo", "vr"), "v", qwant)
    substr(b, "V", 5, 32, "_gvt")
    eqv(b, t, "_gvt")
    for n in (*V_ITEMS, cix):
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


def old_request_check(b, idx, K):
    """Input idx is a request of this bridge at least K blocks old with a bond of at least REQ_MIN (settle_forced).
    The age is input idx's nSequence (BIP 68): tx version >= 2 (BIP 68 is not enforced for version 1, review H-1)
    and K <= nSequence < 2^16, so the lock is enabled and block-based with no other bits set. idx is consumed."""
    optx(b, S_IN_AMT, "_ra", operands=(idx,))
    ge_verify(b, "_ra", REQ_MIN)
    optx(b, S_VER, "_ver")
    ge_verify(b, "_ver", 2)
    b.top(idx).push(S_IN_SEQ, "_sel").op(OP_TX, 2, ["seq"])
    b.pick("seq", as_="_s").push(1 << 16, "_m").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)
    b.push(K, "K")
    b.top("seq", "K").op(OP_GREATERTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
    return b


SETTLE_ITEMS = ["da", "req_blob", "dep_blob", "benef", "wd_hash", "new_root", *LINEAGE_ITEMS, "config", "state"]
SHARED_ITEMS = SETTLE_ITEMS[:6] + V_ITEMS + SETTLE_ITEMS[6:]
MODES = ("op", "any", "forced")


def build_settle(mode, inst, vscript=None, shared=False):
    """mode 'op': CSFS over pi with inst.operator_pk; 'any': anyone, after inst.T_op blocks without settlement;
    'forced': anyone, if the first request input is at least inst.K blocks old with a bond of at least REQ_MIN
    (proof-only exits, SPEC §4.6). The lineage starts at inst.gen.
    vscript: the side system's verifier (INTERFACE.md, the verifier slot). Its proof items sit below the settlement items, and it ends the leaf with pi's SHA-256 as its one extra item on
    top.
    None: stand-in, CSFS(osig, pi, ORACLE_PK) with osig as the bottom witness item.
    shared: no verifier; the settlement spends a certificate of a shared verifier transaction V for its claim
    H(PROGRAM_ID ‖ pi) at input nd + nr + 1, just before the sponsor (SPEC §5.1)."""
    cx = Ctx()
    if vscript is not None and not shared:
        bodies, vmain = split_decls(vscript)
        for k, body in enumerate(bodies):     # the verifier's macros come first, the settlement's follow
            mm = Macro(f"v{k}", body, 0, 0)
            mm.index = k
            cx.macros.append(mm)
    u64m, u32m = M_LE(cx, 8), M_LE(cx, 4)
    start = (["osig"] if vscript is None and not shared else []) + (["opsig"] if mode == "op" else []) + \
        (SHARED_ITEMS if shared else SETTLE_ITEMS)
    b = ScriptBuilder(start, cx.macros)
    head_prologue(b, cx)
    b.push(inst.gen, "gen")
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
    b.pick("nd", as_="_a").pick("nr", as_="_b").op(OP_ADD, 2, ["_s"]).push(3 if shared else 2, "_2").op(OP_ADD, 2, ["_want"])
    check_count(b, S_NIN, "_want")
    # the sponsor (last input) has an empty scriptSig, so S parses as a later grandparent (§4.3, D-35)
    b.pick("nd", as_="_a").pick("nr", as_="_b").op(OP_ADD, 2, ["_s"])
    if shared:
        b.push(2, "_2").op(OP_ADD, 2, ["_si"])
    else:
        b.op(OP_1ADD, 1, ["_si"])
    b.push(S_IN_SCRIPTSIG, "_sel").op(OP_TX, 2, ["_ss"])
    size_eq(b, "_ss", 0)
    b.drop("_ss")
    if shared:
        b.pick("nd", as_="_a").pick("nr", as_="_b").op(OP_ADD, 2, ["_s"]).op(OP_1ADD, 1, ["cix"])
    if mode == "forced":
        # nr >= 1, so input nd + 1 is a request (the request loop checks its form); otherwise it would be the sponsor
        b.pick("nr", as_="_r")
        ge_verify(b, "_r", 1)
        b.pick("nd", as_="_d").op(OP_1ADD, 1, ["ri"])
        old_request_check(b, "ri", inst.K)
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
                    # every deposit input, whichever leaf spends it: at least MIN_DEP, and a refund delay
                    # 2·T_op <= R < 2^16, block-based with no disable or type flag (review M-4)
                    bx.pick("_amt", as_="_a").push(MIN_DEP, "_m").op(OP_GREATERTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
                    substr(bx, "item", 96, 4, "_R")
                    bx.pick("_R", as_="_R2")
                    ge_verify(bx, "_R2", 2 * inst.T_op)
                    bx.top("_R").push(1 << 16, "_m").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)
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
    # values: output 0 is the new head, outputs 1..n_out-2 the payouts, the last output the sponsor change; the
    # payouts carry wd_total, and the head and the payouts together carry exactly old value + deposits + requests
    optx(b, S_CUR_AMT, "oldv")
    optx(b, S_OUT_AMT, "newv", operands=(0,))
    optx(b, S_NOUT, "nout")
    optx(b, S_OUT_TOTAL, "_paid")
    b.pick("nout", as_="_ci").op(OP_1SUB, 1, ["_ci"]).push(S_OUT_AMT, "_sel").op(OP_TX, 2, ["_chg"])
    b.pick("nout", as_="_ci").op(OP_1SUB, 1, ["_ci"]).push(S_OUT_SPK, "_sel").op(OP_TX, 2, ["_cspk"])
    b.op(OP_SIZE, 1, ["_cspk", "_csz"]).push(MAX_CHANGE_SPK + 1, "_m").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)
    b.drop("_cspk")
    b.top("_paid", "_chg").op(OP_SUB, 2, ["_paid"])
    b.pick("oldv", as_="_o").top("dsum").op(OP_ADD, 2, ["_in"]).top("rsum").op(OP_ADD, 2, ["_in"])
    b.pick("_paid", as_="_p")
    numeq(b, "_in", "_p")
    b.top("_paid").pick("newv", as_="_n").op(OP_SUB, 2, ["wd_total"])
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
    # withdrawal payouts, pinned by wd_hash
    b.pick("nout", as_="_n").push(2, "_2").op(OP_GREATERTHAN, 2, ["haswd"])

    def wd(bb):
        size_eq(bb, "wd_hash", 32)
        # at most PMAX payouts: n_out < 0xfd, so S parses as a later grandparent (§4.3, D-35)
        bb.pick("nout", as_="_n2").push(PMAX + 2, "_m").op(OP_LESSTHANOREQUAL, 2, ["_ok"]).op(OP_VERIFY, 1)
        bb.pick("nout", as_="_k").push(2, "_2").op(OP_SUB, 2, ["_k"])
        bb.push(1, "_st").top("_k").push(S_OUTS_RANGE, "_sel").op(OP_TX, 3, ["_outs"]).op(OP_SHA256, 1, ["_h"])
        bb.pick("wd_hash", as_="_wh")
        eqv(bb, "_h", "_wh")

    def nowd(bb):
        bb.pick("nout", as_="_n").push(2, "_2").op(OP_NUMEQUALVERIFY, 2)
        bb.pick("wd_hash", as_="_k").push(bytes(32), "_z")
        eqv(bb, "_k", "_z")
    b.if_("haswd", wd, nowd)
    b.drop("nout")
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
    b.call(u64m, ["wd_total"], ["w8"])
    b.top("T", "w8").op(OP_CAT, 2, ["T"]).top("da_hash").op(OP_CAT, 2, ["T"])
    size_eq(b, "benef", 32)
    b.top("benef").op(OP_CAT, 2, ["T"]).op(OP_SHA256, 1, ["th"])
    b.pick("bid", as_="_b").top("th").op(OP_CAT, 2, ["c"]).op(OP_SHA256, 1, ["pi"])
    # authorisation
    if mode == "op":
        b.push(inst.operator_pk, "opk")
        b.pick("pi", as_="_pi")
        b.top("opsig", "_pi", "opk").op(OP_CHECKSIGFROMSTACK, 3, ["_ok"]).op(OP_VERIFY, 1)
    elif mode == "any":
        # T_op blocks since the head was created (relative, review H-2)
        b.push(inst.T_op, "top")
        b.op(OP_CHECKSEQUENCEVERIFY, 1, ["top"]).drop("top")
    if shared:
        # the certificate for H(PROGRAM_ID ‖ pi), paid by V (SPEC §5.1)
        b.push(PROGRAM_ID, "_pid").top("pi").op(OP_CAT, 2, ["_c"]).op(OP_SHA256, 1, ["_h"])
        b.push(N_CERT, "_N").top("_h")
        substr(b, "config", C_CERTROOT[0], 32, "_R")
        b.call(M_FORM(cx), ["_N", "_h", "_R"], ["_cspk"])
        optx(b, S_IN_SPK, "_ispk", operands=("cix",))
        eqv(b, "_cspk", "_ispk")
        cert_auth(b, cx, "cix")
        b.finish()
        return b.script()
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


# ---------------------------------------------------------------------------
# Shared verifier transaction V (SPEC §5.1). One aggregation proof certifies the claims h_j = H(program_id_j ‖ pi_j)
# of several settlements, of any bridges and side systems; V pays each a certificate that its settlement spends.
VERIFY_MS = (1, 2, 4, 8, 16, 32)


def build_verify(m, vscript=None):
    """V's leaf for m claims. Witness: osig, psig, (h_j, croot_j) for j < m, ppk. The journal is h_1 ‖ … ‖ h_m;
    output j is the certificate form(N_cert, h_j, croot_j) of CERT_VALUE, output m the change. croot_j, the
    certificate root of claim j's bridge, comes from the witness, so one V serves every bridge.
    vscript: the aggregation program's verifier (the verifier slot of INTERFACE.md, with jd the journal's SHA-256);
    its proof items replace osig at the bottom. None: the stand-in, CSFS(osig, jd, ORACLE_PK)."""
    cx = Ctx()
    if vscript is not None:
        bodies, vmain = split_decls(vscript)
        for k, body in enumerate(bodies):
            mm = Macro(f"v{k}", body, 0, 0)
            mm.index = k
            cx.macros.append(mm)
    claims = [x for j in range(m) for x in (f"h{j}", f"r{j}")]
    b = ScriptBuilder((["osig"] if vscript is None else []) + ["psig", *claims, "ppk"], cx.macros)
    size_eq(b, "ppk", 32)
    own_key_check_raw(b, cx, N_VER, "ppk")
    check_count(b, S_NIN, 1)
    check_count(b, S_NOUT, m + 1)
    b.push(b"", "J")
    for j in range(m):
        size_eq(b, f"h{j}", 32)
        size_eq(b, f"r{j}", 32)
        b.pick(f"h{j}", as_="_h").top("J", "_h").op(OP_CAT, 2, ["J"])
        b.push(N_CERT, "_N").top(f"h{j}").top(f"r{j}")
        b.call(M_FORM(cx), ["_N", f"h{j}", f"r{j}"], ["_spk"])
        optx(b, S_OUT_SPK, "_o", operands=(j,))
        eqv(b, "_spk", "_o")
        optx(b, S_OUT_AMT, "_a", operands=(j,))
        b.push(CERT_VALUE, "_cv")
        numeq(b, "_a", "_cv")
    b.top("J").op(OP_SHA256, 1, ["jd"])
    if vscript is None:
        b.top("osig", "jd").push(ORACLE_PK, "_opk").op(OP_CHECKSIGFROMSTACK, 3, ["_ok"]).op(OP_VERIFY, 1)
        b.top("psig", "ppk").op(OP_CHECKSIG, 2, ["ok"])
        return b.script()
    b.top("psig", "ppk").op(OP_CHECKSIG, 2, ["_ok"]).op(OP_VERIFY, 1)
    b.top("jd")
    b.opc(OP_TOALTSTACK)
    b.s.pop()
    b.finish(keep_true=False)
    b.opc(OP_FROMALTSTACK)
    b.raw(vmain)                              # leaves exactly 01
    return b.script()


def verify_leaves(vscript=None):
    leaves = [(f"verify{m}", build_verify(m, vscript)) for m in VERIFY_MS]
    return [leaves[:2], [leaves[2:4], leaves[4:]]]


def use_shared_verifier(vscript=None):
    """V's leaves around the aggregation program's verifier (None: the stand-in). The shared settle leaves embed
    VERIFY_ROOT (cert_auth), so every Instance built afterwards uses it."""
    global VERIFY_LEAVES, VERIFY_ROOT
    VERIFY_LEAVES = verify_leaves(vscript)
    VERIFY_ROOT = c2tree(N_VER, VERIFY_LEAVES).merkle_root


use_shared_verifier()


def build_cert_with_head(head_root):
    """Witness: hstate, h. A certificate is spent only beside a head of this bridge at input 0, and neither there nor
    as the last input (the sponsor). Each head leaf checks every input it spends beside, and only the shared settle
    leaves take a certificate, for their own claim: a certificate is spent by its settlement or not at all."""
    cx = Ctx()
    b = ScriptBuilder(["hstate", "h"], cx.macros)
    size_eq(b, "h", 32)
    size_eq(b, "hstate", STATE_LEN)
    own_key_check_raw(b, cx, N_CERT, "h")
    b.drop("h")
    head_input0_check(b, cx, "hstate", head_root)
    check_index(b, 1, hi_from_end=2)
    b.finish()
    return b.script()



def head_state(bid, root, seq):
    return bid + root + u32(seq)


# ---------------------------------------------------------------------------
# Deposits and requests (embed HEAD_ROOT)
def build_with_head(N, item_len, head_root):
    cx = Ctx()
    b = ScriptBuilder(["hstate", "item"], cx.macros)
    size_eq(b, "item", item_len)
    size_eq(b, "hstate", STATE_LEN)
    own_key_check(b, cx, N, "item")
    substr(b, "item", 0, 32, "_ib")
    substr(b, "hstate", 0, 32, "_hb")
    eqv(b, "_ib", "_hb")
    head_input0_check(b, cx, "hstate", head_root)
    check_index(b, 1, hi_from_end=2)    # input 0 is the head, the last input the sponsor
    b.finish()
    return b.script()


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

def build_req_refund(K):
    """Witness: sig, req. After 2K blocks the requester (refund_pk = req[32:64]) takes the bond back, so a bond is
    never locked (review M-1). By then the request was settled, or anyone could have settled it."""
    cx = Ctx()
    b = ScriptBuilder(["sig", "req"], cx.macros)
    size_eq(b, "req", REQ_LEN)
    own_key_check(b, cx, N_REQ, "req")
    b.push(2 * K, "_d").op(OP_CHECKSEQUENCEVERIFY, 1, ["_d"]).drop("_d")
    substr(b, "req", 32, 32, "_pk")
    b.drop("req")
    b.top("sig", "_pk").op(OP_CHECKSIG, 2, ["ok"])
    return b.script()


# ---------------------------------------------------------------------------
# Side system and bridge instance
VSCRIPT = None


def use_side_system(req_len, vscript=None, program_id=bytes(32)):
    """Set the side system: its request length, the verifier of its program (None: the stand-in) and the program's
    identity as the shared verifier names it (program_id; RISC Zero: the image ID). Every Instance built afterwards
    embeds all three."""
    global REQ_LEN, VSCRIPT, PROGRAM_ID
    assert REQ_PREFIX <= req_len and len(program_id) == 32
    REQ_LEN, VSCRIPT, PROGRAM_ID = req_len, vscript, program_id


class Instance:
    """One bridge: its leaves, built from the genesis outpoint (txid LE ‖ vout u32), the operator key and the timers
    (SPEC §3). The deposit, request and certificate leaves embed head_root, so the config, DEP_ROOT ‖ REQ_ROOT ‖
    CERT_ROOT, and with it bridge_id = H(config) commit to every leaf."""

    def __init__(self, gen, operator_pk, T_op, K):
        # relative timers are CSV operands: block-based, below 2^16 (the request refund waits 2K, a deposit's R at
        # least 2·T_op)
        if not (len(gen) == 36 and len(operator_pk) == 32 and 0 < T_op and 2 * T_op < 1 << 16 and 0 < K
                and 2 * K < 1 << 16):
            raise ValueError("bridge instance parameters out of range")
        self.gen, self.operator_pk, self.T_op, self.K = gen, operator_pk, T_op, K
        self.settle_op, self.settle_any, self.settle_forced = (build_settle(m, self, VSCRIPT) for m in MODES)
        self.settle_op_shared, self.settle_any_shared, self.settle_forced_shared = (
            build_settle(m, self, shared=True) for m in MODES)
        self.head_leaves = [[("settle_op", self.settle_op), ("settle_op_shared", self.settle_op_shared)],
                            [[("settle_any", self.settle_any), ("settle_any_shared", self.settle_any_shared)],
                             [("settle_forced", self.settle_forced),
                              ("settle_forced_shared", self.settle_forced_shared)]]]
        self.head_root = c2tree(N_HEAD, self.head_leaves).merkle_root
        self.cert_with_head = build_cert_with_head(self.head_root)
        self.cert_leaves = [("with_head", self.cert_with_head)]
        self.cert_root = c2tree(N_CERT, self.cert_leaves).merkle_root
        self.dep_collect = build_with_head(N_DEP, DEP_LEN, self.head_root)
        self.dep_leaves = [("collect", self.dep_collect), ("refund", DEP_REFUND)]
        self.dep_root = c2tree(N_DEP, self.dep_leaves).merkle_root
        self.req_with_head, self.req_refund = build_with_head(N_REQ, REQ_LEN, self.head_root), build_req_refund(K)
        self.req_leaves = [("with_head", self.req_with_head), ("refund", self.req_refund)]
        self.req_root = c2tree(N_REQ, self.req_leaves).merkle_root
        self.config = self.dep_root + self.req_root + self.cert_root
        self.bid = sha(self.config)

    def head_info(self, state):
        return c2tree(datatweak(N_HEAD, sha(state)), self.head_leaves)

    def dep_spk(self, dep):
        return form_spk(N_DEP, sha(dep), self.dep_root)

    def dep_info(self, dep):
        return c2tree(datatweak(N_DEP, sha(dep)), self.dep_leaves)

    def req_spk(self, req):
        return form_spk(N_REQ, sha(req), self.req_root)

    def req_info(self, req):
        return c2tree(datatweak(N_REQ, sha(req)), self.req_leaves)

    def cert_spk(self, h):
        return cert_spk(h, self.cert_root)

    def cert_info(self, h):
        return c2tree(datatweak(N_CERT, h), self.cert_leaves)

    def leaf_sizes(self):
        return {"settle_op": len(self.settle_op), "settle_any": len(self.settle_any),
                "settle_forced": len(self.settle_forced), "dep_collect": len(self.dep_collect),
                "dep_refund": len(DEP_REFUND), "req_with_head": len(self.req_with_head),
                "req_refund": len(self.req_refund), "settle_op_shared": len(self.settle_op_shared),
                "settle_any_shared": len(self.settle_any_shared),
                "settle_forced_shared": len(self.settle_forced_shared), "cert_with_head": len(self.cert_with_head),
                **{f"verify{m}": len(build_verify(m)) for m in VERIFY_MS}}


def claim(pi):
    """A settlement's claim for the shared verifier (SPEC §5.1)."""
    return sha(PROGRAM_ID + pi)


def cert_spk(h, croot):
    """A certificate for claim h under the certificate root croot of its bridge (V pays any bridge's)."""
    return form_spk(N_CERT, h, croot)


def vspk(ppk):
    return form_spk(N_VER, ppk, VERIFY_ROOT)


def v_info(ppk):
    return c2tree(datatweak(N_VER, ppk), VERIFY_LEAVES)


if __name__ == "__main__":
    import json
    import sys
    use_side_system(int(sys.argv[1]) if len(sys.argv) > 1 else REQ_PREFIX)
    print(json.dumps(Instance(bytes(36), key("operator")[1], 144, 144).leaf_sizes(), indent=1))
