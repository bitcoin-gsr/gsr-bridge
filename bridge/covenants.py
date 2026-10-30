"""gsr-bridge/v1 framework covenants (reference for SPEC.md): config and head, lineage, deposits, forced requests,
the settlement leaves (verifier bound to pi) and the freezes. They know the side system only through MODULE: its
frozen-output root F_ROOT and the module byte of the config (C_D). The account rollup (accounts.py) is the module
of this code version.

Script helpers are in covlib.py; every leaf is Tapleaf 0xc2 on gsr-net (OP_TX = 0xbf).
"""
from covlib import *  # noqa: F401,F403
import accounts as MODULE
from accounts import (EMPTY_LEAF, EXIT_TAG, F_EXIT, F_LEAVES, F_ROOT, F_SPLIT, F_TREE, FSTATE_LEN,  # noqa: F401
                      TREE_DMAX, f_info, f_spk, fstate, leaf_hash, node_hash)   # re-exported for callers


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


def freeze_output_checks(b, cx, n_out=2):
    """out0 = F(bid, root, D) with value == head value; n_out as given."""
    check_count(b, S_NOUT, n_out)
    substr(b, "state", 32, 32, "root")
    substr(b, "config", C_D[0], 1, "D")
    b.pick("bid", as_="_b").top("root").op(OP_CAT, 2, ["_x"]).top("D").op(OP_CAT, 2, ["_fs"])
    b.op(OP_SHA256, 1, ["_h"]).push(N_FROZEN, "_N").top("_h").push(MODULE.F_ROOT, "_R")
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
    # the bond goes back to the request's own destination: req[77 : 77 + dest_len], dest_len <= 34
    substr(b, "req", 76, 1, "_dl")
    b.pick("_dl", as_="_dl'").push(35, "_mx").op(OP_LESSTHAN, 2, ["_ok"]).op(OP_VERIFY, 1)
    b.pick("req", as_="_r").push(77, "_o").top("_dl").op(OP_SUBSTR, 3, ["rspk_out"])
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
    # out1 returns the whole request UTXO to the request's destination (round-2 review H-1: otherwise the bond
    # flows into the freezer's change, and anyone may freeze)
    optx(b, S_OUT_SPK, "_o1", operands=(1,))
    eqv(b, "rspk_out", "_o1")
    optx(b, S_OUT_AMT, "_a1", operands=(1,))
    optx(b, S_IN_AMT, "_bond", operands=(1,))
    numeq(b, "_a1", "_bond")
    freeze_output_checks(b, cx, n_out=3)
    b.finish()
    return b.script()


SETTLE_ITEMS = ["da", "req_blob", "dep_blob", "benef", "wd_total", "wd_hash", "new_root", *LINEAGE_ITEMS, "config", "state"]


def build_settle(mode, vscript=None):
    """mode 'op': operator CSFS over pi; 'any': after T_op blocks without settlement.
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
    else:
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


FREEZE_TIMEOUT = build_freeze_timeout()
FREEZE_REQUEST = build_freeze_request()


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


REQ_REFUND = build_req_refund()


def use_verifier(vscript=None):
    """Build the head leaves around a verifier (None: the stand-in), and the deposit and request leaves, which embed
    HEAD_ROOT. The verifier is a constant of the code version (SPEC §3), like every leaf."""
    global SETTLE_OP, SETTLE_ANY, HEAD_LEAVES, HEAD_ROOT, DEP_COLLECT, DEP_LEAVES, DEP_ROOT
    global REQ_WITH_HEAD, REQ_LEAVES, REQ_ROOT
    SETTLE_OP, SETTLE_ANY = build_settle("op", vscript), build_settle("any", vscript)
    HEAD_LEAVES = [[("settle_op", SETTLE_OP), ("settle_any", SETTLE_ANY)],
                   [("freeze_timeout", FREEZE_TIMEOUT), ("freeze_request", FREEZE_REQUEST)]]
    HEAD_ROOT = c2tree(N_HEAD, HEAD_LEAVES).merkle_root
    DEP_COLLECT = build_with_head(N_DEP, DEP_LEN, 1, dep_min)
    DEP_LEAVES = [("collect", DEP_COLLECT), ("refund", DEP_REFUND)]
    DEP_ROOT = c2tree(N_DEP, DEP_LEAVES).merkle_root
    REQ_WITH_HEAD = build_with_head(N_REQ, REQ_LEN, 1)
    REQ_LEAVES = [("with_head", REQ_WITH_HEAD), ("refund", REQ_REFUND)]
    REQ_ROOT = c2tree(N_REQ, REQ_LEAVES).merkle_root
    return HEAD_ROOT


use_verifier()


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
def make_config(gen_txid_hex, gen_vout, operator_pk, T_op, T_freeze, K, D):
    # relative timers are CSV operands: block-based, below 2^16 (the request refund waits 2K)
    assert 0 < T_op < T_freeze < 1 << 16 and 0 < K and 2 * K < 1 << 16 and D <= MODULE.TREE_DMAX
    return (bytes.fromhex(gen_txid_hex)[::-1] + u32(gen_vout) + operator_pk + u32(T_op) + u32(T_freeze) + u32(K)
            + bytes([D]) + DEP_ROOT + REQ_ROOT)


def leaf_sizes():
    return {"settle_op": len(SETTLE_OP), "settle_any": len(SETTLE_ANY), "freeze_timeout": len(FREEZE_TIMEOUT),
            "freeze_request": len(FREEZE_REQUEST), "dep_collect": len(DEP_COLLECT), "dep_refund": len(DEP_REFUND),
            "req_with_head": len(REQ_WITH_HEAD), "req_refund": len(REQ_REFUND), "f_exit": len(F_EXIT),
            "f_split": len(F_SPLIT)}


if __name__ == "__main__":
    import json
    print(json.dumps(leaf_sizes(), indent=1))
