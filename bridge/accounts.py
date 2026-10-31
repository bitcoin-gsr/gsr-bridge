"""Account-rollup module: the side system of gsr-bridge/v1. Everything the framework treats as opaque lives here:
the account sum-tree (SPEC §7.1), the frozen-output leaves `exit` and `split` (§7.3), the program interface and the
on-chain data format (§8). The program itself is Rust (`bridge/zkproof/core`, the code the guest proves);
`run_program` runs it natively.

The framework (covlib.py, covenants.py, peg.py, transactions.py) knows the module only through F_ROOT and the
module byte of the config (here the tree depth D). See docs/notes/client-side.md.
"""
import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from covlib import *  # noqa: F401,F403
from peg import DUST, BatchRejected, Transition, parse_payouts

TREE_DMAX = 32           # maximum account-tree depth handled by the exit loop
FSTATE_LEN = 65
ZK = Path(__file__).resolve().parent / "zkproof"
NATIVE = ZK / "target/release/examples/ledger"


# ---------------------------------------------------------------------------
# Account tree hashes (SPEC §7.1)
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


def build_f_exit():
    """Witness (bottom..top): sig, dest, fee, sibs, pk, bal, nonce, idx, fstate. The owner signs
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

    b = ScriptBuilder(["sig", "dest", "fee", "sibs", "pk", "bal", "nonce", "idx", "fstate"], cx.macros)
    size_eq(b, "fstate", FSTATE_LEN)
    size_eq(b, "pk", 32)
    canon(b, "fee")
    b.pick("dest", as_="_d").op(OP_SIZE, 1, ["_d", "_sz"]).drop("_d").push(43, "_mx").op(OP_LESSTHAN, 2, ["_ok"])
    b.op(OP_VERIFY, 1)
    # CSFS(sig, H(tag || bid || fee u64 || bal u64 || nonce u32 || dest), pk)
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
    check_count(b, S_NIN, 1)                      # no sponsor: the fee comes out of bal
    optx(b, S_VER, "_ver")
    b.push(2, "_2").top("_ver", "_2").op(OP_NUMEQUALVERIFY, 2)   # unsigned field fixed (review 2b I-2)
    b.top("dest").op(OP_DUP, 1, ["userspk", "_d2"]).drop("_d2")
    b.pick("bal", as_="_b").pick("fee", as_="_f").op(OP_SUB, 2, ["pay"])   # fails if fee > bal
    b.pick("rem", as_="rem'").op(OP_0NOTEQUAL, 1, ["hasrem"])

    def with_rem(bb):
        check_count(bb, S_NOUT, 2)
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
        check_count(bb, S_NOUT, 1)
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
F_SPLIT = build_f_split()
F_LEAVES = [("exit", F_EXIT), ("split", F_SPLIT)]
F_TREE = c2tree(N_FROZEN, F_LEAVES)
F_ROOT = F_TREE.merkle_root


def set_framework_leaves(extra):
    """The framework's frozen-pool leaves (covenants.use_verifier: `rescue`) beside this module's exit and split."""
    global F_LEAVES, F_TREE, F_ROOT
    F_LEAVES = [("exit", F_EXIT), [("split", F_SPLIT), list(extra)]]
    F_TREE = c2tree(N_FROZEN, F_LEAVES)
    F_ROOT = F_TREE.merkle_root


def f_spk(bid, node, depth):
    return form_spk(N_FROZEN, sha(fstate(bid, node, depth)), F_ROOT)


def f_info(bid, node, depth):
    return c2tree(datatweak(N_FROZEN, sha(fstate(bid, node, depth))), F_LEAVES)


# ---------------------------------------------------------------------------
# The program's tree, in Python
class AccountTree:
    """Sparse Merkle sum tree of depth D (SPEC §7.1)."""

    def __init__(self, D):
        self.D = D
        self.E = [(EMPTY_LEAF, 0)]
        for _ in range(D):
            h, s = self.E[-1]
            self.E.append((node_hash(h, h, 0, 0), 0))
        self.nodes = [dict() for _ in range(D + 1)]
        self.leaves = {}          # idx -> (pk, bal, nonce)
        self.by_pk = {}

    def get(self, lvl, i):
        return self.nodes[lvl].get(i, self.E[lvl])

    def set(self, idx, pk, bal, nonce):
        self.leaves[idx] = (pk, bal, nonce)
        self.by_pk.setdefault(pk, idx)
        h, s = leaf_hash(pk, bal, nonce), bal
        self.nodes[0][idx] = (h, s)
        i = idx
        for lvl in range(self.D):
            sib = self.get(lvl, i ^ 1)
            L, R = ((h, s), sib) if i % 2 == 0 else (sib, (h, s))
            h, s = node_hash(L[0], R[0], L[1], R[1]), L[1] + R[1]
            i //= 2
            self.nodes[lvl + 1][i] = (h, s)

    def root(self):
        return self.get(self.D, 0)

    def path(self, idx):
        out, i = [], idx
        for lvl in range(self.D):
            out.append(self.get(lvl, i ^ 1))
            i //= 2
        return out

    def subtree(self, lvl, i):
        return self.get(lvl, i)

    def free_index(self):
        i = 0
        while i in self.leaves:
            i += 1
        assert i < 2 ** self.D
        return i

    def total(self):
        return sum(v[1] for v in self.leaves.values())

    def copy(self):
        t = AccountTree.__new__(AccountTree)
        t.D, t.E = self.D, self.E
        t.nodes = [dict(n) for n in self.nodes]
        t.leaves = dict(self.leaves)
        t.by_pk = dict(self.by_pk)
        return t


def sibs_blob(path):
    return b"".join(h + u64(s) for h, s in path)


# ---------------------------------------------------------------------------
# L2 messages
def transfer_msg(bid, frm, to_pk, amount, nonce):
    return sha(b"gsr-bridge/v1/transfer" + bid + u32(frm) + to_pk + u64(amount) + u32(nonce))


def withdraw_msg(bid, frm, amount, dest, nonce):
    return sha(b"gsr-bridge/v1/withdraw" + bid + u32(frm) + u64(amount) + bytes([len(dest)]) + dest + u32(nonce))


# ---------------------------------------------------------------------------
# Program
@dataclass
class Batch:
    deposits: list = field(default_factory=list)   # (outpoint36, amount, dep)
    requests: list = field(default_factory=list)   # (outpoint36, amount, req)
    transfers: list = field(default_factory=list)  # (frm, to_pk, amount, nonce, sig)
    withdrawals: list = field(default_factory=list)  # (frm, amount, dest, nonce, sig)
    beneficiary: bytes = bytes(32)


def credit(tree, pk, amount):
    """The program's credit rule, for building genesis trees and previewing batches before signing."""
    if pk in tree.by_pk and tree.by_pk[pk] in tree.leaves:
        i = tree.by_pk[pk]
        p, b, n = tree.leaves[i]
        tree.set(i, p, b + amount, n)
    else:
        tree.set(tree.free_index(), pk, amount, 0)


def sweep(bal, amount):
    """A debit that would leave 0 < rest < DUST takes the whole balance instead (dust floor, review 2b M-1).
    Not a rejection: anyone can credit a requester a few sats, and that must not turn a forced
    full-balance request into "rejected" (round-2b fix review)."""
    return bal if 0 < bal - amount < DUST else amount


def lp(b):
    return u32(len(b)) + b


def plan(tree, batch):
    """The operator's side of the witness (Q12): the index credited for every deposit, every transfer and the bonds
    (the account of that key, else the lowest free slot, as `credit` does), and the indices the batch touches."""
    by_pk, taken = {}, set(tree.leaves)

    def target(pk):
        if pk in tree.by_pk and tree.by_pk[pk] in tree.leaves:
            return tree.by_pk[pk]
        if pk not in by_pk:
            by_pk[pk] = next(i for i in range(2 ** tree.D + 1) if i not in taken)
            taken.add(by_pk[pk])
        return by_pk[pk]
    dep_to = [target(d[32:64]) for _, _, d in batch.deposits]
    tr_to = [target(to) for _, to, _, _, _ in batch.transfers]
    benef_to = target(batch.beneficiary) if sum(b for _, b, _ in batch.requests) else 0
    touched = set(dep_to + tr_to) | {x[0] for x in batch.transfers + batch.withdrawals}
    touched |= {int.from_bytes(r[REQ_LEN - 4:], "little") for _, _, r in batch.requests if len(r) == REQ_LEN}
    if sum(b for _, b, _ in batch.requests):
        touched.add(benef_to)
    return dep_to, tr_to, benef_to, sorted(i for i in touched if i < 2 ** tree.D)


def witness(tree, touched):
    """The siblings off the touched paths that are not empty, ascending (lvl, pos); the root if nothing is touched."""
    if not touched:
        return [(tree.D, 0, tree.root())] if tree.root() != tree.E[tree.D] else []
    on = [{i >> lvl for i in touched} for lvl in range(tree.D + 1)]
    return [(lvl, p ^ 1, tree.get(lvl, p ^ 1)) for lvl in range(tree.D) for p in sorted(on[lvl])
            if p ^ 1 not in on[lvl] and tree.get(lvl, p ^ 1) != tree.E[lvl]]


def encode(bid, tree, old_value, seq, batch):
    """Program input (`bridge_core::parse`) -> bytes: the batch and the witness of the part of the tree it touches."""
    dep_to, tr_to, benef_to, touched = plan(tree, batch)
    sibs = sorted(witness(tree, touched), key=lambda x: (x[0], x[1]))
    empty = (bytes(32), 0, 0)
    out = bid + bytes([tree.D]) + u64(old_value) + u32(seq)
    out += u32(len(touched)) + b"".join(u32(i) + pk + u64(bal) + u32(n) for i in touched
                                        for pk, bal, n in [tree.leaves.get(i, empty)])
    out += u32(len(sibs)) + b"".join(bytes([lvl]) + u32(p) + h + u64(s) for lvl, p, (h, s) in sibs)
    out += u32(len(batch.deposits)) + b"".join(op + u64(a) + lp(d) + u32(t) for (op, a, d), t in zip(batch.deposits, dep_to))
    out += u32(len(batch.transfers)) + b"".join(u32(f) + to + u64(a) + u32(n) + s + u32(t)
                                                for (f, to, a, n, s), t in zip(batch.transfers, tr_to))
    out += u32(len(batch.withdrawals)) + b"".join(u32(f) + u64(a) + lp(d) + u32(n) + s
                                                  for f, a, d, n, s in batch.withdrawals)
    out += u32(len(batch.requests)) + b"".join(op + u64(b) + lp(r) for op, b, r in batch.requests)
    return out + batch.beneficiary + u32(benef_to)


_built = False


def native(raw):
    """Run the program natively (`core/examples/ledger.rs`) on an encoded input; returns its JSON result."""
    global _built
    if not _built:           # once per process; a no-op when the binary is current
        subprocess.run(["cargo", "build", "--release", "-q", "-p", "bridge-core", "--example", "ledger"], cwd=ZK, check=True)
        _built = True
    return json.loads(subprocess.run([str(NATIVE), "-"], input=raw, capture_output=True, check=True).stdout)


def run_program(bid, tree, old_value, seq, batch):
    """Execute a batch with the program; return (new_tree, Transition). Raises BatchRejected for an invalid batch."""
    out = native(encode(bid, tree, old_value, seq, batch))
    if not out["ok"]:
        raise BatchRejected(out["error"])
    T, da = bytes.fromhex(out["t_rest"]), bytes.fromhex(out["da"])
    t = tree.copy()
    apply_leaves(t, da)
    payouts = bytes.fromhex(out["payouts"])
    num = lambda a, b: int.from_bytes(T[a:b], "little")  # noqa: E731
    tr = Transition(T[0:32], T[32:64], num(64, 72), num(72, 80), num(80, 84), T[84:116], T[116:148], T[148:180],
                    num(180, 188), da, T[220:252], parse_payouts(payouts), b"".join(d for _, _, d in batch.deposits),
                    b"".join(q for _, _, q in batch.requests), ["honoured" if h else "rejected" for h in out["honoured"]])
    assert tr.T_rest() == T and tr.th().hex() == out["th"] and t.root()[0] == tr.new_root and tree.root()[0] == tr.old_root
    assert tr.wd_hash == (sha(payouts) if payouts else bytes(32))
    return t, tr


# ---------------------------------------------------------------------------
# On-chain data (SPEC §8)
def varint(n):
    """Unsigned LEB128, as the program writes it."""
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    return bytes(out + bytes([n]))


def read_varint(b, o):
    n = s = 0
    while b[o] & 0x80:
        n, s, o = n | (b[o] & 0x7F) << s, s + 7, o + 1
    return n | b[o] << s, o + 1


def leaves_blob(tree, idxs=None):
    """The DA blob (SPEC §8) that creates leaves idxs (default all) of tree in an empty tree: the genesis data."""
    idxs = sorted(tree.leaves) if idxs is None else idxs
    out, prev = varint(len(idxs)), 0
    for i in idxs:
        pk, bal, nonce = tree.leaves[i]
        out += varint(i - prev) + varint(nonce << 1 | 1) + pk + varint(bal)
        prev = i
    return out


def genesis_blob(tree):
    """The genesis DA: every initial leaf (none below dust)."""
    assert all(v[1] == 0 or v[1] >= DUST for v in tree.leaves.values()), "dust leaf in genesis"
    return leaves_blob(tree)


def apply_leaves(t, da):
    """Apply a DA blob to t: per changed leaf, ascending, varint(index delta) ‖ varint(nonce delta << 1 | new) ‖
    key if new ‖ varint(balance). A leaf that is not new keeps its key."""
    n, o = read_varint(da, 0)
    idx = 0
    for _ in range(n):
        d, o = read_varint(da, o)
        f, o = read_varint(da, o)
        idx += d
        if f & 1:
            pk, nonce, o = da[o:o + 32], 0, o + 32
        else:
            pk, _, nonce = t.leaves[idx]
        bal, o = read_varint(da, o)
        t.set(idx, pk, bal, nonce + (f >> 1))
    assert o == len(da), "DA blob"


def replay_da(D, das):
    """Rebuild the account tree from DA blobs alone (users' recovery path, SPEC §8)."""
    t = AccountTree(D)
    for da in das:
        apply_leaves(t, da)
    return t
