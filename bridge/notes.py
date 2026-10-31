"""Notes module (branch `privacy`, docs/notes/notes-module.md): a shielded pool of notes as a side system of the
generic peg. The chain sees nullifiers and note commitments; the operator, who proves each batch, sees the openings
(v1: private to the chain, not to the operator). The program is Rust (`bridge/zkproof/core/src/notes.rs`); this file
holds the module's framework interface (fstate, the frozen-pool leaves, request records), the full trees the
operator keeps, the witness of a batch (the part of both trees it touches, as Q12 does for accounts) and the native
runner. `covenants.use_module(notes)` switches the framework to this module.

A note is (value, pk, nkc, rho) under the bridge's bid: pk is the spend key, nkc = H(nk) commits to the nullifier key
nk, rho is the sender's randomness. Its nullifier H(nk, cm, pos) only the holder of nk can compute.
"""
import bisect
import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from covlib import *  # noqa: F401,F403
from peg import DUST, BatchRejected, Transition, parse_payouts
from test_framework.key import verify_schnorr

DEPTH = 32               # both trees; the module byte of the config
TREE_DMAX = DEPTH
FSTATE_LEN = 65          # bid ‖ state root ‖ depth, as the account module's (rescue reads bid and the root)
REQ_LEN = 239            # bid ‖ pk ‖ value u64 ‖ pos u32 ‖ dest_len ‖ dest(34) ‖ sig ‖ rho ‖ nk
NF_LEN = 16              # nullifier bytes: blocking a note takes a 2^128 second preimage (commitments stay 32)
ANCHOR = 330             # the genesis value: notes commit to bid, so none exist at genesis; the head holds dust
ZK = Path(__file__).resolve().parent / "zkproof"
NATIVE = ZK / "target/release/examples/notes_ledger"
ZERO = bytes(32)
T = b"gsr-bridge/v1/notes/"
_TAGS = {}


def tagged(tag, *parts):
    t = _TAGS.get(tag) or _TAGS.setdefault(tag, sha(T + tag))
    return sha(t + t + b"".join(parts))


def nk_commit(nk):
    return tagged(b"nk", nk)


def commitment(bid, value, pk, nkc, rho):
    return tagged(b"note", bid, u64(value), pk, nkc, rho)


def nullifier(nk, cm, pos):
    """16 bytes, zero-padded to 32 in the tree (NF_LEN)."""
    return tagged(b"nullifier", nk, cm, u32(pos))[:NF_LEN] + bytes(32 - NF_LEN)


def state_root(cm_root, cm_count, nf_root, nf_count):
    return tagged(b"state", cm_root, u32(cm_count), nf_root, u32(nf_count))


def spend_msg(bid, nfs, cms, wd, dest):
    return tagged(b"spend", bid, *(n[:NF_LEN] for n in nfs), *cms, u64(wd), bytes([len(dest)]), dest)


def node(left, right):
    return tagged(b"node", left, right)


def nf_hash(leaf):
    """leaf: (value, next, next_idx), or None for an empty slot."""
    return ZERO if leaf is None else tagged(b"nullifier-leaf", leaf[0], leaf[1], u32(leaf[2]))


def standard_dest(spk):
    return (len(spk) == 22 and spk[:2] == b"\x00\x14") or (len(spk) == 34 and spk[:2] in (b"\x00\x20", b"\x51\x20"))


EMPTY = [ZERO]
for _ in range(DEPTH):
    EMPTY.append(node(EMPTY[-1], EMPTY[-1]))


# ---------------------------------------------------------------------------
# Frozen pool (F): only the framework's `rescue` (a Script note exit is not built, see the note)
def fstate(bid, root, depth=DEPTH):
    return bid + root + bytes([depth])


def set_framework_leaves(extra):
    global F_LEAVES, F_TREE, F_ROOT
    F_LEAVES = list(extra)
    F_TREE = c2tree(N_FROZEN, F_LEAVES)
    F_ROOT = F_TREE.merkle_root


def f_spk(bid, root, depth=DEPTH):
    return form_spk(N_FROZEN, sha(fstate(bid, root, depth)), F_ROOT)


def f_info(bid, root, depth=DEPTH):
    return c2tree(datatweak(N_FROZEN, sha(fstate(bid, root, depth))), F_LEAVES)


# ---------------------------------------------------------------------------
# The operator's full state
class Tree:
    """Sparse Merkle tree of depth 32 over 32-byte leaves (empty: 0^32)."""

    def __init__(self):
        self.nodes = [dict() for _ in range(DEPTH + 1)]

    def get(self, lvl, i):
        return self.nodes[lvl].get(i, EMPTY[lvl])

    def set(self, i, h):
        self.nodes[0][i] = h
        for lvl in range(DEPTH):
            s = self.get(lvl, i ^ 1)
            h = node(h, s) if i % 2 == 0 else node(s, h)
            i //= 2
            self.nodes[lvl + 1][i] = h

    def root(self):
        return self.get(DEPTH, 0)

    def witness(self, touched):
        """The siblings off the touched paths that are not empty, ascending (lvl, pos); the root if none is touched."""
        if not touched:
            return [(DEPTH, 0, self.root())] if self.root() != EMPTY[DEPTH] else []
        on = [{i >> lvl for i in touched} for lvl in range(DEPTH + 1)]
        return [(lvl, p ^ 1, self.get(lvl, p ^ 1)) for lvl in range(DEPTH) for p in sorted(on[lvl])
                if p ^ 1 not in on[lvl] and self.get(lvl, p ^ 1) != EMPTY[lvl]]

    def copy(self):
        t = Tree.__new__(Tree)
        t.nodes = [dict(n) for n in self.nodes]
        return t


class NotesState:
    """The commitment tree (append-only) and the indexed nullifier tree (index 0: the sentinel), and the pool value.
    root() returns (state root, value), as AccountTree.root() returns (root, sum), so the framework code serves both."""
    D = DEPTH

    def __init__(self, value=ANCHOR):
        self.cm, self.cm_count = Tree(), 0
        self.nf, self.nf_count = Tree(), 1
        self.nf_open = {0: (ZERO, ZERO, 0)}
        self.nf.set(0, nf_hash(self.nf_open[0]))
        self.sorted, self.nf_idx = [ZERO], {ZERO: 0}
        self.value = value

    def root(self):
        return state_root(self.cm.root(), self.cm_count, self.nf.root(), self.nf_count), self.value

    def total(self):
        return self.value

    def cm_at(self, pos):
        return self.cm.get(0, pos)

    def append(self, c):
        self.cm.set(self.cm_count, c)
        self.cm_count += 1
        return self.cm_count - 1

    def holds(self, v):
        return v in self.nf_idx

    def low(self, v):
        """The leaf whose interval holds v (the largest value below v)."""
        return self.nf_idx[self.sorted[bisect.bisect_left(self.sorted, v) - 1]]

    def insert(self, v):
        low = self.low(v)
        lv, ln, li = self.nf_open[low]
        i = self.nf_count
        self.nf_open[i] = (v, ln, li)
        self.nf_open[low] = (lv, v, i)
        self.nf.set(i, nf_hash(self.nf_open[i]))
        self.nf.set(low, nf_hash(self.nf_open[low]))
        bisect.insort(self.sorted, v)
        self.nf_idx[v] = i
        self.nf_count += 1
        return low

    def copy(self):
        s = NotesState.__new__(NotesState)
        s.cm, s.cm_count, s.nf, s.nf_count = self.cm.copy(), self.cm_count, self.nf.copy(), self.nf_count
        s.nf_open, s.sorted, s.nf_idx, s.value = dict(self.nf_open), list(self.sorted), dict(self.nf_idx), self.value
        return s


def genesis_blob(state):
    """The genesis DA (SPEC §8 format of this module): no nullifiers, no commitments."""
    assert state.cm_count == 0 and state.nf_count == 1
    return varint(0) + varint(0)


# ---------------------------------------------------------------------------
# Users
@dataclass
class Key:
    sk: bytes
    pk: bytes
    nk: bytes

    @property
    def nkc(self):
        return nk_commit(self.nk)

    def address(self):
        return self.pk, self.nkc


def user_key(label):
    sk, pk = key("notes " + label)
    return Key(sk, pk, sha(b"notes nk " + label.encode()))


@dataclass
class Note:
    """An opening the owner holds: the note at pos, with the owner's key."""
    value: int
    owner: Key
    rho: bytes
    pos: int = None

    def cm(self, bid):
        return commitment(bid, self.value, self.owner.pk, self.owner.nkc, self.rho)

    def nf(self, bid):
        return nullifier(self.owner.nk, self.cm(bid), self.pos)

    def out(self):
        """As an output of a join-split or a deposit's opening: (value, pk, nkc, rho)."""
        return self.value, self.owner.pk, self.owner.nkc, self.rho


@dataclass
class JoinSplit:
    ins: list            # (pos, value, pk, rho, nk, sig)
    outs: list           # (value, pk, nkc, rho)
    wd: int = 0
    dest: bytes = b""


def joinsplit(bid, notes_in, outs, wd=0, dest=b"", sign=True):
    """A join-split signed by the owners of notes_in (Note objects with pos set)."""
    nfs = [n.nf(bid) for n in notes_in]
    cms = [commitment(bid, *o) for o in outs]
    msg = spend_msg(bid, nfs, cms, wd, dest)
    sigs = [sign_schnorr(n.owner.sk, msg, aux=bytes(32)) if sign else bytes(64) for n in notes_in]
    return JoinSplit([(n.pos, n.value, n.owner.pk, n.rho, n.owner.nk, s) for n, s in zip(notes_in, sigs)],
                     list(outs), wd, dest)


def make_request(bid, note, dest):
    """A forced withdrawal of one whole note (SPEC §4.5, REQ_LEN 239): the framework's prefix (bid, pk, amount, dest at
    their offsets), the note's position and the owner's signature, then the opening (rho, nk). It reveals nk."""
    body = bid + note.owner.pk + u64(note.value) + u32(note.pos) + bytes([len(dest)]) + dest.ljust(34, b"\x00")
    sig = sign_schnorr(note.owner.sk, tagged(b"request", body), aux=bytes(32))
    req = body + sig + note.rho + note.owner.nk
    assert len(req) == REQ_LEN
    return req


@dataclass
class Batch:
    deposits: list = field(default_factory=list)     # (outpoint36, amount, dep, (pk, nkc, rho))
    joinsplits: list = field(default_factory=list)   # JoinSplit
    requests: list = field(default_factory=list)     # (outpoint36, bond, req)
    benef: tuple = (ZERO, ZERO, ZERO)                # the bond note's (pk, nkc, rho)


# ---------------------------------------------------------------------------
# Program
def request_result(bid, s, req):
    """The program's `honour` on state s (mutated if honoured): (aux, honoured)."""
    if len(req) != REQ_LEN:
        return 0, False
    pk, value, pos, dl = req[32:64], int.from_bytes(req[64:72], "little"), int.from_bytes(req[72:76], "little"), req[76]
    if dl > 34 or req[:32] != bid:
        return 0, False
    dest, rho, nk = req[77:77 + dl], req[175:207], req[207:239]
    if value < DUST or not standard_dest(dest) or not verify_schnorr(pk, req[111:175], tagged(b"request", req[:111])):
        return 0, False
    c = commitment(bid, value, pk, nk_commit(nk), rho)
    if s.cm_at(pos) != c:
        return 0, False
    n = nullifier(nk, c, pos)
    if s.holds(n):
        return s.nf_idx[n], False
    return s.insert(n), True


def plan(bid, st, b):
    """The operator's side of the witness: apply b to a copy of st as the program does and collect the leaves it
    touches, the low leaf of every nullifier and every request's aux. A double spend gets the leaf below its nullifier,
    which the program refuses."""
    s = st.copy()
    cm_t, nf_t, lows, auxs, honoured = set(), {0}, [], [], []

    def ins(n):
        if s.holds(n):
            low = s.low(n)
            nf_t.add(low)
            return low
        low = s.insert(n)
        nf_t.update((low, s.nf_count - 1))
        return low
    for _, amount, _, note in b.deposits:
        cm_t.add(s.append(commitment(bid, amount, *note)))
        s.value += amount
    for js in b.joinsplits:
        jl = []
        for pos, value, pk, rho, nk, _ in js.ins:
            c = commitment(bid, value, pk, nk_commit(nk), rho)
            cm_t.add(pos)
            jl.append(ins(nullifier(nk, c, pos)))
        for o in js.outs:
            cm_t.add(s.append(commitment(bid, *o)))
        lows.append(jl)
        s.value -= js.wd
    for _, bond, req in b.requests:
        if len(req) == REQ_LEN:
            cm_t.add(int.from_bytes(req[72:76], "little"))
        before = s.nf_count
        aux, ok = request_result(bid, s, req)
        nf_t.add(aux)
        if ok:
            nf_t.add(before)
            s.value -= int.from_bytes(req[64:72], "little")
        auxs.append(aux)
        honoured.append(ok)
    rsum = sum(bond for _, bond, _ in b.requests)
    if rsum:
        cm_t.add(s.append(commitment(bid, rsum, *b.benef)))
        s.value += rsum
    return s, sorted(i for i in cm_t if i < 2 ** DEPTH), sorted(nf_t), lows, auxs, honoured


def lp(x):
    return u32(len(x)) + x


def sibs_enc(sibs):
    return u32(len(sibs)) + b"".join(bytes([lvl]) + u32(p) + h for lvl, p, h in sibs)


def encode(bid, st, old_value, seq, b, lows=None, auxs=None):
    """Program input (`bridge_core::notes::parse`) -> (bytes, plan). lows, auxs: replace the plan's (tests of a
    dishonest operator; the leaves they name join the witness)."""
    p = plan(bid, st, b)
    _, cm_t, nf_t, plows, pauxs, _ = p
    lows, auxs = lows or plows, auxs or pauxs
    nf_t = sorted(set(nf_t) | {i for jl in lows for i in jl} | set(auxs))
    out = bid + u64(old_value) + u32(seq) + u32(st.cm_count) + u32(st.nf_count)
    out += u32(len(cm_t)) + b"".join(u32(i) + st.cm_at(i) for i in cm_t) + sibs_enc(st.cm.witness(cm_t))
    nf_leaves = [(i, st.nf_open.get(i)) for i in nf_t]
    out += u32(len(nf_leaves)) + b"".join(u32(i) + (b"\x01" + v + n + u32(x) if leaf else bytes(1 + 68))
                                          for i, leaf in nf_leaves for v, n, x in [leaf or (ZERO, ZERO, 0)])
    out += sibs_enc(st.nf.witness(nf_t))
    out += u32(len(b.deposits)) + b"".join(op + u64(a) + lp(d) + pk + nkc + rho for op, a, d, (pk, nkc, rho) in b.deposits)
    out += u32(len(b.joinsplits))
    for js, jl in zip(b.joinsplits, lows):
        out += u32(len(js.ins)) + b"".join(u32(pos) + u64(v) + pk + rho + nk + u32(low) + sig
                                          for (pos, v, pk, rho, nk, sig), low in zip(js.ins, jl))
        out += u32(len(js.outs)) + b"".join(u64(v) + pk + nkc + rho for v, pk, nkc, rho in js.outs)
        out += u64(js.wd) + lp(js.dest)
    out += u32(len(b.requests)) + b"".join(op + u64(bond) + lp(r) + u32(a) for (op, bond, r), a in zip(b.requests, auxs))
    return out + b"".join(b.benef), p


_built = False


def native(raw):
    """Run the program natively (`core/examples/notes_ledger.rs`) on an encoded input; returns its JSON result."""
    global _built
    if not _built:
        subprocess.run(["cargo", "build", "--release", "-q", "-p", "bridge-core", "--example", "notes_ledger"], cwd=ZK,
                       check=True)
        _built = True
    return json.loads(subprocess.run([str(NATIVE), "-"], input=raw, capture_output=True, check=True).stdout)


def run_program(bid, st, old_value, seq, b):
    """Execute a batch with the program; return (new_state, Transition). Raises BatchRejected for an invalid batch."""
    raw, (s, *_, honoured) = encode(bid, st, old_value, seq, b)
    out = native(raw)
    if not out["ok"]:
        raise BatchRejected(out["error"])
    T_, da, payouts = (bytes.fromhex(out[k]) for k in ("t_rest", "da", "payouts"))
    num_ = lambda a, z: int.from_bytes(T_[a:z], "little")  # noqa: E731
    tr = Transition(T_[0:32], T_[32:64], num_(64, 72), num_(72, 80), num_(80, 84), T_[84:116], T_[116:148],
                    T_[148:180], num_(180, 188), da, T_[220:252], parse_payouts(payouts),
                    b"".join(d for _, _, d, _ in b.deposits), b"".join(q for _, _, q in b.requests),
                    ["honoured" if h else "rejected" for h in out["honoured"]])
    s.value = tr.new_value
    assert tr.T_rest() == T_ and tr.th().hex() == out["th"]
    assert out["honoured"] == honoured and tr.old_root == st.root()[0] and tr.new_root == s.root()[0], "plan diverged"
    return s, tr


# ---------------------------------------------------------------------------
# On-chain data: varint(n) ‖ nullifiers (16 B) ‖ varint(m) ‖ commitments, in insertion order; the deposits'
# commitments are in their records (dep[32:64]), appended first.
def varint(n):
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


def apply_da(s, dep_blob, da, value):
    """Replay one settlement from its deposit records and DA (users' recovery path): the trees and the root."""
    for j in range(0, len(dep_blob), DEP_LEN):
        s.append(dep_blob[j + 32:j + 64])
    n, o = read_varint(da, 0)
    nfs = [da[o + NF_LEN * k:o + NF_LEN * (k + 1)] + bytes(32 - NF_LEN) for k in range(n)]
    m, o = read_varint(da, o + NF_LEN * n)
    cms = [da[o + 32 * k:o + 32 * k + 32] for k in range(m)]
    assert o + 32 * m == len(da), "DA blob"
    for v in nfs:
        s.insert(v)
    for c in cms:
        s.append(c)
    s.value = value
    return s
