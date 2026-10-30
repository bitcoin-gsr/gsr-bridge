"""Side system for gsr-bridge/v1, Python side: account sum-tree, L2 messages, withdrawal trees, DA replay,
public input T and the stand-in prover.

The state-transition program itself is Rust (`bridge/zkproof/core`, the code the guest proves);
`run_program` runs it natively. `prove()` is the stand-in for the STARK prover used by the offline suite
and the stand-in runs: ORACLE_SK signs PI after the program accepted the batch.
"""
import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from covenants import (EMPTY_LEAF, leaf_hash, node_hash, u32, u64, w_spk, ORACLE_SK, DEP_LEN, REQ_LEN)
from gsrlib import sha, sign_schnorr

DUST = 330                 # P2TR dust threshold; also used for P2WPKH/P2WSH payouts
ZK = Path(__file__).resolve().parent / "zkproof"
NATIVE = ZK / "target/release/examples/ledger"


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


def make_request(bid, sk, pk, amount, nonce, dest):
    body = bid + pk + u64(amount) + u32(nonce) + bytes([len(dest)]) + dest.ljust(34, b"\x00")
    assert len(body) == 111 or True
    sig = sign_schnorr(sk, sha(b"gsr-bridge/v1/request" + body), aux=bytes(32))
    req = body + sig
    assert len(req) == REQ_LEN, len(req)
    return req


def parse_req(req):
    bid, pk, amount, nonce = req[0:32], req[32:64], int.from_bytes(req[64:72], "little"), int.from_bytes(req[72:76], "little")
    dl = req[76]
    dest = req[77:77 + dl]
    sig = req[111:175]
    return bid, pk, amount, nonce, dest, sig, req[:111]


def make_dep(bid, recipient_pk, refund_pk, R):
    d = bid + recipient_pk + refund_pk + u32(R)
    assert len(d) == DEP_LEN
    return d


# ---------------------------------------------------------------------------
# Withdrawal trees
def collate_outputs(outs):
    b = b""
    for amt, spk in outs:
        assert len(spk) < 0xfd
        b += u64(amt) + bytes([len(spk)]) + spk
    return b


@dataclass
class WithdrawalNode:
    outs: list                      # [(amount, spk)] for expansion outputs 0..k-1
    children: list = field(default_factory=list)   # WithdrawalNode or None per output

    @property
    def kh(self):
        return bytes([len(self.outs)]) + sha(collate_outputs(self.outs))

    @property
    def total(self):
        return sum(a for a, _ in self.outs)


def parse_wtree(layout):
    """The withdrawal tree from its DA layout: breadth-first `k u8 ‖ (amount u64 ‖ spk_len u8 ‖ spk)*` per node."""
    nodes, off = [], 0
    while off < len(layout):
        k, off, outs = layout[off], off + 1, []
        for _ in range(k):
            n = layout[off + 8]
            outs.append((int.from_bytes(layout[off:off + 8], "little"), layout[off + 9:off + 9 + n]))
            off += 9 + n
        nodes.append(WithdrawalNode(outs))
    if not nodes:
        return None
    nxt = 1                      # children follow in breadth-first order; an internal output pays the child's W form
    for node in nodes:
        for _, spk in node.outs:
            child = nodes[nxt] if nxt < len(nodes) and spk == w_spk(nodes[nxt].kh) else None
            node.children.append(child)
            nxt += child is not None
    assert nxt == len(nodes), "withdrawal-tree layout"
    return nodes[0]


# ---------------------------------------------------------------------------
# Program
class BatchRejected(Exception):
    pass


@dataclass
class Batch:
    deposits: list = field(default_factory=list)   # (outpoint36, amount, dep)
    requests: list = field(default_factory=list)   # (outpoint36, amount, req)
    transfers: list = field(default_factory=list)  # (frm, to_pk, amount, nonce, sig)
    withdrawals: list = field(default_factory=list)  # (frm, amount, dest, nonce, sig)
    beneficiary: bytes = bytes(32)


@dataclass
class Transition:
    old_root: bytes
    new_root: bytes
    old_value: int
    new_value: int
    seq: int
    dep_hash: bytes
    req_hash: bytes
    wd_kh: bytes
    wd_total: int
    da: bytes
    beneficiary: bytes
    wtree: object
    dep_blob: bytes
    req_blob: bytes
    request_results: list

    def T_rest(self):
        return (self.old_root + self.new_root + u64(self.old_value) + u64(self.new_value) + u32(self.seq)
                + self.dep_hash + self.req_hash + self.wd_kh + u64(self.wd_total) + sha(self.da) + self.beneficiary)

    def th(self):
        return sha(self.T_rest())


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


def encode(bridges):
    """Program input (`bridge_core::parse`): [(bid, tree, old_value, seq, batch)] -> bytes."""
    out = u32(len(bridges))
    for bid, tree, old_value, seq, batch in bridges:
        leaves = sorted(tree.leaves.items())
        out += bid + bytes([tree.D]) + u64(old_value) + u32(seq)
        out += u32(len(leaves)) + b"".join(u32(i) + pk + u64(bal) + u32(n) for i, (pk, bal, n) in leaves)
        out += u32(len(batch.deposits)) + b"".join(op + u64(a) + lp(d) for op, a, d in batch.deposits)
        out += u32(len(batch.transfers)) + b"".join(u32(f) + to + u64(a) + u32(n) + s for f, to, a, n, s in batch.transfers)
        out += u32(len(batch.withdrawals)) + b"".join(u32(f) + u64(a) + lp(d) + u32(n) + s
                                                      for f, a, d, n, s in batch.withdrawals)
        out += u32(len(batch.requests)) + b"".join(op + u64(b) + lp(r) for op, b, r in batch.requests)
        out += batch.beneficiary
    return out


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
    r = native(encode([(bid, tree, old_value, seq, batch)]))
    if not r["ok"]:
        raise BatchRejected(r["error"])
    out = r["bridges"][0]
    T, da = bytes.fromhex(out["t_rest"]), bytes.fromhex(out["da"])
    t = tree.copy()
    wtree = parse_wtree(apply_leaves(t, da))
    num = lambda a, b: int.from_bytes(T[a:b], "little")  # noqa: E731
    tr = Transition(T[0:32], T[32:64], num(64, 72), num(72, 80), num(80, 84), T[84:116], T[116:148], T[148:181],
                    num(181, 189), da, T[221:253], wtree, b"".join(d for _, _, d in batch.deposits),
                    b"".join(q for _, _, q in batch.requests), ["honoured" if h else "rejected" for h in out["honoured"]])
    assert tr.T_rest() == T and tr.th().hex() == out["th"] and t.root()[0] == tr.new_root
    return t, tr


def pi_of(bid, th):
    return sha(bid + th)


def prove(cs):
    """Stand-in STARK prover: sign PI = H(H(c_1) || ... || H(c_m)) with the oracle key."""
    PI = sha(b"".join(sha(c) for c in cs))
    return sign_schnorr(ORACLE_SK, PI, aux=bytes(32))


def leaves_blob(tree, idxs=None):
    idxs = sorted(tree.leaves) if idxs is None else idxs
    return u32(len(idxs)) + b"".join(u32(i) + tree.leaves[i][0] + u64(tree.leaves[i][1]) + u32(tree.leaves[i][2]) for i in idxs)


def apply_leaves(t, da):
    """Apply the changed leaves at the start of a DA blob to t; return the rest (the withdrawal-tree layout)."""
    n = int.from_bytes(da[0:4], "little")
    for k in range(n):
        r = da[4 + 48 * k:52 + 48 * k]
        t.set(int.from_bytes(r[0:4], "little"), r[4:36], int.from_bytes(r[36:44], "little"), int.from_bytes(r[44:48], "little"))
    return da[4 + 48 * n:]


def replay_da(D, das):
    """Rebuild the account tree from DA blobs alone (users' recovery path, SPEC §8)."""
    t = AccountTree(D)
    for da in das:
        apply_leaves(t, da)
    return t
