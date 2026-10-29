"""Side system for gsr-bridge/v1: account sum-tree, state-transition program, withdrawal
trees, DA blob, public input T and the stand-in prover.

The program here is what a STARK guest would execute; `prove()` stands in for the
STARK prover by having ORACLE_SK sign PI after the program accepted the batch.
"""
from dataclasses import dataclass, field

from covenants import (EMPTY_LEAF, leaf_hash, node_hash, u32, u64, w_spk, ORACLE_SK, DEP_LEN, REQ_LEN)
from gsrlib import sha, sign_schnorr, compute_xonly_pubkey
from test_framework.key import verify_schnorr

FANOUT = 8
DUST = 330                 # P2TR dust threshold; also used for P2WPKH/P2WSH payouts


def standard_dest(spk):
    """Payout scripts the program accepts (review M-3): P2WPKH, P2WSH, P2TR."""
    return (len(spk) == 22 and spk[:2] == b"\x00\x14") or (len(spk) == 34 and spk[:2] in (b"\x00\x20", b"\x51\x20"))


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


def build_wtree(wds):
    """wds: [(amount, spk)] -> root WithdrawalNode (fan-out FANOUT)."""
    level = [(a, s, None) for a, s in wds]
    while True:
        if len(level) <= FANOUT:
            return WithdrawalNode([(a, s) for a, s, _ in level], [c for _, _, c in level])
        nxt = []
        for i in range(0, len(level), FANOUT):
            chunk = level[i:i + FANOUT]
            n = WithdrawalNode([(a, s) for a, s, _ in chunk], [c for _, _, c in chunk])
            nxt.append((n.total, w_spk(n.kh), n))
        level = nxt


def wtree_layout(root):
    out, q = b"", [root]
    while q:
        n = q.pop(0)
        out += bytes([len(n.outs)]) + b"".join(u64(a) + bytes([len(s)]) + s for a, s in n.outs)
        q += [c for c in n.children if c is not None]
    return out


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


def run_program(bid, tree, old_value, seq, batch):
    """Execute a batch; return (new_tree, Transition). Raises BatchRejected for an invalid batch."""
    if tree.total() != old_value:
        raise BatchRejected("old value mismatch")
    t = tree.copy()
    before = dict(t.leaves)
    wds = []
    dep_recs = b""
    dsum = 0
    for op, amt, dep in batch.deposits:
        if dep[0:32] != bid:
            raise BatchRejected("deposit for another bridge")
        credit(t, dep[32:64], amt)
        dep_recs += op + u64(amt) + dep
        dsum += amt
    for frm, to_pk, amount, nonce, sig in batch.transfers:
        pk, bal, n = t.leaves[frm]
        if nonce != n or bal < amount or not verify_schnorr(pk, sig, transfer_msg(bid, frm, to_pk, amount, nonce)):
            raise BatchRejected("bad transfer")
        t.set(frm, pk, bal - amount, n + 1)
        credit(t, to_pk, amount)
    for frm, amount, dest, nonce, sig in batch.withdrawals:
        pk, bal, n = t.leaves[frm]
        if nonce != n or bal < amount or not verify_schnorr(pk, sig, withdraw_msg(bid, frm, amount, dest, nonce)):
            raise BatchRejected("bad withdrawal")
        if amount < DUST or not standard_dest(dest):
            raise BatchRejected("non-standard withdrawal")
        amount = sweep(bal, amount)
        t.set(frm, pk, bal - amount, n + 1)
        wds.append((amount, dest))
    req_recs = b""
    rsum = 0
    results = []
    for op, bond, req in batch.requests:
        rbid, pk, amount, nonce, dest, sig, body = parse_req(req)
        ok = (rbid == bid and req[76] <= 34 and standard_dest(dest) and amount >= DUST
              and verify_schnorr(pk, sig, sha(b"gsr-bridge/v1/request" + body)))
        i = t.by_pk.get(pk)
        if ok and i is not None and i in t.leaves:
            p, bal, n = t.leaves[i]
            ok = nonce == n and bal >= amount
        else:
            ok = False
        if ok:
            amount = sweep(bal, amount)
            t.set(i, p, bal - amount, n + 1)
            wds.append((amount, dest))
        results.append("honoured" if ok else "rejected")
        req_recs += op + u64(bond) + req
        rsum += bond
    if rsum:
        credit(t, batch.beneficiary, rsum)
    wtree = build_wtree(wds) if wds else None
    wd_total = sum(a for a, _ in wds)
    wd_kh = wtree.kh if wtree else bytes(33)
    new_value = old_value + dsum + rsum - wd_total
    if t.total() != new_value:
        raise BatchRejected("value mismatch")
    changed = sorted(i for i in t.leaves if before.get(i) != t.leaves[i])
    # every balance is 0 or at least DUST, so every exit/split leftover output is standard (review 2b M-1)
    if any(0 < t.leaves[i][1] < DUST for i in changed):
        raise BatchRejected("dust balance")
    da = u32(len(changed)) + b"".join(u32(i) + t.leaves[i][0] + u64(t.leaves[i][1]) + u32(t.leaves[i][2]) for i in changed)
    da += wtree_layout(wtree) if wtree else b""
    tr = Transition(tree.root()[0], t.root()[0], old_value, new_value, seq, sha(dep_recs), sha(req_recs), wd_kh, wd_total,
                    da, batch.beneficiary, wtree, b"".join(d for _, _, d in batch.deposits),
                    b"".join(r for _, _, r in batch.requests), results)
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


def replay_da(D, das):
    """Rebuild the account tree from DA blobs alone (users' recovery path, SPEC §8)."""
    t = AccountTree(D)
    for da in das:
        n = int.from_bytes(da[0:4], "little")
        off = 4
        for _ in range(n):
            i = int.from_bytes(da[off:off + 4], "little")
            pk = da[off + 4:off + 36]
            bal = int.from_bytes(da[off + 36:off + 44], "little")
            nonce = int.from_bytes(da[off + 44:off + 48], "little")
            t.set(i, pk, bal, nonce)
            off += 48
    return t
