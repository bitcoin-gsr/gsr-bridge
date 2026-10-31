"""Shielded CSV module (branch `shielded-csv`, docs/notes/shielded-csv.md): Shielded CSV (Nick, Eagen and Linus,
ePrint 2025/068) as a side system of the generic peg. Clients prove their own transactions (`csv_step`, one RISC
Zero step per payment) and hand each other the receipts; the chain sees a 48-byte nullifier per payment. The bridge
is the only publisher: its settlement program (`csv_settle`) inserts the nullifiers, records deposits as mints,
pays burns and decides forced requests.

This file holds the module's framework interface (fstate, the frozen-pool leaves, the request records, genesis_blob),
the full trees of the module root, the operator's batch plan and program input, the client's step input, the DA
replay, and the native runners (`zkproof/csv/examples`). The programs are Rust (`zkproof/csv/src`); the Python here
mirrors them where the witness depends on it (the request results), and the tests check both agree.
`covenants.use_module(shielded)` switches the framework to this module.
"""
import bisect
import json
import subprocess
from dataclasses import dataclass, field, replace
from pathlib import Path

from covlib import *  # noqa: F401,F403
from peg import DUST, BatchRejected, Transition, parse_payouts
from test_framework.key import verify_schnorr

DEPTH = 32
TREE_DMAX = 0            # the config's module byte is unused (D = 0)
FSTATE_LEN = 65          # bid ‖ module root ‖ D, as the other modules' (rescue reads bid and the root)
REQ_LEN = 407            # the framework's 111 bytes, kind, and the forced burn's fields (zkproof/csv/src/settle.rs)
ID_LEN = 16              # a nullifier key's id: blocking a state takes a 2^128 second preimage
FEE_IDX = 0xFFFF
OUT_DEPTH = 4
MAX_COINS = (1 << OUT_DEPTH) - 2
MAX_MONEY = 21_000_000 * 100_000_000
ANCHOR = 330             # the genesis value: no coin backs it, so no burn can take it
MODE_NEW, MODE_STATE, MODE_NOOP = 0, 1, 2
KIND_NULLIFY, KIND_BURN = 1, 2
MAX_TX = 100_000
ZK = Path(__file__).resolve().parent / "zkproof"
NATIVE = ZK / "target/release/examples"
ZERO = bytes(32)
T = b"gsr-bridge/v1/csv/"
_TAGS = {}


# ---------------------------------------------------------------------------
# Hashes (zkproof/csv/src/lib.rs)
def tagged(tag, *parts):
    t = _TAGS.get(tag) or _TAGS.setdefault(tag, sha(T + tag))
    return sha(t + t + b"".join(parts))


def node(left, right):
    return tagged(b"node", left, right)


EMPTY = [ZERO]
for _ in range(DEPTH):
    EMPTY.append(node(EMPTY[-1], EMPTY[-1]))


def fold(leaf, i, path):
    h = leaf
    for s in path:
        h = node(h, s) if i % 2 == 0 else node(s, h)
        i //= 2
    return h


SENTINEL = (ZERO, ZERO, 0, ZERO, ZERO)


def idx_hash(leaf):
    """leaf: (key, next, next_idx, c, f), or None for an empty slot."""
    return ZERO if leaf is None else tagged(b"indexed-leaf", leaf[0], leaf[1], u32(leaf[2]), leaf[3], leaf[4])


def key_id(p):
    return tagged(b"key-id", p)[:ID_LEN] + bytes(32 - ID_LEN)


def id16(p):
    return key_id(p)[:ID_LEN]


def pad(i):
    return i + bytes(32 - ID_LEN)


def tx_commitment(th):
    return tagged(b"tx-commitment", th)


def nullify_msg(bid, c):
    return tagged(b"nullify", bid, c)


def journal(image, out_root):
    return tagged(b"journal", image, out_root)


def mint_leaf(outpoint, amount, addr):
    return tagged(b"mint", outpoint, u64(amount), addr)


def address(a, rand):
    return tagged(b"address", a, rand)


def burn_address(bid, dest):
    return tagged(b"burn", bid, bytes([len(dest)]), dest)


def coin_key(kind, pos, idx):
    return bytes([kind]) + pos.to_bytes(4, "big") + idx.to_bytes(2, "big") + bytes(25)


def standard_dest(spk):
    return (len(spk) == 22 and spk[:2] == b"\x00\x14") or (len(spk) == 34 and spk[:2] in (b"\x00\x20", b"\x51\x20"))


@dataclass(frozen=True)
class Essence:
    a: bytes
    bal: int
    nk: bytes
    spent_root: bytes
    spent_count: int

    def enc(self):
        return self.a + u64(self.bal) + self.nk + self.spent_root + u32(self.spent_count)


@dataclass(frozen=True)
class Partial:
    tx_hash: bytes
    id: bytes
    r_init: bytes

    def enc(self):
        return self.tx_hash + self.id + self.r_init


def state_label(e, p):
    return tagged(b"state", e.enc(), p.enc())


def coin_label(addr, amount, idx, p):
    return tagged(b"coin", addr, u64(amount), idx.to_bytes(2, "little"), p.enc())


def fee_label(amount, p):
    return tagged(b"fee", u64(amount), p.enc())


def tx_hash(r_init, mode, nk_in, in_label, e, fee, coins, rand):
    """coins: (idx, address, amount)."""
    return tagged(b"tx", r_init, bytes([mode]), nk_in, in_label, e.enc(), u64(fee), bytes([len(coins)]),
                  *(i.to_bytes(2, "little") + a + u64(v) for i, a, v in coins), rand)


def empty_node(rand, lvl, j):
    return tagged(b"empty-slot", rand, bytes([lvl, j]))


def out_tree(labels, rand):
    """A step's output tree, level by level, from its 16 slots (a label, or None): a subtree without a label is its
    empty node (step.rs `out_root`)."""
    lv, used = [list(labels)], [x is not None for x in labels]
    for lvl in range(OUT_DEPTH + 1):
        lv[lvl] = [x if u else empty_node(rand, lvl, j) for j, (x, u) in enumerate(zip(lv[lvl], used))]
        if lvl == OUT_DEPTH:
            break
        used = [used[k] or used[k + 1] for k in range(0, len(used), 2)]
        lv.append([node(lv[lvl][k], lv[lvl][k + 1]) for k in range(0, len(lv[lvl]), 2)])
    return lv


def out_root(tree):
    return tree[-1][0]


def out_path(tree, slot):
    return [tree[d][(slot >> d) ^ 1] for d in range(OUT_DEPTH)]


# ---------------------------------------------------------------------------
# Trees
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

    def path(self, i):
        return [self.get(lvl, (i >> lvl) ^ 1) for lvl in range(DEPTH)]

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


class IdxTree:
    """An indexed (sorted, linked) tree: index 0 holds the sentinel; leaves (key, next, next_idx, c, f)."""

    def __init__(self):
        self.t, self.count = Tree(), 1
        self.open = {0: SENTINEL}
        self.t.set(0, idx_hash(SENTINEL))
        self.sorted, self.index = [ZERO], {ZERO: 0}

    def root(self):
        return self.t.root()

    def holds(self, k):
        return k in self.index and k != ZERO

    def low(self, k):
        return self.index[self.sorted[bisect.bisect_left(self.sorted, k) - 1]]

    def decider(self, k):
        """The leaf that decides whether k is present: k's own, or its low leaf."""
        return self.index[k] if self.holds(k) else self.low(k)

    def insert(self, k, c=ZERO, f=ZERO):
        assert k != ZERO and not self.holds(k)
        low = self.low(k)
        lk, ln, li, lc, lf = self.open[low]
        i = self.count
        self.open[i] = (k, ln, li, c, f)
        self.open[low] = (lk, k, i, lc, lf)
        self.t.set(i, idx_hash(self.open[i]))
        self.t.set(low, idx_hash(self.open[low]))
        bisect.insort(self.sorted, k)
        self.index[k] = i
        self.count += 1
        return low, i

    def witness(self, touched):
        return [(i, self.open.get(i)) for i in sorted(touched)], self.t.witness(touched)

    def copy(self):
        s = IdxTree.__new__(IdxTree)
        s.t, s.count, s.open, s.sorted, s.index = self.t.copy(), self.count, dict(self.open), list(self.sorted), dict(self.index)
        return s


def empty_idx_root():
    return IdxTree().root()


# ---------------------------------------------------------------------------
# The module root
@dataclass(frozen=True)
class Root:
    bid: bytes
    epoch: int
    nf_root: bytes
    nf_count: int
    log_root: bytes
    mint_root: bytes
    mint_count: int
    burn_root: bytes
    burn_count: int
    step_id: bytes
    vroot: bytes

    def enc(self):
        return (self.bid + u32(self.epoch) + self.nf_root + u32(self.nf_count) + self.log_root + self.mint_root
                + u32(self.mint_count) + self.burn_root + u32(self.burn_count) + self.step_id + self.vroot)

    def hash(self):
        return tagged(b"root", self.enc())


class CsvState:
    """The module's full state: the nullifier tree, the root log, the mint tree and the burn set, with the parameters
    fixed at genesis, and the pool value. root() returns (module root, value), as the other modules' states do."""
    D = 0

    def __init__(self, step_id, vroot, value=ANCHOR):
        self.bid = ZERO                  # the genesis root names no bridge; the first settlement sets it
        self.epoch = 0
        self.nf, self.burn = IdxTree(), IdxTree()
        self.log, self.mint, self.mint_count = Tree(), Tree(), 0
        self.step_id, self.vroot, self.value = step_id, vroot, value
        self.roots = []                  # the root at each earlier epoch (the log's leaves)
        self.epoch_of, self.openings = {}, {}
        self.mints = []                  # (outpoint36, amount, address) of each mint leaf, for wallets to scan

    def root_obj(self):
        return Root(self.bid, self.epoch, self.nf.root(), self.nf.count, self.log.root(), self.mint.root(),
                    self.mint_count, self.burn.root(), self.burn.count, self.step_id, self.vroot)

    def root(self):
        return self.root_obj().hash(), self.value

    def total(self):
        return self.value

    def advance(self, bid, r):
        """The transition's last step: the old root r (its opening) joins the log."""
        h = r.hash()
        self.log.set(self.epoch, h)
        self.roots.append(h)
        self.epoch_of[h], self.openings[h] = self.epoch, r
        self.epoch += 1
        self.bid = bid

    def in_history(self, r):
        return r == self.root_obj().hash() or r in self.epoch_of

    def add_mint(self, outpoint, amount, addr):
        self.mint.set(self.mint_count, mint_leaf(outpoint, amount, addr))
        self.mints.append((outpoint, amount, addr))
        self.mint_count += 1

    def root_at(self, h):
        """The opening of a root of the history (a no-op proof needs its epoch)."""
        return self.root_obj() if h == self.root_obj().hash() else self.openings[h]

    def copy(self):
        s = CsvState.__new__(CsvState)
        s.__dict__.update(self.__dict__)
        s.nf, s.burn, s.log, s.mint = self.nf.copy(), self.burn.copy(), self.log.copy(), self.mint.copy()
        s.roots, s.epoch_of, s.openings, s.mints = list(self.roots), dict(self.epoch_of), dict(self.openings), list(self.mints)
        return s


def genesis_blob(state):
    """The genesis DA: the step image and VERIFY_ROOT the root commits to, then no nullifiers and no burns."""
    assert state.epoch == 0 and state.nf.count == 1 and state.mint_count == 0
    return state.step_id + state.vroot + varint(0) + varint(0)


# ---------------------------------------------------------------------------
# Frozen pool (F): only the framework's `rescue` and `rescue_shared` (exits are burns, rescued in batches)
def fstate(bid, root, depth=0):
    return bid + root + bytes([depth])


def set_framework_leaves(extra):
    global F_LEAVES, F_TREE, F_ROOT
    F_LEAVES = list(extra)
    F_TREE = c2tree(N_FROZEN, F_LEAVES)
    F_ROOT = F_TREE.merkle_root


def f_spk(bid, root, depth=0):
    return form_spk(N_FROZEN, sha(fstate(bid, root, depth)), F_ROOT)


def f_info(bid, root, depth=0):
    return c2tree(datatweak(N_FROZEN, sha(fstate(bid, root, depth))), F_LEAVES)


# ---------------------------------------------------------------------------
# Request records: the framework's 111 bytes (bid, refund key, 12 free bytes, dest_len, dest padded to 34), kind
def _head(bid, refund_pk, dest):
    assert len(dest) <= 34
    return bid + refund_pk + bytes(12) + bytes([len(dest)]) + dest.ljust(34, b"\x00")


def nullify_request(bid, refund_pk, p, sig, c):
    """A forced nullifier: the settlement inserts id(p) -> c if sig verifies and id(p) is new."""
    r = _head(bid, refund_pk, b"") + bytes([KIND_NULLIFY]) + p + sig + c
    return r.ljust(REQ_LEN, b"\x00")


def burn_request(bid, refund_pk, dest, amount, idx, partial, path, k, via_t, ppk, j, cr):
    """A forced burn of the coin (amount, idx, partial) at `path` in its step's out tree, paid to dest. The step's
    claim is certified by the shared verifier V at output j (certificate root cr); the request UTXO is V's change
    (via_t None) or an output of a transaction whose input via_t spends V. k: r_init's index in the log."""
    r = (_head(bid, refund_pk, dest) + bytes([KIND_BURN]) + u64(amount) + idx.to_bytes(2, "little") + partial.enc()
         + b"".join(path) + u32(k) + (b"\x00" + bytes(4) if via_t is None else b"\x01" + u32(via_t)) + ppk + u32(j) + cr)
    assert len(r) == REQ_LEN, len(r)
    return r


def reclaim_root(pk):
    """A certificate root for a forced burn's claim: one leaf, `<pk> OP_CHECKSIG`, so the claimant can take the 330-sat
    certificate back (this bridge's CERT_ROOT would leave it to the cert leaves, which no step claim ever matches)."""
    return c2tree(N_CERT, [("reclaim", bytes([0x20]) + pk + bytes([0xac]))]).merkle_root


def parse_burn_request(r):
    dl = r[76]
    mode = r[334]
    if mode > 1:
        return None
    return dict(amount=int.from_bytes(r[112:120], "little"), idx=int.from_bytes(r[120:122], "little"),
                partial=Partial(r[122:154], r[154:170], r[170:202]), path=[r[202 + 32 * k:234 + 32 * k] for k in range(4)],
                k=int.from_bytes(r[330:334], "little"), via_t=None if mode == 0 else int.from_bytes(r[335:339], "little"),
                ppk=r[339:371], j=int.from_bytes(r[371:375], "little"), cr=r[375:407], dest=r[77:77 + min(dl, 34)])


# ---------------------------------------------------------------------------
# Bitcoin transactions (zkproof/csv/src/btc.rs): strict legacy parsing, the certificate check
def parse_tx(b):
    """(vin [(txid, vout, scriptSig)], vout [(value, spk)]) or None."""
    if len(b) > MAX_TX:
        return None
    o = [0]

    def take(n):
        if len(b) - o[0] < n:
            raise ValueError
        o[0] += n
        return b[o[0] - n:o[0]]

    def size():
        x = take(1)[0]
        if x == 0xfd:
            v = int.from_bytes(take(2), "little")
            if v < 0xfd:
                raise ValueError
        elif x == 0xfe:
            v = int.from_bytes(take(4), "little")
            if v <= 0xffff:
                raise ValueError
        elif x == 0xff:
            v = int.from_bytes(take(8), "little")
            if v <= 0xffffffff:
                raise ValueError
        else:
            v = x
        if v > len(b) - o[0]:
            raise ValueError
        return v
    try:
        take(4)
        n = size()
        if n == 0:
            return None
        vin = []
        for _ in range(n):
            txid, vout = take(32), int.from_bytes(take(4), "little")
            ss = take(size())
            take(4)
            vin.append((txid, vout, ss))
        vout = []
        for _ in range(size()):
            v = int.from_bytes(take(8), "little")
            vout.append((v, take(size())))
        take(4)
    except ValueError:
        return None
    return (vin, vout) if o[0] == len(b) else None


def txid_of(b):
    return sha(sha(b))


def certified(out_txid, via_t, x, v, g, ppk, vroot, j, h, cr):
    """btc.rs `certified`: True/False, or raises BatchRejected when a serialization does not match its txid."""
    if txid_of(x) != out_txid:
        raise BatchRejected("X is not the request's transaction")
    X = parse_tx(x)
    if X is None:
        return False
    if via_t is None:
        V = X
    else:
        if via_t >= len(X[0]):
            return False
        if txid_of(v) != X[0][via_t][0]:
            raise BatchRejected("V is not the transaction X spends")
        V = parse_tx(v)
        if V is None:
            return False
    if len(V[0]) != 1 or V[0][0][1] != 0 or V[0][0][2] != b"":
        return False
    if txid_of(g) != V[0][0][0]:
        raise BatchRejected("G_v is not the transaction V spends")
    G = parse_tx(g)
    if G is None or not G[1] or G[1][0][1] != form_spk(N_VER, ppk, vroot):
        return False
    if j + 1 >= len(V[1]):
        return False
    return V[1][j][1] == form_spk(N_CERT, h, cr)


# ---------------------------------------------------------------------------
# Settlement
@dataclass
class BurnIn:
    """An operator burn: the coin label's fields and its path in its step's out tree."""
    amount: int
    idx: int
    partial: Partial
    dest: bytes
    path: list


@dataclass
class Batch:
    nullifiers: list = field(default_factory=list)   # (P, sig, c)
    deposits: list = field(default_factory=list)     # (outpoint36, amount, dep)
    burns: list = field(default_factory=list)        # BurnIn
    requests: list = field(default_factory=list)     # (outpoint36, bond, req, (X, V, G) or None)
    beneficiary: bytes = ZERO


def _pre(s, r_init):
    """r_init's place in s's history: None (s's root) or (k, log path); for a root outside it, a path that proves
    nothing (inputs the programs must refuse, for the tests)."""
    if r_init == s.root_obj().hash():
        return None
    if r_init not in s.epoch_of:
        return 0, [ZERO] * DEPTH
    k = s.epoch_of[r_init]
    return k, s.log.path(k)


def plan(bid, st, b):
    """The program, applied to a copy of st: the new state and everything the witness needs. Raises BatchRejected
    where the program would (a wrong batch)."""
    s = st.copy()
    old = st.root_obj()
    old_hash = old.hash()
    nf_t, burn_t = set(), set()
    nfs, burned, wds, honoured, auxs = [], [], [], [], []

    def nf_insert(k, c):
        if s.nf.holds(k) or k == ZERO:
            raise BatchRejected("key present")
        low, i = s.nf.insert(k, c, b.beneficiary)
        nf_t.update((low, i))

    # the program's errors name no item; the plan's say which one (the operator drops it and plans again)
    for n, (p, sig, c) in enumerate(b.nullifiers):
        if s.nf.holds(key_id(p)) or key_id(p) == ZERO:
            raise BatchRejected(f"nullifier {n}: key present")
        if not verify_schnorr(p, sig, nullify_msg(bid, c)):
            raise BatchRejected(f"nullifier {n}: bad nullifier signature")
        nf_insert(key_id(p), c)
        nfs.append((id16(p), c))
    dsum = 0
    for op, amount, dep in b.deposits:
        s.add_mint(op, amount, dep[32:64])
        dsum += amount
    for n, x in enumerate(b.burns):
        if x.amount < DUST or len(x.dest) > 34 or not standard_dest(x.dest):
            raise BatchRejected(f"burn {n}: non-standard burn")
        loc = s.nf.index.get(pad(x.partial.id))
        if loc is None or s.nf.open[loc][3] != tx_commitment(x.partial.tx_hash):
            raise BatchRejected(f"burn {n}: burn's nullifier missing")
        nf_t.add(loc)
        if not st.in_history(x.partial.r_init):
            raise BatchRejected(f"burn {n}: root not in the history")
        key = coin_key(1, loc, x.idx)
        if s.burn.holds(key):
            raise BatchRejected(f"burn {n}: key present")
        burn_t.update(s.burn.insert(key))
        wds.append((x.amount, x.dest))
        burned.append((loc, x.idx))
    rsum = 0
    for op, bond, req, chain in b.requests:
        rsum += bond
        value = max(0, st.value + dsum + rsum - sum(a for a, _ in wds))
        aux = dict(nf=0, burn=0, log=None)
        ok = False
        if req[:32] != bid:
            pass
        elif req[111] == KIND_NULLIFY:
            p, sig, c = req[112:144], req[144:208], req[208:240]
            k = key_id(p)
            if k != ZERO and verify_schnorr(p, sig, nullify_msg(bid, c)):
                aux["nf"] = s.nf.decider(k)
                nf_t.add(aux["nf"])
                if not s.nf.holds(k):
                    nf_insert(k, c)
                    nfs.append((id16(p), c))
                    ok = True
        elif req[111] == KIND_BURN:
            ok = _forced_burn(bid, st, s, old, old_hash, op, req, chain, value, aux, nf_t, burn_t, wds, burned)
        honoured.append(ok)
        auxs.append(aux)
    if rsum:
        s.add_mint(bytes(36), rsum, b.beneficiary)
    s.advance(bid, old)
    wd_total = sum(a for a, _ in wds)
    s.value = st.value + dsum + rsum - wd_total
    if s.value < ANCHOR:
        raise BatchRejected("value out of range")
    return s, nf_t, burn_t, auxs, honoured, da_blob(nfs, burned), wds


def _forced_burn(bid, st, s, old, old_hash, op, req, chain, value, aux, nf_t, burn_t, wds, burned):
    f = parse_burn_request(req)
    if f is None or req[76] > 34 or f["amount"] < DUST or not standard_dest(f["dest"]) or f["idx"] >= MAX_COINS \
            or f["partial"].id == bytes(ID_LEN) or value - f["amount"] < ANCHOR:
        return False
    p = f["partial"]
    label = coin_label(burn_address(bid, f["dest"]), f["amount"], f["idx"], p)
    h = sha(old.step_id + journal(old.step_id, fold(label, 2 + f["idx"], f["path"])))
    x, v, g = chain or (b"", b"", b"")
    aux.update(x=x, v=v, g=g)
    if not certified(op[:32], f["via_t"], x, v, g, f["ppk"], old.vroot, f["j"], h, f["cr"]):
        return False
    key = pad(p.id)
    aux["nf"] = s.nf.decider(key)
    nf_t.add(aux["nf"])
    if not s.nf.holds(key) or s.nf.open[aux["nf"]][3] != tx_commitment(p.tx_hash):
        return False
    if p.r_init != old_hash:
        if f["k"] >= old.epoch:
            return False
        aux["log"] = (st.roots[f["k"]], st.log.path(f["k"]))
        if st.roots[f["k"]] != p.r_init:
            return False
    ck = coin_key(1, aux["nf"], f["idx"])
    aux["burn"] = s.burn.decider(ck)
    burn_t.add(aux["burn"])
    if s.burn.holds(ck):
        return False
    burn_t.update(s.burn.insert(ck))
    wds.append((f["amount"], f["dest"]))
    burned.append((aux["nf"], f["idx"]))
    return True


def vet_handoff(bid, st, nullifier, fee=None, burn=None, out_root=None, taken=(), min_fee=0):
    """The operator's check of a sender's hand-off before it publishes the nullifier, against its current state st:
    the problems found (empty: publish it). nullifier (P, sig, c); fee: the fee label (Held); burn: a BurnIn; out_root:
    the out root the sender's receipt proves (checked by the caller, csv-host verify-step); taken: key ids already in
    this batch or in a pending forced request."""
    p, sig, c = nullifier
    bad = []
    k = key_id(p)
    if k == ZERO or st.nf.holds(k) or k in taken:
        bad.append("the nullifier key is already used")
    if not verify_schnorr(p, sig, nullify_msg(bid, c)):
        bad.append("bad nullifier signature")
    for what, h in (("fee", fee), ("burn", burn)):
        if h is None:
            continue
        if h.partial.id != id16(p) or tx_commitment(h.partial.tx_hash) != c:
            bad.append(f"the {what} is not this nullifier's transaction's")
        if not st.in_history(h.partial.r_init):
            bad.append(f"the {what}'s root is not in the history (the transaction can never be final)")
    if fee is not None:
        if fee.kind != "fee" or fee.slot != 1 or fee.amount < max(1, min_fee):
            bad.append("fee label")
        elif out_root is not None and fee.out_root != out_root:
            bad.append("the fee label is not in the receipt's out root")
    elif min_fee:
        bad.append("no fee")
    if burn is not None:
        if burn.amount < DUST or len(burn.dest) > 34 or not standard_dest(burn.dest):
            bad.append("non-standard burn (destination or amount below dust)")
        elif not 0 <= burn.idx < MAX_COINS:
            bad.append("burn index")
        else:
            lab = coin_label(burn_address(bid, burn.dest), burn.amount, burn.idx, burn.partial)
            if out_root is not None and fold(lab, 2 + burn.idx, burn.path) != out_root:
                bad.append("the burn label is not in the receipt's out root")
    return bad


def da_blob(nfs, burned):
    return (varint(len(nfs)) + b"".join(i + c for i, c in nfs) + varint(len(burned))
            + b"".join(u32(loc) + idx.to_bytes(2, "little") for loc, idx in burned))


def lp(x):
    return u32(len(x)) + x


def sibs_enc(sibs):
    return u32(len(sibs)) + b"".join(bytes([lvl]) + u32(p) + h for lvl, p, h in sibs)


def idx_leaves_enc(leaves):
    return u32(len(leaves)) + b"".join(
        u32(i) + (b"\x01" + l[0] + l[1] + u32(l[2]) + l[3] + l[4] if l else bytes(1 + 132)) for i, l in leaves)


def pre_enc(p):
    return b"\x00" if p is None else b"\x01" + u32(p[0]) + b"".join(p[1])


def encode(bid, st, old_value, seq, b, lows=None, auxs=None, burn_locs=None):
    """Program input (`csv_core::settle::parse`) -> (bytes, plan). lows / auxs / burn_locs replace the plan's (tests
    of a dishonest operator; the leaves they name join the witness)."""
    p = plan(bid, st, b)
    _, nf_t, burn_t, pauxs, *_ = p
    auxs = auxs or pauxs
    old = st.root_obj()
    # each insert's low leaf, as the plan applied them: recompute on a fresh copy for the encoding
    s = st.copy()
    nlows = []
    for pk, _, c in b.nullifiers:
        k = key_id(pk)
        nlows.append(s.nf.low(k) if not s.nf.holds(k) else s.nf.index[k])
        if not s.nf.holds(k) and k != ZERO:
            s.nf.insert(k, c, b.beneficiary)
    lows = lows or nlows
    nf_t = set(nf_t) | set(lows) | {a["nf"] for a in auxs}
    blows, blocs = [], []
    for x in b.burns:
        loc = s.nf.index.get(pad(x.partial.id), 0)
        blocs.append(loc)
        k = coin_key(1, loc, x.idx)
        blows.append(s.burn.low(k) if not s.burn.holds(k) else s.burn.index[k])
        if not s.burn.holds(k):
            s.burn.insert(k)
    blocs = burn_locs or blocs
    nf_t |= set(blocs)
    burn_t = set(burn_t) | set(blows) | {a["burn"] for a in auxs}
    n_mints = len(b.deposits) + (1 if any(q[1] for q in b.requests) else 0)
    out = bid + u64(old_value) + u32(seq) + old.enc()
    nl, ns = st.nf.witness(nf_t)
    out += idx_leaves_enc(nl) + sibs_enc(ns)
    out += sibs_enc(st.log.witness([st.epoch]))
    out += sibs_enc(st.mint.witness(list(range(st.mint_count, st.mint_count + n_mints))))
    bl, bs = st.burn.witness(burn_t)
    out += idx_leaves_enc(bl) + sibs_enc(bs)
    out += u32(len(b.nullifiers)) + b"".join(pk + sig + c + u32(low) for (pk, sig, c), low in zip(b.nullifiers, lows))
    out += u32(len(b.deposits)) + b"".join(op + u64(a) + lp(d) for op, a, d in b.deposits)
    out += u32(len(b.burns))
    for x, loc, low in zip(b.burns, blocs, blows):
        out += (u64(x.amount) + x.idx.to_bytes(2, "little") + x.partial.enc() + lp(x.dest) + b"".join(x.path) + u32(loc)
                + pre_enc(_pre(st, x.partial.r_init))
                + u32(low))
    out += u32(len(b.requests))
    for (op, bond, req, _), a in zip(b.requests, auxs):
        log = b"\x00" if a.get("log") is None else b"\x01" + a["log"][0] + b"".join(a["log"][1])
        out += (op + u64(bond) + lp(req) + u32(a["nf"]) + u32(a["burn"]) + log + lp(a.get("x", b"")) + lp(a.get("v", b""))
                + lp(a.get("g", b"")))
    return out + b.beneficiary, p


_built = set()


def _run(example, raw):
    if example not in _built:
        subprocess.run(["cargo", "build", "--release", "-q", "-p", "csv-core", "--example", example], cwd=ZK, check=True)
        _built.add(example)
    return json.loads(subprocess.run([str(NATIVE / example), "-"], input=raw, capture_output=True, check=True).stdout)


def native(raw):
    """Run the settlement program natively (`csv/examples/csv_ledger.rs`); returns its JSON result."""
    return _run("csv_ledger", raw)


def run_program(bid, st, old_value, seq, b):
    """Execute a batch with the program; return (new_state, Transition). Raises BatchRejected for an invalid batch.
    The Transition also carries the step claims the burns verify (tr.claims: (image, journal))."""
    raw, (s, *_, honoured, da, wds) = encode(bid, st, old_value, seq, b)
    out = native(raw)
    if not out["ok"]:
        raise BatchRejected(out["error"])
    T_, da_, payouts = (bytes.fromhex(out[k]) for k in ("t_rest", "da", "payouts"))
    num_ = lambda a, z: int.from_bytes(T_[a:z], "little")  # noqa: E731
    tr = Transition(T_[0:32], T_[32:64], num_(64, 72), num_(72, 80), num_(80, 84), T_[84:116], T_[116:148],
                    T_[148:180], num_(180, 188), da_, T_[220:252], parse_payouts(payouts),
                    b"".join(d for _, _, d in b.deposits), b"".join(q for _, _, q, _ in b.requests),
                    ["honoured" if h else "rejected" for h in out["honoured"]])
    tr.claims = [(bytes.fromhex(i), bytes.fromhex(j)) for i, j in out["claims"]]
    tr.raw = raw
    assert tr.T_rest() == T_ and tr.th().hex() == out["th"]
    assert out["honoured"] == honoured and da_ == da and tr.old_root == st.root()[0] and tr.new_root == s.root()[0], \
        "plan diverged"
    assert tr.payouts == wds and s.value == tr.new_value
    return s, tr


def apply_da(s, bid, deps, bonds, da, beneficiary, value):
    """Replay one settlement (users' recovery path): deps [(outpoint36, amount, dep)] are S's deposit inputs, bonds
    the request inputs' amounts, da and beneficiary from S's witness. Returns the new state."""
    old = s.root_obj()
    s = s.copy()
    n, o = read_varint(da, 0)
    nfs = [(da[o + 48 * k:o + 48 * k + 16], da[o + 48 * k + 16:o + 48 * k + 48]) for k in range(n)]
    m, o = read_varint(da, o + 48 * n)
    burned = [(int.from_bytes(da[o + 6 * k:o + 6 * k + 4], "little"), int.from_bytes(da[o + 6 * k + 4:o + 6 * k + 6], "little"))
              for k in range(m)]
    assert o + 6 * m == len(da), "DA blob"
    for i, c in nfs:
        s.nf.insert(pad(i), c, beneficiary)
    for op, amount, dep in deps:
        s.add_mint(op, amount, dep[32:64])
    if sum(bonds):
        s.add_mint(bytes(36), sum(bonds), beneficiary)
    for loc, idx in burned:
        s.burn.insert(coin_key(1, loc, idx))
    s.advance(bid, old)
    s.value = value
    return s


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


# ---------------------------------------------------------------------------
# Client steps (zkproof/csv/src/step.rs)
@dataclass
class Held:
    """A label its holder can spend: kind "state" | "coin" | "fee", its slot and path in its step's out tree (the
    path is all a receiver gets of the tree). For a state: the essence; a coin: address, amount, idx and the address
    randomness; a fee: amount and randomness. A state its wallet made keeps its transaction (body: mode, nk_in,
    in_label, fee, coins, rand) and the opening of the root it worked against, for a no-op."""
    kind: str
    partial: Partial
    slot: int
    path: list
    essence: Essence = None
    addr: bytes = ZERO
    amount: int = 0
    idx: int = 0
    rand: bytes = ZERO
    body: tuple = None
    r_open: Root = None

    @property
    def label(self):
        if self.kind == "state":
            return state_label(self.essence, self.partial)
        if self.kind == "coin":
            return coin_label(self.addr, self.amount, self.idx, self.partial)
        return fee_label(self.amount, self.partial)

    @property
    def out_root(self):
        return fold(self.label, self.slot, self.path)


@dataclass
class Mint:
    outpoint: bytes
    amount: int
    rand: bytes
    m: int


def finalized(st, p):
    loc = st.nf.index.get(pad(p.id))
    return loc is not None and st.nf.open[loc][3] == tx_commitment(p.tx_hash) and st.in_history(p.r_init)


def coins_enc(coins):
    return u32(len(coins)) + b"".join(i.to_bytes(2, "little") + a + u64(v) for i, a, v in coins)


@dataclass
class Step:
    """One transaction, as its sender builds it: the base (("new", A) | ("state", Held) | ("noop", (links, B))), the
    inputs (Held coins and fees, Mints), the next nullifier key, the coins (idx, address, amount), the fee and the
    randomness. A no-op's links are its sender's states from the one it spends back, each with its body and r_open;
    B is the state the last link's transaction spent (Held), or None if it created the account."""
    base: tuple
    ins: list
    nk_new: bytes
    coins: list
    fee: int
    rand: bytes


def _spend(sp, key, touched):
    """Insert key into the spent set; a key already there (a coin spent twice: an input the program refuses) gets
    the leaf that holds it as its "low" leaf."""
    if sp.holds(key):
        low = sp.index[key]
        touched.add(low)
        return low
    low, new = sp.insert(key)
    touched.update((low, new))
    return low


def step_input(image, st, a, spent, step):
    """The step's program input against st's current root, and what it outputs: (raw, essence, partial, its output
    tree (`out_tree`), new spent set, the out roots it verifies). spent: the spent set (IdxTree, not modified) of the state the step starts
    from: the base's, or for a no-op B's (an empty set if the chain starts with the account's creation)."""
    r = st.root_obj()
    rh = r.hash()
    out = image + r.enc()
    verified = []
    nf_t, log_t, mint_t = set(), set(), set()

    def seen(h):
        if h.out_root not in verified:
            verified.append(h.out_root)

    def fin(p):
        """id ↦ H(tx_hash) in st's nullifier tree (its path goes to the multi-proof)."""
        loc = st.nf.index[pad(p.id)]
        l = st.nf.open[loc]
        assert l[3] == tx_commitment(p.tx_hash), "not finalized"
        nf_t.add(loc)
        return u32(loc) + l[0] + l[1] + u32(l[2]) + l[3] + l[4], loc

    def pre(r_init):
        """r_init in st's history: the root itself, or a log leaf (a root outside the history claims leaf 0, an input
        the program must refuse, for the tests)."""
        if r_init == rh:
            return b"\x00"
        k = st.epoch_of.get(r_init, 0)
        log_t.add(k)
        return b"\x01" + u32(k)

    kind, base = step.base
    if kind == "new":
        out += bytes([MODE_NEW]) + base
        mode, nk_in, in_label, bal0 = MODE_NEW, base, ZERO, 0
    elif kind == "state":
        seen(base)
        out += bytes([MODE_STATE]) + base.essence.enc() + base.partial.enc() + b"".join(base.path)
        out += fin(base.partial)[0] + pre(base.partial.r_init)
        mode, nk_in, in_label, bal0 = MODE_STATE, base.essence.nk, base.label, base.essence.bal
    else:
        links, b0 = base
        top = links[0]
        seen(top)
        out += bytes([MODE_NOOP]) + top.essence.enc() + top.partial.enc() + b"".join(top.path) + u32(len(links))
        for j, h in enumerate(links):
            if j:
                out += h.essence.enc() + h.partial.enc()
            tm, t_nk, t_in, t_fee, t_coins, t_rand = h.body
            out += bytes([tm]) + t_nk + t_in + u64(t_fee) + coins_enc(t_coins) + t_rand + h.r_open.enc()
            if h.r_open.epoch < r.epoch:
                out += b"\x01" + st.roots[h.r_open.epoch]
                log_t.add(h.r_open.epoch)
            else:
                out += b"\x00"
            out += fin(h.partial)[0]
        if b0 is None:
            out += b"\x00"
            bal0 = 0
        else:
            out += b"\x01" + b0.essence.enc() + b0.partial.enc() + fin(b0.partial)[0] + pre(b0.partial.r_init)
            bal0 = b0.essence.bal
        mode, nk_in, in_label = MODE_NOOP, top.essence.nk, top.label
    sp = spent.copy()
    ins_enc, touched, total = [], set(), bal0
    for i in step.ins:
        if isinstance(i, Mint):
            low = _spend(sp, coin_key(2, i.m, 0), touched)
            ins_enc.append(b"\x03" + i.outpoint + u64(i.amount) + i.rand + u32(i.m) + u32(low))
            mint_t.add(i.m)
            total += i.amount
            continue
        seen(i)
        f, loc = fin(i.partial)
        low = _spend(sp, coin_key(1, loc, i.idx if i.kind == "coin" else FEE_IDX), touched)
        pe = pre(i.partial.r_init)
        if i.kind == "coin":
            ins_enc.append(b"\x01" + u64(i.amount) + i.idx.to_bytes(2, "little") + i.partial.enc() + i.rand
                           + b"".join(i.path) + f + pe + u32(low))
        else:
            ins_enc.append(b"\x02" + u64(i.amount) + i.partial.enc() + i.rand + b"".join(i.path) + f + pe + u32(low))
        total += i.amount
    lv, sib = spent.witness(touched)
    out += idx_leaves_enc(lv) + sibs_enc(sib) + u32(len(ins_enc)) + b"".join(ins_enc)
    out += step.nk_new + coins_enc(step.coins) + u64(step.fee) + step.rand
    for t, touched_ in ((st.nf.t, nf_t), (st.log, log_t), (st.mint, mint_t)):
        out += sibs_enc(t.witness(touched_) if touched_ else [])
    # (a negative balance only in inputs the program must refuse)
    e = Essence(a, max(0, total - step.fee - sum(v for _, _, v in step.coins)), step.nk_new, sp.root(), sp.count)
    th = tx_hash(rh, mode, nk_in, in_label, e, step.fee, step.coins, step.rand)
    p = Partial(th, id16(nk_in), rh)
    labels = [None] * (1 << OUT_DEPTH)
    labels[0] = state_label(e, p)
    if step.fee:
        labels[1] = fee_label(step.fee, p)
    for i, addr, v in step.coins:
        if 0 <= i < MAX_COINS:
            labels[2 + i] = coin_label(addr, v, i, p)
    return out, e, p, out_tree(labels, step.rand), sp, verified


def run_step(raw):
    """Run a step natively (`csv/examples/csv_step.rs`); returns its JSON result."""
    return _run("csv_step", raw)
