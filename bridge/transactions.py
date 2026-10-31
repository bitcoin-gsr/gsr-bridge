"""Transaction builders for gsr-bridge/v1 and a Bridge object that tracks the head.

All builders return (tx, spent_outputs). They work offline (the vector runner
validates scripts against the given spent outputs) and live (broadcast).
"""
from dataclasses import dataclass, field

import covenants
from covenants import u32, u64
from gsrlib import (CTransaction, CTxIn, CTxInWitness, CTxOut, COutPoint, LEAF_VERSION_0XC2, TaprootSignatureHash,
                    keypath_sign, leaf_witness, num, p2tr_key_spk, sha, sign_schnorr, taproot_construct)
import accounts
import peg

NONFINAL = 0xfffffffe


@dataclass
class Utxo:
    txid: str
    vout: int
    value: int
    spk: bytes

    @property
    def outpoint36(self):
        return bytes.fromhex(self.txid)[::-1] + u32(self.vout)

    def txout(self):
        return CTxOut(self.value, self.spk)


def mk(inputs, outputs, locktime=0, version=2):
    tx = CTransaction()
    tx.version, tx.nLockTime = version, locktime
    tx.vin = [CTxIn(COutPoint(int(u.txid, 16), u.vout), nSequence=s) for u, s in inputs]
    tx.vout = [CTxOut(a, bytes(s)) for a, s in outputs]
    tx.wit.vtxinwit = [CTxInWitness() for _ in inputs]
    return tx


def nowit(tx):
    return tx.serialize_without_witness()


def input_utxo(tx, spent, i):
    """The coin spent by input i (to give a sponsor coin back after a rejected transaction)."""
    return Utxo("%064x" % tx.vin[i].prevout.hash, tx.vin[i].prevout.n, spent[i].nValue, bytes(spent[i].scriptPubKey))


def utxo_of(tx, vout):
    return Utxo(tx.txid_hex, vout, tx.vout[vout].nValue, bytes(tx.vout[vout].scriptPubKey))


def script_sighash(tx, spent, idx, info, leaf):
    return TaprootSignatureHash(tx, spent, 0, idx, scriptpath=True, leaf_script=info.leaves[leaf].script,
                                leaf_ver=LEAF_VERSION_0XC2, codeseparator_pos=0xffffffff)


def gp_pieces(G):
    """Grandparent pieces (SPEC §4.3): g_head5, g_ins, g_nout, g_out0, g_rest."""
    s = nowit(G)
    n_in = s[4]
    assert n_in < 0xfd
    ins_end = 5 + 41 * n_in
    for i in range(n_in):
        assert s[5 + 41 * i + 36] == 0, "grandparent input with scriptSig"
    return [s[:5], s[5:ins_end], s[ins_end:ins_end + 1], s[ins_end + 1:ins_end + 44], s[ins_end + 44:]]


class Wallet:
    """Key-path P2TR coins of one key, used as sponsors and funding."""

    def __init__(self, label):
        self.sk, self.pk = covenants.key(label)
        self.spk = p2tr_key_spk(self.pk)
        self.coins = []

    def take(self, min_value=0):
        for i, c in enumerate(self.coins):
            if c.value >= min_value:
                return self.coins.pop(i)
        raise RuntimeError("wallet empty")

    def sign_input(self, tx, spent, idx):
        tx.wit.vtxinwit[idx].scriptWitness.stack = [keypath_sign(tx, spent, idx, self.sk, self.pk)]


def finalize(tx, spent, wallet, sponsor_idx, feerate, witness_fn):
    """Fill covenant witnesses (witness_fn), size the fee, set the change (last output), sign the sponsor."""
    witness_fn(tx)
    wallet.sign_input(tx, spent, sponsor_idx)
    vsize = tx.get_vsize()
    fee = max(int(vsize * feerate) + 1, 200)
    total_in = sum(o.nValue for o in spent)
    fixed_out = sum(o.nValue for o in tx.vout[:-1])
    tx.vout[-1].nValue = total_in - fixed_out - fee
    assert tx.vout[-1].nValue >= 330, "sponsor too small"
    witness_fn(tx)
    wallet.sign_input(tx, spent, sponsor_idx)
    return tx


@dataclass
class Head:
    state: bytes
    utxo: Utxo
    P: object          # tx that created this head
    G: object          # tx that created the head P spent (None if P is genesis)
    gstate: bytes      # state of the head G created (b"" if base case)
    tree: object
    seq: int
    born: int          # height the builder was given when the head was created (informational; timers are relative)


class Prover:
    """A shared prover (Q13): it funds a VSPK output (G_v) and spends it in a verifier transaction V, whose one
    aggregation proof certifies the claims of several settlements; V pays each a certificate."""

    def __init__(self, label="prover"):
        self.sk, self.pk = covenants.key(label)

    def funding_tx(self, funder, value, feerate=1.0):
        """G_v: output 0 = VSPK(prover_pk)."""
        coin = funder.take(value + 2000)
        tx = mk([(coin, 0xffffffff)], [(value, covenants.vspk(self.pk)), (0, funder.spk)])
        spent = [coin.txout()]
        finalize(tx, spent, funder, 0, feerate, lambda t: None)
        return tx, spent

    def verifier_tx(self, gv_tx, claims, change_spk, feerate=1.0, osig=None, proof=None):
        """V: G_v's output 0 in, a certificate per claim (h, cert_root) and the change out. osig: the stand-in proof
        (default: the oracle's signature over the journal digest). proof: the aggregation receipt's proof items, for
        V's leaves around the real verifier (covenants.use_shared_verifier)."""
        m = len(claims)
        assert m in covenants.VERIFY_MS, m
        leaf = f"verify{m}"
        vs = utxo_of(gv_tx, 0)
        info = covenants.v_info(self.pk)
        bottom = proof if proof is not None else [osig or peg.prove(sha(b"".join(h for h, _ in claims)))]
        tx = mk([(vs, 0xffffffff)], [*[(covenants.CERT_VALUE, covenants.cert_spk(h, r)) for h, r in claims], (0, change_spk)])
        spent = [vs.txout()]

        def wit(t):
            psig = sign_schnorr(self.sk, script_sighash(t, spent, 0, info, leaf), aux=bytes(32))
            t.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, leaf, *bottom, psig, *[x for c in claims for x in c],
                                                                 self.pk)
        wit(tx)
        tx.vout[-1].nValue = vs.value - covenants.CERT_VALUE * m - max(int(tx.get_vsize() * feerate) + 1, 200)
        wit(tx)
        return tx, spent


class Bridge:
    def __init__(self, D, T_op, T_freeze, K, operator_label="operator"):
        self.D, self.T_op, self.T_freeze, self.K = D, T_op, T_freeze, K
        self.op_sk, self.op_pk = covenants.key(operator_label)
        self.config = None
        self.bid = None
        self.head = None
        self.history = []          # DA blobs
        self.frozen = None

    # ------------------------------------------------------------------
    def genesis(self, creator, tree, height=0, feerate=1.0):
        """creator: Wallet whose first coin is the genesis outpoint. Head value = tree.total().
        T_op and T_freeze are relative to the head's confirmation (CSV), so they count from genesis."""
        gen = creator.take(tree.total() + 5000)
        self.config = covenants.make_config(gen.txid, gen.vout, self.op_pk, self.T_op, self.T_freeze, self.K, self.D)
        self.bid = sha(self.config)
        st = covenants.head_state(self.bid, tree.root()[0], 0)
        info = covenants.head_info(st)
        # the initial leaves are published in the genesis transaction (OP_RETURN), so the whole history is on chain
        self.genesis_da = covenants.MODULE.genesis_blob(tree)
        opret = bytes([0x6a]) + (bytes([0x4c, len(self.genesis_da)]) if len(self.genesis_da) < 256 else
                                 bytes([0x4d]) + len(self.genesis_da).to_bytes(2, "little")) + self.genesis_da
        tx = mk([(gen, 0xffffffff)], [(tree.total(), info.scriptPubKey), (0, opret), (0, creator.spk)])
        spent = [gen.txout()]
        finalize(tx, spent, creator, 0, feerate, lambda t: None)
        self.head = Head(st, utxo_of(tx, 0), tx, None, b"", tree, 0, height)
        return tx, spent

    def head_info(self):
        return covenants.head_info(self.head.state)

    def lineage_items(self):
        h = self.head
        if h.G is None:
            return [nowit(h.P), b"", b"", b"", b"", b"", b""]
        return [nowit(h.P), *gp_pieces(h.G), h.gstate]

    # ------------------------------------------------------------------
    def deposit_tx(self, user, recipient_pk, amount, R, feerate=1.0, bid=None):
        dep = peg.make_dep(bid or self.bid, recipient_pk, user.pk, R)
        coin = user.take(amount + 2000)
        tx = mk([(coin, 0xffffffff)], [(amount, covenants.dep_spk(dep)), (0, user.spk)])
        spent = [coin.txout()]
        finalize(tx, spent, user, 0, feerate, lambda t: None)
        return tx, spent, dep

    def request_tx(self, user, l2_sk, l2_pk, amount, nonce, dest, bond, feerate=1.0, idx=None):
        """idx defaults to l2_pk's account in the current head (0xffffffff: none, the program rejects it)."""
        t = self.head.tree
        if idx is None:
            idx = t.by_pk[l2_pk] if l2_pk in t.by_pk and t.by_pk[l2_pk] in t.leaves else 0xffffffff
        return self.request_raw_tx(user, peg.make_request(self.bid, l2_sk, l2_pk, amount, nonce, dest, idx), bond, feerate)

    def request_raw_tx(self, user, req, bond, feerate=1.0):
        """A request UTXO for a record the module built (REQ_LEN bytes)."""
        coin = user.take(bond + 2000)
        tx = mk([(coin, 0xffffffff)], [(bond, covenants.req_spk(req)), (0, user.spk)])
        spent = [coin.txout()]
        finalize(tx, spent, user, 0, feerate, lambda t: None)
        return tx, spent, req

    def refund_tx(self, dep_utxo, dep, refund_wallet, R, feerate=1.0):
        info = covenants.dep_info(dep)
        tx = mk([(dep_utxo, R)], [(dep_utxo.value - 500, refund_wallet.spk)])
        spent = [dep_utxo.txout()]
        sig = sign_schnorr(refund_wallet.sk, script_sighash(tx, spent, 0, info, "refund"), aux=bytes(32))
        tx.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "refund", sig, dep)
        return tx, spent

    def req_refund_tx(self, req_utxo, req, l2_sk, dest_spk, age=None, feerate=1.0):
        """Requester takes the bond back after 2K blocks (signed with the L2 key in req)."""
        info = covenants.req_info(req)
        age = 2 * self.K if age is None else age
        tx = mk([(req_utxo, age)], [(0, dest_spk)])
        spent = [req_utxo.txout()]

        def wit(t):
            sig = sign_schnorr(l2_sk, script_sighash(t, spent, 0, info, "refund"), aux=bytes(32))
            t.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "refund", sig, self.config, req)
        wit(tx)
        tx.vout[0].nValue = req_utxo.value - max(int(tx.get_vsize() * feerate) + 1, 200)
        wit(tx)
        return tx, spent

    # ------------------------------------------------------------------
    def proof_items(self, tr):
        """Witness items of STARK_VERIFY for this transition. Stand-in: the oracle's signature over pi."""
        return [peg.prove(peg.pi_of(self.bid, tr.th()))]

    # ------------------------------------------------------------------
    def claim(self, tr):
        """The settlement's claim for the shared verifier (Q13)."""
        return covenants.claim(peg.pi_of(self.bid, tr.th()))

    def settle_tx(self, tr, dep_utxos, req_utxos, sponsor_wallet, height, mode="op", feerate=1.0, new_tree=None,
                  head_nseq=None, proof=None, cert=None):
        """settle_any spends the head with nSequence = T_op (CSV, relative to the head's confirmation).
        proof: the verifier's witness items (default: self.proof_items(tr)).
        cert: (V, G_v, vout, prover_pk) to settle with a certificate of the shared verifier instead (Q13); it is spent
        just before the sponsor."""
        h = self.head
        proof = [] if cert else self.proof_items(tr) if proof is None else proof
        sponsor = sponsor_wallet.take(20_000)
        outs = []
        new_state = covenants.head_state(self.bid, tr.new_root, h.seq + 1)
        new_info = covenants.head_info(new_state)
        outs.append((tr.new_value, new_info.scriptPubKey))
        outs += tr.payouts
        outs.append((0, sponsor_wallet.spk))
        head_seq = head_nseq if head_nseq is not None else self.T_op if mode == "any" else NONFINAL
        ins = [(h.utxo, head_seq)] + [(u, NONFINAL) for u in dep_utxos] + [(u, NONFINAL) for u in req_utxos] + \
              ([(utxo_of(cert[0], cert[2]), NONFINAL)] if cert else []) + [(sponsor, NONFINAL)]
        tx = mk(ins, outs, locktime=height)
        spent = [u.txout() for u, _ in ins]
        info = self.head_info()
        th = tr.th()
        pi = peg.pi_of(self.bid, th)
        hstate = h.state
        leaf = "settle_" + mode + ("_shared" if cert else "")
        vitems = [nowit(cert[0]), *gp_pieces(cert[1]), cert[3]] if cert else []

        def wit(t):
            items = [tr.da, tr.req_blob, tr.dep_blob, tr.beneficiary, num(tr.wd_total), tr.wd_hash, tr.new_root,
                     *vitems, *self.lineage_items(), self.config, hstate]
            if mode == "op":
                items = [sign_schnorr(self.op_sk, pi, aux=bytes(32))] + items
            t.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, leaf, *proof, *items)
            if cert:
                t.wit.vtxinwit[len(ins) - 2].scriptWitness.stack = leaf_witness(
                    covenants.cert_info(covenants.claim(pi)), "with_head", hstate, self.bid, th)
            for j, u in enumerate(dep_utxos):
                dep = tr.dep_blob[covenants.DEP_LEN * j:covenants.DEP_LEN * (j + 1)]
                t.wit.vtxinwit[1 + j].scriptWitness.stack = leaf_witness(covenants.dep_info(dep), "collect", hstate, dep)
            for j, u in enumerate(req_utxos):
                req = tr.req_blob[covenants.REQ_LEN * j:covenants.REQ_LEN * (j + 1)]
                t.wit.vtxinwit[1 + len(dep_utxos) + j].scriptWitness.stack = leaf_witness(covenants.req_info(req), "with_head",
                                                                                         hstate, req)
        finalize(tx, spent, sponsor_wallet, len(ins) - 1, feerate, wit)
        return tx, spent, (new_state, new_tree, height)

    def advance(self, S, new_state, new_tree, height):
        h = self.head
        self.head = Head(new_state, utxo_of(S, 0), S, h.P, h.state, new_tree, h.seq + 1, height)

    # ------------------------------------------------------------------
    def freeze_timeout_tx(self, sponsor_wallet, height, feerate=1.0, head_nseq=None):
        """Head input nSequence = T_freeze (CSV: T_freeze blocks since the last settlement)."""
        h = self.head
        sponsor = sponsor_wallet.take(5_000)
        fst = covenants.MODULE.fstate(self.bid, h.tree.root()[0], self.D)
        f = covenants.MODULE.f_spk(self.bid, h.tree.root()[0], self.D)
        hs = self.T_freeze if head_nseq is None else head_nseq
        tx = mk([(h.utxo, hs), (sponsor, NONFINAL)], [(h.utxo.value, f), (0, sponsor_wallet.spk)], locktime=height)
        spent = [h.utxo.txout(), sponsor.txout()]
        info = self.head_info()

        def wit(t):
            t.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "freeze_timeout", self.config, h.state)
        finalize(tx, spent, sponsor_wallet, 1, feerate, wit)
        return tx, spent, fst

    def freeze_request_tx(self, req_utxo, req, sponsor_wallet, age, feerate=1.0, version=2):
        h = self.head
        sponsor = sponsor_wallet.take(5_000)
        fst = covenants.MODULE.fstate(self.bid, h.tree.root()[0], self.D)
        f = covenants.MODULE.f_spk(self.bid, h.tree.root()[0], self.D)
        # out1 returns the request UTXO to the request's destination (round-2 review H-1)
        tx = mk([(h.utxo, 0xffffffff), (req_utxo, age), (sponsor, 0xffffffff)],
                [(h.utxo.value, f), (req_utxo.value, req[77:77 + req[76]]), (0, sponsor_wallet.spk)],
                version=version)
        spent = [h.utxo.txout(), req_utxo.txout(), sponsor.txout()]
        info = self.head_info()
        rinfo = covenants.req_info(req)

        def wit(t):
            t.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "freeze_request", *self.lineage_items(), req,
                                                                 self.config, h.state)
            t.wit.vtxinwit[1].scriptWitness.stack = leaf_witness(rinfo, "with_head", h.state, req)
        finalize(tx, spent, sponsor_wallet, 2, feerate, wit)
        return tx, spent, fst


# ---------------------------------------------------------------------------
# Frozen pool: `rescue` (the framework's, any module) and the account-rollup module's exit and split (accounts.py)
@dataclass
class FrozenPool:
    bid: bytes
    tree: object                  # full account tree at freeze (updated by exits)
    utxos: dict = field(default_factory=dict)   # (lvl, i) -> Utxo of a frozen output covering subtree (lvl, i)

    def find(self, idx):
        for (lvl, i), u in self.utxos.items():
            if idx >> lvl == i:
                return lvl, i, u
        raise KeyError(idx)


def exit_tx(fz, idx, l2_sk, dest_spk, fee):
    """Exit signed by the owner, without a sponsor: pays bal - fee to dest_spk; the fee is bal's (SPEC §7.3)."""
    lvl, i, u = fz.find(idx)
    t = fz.tree
    pk, bal, nonce = t.leaves[idx]
    node = t.subtree(lvl, i)[0]
    fst = accounts.fstate(fz.bid, node, lvl)
    info = accounts.f_info(fz.bid, node, lvl)
    path = t.path(idx)[:lvl]
    local = idx - (i << lvl)
    t2 = t.copy()
    t2.set(idx, bytes(32), 0, 0)
    t2.leaves.pop(idx)
    new_node = t2.subtree(lvl, i)[0]
    rem = u.value - bal
    outs = ([(rem, accounts.f_spk(fz.bid, new_node, lvl))] if rem else []) + [(bal - fee, dest_spk)]
    tx = mk([(u, 0xffffffff)], outs)
    spent = [u.txout()]
    msg = sha(accounts.EXIT_TAG + fz.bid + u64(fee) + u64(bal) + u32(nonce) + bytes(dest_spk))
    sig = sign_schnorr(l2_sk, msg, aux=bytes(32))
    tx.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "exit", sig, bytes(dest_spk), num(fee),
                                                          accounts.sibs_blob(path), pk, num(bal), num(nonce), num(local), fst)
    return tx, spent, (lvl, i, t2, rem)


def apply_exit(fz, tx, res):
    lvl, i, t2, rem = res
    fz.tree = t2
    del fz.utxos[(lvl, i)]
    if rem:
        fz.utxos[(lvl, i)] = utxo_of(tx, 0)


def split_tx(fz, lvl, i, sponsor_wallet, feerate=1.0):
    u = fz.utxos[(lvl, i)]
    t = fz.tree
    node = t.subtree(lvl, i)[0]
    (L, sL), (R, sR) = t.subtree(lvl - 1, 2 * i), t.subtree(lvl - 1, 2 * i + 1)
    fst = accounts.fstate(fz.bid, node, lvl)
    info = accounts.f_info(fz.bid, node, lvl)
    sponsor = sponsor_wallet.take(5_000)
    outs = [(s_, accounts.f_spk(fz.bid, h_, lvl - 1)) for h_, s_ in ((L, sL), (R, sR)) if s_]
    tx = mk([(u, 0xffffffff), (sponsor, 0xffffffff)], [*outs, (0, sponsor_wallet.spk)])
    spent = [u.txout(), sponsor.txout()]

    def wit(tt):
        tt.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "split", L, R, num(sL), num(sR), fst)
    finalize(tx, spent, sponsor_wallet, 1, feerate, wit)
    return tx, spent


def rescue_tx(fz, tr, sponsor_wallet, feerate=1.0, proof=None, cert=None, config=None):
    """Rescue (Q11, SPEC §7.4): a batch settled on the whole-tree frozen output by anyone with a proof. tr: the
    program run on fz.tree with seq = 0xffffffff (the module's run_program(bid, fz.tree, F's value, RESCUE_SEQ, batch)).
    Outputs: F' with the remaining value (if any), the payouts, the sponsor's change. proof: the verifier's items
    (default: the stand-in, the oracle's signature over pi).
    cert: (V, G_v, vout, prover_pk) to rescue with a certificate of the shared verifier instead (`rescue_shared`,
    Q13), spent at input 1; config: the bridge's config (it gives CERT_ROOT)."""
    D = fz.tree.D
    u = fz.utxos[(D, 0)]
    node = fz.tree.root()[0]
    fst = covenants.MODULE.fstate(fz.bid, node, D)
    info = covenants.MODULE.f_info(fz.bid, node, D)
    proof = [] if cert else [peg.prove(peg.pi_of(fz.bid, tr.th()))] if proof is None else proof
    sponsor = sponsor_wallet.take(20_000)
    outs = ([(tr.new_value, covenants.MODULE.f_spk(fz.bid, tr.new_root, D))] if tr.new_value else []) + tr.payouts
    ins = [(u, NONFINAL)] + ([(utxo_of(cert[0], cert[2]), NONFINAL)] if cert else []) + [(sponsor, NONFINAL)]
    tx = mk(ins, [*outs, (0, sponsor_wallet.spk)])
    spent = [x.txout() for x, _ in ins]
    th = tr.th()

    def wit(t):
        if cert:
            t.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(
                info, "rescue_shared", tr.da, tr.beneficiary, num(tr.wd_total), tr.wd_hash, tr.new_root, nowit(cert[0]),
                *gp_pieces(cert[1]), cert[3], config, fst)
            t.wit.vtxinwit[1].scriptWitness.stack = leaf_witness(
                covenants.cert_info(covenants.claim(peg.pi_of(fz.bid, th))), "with_frozen", fst, th)
        else:
            t.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "rescue", *proof, tr.da, tr.beneficiary,
                                                                 num(tr.wd_total), tr.wd_hash, tr.new_root, fst)
    finalize(tx, spent, sponsor_wallet, len(ins) - 1, feerate, wit)
    return tx, spent


def apply_rescue(fz, tx, new_tree):
    D = fz.tree.D
    fz.tree = new_tree
    del fz.utxos[(D, 0)]
    if new_tree.root()[1]:
        fz.utxos[(D, 0)] = utxo_of(tx, 0)


def apply_split(fz, lvl, i, tx):
    del fz.utxos[(lvl, i)]
    o = 0
    for c in (2 * i, 2 * i + 1):
        if fz.tree.subtree(lvl - 1, c)[1]:
            fz.utxos[(lvl - 1, c)] = utxo_of(tx, o)
            o += 1

