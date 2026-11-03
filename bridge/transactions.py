"""Transaction builders for gsr-bridge/v1, the Bridge object that tracks the head, and the side-system interface
(docs/INTERFACE.md): the deposit record, the transition the program proves (T_rest, pi) and the stand-in prover.

All builders return (tx, spent_outputs). They work offline (the vector runner
validates scripts against the given spent outputs) and live (broadcast).
"""
from dataclasses import dataclass

import covenants  # also puts gsrlib on sys.path
from gsrlib import (CTransaction, CTxIn, CTxInWitness, CTxOut, COutPoint, LEAF_VERSION_0XC2, TaprootSignatureHash,
                    keypath_sign, leaf_witness, p2tr_key_spk, sha, sign_schnorr, taproot_construct, u32, u64)

NONFINAL = 0xfffffffe
DUST = 330                 # every payout is at least this (P2TR dust threshold; also used for P2WPKH/P2WSH)


# ---------------------------------------------------------------------------
# Side-system interface (docs/INTERFACE.md)
def make_dep(bid, recipient, refund_spk, R):
    """Deposit record. recipient is the side system's 32 bytes (an account key, a note commitment, ...); after R
    blocks without a settlement the deposit can go back to refund_spk, which the record holds as its SHA-256."""
    d = bid + recipient + sha(refund_spk) + u32(R)
    assert len(d) == covenants.DEP_LEN
    return d


def record(outpoint36, amount, item):
    """One deposit or request as the settlement hashes it into dep_hash or req_hash."""
    return outpoint36 + u64(amount) + item


def payouts_blob(payouts):
    """S's payout outputs as OP_TX collates them: (amount u64 ‖ spk_len u8 ‖ spk)*."""
    return b"".join(u64(a) + bytes([len(s)]) + s for a, s in payouts)


def parse_payouts(blob):
    outs, off = [], 0
    while off < len(blob):
        n = blob[off + 8]
        outs.append((int.from_bytes(blob[off:off + 8], "little"), blob[off + 9:off + 9 + n]))
        off += 9 + n
    return outs


@dataclass
class Transition:
    """What the program proves about one settlement (SPEC §4.6), and the witness data that goes with it."""
    old_root: bytes
    new_root: bytes
    old_value: int
    new_value: int
    seq: int
    dep_hash: bytes
    req_hash: bytes
    wd_hash: bytes
    wd_total: int
    da: bytes
    beneficiary: bytes
    payouts: list                  # [(amount, spk)]: S's outputs 1..k
    dep_blob: bytes
    req_blob: bytes

    def T_rest(self):
        return (self.old_root + self.new_root + u64(self.old_value) + u64(self.new_value) + u32(self.seq)
                + self.dep_hash + self.req_hash + self.wd_hash + u64(self.wd_total) + sha(self.da) + self.beneficiary)

    def th(self):
        return sha(self.T_rest())


def pi_of(bid, th):
    """The proof's journal."""
    return sha(bid + th)


def prove(pi):
    """Stand-in STARK prover: sign pi with the oracle key."""
    return sign_schnorr(covenants.ORACLE_SK, pi, aux=bytes(32))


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


def gp_pieces(G):
    """Grandparent pieces (SPEC §4.3): g_head5, g_ins, g_nout, g_out0, g_rest. The settle leaves check that they
    parse (every input with an empty scriptSig, one-byte counts)."""
    s = nowit(G)
    ins_end = 5 + 41 * s[4]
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


def script_sighash(tx, spent, idx, info, leaf):
    return TaprootSignatureHash(tx, spent, 0, idx, scriptpath=True, leaf_script=info.leaves[leaf].script,
                                leaf_ver=LEAF_VERSION_0XC2, codeseparator_pos=0xffffffff)


class Prover:
    """A shared prover (SPEC §5.1): it funds a VSPK output (G_v) and spends it in a verifier transaction V, whose one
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

    def verifier_tx(self, gv_tx, claims, change_spk, feerate=1.0, proof=None):
        """V: G_v's output 0 in; a certificate per claim (h, cert_root), then the change. proof: the aggregation
        receipt's proof items for V's leaves around a real verifier (covenants.use_shared_verifier); default the
        stand-in, the oracle's signature over the journal digest."""
        m = len(claims)
        assert m in covenants.VERIFY_MS, m
        leaf = f"verify{m}"
        vs = utxo_of(gv_tx, 0)
        info = covenants.v_info(self.pk)
        proof = [prove(sha(b"".join(h for h, _ in claims)))] if proof is None else proof
        tx = mk([(vs, 0xffffffff)], [*[(covenants.CERT_VALUE, covenants.cert_spk(h, r)) for h, r in claims],
                                     (0, change_spk)])
        spent = [vs.txout()]

        def wit(t):
            psig = sign_schnorr(self.sk, script_sighash(t, spent, 0, info, leaf), aux=bytes(32))
            t.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, leaf, *proof, psig,
                                                                 *[x for c in claims for x in c], self.pk)
        wit(tx)
        tx.vout[-1].nValue = vs.value - covenants.CERT_VALUE * m - max(int(tx.get_vsize() * feerate) + 1, 200)
        wit(tx)
        return tx, spent


@dataclass
class Head:
    state: bytes
    utxo: Utxo
    P: object          # tx that created this head
    G: object          # tx that created the head P spent (None if P is genesis)
    gstate: bytes      # state of the head G created (b"" if base case)
    seq: int
    born: int          # height the builder was given when the head was created (informational; timers are relative)
    side: object = None  # the side system's state behind this head's root (opaque to the bridge)


class Bridge:
    def __init__(self, T_op, K, operator_label="operator"):
        self.T_op, self.K = T_op, K
        self.op_sk, self.op_pk = covenants.key(operator_label)
        self.inst = None   # covenants.Instance: the leaves, built once the genesis coin is chosen
        self.bid = None
        self.head = None

    # ------------------------------------------------------------------
    def genesis(self, creator, root, value, da, height=0, feerate=1.0, side=None):
        """creator: Wallet whose first coin of at least value + 5000 is the genesis outpoint. The head holds value;
        da, the side system's initial state, is published in an OP_RETURN, so the whole history is on chain.
        T_op is relative to the head's confirmation (CSV), so it counts from genesis."""
        gen = creator.take(value + 5000)
        self.inst = covenants.Instance(gen.outpoint36, self.op_pk, self.T_op, self.K)
        self.bid = self.inst.bid
        st = covenants.head_state(self.bid, root, 0)
        info = self.inst.head_info(st)
        self.genesis_da = da
        opret = bytes([0x6a]) + (bytes([0x4c, len(da)]) if len(da) < 256 else
                                 bytes([0x4d]) + len(da).to_bytes(2, "little")) + da
        tx = mk([(gen, 0xffffffff)], [(value, info.scriptPubKey), (0, opret), (0, creator.spk)])
        spent = [gen.txout()]
        finalize(tx, spent, creator, 0, feerate, lambda t: None)
        self.head = Head(st, utxo_of(tx, 0), tx, None, b"", 0, height, side)
        return tx, spent

    def head_info(self):
        return self.inst.head_info(self.head.state)

    def lineage_items(self):
        """P, then the grandparent's pieces and state; for the first settlement, P's own pieces (genesis) and an
        empty state."""
        h = self.head
        return [nowit(h.P), *gp_pieces(h.P if h.G is None else h.G), h.gstate]

    # ------------------------------------------------------------------
    def deposit_tx(self, user, recipient, amount, R, feerate=1.0, bid=None):
        dep = make_dep(bid or self.bid, recipient, user.spk, R)
        coin = user.take(amount + 2000)
        tx = mk([(coin, 0xffffffff)], [(amount, self.inst.dep_spk(dep)), (0, user.spk)])
        spent = [coin.txout()]
        finalize(tx, spent, user, 0, feerate, lambda t: None)
        return tx, spent, dep

    def request_tx(self, user, req, bond, feerate=1.0):
        """req: the side system's request record, bid ‖ refund_h ‖ body (covenants.REQ_LEN bytes)."""
        assert len(req) == covenants.REQ_LEN and req[:32] == self.bid
        coin = user.take(bond + 2000)
        tx = mk([(coin, 0xffffffff)], [(bond, self.inst.req_spk(req)), (0, user.spk)])
        spent = [coin.txout()]
        finalize(tx, spent, user, 0, feerate, lambda t: None)
        return tx, spent

    def _refund(self, utxo, info, rec, refund_spk, sponsor_wallet, age, feerate):
        """Input 0, the deposit or request, goes back in full as output 0 to refund_spk, whose hash rec holds. No
        signature: the sponsor, anyone, pays the fee."""
        sponsor = sponsor_wallet.take(2_000)
        tx = mk([(utxo, age), (sponsor, NONFINAL)], [(utxo.value, refund_spk), (0, sponsor_wallet.spk)])
        spent = [utxo.txout(), sponsor.txout()]

        def wit(t):
            t.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "refund", rec)
        finalize(tx, spent, sponsor_wallet, 1, feerate, wit)
        return tx, spent

    def refund_tx(self, dep_utxo, dep, refund_spk, sponsor_wallet, R, feerate=1.0):
        """After R blocks the deposit goes back to its refund script."""
        return self._refund(dep_utxo, self.inst.dep_info(dep), dep, refund_spk, sponsor_wallet, R, feerate)

    def req_refund_tx(self, req_utxo, req, refund_spk, sponsor_wallet, age=None, feerate=1.0):
        """After 2K blocks the bond goes back to the request's refund script."""
        age = 2 * self.K if age is None else age
        return self._refund(req_utxo, self.inst.req_info(req), req, refund_spk, sponsor_wallet, age, feerate)

    # ------------------------------------------------------------------
    def proof_items(self, tr):
        """Witness items of STARK_VERIFY for this transition. Stand-in: the oracle's signature over pi."""
        return [prove(pi_of(self.bid, tr.th()))]

    def claim(self, tr):
        """This transition's claim for the shared verifier (SPEC §5.1)."""
        return covenants.claim(pi_of(self.bid, tr.th()))

    # ------------------------------------------------------------------
    def settle_tx(self, tr, dep_utxos, req_utxos, sponsor_wallet, height, mode="op", feerate=1.0, side=None,
                  head_nseq=None, req_age=None, proof=None, version=2, cert=None):
        """mode op (operator), any (anyone, head input nSequence = T_op) or forced (anyone, the first request input's
        nSequence = req_age, default K). proof: the verifier's witness items (default: self.proof_items(tr)).
        cert: (V, G_v, vout, prover_pk) to settle with a certificate of a shared verifier transaction instead
        (settle_<mode>_shared, SPEC §5.1); it is spent just before the sponsor."""
        h = self.head
        proof = [] if cert else self.proof_items(tr) if proof is None else proof
        sponsor = sponsor_wallet.take(20_000)
        outs = []
        new_state = covenants.head_state(self.bid, tr.new_root, h.seq + 1)
        new_info = self.inst.head_info(new_state)
        outs.append((tr.new_value, new_info.scriptPubKey))
        outs += tr.payouts
        outs.append((0, sponsor_wallet.spk))
        head_seq = head_nseq if head_nseq is not None else self.T_op if mode == "any" else NONFINAL
        req_seqs = [NONFINAL] * len(req_utxos)
        if mode == "forced" and req_utxos:
            req_seqs[0] = self.K if req_age is None else req_age
        ins = [(h.utxo, head_seq)] + [(u, NONFINAL) for u in dep_utxos] + list(zip(req_utxos, req_seqs)) + \
              ([(utxo_of(cert[0], cert[2]), NONFINAL)] if cert else []) + [(sponsor, NONFINAL)]
        tx = mk(ins, outs, locktime=height, version=version)
        spent = [u.txout() for u, _ in ins]
        info = self.head_info()
        pi = pi_of(self.bid, tr.th())
        hstate = h.state
        DL, RL = covenants.DEP_LEN, covenants.REQ_LEN
        leaf = "settle_" + mode + ("_shared" if cert else "")
        vitems = [nowit(cert[0]), *gp_pieces(cert[1]), cert[3]] if cert else []

        def wit(t):
            items = [tr.da, tr.req_blob, tr.dep_blob, tr.beneficiary, tr.wd_hash, tr.new_root, *vitems,
                     *self.lineage_items(), self.inst.config, hstate, self.inst.head_root]
            if mode == "op":
                items = [sign_schnorr(self.op_sk, pi, aux=bytes(32))] + items
            t.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, leaf, *proof, *items)
            if cert:
                t.wit.vtxinwit[len(ins) - 2].scriptWitness.stack = leaf_witness(
                    self.inst.cert_info(covenants.claim(pi)), "with_head", hstate, covenants.claim(pi))
            for j, u in enumerate(dep_utxos):
                dep = tr.dep_blob[DL * j:DL * (j + 1)]
                t.wit.vtxinwit[1 + j].scriptWitness.stack = leaf_witness(self.inst.dep_info(dep), "collect", hstate, dep)
            for j, u in enumerate(req_utxos):
                req = tr.req_blob[RL * j:RL * (j + 1)]
                t.wit.vtxinwit[1 + len(dep_utxos) + j].scriptWitness.stack = leaf_witness(self.inst.req_info(req), "with_head",
                                                                                         hstate, req)
        finalize(tx, spent, sponsor_wallet, len(ins) - 1, feerate, wit)
        return tx, spent, (new_state, side, height)

    def advance(self, S, new_state, side, height):
        h = self.head
        self.head = Head(new_state, utxo_of(S, 0), S, h.P, h.state, h.seq + 1, height, side)
