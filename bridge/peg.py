"""gsr-bridge/v1 framework records: the deposit and request records (SPEC §4.4, §4.5), the payout collation (§6),
the public input T_rest and pi (§4.6), and the stand-in prover. A side-system module's program returns a
Transition; the settlement binds it through pi.
"""
from dataclasses import dataclass

from covlib import u32, u64, ORACLE_SK, DEP_LEN, REQ_LEN
from gsrlib import sha, sign_schnorr

DUST = 330                 # P2TR dust threshold; also used for P2WPKH/P2WSH payouts


def make_request(bid, sk, pk, amount, nonce, dest, idx):
    """idx is the account the request debits; it follows the signature (the request UTXO commits to it)."""
    body = bid + pk + u64(amount) + u32(nonce) + bytes([len(dest)]) + dest.ljust(34, b"\x00")
    sig = sign_schnorr(sk, sha(b"gsr-bridge/v1/request" + body), aux=bytes(32))
    req = body + sig + u32(idx)
    assert len(req) == REQ_LEN, len(req)
    return req


def make_dep(bid, recipient_pk, refund_pk, R):
    d = bid + recipient_pk + refund_pk + u32(R)
    assert len(d) == DEP_LEN
    return d


# ---------------------------------------------------------------------------
# Withdrawal payouts
def parse_payouts(blob):
    """S's payout outputs from their OP_TX collation `(amount u64 ‖ spk_len u8 ‖ spk)*` (SPEC §6)."""
    outs, off = [], 0
    while off < len(blob):
        n = blob[off + 8]
        outs.append((int.from_bytes(blob[off:off + 8], "little"), blob[off + 9:off + 9 + n]))
        off += 9 + n
    return outs


# ---------------------------------------------------------------------------
# Program results
class BatchRejected(Exception):
    pass


@dataclass
class Transition:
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
    request_results: list

    def T_rest(self):
        return (self.old_root + self.new_root + u64(self.old_value) + u64(self.new_value) + u32(self.seq)
                + self.dep_hash + self.req_hash + self.wd_hash + u64(self.wd_total) + sha(self.da) + self.beneficiary)

    def th(self):
        return sha(self.T_rest())


def pi_of(bid, th):
    return sha(bid + th)


def prove(pi):
    """Stand-in STARK prover: sign pi with the oracle key."""
    return sign_schnorr(ORACLE_SK, pi, aux=bytes(32))
