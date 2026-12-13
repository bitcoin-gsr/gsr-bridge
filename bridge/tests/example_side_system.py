"""An example side system for the bridge's own tests (docs/INTERFACE.md): balances keyed by 32-byte accounts, no
transfers.

- State: `(account ‖ balance u64)*`, sorted, no zero balances. `root = H(state)`; the DA blob is the whole state.
- Deposits credit their recipient.
- A request is `bid ‖ refund_h ‖ account ‖ amount u64` (REQ_LEN = 104; the bridge's refund field, then the side
  system's own). It is honoured, paid to `5120 ‖ account`, if `DUST ≤ amount ≤ balance`, otherwise rejected. Every
  bond goes to the beneficiary.

`run` is the program. With the stand-in verifier nothing proves it; the oracle signs whatever pi it is given.
Not a usable side system: anyone can force any account's withdrawal (to that account's own key).
"""
import covenants  # noqa: F401  (puts gsrlib on sys.path)
from gsrlib import sha, u64
from transactions import DUST, Transition, payouts_blob, record

REQ_LEN = 104


def state_bytes(bal):
    return b"".join(k + u64(v) for k, v in sorted(bal.items()) if v)


def root(bal):
    return sha(state_bytes(bal))


def make_request(bid, account, amount, refund_spk=None):
    """refund_spk: where an unsettled request's bond goes back to (default: the account's own P2TR output)."""
    return bid + sha(refund_spk or b"\x51\x20" + account) + account + u64(amount)


def run(bid, bal, seq, deposits, requests, beneficiary):
    """deposits, requests: [(outpoint36, amount, record)]. Returns (new balances, Transition, request results)."""
    old_value = sum(bal.values())
    nb = dict(bal)
    for _, amount, dep in deposits:
        nb[dep[32:64]] = nb.get(dep[32:64], 0) + amount
    payouts, results = [], []
    for _, bond, req in requests:
        acct, amount = req[64:96], int.from_bytes(req[96:104], "little")
        ok = len(req) == REQ_LEN and req[:32] == bid and DUST <= amount <= nb.get(acct, 0)
        if ok:
            nb[acct] -= amount
            payouts.append((amount, b"\x51\x20" + acct))
        results.append(ok)
        nb[beneficiary] = nb.get(beneficiary, 0) + bond
    nb = {k: v for k, v in nb.items() if v}
    wd_total = sum(a for a, _ in payouts)
    tr = Transition(root(bal), root(nb), old_value, sum(nb.values()), seq,
                    sha(b"".join(record(*d) for d in deposits)), sha(b"".join(record(*r) for r in requests)),
                    sha(payouts_blob(payouts)) if payouts else bytes(32), wd_total, state_bytes(nb), beneficiary,
                    payouts, b"".join(d for _, _, d in deposits), b"".join(r for _, _, r in requests))
    assert tr.new_value == old_value + sum(a for _, a, _ in deposits) + sum(b for _, b, _ in requests) - wd_total
    return nb, tr, results
