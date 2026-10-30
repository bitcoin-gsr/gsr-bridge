"""2c: a batch builder flips a forced full-balance request to 'rejected' with a sub-dust credit."""
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[4] / "bridge"))
import covenants
import ledger
from gsrlib import sha, sign_schnorr

bid = sha(b"review2c-bid")
D = 8
V, M, OPB = covenants.key("2c victim"), covenants.key("2c mallory"), covenants.key("2c operator-beneficiary")
t = ledger.AccountTree(D)
t.set(0, V[1], 10_000, 0)
t.set(1, M[1], 10_000, 0)
dest = bytes.fromhex("5120") + b"\x11" * 32
req = ledger.make_request(bid, V[0], V[1], 10_000, 0, dest)   # victim exits her whole balance
rq = (b"\x22" * 36, covenants.REQ_MIN, req)

# control: request alone is honoured
_, tr0 = ledger.run_program(bid, t, 20_000, 0, ledger.Batch(requests=[rq], beneficiary=OPB[1]))
print("control          :", tr0.request_results, "wd_total", tr0.wd_total)

# same batch: mallory -> victim 1 sat, then the forced request
tm = (1, V[1], 1, 0, sign_schnorr(M[0], ledger.transfer_msg(bid, 1, V[1], 1, 0), aux=bytes(32)))
t1, tr1 = ledger.run_program(bid, t, 20_000, 0, ledger.Batch(transfers=[tm], requests=[rq], beneficiary=OPB[1]))
print("same-batch credit:", tr1.request_results, "wd_total", tr1.wd_total,
      "victim leaf", t1.leaves[0][1:], "beneficiary got", t1.leaves[t1.by_pk[OPB[1]]][1])

# two batches: credit first (any earlier batch), request processed later
ta, _ = ledger.run_program(bid, t, 20_000, 0, ledger.Batch(transfers=[tm], beneficiary=OPB[1]))
tb, trb = ledger.run_program(bid, ta, 20_000, 1, ledger.Batch(requests=[rq], beneficiary=OPB[1]))
print("prior-batch credit:", trb.request_results, "wd_total", trb.wd_total)

# before the fix (rule removed) the same request was honoured despite the credit
src = open(__import__("pathlib").Path(__file__).resolve().parents[4] / "bridge/ledger.py").read()
assert "(bal - amount == 0 or bal - amount >= DUST)" in src
