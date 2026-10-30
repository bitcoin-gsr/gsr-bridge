"""2c: residual of I-1 - identical (pk, bal, nonce) leaves at two indices share one exit_owner signature."""
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[4] / "bridge"))
import covenants
import ledger
import transactions
from gsrlib import sha, measure_txs
from transactions import Utxo

D = 8
bid = sha(b"review2c-bid-c")
A = covenants.key("2c alice")
tree = ledger.AccountTree(D)
tree.set(0, A[1], 5000, 2)
tree.set(5, A[1], 5000, 2)
h, s = tree.root()
fz = transactions.FrozenPool(bid, tree, {(D, 0): Utxo(sha(b"2c-c").hex(), 0, s, bytes(covenants.f_spk(bid, h, D)))})
dest = b"\x00\x14" + b"\x55" * 20
E0, E0s, _ = transactions.exit_owner_tx(fz, 0, A[0], dest, 400)
E5, E5s, _ = transactions.exit_owner_tx(fz, 5, A[0], dest, 400)
sig0 = E0.wit.vtxinwit[0].scriptWitness.stack[0]
E5.wit.vtxinwit[0].scriptWitness.stack[0] = sig0          # reuse the signature made for index 0
print([r.get("error", "pass") for r in measure_txs([(E0, E0s), (E5, E5s)])])
