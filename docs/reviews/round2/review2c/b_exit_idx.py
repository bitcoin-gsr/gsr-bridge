"""2c: idx == 0 after the path loop (I-3) at depths 0, 3, 8 for exit and exit_owner; version pin (I-2)."""
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[4] / "bridge"))
import covenants
import ledger
import transactions
from gsrlib import sha, num, measure_txs
from transactions import Utxo

D = 8
bid = sha(b"review2c-bid-b")
sp = transactions.Wallet("2c sponsor")
for k in range(60):
    sp.coins.append(Utxo(sha(b"2c-sp-%d" % k).hex(), 0, 2_000_000, bytes(sp.spk)))
keys = {i: covenants.key(f"2c L2 {i}") for i in (0, 5, 7, 8, 200, 255)}
bals = {0: 1000, 5: 4000, 7: 2500, 8: 7000, 200: 330, 255: 9000}
tree = ledger.AccountTree(D)
for i, b in bals.items():
    tree.set(i, keys[i][1], b, 3 + i)


def frozen_at(lvl, i):
    h, s = tree.subtree(lvl, i)
    u = Utxo(sha(b"2c-f-%d-%d" % (lvl, i)).hex(), 0, s, bytes(covenants.f_spk(bid, h, lvl)))
    return transactions.FrozenPool(bid, tree.copy(), {(lvl, i): u})


cases = []
def add(label, tx, spent, expect):
    cases.append((label, tx, spent, expect))

# exit at depth 8 (root): honest max idx 255, idx + 2^8, idx + 2^31-ish
for idx in (255, 0):
    E, Es, _ = transactions.exit_tx(frozen_at(D, 0), idx, sp)
    add(f"exit d=8 idx={idx}", E, Es, "pass")
E, Es, _ = transactions.exit_tx(frozen_at(D, 0), 7, sp)
E.wit.vtxinwit[0].scriptWitness.stack[-4] = num(7 + (1 << D))
add("exit d=8 idx=7+2^8", E, Es, "fail")
E, Es, _ = transactions.exit_tx(frozen_at(D, 0), 7, sp)
E.wit.vtxinwit[0].scriptWitness.stack[-4] = num(7 + (1 << 30))
add("exit d=8 idx=7+2^30", E, Es, "fail")
# depth 3 subtree (indices 0..7): local 7 honest; local 7+8 = 15 (would alias index 15 / bits above depth)
E, Es, _ = transactions.exit_tx(frozen_at(3, 0), 7, sp)
add("exit d=3 local=7", E, Es, "pass")
E, Es, _ = transactions.exit_tx(frozen_at(3, 0), 7, sp)
E.wit.vtxinwit[0].scriptWitness.stack[-4] = num(15)
add("exit d=3 local=15", E, Es, "fail")
# depth 3 subtree i=1 (indices 8..15): honest local 0 for idx 8
E, Es, _ = transactions.exit_tx(frozen_at(3, 1), 8, sp)
add("exit d=3 (i=1) idx=8 local=0", E, Es, "pass")
# depth 0: single leaf output; idx must be 0
E, Es, _ = transactions.exit_tx(frozen_at(0, 200), 200, sp)
add("exit d=0 local=0", E, Es, "pass")
E, Es, _ = transactions.exit_tx(frozen_at(0, 200), 200, sp)
E.wit.vtxinwit[0].scriptWitness.stack[-4] = num(1)
add("exit d=0 local=1", E, Es, "fail")
# exit_owner at d=0, d=3, d=8
for (lvl, i, idx) in ((0, 255, 255), (3, 0, 5), (D, 0, 8)):
    EO, EOs, _ = transactions.exit_owner_tx(frozen_at(lvl, i), idx, keys[idx][0], b"\x00\x14" + b"\x33" * 20, 300)
    add(f"exit_owner d={lvl} idx={idx}", EO, EOs, "pass")
    EO, EOs, _ = transactions.exit_owner_tx(frozen_at(lvl, i), idx, keys[idx][0], b"\x00\x14" + b"\x33" * 20, 300)
    EO.wit.vtxinwit[0].scriptWitness.stack[-4] = num((idx - (i << lvl)) + (1 << lvl))
    add(f"exit_owner d={lvl} idx bit above depth", EO, EOs, "fail")
    for v in (1, 3):
        EO, EOs, _ = transactions.exit_owner_tx(frozen_at(lvl, i), idx, keys[idx][0], b"\x00\x14" + b"\x33" * 20, 300)
        EO.version = v
        add(f"exit_owner d={lvl} version {v}", EO, EOs, "fail")
# exit_owner: signature must commit to bal and nonce exactly as the leaf hash does
EO, EOs, _ = transactions.exit_owner_tx(frozen_at(D, 0), 5, keys[5][0], b"\x51\x20" + b"\x44" * 32, 0)
add("exit_owner fee=0", EO, EOs, "pass")
EO, EOs, _ = transactions.exit_owner_tx(frozen_at(D, 0), 5, keys[5][0], b"\x51\x20" + b"\x44" * 32, 4000)
add("exit_owner fee=bal", EO, EOs, "pass")
# remaining unsigned fields (locktime / nSequence) — informational
EO, EOs, _ = transactions.exit_owner_tx(frozen_at(D, 0), 5, keys[5][0], b"\x51\x20" + b"\x44" * 32, 300)
EO.nLockTime = 123
EO.vin[0].nSequence = 7
add("exit_owner locktime/nSequence changed", EO, EOs, "pass")

res = measure_txs([(tx, s) for _, tx, s, _ in cases])
ok = True
for (label, tx, s, exp), r in zip(cases, res):
    got = r.get("error", "pass")
    good = (got == "pass") == (exp == "pass")
    ok &= good
    print(f"{'ok' if good else 'XX'} {label:45} {got}")
print("ALL AS EXPECTED" if ok else "MISMATCH")
