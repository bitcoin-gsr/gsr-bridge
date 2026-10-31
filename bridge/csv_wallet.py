#!/usr/bin/env python3
"""Shielded CSV client wallet (docs/notes/shielded-csv.md): one account, its coins, and the steps it proves.

The wallet rebuilds the module root from chain data (`shielded.apply_da`, or a `chain.json` of settlements for the
CLI), proves each of its transactions with `csv-host prove-step` (or only runs it natively, `prover="native"`),
hands the operator the nullifier and the fee label, and the receivers their coins with the receipt. A coin it
receives is final when its receipt verifies under the step image, its nullifier is in the replayed tree and its
root is in the replayed history.

  python3 bridge/csv_wallet.py <wallet.pkl> new <name> <bid-hex> <step-id-hex>
  python3 bridge/csv_wallet.py <wallet.pkl> sync <chain.json>
  python3 bridge/csv_wallet.py <wallet.pkl> address
  python3 bridge/csv_wallet.py <wallet.pkl> balance
  python3 bridge/csv_wallet.py <wallet.pkl> pay <address-hex> <amount> <fee> <out-dir>
  python3 bridge/csv_wallet.py <wallet.pkl> burn <dest-spk-hex> <amount> <fee> <out-dir>
  python3 bridge/csv_wallet.py <wallet.pkl> receive <coin.pkl>
  python3 bridge/csv_wallet.py <wallet.pkl> confirm

chain.json: {"step_id", "vroot", "settlements": [{"bid", "deps": [[outpoint, amount, dep]], "bonds": [..], "da",
"beneficiary", "value"}]} (hex), as the regtest lifecycle writes it from the mined settlements
(bridge/zkproof/build/regtest-shielded/chain.json). `new` draws a random seed; the wallet file holds it.
"""
import hashlib
import json
import os
import pickle
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shielded as S  # noqa: E402
from gsrlib import sha  # noqa: E402
from test_framework.key import compute_xonly_pubkey, sign_schnorr  # noqa: E402

HOST = S.ZK / "target/release/csv-host"
PROOFS = S.ZK / "build/csv-proofs"


def prove_step(raw, receipts, out=None):
    """csv-host prove-step, cached by input: (receipt path, journal, stats)."""
    d = Path(out) if out else PROOFS / hashlib.sha256(raw).hexdigest()[:16]
    if not (d / "journal").exists():
        d.mkdir(parents=True, exist_ok=True)
        (d / "input.bin").write_bytes(raw)
        p = subprocess.run(["/usr/bin/time", "-l", str(HOST), "prove-step", str(d / "input.bin"), str(d), *map(str, receipts)],
                           capture_output=True, text=True)
        (d / "prove.log").write_text(p.stdout + p.stderr)
        if p.returncode:
            raise RuntimeError(f"prove-step failed in {d}: {p.stderr[-1500:]}")
        peak = next((int(x.split()[0]) for x in p.stderr.splitlines() if "peak memory footprint" in x), None)
        st = json.loads((d / "stats.json").read_text())
        st["peak_memory_bytes"] = peak
        (d / "stats.json").write_text(json.dumps(st, indent=1))
    return d / "receipt.bin", bytes.fromhex((d / "journal").read_text()), json.loads((d / "stats.json").read_text())


def verify_receipt(receipt, journal):
    return subprocess.run([str(HOST), "verify-step", str(receipt), journal.hex()], capture_output=True).returncode == 0


class Wallet:
    """One account: nullifier keys sk_i = H(seed ‖ i) (A = the first key's x-only key), the current state label, the
    coins, fees and mints it holds, and the receipt of each step whose labels it holds (by out root)."""

    def __init__(self, name, bid, image, prover="real", seed=None):
        self.name, self.bid, self.image, self.prover = name, bid, image, prover
        self.seed = seed             # 32 random bytes (the CLI); None derives everything from the name (tests only)
        self.k = 0
        self.A = self.key(0)[1]
        self.state = None            # Held "state" (None: no account yet)
        self.spent = S.IdxTree()     # the current state's spent set
        self.held = []               # Held coins and fees
        self.mints = []              # Mint
        self.rands = {}              # address -> randomness
        self.receipts = {}           # out root -> receipt path (real proofs)
        self.pending = None
        self.n_addr = 0
        self.stats = []

    def _derive(self, label):
        return sha(self.seed + label.encode()) if self.seed else sha(f"csv wallet {self.name} {label}".encode())

    def key(self, i):
        sk = self._derive(f"{i}")
        return sk, compute_xonly_pubkey(sk)[0]

    def address(self):
        rand = self._derive(f"address {self.n_addr}")
        self.n_addr += 1
        a = S.address(self.A, rand)
        self.rands[a] = rand
        return a

    # ------------------------------------------------------------------
    def scan(self, st):
        """Pick up the mints (deposits, bonds) to this account's addresses."""
        have = {m.m for m in self.mints}
        for m, (op, amount, addr) in enumerate(st.mints):
            if addr in self.rands and m not in have:
                self.mints.append(S.Mint(op, amount, self.rands[addr], m))

    def receive(self, h, receipt=None):
        """A coin or fee label from its sender (receipt: the sender's step receipt, real proofs)."""
        assert h.kind in ("coin", "fee")
        if h.kind == "coin":
            assert h.addr in self.rands, "not our address"
            h = S.replace(h, rand=self.rands[h.addr])
        if receipt is not None:
            assert verify_receipt(receipt, S.journal(self.image, h.out_root)), "the coin's receipt does not verify"
            self.receipts[h.out_root] = receipt
        self.held.append(h)

    def final(self, st, h):
        return S.finalized(st, h.partial)

    def balance(self, st):
        bal = self.state.essence.bal if self.state and self.final(st, self.state) else 0
        spent = self._spent_keys(st)
        return bal + sum(h.amount for h in self.held if self.final(st, h) and self._key(st, h) not in spent) + \
            sum(m.amount for m in self.mints if S.coin_key(2, m.m, 0) not in spent)

    def _key(self, st, h):
        loc = st.nf.index[S.pad(h.partial.id)]
        return S.coin_key(1, loc, h.idx if h.kind == "coin" else S.FEE_IDX)

    def _spent_keys(self, st):
        return set(self.spent.index)

    # ------------------------------------------------------------------
    def pay(self, st, outs, fee, rand=None, ins=None, out_dir=None):
        """One transaction against st's root: spends the current state (or creates the account) and every final
        coin, fee and mint it holds (or `ins`), pays outs [(address, amount)] and the fee. Returns (nullifier
        (P, sig, c), the receivers' Held coins, the fee's Held label, the step's receipt or None)."""
        assert self.pending is None, "a transaction is in flight"
        assert self.state is None or self.final(st, self.state), "the state is not final"
        spent = self._spent_keys(st)
        if ins is None:
            ins = [h for h in self.held if self.final(st, h) and self._key(st, h) not in spent]
            ins += [m for m in self.mints if S.coin_key(2, m.m, 0) not in spent]
        base = ("new", self.A) if self.state is None else ("state", self.state)
        step = S.Step(base, ins, self.key(self.k + 1)[1], list(outs), fee,
                      rand or self._derive(f"tx {self.k}"))
        return self._prove(st, step, self.spent, ins, out_dir)

    def noop(self, st, out_dir=None):
        """The transaction in flight is void in this history (its root was replaced) but its nullifier was published,
        so the state it spent is gone too: spend its new state in no-op mode, back to the state it spent. The no-op
        spends with the in-flight state's key."""
        pd = self.pending
        assert pd is not None and pd["new"].body is not None and not st.in_history(pd["new"].partial.r_init)
        self.k += 1
        self.pending = None
        step = S.Step(("noop", pd["new"]), [], self.key(self.k + 1)[1], [], 0,
                      self._derive(f"noop {self.k}"))
        spent = pd["spent_before"] if pd["new"].prev is not None else S.IdxTree()
        return self._prove(st, step, spent, [], out_dir)

    def _prove(self, st, step, spent, ins, out_dir):
        raw, e, p, slots, sp, verified = S.step_input(self.image, st, self.A, spent, step)
        out = S.run_step(raw)
        assert out["ok"], out.get("error")
        assert out["out_root"] == S.out_root(slots).hex(), "step outputs differ from the native run"
        receipt = None
        if self.prover == "real":
            receipt, j, stats = prove_step(raw, [self.receipts[r] for r in verified], out_dir)
            assert j.hex() == out["journal"]
            self.stats.append(stats)
            self.receipts[S.out_root(slots)] = receipt
        kind, base = step.base
        sk_in, nk_in = self.key(self.k)
        assert nk_in == (base if kind == "new" else base.essence.nk)
        c = S.tx_commitment(p.tx_hash)
        nullifier = (nk_in, sign_schnorr(sk_in, S.nullify_msg(self.bid, c), aux=bytes(32)), c)
        in_label = S.ZERO if kind == "new" else S.state_label(base.essence, base.partial)
        mode = {"new": S.MODE_NEW, "state": S.MODE_STATE, "noop": S.MODE_NOOP}[kind]
        body = (mode, nk_in, in_label, step.fee, step.coins, step.rand)
        new = S.Held("state", p, slots, 0, essence=e, body=body if kind != "noop" else None,
                      prev=base if kind == "state" else None, r_open=st.root_obj())
        coins = [S.Held("coin", p, slots, 2 + i, addr=a, amount=v, idx=i) for i, (a, v) in enumerate(step.coins)]
        fee = S.Held("fee", p, slots, 1, amount=step.fee) if step.fee else None
        self.pending = dict(new=new, sp=sp, ins=ins, spent_before=spent)
        return nullifier, coins, fee, receipt

    def confirm(self, st):
        """After a settlement: if the transaction in flight is final, it becomes the account's state."""
        if self.pending is None or not S.finalized(st, self.pending["new"].partial):
            return False
        pd = self.pending
        self.prev_spent = pd["spent_before"]
        self.state, self.spent = pd["new"], pd["sp"]
        used = [h for h in pd["ins"] if isinstance(h, S.Held)]
        self.held = [h for h in self.held if h not in used]
        self.k += 1
        self.pending = None
        return True

    def drop_pending(self):
        """The transaction in flight will not be published (e.g. its root was replaced): forget it."""
        self.pending = None


# ---------------------------------------------------------------------------
# CLI
def replay(chain):
    st = S.CsvState(bytes.fromhex(chain["step_id"]), bytes.fromhex(chain["vroot"]))
    for x in chain["settlements"]:
        deps = [(bytes.fromhex(o), a, bytes.fromhex(d)) for o, a, d in x["deps"]]
        st = S.apply_da(st, bytes.fromhex(x["bid"]), deps, x["bonds"], bytes.fromhex(x["da"]),
                        bytes.fromhex(x["beneficiary"]), x["value"])
    return st


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    path, cmd, args = Path(argv[1]), argv[2], argv[3:]
    if cmd == "new":
        w = Wallet(args[0], bytes.fromhex(args[1]), bytes.fromhex(args[2]), seed=os.urandom(32))
        pickle.dump(w, path.open("wb"))
        print(json.dumps({"account": w.A.hex()}))
        return 0
    w = pickle.load(path.open("rb"))
    st = pickle.load((path.parent / (path.stem + ".chain.pkl")).open("rb")) if cmd != "sync" else None
    if cmd == "sync":
        st = replay(json.loads(Path(args[0]).read_text()))
        pickle.dump(st, (path.parent / (path.stem + ".chain.pkl")).open("wb"))
        w.scan(st)
        print(json.dumps({"epoch": st.epoch, "root": st.root()[0].hex(), "confirmed": w.confirm(st)}))
    elif cmd == "address":
        print(w.address().hex())
    elif cmd == "balance":
        print(json.dumps({"balance": w.balance(st), "pending": w.pending is not None}))
    elif cmd in ("pay", "burn"):
        to = bytes.fromhex(args[0]) if cmd == "pay" else S.burn_address(w.bid, bytes.fromhex(args[0]))
        nf, coins, fee, receipt = w.pay(st, [(to, int(args[1]))], int(args[2]))
        out = Path(args[3])
        out.mkdir(parents=True, exist_ok=True)
        pickle.dump({"nullifier": nf, "fee": fee, "receipt": receipt}, (out / "for-operator.pkl").open("wb"))
        pickle.dump({"coin": coins[0], "receipt": receipt}, (out / "coin.pkl").open("wb"))
        print(json.dumps({"nullifier_id": S.id16(nf[0]).hex(), "c": nf[2].hex(), "receipt": str(receipt)}))
    elif cmd == "receive":
        pkg = pickle.load(Path(args[0]).open("rb"))
        w.receive(pkg["coin"], pkg["receipt"])
        print(json.dumps({"final": w.final(st, pkg["coin"])}))
    elif cmd == "confirm":
        print(json.dumps({"confirmed": w.confirm(st)}))
    else:
        print(__doc__)
        return 2
    pickle.dump(w, path.open("wb"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
