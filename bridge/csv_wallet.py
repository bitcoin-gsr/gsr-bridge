#!/usr/bin/env python3
"""Shielded CSV client wallet (docs/notes/shielded-csv.md): one account, its coins, and the steps it proves.

The wallet rebuilds the module root from chain data (`shielded.apply_da`, or for the CLI a `chain.json` that `chain`
builds from the user's own node), proves each of its transactions with `csv-host prove-step` (or only runs it
natively, `prover="native"`), hands the operator the nullifier, the fee label and the receipt, and the receivers
their coins with the receipt. A coin it receives is accepted when its label, recomputed from the coin's fields, is
in the out root the receipt proves under the step image; it is final when its nullifier is in the replayed tree and
its root in the replayed history.

  python3 bridge/csv_wallet.py <wallet.json> new <name> <bid-hex> <step-id-hex> [<seed-hex>]
  python3 bridge/csv_wallet.py <wallet.json> seed
  python3 bridge/csv_wallet.py <wallet.json> chain <genesis-txid> <chain.json> <bitcoin-cli> [<cli-arg>]...
  python3 bridge/csv_wallet.py <wallet.json> sync <chain.json> [<confirmations>]
  python3 bridge/csv_wallet.py <wallet.json> status | address | balance | drop-pending
  python3 bridge/csv_wallet.py <wallet.json> pay <address-hex> <amount> <fee> <out-dir> [all]
  python3 bridge/csv_wallet.py <wallet.json> burn <dest-spk-hex> <amount> <fee> <out-dir>
  python3 bridge/csv_wallet.py <wallet.json> receive <coin.json>
  python3 bridge/csv_wallet.py <wallet.json> noop <out-dir>
  python3 bridge/csv_wallet.py <wallet.json> forced-nullifier <for-operator.json> <refund-xonly-pk-hex>
  python3 bridge/csv_wallet.py <wallet.json> vet <for-operator.json>

`pay` and `burn` write coin.json (for the receiver: the coin and the step's receipt) and for-operator.json (the
nullifier, the fee label, a burn's label and destination, and the receipt). `vet` is the operator's check of a
for-operator.json before it publishes the nullifier. `forced-nullifier` prints the 407-byte request record that
publishes the nullifier without the operator. The wallet file holds the seed, the account's states and coins; the
receipts sit in <wallet>.receipts/. A copy of the wallet must not spend: two copies spending one state make one of
the two transactions void, and the copy that lost has to be thrown away (back up after every transaction).
"""
import dataclasses
import hashlib
import json
import os
import random
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shielded as S  # noqa: E402
from gsrlib import sha  # noqa: E402
from test_framework.key import compute_xonly_pubkey, sign_schnorr  # noqa: E402

HOST = S.ZK / "target/release/csv-host"
PROOFS = S.ZK / "build/csv-proofs"
CONFIRMATIONS = 6


class WalletError(Exception):
    pass


def need(ok, why):
    if not ok:
        raise WalletError(why)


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


def label_ok(h):
    """A coin's or fee's fields fit its slot (the receipt then shows the label is in that step's out tree)."""
    if h.kind == "coin":
        return 0 <= h.idx < S.MAX_COINS and h.slot == 2 + h.idx and 1 <= h.amount <= S.MAX_MONEY and len(h.path) == S.OUT_DEPTH
    return h.kind == "fee" and h.slot == 1 and 1 <= h.amount <= S.MAX_MONEY and len(h.path) == S.OUT_DEPTH


def coin_id(h):
    return (h.kind, h.partial, h.idx if h.kind == "coin" else S.FEE_IDX)


class Wallet:
    """One account: nullifier keys sk_i = H(seed ‖ i) (A = the first key's x-only key), its states, the coins, fees
    and mints it holds, and the receipt of each step whose labels it holds (by out root).

    states: the account's own states, oldest first, each {"held": the state's Held (with its transaction and root),
    "k": the index of the key that spends it, "keys": its spent set (coin keys in insertion order)}. The newest is
    in flight until `confirm` finds it final; `confirmed` is the index of the newest final one (-1: none)."""

    def __init__(self, name, bid, image, prover="real", seed=None):
        self.name, self.bid, self.image, self.prover = name, bid, image, prover
        self.seed = seed             # 32 random bytes (the CLI); None derives everything from the name (tests only)
        self.next_key = 1            # key 0 is the account ID
        self.A = self.key(0)[1]
        self.states, self.confirmed, self.dropped = [], -1, []
        self.held = []               # Held coins and fees, one each
        self.mints = []              # Mint
        self.rands = {}              # address -> randomness
        self.receipts = {}           # out root -> receipt path (real proofs)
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
    @property
    def state(self):
        """The newest final state (Held), or None."""
        return self.states[self.confirmed]["held"] if self.confirmed >= 0 else None

    @property
    def pending(self):
        """The state record in flight, or None."""
        return self.states[-1] if len(self.states) - 1 > self.confirmed else None

    @property
    def k(self):
        """The index of the key that spends the newest state (0: the account is not created yet)."""
        return self.states[-1]["k"] if self.states else 0

    @property
    def spent(self):
        """The newest final state's spent set."""
        return self._tree(self.states[self.confirmed]["keys"] if self.confirmed >= 0 else [])

    @staticmethod
    def _tree(keys):
        t = S.IdxTree()
        for key in keys:
            t.insert(key)
        return t

    def scan(self, st):
        """Pick up the mints (deposits, bonds) to this account's addresses."""
        have = {m.m for m in self.mints}
        for m, (op, amount, addr) in enumerate(st.mints):
            if addr in self.rands and m not in have:
                self.mints.append(S.Mint(op, amount, self.rands[addr], m))

    def receive(self, h, receipt=None):
        """A coin or fee label from its sender (receipt: the sender's step receipt; required with real proofs). The
        label is recomputed from its fields, so the receipt shows exactly this coin: its address, amount and index.
        Returns False for a coin already held."""
        need(h.kind in ("coin", "fee") and label_ok(h), "malformed coin")
        if h.kind == "coin":
            need(h.addr in self.rands, "the coin is not to one of this wallet's addresses")
            h = S.replace(h, rand=self.rands[h.addr])
        if self.prover == "real" or receipt is not None:
            need(receipt is not None, "no receipt")
            need(verify_receipt(receipt, S.journal(self.image, h.out_root)), "the receipt does not prove this coin")
            self.receipts[h.out_root] = receipt
        if any(coin_id(x) == coin_id(h) for x in self.held):
            return False
        self.held.append(h)
        return True

    def final(self, st, h):
        return S.finalized(st, h.partial)

    def _fee_ours(self, st, h):
        """A fee is this account's if its nullifier's fee address (the settlement's beneficiary) is ours."""
        loc = st.nf.index[S.pad(h.partial.id)]
        f = st.nf.open[loc][4]
        if f not in self.rands:
            return None
        return S.replace(h, rand=self.rands[f])

    def _key(self, st, h):
        loc = st.nf.index[S.pad(h.partial.id)]
        return S.coin_key(1, loc, h.idx if h.kind == "coin" else S.FEE_IDX)

    def _spent_keys(self, st=None):
        return set(self.states[self.confirmed]["keys"]) if self.confirmed >= 0 else set()

    def unspent(self, st):
        """The final coins, fees and mints the newest final state has not spent."""
        spent = self._spent_keys()
        out = []
        for h in self.held:
            if not self.final(st, h) or self._key(st, h) in spent:
                continue
            if h.kind == "fee":
                h = self._fee_ours(st, h)
                if h is None:
                    continue
            out.append(h)
        return out + [m for m in self.mints if S.coin_key(2, m.m, 0) not in spent]

    def balance(self, st):
        bal = self.state.essence.bal if self.state else 0
        return bal + sum(h.amount for h in self.unspent(st))

    # ------------------------------------------------------------------
    # The account's history against a root: final, in flight, or void (a reorg replaced the root it worked against)
    def _published(self, st, h):
        loc = st.nf.index.get(S.pad(h.partial.id))
        return loc is not None and st.nf.open[loc][3] == S.tx_commitment(h.partial.tx_hash)

    def _void(self, st, h):
        """h's transaction can never be final in st's history or its extensions: its root is not in the history, and
        the history already has a root at that root's epoch."""
        return h.r_open.epoch <= st.epoch and not st.in_history(h.partial.r_init)

    def status(self, st):
        """("ready", None): the newest state is final (or there is none); ("pending", None): it may still settle;
        ("rollback", B): the newest transactions are void and the first of them unpublished, so state B (an index,
        -1: none) is spendable again; ("noop", (T, B)): the transactions after B up to state T's are void but
        published, so T must be spent by a no-op back to B; ("stuck", why)."""
        n = len(self.states)
        if n == 0 or self.final(st, self.states[-1]["held"]):
            return ("ready", None)
        tip = self.states[-1]["held"]
        loc = st.nf.index.get(S.pad(tip.partial.id))
        if loc is not None and st.nf.open[loc][3] != S.tx_commitment(tip.partial.tx_hash):
            return ("stuck", "the account's state was spent by a transaction this wallet does not know (a copy of it?)")
        if not self._void(st, tip):
            return ("pending", None)
        b = n - 2
        while b >= 0 and self._void(st, self.states[b]["held"]):
            b -= 1
        if b >= 0 and not self.final(st, self.states[b]["held"]):
            return ("pending", None)
        t = b
        while t + 1 < n and self._published(st, self.states[t + 1]["held"]):
            t += 1
        nk = self.key(self.states[t]["k"] if t >= 0 else 0)[1]
        loc = st.nf.index.get(S.key_id(nk))
        if loc is not None and (t + 1 >= n or st.nf.open[loc][3] != S.tx_commitment(self.states[t + 1]["held"].partial.tx_hash)):
            return ("stuck", "the account's state was spent by a transaction this wallet does not know (a copy of it?)")
        return ("rollback", b) if t == b else ("noop", (t, b))

    def confirm(self, st):
        """After a settlement: take the newest state if it is final, or roll back to a state that is spendable again.
        Returns True if the newest state became final."""
        self._restore(st)
        s, x = self.status(st)
        if s == "rollback":
            self.dropped += self.states[x + 1:]
            del self.states[x + 1:]
        if s != "ready":
            self.confirmed = next((i for i in range(len(self.states) - 1, -1, -1) if self.final(st, self.states[i]["held"])), -1)
            return False
        newly = len(self.states) - 1 != self.confirmed
        self.confirmed = len(self.states) - 1
        return newly

    def _restore(self, st):
        """A dropped transaction whose nullifier turned up after all (the operator published it late): back on the
        chain, so the account can follow it or no-op past it."""
        while self.dropped:
            nk = self.key(self.k)[1]
            d = next((d for d in self.dropped if d["held"].partial.id == S.id16(nk) and self._published(st, d["held"])), None)
            if d is None:
                return
            self.dropped.remove(d)
            self.states.append(d)

    def drop_pending(self):
        """The transaction in flight will not be published (e.g. its root was replaced): set it aside."""
        if self.pending is not None:
            self.dropped.append(self.states.pop())

    # ------------------------------------------------------------------
    def pay(self, st, outs, fee, rand=None, ins=None, out_dir=None, spend_all=False):
        """One transaction against st's root: spends the newest final state (or creates the account) and enough of
        its final coins, fees and mints (all with spend_all, or `ins`), pays outs [(address, amount)] and the fee.
        Each coin gets a random index. Returns (nullifier (P, sig, c), the receivers' Held coins in the order of outs,
        the fee's Held label, the step's receipt or None)."""
        self.confirm(st)
        s, _ = self.status(st)
        need(s == "ready", {"pending": "a transaction is in flight", "noop": "the newest transaction is void: run noop first",
                            "stuck": "the account is stuck"}.get(s, s))
        need(len(outs) <= S.MAX_COINS, f"at most {S.MAX_COINS} outputs")
        need(all(1 <= v <= S.MAX_MONEY for _, v in outs) and fee >= 0, "amounts")
        rec = self.states[self.confirmed] if self.confirmed >= 0 else None
        bal = rec["held"].essence.bal if rec else 0
        want = sum(v for _, v in outs) + fee
        if ins is None:
            avail = sorted(self.unspent(st), key=lambda h: -h.amount)
            ins = []
            for h in avail:
                if not spend_all and bal + sum(i.amount for i in ins) >= want:
                    break
                ins.append(h)
        have = bal + sum(i.amount for i in ins)
        need(have >= want, f"insufficient funds: {have} final, {want} needed")
        k_new = self.next_key
        rng = random.Random(self._derive(f"idx {k_new}"))
        idxs = rng.sample(range(S.MAX_COINS), len(outs))
        coins = [(i, a, v) for i, (a, v) in zip(idxs, outs)]
        base = ("state", rec["held"]) if rec else ("new", self.A)
        step = S.Step(base, ins, self.key(k_new)[1], coins, fee, rand or self._derive(f"tx {k_new}"))
        return self._prove(st, step, rec["keys"] if rec else [], ins, rec["k"] if rec else 0, k_new, out_dir)

    def noop(self, st, out_dir=None):
        """The newest transactions are void in st's history (their roots were replaced) but published, so the state
        before them is gone too: spend the newest published state in no-op mode, back to the last final state.
        Returns (nullifier, receipt)."""
        self.confirm(st)
        s, x = self.status(st)
        need(s == "noop", f"no no-op to make ({s})")
        t, b = x
        self.dropped += self.states[t + 1:]
        del self.states[t + 1:]
        links = [self.states[j]["held"] for j in range(t, b, -1)]
        base = self.states[b]["held"] if b >= 0 else None
        keys = self.states[b]["keys"] if b >= 0 else []
        self.confirmed = b
        k_new = self.next_key
        step = S.Step(("noop", (links, base)), [], self.key(k_new)[1], [], 0, self._derive(f"tx {k_new}"))
        nf, _, _, receipt = self._prove(st, step, keys, [], self.states[t]["k"], k_new, out_dir)
        return nf, receipt

    def _prove(self, st, step, keys, ins, k_in, k_new, out_dir):
        raw, e, p, tree, sp, verified = S.step_input(self.image, st, self.A, self._tree(keys), step)
        out = S.run_step(raw)
        need(out["ok"], f"the step program refuses the transaction: {out.get('error')}")
        assert out["out_root"] == S.out_root(tree).hex(), "step outputs differ from the native run"
        receipt = None
        if self.prover == "real":
            receipt, j, stats = prove_step(raw, [self.receipts[r] for r in verified], out_dir)
            assert j.hex() == out["journal"]
            self.stats.append(stats)
            self.receipts[S.out_root(tree)] = receipt
        kind, base = step.base
        sk_in, nk_in = self.key(k_in)
        c = S.tx_commitment(p.tx_hash)
        nullifier = (nk_in, sign_schnorr(sk_in, S.nullify_msg(self.bid, c), aux=bytes(32)), c)
        mode = {"new": S.MODE_NEW, "state": S.MODE_STATE, "noop": S.MODE_NOOP}[kind]
        in_label = S.ZERO if kind == "new" else base.label if kind == "state" else base[0][0].label
        body = (mode, nk_in, in_label, step.fee, step.coins, step.rand)
        new = S.Held("state", p, 0, S.out_path(tree, 0), essence=e, body=body, r_open=st.root_obj())
        coins = [S.Held("coin", p, 2 + i, S.out_path(tree, 2 + i), addr=a, amount=v, idx=i) for i, a, v in step.coins]
        fee = S.Held("fee", p, 1, S.out_path(tree, 1), amount=step.fee) if step.fee else None
        added = [S.coin_key(2, i.m, 0) if isinstance(i, S.Mint) else self._key(st, i) for i in ins]
        self.states.append({"held": new, "k": k_new, "keys": list(keys) + added})
        self.next_key = k_new + 1
        return nullifier, coins, fee, receipt

    # ------------------------------------------------------------------
    # The wallet file (JSON) and the hand-offs
    def to_json(self):
        return {"version": 1, "name": self.name, "bid": self.bid.hex(), "image": self.image.hex(), "prover": self.prover,
                "seed": self.seed.hex() if self.seed else None, "next_key": self.next_key, "n_addr": self.n_addr,
                "confirmed": self.confirmed,
                "states": [state_json(r) for r in self.states], "dropped": [state_json(r) for r in self.dropped],
                "held": [held_json(h) for h in self.held], "mints": [mint_json(m) for m in self.mints],
                "rands": {a.hex(): r.hex() for a, r in self.rands.items()},
                "receipts": {k.hex(): str(v) for k, v in self.receipts.items()}, "stats": self.stats}

    @classmethod
    def from_json(cls, d):
        w = cls(d["name"], bytes.fromhex(d["bid"]), bytes.fromhex(d["image"]), d["prover"],
                bytes.fromhex(d["seed"]) if d["seed"] else None)
        w.next_key, w.n_addr, w.confirmed = d["next_key"], d["n_addr"], d["confirmed"]
        w.states = [state_of(r) for r in d["states"]]
        w.dropped = [state_of(r) for r in d["dropped"]]
        w.held = [held_of(h) for h in d["held"]]
        w.mints = [mint_of(m) for m in d["mints"]]
        w.rands = {bytes.fromhex(a): bytes.fromhex(r) for a, r in d["rands"].items()}
        w.receipts = {bytes.fromhex(k): Path(v) for k, v in d["receipts"].items()}
        w.stats = d.get("stats", [])
        return w


def _hx(b):
    return b.hex()


def _b(x, n=None):
    if not isinstance(x, str):
        raise WalletError("malformed file: a hex field")
    try:
        b = bytes.fromhex(x)
    except ValueError:
        raise WalletError("malformed file: a hex field") from None
    if n is not None and len(b) != n:
        raise WalletError("malformed file: a field's length")
    return b


def _int(x):
    if not isinstance(x, int) or isinstance(x, bool) or x < 0:
        raise WalletError("malformed file: an integer field")
    return x


def root_json(r):
    return {f.name: (_hx(getattr(r, f.name)) if isinstance(getattr(r, f.name), bytes) else getattr(r, f.name))
            for f in dataclasses.fields(r)}


def root_of(d):
    return S.Root(**{f.name: (_b(d[f.name], 32) if f.type in (bytes, "bytes") else _int(d[f.name])) for f in dataclasses.fields(S.Root)})


def held_json(h, private=True):
    d = {"kind": h.kind, "tx_hash": _hx(h.partial.tx_hash), "id": _hx(h.partial.id), "r_init": _hx(h.partial.r_init),
         "slot": h.slot, "path": [_hx(x) for x in h.path], "addr": _hx(h.addr), "amount": h.amount, "idx": h.idx}
    if private:
        d["rand"] = _hx(h.rand)
    if h.essence is not None:
        e = h.essence
        d["essence"] = {"a": _hx(e.a), "bal": e.bal, "nk": _hx(e.nk), "spent_root": _hx(e.spent_root), "spent_count": e.spent_count}
    if h.body is not None:
        mode, nk_in, in_label, fee, coins, rand = h.body
        d["body"] = {"mode": mode, "nk_in": _hx(nk_in), "in_label": _hx(in_label), "fee": fee,
                     "coins": [[i, _hx(a), v] for i, a, v in coins], "rand": _hx(rand)}
    if h.r_open is not None:
        d["r_open"] = root_json(h.r_open)
    return d


def held_of(d):
    """A Held from JSON (the wallet's own file, or a coin handed over by its sender: untrusted, every field checked)."""
    if not isinstance(d, dict) or d.get("kind") not in ("state", "coin", "fee"):
        raise WalletError("malformed file: a label")
    path = d.get("path")
    if not isinstance(path, list) or len(path) != S.OUT_DEPTH:
        raise WalletError("malformed file: a label's path")
    h = S.Held(d["kind"], S.Partial(_b(d.get("tx_hash"), 32), _b(d.get("id"), S.ID_LEN), _b(d.get("r_init"), 32)),
               _int(d.get("slot")), [_b(x, 32) for x in path], addr=_b(d.get("addr", "00" * 32), 32),
               amount=_int(d.get("amount", 0)), idx=_int(d.get("idx", 0)), rand=_b(d.get("rand", "00" * 32), 32))
    if "essence" in d:
        e = d["essence"]
        h.essence = S.Essence(_b(e["a"], 32), _int(e["bal"]), _b(e["nk"], 32), _b(e["spent_root"], 32), _int(e["spent_count"]))
    if "body" in d:
        b = d["body"]
        h.body = (_int(b["mode"]), _b(b["nk_in"], 32), _b(b["in_label"], 32), _int(b["fee"]),
                  [(_int(i), _b(a, 32), _int(v)) for i, a, v in b["coins"]], _b(b["rand"], 32))
    if "r_open" in d:
        h.r_open = root_of(d["r_open"])
    return h


def state_json(r):
    return {"held": held_json(r["held"]), "k": r["k"], "keys": [_hx(x) for x in r["keys"]]}


def state_of(d):
    return {"held": held_of(d["held"]), "k": _int(d["k"]), "keys": [_b(x, 32) for x in d["keys"]]}


def mint_json(m):
    return {"outpoint": _hx(m.outpoint), "amount": m.amount, "rand": _hx(m.rand), "m": m.m}


def mint_of(d):
    return S.Mint(_b(d["outpoint"], 36), _int(d["amount"]), _b(d["rand"], 32), _int(d["m"]))


def nullifier_json(nf):
    return {"p": _hx(nf[0]), "sig": _hx(nf[1]), "c": _hx(nf[2])}


def nullifier_of(d):
    if not isinstance(d, dict):
        raise WalletError("malformed file: the nullifier")
    return _b(d.get("p"), 32), _b(d.get("sig"), 64), _b(d.get("c"), 32)


def burn_json(x):
    return {"amount": x.amount, "idx": x.idx, "tx_hash": _hx(x.partial.tx_hash), "id": _hx(x.partial.id),
            "r_init": _hx(x.partial.r_init), "dest": _hx(x.dest), "path": [_hx(p) for p in x.path]}


def burn_of(d):
    if not isinstance(d, dict) or not isinstance(d.get("path"), list) or len(d["path"]) != S.OUT_DEPTH:
        raise WalletError("malformed file: the burn")
    return S.BurnIn(_int(d.get("amount")), _int(d.get("idx")), S.Partial(_b(d.get("tx_hash"), 32), _b(d.get("id"), S.ID_LEN),
                    _b(d.get("r_init"), 32)), _b(d.get("dest")), [_b(p, 32) for p in d["path"]])


# ---------------------------------------------------------------------------
# Chain data
def replay(chain, bid=None, confirmations=1):
    """The module state from a chain.json, settlements with at least `confirmations` (by tip_height and their
    heights, when the file has them). Each settlement must name bid and, when the file gives its committed root,
    replay to exactly that root."""
    st = S.CsvState(_b(chain["step_id"], 32), _b(chain["vroot"], 32))
    tip = chain.get("tip_height")
    for n, x in enumerate(chain["settlements"]):
        if tip is not None and x.get("height") is not None and tip - x["height"] + 1 < confirmations:
            break
        b = _b(x["bid"], 32)
        need(bid is None or b == bid, f"settlement {n} is another bridge's")
        deps = [(_b(o, 36), _int(a), _b(d)) for o, a, d in x["deps"]]
        st = S.apply_da(st, b, deps, [_int(v) for v in x["bonds"]], _b(x["da"]), _b(x["beneficiary"], 32), _int(x["value"]))
        if "new_root" in x:
            need(st.root()[0] == _b(x["new_root"], 32), f"settlement {n} does not replay to the root it commits to")
    return st


def settlement_of(v, sats=lambda x: round(x * 100_000_000)):
    """A mined settlement's or rescue's data (decoded with getrawtransaction verbosity 2), from its witness and
    inputs: (deps, bonds, da, beneficiary, value, new_root, rescue?). The witness layouts are covenants.py's."""
    w = [bytes.fromhex(x) for x in v["vin"][0].get("txinwitness", [])]
    value = sats(v["vout"][0]["value"])
    if len(w) >= 8 and len(w[-3]) == S.FSTATE_LEN:
        # rescue: ..., da, beneficiary, wd_total, wd_hash, new_root, fstate, script, control
        return [], [], w[-8], w[-7], value, w[-4], True
    # ..., da, req_blob, dep_blob, beneficiary, wd_total, wd_hash, new_root, 7 lineage items, config, state, script, control
    da, req_blob, dep_blob, ben, new_root = w[-18], w[-17], w[-16], w[-15], w[-12]
    nd, nr = len(dep_blob) // 100, len(req_blob) // S.REQ_LEN
    ins = v["vin"]
    deps = [(bytes.fromhex(ins[1 + j]["txid"])[::-1] + ins[1 + j]["vout"].to_bytes(4, "little"),
             sats(ins[1 + j]["prevout"]["value"]), dep_blob[100 * j:100 * (j + 1)]) for j in range(nd)]
    bonds = [sats(ins[1 + nd + j]["prevout"]["value"]) for j in range(nr)]
    return deps, bonds, da, ben, value, new_root, False


def chain_from_node(cli, genesis_txid, bid):
    """chain.json from the user's own node (cli(*args) -> the parsed result; -txindex): follows the head from the
    genesis transaction through every settlement, the freeze and the rescues, and keeps each settlement whose replay
    gives the root it commits to (a spend that does not is not one: a freeze)."""
    g = cli("getrawtransaction", genesis_txid, "2")
    blob = bytes.fromhex(g["vout"][1]["scriptPubKey"]["hex"])[3:]
    st = S.CsvState(blob[:32], blob[32:64])
    chain = {"step_id": blob[:32].hex(), "vroot": blob[32:64].hex(), "genesis": genesis_txid, "settlements": [],
             "frozen": False}
    head = (genesis_txid, 0)
    tip = cli("getblockcount")
    h = cli("getblock", g["blockhash"])["height"] + 1
    while h <= tip:
        for tx in cli("getblock", cli("getblockhash", str(h)), "2")["tx"]:
            if not any((i.get("txid"), i.get("vout")) == head for i in tx["vin"]):
                continue
            v = cli("getrawtransaction", tx["txid"], "2")
            try:
                deps, bonds, da, ben, value, new_root, resc = settlement_of(v)
                s2 = S.apply_da(st, bid, deps, bonds, da, ben, value)
                ok = s2.root()[0] == new_root
            except (IndexError, KeyError, AssertionError, ValueError):
                ok = False
            if ok:
                st = s2
                chain["settlements"].append({"txid": tx["txid"], "height": h, "bid": bid.hex(), "rescue": resc,
                                             "deps": [[o.hex(), a, x.hex()] for o, a, x in deps], "bonds": bonds,
                                             "da": da.hex(), "beneficiary": ben.hex(), "value": value,
                                             "new_root": new_root.hex()})
            else:
                chain["frozen"] = True       # freeze_timeout or freeze_request: F holds the root; rescues spend F
            head = (tx["txid"], 0)
        h += 1
    chain["tip_height"] = tip
    return chain


# ---------------------------------------------------------------------------
# CLI
def save_json(path, d):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(d, indent=1) + "\n")
    os.replace(tmp, path)


def load_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        raise WalletError(f"cannot read {path}: {e}") from None


def write_receipt(d, receipt_hex):
    b = _b(receipt_hex)
    d.mkdir(parents=True, exist_ok=True)
    p = d / (hashlib.sha256(b).hexdigest()[:32] + ".bin")
    p.write_bytes(b)
    return p


def handoffs(w, out, nf, coins, fee, receipt, burn=None):
    out.mkdir(parents=True, exist_ok=True)
    rhex = Path(receipt).read_bytes().hex() if receipt else None
    head = {"bid": w.bid.hex(), "step_id": w.image.hex()}
    save_json(out / "for-operator.json", {"type": "csv-handoff", **head, "nullifier": nullifier_json(nf),
                                          "fee": held_json(fee, private=False) if fee else None,
                                          "burn": burn_json(burn) if burn else None, "receipt": rhex})
    if coins and burn is None:
        save_json(out / "coin.json", {"type": "csv-coin", **head, "coin": held_json(coins[0], private=False), "receipt": rhex})


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    path, cmd, args = Path(argv[1]), argv[2], argv[3:]
    rdir = path.with_name(path.stem + ".receipts")
    chain_copy = path.with_name(path.stem + ".chain.json")
    if cmd == "new":
        need(not path.exists(), f"{path} exists")
        seed = _b(args[3], 32) if len(args) > 3 else os.urandom(32)
        w = Wallet(args[0], _b(args[1], 32), _b(args[2], 32), seed=seed)
        save_json(path, w.to_json())
        print(json.dumps({"account": w.A.hex(), "seed": seed.hex(), "note": "write the seed down: with it a lost wallet "
                          "recovers its deposits; coins received are recovered only from their senders"}))
        return 0
    w = Wallet.from_json(load_json(path))
    if cmd == "chain":
        cli_prefix = args[2:]
        need(cli_prefix, "give the bitcoin-cli command")

        def cli(*a):
            r = subprocess.run(cli_prefix + list(a), capture_output=True, text=True)
            need(r.returncode == 0, f"bitcoin-cli {a[0]}: {r.stderr.strip()}")
            out = r.stdout.strip()
            return json.loads(out) if out[:1] in "{[" or out.isdigit() else out
        save_json(Path(args[1]), chain_from_node(cli, args[0], w.bid))
        print(json.dumps({"wrote": args[1]}))
        return 0
    if cmd == "seed":
        print(w.seed.hex() if w.seed else "")
        return 0
    if cmd == "address":
        print(w.address().hex())
        save_json(path, w.to_json())
        return 0
    if cmd == "sync":
        chain = load_json(args[0])
        conf = int(args[1]) if len(args) > 1 else CONFIRMATIONS
        st = replay(chain, w.bid, conf)
        save_json(chain_copy, {**chain, "confirmations": conf})
    else:
        need(chain_copy.exists(), "run sync first")
        chain = load_json(chain_copy)
        st = replay(chain, w.bid, chain.get("confirmations", CONFIRMATIONS))
    w.scan(st)
    newly = w.confirm(st)
    s, _ = w.status(st)
    if cmd == "sync":
        print(json.dumps({"epoch": st.epoch, "root": st.root()[0].hex(), "confirmed": newly, "status": s,
                          "frozen": chain.get("frozen", False)}))
    elif cmd == "status":
        print(json.dumps({"status": s, "frozen": chain.get("frozen", False), "states": len(w.states)}))
    elif cmd == "balance":
        p = w.pending
        print(json.dumps({"balance": w.balance(st), "status": s,
                          "in_flight": None if p is None else {"change": p["held"].essence.bal,
                                                               "paid": sum(v for _, _, v in p["held"].body[4]) + p["held"].body[3]}}))
    elif cmd in ("pay", "burn"):
        amount, fee = int(args[1]), int(args[2])
        if cmd == "burn":
            dest = _b(args[0])
            need(len(dest) <= 34 and S.standard_dest(dest), "the destination must be a P2WPKH, P2WSH or P2TR script")
            need(amount >= S.DUST, f"a burn pays at least {S.DUST} sat")
            to = S.burn_address(w.bid, dest)
        else:
            need(not chain.get("frozen"), "the bridge is frozen: only burns leave, through a rescue")
            to = _b(args[0], 32)
        nf, coins, fh, receipt = w.pay(st, [(to, amount)], fee, spend_all=len(args) > 4 and args[4] == "all")
        burn = S.BurnIn(amount, coins[0].idx, coins[0].partial, dest, coins[0].path) if cmd == "burn" else None
        handoffs(w, Path(args[3]), nf, coins, fh, receipt, burn)
        print(json.dumps({"nullifier_id": S.id16(nf[0]).hex(), "c": nf[2].hex(), "out": args[3]}))
    elif cmd == "noop":
        nf, receipt = w.noop(st)
        handoffs(w, Path(args[0]), nf, [], None, receipt)
        print(json.dumps({"nullifier_id": S.id16(nf[0]).hex(), "out": args[0]}))
    elif cmd == "drop-pending":
        w.drop_pending()
        print(json.dumps({"status": w.status(st)[0]}))
    elif cmd == "receive":
        d = load_json(args[0])
        need(isinstance(d, dict) and d.get("type") == "csv-coin", "not a coin file")
        need(_b(d.get("bid"), 32) == w.bid and _b(d.get("step_id"), 32) == w.image, "a coin of another bridge")
        h = held_of(d.get("coin"))
        receipt = write_receipt(rdir, d["receipt"]) if d.get("receipt") else None
        new = w.receive(h, receipt)
        print(json.dumps({"amount": h.amount, "new": new, "final": w.final(st, h)}))
    elif cmd == "forced-nullifier":
        d = load_json(args[0])
        nf = nullifier_of(d.get("nullifier"))
        print(S.nullify_request(w.bid, _b(args[1], 32), *nf).hex())
    elif cmd == "vet":
        d = load_json(args[0])
        need(isinstance(d, dict) and d.get("type") == "csv-handoff", "not a hand-off file")
        need(_b(d.get("bid"), 32) == w.bid, "a hand-off for another bridge")
        nf = nullifier_of(d.get("nullifier"))
        fee = held_of(d["fee"]) if d.get("fee") else None
        burn = burn_of(d["burn"]) if d.get("burn") else None
        out_root = fee.out_root if fee is not None else (
            S.fold(S.coin_label(S.burn_address(w.bid, burn.dest), burn.amount, burn.idx, burn.partial), 2 + burn.idx,
                   burn.path) if burn is not None else None)
        bad = S.vet_handoff(w.bid, st, nf, fee, burn, out_root)
        if out_root is None:
            bad.append("no fee and no burn: nothing ties the nullifier to a receipt")
        elif not d.get("receipt") or not verify_receipt(write_receipt(rdir, d["receipt"]), S.journal(w.image, out_root)):
            bad.append("the receipt does not prove the fee or burn label")
        if not bad and fee is not None:
            w.receive(fee, write_receipt(rdir, d["receipt"]))
        print(json.dumps({"ok": not bad, "problems": bad}))
    else:
        print(__doc__)
        return 2
    save_json(path, w.to_json())
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except WalletError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
