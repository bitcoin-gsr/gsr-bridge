#!/usr/bin/env python3
"""Run the walkthrough scenario on a private regtest node and record every step for the demo video.

  python3 wallet/demo/run_demo.py [--stand-in]      writes wallet/demo/out/steps.json

One bridge (the wallet's parameters: D=8, T_op=144, T_freeze=1008, K=144, deposit refund R=144):
  1. the Operator creates the bridge (genesis);
  2. Alice deposits from her L1 wallet;
  3. Alice pays Bob off-chain; Bob has no L1 wallet and no coin, the transfer opens his account;
  4. the Operator proves the batch (RISC Zero, CPU; --stand-in: the oracle signature) and settles it with one S;
  5. the Operator disappears; a freeze before T_freeze is refused, after T_freeze a watchtower freezes the head;
  6. Bob rebuilds the account tree from L1 data alone and exits, the fee paid from his balance.

Every transaction is broadcast and mined. Each step records the bridge's outputs on L1, the account tree committed
on L1 and the off-chain one, the parties' balances and the step's transaction: per input the spending path (key path
or tapscript leaf) and witness sizes, per output what it is. render.py turns the steps into the video.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
# gsr's test_bitcoin (the varops vector runner) links capnp 1.2.0; bridge/zkproof/README.md, "capnp"
os.environ.setdefault("DYLD_LIBRARY_PATH", str(HERE.parents[1] / "bridge/zkproof/build/capnp-shim"))
sys.path.insert(0, str(HERE.parent))
import server  # noqa: E402  (puts bridge/ on sys.path; Node, zk, the wallet's bridge parameters)

import accounts  # noqa: E402
import covenants  # noqa: E402
import ledger  # noqa: E402
import transactions  # noqa: E402
from gsrlib import measure_tx, p2tr_key_spk  # noqa: E402
from test_framework.key import sign_schnorr  # noqa: E402

OUT = HERE / "out"
DATADIR = HERE / "regtest-data"
RPC_PORT, P2P_PORT = 29153, 29154
D, T_OP, T_FREEZE, K, DEP_R = server.D, server.T_OP, server.T_FREEZE, server.K, server.DEP_R
GENESIS_SATS = server.GENESIS_SATS
ALICE_L1, DEPOSIT, PAY, EXIT_FEE = 1_000_000, 200_000, 50_000, 600
EARLY_AGE = 500                # the refused freeze attempt: head age in blocks


def short(h, n=8):
    h = h.hex() if isinstance(h, bytes) else h
    return f"{h[:n]}…{h[-6:]}"


def sats(btc):
    return int(round(btc * 1e8))


def leaf_size(info, name):
    return len(info.leaves[name].script)


def da_entries(da, tree_before):
    """Decode a DA blob (accounts.apply_leaves) against the tree it applies to."""
    t = tree_before.copy()
    n, o = accounts.read_varint(da, 0)
    idx, out = 0, []
    for _ in range(n):
        d, o = accounts.read_varint(da, o)
        f, o = accounts.read_varint(da, o)
        idx += d
        new = bool(f & 1)
        if new:
            pk, o = da[o:o + 32], o + 32
        else:
            pk = t.leaves[idx][0]
        bal, o = accounts.read_varint(da, o)
        out.append({"idx": idx, "new": new, "pk": pk.hex(), "bal": bal, "nonce_delta": f >> 1})
    return out


class Demo:
    def __init__(self, real):
        self.real = real
        self.node = server.Node(DATADIR, rpcport=RPC_PORT, port=P2P_PORT)
        self.l2 = {n: covenants.key("L2 " + n) for n in ("alice", "bob", "operator")}
        self.who = {pk: n for n, (_, pk) in self.l2.items()}
        self.alice = transactions.Wallet("L1 alice (demo)")
        self.op = transactions.Wallet("L1 operator (demo)")
        self.watch = transactions.Wallet("L1 watchtower (demo)")
        self.bob_spk = bytes(p2tr_key_spk(self.l2["bob"][1]))      # BIP 86 address of Bob's L2 key
        self.outs = []          # the bridge's outputs on L1: {kind, label, txid, vout, value, note}
        self.committed = None   # (label, tree) committed on L1
        self.pending = None     # off-chain tree of the pending batch (None: nothing pending)
        self.steps = []
        self.txs = []

    # ------------------------------------------------------------------ L1
    def fund(self, w, n, value):
        for _ in range(n):
            txid, vout, val = server.fund(self.node, w.spk, value, self.node.wallet)
            w.coins.append(transactions.Utxo(txid, vout, val, bytes(w.spk)))

    def send(self, label, tx, spent, ins, outs):
        r = self.node.accept(tx)[0]
        if not r.get("allowed"):
            raise RuntimeError(f"{label} rejected: {r.get('reject-reason')}")
        self.node.send(tx)
        return self.describe(label, tx, spent, ins, outs)

    def describe(self, label, tx, spent, ins, outs):
        try:
            m = measure_tx(tx, spent)
        except Exception as e:  # noqa: BLE001  (the vector runner is optional)
            m = {"error": str(e)[:100]}
        vin = []
        for i, (meta, o) in enumerate(zip(ins, spent)):
            st = tx.wit.vtxinwit[i].scriptWitness.stack
            w = {"items": len(st), "bytes": sum(len(x) for x in st)}
            if meta.get("leaf"):
                w |= {"script": len(st[-2]), "control": len(st[-1]), "args": len(st) - 2,
                      "arg_bytes": sum(len(x) for x in st[:-2])}
            vin.append({**meta, "value": o.nValue, "witness": w, "nseq": tx.vin[i].nSequence,
                        "prevout": f"{tx.vin[i].prevout.hash:064x}:{tx.vin[i].prevout.n}"})
        vout = [{**meta, "value": o.nValue, "n": n} for n, (meta, o) in enumerate(zip(outs, tx.vout))]
        rec = {"label": label, "txid": tx.txid_hex, "weight": tx.get_weight(),
               "fee": sum(o.nValue for o in spent) - sum(o.nValue for o in tx.vout),
               "varops": m.get("varops"), "budget": m.get("budget"), "locktime": tx.nLockTime, "vin": vin, "vout": vout}
        self.txs.append(rec)
        return rec

    def mine(self, n=1):
        self.node.mine(n)
        for t in self.txs:
            if t.get("height") is None:
                r = self.node.cli("getrawtransaction", t["txid"], 1)
                if r.get("blockhash"):
                    t["height"] = self.node.cli("getblockheader", r["blockhash"])["height"]

    def l1_balance(self, spk):
        r = self.node.cli("scantxoutset", "start", [{"desc": f"raw({bytes(spk).hex()})"}])
        return sats(r["total_amount"])

    # ------------------------------------------------------------------ recording
    def tree_view(self, tree, label):
        root = tree.root()[0]
        return {"label": label, "root": root.hex(),
                "leaves": [{"idx": i, "who": self.who.get(pk, "?"), "pk": pk.hex(), "bal": bal, "nonce": n}
                           for i, (pk, bal, n) in sorted(tree.leaves.items()) if bal or pk != bytes(32)]}

    def snap(self):
        l1 = []
        for o in self.outs:
            r = self.node.cli("gettxout", o["txid"], o["vout"], True)
            if r:
                l1.append({**o, "conf": r["confirmations"]})

        def acct(tree, who):
            i = tree.by_pk.get(self.l2[who][1]) if tree else None
            return tree.leaves[i][1] if i is not None and i in tree.leaves else None
        ctree = self.committed[1]
        parties = {
            "alice": {"l1": self.l1_balance(self.alice.spk), "l2": acct(ctree, "alice"),
                      "l2_pending": acct(self.pending, "alice") if self.pending else None},
            "bob": {"l1": self.l1_balance(self.bob_spk), "l2": acct(ctree, "bob"),
                    "l2_pending": acct(self.pending, "bob") if self.pending else None},
            "operator": {"l1": self.l1_balance(self.op.spk), "l2": acct(ctree, "operator"),
                         "l2_pending": acct(self.pending, "operator") if self.pending else None},
        }
        return {"height": self.node.height(), "l1": l1, "tree": self.tree_view(ctree, self.committed[0]),
                "pending": self.tree_view(self.pending, "off-chain: pending batch") if self.pending else None,
                "parties": parties}

    def step(self, id, title, say, tech, **extra):
        s = {"id": id, "title": title, "say": say, "tech": tech, **self.snap(), **extra}
        self.steps.append(s)
        print(f"== {id}: {title} (height {s['height']})", flush=True)
        return s

    # ------------------------------------------------------------------ the scenario
    def run(self):
        node = self.node
        print("starting regtest node ...", flush=True)
        node.start(fresh=True)
        t0 = time.time()
        server.use_verifier(self.real)
        self.fund(self.alice, 1, ALICE_L1)
        self.fund(self.op, 3, 1_000_000)
        self.fund(self.watch, 1, 100_000)
        self.mine(1)
        bob_pk = self.l2["bob"][1]

        # 1 ------------------------------------------------------------ setup
        br = transactions.Bridge(D, T_op=T_OP, T_freeze=T_FREEZE, K=K, operator_label="operator (demo)")
        tree0 = ledger.AccountTree(D)
        tree0.set(0, self.l2["operator"][1], GENESIS_SATS, 0)
        self.committed = ("on L1: no bridge yet", ledger.AccountTree(D))
        verifier = "RISC Zero" if self.real else "stand-in"
        self.step("setup", "Three parties, one regtest chain", [
            ["This is a walkthrough of the GSR bridge, version 1, on a private regtest node that runs the GSR "
             "soft fork: tapscript leaf version 0xC2, with OP_TX.", []],
            ["Every transaction you will see was built, broadcast and mined. The weights, fees and timings on "
             "screen are measured.", []],
            ["There are three parties. Alice has an ordinary L1 wallet with one million sats.", ["p-alice"]],
            ["Bob has nothing on L1: no wallet and no coins, only a key pair for the bridge.", ["p-bob"]],
            ["And the Operator, who runs the bridge and pays the fees of its settlements.", ["p-operator"]],
        ], [
            "bitcoind (gsr-net build), regtest, Tapleaf 0xc2 active from block 0",
            f"bridge: D = {D} (up to {1 << D} accounts), T_op = {T_OP}, T_freeze = {T_FREEZE}, K = {K} blocks",
            f"Alice: key-path P2TR wallet, {ALICE_L1:,} sats",
            f"Bob: one L2 key {short(bob_pk)}, no L1 wallet, no UTXO",
            f"Operator: fee wallet, 3 × 1,000,000 sats · verifier: {verifier}",
        ], verifier=verifier)

        # 2 ------------------------------------------------------------ genesis
        g, gs = br.genesis(self.op, tree0, height=node.height())
        hinfo = br.head_info()
        so_size = leaf_size(hinfo, "settle_op")
        gtx = self.send("genesis", g, gs, [{"label": "Operator coin", "kind": "coin", "path": "key path"}], [
            {"label": "Head #0", "kind": "head", "note": "bid ‖ root ‖ seq 0"},
            {"label": "OP_RETURN", "kind": "data", "note": f"genesis DA, {len(br.genesis_da)} B"},
            {"label": "Change", "kind": "coin"}])
        self.op.coins.append(transactions.utxo_of(g, 2))
        self.mine(1)
        self.outs.append({"kind": "head", "label": "Head #0", "txid": g.txid_hex, "vout": 0, "value": g.vout[0].nValue,
                          "note": f"seq 0 · root {short(tree0.root()[0], 6)}"})
        self.committed = ("on L1: head #0", tree0)
        self.step("genesis", "Genesis: the Operator creates the bridge", [
            ["The Operator creates the bridge with one genesis transaction.", ["tx"]],
            ["Its first output is the bridge head. It holds all the bridge's funds, and commits to the state: the "
             "bridge ID, the root of the account tree, and a sequence number.", ["out0"]],
            ["The state is not stored in the output. It is tweaked into the taproot internal key, and every spend "
             "has to reveal it.", ["out0"]],
            [f"The head's script tree holds the rules. A settle leaf, with a {verifier} verifier inside: "
             f"{so_size:,} bytes of script. A settle leaf for anyone, if the Operator stalls. And two freeze leaves.",
             ["out0", "tech"]],
            ["The bridge ID is the hash of the config, which includes the genesis outpoint. Every settlement "
             "proves its lineage back to it, so a copy of the covenant cannot pose as this bridge.", ["tech"]],
            ["The first account, the Operator's own ten thousand sats, is published in an OP_RETURN. So the whole "
             "history of the tree is on chain.", ["out1", "tree"]],
        ], [
            "bid = H(config), config = genesis outpoint ‖ operator key ‖ T_op ‖ T_freeze ‖ K ‖ D",
            "head output: P2TR, internal key = N + H(N ‖ H(state))·G, state = bid ‖ root ‖ seq",
            f"leaves: settle_op ({so_size:,} B), settle_any ({leaf_size(hinfo, 'settle_any'):,} B), "
            f"freeze_timeout ({leaf_size(hinfo, 'freeze_timeout'):,} B), freeze_request "
            f"({leaf_size(hinfo, 'freeze_request'):,} B), + shared-verifier variants",
            f"OP_RETURN: genesis DA, {len(br.genesis_da)} B (leaf 0: Operator, {GENESIS_SATS:,} sats)",
            f"bid {short(br.bid)}",
        ], tx=gtx)

        # 3 ------------------------------------------------------------ deposit
        a_pk = self.l2["alice"][1]
        dtx, dspent, dep = br.deposit_tx(self.alice, a_pk, DEPOSIT, R=DEP_R)
        dinfo = covenants.dep_info(dep)
        drec = self.send("deposit", dtx, dspent, [{"label": "Alice's coin", "kind": "coin", "path": "key path"}], [
            {"label": "Deposit · Alice", "kind": "deposit", "note": f"collect | refund after {DEP_R}"},
            {"label": "Change", "kind": "coin"}])
        self.alice.coins.append(transactions.utxo_of(dtx, 1))
        dep_utxo = transactions.utxo_of(dtx, 0)
        self.mine(1)
        self.outs.append({"kind": "deposit", "label": "Deposit · Alice", "txid": dtx.txid_hex, "vout": 0,
                          "value": DEPOSIT, "note": f"refund after {DEP_R} blocks"})
        # the Operator credits the confirmed deposit in its next batch: Alice's account exists off-chain from now on
        batch = ledger.Batch(beneficiary=self.l2["operator"][1])
        batch.deposits.append((dep_utxo.outpoint36, dep_utxo.value, dep))
        self.pending, _ = ledger.run_program(br.bid, br.head.tree, br.head.utxo.value, br.head.seq, batch)
        ia = self.pending.by_pk[a_pk]
        self.step("deposit", f"Alice deposits {DEPOSIT:,} sats", [
            ["Alice deposits two hundred thousand sats from her L1 wallet.", ["in0"]],
            ["The deposit does not touch the head. It creates its own covenant output, which waits next to the "
             "head.", ["out0", "l1"]],
            ["That output commits to a deposit record: the bridge ID, the L2 key to credit, Alice's refund key, "
             f"and a refund delay of {DEP_R} blocks.", ["out0", "tech"]],
            ["Its collect leaf can only be spent by a settlement that also spends this bridge's head. If no "
             f"settlement comes, Alice takes her coins back through the refund leaf, after {DEP_R} blocks.", ["out0"]],
            ["One block later the deposit is confirmed. The Operator credits it to Alice in its next batch, so "
             "off-chain she now has an account with two hundred thousand sats, and can spend them right away.",
             ["pending", "p-alice"]],
            ["On L1 nothing has changed yet: the tree there still holds only the Operator, until that batch is "
             "settled.", ["tree"]],
        ], [
            f"deposit record ({len(dep)} B) = bid ‖ recipient L2 key ‖ refund key ‖ R = {DEP_R}",
            "deposit output: P2TR, internal key tweaked by H(record)",
            f"leaf collect ({leaf_size(dinfo, 'collect'):,} B): only beside this bridge's head, in a settlement",
            f"leaf refund ({leaf_size(dinfo, 'refund'):,} B): Alice's signature, CSV {DEP_R} blocks",
            f"next batch: the deposit credits leaf {ia}, Alice (off-chain until settled)",
        ], tx=drec)

        # 4 ------------------------------------------------------------ off-chain transfer
        a_sk = self.l2["alice"][0]
        _, bal, nonce = self.pending.leaves[ia]
        msg = ledger.transfer_msg(br.bid, ia, bob_pk, PAY, nonce)
        sig = sign_schnorr(a_sk, msg, aux=bytes(32))
        batch.transfers.append((ia, bob_pk, PAY, nonce, sig))
        new_tree, tr = ledger.run_program(br.bid, br.head.tree, br.head.utxo.value, br.head.seq, batch)
        self.pending = new_tree
        ib = new_tree.by_pk[bob_pk]
        self.step("pay", f"Alice pays Bob {PAY:,} sats off-chain", [
            ["Now Alice pays Bob fifty thousand sats. This happens entirely off-chain.", ["msg"]],
            ["Alice signs a transfer with her L2 key: from her account, to Bob's key, the amount, and her nonce. "
             "She hands it to the Operator, who puts it in the next batch.", ["msg"]],
            [f"Bob's key is not in the tree. The transfer itself creates his account, leaf {ib}. So Bob joins the "
             "bridge without ever owning an L1 coin.", ["pending", "p-bob"]],
            ["The batch now holds Alice's deposit and, after it, her transfer, which spends from it.", ["pending"]],
            ["Until the Operator settles, this is only a promise. The head on L1 still commits to the old root.",
             ["tree", "l1"]],
        ], [
            "transfer message = H(tag ‖ bid ‖ from index ‖ to key ‖ amount ‖ nonce)",
            f"signed by Alice's L2 key (Schnorr, BIP 340): {short(sig)}",
            f"Bob's key {short(bob_pk)} has no leaf: the program creates leaf {ib}",
            f"pending batch: 1 deposit, 1 transfer → new root {short(new_tree.root()[0])}",
        ], msg={"from": ia, "to": bob_pk.hex(), "amount": PAY, "nonce": nonce, "sig": sig.hex(), "bob_idx": ib})

        # 5 ------------------------------------------------------------ proof
        pi = ledger.pi_of(br.bid, tr.th())
        proof, pinfo = None, {"pi": pi.hex(), "th": tr.th().hex(), "da_bytes": len(tr.da)}
        if self.real:
            proof, extra = self.prove(br, batch, tr)
            pinfo |= extra
            say_proof = [
                ["To settle, the Operator runs the batch through the ledger program, inside the RISC Zero zkVM.",
                 ["proof"]],
                ["The program checks the deposit record, Alice's signature and nonce, and every balance, and computes "
                 "the new root of the account tree.", ["tech"]],
                ["Its public output is a single hash. It binds the bridge ID, the old and new root, the old and new "
                 "value, the sequence number, the deposits, the withdrawals, and the data availability blob.", ["tech"]],
                [f"Proving took {round(extra['seconds'])} seconds on this Mac's CPU. The proof goes into the witness "
                 f"as {extra['items']} items, {extra['item_bytes']:,} bytes.", ["proof"]],
            ]
            tech_proof = [
                f"guest: the ledger program, image {short(extra['image_id'])}",
                f"{extra.get('cycles_user', 0):,} user cycles, {extra.get('segments', '?')} segment(s), "
                f"proved in {extra['seconds']:.0f} s (CPU, 10 threads)",
                "pi = H(bid ‖ th), th = H(old root ‖ new root ‖ old value ‖ new value ‖ seq ‖ deposits ‖ requests ‖ "
                "withdrawals ‖ withdrawal total ‖ H(DA) ‖ beneficiary)",
                f"pi = {short(pi)}",
                f"witness: {extra['items']} items, {extra['item_bytes']:,} B",
            ]
        else:
            say_proof = [
                ["To settle, the Operator runs the batch through the ledger program.", ["proof"]],
                ["This bridge uses the stand-in verifier: an oracle signs the program's public output. The real "
                 "bridge verifies a RISC Zero proof of the same output instead.", ["tech"]],
            ]
            tech_proof = [f"pi = {short(pi)}", "stand-in: oracle signature over pi (64 B)"]
        self.step("prove", "The Operator proves the batch", say_proof, tech_proof, proof=pinfo)

        # 6 ------------------------------------------------------------ settlement
        h0 = br.head
        S, spent, adv = br.settle_tx(tr, [dep_utxo], [], self.op, height=node.height(), mode="op", new_tree=new_tree,
                                     proof=proof)
        st0 = S.wit.vtxinwit[0].scriptWitness.stack
        da_at = next(i for i, x in enumerate(st0) if x == tr.da)
        n_proof = len(proof) if proof is not None else 1
        srec = self.send("settlement #1", S, spent, [
            {"label": "Head #0", "kind": "head", "path": "leaf settle_op", "leaf": "settle_op"},
            {"label": "Deposit · Alice", "kind": "deposit", "path": "leaf collect", "leaf": "collect"},
            {"label": "Operator fee coin", "kind": "coin", "path": "key path"}], [
            {"label": "Head #1", "kind": "head", "note": "new root · seq 1"},
            {"label": "Change", "kind": "coin"}])
        self.op.coins.append(transactions.utxo_of(S, len(S.vout) - 1))
        br.advance(S, *adv)
        self.mine(1)
        br.head.born = node.height()
        self.outs.append({"kind": "head", "label": "Head #1", "txid": S.txid_hex, "vout": 0, "value": S.vout[0].nValue,
                          "note": f"seq 1 · root {short(new_tree.root()[0], 6)}"})
        self.committed, self.pending = ("on L1: head #1", new_tree), None
        w = srec["weight"]
        self.step("settle", "Settlement: one L1 transaction", [
            ["The settlement is a single L1 transaction. It spends the head, Alice's waiting deposit, and an "
             "Operator coin for the fee.", ["tx"]],
            ["The head input takes the settle leaf. Its witness carries the proof, the Operator's signature, and "
             "the batch data, including the DA blob that lists the changed accounts.", ["in0"]],
            ["The script recomputes the public output from the witness and from the transaction itself, with OP_TX, "
             "and verifies the proof against it. The new head must commit to the proven root, and hold the old "
             "value plus the deposits.", ["in0", "out0"]],
            ["The deposit's collect leaf only checks that it is spent together with this bridge's head.", ["in1"]],
            [f"Out comes head number one, with two hundred and ten thousand sats and the new root. The transaction "
             f"weighs {w:,} weight units" + (", almost all of it the proof and the verifier script," if self.real
                                             else ",") + f" and pays {srec['fee']:,} sats of fee.", ["out0", "tx"]],
            ["One block later, Bob's fifty thousand sats are committed on L1.", ["tree", "p-bob"]],
        ], [
            f"head input witness: {n_proof} proof item(s), operator signature over pi, DA ({len(tr.da)} B, item "
            f"{da_at}), deposit blob, beneficiary, withdrawal total and hash, new root, lineage, config, state",
            f"settle_op script: {srec['vin'][0]['witness']['script']:,} B",
            "OP_TX: output 0 = new head (bid ‖ new root ‖ seq 1), value = old value + deposits − withdrawals",
            f"deposit input: collect leaf ({srec['vin'][1]['witness']['bytes']:,} B witness)",
            f"weight {w:,} WU · fee {srec['fee']:,} sats" + (f" · varops {srec['varops']:,} of {srec['budget']:,}"
                                                             if srec.get("varops") else ""),
        ], tx=srec)

        # 7 ------------------------------------------------------------ operator gone
        hb = node.height()
        node.mine(max(0, hb + EARLY_AGE - 1 - node.height()))
        FZe, FZes, _ = br.freeze_timeout_tx(self.watch, height=node.height())
        r = node.accept(FZe)[0]
        assert not r.get("allowed"), "early freeze accepted"
        self.watch.coins.append(transactions.input_utxo(FZe, FZes, 1))
        early = {"age": node.height() + 1 - hb, "reason": r.get("reject-reason"), "height": node.height()}
        node.mine(max(0, hb + T_FREEZE - 1 - node.height()))
        self.step("gone", "The Operator disappears", [
            ["Now the Operator disappears. No more settlements.", ["p-operator"]],
            ["Bob does not need the Operator to get his money out. Every head has a dead man's switch: its freeze "
             f"leaf can be spent by anyone once the head is {T_FREEZE:,} blocks old. That is about one week.",
             ["l1"]],
            [f"At {early['age']} blocks, the node refuses the freeze: the relative time lock is not final yet.",
             ["early"]],
            ["So we mine on, until the head is old enough.", ["l1"]],
        ], [
            f"freeze_timeout: head input with nSequence = T_freeze = {T_FREEZE} (CSV, BIP 68)",
            f"attempt at age {early['age']}: rejected, {early['reason']}",
            f"mined to height {node.height()}: head #1 is {node.height() - hb + 1} blocks old in the next block",
        ], early=early)

        # 8 ------------------------------------------------------------ freeze
        FZ, FZs, fst = br.freeze_timeout_tx(self.watch, height=node.height())
        froot = br.head.tree.root()[0]
        finfo = accounts.f_info(br.bid, froot, D)
        frec = self.send("freeze_timeout", FZ, FZs, [
            {"label": "Head #1", "kind": "head", "path": "leaf freeze_timeout", "leaf": "freeze_timeout"},
            {"label": "Watchtower coin", "kind": "coin", "path": "key path"}], [
            {"label": "Frozen pool", "kind": "frozen", "note": "bid ‖ root ‖ depth 8"},
            {"label": "Change", "kind": "coin"}])
        self.watch.coins.append(transactions.utxo_of(FZ, 1))
        self.mine(1)
        self.outs.append({"kind": "frozen", "label": "Frozen pool", "txid": FZ.txid_hex, "vout": 0,
                          "value": FZ.vout[0].nValue, "note": f"root {short(froot, 6)} · final"})
        self.committed = ("on L1: frozen pool", br.head.tree)
        self.step("freeze", "A watchtower freezes the bridge", [
            ["A watchtower spends the head through its freeze leaf. Anyone can do this. It only needs a small coin "
             "for the fee, and Bob could post it himself, with any coin.", ["in0", "in1"]],
            ["The output is the frozen pool. It holds all two hundred and ten thousand sats, and commits to the last "
             "settled root. No settlement can follow it, so no balance can change any more.", ["out0"]],
            ["From now on, the only way out is an exit by an account's owner, against that root.", ["out0", "tree"]],
        ], [
            f"head input: freeze_timeout leaf, nSequence {T_FREEZE} (age {node.height() - hb} at confirmation)",
            "frozen pool: P2TR, internal key tweaked by H(bid ‖ root ‖ depth); value = head value",
            f"leaves: exit ({leaf_size(finfo, 'exit'):,} B), split ({leaf_size(finfo, 'split'):,} B), "
            "rescue, rescue_shared",
            f"weight {frec['weight']:,} WU · fee {frec['fee']:,} sats, paid by the watchtower's coin",
        ], tx=frec)

        # 9 ------------------------------------------------------------ rebuild from L1
        graw = node.cli("getrawtransaction", g.txid_hex, 1)
        opret = bytes.fromhex(graw["vout"][1]["scriptPubKey"]["hex"])
        gda = opret[3:] if opret[1] == 0x4c else opret[4:] if opret[1] == 0x4d else opret[2:]   # OP_RETURN PUSHDATA
        sraw = node.cli("getrawtransaction", S.txid_hex, 1)
        sda = bytes.fromhex(sraw["vin"][0]["txinwitness"][da_at])
        assert gda == br.genesis_da and sda == tr.da
        rebuilt = ledger.replay_da(D, [gda, sda])
        assert rebuilt.root() == br.head.tree.root()
        assert bytes(FZ.vout[0].scriptPubKey) == bytes(accounts.f_spk(br.bid, rebuilt.root()[0], D))
        ib = rebuilt.by_pk[bob_pk]
        path = rebuilt.path(ib)[:D]
        das = [{"tx": "genesis", "txid": g.txid_hex, "where": "output 1 (OP_RETURN)", "bytes": len(gda),
                "entries": da_entries(gda, ledger.AccountTree(D))},
               {"tx": "settlement #1", "txid": S.txid_hex, "where": f"input 0, witness item {da_at}", "bytes": len(sda),
                "entries": da_entries(sda, ledger.replay_da(D, [gda]))}]
        self.step("rebuild", "Bob rebuilds the tree from L1 data", [
            ["To exit, Bob needs his leaf and its Merkle path. He gets both from L1 data alone.", ["da"]],
            ["He reads the genesis transaction's OP_RETURN and, from each settlement, the DA blob in the head "
             "input's witness, and replays them.", ["da"]],
            ["The rebuilt tree has exactly the root that the frozen pool commits to. So Bob knows his leaf: fifty "
             "thousand sats, nonce zero.", ["tree"]],
            ["Nothing here comes from the Operator.", []],
        ], [
            f"genesis {short(g.txid_hex)}: OP_RETURN, {len(gda)} B",
            f"settlement #1 {short(S.txid_hex)}: head input witness item {da_at}, {len(sda)} B",
            f"replayed root {short(rebuilt.root()[0])} = the frozen pool's root (its scriptPubKey matches)",
            f"Bob: leaf {ib}, {rebuilt.leaves[ib][1]:,} sats, nonce {rebuilt.leaves[ib][2]}, Merkle path of "
            f"{len(path)} siblings",
        ], da=das, bob_idx=ib)

        # 10 ----------------------------------------------------------- exit
        fz = transactions.FrozenPool(br.bid, rebuilt, {(D, 0): transactions.utxo_of(FZ, 0)})
        bal_b = rebuilt.leaves[ib][1]
        E, Es, res = transactions.exit_tx(fz, ib, self.l2["bob"][0], self.bob_spk, EXIT_FEE)
        erec = self.send("exit (Bob)", E, Es, [
            {"label": "Frozen pool", "kind": "frozen", "path": "leaf exit", "leaf": "exit"}], [
            {"label": "Frozen pool", "kind": "frozen", "note": "Bob's leaf emptied"},
            {"label": "Bob", "kind": "payout", "note": node.addr(self.bob_spk)}])
        transactions.apply_exit(fz, E, res)
        self.mine(1)
        self.outs.append({"kind": "frozen", "label": "Frozen pool", "txid": E.txid_hex, "vout": 0,
                          "value": E.vout[0].nValue, "note": f"root {short(fz.tree.root()[0], 6)}"})
        self.outs.append({"kind": "payout", "label": "Bob's exit", "txid": E.txid_hex, "vout": 1,
                          "value": E.vout[1].nValue, "note": short(node.addr(self.bob_spk), 10)})
        self.committed = ("on L1: frozen pool after Bob's exit", fz.tree)
        self.step("exit", "Bob exits on his own", [
            ["Bob signs an exit with the same L2 key: his balance, his nonce, a fee of six hundred sats, and his "
             "destination, a taproot address of his own key.", ["in0"]],
            ["The transaction has a single input, the frozen pool. Bob adds no coin: the fee comes out of his "
             "balance.", ["in0", "tx"]],
            ["The exit leaf checks his leaf and Merkle path against the pool's root, and his signature, and uses "
             "OP_TX to check the outputs.", ["in0"]],
            [f"Output one pays Bob {bal_b - EXIT_FEE:,} sats. Output zero puts the rest back into the pool, under a "
             "new root where Bob's leaf is empty.", ["out1", "out0"]],
            ["Alice and the Operator can exit the same way, in any order, from what remains.", ["out0", "tree"]],
        ], [
            "exit message = H(tag ‖ bid ‖ fee ‖ balance ‖ nonce ‖ destination script), signed by Bob's L2 key",
            f"witness: signature, destination, fee, {D} siblings, key, balance, nonce, index, pool state "
            f"({erec['vin'][0]['witness']['arg_bytes']:,} B) + exit script ({erec['vin'][0]['witness']['script']:,} B)",
            "OP_TX: output 0 = pool with Bob's leaf zeroed, value − balance; output 1 = balance − fee to destination",
            f"weight {erec['weight']:,} WU · fee {erec['fee']:,} sats, from Bob's balance"
            + (f" · varops {erec['varops']:,} of {erec['budget']:,}" if erec.get("varops") else ""),
            f"Bob's destination: {node.addr(self.bob_spk)}",
        ], tx=erec)

        # 11 ----------------------------------------------------------- recap
        self.step("recap", "Recap", [
            ["To recap. Alice deposited on L1 and paid Bob off-chain. The Operator settled the batch with one "
             "proven transaction.", ["txs"]],
            ["Bob joined without an L1 coin. And when the Operator vanished, he left on his own, with nothing but "
             "his key and data from the chain.", ["txs", "p-bob"]],
        ], [
            f"Alice: one L1 coin for the deposit ({drec['fee']:,} sats fee)",
            "Bob: only his L2 key; no L1 wallet, no coin, not even for fees",
            f"Operator: fee coins for genesis and the settlement ({gtx['fee'] + srec['fee']:,} sats)",
            f"watchtower (anyone): one coin for the freeze ({frec['fee']:,} sats fee)",
            f"Bob's exit fee ({erec['fee']:,} sats) came out of his own balance",
        ], txs=[{k: t.get(k) for k in ("label", "txid", "weight", "fee", "height")} for t in self.txs])
        print(f"done in {time.time() - t0:.0f} s", flush=True)

    def prove(self, br, batch, tr):
        z = server.zk()
        d = OUT / "proof"
        d.mkdir(parents=True, exist_ok=True)
        h = br.head
        (d / "input.bin").write_bytes(ledger.encode(br.bid, h.tree, h.utxo.value, h.seq, batch))
        print("proving ...", flush=True)
        t0 = time.time()
        p = subprocess.run([str(server.HOST), "prove", str(d / "input.bin"), str(d)], capture_output=True, text=True,
                           env={**os.environ, "RAYON_NUM_THREADS": "10"})
        secs = time.time() - t0
        (d / "prove.log").write_text(p.stdout + p.stderr)
        if p.returncode:
            raise RuntimeError(f"bridge-host prove exited with {p.returncode}: {(p.stdout + p.stderr)[-400:]}")
        receipt = json.loads((d / "receipt.json").read_text())
        seal = (d / "seal.bin").read_bytes()
        if receipt["journal"] != ledger.pi_of(br.bid, tr.th()).hex():
            raise RuntimeError("the receipt's journal is not this batch's pi")
        gen, vscript, _ = z.vl.verifier(z.vl.BridgeStatement(receipt))
        if vscript != z.vscript:
            raise RuntimeError("the receipt's constants differ from the verifier in the settle leaf")
        items = z.vl.g.build_witness(gen, receipt, seal)
        stats = json.loads((d / "stats.json").read_text()) if (d / "stats.json").exists() else {}
        print(f"proved in {secs:.0f} s", flush=True)
        return items, {"seconds": secs, "items": len(items), "item_bytes": sum(len(x) for x in items),
                       "seal_bytes": len(seal), "image_id": z.image_id.hex() if isinstance(z.image_id, bytes)
                       else str(z.image_id), **{k: stats[k] for k in ("cycles_user", "cycles_total", "segments")
                                                if k in stats}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stand-in", action="store_true", help="stand-in verifier instead of a RISC Zero proof")
    real = not ap.parse_args().stand_in
    if real and subprocess.run(["pgrep", "-x", "bridge-host"], capture_output=True).returncode == 0:
        sys.exit("another bridge-host is running; wait for it to finish")
    OUT.mkdir(parents=True, exist_ok=True)
    demo = Demo(real)
    try:
        demo.run()
    finally:
        (OUT / "steps.json").write_text(json.dumps({"real": real, "steps": demo.steps, "txs": demo.txs}, indent=1))
        print("stopping regtest node ...", flush=True)
        demo.node.stop()


if __name__ == "__main__":
    main()
