#!/usr/bin/env python3
"""Measure a REAL STARK verifier alone in a leaf, for the comparison of proof systems (VERIFIER_SIZE.md).

The leaf is the ported verifier (Stwo or RISC Zero, port.py) and nothing else; it ends with 01.
The proof is Ekrem's fixed fixture, so its public input is not a bridge's pi: binding pi into the proof's
transcript is the one piece that is not executed (it costs a few hashes). Everything else, including weight and
varops, is measured. The bridge's own verifier is RISC Zero after `gsr anchor` + `gsr compress` (gsr-rollup's rollup/zkproof/verifier.py);
gsr-rollup measures it inside a settlement (rollup/zkproof/verifier_leaf.py).

  python3 measure_verifier_tx.py measure [v…]     consensus (vector runner); v in stwo, risc0 (as ported), stwo_c
                                                  (_c: after `gsr anchor` + `gsr compress`)
  python3 measure_verifier_tx.py gsrnet-accept    fund on gsr-net (small tx) and testmempoolaccept the spend there (never broadcast)
  python3 measure_verifier_tx.py regtest          mine the spend (Stwo) on a private regtest node (ports 28643/28644)
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BRIDGE = HERE.parent / "bridge"
sys.path[:0] = [str(BRIDGE), str(HERE)]
import covenants  # noqa: E402
import port  # noqa: E402
from gsrlib import (CTxOut, GSRNET, GSRNET_WALLET, Regtest, c2tree, fund, gsr_compress, leaf_witness,  # noqa: E402
                    measure_tx, new_tx, p2tr_key_spk, sha)

BUILD = BRIDGE / "build/verifiers"


def build_verifier(verifier):
    """verifier: 'stwo' or 'risc0' as ported, or 'stwo_c' after `gsr anchor` + `gsr compress` (same proof items).
    Returns (leaf script, proof items, compression summary or None)."""
    d = port.load(verifier.removesuffix("_c"))
    cinfo = None
    if verifier.endswith("_c"):
        d["script"], cinfo = gsr_compress(d["script"], BUILD)
    return d["script"], d["items"], cinfo


def build_spend(verifier, prev_txid, prev_vout, prev_value, fee_rate=1.0):
    script, items, cinfo = build_verifier(verifier)
    info = c2tree(covenants.key("verifier comparison")[1], [("verify", script)])
    tx = new_tx([(prev_txid, prev_vout, 0xffffffff)], [CTxOut(0, p2tr_key_spk(covenants.key("verifier change")[1]))])
    tx.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "verify", *items)
    tx.vout[0].nValue = prev_value - int(tx.get_vsize() * fee_rate) - 1
    return tx, [CTxOut(prev_value, info.scriptPubKey)], info, script, cinfo


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "measure"
    out_path = HERE.parent / "measurements/measure_verifier_tx.json"
    res = json.loads(out_path.read_text()) if out_path.exists() else {}
    fake = sha(b"realv").hex()
    if cmd == "measure":
        for verifier in sys.argv[2:] or ("stwo", "risc0", "stwo_c"):
            tx, spent, info, script, cinfo = build_spend(verifier, fake, 0, 10_000_000)
            r = measure_tx(tx, spent)
            row = {"verifier": verifier, "weight": tx.get_weight(), "vsize": tx.get_vsize(), **r,
                   "leaf_bytes": len(script), **({"gsr": cinfo} if cinfo else {})}
            res[verifier] = row
            print(row, flush=True)
    elif cmd in ("gsrnet-accept", "regtest"):
        verifier = sys.argv[2] if len(sys.argv) > 2 else "stwo"
        tx0, spent0, info, script, _ = build_spend(verifier, fake, 0, 10_000_000)
        node = GSRNET
        wallet = GSRNET_WALLET
        rt = None
        if cmd == "regtest":
            rt = Regtest(BUILD / "regtest", rpcport=28643, port=28644)
            rt.start()
            node, wallet = rt, rt.wallet
        txid, vout, val = fund(node, info.scriptPubKey, 120_000, wallet)
        if cmd == "regtest":
            rt.mine(1)
        h = node.wait_conf(txid)
        tx, spent, _, _, _ = build_spend(verifier, txid, vout, val)
        acc = node.accept(tx)[0]
        row = {"funding_txid": txid, "funding_height": h, "spend_txid": tx.txid_hex, "weight": tx.get_weight(),
               "vsize": tx.get_vsize(), "testmempoolaccept": acc}
        if cmd == "regtest":
            node.send(tx)
            rt.mine(1)
            row["mined_height"] = node.wait_conf(tx.txid_hex)
            rt.stop()
        res[f"{cmd}_{verifier}"] = row
        print(json.dumps(row)[:600])
    out_path.write_text(json.dumps(res, indent=1) + "\n")


if __name__ == "__main__":
    main()
