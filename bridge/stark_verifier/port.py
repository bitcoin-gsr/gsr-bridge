#!/usr/bin/env python3
"""Rebuild the gsr-full STARK-verifier spends for gsr-net and measure / test / mine them.

  python3 port.py measure            consensus measurement only (gsr test_bitcoin vector runner), no nodes
  python3 port.py gsrnet-fund        fund each converted P2TR on gsr-net (small sendtoaddress from wallet "miner")
  python3 port.py gsrnet-accept      testmempoolaccept the big spends on gsr-net (never broadcast)
  python3 port.py regtest            private regtest node (rpc 28543 / p2p 28544): fund, broadcast, mine
  python3 port.py all                all of the above, then write measurements/verifier_port.json

The witness stack items (proof data) are copied unchanged from the committed gsr-full spends;
only the tapscript (converted by convert.py), the control block and the funding outpoint change.
"""
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import gsrlib  # noqa: E402
from gsrlib import (COIN, CScript, CTxOut, GSRNET, GSRNET_WALLET, NUMS, Regtest, c2tree, fund,  # noqa: E402
                    leaf_witness, measure_tx, new_tx)
import convert  # noqa: E402
from tapscript import parse_tx  # noqa: E402

_SP = "/private/tmp/claude-501/-Users-julian-Code-bitcoin/5b5decdd-3580-4e00-b5f6-977fa90c9f95/scratchpad"
EXT = Path(os.environ.get("VP_EXT", _SP + "/ext/gsr-stark-verifier"))   # clone of ekrembal/gsr-stark-verifier @ e555d6c
SCRATCH = Path(os.environ.get("VP_SCRATCH", _SP + "/vp"))                # state.json + regtest datadir
STATE = SCRATCH / "state.json"
OUT_JSON = HERE.parent.parent / "measurements/verifier_port.json"

FIX = HERE / "fixtures"   # copies of the two committed spends (MIT, see fixtures/README.md)
SPENDS = {
    "stwo": FIX / "stwo-spend.hex" if (FIX / "stwo-spend.hex").exists() else EXT / "recursive-stwo/reports/spend.hex",
    "risc0": FIX / "risc0-spend.hex" if (FIX / "risc0-spend.hex").exists() else EXT / "risc0-succinct/reports/spend.hex",
}
# cited from the external repo (gsr-full @ d279905), for comparison only
CITED = {
    "stwo": {"weight": 370_387, "varops": 1_399_895_948, "budget": 3_703_870_000, "script_bytes": 144_905,
             "witness_payload_bytes": 224_896, "source": "ekrem:recursive-stwo/README.md:9-19"},
    "risc0": {"weight": 388_398, "varops": 2_083_395_104, "budget": 3_883_980_000, "script_bytes": 158_572,
              "witness_payload_bytes": 227_724, "source": "ekrem:risc0-succinct/reports/cost-report.json:2-16"},
}

GSRNET_FUND_SATS = 100_000     # 0.001 BTC: covers ~91-98k vB at 1 sat/vB (gsr-net relayfee is 0.1 sat/vB) plus a non-dust output
REGTEST_FUND_SATS = 100_000_000


def load(name):
    raw = bytes.fromhex(SPENDS[name].read_text().strip())
    tx = parse_tx(raw)
    w = tx["witness"][0]
    items, script, cb = w[:-2], w[-2], w[-1]
    new_script, rep = convert.convert(script)
    info = c2tree(NUMS, [("verifier", CScript(new_script))])
    return {"orig_tx": tx, "items": items, "orig_script": script, "orig_cb": cb, "script": new_script,
            "report": rep, "info": info}


def build(d, prev_txid, prev_vout, prev_value, fee_rate_sat_vb=1.0, dest_spk=None):
    """Spend (prev) -> one output back to the same P2TR (as in the original spends), nSequence 0."""
    info = d["info"]
    dest_spk = dest_spk or info.scriptPubKey
    tx = new_tx([(prev_txid, prev_vout, 0)], [CTxOut(prev_value, dest_spk)])
    tx.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "verifier", *d["items"])
    fee = int(tx.get_vsize() * fee_rate_sat_vb) + 1
    tx.vout[0].nValue = prev_value - fee
    return tx, [CTxOut(prev_value, info.scriptPubKey)]


def breakdown(tx, d):
    stack = tx.wit.vtxinwit[0].scriptWitness.stack
    full = len(tx.serialize_with_witness())
    base = len(tx.serialize_without_witness())
    cb = stack[-1]
    return {
        "tx_bytes": full, "non_witness_bytes": base, "non_witness_wu": 4 * base,
        "witness_bytes": full - base, "witness_items": len(stack),
        "proof_items": len(d["items"]), "proof_item_bytes": sum(len(x) for x in d["items"]),
        "script_bytes": len(stack[-2]), "control_block_bytes": len(cb), "control_block_hex": cb.hex(),
        "witness_overhead_bytes": (full - base) - sum(len(x) for x in stack),
        "weight": tx.get_weight(), "vsize": tx.get_vsize(),
    }


def measure_all():
    res = {}
    for name in SPENDS:
        d = load(name)
        dummy = "11" * 32
        tx, spent = build(d, dummy, 0, 10 * COIN)
        m = measure_tx(tx, spent)
        # control: the original gsr-full spend under gsr-net consensus (expected to fail: 0xbb.. are OP_SUCCESS)
        res[name] = {"converter": d["report"], "breakdown": breakdown(tx, d), "consensus": m}
        print(name, json.dumps(res[name]["breakdown"]), m, flush=True)
    return res


def load_state():
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save_state(st):
    SCRATCH.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(st, indent=1))


def gsrnet_fund():
    st = load_state()
    for name in SPENDS:
        key = f"gsrnet_fund_{name}"
        if key in st:
            continue
        d = load(name)
        txid, vout, val = fund(GSRNET, d["info"].scriptPubKey, GSRNET_FUND_SATS, GSRNET_WALLET)
        st[key] = {"txid": txid, "vout": vout, "value": val, "address": GSRNET.addr(d["info"].scriptPubKey),
                   "height_at_send": GSRNET.height()}
        save_state(st)
        print("funded", name, st[key], flush=True)
    for name in SPENDS:
        key = f"gsrnet_fund_{name}"
        if "conf_height" not in st[key]:
            st[key]["conf_height"] = GSRNET.wait_conf(st[key]["txid"])
            save_state(st)
        print("confirmed", name, st[key], flush=True)
    return st


def gsrnet_accept():
    st = load_state()
    out = {}
    for name in SPENDS:
        f = st[f"gsrnet_fund_{name}"]
        d = load(name)
        tx, spent = build(d, f["txid"], f["vout"], f["value"], fee_rate_sat_vb=1.0)
        acc = GSRNET.accept(tx)[0]
        m = measure_tx(tx, spent)
        out[name] = {"funding": f, "txid": tx.txid_hex, "weight": tx.get_weight(), "vsize": tx.get_vsize(),
                     "fee_sat": f["value"] - tx.vout[0].nValue, "testmempoolaccept": acc, "consensus": m,
                     "broadcast": False}
        print(name, json.dumps(out[name]), flush=True)
    st["gsrnet_accept"] = out
    save_state(st)
    return out


def regtest():
    st = load_state()
    node = Regtest(datadir=str(SCRATCH / "regtest"), rpcport=28543, port=28544)
    node.start(fresh=True)
    out = {"node_version": node.cli("getnetworkinfo")["subversion"]}
    try:
        for name in SPENDS:
            d = load(name)
            txid, vout, val = fund(node, d["info"].scriptPubKey, REGTEST_FUND_SATS, node.wallet)
            node.mine(1)
            fh = node.wait_conf(txid)
            tx, spent = build(d, txid, vout, val, fee_rate_sat_vb=1.0)
            acc = node.accept(tx)[0]
            m = measure_tx(tx, spent)
            sent = node.send(tx)
            blk = node.mine(1)[0]
            h = node.wait_conf(sent)
            b = node.cli("getblock", blk, "1")
            rt = node.cli("getrawtransaction", sent, "1")
            out[name] = {"funding": {"txid": txid, "vout": vout, "value": val, "height": fh},
                         "testmempoolaccept": acc, "consensus": m, "txid": sent, "wtxid": rt.get("hash"),
                         "block_hash": blk, "block_height": h, "block_weight": b["weight"], "block_ntx": b["nTx"],
                         "tx_weight": rt["weight"], "tx_vsize": rt["vsize"], "in_block": sent in b["tx"]}
            print(name, json.dumps(out[name]), flush=True)
    finally:
        node.stop()
    st["regtest"] = out
    save_state(st)
    return out


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "measure"
    if cmd == "measure":
        r = measure_all()
        st = load_state(); st["measure"] = r; save_state(st)
    elif cmd == "gsrnet-fund":
        gsrnet_fund()
    elif cmd == "gsrnet-accept":
        gsrnet_accept()
    elif cmd == "regtest":
        regtest()
    else:
        raise SystemExit(__doc__)
