#!/usr/bin/env python3
"""Verify the OP_TX opcode byte against the running gsr-net node.

One 0xc2 output with four leaves:
  bf_pos: <CURRENT INPUT_PREVOUT_AMOUNT> 0xbf <amount>   OP_EQUAL  -> must pass  (0xbf returns the amount)
  bf_neg: <CURRENT INPUT_PREVOUT_AMOUNT> 0xbf <amount+1> OP_EQUAL  -> must fail  (so 0xbf is not OP_SUCCESS)
  bd_neg: <CURRENT INPUT_PREVOUT_AMOUNT> 0xbd <amount+1> OP_EQUAL  -> if 0xbd were OP_TX this fails;
                                                                     if it is OP_SUCCESS it passes consensus
                                                                     but is policy-discouraged
  bd_pos: same with <amount>
Results come from testmempoolaccept on gsr-net (policy + consensus) and from
gsr-net's vector runner (consensus only). The passing bf_pos spend is then
broadcast and confirmed.
"""
import json
import sys

from gsrlib import *  # noqa: F403

AMOUNT = 20_000
FEE = 600
_, IK = key("optx-check internal")

leaves = {}
for name, op, delta in (("bf_pos", 0xbf, 0), ("bf_neg", 0xbf, 1), ("bd_pos", 0xbd, 0), ("bd_neg", 0xbd, 1)):
    leaves[name] = CScript(bytes(CScript([S_CUR_AMOUNT])) + bytes([op]) + bytes(CScript([num(AMOUNT + delta), OP_EQUAL])))
info = c2tree(IK, [[("bf_pos", leaves["bf_pos"]), ("bf_neg", leaves["bf_neg"])],
                   [("bd_pos", leaves["bd_pos"]), ("bd_neg", leaves["bd_neg"])]])

node = GSRNET
txid, vout, val = fund(node, info.scriptPubKey, AMOUNT, GSRNET_WALLET)
fund_height = node.wait_conf(txid)
spent = [CTxOut(val, info.scriptPubKey)]
dest = p2tr_key_spk(IK)

results = {"node": "gsr-net", "node_version": node.cli("getnetworkinfo")["subversion"],
           "gsr_net_commit": subprocess.run(["git", "-C", str(G), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip(),
           "funding": {"txid": txid, "vout": vout, "height": fund_height}, "spends": {}}
txs = {}
for name in leaves:
    tx = new_tx([(txid, vout, 0xffffffff)], [CTxOut(val - FEE, dest)])
    tx.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, name)
    txs[name] = tx
    acc = node.accept(tx)[0]
    m = measure_tx(tx, spent)
    results["spends"][name] = {"script_hex": bytes(leaves[name]).hex(), "script_asm": node.cli("decodescript", bytes(leaves[name]).hex())["asm"],
                               "testmempoolaccept": {"allowed": acc.get("allowed"), "reject": acc.get("reject-reason"),
                                                     "details": acc.get("reject-details")},
                               "consensus_vector_runner": m, "weight": tx.get_weight()}
    print(name, json.dumps(results["spends"][name]["testmempoolaccept"]), m, flush=True)

ok = (results["spends"]["bf_pos"]["testmempoolaccept"]["allowed"]
      and not results["spends"]["bf_neg"]["testmempoolaccept"]["allowed"]
      and "error" in results["spends"]["bf_neg"]["consensus_vector_runner"])
results["conclusion"] = ("OP_TX is 0xbf on gsr-net: 0xbf returns the spent amount and fails on a wrong value"
                         if ok else "UNEXPECTED")
if ok:
    node.send(txs["bf_pos"])
    results["bf_pos_confirmed_height"] = node.wait_conf(txs["bf_pos"].txid_hex)
    results["bf_pos_txid"] = txs["bf_pos"].txid_hex
(HERE.parent / "measurements").mkdir(exist_ok=True)
(HERE.parent / "measurements/optx_opcode_check.json").write_text(json.dumps(results, indent=1) + "\n")
print(results["conclusion"])
sys.exit(0 if ok else 1)
