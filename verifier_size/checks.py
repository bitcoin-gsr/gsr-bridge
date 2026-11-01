#!/usr/bin/env python3
"""Consensus cross-checks for the ported verifiers (gsr test_bitcoin vector runner, no nodes).

  1. positive: converted script + original proof items            -> must pass
  2. tampered proof byte (middle of the largest witness item)     -> must fail
  3. one proof item dropped                                       -> must fail
  4. inline (unrolled) script, no macros                          -> must pass, and
     varops(macro) - varops(inline) == computed unrolling charge (BIP equivalence)
  5. the ORIGINAL gsr-full script byte-for-byte under gsr-net     -> shows why conversion is needed
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))   # the repository root, which holds gsrlib/
sys.path.insert(0, str(HERE))
from gsrlib import COIN, CScript, CTxOut, NUMS, c2tree, leaf_witness, measure_txs, new_tx  # noqa: E402
import convert  # noqa: E402
import port  # noqa: E402

DUMMY = "22" * 32


def spend(script, items, value=10 * COIN):
    info = c2tree(NUMS, [("v", CScript(script))])
    tx = new_tx([(DUMMY, 0, 0)], [CTxOut(value - 100_000, info.scriptPubKey)])
    tx.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "v", *items)
    return tx, [CTxOut(value, info.scriptPubKey)]


def run():
    out = {}
    for name in port.SPENDS:
        d = port.load(name)
        items = list(d["items"])
        big = max(range(len(items)), key=lambda i: len(items[i]))
        tampered = list(items)
        b = bytearray(tampered[big]); b[len(b) // 2] ^= 0x01; tampered[big] = bytes(b)
        unrolled, _ = convert.unroll(d["script"])
        cases = {
            "positive": spend(d["script"], items),
            "tampered_proof_byte": spend(d["script"], tampered),
            "dropped_last_proof_item": spend(d["script"], items[:-1]),
            "inline_unrolled_no_macros": spend(unrolled, items),
            "original_gsrfull_script_unconverted": spend(d["orig_script"], items),
        }
        res = measure_txs(list(cases.values()))
        r = {k: {**v, "weight": cases[k][0].get_weight()} for k, v in zip(cases, res)}
        pos, inl = r["positive"], r["inline_unrolled_no_macros"]
        if "varops" in pos and "varops" in inl:
            r["varops_difference_macro_minus_inline"] = pos["varops"] - inl["varops"]
            r["computed_unroll_charge"] = d["report"]["unroll_charge_varops"]
            r["equivalence_holds"] = r["varops_difference_macro_minus_inline"] == r["computed_unroll_charge"]
        r["inline_unrolled_script_bytes"] = len(unrolled)
        out[name] = r
        print(name, json.dumps(r, indent=1), flush=True)
    return out


if __name__ == "__main__":
    res = run()
    st = port.load_state(); st["checks"] = res; port.save_state(st)
