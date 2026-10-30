#!/usr/bin/env python3
"""Measure the verifier transaction V with a REAL STARK verifier (SPEC §5.1).

The verify leaf is: [move c_j, prover_pk, prover_sig to the altstack] ‖ ported STARK
verifier (Stwo or RISC Zero, bridge/stark_verifier) ‖ [drop its 01, restore our
items] ‖ certificate-output checks + prover CHECKSIG (as bridge.build_verify, minus
the stand-in CSFS). The proof is Ekrem's fixed fixture, so its public input is not
our PI: binding PI into the proof's transcript is the one piece that is not executed
(it costs a few hashes). Everything else, including weight and varops, is measured.

  python3 measure_verifier_tx.py measure [v…]     consensus (vector runner) for m = 1, 2, 4; v in stwo, risc0 (as ported), stwo_c
                                                  (_c: after `gsr anchor` + `gsr compress`; RISC Zero's
                                                  compressed V is the bridge's own, bridge/zkproof/verifier_leaf.py)
  python3 measure_verifier_tx.py gsrnet-accept    fund on gsr-net (small tx) and testmempoolaccept V there (never broadcast)
  python3 measure_verifier_tx.py regtest          mine V (m = 1, Stwo) on a private regtest node (ports 28643/28644)
"""
import json
import sys
from pathlib import Path

BRIDGE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BRIDGE), str(BRIDGE / "stark_verifier")]
import covenants  # noqa: E402
import convert  # noqa: E402
import port  # noqa: E402
from gsrlib import (CScript, CTxOut, GSRNET, GSRNET_WALLET, LEAF_VERSION_0XC2, Regtest, TaprootSignatureHash,  # noqa: E402
                    c2tree, datatweak, fund, gsr_compress, leaf_witness, measure_tx, new_tx, sha, sign_schnorr)
from script_builder import ScriptBuilder, Macro, compact  # noqa: E402

OP_TOALT, OP_FROMALT, OP_DROP = 0x6b, 0x6c, 0x75
BUILD = BRIDGE / "build/verifiers"


def split_decls(script):
    i, bodies = 0, []
    while i < len(script) and script[i] == 0xd0:
        L, j = convert.read_compact(script, i + 1)
        bodies.append(script[j:j + L])
        i = j + L
    return bodies, script[i:]


def build_real_verify(verifier, m):
    """verifier: 'stwo' or 'risc0' as ported, or 'stwo_c' after `gsr anchor` + `gsr compress` (same proof
    items). Returns (leaf script, proof items, compression summary or None)."""
    base = verifier.removesuffix("_c")
    d = port.load(base)
    cinfo = None
    if verifier.endswith("_c"):
        d["script"], cinfo = gsr_compress(d["script"], BUILD)
    bodies, vmain = split_decls(d["script"])
    cx = covenants.Ctx()
    for k, body in enumerate(bodies):
        mm = Macro(f"v{k}", body, 0, 0)
        mm.index = k
        cx.macros.append(mm)
    cs = [f"c{j}" for j in range(m)]
    b = ScriptBuilder(["psig", *cs, "ppk"], cx.macros)
    covenants.size_eq(b, "ppk", 32)
    covenants.own_key_check_raw(b, cx, covenants.N_VER, "ppk")
    for c in cs:
        covenants.size_eq(b, c, 64)
    b.push(b"", "acc")
    for j, c in enumerate(cs):
        b.pick(c, as_="_c").op(covenants.OP_SHA256, 1, [f"pc{j}"])
        b.pick(f"pc{j}", as_="_p")
        b.top("acc", "_p").op(covenants.OP_CAT, 2, ["acc"])
    b.top("acc").op(covenants.OP_SHA256, 1, ["PI"])
    b.drop("PI")   # STARK_VERIFY(PI): binding PI into the transcript is not executed (fixture proof)
    covenants.check_count(b, covenants.S_NIN, 1)
    covenants.check_count(b, covenants.S_NOUT, m + 1)
    for j in range(m):
        b.push(covenants.N_CERT, "_N").top(f"pc{j}").push(covenants.CERT_ROOT, "_R")
        b.call(covenants.M_FORM(cx), ["_N", f"pc{j}", "_R"], ["_spk"])
        covenants.optx(b, covenants.S_OUT_SPK, "_o", operands=(j,))
        covenants.eqv(b, "_spk", "_o")
        covenants.optx(b, covenants.S_OUT_AMT, "_a", operands=(j,))
        b.push(covenants.CERT_VALUE, "_cv")
        covenants.numeq(b, "_a", "_cv")
    for c in cs:
        b.drop(c)
    b.top("psig", "ppk").op(covenants.OP_CHECKSIG, 2, ["ok"])
    post = bytes(b.code)
    n_ours = m + 2
    # our items sit on top of the proof items in the witness: move them away, run the verifier, bring them back
    pre = bytes([OP_TOALT] * n_ours)
    restore = bytes([OP_DROP]) + bytes([OP_FROMALT] * n_ours)
    decls = b"".join(bytes([0xd0]) + compact(len(mm.body)) + mm.body for mm in cx.macros)
    script = CScript(decls + pre + vmain + restore + post)
    return script, d["items"], cinfo


def build_v(verifier, m, prev_txid, prev_vout, prev_value, fee_rate=1.0):
    script, items, cinfo = build_real_verify(verifier, m)
    pv_sk, pv_pk = covenants.key("prover")
    info = c2tree(datatweak(covenants.N_VER, pv_pk), [("verify", script)])
    cs = [sha(b"bid %d" % j) + sha(b"th %d" % j) for j in range(m)]
    outs = [CTxOut(covenants.CERT_VALUE, covenants.cert_spk(sha(c))) for c in cs] + [CTxOut(0, covenants.p2tr_key_spk(pv_pk))]
    tx = new_tx([(prev_txid, prev_vout, 0xffffffff)], outs)
    spent = [CTxOut(prev_value, info.scriptPubKey)]

    def wit():
        sh = TaprootSignatureHash(tx, spent, 0, 0, scriptpath=True, leaf_script=script, leaf_ver=LEAF_VERSION_0XC2,
                                  codeseparator_pos=0xffffffff)
        psig = sign_schnorr(pv_sk, sh, aux=bytes(32))
        # bottom..top: proof items, then psig, c_1..c_m, ppk  (ppk on top)
        tx.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "verify", *items, psig, *cs, pv_pk)
    wit()
    fee = int(tx.get_vsize() * fee_rate) + 1
    tx.vout[-1].nValue = prev_value - covenants.CERT_VALUE * m - fee
    wit()
    return tx, spent, info, script, cinfo


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "measure"
    out_path = BRIDGE.parent / "measurements/measure_verifier_tx.json"
    res = json.loads(out_path.read_text()) if out_path.exists() else {}
    fake = sha(b"realv").hex()
    if cmd == "measure":
        for verifier in sys.argv[2:] or ("stwo", "risc0", "stwo_c"):
            for m in (1, 2, 4):
                tx, spent, info, script, cinfo = build_v(verifier, m, fake, 0, 10_000_000)
                r = measure_tx(tx, spent)
                row = {"verifier": verifier, "m": m, "weight": tx.get_weight(), "vsize": tx.get_vsize(), **r,
                       "leaf_bytes": len(script), "outputs": len(tx.vout), **({"gsr": cinfo} if cinfo else {})}
                res[f"{verifier}_m{m}"] = row
                print(row, flush=True)
    elif cmd in ("gsrnet-accept", "regtest"):
        verifier, m = (sys.argv[2] if len(sys.argv) > 2 else "stwo"), 1
        tx0, spent0, info, script, _ = build_v(verifier, m, fake, 0, 10_000_000)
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
        tx, spent, _, _, _ = build_v(verifier, m, txid, vout, val)
        acc = node.accept(tx)[0]
        row = {"funding_txid": txid, "funding_height": h, "v_txid": tx.txid_hex, "weight": tx.get_weight(),
               "vsize": tx.get_vsize(), "testmempoolaccept": acc}
        if cmd == "regtest":
            node.send(tx)
            rt.mine(1)
            row["mined_height"] = node.wait_conf(tx.txid_hex)
            rt.stop()
        res[f"{cmd}_{verifier}_m{m}"] = row
        print(json.dumps(row)[:600])
    out_path.write_text(json.dumps(res, indent=1) + "\n")


if __name__ == "__main__":
    main()
