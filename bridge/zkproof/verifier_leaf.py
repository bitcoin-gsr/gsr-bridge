#!/usr/bin/env python3
"""V's verify leaf with the real RISC Zero verifier, bound to PI (replaces CSFS(oracle_sig, PI, ORACLE_PK)).

Binding. The guest commits journal = pi_1 ‖ … ‖ pi_m with pi_j = H(c_j). V computes
PI = H(H(c_1) ‖ … ‖ H(c_m)) from its certificates, and that is SHA-256(journal), the journal digest inside
RISC Zero's ReceiptClaim. So V derives the claim from PI with the covenant-mode claim builder of
risc0-succinct/tools/generate.py (two tagged hashes) and needs no journal in the witness:

  claim = H(H("risc0.ReceiptClaim") ‖ input(0) ‖ IMAGE_ID ‖ post(halted) ‖
            H(H("risc0.Output") ‖ PI ‖ assumptions(0) ‖ 02 00) ‖ exit 0, 0 ‖ 04 00)

The verifier requires the seal's output globals to carry that claim, so a receipt verifies only for this
image and these certificates. IMAGE_ID and the control constants (control ID, padded-suite control root,
stock inner control root a54dc85a…1f56) are compile-time constants of the leaf.

Leaf layout (gsr-net, Tapleaf 0xc2):  macro declarations (verifier, then bridge) ‖ PI prefix ‖ verifier main ‖
DROP + FROMALT×(m+2) ‖ certificate-output checks + prover CHECKSIG (as measure_verifier_tx.py / bridge.build_verify).
The PI prefix computes PI from c_1..c_m, moves psig, c_j, ppk to the altstack and leaves PI on top of the
proof items, where the verifier takes it as its one extra item.

  python3 bridge/zkproof/verifier_leaf.py measure     real leaf (exact weight) + twin leaf executed on a real receipt
                                                 (gsr-net vector runner and gsr-meter) -> measurements/zkproof_v.json
  python3 bridge/zkproof/verifier_leaf.py old-root    the first run's receipt (inner root 5edc9538) against the old leaf,
                                                 the same leaf with the stock root, and the current leaf
                                                 -> measurements/zkproof_old_root_check.json

The twin is the same generator with the constants of privacy-rollup's committed apply_batch receipt and that
receipt's journal digest pushed in place of PI (PI is computed, then dropped). It executes the complete V
(prefix, verifier, certificate checks, CHECKSIG) on a real seal, so it measures varops; the real leaf
differs only in 32-byte constants and the missing push/drop.
"""
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PROTO = HERE.parent
SV = Path("/Users/julian/Code/bitcoin/projects/gsr-stark-verifier")
R0T = SV / "risc0-succinct/tools"
RISC0 = Path("/Users/julian/Code/bitcoin/projects/risc0-stock")   # v3.0.6 + risc0-v3.0.6.patch only
METER = SV / "recursive-stwo/build/harness/gsr-meter"
sys.path[:0] = [str(R0T), str(PROTO)]   # risc0-succinct/tools first: it has its own compress.py
import compress  # noqa: E402  (risc0-succinct)
import generate as g  # noqa: E402
import reference as ref  # noqa: E402
from gsr import read_compact  # noqa: E402
import covenants  # noqa: E402
from gsrlib import (CScript, CTxOut, LEAF_VERSION_0XC2, TaprootSignatureHash, c2tree, datatweak, leaf_witness,  # noqa: E402
                    measure_tx, new_tx, sha, sign_schnorr)
from script_builder import ScriptBuilder, Macro, compact  # noqa: E402

OP_0, OP_PICK, OP_SHA256, OP_CAT, OP_SWAP, OP_TOALT, OP_FROMALT, OP_DROP = 0x00, 0x79, 0xA8, 0x7E, 0x7C, 0x6B, 0x6C, 0x75
BUILD = HERE / "build"
TWIN = SV / "privacy-rollup/fixtures/full-joinsplit"
TEMPLATE = TWIN / "receipt.json"   # a padded receipt under the stock control root a54dc85a…1f56


class BridgeStatement(g.Statement):
    """Covenant-mode statement whose journal digest is PI, the one witness item above the proof."""
    extra_items = ("pi",)

    def __init__(self, receipt, twin_jd=None):
        super().__init__(receipt, covenant=True)
        self.twin_jd = twin_jd
        self.pi = None

    def prologue(self, m, items, heads):
        g.Gen.size_check(m, items["pi"], 32)
        self.pi = items["pi"]

    def journal_digest(self, m):
        if self.twin_jd is None:
            return self.pi
        m.drop(self.pi)
        return m.push(self.twin_jd)


def claim_digest(image_id, journal_digest, post):
    output = hashlib.sha256(hashlib.sha256(b"risc0.Output").digest() + journal_digest + bytes(32) + struct.pack("<H", 2)).digest()
    return hashlib.sha256(hashlib.sha256(b"risc0.ReceiptClaim").digest() + bytes(32) + image_id + post + output
                          + struct.pack("<IIH", 0, 0, 4)).digest()


def statement_receipt(image_id: bytes, journal: bytes, inner_control_root: str | None = None) -> dict:
    """The receipt fields the leaf is specialized to, for an image proven with the stock checkout.

    Control ID, control root (padded suite) and post state are those of every padded receipt; the inner
    control root is stock RISC Zero v3.0.6's ALLOWED_CONTROL_ROOT (`a54dc85a…1f56`, no resolve_zk), taken from
    RISC0 and checked against a committed receipt made under it. `inner_control_root` overrides it (only for
    the old-root rejection check). `journal` only serves Statement's self-check: the leaf does not embed it."""
    tpl = json.loads(TEMPLATE.read_text())
    allowed = re.search(r'ALLOWED_CONTROL_ROOT: Digest =\s*digest!\("([0-9a-f]{64})"\)',
                        (RISC0 / "risc0/circuit/recursion/src/control_id.rs").read_text()).group(1)
    assert tpl["inner_control_root"] == allowed, "receipt template and risc0 checkout disagree on the control root"
    post = bytes.fromhex(tpl["claim"]["post"])
    r = {k: tpl[k] for k in ("control_id", "control_root", "inner_control_root", "hashfn", "circuit_info",
                             "proof_system_info", "control_inclusion_proof")}
    if inner_control_root:
        r["inner_control_root"] = inner_control_root
    r["claim"] = {"input": "00" * 32, "pre": image_id.hex(), "post": post.hex(), "sys_exit": 0, "user_exit": 0,
                  "assumptions_digest": "00" * 32, "journal_digest": sha(journal).hex()}
    r["journal"] = journal.hex()
    r["claim_digest"] = claim_digest(image_id, sha(journal), post).hex()
    return r


def verifier(stmt):
    """Generate and compress the verifier for `stmt`; compressed scripts are cached by input hash."""
    gen = g.Gen(stmt, ref.load_circuit())
    first = gen.generate()[1]
    script, info = gen.generate(first["accesses"], first["pool"])
    code = bytes(script.code)
    cache = BUILD / f"compressed-{sha(code).hex()[:16]}.hex"
    if cache.exists():
        out = bytes.fromhex(cache.read_text())
        cinfo = json.loads(cache.with_suffix(".json").read_text())
    else:
        out, cinfo = compress.compress(code)
        BUILD.mkdir(exist_ok=True)
        cache.write_text(out.hex())
        cache.with_suffix(".json").write_text(json.dumps(cinfo))
    return gen, out, {"uncompressed_bytes": len(code), **cinfo}


def split_decls(script):
    i, bodies = 0, []
    while i < len(script) and script[i] == 0xD0:
        n, j = read_compact(script, i + 1)
        bodies.append(script[j:j + n])
        i = j + n
    return bodies, script[i:]


def small(n):
    assert 1 <= n <= 16
    return bytes([0x50 + n])


def build_leaf(vscript, m):
    """The verify_m leaf around a compressed verifier script. Witness (bottom..top): proof items, psig,
    c_1..c_m, ppk."""
    bodies, vmain = split_decls(vscript)
    cx = covenants.Ctx()
    for k, body in enumerate(bodies):
        mm = Macro(f"v{k}", body, 0, 0)
        mm.index = k
        cx.macros.append(mm)
    # PI = H(H(c_1) ‖ … ‖ H(c_m)); then park psig, c_j, ppk on the altstack, PI stays on top
    pre = bytes([OP_0])
    for j in range(1, m + 1):
        pre += small(m - j + 2) + bytes([OP_PICK, OP_SHA256, OP_CAT])
    pre += bytes([OP_SHA256]) + bytes([OP_SWAP, OP_TOALT]) * (m + 2)
    restore = bytes([OP_DROP]) + bytes([OP_FROMALT]) * (m + 2)
    cs = [f"c{j}" for j in range(m)]
    b = ScriptBuilder(["psig", *cs, "ppk"], cx.macros)
    covenants.size_eq(b, "ppk", 32)
    covenants.own_key_check_raw(b, cx, covenants.N_VER, "ppk")
    for c in cs:
        covenants.size_eq(b, c, 64)
    for j, c in enumerate(cs):
        b.pick(c, as_="_c").op(covenants.OP_SHA256, 1, [f"pc{j}"])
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
    decls = b"".join(bytes([0xD0]) + compact(len(mm.body)) + mm.body for mm in cx.macros)
    return CScript(decls + pre + vmain + restore + bytes(b.code))


def build_v(leaf, items, cs, prev_txid, prev_vout, prev_value, fee_rate=1.0):
    """V spending a VSPK output: one cert per c_j (330 sat), change to the prover. Returns (tx, spent, info)."""
    pv_sk, pv_pk = covenants.key("prover")
    info = c2tree(datatweak(covenants.N_VER, pv_pk), [("verify", leaf)])
    outs = [CTxOut(covenants.CERT_VALUE, covenants.cert_spk(sha(c))) for c in cs] + [CTxOut(0, covenants.p2tr_key_spk(pv_pk))]
    tx = new_tx([(prev_txid, prev_vout, 0xFFFFFFFF)], outs)
    spent = [CTxOut(prev_value, info.scriptPubKey)]

    def wit():
        sh = TaprootSignatureHash(tx, spent, 0, 0, scriptpath=True, leaf_script=leaf, leaf_ver=LEAF_VERSION_0XC2,
                                  codeseparator_pos=0xFFFFFFFF)
        tx.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "verify", *items, sign_schnorr(pv_sk, sh, aux=bytes(32)),
                                                              *cs, pv_pk)
    wit()
    tx.vout[-1].nValue = prev_value - covenants.CERT_VALUE * len(cs) - (int(tx.get_vsize() * fee_rate) + 1)
    wit()
    return tx, spent, info


def meter(leaf, tx, spent):
    stack = tx.wit.vtxinwit[0].scriptWitness.stack
    request = {"script": bytes(leaf).hex(), "witness": [w.hex() for w in stack[:-2]], "info": {},
               "budget": tx.get_weight() * 10_000 - 500_000, "transaction_hex": tx.serialize().hex(),
               "spent_outputs": [{"value": o.nValue, "script_pub_key": bytes(o.scriptPubKey).hex()} for o in spent],
               "stage_script_ends": []}
    path = BUILD / "meter-request.json"
    path.write_text(json.dumps(request))
    p = subprocess.run([str(METER), str(path)], capture_output=True, text=True)
    if not p.stdout:
        raise RuntimeError(p.stderr or f"meter exit {p.returncode}")
    e = json.loads(p.stdout)
    return {k: e.get(k) for k in ("ok", "error", "transaction_weight", "budget", "varops", "main_pc", "pc", "sha256_calls",
                                  "macro_references", "unrolled_bytes", "peak_entries", "peak_payload_bytes",
                                  "final_stack_exact_true", "immediate_success")}


def image_id():
    return bytes.fromhex(subprocess.run([str(HERE / "target/release/bridge-host"), "id"], capture_output=True,
                                        text=True, check=True).stdout.strip())


def example_cs():
    """c_j of the first recorded test_offline batch (lifecycle S1) and, for m = 2, a second bridge's."""
    d = json.loads((PROTO.parent / "measurements/zkproof_difftest.json").read_text())
    rows = [r for r in d["cases"] if r.get("journal_equal")]
    return rows


def measure():
    BUILD.mkdir(exist_ok=True)
    img = image_id()
    twin_receipt = json.loads((TWIN / "receipt.json").read_text())
    twin_seal = (TWIN / "seal.bin").read_bytes()
    twin_jd = bytes.fromhex(twin_receipt["claim"]["journal_digest"])
    out = {"image_id": img.hex()}
    stmt_real = BridgeStatement(statement_receipt(img, sha(b"example journal")))
    stmt_twin = BridgeStatement(twin_receipt, twin_jd=twin_jd)
    _, v_real, ci_real = verifier(stmt_real)
    gen_twin, v_twin, ci_twin = verifier(stmt_twin)
    out["verifier_real"], out["verifier_twin"] = {"bytes": len(v_real), **ci_real}, {"bytes": len(v_twin), **ci_twin}
    items = g.build_witness(gen_twin, twin_receipt, twin_seal)
    out["proof_items"], out["proof_item_bytes"] = len(items), sum(map(len, items))
    fake = sha(b"guest v").hex()
    for m in (1, 2, 4):
        cs = [sha(b"bid %d" % j) + sha(b"th %d" % j) for j in range(m)]
        for name, vs in (("real", v_real), ("twin", v_twin)):
            leaf = build_leaf(vs, m)
            tx, spent, _ = build_v(leaf, items, cs, fake, 0, 10_000_000)
            r = measure_tx(tx, spent)
            main = split_decls(bytes(leaf))[1]
            start = len(bytes(leaf)) - len(main) + 6 * m + 6    # main-script offset after the 6m + 6-byte PI prefix
            row = {"leaf_bytes": len(leaf), "weight": tx.get_weight(), "vsize": tx.get_vsize(),
                   "verifier_main_start": start,
                   "gsrnet_vector_runner": r, "gsr_meter": meter(leaf, tx, spent)}
            out[f"{name}_m{m}"] = row
            print(name, m, json.dumps(row), flush=True)
    rv = json.loads((PROTO.parent / "measurements/real_v.json").read_text())
    out["standin_reference"] = {k: rv[k]["weight"] for k in ("risc0_c_m1", "risc0_c_m2", "risc0_c_m4") if k in rv}
    (PROTO.parent / "measurements/zkproof_v.json").write_text(json.dumps(out, indent=1) + "\n")
    return out


OLD = HERE / "fixtures/receipt-5edc9538"   # the first proof run, made with the ZK-patched checkout
OLD_ROOT = "5edc9538daecff76cae54c2228303261edeeb93ecb9a5547b250fa2c550a5b01"


def old_receipt():
    """(receipt, seal, image_id, c1) of the first run, made under the old inner control root 5edc9538…5b01."""
    run = json.loads((OLD / "old_run.json").read_text())
    receipt = json.loads((OLD / "receipt.json").read_text())
    assert receipt["inner_control_root"] == OLD_ROOT
    return receipt, (OLD / "seal.bin").read_bytes(), bytes.fromhex(run["image_id"]), bytes.fromhex(run["certificate"])


def old_root_check():
    """The old receipt against three leaves; only the first may accept it:
    old image + old root (control: the leaf of the first run), old image + stock root (the root alone differs),
    new image + stock root (the leaf in use now)."""
    receipt, seal, img_old, c1 = old_receipt()
    gen, _, _ = verifier(BridgeStatement(receipt))
    items = g.build_witness(gen, receipt, seal)
    pi = sha(c1)
    cases = {"old image, old root 5edc9538 (control)": statement_receipt(img_old, pi, OLD_ROOT),
             "old image, stock root a54dc85a (root alone differs)": statement_receipt(img_old, pi),
             "new image, stock root (current leaf)": statement_receipt(image_id(), pi)}
    out = {"receipt": str(OLD.relative_to(HERE.parent.parent)), "receipt_inner_control_root": OLD_ROOT, "cases": {}}
    for label, r in cases.items():
        _, vs, _ = verifier(BridgeStatement(r))
        leaf = build_leaf(vs, 1)
        tx, spent, _ = build_v(leaf, items, [c1], sha(b"old root").hex(), 0, 10_000_000)
        row = {"weight": tx.get_weight(), "gsrnet_vector_runner": measure_tx(tx, spent), "gsr_meter": meter(leaf, tx, spent)}
        out["cases"][label] = row
        print(label, json.dumps(row), flush=True)
    c = list(out["cases"].values())
    out["ok"] = ("varops" in c[0]["gsrnet_vector_runner"] and all(x["gsrnet_vector_runner"].get("error") for x in c[1:]))
    (PROTO.parent / "measurements/zkproof_old_root_check.json").write_text(json.dumps(out, indent=1) + "\n")
    return out


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "measure"
    if cmd == "measure":
        measure()
    elif cmd == "old-root":
        old_root_check()
    else:
        sys.exit(__doc__)
