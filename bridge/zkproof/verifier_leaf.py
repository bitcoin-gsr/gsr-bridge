#!/usr/bin/env python3
"""The settle leaves with the real RISC Zero verifier, bound to pi (replaces CSFS(osig, pi, ORACLE_PK)).

Binding. The guest commits journal = pi. The settle leaf computes pi from the transaction (SPEC §4.6) and leaves
jd = SHA-256(pi), the journal digest inside RISC Zero's ReceiptClaim, as the verifier's one extra item. The
verifier derives the claim from jd with the covenant-mode claim builder of risc0-succinct/tools/generate.py (two
tagged hashes) and needs no journal in the witness:

  claim = H(H("risc0.ReceiptClaim") ‖ input(0) ‖ IMAGE_ID ‖ post(halted) ‖
            H(H("risc0.Output") ‖ jd ‖ assumptions(0) ‖ 02 00) ‖ exit 0, 0 ‖ 04 00)

The verifier requires the seal's output globals to carry that claim, so a receipt verifies only for this
image and this transition. IMAGE_ID and the control constants (control ID, padded-suite control root,
stock inner control root a54dc85a…1f56) are compile-time constants of the leaf.

Leaf layout (gsr-net, Tapleaf 0xc2; covenants.build_settle): macro declarations (verifier, then settlement) ‖
settlement checks up to pi ‖ jd alone above the proof items ‖ verifier main, which leaves 01.

  python3 bridge/zkproof/verifier_leaf.py measure     the settlement of an empty batch through the real leaf
                                                 (exact weight) and through the twin leaf executed on a real receipt
                                                 (gsr-net vector runner and gsr-meter) -> measurements/zkproof_v.json
  python3 bridge/zkproof/verifier_leaf.py old-root    the first run's receipt (inner root 5edc9538) against the old
                                                 verifier, the same verifier with the stock root, and the current one,
                                                 each alone in a leaf -> measurements/zkproof_old_root_check.json

The twin is the same generator with the constants of privacy-rollup's committed apply_batch receipt and that
receipt's journal digest pushed in place of jd (jd is computed, then dropped). It executes the complete
settlement (lineage, values, payouts, verifier) on a real seal, so it measures varops; the real leaf differs
only in 32-byte constants and the missing push/drop.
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
BRIDGE = HERE.parent
sys.path.insert(0, str(BRIDGE))
from gsrlib import RISC0, SV  # noqa: E402  (RISC0: v3.0.6 + risc0-v3.0.6.patch only)
R0T = SV / "risc0-succinct/tools"
METER = SV / "recursive-stwo/build/harness/gsr-meter"
sys.path.insert(0, str(R0T))
import generate as g  # noqa: E402
import reference as ref  # noqa: E402
import covenants  # noqa: E402
import ledger  # noqa: E402
import transactions  # noqa: E402
from gsrlib import CTxOut, c2tree, gsr_compress, leaf_witness, measure_tx, new_tx, p2tr_key_spk, sha  # noqa: E402

BUILD = HERE / "build"
TWIN = SV / "privacy-rollup/fixtures/full-joinsplit"
TEMPLATE = TWIN / "receipt.json"   # a padded receipt under the stock control root a54dc85a…1f56


class BridgeStatement(g.Statement):
    """Covenant-mode statement whose journal digest is jd = H(pi), the one stack item above the proof."""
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
    """Generate the verifier for `stmt`, address its deep stack reads from the bottom (`gsr anchor`) and compress it
    with macros (`gsr compress`); results are cached by the plain script's hash."""
    gen = g.Gen(stmt, ref.load_circuit())
    first = gen.generate()[1]
    script, info = gen.generate(first["accesses"], first["pool"])
    code = bytes(script.code)
    out, cinfo = gsr_compress(code, BUILD)
    return gen, out, {"uncompressed_bytes": len(code), **cinfo}


def real_verifier(img):
    """The compressed verifier for this guest image, from the predicted statement (constants of the current prover
    checkout); equal to the one generated from any receipt of the image (regtest_one_batch checks it)."""
    return verifier(BridgeStatement(statement_receipt(img, sha(b"example journal"))))[1]


def base_settlement(vscript, items):
    """S1 of a fresh bridge, an empty batch, through the leaf built around vscript (None: the stand-in) with these
    proof items (None: the stand-in's). Returns (tx, spent outputs, settle_op leaf)."""
    covenants.use_side_system(ledger.REQ_LEN, vscript)
    w = transactions.Wallet("zk measure")
    for k in range(3):
        w.coins.append(transactions.Utxo(sha(b"zk measure %d" % k).hex(), 0, 5_000_000, bytes(w.spk)))
    b = transactions.Bridge(3, 4)
    t0 = ledger.AccountTree(8)
    t0.set(0, covenants.key("zk measure creator")[1], 10_000, 0)
    b.genesis(w, t0.root()[0], t0.total(), ledger.leaves_blob(t0), height=100)
    t1, tr = ledger.run_program(b.bid, t0, b.head.utxo.value, 0, ledger.Batch(beneficiary=covenants.key("zk op")[1]))
    S, spent, _ = b.settle_tx(tr, [], [], w, height=101, proof=items)
    return S, spent, covenants.SETTLE_OP


def bare_tx(vscript, items, jd):
    """A transaction spending a leaf that is the verifier alone: witness = proof items, jd."""
    info = c2tree(covenants.key("bare verifier")[1], [("verify", vscript)])
    tx = new_tx([(sha(b"bare verifier").hex(), 0, 0xFFFFFFFF)], [CTxOut(9_000_000, p2tr_key_spk(covenants.key("bare")[1]))])
    tx.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "verify", *items, jd)
    return tx, [CTxOut(10_000_000, info.scriptPubKey)]


def meter(leaf, tx, spent, budget):
    """gsr-meter on input 0; budget: the transaction's varops budget (from the vector runner)."""
    stack = tx.wit.vtxinwit[0].scriptWitness.stack
    request = {"script": bytes(leaf).hex(), "witness": [w.hex() for w in stack[:-2]], "info": {},
               "budget": budget, "transaction_hex": tx.serialize().hex(),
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
    try:
        S, spent, leaf = base_settlement(None, None)
        out["standin_settle"] = {"leaf_bytes": len(leaf), "weight": S.get_weight(), "vsize": S.get_vsize(),
                                 "gsrnet_vector_runner": measure_tx(S, spent)}
        for name, vs in (("real", v_real), ("twin", v_twin)):
            S, spent, leaf = base_settlement(vs, items)
            r = measure_tx(S, spent)
            row = {"leaf_bytes": len(leaf), "weight": S.get_weight(), "vsize": S.get_vsize(),
                   "gsrnet_vector_runner": r, "gsr_meter": meter(leaf, S, spent, r["budget"])}
            out[f"{name}_settle"] = row
            print(name, json.dumps(row), flush=True)
    finally:
        covenants.use_side_system(ledger.REQ_LEN)
    (BRIDGE.parent / "measurements/zkproof_v.json").write_text(json.dumps(out, indent=1) + "\n")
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
    """The old receipt against three verifiers, each alone in a leaf; only the first may accept it:
    old image + old root (control: the verifier of the first run), old image + stock root (the root alone
    differs), new image + stock root (the verifier in use now)."""
    receipt, seal, img_old, c1 = old_receipt()
    gen, _, _ = verifier(BridgeStatement(receipt))
    items = g.build_witness(gen, receipt, seal)
    pi = sha(c1)    # the first run's journal (one certificate c1 = bridge_id ‖ th)
    cases = {"old image, old root 5edc9538 (control)": statement_receipt(img_old, pi, OLD_ROOT),
             "old image, stock root a54dc85a (root alone differs)": statement_receipt(img_old, pi),
             "new image, stock root (current leaf)": statement_receipt(image_id(), pi)}
    out = {"receipt": str(OLD.relative_to(HERE.parent.parent)), "receipt_inner_control_root": OLD_ROOT, "cases": {}}
    for label, r in cases.items():
        _, vs, _ = verifier(BridgeStatement(r))
        tx, spent = bare_tx(vs, items, sha(pi))
        r = measure_tx(tx, spent)
        row = {"weight": tx.get_weight(), "gsrnet_vector_runner": r, "gsr_meter": meter(vs, tx, spent, r["budget"])}
        out["cases"][label] = row
        print(label, json.dumps(row), flush=True)
    c = list(out["cases"].values())
    out["ok"] = ("varops" in c[0]["gsrnet_vector_runner"] and all(x["gsrnet_vector_runner"].get("error") for x in c[1:]))
    (BRIDGE.parent / "measurements/zkproof_old_root_check.json").write_text(json.dumps(out, indent=1) + "\n")
    return out


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "measure"
    if cmd == "measure":
        measure()
    elif cmd == "old-root":
        old_root_check()
    else:
        sys.exit(__doc__)
