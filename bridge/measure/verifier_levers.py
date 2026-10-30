#!/usr/bin/env python3
"""Q15: how far the bridge's STARK verifier can shrink. Measures the size levers of docs/notes/verifier-size-levers.md
and writes measurements/verifier_levers.json (each subcommand updates its own keys).

  python3 bridge/measure/verifier_levers.py selftest      the variant generator (r0_variant.py) at stock parameters
                                                          emits Ekrem's script and witness byte for byte
  python3 bridge/measure/verifier_levers.py compress      lever 1: gsr-tooling (`gsr anchor` + `gsr compress`) rerun on
                                                          the current verifier, uncached, with lower bounds
  python3 bridge/measure/verifier_levers.py calibrate     the no-verify method (synthetic witnesses) on the stock verifier
  python3 bridge/measure/verifier_levers.py security      soundness per setting (RISC Zero's calculator, ported)
  python3 bridge/measure/verifier_levers.py config Q D R  one setting: Q queries, D-byte digests, blowup R
  python3 bridge/measure/verifier_levers.py sweep         every setting in the note (about an hour uncached)
  python3 bridge/measure/verifier_levers.py combos        the combinations (settings + estimated grinding check)
  python3 bridge/measure/verifier_levers.py crosscheck DIR Q…  the Q-query verifier alone in a leaf on one of our own
                                                          receipts (DIR holds receipt.json and seal.bin)
  python3 bridge/measure/verifier_levers.py summary [--md]  print the settings from the JSON (--md: the note's rows)

Every setting builds the bridge's settlement of an empty batch (verifier_leaf.base_settlement) around the
compressed verifier for the bridge's image (its weight is exact) and executes a twin of it:
- real proof (D = 32, R = 4, any Q <= 50): the twin leaf (privacy-rollup's committed receipt, as in zkproof_v.json)
  with the first Q queries of that receipt's real seal; a Q-query proof is exactly a stock seal truncated to Q queries
  (queries are drawn one after another from the transcript), so this is a consensus pass on a real seal;
- otherwise (synthetic): the real leaf with every OP_VERIFY of the verifier replaced by OP_DROP (`no_verify`, same
  grammar and length) on a witness of the right sizes cut from the real seal. It executes every operation a valid
  proof would; `calibrate` measures how far this is from a real pass.
Varops: gsr-net's vector runner (consensus) and gsr-meter. Weight in WU only.

Inputs: Ekrem's generator and fixtures (GSR_STARK_VERIFIER), gsr-tooling (GSR_TOOL), the gsr vector runner
(GSR_TEST_BITCOIN). The image ID defaults to the bridge's (`bridge-host id` in the main checkout on 2026-10-30);
override with BRIDGE_IMAGE_ID. Caches and scratch files go to bridge/build/levers/.
"""
import json
import math
import os
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
BRIDGE = HERE.parent
OUT = BRIDGE.parent / "measurements/verifier_levers.json"
BUILD = BRIDGE / "build/levers"


def _bitcoin_root() -> Path:
    """The directory holding core/ and projects/ (this checkout may be a worktree, deeper than gsrlib assumes)."""
    for p in BRIDGE.parents:
        if (p / "core/gsr").is_dir() and (p / "projects").is_dir():
            return p
    raise SystemExit("set GSR_BITCOIN_ROOT")


os.environ.setdefault("GSR_BITCOIN_ROOT", str(_bitcoin_root()))
BUILD.mkdir(parents=True, exist_ok=True)


def _capnp_shim() -> Path:
    """test_bitcoin links Homebrew capnp 1.2.0, replaced by 1.5.0: 1.2.0-named symlinks (bridge/zkproof/README.md)."""
    shim = BUILD / "capnp-shim"
    shim.mkdir(exist_ok=True)
    lib = Path("/opt/homebrew/opt/capnp/lib")
    for name in ("libcapnp", "libcapnp-rpc", "libkj", "libkj-async"):
        link = shim / f"{name}.1.2.0.dylib"
        if not link.exists() and (lib / f"{name}.1.5.0.dylib").exists():
            link.symlink_to(lib / f"{name}.1.5.0.dylib")
    return shim


os.environ.setdefault("DYLD_LIBRARY_PATH", str(_capnp_shim()))

sys.path[:0] = [str(BRIDGE), str(BRIDGE / "zkproof"), str(HERE)]
import ledger  # noqa: E402


def _native_ledger() -> None:
    """The settlement needs the program's native runner (bridge-core's `ledger` example). The zkproof workspace
    resolves risc0 by a path that breaks in a git worktree, so build a standalone copy of bridge/zkproof/core."""
    import shutil
    dst = BUILD / "core"
    if dst.exists():
        shutil.rmtree(dst / "src", ignore_errors=True)
        shutil.rmtree(dst / "examples", ignore_errors=True)
    shutil.copytree(ledger.ZK / "core", dst, dirs_exist_ok=True)
    shutil.copy(ledger.ZK / "Cargo.lock", dst / "Cargo.lock")
    shutil.copy(ledger.ZK / "rust-toolchain.toml", dst / "rust-toolchain.toml")
    manifest = dst / "Cargo.toml"
    text = manifest.read_text()
    if "[workspace]" not in text:
        manifest.write_text(text + "\n[workspace]\n\n[profile.release]\nopt-level = 3\n")
    subprocess.run(["cargo", "build", "--release", "-q", "--example", "ledger"], cwd=dst, check=True)
    ledger.NATIVE, ledger._built = dst / "target/release/examples/ledger", True


_native_ledger()
import verifier_leaf as vl  # noqa: E402
import r0_variant as r0v  # noqa: E402
from gsrlib import GSR_TOOL, gsr, gsr_compress, measure_tx, sha  # noqa: E402
from gsr import read_compact  # noqa: E402  (Ekrem's assembler, on the path through r0_variant)

g, ref = vl.g, vl.ref
IMAGE_ID = bytes.fromhex(os.environ.get("BRIDGE_IMAGE_ID",
                                        "2f5b61b0269834a44b0af0962afc65a47f941c96cdc6fb0dab53ccceb9076886"))
BASELINE = {"settlement_weight": 309820, "verifier_bytes": 77140, "twin_varops": 1857019530,
            "twin_budget": 3095750000, "source": "measurements/zkproof_v.json"}
STANDIN_SETTLE_WEIGHT = 3215   # the same settlement with the stand-in verifier (zkproof_v.json)
OP_VERIFY, OP_DROP = 0x69, 0x75


# ---------------------------------------------------------------------------------------------------------------
# helpers

def load() -> dict:
    return json.loads(OUT.read_text()) if OUT.exists() else {}


def save(key: str, value) -> None:
    res = load()
    res[key] = value
    OUT.write_text(json.dumps(res, indent=1) + "\n")


def twin_inputs():
    receipt = json.loads((vl.TWIN / "receipt.json").read_text())
    return receipt, (vl.TWIN / "seal.bin").read_bytes(), bytes.fromhex(receipt["claim"]["journal_digest"])


def hints_for(gen, receipt: dict, seal: bytes) -> list[bytes]:
    """DEEP hints of a stock seal (all 50 queries), cached by seal hash (the reference verifier takes a while)."""
    cache = BUILD / f"hints-{sha(seal).hex()[:16]}.json"
    if cache.exists():
        return [bytes.fromhex(h) for h in json.loads(cache.read_text())]
    hints = r0v.prover_hints(gen, receipt, seal)
    cache.write_text(json.dumps([h.hex() for h in hints]))
    return hints


def plain_script(gen) -> tuple[bytes, dict]:
    first = gen.generate()[1]
    script, info = gen.generate(first["accesses"], first["pool"])
    return bytes(script.code), info


def compressed(gen) -> tuple[bytes, bytes, dict]:
    """(plain, compressed, summary); gsr anchor + gsr compress, cached by the plain script's hash."""
    plain, info = plain_script(gen)
    out, cinfo = gsr_compress(plain, BUILD)
    return plain, out, {"plain_bytes": len(plain), "query_body_bytes": info["query_body_bytes"],
                        "functions": len(info["functions"]), **cinfo}


def no_verify(script: bytes) -> tuple[bytes, int]:
    """Every OP_VERIFY instruction (in declarations and main script) becomes OP_DROP: the same stack effect on a
    true value, one byte for one, so the macro grammar, the unrolled length and the unrolling charge are unchanged."""
    out, i, n = bytearray(script), 0, 0
    while i < len(script):
        op = script[i]
        if op == OP_VERIFY:
            out[i], n = OP_DROP, n + 1
        i += 1
        if op in (0xD0, 0xD1):
            i = read_compact(script, i)[1]
        elif 1 <= op <= 75:
            i += op
        elif op in (0x4C, 0x4D, 0x4E):
            w = {0x4C: 1, 0x4D: 2, 0x4E: 4}[op]
            i += w + int.from_bytes(script[i:i + w], "little")
    return bytes(out), n


def meter(leaf: bytes, tx, spent, budget: int) -> dict:
    """gsr-meter on input 0 (vl.meter, with the request file in our build dir)."""
    stack = tx.wit.vtxinwit[0].scriptWitness.stack
    request = {"script": bytes(leaf).hex(), "witness": [w.hex() for w in stack[:-2]], "info": {},
               "budget": budget, "transaction_hex": tx.serialize().hex(),
               "spent_outputs": [{"value": o.nValue, "script_pub_key": bytes(o.scriptPubKey).hex()} for o in spent],
               "stage_script_ends": []}
    path = BUILD / "meter-request.json"
    path.write_text(json.dumps(request))
    p = subprocess.run([str(vl.METER), str(path)], capture_output=True, text=True)
    if not p.stdout:
        raise RuntimeError(p.stderr or f"meter exit {p.returncode}")
    e = json.loads(p.stdout)
    return {k: e.get(k) for k in ("ok", "error", "transaction_weight", "budget", "varops", "sha256_calls",
                                  "macro_references", "unrolled_bytes", "peak_entries", "peak_payload_bytes",
                                  "final_stack_exact_true")}


def settle(vscript: bytes, items: list[bytes]) -> dict:
    S, spent, leaf = vl.base_settlement(vscript, items)
    r = measure_tx(S, spent)
    row = {"leaf_bytes": len(leaf), "weight": S.get_weight(), "vector_runner": r}
    row["gsr_meter"] = meter(leaf, S, spent, r["budget"])
    return row


# ---------------------------------------------------------------------------------------------------------------
# security: RISC Zero's soundness calculator (risc0/zkp/src/prove/soundness.rs, v3.0.6), ported for any number of
# queries, blowup and grinding bits. Parameters of the recursion circuit's final (identity) proof: po2 18.

M_JOHNSON, ETA = 16.0, 0.05


def soundness(queries: int, inv_rate: int, grind: int = 0, po2: int = 18) -> dict:
    taps = ref.TapSet(ref.load_circuit())
    w_accum = taps.group_size(ref.GROUP_ACCUM)
    n_trace_polys = w_accum + taps.group_size(ref.GROUP_CODE) + taps.group_size(ref.GROUP_DATA)
    max_degree, ext = 5.0, 4
    n_seg = max_degree - 1
    biggest_combo = max(len(taps.combo(i)) for i in range(taps.combos_count))
    K = float(ref.P) ** ext
    trace = float(1 << po2)
    lde = trace * inv_rate
    rho = 1.0 / inv_rate
    rounds, c = 0, (1 << po2) * ext
    while c // ext > 256:
        c //= 16
        rounds += 1
    plonk = w_accum / ext * (max_degree - 2) * trace / K
    grind_f = 2.0 ** -grind

    def e_fri(theta, e_gap):
        const = (n_trace_polys + n_seg - 0.5) * e_gap + (2 * M_JOHNSON + 1) * (lde + 1) * (16 * rounds) / (
            math.sqrt(rho) * K)
        return const + (1 - theta) ** queries * grind_f

    def deep_ali(l_plus):
        h_plus = trace + biggest_combo
        e_deep = l_plus * (n_seg * (h_plus - 1) + (trace - 1)) / (K - trace - lde)
        return e_deep + l_plus * n_trace_polys / K

    # proven, list-decoding regime (Johnson bound)
    alpha = (1 + 1 / (2 * M_JOHNSON)) * math.sqrt(rho)
    rho_plus = (trace + biggest_combo) / lde
    m_plus = math.ceil(1 / (biggest_combo * (alpha / math.sqrt(rho_plus) - 1)))
    l_plus = (m_plus + 0.5) / math.sqrt(rho_plus)
    gap = (M_JOHNSON + 0.5) ** 7 / (3 * math.sqrt(rho) ** 3) * lde ** 2 / K
    proven = -math.log2(plonk + e_fri(1 - alpha, gap) + deep_ali(l_plus))
    # conjectured (proximity-gaps conjecture 8.4 and DEEP-FRI conjecture 2.3)
    theta = 1 - rho - ETA
    gap_c = 1 / (ETA * rho) * (n_trace_polys * lde) / K
    l_plus_c = lde / (1 - rho_plus - theta)
    strict = -math.log2(plonk + e_fri(theta, gap_c) + deep_ali(l_plus_c))
    # ethSTARK toy-problem conjecture: what RISC Zero quotes ("97 bits")
    toy = -math.log2(plonk + 1 / K + rho ** queries * grind_f)
    return {"queries": queries, "inv_rate": inv_rate, "grind_bits": grind,
            "fri_query_bits": round(queries * math.log2(inv_rate) + grind, 2),
            "toy_conjectured": round(toy, 2), "conjectured_strict": round(strict, 2), "proven_list_decoding": round(proven, 2),
            "cap_grand_product": round(-math.log2(plonk), 2)}


def digest_bits(d: int) -> dict:
    """Truncated SHA-256 Merkle commitments: binding is collision resistance, 4d bits classically (birthday)."""
    return {"digest_bytes": d, "collision_bits": 4 * d, "collision_bits_quantum_bht": round(8 * d / 3, 1)}


def security() -> dict:
    rows = []
    for q, r, gb in [(50, 4, 0), (40, 4, 0), (30, 4, 0), (25, 4, 0), (20, 4, 0), (64, 4, 0), (30, 4, 40),
                     (25, 4, 50), (34, 8, 0), (25, 16, 0), (20, 16, 20), (43, 8, 0), (32, 16, 0), (26, 32, 0),
                     (22, 64, 0)]:
        rows.append(soundness(q, r, gb))
    out = {"source": "risc0/zkp/src/prove/soundness.rs (RISC Zero v3.0.6), ported; recursion circuit, po2 18",
           "rows": rows, "digests": [digest_bits(d) for d in (32, 26, 24, 20)]}
    save("security", out)
    for r in rows:
        print(r)
    return out


# ---------------------------------------------------------------------------------------------------------------
# settings

def stmts():
    receipt, seal, jd = twin_inputs()
    real = vl.BridgeStatement(vl.statement_receipt(IMAGE_ID, sha(b"example journal")))
    twin = vl.BridgeStatement(receipt, twin_jd=jd)
    return real, twin, receipt, seal


def config(q: int, d: int, r: int) -> dict:
    """One setting: the real leaf's settlement (weight) and an execution (varops), see the module docstring."""
    t0 = time.time()
    p = r0v.Params(q, d, r)
    circuit = ref.load_circuit()
    real_stmt, twin_stmt, receipt, seal = stmts()
    gen_real = r0v.Gen(real_stmt, circuit, p)
    gen_twin = r0v.Gen(twin_stmt, circuit, p)
    hints = hints_for(gen_twin, receipt, seal)
    items = r0v.build_witness(gen_twin, receipt, seal, hints)
    real_proof = d == 32 and r == 4 and q <= r0v.SEAL_QUERIES
    _, v_real, ci_real = compressed(gen_real)
    row = {"queries": q, "digest_bytes": d, "inv_rate": r,
           "witness": "real seal (first %d queries of privacy-rollup full-joinsplit)" % q if real_proof else
           "synthetic (real seal re-cut to the sizes of this setting)",
           "proof_items": len(items), "proof_item_bytes": sum(map(len, items)),
           "verifier": {"bytes": len(v_real), **ci_real}}
    real = settle(v_real, items)
    row["settlement"] = {"weight": real["weight"], "leaf_bytes": real["leaf_bytes"],
                         "budget": real["vector_runner"]["budget"]}
    if real_proof:
        _, v_twin, ci_twin = compressed(gen_twin)
        run = settle(v_twin, items)
        row["execution"] = {"method": "twin leaf, real proof (consensus)", "verifier_bytes": len(v_twin), **run}
    else:
        nv, n = no_verify(v_real)
        run = settle(nv, items)
        row["execution"] = {"method": "real leaf, no-verify (OP_VERIFY -> OP_DROP in %d places)" % n, **run}
    varops = run["vector_runner"].get("varops")
    row["varops"] = varops
    if varops is not None:
        budget = row["settlement"]["budget"]
        row["headroom"] = budget - varops
        row["budget_share"] = round(varops / budget, 4)
        row["varops_floor_wu"] = math.ceil(row["settlement"]["weight"] - row["headroom"] / 10_000)
    row["security"] = {**soundness(q, r), **digest_bits(d)}
    row["seconds"] = round(time.time() - t0, 1)
    save(f"config_{p.label()}", row)
    print(p.label(), json.dumps({k: row.get(k) for k in ("proof_item_bytes", "varops", "headroom", "varops_floor_wu")}),
          row["settlement"], len(v_real), flush=True)
    return row


SWEEP = [
    # lever 4: fewer queries at the stock blowup (real seals)
    (50, 32, 4), (40, 32, 4), (30, 32, 4), (25, 32, 4), (20, 32, 4),
    # lever 2: 26-byte digests
    (50, 26, 4),
    # lever 4: larger blowup, at ~100 and ~128 bits of FRI query security
    (34, 32, 8), (25, 32, 16), (43, 32, 8), (32, 32, 16), (26, 32, 32),
    # lever 5: combinations (the query part; grinding is added by `combos`)
    (34, 26, 8), (25, 26, 16), (25, 26, 4), (20, 26, 16), (18, 26, 16), (14, 26, 32), (35, 26, 4), (20, 32, 32),
]

# Combinations: (name, setting, grinding bits). Grinding is not generated: its on-chain check (an 8-byte nonce item,
# one SHA-256 over the transcript pool and the nonce, a zero-bits check) is estimated at GRIND_WU and GRIND_VAROPS.
GRIND_WU, GRIND_VAROPS = 25, 20_000
COMBOS = [
    ("today", (50, 32, 4), 0),
    ("~100: 26-byte digests", (50, 26, 4), 0),
    ("~100: 26 B, 35 queries + 30 grinding bits", (35, 26, 4), 30),
    ("~100: 26 B, blowup 8, 34 queries", (34, 26, 8), 0),
    ("~100: 26 B, blowup 16, 25 queries", (25, 26, 16), 0),
    ("~100: 26 B, blowup 16, 20 queries + 20 bits", (20, 26, 16), 20),
    ("~100: 26 B, blowup 16, 18 queries + 28 bits", (18, 26, 16), 28),
    ("~100: 26 B, blowup 32, 14 queries + 30 bits", (14, 26, 32), 30),
    ("128 FRI: blowup 8, 43 queries", (43, 32, 8), 0),
    ("128 FRI: blowup 16, 32 queries", (32, 32, 16), 0),
    ("128 FRI: blowup 32, 26 queries", (26, 32, 32), 0),
    ("128 FRI: blowup 16, 25 queries + 28 bits", (25, 32, 16), 28),
    ("128 FRI: blowup 32, 20 queries + 28 bits", (20, 32, 32), 28),
]


def sweep(only=None) -> None:
    for c in only or SWEEP:
        config(*c)


def combos() -> list:
    """The combinations of the note, from measured settings plus the estimated grinding check."""
    res, out = load(), []
    for name, (q, d, r), gb in COMBOS:
        row = res.get(f"config_{r0v.Params(q, d, r).label()}")
        if row is None:
            print("missing", name)
            continue
        w = row["settlement"]["weight"] + (GRIND_WU if gb else 0)
        v = row["varops"] + (GRIND_VAROPS if gb else 0)
        budget = row["settlement"]["budget"] + (10_000 * GRIND_WU if gb else 0)
        out.append({"name": name, "queries": q, "digest_bytes": d, "inv_rate": r, "grind_bits": gb,
                    "witness": row["witness"].split(" ")[0], "weight": w, "varops": v, "budget": budget,
                    "varops_floor_wu": math.ceil(w - (budget - v) / 10_000),
                    "label": ("measured" if row["witness"].startswith("real") else "synthetic")
                    + (" + estimated grinding check" if gb else ""),
                    "security": {**soundness(q, r, gb), **digest_bits(d)}})
    save("combinations", {"grind_check_estimate": {"wu": GRIND_WU, "varops": GRIND_VAROPS}, "rows": out})
    for c in out:
        s = c["security"]
        print(f"| {c['name']} | {c['weight']:,} | {c['varops'] / 1e9:.3f} B | {c['varops_floor_wu']:,} "
              f"| {c['weight'] - c['varops_floor_wu']:,} | {s['toy_conjectured']} / {s['fri_query_bits']:g} / "
              f"{s['proven_list_decoding']} | {s['collision_bits']} | {c['label']} |")
    return out


# ---------------------------------------------------------------------------------------------------------------
# lever 1: gsr-tooling rerun

def lever_compress() -> dict:
    """Rerun gsr-tooling on the current verifier (no cache), with the anchoring tried at each depth, gsr info's
    lower bounds and the near-duplicate report."""
    real_stmt, _, _, _ = stmts()
    gen = r0v.Gen(real_stmt, ref.load_circuit())
    plain, _ = plain_script(gen)
    tool = {"path": str(GSR_TOOL),
            "version": subprocess.run([str(GSR_TOOL), "--version"], capture_output=True, text=True).stdout.strip(),
            "binary_mtime": time.strftime("%Y-%m-%d %H:%M", time.localtime(GSR_TOOL.stat().st_mtime))}
    t0 = time.time()
    anchored, ainfo = gsr("anchor", plain)
    t1 = time.time()
    out, cinfo = gsr("compress", anchored)
    t2 = time.time()
    _, plain_c = gsr("compress", plain)
    info = json.loads(subprocess.run([str(GSR_TOOL), "info", "--bounds"], input=out.hex(), capture_output=True,
                                     text=True).stdout)
    near = subprocess.run([str(GSR_TOOL), "near-duplicates"], input=anchored.hex(), capture_output=True, text=True)
    (BUILD / "near-duplicates.txt").write_text(near.stdout)
    res = {"tool": tool, "plain_bytes": len(plain), "anchored_bytes": len(anchored), "compressed_bytes": len(out),
           "baseline_bytes": BASELINE["verifier_bytes"], "anchor": ainfo, "compress": cinfo,
           "compress_without_anchor": plain_c, "info_bounds": info, "near_duplicates_head": near.stdout[:3000],
           "seconds": {"anchor": round(t1 - t0, 1), "compress": round(t2 - t1, 1)}}
    if out != gsr_compress(plain, BUILD)[0]:
        res["note"] = "differs from the cached result"
    save("lever1_compress", res)
    print(json.dumps({k: res[k] for k in ("plain_bytes", "anchored_bytes", "compressed_bytes", "baseline_bytes")}))
    return res


# ---------------------------------------------------------------------------------------------------------------
# checks

def selftest() -> dict:
    """At stock parameters the variant must equal Ekrem's generator: script (both statements) and witness."""
    circuit = ref.load_circuit()
    real_stmt, twin_stmt, receipt, seal = stmts()
    out = {}
    for name, st in (("real", real_stmt), ("twin", twin_stmt)):
        a = plain_script(g.Gen(st, circuit))[0]
        b = plain_script(r0v.Gen(st, circuit))[0]
        out[f"script_{name}"] = {"equal": a == b, "bytes": len(a)}
    gen0 = g.Gen(twin_stmt, circuit)
    gen1 = r0v.Gen(twin_stmt, circuit)
    hints = hints_for(gen1, receipt, seal)
    out["witness_equal"] = g.build_witness(gen0, receipt, seal, hints) == r0v.build_witness(gen1, receipt, seal, hints)
    for q, d, r in ((25, 32, 4), (50, 26, 4), (34, 32, 8), (25, 26, 16)):
        gen = r0v.Gen(twin_stmt, circuit, r0v.Params(q, d, r))
        items = r0v.build_witness(gen, receipt, seal, hints)
        out[f"sizes_q{q}_d{d}_r{r}"] = {"items": len(items), "bytes": sum(map(len, items)),
                                        "per_query": sum(map(len, items[:15]))}
    out["ok"] = out["script_real"]["equal"] and out["script_twin"]["equal"] and out["witness_equal"]
    save("selftest", out)
    print(json.dumps(out, indent=1))
    return out


def calibrate() -> dict:
    """How well the no-verify method measures varops, on the stock verifier and the real seal:
    A twin leaf, real pass (zkproof_v.json's figure); B the real leaf no-verify on the same witness (only the claim
    check fails); C the real leaf no-verify with every Merkle cap altered, so the transcript, the challenges and
    all queried positions differ from the proof's (a witness that is wrong everywhere, like a synthetic one)."""
    circuit = ref.load_circuit()
    real_stmt, twin_stmt, receipt, seal = stmts()
    gen_real, gen_twin = r0v.Gen(real_stmt, circuit), r0v.Gen(twin_stmt, circuit)
    hints = hints_for(gen_twin, receipt, seal)
    items = r0v.build_witness(gen_twin, receipt, seal, hints)
    _, v_real, _ = compressed(gen_real)
    _, v_twin, _ = compressed(gen_twin)
    nv, n = no_verify(v_real)
    res = {"A_twin_real_pass": settle(v_twin, items), "B_real_leaf_no_verify": settle(nv, items)}
    bad = list(items)
    for k in range(len(bad)):
        if len(bad[k]) == 32 * 32:   # the seven caps
            bad[k] = b"".join(sha(bad[k][i:i + 32]) for i in range(0, 1024, 32))
    res["C_real_leaf_no_verify_altered_caps"] = settle(nv, bad)
    va = res["A_twin_real_pass"]["vector_runner"]["varops"]
    for k in ("B_real_leaf_no_verify", "C_real_leaf_no_verify_altered_caps"):
        vb = res[k]["vector_runner"].get("varops")
        res[k]["delta_vs_A"] = None if vb is None else vb - va
    res["verify_ops_replaced"] = n
    save("calibrate", res)
    print(json.dumps({k: (v["vector_runner"], v.get("delta_vs_A")) for k, v in res.items() if isinstance(v, dict)}))
    return res


def crosscheck(proof_dir: Path, qs: list[int]) -> dict:
    """Each Q-query verifier alone in a leaf, on one of the bridge's own receipts (an earlier image of our guest):
    a consensus pass on our program's real seal, truncated to Q queries."""
    receipt = json.loads((proof_dir / "receipt.json").read_text())
    seal = (proof_dir / "seal.bin").read_bytes()
    journal = bytes.fromhex(receipt["journal"])
    circuit = ref.load_circuit()
    res = {"receipt": str(proof_dir), "image_id": receipt["claim"]["pre"], "rows": {}}
    for q in qs:
        gen = r0v.Gen(vl.BridgeStatement(receipt), circuit, r0v.Params(q))
        items = r0v.build_witness(gen, receipt, seal, hints_for(gen, receipt, seal))
        _, vs, _ = compressed(gen)
        tx, spent = vl.bare_tx(vs, items, sha(journal))
        r = measure_tx(tx, spent)
        res["rows"][q] = {"weight": tx.get_weight(), "verifier_bytes": len(vs), "proof_item_bytes": sum(map(len, items)),
                          "vector_runner": r}
        print(q, res["rows"][q], flush=True)
    save("crosscheck_bare_leaf", res)
    return res


def summary_md() -> None:
    """The settings as markdown rows (the note's tables)."""
    res = load()
    base = res["config_q50_d32_r4"]
    for k, row in sorted(res.items(), key=lambda kv: (kv[1].get("inv_rate", 0), -kv[1].get("digest_bytes", 0),
                                                       -kv[1].get("queries", 0)) if kv[0].startswith("config_") else (0,)):
        if not k.startswith("config_"):
            continue
        s, st = row["security"], row["settlement"]
        real = row["witness"].startswith("real")
        print(f"| Q {row['queries']}, {row['digest_bytes']} B, blowup {row['inv_rate']} | {'real' if real else 'synthetic'} "
              f"| {row['proof_item_bytes']:,} | {row['verifier']['bytes']:,} | **{st['weight']:,}** "
              f"| {st['weight'] - base['settlement']['weight']:+,} | {row['varops'] / 1e9:.3f} / {st['budget'] / 1e9:.3f} B "
              f"({row['budget_share']:.0%}) | {row['varops_floor_wu']:,} | {s['toy_conjectured']} / {s['fri_query_bits']:g} "
              f"/ {s['proven_list_decoding']} | {s['collision_bits']} |")


def summary() -> None:
    res = load()
    print(f"{'setting':16} {'witness':9} {'proof B':>8} {'script B':>8} {'settle WU':>9} {'varops':>13} "
          f"{'share':>6} {'floor WU':>8} {'toy':>6} {'FRI':>5} {'proven':>6} {'coll':>4}")
    for k, row in res.items():
        if not k.startswith("config_"):
            continue
        s = row["security"]
        print(f"{k[7:]:16} {'real' if row['witness'].startswith('real') else 'synth':9} {row['proof_item_bytes']:8} "
              f"{row['verifier']['bytes']:8} {row['settlement']['weight']:9} {row.get('varops') or 0:13,} "
              f"{row.get('budget_share') or 0:6} {row.get('varops_floor_wu') or 0:8} {s['toy_conjectured']:6} "
              f"{s['fri_query_bits']:5} {s['proven_list_decoding']:6} {s['collision_bits']:4}")


if __name__ == "__main__":
    cmd, args = (sys.argv[1] if len(sys.argv) > 1 else "summary"), sys.argv[2:]
    if cmd == "selftest":
        selftest()
    elif cmd == "compress":
        lever_compress()
    elif cmd == "calibrate":
        calibrate()
    elif cmd == "security":
        security()
    elif cmd == "config":
        config(*map(int, args))
    elif cmd == "sweep":
        sweep([tuple(map(int, a.split(","))) for a in args] or None)
    elif cmd == "combos":
        combos()
    elif cmd == "crosscheck":
        crosscheck(Path(args[0]), [int(a) for a in args[1:]] or [50, 25])
    elif cmd == "summary":
        summary_md() if args[:1] == ["--md"] else summary()
    else:
        sys.exit(__doc__)
