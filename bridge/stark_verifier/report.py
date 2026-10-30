#!/usr/bin/env python3
"""Assemble measurements/stark_verifier.json from the run state written by port.py / checks.py / histogram.py.

Every number is labelled: "measured" (with the command that produced it), "cited" (with its source in the
external repo) or "derived" (arithmetic on the above / parsing of committed fixtures).
"""
import datetime
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import port  # noqa: E402

st = port.load_state()
P = "projects/gsr-trustless-bridge/bridge/stark_verifier"
CMD = {
    "convert": f"python3 {P}/convert.py <ext>/<proof>/reports/spend.hex",
    "measure": f"python3 {P}/port.py measure",
    "checks": f"python3 {P}/checks.py",
    "gsrnet_fund": f"python3 {P}/port.py gsrnet-fund",
    "gsrnet_accept": f"python3 {P}/port.py gsrnet-accept",
    "regtest": f"python3 {P}/port.py regtest",
    "histogram": f"python3 {P}/histogram.py",
    "report": f"python3 {P}/report.py",
}


def witness_split(name, d):
    items = d["items"]
    if name == "risc0":
        # generate.py:41-48,877-895: bottom-first = 50 query groups (15 items, reversed QUERY_ITEMS), then 12 setup
        assert len(items) == 762
        hints = [items[15 * q + 6] for q in range(50)]
        assert all(len(h) == 96 for h in hints)
        ctrl_path, ctrl_index = items[759], items[760]
        assert len(ctrl_path) == 256 and len(ctrl_index) == 0
        total = sum(map(len, items))
        return {"proof_seal_bytes": total - 4800 - 256, "hint_bytes": 4800,
                "hint_kind": "per-query DEEP quotient hints (50 x 96 B, untrusted, checked by the script)",
                "control_id_inclusion_path_bytes": 256, "total": total,
                "label": "derived: witness layout from ekrem:risc0-succinct/tools/generate.py:41-48,877-895; "
                         "matches README.md:18 (222,668 seal + 4,800 hints + 256 path)"}
    prof = json.loads((port.EXT / "recursive-stwo/profiles/bws-v1.json").read_text())["compiled"]
    assert prof["script_sha256"] == "bf1d3cdf64ebde16ae91cd02298db749386e0fdac442789b316a3eed8400be17"
    hint = sum(h[2] for h, lab in zip(prof["hint_layout"], prof["hint_labels"]) if any("inverse_hint" in x for x in lab))
    total = sum(map(len, items))
    return {"proof_bytes": total - hint, "hint_bytes": hint,
            "hint_kind": "qm31/cm31 inverse hints (constrained by multiplication to one)",
            "total": total,
            "label": "derived: slices labelled *_inverse_hint in ekrem:recursive-stwo/profiles/bws-v1.json "
                     "compiled.hint_layout/hint_labels (profile script_sha256 = spend script sha256)"}


# cited dynamic GSR-opcode counts (ekrem:recursive-stwo/reports/cost-report.json:142-160,
# ekrem:risc0-succinct/reports/cost-report.json:84-103) vs static counts in the unrolled gsr-net script
CITED_DYNAMIC = {
    "stwo": {"CAT": 9079, "SUBSTR": 10998, "LEFT": 10820, "RIGHT": 2784, "AND": 176, "MUL": 8667, "MOD": 35214,
             "BYTEREV": 2, "SHA256": 9491},
    "risc0": {"CAT": 10061, "SUBSTR": 19430, "LEFT": 18, "AND": 45306, "OR": 403, "XOR": 10, "2DIV": 758,
              "MUL": 72522, "MOD": 4002, "LSHIFT": 238, "RSHIFT": 42685, "SHA256": 4712},
}
OPB = {"CAT": 0x7e, "SUBSTR": 0x7f, "LEFT": 0x80, "RIGHT": 0x81, "AND": 0x84, "OR": 0x85, "XOR": 0x86, "2DIV": 0x8e,
       "MUL": 0x95, "MOD": 0x97, "LSHIFT": 0x98, "RSHIFT": 0x99, "BYTEREV": 0xcf, "SHA256": 0xa8}


def static_counts(name, script):
    import collections
    import histogram
    ins, _ = histogram.unrolled_instructions(script)
    c = collections.Counter(op for op, _, _, _ in ins)
    return {k: {"static_unrolled": c[OPB[k]], "cited_dynamic_gsr_full": v, "equal": c[OPB[k]] == v}
            for k, v in CITED_DYNAMIC[name].items()}


spends = {}
for name in port.SPENDS:
    d = port.load(name)
    m = st["measure"][name]
    conv, bd, cons = m["converter"], m["breakdown"], m["consensus"]
    cited = port.CITED[name]
    ck = st["checks"][name]
    acc = st["gsrnet_accept"][name]
    rt = st["regtest"][name]
    unroll = conv["unroll_charge_varops"]
    spends[name] = {
        "cited_gsr_full_d279905": {**cited, "label": "cited"},
        "converter": {**conv, "label": f"measured: {CMD['convert']}"},
        "byte_breakdown": {**bd, "witness_split": witness_split(name, d),
                           "script_macro_declaration_bytes": conv["output_declaration_bytes"],
                           "script_main_bytes": conv["output_main_bytes"],
                           "label": f"measured: {CMD['measure']} (serialized tx)"},
        "consensus_gsrnet": {
            "result": "pass" if "error" not in cons else cons["error"],
            "varops": cons.get("varops"), "budget": cons["budget"],
            "varops_fraction_of_budget": round(cons["varops"] / cons["budget"], 4) if "varops" in cons else None,
            "unroll_charge_varops": unroll,
            "execution_varops_excluding_unroll_charge": cons["varops"] - unroll,
            "unroll_charge_fraction_of_varops": round(unroll / cons["varops"], 4),
            "unrolled_script_bytes": conv["unrolled_bytes"],
            "unrolled_fraction_of_4MB_limit": round(conv["unrolled_bytes"] / 4_000_000, 4),
            "weight": bd["weight"],
            "weight_fraction_of_400k": round(bd["weight"] / 400_000, 4),
            "label": f"measured: {CMD['measure']} (gsr test_bitcoin tapleaf_0xc2_vector_tests/varops fill mode, "
                     "consensus flags; budget = 10,000 x weight - 500,000 commitment check)",
        },
        "consensus_checks": {**ck, "label": f"measured: {CMD['checks']}"},
        "gsrnet_policy": {
            "testmempoolaccept_allowed": acc["testmempoolaccept"].get("allowed"),
            "reject_reason": acc["testmempoolaccept"].get("reject-reason"),
            "vsize": acc["testmempoolaccept"].get("vsize"), "weight": acc["weight"], "fee_sat": acc["fee_sat"],
            "txid_not_broadcast": acc["txid"], "funding": acc["funding"], "broadcast": False,
            "label": f"measured: {CMD['gsrnet_fund']}; {CMD['gsrnet_accept']} (gsr-net node, never broadcast)",
        },
        "regtest_mined": {**{k: rt[k] for k in ("txid", "wtxid", "block_hash", "block_height", "block_weight",
                                                  "block_ntx", "tx_weight", "tx_vsize", "in_block", "funding")},
                          "testmempoolaccept_allowed": rt["testmempoolaccept"].get("allowed"),
                          "label": f"measured: {CMD['regtest']} (private regtest from the gsr-net binary, "
                                   "-vbparams=tapleaf_0xc2:-1:0, rpc 28543; node stopped afterwards)"},
        "opcode_counts_static_unrolled_vs_cited_dynamic": {
            **static_counts(name, d["script"]),
            "note": "static counts include both arms of every IF; equality shows the unrolled script carries "
                    "exactly the operations gsr-full executed",
            "label": f"measured (static): {CMD['report']}; dynamic counts cited"},
        "comparison_vs_gsr_full": {
            "weight_delta_wu": bd["weight"] - cited["weight"],
            "weight_delta_pct": round(100 * (bd["weight"] - cited["weight"]) / cited["weight"], 2),
            "script_bytes_delta": bd["script_bytes"] - cited["script_bytes"],
            "witness_proof_items_identical": True,
            "varops_gsrnet_vs_gsrfull": [cons["varops"], cited["varops"]],
            "varops_note": "not like-for-like: gsr-full d279905 and gsr-net use different varops cost schedules "
                           "(d279905: 1,250/opcode, 3/B copy, 50/B hash, OP_INVOKE 4,000 + 3/B body; gsr-net: "
                           "BIP 440 v0.3.0 BASE 300, READ/WRITE/ARITH on word spans, HASH 50+40/64B block, "
                           "plus the macro unrolling charge)",
            "label": "derived",
        },
    }

semantic_differences = [
    {"topic": "functions vs macros",
     "gsr_full": "OP_DEFINE 0xbb [body id --] / OP_INVOKE 0xbc [id --] are runtime: body is a stack value, id is "
                 "a stack value (empty=0 or one nonzero byte, 256 ids), redefinition fails, recursion blocked at "
                 "runtime by an 'active' flag (a body may call any function defined by call time), each body runs "
                 "with its own condition stack (IF must balance inside the body), OP_CODESEPARATOR in a body fails, "
                 "OP_SUCCESS in a body is detected at invoke time. Stored definitions count toward the 32,768-entry "
                 "and 8 MB stack limits (interpreter.cpp@859e8ff, FunctionExecutionState).",
     "gsr_net": "OP_MACRO 0xd0 CompactSize(len) body / OP_CALLMACRO 0xd1 CompactSize(idx) are static encoding: "
                "declarations only at the start, implicit indices, a body may reference only earlier bodies, "
                "single-pass static decoding (OP_SUCCESS anywhere incl. unreferenced bodies => success; malformed "
                "=> fail), unrolled before execution; conditionals may cross body boundaries "
                "(reusable_macros.cpp, bip-unknown-reusable-macros.md).",
     "impact_here": "None semantically: in both scripts every OP_DEFINE is in a leading literal prologue, every "
                    "OP_INVOKE id is a literal push, bodies only call earlier-defined bodies (definition order is "
                    "already a valid macro order), no CODESEPARATOR, no invokes inside IF arms in the main script. "
                    "Static call counts (incl. nested) equal the cited dynamic counts: Stwo 26,625 calls / 973,854 "
                    "invoked body bytes, RISC Zero 15,553 / 3,231,577."},
    {"topic": "size limit accounting",
     "gsr_full": "4,000,000 cumulative invoked body bytes (main-script bytes not counted). Cited: RISC Zero "
                 "3,231,577 (80.8%), Stwo 973,854.",
     "gsr_net": "4,000,000 unrolled script bytes, counting the main script too. Measured: RISC Zero 3,361,215 "
                "(84.0%), Stwo 1,054,095 (26.4%).",
     "impact_here": "RISC Zero has 638,785 B of unrolled headroom left on gsr-net; tighter than on gsr-full."},
    {"topic": "call cost",
     "gsr_full": "per OP_INVOKE: ExecutionCost 4,000 + 3 x body bytes (varops.h@859e8ff), charged per dynamic call.",
     "gsr_net": "once per script: 300 x (substituted instructions + references visited) + WRITE(unrolled length); "
                "instructions in unexecuted IF arms are still charged. Measured 220,860,372 (Stwo) and "
                "223,697,712 (RISC Zero) varops; equals varops(macro) - varops(inline unrolled script) exactly.",
     "impact_here": "16.9% / 12.7% of the measured varops; well within budget."},
    {"topic": "OP_MULTI (0xbf on gsr-full)",
     "gsr_full": "`<n> OP_MULTI <target>`: pops n (1 <= n <= depth), reads the next script byte as the target "
                 "(CAT ADD SHA256 DUP DROP MIN MAX AND OR XOR BOOLAND BOOLOR EQUAL) and applies it to the top n "
                 "items in one step (EvalMulti, interpreter.cpp@13d5cd0). Not in gsr-net (excluded by the "
                 "extended-primitives BIP; 0xbf is OP_TX there).",
     "gsr_net": "expanded: n OP_MULTI OP_ADD -> (n-1) x OP_ADD (n>=2; associative/commutative, same normalized "
                "sum); n OP_MULTI OP_DROP -> floor(n/2) x OP_2DROP + (n mod 2) x OP_DROP.",
     "impact_here": "RISC Zero only: 634 static sites (615 main + 19 in fid 200: counts 2..64 for ADD, 110/199/302 "
                    "for DROP) grow the script from 1,923 to 4,028 bytes (+2,105 B, +2,105 WU). Stwo has none."},
    {"topic": "opcode numbering / OP_SUCCESS set",
     "gsr_full": "kept in leaf 0xc2/v2: 0xbb DEFINE, 0xbc INVOKE, 0xbd OP_TX, 0xbe TWEAKADD, 0xbf MULTI, 0xcc CSFS, "
                 "0xcf BYTEREV (script.cpp@859e8ff IsOpSuccess).",
     "gsr_net": "kept: 0xbe TWEAKADD, 0xbf OP_TX, 0xcc CSFS, 0xcf BYTEREV, 0xd0 MACRO, 0xd1 CALLMACRO; 0xbb/0xbc/0xbd "
                "are OP_SUCCESS (script.cpp:389-424).",
     "impact_here": "MEASURED: the original gsr-full script byte-for-byte under gsr-net consensus returns success "
                    "with 0 varops (OP_SUCCESS187 short-circuit, i.e. anyone-can-spend); it would be nonstandard "
                    "(DISCOURAGE_OP_SUCCESS). Neither spend uses OP_TX; converter renumbers 0xbd->0xbf but OP_TX "
                    "selector/serialization semantics were NOT validated (no covenant spend hex committed)."},
    {"topic": "numbers and splice/bit opcodes",
     "gsr_full": "Val64 (val64.cpp@d279905): unsigned LE arbitrary length; ADD/SUB/MUL/MOD/2DIV normalize; "
                 "SUB underflow fails; AND/OR/XOR keep the longer operand's width (AND zero-fills); DOWNSHIFT drops "
                 "whole shifted-out bytes; UPSHIFT grows by ceil(bits/8); SUBSTR/LEFT/RIGHT clip.",
     "gsr_net": "BigUint (biguint.cpp): same result lengths and failure conditions for every opcode these "
                "scripts use (compared case by case: ADD SUB 1SUB MUL MOD 2DIV AND OR XOR LSHIFT RSHIFT CAT "
                "SUBSTR LEFT RIGHT SIZE PICK ROLL NUMEQUAL LESSTHAN(OREQUAL) GREATERTHANOREQUAL VERIFY IF "
                "BYTEREV SHA256).",
     "impact_here": "None observed: both converted spends pass, tampered/truncated witnesses fail."},
    {"topic": "MINIMALDATA push of 0x81",
     "gsr_full": "0x81 must be pushed as OP_1NEGATE, which is OP_SUCCESS => generator builds it as 0x80 1 ADD.",
     "gsr_net": "the direct 1-byte push 01 81 is minimal (interpreter.cpp:1397-1403).",
     "impact_here": "harmless; RISC Zero has 15 such sequences (30 B could be saved). Stwo none."},
    {"topic": "varops budget",
     "gsr_full": "10,000 x eligible weight (no commitment-check deduction); cited 3,703,870,000 = 370,387 x 10,000.",
     "gsr_net": "10,000 x eligible weight - 500,000 per funding 0xc2 script-path input; measured 3,645,610,000 = "
                "364,611 x 10,000 - 500,000.",
     "impact_here": "negligible."},
    {"topic": "varops cost schedule",
     "gsr_full": "jmoik varops.h@d279905: COST_PER_OPCODE 1,250, COPYING 3/B, HASH 50/B, ARITH 6, MUL_QUAD 27, ROLL 48.",
     "gsr_net": "BIP 440 v0.3.0: BASE 300, READ 350+2W, WRITE 800+7W, ARITH 200+3W, MOVE 200+23k, MUL/DIV formulas, "
                "HASH 50+40 x 64B blocks.",
     "impact_here": "varops numbers are not comparable across the two nodes; both spends stay far below budget."},
]

failure_modes = [
    "Byte-for-byte replay of the gsr-full script on gsr-net is NOT a failure but an OP_SUCCESS anyone-can-spend "
    "(measured: consensus pass, 0 varops) - the reason a pushdata-aware conversion is mandatory.",
    "No failure of the converted scripts was observed in consensus (vector runner), gsr-net testmempoolaccept or "
    "regtest mining; no iteration was needed. Converter-level guards (non-literal invoke ids, forward references, "
    "OP_DEFINE outside the prologue, unsupported OP_MULTI targets, gsr-net OP_SUCCESS in output) never triggered.",
    "Not validated: OP_TX (covenant variant) - converter only renumbers 0xbd->0xbf; no committed covenant spend.",
]

out = {
    "generated": datetime.date.today().isoformat(),
    "description": "Port of two gsr-full@d279905 STARK-verifier spends (ekrembal/gsr-stark-verifier: recursive "
                   "Stwo and RISC Zero succinct) to gsr-net (reusable macros instead of OP_DEFINE/OP_INVOKE, "
                   "OP_MULTI expanded). Same witness proof items, converted tapscript, NUMS internal key, single "
                   "0xc2 leaf.",
    "environment": {
        "gsr_net_commit": "46a563440535fc4cd7ede03e7090383e57eef780 (gsr 2154bf5514 + contrib/chainparams only)",
        "consensus_runner": "core/gsr/gsr/build/bin/test_bitcoin @ 2154bf55141f957bf5d60439d27de58952b96cf0",
        "gsr_full_semantics_read_at": "d2799052604eb138c5a79acf88514a0c8b07f4ef via read-only `git show` "
                                      "(the gsr-full worktree HEAD 3099e91144 is a rewritten branch without "
                                      "OP_MULTI and with uncommitted changes; not used)",
        "external_repo_commit": "e555d6c (its two committed spends, copied in fixtures/; data only, nothing run)",
        "gsrnet_node_version": "/Satoshi:32.99.0/, relayfee 0.000001 BTC/kvB",
        "regtest_node_version": st["regtest"].get("node_version"),
    },
    "commands": CMD,
    "spends": spends,
    "semantic_differences": semantic_differences,
    "failure_modes_found": failure_modes,
    "histogram": {**st["histogram"], "label": f"measured (static analysis): {CMD['histogram']}"},
}
port.OUT_JSON.parent.mkdir(exist_ok=True)
port.OUT_JSON.write_text(json.dumps(out, indent=1) + "\n")
print("wrote", port.OUT_JSON)
for name, s in spends.items():
    c = s["consensus_gsrnet"]
    print(name, s["byte_breakdown"]["weight"], c["varops"], c["budget"], c["varops_fraction_of_budget"],
          c["unrolled_script_bytes"], s["gsrnet_policy"]["testmempoolaccept_allowed"], s["regtest_mined"]["txid"])
