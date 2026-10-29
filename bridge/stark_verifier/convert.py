#!/usr/bin/env python3
"""Convert a jmoik gsr-full @ d279905 tapscript (Tapscript v2) into a gsr-net Tapleaf 0xc2 tapscript.

gsr-full @ d279905 opcodes handled:
  OP_DEFINE 0xbb  [body id -- ]   runtime function definition (id empty => 0, else exactly one nonzero byte)
  OP_INVOKE 0xbc  [id -- ]        runtime call of a defined, non-active function
  OP_TX     0xbd                  -> gsr-net OP_TX 0xbf (byte renumbered; selector semantics NOT re-verified)
  OP_MULTI  0xbf  [x1..xn n -- r] followed by a target opcode byte; expanded into plain opcodes
gsr-net output:
  OP_MACRO 0xd0 CompactSize(len) body   (declarations first; a body may reference only earlier bodies)
  OP_CALLMACRO 0xd1 CompactSize(index)

Requirements checked (the converter refuses scripts that violate them):
  * every OP_DEFINE sits in a leading prologue of `<push body> <push id> OP_DEFINE` triples;
  * every OP_INVOKE and OP_MULTI is immediately preceded by a literal push (so the id / count is static);
  * a body only invokes bodies defined before it (gsr-net's lower-index rule);
  * no OP_DEFINE inside bodies or the main script; no OP_CODESEPARATOR in bodies;
  * the output contains no gsr-net OP_SUCCESSx.
Push data is copied byte-for-byte (original encodings kept); only opcodes are rewritten.
"""
import argparse
import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tapscript import compact, parse_tx, push_value, read_compact, tokenize  # noqa: E402

# gsr-full @ d279905
F_DEFINE, F_INVOKE, F_TX, F_MULTI = 0xbb, 0xbc, 0xbd, 0xbf
# gsr-net
N_TX, N_MACRO, N_CALLMACRO = 0xbf, 0xd0, 0xd1
OP_ADD, OP_DROP, OP_2DROP, OP_CAT, OP_CODESEPARATOR = 0x93, 0x75, 0x6d, 0x7e, 0xab

# gsr-net IsTapleaf0xC2OpSuccess (script.cpp:389-424 + IsOpSuccess for tapscript)
GSRNET_KEPT = {0x7e, 0x7f, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x8d, 0x8e, 0x95, 0x96, 0x97, 0x98, 0x99,
               0xbe, 0xbf, 0xcc, 0xcf, 0xd0, 0xd1}


def gsrnet_is_op_success(op):
    if op in GSRNET_KEPT:
        return False
    if op in (0x4f, 0x8f, 0x90):
        return True
    # BIP 342 IsOpSuccess
    return (op == 80 or op == 98 or 126 <= op <= 129 or 131 <= op <= 134 or 137 <= op <= 138
            or 141 <= op <= 142 or 149 <= op <= 153 or 187 <= op <= 254)


def fid_of(value):
    if value == b"":
        return 0
    if len(value) != 1 or value[0] == 0:
        raise ValueError(f"invalid function id {value.hex()}")
    return value[0]


def expand_multi(n, target, stats):
    """Plain-opcode equivalent of `<n> OP_MULTI <target>` (gsr-full EvalMulti), for the targets these scripts use."""
    if n < 1:
        raise ValueError("OP_MULTI count must be >= 1")
    stats["multi_sites"][f"{n}x{target:#04x}"] += 1
    if target == OP_ADD:
        if n == 1:
            # count 1 only normalizes (TrimTrailingZeros); `0 OP_ADD` does the same.
            return b"\x00" + bytes([OP_ADD])
        return bytes([OP_ADD]) * (n - 1)          # addition is associative and commutative
    if target == OP_DROP:
        return bytes([OP_2DROP]) * (n // 2) + bytes([OP_DROP]) * (n % 2)
    if target == OP_CAT:
        return bytes([OP_CAT]) * (n - 1)          # x1||...||xn, same order
    raise NotImplementedError(f"OP_MULTI target {target:#04x} not supported by this converter")


def convert_code(code, fid_index, max_index, stats, in_body):
    """Rewrite one code sequence (a function body or the main script)."""
    toks = list(tokenize(code))
    out = bytearray()
    k = 0
    while k < len(toks):
        off, op, data, length = toks[k]
        nxt = toks[k + 1][1] if k + 1 < len(toks) else None
        val = push_value(op, data)
        if val is not None and nxt == F_INVOKE:
            fid = fid_of(val)
            if fid not in fid_index:
                raise ValueError(f"invoke of undefined function {fid}")
            idx = fid_index[fid]
            if idx >= max_index:
                raise ValueError(f"function {fid} referenced before (or from within) its own definition")
            new = bytes([N_CALLMACRO]) + compact(idx)
            out += new
            stats["calls"] += 1
            stats["call_bytes_in"] += length + 1
            stats["call_bytes_out"] += len(new)
            k += 2
            continue
        if val is not None and nxt == F_MULTI:
            n = int.from_bytes(val, "little")
            target = toks[k + 2][1]
            if toks[k + 2][2] is not None:
                raise ValueError("OP_MULTI target is a push")
            new = expand_multi(n, target, stats)
            out += new
            stats["multi_bytes_in"] += length + 2
            stats["multi_bytes_out"] += len(new)
            k += 3
            continue
        if data is None and op in (F_INVOKE, F_MULTI):
            raise ValueError(f"opcode {op:#04x} at {off} without a literal operand")
        if data is None and op == F_DEFINE:
            raise ValueError(f"OP_DEFINE outside the prologue at {off}")
        if data is None and op == OP_CODESEPARATOR and in_body:
            raise ValueError("OP_CODESEPARATOR inside a function body")
        if data is None and op == F_TX:
            out.append(N_TX)
            stats["op_tx"] += 1
        else:
            out += code[off:off + length]
        k += 1
    return bytes(out)


def compress_ids(ids):
    """[0,1,2,3,7] -> '0-3,7' (declaration order)."""
    parts, i = [], 0
    while i < len(ids):
        j = i
        while j + 1 < len(ids) and ids[j + 1] == ids[j] + 1:
            j += 1
        parts.append(str(ids[i]) if i == j else f"{ids[i]}-{ids[j]}")
        i = j + 1
    return ",".join(parts)


def parse_prologue(script):
    toks = list(tokenize(script))
    defs = []
    k = 0
    while k + 2 < len(toks) and toks[k + 2][1] == F_DEFINE and toks[k + 2][2] is None:
        body = push_value(toks[k][1], toks[k][2])
        fidv = push_value(toks[k + 1][1], toks[k + 1][2])
        if body is None or fidv is None:
            raise ValueError("non-literal OP_DEFINE operands")
        defs.append((fid_of(fidv), body))
        k += 3
    main_start = toks[k][0] if k < len(toks) else len(script)
    return defs, main_start


def convert(script):
    """Return (gsr-net script bytes, report dict)."""
    defs, main_start = parse_prologue(script)
    fid_index = {}
    for i, (fid, _) in enumerate(defs):
        if fid in fid_index:
            raise ValueError(f"function {fid} defined twice")
        fid_index[fid] = i
    stats = collections.Counter()
    stats["multi_sites"] = collections.Counter()
    out = bytearray()
    bodies = []
    for i, (fid, body) in enumerate(defs):
        nb = convert_code(body, fid_index, i, stats, in_body=True)
        bodies.append(nb)
        out += bytes([N_MACRO]) + compact(len(nb)) + nb
    decl_bytes = len(out)
    main = convert_code(script[main_start:], fid_index, len(defs), stats, in_body=False)
    out += main
    out = bytes(out)
    info = decode_gsrnet(out)   # independent re-decode, enforcing gsr-net static decoding rules
    rep = {
        "input_script_bytes": len(script),
        "input_prologue_bytes": main_start,
        "input_main_bytes": len(script) - main_start,
        "functions": len(defs),
        "function_ids": compress_ids([fid for fid, _ in defs]),
        "input_body_bytes": sum(len(b) for _, b in defs),
        "output_script_bytes": len(out),
        "output_declaration_bytes": decl_bytes,
        "output_body_bytes": sum(len(b) for b in bodies),
        "output_main_bytes": len(main),
        "macro_declarations": len(bodies),
        "static_call_sites_converted": stats["calls"],
        "op_tx_renumbered": stats["op_tx"],
        "multi_sites_expanded": dict(sorted(stats["multi_sites"].items())),
        "multi_static_sites": sum(stats["multi_sites"].values()),
        "byte_delta": {
            "call_sites": {"in": stats["call_bytes_in"], "out": stats["call_bytes_out"]},
            "multi_sites": {"in": stats["multi_bytes_in"], "out": stats["multi_bytes_out"]},
            "declaration_overhead": {"in": main_start - sum(len(b) for _, b in defs),
                                     "out": decl_bytes - sum(len(b) for b in bodies)},
            "total": len(out) - len(script),
        },
        **info,
    }
    return out, rep


def decode_gsrnet(script):
    """Re-implementation of gsr-net reusable_macros::Decode + Unroll totals (reusable_macros.cpp)."""
    i = 0
    bodies = []  # (unrolled length, instructions, references visited)

    def decode_seq(start, end, nbodies):
        length = instr = refs = subst = 0
        p = start
        while p < end:
            op = script[p]
            if op == N_CALLMACRO:
                idx, q = read_compact(script, p + 1)
                if q > end or compact(idx) != script[p + 1:q]:
                    raise ValueError("bad CALLMACRO index encoding")
                if idx >= nbodies:
                    raise ValueError(f"CALLMACRO {idx} not earlier than {nbodies}")
                bl, bi, br = bodies[idx]
                length += bl; instr += bi; refs += 1 + br; subst += bi
                p = q
                continue
            if op == N_MACRO:
                raise ValueError("OP_MACRO outside the header")
            if gsrnet_is_op_success(op):
                raise ValueError(f"gsr-net OP_SUCCESSx {op:#04x} at {p}")
            _, _, _, ln = next(tokenize(script, p, end))
            length += ln; instr += 1
            p += ln
        return length, instr, refs, subst

    while i < len(script) and script[i] == N_MACRO:
        L, j = read_compact(script, i + 1)
        if compact(L) != script[i + 1:j] or j + L > len(script):
            raise ValueError("bad declaration")
        bl, bi, br, _ = decode_seq(j, j + L, len(bodies))
        bodies.append((bl, bi, br))
        i = j + L
    length, instr, refs, subst = decode_seq(i, len(script), len(bodies))
    W = lambda n: (n + 7) // 8 * 8  # noqa: E731
    charge = 300 * (subst + refs) + (800 + 7 * W(length)) if bodies else 0
    return {"unrolled_bytes": length, "unrolled_instructions": instr, "substituted_instructions": subst,
            "references_visited": refs, "unroll_charge_varops": charge,
            "unrolled_size_limit": 4_000_000, "main_offset": i}


def unroll(script):
    """Build the unrolled script (for histograms / cross-checks)."""
    i = 0
    ranges = []
    while i < len(script) and script[i] == N_MACRO:
        L, j = read_compact(script, i + 1)
        ranges.append((j, j + L))
        i = j + L
    out = bytearray()

    def emit(start, end, origin, tags):
        p = start
        while p < end:
            if script[p] == N_CALLMACRO:
                idx, q = read_compact(script, p + 1)
                emit(*ranges[idx], idx, tags)
                p = q
                continue
            (off, op, data, ln) = next(tokenize(script, p, end))
            out.extend(script[p:p + ln])
            if tags is not None:
                tags.append((op, data, ln, origin))
            p += ln
    tags = []
    emit(i, len(script), None, tags)
    return bytes(out), tags


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("spend_hex", help="gsr-full spend transaction hex file (script = witness[-2])")
    ap.add_argument("-o", "--out", help="write converted script hex here")
    args = ap.parse_args()
    tx = parse_tx(bytes.fromhex(Path(args.spend_hex).read_text().strip()))
    script = tx["witness"][0][-2]
    out, rep = convert(script)
    if args.out:
        Path(args.out).write_text(out.hex() + "\n")
    print(json.dumps(rep, indent=1))


if __name__ == "__main__":
    main()
