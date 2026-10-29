#!/usr/bin/env python3
"""Static opcode/byte histogram of the converted (gsr-net) verifier scripts.

Two views per script:
  committed: the tapscript bytes as committed in the witness (these pay weight);
  unrolled:  the script after macro substitution (what the interpreter steps through; static, so
             both arms of every IF are counted).
Each non-push instruction's bytes go to its opcode category. A push is attributed to the opcode that
consumes the pushed value, found by symbolic execution of the unrolled script (stack model of every opcode
used, both arms of every IF, PICK/ROLL depths from literal or constant-folded indices): the first
non-shuffle opcode that consumes the value or any copy of it, e.g. `<p> OP_MOD` -> arith, the index of
`<7> OP_ROLL` -> stack_pick_roll, a constant compared by EQUALVERIFY -> compare_verify; a value dropped unused ->
stack_other. A value that may come from either IF arm is attributed for both arms' pushes.
A push inside a macro body takes the category of its first executed occurrence. OP_MACRO headers
(0xd0 + CompactSize length) count as "macro_decl_header", OP_CALLMACRO <idx> as "macro_call".
"""
import collections
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from tapscript import read_compact, tokenize  # noqa: E402
import convert  # noqa: E402

CAT = {}
for ops, cat in [
    ((0x93, 0x94, 0x95, 0x96, 0x97, 0x8b, 0x8c, 0x8d, 0x8e), "arith"),          # ADD SUB MUL DIV MOD 1ADD 1SUB 2MUL 2DIV
    ((0x83, 0x84, 0x85, 0x86, 0x98, 0x99, 0xcf), "bitwise_shift"),               # INVERT AND OR XOR LSHIFT RSHIFT BYTEREV
    ((0xa6, 0xa7, 0xa8, 0xa9, 0xaa), "hash"),                                    # SHA256 etc.
    ((0x7e, 0x7f, 0x80, 0x81, 0x82), "splice"),                                  # CAT SUBSTR LEFT RIGHT SIZE
    (tuple(range(0x6b, 0x7e)), "stack_other"),                                   # TOALT..TUCK incl. DEPTH
    ((0x79, 0x7a), "stack_pick_roll"),                                           # PICK ROLL (and their index pushes)
    ((0x69, 0x87, 0x88, 0x91, 0x92, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5), "compare_verify"),
    ((0x61, 0x63, 0x64, 0x67, 0x68), "control"),
    ((0xbe, 0xbf, 0xcc, 0xac, 0xad, 0xba), "crypto_introspection"),
]:
    for o in ops:
        CAT[o] = cat

OPNAME = {0x93: "ADD", 0x94: "SUB", 0x95: "MUL", 0x96: "DIV", 0x97: "MOD", 0x8b: "1ADD", 0x8c: "1SUB", 0x8e: "2DIV",
          0x84: "AND", 0x85: "OR", 0x86: "XOR", 0x98: "LSHIFT", 0x99: "RSHIFT", 0xcf: "BYTEREV", 0xa8: "SHA256",
          0x7e: "CAT", 0x7f: "SUBSTR", 0x80: "LEFT", 0x81: "RIGHT", 0x82: "SIZE", 0x6b: "TOALTSTACK",
          0x6c: "FROMALTSTACK", 0x6d: "2DROP", 0x74: "DEPTH", 0x75: "DROP", 0x76: "DUP", 0x77: "NIP", 0x78: "OVER",
          0x79: "PICK", 0x7a: "ROLL", 0x7b: "ROT", 0x7c: "SWAP", 0x7d: "TUCK", 0x69: "VERIFY", 0x87: "EQUAL",
          0x88: "EQUALVERIFY", 0x9c: "NUMEQUAL", 0x9f: "LESSTHAN", 0xa1: "LESSTHANOREQUAL",
          0xa2: "GREATERTHANOREQUAL", 0x63: "IF", 0x68: "ENDIF", 0x67: "ELSE", 0xd1: "CALLMACRO"}


def is_push(op):
    return op <= 0x4e or 0x51 <= op <= 0x60


# Stack effects (pops, pushes) of non-push opcodes whose result is a fresh computed value.
COMPUTE = {0x93: 2, 0x94: 2, 0x95: 2, 0x96: 2, 0x97: 2, 0x84: 2, 0x85: 2, 0x86: 2, 0x98: 2, 0x99: 2, 0x7e: 2,
           0x80: 2, 0x81: 2, 0x7f: 3, 0x87: 2, 0x9c: 2, 0x9e: 2, 0x9f: 2, 0xa0: 2, 0xa1: 2, 0xa2: 2, 0xa3: 2,
           0xa4: 2, 0xa5: 3, 0x9a: 2, 0x9b: 2, 0x8b: 1, 0x8c: 1, 0x8d: 1, 0x8e: 1, 0x83: 1, 0xcf: 1, 0xa8: 1,
           0xa6: 1, 0xa7: 1, 0xa9: 1, 0xaa: 1, 0x91: 1, 0x92: 1}
VERIFYING = {0x88: 2, 0x69: 1, 0x9d: 2}


class Unresolvable(Exception):
    pass


def unrolled_instructions(script):
    """Unroll, yielding (op, length, literal value or None, committed offset of the instruction)."""
    i = 0
    ranges = []
    while i < len(script) and script[i] == 0xd0:
        L, j = read_compact(script, i + 1)
        ranges.append((j, j + L))
        i = j + L

    def walk(start, end):
        p = start
        while p < end:
            if script[p] == 0xd1:
                idx, q = read_compact(script, p + 1)
                yield from walk(*ranges[idx])
                p = q
                continue
            _, op, data, ln = next(tokenize(script, p, end))
            val = (b"" if op == 0 else bytes([op - 0x50]) if 0x51 <= op <= 0x60 else data)
            yield op, ln, val, p
            p += ln
    return list(walk(i, len(script))), i


def attribute_pushes(script, n_witness):
    """Symbolic execution over the unrolled script (both IF arms) that finds, for every executed push, the
    first non-shuffle opcode consuming that value (or a copy of it). Returns {committed push offset: category}
    and the unrolled instruction list. Stack entries are [origin push offset or None, known int value or None]."""
    ins, _ = unrolled_instructions(script)
    attr = {}
    first_use = {}

    def consume(entry, cat):
        for o in entry[0] or ():
            if o not in first_use:
                first_use[o] = cat

    stack = [[None, None] for _ in range(n_witness)]
    alt = []
    saved = []  # for IF: (snapshot before, then-result or None)
    unknown_rolls = 0
    for op, ln, val, off in ins:
        if is_push(op):
            v = int.from_bytes(val, "little") if len(val) <= 8 else None
            stack.append([(off,), v])
            continue
        cat = CAT.get(op, "other")
        if op in (0x63, 0x64):
            consume(stack.pop(), "control")
            saved.append([([e[:] for e in stack], [e[:] for e in alt]), None])
            continue
        if op == 0x67:
            fr = saved[-1]
            fr[1] = (stack, alt)
            stack, alt = [e[:] for e in fr[0][0]], [e[:] for e in fr[0][1]]
            continue
        if op == 0x68:
            fr = saved.pop()
            other = fr[1] if fr[1] is not None else fr[0]
            if len(other[0]) != len(stack) or len(other[1]) != len(alt):
                raise Unresolvable("IF arms leave different stack depths")
            # merge: an entry may come from either arm; keep both arms' origins, value only if equal
            def merge(a, b):
                if a == b:
                    return a
                return [tuple(sorted(set(a[0] or ()) | set(b[0] or ()))) or None, a[1] if a[1] == b[1] else None]
            stack = [merge(a, b) for a, b in zip(stack, other[0])]
            alt = [merge(a, b) for a, b in zip(alt, other[1])]
            continue
        if op in (0x79, 0x7a):           # PICK / ROLL
            idx = stack.pop()
            consume(idx, "stack_pick_roll")
            n = idx[1]
            if n is None:
                if op == 0x79:
                    stack.append([None, None])
                else:
                    stack.pop()
                    unknown_rolls += 1
                    stack = [[None, None] for e in stack]
                continue
            item = stack[-1 - n]
            if op == 0x79:
                stack.append(item[:])
            else:
                del stack[-1 - n]
                stack.append(item)
            continue
        if op == 0x74:                    # DEPTH
            stack.append([None, len(stack)])
            continue
        if op == 0x82:                    # SIZE
            stack.append([None, None])
            continue
        simple = {0x76: lambda s: s.append(s[-1][:]), 0x78: lambda s: s.append(s[-2][:]),
                  0x7c: lambda s: s.insert(len(s) - 1, s.pop()), 0x7b: lambda s: s.append(s.pop(-3)),
                  0x6e: lambda s: s.extend([s[-2][:], s[-1][:]]), 0x6f: lambda s: s.extend([s[-3][:], s[-2][:], s[-1][:]]),
                  0x70: lambda s: s.extend([s[-4][:], s[-3][:]]), 0x72: lambda s: s.extend([s.pop(-4), s.pop(-3)]),
                  0x7d: lambda s: s.insert(len(s) - 2, s[-1][:])}
        if op in simple:
            simple[op](stack)
            continue
        if op == 0x75:
            consume(stack.pop(), "stack_other")
            continue
        if op == 0x6d:
            consume(stack.pop(), "stack_other"); consume(stack.pop(), "stack_other")
            continue
        if op == 0x77:
            consume(stack.pop(-2), "stack_other")
            continue
        if op == 0x6b:
            alt.append(stack.pop())
            continue
        if op == 0x6c:
            stack.append(alt.pop())
            continue
        if op in COMPUTE:
            k = COMPUTE[op]
            args = [stack.pop() for _ in range(k)][::-1]
            for a in args:
                consume(a, cat)
            v = None
            if all(a[1] is not None for a in args):
                x = [a[1] for a in args]
                v = {0x93: lambda: x[0] + x[1], 0x94: lambda: x[0] - x[1] if x[0] >= x[1] else None,
                     0x8b: lambda: x[0] + 1, 0x8c: lambda: x[0] - 1 if x[0] else None}.get(op, lambda: None)()
            stack.append([None, v])
            continue
        if op in VERIFYING:
            for _ in range(VERIFYING[op]):
                consume(stack.pop(), cat)
            continue
        raise Unresolvable(f"no stack model for opcode {op:#04x}")
    for e in stack + alt:
        for o in e[0] or ():
            if o not in first_use:
                first_use[o] = "push_unconsumed"
    return first_use, ins, unknown_rolls


def tally(seq_items, push_cat, bytes_by, instr_by, op_bytes):
    """seq_items: (op, length, committed offset)."""
    for op, ln, off in seq_items:
        if is_push(op):
            cat = push_cat.get(off, "push_unresolved")
            bytes_by[cat] += ln
            bytes_by["_push_bytes_total"] += ln
            instr_by["push->" + cat] += 1
            continue
        cat = "macro_call" if op == 0xd1 else CAT.get(op, "other")
        bytes_by[cat] += ln
        instr_by[cat] += 1
        op_bytes[OPNAME.get(op, f"{op:#04x}")] += ln


def finish(bytes_by, instr_by, op_bytes, total):
    tot_check = sum(v for k, v in bytes_by.items() if not k.startswith("_"))
    assert tot_check == total, (tot_check, total)
    return {
        "total_bytes": total,
        "bytes": dict(sorted(((k, v) for k, v in bytes_by.items() if not k.startswith("_")), key=lambda kv: -kv[1])),
        "fraction": {k: round(v / total, 4) for k, v in sorted(bytes_by.items(), key=lambda kv: -kv[1]) if not k.startswith("_")},
        "instructions": dict(sorted(instr_by.items(), key=lambda kv: -kv[1])),
        "push_bytes_total": bytes_by["_push_bytes_total"],
        "top_opcodes_by_own_bytes": dict(op_bytes.most_common(20)),
    }


def committed_items(script):
    """(op, length, offset) for every committed instruction; OP_MACRO headers as op 0xd0."""
    out = []
    i = 0
    while i < len(script) and script[i] == 0xd0:
        L, j = read_compact(script, i + 1)
        out.append((0xd0, j - i, i))
        p = j
        while p < j + L:
            if script[p] == 0xd1:
                _, q = read_compact(script, p + 1)
                out.append((0xd1, q - p, p)); p = q; continue
            _, op, _, ln = next(tokenize(script, p, j + L))
            out.append((op, ln, p)); p += ln
        i = j + L
    p = i
    while p < len(script):
        if script[p] == 0xd1:
            _, q = read_compact(script, p + 1)
            out.append((0xd1, q - p, p)); p = q; continue
        _, op, _, ln = next(tokenize(script, p, len(script)))
        out.append((op, ln, p)); p += ln
    return out, i


def histogram(script, n_witness):
    push_cat, ins, unknown_rolls = attribute_pushes(script, n_witness)
    citems, main_off = committed_items(script)
    b, n, o = collections.Counter(), collections.Counter(), collections.Counter()
    hdr = [x for x in citems if x[0] == 0xd0]
    b["macro_decl_header"] += sum(x[1] for x in hdr)
    n["macro_decl_header"] += len(hdr)
    tally([x for x in citems if x[0] != 0xd0], push_cat, b, n, o)
    committed = finish(b, n, o, len(script))
    committed["macro_body_bytes"] = main_off - committed["bytes"]["macro_decl_header"]
    committed["main_script_bytes"] = len(script) - main_off
    b, n, o = collections.Counter(), collections.Counter(), collections.Counter()
    tally([(op, ln, off) for op, ln, _, off in ins], push_cat, b, n, o)
    unrolled = finish(b, n, o, sum(x[1] for x in ins))
    return {"method": __doc__.strip(), "rolls_with_unresolved_index": unknown_rolls,
            "committed": committed, "unrolled": unrolled}


if __name__ == "__main__":
    import port
    out = {}
    for name in port.SPENDS:
        d = port.load(name)
        out[name] = histogram(d["script"], len(d["items"]))
        c, u = out[name]["committed"], out[name]["unrolled"]
        print(name, "unresolved ROLL indices:", out[name]["rolls_with_unresolved_index"])
        print(name, "committed", json.dumps(c["fraction"]))
        print(name, "unrolled ", json.dumps(u["fraction"]))
    st = port.load_state(); st["histogram"] = out; port.save_state(st)
