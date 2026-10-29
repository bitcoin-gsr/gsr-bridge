#!/usr/bin/env python3
"""Workstream C3: extension-field multiplication kernels in plain Tapleaf 0xc2 Script.

Fields: BabyBear^4 (p = 15*2^27 + 1, x^4 = 11), KoalaBear^4 (p = 2^31 - 2^24 + 1, x^4 = 3) and
QM31 (Stwo: M31 = 2^31 - 1, CM31 = M31[i]/(i^2 + 1), QM31 = CM31[u]/(u^2 - 2 - i)), written in the
power basis of u: u^4 = 4u^2 - 5 (since i = u^2 - 2 and i^2 = -1).

Kernels:
  naive   8 separate 31-bit inputs, 16 OP_MULs via OP_PICK, lazy reduction, 4 outputs
  packed  inputs packed as sum a_i * 2^(72 i) (9-byte slots); one big OP_MUL, the reduction is done
          on the packed number (QM31 needs two folds and an offset that keeps every slot >= 0),
          then one OP_MOD per coefficient and a repack; output packed the same way
Each kernel is checked against a Python reference on random and extreme inputs (all p - 1) and
its varops are measured with gsr's consensus interpreter (vector runner). The macro form
(declaration + OP_CALLMACRO) is measured too: that is how a verifier uses a kernel.
Writes measurements/kernels.json.
"""
import json
import random

from gsrlib import CScript, HERE, measure_scripts
from script_builder import compact, push_num

OP_DUP, OP_SWAP, OP_ROT, OP_PICK, OP_DROP, OP_ROLL = 0x76, 0x7C, 0x7B, 0x79, 0x75, 0x7A
OP_SUBSTR, OP_LEFT, OP_ADD, OP_SUB, OP_MUL, OP_MOD, OP_LSHIFT = 0x7F, 0x80, 0x93, 0x94, 0x95, 0x97, 0x98
OP_EQUAL, OP_2DROP = 0x87, 0x6D

FIELDS = {
    "babybear4": {"p": 15 * 2 ** 27 + 1, "red": {4: [(0, 11)], 5: [(1, 11)], 6: [(2, 11)]}},
    "koalabear4": {"p": 2 ** 31 - 2 ** 24 + 1, "red": {4: [(0, 3)], 5: [(1, 3)], 6: [(2, 3)]}},
    # u^4 = 4u^2 - 5; u^5 = 4u^3 - 5u; u^6 = 4u^4 - 5u^2 = 11u^2 - 20
    "qm31": {"p": 2 ** 31 - 1, "red": {4: [(2, 4), (0, -5)], 5: [(3, 4), (1, -5)], 6: [(2, 11), (0, -20)]}},
}
SLOT = 9   # bytes (72 bits)


def ref_mul(field, a, b):
    p, red = FIELDS[field]["p"], FIELDS[field]["red"]
    t = [0] * 7
    for i in range(4):
        for j in range(4):
            t[i + j] += a[i] * b[j]
    c = t[:4]
    for k in (4, 5, 6):
        for pos, coef in red[k]:
            c[pos] += coef * t[k]
    return [x % p for x in c]


def pack(xs):
    return sum(x << (72 * i) for i, x in enumerate(xs))


def nb(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "little")


# ---------------------------------------------------------------------------
def naive(field):
    """Stack in: a0 a1 a2 a3 b0 b1 b2 b3 (b3 on top). Out: c0 c1 c2 c3."""
    p, red = FIELDS[field]["p"], FIELDS[field]["red"]
    # c_k = sum coef * a_i b_j
    terms = {k: {} for k in range(4)}
    for i in range(4):
        for j in range(4):
            k = i + j
            if k < 4:
                terms[k].setdefault(1, []).append((i, j))
            else:
                for pos, coef in red[k]:
                    terms[pos].setdefault(coef, []).append((i, j))
    code = bytearray()
    st = [f"a{i}" for i in range(4)] + [f"b{j}" for j in range(4)]

    def pick(name):
        d = len(st) - 1 - st.index(name)
        code.extend(bytes([OP_DUP]) if d == 0 else push_num(d) + bytes([OP_PICK]))
        st.append("_")

    def sum_pairs(pairs):
        for n, (i, j) in enumerate(pairs):
            pick(f"a{i}")
            pick(f"b{j}")
            code.append(OP_MUL)
            st.pop()
            if n:
                code.append(OP_ADD)
                st.pop()

    for k in range(4):
        pos = {c: v for c, v in terms[k].items() if c > 0}
        neg = {-c: v for c, v in terms[k].items() if c < 0}
        first = True
        for c, pairs in sorted(pos.items()):
            sum_pairs(pairs)
            if c != 1:
                code.extend(push_num(c) + bytes([OP_MUL]))
            if not first:
                code.append(OP_ADD)
                st.pop()
            first = False
        if neg:
            off = sum(c * len(v) for c, v in neg.items()) * p * p
            code.extend(push_num(off) + bytes([OP_ADD]))
            for c, pairs in sorted(neg.items()):
                sum_pairs(pairs)
                if c != 1:
                    code.extend(push_num(c) + bytes([OP_MUL]))
                code.append(OP_SUB)
                st.pop()
        code.extend(push_num(p) + bytes([OP_MOD]))
        st[-1] = f"c{k}"
    # remove the 8 inputs (below the 4 outputs)
    for _ in range(8):
        code.extend(push_num(4) + bytes([OP_ROLL, OP_DROP]))
    return bytes(code)


def slot_mod_repack(p):
    pb = push_num(p)
    c = bytearray()
    c += bytes([OP_DUP]) + push_num(SLOT) + bytes([OP_LEFT]) + pb + bytes([OP_MOD, OP_SWAP])
    c += bytes([OP_DUP]) + push_num(SLOT) + push_num(SLOT) + bytes([OP_SUBSTR]) + pb + bytes([OP_MOD, OP_SWAP])
    c += bytes([OP_DUP]) + push_num(2 * SLOT) + push_num(SLOT) + bytes([OP_SUBSTR]) + pb + bytes([OP_MOD, OP_SWAP])
    c += push_num(3 * SLOT) + push_num(SLOT) + bytes([OP_SUBSTR]) + pb + bytes([OP_MOD])
    c += (push_num(72) + bytes([OP_LSHIFT, OP_ADD])) * 3
    return bytes(c)


def split_low_high():
    # x -> low4 high
    return bytes([OP_DUP]) + push_num(4 * SLOT) + bytes([OP_LEFT, OP_SWAP]) + push_num(4 * SLOT) + push_num(255) + bytes([OP_SUBSTR])


def packed(field):
    """Stack in: A B (packed). Out: C (packed)."""
    p = FIELDS[field]["p"]
    c = bytearray([OP_MUL])
    if field in ("babybear4", "koalabear4"):
        W = FIELDS[field]["red"][4][0][1]
        c += split_low_high() + push_num(W) + bytes([OP_MUL, OP_ADD])
    else:
        # D = low + OFF + 4*high*X^2 - 5*high ; then the same fold for the slot-4 term (4*t6)
        off = pack([35 * p * p, 10 * p * p, 5 * p * p, 0])
        fold = lambda extra: (split_low_high() + bytes([OP_DUP]) + push_num(5) + bytes([OP_MUL, OP_SWAP]) + push_num(4)  # noqa: E731
                              + bytes([OP_MUL]) + push_num(144) + bytes([OP_LSHIFT, OP_ROT, OP_ADD]) + extra
                              + bytes([OP_SWAP, OP_SUB]))
        c += fold(push_num(off) + bytes([OP_ADD])) + fold(b"")
    c += slot_mod_repack(p)
    return bytes(c)


def base_mul(field):
    return bytes([OP_MUL]) + push_num(FIELDS[field]["p"]) + bytes([OP_MOD])


# ---------------------------------------------------------------------------
def inputs(field, n=24, seed=1):
    p = FIELDS[field]["p"]
    rng = random.Random(seed)
    vs = [([p - 1] * 4, [p - 1] * 4), ([0] * 4, [p - 1] * 4), ([1, 0, 0, 0], [p - 1] * 4)]
    vs += [([rng.randrange(p) for _ in range(4)], [rng.randrange(p) for _ in range(4)]) for _ in range(n)]
    return vs


def measure_kernel(field, kind):
    vs = inputs(field)
    if kind == "naive":
        code = naive(field)
        items = [(CScript(code), [nb(x) for x in a + b]) for a, b in vs]
        expect = [[nb(x) for x in ref_mul(field, a, b)] for a, b in vs]
    elif kind == "packed":
        code = packed(field)
        items = [(CScript(code), [nb(pack(a)), nb(pack(b))]) for a, b in vs]
        expect = [[nb(pack(ref_mul(field, a, b)))] for a, b in vs]
    else:
        code = base_mul(field)
        items = [(CScript(code), [nb(a[0]), nb(b[0])]) for a, b in vs]
        expect = [[nb(a[0] * b[0] % FIELDS[field]["p"])] for a, b in vs]
    # macro form: OP_MACRO <len> <code> OP_CALLMACRO 0
    mcode = bytes([0xD0]) + compact(len(code)) + code + bytes([0xD1, 0x00])
    mitems = [(CScript(mcode), st) for _, st in items]
    res = measure_scripts(items + mitems)
    n = len(items)
    for r, e in zip(res[:n] + res[n:], expect + expect):
        assert r.get("final_stack") == [x.hex() for x in e], (field, kind, r, e)
    vo = [r["varops"] for r in res[:n]]
    vm = [r["varops"] for r in res[n:]]
    return {"field": field, "kernel": kind, "bytes": len(code), "varops_max": max(vo), "varops_min": min(vo),
            "macro_call_bytes": 2, "macro_varops_max": max(vm), "inputs_checked": n, "hex": code.hex()}


def main():
    rows = []
    for field in FIELDS:
        for kind in ("base", "naive", "packed"):
            r = measure_kernel(field, kind)
            rows.append(r)
            print(f"{field:11} {kind:7} {r['bytes']:4} B  varops {r['varops_max']:7}  (macro call: 2 B, {r['macro_varops_max']})")
    out = {"label": "measured: python3 bridge/field_kernels.py (gsr test_bitcoin vector runner, consensus interpreter);"
                    " varops_max over all checked inputs", "rows": rows}
    (HERE.parent / "measurements/kernels.json").write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
