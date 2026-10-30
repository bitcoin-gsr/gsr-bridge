"""A tiny Tapleaf 0xc2 script builder with a symbolic stack.

Every stack element has a name. Operations update the symbolic stack, PICK and
ROLL indexes are computed from names, and IF bodies must leave the stack exactly
as they found it (asserted). Numbers are pushed as BIP 441 minimal unsigned
little-endian values (OP_0..OP_16 for small ones), so pushes satisfy MINIMALDATA.
Macro bodies (OP_MACRO, reusable macros draft) are compiled from their own
builders and referenced with OP_CALLMACRO.
"""
from gsrlib import (CScript, OP_0, OP_1, OP_PICK, OP_ROLL, OP_DROP, OP_DUP, OP_SWAP, OP_OVER, OP_ROT, OP_IF,
                    OP_ENDIF, OP_ELSE, OP_TOALTSTACK, OP_FROMALTSTACK, OP_2DROP, OP_NIP, OP_TUCK)

OP_MACRO = 0xd0
OP_CALLMACRO = 0xd1


def compact(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")


def split_decls(script):
    """(macro bodies, main script) of a script that starts with OP_MACRO declarations."""
    script, i, bodies = bytes(script), 0, []
    while i < len(script) and script[i] == OP_MACRO:
        n, j = script[i + 1], i + 2
        if n >= 0xfd:
            w = {0xfd: 2, 0xfe: 4}[n]
            n, j = int.from_bytes(script[j:j + w], "little"), j + w
        bodies.append(script[j:j + n])
        i = j + n
    return bodies, script[i:]


def push_bytes(b):
    """Minimal push of raw bytes (0xc2 MINIMALDATA: OP_0 for empty, OP_1..16 for 01..10, else direct push)."""
    b = bytes(b)
    if len(b) == 0:
        return bytes([0x00])
    if len(b) == 1 and 1 <= b[0] <= 16:
        return bytes([0x50 + b[0]])
    n = len(b)
    if n < 0x4c:
        return bytes([n]) + b
    if n <= 0xff:
        return bytes([0x4c, n]) + b
    if n <= 0xffff:
        return bytes([0x4d]) + n.to_bytes(2, "little") + b
    return bytes([0x4e]) + n.to_bytes(4, "little") + b


def num(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "little")


def push_num(n):
    return push_bytes(num(n))


class Macro:
    def __init__(self, name, body_bytes, n_in, n_out):
        self.name, self.body, self.n_in, self.n_out = name, bytes(body_bytes), n_in, n_out
        self.index = None


class ScriptBuilder:
    def __init__(self, stack=(), macros=None):
        self.s = list(stack)
        self.code = bytearray()
        self.macros = macros if macros is not None else []

    # ----- raw emission -------------------------------------------------
    def raw(self, b):
        self.code += bytes(b)

    def opc(self, op):
        self.code.append(int(op))

    # ----- stack helpers ------------------------------------------------
    def depth(self, name):
        for i in range(len(self.s) - 1, -1, -1):
            if self.s[i] == name:
                return len(self.s) - 1 - i
        raise KeyError(f"{name} not on stack {self.s}")

    def has(self, name):
        return name in self.s

    def push(self, value, name):
        """Push bytes or an int (BIP 441 number)."""
        if isinstance(value, int):
            self.raw(push_num(value))
        else:
            self.raw(push_bytes(value))
        self.s.append(name)
        return self

    def pick(self, name, as_=None):
        d = self.depth(name)
        if d == 0:
            self.opc(OP_DUP)
        elif d == 1:
            self.opc(OP_OVER)
        else:
            self.raw(push_num(d))
            self.opc(OP_PICK)
        self.s.append(as_ or name + "'")
        return self

    def roll(self, name):
        d = self.depth(name)
        if d == 0:
            return self
        if d == 1:
            self.opc(OP_SWAP)
        elif d == 2:
            self.opc(OP_ROT)
        else:
            self.raw(push_num(d))
            self.opc(OP_ROLL)
        self.s.append(self.s.pop(len(self.s) - 1 - d))
        return self

    def top(self, *names):
        """Bring the given names to the top in order (last name on top), moving them (ROLL)."""
        if list(names) == self.s[len(self.s) - len(names):]:
            return self
        for n in names:
            self.roll(n)
        return self

    def copy_top(self, *names):
        """Copy the given names to the top in order (PICK)."""
        out = []
        for n in names:
            self.pick(n, as_=n + "'")
            out.append(n + "'")
        return out

    def drop(self, name):
        d = self.depth(name)
        if d == 0:
            self.opc(OP_DROP)
        elif d == 1:
            self.opc(OP_NIP)
        else:
            self.roll(name)
            self.opc(OP_DROP)
            return self._pop(name)
        self.s.pop(len(self.s) - 1 - d)
        return self

    def _pop(self, name):
        assert self.s[-1] == name, (name, self.s)
        self.s.pop()
        return self

    def rename(self, old, new):
        i = len(self.s) - 1 - self.depth(old)
        self.s[i] = new
        return self

    def op(self, opcode, n_in, outs=()):
        """Generic opcode consuming the top n_in elements and pushing outs."""
        if isinstance(opcode, (bytes, bytearray)):
            self.raw(opcode)
        else:
            self.opc(opcode)
        assert len(self.s) >= n_in, (opcode, self.s)
        if n_in:
            del self.s[-n_in:]
        self.s.extend(outs)
        return self

    def apply(self, fragment, args, outs):
        """Bring args to the top (moving them) and run a fragment (list of opcodes/bytes) with known effect."""
        self.top(*args)
        code = CScript(fragment) if isinstance(fragment, list) else fragment
        return self.op(bytes(code), len(args), outs)

    def call(self, macro, args, outs):
        self.top(*args)
        assert macro.index is not None
        self.raw(bytes([OP_CALLMACRO]) + compact(macro.index))
        assert len(args) == macro.n_in and len(outs) == macro.n_out
        return self.op(b"", len(args), outs)

    def verify_equal(self, a, b):
        from gsrlib import OP_EQUALVERIFY
        self.top(a, b)
        return self.op(OP_EQUALVERIFY, 2)

    def if_(self, cond, body, else_body=None):
        """Pop cond; run body(ScriptBuilder) which must leave the stack unchanged (names and order)."""
        self.top(cond)
        self.op(OP_IF, 1)
        before = list(self.s)
        body(self)
        assert self.s == before, f"IF body changed stack:\n before {before}\n after  {self.s}"
        if else_body is not None:
            self.opc(OP_ELSE)
            else_body(self)
            assert self.s == before, f"ELSE body changed stack:\n before {before}\n after  {self.s}"
        self.opc(OP_ENDIF)
        return self

    def finish(self, keep_true=True):
        """Drop everything and push OP_1 (clean stack rule: exactly one non-zero element)."""
        while self.s:
            if len(self.s) >= 2:
                self.opc(OP_2DROP)
                self.s.pop()
                self.s.pop()
            else:
                self.opc(OP_DROP)
                self.s.pop()
        if keep_true:
            self.opc(OP_1)
            self.s.append("true")
        return self

    def script(self):
        """Full tapscript: macro declarations then body."""
        out = bytearray()
        for m in self.macros:
            out += bytes([OP_MACRO]) + compact(len(m.body)) + m.body
        out += self.code
        return CScript(bytes(out))


def macro(macros, name, n_in, outs_names, build):
    """Compile a macro body with its own builder over n_in inputs; register it; return the Macro."""
    b = ScriptBuilder([f"in{i}" for i in range(n_in)], macros=macros)
    build(b)
    assert len(b.s) == len(outs_names), (name, b.s)
    m = Macro(name, bytes(b.code), n_in, len(outs_names))
    m.index = len(macros)
    macros.append(m)
    return m
