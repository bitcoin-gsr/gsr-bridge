"""Pushdata-aware tapscript tokenizer and a minimal segwit transaction parser (no external deps)."""
import hashlib
import struct


def read_compact(b, i):
    x = b[i]
    if x < 0xfd:
        return x, i + 1
    if x == 0xfd:
        return struct.unpack_from("<H", b, i + 1)[0], i + 3
    if x == 0xfe:
        return struct.unpack_from("<I", b, i + 1)[0], i + 5
    return struct.unpack_from("<Q", b, i + 1)[0], i + 9


def compact(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def parse_tx(raw):
    """Return dict with version, vin[(txid_le, vout, scriptSig, seq)], vout[(value, spk)], witness[[items]], locktime."""
    i = 0
    version = struct.unpack_from("<i", raw, i)[0]; i += 4
    segwit = raw[i] == 0 and raw[i + 1] == 1
    if segwit:
        i += 2
    n, i = read_compact(raw, i)
    vin = []
    for _ in range(n):
        txid = raw[i:i + 32]; i += 32
        vout = struct.unpack_from("<I", raw, i)[0]; i += 4
        l, i = read_compact(raw, i)
        ss = raw[i:i + l]; i += l
        seq = struct.unpack_from("<I", raw, i)[0]; i += 4
        vin.append((txid, vout, ss, seq))
    n, i = read_compact(raw, i)
    vouts = []
    for _ in range(n):
        val = struct.unpack_from("<q", raw, i)[0]; i += 8
        l, i = read_compact(raw, i)
        vouts.append((val, raw[i:i + l])); i += l
    wit = []
    if segwit:
        for _ in vin:
            k, i = read_compact(raw, i)
            items = []
            for _ in range(k):
                l, i = read_compact(raw, i)
                items.append(raw[i:i + l]); i += l
            wit.append(items)
    locktime = struct.unpack_from("<I", raw, i)[0]; i += 4
    assert i == len(raw), (i, len(raw))
    return {"version": version, "vin": vin, "vout": vouts, "witness": wit, "locktime": locktime}


def tokenize(code, start=0, end=None):
    """Yield (offset, opcode, push_data_or_None, length_of_instruction). Respects OP_PUSHDATA1/2/4."""
    end = len(code) if end is None else end
    i = start
    while i < end:
        op = code[i]
        if 1 <= op <= 75:
            n, hdr = op, 1
        elif op == 0x4c:
            n, hdr = code[i + 1], 2
        elif op == 0x4d:
            n, hdr = struct.unpack_from("<H", code, i + 1)[0], 3
        elif op == 0x4e:
            n, hdr = struct.unpack_from("<I", code, i + 1)[0], 5
        else:
            yield i, op, None, 1
            i += 1
            continue
        if i + hdr + n > end:
            raise ValueError(f"truncated push at {i}")
        yield i, op, bytes(code[i + hdr:i + hdr + n]), hdr + n
        i += hdr + n


def push_value(op, data):
    """Value pushed by a push-type opcode (OP_0, OP_1..16, direct/pushdata), or None if not a push."""
    if op == 0x00:
        return b""
    if 0x51 <= op <= 0x60:
        return bytes([op - 0x50])
    if data is not None:
        return data
    return None


def minimal_push(value):
    """MINIMALDATA push of value bytes (BIP 441 / gsr-net rules)."""
    n = len(value)
    if n == 0:
        return b"\x00"
    if n == 1 and 1 <= value[0] <= 16:
        return bytes([0x50 + value[0]])
    if n <= 75:
        return bytes([n]) + value
    if n <= 0xff:
        return b"\x4c" + bytes([n]) + value
    if n <= 0xffff:
        return b"\x4d" + struct.pack("<H", n) + value
    return b"\x4e" + struct.pack("<I", n) + value


def sha256(b):
    return hashlib.sha256(b).digest()
