"""Shared helpers for the GSR trustless-bridge prototype.

* Imports Bitcoin Core's Python test framework from the gsr-net worktree
  without writing to it (sys.dont_write_bytecode).
* Talks to two nodes built from the same gsr-net binary:
    - GSRNET: the shared local signet "gsr-net" (30 s blocks, 0xc2 active,
      but blockmaxweight=5200, so only small transactions can confirm there);
    - Regtest: a private regtest node started from the same binary with
      -vbparams=tapleaf_0xc2:-1:0, used for the large STARK settlements and for
      reorg tests that must not disturb the shared network.
* Measures varops with gsr-net's own vector runner (test_bitcoin, fill mode),
  the same code path consensus uses (GetTransactionVaropsBudget + VerifyScript).

Nothing here writes under core/gsr/.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent                                    # bridge/
BUILD = HERE / "build"                                                    # scratch: regtest datadirs, caches
# Sibling checkouts, found from this repo's location (<root>/projects/gsr-trustless-bridge); each can be overridden.
ROOT = Path(os.environ.get("GSR_BITCOIN_ROOT", HERE.parents[2]))           # holds core/ and projects/
G = Path(os.environ.get("GSRNET_DIR", ROOT / "core/gsr/gsr-net"))          # gsr-net worktree (bitcoind, test_framework)
TEST_BITCOIN = Path(os.environ.get("GSR_TEST_BITCOIN", ROOT / "core/gsr/gsr/build/bin/test_bitcoin"))  # vector runner
SV = Path(os.environ.get("GSR_STARK_VERIFIER", ROOT / "projects/gsr-stark-verifier"))  # ekrembal/gsr-stark-verifier
RISC0 = Path(os.environ.get("RISC0_STOCK", ROOT / "projects/risc0-stock"))  # RISC Zero v3.0.6 + risc0-v3.0.6.patch
GSR_TOOL = Path(os.environ.get("GSR_TOOL", ROOT / "projects/gsr-tooling/target/release/gsr"))  # bitcoin-gsr/gsr-tooling
BIN = G / "build/bin"
sys.dont_write_bytecode = True  # never write __pycache__ into the gsr-net worktree
sys.path.insert(0, str(G / "test/functional"))

from test_framework.key import H_POINT, compute_xonly_pubkey, sign_schnorr, tweak_add_privkey, tweak_add_pubkey  # noqa: E402,F401
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402,F401
from test_framework.script import *  # noqa: E402,F401,F403
from test_framework.segwit_addr import encode_segwit_address  # noqa: E402

NUMS = bytes.fromhex(H_POINT)


def sha(b):
    return hashlib.sha256(b).digest()


def num(n):
    """BIP 441 number: minimal little-endian, zero is empty."""
    return n.to_bytes((n.bit_length() + 7) // 8, "little")


# ---------------------------------------------------------------------------
# OP_TX selectors (OP_TX draft v0.2.0, 6 bytes)
# byte1 tx-wide, byte2 current, byte3 scopes (in<<4 | out), byte4 input fields, byte5 output fields
NONE, CURRENT, ALL, SINGLE, RANGE = 0, 1, 2, 3, 4
# byte1
COLLATE, TX_VERSION, TX_LOCKTIME, TX_WEIGHT = 0x01, 0x02, 0x04, 0x08
IN_COUNT, IN_TOTAL, OUT_COUNT, OUT_TOTAL = 0x10, 0x20, 0x40, 0x80
# byte2
CUR_INDEX, CUR_ANNEX, CUR_SCRIPT, CUR_LEAFHASH, CUR_CB, CUR_IKEY, CUR_ROOT, CUR_CODESEP = 1, 2, 4, 8, 16, 32, 64, 128
# byte4
I_TXID, I_VOUT, I_AMOUNT, I_SPK, I_SCRIPTSIG, I_SEQ, I_WITCOUNT, I_WITNESS = 1, 2, 4, 8, 16, 32, 64, 128
# byte5
O_AMOUNT, O_SPK = 1, 2


def sel(tx=0, cur=0, in_scope=NONE, out_scope=NONE, inp=0, out=0):
    return bytes([0, tx, cur, (in_scope << 4) | out_scope, inp, out])


S_INTERNAL_KEY = sel(cur=CUR_IKEY)
S_TAPTREE_ROOT = sel(cur=CUR_ROOT)
S_CUR_INDEX = sel(cur=CUR_INDEX)
S_CUR_PREVOUT_SPK = sel(in_scope=CURRENT, inp=I_SPK)
S_CUR_AMOUNT = sel(in_scope=CURRENT, inp=I_AMOUNT)
S_CUR_TXID = sel(in_scope=CURRENT, inp=I_TXID)


# ---------------------------------------------------------------------------
# Script fragments (gsr-projects/extended-primitives/common.py)
def TAG(name):
    return [name.encode(), OP_SHA256, OP_DUP, OP_CAT]


TAPTWEAK = [OP_OVER, OP_SWAP, OP_CAT, *TAG("TapTweak"), OP_SWAP, OP_CAT, OP_SHA256, OP_SWAP, OP_TWEAKADD]  # [P r] -> [Q]
DATATWEAK = [OP_OVER, OP_SWAP, OP_CAT, OP_SHA256, OP_SWAP, OP_TWEAKADD]                                 # [N d] -> [K]
P2TR_PREFIX = bytes([0x51, 0x20])
SIZE32 = [OP_SIZE, 32, OP_EQUALVERIFY]


def datatweak(key, data):
    return tweak_add_pubkey(key, sha(key + data))[0]


def c2tree(internal, leaves):
    """Taproot output with 0xc2 leaves; leaves are (name, script) or nested lists."""
    def conv(item):
        return [conv(i) for i in item] if isinstance(item, list) else (item[0], item[1], LEAF_VERSION_0XC2)
    return taproot_construct(internal, conv(leaves))


def leaf_witness(info, name, *args):
    lf = info.leaves[name]
    return [*args, bytes(lf.script), bytes([lf.version + info.negflag]) + info.internal_pubkey + lf.merklebranch]


def key(label):
    s = sha(("gsr-bridge key / " + label).encode())
    return s, compute_xonly_pubkey(s)[0]


def p2tr_key_spk(xonly):
    return taproot_construct(xonly).scriptPubKey


def keypath_sign(tx, spent_outputs, idx, secret, xonly, hashtype=0):
    info = taproot_construct(xonly)
    return sign_schnorr(tweak_add_privkey(secret, info.tweak), TaprootSignatureHash(tx, spent_outputs, hashtype, idx))


def new_tx(inputs, outputs, locktime=0, version=2):
    """inputs: list of (txid_hex, vout, nSequence)."""
    tx = CTransaction()
    tx.version, tx.nLockTime = version, locktime
    tx.vin = [CTxIn(COutPoint(int(t, 16), v), nSequence=s) for t, v, s in inputs]
    tx.vout = list(outputs)
    tx.wit.vtxinwit = [CTxInWitness() for _ in inputs]
    return tx


def script_bytes(s):
    return len(bytes(s))


# ---------------------------------------------------------------------------
# Nodes
class Node:
    def __init__(self, datadir, chain_args=(), name="node", hrp="tb"):
        self.datadir, self.chain_args, self.name, self.hrp = str(datadir), list(chain_args), name, hrp

    def cli(self, *args, wallet=None, check=True):
        cmd = [str(BIN / "bitcoin-cli"), "-datadir=" + self.datadir, *self.chain_args]
        if wallet:
            cmd.append("-rpcwallet=" + wallet)
        r = subprocess.run(cmd + [a if isinstance(a, str) else json.dumps(a) for a in args], capture_output=True, text=True)
        if r.returncode != 0:
            if check:
                raise RuntimeError(f"{self.name} {args[0]}: {r.stderr.strip()}")
            return {"error": r.stderr.strip()}
        out = r.stdout.strip()
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return out

    def height(self):
        return self.cli("getblockcount")

    def addr(self, spk):
        spk = bytes(spk)
        return encode_segwit_address(self.hrp, spk[0] - 0x50 if spk[0] else 0, spk[2:])

    def accept(self, *txs):
        """testmempoolaccept as a package (or single)."""
        rs = self.cli("testmempoolaccept", [t.serialize().hex() for t in txs])
        return rs

    def send(self, tx, maxfeerate=0.5, maxburn=0):
        return self.cli("sendrawtransaction", tx.serialize().hex(), str(maxfeerate), str(maxburn))

    def wait_conf(self, txid, timeout=900):
        t0 = time.time()
        while time.time() - t0 < timeout:
            r = self.cli("getrawtransaction", txid, "1", check=False)
            if isinstance(r, dict) and r.get("blockhash"):
                return self.cli("getblockheader", r["blockhash"])["height"]
            self.after_send()
            time.sleep(1 if self.name == "regtest" else 3)
        raise TimeoutError(txid)

    def after_send(self):
        pass

    def wait_height(self, h):
        while self.height() < h:
            self.after_send()
            time.sleep(1 if self.name == "regtest" else 3)


GSRNET = Node(G / "gsr-data", name="gsr-net", hrp="tb")
GSRNET_WALLET = "miner"


class Regtest(Node):
    """A private regtest node from the gsr-net binary, 0xc2 active from genesis."""

    def __init__(self, datadir, rpcport=28443, port=28444):
        super().__init__(datadir, ["-regtest", f"-rpcport={rpcport}"], name="regtest", hrp="bcrt")
        self.rpcport, self.port = rpcport, port
        self.wallet = "w"
        self.auto_mine = False

    def start(self, fresh=True):
        d = Path(self.datadir)
        if fresh and d.exists():
            self.stop()
            shutil.rmtree(d)
        d.mkdir(parents=True, exist_ok=True)
        subprocess.run([str(BIN / "bitcoind"), "-regtest", "-datadir=" + self.datadir, f"-rpcport={self.rpcport}",
                        f"-port={self.port}", "-listen=0", "-vbparams=tapleaf_0xc2:-1:0", "-txindex=1", "-acceptnonstdtxn=0",
                        "-fallbackfee=0.0001", "-daemonwait", "-server=1"], check=True, capture_output=True)
        for _ in range(60):
            if not isinstance(self.cli("getblockcount", check=False), dict):
                break
            time.sleep(0.5)
        if fresh:
            self.cli("createwallet", self.wallet)
            self.mine(110)
        else:
            self.cli("loadwallet", self.wallet, check=False)

    def stop(self):
        self.cli("stop", check=False)
        for _ in range(60):
            if isinstance(self.cli("getblockcount", check=False), dict):
                return
            time.sleep(0.5)

    def mine(self, n=1):
        a = self.cli("getnewaddress", wallet=self.wallet)
        return self.cli("generatetoaddress", str(n), a)

    def after_send(self):
        if self.auto_mine:
            self.mine(1)


def fund(node, spk, sats, wallet):
    """Send sats to spk from the node's wallet; return (txid, vout, sats)."""
    txid = node.cli("sendtoaddress", node.addr(spk), f"{sats / COIN:.8f}", wallet=wallet)
    dec = node.cli("getrawtransaction", txid, "1")
    for o in dec["vout"]:
        if o["scriptPubKey"]["hex"] == bytes(spk).hex():
            return txid, o["n"], int(round(o["value"] * COIN))
    raise RuntimeError("funding output not found")


# ---------------------------------------------------------------------------
# Varops measurement with gsr-net's vector runner
# gsr-net's own test_bitcoin is stale (built Sep 12, before the vector suite). gsr-net is gsr 2154bf5514 plus
# contrib/chainparams-only commits, so gsr's test_bitcoin (built at 2154bf5514) runs the identical consensus code.


def _fill(group, vectors):
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "varops.json").write_text(json.dumps({group: [{"category": "m", "vectors": vectors}]}))
        r = subprocess.run([str(TEST_BITCOIN), "--run_test=tapleaf_0xc2_vector_tests/varops"],
                           env={**os.environ, "BIP441_VECTORS_FILL": tmp}, capture_output=True, text=True)
        f = Path(tmp) / "varops.filled.json"
        if not f.exists():
            raise RuntimeError("vector runner failed: " + r.stdout[-2000:] + r.stderr[-2000:])
        return json.loads(f.read_text())[group][0]["vectors"]


def measure_txs(items):
    """items: list of (tx, spent_outputs[CTxOut]). Returns list of {budget, varops|error}."""
    vecs = [{"comment": str(i), "tx": tx.serialize_with_witness().hex(),
             "spent_outputs": [o.serialize().hex() for o in spent]} for i, (tx, spent) in enumerate(items)]
    out = _fill("transactions", vecs)
    return [{k: v for k, v in o.items() if k in ("budget", "varops", "error")} for o in out]


def measure_tx(tx, spent):
    return measure_txs([(tx, spent)])[0]


def script_tokens(script):
    """Turn a CScript into vector-runner tokens: raw bytes as one 0x token."""
    return ["0x" + bytes(script).hex()] if bytes(script) else []


def measure_scripts(items):
    """items: list of (script, stack[list of bytes]). Returns list of {varops, final_stack | error}."""
    vecs = [{"comment": str(i), "script": script_tokens(s), "stack": [b.hex() for b in st]} for i, (s, st) in enumerate(items)]
    return _fill("scripts", vecs)


def rec(tx, spent, node=None, **extra):
    """A measurement record for one transaction."""
    m = measure_tx(tx, spent)
    r = {"txid": tx.txid_hex, "wtxid": tx.wtxid_hex if hasattr(tx, "wtxid_hex") else None, "weight": tx.get_weight(),
         "vsize": tx.get_vsize(), "fee_sat": sum(o.nValue for o in spent) - sum(o.nValue for o in tx.vout),
         "n_in": len(tx.vin), "n_out": len(tx.vout), "varops": m.get("varops"), "varops_budget": m.get("budget"),
         "varops_error": m.get("error"), **extra}
    if node is not None:
        r["network"] = node.name
    return r


def gsr(cmd, script, *args):
    """Run a gsr-tooling command on a script; returns (output script, its JSON summary)."""
    p = subprocess.run([str(GSR_TOOL), cmd, *args], input=script.hex(), capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(f"gsr {cmd}: {p.stderr[-2000:]}")
    return bytes.fromhex(p.stdout.strip()), json.loads(p.stderr.strip().splitlines()[-1])


def gsr_compress(script, cache_dir):
    """Address the script's deep stack reads from the bottom (`gsr anchor`, depth chosen by the tool), then compress
    it with macros (`gsr compress`; it unrolls to the anchored script). Cached in cache_dir by the input's hash.
    Returns (script, summary)."""
    cache = Path(cache_dir) / f"gsr-{sha(script).hex()[:16]}.hex"
    if cache.exists():
        return bytes.fromhex(cache.read_text()), json.loads(cache.with_suffix(".json").read_text())
    anchored, ainfo = gsr("anchor", script)
    out, cinfo = gsr("compress", anchored)
    info = {"anchor": ainfo, "compress": cinfo, "anchored_bytes": len(anchored)}
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(out.hex())
    cache.with_suffix(".json").write_text(json.dumps(info))
    return out, info
