# SPEC: GSR trustless bridge v1 ("gsr-bridge/v1")

Status: three adversarial reviews
(`docs/reviews/round1/REVIEW_ROUND1.md`, `docs/reviews/round2/REVIEW_ROUND2.md`, `docs/reviews/round2/REVIEW_ROUND2B.md`; changes listed in §11),
then proof-only exits (2026-10-31, D-34): the freezes and the frozen pool were removed and `settle_forced` added;
reviewed twice since (§11: review 3 with its fixes in D-39, review 4 of those fixes). Since D-41 the state is a
node of the script tree instead of a tweak of the internal key; one review of that change (§11, review 5). References to `REPORT`, `docs/reviews/` and `docs/notes/` point to the research record at tag `research-record` (git a460d2c). The account rollup (`ledger.py`, `zkproof/`, its runs and measurements) is in the gsr-rollup repository, which uses this one as a submodule. The verifier measured in §5 is in the gsr-stark-verifier repository. The side-system interface is in [INTERFACE.md](INTERFACE.md). Byte-exact for everything the prototype implements
(`bridge/covenants.py` is the reference; where this text and the code differ, the
code is authoritative and the difference is a bug in this file). Attack IDs
(T*, L*, D*, M*, G*) refer to `THREAT_MODEL.md`; decisions (D-n) to `DECISIONS.md`.

Node: gsr-net (Bitcoin Core 32.99, the consensus code of bitcoin-gsr `gsr` at de56746; builds in D-16). Opcodes used:
restored BIP 441 opcodes (CAT, SUBSTR, LEFT, RIGHT, AND, MUL, DIV, MOD,
LESSTHAN…), OP_TX = **0xbf** (verified live, `measurements/optx_opcode_check.json`; the check script is in git at 068d104),
OP_TWEAKADD 0xbe, OP_CHECKSIGFROMSTACK 0xcc, OP_MACRO 0xd0 / OP_CALLMACRO 0xd1.
No field-arithmetic or pairing opcode. All leaves are Tapleaf version 0xc2.

## 1. Overview

```
            deposit UTXOs ─┐        request UTXOs ─┐
                           ▼                       ▼
 head_n ───────────────────────────► S (settlement tx) ──► head_{n+1}
                                                       ├─► one output per withdrawal
                                                       └─► sponsor change
```

- **head**: one UTXO holding all bridged BTC; a node of its script tree carries the state.
- **S**: settlement transaction: head + deposits + requests + fee sponsor → new
  head + one output per withdrawal + change. Its settle leaf runs the STARK
  verifier on the proof of the transition (§5), so S weighs 284,843 WU for an empty batch
  (measured) plus 48–1,209 WU per item (D-3, D-41, D-43).
- **Exits** are withdrawals in a settlement. The operator settles (`settle_op`); without it anyone settles a
  request that is `K` blocks old (`settle_forced`), or anything once `T_op` blocks pass without a settlement
  (`settle_any`). Every settlement carries a proof; there is no other way out (D-34).

## 2. Conventions

- `H(x)` = SHA-256. `H256d(x)` = double SHA-256 (txid). `‖` = concatenation.
- `u32`/`u64` = little-endian fixed width. Script numbers are BIP 441 minimal
  little-endian unsigned; conversions use `<x> <0^8> CAT 8 LEFT` (to `u64`) and
  arithmetic opcodes (from fixed width; trailing zeros are accepted as input).
- `NODE(tag, d) = H(tag ‖ d)` with its top bit cleared (the first byte ANDed with `0x7f`): the state node of the
  32-byte data `d`. `TapBranch` and `TAPTWEAK(P, r)` per BIP 341; the tweak is computed in Script with OP_TWEAKADD.
- `form(tag, d, ROOT) = 0x5120 ‖ TAPTWEAK(NUMS, TapBranch(NODE(tag, d) ‖ ROOT))`: a P2TR scriptPubKey whose
  script tree is the leaves under `ROOT` with the node of `d` as the Merkle root's other child (D-41). `ROOT` has
  its top bit set (§3), so `NODE < ROOT` and the pair is in TapBranch's sorted order for every `d`; no script
  compares them. No script hashes to a node: a node's preimage is 64 bytes, a TapLeaf's or a TapBranch's is longer.
- NUMS is BIP 341's `H` point, the internal key of every output. Nobody knows its discrete log (but see R-PQ), and
  nothing is committed in it: in an output type that commits to a Merkle root only (BIP 360), the form is
  `0x5220 ‖ TapBranch(NODE(tag, d) ‖ ROOT)` and the leaves change in that one place.
- Tags: `TAG_X = H("gsr-bridge/v1/" ‖ X)` for X ∈ {head, deposit, request, cert, verifier}.
- **Sponsor pattern**: every covenant spend that needs a fee takes exactly one
  fee input at the *last* index and returns change at the *last* output. Its
  value never enters the covenant accounting. A deposit or request spent through `collect` or `with_head` cannot
  be the last input, so a settlement never takes one it processes as its sponsor (T4). One past its delay cannot be
  one through `refund` either: that leaf runs only as input 0 (§4.4), which in a settlement is the head.
- **No numeric witness items**: every number a leaf uses comes from the transaction (OP_TX) or from a fixed-size
  field of a checked item, so third parties cannot pad witnesses (review L-1; `wd_total`, once a witness item, is
  derived from the outputs since D-36). Unused lineage items must be empty (§4.3, review 2b L-1).

## 3. Constants embedded in leaves

- Per code version: `TAG_*`, the shared verifier's `VERIFY_ROOT` (§5.1) and the limits of §10 (`MIN_DEP`,
  `REQ_MIN`, `DMAX`, `RMAX`, `PMAX`, `MAX_CHANGE_SPK`).
- Per side system: in the settle leaves, its verifier with its constants (for RISC Zero, the image ID and the
  control roots; §5); in the shared settle leaves, its `PROGRAM_ID` (§5.1); its request length `REQ_LEN`
  (INTERFACE.md).
- Per bridge instance (D-38): the genesis outpoint (the lineage base case, §4.3), `operator_pk` (`settle_op`),
  `T_op` (`settle_any`, and `2·T_op` as the shortest deposit refund delay) and `K` (`settle_forced` and the
  request `refund`). The leaves, and with them
  `HEAD_ROOT`, are built once the genesis coin is chosen.
- Per bridge instance, a nonce in one leaf of each tree (`settle_any`, the two `refund` leaves and the certificate
  leaf start with `<nonce> DROP`): the smallest one for which the tree's root has its top bit set (§2, D-41). Every
  settle leaf checks that bit on `HEAD_ROOT`, `DEP_ROOT`, `REQ_ROOT` and `CERT_ROOT` (§4.2 step 1, D-42), so an instance built otherwise
  fails at its first settlement instead of reaching a head that nothing can spend. A deposit or request paid to
  such an instance can still be unspendable from the start, so users check the instance by building the leaves
  themselves (§4.1).

`DEP_ROOT`, `REQ_ROOT` and `CERT_ROOT` embed `HEAD_ROOT`, so the head reads them from its **config** instead of
embedding them (breaks the cycle; D-4). So `bridge_id` commits to every leaf: one bridge instance runs one program,
with one operator and one pair of timers.

## 4. Head

### 4.1 Config and identity

```
config (96 B) = DEP_ROOT(32) ‖ REQ_ROOT(32) ‖ CERT_ROOT(32)
bridge_id     = H(config)
```

The genesis outpoint is the outpoint the genesis transaction spends; only one transaction can spend it, so
`HEAD_ROOT`, which embeds it, and with it `bridge_id` are unique (T2, T8). `T_op` and `2K` are CSV operands:
block-based, `0 < T_op < 2^16`, `2K < 2^16`.

**Genesis.** Output 0 is the head with `seq = 0`; output 1 is an OP_RETURN with
the side system's initial state, so DA replay starts from chain data. Users verify the genesis transaction once: they build the leaves from the instance's constants (§3); the
transaction spends the genesis outpoint at input 0, out0 is the head form for `H(config)`, the OP_RETURN state
hashes to `root`, and it accounts for the head value. Genesis is the grandparent of the second settlement, so it
must also parse as one (§4.3, D-35): at most 128 inputs, all with empty scriptSigs (native segwit or taproot coins,
not P2SH-wrapped ones), and at most 252 outputs. It should also be small: the first settlement carries genesis
twice in its witness (2 WU per byte, D-39), so a genesis above ≈ 57 kB puts even an empty first settlement over
gsr-net's 400 kWU relay limit (derived from the measured empty settlement); consensus is not the limit. No leaf runs on genesis, but the first settlement parses it (§4.3
steps 3 and 4, D-39): a genesis that fails the parse, or spends the genesis outpoint at another input, can never be
settled, so it collects nothing and loses only the creator's genesis value.

### 4.2 State and scriptPubKey

```
state (68 B) = bridge_id(32) ‖ root(32) ‖ seq u32
head spk     = form(TAG_head, H(state), HEAD_ROOT)
value        = UTXO amount = what the side system's state holds (program invariant)
```

`root` is the side system's state root, opaque to Script.
`seq` counts settlements. There is no time field: all head timers are relative (CSV on the head input). The
head is spent only by settlements, so the head UTXO's age is exactly the time since the last settlement (review H-2: an absolute height taken from
nLockTime was attacker-chosen, because nLockTime is not enforced when every
input is final and the operator's signature did not cover it).

### 4.3 Lineage (T2)

Every settle leaf (each produces a head-form output and consumes foreign inputs)
authenticates the spent head back to genesis:

1. Witness gives `P` = non-witness serialization of the transaction that created
   the spent head. Check `H256d(P)` = current input's prevout txid
   (`OP_TX` selector `00 00 00 10 01 00`) and prevout index = 0.
2. Read `P.in[0].prevout = P[5:41]` (requires `P[4] < 0xfd`).
3. The witness gives a transaction `X` in pieces `X = g_head(5) ‖ g_ins ‖ g_nout(1) ‖ g_out0(43) ‖ g_rest`,
   which must parse:
   - `n_in = g_head[4] < 0xfd`, `|g_ins| = 41·n_in`, and `g_ins AND M = g_ins`
     where `M` repeats `ff×36 ‖ 00 ‖ ff×4`: every input has an empty scriptSig,
     so each is exactly 41 bytes and the parse is unambiguous;
   - `g_nout < 0xfd`; `g_out0 = amount(8) ‖ 22 5120 ‖ Q`.
4. **Base case**: `P.in[0].prevout` = the genesis outpoint (a constant, §3), so `P` is genesis: `X = P` and
   `gstate` must be empty (review 2b L-1: otherwise anyone could pad it and change the wtxid). Genesis thus
   passes at the first settlement the parse the second applies to it (D-39).
5. Otherwise `X` is the grandparent `G`: the prevout index must be 0, `H256d(G) = P.in[0].prevout.txid`, and
   `22 5120 ‖ Q = 22 ‖ form(TAG_head, H(gstate), HEAD_ROOT)` with `gstate` from the witness and
   `gstate[0:32] = bridge_id`.

Induction: a head-form output with root `HEAD_ROOT` can only be spent through
HEAD_ROOT leaves (the internal key has no known discrete log, and the state node is no script). The leaves build
`gstate`'s output from the root they checked against their own scriptPubKey (§4.6 step 1), not from a
constant (a leaf cannot embed its own root), so the induction covers outputs of the *current* root; an
attacker's output with a different root proves nothing about HEAD_ROOT. This is
sufficient because every consumer of foreign value — deposit `collect`, request
`with_head` and certificate `with_head` (§5.1) — pins input 0 to the constant `HEAD_ROOT` form (review I-3). Every head leaf runs this check. So a
head-form `out0` of a valid transaction
whose input 0 is a head-form output of the same `bridge_id` descends from the
genesis outpoint. A copy (any head-form output created another way) fails step 4
and 5 at its first spend.

Every settlement becomes the grandparent of the one two steps later, so it must pass step 3 then: its inputs have
empty scriptSigs and it has at most 252 outputs (`n_out < 0xfd`). The settle leaves check both when they create it
(§4.6 steps 4 and 6, D-35); a settlement that passed now but failed step 3 later would leave the head unspendable.
Its input count (≤ 66) is already below the parse's 128. Genesis, which no leaf creates, is parsed by the first
settlement instead (step 4). The witness carries `P` in full, so the settle leaves also cap the one output a
third party can choose, the sponsor's change (§4.6 step 6).

### 4.4 Deposits (B4, T8, T9, L8, G1)

```
dep (100 B) = bridge_id(32) ‖ recipient(32) ‖ refund_h(32) ‖ R u32        refund_h = H(refund scriptPubKey)
deposit spk = form(TAG_deposit, H(dep), DEP_ROOT)
leaves:
  collect: [head_state, dep] -> node check: NODE(TAG_deposit, H(dep)) = the last 32 bytes of the control block;
           input 0 prevout spk = form(TAG_head, H(head_state), HEAD_ROOT);
           head_state[0:32] = dep[0:32]; 1 ≤ my index ≤ n_in − 2
  refund:  [dep] -> node check; <R> CSV; my index = 0; H(output 0's scriptPubKey) = refund_h;
           output 0's amount ≥ my amount
```

`refund` needs no signature (D-43): after `R` blocks anyone may send the deposit back, in full and only to the
script the record names; a sponsor pays the fee. A refund is input 0 and pays output 0, so a transaction holds one
refund and no settlement, whose input 0 is the head. Otherwise a payout that the head funds, or another refund's
output, could stand for this refund's output while the coin left as change (review 6, §11).

`recipient` is the side system's (the account rollup's account key). Deposits commit to the bridge
identity, not to a head outpoint, so they survive head changes. They are credited when a settlement spends them; the proof binds
the record `outpoint ‖ amount u64 ‖ dep`. The settle leaves check every deposit input, whichever leaf spends it:
amount ≥ MIN_DEP and `2·T_op ≤ R < 2^16` (block-based, no CSV flag bits; review M-4, D-39). A malformed deposit
(wrong id, wrong encoding, below MIN_DEP, R outside that range) can never be collected and is refunded after `R`.

**Settler policy** (off-chain, protects the settler's fee, not user funds): include a
deposit only if it has at least `margin` blocks of its refund delay left, so
nobody can refund it while the settlement is in flight (L8).

### 4.5 Forced requests (B1, L2, L4)

```
req (REQ_LEN B) = bridge_id(32) ‖ refund_h(32) ‖ body(REQ_LEN − 64)       body: the side system's
request spk     = form(TAG_request, H(req), REQ_ROOT)
leaf with_head: [head_state, req] -> node check; |req| = REQ_LEN; input 0 head-form for req's bridge_id;
                1 ≤ my index ≤ n_in − 2
leaf refund:    [req] -> node check; <2·K> CSV; my index = 0; output 0 pays ≥ my amount to the script with hash
                refund_h, as a deposit's refund does (§4.4)                              (review M-1, D-43)
```

A request asks the side system for something it must do even if the operator would rather not, typically a
withdrawal. The UTXO value is the request bond, credited to the settlement's beneficiary (D-7). A settlement that
spends a request must process it (its record is in T): honour it, or reject it deterministically (INTERFACE.md).
A request whose bond is at least `REQ_MIN` and that is still unspent `K` blocks after it confirmed lets anyone
settle (`settle_forced`, §4.6, review M-2); smaller ones can still be settled. After `2K` blocks anyone
can send the bond back to the request's refund script (`refund`), which ends the request: the requester posts it
again if it still wants it settled. **Settler policy**: a settlement, by any of the three leaves, includes a request
only if it will confirm before the request is `2K` blocks old; a refund of an included request makes the settlement
stale.

Examples: the example side system's request (`bridge/tests/example_side_system.py`, `REQ_LEN = 104`) is `body = account ‖ amount u64`; the account rollup's
(gsr-rollup, `REQ_LEN = 207`) carries the account key, an amount, a nonce, a destination and that key's signature. Every
program must reject a request whose payout would not be a standard output of at least 330 sat (review M-3).

### 4.6 Settlement (B2, B3; T1, T3, T4, D1)

The public input of the proof:

```
T_rest = old_root(32) ‖ new_root(32) ‖ old_value u64 ‖ new_value u64 ‖ seq u32
       ‖ dep_hash(32) ‖ req_hash(32) ‖ wd_hash(32) ‖ wd_total u64
       ‖ da_hash(32) ‖ beneficiary(32)
dep_hash = H(rec_1 ‖ … ‖ rec_d),  rec_i = outpoint(36) ‖ amount u64 ‖ dep_i
req_hash = H(rr_1 ‖ … ‖ rr_r),    rr_j = outpoint(36) ‖ amount u64 ‖ req_j
wd_hash  = H(po_1 ‖ … ‖ po_k),    po_i = amount u64 ‖ spk_len u8 ‖ spk   (OP_TX COLLATE; 0^32 if k = 0)
pi = H(bridge_id ‖ H(T_rest))
```

Transaction S:

```
inputs : [0] head  [1 .. d] deposits  [d+1 .. d+r] requests  [last] sponsor
outputs: [0] head'  [1 .. k] payouts (k ≥ 0, §6)  [last] sponsor change
settle_any:    input 0 nSequence = T_op (CSV), version 2
settle_forced: input d+1 K ≤ nSequence < 2^16 (BIP 68, blocks), version 2
```

Leaves `settle_op` (the operator), `settle_any` (anyone, after `T_op`) and `settle_forced` (anyone, with an old
request), each with a `_shared` twin that takes a certificate of the shared verifier instead of a proof (§5.1). The
head's taptree is `[[settle_op, settle_op_shared], [[settle_any, settle_any_shared], [settle_forced,
settle_forced_shared]]]`, so the operator's paths have the shortest control block.

1. State: `form(TAG_head, H(state), hroot)` = this input's scriptPubKey, with `hroot` (32 B) the top witness
   item. This checks the state and the internal key, and shows that `hroot` is the root of the leaves this input
   runs under, which steps 2 and 6 use as `HEAD_ROOT` (for an output of this bridge it is; §4.3 covers copies).
   So a genesis head under another internal key fails at the first settlement (review 5). Config from witness
   with `H(config) = state[0:32]`. The top bit of `hroot AND DEP_ROOT AND REQ_ROOT AND CERT_ROOT` is set, so
   each of the four roots sorts above every state node (§2, D-42).
2. Lineage (§4.3).
3. Authorisation: `settle_op`: CSFS(op_sig, pi, operator_pk).
   `settle_any`: `<T_op> CHECKSEQUENCEVERIFY` on the head input (T_op blocks
   since the last settlement).
   `settle_forced`: `r ≥ 1` (so input `d+1` is a request, not the sponsor); input `d+1` has amount ≥ `REQ_MIN`;
   tx version ≥ 2 (BIP 68 is not enforced for version 1, review H-1); `K ≤ nSequence < 2^16` (enabled,
   block-based, no other bits set; D-36). BIP 68 then guarantees the request confirmed at least `K` blocks
   earlier.
4. Deposits and requests: each input's prevout spk equals the form of the given
   preimage (`|dep| = 100`, `|req| = REQ_LEN`); amounts read with OP_TX; each deposit has amount ≥ MIN_DEP and
   `2·T_op ≤ R < 2^16` (§4.4); records hashed into `dep_hash`/`req_hash`. `n_in = 2 + d + r`, `d ≤ DMAX = 32`, `r ≤ RMAX = 32`. One loop iteration is
   a macro, so unused slots cost ~8 bytes each. The sponsor (input `n_in − 1`) has an empty scriptSig (D-35).
5. Values: `in0 = old_value`, `out0 = new_value`, and `wd_total = OUT_TOTAL − out0 − amount(out n_out − 1)`, the
   sum of the payouts (D-36); `new_value + wd_total = old_value + Σ dep + Σ req`.
6. Outputs: `out0.spk = form(TAG_head, H(bridge_id ‖ new_root ‖ seq+1), HEAD_ROOT)`
   (`|new_root| = 32`);
   if `n_out > 2`: `n_out ≤ PMAX + 2 = 252` (D-35) and `H(OP_TX(outputs 1 .. n_out − 2, COLLATE, amount+spk)) =
   wd_hash`; else `n_out = 2` and `wd_hash = 0^32` (OP_TX refuses an empty range). The sponsor's change
   (out `n_out − 1`) has a scriptPubKey of at most `MAX_CHANGE_SPK = 34` B: the next two settlements carry this
   transaction in their witness (§4.3), and nothing else bounds the one output a third party chooses (D-39).
7. DA: `da_hash = H(da_blob)` where `da_blob` is one witness item.
8. `pi` recomputed from all of the above.
9. `STARK_VERIFY`: the proof's journal is `pi` (§5). The shared leaves check a certificate instead (§5.1).

The proof binds no outpoint of the head, so a settlement can be
rebuilt on top of any head with the same `old_root` and `seq` (reorgs, M2)
without re-proving; conflicting batches from the same state cannot both land
because `seq` and `old_root` change (L6).

### 4.7 Exits without the operator (L1, L2; D-34)

A user who wants out posts a request (§4.5). If the operator does not
settle it, anyone with a prover settles it once it is `K` blocks old (`settle_forced`). If the operator is gone,
anyone settles anything `T_op` blocks after the last settlement (`settle_any`). Either way the settler rebuilds
the state from chain data (§8), runs the program and proves the transition; one settlement pays up to `RMAX`
requests. The operator can still settle first with its own batch, since it holds the head too; its settlement must
then honour or reject every request it spends, and an old request it leaves out keeps `settle_forced` open.

Bound: with an honest majority of miners mining standard transactions and at least one live prover with the chain
data, a request is paid at most `K + δ` blocks after it confirms, unless the operator keeps settling without it,
in which case each of its settlements forces the forced settler to re-prove on the new state (accepted, D-34).

## 5. Verifier in the settlement

`STARK_VERIFY` is the side system's verifier `vscript`, in the slot [INTERFACE.md](INTERFACE.md) defines. All
three settle leaves end with it:

```
settle leaf = macro declarations (verifier, then settlement) ‖ settlement checks (§4.6 steps 1–8)
            ‖ jd = H(pi) ‖ verifier main
witness     = proof items ‖ [op_sig] ‖ settlement items   (bottom to top)
```

The settlement checks consume their own items and leave `jd` alone above the proof items. The verifier must accept
only a proof of the side system's program with public output `pi`, and end with `01`. It is a constant of the
bridge instance (§3): a new program means new head leaves, and so a new bridge.

Stand-in (`tests/test_offline.py`, and the rollup's stand-in runs): `CSFS(osig, pi, ORACLE_PK)`, with `osig` as the bottom
witness item instead of the proof.

The verifier built and measured is the RISC Zero v3.0.6 succinct-receipt verifier of the gsr-stark-verifier
repository (padded SHA-256 suite, compressed with `gsr compress`), generated for gsr-rollup's guest image. That
repository generates, tests and measures the script on its own; gsr-rollup uses it as a submodule
(`rollup/zkproof/verifier.py`). The guest commits journal = `pi`, so `jd` is the journal digest in RISC Zero's
ReceiptClaim; the verifier computes the claim from `jd` and the image ID and checks a succinct receipt under RISC
Zero's stock inner control root `a54dc85a…1f56`. It takes 762 proof items (227,725 B) and adds 281,341 WU to a
settlement (measured, gsr-rollup's `measurements/zkproof_v.json`; D-40).

### 5.1 Shared verifier transaction V

A settlement may instead spend a certificate from a verifier transaction V, which one aggregation proof pays for
on behalf of up to 32 settlements of any bridges and side systems. Every head has the shared leaves, so a bridge
can take either path at each settlement and falls back to its own verifier when no V includes it. The prover can
leave a settlement out; it cannot certify one that has no proof.

```
claim       h   = H(program_id ‖ pi)          (program_id: the side system's program, INTERFACE.md)
G_v out0        = VSPK = form(TAG_verifier, prover_pk, VERIFY_ROOT)
V               : in  = G_v:0 (leaf verify_m, m ∈ {1, 2, 4, 8, 16, 32})
                  out = cert_1 … cert_m, change;  cert_j = form(TAG_cert, h_j, cert_root_j), CERT_VALUE = 330 sat
V's witness     = proof items ‖ prover_sig ‖ (h_j ‖ cert_root_j)_{j ≤ m} ‖ prover_pk
journal         = h_1 ‖ … ‖ h_m              (the aggregation verifier runs on jd = H(journal))
```

- **The aggregation program** takes m records `program_id ‖ pi`, verifies for each a proof of program
  `program_id` with public output `pi`, and commits `H(program_id ‖ pi)`. V's leaves end with its verifier, in the
  same slot as a side system's (INTERFACE.md). `VERIFY_ROOT` is a constant of the bridge code, so every bridge of
  that code trusts the same aggregation program.
- **V's leaf** checks the prover's key (its node `NODE(TAG_verifier, prover_pk)` is the last 32 bytes of the
  control block) and signature (a copied proof cannot redirect the change), one input, m + 1 outputs, and each
  certificate's scriptPubKey and value. `cert_root_j` comes from the witness, so one V serves any bridges; a
  wrong root, or one with its top bit clear, only makes that certificate useless. The change (output m) is free.
  `verify_1` starts with the nonce that sets the top bit of `VERIFY_ROOT` (§3).
- **The certificate's leaf** `with_head` (`CERT_ROOT`, in the config: it embeds `HEAD_ROOT`) takes `hstate ‖ h`,
  checks the node of `h` against its control block, that input 0 spends a head of this bridge
  (`form(TAG_head, H(hstate), HEAD_ROOT)`)
  and that the certificate is neither input 0 nor the last input. Every head leaf checks each input it spends
  beside, and only a shared leaf takes a certificate, for its own claim; so a certificate is spent by its own
  settlement or not at all, and nobody can burn it.
- **The shared settle leaves** run §4.6 steps 1–8 with the certificate at input `d + r + 1`, just before the
  sponsor (`n_in = d + r + 3`). Instead of the verifier they check that the certificate's scriptPubKey is
  `form(TAG_cert, H(PROGRAM_ID ‖ pi), config.CERT_ROOT)` and authenticate it: the witness carries V's non-witness
  serialization, G_v's pieces (as G's in §4.3) and `prover_pk`, after `new_root`. S checks `H256d(V)` against the
  certificate's prevout txid; that V has one input, spending `G_v:0` with an empty scriptSig; that the certificate
  is not V's last output (the change); and that `G_v`'s output 0 is `VSPK(prover_pk)`. Without this anyone could
  pay to the certificate form (T3).

A certificate whose settlement never happens (the head moved first, so its claim is stale) stays unspent: 330 sat
and a UTXO-set entry, lost by the prover (D-44). Consecutive settlements of one bridge can share a V when their
transitions are proven together: the second spends the first's head and its own certificate.

Costs with the stand-in (`measurements/offline_bridge.json`): V is 1,213 WU for one claim plus ≈ 323 WU per further
claim (11,225 WU for 32), before the aggregation verifier; a shared settlement is 1,361 WU heavier than the same
settlement with the stand-in proof when V has five outputs, plus 43 WU per further output of V. With a real
verifier, its weight is paid once per V instead of once per settlement. gsr-rollup's run with real proofs (branch
`scale`, `rollup/zkproof/regtest_shared.py`; stock RISC Zero v3.0.6 and gsr-stark-verifier's verifier, as on `main`)
mined one V of 282,728 WU for two bridges' settlements of 6,739 and 5,845 WU; the first, with its own verifier,
weighs 286,805 WU. At 32 claims per V the same settlement costs about 17,168 WU, its share of V included (derived).

## 6. Withdrawal payouts (B5, T5)

S pays every withdrawal and honoured request directly: outputs 1 .. k, in the program's order (withdrawals in
batch order, then honoured requests), pinned by `wd_hash` (§4.6). A payout is final, and in the user's wallet, when S
confirms. Each costs 172 WU in S (P2TR; 124 WU for P2WPKH). At most `PMAX = 250` payouts per settlement (D-35):
the settlement must parse as a later grandparent, whose output count is one byte.

## 7. Side systems

What a side system provides and must follow is in [INTERFACE.md](INTERFACE.md). The bridge's tests use the example side system in
`bridge/tests/example_side_system.py`; the account rollup (gsr-rollup) is a full one: a Merkle-sum account tree, signed
transfers and withdrawals, a dust floor that keeps every balance withdrawable.

## 8. Data availability (B6, D1–D3)

`da_blob` is in the settlement witness and hashed into T; its format is the side system's (the account rollup
lists every changed account, 48 B each). The payouts need no DA: they are S's outputs. Replaying genesis and every
settlement's `da_blob` must reconstruct the state at any height, which is what anyone needs to prove a forced
settlement.
Requirement: an archival node that serves witness data.

## 9. Blast-radius controls (B7) — optional parameters

- `MAX_WD` per settlement (Script check `wd_total ≤ MAX_WD`) bounds loss per
  settlement under a verifier bug (T19).
- Two proof systems: a second verifier for the same `pi` needs two independent
  bugs (T19, T20), but a second RISC Zero-size verifier does not fit the settle leaf, which already unrolls to
  3.39 MB of the 4 MB consensus limit for a 0xc2 leaf (gsr-rollup `rollup/zkproof/README.md`). It needs a much
  smaller second verifier or the two-transaction design (`docs/notes/two-transaction-settlement.md`).
- Sharding: several bridges with distinct `bridge_id` and TVL caps, each settling
  with its own proof.

## 10. Parameters (defaults; prototype values in parentheses)

| Name | Meaning | Default | Prototype |
|---|---|---|---|
| T_op | blocks without settlement before `settle_any` | 144 | 3 |
| K | request age that opens `settle_forced`; the bond refund waits `2K` | 144 | 4 |
| R | deposit refund delay (depositor's choice) | 288 | 6 |
| R_FLOOR | minimum R a settlement accepts | 2·T_op | 6 |
| MIN_DEP | minimum deposit | 10,000 sat | 10,000 sat |
| REQ_MIN | minimum bond of a request that can force a settlement | see REPORT §7 (request economics) | 5,000 sat |
| DMAX, RMAX | deposits / requests per settlement | 32 / 32 | 32 / 32 |
| PMAX | payouts per settlement (D-35) | 250 | 250 |
| MAX_CHANGE_SPK | longest scriptPubKey of a settlement's change output (D-39) | 34 B | 34 B |
<<<<<<< HEAD
| REQ_LEN | request length (side system) | — | 104 (example), 207 (rollup) |
=======
| CERT_VALUE | value of a shared-verifier certificate (§5.1) | 330 sat | 330 sat |
| REQ_LEN | request length (side system) | — | 72 (example), 175 (rollup) |
>>>>>>> c30084c (Shared verifier transaction V: one aggregation proof certifies up to 32 settlements (SPEC §5.1, D-44))

## 11. Changes after the reviews

Rounds 1 and 2 covered the design before D-34, review 3 the changes D-34 to D-38. Findings about removed code (the freezes, the frozen pool and its
`exit` and `split` leaves, the certificate) and their fixes are in the research record; the rows below still shape
main.

Round 1 (`docs/reviews/round1/REVIEW_ROUND1.md`):

| Finding | Change |
|---|---|
| H-1 BIP 68 ignored for version-1 transactions (then in `freeze_request`) | `settle_forced` requires tx version ≥ 2 (§4.6) |
| H-2 attacker-chosen `last_settle_height` | state has no time field; `settle_any` uses CSV on the head input (§4.2, §4.6) |
| M-1 request bonds locked | request `refund` leaf after 2K (§4.5) |
| M-2 cheap forced settlement (then a forced freeze) | `REQ_MIN` on the request that opens `settle_forced`; RMAX 8 → 32 |
| M-3 non-standard payouts | program rejects them (§4.5) |
| M-4 depositor-chosen R | `R_FLOOR ≤ R ≤ 0xffff`, since D-39 in the settle leaves with `R_FLOOR = 2·T_op`; settler policy (§4.4) |
| L-1 witness padding | canonical numbers; since D-36 no numeric witness items (§2) |
| L-2 `new_root` size | size check (§4.6) |
| L-4 genesis DA | genesis OP_RETURN with the initial state (§4.1) |
| I-1 public stand-in keys | stated in REPORT; the stand-in is trusted by definition |
| I-3 lineage against the current root | argument stated (§4.3) |

Round 2 (`docs/reviews/round2/REVIEW_ROUND2.md`) and round 2b, a review of its fixes (`REVIEW_ROUND2B.md`):

| Finding | Change |
|---|---|
| 2 L-2 `REQ_MIN` is recoverable by a spam attacker | economics restated (REPORT §7, THREAT_MODEL L4) |
| 2 I-1 no on-chain sum check on the withdrawal payouts | `OUT_TOTAL − out0 − change = wd_total` (§4.6, D-26); since D-36 the leaves derive `wd_total` this way |
| 2 I-2 genesis OP_RETURN size / not script-enforced | one-time user verification stated (§4.1); gsr-net relays OP_RETURN up to 100 kB |
| 2 I-3 grandparent parse limited to 128 inputs | a settlement has at most 66 inputs (§4.3); a larger grandparent cannot reach the base case |
| 2b M-1 sub-330-sat balances (then trapped in a frozen output) | the account rollup's dust floor: every balance 0 or ≥ 330 after every batch; a withdrawal or request that would leave dust pays out the whole balance (D-27). The first fix rejected such a request instead; the fix verification (`REVIEW_ROUND2C.md`) showed that a 1-sat credit from anyone then defeats a forced full-balance request |
| 2b L-1 lineage items unchecked in the genesis base case (wtxid malleation, pinning of S1) | base case requires `gstate` to be empty and, since D-39, the five pieces to be genesis itself (§4.3) |
| 2b I-4 a sum check could lock under-funded payouts | not applicable: S pins and sums its payouts in the transaction that pays them (D-30) |

Review 3 (2026-11-03; D-34 to D-38, three independent reviewers running their attacks on gsr-net's consensus code;
no theft path found; fixes in D-39):

| Finding | Change |
|---|---|
| A genesis input with a scriptSig (a P2SH-wrapped segwit coin) passed the users' check; the first settlement collected deposits and every later one failed | the first settlement parses genesis as a grandparent (§4.3 step 4) |
| A genesis that spends the genesis outpoint at another input than 0 can never be settled | the users' check names input 0 (§4.1); such a genesis collects nothing |
| The sponsor's change scriptPubKey was unbounded: a re-sponsored settlement could add hundreds of kWU to the next two | change scriptPubKey ≤ 34 B (§4.6 step 6) |
| A deposit spent by its own `refund` leaf inside a settlement skipped the R check | the settle leaves check `MIN_DEP` and R for every deposit input; `collect` no longer does (§4.4) |
| `R_FLOOR` was 3 blocks for every `T_op` | `R ≥ 2·T_op` with the instance's `T_op` (§4.4) |
| The instance bounds were a Python `assert` (gone under `python -O`) | `covenants.Instance` raises `ValueError` |
| THREAT_MODEL L6 still claimed an operator window | L6 corrected |

Review 4 (2026-12-09; the D-39 fixes, one independent reviewer running its attacks through gsr's vector runner; no
theft or lock path found):

| Finding | Change |
|---|---|
| The first settlement carries genesis twice, which halved the largest genesis it relays with under gsr-net's 400 kWU limit | the bound is part of the users' genesis check (§4.1) |
| `use_side_system` guarded the request length with a Python `assert`: under `python -O` a record shorter than 64 B gave the request `refund` leaf a truncated key, which any 64-byte item satisfies | raises `ValueError` |
| THREAT_MODEL G1 placed the deposit checks in the deposit leaf; §2 said no deposit or request can be a sponsor | G1 and §2 corrected |

Review 5 (2026-12-13; the state node of D-41, one independent reviewer running its attacks through gsr's vector
runner; no theft path, and no lock path for an instance built by `covenants.Instance`):

| Finding | Change |
|---|---|
| The settle leaves checked only the Merkle root: a genesis head with the right tree under the creator's key passed the first settlement and failed at the second | the settle leaves compare their own scriptPubKey with the head form (§4.6 step 1) |
| No leaf checks the top bit of `HEAD_ROOT`, `DEP_ROOT` or `REQ_ROOT`: an instance built otherwise can settle into a head, or take a deposit, that nothing can spend | at first stated as a property of the instance; since D-42 every settle leaf checks the three bits (§3) |
| `c2tree`'s assertion on the sorted order could not fail | it compares the node with the leaves' root |
| The nonce was appended after the verifier's main, against INTERFACE.md's "ends with `main`" | pushed and dropped at the start of the leaf (§3) |
| D-41's figures: leaf sizes cited from the wrong file, `settle_any` 2 WU heavier than stated, the batch percentage, the caboose's cost in the next two settlements | D-41 corrected |
| §4.4 and §4.5 listed the `collect` and `with_head` witnesses in the wrong order (also on main) | corrected |

Review 6 (2026-12-13; D-42 and D-43, one independent reviewer running its attacks through gsr's vector runner):

| Finding | Change |
|---|---|
| **High.** The `refund` leaves of D-43 asked only that the output at their own index pay the refund script. As the sponsor of a settlement, a deposit or bond past its delay counted a payout to that script at the sponsor's index, which the head funds, and its value left as change: anyone could take it, from this bridge or another instance. gsr-rollup's withdrawals could be placed there | a `refund` is input 0 and pays output 0 (§4.4); three offline cases, and one for two refunds that share an output |
| Since D-43 anyone can end a request that is `2K` blocks old, where only its requester could. An operator that delays an exit has to win the settlement races of blocks `K` to `2K` of each request, no longer of every block after `K` | stated in §4.5, D-43 and THREAT_MODEL L2, L10; a settler policy for requests (§4.5) |
| The head tree's case for D-42 built its settlement only when the next head's node happened to sort below the low root | the test's instance is chosen so that it does; without the check all three cases pass |
| The case for a deposit with BIP 68's disable flag in `R` failed in its refund leaf as well | it collects the deposit through `collect`, so only the settle leaf's check on `R` rejects it |
| `bridge/README.md` gave the example's old `REQ_LEN`; D-20 named `refund_pk` | corrected |

The change of review 6 was reviewed once more (2026-12-14, an independent reviewer with the vector runner): no path
found in which a refunded coin misses its refund script, is counted twice, or shares a transaction with another
bridge input. Its finding: the settler policy for requests covered forced settlements only (§4.5, THREAT_MODEL L8
and G2 now cover all three leaves).
