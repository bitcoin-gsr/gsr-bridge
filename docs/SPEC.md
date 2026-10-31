# SPEC: GSR trustless bridge v1 ("gsr-bridge/v1")

Status: final, after three adversarial reviews
(`docs/reviews/round1/REVIEW_ROUND1.md`, `docs/reviews/round2/REVIEW_ROUND2.md`, `docs/reviews/round2/REVIEW_ROUND2B.md`; changes listed in §11). Byte-exact for everything the prototype implements
(`bridge/covenants.py` and `bridge/accounts.py` are the reference; where this text and the code differ, the
code is authoritative and the difference is a bug in this file). Attack IDs
(T*, L*, D*, M*, G*) refer to `THREAT_MODEL.md`; decisions (D-n) to `DECISIONS.md`.

Node: gsr-net (Bitcoin Core 32.99, gsr 2154bf5514 consensus). Opcodes used:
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
 head_n ──► freeze_timeout / freeze_request ──► F (frozen pool) ──► exit / split …
```

- **head**: one UTXO holding all bridged BTC; internal key carries the state.
- **S**: settlement transaction: head + deposits + requests + fee sponsor → new
  head + one output per withdrawal + change. Its settle leaf runs the STARK
  verifier on the proof of the transition (§5), so S weighs 310,066 WU for an empty batch
  (measured; 309,820 on `main`) plus 48–1,049 WU per item (D-3).
- **F**: frozen pool after a freeze; users leave by Script-only Merkle exits.

## 2. Conventions

- `H(x)` = SHA-256. `H256d(x)` = double SHA-256 (txid). `‖` = concatenation.
- `u32`/`u64` = little-endian fixed width. Script numbers are BIP 441 minimal
  little-endian unsigned; conversions use `<x> <0^8> CAT 8 LEFT` (to `u64`) and
  arithmetic opcodes (from fixed width; trailing zeros are accepted as input).
- `DATATWEAK(N, d) = N + H(N ‖ d)·G` (x-only), `TAPTWEAK(P, r)` per BIP 341
  with tagged hash; both computed in Script with OP_TWEAKADD
  (`gsr-projects/extended-primitives/common.py:43-44`).
- `form(N, d, ROOT) = 0x5120 ‖ TAPTWEAK(DATATWEAK(N, d), ROOT)`: a P2TR
  scriptPubKey whose internal key carries the 32-byte data `d` under base key `N`.
- Base keys: `N_X = DATATWEAK(NUMS, "gsr-bridge/v1/" ‖ X)` for
  X ∈ {head, frozen, deposit, request}; NUMS is BIP 341's
  `H` point. Nobody knows their discrete logs (but see R-PQ).
- **Sponsor pattern**: every covenant spend that needs a fee takes exactly one
  fee input at the *last* index and returns change at the *last* output. Its
  value never enters the covenant accounting. Deposits and requests refuse to be
  the last input, so neither can be used as a sponsor (T4).
- **Canonical numbers**: every numeric witness item read by a leaf (`wd_total`,
  `bal`, `nonce`, `idx`, `sL`, `sR`) must be minimally encoded and at most 8 (or 4)
  bytes (`x == x 0 ADD`), so third parties cannot pad witnesses (review L-1).
  `idx` must have no bits above the subtree depth (review 2b I-3), and unused
  lineage items must be empty (§4.3, review 2b L-1).
- **Dust floor**: the side-system program keeps every balance at 0 or ≥ 330 sat
  (`DUST`) after every batch, and users check it at genesis: a withdrawal or request debit that would leave 0 < rest < 330 pays out the whole balance instead (to the signed destination),
  and a transfer or new account that would create such a balance makes the batch invalid. So every non-empty
  subtree sums to ≥ 330 and no exit or split can create a dust output (review 2b M-1).

## 3. Constants per code version (embedded in leaves)

`HEAD_ROOT`, `F_ROOT`, `N_*`, `P2A = 0x51024e73`; in the settle leaves, the image ID and RISC Zero's
control constants (§5). `DEP_ROOT` and `REQ_ROOT` embed `HEAD_ROOT`, so the head reads them from its
**config** instead of embedding them (breaks the cycle; D-4).

## 4. Head

### 4.1 Config and identity

```
config (177 B) = genesis_txid(32) ‖ genesis_vout u32 ‖ operator_pk(32)
               ‖ T_op u32 ‖ T_freeze u32 ‖ K u32 ‖ D u8
               ‖ DEP_ROOT(32) ‖ REQ_ROOT(32) ‖ CERT_ROOT(32)
bridge_id = H(config)
```

`genesis_txid:genesis_vout` is the outpoint the genesis transaction spends; only
one transaction can spend it, so `bridge_id` is unique (T2, T8). `T_op`, `T_freeze`
and `2K` are CSV operands: block-based, `0 < T_op < T_freeze < 2^16`, `2K < 2^16`.

**Genesis.** Output 0 is the head with `seq = 0`; output 1 is an OP_RETURN with
the initial account leaves in the §8 format (every leaf new, against an empty
tree), so DA replay starts from chain data. Users verify the genesis
transaction once: out0 is the head form for `H(config)`, the OP_RETURN leaves
hash to `root`, and their sum equals the head value.

### 4.2 State and scriptPubKey

```
state (68 B) = bridge_id(32) ‖ root(32) ‖ seq u32
head spk     = form(N_head, H(state), HEAD_ROOT)
value        = UTXO amount = Σ balances in root (program invariant, checked in T)
```

`root` is the root of the account tree (§7.1). `seq` counts settlements. There
is no time field: all head timers are relative (CSV on the head input). The head
is spent only by settlements and freezes, so the head UTXO's age is exactly the
time since the last settlement (review H-2: an absolute height taken from
nLockTime was attacker-chosen, because nLockTime is not enforced when every
input is final and the operator's signature did not cover it).

### 4.3 Lineage (T2, L9)

Every head leaf that produces a head-form output or consumes a foreign input
(settlement, `freeze_request`) authenticates the spent head back to genesis:

1. Witness gives `P` = non-witness serialization of the transaction that created
   the spent head. Check `H256d(P)` = current input's prevout txid
   (`OP_TX` selector `00 00 00 10 01 00`) and prevout index = 0.
2. Read `P.in[0].prevout = P[5:41]` (requires `P[4] < 0xfd`).
3. **Base case**: `P.in[0].prevout = genesis_txid ‖ genesis_vout` → the six
   grandparent items (`g_head, g_ins, g_nout, g_out0, g_rest, gstate`) must be
   empty, then done (review 2b L-1: otherwise anyone could pad them and change the wtxid).
4. Otherwise the prevout index must be 0 and the witness gives the grandparent
   `G` in pieces `G = g_head(5) ‖ g_ins ‖ g_nout(1) ‖ g_out0(43) ‖ g_rest`:
   - `H256d(G) = P.in[0].prevout.txid`;
   - `n_in = g_head[4] < 0xfd`, `|g_ins| = 41·n_in`, and `g_ins AND M = g_ins`
     where `M` repeats `ff×36 ‖ 00 ‖ ff×4`: every input has an empty scriptSig,
     so each is exactly 41 bytes and the parse is unambiguous;
   - `g_nout < 0xfd`; `g_out0 = amount(8) ‖ 22 5120 ‖ Q`;
   - `Q = TAPTWEAK(DATATWEAK(N_head, H(gstate)), HEAD_ROOT)` with `gstate`
     from the witness and `gstate[0:32] = bridge_id`.

Induction: a head-form output with root `HEAD_ROOT` can only be spent through
HEAD_ROOT leaves (the internal key has no known discrete log). The leaves compare
`gstate`'s output against `CURRENT_TAPTREE_ROOT`, not a constant (a leaf cannot
embed its own root), so the induction covers outputs of the *current* root; an
attacker's output with a different root proves nothing about HEAD_ROOT. This is
sufficient because every consumer of foreign value — deposit `collect` and request
`with_head` — pins input 0 to the constant `HEAD_ROOT` form (review I-3). Leaves whose output 0 is head-form run
this check; freezes output F-form. So a head-form `out0` of a valid transaction
whose input 0 is a head-form output of the same `bridge_id` descends from the
genesis outpoint. A copy (any head-form output created another way) fails step 3
and 4 at its first spend. All head transactions have only segwit inputs with
empty scriptSigs (the sponsor too), as step 4 requires.

### 4.4 Deposits (B4, T8, T9, L8, G1)

```
dep (100 B) = bridge_id(32) ‖ recipient_pk(32) ‖ refund_pk(32) ‖ R u32
deposit spk = form(N_deposit, H(dep), DEP_ROOT)
leaves:
  collect: [dep, head_state] -> own internal key = DATATWEAK(N_deposit, H(dep));
           input 0 prevout spk = form(N_head, H(head_state), HEAD_ROOT);
           head_state[0:32] = dep[0:32]; 1 ≤ my index ≤ n_in − 2; amount ≥ MIN_DEP;
           R_FLOOR ≤ R ≤ 0xffff (block-based, no CSV flag bits; review M-4)
  refund:  [sig, dep] -> key check; <R> CSV; refund_pk CHECKSIG
```

Deposits commit to the bridge identity, not to a head outpoint, so they survive
head changes. They are credited when a settlement spends them; the proof binds
the record `outpoint ‖ amount u64 ‖ dep`. A malformed deposit (wrong id, wrong
encoding, below MIN_DEP, R outside [R_FLOOR, 0xffff]) can never be collected and
is refunded after `R`.

**Settler policy** (off-chain, protects the settler's fee, not user funds): include a
deposit only if it has at least `margin` blocks of its refund delay left, so the
depositor cannot refund it while the settlement is in flight (L8).

### 4.5 Forced requests (B1, L2, L4)

```
req (179 B) = bridge_id(32) ‖ pk(32) ‖ amount u64 ‖ nonce u32 ‖ dest_len u8
            ‖ dest_spk(34, zero-padded) ‖ l2sig(64) ‖ idx u32
request spk = form(N_request, H(req), REQ_ROOT)
leaf with_head: [req, head_state] -> key check; input 0 head-form for req's bridge_id;
                1 ≤ my index ≤ n_in − 2
leaf refund:    [sig, config, req] -> key check; H(config) = req[0:32]; <2·K> CSV;
                CHECKSIG(sig, req.pk)      (review M-1)
```

`l2sig` is the account key's BIP 340 signature over
`H("gsr-bridge/v1/request" ‖ req[0:111])`, checked by the program, not by Script. `idx` is the account the request
debits. It follows the signature: the request UTXO commits to it, and the program honours the request only if
leaf `idx` holds `pk`. The program sees only the leaves a batch touches (Q12), so the index makes every rejection
provable from that one leaf; without it, the program could not show that `pk` has no account.
The UTXO value is the request bond, credited to the settlement's beneficiary.
Only a request whose bond is at least `REQ_MIN` can force a freeze (review M-2);
smaller ones can still be settled. After `2K` blocks the requester can take the
bond back with the account key (`refund`). A request consumed by `freeze_request`
has its whole UTXO paid back to the request's own `dest_spk` in the same transaction (§4.7),
so no bond is locked or captured by a freeze.
The program rejects (deterministically) a request whose `dest_len > 34`, whose
destination is not P2WPKH/P2WSH/P2TR, or whose amount is below 330 sat; the same
rule makes a settlement with such a withdrawal invalid (review M-3), so every
payout output of S is standard. A settlement that spends a request must process it (the record is in
T): honour it if the signature, nonce and balance are valid, otherwise reject it
deterministically. If the remainder would be in (0, 330) the whole balance is paid
out (dust floor, §2). It is not rejected: anyone can credit the requester a few
sats, and that must not turn a forced full-balance request into a rejection. If the request is still unspent `K` blocks after it confirms,
`freeze_request` (§4.7) may spend it. The head checks the age from the request
input's nSequence (BIP 68): transaction version ≥ 2 (BIP 68 is not enforced for
version 1; review H-1), bit 31 and bit 22 clear and `nSequence & 0xffff ≥ K`.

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
settle_any: input 0 nSequence = T_op (CSV), version 2
```

Leaf `settle_op` (operator) and `settle_any` (anyone, after `T_op`):

1. State: `DATATWEAK(N_head, H(state)) = CURRENT_INTERNAL_KEY`; config from
   witness with `H(config) = state[0:32]`.
2. Lineage (§4.3).
3. Authorisation: `settle_op`: CSFS(op_sig, pi, operator_pk).
   `settle_any`: `<T_op> CHECKSEQUENCEVERIFY` on the head input (T_op blocks
   since the last settlement).
4. Deposits and requests: each input's prevout spk equals the form of the given
   preimage; amounts read with OP_TX; records hashed into `dep_hash`/`req_hash`.
   `n_in = 2 + d + r`, `d ≤ DMAX = 256`, `r ≤ RMAX = 256`. One loop iteration is
   a macro, called by an outer macro 32 times, which the leaf calls 8 times; an outer call is skipped once
   all records are read. Macros are unrolled before execution and charged by their unrolled size, so every
   slot costs ≈ 37k varops (3.7 WU of budget) whether used or not; 256 keeps the smallest settlement within
   its budget (Q9).
5. Values: `in0 = old_value`; `out0 = new_value = old_value + Σ dep + Σ req − wd_total`.
6. Outputs: `out0.spk = form(N_head, H(bridge_id ‖ new_root ‖ seq+1), HEAD_ROOT)`
   (`|new_root| = 32`);
   if `wd_total > 0`: `H(OP_TX(outputs 1 .. n_out − 2, COLLATE, amount+spk)) = wd_hash` and
   `OUT_TOTAL − out0 − amount(out n_out − 1) = wd_total` (defence in depth, as round-2 I-1);
   else `n_out = 2` and `wd_hash = 0^32` (OP_TX refuses an empty range).
7. DA: `da_hash = H(da_blob)` where `da_blob` is one witness item.
8. `pi` recomputed from all of the above.
9. `STARK_VERIFY`: the proof's journal is `pi` (§5).

The proof binds no outpoint of the head, so a settlement can be
rebuilt on top of any head with the same `old_root` and `seq` (reorgs, M2)
without re-proving; conflicting batches from the same state cannot both land
because `seq` and `old_root` change (L6).

### 4.7 Freezes (L1, L2, L5)

- `freeze_timeout`: `[state, config]`; `<T_freeze> CSV` on the head input;
  inputs `[head, sponsor]`; outputs `[F(bridge_id, root, D), change]`;
  `F.amount = head.amount`. No lineage needed: a copy only freezes its own value,
  and no deposit or request can be its second input (they refuse the last index).
- `freeze_request`: `[state, config, req, lineage]`; inputs `[head, request, sponsor]`;
  request form for this `bridge_id`, request amount ≥ `REQ_MIN`, tx version ≥ 2,
  age ≥ `K` via nSequence, `dest_len ≤ 34`; outputs `[F(bridge_id, root, D), (request amount,
  req.dest_spk), change]`. Anyone may freeze, but the bond can only return to
  the request's destination (round-2 review H-1: with two outputs the bond fell into the
  freezer's change). Lineage is required, otherwise a copy could consume
  (destroy) the request.

Freeze bound: with an honest-majority of miners willing to mine standard
transactions, a live bridge freezes at most `max(T_freeze, K + δ)` blocks after
the operator stops, where δ is the inclusion delay of the freezing transaction.

## 5. Verifier in the settlement

`STARK_VERIFY` is RISC Zero's v3.0.6 succinct-receipt verifier in gsr-net Script (Ekrem's generator,
gsr-stark-verifier `risc0-succinct/tools`, with the padded-SHA hash suite), compressed with `gsr anchor` and
`gsr compress`. Both settle leaves end with it:

```
settle leaf = macro declarations (verifier, then settlement) ‖ settlement checks (§4.6 steps 1–8)
            ‖ jd = H(pi) ‖ verifier main
witness     = proof items (762 items, 227,724 B) ‖ [op_sig] ‖ settlement items   (bottom to top)
```

The settlement checks consume their own items and leave `jd` alone above the proof items, which the verifier
reads from the bottom of the stack; the verifier ends with `01`. The guest commits journal = `pi`, so `jd` is
the journal digest in RISC Zero's ReceiptClaim. The verifier derives the claim from `jd` and the side-system
program's image ID, so a receipt verifies only for that program and this transition. The inner control root
is RISC Zero's stock `a54dc85a…1f56` (`bridge/zkproof/`, REPORT §1). The image ID is a constant of the code
version (§3): a new program means new head leaves.

Stand-in (offline suite and the gsr-net run): `CSFS(osig, pi, ORACLE_PK)`, with `osig` as the bottom witness
item instead of the proof.

### 5.1 Shared verifier transaction V (Q13, optional)

A settlement may instead spend a certificate from a verifier transaction V that one aggregation proof pays for,
on behalf of up to 32 settlements of any bridges and modules. Every head also has the leaves `settle_op_shared`
and `settle_any_shared`, so a bridge can use either path at each settlement and falls back to its own verifier
when no V includes it. The prover can only leave a settlement out; it cannot forge one.

```
claim       h   = H(image_id ‖ pi)                      (image_id: the module's guest)
G_v out0        = VSPK = form(N_verifier, prover_pk, VERIFY_ROOT)
V               : in  = G_v:0 (leaf verify_m, m ∈ {1, 2, 4, 8, 16, 32})
                  out = cert_1 … cert_m, change;  cert_j = form(N_cert, h_j, cert_root_j), 330 sat
V's witness     = proof items ‖ prover_sig ‖ (h_j ‖ cert_root_j)_{j ≤ m} ‖ prover_pk
journal         = h_1 ‖ … ‖ h_m          (the verifier runs on its digest)
```

- **V's leaf** checks the prover's key (internal key `DATATWEAK(N_verifier, prover_pk)`) and signature (a copied
  proof cannot redirect the change), one input, m + 1 outputs, and each certificate's scriptPubKey and value.
  `cert_root_j` comes from the witness, so `VERIFY_ROOT` is the same for every module and code version; a
  wrong root only makes that certificate useless.
- **The certificate's leaves** (`CERT_ROOT`, in the config: they embed `HEAD_ROOT` and `F_ROOT`):
  - `with_head` takes `hstate ‖ bid ‖ th` and checks `h = H(IMAGE_ID ‖ H(bid ‖ th))` against its own key, that
    input 0 spends that bridge's head (`form(N_head, H(hstate), HEAD_ROOT)`, `hstate[0:32] = bid`), and that it is
    not the last input (review H-3: a fake head's two-input `freeze_timeout` cannot take it).
  - `with_frozen` (for `rescue_shared`, §7.4) takes `fstate ‖ th`, checks `h = H(IMAGE_ID ‖ H(fstate[0:32] ‖ th))`,
    that input 0 is `form(N_frozen, H(fstate), F_ROOT)` and that it is not the last input. F's other leaves take
    one or two inputs, so a fake F (same bid, any node) can only spend it through `rescue_shared`, whose T_rest
    would then name the fake root and need another certificate.
- **The shared settle leaves** run §4.6 steps 1–8 with the certificate at input `nd + nr + 1`, just before the
  sponsor (`n_in = nd + nr + 3`). Instead of the verifier they check that the certificate's scriptPubKey is
  `form(N_cert, H(IMAGE_ID ‖ pi), config.CERT_ROOT)` and authenticate it: the witness carries V's non-witness
  serialization, G_v's pieces (as in §4.3) and `prover_pk`; S checks `HASH256(V)` against the certificate's
  prevout txid, that V has one input, spending `G_v:0` with an empty scriptSig, that the certificate is not
  V's last output, and that `G_v`'s output 0 is `VSPK(prover_pk)`. Without this anyone could pay to the
  certificate form (T3).

Costs (measured with the stand-in, `measurements/shared_verifier.json`): V adds ≈ 320 WU per claim; a shared
settlement is 4,686 WU for m = 1 plus 43 WU per further output of V (the reflection). With the real verifier the
fixed cost per settlement falls from 310,067 WU to 15,971 WU at m = 32 (derived), and 250 bridges instead of 12
can settle in one block. V and the settlements may share a block.

**Aggregation guest** (`bridge/zkproof/methods/guest/src/bin/aggregate.rs`). Input: m records `image_id ‖ pi`.
For each it calls `env::verify(image_id, pi)`, an assumption that the prover resolves with that settlement's
succinct receipt (RISC Zero composition), and commits `H(image_id ‖ pi)`. The resolved receipt has no assumptions
left, so V's verifier (built for the aggregation image) accepts it only if every settlement receipt existed.
Measured with real proofs (`measurements/zkproof_shared_v.json`): two settlements and their aggregation proven
on CPU, V through the real `verify2` leaf is 307,896 WU and passes the gsr-net consensus code (1.85G of a 3.08G
varops budget); V with one claim altered or two swapped fails.

## 6. Withdrawal payouts (B5, T5)

S pays every withdrawal and honoured request directly: outputs 1 .. k, in the program's order (withdrawals in
batch order, then honoured requests), pinned by `wd_hash` (§4.6). A payout is final, and in the user's wallet, when S
confirms. Each costs 172 WU in S (P2TR; 124 WU for P2WPKH); the batcher keeps S under the 400,000 WU standardness
limit (about 1,800 payouts if each comes from a different account; D-33).

## 7. Frozen pool and Script-only exits (B5, T6, T7, G2, G3, G5)

### 7.1 Account tree (shared with the side system)

```
leaf(pk, bal, nonce) = H(00 ‖ pk(32) ‖ bal u64 ‖ nonce u32)   EMPTY = leaf(0^32, 0, 0)
node(L, R, sL, sR)   = H(01 ‖ L ‖ R ‖ sL u64 ‖ sR u64)       sum(node) = sL + sR
```

Depth `D` (config); account index = path bits, LSB = level 0.

### 7.2 Frozen output

```
fstate (65 B) = bridge_id(32) ‖ node(32) ‖ depth u8
F spk = form(N_frozen, H(fstate), F_ROOT),  value = sum(node)
```

### 7.3 Leaves

- `exit` (the owner chooses destination and fee):
  `[sig, dest_spk, fee, sib_0, ssum_0, …, sib_{d−1}, ssum_{d−1}, pk, bal, nonce, idx, fstate]`.
  `CSFS(sig, H("gsr-bridge/v1/exit" ‖ bridge_id ‖ fee u64 ‖ bal u64 ‖ nonce u32 ‖ dest_spk), pk)`,
  `|dest_spk| ≤ 42`, `bal > 0` (review L-3: no churn of the frozen outpoint).
  Recomputes the path from `leaf(pk, bal, nonce)` and from `EMPTY`; the old root must equal
  `fstate.node`. `n_in = 1`, `version = 2`; outputs `[F(bridge_id, new_root, depth) with value − bal]`
  (if any) then `(bal − fee, dest_spk)`; nothing else, so exactly `fee` is the transaction fee.
  No sponsor and no L1 coin are needed (round-2 review L-1). The signature binds the leaf's
  `bal ‖ nonce` (so one signature cannot exit two leaves of the same pk, review 2b I-1) but not
  the frozen outpoint, so anyone can rebuild it against the latest frozen output (G2).
  The version is pinned so nobody can re-wrap it as a v3 (TRUC) transaction (2b I-2).
- `split` (anyone): `[L, R, sL, sR, fstate]`, `depth ≥ 1`,
  `node = node(L, R, sL, sR)`, `value = sL + sR`; outputs the non-empty children
  `F(bridge_id, L, depth−1)` and `F(bridge_id, R, depth−1)` with their sums, then change.

Exits and splits never need the operator, a prover, or another user. Only the owner can
exit a leaf; a wallet can hand a pre-signed exit to a watcher, who can rebuild it against
the latest frozen output (G2). Until 2026-10-30 a second, signature-free `exit` paid `bal` to
`5120 ‖ pk` from a sponsor's fee; it was removed (D-32).

### 7.4 Rescue (Q11)

- `rescue` (anyone, with a proof): `[proof items, da, benef, wd_total, wd_hash, new_root, fstate]`. It settles a
  batch on F as `settle_any` does on a head (§4.6), without deposits and requests: T_rest with
  `old_root = fstate.node`, `old_value` = F's amount, `new_value = old_value − wd_total`, `seq = ffffffff`,
  `dep_hash = req_hash = H("")`. Inputs `[F, sponsor]`; outputs `[F(bridge_id, new_root, depth)` with
  `new_value` if it is not 0`]`, the payouts (pinned by `wd_hash`, as §4.6 step 6), the change.
- Users leave with withdrawals they sign for the program (`withdraw_msg`); transfers are allowed too, e.g. a tip
  to whoever proves. The program is the settlements' image; `seq = ffffffff` keeps a rescue proof from matching
  any head, and a settlement proof from matching a rescue.
- `rescue_shared` (anyone, with a certificate of V, §5.1): `[da, benef, wd_total, wd_hash, new_root, V items, config,
  fstate]`, inputs `[F, certificate, sponsor]`. The same checks and T_rest as `rescue`. Instead of the verifier, it
  checks `H(config) = fstate[0:32]` and the certificate at input 1: `form(N_cert, H(IMAGE_ID ‖ pi),
  config.CERT_ROOT)`, authenticated as in §5.1. The config is a witness item because `CERT_ROOT` embeds `F_ROOT`.
  One V may certify successive rescues of one pool; they then land in the same block, each spending the last F'.
- F's leaves are `[exit, [split, [rescue, rescue_shared]]]`; `F_ROOT` embeds the verifier, as `HEAD_ROOT` does.
- A Script exit or split that lands first changes F, so a pending rescue must be proven again: anyone with a
  leaf can delay a rescue by one block per exit they pay for. On a subtree after a split the program's indices
  are local, so only withdrawals signed for those indices match: rescue the whole-tree F. A fake F only pays
  out of its own value. The depth is not in T_rest; a proof for another depth would need a leaf hash equal to
  an internal node's hash, and the two are domain separated.
- Cost (`measurements/rescue.json`): the verifier once, then one payout output and a DA record per exit, against
  a Merkle path and a signature per Script exit.
  - A lone leaver pays 308,492 WU with `rescue` and the real verifier.
  - With `rescue_shared` and a V of 32 claims, the same exit is 3,290 WU plus 1/32 of V: 13,220 WU (*derived*).
- Regtest (`live_runs.py regtest`, Bridge A, stand-in proofs): a `rescue`, then V and two `rescue_shared` in one
  block, then a rescue made stale by a Script exit (rejected) and re-proven (mined).

## 8. Data availability (B6, D1–D3)

`da_blob` (in the settlement witness, hashed into T) lists every changed account
leaf, ascending by index, as a change against its value before the batch (Q5):

```
da_blob = varint(count) ‖ record*
record  = varint(index − previous index) ‖ varint(nonce delta << 1 | new) ‖ pk(32) if new ‖ varint(bal)
```

`varint` is unsigned LEB128; the first record's previous index is 0. `new` is set
when the slot was empty before the batch; the nonce delta of a new leaf counts
from 0. A leaf that is not new keeps its key: a credit to a taken slot must name
the same key, and a leaf never becomes empty again. With balances of 10^4–10^8 sat
a changed existing account takes about 5.4 B and a new one about 37 B, against
48 B for either before (measured, `measurements/compact_rollup.json`). Decoding
needs the leaves as they were, so replay runs in order from genesis. The payouts
need no DA: they are S's outputs. Replaying genesis, every settlement's `da_blob`, deposit and
request records (in S's witness) and every exit/split witness reconstructs the
full tree at any height. Requirement: an archival node that serves witness data.

## 9. Blast-radius controls (B7) — optional parameters

- `MAX_WD` per settlement (Script check `wd_total ≤ MAX_WD`) bounds loss per
  settlement under a verifier bug (T19); one settlement per block at most.
- Two proof systems: a second verifier for the same `pi` needs two independent
  bugs (T19, T20), but two RISC Zero-size verifiers exceed the 400 kWU standard
  limit in one settlement; it needs a much smaller second verifier or the
  two-transaction design (`docs/notes/two-transaction-settlement.md`).
- Sharding: several bridges with distinct `bridge_id` and TVL caps, each settling
  with its own proof.

## 10. Parameters (defaults; prototype values in parentheses)

| Name | Meaning | Default | Prototype |
|---|---|---|---|
| T_op | blocks without settlement before `settle_any` | 144 | 3 |
| T_freeze | blocks without settlement before `freeze_timeout` | 1,008 | 6 |
| K | request deadline | 144 | 4 |
| R | deposit refund delay (depositor's choice) | 288 | 5 |
| R_FLOOR | minimum R accepted by `collect` | 2·T_op | 3 |
| D | account tree depth | 24 | 8 |
| MIN_DEP | minimum deposit | 10,000 sat | 10,000 sat |
| REQ_MIN | minimum bond of a request that can force a freeze; must be ≥ 330 (asserted) | see REPORT §7 (request economics) | 5,000 sat |
| DUST | balance floor in the program: every balance is 0 or ≥ DUST | 330 sat | 330 sat |
| DMAX, RMAX | deposits / requests per settlement | 256 / 256 | 256 / 256 |

## 11. Changes after the reviews

| Finding | Change |
|---|---|
| H-1 version-1 `freeze_request` | tx version ≥ 2 required (§4.5) |
| H-2 attacker-chosen `last_settle_height` | state has no time field; `settle_any` and `freeze_timeout` use CSV on the head input (§4.2, §4.6, §4.7) |
| H-3 cert destroyed via fake head | cert refused the last input index; moot since the certificate was removed (D-3) |
| M-1 bonds locked after a freeze | request `refund` leaf after 2K (§4.5) |
| M-2 cheap forced freeze | `REQ_MIN` on the freezing request; RMAX 8 → 32 (and `verify4`, removed with V by D-3) |
| M-3 non-standard payouts | program rejects them (§4.5) |
| M-4 depositor-chosen R | `R_FLOOR ≤ R ≤ 0xffff` in `collect`; settler policy (§4.4) |
| L-1 witness padding | canonical numbers (§2) |
| L-2 `new_root` size | size check (§4.6) |
| L-3 empty-leaf exit | `bal > 0` (§7.3) |
| L-4 genesis DA | genesis OP_RETURN with the initial leaves (§4.1) |
| I-1 public stand-in keys | stated in REPORT; the stand-in is trusted by definition |
| I-2 SPEC/code mismatches | fixed in this file |
| I-3 lineage against the current root | argument stated (§4.3) |

Round 2 (`docs/reviews/round2/REVIEW_ROUND2.md`):

| Finding | Change |
|---|---|
| H-1 third-party `freeze_request` captured the request bond (demonstrated) | output 1 returns the request UTXO to the requester (since 2026-10-30 to `req.dest_spk`); `n_out = 3` (§4.7) |
| L-1 every exit needed an L1 sponsor | owner-signed exit (`exit_owner`; the only `exit` since 2026-10-30): fee from `bal`, single input (§7.3) |
| L-2 `REQ_MIN` is recoverable by a spam attacker | economics restated (REPORT §7, THREAT_MODEL L4) |
| I-1 no on-chain sum check on the withdrawal payouts | `OUT_TOTAL − out0 − change = wd_total` (§4.6, D-26) |
| I-2 genesis OP_RETURN size / not script-enforced | one-time user verification stated (§4.1); gsr-net policy relays OP_RETURN up to 100 kB (the 64-account genesis, 3.1 kB of leaves, was accepted under standard policy) |
| I-3 grandparent parse limited to 128 inputs | legitimate head transactions have ≤ 67 inputs; a larger grandparent cannot reach the base case |
| I-4 transfers can create sub-dust balances | accepted at the time; **wrong**, see round 2b M-1 below |

Round 2b (`docs/reviews/round2/REVIEW_ROUND2B.md`, a review of the round-2 fixes):

| Finding | Change |
|---|---|
| M-1 a sub-330-sat leaf traps the last co-tenant of a frozen output; permissionless splits let an attacker pick the victim (demonstrated under standard policy) | program dust floor: every balance 0 or ≥ 330 after every batch; a withdrawal or request that would leave dust pays out the whole balance; genesis checked (§2). Script-side burning of a sub-dust remainder was not added: with the floor no such remainder can exist |
| L-1 lineage items unchecked in the genesis base case (wtxid malleation, pinning of S1 / genesis-head `freeze_request`) | base case requires the six items to be empty (§4.3) |
| I-1 the exit signature binds `pk`, not the leaf | message adds `bal u64 ‖ nonce u32` (§7.3) |
| I-2 exit version/locktime/nSequence unsigned (v3 re-wrap) | `version = 2` (§7.3); locktime and nSequence variants are identical in effect |
| I-3 `idx` bits above depth ignored | `idx = 0` after the path loop (§2) |
| I-4 a sum check could lock under-funded payouts | not applicable: S pins and sums its payouts in the transaction that pays them (D-30) |
| I-5 raw-key payouts need untweaked signing | moot since 2026-10-30: no output pays a raw key (D-32) |
| I-6 `REQ_MIN` ≥ 330 | asserted (§10) |

Fix verification (`docs/reviews/round2/REVIEW_ROUND2C.md`): items L-1 and I-1 to I-6 sound. The first M-1 fix
rejected a request whose remainder would be dust; a 1-sat credit from anyone then turned a forced
full-balance request into "rejected" (demonstrated). Changed to the sweep rule above; tested.
