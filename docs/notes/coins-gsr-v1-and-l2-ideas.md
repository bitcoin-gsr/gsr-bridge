# Notes: coins-gsr-v1 and L2_IDEAS (bridge-relevant items)

Read on 2026-10-12. Read-only pass; nothing was built or run except a stdlib
parser over `results/v1.json` (scratchpad) to get exact witness-item sizes.
Paths are relative to `/Users/julian/Code/bitcoin`. `zk/coins-gsr-v1` is
abbreviated `V1/` below where it saves space; all `V1/...` paths mean
`zk/coins-gsr-v1/...`.

---

## 0. One-paragraph summary

coins-gsr-v1 is a working, mined (GSR regtest, 2026-09-10) proof-authorized BTC
bridge for a *bounded* Coins state machine: 3 fixed accounts, collections of
exactly 2 deposits, settlements of exactly 1 transfer + 1 withdrawal. Custody is a
single linearized UTXO (fixed NUMS Taproot program P at output 0, state in a
trailing 330-sat P2WSH "caboose"), identity is the genesis txid, lineage is
proven by parent + grandparent reflection, and every state change is gated by an
SP1 → Groth16 proof verified in pure GSR Script (76,400-byte verifier, ~250 kB
hints, ~3.33–3.35B varops, ~337–343 kWU per transition). Safety (no key can take
funds) holds modulo Groth16 setup and experimental consensus; it has **no
unilateral exit for collected balances, no DA, no inclusion guarantee, a
trusted-setup proof system, fixed 10,000-sat miner fee, and a deployment-fixed
sponsor scriptPubKey**. It was built against `core/gsr/gsr-full@7debf4af` **plus
a consensus-changing runtime patch**, with OP_TX = 0xbd; it does **not** run on
gsr-net (OP_TX = 0xbf, different macro opcodes/semantics, different varops cost
model, 5,200-WU block policy) without porting and reproving.

---

## 1. coins-gsr-v1 protocol

### 1.1 Backends and deployment constants

- Bitcoin backend: pinned `gsr-full` Core rev `7debf4af` + `patches/gsr-core-runtime.patch`
  (zk/coins-gsr-v1/README.md:7-10; zk/coins-gsr-v1/sources.lock.json:63-72).
  Provides Tapscript v2 / BIP 440/441, OP_TX, macros.
- Proving: SP1 6.0.1 CPU prover + `patches/sp1-deferred-memory.patch`; guest
  execution proof wrapped to Groth16 (zk/coins-gsr-v1/README.md:11-12;
  zk/coins-gsr-v1/sources.lock.json:28-36).
- On-chain verifier: 76,400-byte "pure-GSR" Groth16 verifier using restored
  arithmetic + macros, no field/pairing opcodes (zk/coins-gsr-v1/README.md:13-15).
- Deployment fixes: Core/BIP revisions, complete NUMS Taproot program P, proof
  deployment identity, three ordered account public keys, caboose value c = 330
  sat, unissued reserve r = 1,000 sat (zk/coins-gsr-v1/docs/protocol.md:6-10).
  Retained values: guest ELF SHA256 `3b0a8a…`, SP1 program key `0000688c…`, SP1
  Groth16 VK hash `0e78f4…`, zero account root `1f18ff…`, P scriptPubKey
  `5120 05177fa3…` (zk/coins-gsr-v1/docs/protocol.md:12-20).
- **Undocumented deployment constants found in code** (not listed in
  protocol.md:8-10):
  - `sponsor_spk` (34 bytes) is compiled into both bridge leaves and the deposit
    collection check: input 3 (collection) / input 1 (settlement) must spend
    exactly this scriptPubKey, sponsor change must pay it, and the genesis
    funding ancestor's output 0 must be it
    (zk/coins-gsr-v1/script/deposit.py:122, zk/coins-gsr-v1/script/bridge.py:150,
    zk/coins-gsr-v1/script/bridge.py:362, zk/coins-gsr-v1/script/bridge.py:326).
    In the retained deployment it is `P2WSH(OP_1)`, i.e. anyone-can-spend
    (zk/coins-gsr-v1/tests/feature_bridge.py:47-48). So fee sponsorship is
    permissionless, but any pre-created sponsor UTXO can be swept by anyone, and
    a production key here would make one party the liveness gate.
  - `MINER_FEE = 10,000` sat is a Script constant: sponsor change must equal
    sponsor input − 10,000 − 330 exactly (zk/coins-gsr-v1/script/linearization.py:20,
    zk/coins-gsr-v1/script/bridge.py:320-323, zk/coins-gsr-v1/script/bridge.py:384-387).
    At ~85.6 kvB that is ~0.117 sat/vB; the fee cannot be raised by RBF (absolute
    fee is fixed), only by CPFP on the anyone-can-spend sponsor change.
- P = two 0xc2 leaves under a fixed NUMS internal key `50929b74…`: collection
  leaf 81,417 B, settlement leaf 78,505 B, both ending in the same 76,400-B
  verifier (zk/coins-gsr-v1/docs/protocol.md:22-24;
  zk/coins-gsr-v1/script/linearization.py:12-15;
  zk/coins-gsr-v1/script/bridge.py:453-460). Covenant prefix sizes are therefore
  5,017 B (collection) and 2,105 B (settlement) (derived: leaf − verifier).

### 1.2 Identity and state encoding

- Bridge identity = raw 32-byte txid of the genesis tx; stored in ACTIVE state
  and in proof statements, not in P (zk/coins-gsr-v1/docs/protocol.md:26-28).
- State envelopes (zk/coins-gsr-v1/docs/protocol.md:34-38;
  zk/coins-gsr-v1/script/linearization.py:61-70):
  - `StateGenesis = "UTXOLIN" || 0x01 || 0x00 || account_root` (41 B)
  - `StateActive  = "UTXOLIN" || 0x01 || 0x01 || genesis_txid || account_root` (73 B)
- `AccountRoot = SHA256("coins-gsr-v1/accounts\0" || for id in 0..2: u32_le(id) ||
  key(32 B compressed BN254 G1) || u64_le(balance) || u32_le(nonce))` — flat,
  no Merkle tree; independent of genesis txid to avoid self-reference
  (zk/coins-gsr-v1/docs/protocol.md:40-53; zk/coins-gsr-v1/script/bridge.py:56-70;
  zk/coins-gsr-v1/IMPLEMENTATION_PLAN.md:87-96).
- Caboose: `w = OP_RETURN PUSH36(SHA256(State) || 00000000)`, `caboose_spk =
  P2WSH(w)`, value c = 330, unique last output; old cabooses are never spent
  (zk/coins-gsr-v1/docs/protocol.md:55-64; zk/coins-gsr-v1/script/linearization.py:73-75,162-174).
  Randomizer fixed to zero because OP_TX needs no Schnorr grinding
  (zk/coins-gsr-v1/IMPLEMENTATION_PLAN.md:75-80). Cost: 330 sat burned + one
  permanent unprunable P2WSH UTXO per transition (zk/coins-gsr-v1/TODO.md:5).

### 1.3 Common transaction rules

- Version 2, locktime 0, native SegWit inputs, empty scriptSigs, sequence
  0xfffffffd; main input exactly input 0 spending vout 0; successor exactly
  output 0 with script P; every other index has an explicit role; extras fail
  (zk/coins-gsr-v1/docs/protocol.md:66-72).
- OP_TX selectors are constants in the leaves (never witness-supplied, because a
  reserved selector version could OP_SUCCESS) (zk/coins-gsr-v1/docs/protocol.md:74-76,214-216).
- Every transition authenticates: current fields via OP_TX; parent against input
  0 prevout txid; grandparent against parent's input-0 prevout txid; predecessor
  script (selects GENESIS vs ACTIVE); old state via parent's caboose; new state
  via current caboose (zk/coins-gsr-v1/docs/protocol.md:78-91).

### 1.4 Exact transaction templates (non-witness sizes are hard-coded in Script)

| Tx | Inputs | Outputs | Non-witness bytes |
|---|---|---|---|
| Funding / genesis | 1 (sponsor_spk funding) | P (r = 1,000) + caboose | 137 |
| Collection | bridge, deposit A, deposit B, sponsor | successor, sponsor change, caboose | 303 |
| Settlement | bridge, sponsor | successor, payout (P2TR), sponsor change, caboose | 264 |
| Refund | deposit (+ optional fee input) | owner-chosen | n/a |

Sources: zk/coins-gsr-v1/README.md:105-113; zk/coins-gsr-v1/docs/protocol.md:108-128;
zk/coins-gsr-v1/IMPLEMENTATION_PLAN.md:127-132; size checks in
zk/coins-gsr-v1/script/linearization.py:183-204 (137 B 1-in/2-out template),
zk/coins-gsr-v1/script/deposit.py:71-94 (303 B collection, 264 B settlement);
asserted in zk/coins-gsr-v1/tests/feature_bridge.py:189,204,259,310.

Script identifies parent/grandparent *type* purely by byte length (137 / 303 /
264) and then checks fixed offsets: e.g. parent output-0 amount at 47/170/88 and
spk at 56/179/97, caboose value/spk at 90,99 / 256,265 / 217,226
(zk/coins-gsr-v1/script/bridge.py:131-187, zk/coins-gsr-v1/script/bridge.py:97-128).
This only works because all protocol txs are fixed-shape; any variable batch
size breaks the template approach.

### 1.5 OP_TX / CAT usage (what the covenant prefix does)

Selectors (6-byte, v0, collated) (zk/coins-gsr-v1/script/linearization.py:41-50):

| Name | Hex | Meaning |
|---|---|---|
| TX_SHAPE | 005700000000 | collated version, locktime, input count, output count (16 B) |
| PREVOUTS | 000100200300 | all inputs, txid‖vout |
| AMOUNTS | 000100200400 | all inputs, spent amounts |
| SPKS | 000100200800 | all inputs, spent spks (CompactSize-prefixed) |
| SCRIPT_SIGS | 000100201000 | all scriptSigs (must be empty) |
| SEQUENCES | 000100202000 | all sequences |
| CURRENT_INDEX | 000101000000 | current input index |
| ANNEX | 000002000000 | annex (must be empty) |
| OUTPUTS | 000100020003 | all outputs, amount‖spk collated |

Covenant logic (Python builder, `Builder` with named-stack tracking,
zk/coins-gsr-v1/script/linearization.py:78-159):

1. Context: check TX_SHAPE literal, sequences, empty scriptSigs, empty annex,
   read prevouts/amounts/spks, require input-0 vout = 0, current index = 0, spk[0]
   is the program, spk[last] = sponsor_spk
   (zk/coins-gsr-v1/script/deposit.py:97-122; zk/coins-gsr-v1/script/bridge.py:339-365).
2. Build the full expected output vector with OP_CAT (successor amount computed
   with OP_ADD/OP_SUB from authenticated amounts, sponsor change, caboose from
   new_state) and compare to `OP_TX(OUTPUTS)` (zk/coins-gsr-v1/script/bridge.py:313-336,368-400).
3. Deposits: rebuild each complete deposit leaf from (recipient id → registered
   account key prefix, bridge_id, program_spk, refund key), compute
   TapLeaf hash → TapTweak → `OP_TWEAKADD(NUMS, t)` → compare with
   `0x22 0x51 0x20 ‖ Q` in SPKS (zk/coins-gsr-v1/script/deposit.py:407-445).
4. Parent/grandparent: HASH256(parent) = prevout txid; parent output 0 = actual
   spent amount + program; parent caboose = SHA256-chain of old_state; HASH256(ancestor)
   = parent input-0 txid, parent input-0 vout = 0; ancestor type by size; ancestor
   output 0 = program (continuation) or = sponsor_spk (genesis); GENESIS branch
   requires old_state = GENESIS with the fixed genesis root and `bridge_id =
   HASH256(parent)`; ACTIVE branch requires old/new ids equal bridge_id
   (zk/coins-gsr-v1/script/bridge.py:131-187).
5. Statement: build/check public values from authenticated data
   (zk/coins-gsr-v1/script/bridge.py:194-281), then bind
   `SHA256(public_values)` with top 3 bits cleared, byte-reversed to LE, against
   the verifier witness item at depth-2 (SP1 public input)
   (zk/coins-gsr-v1/script/bridge.py:284-310; protocol.md:189-195).
6. Append the verifier; prefix leaves the verifier's base stack untouched
   (zk/coins-gsr-v1/script/bridge.py:403-450).

Opcodes used beyond legacy Tapscript: OP_CAT (0x7e), OP_SUBSTR (0x7f), OP_LEFT
(0x80), OP_AND (0x84), OP_ADD/OP_SUB on 8-byte amounts, OP_TX (0xbd here),
OP_TWEAKADD (0xbe), OP_CHECKSIG (refund), and in the verifier MUL/MOD
arithmetic + OP_DEFINE/OP_INVOKE functions (zk/coins-gsr-v1/script/linearization.py:22-39;
zk/coins-gsr-v1/script/deposit.py:40-48; zk/coins-gsr-v1/results/v1.md:57-61).
CSFS is **not** used.

### 1.6 Deposits (collect / refund)

- Deposit program commits to protocol version and expected P, expected genesis
  txid, registered recipient account ID + its fixed key, depositor refund x-only
  key (zk/coins-gsr-v1/docs/protocol.md:93-100).
- Two paths only: collection (joint spend with an authentic collection) or
  immediate BIP340 refund, **no timeout** (zk/coins-gsr-v1/docs/protocol.md:102-106).
- Leaf layout: push recipient_id, account_key, bridge_id, program_spk to altstack;
  `IF` → refund: `<refund_key> OP_CHECKSIG`; `ELSE` → collection body
  (zk/coins-gsr-v1/script/deposit.py:323-366). Single-leaf NUMS Taproot
  (zk/coins-gsr-v1/script/deposit.py:369-370). Measured deposit leaf = 973 B,
  control block 33 B; collection witness = [parent, old_state, "", leaf, cb] =
  1,184 B (genesis parent) / 1,343 B (303-B parent); refund witness = [sig, 0x01,
  leaf, cb] (scratchpad parse of zk/coins-gsr-v1/results/v1.json;
  zk/coins-gsr-v1/docs/protocol.md:207-211).
- Deposit collection body independently checks: 4-in/3-out shape, input 0 spends
  program_spk at vout 0, current index ∈ {1,2}, parent hash = input-0 txid,
  parent caboose commits to old_state, old_state id = bridge_id (or genesis
  parent hash = bridge_id) (zk/coins-gsr-v1/script/deposit.py:247-320).
- Deposits are ordered by serialized outpoint, positive, distinct; bridge grows
  by exactly their sum; proof credits exactly those values
  (zk/coins-gsr-v1/docs/protocol.md:115-119).
- Identity-bound (not head-bound) so deposits survive competing transitions;
  chosen over Sept-7 head-bound design (zk/coins-gsr-v1/IMPLEMENTATION_PLAN.md:98-103;
  tested zk/coins-gsr-v1/tests/feature_deposits.py:249).
- Refund-vs-collection race: both are mempool-acceptable; whichever confirms
  wins (zk/coins-gsr-v1/tests/feature_deposits.py:278-282). Consequence not
  discussed in security.md: a depositor can invalidate an already-computed
  collection proof at any time by refunding (free option / griefing of
  expensive proofs).

### 1.7 Settlement (transfer + withdrawal)

- Proof validates one native Coins transfer account 0 → 1 with fee credited to
  account 2, plus a bridge-scoped BLS signature by account 0 over
  `"coins-gsr-v1/transfer-auth/regtest\0" || genesis_txid ||
  SHA256(native_msg)` (cross-instance replay fix), plus account 1's withdrawal
  signature over `"coins-gsr-v1/withdrawal/regtest\0" || genesis_txid ||
  u32(id=1) || u32(nonce) || u64(amount) || CompactSize || destination_spk`
  (zk/coins-gsr-v1/docs/protocol.md:130-145; zk/coins-gsr-v1/IMPLEMENTATION_PLAN.md:112-121;
  zk/coins-gsr-v1/crates/protocol/src/lib.rs:282-308,310-412).
- Destination: 34-byte P2TR only; amount > 0, ≤ post-transfer balance; output 1
  must equal destination/amount (zk/coins-gsr-v1/docs/protocol.md:147-149).
- Account signatures are BLS over BN254 (G2 sigs, G1 keys) verified in-guest via
  SP1 pairing precompile (zk/coins-gsr-v1/crates/protocol/src/crypto.rs:7-19) —
  this is why settlement is 41.9M guest instructions vs 3.2M for collection.

### 1.8 Money invariant

`bridge_value = r + Σ balances`; collection: new = old + A + B; settlement: new =
old − payout; sponsor pays exact miner fee + new caboose
(zk/coins-gsr-v1/docs/protocol.md:151-165; zk/coins-gsr-v1/IMPLEMENTATION_PLAN.md:146-158).

### 1.9 Proof statement (public values)

Layout (offsets from zk/coins-gsr-v1/script/bridge.py:194-281;
zk/coins-gsr-v1/docs/protocol.md:167-187;
zk/coins-gsr-v1/crates/protocol/src/lib.rs:197-217):

| Offset | Bytes | Field |
|---|---|---|
| 0 | 31 | `"coins-gsr-v1/statement/regtest\0"` |
| 31 | 1 | version = 1 |
| 32 | 1 | action (1 = COLLECT_TWO, 2 = TRANSFER_WITHDRAW) |
| 33 | 32 | genesis txid |
| 65 | 36 | actual bridge prevout |
| 101 | 32 | old root |
| 133 | 32 | new root |
| 165 | 8 | old backing |
| 173 | 8 | new backing |
| 181 | 2×80 | collection: prevout‖u64 value‖u32 recipient‖32-B key → total **341 B** |
| 181 | 96+8+1+34 | settlement: native-msg hash, scoped-auth hash, withdrawal hash, payout, 0x22, dest → total **320 B** |

The **transfer amount/fee never appear in public values** (only message hashes),
so per-account balances cannot be reconstructed from chain data after a
settlement — a concrete DA gap.

### 1.10 Witness layout (input 0)

`verifier_stack…(6,774 items), parent, ancestor, old_state, new_state, bridge_id,
[recipient_a, refund_a, recipient_b, refund_b,] public_values, leaf, control_block`
(zk/coins-gsr-v1/docs/protocol.md:197-206; zk/coins-gsr-v1/tests/feature_bridge.py:356-418).
Bridge control block 65 B (two leaves).

### 1.11 SP1 Groth16 verifier

- Guest: `validate_proof_input` → commit statement bytes
  (zk/coins-gsr-v1/guest/src/main.rs:4-8). Relation in
  zk/coins-gsr-v1/crates/protocol/src/lib.rs:163-412.
- SP1 Groth16 encoded proof = 356 B = 4-B VK-hash prefix + 3×32 (exit code,
  VK root, nonce) + 256-B raw proof (zk/coins-gsr-v1/crates/prover-host/src/wrapper.rs:3-30).
  Public-values hash mode "sha256-top-three-bits-cleared"; the five SP1 inputs
  are folded into a 2-input key (ic0/ic1/ic2) for the Script verifier
  (zk/coins-gsr-v1/script/coins_gsr_adapter.rs:43-71).
- Script verifier generated by `zk/groth16/main@343dfd8` + `patches/gsr-verifier.patch`,
  compiled to "monolithic flat macros", replayed with `bitcoin-util` under a
  40B budget (zk/coins-gsr-v1/scripts/build-verifier-artifact.sh:10-28;
  zk/coins-gsr-v1/script/coins_gsr_adapter.rs:13,79-101).
- Trusted setup: SP1's Groth16 circuit artifacts (`groth16_pk.bin`,
  `groth16_vk.bin`) must match SP1 6.0.1's VK (zk/coins-gsr-v1/crates/prover-host/src/main.rs:237-248);
  production ceremony security explicitly not established
  (zk/coins-gsr-v1/docs/security.md:32-34). Fails the brief's "no trusted setup".

### 1.12 The runtime patch is a consensus change

`patches/gsr-core-runtime.patch` replaces OP_MACRO/OP_CALLMACRO (0xbb/0xbc) by
OP_DEFINE/OP_INVOKE runtime functions whose bodies may now contain IF/ELSE,
OP_TX, CHECKSIG etc., with up to 4,000,000 invoked body bytes, INVOKE cost 4,000
+ copy cost, and raises `COST_PER_OPCODE` 1,000 → 1,250 and HASH160 to 4,000
(zk/coins-gsr-v1/patches/gsr-core-runtime.patch:5-30,130-204,253-262,266-305).
OP_TX = 0xbd in this build. So v1's numbers are for "gsr-full + patch", not for
any published GSR draft. gsr-projects/README.md:134-138 confirms the bridge used
OP_TX at 0xbd, predates OP_TX 0.2.0, and was measured under older costs.

---

## 2. Security document

### 2.1 Stated enforcement matrix (zk/coins-gsr-v1/docs/security.md:5-14)

| Claim | Bitcoin Script | ZK relation | Host/observer |
|---|---|---|---|
| Lineage | parent/grandparent auth, stable successor | binds identity + head | tracks expected genesis |
| Account transition | binds old/new caboose roots | checks roots, sigs, nonces, balances | supplies state opening |
| Deposit credit | binds deposit programs, recipients, values | credits exact records | finds deposits |
| Withdrawal | binds payout + reduced backing | checks authorization + debit | submits proof |
| Tx validity | consensus + GSR resources | – | full node |
| Latest/unspent | prevents confirmed double spend | – | UTXO view |
| **Data availability** | **not established** | **not established** | must remain available |
| **Progress/inclusion** | **not guaranteed** | **not guaranteed** | permissionless participants may prove/submit |

### 2.2 Required invariants (zk/coins-gsr-v1/docs/security.md:16-28)

All Taproot paths enforce the same checks; NUMS internal key; copied program or
state not accepted; old root from authenticated parent caboose; new root /
deposits / payout / backing bound to actual tx; VK and program identity are
deployment constants; mock verifier cannot satisfy deployment path; exhaustive
roles; cache use never changes resource charges.

### 2.3 Stated assumptions / limitations (zk/coins-gsr-v1/docs/security.md:30-50)

- SP1/Groth16 soundness and its setup; GSR rules and OP_TX experimental.
- Anyone with complete state may prove, but proving is expensive; permissionless
  validity ≠ publication, fee payment, or timely withdrawal.
- **"If state data is withheld, already-collected users have no defined
  unilateral exit in v1. Immediate refunds protect only uncollected deposits."**
  (zk/coins-gsr-v1/docs/security.md:37-39; also README.md:172-180,
  IMPLEMENTATION_PLAN.md:258-262).
- Fixed account set/action sizes are conformance boundaries, not scalability; no
  privacy; account secrets 11/12/13 and refund secrets are public regtest fixtures.

### 2.4 Attacks tested (zk/coins-gsr-v1/tests/feature_bridge.py:561-644; zk/coins-gsr-v1/results/v1.md:53-66)

Rejected: changed public values; partial deposit forwarding; substituted deposit
recipient; new-state ≠ caboose; altered proof point; changed payout amount;
changed payout destination; extra settlement output; old proof with consistently
changed proof-only message hash (and recomputed digest); proof bound to old
bridge head (stale). Reorg: invalidate/reconsider restores head. Deposits test
also rejects wrong bridge identity, wrong refund key; linearization test rejects
false proof stub, changed bridge/sponsor value, changed caboose, key-path with
known test key, copied program + ACTIVE state with no valid origin, changed
propagated identity (zk/coins-gsr-v1/tests/feature_linearization.py:171-230;
zk/coins-gsr-v1/tests/feature_deposits.py:244-282).

### 2.5 Gaps relevant to a trustless bridge (my analysis, with anchors)

- **Exits:** no forced exit for collected balances; withdrawal needs (a) the full
  3-account state, (b) the user's BLS withdrawal signature, (c) a prover with
  ~13–18.5 GB RAM and ~2 h CPU, (d) a sponsor, (e) inclusion. No escape hatch,
  no timeout path, no freeze (security.md:37-39; results/v1.md:35-39).
- **Censorship / inclusion:** no inclusion mechanism at all (security.md:14).
  Fixed 10,000-sat fee (linearization.py:20) makes RBF competition impossible and
  the effective fee rate ~0.117 sat/vB; inclusion under fee pressure relies on
  CPFP of the anyone-can-spend sponsor change.
- **DA:** state = 32-B root in a P2WSH hash; transfer amounts never published
  (statement contains only message hashes; lib.rs:398-403). Recovery bundle is
  "portable local recovery, not a decentralized DA protocol"
  (IMPLEMENTATION_PLAN.md:258-262; TODO.md:4).
- **Races / liveness:** one head UTXO; a proof binds the exact head prevout
  (protocol.md:219-224), so any competing transition (or a depositor refund
  before a collection confirms) makes a 4-min-to-2-h proof stale; settlement
  proofs are 35× slower than collection proofs, so cheap collections can starve
  settlements. Sequence 0xfffffffd but fixed fee → first-seen wins in mempool.
- **Trusted setup:** Groth16 (security.md:32-34).
- **Quantum:** NUMS internal key does not protect a P2TR key path against a
  discrete-log oracle (cf. gsr-projects/README.md:188-193); BN254 Groth16 and BLS
  account keys are not PQ; refund path is BIP340.
- **Migration:** none (README.md:179; draft §16 forbids upgrades preserving id).
- **Undocumented constants:** sponsor_spk and MINER_FEE (see §1.1).
- **Varops headroom:** settlement verifier fragment uses 99.25% of the
  transaction budget (see §3); prefix varops never measured.
- **UTXO bloat:** 330-sat unspendable P2WSH per transition (TODO.md:5).

---

## 3. Results (all numbers, with method)

Run: 2026-09-10, clean GSR regtest, deterministic mocktime 1,700,000,000,
`-vbparams=script_restoration:0:3999999999 -acceptnonstdtxn=1`
(zk/coins-gsr-v1/results/v1.md:3-8; zk/coins-gsr-v1/tests/feature_bridge.py:58,138-141).

### 3.1 Chain result (zk/coins-gsr-v1/results/v1.md:12-20)

Bridge id `a37e447a…52c0`; collection-1 txid `772b68ed…`; settlement `6e5232db…`;
final head `3ce54a56…e602:0`; final balances Alice 89,999 / Bob 70,000 / fee
account 30,001; nonces [1,1,0]; backing 191,000 sat incl. 1,000 reserve.
Deposits: 120,000 (acct 0) + 80,000 (acct 1); later 30,000 (acct 2) + 20,000
(acct 0); transfer 50,000 + fee 1; withdrawal 60,000 to `5120 77…77`
(zk/coins-gsr-v1/results/v1.json "requests").

### 3.2 Per-transition measurements

(zk/coins-gsr-v1/results/v1.md:29-33; zk/coins-gsr-v1/results/v1.json:129-197)

| Metric | Collection 1 | Settlement | Collection 2 |
|---|---:|---:|---:|
| Guest instructions | 3,219,690 | 41,868,796 | 3,219,690 |
| Proving time | 224.7 s | 7,805.2 s | 931.1 s |
| Tx weight | 342,448 WU | 337,323 WU | 343,124 WU |
| Total serialized tx | 341,539 B | 336,531 B | 342,215 B |
| Compact Groth16 proof | 356 B | 356 B | 356 B |
| Bridge leaf | 81,417 B | 78,505 B | 81,417 B |
| Verifier script | 76,400 B | 76,400 B | 76,400 B |
| Verifier stack items | 6,774 | 6,774 | 6,774 |
| Verifier stack payload | 249,742 B | 249,959 B | 249,767 B |
| Public values | 341 B | 320 B | 341 B |
| Bridge-input serialized witness | 338,847 B | 336,262 B | 339,201 B |
| Arithmetic varops (verifier fragment) | 3,334,268,092 | 3,348,012,330 | 3,342,758,048 |
| Tx varops budget (weight × 10,000) | 3,424,480,000 | 3,373,230,000 | 3,431,240,000 |
| Headroom left for everything else | 90.2M (2.6%) | **25.2M (0.75%)** | 88.5M (2.6%) |
| testmempoolaccept (3 runs) | 0.253/0.139/0.140 s | 0.254/0.141/0.139 s | 0.255/0.138/0.139 s |

Weight decomposition (collection-1, derived from parse of v1.json): verifier
hints ~73%, verifier script ~22%, covenant prefix 5,017 B (~1.5%), ancestry +
states ~0.2%, deposit inputs 2×1,184 B, non-witness 303 B ×4.

Method notes:
- Weight from `decoderawtransaction` (feature_bridge.py:646-656).
- Varops: the 76,400-B verifier was replayed alone via `eval_gsr_with_cpp_raw`
  (bitcoin-util) under a 40B budget; `measured_varops = budget − remaining`
  (coins_gsr_adapter.rs:13,86-100). **Not** whole-transaction varops; Core only
  accepted the full tx under its weight-derived budget; no instrumentation of the
  prefix (results/v1.md:46-51; feature_bridge.py:700-701).
- Proving: Apple M4 Pro 14-core, 48 GB, macOS 15.7.9; settlement and collection 2
  used single-worker buffers and 4 Rayon threads (scripts/prove-input.sh:20-38);
  collection 1 in an earlier process, so the two collection times are not
  comparable; settlement RSS sampled 13–18.5 GB, not a measured peak
  (results/v1.md:35-39).
- Mempool timing: single run, `-acceptnonstdtxn=1`, includes full validation
  (results/v1.md:41-44).
- Verifier SHA256 `bf8b1e8f…` (results/v1.md:46-47).
- Fee rate implied: 10,000 sat / ~85.6 kvB ≈ 0.117 sat/vB (derived).
- Block capacity: ≈11 such transitions per 4 MWU block (derived).

### 3.3 Earlier baselines

- Sept 7 single-withdrawal milestone (different relation, root-in-Taproot):
  334,846 WU; 76,400-B verifier; 789-B binding prefix; 249,700-B stack payload;
  2,884,893,855 arithmetic varops; 53m49s CPU proving
  (zk/coins-gsr-v1/docs/V1_BRIDGE_OVERVIEW.md:47-54).
- Linearization-only (no app): OP_TX leaf 651 B vs CAT 944 B; first transition
  1,644 vs 2,084 WU; continuation 1,677 vs 2,117 WU; non-witness 137 B; CAT needs
  ~256 grinding attempts, OP_TX none
  (zk/coins-gsr-v1/research/utxo-linearization-op-tx/COMPARISON.md:8-20).
- Head-bound recursive-state PoC (state in leaf, TWEAKADD successor): bridge leaf
  338 B, deposit leaf 58 B, 2-deposit update 1,609 WU
  (zk/coins-gsr-v1/research/gsr-bridge-poc/README.md:47-48).

---

## 4. Linearization draft (utxo-linearization v0.1.0)

Location: `zk/coins-gsr-v1/docs/utxo-linearization/utxo-linearization-v0.1.0-en/`
(also a .zip). Draft dated 2026-09-08, no BIP number, license unspecified
(…/bip-utxo-linearization.md:3-18; …/README.md:44-48). Abbreviated `LIN/` =
`zk/coins-gsr-v1/docs/utxo-linearization/utxo-linearization-v0.1.0-en/bip-utxo-linearization.md`.

Key definitions:
- One main-program output holds the vault; state in a caboose output; every
  transition spends main program at input 0 and creates the unique successor at
  output 0; others have constrained auxiliary roles (LIN/:25).
- Identity = genesis txid; genesis state lacks it; first transition writes it;
  later ones preserve it (LIN/:27, 117-126).
- Notation `T_n, U_n, P, M, B_n, S_n, C_n, X/T/Q` (current, parent, grandparent),
  `EncodeTx`, `Spent(X,i)` (LIN/:52-67).
- Application config D must fix chain context, Taproot construction, M, Init,
  First, Step, state/proof rules, aux roles, c, vault accounting, resource limits
  (LIN/:71). Minimal M = {P} (LIN/:73).
- Env: ENV-1 OP_CAT; ENV-2 every path enforces full validation + NUMS key; ENV-3
  introspection bound to an actual CHECKSIG (CAT/Schnorr); ENV-4 standard
  assumptions (LIN/:78-84).
- STATE-1..3 envelope parsing (LIN/:89-115); CAB-1..4 caboose rules (LIN/:131-147).
- TX-1/2, GEN-1/2, LIN-1..3 (no termination/branching/merging/replacement),
  ROLE-1..3 exhaustive disjoint roles (LIN/:156-193).
- INT-1..4: SIGHASH_ALL, full vectors, G/G Schnorr trick with grinding (LIN/:202-218).
- AUTH-1..5, INIT-1..4, NEXT-1..3, REJECT-1 with normative pseudocode (LIN/:229-323).
- Conditional claims: base case (copied `P + ACTIVE(id)` fails at first spend
  because Q shows non-P origin and INIT-2 needs GENESIS); inductive step via
  ENV-2; single lineage within a chain view; verification depth constant
  (T and Q only) but cost not constant (LIN/:330-356).
- Observers must know expected P and genesis_id and verify unspentness; aux
  contracts must independently authenticate (VERIFY-1..5) (LIN/:359-381).
- VALUE-1..3: vault amounts from actual tx; every deposit/withdrawal/cost
  authorized; fee policy explicit (LIN/:384-398).
- RES-1..3: R1 profile — every protocol tx and reflected T/Q ≤ 520 B non-witness,
  empty scriptSigs (LIN/:403-415). DATA-1: deployment must define DA; caboose
  commits only to hashes (LIN/:417-421).
- Rationale: txid identity, deferred id write avoids self-reference, P2WSH
  caboose avoids recomputing Taproot points, two generations needed because T's
  inputs lack spent scripts (LIN/:424-438).
- Out of scope: upgrades/termination/migration preserving id (LIN/:445-447);
  composition of several main programs in one tx (LIN/:38; verification case V09
  in …/verification-cases.md:86).
- Open research: AUTH in real env, witness layouts, instantiate D, aux contracts,
  R1 limits, DA/recovery/reorg (LIN/:464-471).

v1's deviations from the draft: OP_TX replaces CAT/Schnorr (no grinding,
randomizer 0); R1's 520-B limit replaced by fixed-shape templates (137/303/264 B)
under GSR's 4 MB element limit; Init = fixed zero root + sponsor_spk funding;
First/Step = proof verification (zk/coins-gsr-v1/IMPLEMENTATION_PLAN.md:43-46,68-80,379-386).

---

## 5. How the code builds/broadcasts transactions; gsr-net compatibility

### 5.1 Language and harness

- Script builder: Python (`script/linearization.py`, `script/deposit.py`,
  `script/bridge.py`), byte-level opcodes hard-coded, uses Core's
  `test_framework` only for `CScript`, `taproot_construct`, `ser_compact_size`
  (zk/coins-gsr-v1/script/linearization.py:9; zk/coins-gsr-v1/script/bridge.py:3).
- Relation/prover: Rust (`crates/protocol`, `crates/prover-host`, `guest/`) on
  SP1 6.0.1 (zk/coins-gsr-v1/Cargo.toml:1-14).
- Verifier generator: Rust in `zk/groth16/main` (patched), invoked by
  `scripts/build-verifier-artifact.sh`.
- Transactions: built manually as `CTransaction` inside a Core functional test
  (`BitcoinTestFramework`), regtest, 1 node; funding from coinbase with
  `generatetodescriptor raw(sponsor_spk)`; `sendrawtransaction(hex, 0)` then mine
  one block; `testmempoolaccept(maxfeerate=0)` for positive/negative checks
  (zk/coins-gsr-v1/tests/feature_bridge.py:137-191).
- `scripts/lifecycle.py` wraps that test: `genesis` (prepare deployment + derive
  proof inputs on a fresh regtest), `prove`, `submit` (re-creates the identical
  chain on a **new** regtest so txids match the proofs), `inspect`; default core
  path `core/gsr/gsr-full` (zk/coins-gsr-v1/scripts/lifecycle.py:16,42-48,51-166).
  There is no persistent node, observer, or mempool watcher; proofs bind
  deterministic regtest txids, so they cannot be replayed on any other chain.

### 5.2 Can it run against gsr-net? Not as-is.

| Item | coins-gsr-v1 | gsr-net | Consequence |
|---|---|---|---|
| OP_TX | 0xbd (linearization.py:39) | 0xbf (core/gsr/gsr-net/src/script/script.h:227-228) | remap byte |
| OP_TWEAKADD | 0xbe (deposit.py:48) | 0xbe (script.h:224-225) | same |
| CSFS / BYTEREV | unused | 0xcc / 0xcf (script.h:230-234) | available |
| Macros | runtime OP_DEFINE/OP_INVOKE 0xbb/0xbc (patch) | static OP_MACRO/OP_CALLMACRO 0xd0/0xd1, declarations decoded before execution, unrolled ≤ 4,000,000 B (script.h:236-238, 55; reusable_macros.h:33-80) | verifier must be recompiled; unrolled size must be checked |
| Selector layout | 6-byte v0 (linearization.py:42-50) | same 6-byte v0 layout (core/gsr/gsr-net/src/script/op_tx.cpp:32-73,118-140) | selectors appear byte-compatible; CURRENT_INDEX collated as u32_le then NUMEQUALVERIFY — verify on gsr-net |
| Varops model | COST_PER_OPCODE 1,250 (patched) | BIP 440 cost functions (BaseCost 300, ReadCost, HashCost, TxSelectCost, SignatureCost 500k) (core/gsr/gsr-net/src/script/varops.h:24-71); budget 10,000/WU (varops.h:195-201) | **all varops numbers must be re-measured**; settlement had 0.75% headroom |
| Limits | 6,774 witness items | stack 32,768 items, element 4 MB, total 8 MB (script.h:47-52) | OK in principle |
| Network | regtest, `script_restoration` BIP9 | signet, `vbparams=tapleaf_0xc2:-1:0`, 30-s blocks (gsr-data/bitcoin.conf:1,11; statechain_gsr.py:278) | wallet funding instead of generatetodescriptor |
| Block policy | 4 MWU | `blockmaxweight=5200`, `blockreservedweight=2000` → 3,200 WU tx space (gsr-data/bitcoin.conf:8-9) | **a 342-kWU tx cannot be mined on gsr-net** without changing the miner config (under core/gsr — needs user approval) |
| Domain strings | `…/regtest\0` (protocol.md:135,142,170) | – | new ELF/key if changed |
| Proofs | bound to regtest txids | – | full reprove (~2.5 h CPU for 3 proofs) |

Also: importing gsr-net's `test_framework` from Python would write
`__pycache__` into core/gsr unless run with `-B`/`PYTHONDONTWRITEBYTECODE=1`
(extended-primitives/common.py sets `sys.dont_write_bytecode = True`,
gsr-projects/extended-primitives/common.py:19-20).

gsr-net driver pattern already exists: `cli()` wrapper around
`build/bin/bitcoin-cli -datadir=gsr-data [-rpcwallet=…]`, `wait_confirmed`,
`mempool()` via testmempoolaccept (gsr-projects/l2-course/statechain_gsr.py:27-110),
importing gsr-net's `test_framework` with `LEAF_VERSION_0XC2`, `OP_TX`,
`OP_TWEAKADD`, `OP_CHECKSIGFROMSTACK`. Exact per-spend varops: the
extended-primitives vector runner feeds spends to `test_bitcoin
--run_test=tapleaf_0xc2_vector_tests/extended_primitives` and reads back
`varops`/`budget` per spend (gsr-projects/extended-primitives/common.py:126-150);
its default CORE is `core/gsr/gsr`, not gsr-net.

### 5.3 Reusable components for a new prototype

1. `Builder` named-stack Script assembler with branch stack-equality checks and
   slice/equal_slice/fixed_width/tx helpers — small, Python, easy to retarget
   (zk/coins-gsr-v1/script/linearization.py:78-159).
2. State envelope + caboose codecs (Python linearization.py:61-75; Rust
   crates/protocol/src/lib.rs:414-447) and test vectors
   (…/utxo-linearization-v0.1.0-en/vectors/).
3. Parent/grandparent authentication + genesis/continuation branch logic
   (bridge.py:97-187) — proven pattern; needs generalization beyond fixed sizes.
4. Expected-output-vector construction compared to `OP_TX(OUTPUTS)`
   (bridge.py:313-400) — the core covenant idiom.
5. Identity-bound deposit leaf with immediate refund and full-leaf
   reconstruction via OP_TWEAKADD (deposit.py:247-445).
6. Statement-digest binding to a proof public input (bridge.py:284-310) — reusable
   idea; specifics are SP1/Groth16.
7. Rust relation crate with checked arithmetic, domain-separated messages,
   exact statement encoding (crates/protocol/src/lib.rs) — portable to a STARK
   zkVM guest; BLS signature check is the expensive part.
8. Adversarial test style: one mutation per guard, mempool vs block acceptance
   separated, invalidate/reconsider reorg checks (feature_bridge.py:561-644;
   IMPLEMENTATION_PLAN.md:335-348).
9. Not reusable for STARK-first: SP1 Groth16 wrapper, BN254 verifier, folded key.

---

## 6. L2_IDEAS items and bridge relevance

Source: gsr-projects/L2_IDEAS.md. Most items are single table rows; only #5 and
#8 have prose. Ranked-list numbers refer to gsr-projects/README.md.

**#7 BitVM bridges — restored arithmetic** (gsr-projects/L2_IDEAS.md:30).
GSR's restored arithmetic shrinks a field multiplication from ~67 kB of script to
~35 B and allows a one-transaction disprove; status "Started (12)". README item 4
notes BitVM2 needs no soft fork but a 1-of-n honest committee and a ~3 GB
verifier in ≤4 MB chunks (gsr-projects/README.md:136-139); item 12 sketches
assert / one-tx disprove / timelocked payout (gsr-projects/README.md:224-230).
*Relevance:* the optimistic alternative to v1's per-transition validity proof:
on-chain cost only on dispute, and with OP_TX covenants the presigned graph (and
its committee) could be replaced by covenant-enforced transitions. But BitVM2
peg-outs are operator-fronted and need watchers within a challenge window, so
alone it does not give user-unilateral exit; it is a candidate for the
*withdrawal-authorization* layer, to be compared against v1's ~340 kWU per
transition.

**#8 SPV-peg sidechain** (gsr-projects/L2_IDEAS.md:31, 51-58). Peg-out = burn
on the sidechain + headers proving enough work, with a contest window in which a
heavier chain without the burn wins; Bitcoin never checks sidechain validity
unless a fraud proof is submitted; judge is sidechain PoW, not miner votes; weak
on security budget (52) and mass migration under fees (53). *Relevance:* fails
the brief's trust model (sidechain majority hashrate can steal); useful only as a
contrast case and for the "contest window" pattern reusable in freeze/escape
designs.

**#10 Shielded covenant pool (CRSP-R)** (gsr-projects/L2_IDEAS.md:64). ZK-verified
notes, data on Bitcoin, seed-only recovery; Round 3 done in
`projects/gsr-sovereign-payment`. Its round-3 report states there is no deadline
but also no enforced inclusion slot, and that a single head serializes changes
and lets adversarial updates invalidate prepared transactions
(projects/gsr-sovereign-payment/round3/ROUND3_REPORT.md:509,570). *Relevance:*
the DA design (data on Bitcoin + seed) matches the brief's requirement 3 exactly
and is the template to replace v1's off-chain state; its open problems (head
contention, no inclusion slot, frozen-under-missing-prover) are the same gaps as
v1.

**#11 ZK rollup bridge** (gsr-projects/L2_IDEAS.md:65). Proof-authorized deposits
and withdrawals for any state machine; "v1 done" = zk/coins-gsr-v1. README item
4 marks porting to current OP_TX and costs as outstanding
(gsr-projects/README.md:134-145). *Relevance:* this is the baseline described in
§1–§5; everything above applies.

**#12 Shielded CSV with a covenant bridge** (gsr-projects/L2_IDEAS.md:66). Client-side
validation where each payment puts only a 64-byte nullifier on chain, with a
covenant bridge for trustless BTC custody. *Relevance:* minimal per-payment
chain footprint, but recovery needs client-held history (not seed-only), and the
bridge must verify a proof that a withdrawn coin is valid and its nullifier
unspent (needs an accumulator the bridge can check). Good for scale, weak on DA
requirement 3 unless the user data is also published.

**#13 Forced inclusion + freeze** (gsr-projects/L2_IDEAS.md:67). Users post
requests in their own covenant UTXOs; if not included within K blocks anyone can
freeze the pool; escape exits use Merkle proofs against the frozen root, checked
in Script. *Relevance:* the central missing piece in v1 (no forced exit, no
inclusion guarantee). It maps cleanly onto GSR: "included" = the pool transition
spent the request UTXO; the request's timeout leaf (CSV ≥ K) can only be spent
jointly with the pool head in a freeze transaction, so a freeze is only possible
if the request is still unspent — Script never needs to see other UTXOs.
Escape mode needs no prover (SHA256 Merkle(-sum) paths only), which handles
"every prover disappears". Open issues: the frozen root's leaves must be
reconstructible (DA), double-exit prevention (successor root with leaf zeroed),
single-head serialization of mass exits, and griefing by spam requests (bond or
fee per request).

**#14 Atomic cross-pool transfers** (gsr-projects/L2_IDEAS.md:68). One
transaction spends two pool heads and both covenants enforce the transfer.
*Relevance:* requires relaxing the linearization draft's "main input at index 0"
(LIN-2) — the draft explicitly says two main programs both requiring index 0
cannot form a joint transition (…/verification-cases.md:86; LIN/:377). Same
generalization is needed for #21 and for migration (#25: old pool → new pool in
one tx). Couples liveness of two heads.

**#15 Fast tier on the pool** (gsr-projects/L2_IDEAS.md:69). A covenant statechain
(#5) whose deposits and exits are pool notes rather than L1 UTXOs. #5: NUMS coin,
signed `(coin_id, n+1, new_owner)` chain countersigned by a cosigner, claims with
delay d and override by newer state, cosigner bond slashed by two signatures at
the same step (gsr-projects/L2_IDEAS.md:34-49); a working gsr-net version exists
(gsr-projects/l2-course/statechain_gsr.py:1-19). *Relevance:* latency layer on top
of a bridge pool; adds cosigner-equivocation risk bounded by bond and a
monitoring duty during d; its exits inherit the pool's exit guarantees, so it is
secondary to getting #13 right.

**#16 Accountable operators** (gsr-projects/L2_IDEAS.md:70). Equivocation proof
plus bond for Ark, Spark, LSPs and the fast tier. *Relevance:* can punish an
aggregator/sequencer that signs two conflicting roots or receipts (#27), but
censorship and withholding are not attributable equivocations, so bonds do not
replace forced inclusion (#13) or DA.

**#21 Shared verifier** (gsr-projects/L2_IDEAS.md:87). The varops budget is
transaction-wide, so one aggregated proof can verify transitions of several
pools/rollups in one transaction and split the fixed verifier cost. *Relevance:*
in v1 the verifier (76.4 kB script + ~250 kB hints) is ~95% of each ~340 kWU
transition and ~97–99% of varops; amortizing it is the main cost lever. Needs
multi-head transactions (#14), a recursive/aggregating prover, and creates
cross-pool liveness coupling (one pool's stale proof invalidates the shared tx).
Budget scales with weight (10,000 varops/WU), so heavy hints "pay" for their own
varops.

**#22 Accountable-operator bond** (gsr-projects/L2_IDEAS.md:88). A standard bond
output slashable by two conflicting operator signatures (CSFS); building block
for #5, #15, #16; "suggested first". *Relevance:* concrete reusable component; a
burnable bond is already implemented on gsr-net in the statechain demo
(gsr-projects/l2-course/statechain_gsr.py:260-271). Usable to bond bridge
aggregators against equivocation.

**#23 Sign once, execute anywhere** (gsr-projects/L2_IDEAS.md:89). Generalize
Round 3's stable authorization: users sign exact effects; any builder rebases
and batches; fee sponsorship and payjoin without trusting the builder.
*Relevance:* directly addresses v1's head-bound proof race. v1 already makes
deposits and withdrawal signatures head-independent (bound to genesis id and
nonce: zk/coins-gsr-v1/docs/protocol.md:115-119,139-145), but proofs bind the
head prevout. Head-independent user intents + any-builder rebasing gives builder
replaceability; combined with #13 it means censorship needs every builder.

**#25 Post-quantum migration** (gsr-projects/L2_IDEAS.md:91). Covenant-enforced,
slow, public, opt-out change of a pool's verification key or signature scheme.
*Relevance:* v1 and the draft have no migration (LIN/:445-447; REJECT-1 at
LIN/:271-273). A bridge needs an upgrade path for proof-system bugs and PQ, but
an upgrade leaf is a backdoor unless it is slow and every user can exit during
the notice period — so #25 depends on #13. Also: P2TR key paths with NUMS keys
are quantum-vulnerable (gsr-projects/README.md:188-193); BN254 Groth16 and BLS
are not PQ; STARK-first helps the verifier but not the output type.

**#27 Stateless rollup with a GSR bridge** (gsr-projects/L2_IDEAS.md:74).
Intmax2-style: an aggregator posts one root per block; each sender signs the
root after receiving its inclusion proof; users keep only their own data and
pass proofs to recipients; on-chain cost per active sender per block, not per
payment; Bitcoin verifies nothing per block; GSR is only the BTC bridge.
*Relevance:* minimal L1 footprint and no per-block proof, so the bridge only
verifies withdrawal proofs (balance proof over received transfers plus the
sender-signed roots). Trade-offs: user-held data violates seed-only recovery
unless backed up; aggregator censorship still needs #13; the bridge's withdrawal
verifier must check the root history it relies on (roots must be posted in a
way Script/proof can authenticate).

**Cross-cutting scorecard notes** (gsr-projects/L2_IDEAS.md:7-18): systemic
dimensions 51 soundness blast radius, 52 security-budget contribution, 53
fee-spike robustness (smallest balance worth exiting at 500 sat/vB); gate is
min(dims 1–5) ≥ 4. For v1 at 500 sat/vB, one ~85.6 kvB settlement costs ~0.43
BTC (derived), so per-user exits through the full verifier are uneconomic for
small balances; a prover-free escape path (#13) is needed for dimension 53.
