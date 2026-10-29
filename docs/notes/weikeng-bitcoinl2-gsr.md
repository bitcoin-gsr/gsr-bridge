# weikengchen/bitcoinl2-gsr: reader notes

Source: clone of weikengchen/bitcoinl2-gsr at `7f9d254` ("Follow gsr-full for all of tapscript v2 (P8)", 2026-09-30, author weikengchen). 15 commits, all dated 2026-09-28 to 09-30. Citations use `weikeng:<path>:<line>`. `design.md` and `dev-plan.md` are mostly in Chinese; the English renderings below are mine. I read the code and docs only. I built and ran nothing, so every number below is the repo's own figure.

**Status in one paragraph.** The vault (UTXO line), deposits (program a), lock/complete/timeout and withdrawals (program b) are implemented as tapscript v2 (0xc2) leaves and exercised in a local Rust+SQLite simulator. **The proof verifier is not implemented.** A completion is authorised by a *franker* placeholder: one BIP 340 key baked into P signs the whole completion (weikeng:vault/src/leaf.rs:378-382, weikeng:docs/verifier.md:218-228). **Multi-transaction STARK verification with hash-linked memory is a written proposal only** ("Proposed vault changes (not implemented yet)", weikeng:docs/verifier.md:189-190). There is no escape hatch, no forced exit, and no forced inclusion of L2 transactions.

---

## 1. Vault state UTXO

### 1.1 Output and script tree
- P is a P2TR with the BIP 341 NUMS internal key `50929b74…3ac0` (weikeng:gadgets/src/leaf.rs:14-19). All leaves are version 0xc2 (weikeng:gadgets/src/leaf.rs:9-12), laid out as a complete binary tree in order (weikeng:gadgets/src/leaf.rs:42-69).
- `V2Tree` rejects any leaf that contains an OP_SUCCESS opcode, and any leaf with a non-minimal push (weikeng:gadgets/src/leaf.rs:21-53). This matters because `script!` encodes 0x81 as OP_1NEGATE, which is OP_SUCCESS in v2, so `push_u64(129)` pushes `81 00` (weikeng:docs/dev-plan.md:313-315).
- The tree has 8 leaves, one per transaction kind: Plain, Fold(1..4), Lock, Complete, Timeout (weikeng:vault/src/tx.rs:97-105). Each leaf enforces the whole protocol (spec ENV-2) for its template (weikeng:vault/src/leaf.rs:1-2, 131-177).
- Templates (weikeng:vault/src/leaf.rs:131-168, weikeng:docs/verifier.md:31-39):

| kind | inputs | outputs | vault value | nLockTime |
|---|---|---|---|---|
| plain | vault, fee | vault, change, caboose | unchanged | 0 |
| fold j=1..4 | vault, a×j, fee | vault, change, aggregator OP_RETURN, caboose | +Σa | 0 |
| lock | vault, fee | vault, change, caboose | +bond (≥B_min) | h |
| complete | vault, fee | vault, change, b(W), OP_RETURN `R‖H`, refund(bond), caboose | −W−bond | 0 |
| timeout | vault, fee | vault, change, caboose | unchanged | ≥ h+N |

- Format rules: nVersion 2, nSequence 0xfffffffd on every input, vault at in0 spending vout 0, every other input native segwit and ≠ P, change native segwit and ≠ P (weikeng:vault/src/leaf.rs:19-24, 207-237).

### 1.2 State encoding (caboose)
- **The caboose is a bare OP_RETURN as the last output.** It is `6a 24 ‖ SHA256(S) ‖ LE32(r)` (38-byte spk) with value 0 (weikeng:vault/src/state.rs:168-174). This deviates from the spec's P2WSH wrapper so that no unprunable UTXO is created (weikeng:docs/design.md:78-80). Since OP_TX, r = 0 and nothing is ground (weikeng:vault/src/tx.rs:262-265, weikeng:docs/design.md:481).
- **Envelope S** = `"UTXOLIN" ‖ 01 ‖ phase ‖ [genesis_id 32] ‖ app_root 32`. It is 41 B in phase GENESIS (0x00) and 73 B in phase ACTIVE (0x01) (weikeng:vault/src/state.rs:8-11, 27-58).
- **app_root = SHA256(A).** A is the application state (weikeng:vault/src/state.rs:112-154, weikeng:docs/verifier.md:45-49):
  - NORMAL, 77 B: `acc(32) ‖ 00 ‖ l2_root(32) ‖ LE64(B_min) ‖ LE32(N)`
  - VERIFYING, 153 B: the NORMAL fields with mode byte `01`, followed by `LE32(h) ‖ LE64(bond) ‖ locker_L2_addr(32) ‖ SHA256(refund spk)(32)`
  - Field offsets: MODE 32, L2_ROOT 33, B_MIN 65, N 73, HEIGHT 77, BOND 81, LOCKER 89, REFUND_HASH 121 (weikeng:vault/src/state.rs:113-122).
- **The leaf builds the new state itself, and the caboose must commit to it.** Only fields the initiator may choose come in as hints (the lock data; the completion's l2_root′ and params). This is spec deviation #4, and it makes spec case E04 impossible by construction (weikeng:docs/design.md:83-85, weikeng:vault/src/leaf.rs:189-195, 455-464).

### 1.3 Identity
- **L = txid(T0)**, the genesis transaction's txid in internal byte order. T0 has state GENESIS; T1 writes the id; every later transition keeps it byte for byte (weikeng:docs/design.md:49-50).
- **Two-generation backtrace.** The spending transaction is X, its parent is T, and the grandparent is Q, the transaction that created the output spent by T.in0.
  - T is passed in whole as a witness blob. It is parsed canonically (at most 8 inputs and 8 outputs, empty scriptSigs, one-byte script lengths, every sequence equal to SEQUENCE, P forbidden in any output other than out0). HASH256 of the blob must equal X.in0's prevout txid, and T.out0 must equal Spent(X,0) (weikeng:vault/src/leaf.rs:268-283, weikeng:gadgets/src/parse.rs:60-188).
  - The old S is opened against T's caboose (weikeng:vault/src/leaf.rs:285-308).
  - Q is parsed, checked against T.in0's txid, and `Q.out[k].spk` is read (weikeng:vault/src/leaf.rs:424-431).
  - The branch is chosen by whether `Q.out[k].spk == P`. Continuation requires k = 0, phase ACTIVE and id kept. Genesis requires T to have exactly 1 input, phase GENESIS, and id = txid(T) (weikeng:vault/src/leaf.rs:433-453).
- **Why a counterfeit fails.** A copied ACTIVE caboose on a fresh P output is routed to the genesis branch, which requires GENESIS. A copied GENESIS state just starts a new line with its own id (weikeng:docs/design.md:59). Tests cover this (weikeng:vault/tests/identity.rs:52-82, 229-241).
- **Reflection bounds.** T and Q, including the genesis funding transaction, must have at most 8 inputs and 8 outputs, empty scriptSigs, and every output script shorter than 253 B (weikeng:docs/design.md:71-74, weikeng:vault/src/leaf.rs:18-20).
- **The genesis branch does not check A0's contents.** acc_0, l2_root, B_min and N are fixed by the deployer, committed through the caboose of T0, and so bound to L. Observers must check T0 off chain (spec §12.1).

### 1.4 Self-replication
- **P is not hardcoded.** The leaf reads its own prevout spk with OP_TX (`x.spk0`) and requires the out0 spk to equal it (weikeng:vault/src/leaf.rs:231-233). The program a and b addresses are baked in; the vault does not reference a, which avoids a cycle (weikeng:docs/design.md:122).
- **Exact shape.** Because OP_TX reads fields by position, every leaf first checks nVersion and the exact input and output counts (weikeng:gadgets/src/optx.rs:33-44). There is a test (weikeng:vault/tests/identity.rs:252-277).

### 1.5 OP_TX: opcode, branch, selectors
- **Branch.** OP_TX is opcode **0xbd** in tapscript v2 (weikeng:scriptexec/src/optx.rs:1, 21). It follows **jmoik/bitcoin `gsr-full` @ `d2799052604e` (short `d279905`)**, `src/script/op_tx.cpp`. All 76 vectors in `op_tx.json` pass (weikeng:README.md:30-35, weikeng:docs/dev-plan.md:251-263).
  - The 6-byte selector differs from Rusty Russell's v0.1.0 draft text (weikeng:docs/design.md:21).
  - The rest of tapscript v2 (BIP 440/441 costs) was moved from `gsr-inquisition` @ `8384b7a` to `gsr-full` in P8 (weikeng:docs/dev-plan.md:290-312).
  - **Not implemented** (they stay OP_SUCCESS): OP_DEFINE, OP_INVOKE, OP_TWEAKADD, OP_MULTI, **OP_CHECKSIGFROMSTACK** and OP_BYTEREV (weikeng:README.md:33-35).
- **Selector layout** (weikeng:scriptexec/src/optx.rs:9-13, 29-68, 144-169): `[ver=0, globals, context, in_scope<<4 | out_scope, in_fields, out_fields]`.
  - A non-zero version byte means immediate success. Selectors must therefore always be script constants and never come from the witness (weikeng:gadgets/src/optx.rs:4-5, weikeng:scriptexec/src/optx.rs:293-295).
  - Scopes: NONE 0, CURRENT 1, ALL 2, SINGLE 3, RANGE 4. SINGLE and RANGE take their operands from the stack.
  - Globals: COLLATE 0x01, VERSION 0x02, LOCKTIME 0x04, WEIGHT 0x08, IN_COUNT 0x10, IN_AMOUNT 0x20, OUT_COUNT 0x40, OUT_AMOUNT 0x80.
  - Input fields: TXID 0x01, VOUT 0x02, AMOUNT 0x04, SPK 0x08, SCRIPTSIG 0x10, SEQ 0x20, WIT_COUNT 0x40, WIT_ITEMS 0x80.
  - Output fields: AMOUNT 0x01, SPK 0x02.
  - Context: INPUT_INDEX 0x01, ANNEX 0x02, TAPSCRIPT 0x04, LEAF_HASH 0x08, CONTROL_BLOCK 0x10, INTERNAL_KEY 0x20, TAPTREE_ROOT 0x40, CODESEP 0x80.
- **Selectors the code uses** (weikeng:gadgets/src/optx.rs:11-82, weikeng:vault/src/program_b.rs:56-65). The bytes are my derivation from the constants:

| use | selector bytes |
|---|---|
| shape check (COLLATE, VERSION, IN_COUNT, OUT_COUNT); result compared to `LE32(2)‖LE32(n)‖LE32(m)` | `00 53 00 00 00 00` |
| current input index | `00 01 01 00 00 00` |
| per input i, SINGLE: outpoint (txid+vout) | `00 01 00 30 03 00` |
| per input i, SINGLE: amount | `00 01 00 30 04 00` |
| per input i, SINGLE: spk | `00 01 00 30 08 00` |
| per input i, SINGLE: sequence | `00 01 00 30 20 00` |
| per output j, SINGLE: amount+spk (a serialized output) | `00 01 00 03 00 03` |
| locktime | `00 05 00 00 00 00` |
| program b: all outputs (the sha_outputs preimage) | `00 01 00 02 00 03` |
| program b: input count | `00 11 00 00 00 00` |
| program b: CURRENT input fields | `00 01 00 10 {03,04,08} 00` |

  `TxFieldsGadget` reproduces exactly the serialized fields the old SIGHASH_ALL gadget produced (weikeng:docs/dev-plan.md:265-269).
- **OP_TX cost.** 1,250 fixed plus 3 per output byte, plus 48 per item for total-amount globals (weikeng:scriptexec/src/optx.rs:23-27, 435). Each covenant input saves the 500,000-varops CHECKSIG that the Schnorr trick needed (weikeng:docs/dev-plan.md:287-288).
- **Parent and grandparent are still reflected by hashing witness blobs.** OP_TX only supplies the outpoint txids to compare against (weikeng:docs/design.md:21).

---

## 2. Deposits (program a): proof-free folding

### 2.1 Address and leaves
- **a_L bakes in L and P.** It is a P2TR with NUMS key and 7 leaves: merge j = 2..4 and fold j = 1..4 (weikeng:vault/src/program_a.rs:1-13, 189-197).
- **a carries no data and reflects no transaction.** It reads only the spending transaction with OP_TX and may run at any input position. Its index comes from OP_TX CURRENT_INPUT_INDEX and `self` = the spk at that index (weikeng:vault/src/program_a.rs:102-111).

### 2.2 Deposit transaction (an L2 rule, not enforced on L1)
- **Format.** At most 8 inputs, all with empty scriptSigs. Outputs exactly `[a_L(v), OP_RETURN PUSHBYTES_36 <"L2D\x01" ‖ recipient32>, optional native segwit change]` (weikeng:vault/src/program_a.rs:33-36, 228-240, weikeng:docs/verifier.md:110-119). The non-witness part is at most about 470 B, i.e. at most 8 SHA256 blocks per deposit (weikeng:docs/design.md:158-164).
- **Nothing validates the output at creation.** A missing or malformed deposit is unattributed: the funds stay in the vault and the user cannot get them back (weikeng:docs/design.md:127, 164).

### 2.3 Merge (any number of levels)
- **Inputs and outputs.** Inputs `[a×j, fee]`, outputs `[a_L(Σ), change, aggregator OP_RETURN]` (weikeng:vault/src/program_a.rs:6-9).
- **Each a input checks** (weikeng:vault/src/program_a.rs:112-147):
  - exactly the template's a positions spend a_L, and the fee input does not;
  - out0 = a_L with value exactly Σ;
  - no other output is a_L;
  - out1 is native segwit, so a merge can never carry the deposit tag (weikeng:docs/design.md:165-168);
  - the fee input is native segwit (+61 B per merge leaf).
- **The aggregator OP_RETURN is not checked.** It carries the aggregator's L2 address for L1-fee reimbursement on L2.

### 2.4 Fold
- **Inputs and outputs.** Inputs `[vault, a×j, fee]`, outputs `[vault, change, aggregator OP_RETURN, caboose]`.
- **Each a input checks** (weikeng:vault/src/program_a.rs:148-169):
  - in0's spk == P;
  - out0 − in0 == Σa;
  - S′ (a 73 B hint) hashes to the caboose hash;
  - S′'s header == `MAGIC‖01‖ACTIVE‖L`.
  
  A clone vault (same P, different id) therefore cannot collect a_L funds (weikeng:vault/tests/deposit.rs:170-217).
- **The vault's fold leaf** checks new value == old value + Σ inputs[1..j]. It also checks out2's spk has 0x6a at byte index 1 and differs from the caboose spk (weikeng:vault/src/leaf.rs:238-247, 333-342).
- **The vault cannot recognise a_L.** That would need EC operations to compute a taproot address. The vault therefore treats deposit inputs as generic inflows, and the SNARK decides attribution (weikeng:docs/design.md:175). With no a_L input at all, the vault's fold leaf alone accepts any native segwit inputs; they are unattributed donations (weikeng:docs/verifier.md:131-133).

### 2.5 History accumulator
- **Rule.** Every vault transition X with parent T sets `acc(X) = SHA256(acc(T) ‖ txid(T))` (weikeng:vault/src/state.rs:160-165, weikeng:vault/src/leaf.rs:324-328). The rule is almost free because txid(T) is already computed for the backtrace (weikeng:docs/design.md:109-110).
- **Lag.** A fold Xn enters acc only at Xn+1 (weikeng:docs/design.md:89-96). acc_0 is set by the deployer (weikeng:docs/design.md:112).
- **Circuit trace path.** acc → vault transactions → fold inputs' outpoints → merges → deposits, all from non-witness data (weikeng:docs/design.md:96, weikeng:docs/verifier.md:99-108).
- **Classification** (`ProgramA::classify`, weikeng:vault/src/program_a.rs:242-265, weikeng:docs/verifier.md:121-135):
  - If out1 carries the tag, the transaction is a deposit. It is credited only if vout = 0 and it is in the deposit format.
  - Otherwise it must fit the merge template: vout = 0, 2–4 a inputs plus a fee input, exactly 3 outputs, out0 = a_L, out1 native segwit. Then trace each a input.
  - Anything else is unattributed.
- **Exactly-once credit.** The L2 state records `acc_synced`. Each proof processes the vault transactions from acc_synced to acc′ and stores acc′, so consecutive proofs cover adjacent, non-overlapping history (weikeng:docs/verifier.md:84-97, weikeng:docs/design.md:317-320).
- **Forced inclusion of deposits.** Once a fold is in acc, the next proof must process it (weikeng:docs/design.md:181).

### 2.6 Refunds, griefing, fees
- **Refund path: none.** This was decided on 2026-09-28. Merges and folds are permissionless, and failures were deferred to an escape hatch that was never built (weikeng:docs/design.md:179-182).
- **Accepted griefing.** An attacker can pay for a merge-lookalike transaction that forces the prover to hash large transactions behind it. The repo accepts this because the attacker pays (weikeng:docs/design.md:173).
- **Aggregator incentive.** The aggregator fronts L1 fees and is reimbursed on L2 at min(actual, reference fee rate × fixed byte quota). The reference rate would come from the SNARK verifying recent L1 headers and coinbases (option A), with an L1-tip record and a hard cap (weikeng:docs/design.md:183-209). **None of this is implemented** (weikeng:docs/verifier.md:175-178, 230-232; weikeng:docs/dev-plan.md:164).

---

## 3. Settlement: lock-and-bond mutex with timeout

### 3.1 Why a lock
- **Problem.** acc changes on every transition, and on-chain verification takes several transactions. Any concurrent move would invalidate a proof part-way through (weikeng:docs/design.md:328-329).
- **Choice.** Option A was chosen: freeze the vault while verifying (weikeng:docs/design.md:340, 464). Option B, verification on a separate chain with an acc checkpoint, an ancestor check and a withdrawal counter, was rejected (weikeng:docs/design.md:335-338).

### 3.2 Protocol, as implemented (weikeng:vault/src/leaf.rs:344-418, weikeng:docs/design.md:365-386)
1. **Lock (NORMAL → VERIFYING).**
   - **Who:** anyone. No signature is needed (weikeng:docs/design.md:355, 412).
   - **Hint:** a 72 B `LE64(bond) ‖ locker_L2_addr ‖ SHA256(refund spk)` (weikeng:vault/src/leaf.rs:346-347).
   - **Value:** the vault grows by exactly the bond, and the bond must be ≥ B_min from A (weikeng:vault/src/leaf.rs:349-356).
   - **h:** the lock's own nLockTime, which must be a block height (< 500,000,000). It is copied into the state (weikeng:vault/src/leaf.rs:209-214, 361-362). Consensus finality bounds h by the chain height, and setting h low only makes the lock time out sooner (weikeng:docs/design.md:377).
   - **No statement yet:** the lock commits to nothing about the proof, which is generated *after* the lock against the frozen acc (weikeng:docs/design.md:348-353).
2. **While VERIFYING, only Complete or Timeout is possible.** The other leaves fail the old-A length check, 77 vs 153 B (weikeng:vault/src/leaf.rs:312-323, weikeng:vault/tests/verify.rs:157-182). Deposits wait as a_L outputs.
3. **Complete (VERIFYING → NORMAL)** (weikeng:vault/src/leaf.rs:248-264, 366-403):
   - out2 must be the fixed `b_spk`;
   - out3 is a 67 B OP_RETURN `0x42 0x6a 0x40 ‖ R ‖ H`;
   - the DA data comes in as a witness element, and `SHA256(da ‖ 0^32) == H`;
   - **the franker's CHECKSIGVERIFY**;
   - new value + W + bond == old value;
   - out4 pays the bond to a spk whose SHA256 matches the recorded refund hash, and out4 ≠ P (a P there would freeze the vault, weikeng:docs/design.md:382);
   - a 44 B hint sets `l2_root′ ‖ B_min′ ‖ N′`.
   
   The fixed outputs `[vault, change, b(W), OP_RETURN(R‖H), refund, caboose]` are built in weikeng:vault/src/tx.rs:198-218.
4. **Timeout (VERIFYING → NORMAL)** (weikeng:vault/src/leaf.rs:404-418):
   - `OP_CLTV(h + N)`, read from A;
   - the vault value is unchanged, so **the bond is forfeited into the vault**;
   - l2_root and params are unchanged.
   - **Who:** anyone, paying the fee from their own input (weikeng:docs/design.md:411).
   - **Why CLTV, not CSV:** each step re-creates the vault UTXO, which would reset a CSV clock (weikeng:docs/design.md:346-347).

### 3.3 Parameters and money
- **B_min and N** live in A. Initial values come from genesis, and only a successful completion can change them via the proof (weikeng:docs/design.md:361-363).
  - Test values: B_min 10,000 sat, N 144 (weikeng:vault/tests/common/mod.rs:102-104); test bond 20,000 sat (weikeng:vault/tests/verify.rs:19-21); updated params 15,000 / 100 (weikeng:vault/tests/verify.rs:54-56).
  - **No production values are proposed.**
- **Fees.** Every lock, step and completion fee is paid by the locker from its own fee input, and the bond is never touched. On success the bond is refunded on L1 in full; L2 reimburses fees and pays a reward to the locker's L2 address (weikeng:docs/design.md:356-360, 409-412).
- **Third parties may finish someone else's verification** at their own cost, with the reward still going to the locker (weikeng:docs/design.md:332, 412).
- **A forfeited bond goes into the vault, and "L2 adjudicates".** The rule is left to the circuit (weikeng:docs/design.md:355, 359; weikeng:docs/verifier.md:177).

### 3.4 Griefing, wasted proofs, races (repo position, plus my notes)
- **Repo position:**
  - The only race is for the cheap lock transaction. If a fold front-runs it, rebuild on the new vault, so "no proof is wasted" (weikeng:docs/design.md:349).
  - The risk of locking without proving (stalling the vault for N blocks) is deterred only by bond forfeiture (weikeng:docs/design.md:354).
  - A proposed three-layer defence (compensation, cooldown M, harmless front-running) was explicitly rejected in favour of "bond + timeout + L1 refund only" (weikeng:docs/design.md:364).
- **My notes:**
  - **The griefing cost is B_min plus about 935 vB of fees per N blocks of freeze**, and a griefer can re-lock right after each timeout (re-lock after timeout is tested, weikeng:vault/tests/verify.rs:300-304). Whether the griefer loses the bond depends on unspecified L2 adjudication.
  - **The lock does not bind a prover or a statement.** With a real verifier, anyone with a valid proof for the frozen acc can complete it, so rival batches could race. The refund always goes to the recorded locker.
  - **At height ≥ h+N, completion and timeout race for the vault UTXO.** A completion delayed by congestion can lose the bond.
  - **Plain transitions need no authorisation in NORMAL mode.** Anyone can move the vault and churn acc for about 918 vB. This is harmless to proofs but adds mempool contention and pinning surface (via the change output's descendants). The repo does not analyse it.

---

## 4. Multi-transaction STARK verification with hash-linked memory

**Not implemented.** Only the single-step franker placeholder exists: "Placeholder only needs one step, so there is no 'verification step' transition yet" (weikeng:docs/design.md:384). The proposal (weikeng:docs/verifier.md:180-216):
- **Style.** It follows bitcoin-circle-stark: one verifier part per transaction, with intermediates carried in a hash-linked memory ("LDM"). Every value written or read is folded into a running hash, and the last part checks it (weikeng:docs/verifier.md:184-187).
- **Each part is a vault transition in VERIFYING mode,** so no new program identity or authentication of a "proof passed" output is needed (weikeng:docs/verifier.md:189-190; the authentication issue is noted at weikeng:docs/design.md:321).
- **State extension.** VERIFYING gains `LE32(pc) ‖ ldm(32) ‖ statement_hash(32)`, and the lock sets pc = 0 (weikeng:docs/verifier.md:192-193).
- **Step 1 absorbs the statement.** W, R, H, l2_root′ and the params enter as proof-bound values and their hash is stored. acc′ is the acc after the lock, which step 1 sees as its own new acc (weikeng:docs/verifier.md:194-197).
- **Step i** uses one tap leaf per part. It checks pc = i−1, opens the values it reads against ldm, and writes pc = i and the new ldm (weikeng:docs/verifier.md:198-200).
- **Completion** checks pc = last and the LDM, and checks that its outputs and new state match the statement hash (weikeng:docs/verifier.md:201-202). The proof data (commitments, decommitments, FRI layers) goes in as hints in the step witnesses (weikeng:docs/verifier.md:203-204).
- **Submission.** Given the proof, every step is determined up to its fee input, so the whole chain can be pre-built and broadcast together (weikeng:docs/verifier.md:206-207).
  - Limits: 25 unconfirmed ancestors; 400,000 WU per transaction (standard); varops budget = weight × 10,000 (weikeng:docs/verifier.md:207-209).
- **Sizing (estimates, not measurements):**
  - bitcoin-circle-stark's Plonk verifier is 72 parts and 3.31 MB of script with 8-bit table multiplication, versus 414 KB (12.5%) with native 64-bit MUL/MOD, which GSR provides. The doc concludes "a handful of steps" (weikeng:docs/verifier.md:211-216).
  - design.md gives "2–3 transactions, ≈0.7M WU (extrapolated from op-mulmod), one block". The OP_CAT-only chain is 72 transactions (≈3.58M WU), exceeding the 25-ancestor limit, so it needs ≥ 3 blocks (weikeng:docs/design.md:321, 387).
  - Note the inconsistency: 3.58M WU in design.md vs 3.31 MB of script in verifier.md.
  - N must cover proof generation plus all steps (weikeng:docs/verifier.md:215-216).
- **If the chain is interrupted:**
  - Progress (pc, ldm) persists in the caboose, and anyone can continue, since the steps are deterministic given the proof (weikeng:docs/design.md:332). That assumes the remaining proof data is available to them; withholding it stalls the vault until the timeout, when the bond is forfeited.
  - With chunked DA, a "publish a chunk" transition would advance an expected hash e from H to 0^32 before completion (weikeng:docs/design.md:294-298).
- **Per-step overhead (my inference).** Every step pays the full vault backtrace: about 900+ vB of witness and leaf, and about 1.57M varops for the vault logic alone (§7).
- **CSFS is not implemented.** That is why the placeholder must sign the whole transaction (weikeng:docs/verifier.md:224-226).

---

## 5. Withdrawals: split tree (program b)

- **b_spk is baked into P.** The completion pays W to b at out2, followed by `OP_RETURN PUSHBYTES_64 <R‖H>` at out3 (weikeng:vault/src/leaf.rs:248-259).
- **Node commitment R = SHA256 of the serialized outputs of the transaction that splits the node** (its sha_outputs). The b leaf reads all outputs with OP_TX, hashes them and compares with R. This pins every output, and because a split has exactly one input, it also pins the fee (weikeng:vault/src/program_b.rs:1-17, 56-77).
- **Two leaves** (weikeng:vault/src/program_b.rs:79-155):
  - **root** spends the completion's b. It parses the parent with the 8/8 parser and reads R from the next output, which must be 75 B with the `42 6a 40` prefix. About 1.1 KB in the Schnorr-trick era (weikeng:docs/design.md:248).
  - **internal** spends a split's b. The parent comes in pieces `head(47) ‖ pre(43·vout) ‖ own(43) ‖ data(43) ‖ tail`. The head is checked for 1 input, an empty scriptSig and an output count < 0xfd; `own` must equal the spent input's amount‖spk; `data` must be `0×8 ‖ 22 6a 20 ‖ R`; the concatenated pieces must HASH256 to the outpoint txid. No parsing is needed: 421 B before OP_TX, **163 B after** (weikeng:docs/dev-plan.md:285).
- **Canonical layout** (weikeng:vault/src/program_b.rs:184-229, weikeng:docs/verifier.md:137-150):
  - leaves are chunks of k payouts;
  - an internal node's outputs are `[b(V1), D1, b(V2), D2, …]` with `D = OP_RETURN PUSHBYTES_32 <R_i>`, every item 43 B;
  - V = Σ outputs + f;
  - the root's (R, V) is (R, W);
  - k ≤ 126, so the output count stays < 253 (weikeng:vault/src/program_b.rs:44-45);
  - k and f are circuit parameters.
- **b has no identity check.** A fake b only spends its creator's money, and b never merges (weikeng:docs/design.md:255). A tree with a wrong layout is unspendable but cannot be stolen (weikeng:docs/design.md:250).
- **Fees.** The fee is a fixed f per split, a builder parameter (500 sat in tests, weikeng:vault/tests/withdraw.rs:16-18). It is meant to become reference fee rate × size. **There is no P2A anchor yet** (weikeng:docs/design.md:251, 256; weikeng:docs/dev-plan.md:190-192). My note: internal splits have only b and OP_RETURN outputs, so they cannot be CPFP'd until the anchor exists.
- **Cost:**
  - 256 payouts at fan-out 16: 17 splits, 18,946 vB in total, 74 vB per payout (31 vB of which is the payout output itself); root split 1,842 vB, leaf split 1,069 vB. These are Schnorr-trick figures (weikeng:docs/design.md:253).
  - With OP_TX: **67 vB per payout** (weikeng:docs/dev-plan.md:284).
  - Test: weikeng:vault/tests/withdraw.rs:105-130.
- **Policy.** Internal splits carry several OP_RETURNs, which is standard since Core v30. 0xc2 relay policy is undefined (weikeng:docs/design.md:254).

---

## 6. Escape hatch, freeze, DA, trust, gaps

- **Escape hatch / forced exit: none.**
  - Spec LIN-3 forbids termination (weikeng:docs/spec/utxo-linearization-v0.1.0-en/bip-utxo-linearization.md:185, weikeng:docs/design.md:388).
  - The analysis: decentralisation plus permissionless proving removes "operator disappears". It does not fix DA loss (needs on-chain DA), censorship (needs forced inclusion), or circuit/verifier bugs (needs upgrade or escape) (weikeng:docs/design.md:389-394).
  - User decisions: censorship is left to decentralisation, with no forced inclusion for L2 transactions; the escape hatch "leans toward not doing it" (weikeng:docs/design.md:395-399, 461).
  - **Deposits are not refundable**, so every failure mode leaves funds stuck in the vault.
- **DA** (weikeng:vault/src/da.rs:1-111, weikeng:docs/verifier.md:152-173, weikeng:docs/design.md:275-298):
  - **Content:** `Vec<TxOut>` withdrawals ‖ new accounts (count + 32 B addresses) ‖ changed accounts (count + per account: index delta, balance, nonce, as minimal CompactSize). A changed account usually costs 5–9 B. Deposits are not republished.
  - **Where:** the completion's witness. `H = SHA256(data ‖ 0^32)`, defined as a chunkable hash chain with a binding argument (weikeng:vault/src/da.rs:13-22).
  - **Capacity:** about 390,000 B per standard transaction (weikeng:docs/design.md:293).
  - **Effect:** state advance and data publication are the same event (weikeng:docs/design.md:292). Chunked publication is deferred.
- **Account model.** Address + balance + nonce in an indexed Merkle tree with root l2_root. **The vault treats l2_root as opaque, and the tree is not defined in the repo** ("L2 abstracted", weikeng:docs/design.md:277-284, 310; weikeng:docs/dev-plan.md:217-219).
- **Trust today:**
  - **The franker key is fully trusted for safety.** It signs any completion (SIGHASH_DEFAULT over all inputs and outputs), so it could pay the whole vault to a b tree of its choosing. Its off-chain checks cover only DA canonicality, H, and that (R, W) derive from the withdrawal list. **The L2 transition itself is "taken as given"** (weikeng:vault/src/verifier.rs:102-114, weikeng:docs/design.md:311-315).
  - The genesis parameters must be checked off chain.
  - The simulator was cross-checked against reference JSON vectors only. The plan to compare against a real node (P6) was cancelled (weikeng:docs/dev-plan.md:321-324).
- **Repo TODOs and gaps:**
  - the real verifier and multi-step transitions;
  - L1-tip recording and the reference fee rate;
  - rewards and reimbursement rules;
  - forfeited-bond adjudication;
  - chunked DA;
  - P2A anchors and dynamic split fees;
  - the remaining V-group cases from `verification-cases.md`;
  - CSFS and the other gsr-full opcodes;
  - 0xc2 relay policy (the design assumes signets allow large witness elements, weikeng:docs/design.md:23, 274).
  
  Sources: weikeng:docs/dev-plan.md:159-165, 190-192, 216-219; weikeng:docs/verifier.md:230-236.
- **Minor (my note).** `Franker::check` refuses an empty withdrawal list (weikeng:vault/src/verifier.rs:109). Under the placeholder, l2_root cannot advance without at least one withdrawal.

### 6.1 Possible vault-bricking bugs (my analysis, not in the repo, unverified by execution)
Every vault leaf re-parses the parent T with `parse_tx`, which **requires every output script length to fit in one compact-size byte** (`_slen < 0xfd`, weikeng:gadgets/src/parse.rs:125-135). Two vault outputs are not length-checked:
1. **Fold out2 (the aggregator OP_RETURN).**
   - The check reads byte index 1 of the *compact-size-prefixed* spk and requires 0x6a (weikeng:vault/src/leaf.rs:239-244). For a script of 253 B or more, the prefix is `fd LL HH` and index 1 is the low length byte. Any 253–65,535 B script whose length ≡ 0x6a mod 256 (362, 618, …) passes, e.g. a real 362 B OP_RETURN, which is standard under Core v30's 100 KB datacarrier default (weikeng:docs/design.md:31).
   - Folds are permissionless. If no a_L input is present, the vault's fold leaf alone suffices, with any native segwit "deposit" input. The fold confirms, and then **every** leaf's parse of it fails at `_slen < 0xfd`. The vault UTXO and all funds would be frozen permanently.
2. **Completion out4 (the bond refund).**
   - Only `≠ P` and the hash are checked (weikeng:vault/src/leaf.rs:260-263, 392-398). The refund spk is chosen freely at lock time.
   - A refund spk of 253 B or more makes the completion valid, though non-standard, but unparseable by the next transition. It also makes the root b unspendable, because the root b leaf parses the completion with the same parser (weikeng:vault/src/program_b.rs:85-88).
   - With a permissionless real verifier, a locker who can produce a proof could brick the vault on purpose. The repo guards the `refund == P` case (weikeng:docs/design.md:382) but not this one.
   
**Fixes:** require out2 to be `0x6a` with a length byte < 0xfd, or a fixed size. Require the refund spk to be native segwit (as the change output already must be) or length-bounded at lock time.

---

## 7. Measurements and how they were produced

- **Method.** `cargo test` in a local simulator: Rust + SQLite, derived from Bitcoin-Wildlife-Sanctuary/bitcoin-simulator `16b73cf` and rust-bitcoin-scriptexec `fac1401` (weikeng:README.md:20-35).
  - Execution follows gsr-full semantics and costs.
  - The varops budget is `weight × 10,000`, shared by all inputs (weikeng:scriptexec/src/v2.rs:31, 66-68; weikeng:simulator/src/database.rs:271-279), and it is enforced (weikeng:scriptexec/src/exec_v2.rs:37-43).
  - Standard weight limit: 400,000 (weikeng:simulator/src/policy.rs:14).
  - nLockTime finality is simulated (`set_height`, weikeng:docs/dev-plan.md:132).
  - Sizes come from `eprintln!` of rust-bitcoin `weight()`/`vsize()` in tests (weikeng:vault/tests/identity.rs:33-38, weikeng:vault/tests/deposit.rs:24, 97, weikeng:vault/tests/verify.rs:95, 101, 295, weikeng:vault/tests/withdraw.rs:92, 123-129).
  - **No test prints varops.** The P8 varops figures come from the dev plan only.
- **Conformance.** 114 restored-op cases, 124 varops cases and 76 OP_TX vectors from gsr-full `d279905` all pass (weikeng:docs/dev-plan.md:308-309, weikeng:scriptexec/tests/data/README.md:1-9). Workspace: **62 tests pass** (weikeng:docs/dev-plan.md:274, 319).
- **Sizes with OP_TX (current), versus the Schnorr trick** (weikeng:docs/dev-plan.md:276-285):

| item | Schnorr trick | OP_TX |
|---|---|---|
| plain transition | 1,076 vB | **918 vB** |
| lock / completion (~100 B DA) / timeout | 1,093 / 1,396 / 1,098 | **935 / 1,191 / 940 vB** |
| fold of 1 / 2 / 3 / 4 | 1,560 / 2,106 / 2,726 / 3,383 | **1,168 / 1,438 / 1,732 / 2,011 vB** |
| merge of 2 / 3 / 4 | 865 / 1,315 / 1,841 | **493 / 683 / 896 vB** |
| per payout (256, k=16) | 74 | **67 vB** |
| vault leaf (plain) / a leaf (merge 2) / b leaf (internal) | 2,269 / 615 / 421 B | **1,996 / 319 / 163 B** |

- **Varops** (P8, gsr-full costs, weikeng:docs/dev-plan.md:316-318):
  - a plain transition's vault input uses **1.57M of a 36.3M budget (4.3%)**, which implies about 3,630 WU;
  - in a fold of 4, the vault input uses 2.4% and each a input 0.5%.
  - Per-opcode costs: 1,250 by default; 3,000 for MUL, DIV, MOD, RIPEMD160, SHA1, HASH256, the comparisons and the shifts; 4,000 for HASH160; plus 3 per pushed byte; hashing 50 per byte; a signature check 500,000 (weikeng:docs/dev-plan.md:295-303, weikeng:scriptexec/src/v2.rs:24-37).
  - Older figures: P4a transition 4,307 WU / 1,077 vB / ~640k varops (weikeng:docs/dev-plan.md:95); 2-in-2-out Schnorr-trick spend ~530k varops (weikeng:docs/dev-plan.md:76). These came before the gsr-full fixed opcode costs, hence lower.
- **Parser size.** `parse_tx(8, 8)` is 891 B (weikeng:docs/dev-plan.md:83).

---

## 8. Relevance to a GSR trustless bridge (takeaways)
- **Validates:**
  - UTXO-line identity with a two-generation backtrace and a bare OP_RETURN caboose, at about 0.9 kvB per transition and about 4% of the varops budget under OP_TX;
  - proof-free deposit folding with a txid-chain accumulator, where the circuit re-derives deposits from non-witness data;
  - a sha_outputs-pinned split tree at about 67 vB per payout;
  - lock-first-then-prove as a mutex that avoids wasted proofs.
- **Does not validate** the hard part of a trustless bridge: on-chain proof verification (franker = one trusted key), multi-transaction LDM verification (spec text only), any exit path under liveness failure, and forced inclusion of withdrawals.
- **Open design costs:**
  - Every LDM step re-pays the vault backtrace.
  - The lock is unbound, so rival provers can race and griefers can stall the vault for N blocks per B_min.
  - Without CSFS, any signature-based oracle must sign the whole transaction.
  - Watch the output-length bricking issue (§6.1) in any design that re-parses parents with one-byte compact sizes.
