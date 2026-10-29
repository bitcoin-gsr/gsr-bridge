# GSR BIPs: constants and semantics for script design and cost estimation

Sources read in full: `bips/bip-0440.md` (v0.3.0), `bips/bip-0441.md` (v0.3.0),
`bips/bip-unknown-extended-primitives.md` (v0.1.0),
`bips/bip-unknown-reusable-macros.md` (v0.1.0),
`bips/bip-unknown-field-arithmetic.md` (draft v0.1), `bips/bip-0441/README.md`;
OP_TX sections of `bips/bip-unknown-optx.md` (v0.2.0); constants in
`bips/bip-0441/evaluator.py`. Node: `core/gsr/gsr-net/src/` (HEAD `46a5634405`).
Paths below are relative to `/Users/julian/Code/bitcoin/`. `IC` =
`core/gsr/gsr-net/src/script/interpreter.cpp`.

---

## 0. Units

- Budget rate: **10,000 varops per weight unit (WU)**, so 1 vB = 40,000 varops.
  Sources: bip-0440.md:58, `core/gsr/gsr-net/src/script/varops.h:196-202`.
- One `SIGCHECK` = 500,000 varops = 50 WU, the BIP 342 rate per signature
  (bip-0440.md:103-106, varops.h:65, static_assert at varops.h:205).
- Largest standard tx: 400,000 WU, so at most **4.0e9 varops**. Largest block:
  4.0e10 varops (bip-0440.md:97).
- A TRUC (v3) tx is capped at 10,000 vB = 40,000 WU, so at most **4.0e8
  varops**. A TRUC child is capped at 1,000 vB, so 4.0e7 (truc_policy.h:30-34).

---

## 1. BIP 440: varops budget

### 1.1 Budget formula (per transaction, shared by its inputs)

- budget = 10,000 × (tx weight − weight of excluded inputs)
  − 500,000 × (number of funding Taproot script-path inputs).
  Sources: bip-0440.md:58-70, IC:3051-3080.
- **Excluded inputs** neither fund nor use the budget (bip-0440.md:59-65,
  IC:3022-3049 `GetVaropsFunding`):
  - legacy inputs;
  - witness v0 inputs, native or P2SH-wrapped;
  - Taproot key-path spends;
  - Tapleaf 0xC0 script-path spends.
- **Funding inputs** are 0xC2 leaves, unknown leaf versions and unknown witness
  versions. Each funding *Taproot script-path* input pays one SIGCHECK for its
  BIP 341 commitment check (bip-0440.md:69-70, IC:3043-3048, 3077-3080).
- An input's weight is 4 × (outpoint + scriptSig + sequence, CompactSizes
  included) + the serialized witness stack (bip-0440.md:67). The implementation
  subtracts exactly this for an excluded input (IC:3065-3068).
- The tx header, segwit marker and flag, counts and **all outputs fund the
  budget**: the code starts from `GetTransactionWeight(tx)` (IC:3063). So OP_RETURN
  outputs or witness padding raise the budget.
- The budget is 0, and nothing is computed, for a tx with no 0xC2 input (IC:3053-3058).
- It is transaction-wide, not per input. The tx is invalid if total charges
  exceed the budget, whatever the input order (bip-0440.md:74-78). Parallel
  checking uses a per-script `Meter`, checked against the budget that remained
  when the script started and deducted once at its end (varops.h:161-192).
- The witness stack itself costs no varops: initial stack items are funded by
  their weight (IC:1370).
- Instructions skipped in an inactive branch are free, except
  OP_IF/NOTIF/ELSE/ENDIF, which pay BASE (IC:1391-1394, bip-0440.md:228-230).
- Charge timing:
  - Linear operations may be charged after execution.
  - Superlinear operations (MUL/DIV/MOD), signature checks, and operations whose
    output size depends on an operand's value (UPSHIFT) are charged before
    (bip-0440.md:80-83).

### 1.2 Cost primitives (exact, bip-0440.md:115-168 = varops.h:18-71 = evaluator.py:45-89)

| Primitive | Cost |
|---|---|
| `W(n)` | `8*ceil(n/8)` (word span) |
| `H(n)` | `64*ceil((n+9)/64)`; code: `(n+72)/64*64` (varops.h:60), the same value |
| `BASE` | 300 |
| `READ(n)` | 350 + 2 W(n) |
| `WRITE(n)` | 800 + 7 W(n) |
| `ARITH(n)` | 200 + 3 W(n) |
| `MOVE(k)` | 200 + 23 k |
| `MUL(n,m)` (n ≥ m) | 700 + W(n) + 18 W(m) + W(n) W(m) |
| `Q(n,m)` | max(0, W(n) − W(m)) |
| `DIV(n,m)` | 1150 + 60 Q + 11 W(m) + Q W(m) |
| `HASH(n)` | 50 + 40 H(n) (SHA256, RIPEMD160, SHA1; an empty message is 1 block) |
| `SIGCHECK` | 500,000 (also charged for a pubkey tweak, i.e. any EC operation) |
| `OP_TX_SELECT(k)` | 1550 + 620 k (OP_TX draft, bip-unknown-optx.md:204-213, varops.h:71) |

Composition rule (bip-0440.md:172-185):
`BASE + READ(len) per numeric operand + computation + WRITE(len) per produced value`.

- A value is produced when its bytes are copied or newly built, or when the
  result can be longer than its operand.
- An in-place result that can never grow pays no WRITE.
- A literal push of n bytes costs `BASE + WRITE(n)`. OP_1..OP_16 cost
  `BASE + WRITE(1)` = 1,156.

### 1.3 Per-opcode formulas (bip-0440.md:196-431, bip-0441.md:161-453)

Control and stack:
- VERIFY: B+READ(a)
- EQUAL: B+WRITE(res)+[READ(a) if len(A)=len(B)]
- EQUALVERIFY: B+[READ(a) if lengths equal]
- IF/NOTIF/ELSE/ENDIF/NOP/CODESEPARATOR: B
- DUP: B+WRITE(a)
- 2DUP / 3DUP / 2OVER: B + a WRITE per copied element
- OVER: B+WRITE(b)
- PICK: B+READ(n)+WRITE(picked)
- ROLL: B+READ(n)+MOVE(value(n)+1)
- TUCK: B+WRITE(a)+MOVE(2)
- DROP, 2DROP: B
- NIP, SWAP: B+MOVE(2)
- ROT: B+MOVE(3)
- 2SWAP: B+MOVE(4)
- 2ROT: B+MOVE(6)
- TOALTSTACK, FROMALTSTACK: B+MOVE(1)
- DEPTH, SIZE: B+WRITE(res)

Comparison:
- BOOLAND, BOOLOR, NUMEQUAL, NUMNOTEQUAL, LESSTHAN, GREATERTHAN,
  LESSTHANOREQUAL, GREATERTHANOREQUAL: B+READ(a)+READ(b)+WRITE(res)
- NUMEQUALVERIFY: B+READ(a)+READ(b)
- MIN, MAX: B+READ(a)+READ(b)
- WITHIN: B+READ(a)+READ(b)+2·READ(c)+WRITE(res)

Hashes:
- SHA256: B+HASH(n)+WRITE(32)
- HASH256: B+HASH(n)+HASH(32)+WRITE(32)
- HASH160: B+HASH(n)+HASH(32)+WRITE(20)
- RIPEMD160 and SHA1: B+HASH(n)+WRITE(20). The operand must be ≤ 520 bytes or
  the script fails (bip-0441.md:371, IC:2006-2008).

Splice, bit and arithmetic (BIP 441; `[A B]` means B on top):
- CAT: B+WRITE(len A + len B)
- SUBSTR `[A BEGIN LEN]`: B+READ(BEGIN)+READ(LEN)+ARITH(len result)
- LEFT: B+READ(OFFSET) (truncation is free)
- RIGHT: B+READ(OFFSET)+ARITH(len result)
- INVERT: B+READ(a)+ARITH(a)
- AND, OR, XOR: B+READ(a)+READ(b)+ARITH(max)
- UPSHIFT (byte 0x98, named OP_LSHIFT in code): B+READ(A)+READ(BITS)+ARITH(A)+WRITE(result),
  charged before the shift
- DOWNSHIFT (0x99, OP_RSHIFT): B+READ(A)+READ(BITS)+ARITH(A)
- 2MUL: B+READ+ARITH+WRITE(res)
- 2DIV: B+READ+ARITH
- ADD: B+READ(a)+READ(b)+ARITH(max)+WRITE(res)
- 1ADD: B+READ+ARITH+WRITE(res)
- SUB: B+READ(a)+READ(b)+ARITH(max), no WRITE
- 1SUB: B+READ+ARITH
- MUL: B+READ(a)+READ(b)+MUL(n,m)+WRITE(W(n)+W(m)), with n and m the
  *untrimmed* operand lengths. Charged before execution.
- DIV, MOD: B+READ(a)+READ(b)+DIV(n',m'), with n' and m' the *trimmed* lengths
  (trailing zeros removed). Charged before execution.

Signatures (bip-0441.md:425-453). Let `signature_work = HASH(96)+SIGCHECK`
(= 505,170) for a nonempty signature, and 0 for an empty one.
- CHECKSIG: B+sigwork+WRITE(res)
- CHECKSIGVERIFY: B+sigwork
- CHECKSIGADD: B+READ(num)+sigwork+[ARITH(num) if sig nonempty]+WRITE(res)
- CLTV and CSV: B+READ(operand). The operand must be < 2^32.

The final success check costs nothing (IC:2805-2811). Opcodes not costed
elsewhere cost BASE (bip-0441.md:462-463).

### 1.4 Worked numbers (computed from the formulas above)

| Operation | varops | ≈ WU |
|---|---|---|
| push 0 B / 1..8 B / 20 B / 32 B | 1,100 / 1,156 / 1,268 / 1,324 | 0.11–0.13 |
| DROP, 2DROP, IF, ELSE, ENDIF | 300 | 0.03 |
| SWAP, NIP / ROT / 2SWAP / TOALT, FROMALT | 546 / 569 / 592 / 523 | ~0.05 |
| DUP of 32 B | 1,324 | 0.13 |
| ROLL n (1-byte n) | 866 + 23(n+1) | |
| EQUALVERIFY 32/32 | 714 | 0.07 |
| SHA256 of 32 B | 3,934 | 0.39 |
| SHA256 of 64 B (2 blocks) | 6,494 | 0.65 |
| SHA256 of n B | 1,374 + 2,560·ceil((n+9)/64) (≈40 varops/byte) | |
| HASH256 of 64 B | 9,104 | 0.91 |
| CAT 32+32 | 1,548 | 0.15 |
| BYTEREV 32 B | 596 | 0.06 |
| ADD 32+32 (33-byte result) | 2,504 | 0.25 |
| SUB 32−32 | 1,424 | 0.14 |
| MUL 32×32 | 4,708 | 0.47 |
| MOD 64 by 32 | 5,638 | 0.56 |
| 256-bit mulmod: MUL, `<p>` push, MOD | 11,670 | 1.17 |
| 31-bit mulmod: MUL 4×4 (2,860), `<p>` push (1,156), MOD 8 by 4 (2,270) | 6,286 | 0.63 |
| CHECKSIG / CSFS (32-byte msg) | 506,326 | 50.6 |
| CHECKSIGVERIFY | 505,470 | 50.5 |
| CSFS, L-byte msg | 501,156 + 50 + 40·H(64+L) | |
| TWEAKADD | 501,324 | 50.1 |
| OP_TX, 1 value, result r bytes, no scope operands | 2,470 + WRITE(r) (e.g. 34-byte SPK: 3,550) | 0.36 |
| commitment check, each funding script-path input | 500,000 | 50 |

Takeaways:
- Hashing costs about 40 varops per byte, while each witness byte funds 10,000.
  Hash-based (STARK/Merkle) verification is therefore **weight-bound, not
  varops-bound**, unless data is reused or expanded in script.
- A Merkle step costs about 9k varops (CAT, SHA256(64), conditional SWAP) but
  needs 33 WU of sibling witness data.

### 1.5 Limits (BIP 441 + node)

| Limit | Value | Source |
|---|---|---|
| Stack element | 4,000,000 B | bip-0441.md:51; script.h:51 |
| Total stack + altstack bytes | 8,000,000 B | bip-0441.md:52; script.h:52 |
| Stack + altstack items | 32,768 | bip-0441.md:53; script.h:47 |
| Unrolled script size (macros; applies to every 0xC2 script) | 4,000,000 B | bip-unknown-reusable-macros.md:96; script.h:55 |
| Script size / opcode count | none beyond the above (no 10,000 B / 201-op rule, as in Tapscript) | IC:2187-2211 |
| Push size inside the script | up to the element limit (520 does not apply) | IC:1397-1404; macros example 3,997 B push |
| Initial (witness) stack | checked against the same 0xC2 limits | IC:2203-2206 |
| sigops | the BIP 342 sigops budget does not apply; signatures are charged to varops | bip-0441.md:55 |

Limits are checked after every opcode, as high-water marks (IC:2162-2176).

### 1.6 Malleability and shared-budget caveat (bip-0440.md:441-447)

- Whether an input passes depends on the whole tx's weight and on the other
  inputs' charges.
- A relay that strips trailing zero bytes from a numeric witness element lowers
  the weight, and with it the budget. The wtxid changes; the txid does not.
- A co-signer that substitutes a smaller witness has the same effect.
- Design rule: leave budget margin, fund the budget from weight you control,
  and use minimal numeric encodings.

---

## 2. BIP 441: Tapleaf 0xC2

### 2.1 What leaf version 0xc2 changes

- It is selected when `control[0] & 0xfe == 0xc2` (interpreter.h:274-276,
  IC:2966).
- The signature message is the BIP 342 one (ext_flag = 1, key_version = 0).
  The tapleaf hash uses version 0xc2 over the committed script (IC:2464-2471).
- **Re-enabled opcodes (15)**:

  | Opcode | Byte |
  |---|---|
  | CAT | 0x7e |
  | SUBSTR | 0x7f |
  | LEFT | 0x80 |
  | RIGHT | 0x81 |
  | INVERT | 0x83 |
  | AND | 0x84 |
  | OR | 0x85 |
  | XOR | 0x86 |
  | 2MUL | 0x8d |
  | 2DIV | 0x8e |
  | MUL | 0x95 |
  | DIV | 0x96 |
  | MOD | 0x97 |
  | UPSHIFT | 0x98 |
  | DOWNSHIFT | 0x99 |

  Sources: bip-0441.md:153-419, script.cpp:389-424.
- **Become OP_SUCCESS**: OP_1NEGATE (0x4f), OP_NEGATE (0x8f), OP_ABS (0x90)
  (bip-0441.md:74-78, script.cpp:417-420).
- All other opcodes keep their BIP 342 meaning (bip-0441.md:47).
  OP_CHECKMULTISIG fails (IC:2083-2085).
- MINIMALIF is consensus: the IF condition must be empty or exactly `01`
  (IC:1497-1501).

### 2.2 Numeric semantics

- Numbers are **arbitrary-length unsigned little-endian**: empty = 0, there are
  no negatives, and the 32-bit restriction is removed (bip-0441.md:24-28, 82-83).
  Inputs may carry trailing zero bytes.
- Arithmetic opcodes normalize their results (no trailing zero bytes):
  1ADD, 1SUB, 2MUL, 2DIV, ADD, SUB, MUL, DIV, MOD, MIN, MAX (bip-0441.md:93-105).
- Bit and byte opcodes (AND, OR, XOR, INVERT, shifts, splice, BYTEREV) do
  **not** normalize. `0 OP_ADD` normalizes cheaply (bip-0441.md:539).
- These opcodes read numbers as BIP 441 numbers instead of CScriptNum
  (bip-0441.md:109-139):
  - CLTV, CSV, VERIFY, PICK, ROLL, IFDUP, CHECKSIGADD;
  - NOT, 0NOTEQUAL, BOOLAND, BOOLOR;
  - NUMEQUAL, NUMEQUALVERIFY, NUMNOTEQUAL;
  - LESSTHAN, GREATERTHAN, LESSTHANOREQUAL, GREATERTHANOREQUAL, WITHIN.
- CHECKSIGADD, DEPTH and SIZE write minimal BIP 441 numbers.
- Failure conditions:
  - SUB fails on underflow (B > A); 1SUB fails on 0.
  - DIV and MOD fail on a zero divisor.
  - CLTV and CSV fail on values ≥ 2^32.
  - UPSHIFT fails if the result would exceed 4 MB.
- **Final rule**: exactly one stack element, which contains at least one
  non-zero byte. This is not CastToBool, so `0x80` is now true
  (bip-0441.md:141-149, IC:2805-2811).
- Comparison results are `01` or empty. The OP_IF condition must be minimal.

### 2.3 Standardness for 0xC2 (gsr-net policy)

- There is no new 0xC2-specific rule. The 80-byte witness-item cap applies only
  to leaf 0xC0 (policy.cpp:336-341, policy.h:58).
- 0xC2 witness items are bounded only by consensus (4 MB) and the 400k WU tx cap.
- `SCRIPT_VERIFY_TAPLEAF_0XC2` is in MANDATORY flags (policy.h:104-111). One
  flag enables all five GSR BIPs.
- Standard flags that matter for 0xC2 (policy.h:119-133):
  - MINIMALDATA: script pushes must be minimal. The direct push of `0x81` is
    allowed (IC:1399-1403).
  - DISCOURAGE_OP_SUCCESS: any reached OP_SUCCESS, and OP_TX with a nonzero
    selector version, is nonstandard (IC:2113-2115, 2196-2197).
  - DISCOURAGE_UPGRADABLE_NOPS.
  - DISCOURAGE_UPGRADABLE_PUBKEYTYPE: non-32-byte keys in CHECKSIG/CSFS are
    nonstandard (IC:437-439).
- Before activation, mempool rejects 0xC2 spends (validation.cpp:907-911).
- On gsr-net signet the deployment is always active:
  `vbparams=tapleaf_0xc2:-1:0` (contrib/gsr-net/bitcoin.conf:5;
  validation.cpp:2312-2313).

---

## 3. Extended Primitives (bip-unknown-extended-primitives.md)

| Opcode | Byte (was) | Stack | Varops | Semantics |
|---|---|---|---|---|
| OP_CHECKSIGFROMSTACK | 0xcc (OP_SUCCESS204) | `[sig msg pubkey] → [result]` | empty sig: `BASE+WRITE(0)` = 1,100; else `BASE+SIGCHECK+HASH(64+len msg)+WRITE(1)` | BIP 348 (at bips@24e96e8): BIP 340 over a message of any length up to 4 MB, **not pre-hashed**. 32-byte key: sig must be 64 B, and an invalid nonempty sig fails the script. Empty key fails. Unknown key type (other nonzero length) succeeds on any nonempty sig, and is nonstandard. No VERIFY or ADD variant. (lines 47-59, 85, 222; IC:410-440, 2127-2144) |
| OP_TWEAKADD | 0xbe (OP_SUCCESS190) | `[tweak pubkey] → [pubkey']` | `BASE+SIGCHECK+WRITE(32)` = 501,324 | BIP 449 (at bips@76d434e): x-only `P + t·G`, pushes x-only result. Fails if tweak ≥ n, P is not on the curve, or the result is infinity. Both operands must be exactly 32 B (checked before charging). Result parity is not exposed. (lines 50-53, 61-63, 89, 228; IC:2090-2107) |
| OP_BYTEREV | 0xcf (OP_SUCCESS207) | `[x] → [reverse(x)]` | `BASE+ARITH(n)` | Bitcoin Cash OP_REVERSEBYTES. Fails on an empty stack. The result is not normalized. Use it for big-endian ↔ BIP 441 numbers and for lexicographic hash ordering (TapBranch). (lines 51, 65-69, 91-99; IC:2146-2155) |

- Every 0xC2 extended opcode is charged before its work (line 43).
- Explicitly excluded (lines 101-111):
  - TWEAKVERIFY and ECMULSCALARVERIFY;
  - OP_INTERNALKEY (use OP_TX `CURRENT_INTERNAL_KEY`);
  - OP_MULTI and iteration opcodes (use macros);
  - OP_CHECKCONTRACTVERIFY;
  - OP_SEGMENT.
- Useful fragments (lines 115-131):
  - `TAG(X) = <X> OP_SHA256 OP_DUP OP_CAT`
  - `TAPTWEAK [P r]→[Q] = OP_OVER OP_SWAP OP_CAT TAG(TapTweak) OP_SWAP OP_CAT OP_SHA256 OP_SWAP OP_TWEAKADD`
  - `DATATWEAK [N d]→[K] = OP_OVER OP_SWAP OP_CAT OP_SHA256 OP_SWAP OP_TWEAKADD`
- Example constructions (lines 133-210):
  - Taproot-output check;
  - state-carrying output via DATATWEAK of the internal key;
  - replacing the current leaf, with a TapBranch recompute from control-block
    bytes at offset 33;
  - rebindable signatures;
  - key delegation.
- Security notes (lines 214-232):
  - A CSFS message must commit to the outpoint, or the signature is rebindable.
  - A CSFS message equal to a sighash doubles as a CHECKSIG signature, so use a
    domain prefix.
  - Check that a key is 32 B when it comes from the witness.
  - Derive tweaks from committed data.
  - Spender-inserted script bytes may contain an OP_SUCCESS.

### OP_TX (needed for covenants; bip-unknown-optx.md)

- Byte 0xbf (was OP_SUCCESS191). Invoked as
  `<input scope operands> <output scope operands> <6-byte selector> OP_TX`.
- Selector layout:

  | Byte | Contents |
  |---|---|
  | 0 | version (nonzero = immediate success, cost BASE; nonstandard) |
  | 1 | COLLATE 0x01, VERSION 0x02, LOCKTIME 0x04, WEIGHT 0x08, IN_COUNT 0x10, IN_TOTAL_AMOUNT 0x20, OUT_COUNT 0x40, OUT_TOTAL_AMOUNT 0x80 |
  | 2 | current-execution fields: INPUT_INDEX 0x01, ANNEX 0x02, TAPSCRIPT 0x04, TAPLEAF_HASH 0x08, CONTROL_BLOCK 0x10, INTERNAL_KEY 0x20, TAPTREE_ROOT 0x40, CODESEP_POS 0x80 |
  | 3 | input scope (high nibble) and output scope (low nibble): NONE 0, CURRENT 1, ALL 2, SINGLE 3 `<idx>`, RANGE 4 `<start> <count>` |
  | 4 | input fields: PREVOUT_TXID 0x01, PREVOUT_INDEX 0x02, PREVOUT_AMOUNT 0x04, PREVOUT_SPK 0x08, SCRIPTSIG 0x10, SEQUENCE 0x20, WITNESS_ITEM_COUNT 0x40, WITNESS_ITEMS 0x80 |
  | 5 | output fields: AMOUNT 0x01, SPK 0x02 |

  Source: bip-unknown-optx.md:52-131.
- Output: values are pushed separately as minimal numbers, or, with COLLATE, as
  one fixed-width or CompactSize-prefixed blob (lines 137-176).
- Cost: `BASE + Σ READ(scope operand) + 1550 + 620k + Σ WRITE(result)`, where k
  counts (lines 199-219, op_tx.cpp:372-432):
  - each selected value;
  - for WITNESS_ITEMS, one per input plus one per item;
  - for IN/OUT_TOTAL_AMOUNT, one per input or output;
  - for TX_WEIGHT, one per input, output and witness item.
- No hashing.

---

## 4. Reusable Macros (bip-unknown-reusable-macros.md)

- Opcodes: OP_MACRO 0xd0 (was OP_SUCCESS208) and OP_CALLMACRO 0xd1 (was
  OP_SUCCESS209). **Neither ever executes**; both are encoding (lines 38-43).
- **Where macros live**: in the committed tapscript itself, at its start. They
  are not in the annex (lines 47-55):

  ```text
  committed script := (OP_MACRO CompactSize(len) body)*  main_script
  reference        := OP_CALLMACRO CompactSize(index)
  ```

  Indices are implicit, 0, 1, 2, ... in declaration order. CompactSize must be
  canonical. An instruction never crosses a body boundary (lines 57-61).
- Static decoding replaces the OP_SUCCESS scan (lines 65-82). It is a single
  pass in serialized order:
  - The first OP_SUCCESS succeeds, even in an unreferenced body.
  - These fail: a malformed declaration, a truncated push, OP_MACRO outside the
    header, and a reference to a body that is not *earlier* (no self-reference
    or forward reference, hence no recursion).
  - A body may reference earlier bodies (nesting).
  - Witness data cannot affect decoding.
- Unrolling (lines 86-100):
  - Every reference is replaced recursively before execution.
  - Fail if the **unrolled length exceeds 4,000,000 B**.
  - Charge, before execution, once per script with ≥1 declaration:
    `BASE·(substituted instructions + references visited) + WRITE(unrolled length)`.
    This is deducted directly from the shared budget
    (reusable_macros.cpp:140-154).
  - Instructions in inactive branches still pay the unroll BASE.
- Execution (lines 104-118):
  - The unrolled script runs as ordinary 0xC2, paying normal charges. It is
    equivalent to the inline script, except for:
    - script commitment: the tapleaf hash, sighash and OP_TX
      `CURRENT_TAPSCRIPT` use the committed script;
    - weight;
    - the unroll charge.
  - Conditionals may span body boundaries.
  - CODESEPARATOR and OP_TX positions are positions in the unrolled script.
  - There are no parameters or frames; arguments are stack values.
- **Byte savings**:
  - A reference is 2 B for index < 253, otherwise 4 B (`fd xx xx`).
  - A declaration costs body + 2 B for a body of ≤ 252 B, otherwise + 4 B.
  - n references to a b-byte body save `n(b−2) − (b+2)` bytes. Example:
    6-byte body × 100 references saves 392 B (lines 167-176).
  - 256-bit mulmod body `OP_MUL <p> OP_MOD` is 35 B. Each reference is 2 B and
    pays 6 instructions + 2 references for two calls (lines 180-190).
- **Floor**: compressing past the budget only makes the script fail. A script
  needs ≥ total varops / 10,000 WU (line 161).
  - Each body instruction costs ≥ 600 varops (300 unroll + 300 execute BASE),
    i.e. ≥ 0.06 WU, plus its primitives.
  - A 256-bit mulmod via macro is about 13k varops, so it needs about 1.3 WU
    per 2-byte reference.
  - A 31-bit mulmod via macro is about 7.5k varops (≈0.75 WU).
- **Limit per input**: the unrolled script is ≤ 4 MB. A larger verifier must be
  split across inputs, which share one budget.

---

## 5. Field arithmetic draft (bip-unknown-field-arithmetic.md, NOT part of GSR)

- Status: an experimental prototype, "not planned for publication" with the
  five GSR BIPs. It derives from Liam Eagen's gist (rev 9c003d8, 2026-08-03).
  The goal is general algebraic verification, with no curve or field built into
  consensus (lines 5-12).
- **Opcodes (5)**: FADD, FNEG, FMUL, FLIFT, FFROB (`x → x^(p^k)`, 0 ≤ k ≤ 255).
  - No inversion: witness an inverse and check it with FMUL.
  - No subtract: use FNEG+FADD.
  - No square: use DUP+FMUL.
  - Line refs: 63-71, 363-365, 55-59.
  - The draft assigns no opcode bytes (open question 1, line 377).
- **Field specifier ("descriptor")**: an ordinary stack element consumed as the
  **top** operand of every op (lines 73, 157). Layout (lines 105-118):

  ```text
  version=0x01 | n:u16 (1..2048 bits) | p:u8[w] | pinv:u8[w] | t:u8 (0..8)
  then t × { d:u8 (2..255) | coeffs: d monic-poly coefficients at level i-1 }
  ```

  where `w = ceil(n/8)`.
  - p is odd, 3 ≤ p < 2^n, and `p·pinv ≡ 2^n−1 (mod 2^n)`.
  - Validity is consensus-checked; **primality and irreducibility are not
    checked** (lines 77, 122-131).
  - Top element size: `S_t ≤ MAX_FIELD_ELEMENT_SIZE = 384 B` (12×256 bits).
  - `spec_id = SHA256(spec)` for caching (line 133).
- **Fields supported**: any odd modulus up to 2048 bits, with towers of up to 8
  levels and degree 2..255 each, under the 384-byte top-element cap.
  - Worked example: **KoalaBear** (p = 2^31−2^24+1), tower Fp→Fp4→Fp8 via
    X^4−3, Y^2−X. Elements are 32 B and the descriptor is about 40 B
    (lines 322-345).
  - **BN254** Fp/Fp2/Fp6/Fp12 (32/64/192/384 B) is the "recognized" descriptor
    (711-byte descriptor, line 356).
  - BabyBear, M31/QM31 and Goldilocks are **not named**, but are expressible
    generically (M31 is odd; QM31 is a 2-level degree-2 tower).
  - BLS12-381 Fp12 (576 B) is **excluded** by the 384 cap. The draft weighs
    raising the cap to 768 (lines 32-33, 380).
- Encoding:
  - Elements are in Montgomery form (R = 2^n), packed little-endian limbs, with
    extension coefficients in ascending order (lines 137-153).
  - The level is inferred from byte length; mixed levels promote by canonical
    embedding (lines 159-165).
  - FLIFT is the only integer→field boundary. It takes a CScriptNum; the draft
    notes this must change to BigUint (lines 23-27, 197-203).
- **Provisional cost schedule** (lines 243-282; not normative). Every op pays
  BIP 440 BASE plus:
  - Descriptor:
    - compare with the previous descriptor: 1,000 + 2L;
    - if it differs, hash lookup: 1,000 + 50L;
    - if not yet validated in this script, parse: 10,000 + 200L.
  - Per invocation:
    - operand canonicality: 500 + 20B;
    - base Montgomery multiplication: 1,000 + 1,000·W², with W = ceil(n/64)
      (2,000 for a ≤64-bit field; 17,000 for 256-bit).
  - FADD, FNEG: 100·E_m + 4,500·D_m.
  - FLIFT: one base multiplication.
  - Generic FMUL: 10 × (350 per recursively visited byte + one base multiplication
    per base multiplication needed).
  - Generic FFROB: k·C_m with
    `C_i = (bitlen(p)−1+popcount(p)+2d_i−3)·M_i + d_i·C_{i−1}`.
  - Recognized BN254:
    - FMUL 2,000 / 4,000 / 58,000 / 120,000 at Fp / Fp2 / Fp6 / Fp12;
    - sparse-034 Fp12 FMUL 110,000;
    - Frobenius step 1,000 / 5,000 / 20,000 / 48,000.
  - Timing: the worst measured cases are about 1.73 s against an about 1.8 s
    existing-script worst case. The margin is thin; cross-hardware runs are
    still TODO (lines 284-320).
- **Claimed results** (lines 46-59):
  - A complete BN254 (Groth16-type) verifier with these 5 opcodes, in
    nested-macro form, measured **45.392 ms and 997,311,086 varops**.
  - Its 64,572 WU serialization therefore needed +35,160 WU padding, for an
    **effective weight of 99,732 WU**.
  - A 7-opcode variant (adding FSQR and scale) was about 15% faster and was
    rejected.
  - Montgomery form on the stack avoids roughly tripling FMUL cost (line 361).
  - The draft gives **no comparison against BIP 441 bignum emulation**.
- **Pairing**: there is **no pairing opcode**. "Pairing" appears only in the
  Frobenius rationale (line 373). Pairings would be built from FMUL and FFROB
  in script.

---

## 6. BIP text vs gsr-net implementation

- **Opcode bytes confirmed** in `src/script/script.h:225-238`:
  - OP_TWEAKADD 0xbe
  - OP_TX 0xbf
  - OP_CHECKSIGFROMSTACK 0xcc
  - OP_BYTEREV 0xcf
  - OP_MACRO 0xd0
  - OP_CALLMACRO 0xd1

  All are non-OP_SUCCESS in 0xC2 (script.cpp:408-415). UPSHIFT and DOWNSHIFT
  are named OP_LSHIFT/OP_RSHIFT (0x98/0x99, script.h:178-179).
- **All cost constants match BIP 440 v0.3.0 exactly** (varops.h:24-71 vs
  bip-0440.md:133-166; evaluator.py:45-89).
  - The H(n) formula is written differently but gives the same value.
  - MUL uses untrimmed lengths and charges WRITE(W(n)+W(m)) (IC:1934-1947).
  - DIV and MOD trim before DivCost (IC:1949-1966).
  - CHECKSIG uses `SchnorrVerifyCost(32)` = HASH(96)+SIGCHECK (IC:2041).
  - CSFS uses HASH(64+len msg)+SIGCHECK (IC:2135).
  - TWEAKADD uses SIGCHECK+WRITE(32) (IC:2099).
  - BYTEREV uses ARITH(n) (IC:2150).
  - OP_TX uses 1550+620k (varops.h:71).
  - Budget = weight×10,000 minus excluded inputs minus 500k per funding
    script-path input (IC:3051-3080).
- **Limits match**: 4,000,000 / 8,000,000 / 32,768 / unrolled 4,000,000
  (script.h:47-55).
- **Minor implementation details** (not spec divergences):
  - OP_TX charges BASE only after reading a nonempty selector; an empty selector
    fails anyway (op_tx.cpp:370-375, IC:1394).
  - The macro unroll charge is deducted straight from the shared budget, not
    via the per-script Meter (reusable_macros.cpp:154).
- **Field arithmetic is NOT implemented in gsr-net**: grep finds no
  `OP_FIELD`, FieldSpec or Montgomery code under `src/` apart from secp256k1.
  - A separate worktree, `core/gsr/gsr-groth16-field-ops/`, implements it with
    **7** opcodes at bytes 0xd4–0xda: FIELD_ADD 0xd4, NEG 0xd5, MUL 0xd6,
    LIFT 0xd7, FROB 0xd8, SQUARE 0xd9, SCALE 0xda
    (gsr-groth16-field-ops/src/script/script.h:251-257).
  - That worktree uses an **older (pre-v0.3.0) varops model**, e.g.
    `COST_PER_OPCODE = 1'250` and COST_HASH 50 per byte
    (gsr-groth16-field-ops/src/script/varops.h:22-113).
  - So the draft's 997M-varops / 99,732 WU BN254 figure is probably not priced
    under the current BIP 440 primitives. This is an inference; treat the
    figure as indicative only.

---

## 7. Standardness and mempool policy in gsr-net (`src/policy/`)

| Item | Value | Source |
|---|---|---|
| Max standard tx weight | 400,000 WU | policy.h:38; policy.cpp:111-115 |
| Min non-witness size | 65 B | policy.h:40 |
| Standard tx versions | 1..3 | policy.h:152-153 |
| **Annex** | **any Taproot input with an annex is nonstandard** | policy.cpp:327-330 |
| 0xC0 witness item size | 80 B | policy.h:58; policy.cpp:336-341 |
| **0xC2 witness item size** | **no policy limit** (consensus 4 MB; tx 400k WU) | policy.cpp:336 (0xC0 only) |
| P2WSH | script 3,600 B; 100 items; 80 B per item | policy.h:54-60 |
| scriptSig | 1,650 B, push-only | policy.h:62; policy.cpp:117-133 |
| OP_RETURN (datacarrier) | on by default. **100,000 B aggregate** scriptPubKey bytes across all OP_RETURN outputs (`MAX_OP_RETURN_RELAY = 400000/4`); multiple outputs allowed | policy.h:80-84; policy.cpp:137-152; mempool_args.cpp:96 |
| Dust | DUST_RELAY_TX_FEE 3,000 sat/kvB; ≤1 dust output per tx (ephemeral dust) | policy.h:68, 95 |
| Min relay / incremental fee | 100 sat/kvB (0.1 sat/vB) each | policy.h:48, 70 |
| P2A anchor | standard; witness stuffing on P2A is rejected | policy.cpp:282-285 |
| **TRUC (v3)** | ancestor limit 2, descendant limit 2; max 10,000 vB; child max 1,000 vB | truc_policy.h:20-34 |
| **Cluster mempool** | cluster ≤ 64 txs, ≤ 101 kvB | policy.h:72-74; mempool_limits.h:20-22 |
| Ancestor / descendant 25 | deprecated, wallet-only (replaced by cluster limits) | policy.h:76-78; init.cpp:675-681 |
| Packages | ≤ 25 txs, ≤ 404,000 WU | packages.h:19-24 |
| Varops-specific policy | none. Mempool validates with the tx's own budget | validation.cpp:2119-2121 |

Notes on policy:
- No relay overrides are configured on gsr-net (contrib/gsr-net/bitcoin.conf).
- An annex cannot be used to pad the budget in relay. Use witness elements
  (free to place, 300 varops to OP_DROP, each WU funding 10k varops) or outputs.
- A TRUC tx's budget is capped at 4e8 varops, and a TRUC child's at 4e7. For
  large verifications, use non-TRUC txs (≤ 4e9).

---

## 8. Design-relevant summary

- Funding: 1 WU = 10k varops. Witness bytes are both data and budget. Hashing
  is about 40 varops/B, so hash-based checks are weight-bound.
- Signature/EC operations are about 50 WU each (CHECKSIG, CSFS, TWEAKADD,
  commitment check). Big-number mulmod costs about 1.2 WU (256-bit) or 0.63 WU
  (31-bit).
- Per-input script ceiling: 4 MB unrolled. Per-tx standard ceiling: 4e9
  varops. Stack ceilings: 4 MB element, 8 MB total, 32,768 items.
- Macros compress weight, but the effective weight is always ≥ varops/10k.
- The field ops draft is non-GSR and unimplemented in gsr-net. Its BN254 number
  (≈1e9 varops) comes from an older cost base.
