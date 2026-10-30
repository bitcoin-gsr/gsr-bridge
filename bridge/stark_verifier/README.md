# stark_verifier/: the STARK verifiers in gsr-net Script

**Origin.** The verifiers are Ekrem's: the committed spends of
[ekrembal/gsr-stark-verifier](https://github.com/ekrembal/gsr-stark-verifier) @ e555d6c, built for jmoik
gsr-full @ d279905. The converter and the checks in this directory are written here. Compression is gsr-tooling's
(`gsr anchor` + `gsr compress`, run by `bridge/measure/measure_verifier_tx.py`; until 2026-10-30 our own `compress.py`).
Until 2026-10-30 this directory was `prototype/verifier_port/`.

This directory ports the two committed single-spend STARK verifiers from ekrembal/gsr-stark-verifier (e555d6c) to
the gsr-net opcode set, and measures them there. They are the recursive Stwo spend (370,387 WU) and the RISC Zero
succinct spend (388,398 WU). Both were built for jmoik gsr-full @ d279905.

- **Proof data is unchanged.** The witness proof items are copied byte for byte from the committed `spend.hex`.
- **What changes.** The tapscript is converted, the control block is rebuilt (NUMS key, one 0xc2 leaf), and the
  funding outpoint is new.
- **Results.** Both ported spends pass consensus. Both are accepted by gsr-net's `testmempoolaccept`. Both were
  mined on a private regtest node. No iteration was needed.

Labels used below:

- **measured**: produced by the command named in the same section.
- **cited**: from the external repo, with the source given.
- **derived**: arithmetic on the above.

The full record is `measurements/stark_verifier.json`.

## Reproduce

Run from the repository root. The two spends are copied in `fixtures/`; `VP_EXT` (default: the local
gsr-stark-verifier checkout, `gsrlib.SV`) is read only if they are missing. `VP_SCRATCH` (default `bridge/build/vp`)
holds `state.json` and the regtest datadir.

```sh
P=bridge/stark_verifier
python3 $P/convert.py $P/fixtures/stwo-spend.hex -o stwo.hex   # converter report (JSON)
python3 $P/port.py measure        # consensus: gsr test_bitcoin vector runner (gsrlib.measure_tx)
python3 $P/checks.py              # negatives + inline-vs-macro equivalence + unconverted control
python3 $P/port.py gsrnet-fund    # 2 x 0.001 BTC sendtoaddress from wallet "miner" on gsr-net, waits for conf
python3 $P/port.py gsrnet-accept  # testmempoolaccept on gsr-net (never broadcast)
python3 $P/port.py regtest        # private regtest (gsr-net binary, rpc 28543, p2p 28544): fund, send, mine, stop
python3 $P/histogram.py           # static opcode/byte histogram
python3 $P/report.py              # writes measurements/stark_verifier.json
```

Files:

- `tapscript.py`: tokenizer and tx parser.
- `convert.py`: the converter. It also re-implements gsr-net's static macro decoder and unroll totals.
- `port.py`: build, measure, gsr-net and regtest steps.
- `checks.py`, `histogram.py`, `report.py`.

## Converter

The converter tokenizes the script with full pushdata awareness, so data bytes are never rewritten.

1. **Prologue.** It must be a run of `<push body> <push id> OP_DEFINE`. Each triple becomes
   `OP_MACRO CompactSize(len) body'`, in definition order. That order is already valid: no body calls a body
   defined after it.
2. **Calls.** `<literal id> OP_INVOKE` becomes `OP_CALLMACRO <index>`, in bodies and in the main script.
3. **OP_MULTI.**
   - `<n> OP_MULTI OP_ADD` becomes (n−1) × `OP_ADD`.
   - `<n> OP_MULTI OP_DROP` becomes ⌊n/2⌋ × `OP_2DROP` plus (n mod 2) × `OP_DROP`.
   - `CAT` is also supported. Any other target is refused.
4. **OP_TX.** 0xbd is renumbered to 0xbf. Neither spend contains it.
5. **Refusals.** The converter refuses:
   - non-literal ids or counts;
   - forward or self references;
   - OP_DEFINE outside the prologue;
   - CODESEPARATOR in a body;
   - any gsr-net OP_SUCCESS in its output.

## Results (all measured unless labelled)

| | Stwo | RISC Zero |
|---|---:|---:|
| **Weight, gsr-net port** | **364,611 WU** | **390,426 WU** |
| Weight, gsr-full (cited) | 370,387 | 388,398 |
| Δ weight | −5,776 (−1.56%) | +2,028 (+0.52%) |
| vsize | 91,153 vB | 97,607 vB |
| Varops / budget | 1,306,473,490 / 3,645,610,000 (35.8%) | 1,767,185,220 / 3,903,760,000 (45.3%) |
| of which unrolling charge | 220,860,372 (16.9%) | 223,697,712 (12.7%) |
| gsr-full varops (cited; different cost schedule) | 1,399,895,948 / 3,703,870,000 | 2,083,395,104 / 3,883,980,000 |
| Unrolled script / 4,000,000 limit | 1,054,095 B (26.4%) | 3,361,215 B (84.0%) |
| Unrolled instructions / substituted / references | 743,137 / 684,978 / 26,625 | 742,362 / 651,675 / 15,553 |
| gsr-full invoked body bytes (cited) | 973,854 | 3,231,577 (80.8%) |
| gsr-net `testmempoolaccept` | allowed, vsize 91,153, fee 91,154 sat | allowed, vsize 97,607, fee 97,608 sat |
| Regtest mined | `7efc6b12…9386`, block 112 | `6daa9343…09f1`, block 114 |

Sources for the cited rows: ekrem:recursive-stwo/README.md:9-19 and ekrem:risc0-succinct/reports/cost-report.json:2-16.

For gsr-net, the budget is 10,000 × weight − 500,000, where the 500,000 is the commitment check.

### Byte breakdown

| Bytes | Stwo | RISC Zero |
|---|---:|---:|
| Non-witness | 94 (376 WU) | 94 (376 WU) |
| Witness total | 364,235 | 390,050 |
| ↳ proof items (unchanged) | 224,896 in 56 items | 227,724 in 762 items |
| ↳↳ proof / hints (derived) | 220,304 proof + 4,592 inverse hints | 222,668 seal + 4,800 DEEP hints + 256 control-ID path |
| ↳ tapscript | 139,129 | 160,600 |
| ↳↳ macro declarations | 5,638 (128 macros: 5,374 body + 264 header) | 13,356 (14 macros: 13,326 body + 30 header) |
| ↳↳ main script | 133,491 | 147,244 |
| ↳ control block | 33 (`c2 50929b…3ac0`) | 33 (`c3 50929b…3ac0`) |
| ↳ marker, flag, counts, length prefixes | 177 | 1,693 |

Script delta against gsr-full:

- **Stwo** (−5,776 B):
  - Call sites go from 58,777 to 53,250 B (−5,527). Each of the 5,527 calls with an id above 16 used
    `01 id bc` (3 B) and now uses `d1 idx` (2 B).
  - Declaration overhead goes from 513 to 264 B (−249).
- **RISC Zero** (+2,028 B):
  - Expanding OP_MULTI takes 1,923 B to 4,028 B (+2,105). There are 634 sites: 615 in the main script and 19 in
    fid 200.
  - Call sites lose 50 B and declaration overhead loses 27 B.
- Both deltas equal the weight deltas exactly, because the script's CompactSize prefix stays 5 B.

Sources for the derived proof/hints split:

- **RISC Zero:** the generator witness layout (generate.py:41-48, 877-895). It matches README.md:18.
- **Stwo:** the profile slices labelled `*_inverse_hint` in `bws-v1.json`. The profile's script sha256 equals the
  spend's.

### Consensus cross-checks (measured, `checks.py`)

- **Tampered proof byte.** Stwo fails with `EQUALVERIFY`; RISC Zero fails with `VERIFY`.
- **Last proof item dropped.** Both fail.
- **Inline unrolled script, no macros.** It passes, and varops(macro) − varops(inline) equals the computed unrolling
  charge exactly in both cases. That is the BIP's equivalence property. The inline versions weigh 1,279,577 WU
  (Stwo) and 3,591,041 WU (RISC Zero), so macros are what make the RISC Zero verifier fit at all.
- **Static vs dynamic opcode counts.** Static counts in the unrolled script equal the cited dynamic gsr-full counts
  for every opcode compared: MUL, MOD, AND, OR, XOR, RSHIFT, LSHIFT, 2DIV, SUBSTR, LEFT, RIGHT, BYTEREV and SHA256. The one exception is Stwo
  CAT, at 11,853 static vs 9,079 dynamic, because both IF arms are counted.
- **Original gsr-full script, unconverted, under gsr-net.** It returns success with 0 varops. 0xbb (OP_DEFINE) is
  OP_SUCCESS187 on gsr-net, so a byte-for-byte replay is anyone-can-spend. Policy would reject it as
  DISCOURAGE_OP_SUCCESS. This case was measured only in the vector runner, not on gsr-net.

## Semantic differences found (d279905 vs gsr-net, from source)

1. **Functions vs macros.**
   - **gsr-full (runtime):**
     - The body and id are stack values. The id is empty (meaning 0) or one nonzero byte, so there are 256 ids.
     - A function cannot be redefined. Recursion is blocked by an `active` flag.
     - Each body has its own condition stack, so an IF must balance inside the body.
     - CODESEPARATOR in a body fails. An OP_SUCCESS in a body is detected when the body is invoked.
     - Stored definitions count toward the 32,768-entry and 8 MB stack limits.
   - **gsr-net (static):**
     - Declarations come first and are indexed implicitly. A body may reference only earlier bodies.
     - Decoding is a single pass. An OP_SUCCESS anywhere succeeds, even in an unreferenced body.
     - The script is unrolled before execution, and IFs may cross body boundaries.
   - **Impact here: none.** All ids are literals, there are no forward calls, and no invokes sit inside IF arms in
     the main script.
2. **Size limit.**
   - gsr-full caps cumulative *invoked body bytes* at 4 MB.
   - gsr-net caps the whole *unrolled script*, main script included, at 4 MB.
   - RISC Zero: 3,231,577 B (80.8%) on gsr-full, 3,361,215 B (84.0%) on gsr-net.
3. **Call cost.**
   - gsr-full charges per dynamic call: 4,000 + 3 × body bytes.
   - gsr-net charges once per script: 300 × (substituted instructions + references) + WRITE(unrolled length).
     Instructions in IF arms that do not run are still charged.
4. **OP_MULTI (0xbf on gsr-full).** It pops a count n, reads the next byte as the target opcode, and folds the top
   n items. gsr-net does not have it, and 0xbf is OP_TX there. It was expanded as described above. Addition is
   associative and commutative, and the sum is normalized the same way. No count-1 sites occur.
5. **OP_SUCCESS set.**
   - gsr-full keeps 0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xcc and 0xcf.
   - gsr-net keeps 0xbe, 0xbf, 0xcc, 0xcf, 0xd0 and 0xd1.
   - So 0xbb, 0xbc and 0xbd are OP_SUCCESS on gsr-net (see the unconverted control above).
6. **Numbers, splice and bit ops.** I compared Val64 (d279905) with BigUint (gsr-net) for every opcode these scripts
   use:
   - normalization of arithmetic results;
   - failure on SUB underflow;
   - AND, OR and XOR keeping the longer operand's width;
   - the result lengths of DOWNSHIFT, UPSHIFT and 2DIV;
   - clipping in SUBSTR, LEFT and RIGHT.

   They are identical. No difference was observed in execution either.
7. **MINIMALDATA for 0x81.** gsr-net allows the direct push `01 81`, but gsr-full forces the `0x80 1 ADD`
   workaround. RISC Zero has 15 such sequences, so about 30 B could be saved. This is harmless.
8. **Budget.** gsr-net subtracts 500,000 per 0xc2 script-path input; gsr-full does not.
9. **Varops schedule.**
   - gsr-full: 1,250 per opcode, 3/B copy, 50/B hash.
   - gsr-net: BIP 440 v0.3.0 (BASE 300 and word-span READ, WRITE and ARITH).
   - Varops are therefore not comparable across the two nodes. Weight is.

**Failure modes.** None of the converted scripts failed anywhere, so no iteration was needed. The only failure mode
found is the unconverted replay (item 5).

**Not validated.** OP_TX selector semantics (the covenant variant). No covenant spend hex is committed, and the
repo's generator was not run.

## Histogram (measured, static; `histogram.py`)

Each push is attributed to the opcode that consumes its value. The consumer is found by symbolic execution of the
unrolled script, through both IF arms. All pushes resolved.

| Share of committed script bytes (these bytes pay weight) | Stwo | RISC Zero |
|---|---:|---:|
| PICK/ROLL + their index pushes | 50.4% | 58.8% |
| OP_CALLMACRO references | 38.3% | 10.8% |
| other stack ops (SWAP, DUP, DROP, alt stack, …) | 4.6% | 5.2% |
| field arithmetic (ADD/SUB/MUL/MOD/… + operand pushes) | 1.0% | 17.1% |
| bitwise/shift (packed-lane masks) | 0.05% | 2.9% |
| splice (CAT/SUBSTR/LEFT/RIGHT/SIZE) | 0.9% | 4.7% |
| SHA256 | 0.4% | 0.25% |
| compare/verify, control, macro headers | 4.4% | 0.4% |

In the unrolled script, which is what executes:

- **Stwo:** arithmetic 33.6%, PICK/ROLL 24.5%, other stack 16.6%, splice 11.4%, compare 8.0%, IF/ELSE 5.0%,
  SHA256 0.9%.
- **RISC Zero:** bitwise/shift 56.7% and arithmetic 26.8%. These are mostly large constant lane-mask pushes; pushes
  are 86% of the unrolled bytes. PICK/ROLL is 8.3%.

**Takeaway [derived]:**

- Once the arithmetic sits in macros, the committed main script is mostly operand routing. PICK/ROLL plus macro
  references make up 89% of committed bytes for Stwo and 70% for RISC Zero.
- SHA256 is under 0.5% of committed script bytes, and all splice ops together are 0.9% (Stwo) and 4.7% (RISC Zero).
  Hashing weight is in the witness: Merkle paths and openings.
- The next weight lever is compressing the routing: macro-izing recurring PICK/ROLL patterns and repeated
  `ADD×5` chains. (Done since with gsr-tooling: `docs/VERIFIER_SIZE.md` §C1, §C7.)
- RISC Zero's unrolled size (84% of 4 MB) limits how far its bodies can grow.

## Side effects

- **gsr-net:** two funding transactions of 0.001 BTC each (1,151 and 880 WU), confirmed at height 4492:
  - `8deb8a29…3e30:0`
  - `24610667…8286:0`

  These outputs stay locked in the verifier addresses. Spending them needs the big transaction, which gsr-net
  (blockmaxweight 5200) cannot mine.
- **Private regtest:** data under `$VP_SCRATCH/regtest`. The node was stopped.
