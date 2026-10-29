# Adversarial review, round 1 (independent reviewer)

Scope: `BRIEF.md` §2, `THREAT_MODEL.md`, `SPEC.md`, `DECISIONS.md`, `bridge/{bridge,script_builder,ledger,txs,test_offline,gsrlib}.py`,
OP_TX and BIP 441 drafts. Judged only from these files.

Baseline: `test_offline.py` passes all 23 cases. I ran it through a wrapper that sends its JSON output to the scratchpad
(`scratchpad/review/run_baseline.py`), so nothing in the project changed.

Demonstration status: the findings below come from reading the leaf code against the BIP 441 / OP_TX semantics and
Bitcoin Core consensus source (`core/gsr/gsr-net/src/consensus/tx_verify.cpp`, read only). I did not write new
attack transactions this round. Each finding names the negative test the designer should add to `test_offline.py`.

## Findings, ranked

### H-1 (high): `freeze_request` reads nSequence but never checks the transaction version, so anyone can freeze at once
- Code: `covenants.py:632-638` reads input 1's nSequence with OP_TX and checks bit 31 clear, bit 22 clear and
  `seq & 0xffff ≥ K`. It never checks `TX_VERSION`, and it does not use OP_CHECKSEQUENCEVERIFY.
- Consensus enforces BIP 68 only when `tx.version >= 2` (`tx_verify.cpp:57`). Version 1 is standard (policy versions 1..3).
- Attack: post any request for this `bridge_id` (bond can be dust, see M-2), then right away broadcast a **version-1**
  `freeze_request` with input 1 nSequence = K. The script passes and no relative lock applies. One small transaction
  freezes the bridge. Every user then pays a Script exit, and balances below the exit cost are lost in practice.
- Breaks: L2 and L4 (the K deadline is meaningless), and the THREAT_MODEL claim that freezes need an overdue request.
- Test to add: N9 with `tx.version = 1`, which passes the script today. The vector runner does not apply BIP 68, so the
  test must assert the version check in Script rather than rely on the runner.
- Fix: in `freeze_request`, require `TX_VERSION ≥ 2` (unsigned) through OP_TX. Better still, move the age check onto the
  request input itself, as a `freeze` leaf in the request tree that runs `<K> OP_CHECKSEQUENCEVERIFY` (CSV checks the
  version and the flags). K comes from the config, checked against `req.bid`.

### H-2 (high): `settle_op` does not bind or enforce nLockTime, yet nLockTime becomes `last_settle_height`
- Code: `covenants.py:726-732` stores `OP_TX TX_LOCKTIME` as the new state's `last_settle_height`. `settle_op` runs no CLTV
  (`covenants.py:783-785`), and the operator's CSFS covers only `pi`, which does not contain the locktime. The SPEC's
  "input 0 nSequence 0xfffffffe" (SPEC §4.6) is never checked.
- If every input has nSequence = 0xffffffff, consensus ignores nLockTime (`IsFinalTx`, `tx_verify.cpp:23-40`).
- Attack A (anyone who sees the operator's settlement): reuse the public `opsig`, the cert and the witness to build a
  conflicting S′ with their own sponsor and a chosen nLockTime, and outbid S.
  - nLockTime = 0: the new head has `last = 0`, so `freeze_timeout` and `settle_any` are open immediately and the
    attacker freezes in the next transaction.
  - nLockTime ≥ 2^32 − T_freeze (e.g. 0xffffffff): `last + T_freeze ≥ 2^32`, and CLTV fails on any operand ≥ 2^32
    (BIP 441). `freeze_timeout` and `settle_any` become **permanently** unusable for that head. Only `settle_op` and
    `freeze_request` remain.
- Attack B (malicious operator): the same thing with the operator's own transaction, then disappear. L1's fallback
  ("settle_any after T_op, freeze after T_freeze") is gone. Exit still works through a request plus `freeze_request`
  (once H-1 is fixed), so P2 survives with the bound K, but the L1 and L5 mitigation rows are false.
- Fix: replace the absolute timer with a relative one. `freeze_timeout` uses `<T_freeze> CSV` and `settle_any` uses
  `<T_op> CSV` on the head input itself. The head's age is the time since the last settlement, because only settlements
  and freezes spend it (the L5 property is kept). `last_settle_height` then leaves the state. If the absolute form is
  kept, `settle_op` must at least run `TX_LOCKTIME OP_CHECKLOCKTIMEVERIFY` (this forces non-final nSequence), require
  `lock < 500,000,000` and `lock ≥ last`, and bind `lock` into the operator's message (`CSFS(H(pi ‖ lock))`).

### H-3 (high, griefing and liveness): anyone can destroy any certificate through `freeze_timeout` on a fake head
- Code: `cert with_head` (`covenants.py:858-872`) checks only that input 0's prevout spk is HEAD_ROOT head-form for the
  `bridge_id` and that the cert is at index 1. `freeze_timeout` (`covenants.py:597-608`) needs no lineage and leaves
  input 1 (the "sponsor") unconstrained.
- Attack: pay any amount to `form(N_head, H(bid ‖ any_root ‖ 0 ‖ 0), HEAD_ROOT)` using the real `bridge_id`, so the
  config is public. `last = 0` means the CLTV is already satisfied. Then spend [fake head, victim's cert] through
  `freeze_timeout`, with outputs [F(fake), any change, e.g. OP_RETURN 0]. The cert leaf accepts, and the cert's 330 sat
  pays the fee. The victim's V (≈ 91 kvB in the real system) is wasted, and S cannot confirm.
  - The fee is at most 330 sat, so replacing an S already in the mempool needs package RBF. The attacker can CPFP
    through its own fake F, for which it knows the tree. The attack is easy whenever V confirms before S is broadcast,
    and through direct-to-miner submission.
  - Repeated for each V, the operator can never settle. Requests go stale, and the bridge freezes. This is cheap for the
    attacker and costs the victim a V each time.
- Breaks: L9 ("cert leaf only spendable with a head-form input 0 for the cert's bridge_id → None"). The leaf checks
  head *form*, not head *lineage*.
- Fix: in the cert leaf, require `my index ≤ n_in − 2`, as deposits and requests already do. `freeze_timeout` has
  n_in = 2, so the cert can no longer sit in it. Alternatively require `n_in ≥ 3`, or give `freeze_timeout` lineage.
  Add a negative test with a fake head plus a cert.

### M-1 (medium): pending request bonds are frozen forever after any freeze
- `REQ_LEAVES` has only `with_head` (`covenants.py:853-855`). After the head becomes F, no HEAD_ROOT head exists. A fake
  head cannot spend requests either: `freeze_timeout` has n_in = 2, and the other head leaves need lineage. Every
  unprocessed request UTXO, and any request posted after the freeze, is unspendable for ever.
- This contradicts P1 ("no freeze beyond a bounded delay"). The amounts are small (bond ≥ R_min), but this is user BTC.
- Fix: give the request a refund key (an L1 key in `req`) and a `refund` leaf with `CSV ≥ K + margin`, or a leaf that
  accepts an F-form input 0 for the same `bridge_id`.

### M-2 (medium): R_min is not enforced, and RMAX = 8 makes forced freezes cheap
- No Script checks the request amount (`build_with_head(N_REQ, …)` has no `extra`, and the settle `items_loop` checks
  only deposits). SPEC §10's `R_min` and L4's "minimum request bond" exist only in prose. Junk requests (right
  `bridge_id`, invalid body) must still be consumed within K, or anyone can `freeze_request`.
- Capacity: `nr ≤ RMAX = 8` per settlement (`covenants.py:670`), and one V carries at most 2 certs (`verify1`/`verify2`).
  With one V per block, that is 16 requests per block, or 2,304 per K = 144. L4 says "≈1,200 per settlement", which the
  code does not support.
- Estimate (fee rate 10 sat/vB, dust bonds): the attacker spends about 2,305 × (≈150 vB × 10 + 330) ≈ 0.04 BTC. To
  avoid a freeze, the operator would need ≈ 144 V transactions ≈ 1.3 BTC. Once H-1 is fixed, this is the cheapest
  freeze.
- Fix: enforce `amount ≥ R_min` in the request leaf. Raise RMAX, or loop over a request count bounded by the varops
  budget. Size K from the measured capacity. Restate L4 with real numbers.

### M-3 (medium): withdrawal destinations are unchecked, so a non-standard leaf blocks a whole W node
- `ledger.run_program` accepts any `dest` and any `amount` for withdrawals and requests. For requests, `dest_len` up
  to 255 makes `dest` swallow the signature bytes (`parse_req`, up to 98 bytes).
- A dust amount (e.g. 1 sat) or a non-standard spk in one leaf makes the expansion of its W node non-standard. The up
  to 7 sibling withdrawals in that node then cannot be relayed and wait for a miner to include the expansion out of
  band.
- Fix: in the program, reject withdrawals and requests whose `dest` is not a standard witness program, whose
  `dest_len > 34`, or whose amount is below dust. Rejected requests are consumed deterministically.

### M-4 (medium): deposit refund delay R is depositor-chosen and unchecked, so stale proofs cost little
- The `refund` leaf runs `<R> CSV` on `dep[96:100]` (`covenants.py:840-841`). R = 0, or R with the disable bit (bit 31)
  set, makes a deposit refundable at once. R with bit 22 set is time-based.
- A depositor can let a settler include the deposit, then refund it, which wastes that V (the deposit outpoint is in
  `dep_hash`).
- L8 assumes settlers include only deposits with ≥ R − margin blocks left, but neither `ledger` nor any Script checks
  R. Also, Script's MIN_DEP is the only spam floor.
- Fix: enforce `R ≥ R_floor` with flag bits clear in the collect leaf, or in the settle deposit loop, and implement
  the settler policy.

### L-1 (low): numeric witness items can be padded with zeros (weight malleability and pinning)
- `wd_total` (settle), and `bal`, `nonce`, `idx` (exit), and `sL`, `sR` (split) are read through `U64`/`U32` (LEFT
  truncation), `0 ADD` or NUMEQUAL. A relay or another party can append zero bytes: the txid stays the same, the
  wtxid changes, and the weight grows (up to the 400 kWU standard limit).
- Fix: size-check numeric items (≤ 8 bytes) and require minimal encoding (`x == x 0 ADD`).

### L-2 (low): `new_root` has no size check in settle
- `new_root` is concatenated into the state and into T without a size check. A wrong length cannot pass, because the
  proof fixes the 253-byte T layout. A size check would make that explicit and avoid relying on the program's layout.

### L-3 (low): exiting an empty leaf churns the frozen outpoint
- `exit` with `pk = 0^32, bal = 0` recreates the same F and adds a 0-sat output. That output is dust, so the
  transaction is non-standard and needs a miner. It invalidates other users' pre-built exits (G2 "rebuild latency").
- Fix: require `bal > 0` in `exit`.

### L-4 (low): genesis tree data is not on chain
- The genesis head can commit to a non-empty tree, as in `test_offline.py:48`, but no DA blob covers it, so
  `replay_da` from genesis is incomplete.
- Fix: require an empty genesis tree with value 0, or publish genesis DA in the genesis witness. The SPEC should state
  that users verify the genesis transaction (out0 head, `root` sum equal to the value).

### I-1 (info, prototype only): the stand-in oracle key comes from a public label
- `ORACLE_SK = key("proof-oracle …")` is SHA-256 of a string in the source, as are the operator and prover keys. The
  "trusted" stand-in is therefore not secret: anyone with the repository can authorise any transition.
- Acceptable for offline tests, but REPORT should say so. Live gsr-net runs should use a random secret.

### I-2 (info): SPEC/code mismatches
- SPEC §4.1 says config is 213 B; the code has `CONFIG_LEN = 209`.
- SPEC §4.6 requires input 0 nSequence `0xfffffffe`, which is not enforced (H-2).
- SPEC §2/D-11 say "deposits and requests refuse the last index" but omit that the cert does not (H-3).
- THREAT_MODEL M6 mentions "0-sat P2A anchors", but D-11 rejected anchors in favour of sponsors.
- T4 says "anchors are 0 sat", which is stale.
- `exit_owner` (T7, G4, SPEC §7.3) is not implemented (D-12 says so); T7's mitigation partly relies on it.

### I-3 (info): the lineage check uses CURRENT_TAPTREE_ROOT
- The induction in SPEC §4.3 says "a head-form output can only be spent through HEAD_ROOT leaves". The code compares
  the grandparent against the *current* taptree root, so an output whose tree contains `settle_*` next to an attacker
  leaf passes lineage, within its own root.
- This is harmless today, because every consumer of foreign value (deposit collect, request, cert) pins the constant
  HEAD_ROOT. The SPEC argument should state that dependency, or the head leaves should compare against a constant.

## Checked and found sound (given STARK soundness and a correct program)
- **Lineage induction for HEAD_ROOT heads.** The parent hash is checked against the prevout txid with vout 0; there is
  a genesis base case. The grandparent split is unique: sizes are fixed by `g5[4]`, and the AND mask forces an empty
  scriptSig in every 41-byte input. G.out0 is head-form for the same id. Only settle leaves output head-form at out0,
  and freezes output F-form. Copies made directly fail at their first settle (N1 confirms).
- **Certificate authentication.** V has one input, spending the VSPK at G_v:0. The VSPK root is the config's
  VERIFY_ROOT, so the verify leaf ran, and it fixes outputs 0..m−1 as certs. The "not last output" rule excludes V's
  unconstrained change. `pi` contains `bridge_id`, so a cert cannot cross bridges, and a cert is spent once. A fake
  cert fails (N2).
- **Settlement value conservation.** `n_in = 3 + d + r`; every middle input is a listed deposit or request with its
  spk checked. Amounts come from OP_TX; `out0 = old + Σ − wd_total`; W amount = wd_total; `n_out` is exact. The
  sponsor is last, and no covenant output accepts the last index except the cert (H-3).
- **The "sponsor" slot cannot be another covenant output.** F and W need index 0, VSPK needs n_in = 1, and
  deposits/requests refuse the last index, so none of them can be passed as the sponsor.
- **T binding.** Every field except `new_root` is fixed-width or a hash. `pi` covers old_root and seq, which prevents
  replay.
- **Exit and split arithmetic.** U64 truncation of `bal`/`sL`/`sR` is caught by the root-sum equals UTXO value check.
  The exit pays exactly `bal` to `5120‖pk`, and the remainder F carries the recomputed root. Split children carry exact
  sums, and zero children are omitted. Leaf/node hashing is domain-separated (00/01 prefixes and different lengths).
- **W expansion.** COLLATE output encoding matches `collate_outputs`. The program makes the W amount equal the sum of
  its outputs (the Script does not re-check it).
- **OP_TX usage.** Selectors are constants and scope operands are script constants or derived values, so no reserved
  version is reachable. COLLATE outpoint is 36 B.
