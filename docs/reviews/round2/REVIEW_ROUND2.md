# Adversarial review, round 2 (independent reviewer)

Scope: `BRIEF.md` §2 (P1–P4), `THREAT_MODEL.md`, `SPEC.md` (esp. §11), `DECISIONS.md`
(D-18..D-23), `docs/reviews/round1/REVIEW_ROUND1.md`, and the prototype
(`covenants.py`, `script_builder.py`, `ledger.py`, `transactions.py`, `test_offline.py`, `gsrlib.py`,
`measure_verifier_tx.py`, `check_optx_opcode.py`). Consensus semantics were read directly from the
gsr-net worktree (read-only): `src/script/op_tx.cpp`, `src/script/interpreter.cpp`
(0xc2 BigUint opcodes, CLTV/CSV), `src/consensus/tx_verify.cpp` (BIP 68),
`src/primitives/transaction.h`. Nothing under `core/gsr/` was modified.

Baseline: `test_offline.py` run through a wrapper in the scratch dir (so no project
file was touched): **all 34 cases pass** (positives validate, negatives fail with the
expected error). I also wrote attack scripts in the scratch dir that import the
prototype modules and check crafted transactions with `gsrlib.measure_txs`
(the same `GetTransactionVaropsBudget + VerifyScript` path consensus uses).

Demonstration status is stated per finding. **H-1 is demonstrated** (a crafted
transaction that passes consensus). The rest are readings or design/economic
observations.

---

## Findings

### H-1 (High, theft): `freeze_request` lets any third party seize the request bond — DEMONSTRATED

- Code: `covenants.py:636-669` (`build_freeze_request`) and `covenants.py:602-615`
  (`freeze_output_checks`); builder `transactions.py:286-302`.
- `freeze_request` has inputs `[head, request, sponsor]` and is constrained to
  `n_out == 2`: `out0 = F(bid, root, D)` with `out0.amount == head.amount`
  (`freeze_output_checks`), and `out1` is the unconstrained sponsor change. The
  request UTXO (the bond) is consumed as input 1 but **no output returns it to the
  requester**. Value flows: `in = head + bond + sponsor`, `out = head(F) + change`,
  so `change = bond + sponsor − fee`. The bond lands in the freezer's change.
- `freeze_request` requires **no signature from the requester** (the request's
  `with_head` leaf, `covenants.py:853-867` via `REQ_WITH_HEAD`, only checks input 0 is
  the head and `1 ≤ idx ≤ n_in−2`), so **anyone** can trigger it against a pending,
  K-old request that belongs to someone else.
- Attack: a user (Carol) posts a forced request with a bond. The operator fails to
  settle it within K (the precondition for any freeze). A third party (Mallory)
  broadcasts `freeze_request` over Carol's request, sponsoring with her own coin.
  The bridge freezes (fine), **and Mallory's change output captures Carol's bond**.
  Carol can no longer use the `refund` leaf (`REQ_REFUND`, `covenants.py:898-914`) —
  the UTXO is gone — so the round-1 M-1 fix is defeated for the consumed request.
- Demonstrated: `scratchpad/review2/probe_bond.py` and `probe_bond2.py`. With the
  prototype `REQ_MIN = 5000`, Mallory nets `+4264 = bond − fee` and the tx passes
  consensus; with a `500_000`-sat bond she nets `+499_264`. The protocol does **not**
  cap the captured amount — it equals the full request UTXO value, which the user
  chooses (≥ `REQ_MIN`). When the requester *is* the freezer, the bond returns to
  them via their own change (so the intended self-freeze is unaffected); the theft is
  purely third-party.
- Breaks: P1 ("no party but the owner can take a user's BTC"); `SPEC.md` §4.5 "so no
  bond is locked by a freeze; by then the request was settled or has made the head
  freezable"; `THREAT_MODEL.md` L10 (residual "None") and D-20/M-1 (the refund leaf
  is unreachable once `freeze_request` consumes the request). It also makes freezing
  *profitable* for an opportunistic watcher, which erodes the operator's K-block
  grace (a watcher is paid to freeze the instant a request turns K-old).
- Scope note for the caller: this steals the **request bond** (a voluntary fee, user
  chosen, ≥ `REQ_MIN`), not L2 principal; L2 balances remain exitable from the frozen
  pool. It is one bond per bridge-freeze. It is nonetheless demonstrated theft of user
  BTC by a non-owner and falsifies an explicit "None" residual, hence High.
- Suggested fix: make `freeze_request` pay the bond back to the requester, mirroring
  the exit pattern. Require `n_out == 3` with `out1 = (input1.amount, 0x5120 ‖ req.pk)`
  where `req.pk = req[32:64]` (read input 1's amount via `OP_TX S_IN_AMT <1>`), and
  `out2` = sponsor change. Anyone may still freeze for a censored user, but the bond
  can only go to the requester. (Returning it immediately also lets you drop the 2K
  wait for this path.) Alternatively fold the bond into `F` and account it in the
  side-system tree — but that breaks the `F.value == sum(node)` invariant, so the
  dedicated-output fix is cleaner.
- Negative test to add: build a third-party `freeze_request` whose `out1` does **not**
  pay `input1.amount` to `0x5120 ‖ req.pk`; it must fail (e.g. `NUMEQUALVERIFY` /
  `EQUALVERIFY`). Positive: a `freeze_request` (by anyone) that returns the bond to
  `req.pk` passes, and the captured-change variant now fails.

### L-1 (Low, liveness/P2): unilateral exit needs an external L1 sponsor because `exit_owner` is unimplemented

- Code: `covenants.py:289-414` (`build_f_exit`) pays `bal` to `0x5120 ‖ pk` and takes the
  fee from a separate sponsor input (`transactions.py:320-346`); `exit_owner` (fee drawn from
  `bal`) is specified (`SPEC.md` §7.3, D-12) but **not implemented**.
- Consequence: a user whose only funds are their bridged L2 balance, and who holds no
  spendable L1 coin, cannot pay the exit fee themselves. Because `exit` is
  signature-free and pays only the owner's key, a watcher who sponsors someone else's
  exit pays the fee and receives nothing — there is no fee incentive, so the "a watcher
  can exit for an offline user" story (D-12, G2) has no economic backing in the
  prototype. This weakens P2 ("get BTC out … within bounded cost") for users with zero
  L1 balance and during fee spikes (M4).
- Property: P2 (unilateral exit) for a sub-class of users.
- Demonstrated: no (reading); the positive-path exits all require a sponsor in the code.
- Suggested fix: implement `exit_owner` (CSFS by `pk` over `(bridge_id, dest_spk, fee)`,
  fee paid out of `bal`, no sponsor needed), as the SPEC already specifies. Until then,
  state in the report that P2 assumes the exiter can supply an L1 fee input.
- Negative test to add (once implemented): `exit_owner` with a fee > bal must fail;
  with a signature over a different `dest_spk` must fail.

### L-2 (Low, economic/doc): `REQ_MIN` does not raise the net cost of a freeze-via-spam, because bonds are refundable

- Code: `covenants.py:654-656` (`REQ_MIN` on the freezing request), `covenants.py:898-914`
  (refund after 2K), `ledger.py:265-266` (bonds credited to the beneficiary only when
  settled).
- Observation: the M-1 refund leaf (necessary so bonds are not locked) means a
  spam attacker recovers every bond after 2K **if the operator fails to settle them**.
  So `REQ_MIN` compensates the operator for requests it actually processes (D-7), but it
  does **not** add to the attacker's net cost of a *successful* freeze-via-spam — that
  cost is the posting fees plus a 2K-block lock-up of the bonds, not the bonds
  themselves. `THREAT_MODEL.md` L4's cost estimate ("× (posting fee + REQ_MIN)") treats
  `REQ_MIN` as sunk; it is recoverable. (With H-1 unfixed, a freezer even profits the
  bond; with H-1 fixed, the bond returns to the requester.)
- Property: liveness economics (forced-freeze griefing). Freeze itself is safe, so this
  is a quantification/documentation issue within the accepted L4 residual, not a safety
  break.
- Suggested fix: restate L4/REPORT §7 so the attacker cost is "posting fees + 2K lock-up
  of bonds", and keep `REQ_MIN` framed as per-request operator compensation, not a
  freeze deterrent.

### Info findings

- **I-1 W-tree expansion has no on-chain sum-conservation check.** `build_w_expand`
  (`covenants.py:244-258`) commits outputs `0..k−1` to `h_out` (amount+spk) and sets
  `n_out == k+1`, but never checks `Σ outputs == W.value`. Conservation holds only
  because the proven tree is internally consistent (`ledger.build_wtree` makes each
  node amount equal its child total) and every W UTXO descends from a proof-backed
  settlement. Sound under proof soundness, but there is no defence-in-depth: a
  verifier/program bug that mints an inconsistent `wd_kh` would not be caught here.
  Consider adding `Σ(outputs 0..k−1) == W.value` to the expand leaf (one `OP_TX`
  RANGE-amount collate + compare).
- **I-2 Non-empty genesis OP_RETURN may be non-standard, and genesis DA/tree is not
  script-enforced.** `transactions.Bridge.genesis` (`transactions.py:127-143`) publishes the initial
  leaves in an OP_RETURN (L-4 fix). For >1 account this exceeds the usual 80-byte
  OP_RETURN policy, so a multi-account bootstrap genesis may be non-standard; and
  nothing in Script forces `out0` root == hash of the OP_RETURN leaves. It remains a
  "verify the genesis once" assumption (SPEC §4.1). DA replay completeness from the
  genesis blob + settlement blobs was verified (see below). Recommend: state the
  empty-genesis (value 0) default, or document the one-time user verification and the
  OP_RETURN size.
- **I-3 Grandparent parse mask is bounded to 128 inputs** (`NIN_MAX_LOG2 = 7`,
  `covenants.py:32,500-506`). Legitimate bridge transactions have ≤ 67 inputs
  (`3 + DMAX + RMAX`), so no false negatives; for a crafted grandparent with >128
  inputs `OP_LEFT` clamps the mask and the `AND`-equality would force the extra input
  bytes to zero, but the attacker still cannot reach the genesis base case, so no
  exploit. Worth a one-line assertion/comment that `g_head[4] ≤ 128`.
- **I-4 Transfers have no dust floor.** `ledger.run_program` enforces `amount ≥ DUST`
  and `standard_dest` for withdrawals and requests (M-3), but not for transfers
  (`ledger.py:232-237`), so sub-330-sat account balances can exist and are then
  un-exitable (dust output). Not exploitable against a third party (an attacker only
  burns their own funds; an unsolicited credit *adds* to a victim's balance). This is
  the accepted M4 min-exitable-balance residual; a transfer dust floor would make it
  explicit.
- **I-5 Stand-in oracle key is public (round-1 I-1, acknowledged D-14).** Any script-level
  attack that requires forging `ORACLE_SK` is out of scope (the stand-in is the declared
  trusted element). All findings above are independent of the proof: they hold against
  well-formed, program-consistent public inputs.

---

## Round-1 fixes: verified correct and complete

| R1 | Verdict | Evidence |
|---|---|---|
| H-1 version-1 `freeze_request` | **Sound** | `covenants.py:659-666` forces `TX_VERSION ≥ 2` and checks nSequence disable/type bits and `age ≥ K`. Consensus BIP 68 is gated on `tx.version >= 2` (`tx_verify.cpp:60`), and `tx.version` is `uint32_t` (`transaction.h:299`), so the OP_TX read (uint32) and the consensus comparison (uint32) agree — no signed/unsigned bypass. The CSV-based timers additionally fail for version < 2 (`CheckSequence`, `interpreter.cpp:2763-2765`). Tests N9/H-1/M-2 pass. |
| H-2 attacker-chosen `last_settle_height` | **Sound** | State is 68 B with no time field (`STATE_LEN=68`). `settle_any`/`freeze_timeout` use `<T_op>`/`<T_freeze> CSV` on the head input (`covenants.py:624-625,827-829`). `CheckSequence` requires version ≥ 2, disable bit clear, type match (`interpreter.cpp:2755-2797`); operands come from config, block-based, `< 2^16` (`make_config` asserts). Only the four head leaves spend the head, all producing head-form (settle) or F-form (freeze), so the head UTXO age is exactly time-since-last-settlement. Tests "NEG settle_any/freeze_timeout before/too early" give UNSATISFIED_LOCKTIME. `locktime` passed by `settle_tx` is no longer read by any leaf. |
| H-3 cert destroyed via fake head | **Sound** | `build_cert_with_head` adds `idx == 1` **and** `idx ≤ n_in−2` (`covenants.py:935-937`), so a cert needs `n_in ≥ 3`; a 2-input `freeze_timeout` (`check_count S_NIN 2`) cannot hold it. No other covenant output can sit at `n_in−1` either (head/F/W require idx 0; deposits `2..n_in−2`; requests `1..n_in−2`). Tests H-3 / control pass. |
| M-1 bond refund after 2K | **Partly undermined by H-1** | The `refund` leaf (`covenants.py:898-914`, `<2·K> CSV`, `H(config)==req.bid`, CHECKSIG `req.pk`) is correct in isolation and tested (refund / NEG-before-2K / NEG-wrong-key). But it is unreachable for a request consumed by `freeze_request` (see H-1), so the "no bond locked/lost by a freeze" guarantee does not hold for that request. |
| M-2 REQ_MIN + RMAX=32/verify4 | **Sound (script); see L-2 for economics** | `freeze_request` enforces `input1.amount ≥ REQ_MIN` (`covenants.py:655-656`); settlement `nr ≤ RMAX=32` (`covenants.py:698`); `verify4` present (`covenants.py:1009`). Junk/dust-bond requests can still be settled (consumed) but cannot freeze (test M-2 passes). Note the single-bridge capacity is 32 requests/settlement serialised on the head; "128 per V" is across 4 bridges. |
| M-3 payout standardness | **Sound** | `ledger.standard_dest` restricts to P2WPKH/P2WSH/P2TR and `run_program` rejects `dest_len>34`, non-standard spk, or `amount<DUST` for withdrawals (hard Reject) and requests (deterministic "rejected"); `parse_req` reads the sig from the fixed offset 111 so an oversized `dest_len` cannot shift it. Every W-expansion output is therefore standard. |
| M-4 R_FLOOR in collect | **Sound** | `dep_min` (`covenants.py:870-877`) enforces `R_FLOOR ≤ R` and `R < 0x10000`; `R < 0x10000` forces bytes 2–3 to zero, so the CSV disable (bit 31) and type (bit 22) flags are clear and the `refund` CSV (`covenants.py:885-886`) is block-based. Tests M-4 / control pass. |
| L-1 canonical numbers | **Sound** | `canon` (`covenants.py:174-178`) checks `size ≤ max_len` and `x == x+0` (minimal) via BigUint `OP_ADD`; empty = canonical zero. Applied to `wd_total`, `bal`, `nonce`, `idx`, `sL`, `sR`. All other witness items are size-checked or hash-bound (I verified each settlement witness item is pinned by a hash or `size_eq`; third parties cannot pad the wtxid). Test L-1 passes. |
| L-2 new_root size | **Sound** | `size_eq(new_root, 32)` (`covenants.py:767`). |
| L-3 bal > 0 | **Sound** | `OP_0NOTEQUAL`/`VERIFY` on `bal` in `build_f_exit` (`covenants.py:349`); test L-3 passes. |
| L-4 genesis DA | **Present** | genesis OP_RETURN with initial leaves (`transactions.py:136-139`); replay completeness verified. Residual: not script-enforced / size (I-2). |
| I-2 SPEC/code mismatches | **Fixed** | `CONFIG_LEN=209` matches SPEC §4.1; §4.6 nSequence/CSV matches; cert last-index documented. `exit_owner` still unimplemented (→ L-1). |
| I-3 lineage vs current root | **Sound** | Lineage computes the grandparent Q with `S_ROOT` (current taptree root) while every foreign-value consumer (`head_input0_check`, `covenants.py:232-239`) pins the **constant** `HEAD_ROOT`. I re-derived the induction: head-form outputs are only spendable via `HEAD_ROOT` leaves (NUMS key, no key-path, modulo R-PQ); only `settle_*` emits a head-form `out0`; `settle_*` runs the 2-level lineage; the genesis outpoint (`config[0:36]`) is spent exactly once, so no copy can reach the base case. Sound. |

## Checked independently and found sound

- **Lineage induction / covenant-copy theft (T2, N1).** Parent `P` and grandparent `G`
  are both pinned by hash to the real ancestry; the only base case is the (unique,
  already-spent) genesis outpoint; consumers pin constant `HEAD_ROOT`. A direct copy
  fails at its first settle (demonstrated by N1, `EQUALVERIFY`).
- **Certificate authentication (T3, N2/N4).** `cert_auth` pins V (1 input, `scriptSig`
  len 0, `prevout.vout == 0`), reflects `G_v` as VSPK(prover_pk), and requires the cert
  input `vout < n_out−1` (not V's change). Certs are per-`pi = H(bid‖th)`, spent once,
  and the cert leaf pins input 0 to the head of its own `bid`, so no cross-bridge reuse.
  `verify{1,2,4}` mint exactly `m` certs of 330 sat each; `PI = H(H(c_1)‖…‖H(c_m))` binds
  all of them to one proof.
- **Settlement value conservation (T4, N8).** On-chain, `out0 = oldv + Σdep + Σreq − wd_total`
  with `oldv`, `Σdep`, `Σreq` read via OP_TX (real amounts); `W = wd_total`; `n_out`
  exact; the cert's 330 and the sponsor flow only to the (last) change output; the
  head value is bound to the proven tree sum through `pi`. No covenant value reaches
  fees or foreign outputs. N8 (`NUMEQUALVERIFY`) confirms a 1,000-sat leak is rejected.
- **The macro settle loop.** Each `LOOP_dep`/`LOOP_req` iteration binds record `j` to
  input `2+j` (deposits) / `2+nd+j` (requests), guarded by `j < n`; skipped iterations
  are runtime no-ops that leave `recs/total/j` unchanged (the IF body is symbolically
  stack-neutral, asserted at build time). `n_in == 3 + nd + nr` accounts for every
  input; the sponsor is forced to the last index and cannot be a covenant output.
- **Relative-timer safety (L5) and operator behaviour.** Only settlements/freezes spend
  the head; nothing else resets the CSV timers. An operator (or any prover-capable
  party) can suppress `freeze_timeout` indefinitely by settling empty batches, but
  cannot stop `freeze_request`: a request's age is relative to its own UTXO and is not
  reset by head churn, and a *valid* request must be honoured if settled (the program
  cannot mark it rejected without the user's key), so censorship resistance and the
  `max(T_freeze, K+δ)` bound hold.
- **Exit / split arithmetic (T6, T7, N6/N7).** Sibling sums are bound into the node hash,
  so the accumulated subtree sum is authenticated and checked equal to the F UTXO value;
  `rem = value − bal` underflows (SCRIPT_ERR_SUB_UNDERFLOW) if `bal > value`; exit pays
  exactly `bal` to `0x5120‖pk`; split children carry exact disjoint sums with zero
  children omitted. Double-exit is impossible (leaf zeroed in the successor root; old F
  UTXO consumed). Redirect/inflation rejected (N6/N7).
- **W-expansion correctness (T5).** Outputs `0..k−1` are byte-exactly committed to
  `h_out`; the change (output `k`) is the expander's; users are paid the committed
  amounts. (Sum-conservation relies on the proof — see I-1.)
- **OP_TX / number handling.** Verified against `op_tx.cpp` and `interpreter.cpp`:
  selectors are constants; scope operands accept trailing-zero padding (handled by
  `canon` where it matters); reserved selector versions are IMMEDIATE_SUCCESS but
  unreachable (all selectors are script constants with byte 0 == 0); CSV/BIP 68 require
  version ≥ 2 and reject disable/type-flag abuse.
- **DA replay completeness (D1–D3).** `replay_da(D, [genesis_da, *settlement_das])`
  reconstructs the post-settlement tree exactly (demonstrated: root and total match in
  `scratchpad/review2/probe1.py`); the genesis blob and settlement blobs share the 48-B
  record format and the wtree-layout tail is ignored by the replay parser.
- **Mass-exit path (P2).** Direct exits from the root-level frozen UTXO (full-depth
  path, no split required) validate for every account (demonstrated in `probe1.py`), so
  unilateral exit does not depend on anyone performing splits.
- **version-3 / TRUC `freeze_request`** validates at the script level (version ≥ 2),
  demonstrated in `probe1.py`.

## Method notes / reproduction

Scratch scripts (import the prototype, `sys.path.insert`, `sys.dont_write_bytecode`):
`scratchpad/review2/run_baseline.py` (wrapped `test_offline`, writes JSON to the scratch
dir, not the project), `probe1.py` (DA replay, direct exit, TRUC freeze),
`probe_bond.py` / `probe_bond2.py` (H-1 demonstration). Consensus checks use
`gsrlib.measure_txs`. No node was started and nothing was broadcast.
