# Adversarial review, round 2b (D-24, D-25, D-26 and closure of round-2 H-1)

Scope: the three round-2 fixes and nothing else.

- D-24: `freeze_request` returns the bond.
- D-25: `exit_owner`.
- D-26: withdrawal-tree value check.
- Whether round-2 H-1 is closed.

Code read:
- `bridge/covenants.py`, `transactions.py`, `ledger.py`, `test_offline.py`, `script_builder.py`, `gsrlib.py`.
- Consensus and policy source, read-only by absolute path under `core/gsr/gsr-net/src`: `script/op_tx.cpp`, `script/interpreter.cpp` (CSFS), `policy/policy.{h,cpp}`, `policy/ephemeral_policy.cpp`, `policy/truc_policy.h`.

Nothing under `core/gsr/` was modified, no node was started, and nothing was broadcast.

**Baseline.** `test_offline.py` was run through a wrapper in the scratch dir, so the measurement JSON went to the scratch dir. All 42 cases are as expected. The project's `measurements/offline_lifecycle.json` is unchanged (md5 `80d78df1…` before and after).

**Attack scripts.** In `scratchpad/review3/`:
- `a_freeze_request.py`, `b_exit_owner.py`, `c_dust.py`, `d_wexpand.py`, `e_dust_program.py`, `f_malleability.py`.
- They import the prototype and check crafted transactions with `gsrlib.measure_txs`, the consensus path.
- Standardness is checked with a line-by-line port of `GetDustThreshold`, `IsStandardTx` (dust) and `PreCheckEphemeralTx` (`c_dust.py`), because no node may be started.

## Verdict

- **Round-2 H-1 is closed.** I found no way for a third party to keep, divert or lock the request bond in `freeze_request`. Evidence is in the "D-24" section below.
- **D-24 and D-26 are correct as implemented.**
- **D-25 is correct as an authorisation mechanism.** It does not fix the problem in M-1, which it shares with `exit` and `split`. M-1 contradicts the round-2 disposition of I-4 ("not exploitable against a third party").

## Findings (ranked)

### M-1 (Medium, liveness / P2): a sub-dust leaf traps its last co-tenant, and permissionless splits let an attacker choose the victim — DEMONSTRATED

**Where the problem comes from.**
- Exits: `covenants.py:417-434` (`with_rem`: F′ carries `rem = value − bal` for both `exit` and `exit_owner`).
- Splits: `covenants.py:483-497` (split children carry their exact sums).
- The program has no dust floor on transfers or on balances left behind: `ledger.py:232-237` (transfers), `:238-245` (only the withdrawn *amount* is checked against `DUST`, not the remainder), `:265-266` (bond credit).

**Why the victim is stuck.**
1. Every spend of a frozen output must recreate the value of the leaves it does not pay out, either as F′ (exit) or as a child F (split).
2. If those leaves sum to `s` with `0 < s < 330` sat, that output is dust (P2TR threshold 330 at 3,000 sat/kvB; `policy.cpp:27-64`).
3. A transaction with a dust output must have a fee of exactly 0 (`ephemeral_policy.cpp:23-31`; `policy.cpp:158-162` allows at most one dust output).
4. Its dust output must also be spent by a child in the same package. The only covenant spends of a sub-dust F output are:
   - `exit` of the dust leaf (pays `< 330` to `5120‖pk`: dust again);
   - `split` (creates a `< 330` child);
   - the dust owner's own `exit_owner` (needs their signature).
5. So whoever exits last from a frozen output that still holds a sub-dust remainder cannot get any standard transaction relayed. Sponsored `exit`, `exit_owner` (any fee) and `split` all fail.

**Targeted attack.**
1. While the bridge is live, Mallory parks a 1-sat leaf at the victim's sibling index. With the reference program this costs one deposit and one transfer. Leaves take the lowest free index, so Mallory can place it next to a newly joined user (`e_dust_program.py`: the victim lands at index 1, and Mallory's index 0 is reduced to 1 sat by a transfer; the program accepts).
2. After the freeze, Mallory splits down the victim's path. Every split is standard as long as the sibling subtrees hold 0 or at least 330 sat.
3. That leaves the frozen output `{victim, 1 sat}`. From it:
   - victim `exit_owner` → outputs `[1, 499 200]`, fee 800: non-standard;
   - sponsored `exit` → `[1, 500 000, change]`: non-standard;
   - victim `split` → `[500 000, 1, change]`: non-standard;
   - `exit_owner` with fee 0 is allowed as ephemeral dust, but its only possible child (the exit of the 1-sat leaf) has a dust output and a non-zero fee: non-standard.
4. All of these are consensus-valid (`c_dust.py`: 16/16 as expected).
5. The victim's 500 000 sat can only leave through a miner that accepts non-standard transactions, or with Mallory's cooperation.

**Without an attacker.** Small balances (micro-payments, withdrawal remainders, small bond credits) are normal in an L2. The last honest exiter of any frozen output whose remaining sub-dust sum is in `(0, 330)` is stuck. `c_dust.py` shows this: the last `exit_owner` from the root leaves `[1, 499 200]`.

**What it breaks.**
- P2 (unilateral exit within bounded cost) for the victim, under the standard policy the project explicitly tests against (D-15, `-acceptnonstdtxn=0`).
- It contradicts SPEC §11 I-4 ("such balances are below the exit threshold anyway", `SPEC.md:413`) and THREAT_MODEL G3 ("harmless", `THREAT_MODEL.md:122`).
- No coins are stolen, and recovery through a miner remains possible. Hence Medium rather than High.

**Fix.**
- (a) The program enforces `bal = 0 or bal ≥ 330` for every leaf after every batch: transfers, withdrawal and request debits, and the beneficiary credit. Users also check it at genesis. Then every non-empty subtree sum is at least 330, so no exit or split can create a dust F output, and every `exit` payout is at least 330.
- (b) Optionally, as defence in depth in Script:
  - `exit`/`exit_owner` may omit F′ when `0 < rem < 330` (the remainder goes to fees);
  - `split` may omit a child whose sum is `< 330`.
  Those leaves are unexitable anyway, so burning them is better than letting them trap a neighbour.

**Tests.**
- The program rejects a transfer (and a withdrawal) that leaves `0 < bal < 330`.
- `{victim, 1-sat}` frozen output: with fix (b), the exit without F′ passes.
- Add the dust/ephemeral policy port from `c_dust.py` to `test_offline.py`, so that every positive-path transaction is also checked for standard outputs.

### L-1 (Low, witness malleation / pinning): lineage items are unchecked in the genesis base case — DEMONSTRATED

**Where.** `covenants.py:564-586`. When `pprev == genesis outpoint`, the `notbase` branch is skipped and `g5, gi, gn, go, gr, gstate` are dropped unread. This affects `freeze_request` (the H-1 path) and `settle_*` whenever they spend the head created by genesis.

**Attack.**
- Anyone relaying the transaction can stuff these six items with arbitrary data. The txid stays the same and the wtxid changes.
- Leaf version 0xc2 has no per-item standardness limit: the 80-byte `MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE` applies only to 0xc0 (`policy.cpp:321-341`). Only the 400 kWU transaction cap bounds the padding.
- The sponsor's signature does not cover other inputs' witnesses.
- Demonstrated: a base-case `freeze_request` with 5,000 B of junk is valid with the same txid (+5,004 WU; `f_malleability.py`).

**Impact.** A variant that propagates first can cut the feerate of S1 or of a genesis-head `freeze_request` by up to about 100×. Core does not replace a transaction by one with the same txid and a different witness, so this pins the transaction until the bloated version confirms. It happens once per bridge and depends on winning a race. It also falsifies SPEC §2 "third parties cannot pad witnesses".

**Fix.** In the base case, require the six items to be empty (CAT them and check that the size is 0).

**Test.** A base-case `freeze_request` and `settle` with a non-empty `gi` must fail.

### I-1 `exit_owner` signature binds `pk`, not the leaf — DEMONSTRATED

- **Where.** `covenants.py:359-370`. The message is `H(tag ‖ bid ‖ fee ‖ dest)`, while L2 transfers and withdrawals bind the index (`ledger.py:89-94`).
- **What happens.** If a pk owns two leaves, one signature exits both, to the same dest and with the same absolute fee (`b_exit_owner.py` B2, using a genesis tree with alice at indices 0 and 5).
- **When pk can repeat.** The reference program credits by pk (`ledger.py:208-214`), so duplicates arise only from a genesis tree or from a production program that does not enforce uniqueness. SPEC never states uniqueness as an invariant.
- **Harm.** Low: the money still goes to an owner-chosen dest. But a signed exit, including every fee bump the owner ever signed, stays valid until the leaf is gone and cannot be revoked. A miner will pick the highest signed fee.
- **Fix.** Bind `bal ‖ nonce` (or the leaf hash, which is computed in Script anyway). This still lets a watcher rebuild against the latest frozen output (G2), because neither value changes across splits or other users' exits.

### I-2 `exit_owner` transaction fields are unsigned — DEMONSTRATED, benign except TRUC

- **Where.** `covenants.py:406-443`. Only `n_in`, `n_out` and all outputs are pinned.
- **What a third party can change.** Version, nLockTime and nSequence. The variants v1, v3, locktime 800 000 and nSequence 10 all pass (B4).
- **Why it is mostly harmless.** Every variant has the same outputs and the same fee, so none can RBF another, and the effect is identical.
- **The one real effect.** A v3 (TRUC) variant that propagates first means:
  - the F′ output can then be spent while unconfirmed only by one v3 child of at most 1,000 vB;
  - v2 sponsored exits cannot chain on it (`truc_policy.h:27-34`).
  This is a small throughput grief during a mass exit.
- **Fix.** `TX_VERSION == 2`, one OP_TX call. Extra inputs and outputs are already rejected (B5, B6: `NUMEQUALVERIFY` on the counts).

### I-3 `idx` bits above `depth` are ignored (`exit` and `exit_owner`) — DEMONSTRATED

- **Where.** `covenants.py:373` (`canon(idx, 4)`), `:393-400`. The loop consumes `depth` bits and then drops `idx`.
- **What happens.** `idx + m·2^depth` is accepted (`f_malleability.py`: `exit_owner` with `idx + 12345·2^8`, `exit` with `idx + 2^31`).
- **Effects.**
  - The wtxid can be malleated (up to 3 extra bytes).
  - A watcher that parses the exited index naively gets it wrong and computes a wrong new root, though it will notice the mismatch against F′.
  - The "no third-party padding" claim (round-1 L-1) does not hold for `idx`.
- **Fix.** Require `idx == 0` after the loop instead of dropping it.

### I-4 D-26 uses `==` where `≥` is strictly better — DEMONSTRATED

- **Where.** `covenants.py:256-260`.
- **Correctness.** Under the reference program, node value always equals Σ children (`ledger.py:144-155`), so the check never fires on an honest tree. A 20-withdrawal, 2-level tree expands at every node (`d_wexpand.py`).
- **Behaviour under a program bug.**
  - Before D-26: an over-funded node leaked the excess to the expander, and an under-funded node could be completed by a sponsor.
  - With `==`: both cases are locked forever, together with every user payout under that node. The tree has no other leaf.
- **Why `≥` is better.** `OUT_TOTAL − amount(k) ≥ own value` blocks the leak just the same, since outputs are pinned by `h_out` and no value can leave. It still lets anyone, for example the affected users, top up a shortfall.
- **Fix.** Replace `NUMEQUALVERIFY` with `GREATERTHANOREQUAL VERIFY`.
- **Tests.** An under-funded node with a sponsor top-up passes; an over-funded node still fails. Today both fail with `NUMEQUALVERIFY`.

### I-5 Raw-key P2TR payouts need untweaked key-path signing — DEMONSTRATED

- **Which outputs.** The bond return `0x5120 ‖ req.pk` (D-24) and `exit` outputs.
- **Who can spend them.** The holder of the L2 secret key, with a BIP 340 signature by the *untweaked* key over the BIP 341 key-path sighash (A8 passes).
- **Who cannot.** A BIP 86 wallet that tweaks, including the prototype's `Wallet`/`keypath_sign` (A8b fails with `SCHNORR_SIG`). The live run never spends the returned bond.
- **Is it acceptable?** Yes. The owner chose pk, so there is no hidden-script-path issue. L2 messages are tagged SHA-256 preimages, distinct from TapSighash, so reusing the key across layers is safe.
- **Action.** Document that users need a `rawtr(KEY)` descriptor (Bitcoin Core supports it), and add a spend test.

### I-6 `REQ_MIN` must stay at least 330

- **Where.** `covenants.py:692-693`, `:708-710`.
- **Why.** Output 1 of `freeze_request` is the whole bond at a P2TR. If a deployment set `REQ_MIN < 330`, a bond in `[REQ_MIN, 330)` would make every `freeze_request` for it non-standard (dust output with a non-zero fee).
- **Status.** The prototype value 5,000 is fine. The production value is "see REPORT §7".
- **Action.** Add an assertion.

## D-24 (`freeze_request`, `covenants.py:670-713`): checked, sound

Every case below was run in `a_freeze_request.py` (all as expected), on top of F20–F22 in `test_offline.py`.

**Rejected attempts to divert the bond:**

| Case | Attempt | Result |
|---|---|---|
| A2 | Bond output 1,000 sat short, with the difference in the freezer's change | `NUMEQUALVERIFY`, `:708-710` |
| A3 | A fourth output | `NUMEQUALVERIFY` on `n_out = 3`, `:711` → `:638` |
| A4 | Bond moved to index 2 | `EQUALVERIFY` |
| A5 | Request at input 2, sponsor at input 1 | `EQUALVERIFY`: the input-1 spk must be the request form, `:686-690` |
| A9 | A second request swept in as a fourth input | `NUMEQUALVERIFY`, `n_in = 3` |

**Accepted cases:**
- A6: version 3 passes.
- A7: an attacker's own request with pk `0^32` and an invalid `l2sig` can freeze, and its bond goes to an unspendable key. The attacker burns only their own bond, and the forced freeze by a junk request is the accepted L2/L4 residual.

**Why the bond cannot be diverted:**
- All reads are fixed indexes: `S_IN_SPK/S_IN_AMT/S_IN_SEQ <1>` and `S_OUT_SPK/S_OUT_AMT <1>`.
- `req.pk = req[32:64]` is bound by `H(req)` in input 1's spk, so a freezer cannot change where the bond goes.
- `0x5120 ‖ <any 32 bytes>` is a standard output, so a requester cannot make the freeze unrelayable.
- Value balance: in = head + bond + sponsor; out = F (= head, `:647-648`) + bond + change, so change ≤ sponsor.

**What could be placed at input 2 instead of a plain coin:**
- head, F and W leaves need index 0;
- deposits need `2 ≤ idx ≤ n_in − 2 = 1`;
- requests and certificates need idx 1;
- VSPK needs `n_in = 1`;
- `refund` leaves need the owner's SIGHASH_DEFAULT signature.

So the only thing that fits is an ordinary coin.

**Not new.** A request whose pk collides with a covenant output key can mint a covenant-form copy funded by its own bond. That is a gift that the value checks make unspendable or harmless; anyone can already pay to a covenant form.

## D-25 (`exit_owner`, `covenants.py:299-446`, `transactions.py:351-373`): checked, sound apart from I-1 to I-3 and M-1

- **Message.** `tag(18) ‖ bid(32) ‖ fee u64 ‖ dest(≤42)`. Dest is the only variable-length field and comes last, so the split is unique. The tag differs from `transfer`/`withdraw`/`request` at byte 14, so there is no cross-type reuse. A cross-bridge replay fails with `SCHNORR_SIG` (B12, with distinct genesis outpoints).
- **CSFS** (`interpreter.cpp:410-443`).
  - pk: exactly 32 bytes (`size_eq`).
  - Signature: anything other than 64 bytes errors (B11); an empty signature makes the `VERIFY` fail.
  - BIP 340 signatures cannot be malleated by a third party.
- **Fee.**
  - Encoding is canonical: a padded fee gives `EQUALVERIFY` (B7).
  - `pay = bal − fee` underflows (`SUB_UNDERFLOW`) when `fee > bal` (B10).
  - The transaction fee is exactly `fee`, because outputs are `rem + pay = value − fee` and `n_in = 1`.
  - `fee = 0` and `fee = bal` are consensus-valid and the owner's choice (B9, B9b).
- **Dest size.** 42 bytes passes; 43 bytes gives `VERIFY` (B8). A redirected output fails (test EO1).
- **Replay.**
  - The leaf is emptied by the exit, `bal > 0` is enforced, and nothing re-credits a frozen leaf.
  - Rebuilding against a split child is the intended G2 behaviour (B3).
  - Replay against an attacker-funded copy F pays the owner, so it is a gift.
  - Only duplicate pks matter (I-1).
- **Racing with `exit`.** A third party can force `exit` to `5120‖pk` (B13). The owner receives the full `bal` at a key they control, so the race does not harm the owner.
- **Witness.** Every item is bound (signature, hash, `size_eq`, `canon`) except `idx` high bits (I-3).

## D-26 (`build_w_expand`, `covenants.py:245-265`): checked against `op_tx.cpp`, sound

**OP_TX semantics used** (from `op_tx.cpp`):

| Field | Behaviour | Lines |
|---|---|---|
| `OUT_TOTAL` (0x80, byte 1) | Checked sum over *all* outputs, pushed as a minimal BIP 441 number | `:297-303`, `:331-334` |
| `S_OUT_AMT <k>` | One output amount, minimal number | `:304-306` |
| Scope operand | The 1-byte `k` from `kh` is read as an unsigned LE value, and trailing zeros are allowed | `:145-159` |
| SINGLE scope | Requires `k < n_out` | `:192-193` |
| RANGE | Count lies above start | `:164-176` |
| RANGE count 0 | `TX_SELECTOR` error, so `k = 0` can never expand | `:173` |

**Why the check is exactly right.** `n_out == k + 1` is verified first (`covenants.py:254`). So `OUT_TOTAL − amount(out k) = Σ_{i<k} amount(i)` exactly, and `OP_SUB` cannot underflow. Comparing that with `CUR_AMT` (a minimal number) via `NUMEQUALVERIFY` is exact.

**Tests run** (`d_wexpand.py`):
- passes on a root with `k = 3` and children with `k = 8, 8, 4`;
- passes on `k = 1` and with about 2 M sat of change;
- an under-funded node, an over-funded node, and a missing change output all fail.

## Round-2 H-1: closed

- The round-1 shape (bond swept into change) fails: F22.
- Redirection fails: F21.
- Partial diversion, an extra output, index swaps and a second request fail: A2–A5, A9.
- The positive path pays the bond in full to `0x5120 ‖ req.pk`: F20 and the control in `a_freeze_request.py`.
- That output is spendable by the requester: A8.
- THREAT_MODEL L10's residual "None" now holds for capture and locking. Note I-5: a raw-key wallet is needed to spend it.
- Bonds of *settled* requests still go to the settlement's beneficiary. That is by design (D-7), not a freeze path.

## Reproduction

All scripts are in `scratchpad/review3/`:

| Script | What it does | Result |
|---|---|---|
| `run_baseline.py` | `test_offline` wrapper | 42/42 |
| `a_freeze_request.py` | D-24 | 10/10 |
| `b_exit_owner.py` | D-25 | 20/20 |
| `c_dust.py` | M-1, consensus plus policy port | 16/16 consensus as expected; policy verdicts printed |
| `e_dust_program.py` | M-1 setup through the program | — |
| `d_wexpand.py` | D-26 | 9/9 |
| `f_malleability.py` | L-1, I-3 | 4/4 |

Each script runs with `python3 <script>`.
