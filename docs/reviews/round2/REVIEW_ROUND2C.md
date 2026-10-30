# Round 2c: verification of the round-2b fixes

Reviewer: an independent read-only agent (`gsr-reviewer`), given only the list of round-2b fixes
and the code; it did not see the earlier conclusions. Scripts: `docs/reviews/round2/review2c/` (since 2026-10-30: the `2c` cases in `bridge/runs/test_offline.py`).
Date: 2026-10-13. Test status at review time: `test_offline.py` 51/51 consensus cases + 4/4 program checks.

| Item | Verdict |
|---|---|
| M-1 dust floor | Floor holds (deposits ≥ MIN_DEP on chain; withdrawal and request payouts ≥ 330; beneficiary credit ≥ REQ_MIN when a request is present; final check catches the rest; genesis asserted). Rejected requests keep the batch valid; the batch-level reject cannot be forced (optional items can always be dropped). **Defect, Low–Medium (demonstrated):** the per-request rule `bal − amount = 0 or ≥ 330` is checked against a balance anyone can raise. A credit of 1–329 sat to the requester, in the same or an earlier batch, turns a forced full-balance request into "rejected": the request UTXO is consumed, the bond goes to the builder's beneficiary, no payout and no freeze. Cost to the attacker: 1 sat per attempt. Proposed fix: when `0 < bal − amount < 330`, honour the request and pay the whole balance. |
| L-1 empty lineage items | Sound: runs only in the ELSE branch (`pprev == gen`); stack balanced; the non-base path still binds all six items. |
| I-1 / I-2 `exit_owner` message and version | Sound: `transactions.py` signs exactly the bytes built in Script; `bal` and `nonce` use the leaf hash's encodings, and `canon()` excludes a second encoding. Versions 1 and 3 fail at depths 0, 3, 8. Residual (Info): two leaves with identical `(pk, bal, nonce)` share one signature (`c_dup_leaf.py`; needs duplicate pks in a genesis tree); nLockTime / nSequence variants are identical in size and fee. |
| I-3 `idx = 0` after the loop | Sound: one halving per level below depth; honest indices pass at depths 0, 3, 8 including the maximum; `+2^depth` and `+2^30` fail with `VERIFY` for both exit leaves (`b_exit_idx.py`). |
| I-4 `≥` in W expansion | Sound: checks Σ outputs 0..k−1 ≥ node value; over-funded fails, topped-up under-funded passes, exact passes. |
| I-6 `REQ_MIN ≥ 330` | Sound (asserted). |

## Disposition

- M-1 regression: fixed as proposed (`ledger.sweep`: a withdrawal or request debit that would leave
  `0 < rest < 330` pays out the whole balance to its signed destination). The reviewer's
  `a_request_flip.py` now prints "honoured" for the control, same-batch credit and prior-batch credit
  cases (its last line asserts the old source text and fails by design). New offline program check:
  "1-sat credit before a full-balance forced request: still honoured, pays bal + 1". D-27, SPEC §2 and §4.5 updated.
- Duplicate-leaf residual: accepted (the reference program credits by pk, so duplicates arise only from
  a genesis tree, which users verify once).
