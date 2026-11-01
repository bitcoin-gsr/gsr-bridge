# Decisions

References to `REPORT`, `docs/reviews/` and `docs/notes/` point to the research record at tag `research-record`
(git a460d2c). The account rollup (`ledger.py`, `zkproof/`, its runs and measurements) is in the gsr-rollup
repository, which uses this one as a submodule.

Each entry: the choice, the reason, rejected alternatives, and the threats
(`THREAT_MODEL.md` IDs) it addresses. Newest revisions are marked with the round.

## D-1 STARK proofs only on the settlement path (P4, T21)
STARK (hash-only, transparent) per the user's preference and brief §1. Groth16 /
pairings appear only as reference points in `VERIFIER_SIZE.md`.
Rejected: Groth16 wrap (≈100 kWU with field opcodes, cited) — trusted setup, not PQ.

## D-2 State in the internal key, fixed script tree (T1, T2)
`head spk = form(N_head, H(state), HEAD_ROOT)`; leaves never change, successors are
built with `OP_TX CURRENT_TAPTREE_ROOT` + two OP_TWEAKADDs (extended-primitives
"state-carrying output").
Rejected: state in the leaf (Ekrem's rollup: re-splicing a 159 kB leaf and binding
the verifier to the state leaf); caboose output (coins-gsr-v1: a dust UTXO per
transition); OP_RETURN state (Weikeng: parse-dependent, the 253-byte bricking
issue found in `docs/notes/weikeng-bitcoinl2-gsr.md`).

## D-3 One settlement transaction, verifier in its leaf (revised 2026-10-30; B2, B3; L4, L6, L7, M7)
The settle leaves run the settlement checks and then the STARK verifier on the proof of `pi` (SPEC §5). S is the
only settlement transaction: head + deposits + requests + sponsor in, new head + payouts + change out.
Why: it removes a transaction type (V and its funding transaction G_v), an output type (the certificate), the
prover key, the certificate check in S (reflecting V and G_v) and review fix H-3. Racing `settle_any`
settlements conflict on the head, so a loser pays nothing (before, its V still confirmed).
Cost (measured: an empty settlement is 309,784 WU, the verifier 306,605 WU of it; the rest estimated from
the measured per-item weights, `measurements/amortization.json`):
- one settlement per block per bridge: two unconfirmed settlements of one bridge exceed the 404 kWU mempool
  cluster;
- ≈ 90 kWU of room for the batch under the 400 kWU standard limit: about 1,840 transfers to new accounts or
  400 withdrawals from distinct accounts; deposits and requests stay capped at DMAX = RMAX = 32;
- so at most 32 requests per block per bridge, whatever the operator pays: a forced freeze by request spam
  costs about 32·K processed bonds (REPORT §7, THREAT_MODEL L4);
- no proof shared between bridges or settlements, and no TRUC for S (over 40 kWU).
Alternative considered: the two-transaction design used until 2026-10-30, a verifier transaction V that mints
certificates and a small S that spends one. It chains settlements in the mempool and lets one V serve up to 4
bridges, for ≈ 2.5 kWU per settlement (`docs/notes/two-transaction-settlement.md`).

## D-4 Lineage by parent/grandparent reflection; config in state (T2, T8, L9)
Head leaves that output a head or consume foreign inputs reflect the parent and
grandparent. The grandparent is parsed forward with an AND-mask proving every input
has an empty scriptSig, so output 0's offset is unambiguous.
Rejected: end-anchored parse (unsound: the tail of a large OP_RETURN can mimic
`n_out ‖ out0 ‖ tail`); no lineage (covenant-copy theft T2, request destruction).
Cycle breaking: the DEP and REQ roots embed HEAD_ROOT, so the head reads them from
the config committed in its state.

## D-5 Deposits collected directly by the settlement (B4; T8, T9, L8)
Identity-bound deposit UTXO (`bridge_id`, recipient, refund key, R) with
`collect` (input 0 must be a head of that bridge) and `refund` (CSV R).
The proof binds the deposit record, not any head outpoint.
Rejected: proof-free folding into the head (Weikeng): every fold spends the head
and makes in-flight proofs stale unless a lock or prefix-extension is added;
per-deposit proofs (cost). Malformed deposits are uncollectable and refund.

## D-6 Global freeze, Script-only exits (B5; L1, L2, P2) — superseded by D-34
Any overdue request (bond ≥ `REQ_MIN`) or `T_freeze` blocks without settlement lets
anyone move the head into a frozen pool; users exit with Merkle-sum proofs, no prover.
Rejected: per-user escape from a live system (Script cannot see whether later
settlements spent the user's balance; an exit against an old root is a double
spend); BitVM-style challenge games (operator capital, not proof-based).
Accepted cost: one censored user can halt the system for everyone (L2).

## D-7 Request bond credited to the settlement's beneficiary (L4)
Raises the cost of request spam and pays the operator for processing.

## D-8 Operator priority, permissionless fallback, no mutex (B1, B3; L1, L3, L6)
`settle_op` (operator CSFS over `pi`) any time; `settle_any` `T_op` blocks after
the last settlement (CSV on the head input, D-18). No lock-and-bond mutex: in fallback mode first-to-confirm
wins; the others conflict on the head and pay nothing. Griefing the fallback ends in a freeze, which is safe.
Rejected: based sequencing (every L2 transaction an L1 UTXO); lock-and-bond
(adds a griefing surface and a stateful phase for little safety gain).

## D-9 DA in the settlement witness (B6; D1, D2, M8)
One witness item, hashed in Script (≈40 varops/B against 10,000 funded per B).
Rejected: annex (non-standard on gsr-net, `policy.cpp:327`); OP_RETURN (4 WU/B);
separate DA transaction (its witness is not covered by its txid, so S cannot
verify it was published).

## D-10 Blast-radius controls are parameters (B7; T19, T20)
Per-settlement withdrawal cap, a second proof system, sharding with distinct ids.
Not enabled in the prototype; costed in REPORT.

## D-11 Sponsor-input fee pattern (M5, M6, T4)
Every covenant spend takes a fee input at the last index and returns change at
the last output; its value never enters covenant accounting. Deposits and requests
refuse the last index, so a victim's deposit cannot be passed as the sponsor.
Rejected: 0-sat P2A anchors (ephemeral dust requires a 0-fee parent); 240-sat anchors
paid from covenant value (breaks `value = Σ balances`).

## D-12 Signature-free exits to the leaf key (G2, G4) — superseded by D-32
`exit` paid `bal` to `0x5120 ‖ pk` with no signature, from a sponsor's fee, so a watcher
could exit for an offline user and anyone could rebuild an exit against the newest frozen
output. Removed on 2026-10-30 (D-32).

## D-13 Merkle-sum account tree with a split leaf (B5; M7) — superseded by D-34
Sums make splitting a frozen output into child subtrees checkable in Script, so
mass exit is parallel across subtrees instead of one 404 kWU cluster per block.

## D-14 Verifier: RISC Zero in the settlement; a stand-in only in tests
Revised 2026-10-30. `STARK_VERIFY` is RISC Zero's succinct verifier with the claim bound to `pi`
(SPEC §5, `bridge/zkproof/`): it is the only verifier with a real proof of our program (the Rust
transition program as a RISC Zero guest), and every regtest run uses it.
The offline suite and the gsr-net run use a test stand-in, `CSFS(osig, pi, ORACLE_PK)`, with keys
derived from public strings (review I-1): fast, and small enough for gsr-net's 3,200 WU blocks. It is a test
fixture, not part of the design.
Rejected for now: Stwo. Ekrem's Stwo verifier is 15% lighter (VERIFIER_SIZE §C7), but it verifies a fixed
upstream proof; proving our program with Stwo needs a Stwo circuit for it, or a Stwo-based zkVM, plus the
recursion down to a SHA-256 final proof.
History: until 2026-10-20 the stand-in was in every end-to-end run, because no prover toolchain for our
program was installed; the real verifiers were measured in the then separate verifier transaction only
(now `verifier_size/`).

## D-15 Networks
Round 2: the private regtest node now runs with `-acceptnonstdtxn=0` (regtest
otherwise accepts non-standard transactions), so every transaction accepted in
the live regtest runs passed gsr-net's standardness policy.
gsr-net mines at most 3,200 WU of transactions per block (`blockmaxweight=5200`
in its config, which we may not change). Everything that fits runs on gsr-net
(deposits, refunds, requests, freeze, exits, splits);
settlements, reorgs and the mass-exit run use a private
regtest node started from the same gsr-net binary (`-vbparams=tapleaf_0xc2:-1:0`);
large transactions are also checked with gsr-net's `testmempoolaccept`.

## D-16 Varops measurement
gsr-net's own `test_bitcoin` predates the vector suite, so varops come from the
`gsr` worktree's `test_bitcoin` at 2154bf5514, which gsr-net extends with
contrib and chainparams commits only (`git diff 2154bf5514 HEAD -- src` touches
`src/kernel/chainparams.cpp` only).

## D-17 Account-model side system
Leaves are `(pk, balance, nonce)`, so a Script-only exit needs nothing but the
user's key and a Merkle path. A shielded side system can reuse the bridge layer but
then needs note-based exit leaves (open question Q7).

## D-18 Relative timers on the head (round 2; review H-2; L1, L5)
`settle_any` and `freeze_timeout` run `<T_op>` / `<T_freeze> OP_CHECKSEQUENCEVERIFY`
on the head input; the state is `bridge_id ‖ root ‖ seq` (68 B), with no time field.
The head is spent only by settlements and freezes, so the head UTXO's age is the
time since the last settlement.
Rejected: absolute `last_settle_height` taken from nLockTime (v1). nLockTime is
ignored when all inputs are final and the operator's signature does not cover it,
so anyone could set it to 0 (instant freeze) or ≥ 2^32 − T (timers disabled forever).
Signing the locktime with `pi` would also work but needs CLTV in `settle_op` and a
non-final input; CSV needs neither.

## D-19 freeze_request checks version and bond (round 2; review H-1, M-2; L2, L4) — superseded by D-34
BIP 68 applies only to version ≥ 2 transactions, so the leaf requires
`TX_VERSION ≥ 2`; the request input's amount must be at least `REQ_MIN`. Junk
requests below `REQ_MIN` can still be settled (their bond goes to the beneficiary)
but cannot freeze. Capacity was raised from 8 to 32 requests per settlement (macro
loop, D-21) and from 2 to 4 certificates per verifier transaction (`verify4`, removed with V by D-3).
Rejected: a per-request `freeze` leaf with `<K> CSV` (needs the config in the
request leaf; the version check is one OP_TX call).

## D-20 Requests can be refunded; certificates refused the last input (round 2; review H-3, M-1; L9, L10)
The cert leaf added `index ≤ n_in − 2` (as deposits and requests), so no 2-input
transaction could spend it (moot since D-3 removed the certificate). Requests get a `refund` leaf: after `2K` blocks the
account key in `req` takes the bond back. `2K`: the operator has `K` blocks to
settle the request; after that it can freeze the head, so a refund cannot make an
in-flight settlement stale before the head was freezable anyway.

## D-21 Settlement loops as macros (round 2)
One deposit/request iteration is one OP_MACRO called DMAX/RMAX times. The leaf fell
from 3,223 B (8 + 8 slots) to 1,990 B (32 + 32 slots), and the base settlement from
5,634 to 4,417 WU (measured, `measurements/cost_model.json`).

## D-22 Deposit refund delay floor; payout standardness (round 2; review M-3, M-4; L8, L11)
`collect` requires `R_FLOOR ≤ R ≤ 0xffff` (block-based CSV, no flag bits). The
program rejects withdrawals and requests to anything but P2WPKH/P2WSH/P2TR or below
330 sat, so every payout output is standard.

## D-23 Verifier script compression with gsr-tooling (round 2; revised 2026-10-30; workstream C2)
The ported verifier's main script is straight-line, and most of it is operand routing. gsr-tooling's
`gsr anchor` rewrites deep `PICK`/`ROLL` reads to address the stack from the bottom where it can prove the
stack height, so the same reads repeat across queries; `gsr compress` then moves repeated sequences into
macros and writes a script that unrolls to exactly its input. RISC Zero's verifier goes from 160,600 to
77,140 B, and the verifier transaction V of the time from 390,994 to 307,543 WU (bound to PI; measured,
consensus pass on a real seal; VERIFIER_SIZE §C1). The cost is the unrolling charge (+63 M varops) and 2 B more unrolled script per
anchored read; varops use rises from 45% to 60% of the budget.
Superseded: our own greedy compressor (`bridge/stark_verifier/compress.py`, in git at 068d104): 101,393 B and
331,795 WU for RISC Zero, 269,701 WU for Stwo (then the chosen verifier).

## D-24 freeze_request returns the bond to the requester (round 2; review-2 H-1; L10, P1) — superseded by D-34
Outputs `[F, (request amount, req.dest_spk), change]` (until 2026-10-30 `0x5120 ‖ req.pk`,
D-32). Anyone can still freeze for a censored user, but the bond can only go back to the
request's own destination. Demonstrated
before the fix: a third party netted the full request UTXO through its change.
Rejected: folding the bond into F (breaks `F.value = sum(node)`); requiring the
requester's signature to freeze (a watcher could no longer act for an offline user).

## D-25 Owner-signed exit (round 2; review-2 L-1; G5, P2) — superseded by D-34
Fee drawn from `bal`, one input, owner CSFS over `(bridge_id, fee, dest)` (extended
by D-29). A user with no L1 coin can exit. Named `exit_owner` until it became the only
exit (D-32); at depth 24 it is 2,753 WU (measured).

## D-26 The withdrawal payouts are summed on chain (round 2; review-2 I-1; T5)
`OUT_TOTAL − out0 − amount(change) = wd_total` in S (D-33; since D-36 the leaves compute `wd_total` this way). Defence in depth against a
program bug whose payouts do not add up to `wd_total`: the difference would otherwise go to
the sponsor's change.

## D-27 Program dust floor (round 2b; review-2b M-1; G3, P2)
The side-system program keeps every balance at 0 or ≥ 330 sat after every batch
(transfers, withdrawal and request debits, bond credits). A withdrawal or forced
request whose remainder would be in (0, 330) pays out the whole balance to its signed
destination; a transfer or new account that would create such a balance makes the batch
invalid (transfers are optional, so the operator drops them). The first version rejected
such a request instead; the fix review showed that a 1-sat credit from anyone then
defeats a forced full-balance request (`docs/reviews/round2/REVIEW_ROUND2C.md`), so it sweeps. Users check the floor on the genesis tree. Then every
non-empty subtree sums to ≥ 330, so no exit or split creates a dust output.
Rejected: Script-side burning of a sub-dust remainder (`exit` omits F′ when
`0 < rem < 330`): with the floor such a remainder cannot exist, and the burn would add
bytes to the two largest exit leaves for a case only a program bug can create. The
consensus layer cannot enforce the floor (it does not see transfers); it is a property
of the proven program, like value conservation.

## D-28 Empty lineage items in the genesis case (round 2b; review-2b L-1; L12, M6)
When the spent head was created by genesis, the six grandparent items must be empty
(`SIZE == 0` each). Before, a relayer could pad them (txid unchanged, wtxid changed)
and pin S1 or a genesis-head `freeze_request` at a ~100× lower feerate. +37 WU on
every settlement (measured: S base 4,418 → 4,455 WU).

## D-29 The exit binds the leaf and the version (round 2b; I-1, I-2, I-3) — superseded by D-34
Message `H(tag ‖ bridge_id ‖ fee u64 ‖ bal u64 ‖ nonce u32 ‖ dest)`: one signature
can no longer exit two leaves of the same pk; it still survives splits and other
users' exits, so watchers can rebuild it (G2). `TX_VERSION == 2` stops a v3 (TRUC)
re-wrap. The exit requires `idx == 0` after the path loop (no high bits).
Cost: leaf 941 → 963 B, so +22 WU per exit (measured).

## D-30 No separate fix for review-2b I-4 (T5)
I-4 concerned payouts that a sum check could lock if a program bug under-funded them. S pins
and sums its payouts in the transaction that pays them (D-26, D-33), so nothing is left to lock.

## D-31 REQ_MIN floor (round 2b; I-5, I-6)
`REQ_MIN ≥ 330` is asserted so the returned bond is never a dust output. Until D-32,
`5120 ‖ pk` outputs (sponsored `exit`, returned bond) needed the untweaked L2 key and a
`rawtr(KEY)` wallet descriptor (I-5); no output pays a raw key any more.

## D-32 One exit leaf (2026-10-30; G2, G4, G5, P2) — superseded by D-34
The frozen pool keeps two leaves: the owner-signed `exit` (formerly `exit_owner`) and
`split`. The signature-free `exit` is removed, and `freeze_request` returns the bond to the
request's signed `dest_spk` instead of `0x5120 ‖ req.pk`.
Why: since D-29 the signed exit can be rebuilt by anyone after other exits (G2), which was
the main reason for the signature-free one. Removing it drops a leaf (−32 WU per exit and
split, one control-block level), the sponsor-fee path (G4) and the `rawtr` wallet
requirement (I-5).
Lost: a watcher can no longer exit an offline user without that user's signature, or pay
the fee for a balance too small to cover it. Neither is needed for safety: the frozen pool
has no expiry, and a wallet can hand a watcher a pre-signed exit.

## D-33 Withdrawals paid directly in S (2026-10-30; B5, T5, L11)
S pays every withdrawal and honoured request as its own output (outputs 1 .. k). They are pinned by `wd_hash` in T,
the hash of their OP_TX collation, and their sum is checked against `wd_total` (D-26). OP_TX refuses an empty output
range, so a settlement without withdrawals checks `n_out = 2` and `wd_hash = 0^32` instead.
Why: a payout costs one output in S (172 WU for P2TR, 124 WU for P2WPKH): S with 1 / 8 / 64 withdrawals weighs
5,075 / 6,423 / 16,055 WU (measured). No further transaction or fee sponsor is needed, and the money is in the
user's wallet when S confirms.
Limits (payout count superseded by D-35: at most 250): the 400,000 WU standardness limit caps S at about 1,800 payouts from distinct accounts; the batcher keeps S
under it. In a fee spike every payout is paid at S's feerate.
Alternative considered: a CTV-like withdrawal tree, which commits all payouts in one S output and delivers them in
later transactions. It defers most of the cost of a burst but uses more block space in total;
`docs/notes/withdrawal-tree.md` has the design and its measured costs.

## D-34 Proof-only exits; the bridge knows nothing of the side system (2026-10-31; L1–L4, P2)
The freezes, the frozen pool and its `exit` and `split` leaves are removed. A new head leaf, `settle_forced`,
lets anyone settle as soon as the settlement spends a request that is at least `K` blocks old with a bond of at
least `REQ_MIN` (the age check `freeze_request` had: BIP 68 on the request input, tx version ≥ 2). With
`settle_any` after `T_op`, that covers both former freeze triggers: a censoring and a vanished operator. The
config loses `T_freeze` and `D` (145 → 140 B); `REQ_LEN` becomes a parameter of the bridge instance
(`covenants.use_side_system`), and the request record fixes only `bridge_id ‖ refund_pk`.
Why: the frozen pool was the one place where Script read the side system's state (an account tree, its depth,
its leaf format). Without it the bridge checks a proof and value arithmetic only, so any side system with a RISC
Zero guest settles through the same leaves (`docs/INTERFACE.md`; the bridge's suite runs on an example side system).
It also removes six leaves' worth of review surface (D-6, D-13, D-19, D-24, D-25, D-29, D-32) and the
all-or-nothing freeze: one censored user no longer halts everyone (L2); their request is simply settled.
Lost: exiting without the operator now needs a prover and the chain's data. A forced settlement costs one
≈ 310 kWU settlement shared by up to `RMAX` = 32 requests, instead of ≈ 2.6 kWU per Script exit (depth 20); mass exit
throughput is 32 requests per settlement, one settlement per block per bridge. A live operator that wants to
censor can only keep settling without the request, which spends the head and makes the forced settler re-prove
each time; the request stays open and costs the operator a settlement per block. The safety of user funds now
rests on STARK soundness for exits too (T19, T20), not only for settlements.
Rejected: keeping freezes as a fallback (it keeps the side-system coupling the change removes); making
`settle_op` refuse to run while an old request is open (Script sees a request only when the settlement spends it).

## D-35 Every settlement must parse as a later grandparent (2026-11-01; L13)
The lineage check (SPEC §4.3) parses the grandparent `G` with fixed-width fields: one-byte input and output
counts, 41-byte inputs (empty scriptSigs). The settle leaves did not hold the settlement they create to those
rules, so a valid settlement with 251+ payouts (253+ outputs), or one whose sponsor was a legacy coin with a
scriptSig, made the settlement two steps later impossible: the head, and all bridged BTC, would be stuck.
Reproduced on the previous leaves (251 payouts: pass, pass, then `VERIFY`). An honest batch of 251 withdrawals
was enough, and after `T_op` anyone could do it on purpose for about 83k sat of withdrawals.
Now the settle leaves check `n_out ≤ PMAX + 2` (`PMAX = 250` payouts) and that the sponsor's scriptSig is empty
(`OP_TX` input field `scriptSig`), 23 bytes per leaf. The rule is the UTXO linearization draft's TX-2: constrain
a transaction when it is created, not when its successor needs it.
Rejected: parsing variable-length grandparents (a loop over CompactSize fields in Script, for a limit that real
batches hardly need: 250 payouts is far more than the 32 requests a forced settlement can carry).

## D-36 `wd_total` from the outputs; one range for the request age (2026-11-01; T5, L12)
`wd_total` is no longer a witness item. The settle leaves compute it as `OUT_TOTAL − out0 − amount(last output)`,
the sum of the payouts, and put it into `T_rest` as before; `new_value` is `out0`, and the leaves check
`new_value + wd_total = old_value + Σ dep + Σ req`. Payouts exist iff `n_out > 2`. This drops the witness item,
its canonical-number check (review L-1) and D-26's separate sum check, which now holds by construction: a program
whose `wd_total` is not its payouts' sum proves a different `pi`, and value moved to the change breaks the value
equation.
`settle_forced` reads the request's nSequence with one range check, `K ≤ nSequence < 2^16`, instead of testing
bit 31, bit 22 and the low 16 bits apart. The range also rejects bits BIP 68 ignores; that costs nothing, since
the settler chooses the nSequence.
The settle leaves shrink (stand-in: `settle_op` 1,696 → 1,675 B, `settle_forced` 1,752 → 1,715 B), and an empty
settlement with the real verifier from 309,806 to 309,784 WU (measured); `T_rest`, the program and the guest are
unchanged.

## D-37 Interface: refuse a batch with an uncreditable deposit; the verifier slot is a contract (2026-11-01)
Fitting Coins (coins-gsr-v1, a three-account system with an SP1 verifier) into the bridge showed two places where
INTERFACE.md was stricter than the bridge. Rule 2 said to credit every deposit, which a closed-membership side
system cannot do for a `recipient` outside it; it now says to credit each deposit or refuse the batch. Script
cannot drop one deposit input from S, and the depositor's refund after `R` already covers a deposit nobody
collects. The interface named a RISC Zero guest, but the settle leaves accept any verifier that takes `jd` above
its proof items and leaves `01`; INTERFACE.md now states that contract, with RISC Zero as the measured instance and
SP1 (through a digest adapter) as a documented option. The constants a side system inherits (`MIN_DEP`, the
refund delay, the 330-sat payout floor, `DMAX`, `RMAX`, `PMAX`, `REQ_MIN`) are listed there too. No leaf changes.
With the slot defined, the bridge repository holds no proof-system code: `bridge/verifier.py`, the RISC Zero
adapter, moves to gsr-rollup (`rollup/zkproof/verifier.py`), its only user. It works for any RISC Zero v3.0.6
guest that commits journal = `pi`.
