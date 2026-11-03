# Decisions

References to `REPORT`, `docs/reviews/` and `docs/notes/` point to the research record at tag `research-record`
(git a460d2c). The account rollup (`ledger.py`, `zkproof/`, its runs and measurements) is in the gsr-rollup
repository, which uses this one as a submodule. Entries for designs that main no longer has (D-6, D-12, D-13,
D-17, D-19, D-24, D-25, D-29, D-31, D-32: the freezes, the frozen pool and its exits) are in the research record
too; their numbers are not reused.

Each entry: the choice, the reason, rejected alternatives, and the threats
(`THREAT_MODEL.md` IDs) it addresses. Newest revisions are marked with the round.

## D-1 STARK proofs only on the settlement path (P4, T21)
STARK (hash-only, transparent) per the user's preference and brief §1. Groth16 /
pairings appear only as reference points in `VERIFIER_SIZE.md`.
Rejected: Groth16 wrap (≈100 kWU with field opcodes, cited) — trusted setup, not PQ.

## D-2 State in the internal key, fixed script tree (T1, T2)
Replaced by D-41: the state is a node of the script tree. The tree is still fixed.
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
Cost (measured: an empty settlement is 309,975 WU, the verifier 306,605 WU of it; the rest derived from the
measured per-item weights, gsr-rollup's `measurements/amortization.json`; D-40 has these figures with the current
verifier):
- one settlement may fill a 4 MWU block: ≈ 3.69 MWU of room for the batch, about 75,000 transfers to new accounts
  (49 WU each; proving is the next limit). Deposits and requests stay capped at DMAX = RMAX = 32, payouts at
  PMAX = 250 (D-35);
- `settle_op` and `settle_forced` may spend an unconfirmed head, so by consensus one bridge can chain up to 12
  settlements per block (11 with 32 requests each: 352 requests per block);
- gsr-net's relay policy is tighter: its 400 kWU transaction limit leaves ≈ 90 kWU for the batch (1,839 transfers
  to new accounts), and two unconfirmed settlements of one bridge exceed its 404 kWU cluster limit, so a bridge
  whose settlements go through the mempool settles once per block (THREAT_MODEL M7);
- no proof shared between bridges or settlements, and no TRUC for S (over 40 kWU).
Alternative considered: the two-transaction design used until 2026-10-30, a verifier transaction V that mints
certificates and a small S that spends one. It chains settlements in the mempool and lets one V serve up to 4
bridges, for ≈ 2.5 kWU per settlement (`docs/notes/two-transaction-settlement.md`).

## D-4 Lineage by parent/grandparent reflection; config in state (T2, T8)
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

## D-7 Request bond credited to the settlement's beneficiary (L4)
Raises the cost of request spam and pays the operator for processing.

## D-8 Operator priority, permissionless fallback, no mutex (B1, B3; L1, L3, L6)
`settle_op` (operator CSFS over `pi`) any time; `settle_any` `T_op` blocks after
the last settlement (CSV on the head input, D-18). No lock-and-bond mutex: in fallback mode first-to-confirm
wins; the others conflict on the head and pay nothing.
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

## D-14 Verifier: RISC Zero in the settlement; a stand-in only in tests
Revised 2026-10-30. `STARK_VERIFY` is RISC Zero's succinct verifier with the claim bound to `pi`
(SPEC §5, gsr-rollup's `rollup/zkproof/`): it is the only verifier with a real proof of our program (the Rust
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
(deposits, refunds, requests);
settlements and reorgs use a private
regtest node started from the same gsr-net binary (`-vbparams=tapleaf_0xc2:-1:0`);
large transactions are also checked with gsr-net's `testmempoolaccept`.

## D-16 Varops measurement (revised 2026-11-21)
gsr-net's own `test_bitcoin` predates the vector suite, so varops and the offline consensus cases come from the
`gsr` worktree's `test_bitcoin`. That binary was built on 2026-10-22 from 3385b1b062 with uncommitted changes
(it reports `v32.99.0-3385b1b0628d-dirty`), seven minutes before 3c1cc52c86 added OP_TX's RANGE_OR_EMPTY scope.
3385b1b062 and bitcoin-gsr `gsr` at de56746 differ in consensus code only by that scope (`src/script/op_tx.cpp`),
which no bridge script uses. The regtest node is the gsr-net build `v32.99.0-ed0e35130e13` (2026-10-23):
`git diff de56746 ed0e35130e -- src` touches only `src/kernel/chainparams.cpp` and `src/test/data/varops.json`,
so the settlements with real receipts ran on de56746's consensus code. Earlier measurements record their own
build: `measurements/stark_verifier.json` and `optx_opcode_check.json` ran on gsr 2154bf5514 (gsr-net 46a5634).
This entry and SPEC used to name 2154bf5514 for everything; its consensus code differs from de56746 (macros,
OP_TX).

## D-18 Relative timer on the head (round 2; review H-2; L1, L5)
`settle_any` runs `<T_op> OP_CHECKSEQUENCEVERIFY` on the head input; the state is `bridge_id ‖ root ‖ seq` (68 B),
with no time field. The head is spent only by settlements, so the head UTXO's age is the time since the last
settlement.
Rejected: absolute `last_settle_height` taken from nLockTime (v1). nLockTime is
ignored when all inputs are final and the operator's signature does not cover it,
so anyone could set it to 0 (the fallback opens at once) or ≥ 2^32 − T (the timer disabled forever).
Signing the locktime with `pi` would also work but needs CLTV in `settle_op` and a
non-final input; CSV needs neither.

## D-20 Requests can be refunded (round 2; review M-1; L10)
Requests have a `refund` leaf: after `2K` blocks `refund_pk` takes the bond back (since D-43: anyone sends it
back to the request's refund script). `2K`: the operator has `K` blocks
to settle the request, then anyone may (`settle_forced`), so a refund cannot make a forced settlement stale during
its first `K` blocks.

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

## D-26 The withdrawal payouts are summed on chain (round 2; review-2 I-1; T5)
`OUT_TOTAL − out0 − amount(change) = wd_total` in S (D-33; since D-36 the leaves compute `wd_total` this way). Defence in depth against a
program bug whose payouts do not add up to `wd_total`: the difference would otherwise go to
the sponsor's change.

## D-27 Program dust floor (round 2b; review-2b M-1; G3, P2)
The account rollup keeps every balance at 0 or ≥ 330 sat after every batch (transfers, withdrawal and request
debits, bond credits), so every balance can be paid out as a standard output (INTERFACE rule 4). A withdrawal or forced
request whose remainder would be in (0, 330) pays out the whole balance to its signed
destination; a transfer or new account that would create such a balance makes the batch
invalid (transfers are optional, so the operator drops them). The first version rejected
such a request instead; the fix review showed that a 1-sat credit from anyone then
defeats a forced full-balance request (`docs/reviews/round2/REVIEW_ROUND2C.md`), so it sweeps. Users check the
floor on the genesis state. Script cannot enforce the floor (it does not see transfers); it is a property of the
proven program, like value conservation.

## D-28 Empty lineage items in the genesis case (round 2b; review-2b L-1; L12, M6)
When the spent head was created by genesis, the six grandparent items must be empty
(`SIZE == 0` each). Before, a relayer could pad them (txid unchanged, wtxid changed)
and pin S1 at a ~100× lower feerate. +37 WU on
every settlement (measured: S base 4,418 → 4,455 WU).

## D-30 No separate fix for review-2b I-4 (T5)
I-4 concerned payouts that a sum check could lock if a program bug under-funded them. S pins
and sums its payouts in the transaction that pays them (D-26, D-33), so nothing is left to lock.

## D-33 Withdrawals paid directly in S (2026-10-30; B5, T5, L11)
S pays every withdrawal and honoured request as its own output (outputs 1 .. k). They are pinned by `wd_hash` in T,
the hash of their OP_TX collation, and their sum is checked against `wd_total` (D-26). OP_TX refuses an empty output
range, so a settlement without withdrawals checks `n_out = 2` and `wd_hash = 0^32` instead.
Why: a payout costs one output in S (172 WU for P2TR, 124 WU for P2WPKH): S with 1 / 8 / 64 withdrawals weighs
5,075 / 6,423 / 16,055 WU (measured). No further transaction or fee sponsor is needed, and the money is in the
user's wallet when S confirms.
Limits: at most `PMAX = 250` payouts per settlement (D-35). In a fee spike every payout is paid at S's feerate.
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
throughput is 32 requests per settlement, one settlement per block per bridge through the mempool and up to 11 by
consensus (D-3). A live operator that wants to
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

## D-38 Instance constants in the leaves; the config is the two roots (2026-11-03; T2, T8)
The genesis outpoint, `operator_pk`, `T_op` and `K` move from the config into the leaves that use them: the
lineage base case of the settle leaves, `settle_op`, `settle_any`, `settle_forced` and the request `refund`. The
config keeps only what D-4 needs it for, `DEP_ROOT ‖ REQ_ROOT` (140 → 64 B), and the request `refund` no longer
takes it: its witness is `[sig, req]`, with `<2K>` a constant. `bridge_id = H(config)` stays unique, since both
roots embed `HEAD_ROOT` and `HEAD_ROOT` embeds the genesis outpoint.
Why: a tapleaf commits to its own spending condition. Reading the operator key and the timers from a witness item
let one leaf set serve every instance, a goal the verifier in the settle leaves (D-34, D-37) had already given up.
Nothing becomes changeable that was fixed before: `bridge_id` fixed the whole config per instance.
Cost (stand-in, measured): `settle_op` 1,675 → 1,731 B, `settle_any` 1,669 → 1,694 B, `settle_forced` 1,715 →
1,740 B, request `refund` 92 → 72 B. Per spend the config's 76 fewer bytes outweigh the larger leaf: −20 WU with
`settle_op`, −51 WU with `settle_any` and `settle_forced`, −161 WU per request refund; an empty settlement with
the real verifier goes from 309,784 to 309,764 WU (measured). State, records, `T_rest`, `pi`, the program and the
guest are unchanged.
Lost: the leaves can no longer be built before the genesis coin is chosen, and each instance has its own
`HEAD_ROOT`, `DEP_ROOT` and `REQ_ROOT` (`covenants.Instance`). Wallets take the deposit and request roots from
the config.

## D-39 Review 3: genesis parsed at the first settlement, the change capped, deposits checked by the settle leaves (2026-11-03; L6, L8, L13, M6)
Review 3, three independent reviews of D-34 to D-38 that ran their attacks on gsr-net's consensus code, found no
theft path and seven smaller issues (SPEC §11). The fixes:
- **Genesis is parsed at the first settlement.** In the base case the lineage items are genesis's own pieces: they
  must equal `P` and pass the parse a later settlement applies to a grandparent (empty scriptSigs, one-byte
  counts, a P2TR output 0). Before, a genesis with a P2SH-wrapped segwit input passed the users' check and the
  first settlement, which collected deposits; every later settlement then failed, which locked them. Now such a
  genesis fails at the first settlement, before it collects anything. `gstate` stays empty in the base case
  (review 2b L-1).
- **The sponsor's change scriptPubKey is at most 34 B.** `pi` does not pin the sponsor, so anyone can re-sponsor a
  settlement, and the next two settlements carry it in their witness: a 200 kB change added 200 kWU to each
  (measured), and within relay policy about 22 kB fits.
- **The settle leaves check every deposit input**, whichever leaf spends it: amount ≥ `MIN_DEP` and
  `2·T_op ≤ R < 2^16`, with the instance's `T_op`. `collect` no longer checks them, since it only runs inside a
  settlement. Before, a deposit spent by its own `refund` leaf inside a settlement skipped the R check (harmless,
  since it needs the depositor's signature), and `R_FLOOR` was 3 blocks for every `T_op`.
- **`covenants.Instance` raises `ValueError`** for out-of-range parameters. It used an `assert`, which `python -O`
  strips; a `T_op` with bit 31 set then turned `settle_any`'s CSV into a no-op.
- THREAT_MODEL L6 no longer claims an operator window (`settle_forced` lets anyone settle an old request).
Cost (measured): the settle leaves grow by 10 B and `collect` shrinks from 250 to 222 B, so a settlement gains
10 WU and saves 28 WU per deposit. The first settlement carries genesis twice: with the real verifier an empty one
weighs 309,975 WU (was 309,764). The capacity figures of D-3 shift by under 0.3%.
Rejected: leaving genesis to the users' one-time check (L13's former residual). The checklist was easy to get
wrong, and the first settlement already holds genesis as `P`.
Review 4 (2026-12-09) of these fixes found no theft or lock path. Its three small findings and their changes are in
SPEC §11: a size bound for genesis under relay policy, `use_side_system` raising `ValueError`, and two doc fixes.

## D-40 The verifier in the slot is gsr-stark-verifier's (2026-12-09)
The verifier measured in the settle leaves is now the RISC Zero v3.0.6 succinct-receipt verifier of the
gsr-stark-verifier repository, generated for the guest's image ID with `jd` as its top stack item (INTERFACE.md).
gsr-rollup uses that repository as a submodule and no longer builds a verifier of its own. The receipts are the
same as before, and so are the leaves around the slot.
Why: one component per repository, each readable and testable alone: the bridge (this one), the verifier, the side
system. The verifier repository generates, tests and measures its script without the other two.
Cost (measured, gsr-rollup's `measurements/zkproof_v.json`): the verifier adds 281,345 WU to a settlement (was
306,605). Its script is 51,881 B (was 77,140 B), compressed with `gsr compress` alone. An empty settlement weighs
284,715 WU (was 309,975). The capacity figures of D-3 become (derived, gsr-rollup's
`measurements/amortization.json`):
- ≈ 3.72 MWU of room for the batch in a 4 MWU block, about 75,900 transfers to new accounts;
- by consensus up to 14 chained settlements per block (12 with 32 requests each: 384 requests per block);
- under gsr-net's 400 kWU relay limit ≈ 115 kWU for the batch (2,355 transfers to new accounts).
Removed from this repository: `docs/VERIFIER_SIZE.md`, `verifier_size/` (the ports of Ekrem's verifiers) with their
measurements, and gsrlib's `gsr anchor`/`gsr compress` helper. They described the verifier used until now and are in
git up to 0dfee16; the verifier's size is the verifier repository's subject.

## D-41 State as a node of the script tree, no use of the internal key (2026-12-13; R-PQ)
`form(tag, d, ROOT) = 0x5120 ‖ TAPTWEAK(NUMS, TapBranch(NODE(tag, d) ‖ ROOT))` for the head, deposits and requests
(SPEC §2): the state is the Merkle root's other child, a tagged hash with its top bit cleared, and the internal key
is the NUMS point everywhere. Replaces D-2's `TAPTWEAK(DATATWEAK(N, d), ROOT)`.
- A deposit or request leaf reads its node from the last 32 bytes of its control block (OP_TX's control-block
  selector) and compares it with the node of the record in its witness.
- A settle leaf takes the root of its leaves from the witness (32 B) and compares its own scriptPubKey with the
  head form of its state under that root. One comparison checks the state, the root and the internal key. The
  lineage check and the next head use that root; before, OP_TX's taptree-root selector gave it directly.
- Each tree's root has its top bit set, by a nonce in one leaf (`settle_any` and the two `refund` leaves start with
  `<nonce> DROP`; two tries expected when an instance is built). So `NODE < ROOT` for every state and Script
  never sorts the pair. An unsorted pair would be an output nothing can spend. At first no leaf checked the bit, so
  an instance not built by `covenants.Instance` could lock its head or a deposit (review 5 showed both); D-42 adds
  the check to the settle leaves.
- A node is no script: its preimage is 64 bytes, a TapLeaf's or TapBranch's is longer, so one equals the other only
  by a SHA-256 collision on 255 bits.

Why: an output type without an internal key (BIP 360's P2MR: `0x5220 ‖ Merkle root`, control block
`1 + 32·m` bytes, same leaf versions) leaves D-2 no place for the state. With the state in the tree the same three
outputs exist there as `0x5220 ‖ TapBranch(NODE ‖ ROOT)`: the form's last step is the only thing that changes, and
OP_TWEAKADD is no longer used. It needs 0xc2 leaves and OP_TX's control-block selector defined for that output
type. If instead P2TR stays and only key-path spends are disabled, D-2 works as it is: both of its commitments are
bound by a hash, not by a discrete log. Decided 2026-12-13: the proof of concept does not depend on the internal
key by default, at the cost below.

Cost in today's P2TR: every covenant input carries a control block 32 B longer, because the internal key stays next
to the new node. Leaf sizes from `covenants.py 72`, the rest measured (`measurements/offline_bridge.json` against
that of c2436b0, the last commit with D-2's form):

| | D-2 (c2436b0) | D-41 |
|---|---|---|
| `settle_op` / `collect` / deposit `refund` leaf | 1,743 / 222 / 76 B | 1,795 / 284 / 93 B |
| settlement, per head / per deposit or request | | +117 WU (`settle_any` +119) / +96 WU |
| settlement of 2 deposits (S1) | 4,910 WU, 12.3 M varops | 5,219 WU, 9.4 M varops |
| deposit refund | 688 WU, 1.06 M varops | 737 WU, 0.57 M varops |

A full batch (32 deposits, 32 requests) weighs 6,261 WU more (derived), 1.8% of that settlement with the RISC Zero
verifier (≈ 343 kWU, derived). The 34 offline cases of c2436b0 give the same results; 5 new ones cover the node
(another root for the head's leaves, another state, a genesis head under another internal key, another record
with and without its node in the control block).

With the RISC Zero verifier (measured, gsr-rollup's `measurements/zkproof_v.json` and `amortization.json`): an empty
settlement weighs 284,828 WU (was 284,715), a deposit adds 868 WU (was 772) and a request 1,145 WU (was 1,049).
D-40's capacity figures become (derived): ≈ 3.72 MWU of room for the batch in a 4 MWU block, about 75,900
transfers to new accounts; up to 14 chained settlements per block, 12 with 32 requests each; under gsr-net's
400 kWU relay limit ≈ 115 kWU for the batch (2,353 transfers to new accounts).

With real receipts (measured on regtest, gsr-rollup's `measurements/zkproof_regtest.json` and
`zkproof_exits.json`), all three settle leaves pass:

| | D-2 (c2436b0) | D-41 |
|---|---|---|
| `settle_op`, 2 deposits, 1 payout | 286,479 WU | 286,784 WU, 1.565 of 2.864 G varops |
| `settle_forced`, 1 request | 286,005 WU | 286,214 WU, 1.564 of 2.859 G varops |
| `settle_any`, 1 request | 286,020 WU | 286,231 WU, 1.563 of 2.859 G varops |

Cost in an output type without an internal key (derived from the leaves built with that form; no node runs it):
`settle_op` 1,741 B and `collect` 230 B, the control blocks as long as D-2's, so +31 WU per settlement (the root
in the witness, less 2 B of script), +8 WU per deposit or request and +17 WU per refund against D-2: 543 WU for a
full batch.

Rejected:
- a caboose, an extra output that carries the state: 43 B more in the settlement and in the witnesses of the next
  two, which carry it as parent and grandparent, so ≈ 258 WU per settlement (derived); and a deposit or request
  would need its creating transaction in its witness to read its record. D-2 rejected it before;
- sorting the pair in Script: Script numbers are little-endian, TapBranch sorts big-endian;
- the state as a leaf (`OP_RETURN ‖ state`) instead of a bare node: one more hash for the same binding;
- the settle leaves comparing only the Merkle root (OP_TX's taptree-root selector), as 7c76114 first did: it
  leaves the internal key of a genesis head unchecked until the second settlement (review 5);
- a top-bit check of the three roots in the settle leaves: it would stop a wrongly built instance at its first
  settlement, but not a deposit sent to one, for about 30 B in every settle leaf (estimated).
- keeping D-2 and this as a branch: D-2 is cheaper in P2TR, but depends on an internal key that a script-only
  output type does not have.
Reviewed once (SPEC §11, review 5).

## D-42 The settle leaves check the top bit of the three roots (2026-12-13; review 5)

D-41 relies on every tree's root having its top bit set, so that a state node always sorts below it. Until now that
was a property of the instance only. Every settle leaf now checks it: the first byte of
`hroot AND DEP_ROOT AND REQ_ROOT` has bit 7 set, one check for all three roots, 15 B per settle leaf (`settle_op`
1,810 B), so 15 WU per settlement.

An instance whose head, deposit or request tree has a root with the bit clear now fails at its first settlement.
Before, it settled until a head state's node sorted above `HEAD_ROOT`, and that head could not be spent again.
Three offline cases cover the three trees; without the check each of them passes.

What it does not cover: a deposit or request paid to such an instance is unspendable from the start whenever its
node sorts above its tree's root, since neither `collect` nor `refund` can then be reached. No script runs before
that payment, so users still check an instance by building it (SPEC §4.1).

## D-43 Refunds pay a script their record names, without a signature (2026-12-13; R-PQ)

A deposit and a request each carried a Schnorr key, `refund_pk`, and their `refund` leaf ended in CHECKSIG. That key
is in the record, which the operator sees and which is on chain once the output is spent. Whoever computes its
discrete log takes any deposit past its delay, or replaces a refund while it waits in the mempool.

The record now holds `refund_h`, the SHA-256 of a scriptPubKey, in the same 32 bytes. The `refund` leaf, after its
delay, checks that it is input 0 and that output 0 pays at least its own amount to that script. Nobody signs.

- Anyone may send a refund once the delay has passed, and only to that script. A sponsor pays the fee, as for every
  other covenant spend (D-11), so the refund returns the whole amount.
- The destination is fixed when the record is made. Whether a refund is safe against a quantum attacker is then a
  property of that script, which the user chooses.
- A refund is input 0 and pays output 0: one refund per transaction, and never in a settlement, whose input 0 is
  the head. The first version let a refund sit at any index and pay the output there. Review 6 took a deposit, a
  bond and another instance's deposit with it: as a settlement's sponsor the coin counted a payout that the head
  funds, and left as change (SPEC §11).
- A request `2K` blocks old can be ended by anyone, where only its requester could: the bond goes back and the
  request has to be posted again. An operator that wants to delay an exit (L2) has to win the settlement races of
  blocks `K` to `2K` of each request, no longer of every block after `K`; each round costs it the refund's fee and
  the user a new request. A settlement has to confirm before a request it includes is `2K` old, or anyone can
  make it stale by refunding that request (settler policy, SPEC §4.5).
- A deposit past `R` that no settlement has collected can be sent back by anyone, not only by its depositor. `R` is
  at least `2·T_op`, so by then anyone could have settled it.
- The bridge's 32 bytes in a request are no longer a key the side system can reuse: gsr-rollup's request carries
  its account key in its body (`REQ_LEN` 207, was 175), the example side system's likewise (104, was 72).

Measured (`measurements/offline_bridge.json`, leaf sizes from `covenants.py 104`): the deposit and request `refund`
leaves are 132 and 130 B (were 93 and 91); a refund with its sponsor input and change output weighs 1,113 WU (was
737 WU, signed, with the fee taken from the refund). The offline cases cover a refund sent by a third party, one to
another script, one paying 1 sat less, one whose refund output is not output 0, two refunds that share an output,
a request's refund sent by a third party and to another script, and a deposit, a bond and another instance's
deposit as the sponsor of a settlement that pays their refund script.

With D-42 and this, measured in gsr-rollup (`measurements/zkproof_v.json`, `cost_model.json`,
`zkproof_regtest.json`): an empty settlement weighs 284,843 WU (was 284,828: D-42's 15 B), a deposit adds 868 WU as
before, and a request 1,209 WU (was 1,145: the rollup's record is 32 B longer, in the request's witness and in the
settlement's). The settlement of two deposits with a real receipt weighs 286,799 WU (was 286,784). D-41's capacity
figures hold: ≈ 3.72 MWU of room for the batch in a 4 MWU block, about 75,900 transfers to new accounts.

The operator's signature on `settle_op` stays Schnorr (decided 2026-12-13). It is CSFS over `pi`, so it authorises a
transition and nothing else. A forger settles in the operator's place before `T_op`, with a valid proof: funds do
not move, and it can delay an exit only as the operator can (L2). Anyone holding a request `K` blocks old is in the
same position (L6).

Reviewed twice (SPEC §11, review 6): the first review found the theft path above, the second reviewed the fix.

Rejected:
- a one-time hash-based signature for refunds, verified in Script (WOTS+C: 250 B of script and a 514 B signature,
  shrincs-gsr's measurement): more weight and a key for the user to keep, for a spend with one sensible
  destination;
- a hash-based signature for the operator, verified in Script (SHRINCS, stateful: 1,447 to 1,871 WU for a whole
  one-input spend, shrincs-gsr's measurements), and removing the operator's key so that anyone settles at any
  time: both set aside, since the signature guards priority only.

## D-44 Shared verifier transaction V (2026-11-02, in the state-node form since 2026-12-13; branch `scale`; T3, T19)
The verifier is almost all of a settlement's weight (≈ 281 kWU of ≈ 285 kWU with RISC Zero), and it is the same
for every settlement. On `scale`, one aggregation proof in a verifier transaction V certifies the claims of up to
32 settlements and pays each a 330-sat certificate; each settlement spends its certificate instead of carrying the
proof (SPEC §5.1). This is the research record's Q13/Q14 (`archive/scale-monolith`, commits 667b351 and dce70bd),
ported to the proof-only bridge with these changes:
- **All three settle leaves have a shared twin**, `settle_forced_shared` included, so a forced exit can share a V too.
- **The certificate leaf takes `hstate ‖ h`**, not `hstate ‖ bid ‖ th`. The monolith bound the certificate to its
  bridge so that a fake head's two-input `freeze_timeout` could not take it (review H-3). With the freezes gone
  every head leaf is a settlement that checks each of its inputs, and only a shared leaf takes a certificate, for
  its own claim; the binding added nothing. The leaf no longer embeds the program's identity, so `CERT_ROOT`
  depends only on `HEAD_ROOT`.
- **`program_id` joins the interface.** The claim must name the program, or one aggregation proof could certify
  `pi` for any program; the bridge does not know the proof system, so the side system supplies it with `vscript`.
- **A stale certificate stays unspent.** If the head moves before a certificate's settlement, its claim names an old
  `seq` and `old_root`, and no leaf spends it: 330 sat and a UTXO lost by the prover. A refund leaf (to the prover
  after a timeout) would need a refund script in the certificate and a second leaf; not worth it at 330 sat.
- **The config gains `CERT_ROOT`** (64 → 96 B). The certificate leaf embeds `HEAD_ROOT`, so the shared settle
  leaves read `CERT_ROOT` from the config, as they do `DEP_ROOT` and `REQ_ROOT` (D-4).

With D-41 to D-43 (2026-12-13):
- The claim `h` and the prover's key are state nodes, as a head's state is: a certificate is
  `form(TAG_cert, h, CERT_ROOT)` and a VSPK `form(TAG_verifier, prover_pk, VERIFY_ROOT)`, each 32 bytes standing for
  themselves in the node. V's leaf and the certificate leaf read their node from the control block.
- `CERT_ROOT` and `VERIFY_ROOT` have their top bit set, by a nonce in the certificate leaf and in `verify_1`. Every
  settle leaf checks the bit on `CERT_ROOT` with the other three roots (D-42). `VERIFY_ROOT` is a constant in the
  shared settle leaves. A V that names a certificate root without the bit pays a certificate nothing can spend,
  which costs its prover 330 sat.
- V keeps the prover's Schnorr signature. It covers V's outputs, so a copied proof cannot redirect the change, and
  it protects the prover's own coin and nothing of a bridge: a forger with a valid aggregation proof takes the
  change, and the certificates V pays are still for proven claims.

