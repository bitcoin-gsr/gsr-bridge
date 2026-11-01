# Threat model: GSR trustless bridge (workstream A)

Status: final (after rounds 1, 2 and 2b). The round-1 adversarial review (`docs/reviews/round1/REVIEW_ROUND1.md`) found 3 high, 4 medium and
4 low findings; all were fixed and each fix has a regression test (offline: `bridge/tests/test_offline.py`,
live with standard policy: gsr-rollup's `rollup/tests/live_runs.py regtest`). Rows changed by the review are marked
**[R1: finding]**. The round-2 review (`docs/reviews/round2/REVIEW_ROUND2.md`) found one more high finding (bond
theft through `freeze_request`, demonstrated) and two lows; all fixed and tested, marked **[R2: finding]**.
A third review of the round-2 fixes (`docs/reviews/round2/REVIEW_ROUND2B.md`) found one medium (a sub-dust leaf traps
its last co-tenant in a frozen output, demonstrated under standard policy), one low (lineage padding in
the genesis case) and six informational items; all fixed or documented and tested, marked **[R2b: finding]**.
A fix-verification pass (`docs/reviews/round2/REVIEW_ROUND2C.md`) caught one regression in the first dust fix (fixed).
Every design choice in `SPEC.md` and `DECISIONS.md` cites the attack IDs below.

On 2026-10-31 exits became proof-only (D-34): the freezes and the frozen pool are gone, and `settle_forced` lets
anyone settle an old request. Rows about freezes, exits and splits were rewritten or marked moot; that change has
not been reviewed. The bridge's suite is `bridge/tests/test_offline.py` (example side system); the rollup's suites and
live runs are in gsr-rollup. References to `REPORT`, `docs/reviews/` and `docs/notes/` point to the research record at tag `research-record`
(git a460d2c). The account rollup (`ledger.py`, `zkproof/`, its runs and measurements) is in the gsr-rollup
repository, which uses this one as a submodule.

## 1. System under analysis

A Bitcoin-side covenant (Tapleaf 0xc2) holds all bridged BTC in one **head** UTXO
whose internal key commits to the side-system state root. State changes are
**settlements** authorised by a STARK proof. Users enter with **deposit**
UTXOs, leave through **withdrawals** paid directly by the settlement, can force service with **request**
UTXOs. If the operator censors a request or stops, anyone with a prover settles the requests itself
(`settle_forced`, `settle_any`). The design is
specified in `SPEC.md`; this file lists what it must withstand.

Assumptions allowed by the brief (§2): Bitcoin consensus (honest-majority hash
power, no deep reorgs beyond the stated depth), soundness of the proof system,
collision and preimage resistance of SHA-256, and the discrete-log hardness of
secp256k1 for the NUMS keys and user keys (the last one is **not** part of the
brief's list; it is called out as R-PQ below).

## 2. Actors

| Actor | Role | Powers | Assumed behaviour |
|---|---|---|---|
| User | Holds an L2 account key and an L1 wallet | Deposits, signs L2 transfers, posts requests, exits | Any subset may be malicious or offline |
| Operator / sequencer | Orders L2 transactions, settles in the priority window | Operator signature on settlements; chooses batch contents and order | Fully malicious, or disappears |
| Prover | Produces STARK proofs for batches | Can prove any valid transition | Any party; may be the operator; may disappear |
| Settler | Broadcasts verifier and settlement transactions, pays fees | Chooses fee, timing, competing batches | Any party (fallback mode is permissionless) |
| Watcher | Monitors requests, settles old ones (a settler with a prover) | `settle_forced`, `settle_any` | Optional; a user can be its own watcher |
| Miner | Orders and includes L1 transactions | Censorship, reorgs, transaction replacement, MEV | Honest majority for consensus; individual miners may censor or be bribed |
| Covenant copier | Creates outputs with the bridge's scripts | Can pay to any scriptPubKey, including head-form, deposit-form, request-form | Malicious |
| Relay network | Propagates transactions | Pinning, eclipse of a user's node | Policy as in gsr-net (Core 32.99): 400 kWU standard limit, cluster 64 tx / 404 kWU, no annex, P2A, TRUC |

## 3. Assets and properties (brief §2)

- **P1 Safety**: no party but the owner can take a user's BTC.
- **P2 Unilateral exit**: within bounded time and cost, even if all operators, provers and settlers vanish or censor.
- **P3 Data availability**: everything needed to exit is reconstructible from Bitcoin plus the user's seed (plus an archival node holding witness data).
- **P4 No trusted setup.**
- **F Functionality**: deposits, transitions, withdrawals and recovery under realistic load and fees.

## 4. Attack × mitigation × residual matrix

Mitigation references point to `SPEC.md` sections (S§) and `DECISIONS.md` entries (D-n).
"Residual" is what remains after the mitigation, stated as an accepted risk where one remains.

### 4.1 Theft

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| T1 | Invalid state transition (operator proves a batch that credits itself) | Every head-form successor runs the STARK verifier on a proof of `pi = H(bridge_id ‖ H(T))` in the same leaf, where T binds old/new root, values, deposits, requests, withdrawals and DA hash (S§5, D-2) | Relies on STARK soundness (allowed assumption) and on verifier-script correctness (T19) |
| T2 | Covenant copy: attacker creates a head-form UTXO with a fake state and folds a real deposit into it, then withdraws through a valid proof from the fake state | Lineage check (parent + grandparent reflection back to the genesis outpoint) in every head leaf that produces a head-form output or consumes foreign inputs; deposits and requests only accept a head-form input 0 for their own `bridge_id` (S§4.3, D-4) | None found; the induction argument is in S§4.3 and was attacked by the review |
| T3 | Settlement with a fake proof, or with the proof of another transition | The settle leaf computes `pi` from the transaction itself and verifies the proof of exactly that `pi` in the same script, so no other transaction or output can stand in for the verifier (S§5, D-3) | Relies on verifier-script correctness (T19) |
| T4 | Value leak: head spend that routes deposit or head value to fees or foreign outputs | Exact input and output counts per leaf; `out0 = in0 + Σ deposits + Σ request bonds − wd_total`; `wd_total` is the sum of the payout outputs, read from S (D-36); fees come only from the sponsor input at the last index, whose value never enters covenant accounting (S§2, D-11) | None |
| T5 | Withdrawal theft or reshuffle | S's payout outputs hash (OP_TX COLLATE) to `wd_hash` in T, and `wd_total` is their sum **[R2: I-1, D-33, D-36]** (S§4.6, S§6) | None |
| T6 | Double exit from the frozen tree | Moot since D-34: there is no frozen tree; every exit is a withdrawal in a proven settlement (T1) | None |
| T7 | Exit pays the wrong party or the wrong amount | Exits are payouts of a proven settlement, pinned by `wd_hash` (T5); the program pays a request only to its signed destination (S§4.5) | Program correctness (T19) |
| T8 | Deposit captured by a different bridge or a copy | Deposit commits to `bridge_id`; the collect leaf requires input 0 head-form for that id (lineage-checked by the head) (S§4.4) | None |
| T9 | Deposit refunded and also credited | Credit happens only when the deposit UTXO is spent by a settlement; refund spends it otherwise; one UTXO, one spend | None |
| T10 | Replay of an L2 request or transfer | Account nonces in the side-system program; request records carry nonce and are bound into T | Program correctness (part of T19) |

### 4.2 Liveness and exits

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| L1 | Operator disappears | Anyone settles `T_op` blocks after the last settlement (`settle_any`, CSV on the head input, so the operator cannot choose the timer **[R1: H-2]**), and anyone settles an old request at once (`settle_forced`) (S§4.6, S§4.7, D-34) | Exits need a prover and the chain's data (R-PROVE, D1) |
| L2 | Operator censors one user | Forced request UTXO; once it is `K` blocks old anyone may settle it (`settle_forced`: tx version ≥ 2 so BIP 68 applies **[R1: H-1]**; bond ≥ `REQ_MIN` **[R1: M-2]**) (S§4.5, S§4.6, D-34) | A live operator can keep settling without the request; each of its settlements makes the forced settler re-prove on the new head (accepted, D-34). No freeze: other users are unaffected |
| L3 | Prover disappears | Anyone with the chain's data can prove; the user can prove its own exit (R-PROVE) | Proving cost for whoever settles (R-PROVE) |
| L4 | Request spam to force settlements or to crowd out real requests | Only requests with bond ≥ `REQ_MIN` open `settle_forced`; bonds of *processed* requests are credited to the settling beneficiary, so each processed spam request pays its processor; unprocessed bonds return to the attacker after `2K` **[R2: L-2]**. Capacity: 32 requests per settlement (RMAX) and one settlement per block per bridge (D-3), so at most 32 requests per block; the marginal cost of one request is ≈ 10.7 kWU (1,049 WU in S plus 1/32 of an empty settlement; derived from measured weights) **[R1: M-2]** (S§4.5, D-7, REPORT §7) | With `REQ_MIN` ≥ (10.7 kWU / 4) × fee rate (sat/vB) every processed request pays its settler. An attacker who posts more than 32 requests per block delays honest requests behind its own (FIFO is the settler's choice), at the cost of the bonds of the processed ones |
| L5 | Timer griefing | The head is spent only by settlements, and `T_op` is relative to the head UTXO (CSV), so deposits, requests and failed attempts never reset it; no state field holds a time **[R1: H-2]**. A request's age is its own UTXO's (BIP 68) | None |
| L6 | Fallback settlers race and waste proofs | Operator window removes races in normal mode; in fallback mode first-to-confirm wins; optional lock-and-bond mutex rejected for the base design (D-8) | Wasted proving work in fallback mode (economic only); racing settlements conflict on the head, so the losers pay no fees |
| L7 | Head contention / settlement starved by spam spends of the head | Only settlements spend the head; deposits and requests are consumed by settlement, not folded; a settlement fits one mempool cluster with its CPFP child, but not with a second unconfirmed settlement of the same bridge, so a bridge settles at most once per block (D-3, D-5) | Miner censorship (M1) |
| L8 | Deposit griefing: depositor refunds while the prover works, making the proof stale | Refund only after CSV `R`, with `R_FLOOR ≤ R ≤ 0xffff` enforced by `collect` **[R1: M-4]**; settler policy: include deposits with ≥ margin blocks of `R` left (S§4.4) | A settler that ignores the policy wastes its own proof and fee (economic only) |
| L9 | Certificate destroyed before the settlement uses it | Moot since D-3: the verifier runs in the settlement, so no certificate exists. Before, the cert leaf refused the last input index **[R1: H-3]** | None |
| L10 | Request bonds locked forever | Request `refund` leaf: the request's `refund_pk` takes the bond back after `2K` blocks **[R1: M-1]** (S§4.5) | None |
| L11 | A non-standard or dust payout makes the settlement non-standard | The program rejects withdrawals and requests whose destination is not P2WPKH/P2WSH/P2TR, whose `dest_len > 34`, or whose amount is below 330 sat **[R1: M-3]** (S§4.5) | Program correctness (T19) |
| L12 | Witness malleation (zero-padded numbers, padded lineage items) to change weight or pin | No numeric witness items (`wd_total` is read from the outputs, D-36); `new_root` size check **[R1: L-1, L-2]**; empty grandparent items in the genesis case **[R2b: L-1]** (S§2, S§4.3) | Other witness items are hash-bound or size-checked |
| L13 | A valid settlement that the lineage check of the settlement two steps later cannot parse (253+ outputs, or a sponsor input with a scriptSig), leaving the head unspendable; anyone settling after `T_op` could do it on purpose with 251 small withdrawals | The settle leaves refuse more than `PMAX = 250` payouts and a sponsor with a non-empty scriptSig, so every settlement parses as a later grandparent (D-35, S§4.3); genesis meets the same rules by construction and users check it once (S§4.1). Regression: `bridge/tests/test_offline.py` | Genesis is not checked by Script |

### 4.3 Data withholding

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| D1 | Operator settles but withholds the state diff, so users cannot build exit proofs | The DA blob is in the settlement witness and its hash is in T; the program recomputes the new root from it (S§8) | Archival assumption: witness data must be retrievable from some archival node (P3 relaxation explicitly allowed by the brief) |
| D2 | Data outside the transaction (separate DA tx) forged by paying to a commitment | Rejected design: witness of a separate transaction is not covered by its txid (D-9) | None |
| D3 | User loses local state | State is a deterministic function of the chain; seed recovers keys; exit proof is recomputed from the chain (S§8) | Archival node (as D1) |

### 4.4 Miners, reorgs, fees, relay

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| M1 | Miner censorship of requests or settlements | Anyone can broadcast; any miner can include | Sustained majority censorship breaks P2 (same as L1 itself; accepted) |
| M2 | Reorg of a settlement | Proofs bind roots, records and values, not the head outpoint; settlements are re-broadcast after a reorg; L2 state is a function of L1 history | L2 transactions confirmed only by a reorged settlement revert (user waits for depth) |
| M3 | Reorg double-spend of a deposit funding transaction | The settlement that collected it becomes invalid with the reorg; the L2 credit disappears with it | Same as M2 |
| M4 | Fee spike: exits become uneconomic | An exit is a request (≈ 616 WU) plus a share of a settlement: 1/32 of ≈ 310 kWU plus 1,049 WU when 32 requests share one (derived, REPORT §7) | Small balances are not worth exiting during the spike (accepted) |
| M5 | Fee spike: the operator cannot settle in time | Every covenant spend carries a sponsor input chosen by the broadcaster (D-11), so the fee is set at signing time and can be raised by RBF (the sponsor re-signs) or CPFP on the sponsor change | Unbumpable bursts delay settlements; anyone may settle old requests (L2) |
| M6 | Transaction pinning of settlements | Sponsor pattern with cluster-mempool RBF; fixed-size witness items prevent witness padding (L12) | Pinning of the large non-TRUC settlement (≈ 310 kWU) costs the attacker fees (accepted) |
| M7 | Mempool cluster limit (404 kWU) blocks chaining | A settlement (309,784 WU for an empty batch, measured) fits one cluster with its CPFP child; two unconfirmed settlements of one bridge do not, so a bridge settles at most once per block (D-3) | Throughput: one settlement per block per bridge (D-3), so a mass exit pays at most 32 requests per block (RMAX) |
| M8 | Annex non-standard; OP_RETURN costs 4 WU/B | DA in witness items (1 WU/B, standard for 0xc2, no item-size policy) (D-9) | None |

### 4.5 Proof system and software

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| T19 | Verifier-script bug or circuit/program bug lets an invalid transition through | Optional second proof system (a second verifier for the same `pi`; needs a much smaller verifier or the two-transaction design, S§9); per-settlement withdrawal cap in Script; sharding into several bridges with distinct ids (S§9, D-10) | Blast radius = TVL of the affected bridge per settlement cap × time to detect (scorecard 51) |
| T20 | Broken proof system (soundness failure) | Same as T19 | Same as T19 |
| T21 | Trusted setup | STARK only (P4); no pairing SNARK on the settlement path | None |
| R-PQ | Quantum adversary computes discrete logs | STARK and SHA-256 are plausibly post-quantum | **Not PQ**: every P2TR output (head, deposits, requests) has a key path; a CRQC can compute the output key's discrete log and spend it. User keys (refunds, the rollup's L2 keys) are Schnorr. Needs a script-only output type (e.g. BIP 360) or a key-path-disabling soft fork (accepted residual, B8) |
| R-PROVE | Exits without the operator require a prover | Anyone may prove from chain data; for the account rollup a one-segment batch proves in ≈ 94 s on an M4 Pro CPU (measured, gsr-rollup `measurements/zkproof_regtest.json`) | Exit liveness needs someone, possibly the user, with proving hardware (D-34) |

### 4.6 Griefing and economic

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| G1 | Spam deposits (dust) bloating settlements | Minimum deposit amount in the deposit leaf; settler chooses which deposits to collect; uncollected deposits refund after R | None |
| G2 | Attacker front-runs a forced settlement to make its proof stale | Only the operator (`settle_op`) or another valid settlement can spend the head; each must process every request it spends | The forced settler re-proves on the new head (L2) |
| G5 | User has no L1 coin to post a request | A request needs an L1 coin for its bond and fee; the rollup's signed withdrawal through the operator needs none | Users without L1 coins depend on the operator (accepted) |
| G3 | Dust-remainder attacks (a sub-330-sat balance that cannot be paid out) | The account rollup keeps every balance at 0 or ≥ 330 sat (a debit that would leave dust sweeps the whole balance), so every balance can be withdrawn as a standard output **[R2b: M-1]** (gsr-rollup) | Relies on program correctness (T19/T20) |
| G4 | Exit fee theft by a third party | Moot since D-34: there is no exit transaction; payouts are pinned by `wd_hash` (T5) | None |

## 5. Properties checklist

- P1 Safety: T1–T10, L1, L2, L5, L10 → holds under STARK soundness, SHA-256, DL.
- P2 Unilateral exit: L1–L4, M1, M4–M7 → holds within `K + δ` blocks of a request, given one live prover with the
  chain's data (R-PROVE) and a non-censoring miner majority; a live operator can delay it only by settling every
  block (L2). Weaker than before D-34, which needed no prover.
- P3 DA: D1–D3 → holds with the archival-node assumption.
- P4: T21 → holds.
