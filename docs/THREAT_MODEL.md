# Threat model: GSR trustless bridge (workstream A)

Status: final (after rounds 1, 2 and 2b). The round-1 adversarial review (`docs/reviews/round1/REVIEW_ROUND1.md`) found 3 high, 4 medium and
4 low findings; all were fixed and each fix has a regression test (offline: `bridge/runs/test_offline.py`,
live with standard policy: `bridge/runs/live_runs.py regtest`). Rows changed by the review are marked
**[R1: finding]**. The round-2 review (`docs/reviews/round2/REVIEW_ROUND2.md`) found one more high finding (bond
theft through `freeze_request`, demonstrated) and two lows; all fixed and tested, marked **[R2: finding]**.
A third review of the round-2 fixes (`docs/reviews/round2/REVIEW_ROUND2B.md`) found one medium (a sub-dust leaf traps
its last co-tenant in a frozen output, demonstrated under standard policy), one low (lineage padding in
the genesis case) and six informational items; all fixed or documented and tested, marked **[R2b: finding]**.
A fix-verification pass (`docs/reviews/round2/REVIEW_ROUND2C.md`) caught one regression in the first dust fix (fixed).
Every design choice in `SPEC.md` and `DECISIONS.md` cites the attack IDs below.

## 1. System under analysis

A Bitcoin-side covenant (Tapleaf 0xc2) holds all bridged BTC in one **head** UTXO
whose internal key commits to the side-system state root. State changes are
**settlements** authorised by a STARK proof. Users enter with **deposit**
UTXOs, leave through **withdrawals** paid directly by the settlement, can force service with **request**
UTXOs, and, if the system stops, anyone can **freeze** it so that every user
exits with a Merkle proof checked in Script, without any prover. The design is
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
| Watcher | Monitors deadlines, freezes, rebuilds exits for others | Can trigger freezes, splits, and exits the owner pre-signed | Optional; not required for safety of an online user |
| Miner | Orders and includes L1 transactions | Censorship, reorgs, transaction replacement, MEV | Honest majority for consensus; individual miners may censor or be bribed |
| Covenant copier | Creates outputs with the bridge's scripts | Can pay to any scriptPubKey, including head-form, deposit-form, request-form | Malicious |
| Relay network | Propagates transactions | Pinning, eclipse of a user's node | Policy as in gsr-net (Core 32.99): 400 kWU standard limit, cluster 64 tx / 404 kWU, no annex, P2A, TRUC |

## 3. Assets and properties (brief §2)

- **P1 Safety**: no party but the owner can take a user's BTC; no freeze beyond a bounded delay.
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
| T4 | Value leak: head spend that routes deposit or head value to fees or foreign outputs | Exact input and output counts per leaf; `out0 = in0 + Σ deposits + Σ request bonds − wd_total`; the payout outputs sum to `wd_total`; fees come only from the sponsor input at the last index, whose value never enters covenant accounting (S§2, D-11) | None |
| T5 | Withdrawal theft or reshuffle | S's payout outputs hash (OP_TX COLLATE) to `wd_hash` in T, and sum to `wd_total` **[R2: I-1, D-33]** (S§4.6, S§6) | None |
| T6 | Double exit from the frozen tree | Each exit zeroes its leaf and re-commits the new root in the successor; split children carry disjoint subtrees with exact sums (S§7) | None |
| T7 | Exit pays the wrong party or the wrong amount | Exit outputs are fixed by Script: `bal − fee` from the proven leaf to `dest`, both under the owner's CSFS signature over `(bridge_id, fee, bal, nonce, dest)` (S§7) | Owner-key compromise (out of scope) |
| T8 | Deposit captured by a different bridge or a copy | Deposit commits to `bridge_id`; the collect leaf requires input 0 head-form for that id (lineage-checked by the head) (S§4.4) | None |
| T9 | Deposit refunded and also credited | Credit happens only when the deposit UTXO is spent by a settlement; refund spends it otherwise; one UTXO, one spend | None |
| T10 | Replay of an L2 request or transfer | Account nonces in the side-system program; request records carry nonce and are bound into T | Program correctness (part of T19) |

### 4.2 Freezing and liveness

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| L1 | Operator disappears | Fallback settlement by anyone `T_op` blocks after the last settlement; `freeze_timeout` `T_freeze` blocks after it. Both are CSV on the head input, so the operator cannot choose the timer **[R1: H-2]** (S§4.2, S§4.7) | Funds idle for at most `T_freeze` + confirmation time (bounded freeze, P1 satisfied with that bound) |
| L2 | Operator censors one user | Forced request UTXO; if not consumed within `K` blocks, `freeze_request` (tx version ≥ 2 so BIP 68 applies **[R1: H-1]**; bond ≥ `REQ_MIN` **[R1: M-2]**) (S§4.5) | Freeze is all-or-nothing: one censored user halts the system for all (accepted, D-6) |
| L3 | Prover disappears | Freeze path needs no prover; fallback settlement can be proven by anyone with the public data | Proving cost for a fallback prover (R-PROVE) |
| L4 | Request spam to force a freeze (more requests than the operator can process in K blocks) | Only requests with bond ≥ `REQ_MIN` can freeze; bonds of *processed* requests are credited to the settling beneficiary, so each processed spam request pays its processor; unprocessed bonds return to the attacker (refund or freeze output), so `REQ_MIN` is a per-request processing payment, not a sunk cost of a successful freeze **[R2: L-2]**. Capacity: 32 requests per settlement (RMAX) and one settlement per block per bridge (D-3), so at most 32 requests per block, whatever the operator pays; the marginal cost of one request is ≈ 10.7 kWU (1,049 WU in S plus 1/32 of an empty settlement; derived from measured weights) **[R1: M-2]** (S§4.5, D-7, REPORT §7) | With `REQ_MIN` ≥ (10.7 kWU / 4) × fee rate (sat/vB) the operator is paid for every request it processes. Whatever the fee rate, an attacker who posts more than 32·K requests within K blocks forces a freeze and loses the bonds of the 32·K processed ones plus posting fees (≈ 0.46 BTC of bonds at K = 144 and `REQ_MIN` = 10,000 sat); a larger RMAX or `REQ_MIN` raises it. A forced freeze is safe but costs every user an exit fee (accepted, quantified in REPORT §7) |
| L5 | Freeze griefing by timeout | The head is spent only by settlements and freezes, and the timers are relative to the head UTXO (CSV), so deposits, requests and failed attempts never reset them; an attacker cannot set them, because no state field holds a time **[R1: H-2]** | None |
| L6 | Fallback settlers race and waste proofs | Operator window removes races in normal mode; in fallback mode first-to-confirm wins; optional lock-and-bond mutex rejected for the base design (D-8) | Wasted proving work in fallback mode (economic only); racing settlements conflict on the head, so the losers pay no fees |
| L7 | Head contention / settlement starved by spam spends of the head | Only settlements and freezes spend the head; deposits and requests are consumed by settlement, not folded; a settlement fits one mempool cluster with its CPFP child, but not with a second unconfirmed settlement of the same bridge, so a bridge settles at most once per block (D-3, D-5) | Miner censorship (M1) |
| L8 | Deposit griefing: depositor refunds while the prover works, making the proof stale | Refund only after CSV `R`, with `R_FLOOR ≤ R ≤ 0xffff` enforced by `collect` **[R1: M-4]**; settler policy: include deposits with ≥ margin blocks of `R` left (S§4.4) | A settler that ignores the policy wastes its own proof and fee (economic only) |
| L9 | Certificate destroyed before the settlement uses it | Moot since D-3: the verifier runs in the settlement, so no certificate exists. Before, the cert leaf refused the last input index **[R1: H-3]** | None |
| L10 | Request bonds locked forever after a freeze, or captured by whoever freezes | Request `refund` leaf: the requester's account key takes the bond back after `2K` blocks **[R1: M-1]**; `freeze_request` pays the consumed request UTXO to the request's `dest_spk` **[R2: H-1]** (S§4.5, S§4.7) | None |
| L11 | A non-standard or dust payout makes the settlement non-standard | The program rejects withdrawals and requests whose destination is not P2WPKH/P2WSH/P2TR, whose `dest_len > 34`, or whose amount is below 330 sat **[R1: M-3]** (S§4.5) | Program correctness (T19) |
| L12 | Witness malleation (zero-padded numbers, padded lineage items, high index bits) to change weight or pin | Canonical-number checks on every numeric witness item; `new_root` size check **[R1: L-1, L-2]**; empty grandparent items in the genesis case **[R2b: L-1]**; `idx` has no bits above the depth **[R2b: I-3]**; the exit pins the version **[R2b: I-2]** (S§2, S§4.3, S§7.3) | Other witness items are hash-bound or size-checked; `exit_owner` locktime/nSequence variants are identical in effect |

### 4.3 Data withholding

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| D1 | Operator settles but withholds the state diff, so users cannot build exit proofs | The DA blob is in the settlement witness and its hash is in T; the program recomputes the new root from it (S§8) | Archival assumption: witness data must be retrievable from some archival node (P3 relaxation explicitly allowed by the brief) |
| D2 | Data outside the transaction (separate DA tx) forged by paying to a commitment | Rejected design: witness of a separate transaction is not covered by its txid (D-9) | None |
| D3 | User loses local state | State is a deterministic function of the chain; seed recovers keys; exit proof is recomputed from the chain (S§8) | Archival node (as D1) |

### 4.4 Miners, reorgs, fees, relay

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| M1 | Miner censorship of requests, freezes or exits | Anyone can broadcast; any miner can include | Sustained majority censorship breaks P2 (same as L1 itself; accepted) |
| M2 | Reorg of a settlement | Proofs bind roots, records and values, not the head outpoint; settlements are re-broadcast after a reorg; L2 state is a function of L1 history | L2 transactions confirmed only by a reorged settlement revert (user waits for depth) |
| M3 | Reorg double-spend of a deposit funding transaction | The settlement that collected it becomes invalid with the reorg; the L2 credit disappears with it | Same as M2 |
| M4 | Fee spike: exits become uneconomic | Exits are Script-only (2,593 WU at depth 20, measured); minimum exitable balance published (REPORT §7) | Balances below the threshold are economically frozen during the spike (accepted, quantified) |
| M5 | Fee spike: operator cannot meet the K deadline | Every covenant spend carries a sponsor input chosen by the broadcaster (D-11), so the fee is set at signing time and can be raised by RBF (the sponsor re-signs) or CPFP on the sponsor change; K chosen with margin | Unbumpable bursts cause a freeze (safe outcome) |
| M6 | Transaction pinning of settlement or exits | Sponsor pattern with cluster-mempool RBF; TRUC possible for transactions ≤ 40 kWU (exits, splits, freezes); canonical numbers prevent witness padding (L12) | Pinning of the large non-TRUC settlement (≈ 310 kWU) costs the attacker fees (accepted) |
| M7 | Mempool cluster limit (404 kWU) blocks chaining | A settlement (309,820 WU for an empty batch, measured) fits one cluster with its CPFP child; two unconfirmed settlements of one bridge do not, so a bridge settles at most once per block (D-3) | Throughput: one settlement per block per bridge (D-3). Mass exit from one frozen UTXO is limited to ≈ 404 kWU per block per chain; splits parallelise (S§7.3) |
| M8 | Annex non-standard; OP_RETURN costs 4 WU/B | DA in witness items (1 WU/B, standard for 0xc2, no item-size policy) (D-9) | None |

### 4.5 Proof system and software

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| T19 | Verifier-script bug or circuit/program bug lets an invalid transition through | Optional second proof system (a second verifier for the same `pi`; needs a much smaller verifier or the two-transaction design, S§9); per-settlement withdrawal cap in Script; sharding into several bridges with distinct ids (S§9, D-10) | Blast radius = TVL of the affected bridge per settlement cap × time to detect (scorecard 51) |
| T20 | Broken proof system (soundness failure) | Same as T19 | Same as T19 |
| T21 | Trusted setup | STARK only (P4); no pairing SNARK on the settlement path | None |
| R-PQ | Quantum adversary computes discrete logs | STARK and SHA-256 are plausibly post-quantum | **Not PQ**: every P2TR output (head, frozen pool, deposits) has a key path; a CRQC can compute the output key's discrete log and spend it. User keys (exits, requests) are Schnorr. Needs a script-only output type (e.g. BIP 360) or a key-path-disabling soft fork (accepted residual, B8) |
| R-PROVE | Fallback proving requires hardware | Freeze path needs none | Fallback liveness needs some prover |

### 4.6 Griefing and economic

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| G1 | Spam deposits (dust) bloating settlements | Minimum deposit amount in the deposit leaf; settler chooses which deposits to collect; uncollected deposits refund after R | None |
| G2 | Attacker front-runs a user's exit to change the frozen root (rebuild cost) | The exit signs `(bridge_id, fee, bal, nonce, dest)` only **[R2b: I-1]**, so anyone can rebuild it against the latest frozen UTXO; empty-leaf exits are refused **[R1: L-3]** | Rebuild latency |
| G5 | User has no L1 coin to pay an exit fee; watchers have no incentive to sponsor | The exit takes the fee out of the exiting balance: single input, no sponsor **[R2: L-1]** (S§7.3) | Balances below the fee are not worth exiting (M4) |
| G3 | Splitting and dust-remainder attacks: an attacker parks a 1-sat leaf next to a victim, then splits down to `{victim, 1 sat}`; every exit or split from that output has a dust output and is non-standard, so the victim is stuck (demonstrated in review 2b) | The program keeps every balance at 0 or ≥ 330 sat (a debit that would leave dust sweeps the whole balance), so every non-empty subtree sums to ≥ 330 and no exit or split can create a dust output; users check the genesis tree; zero-sum children are not created **[R2b: M-1]** (S§2) | Splits cost the splitter fees; relies on program correctness (T19/T20) |
| G4 | Exit fee theft by a third party | Only the owner can exit, and the fee is part of the signed message (D-32; until then a signature-free `exit` paid exactly `bal`, the fee coming from the caller's sponsor input) | None |

## 5. Properties checklist (to be re-verified in REPORT.md)

- P1 Safety: T1–T10, L1, L2, L5, L10 → holds under STARK soundness, SHA-256, DL; bounded freeze = `max(T_freeze, K + δ)`.
- P2 Unilateral exit: L1–L4, M1, M4–M7 → holds with time bound and min-balance stated in REPORT §7.
- P3 DA: D1–D3 → holds with the archival-node assumption.
- P4: T21 → holds.
