# Threat model: GSR trustless bridge (workstream A)

Status: three adversarial reviews (rounds 1, 2 and 2b, `docs/reviews/`) and a fix-verification pass, all before
2026-10-31. Every fix has a regression test (offline: `bridge/tests/test_offline.py`, on an example side system;
live with standard policy: gsr-rollup's `rollup/tests/live_runs.py regtest`); rows a review changed are marked
**[R1: finding]**, **[R2: finding]** or **[R2b: finding]**. On 2026-10-31 exits became proof-only (D-34): the
freezes and the frozen pool are gone, and `settle_forced` lets anyone settle an old request. Review 3 (2026-11-03,
three independent reviewers) covered D-34 to D-38 and found no theft path; its fixes (D-39) are marked **[R3]**. Rows for removed designs (T6 double exit from the frozen tree, L9 destroyed certificate, G4 exit-fee
theft) are in the research record. Every design choice in `SPEC.md` and `DECISIONS.md` cites the attack IDs below.

References to `REPORT`, `docs/reviews/` and `docs/notes/` point to the research record at tag `research-record`
(git a460d2c). The account rollup (`ledger.py`, `zkproof/`, its runs and measurements) is in the gsr-rollup
repository, which uses this one as a submodule.

## 1. System under analysis

A Bitcoin-side covenant (Tapleaf 0xc2) holds all bridged BTC in one **head** UTXO
whose script tree commits to the side-system state root. State changes are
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
| Settler | Broadcasts settlements, pays fees | Chooses fee, timing, competing batches | Any party (fallback mode is permissionless) |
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
| T3 | Settlement with a fake proof, or with the proof of another transition | The settle leaf computes `pi` from the transaction itself and verifies the proof of exactly that `pi` in the same script, so no other transaction or output can stand in for the verifier (S§5, D-3). A shared settle leaf instead spends the certificate for `H(PROGRAM_ID ‖ pi)` and checks that it is an output of a V that spent a VSPK, and not V's change (S§5.1, D-44) | Relies on verifier-script correctness (T19); on the shared path also on the aggregation program and its verifier |
| T4 | Value leak: head spend that routes deposit or head value to fees or foreign outputs | Exact input and output counts per leaf; `out0 = in0 + Σ deposits + Σ request bonds − wd_total`; `wd_total` is the sum of the payout outputs, read from S (D-36); fees come only from the sponsor input at the last index, whose value never enters covenant accounting (S§2, D-11) | None |
| T5 | Withdrawal theft or reshuffle | S's payout outputs hash (OP_TX COLLATE) to `wd_hash` in T, and `wd_total` is their sum **[R2: I-1, D-33, D-36]** (S§4.6, S§6) | None |
| T7 | Exit pays the wrong party or the wrong amount | Exits are payouts of a proven settlement, pinned by `wd_hash` (T5); the program pays a request only to its signed destination (S§4.5) | Program correctness (T19) |
| T8 | Deposit captured by a different bridge or a copy | Deposit commits to `bridge_id`; the collect leaf requires input 0 head-form for that id (lineage-checked by the head) (S§4.4) | None |
| T9 | Deposit refunded and also credited | Credit happens only when the deposit UTXO is spent by a settlement; refund spends it otherwise; one UTXO, one spend | None |
| T10 | Replay of an L2 request or transfer | Account nonces in the side-system program; request records carry nonce and are bound into T | Program correctness (part of T19) |

### 4.2 Liveness and exits

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| L1 | Operator disappears | Anyone settles `T_op` blocks after the last settlement (`settle_any`, CSV on the head input, so the operator cannot choose the timer **[R1: H-2]**), and anyone settles an old request at once (`settle_forced`) (S§4.6, S§4.7, D-34) | Exits need a prover and the chain's data (R-PROVE, D1) |
| L2 | Operator censors one user | Forced request UTXO; once it is `K` blocks old anyone may settle it (`settle_forced`: tx version ≥ 2 so BIP 68 applies **[R1: H-1]**; bond ≥ `REQ_MIN` **[R1: M-2]**) (S§4.5, S§4.6, D-34) | A live operator can keep settling without the request; each of its settlements makes the forced settler re-prove on the new head (accepted, D-34). Once a request is `2K` blocks old anyone, the operator included, can send its bond back, and the user has to post it again and wait `K` blocks (D-43). No freeze: other users are unaffected |
| L3 | Prover disappears | Anyone with the chain's data can prove; the user can prove its own exit (R-PROVE) | Proving cost for whoever settles (R-PROVE) |
| L4 | Request spam to force settlements or to crowd out real requests | Only requests with bond ≥ `REQ_MIN` open `settle_forced`; bonds of *processed* requests are credited to the settling beneficiary, so each processed spam request pays its processor; unprocessed bonds return to the attacker after `2K` **[R2: L-2]**. Capacity: 32 requests per settlement (RMAX); one settlement per block per bridge through the mempool, up to 12 by consensus (D-40, M7), so 32 to 384 requests per block; the marginal cost of one request is ≈ 10.0 kWU (1,145 WU in S plus 1/32 of an empty settlement; derived from measured weights) **[R1: M-2]** (S§4.5, D-7, REPORT §7) | With `REQ_MIN` ≥ (10.0 kWU / 4) × fee rate (sat/vB) every processed request pays its settler. An attacker who posts more requests than that delays honest requests behind its own (FIFO is the settler's choice), at the cost of the bonds of the processed ones |
| L5 | Timer griefing | The head is spent only by settlements, and `T_op` is relative to the head UTXO (CSV), so deposits, requests and failed attempts never reset it; no state field holds a time **[R1: H-2]**. A request's age is its own UTXO's (BIP 68) | None |
| L6 | Settlers race and waste proofs | Racing settlements conflict on the head and the first to confirm wins. The operator has no exclusive window: anyone holding a request that is `K` blocks old can settle it (`settle_forced`), so an operator that settles every request within `K` blocks avoids the race **[R3]**; optional lock-and-bond mutex rejected for the base design (D-8) | Wasted proving work in fallback mode (economic only); racing settlements conflict on the head, so the losers pay no fees |
| L7 | Head contention / settlement starved by spam spends of the head | Only settlements spend the head; deposits and requests are consumed by settlement, not folded; a settlement fits one mempool cluster with its CPFP child, but not with a second unconfirmed settlement of the same bridge, so through the mempool a bridge settles once per block (D-3, D-5, M7) | Miner censorship (M1) |
| L8 | Deposit or request griefing: someone refunds a deposit past `R`, or a request past `2K`, that a settlement in the making includes, making its proof stale | Refund only after CSV `R`, with `2·T_op ≤ R ≤ 0xffff` enforced by the settle leaves for every deposit input **[R1: M-4] [R3]**; settler policy: include deposits with ≥ margin blocks of `R` left (S§4.4) and requests that will confirm before they are `2K` blocks old (S§4.5) | A settler that ignores the policy wastes its own proof and fee (economic only) |
| L10 | Request bonds locked forever | Request `refund` leaf: after `2K` blocks anyone sends the bond back to the request's refund script (D-43) **[R1: M-1]** (S§4.5) | Anyone can end a request `2K` blocks old; its requester posts it again (see L2) |
| L11 | A non-standard or dust payout makes the settlement non-standard | The program rejects withdrawals and requests whose destination is not P2WPKH/P2WSH/P2TR, whose `dest_len > 34`, or whose amount is below 330 sat **[R1: M-3]** (S§4.5) | Program correctness (T19) |
| L12 | Witness malleation (zero-padded numbers, padded lineage items) to change weight or pin | No numeric witness items (`wd_total` is read from the outputs, D-36); `new_root` size check **[R1: L-1, L-2]**; empty grandparent items in the genesis case **[R2b: L-1]** (S§2, S§4.3) | Other witness items are hash-bound or size-checked |
| L13 | A valid settlement that the lineage check of the settlement two steps later cannot parse (253+ outputs, or a sponsor input with a scriptSig), leaving the head unspendable; anyone settling after `T_op` could do it on purpose with 251 small withdrawals | The settle leaves refuse more than `PMAX = 250` payouts and a sponsor with a non-empty scriptSig, so every settlement parses as a later grandparent (D-35, S§4.3); the first settlement parses genesis the same way, before it collects anything **[R3]** (S§4.3). Regression: `bridge/tests/test_offline.py` | A genesis that fails the parse, or spends the genesis outpoint at another input than 0, can never be settled: it locks the creator's genesis value only (users check it once, S§4.1) |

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
| M4 | Fee spike: exits become uneconomic | An exit is a request (≈ 616 WU) plus a share of a settlement: 1/32 of ≈ 285 kWU plus 1,209 WU when 32 requests share one (derived, REPORT §7) | Small balances are not worth exiting during the spike (accepted) |
| M5 | Fee spike: the operator cannot settle in time | Every covenant spend carries a sponsor input chosen by the broadcaster (D-11), so the fee is set at signing time and can be raised by RBF (the sponsor re-signs) or CPFP on the sponsor change | Unbumpable bursts delay settlements; anyone may settle old requests (L2) |
| M6 | Transaction pinning of settlements | Sponsor pattern with cluster-mempool RBF; fixed-size witness items prevent witness padding (L12); the change scriptPubKey is at most 34 B, so a third party that re-sponsors a settlement cannot bloat the next two, which carry it in their witness **[R3]** | Pinning of the large non-TRUC settlement (≈ 285 kWU) costs the attacker fees (accepted) |
| M7 | Relay policy limits chaining: gsr-net's 404 kWU cluster limit relays one unconfirmed settlement per bridge | Consensus allows chaining (`settle_op` and `settle_forced` may spend an unconfirmed head): up to 14 settlements per block, 12 with 32 requests each (D-40); a settler that needs more than one per block submits to a miner directly | Through the mempool, one settlement per block per bridge, so a mass exit pays 32 requests per block (RMAX) |
| M8 | Annex non-standard; OP_RETURN costs 4 WU/B | DA in witness items (1 WU/B, standard for 0xc2, no item-size policy) (D-9) | None |

### 4.5 Proof system and software

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| T19 | Verifier-script bug or circuit/program bug lets an invalid transition through | Optional second proof system (a second verifier for the same `pi`; needs a much smaller verifier or the two-transaction design, S§9); per-settlement withdrawal cap in Script; sharding into several bridges with distinct ids (S§9, D-10) | Blast radius = TVL of the affected bridge per settlement cap × time to detect (scorecard 51) |
| T20 | Broken proof system (soundness failure) | Same as T19 | Same as T19 |
| T21 | Trusted setup | STARK only (P4); no pairing SNARK on the settlement path | None |
| R-PQ | Quantum adversary computes discrete logs | STARK and SHA-256 are plausibly post-quantum | **Not PQ**: every P2TR output (head, deposits, requests) has a key path; a CRQC can compute the output key's discrete log and spend it. Needs a script-only output type (e.g. BIP 360) or a key-path-disabling soft fork (accepted residual, B8). Since D-41 no output commits anything in its internal key, so the three output forms carry over to a script-only type. Since D-43 no refund needs a signature: it pays the script its record names. Schnorr remains in one leaf, `settle_op`: whoever forges the operator's signature settles in the operator's place before `T_op`, still only with a valid proof, so no funds move, and it can delay an exit only as the operator can (L2); that is the position of anyone holding a request `K` blocks old (L6). The shared verifier transaction keeps its prover's signature, which guards the prover's own coin (D-44). Outside the bridge's leaves: sponsors' and users' own coins, and the rollup's account keys |
| R-PROVE | Exits without the operator require a prover | Anyone may prove from chain data; for the account rollup a forced exit proves in ≈ 94 s and 4.9 GB on an M4 Pro CPU (`settle_forced` and `settle_any` with real receipts on regtest, measured, gsr-rollup `measurements/zkproof_exits.json`) | Exit liveness needs someone, possibly the user, with proving hardware (D-34) |

### 4.6 Griefing and economic

| ID | Attack | Mitigation | Residual |
|---|---|---|---|
| G1 | Spam deposits (dust) bloating settlements | Minimum deposit amount, checked by the settle leaves for every deposit a settlement spends (D-39); settler chooses which deposits to collect; uncollected deposits refund after R | None |
| G2 | Attacker front-runs a forced settlement to make its proof stale | Only the operator (`settle_op`) or another valid settlement can spend the head; each must process every request it spends. A refund of a deposit or request the settlement includes also makes it stale (L8) | The forced settler re-proves on the new head (L2) |
| G5 | User has no L1 coin to post a request | A request needs an L1 coin for its bond and fee; the rollup's signed withdrawal through the operator needs none | Users without L1 coins depend on the operator (accepted) |
| G3 | Dust-remainder attacks (a sub-330-sat balance that cannot be paid out) | The account rollup keeps every balance at 0 or ≥ 330 sat (a debit that would leave dust sweeps the whole balance), so every balance can be withdrawn as a standard output **[R2b: M-1]** (gsr-rollup) | Relies on program correctness (T19/T20) |

## 5. Properties checklist

- P1 Safety: T1–T10, L1, L2, L5, L10 → holds under STARK soundness, SHA-256, DL.
- P2 Unilateral exit: L1–L4, M1, M4–M7 → holds within `K + δ` blocks of a request, given one live prover with the
  chain's data (R-PROVE) and a non-censoring miner majority; a live operator can delay it only by settling every
  block (L2). Weaker than before D-34, which needed no prover.
- P3 DA: D1–D3 → holds with the archival-node assumption.
- P4: T21 → holds.
