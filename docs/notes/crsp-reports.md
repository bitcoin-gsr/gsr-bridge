# Notes: CRSP / CRSP-R reports, reused for the GSR trustless bridge

Source reader notes, written 2026-10-12. Read-only pass over
`/Users/julian/Code/bitcoin/projects/gsr-sovereign-payment/`. Nothing under `core/gsr/` was modified;
a few read-only greps of `core/gsr/gsr-net` and `core/gsr/gsr-full` were made to check
portability (section 6.4).

Path legend (all relative to `/Users/julian/Code/bitcoin/projects/gsr-sovereign-payment/` unless absolute):

| Tag | File |
|---|---|
| R1 | `REPORT.md` (first pass, 2026-09-12, CRSP) |
| R2 | `SECOND_PASS_REPORT.md` (2026-09-12, CRSP-R) |
| R3 | `round3/ROUND3_REPORT.md` (2026-09-13, stable authorization) |
| L2I | `/Users/julian/Code/bitcoin/gsr-projects/L2_IDEAS.md` |

All three reports pin backend `core/gsr/gsr-full` at commit `d2799052604e…` (R1:4, R2:4, R3:6).
**None of the CRSP measurements were made on gsr-net.** Every live number comes from an isolated
regtest started by Bitcoin Core's functional-test framework on the gsr-full build (R3:739,
R2:922-925).

Evidence labels used by the reports (keep them when quoting): Implemented / Live-validated /
Measured / Executable model / Proposed / Derived / Open (R1:36-43, R2:53-61).

---

## 1. CRSP in brief

### 1.1 What it is

- **CRSP (chain-recovered shielded pool)** (R1:14-22): one BTC-backed Taproot UTXO is the unique
  state head. Its Tapscript-v2 (0xc2) covenant commits to a note-commitment tree and a
  spent-nullifier set. Each update carries a ZK validity proof. `OP_TX` binds proof, successor,
  value conservation, deposits, withdrawals and the recovery-record commitment to the actual tx.
  Restored byte ops plus `OP_TWEAKADD` rebuild the successor covenant. Encrypted note records go
  into Bitcoin data for seed-only recovery. Anyone can update or withdraw: no expiry, watchtower,
  refresh or privileged operator.
- Head script: `P2TR(NUMS_internal_key, TapLeaf(0xc2, covenant(R_i)))` (R1:144-150, R2:239-242).
  The covenant reads its own script via `OP_TX(CURRENT_TAPSCRIPT)`, substitutes the state slot,
  re-hashes TapLeaf/TapTweak and calls `OP_TWEAKADD`, then requires output 0 to equal the result
  (R1:150).
- Proof public statement binds: protocol_id, current head outpoint, R_i, R_next, pool input
  amount, deposits, withdrawals, successor amount, H(recovery records), tx shape (R1:152-174).
  A fee-sponsor input pays miner fees so they cannot erode backing (R1:176).
- **CRSP-R** (R2:9-17) repairs: nullifier key derived inside the relation from the committed spend
  key (R2:116-122, 309-322); owner BIP340 signature inside the relation binding old head,
  sequence, input, nullifier, outputs, record hashes, fee and withdrawal scripts (R2:244-259);
  proof of encryption correctness (R2:347-364); 221-byte recipient-anonymous record (R2:124-135).
- **Round 3** (R3:9-29): separates a head-independent **stable economic intent** (signed once)
  from a **mutable execution context** (rebuilt by any builder). The nullifier now depends on a
  recipient-only secret (R3:111-133; `round3/stable_intent_model.py:220-225`). State extended with
  `seen_claim_id_root`, `seen_commitment_root`, `recovery_delta_root` (R3:81-107).

### 1.2 Trust model

- No operator, sequencer, batcher, prover, watchtower, indexer or committee is trusted for
  ownership safety (R1:799, R2:680, R3:606).
- An outsourced prover is trusted for **witness privacy** only (R1:800, R2:681; R3:311, 317).
- Indexers are availability/performance only if responses are checked against roots (R1:801).
- Mobile header/filter clients are a security dependency unless backed by the user's full node
  (R1:802, R2:683).
- DA assumption: at least one archive keeps every witness carrying recovery records since genesis
  (R1:806-809, R2:688-691, R3:612-614). "Root is never DA" (R3:613).
- Liveness assumption: eventual inclusion despite *conflicting* same-outpoint spends (R2:698). No
  protocol rule guarantees a user wins shared-head contention (R3:620).
- Ordering: the most-work Bitcoin chain is the only authority; no sequencer receipt is final
  (R1:820-823, R2:703-706, R3:624-626).
- Crypto: SHA-256, secp256k1/BIP340, commitments/PRF/AEAD, proof soundness and ZK, NUMS key has
  no known dlog (R1:827-832, R2:710-716).
- Canonical pool identity = `(configured genesis outpoint, selected descendant chain)`, not "any
  UTXO whose script claims this pool ID" (R3:109, 414). `pool_id = H(protocol, "pool-instance",
  network_id, genesis_outpoint, covenant_program_hash)` (R3:100-105).

### 1.3 Headline results

- Two derived impossibility results (R1:943-961):
  - instant trustless finality + offline recipient + no global/trusted orderer conflict for
    copyable credentials (ordering lemma R1:277-304, R2:414-420);
  - private ownership + seed-only recovery + no off-chain DA + O(own activity) catch-up + o(1)
    public data per payment conflict (R1:351-370).
- Corrected in R2 (R2:40, 492-498): the durable recovery data is Ω(entropy of R independent
  **final** ownership states), not Ω(N payments). Netting reduces it only by making intra-batch
  payments provisional.
- R2 decisive failures (R2:21-26): finality waits for Bitcoin; recoverability scales with final
  claims; **exit liveness**: an unrelated valid update can repeatedly stale an exit; current
  verifier performance.
- R3 verdict (R3:11-29): stable authorization is fixable without a new opcode. Sign-once was
  shown in the model and in a live bounded covenant. Not yet a complete private transaction:
  the on-chain "armed program" stands in for the missing ZK inner proof.
- Scorecard: CRSP misses `max(L1, Lightning)` on 28/42 dims (R1:791); CRSP-R on 29/42 (R2:822).
  No Pareto dominance (R3:693).

---

## 2. Recovery-data floor

### 2.1 User-held material

- **Only the wallet seed (32 bytes)** plus a public protocol/genesis identifier (R1:398-406;
  R2:298-303; R3:301, 448, 489). The local cache (notes, positions, Merkle paths) is safe to lose
  and can be rebuilt (R1:404-406, R2:464-466).
- An **unconfirmed sender** also keeps or republishes the 277-byte intent and 64-byte signature
  until execution (R3:301).
- For many pools, seed-only recovery has to scan a public pool registry or keep pool IDs/birth
  heights (R2:305).

### 2.2 Public material (where it lives)

- The Bitcoin archive holds head txs, proofs/public inputs, final commitments/nullifiers and
  encrypted recovery records (R2:303). In R3 the live record is a **witness stack item**
  hash-checked by Script (R3:297, 350, 404).
- The current root alone cannot rebuild a note or path (R2:45, 460; R3:513).

### 2.3 Record formats and per-payment numbers

| Model | Size | Cite |
|---|---|---|
| R1 illustrative: 2 × (32 B cm + 152 B enc record) + 32 B nf | **400 B / payment** (1-in/2-out) | R1:207-214, App. B R1:1031-1034 |
| R2 recipient-anonymous record: ver 1 + eph key 32 + cm 32 + len 4 + ct 136 + tag 16 | **221 B / output** | R2:126-135 |
| R2 1-in/2-out: 2 × 221 + 32 nf | 474 B before proof/framing | R2:41 |
| R3 record: `0x02` + eph 32 + cm 32 + u32 len + 200 B note plaintext + 16 tag | **285 B / output** | R3:438, 450; `round3/stable_intent_model.py:228-244` |
| R3 note plaintext (pool_id, claim_id, u64 value, spend_pub, nk_commitment, recovery_pub, blind) | 200 B | `round3/stable_intent_model.py:165-199` |
| R3 nullifier | 32 B per consumed input | R3:426, `round3/model_measurements.json` |

Throughput ceiling implied by the floor (R1:26, 595-600): 400 WU per payment gives about 10,000
payments per 4 MWU block, or **16.7 payments/s**, if a batch fills the whole block.

### 2.4 Catch-up and recovery bandwidth

- Five-year scan at 400 B per payment (R1:419-427): **63.1 GB at 1 pay/s, 631 GB at 10/s, 6.31 TB
  at 100/s**. O(own activity) is not achieved.
- R2 workload model, N=10,000, B=100 (R2:481-490): 50,600 B (notes) vs 20,000 B (encrypted
  accounts) for repeated fixed users; fresh recipients cost 2,555,300 B. If every payment is
  Bitcoin-final (B=N): 5,060,000 B.
- R3 snapshot (R3:511-549): an authenticated snapshot of *all active encrypted records* plus a
  completeness proof can bound replay work. "Feasible as a recovery-bandwidth optimization, not as
  DA elimination." Not implemented.
- Archival caveat (R1:441-450, R2:460, R3:501-509): pruned nodes do not keep the records. If every
  archive disappears, state stays valid but **funds are unspendable**.

**Bridge relevance:** for a non-private bridge (public balances), the per-user floor is smaller.
It is a public leaf (owner key + amount) rather than an encrypted note, but the same rule applies:
whatever a user needs to build an exit witness must be on-chain or derivable from the seed plus
chain.

---

## 3. Stable intents, builder replaceability, forced inclusion, freeze

### 3.1 Stable economic intent (R3 §3.4, R3:168-211)

- Canonical binary encoding (R3:172-185): `network_id, pool_id, auth_version, auth_relation_id,
  owner_nonce, vector(sorted input claim_id||commitment), vector(output commitments),
  vector(record digests), vector(withdrawal value||script), exact_pool_fee, sponsor_policy,
  atomic_flag`. Owner signs `H(protocol, "stable-economic-authorization", encoding)` (R3:189-191).
- **Not committed** (R3:193-203): current head outpoint, sequence/roots, membership and non-spend
  witnesses, batch position, outer proof, tx input ordering beyond covenant rules, external
  sponsor outpoint/change/donated fee.
- External sponsorship is allowed because every pool satoshi is accounted for by exact protected
  outputs. A sponsor can only change its own change or donate fee (R3:205; live check R3:373).
- Multi-owner batching: independent signed intents plus inner proofs in one outer batch. The
  outer relation rejects repeated claims/nullifiers and applies effects atomically (R3:207).
- Claim identity (R3:137-166): `base_id = H(network, pool, auth_version, relation, owner_nonce,
  sorted inputs, output descriptors, withdrawals, fee, sponsor_policy, atomic_flag)`,
  `claim_id[j] = H("output-claim-id", base_id, j)`. It is position-independent, so rebasing never
  needs a re-sign.
- Defect fixed: the R2 signature covered `old_head` and `batch_sequence`, so any unrelated update
  forced a fresh signature (R3:71-75).
- Cancellation = another owner-signed transition that wins ordering. No expiry. **A reorg that
  removes the consuming tx makes old authorizations executable again** (R3:233-237).

### 3.2 Two-level proof / builder replaceability (R3 §4, R3:239-301)

- `P_inner` (once, head-free): note opening, spend authority, nullifier, signature, output
  commitments/claim IDs, conservation, encryption, record digest, link commitments (R3:259-269).
- `P_outer` (per rebase): `P_inner` verifies; inputs active under the current root; nullifiers
  absent; claim IDs/commitments fresh; atomic batch; root/backing/sequence update; effects digest
  matches the actual tx (R3:271-279).
- Script must independently bind proof public inputs to the actual input, exact successor,
  withdrawals, recovery publication and allowed sponsor behaviour (R3:281).
- Enforcement matrix, model vs live vs final enforcer (R3:283-299).
- Role disclosure: an outer prover/builder "cannot redirect signed effects; can censor or learn
  linked commitments" (R3:312). Privacy-preserving delegation was not built (R3:317).

### 3.3 Live bounded analogue: exact Script/OP_TX enforcement (R3 §5.2, R3:341-354)

Code: `round3/feature_stable_authorization.py`.

1. The owner signs `SHA256(domain || armed_program_scriptPubKey)` once (`:226-232`,
   `program_authorization_message`).
2. **Setup leaf** (`:235-268`). True branch: `check_position_and_counts(2,2)`,
   `check_preserved_head_amount`, then `OP_0 <SEL_OUTPUT_SINGLE_SCRIPT> OP_TX`, hash
   `domain||script`, `<owner_pub> OP_CHECKSIGFROMSTACK OP_VERIFY`. False branch: an unrelated
   payload updates the state slot `state' = H(state, H(payload))` (`:336-337`) and rebuilds the
   successor.
3. **Armed payment leaf** (`:271-291`). True branch: `OP_SHA256 <record_hash> OP_EQUALVERIFY` over
   the 285-byte record witness item, plus value preservation, then output 0 = exact recipient
   successor script. False branch: rebase.
4. **Armed withdrawal leaf** (`:294-319`). True branch: 2-in/3-out; `input_amount - W == out0
   amount`; `out1 == (W, exact destination script)`. False branch: rebase.
5. **Successor reconstruction** (`:207-219`): `CURRENT_TAPSCRIPT OP_TX`, `OP_LEFT`/`OP_RIGHT` to
   splice the 32-byte state after the 1-byte push opcode, then TapLeaf tagged hash with header
   `0xc2||CompactSize(len)`, TapTweak with the NUMS key, `OP_TWEAKADD`, prefix `OP_1 0x20`. The
   result is compared with `OP_0 SEL_OUTPUT_SINGLE_SCRIPT OP_TX OP_EQUAL` (`:222-223`). Leaf
   length is found by fixed-point iteration (`:242-268`).
6. **OP_TX v0.2.1 selectors** (6 bytes, gsr-full pin) (`:102-108`):
   `SEL_COUNTS=005000000000`, `SEL_CURRENT_INPUT_INDEX=000001000000`,
   `SEL_CURRENT_INPUT_AMOUNT=000000100400`, `SEL_OUTPUT_SINGLE_AMOUNT=000000030001`,
   `SEL_OUTPUT_SINGLE_SCRIPT=000000030002`, `SEL_CURRENT_TAPSCRIPT=000004000000`.
7. Tx shape: input 0 = head, input 1 = P2WSH `OP_TRUE` sponsor (excluded from the BIP 440 budget,
   167 WU) (`:418-423`, R3:438).

Live results (R3:356-420; `round3/live_measurements.json`):
- One owner signature survives 3 setup rebases, a replacement arm and 3 armed rebases. The stale
  arm fails `missing-inputs`; the same signature succeeds in the replacement (R3:379-381).
- Mutations rejected: armed program, record byte, missing record, pool value, withdrawal value,
  withdrawal script, residual value, Taproot key-path bypass (R3:360-371).
- Competing heads: both pass `testmempoolaccept` alone; after A enters the mempool, B is
  rejected with `insufficient fee`; A confirms. "This is Bitcoin ordering, not proof finality"
  (R3:387-389; `feature_stable_authorization.py:690-718`).
- **Bytewise clone accepted**: an attacker-funded copy of state+program accepts the same stable
  authorization. It cannot touch canonical BTC but can publish duplicate ciphertext or
  nullifier-looking data (R3:412-414; code `:650-662`). Putting the head back into the signature
  stops the clone but brings back the re-sign defect.
- Real reorgs: `invalidateblock` restores the prior head, `reconsiderblock` restores the branch
  (R3:416-420; code `:573-582, 749-758`).

### 3.4 Costs (live, R3:430-440)

| Tx | Bytes | WU | vB | Eligible WU | Varops consumed / budget |
|---|---:|---:|---:|---:|---:|
| Arm (CSFS) | 743 | 1,277 | 320 | 1,110 | 562,592 / 11,100,000 |
| Record payment action | 951 | 1,485 | 372 | 1,318 | 62,426 / 13,180,000 |
| Ordinary withdrawal | 711 | 1,338 | 335 | 1,171 | 61,309 / 11,710,000 |
| Setup rebase | 710 | 1,244 | 311 | 1,077 | 628,626 / 10,770,000 |
| Armed rebase | 695 | 1,229 | 308 | 1,062 | 627,606 / 10,620,000 |

Script sizes: setup 455 B, armed payment 440 B, armed withdrawal 457 B (R3:438). CSFS (500,000)
dominates the arm; `OP_TWEAKADD` (500,000 incl. execution) dominates rebases. **Weight, not
varops, binds; no padding needed** (R3:440). Validation took about 0.2–0.3 ms per tx (R3:442).
Model object sizes (R3:444-456): intent 277 B (payment) / 243 B (withdrawal), signature 64 B,
ideal inner statement 160 B, ideal outer encoding 232 B.

### 3.5 Forced inclusion and freeze: NOT in the CRSP reports

- The reports contain **no forced-inclusion or freeze mechanism**. They state the gap:
  "no protocol-enforced scheduling fairness" (R3:25); "no enforced inclusion slot" (R3:570);
  "single-head exits lack fair unilateral inclusion" (R2:850).
- The idea appears only as **L2I #13** (L2I:67): "Users post requests in their own covenant UTXOs;
  if not included within K blocks anyone can freeze the pool; escape exits use Merkle proofs
  against the frozen root, checked in Script". Status: Idea.
- Closest analysis in the reports (R2 §11.1 layout table, R2:596-607):
  - "append-only exit request UTXOs": the user can post independently, but "pool must later honor
    it; direct payout still needs a current non-spend proof or a challenge/deadline" (R2:603);
  - "historical note proof + current nullifier proof": "absence from the **current** nullifier
    set still needs current state; spending that state recreates contention" (R2:604);
  - `K` sharded heads, per-user heads, pre-signed exit trees and nullifier shards each fix one
    issue and add another (R2:600-605).
  - Conclusion: "No explored layout simultaneously provides one compressed shared state,
    unrelated independent exits, no deadlines, and no extra global mutable object" (R2:607).
- "Freeze" appears only as a failure mode: withheld data freezes use without transferring
  ownership (R3:509); a user without a prover may be "computationally frozen" (R2:767, R1:466);
  validium DAC withholding freezes users (R1:881).
- CRSP deliberately has **no deadlines**. A forced-inclusion timer of K blocks plus freeze would
  add a time-bound element that the CRSP target ruled out (R1:22, 383, 390). The bridge brief
  allows a *bounded delay*, so this is a design choice to note in DECISIONS.

### 3.6 Attacks that remained open

1. **Shared-head rebase griefing / exit starvation**: any valid conflicting update stales Bob's
   exit tx and proof. Simulated for 1,000 rounds: ownership stays safe, an exit path exists,
   eventual inclusion fails without a fairness assumption (R2:572-594;
   `second-pass/workload_model.py:99-120`). Inclusion happens at round 10 only with an explicit
   "within ten competing heads" assumption (R2:592).
2. Miner censorship, made worse by head contention (R1:476-483, R2:615-617).
3. Builder/prover censorship (liveness only) (R3:566). Each losing head normally needs a new outer
   proof (R3:566).
4. Clone replay leading to duplicate publication and privacy/indexer harm (R3:412-414).
5. Reorg re-enabling an old authorization (R3:237).
6. Outsourced inner prover learns the whole witness (R3:311, 317; R2:338-343).
7. Covenant closure and key-path bypass audit still required (R1:915, R3:410).
8. Verifier ossification and migration with no admin key (R1:832, 925; R2:862).

---

## 4. Exit mechanics

### 4.1 Individual exit (R1 §10.1, R1:491-503)

The exit is an ordinary proven transition: spend head, reveal nullifier, successor without Bob's
note, Bob P2TR payout. There is no safety deadline. Every pending tx/proof built on the old head
goes stale (R1:503). R3 live full path: arm 320 vB + withdraw 335 vB = **655 vB in 2 txs**, or
335 vB if already armed (R3:568).

### 4.2 Merkle-proof exits against frozen roots

**Not designed or measured in the CRSP reports.** Related points:
- A current Merkle path is working state, rebuilt from public deltas (R1:406). A depth-32 binary
  path is 1,024 B (R1:646).
- Historical membership alone is insufficient; non-spend needs current state (R2:604). *Derived
  (this reader):* a freeze makes the root final, which fixes the non-spend question. Each exit
  must still be prevented from repeating, which needs a per-leaf "exited" marker (a shared
  mutable object) or a pre-committed per-leaf output layout. Both bring back the R2:607 tension.
  Design target for B5.

### 4.3 Mass exit

- Payout-output floor: 8 + 1 + 34 = **43 vB (172 WU) per user**. 1M users need 172 MWU = **43 full
  blocks, about 7.17 h**, an ideal lower bound (R1:507-516, App. B R1:1040-1042; R2:621-628).
- Table (R1:518-527): transactions per user can approach 1/N with coordination; at least 43
  blocks per million; unbounded fee risk; no deadline; one serial head; one exit invalidates
  other users' *transactions*, not their notes.
- With the 337,323-WU proof envelope, at most **11 proof txs per block** (R1:570, R2:630).
- R3 bounded path: 1M unbatched full paths at 655 vB each is about **655 full 1-MvB blocks
  (about 4.55 days)**; already armed, about **335 blocks** (R3:568).
- Batched mass exit amortizes the proof but needs discovery and coordination among users after
  infrastructure is gone (R1:529).

### 4.4 Minimum economically exitable balance

**The reports do not compute this.** *Derived here* as fee = vB × feerate, using the reports'
sizes:

| Exit form | vB | 10 sat/vB | 50 | 100 | 500 (L2I dim 53) |
|---|---:|---:|---:|---:|---:|
| P2TR payout output only (R1:507) | 43 | 430 | 2,150 | 4,300 | 21,500 |
| R3 armed withdrawal, 2-in incl. sponsor (R3:434) | 335 | 3,350 | 16,750 | 33,500 | 167,500 |
| R3 arm + withdraw (R3:568) | 655 | 6,550 | 32,750 | 65,500 | 327,500 |
| Unbatched proof exit at Coins settlement size, 84,331 vB (R1:570, 1027) | 84,331 | 843,310 | 4.22M | 8.43M | 42.2M (0.42 BTC) |
| Generic BN254 envelope 243,900 WU = 60,975 vB (R1:584) | 60,975 | 609,750 | 3.05M | 6.10M | 30.5M |

So **an unbatched per-user STARK/Groth16 exit is uneconomic for small balances**, and Merkle-proof
or batched exits are needed. R1:523 and R2:722 make the same point qualitatively.

---

## 5. Data availability and standardness

- **Witness** is the chosen channel. Witness bytes count 1 WU each under BIP 440 (R1:214). Live
  recovery records are witness items authenticated by `OP_SHA256 <h> OP_EQUALVERIFY` (R3:350,
  `feature_stable_authorization.py:277`). The recipient scans `getrawtransaction(...).vin[0].txinwitness`
  (`:515-525`, R3:404).
- **Useful data in the funding envelope** (R2 §10, R2:502-570). If a tx already needs witness
  weight to fund C varops, authenticated useful bytes can fill that envelope. Live boundary
  (R2:523-548; `second-pass/MEASUREMENTS.json:16-43`):
  - opaque padding: 8,810 B payload, 10,402 WU, 10,235 eligible WU, 102,346,866 varops;
  - SHA256-authenticated payload: 8,821 B (fits 39 × 221-B records), 10,447 WU, 10,280 eligible,
    102,792,326 / 102,800,000 varops. One byte less is rejected `Varops budget exceeded`.
  - Authentication costs +11 payload B, +34 script B, +45 eligible WU, +445,460 varops (R2:548).
    Hashing costs 50 varops per byte while each byte funds 10,000 (gsr-full pin schedule).
  - Caveat: mixed non-v2 sponsor inputs do not contribute to the budget (R2:568).
- **Annex**: not used. It is mentioned only because BIP 440 participation detection looks past the
  annex to the control-block leaf version (R2:101). (`OP_TX` exposes `CURRENT_TAPROOT_ANNEX` in
  both backends' `op_tx.cpp`, but the reports never use it.)
- **OP_RETURN**: not discussed in any report.
- **Pruning and archival**: a CRSP root in the UTXO set does not contain the opening. This is a
  stronger archival assumption than L1 (R2:460; R1:441-450). DA is separate from validity (R2:462).
- **Standardness findings**:
  - An 8,821-byte single witness item in a 0xc2 leaf was mempool-accepted on the pin
    (`testmempoolaccept`, maxfeerate=0) (R2:523-528).
  - All 17 R3 live txs were accepted and confirmed (R3:16, 430-442).
  - The Coins 337,323-WU settlement passed `testmempoolaccept` (0.138–0.255 s per 3 calls)
    (R1:572). This is under the default 400,000-WU standard limit (general Core policy, not stated
    in the reports).
  - The 243,900-WU generic BN254 envelope had **no mempool acceptance**; its envelope is estimated
    (R1:30, 586).
  - `feature_tapscript_v2.py` covers 0xc2 policy on the pin (R1:85).
  - Standardness on **gsr-net was not tested**.

---

## 6. Measurements and reusable code

### 6.1 Earlier artifacts cited in R1/R2

- **Recursive covenant PoC** `/Users/julian/Code/bitcoin/zk/gsr-bridge-poc/` (R1:87-98, 969):
  338-byte bridge leaf, 58-byte deposit leaf, recursive update **1,609 WU**, accepted twice; wrong
  value, wrong successor and funded head clone rejected. Deposits are bound to the exact current
  head.
- **coins-gsr-v1 settlement** (R1:556-570): 337,323 WU, 356-B proof, 336,262-B witness,
  3,348,012,330 varops (verifier fragment only). The BIP 440 floor is 334,802 WU. 76,400-B
  pure-GSR verifier. Proving takes 224.7–7,805.2 s with 13–18.5 GB RSS. **Varops binds.**
- **Generic BN254 verifier** (R1:574-588): 66,420-B script, 107,018 WU logical, 2,438,994,398
  varops, padding 136,876 B, envelope **243,900 WU**, margin 5,602 varops.
- Baseline P2TR 1-in/2-out key-path: 616 WU / 154 vB (R1:610-619).

### 6.2 Live txids (regtest, ephemeral; `round3/live_measurements.json`)

| Label | txid | WU | vB |
|---|---|---:|---:|
| alice-arm-private-payment | 5e99507892f56ac47a2be962faf4768ee337bbbcadc6663c8cdc68802cae2153 | 1,277 | 320 |
| alice-to-bob-receipt | cd077636a1c346ae278cd681b69a3aab72c68d14645397e2d4876af83438c5aa | 1,485 | 372 |
| bob-setup-rebase-0/1/2 | de6807…0e72, 8e422c…6488, 82e6c5…7684 | 1,244 | 311 |
| bob-replacement-arm | aee6227b7978bc1d97636f2a84c649913c77a79f977007a9df8c5c105c75d063 | 1,277 | 320 |
| bob-armed-rebase-0/1/2 | 8aa3c1…f030, b17d41…b114, 95bbb9…c73a | 1,229 | 308 |
| competing-head-winner-a | 448b0745ffaed9a67df4fd06525a6bb973f0b39d1c6b84f26e72b17aa456ca16 | 1,229 | 308 |
| bob-to-carol-payment | 4cf6a088344536652e5a68906759b84191fc9e7daf21e379c50392379cb1a4e4 | 1,485 | 372 |
| withdrawal-setup-rebase-0/1 | d2b2a3…9904, ff8ab1…e5e2 | 1,244 | 311 |
| withdrawal-replacement-arm | 704881e835445de9e54ac60105d38c4ab371c34f1256494bd1a63e469104406f | 1,277 | 320 |
| withdrawal-armed-rebase-0/1 | b49265…ff85, 2f1b6e…c763 | 1,246 | 312 |
| ordinary-bitcoin-withdrawal | 77f4a64755d89308e2019e5e15eacc72d55ea359b5aa320d5d439ecf4f275ba8 | 1,338 | 335 |

Full raw hex, block hashes, witness item sizes and mutation reject reasons are in the JSON.
Consumed varops per tx: `round3/varops_measurements.json` (from `meter_varops.py`). The R2 useful-data
txids were not retained; only sizes were (`second-pass/MEASUREMENTS.json`). Fresh runs give fresh
txids (R3:67).

### 6.3 Reusable Python (gsr-full functional-test framework)

| Helper | Path:line | Use for bridge |
|---|---|---|
| 0xc2 activation via `-vbparams=script_restoration:0:3999999999` | `round3/feature_stable_authorization.py:353-364`; `second-pass/feature_useful_varops_data.py:215-226` | regtest harness |
| NUMS key, `covenant_tap`, `control_block` | `feature_stable_authorization.py:92-94, 169-175` | head UTXO |
| OP_TX selector constants | `:102-108` | binding outputs/amounts |
| `check_position_and_counts`, `check_preserved_head_amount`, `check_withdrawal_amount`, `check_exact_output` | `:178-204` | exact withdrawal enforcement |
| `reconstruct_successor` (CURRENT_TAPSCRIPT + LEFT/RIGHT/CAT + TapLeaf/TapTweak + TWEAKADD) | `:207-223` | recursive state covenant |
| Fixed-point leaf length loop | `:242-268` | self-referential scripts |
| CSFS stable signature over `H(domain‖armed spk)` | `:226-232, 247-255` | sign-once intents |
| Sponsor-input pattern, `eligible_weight`, `measure()` (weight/vsize/eligible/budget/raw hex) | `:418-423, 487-513` | measurement JSON |
| `public_record_from_chain` (scan witness from raw tx) | `:515-525` | DA/recovery tests |
| Mutation/rejection harness, competing heads, clone, reorg | `:458-485, 636-758` | adversarial runs |
| `bitcoin-util evalscript` JSON varops metering + fixed-point/binary search for the funding boundary | `second-pass/feature_useful_varops_data.py:122-169` | verifier funding padding |
| `compact_workload` (OP_DEFINE/OP_INVOKE) | `second-pass/feature_useful_varops_data.py:68-75` | macro workload |
| Source-derived varops meter (fail-closed subset interpreter) | `round3/meter_varops.py:65-258` | per-opcode cost breakdown |
| Stable intent, claim IDs, inner/outer ideal proofs, recovery | `round3/stable_intent_model.py:311-376, 420-569, 689-880` | spec reference |
| Exit-race model | `second-pass/workload_model.py:99-120` | liveness argument |

Test suites: `round3/test_stable_intent_model.py` (20 tests), `second-pass/test_ownership_model.py` (8),
`second-pass/test_workload_model.py` (4).

### 6.4 Porting to gsr-net (checked read-only on 2026-10-12, not from the reports)

- **OP_TX opcode**: `0xbd` in gsr-full, **`0xbf` in gsr-net**
  (`core/gsr/gsr-net/test/functional/test_framework/script.py:264`, `src/script/script.h:228`).
  Importing `OP_TX` from the target node's framework handles this.
- **Leaf constant name**: gsr-full `LEAF_VERSION_TAPSCRIPT_V2 = 0xc2`; gsr-net uses
  `LEAF_VERSION_0XC2` (`gsr-net/test/functional/feature_tapleaf_0xc2.py:44`).
- **Deployment**: gsr-full `script_restoration`; gsr-net `tapleaf_0xc2`
  (`-vbparams=tapleaf_0xc2:0:3999999999`, `feature_tapleaf_0xc2.py:78-88`). The live gsr-net node
  already has 0xc2 active (brief).
- **Macros**: gsr-full `OP_DEFINE`/`OP_INVOKE`/`OP_MULTI`; gsr-net has **`OP_MACRO = 0xd0`**
  (`gsr-net/.../script.py:273`) and no OP_DEFINE/OP_INVOKE in its framework. `compact_workload`
  must be rewritten.
- **OP_TX selector format**: both parse a 6-byte version-0 selector with the same byte map
  (b1 globals, b2 context, b3 in/out scope nibbles, b4 input fields, b5 output fields;
  `gsr-net/src/script/op_tx.cpp:118-140`, `gsr-full/src/script/op_tx.cpp:178-200`). The six round3
  selectors should carry over. Re-verify single-index stack semantics.
- **Varops schedule differs**: gsr-net `varops.h` has BaseCost 300, HashCost 50+40×block-span,
  SignatureCost 500,000, TxSelectCost 1,550+620×items. `meter_varops.py` hard-codes the pin's
  schedule (1,250 fixed, 3,000 EQUALVERIFY, 50/byte hash). **Its numbers do not transfer.** Use
  the node's own evaluator instead.
- The gsr-full checkout is now at `3099e91144` ("WIP: varops calibration", 2026-09-25) with yet
  another schedule. The pin `d2799052` is not its ancestor, so R1–R3 varops figures are
  historical.

---

## 7. The L2 scorecard

### 7.1 What the reports contain

- The reports use the **42-dimension** set with 0–5 qualitative scores for **L1, Lightning and
  CRSP (R1:720-791) / CRSP-R (R2:751-822)**, plus R3 qualitative deltas (R3:658-693).
- Rubric text, in full:
  - R1:722-723: "Scores are qualitative summaries, not measurements: 5 means effectively ideal for
    the named property. CRSP scores the proposed complete protocol while using current-backend
    performance where measurements exist. A score never overrides a specific failure or cost.
    `Below` means CRSP does not reach `max(L1, Lightning)`."
  - R2:753: "Scores are qualitative, 0–5, and must not be averaged."
  - R1:791: "There is no meaningful aggregate score."
  - No per-level descriptors (what makes a 3 vs 4) exist anywhere.
- **Systemic dims 51–53 are not in the CRSP reports.** They are defined only in L2I:11-18.
  Dims 43–50 are undefined (the numbering jumps). "45 dimensions" = 42 + 3.
- **No scores for Liquid, BitVM2, Ark, Spark, Ekrem's rollup, Weikeng's vault or coins-gsr-v1
  exist in these reports**, and a workspace grep found no other file with the dimension names.
  BitVM is not mentioned in R1–R3. Liquid, Ark, Spark, statechains, Cashu, CoinPool, validium
  and others get *qualitative mechanism* rows only (R1:868-883):
  - Liquid: "Federation controls block signing and peg operations; liveness/custody assumptions do
    not match L1 sovereignty" (R1:875);
  - Ark: VTXOs expire and need refresh; mass exit expands a tree (R1:872, 531);
  - Spark: security assumes a threshold of operators forgets old key material (R1:874);
  - Statechains: need an entity/key-update assumption or secure erasure (R1:873).
- Memory note (not from the reports): the user's on-chain baseline of about 3.45 average
  (sovereignty 4.9, privacy 0.7, …) does **not** match the reports' L1 column (sovereignty 5.0,
  privacy 1.0–1.3), so it comes from a later scorecard version.

### 7.2 Full dimension list with scores

Columns: L1 / LN / CRSP from R1; L1 / LN / CRSP-R from R2. Names are verbatim. R1 and R2 names are
identical except #17, noted below.

**Sovereignty and security (1–9)** (R1:726-736; R2:757-767)

| # | Property | R1 L1 | R1 LN | CRSP | R2 L1 | R2 LN | CRSP-R |
|---:|---|---:|---:|---|---:|---:|---|
| 1 | Theft resistance | 5 | 4 | 4 | 5 | 4 | 4 |
| 2 | Unilateral liveness | 5 | 3 | 3 | 5 | 3 | 2 |
| 3 | Offline safety | 5 | 2 | 5 | 5 | 2 | 4 |
| 4 | Recoverability | 5 | 2 | 3 | 5 | 2 | 3 (R3: 4 in bounded model, R3:666) |
| 5 | Data-availability independence | 5 | 3 | 2 | 5 | 2 | 2 |
| 6 | Independent verification | 5 | 4 | 4 | 5 | 4 | 4 |
| 7 | Permissionlessness | 5 | 4 | 4 | 5 | 5 | 5 |
| 8 | Censorship resistance | 5 | 4 | 3 | 5 | 4 | 3 |
| 9 | Failure degradation | 5 | 3 | 4 | 5 | 2 | 3 |

**Privacy (10–15)** (R1:740-747; R2:771-778)

| # | Property | R1 L1 | R1 LN | CRSP | R2 L1 | R2 LN | CRSP-R |
|---:|---|---:|---:|---|---:|---:|---|
| 10 | Sender privacy | 2 | 4 | 4 | 1 | 4 | 4 |
| 11 | Receiver privacy | 2 | 4 | 4 | 1 | 4 | 4 |
| 12 | Amount privacy | 1 | 4 | 4 | 1 | 4 | 4 |
| 13 | Transaction unlinkability | 1 | 4 | 4 | 1 | 3 | 3 |
| 14 | Balance privacy | 1 | 4 | 4 | 1 | 4 | 4 |
| 15 | Privacy by default | 1 | 3 | 4 | 1 | 3 | 4 |

**Resource efficiency and scalability (16–30)** (R1:751-767; R2:782-798)

| # | Property | R1 L1 | R1 LN | CRSP | R2 L1 | R2 LN | CRSP-R |
|---:|---|---:|---:|---|---:|---:|---|
| 16 | Payment cost | 1 | 5 | 1 current / 3 with acceleration | 1 | 5 | 1 current / 3 hypothetical |
| 17 | L1 footprint/economic payment (R1) = "L1 footprint/payment" (R2) | 1 | 5 | 2 current / 3 optimistic | 1 | 5 | 2 current / 3 netted |
| 18 | Persistent client storage | 4 | 2 | 3 | 4 | 2 | 3 |
| 19 | Steady-state client bandwidth | 4 | 3 | 2 | 4 | 3 | 2 |
| 20 | Catch-up bandwidth | 3 | 3 | 1 | 3 | 3 | 1 |
| 21 | Recovery bandwidth | 3 | 2 | 1 | 3 | 2 | 1 |
| 22 | Verification CPU | 4 | 5 | 2 | 4 | 5 | 2 |
| 23 | Proving CPU | 5 | 5 | 1 | 5 | 5 | 1 |
| 24 | Peak RAM | 5 | 5 | 1 | 5 | 5 | 1 |
| 25 | Capital efficiency | 5 | 2 | 5 in one pool | 5 | 2 | 5 in one pool |
| 26 | Throughput | 1 | 5 | 2 | 1 | 5 | 2 |
| 27 | State locality | 5 | 4 | 2 | 5 | 4 | 2 |
| 28 | Normal payment latency | 1 | 5 | 1 | 1 | 5 | 1 |
| 29 | Worst-case unilateral exit cost | 5 | 3 | 2 | 5 | 3 | 1 |
| 30 | Mass-exit scalability | 5 | 2 | 1 | 5 | 2 | 1 |

**Payment properties (31–35)** (R1:771-777; R2:802-808)

| # | Property | R1 L1 | R1 LN | CRSP | R2 L1 | R2 LN | CRSP-R |
|---:|---|---:|---:|---|---:|---:|---|
| 31 | Finality latency | 1 | 5 | 1 | 1 | 5 | 1 |
| 32 | Finality quality | 5 | 3 | 5 after confirmations | 5 | 3 | 5 after confirmations |
| 33 | Atomicity | 5 | 4 | 4 in-pool | 5 | 4 | 4 in-pool |
| 34 | Composability/interoperability | 5 | 4 | 2 | 5 | 4 | 2 |
| 35 | Payment availability | 5 | 3 | 2 | 5 | 3 | 2 |

**Operational burden (36–42)** (R1:781-789; R2:812-820)

| # | Property | R1 L1 | R1 LN | CRSP | R2 L1 | R2 LN | CRSP-R |
|---:|---|---:|---:|---|---:|---:|---|
| 36 | Liquidity management | 5 | 1 | 5 in one pool | 5 | 1 | 5 in one pool |
| 37 | Maintenance burden | 5 | 2 | 4 | 5 | 2 | 4 |
| 38 | Monitoring/watchtower burden | 5 | 2 | 5 | 5 | 2 | 5 for safety |
| 39 | Online-key requirement | 5 | 2 | 5 | 5 | 2 | 5 |
| 40 | Backup burden | 5 | 2 | 5 with public records | 5 | 2 | 4 |
| 41 | Receive while offline | 5 | 1 | 5 | 5 | 1 | 5 entitlement |
| 42 | User-visible complexity | 5 | 2 | 3 | 5 | 2 | 2 |

**Systemic (51–53)**: verbatim from L2I:11-17; not scored for any protocol anywhere.

| # | Name | Definition |
|---:|---|---|
| 51 | Soundness blast radius | how much a proof, circuit or software bug can lose, and whether the loss is detectable before withdrawals fail |
| 52 | Security-budget contribution | fees paid to Bitcoin miners per unit of economic activity in normal operation |
| 53 | Fee-spike robustness | smallest balance still worth exiting at 500 sat/vB, and whether any deadline forces exits at current fees |

Gate (L2I:18): "The gate before any average is the sovereignty floor: min(dims 1–5) ≥ 4."
CRSP-R fails it (dims 2 = 2 and 5 = 2).

**Unscored assumption vector** (eight headings, used in all three reports): trusted parties, data
availability, liveness, ordering, cryptographic, economic, consensus changes, protocol
complexity/attack surface (R1:793-862; R2:676-749; R3:602-656).

### 7.3 R3 deltas (R3:662-691, provisional, unscored except dim 4)

The R3 deltas affect dims 2, 3, 4, 5, 6, 9, 13, 15, 16, 17, 20–26, 28–32, 35, 37–42. Key points:
- 39 Online-key requirement: "Key needed once; disabled thereafter" (R3:689).
- 29 Worst-case exit cost: "655-vB bounded full path" (R3:682).
- 30 Mass-exit scalability: "hundreds of minimum blocks per million exits" (R3:683).
- 23 and 24: "Unknown, not passing" (R3:677-678).

---

## 8. Open problems flagged by the reports

**R1 §20 (R1:911-927)**
1. Formalize the two lower bounds.
2. Implement the one-note transition.
3. Prove covenant closure (key path, selector version, output order, fee, script copy,
   migration).
4. Serialize and measure the real transaction, with total (not fragment) varops.
5. Test both conflicts live, including reorg.
6. Minimize recoverable note data.
7. Private low-bandwidth discovery (PIR, filters, hints).
8. Benchmark field/MSM/pairing acceleration across at least two proof systems.
9. Permissionless private proving.
10. **Contention-resistant exits** without preallocating millions of outputs or adding deadlines.
11. Atomic cross-pool payments.
12. Mobile sovereignty.
13. Cryptographic migration without an admin key or user deadline.

**R1 §19** lists 17 below-target properties (R1:889-907).

**R2 §18** (R2:847-862) lists 14 remaining failures, including:
- single-head exits lack fair inclusion;
- pruning makes witness availability an extra assumption;
- mass exits serialize with unbounded fees and re-proofs;
- migration is unsolved.

Next experiment (R2:864-879): a tiny complete one-note circuit and transaction with a live
conflict, a reorg, seed recovery, and full weight, total varops and RAM measured.

**R3 §15** (R3:695-721)
1. Real inner relation (Orchard-style nk/nullifier, production encryption).
2. Link between inner proof and current-root membership without revealing the note.
3. Outer proof bound to `OP_TX` in one real tx.
4. Remove the on-chain arm tx.
5. Measure proving time, proof bytes, verifier varops, fixed-point weight and phone resources.
6. **Canonical-lineage handling for counterfeit (clone) publications**.
7. Recovery snapshot, or keep lifetime replay as an explicit requirement.
8. **Shared-head fairness and mass exit without expiry, privileged scheduling, hot keys or
   watchtowers.**

Next experiment (R3:710-719): a 1-in/1-out real inner circuit reused across at least 3 head
changes. R3:721 and R2:833 add that verifier and opcode optimization should wait until a real
relation produces a measured blocker.

### What the bridge should take from this

- **Reuse directly:**
  - recursive head covenant (`reconstruct_successor`, NUMS key, 0xc2 leaf);
  - exact-output `OP_TX` checks;
  - sponsor input excluded from the BIP 440 budget;
  - sign-once stable intents (deposits and withdrawals that survive head changes; this matches
    the brief's B3 "commit to identity, not outpoint");
  - useful-data-in-funding-envelope for DA;
  - the measurement/mutation harness.
- **Gaps the bridge must close that CRSP left open:**
  - forced inclusion and freeze (L2I #13);
  - Merkle-proof exits against a frozen root, including the per-leaf exited-marker contention;
  - a bounded exit time (CRSP has none);
  - min exitable balance;
  - clone/lineage rules;
  - verifier migration;
  - STARK verifier cost (all CRSP proof numbers are Groth16/BN254).
