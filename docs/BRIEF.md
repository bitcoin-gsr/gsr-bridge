# Research brief: a trustless BTC bridge on GSR

Audience: an autonomous research agent. Work in this directory
(`projects/gsr-trustless-bridge/`). Read this whole brief before starting.

## 1. The question

**Can a fully functional and trustless bridge between Bitcoin and a side system
be built with Great Script Restoration primitives, and if so, what does it cost
and what, exactly, remains trusted?**

GSR means the five proposals: BIP 440 (varops budget), BIP 441 (Tapleaf 0xc2,
restored opcodes), OP_TX, Extended Primitives (OP_CHECKSIGFROMSTACK,
OP_TWEAKADD, OP_BYTEREV, ...) and Reusable Macros. The field-arithmetic draft
(`bips/bip-unknown-field-arithmetic.md`) and any pairing opcode are *not* part
of GSR; treat them as optional extensions whose value you must quantify.

The answer must be one of "yes", "no" or "yes, if ...", backed by a design
specification, working code on a GSR node and measurements, with every residual
trust assumption named.

Proof system: **STARK first.** The user prefers transparent, hash-only proofs
(no trusted setup, plausibly post-quantum). Groth16 and pairings appear only as
reference points for workstream C.

## 2. Definitions you must hold the design to

A bridge is **fully functional** if it supports deposits, side-system state
transitions, normal withdrawals, and recovery after any participant disappears,
under realistic load and fees.

A bridge is **trustless** if, assuming only Bitcoin consensus, the soundness of
the proof system and SHA-256:

1. **Safety:** no party or coalition other than the owner can take a user's
   BTC, or freeze it beyond a bounded delay.
2. **Unilateral exit:** a user can always get their BTC out on L1 within a
   bounded time and cost, even if every sequencer, prover, operator and settler
   disappears or censors them. State the time bound and the minimum balance
   that is economically exitable at given fee rates.
3. **Data availability:** everything needed to exit is reconstructible from
   Bitcoin plus the user's seed (plus an archival node; say so explicitly).
4. **No trusted setup.**

If the design must relax any of these, say which, why, and what it would take
to remove the relaxation. The side system's own consensus may be out of scope,
but its failure must never break 1–3.

## 3. Starting material (read before designing)

Local:

- `zk/coins-gsr-v1/`: our UTXO-linearization bridge. Fixed program P, caboose
  state, parent/grandparent authentication, genesis-txid identity, deposits
  with collect/refund paths, SP1 Groth16 verifier. `docs/protocol.md`,
  `docs/security.md`, `results/v1.md`, and the linearization draft
  `utxo-linearization-v0.1.0-en/`.
- `projects/gsr-sovereign-payment/`: the CRSP reports (`REPORT.md`,
  `SECOND_PASS_REPORT.md`, `round3/ROUND3_REPORT.md`): recovery-data floor,
  stable intents, builder replaceability, forced inclusion and freeze ideas.
- `gsr-projects/L2_IDEAS.md`: especially #7, #8, #10–16, #21–23, #25, #27.
- `gsr-projects/extended-primitives/`: worked 0xc2 patterns (state-carrying
  output, rebindable signature, leaf replacement) and `common.py` helpers.
- `gsr-projects/l2-course/statechain_gsr.py`: a working 0xc2 covenant with
  OP_TX, CSFS, claims, and a burnable bond, run on gsr-net.
- `bips/`: `bip-0440.md`, `bip-0441.md`, `bip-unknown-optx.md`, the extended
  primitives and reusable macros drafts, and `bip-unknown-field-arithmetic.md`.
- `zk/groth16/field-ops/`: BN254 verifier with field opcodes (~100k WU
  effective), for workstream C.
- `zk/stark/`: `bitcoin-circle-stark`, `dsl`, `gsr-plonk-verifier`.

External:

- `ekrembal/gsr-stark-verifier`: RISC Zero succinct STARK verified in one
  standard spend (388,398 WU, 2.08B varops) and Recursive Stwo (370,387 WU);
  `privacy-rollup/` and PR #13: join-split rollup with ZK user receipts settled
  on regtest; one UTXO with the state root in the leaf, `1 CSV`, data in the
  annex.
- `weikengchen/bitcoinl2-gsr`: a vault built on our linearization draft;
  proof-free deposit folding with a history accumulator, lock-and-bond
  settlement mutex with timeout, split-tree withdrawals, and multi-transaction
  STARK verification with hash-linked memory (`docs/verifier.md`).
- Production comparison points: BitVM2 bridges (Citrea Clementine, Bitlayer),
  Liquid, Ark, Spark.

Environment:

- Local GSR node "gsr-net" at `core/gsr/gsr-net`, CLI
  `build/bin/bitcoin-cli -datadir=gsr-data`, wallet `miner`, ~30 s blocks,
  Tapleaf 0xc2 active. **Do not modify any worktree under `core/gsr/`**, do not
  `cd` into them, never use bare `git stash`. Use absolute paths.
- OP_TX opcode numbering differs between sources (0xbd in `gsr-full` per
  Weikeng's README, 0xbf in gsr-net's test framework). Verify against the node
  you run before writing scripts.

## 4. Workstreams

### A. Threat model (first deliverable)

Enumerate actors (users, sequencer, prover, settler or locker, watchers,
miners) and attacks: theft, freezing, censorship, griefing, withheld data,
reorgs, fee spikes, mass exit, transaction pinning, covenant copies and forks,
verifier bugs, and a broken proof system. Produce a matrix of attack ×
mitigation × residual risk. Every later design choice must point back to it.

### B. Bridge and side-system design (WG TODO 1)

Resolve each open problem with options considered, the chosen mechanism, the
exact Script/OP_TX enforcement, and the rejected alternatives:

- **B1 Sequencing and censorship.** Who orders side-system transactions.
  Forced inclusion through L1 (users post requests in their own UTXOs; if they
  are not included within K blocks, anyone can freeze). Operator-sequenced vs
  based sequencing.
- **B2 Proof aggregation.** Recursion over user and batch proofs; one proof
  covering several bridge instances (shared verifier, #21); cadence vs prover
  cost; parallel proving; latency budget.
- **B3 UTXO race conditions.** Single-UTXO contention; competing settlements
  and wasted proofs; deposits that must survive head changes (commit to
  identity, not outpoint); mempool chain and cluster limits; RBF and pinning;
  who pays fees (sponsor inputs, anchors, P2A); reorgs; lock-and-bond mutex vs
  alternatives.
- **B4 Deposits.** Proof-free folding vs proof per collection; refund paths;
  malformed deposits.
- **B5 Withdrawals and exits.** Normal withdrawals (split trees); the forced
  exit: freeze, then Script-only Merkle-proof exits against the frozen root.
  Mass-exit throughput and cost under fee spikes; one UTXO vs one head with
  many vault UTXOs.
- **B6 Data availability.** Witness vs annex vs OP_RETURN: cost, relay
  standardness, pruning and archival assumptions.
- **B7 Blast radius.** Rate limits, withdrawal delays with a permissionless
  freeze on detected invalid transitions, two proof systems, sharding with
  distinct identities.
- **B8 Upgrades.** Verification-key and post-quantum migration (#25).

### C. Verifier size (WG TODO 2)

"Standard transaction is a big accomplishment, but can we make it smaller?"

- **C1** Byte breakdown of the existing STARK settlements (seal, verifier
  script, framing, data) and which limit binds (weight or varops).
- **C2** STARK-internal levers: final wrapper circuit, FRI parameters (blowup,
  queries, proof-of-work grinding), Merkle cap and batching, hash choice,
  multi-transaction verification.
- **C3** Extension-field opcodes: implement or emulate the field-arithmetic
  draft for BabyBear⁴, KoalaBear⁴ and QM31 and measure script bytes and varops
  against packed BIP 441 kernels. Determine whether small-field descriptors need
  dedicated pricing.
- **C4** Pairing route as a reference: Groth16 wrap with field opcodes
  (~100k WU measured locally) and a dedicated pairing opcode estimate, with
  their trust and post-quantum costs.
- **C5** Amortization: cost per deposit, transfer and withdrawal at realistic
  batch sizes.

End with a decision table: for each option, settlement WU, varops,
standardness, prover time and hardware, trust and post-quantum status.

### D. Prototype

Build the chosen design end to end on gsr-net, reusing existing code where
sound: deposit, side-system transitions, withdrawal, and forced exit after the
operator disappears. Include adversarial runs: censorship, a stale or competing
settlement, a covenant copy, a reorg, a malformed deposit, a mass exit. Record
txids, weights and varops for every transaction.

## 5. Method

- Work in rounds. Each round ends with a written report and reproducible
  artifacts (scripts, JSON measurements, txids). Round 1: threat model,
  design-option survey, and baseline measurements of the existing verifiers.
- Label every number as **measured** (with the command and commit),
  **estimated** (with the model) or **cited** (with the source).
- Cite files as `path:line` and external claims with URLs.
- After each design, run an adversarial review pass against it, ideally by an
  independent subagent that has not seen your reasoning, and record what
  survived.
- Keep `DECISIONS.md` (choices with reasons) and `OPEN_QUESTIONS.md` (ranked)
  current.
- Local networks only. No mainnet transactions, no posting to GitHub, mailing
  lists or forums.

## 6. Deliverables

1. `REPORT.md`: the answer to §1, the trust model, the design, measurements,
   and a scoring of the result on our 45-dimension L2 scorecard against Liquid,
   a BitVM2 bridge, `coins-gsr-v1`, Ekrem's rollup and Weikeng's vault.
2. `SPEC.md`: transaction templates, scripts, OP_TX selectors, state encodings.
3. Prototype code with run scripts and measurement JSON.
4. `VERIFIER_SIZE.md`: workstream C and its decision table, written so it can
   inform the field-arithmetic draft.
5. `WG_SUMMARY.md`: one to two pages answering the two WG TODOs directly.

## 7. Done when

- The trust model is explicit and every relaxation of §2 is justified.
- Deposit, withdrawal and forced exit with the operator gone all work on
  gsr-net.
- Every settlement fits a standard transaction, or the report quantifies why
  not.
- The extension-field and pairing questions have a quantitative answer.
- Every attack in the threat model maps to a mitigation or an accepted,
  stated risk.
