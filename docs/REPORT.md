# GSR trustless bridge: report

Date: 2026-10-13; real proofs and the stock control root added 2026-10-29/30; RISC Zero as the only verifier, gsr-tooling compression and the Rust program as the only ledger 2026-10-30. Scope: `BRIEF.md`. Companion files (in `docs/` unless a path is given):
- `SPEC.md`: byte-level design;
- `THREAT_MODEL.md`: attack matrix;
- `DECISIONS.md`;
- `VERIFIER_SIZE.md`: workstream C;
- `WG_SUMMARY.md`: the two working-group TODOs;
- `OPEN_QUESTIONS.md`;
- `docs/reviews/`: the adversarial reviews (rounds 1, 2, 2b and the fix verification); their regression cases are in `bridge/runs/test_offline.py`;
- `docs/notes/`: research notes on Ekrem's verifiers and comparable systems;
- `bridge/`: code (layout in the repository `README.md`);
- `measurements/`: JSON.

Labels: **measured** (run here; command in §12), **estimated** (our arithmetic, formula given), **cited** (source given).

## 1. Answer

**Yes, if** the following hold:
1. The GSR soft fork activates as on gsr-net: BIP 440 varops, BIP 441 / Tapleaf 0xc2, OP_TX, OP_TWEAKADD, OP_CHECKSIGFROMSTACK, reusable macros.
2. The STARK verifier script and the side-system program are correct.
3. Users can reach one archival node that serves witness data.

Under those conditions, and with the assumptions the brief allows (Bitcoin consensus, STARK soundness, SHA-256), the bridge has:
- **no key that can move users' BTC**;
- **no trusted setup**;
- **unilateral exit within a stated time** (§4).

Two residuals are outside the allowed assumption set and are stated, not removed:
- secp256k1 discrete log (key paths, user keys): **not post-quantum**;
- **no majority of miners censoring for `K` blocks**.

**Evidence.**
- A complete design (`SPEC.md`) with 31 recorded decisions.
- Three independent adversarial reviews, each with regression tests for every fix:
  - Round 1: 3 high (freeze/griefing), 4 medium and 4 low findings, all fixed.
  - Round 2: 1 high (a third party could capture a request bond; demonstrated) and 2 low findings, all fixed.
  - Round 2b (review of the round-2 fixes): 1 medium (a sub-dust leaf could trap its last co-tenant in a frozen output; demonstrated under standard policy), 1 low (witness padding in the genesis case) and 6 informational items, all fixed or documented. A fix-verification pass caught one regression in the dust fix, also fixed.
- A prototype in which deposit, withdrawal, fallback settlement, censorship-forced freeze, operator-gone freeze and exits run:
  - live on gsr-net, for everything that fits its 3,200 WU blocks;
  - on a private regtest node from the same binary with **standard policy enforced**.
- Ekrem's RISC Zero verifier, ported to gsr-net, compressed with gsr-tooling and bound to proofs of our program inside the settlement (Ekrem's Stwo verifier is measured for comparison, VERIFIER_SIZE §C7).

**Real proofs (measured; `measurements/zkproof_v.json`, `measurements/zkproof_regtest.json`, `measurements/zkproof_live_*.json`, `bridge/zkproof/README.md`).**
- The side-system program is Rust (`bridge/zkproof/core`). The Python side runs it natively and the RISC Zero guest proves the same code; native and guest agree on all 30 differential cases.
- The settle leaf derives the receipt claim from `pi`, so a receipt verifies only for its own transition.
- It pins RISC Zero's stock inner control root `a54dc85a…1f56` (v3.0.6 recursion programs only). A receipt made under the earlier root `5edc9538…5b01`, which includes privacy-rollup's unaudited `resolve_zk`, is rejected.
- A settlement of an empty batch with the real verifier weighs 309,820 WU. Executed on a real seal (the twin leaf, VERIFIER_SIZE §C1) it passes consensus with 1.86B of a 3.10B varops budget.
- Earlier, with the verifier in a separate transaction V (D-3), one batch was proven in 89.0 s (Apple M4 Pro, CPU only), V with the receipt (307,575 WU) was mined on regtest under standard policy, and the settlement, `freeze_timeout` and all 4 exits followed. The same receipt with another certificate was rejected. The fallback, censorship-forced freeze, reorg and mass-exit runs of §5 ran with 7 real proofs. These runs are to be redone with the verifier in the settlement (§5).

**What is not shown.**
- **Block-level mining on gsr-net.** Settlements were mined only on regtest from the same binary; gsr-net blocks hold 3,200 WU (Q6). A real settlement (≈ 310 kWU) cannot be mined there, so the gsr-net run in §5 uses the test stand-in verifier.
- **Stwo with a proof of our program.** The Stwo verifier (VERIFIER_SIZE §C7) verifies Ekrem's fixture proof only.
- **An audit of the guest and the verifiers (Q2).**

## 2. What remains trusted

| Assumption | Kind | What breaks if it fails | Bound / mitigation |
|---|---|---|---|
| GSR consensus rules as on gsr-net | consensus change | everything | — (proposal stage) |
| STARK soundness (RISC Zero, about 97-bit conjectured, cited from risc0-succinct) | allowed | theft (T1, T20) | second proof system, withdrawal cap, sharding (SPEC §9) |
| Verifier script + side-system program correct | **not in the allowed set** | theft (T19) | same as above; external review (Q2); the settlement's verifier passes consensus on a real seal, and gsr-tooling's rewrite is checked by the tool (Q2) |
| SHA-256 | allowed | theft / DA | — |
| secp256k1 DL (NUMS internal keys; users' keys) | **not in the allowed set** | a quantum adversary spends any covenant output by key path (R-PQ) | needs a script-only output type (Q7) |
| Archival node with witness data | allowed relaxation (brief §2 P3) | users cannot rebuild exit proofs (D1, D3) | any one honest archive suffices; the data is hash-committed |
| No majority censorship for `K` blocks | Bitcoin liveness | forced exit delayed (M1) | same as L1 itself |
| Operator / sequencer | **liveness only** | can delay up to `K` blocks, then the bridge freezes; cannot steal or alter state | §4 |
| Inner control root pinned in the settle leaves: RISC Zero's stock `a54dc85a…1f56` (v3.0.6 recursion programs only) | part of RISC Zero's soundness (row 2) | theft, if a stock recursion program is unsound (T1) | pinned; a receipt made under the earlier root `5edc9538…5b01` (which includes privacy-rollup's `resolve_zk`) is rejected (measured; `measurements/zkproof_regtest.json`, `measurements/zkproof_old_root_check.json`) |
| The gsr-net run and the offline suite: stand-in oracle key in the settlement | trusted (labelled) | those runs | the regtest runs use real RISC Zero receipts (`measurements/zkproof_regtest.json`, `measurements/zkproof_live_*.json`; to be rerun, §5); a real settlement does not fit gsr-net's 3,200 WU blocks (Q6) |

No federation, no committee, no watchtower and no trusted setup are needed for safety. A watcher is optional: it can freeze for offline users, and submit exits they signed in advance.

## 3. Design in one paragraph

All bridged BTC sits in one **head** UTXO. Its internal key commits to `bridge_id ‖ account root ‖ seq`, and its fixed script tree (leaf 0xc2) allows only two kinds of spend:
- **settlements**: by the operator any time, by anyone `T_op` blocks after the last one;
- **freezes**.

A settlement runs the STARK verifier in its own leaf, on the proof of its transition (D-3). It authenticates its lineage back to the genesis outpoint (parent/grandparent reflection), collects identity-bound **deposits** and forced **requests**, and outputs:
- the new head;
- one **payout output per withdrawal**, pinned by a hash in the proof's public input (OP_TX COLLATE);
- the DA blob, in its witness and hashed into the proof's public input.

If a request with a sufficient bond stays unserved for `K` blocks, or nobody settles for `T_freeze` blocks, anyone freezes the head into a **frozen pool** (a Merkle-sum tree). From there every user exits with a Script-only proof:
- no prover, no operator: only the user's own signature;
- splits allow parallel exits.

Details: `SPEC.md`. Choices: `DECISIONS.md`.

## 4. The four properties

**P1 Safety.**
- No party can take user BTC:
  - theft attacks T1–T10 are all mitigated (THREAT_MODEL §4.1);
  - covenant copy, the proof of another transition, value leak, redirected exit, inflated balance and stale or rebased competing proofs are all rejected by consensus in tests (§5).
- Freeze bound: at most `max(T_freeze, K + δ)` blocks after the operator stops serving. Defaults are `T_freeze = 1,008` (1 week) and `K = 144` (1 day); δ is the inclusion delay. The frozen pool has no expiry; users exit when they choose.
- Timers are relative to the head UTXO (CSV), so nobody can set or extend them (review H-2).

**P2 Unilateral exit.**
- Path with the operator censoring or gone:
  1. Post a request (616 WU).
  2. After `K` blocks, `freeze_request` (3,193–3,709 WU; anyone can run it, and the bond returns to the request's own destination).
  3. Exit: the user signs; the fee comes from the balance, so no L1 coin is needed (2,753 WU at depth 24, measured).
- The program keeps every balance at 0 or ≥ 330 sat, so no exit or split ever has to create a dust output (review 2b M-1). Without that floor an attacker could park a 1-sat leaf next to a victim and make all of the victim's exits non-standard.
- **Time bound**: `K + 3δ` blocks for the first user (about 1 day plus three inclusions), plus queueing in a mass exit (§7).
- **Minimum economically exitable balance**: ⌈exit weight / 4⌉ × fee rate, derived from the measured weight.

| Fee rate (sat/vB) | Depth 20 (2,593 WU) | Depth 24 (2,753 WU) | Depth 32 (3,073 WU) |
|---:|---:|---:|---:|
| 10 | 6,490 sat | 6,890 sat | 7,690 sat |
| 100 | 64,900 sat | 68,900 sat | 76,900 sat |
| 500 | 324,500 sat | **344,500 sat** | 384,500 sat |

No deadline forces an exit during a fee spike: the frozen pool, request refunds and deposit refunds have no expiry.

**P3 DA.** Exit data comes from Bitcoin plus the user's seed, plus an archival node:
- every change to the account tree is in a settlement witness (on branch `scale` diff-encoded: about 5.4 B per changed existing account and 37 B per new one, 48 B before; measured);
- the genesis leaves are in the genesis OP_RETURN.

The regtest run rebuilt the frozen tree from chain data alone and matched the committed root (`A_da_replay_root_matches: true`, `B` likewise).

**P4 No trusted setup.** STARK only (hash-based, transparent). Pairing verifiers appear only as reference points (VERIFIER_SIZE §C4).

## 5. Prototype runs (measured)

Networks:
- **gsr-net** (shared signet, OP_TX = 0xbf verified live, `measurements/optx_opcode_check.json`) mines at most 3,200 WU of transactions per block. Everything that fits ran there.
- Settlements (≥ 3.2 kWU with the stand-in verifier, ≈ 310 kWU with the real one) ran on a **private regtest node from the gsr-net binary with `-acceptnonstdtxn=0`**, so every accepted transaction there passed gsr-net's standardness policy.
- The large ones were also checked with gsr-net's `testmempoolaccept`.

Varops come from gsr's consensus interpreter (vector runner).

**Operator gone, on gsr-net** (`measurements/live_gsrnet.json`; covenant code before 2026-10-30, all mined on gsr-net unless noted). This run uses the test stand-in verifier, then in a separate verifier transaction V, because the real verifier (≈ 307 kWU) does not fit gsr-net's 3,200 WU blocks:

| Step | txid | Weight | Height |
|---|---|---:|---:|
| Genesis, 3 funded accounts (120k sat; leaves in OP_RETURN) | `6bd42059…` | 1,256 WU | 4541 |
| Alice deposits 20k; the operator never collects it | `c2f784e8…` | 616 WU | 4542 |
| G_v, then V (stand-in verifier) | `f2285675…`, `f217a6b0…` | 616 / 1,111 WU | 4543, 4544 |
| The settlement the operator would broadcast | `a02250c1…` | 5,352 WU | `testmempoolaccept` allowed; not minable in gsr-net's 3.2 kWU blocks |
| Operator disappears; Alice refunds her deposit after R | `679b7601…` | 688 WU | 4547 |
| A watcher runs `freeze_timeout` (CSV T_freeze after genesis) | `4d5f3dc5…` | 1,432 WU | 4548 |
| Signature-free exits of all 3 accounts (30k, 40k, 50k; this `exit` was removed on 2026-10-30, D-32) | `18c33520…`, `9b3a42b0…`, `51df3603…` | 2,330 / 2,331 / 2,159 WU | 4549, 4550, 4551 |

This run started after the round-2b covenant fixes. The later program-only sweep fix (round 2c) does not touch this scenario, whose only batch is a deposit.

The frozen pool is empty afterwards (`exits_complete: true`). No operator or prover was needed after the freeze.

**Full lifecycle and attacks, regtest with standard policy, a real RISC Zero proof in every V (two-transaction design)** (`measurements/zkproof_live_regtest.json`; per run `zkproof_live_fallback.json`, `zkproof_live_freeze_request.json`, `zkproof_live_reorg.json`, `zkproof_live_mass_exit.json`). Command: `python3 bridge/zkproof/regtest_all_runs.py`, which runs `live_runs.py`'s regtest scenario with real proofs.

**To be rerun:** these runs used the code at e8c30f2, before D-32 removed the signature-free `exit`, D-33 changed how withdrawals are paid and D-3 moved the verifier into the settlement (new image ID `2f5b61b0…6886`). The stand-in rerun with the current code (`measurements/live_regtest.json`) passes the same scenarios: S1 and S2 pay Bob and Carol directly, every owner signs their exit (1,942–2,116 WU), the frozen request's bond returns to its destination (3,502 WU), and the 64-account mass exit fits in one block (129,374 WU).

| Step | Weight | Result |
|---|---:|---|
| Genesis, 2 deposits, malformed deposit (wrong id) | 872 / 616 / 616 WU | mined |
| Verifier tx V (real receipt, stock control root) | 307,575 WU; 1.853B of 3.075B varops | mined (all 7 V in the runs) |
| S1: operator settlement, 2 deposits, 1 transfer, 1 withdrawal | 6,320 WU | mined (h 115) |
| Refund of the malformed deposit before R | 688 WU | rejected `non-BIP68-final`; mined after R |
| `settle_any` 2 blocks after S1 (< T_op) | 5,986 WU | rejected `non-BIP68-final` |
| S2: fallback settlement by a third party, forced request honoured | 5,986 WU | mined |
| `freeze_timeout` before T_freeze | 1,432 WU | rejected `non-BIP68-final` |
| `freeze_timeout` by a watcher | 1,432 WU | mined |
| 4 signature-free exits by the watcher; Alice exits with `exit_owner` (no L1 coin, fee from her balance) | 2,159–2,333 / 2,148 WU | mined; frozen pool empty |
| Covenant copy (fake head, real config) collects a real deposit | 5,190 WU | its V, with a real proof of the fake transition, is mined; the settlement is rejected (lineage) |
| Stale competing settlement / competing proof rebased on the new head | 5,254 / 5,016 WU | rejected (`missing-inputs` / old root and seq bound) |
| Version-1 `freeze_request` (H-1) / dust-bond request freeze (M-2) / fake head destroys a certificate (H-3) | 3,601 / 3,601 / 1,642 WU | rejected by script |
| Covenant copy consumes a real request | 3,123 WU | rejected (lineage) |
| Censored request → `freeze_request` after K by a *watcher*; the bond returns to the requester's key | 3,601 WU | mined; user exits full balance |
| Post-freeze request bond refund before / after 2K (M-1) | 989 WU | rejected `non-BIP68-final` / mined |
| Reorg of S1 (`invalidateblock`), after a real-proof V | — | S1 back in mempool, reconfirmed at the next height |
| Mass exit: 64 accounts, one proven settlement (1 deposit, 1 transfer), freeze, 3 splits, 65 exits submitted at once | 8,379 WU settlement; 1,610 WU per split; ≈ 2,239 WU per exit (average) | all 65 in one block (145,512 WU), none refused |

Proofs in these runs (`bridge-host prove`, Apple M4 Pro, CPU only; 542 s of proving in a 577 s run):

| Proof | Cycles (segments) | Wall clock | Peak memory |
|---|---:|---:|---:|
| A batch 1 (2 deposits, 1 transfer, 1 withdrawal) | 676,426 (1) | 89.2 s | 9.7 GB |
| A batch 2 (the forced request, fallback settler) | 409,946 (1) | 49.9 s | 5.0 GB |
| B batch 1 | 675,250 (1) | 88.5 s | 9.7 GB |
| B covenant copy's batch (fake head) | 62,682 (1) | 22.9 s | 1.25 GB |
| B competing batch | 62,807 (1) | 22.7 s | 1.25 GB |
| R batch 1 | 677,807 (1) | 88.7 s | 9.8 GB |
| M batch 1 (64-account tree) | 1,595,862 (2) | 180.2 s | 9.8 GB |

The offline suite (`bridge/runs/test_offline.py`) has 62 consensus cases and 6 side-system program checks, all as expected:
- 25 positive, including 2 controls proving the negatives fail for the stated reason; every positive transaction is also checked for dust outputs (none);
- 37 negative: every attack class and every finding from the reviews, including round 2c's index and version checks at subtree depths 0, 3 and 8;
- program (6 checks): transfers that would leave a balance in (0, 330) are rejected; a withdrawal or forced request that would leave one pays out the whole balance, also after an attacker's 1-sat credit in the same or an earlier batch (fix-review and round-2c cases).

## 6. Costs

| Transaction | Weight | Label |
|---|---:|---|
| **Settlement S, empty batch, RISC Zero verifier bound to `pi`, `gsr anchor` + `gsr compress`** | **309,820 WU** (the verifier 306,605 WU of it) | measured; consensus pass on a real seal (twin leaf) |
| Per item in S | + 800 per deposit + 1,049 per request + 49 per new-account transfer + 173 per withdrawal (its P2TR payout output) | measured (stand-in verifier, base 3,216 WU; fit over 0–32 deposits, 1–32 requests, 1–100 transfers, 1–64 withdrawals) |
| A verifier alone in a leaf: RISC Zero as ported / Stwo with the same tools (fixture proofs; comparison, VERIFIER_SIZE §C7) | 390,426 / 259,421 WU | measured |
| `freeze_timeout` / `freeze_request` / split | 1,432 / 3,193–3,709 / 1,576–1,578 WU | measured |
| Exit (owner-signed, fee from the balance), depth 8 / 20 / 24 / 32 | 2,113 / 2,593 / 2,753 / 3,073 WU | measured |
| Deposit / request (user side) | 616 / 616 WU | measured |

**Settlements are standard, one per block per bridge** (D-3; estimated from the measured weights, `measurements/amortization.json`).
- An empty settlement is 310,066 WU on `scale` (309,820 on `main`), below the 400 kWU limit. About 90 kWU remain for the batch: about 113 deposits or 85 requests (the caps DMAX = RMAX = 256 bind only above the policy limit), about 2,490 transfers to new accounts, or about 408 withdrawals from distinct accounts.
- Two unconfirmed settlements of one bridge exceed the 404 kWU mempool cluster, so a bridge settles at most once per block.

**Per-transfer footprint:**

| Transfers per settlement | WU per transfer |
|---:|---:|
| 100 | 3,147 |
| 1,000 | 359 |
| 1,842 (full) | 217 |

Derivation: VERIFIER_SIZE §C5.

## 7. Economics and limits

**Request spam (L4).**
- Per processed request the operator spends ≈ 10.7 kWU (estimated): 1,049 WU in S plus 1/32 of an empty settlement (9.7 kWU), at 32 requests per settlement.
- The bond (≥ `REQ_MIN`) of a *processed* request goes to the beneficiary.
- With `REQ_MIN = 10,000 sat`, every processed spam request pays its processor up to ≈ 3.7 sat/vB.
- **Attacker's cost of a successful forced freeze** = posting fees (616 WU / 4 × fee rate, per request) plus the bonds of the requests the operator manages to process. Unprocessed bonds come back (refund after 2K, or the freeze output), so `REQ_MIN` deters only through the requests that do get processed (review-2 L-2).
- Capacity is RMAX requests per settlement and one settlement per block. An attacker who posts RMAX·K + 1 requests at once forces a freeze; the operator processes RMAX·K of them, whose bonds the attacker loses. On `main` RMAX = 32: with `K = 144` and `REQ_MIN = 10,000 sat`, ≈ 0.46 BTC plus posting fees (estimated). On `scale` RMAX = 256 (two-level macro loop; a settlement with 256 requests is 274 kWU without the verifier and passes consensus): ≈ 3.7 BTC. `REQ_MIN` raises it proportionally.
- A forced freeze is safe but costs every user an exit (Q9).

**Mass exit (P2 at scale).**
- An exit is 2,753 WU at depth 24, so 1M accounts need ≈ 2,753 MWU, about 690 full blocks (≈ 5 days), if blocks were dedicated to it (estimated).
- Splits make subtrees independent, so the cluster limit (404 kWU) is not the bottleneck; block space is.
- Measured: 64 exits from 4 subtrees in one block.
- **Rescue** (branch `scale`, SPEC §7.4): anyone with a proof settles a batch of signed withdrawals on the frozen pool. 175 WU per exit after the verifier, ≈ 21,000 per block, so 1M accounts in ≈ 48 blocks (derived from stand-in weights measured up to 1,024 exits, `measurements/rescue.json`). A lone leaver can use a certificate of a shared verifier transaction instead (`rescue_shared`): ≈ 13 kWU instead of ≈ 308 kWU. Script exits remain the fallback without a prover; batching them is future work (Q11).

**Throughput and users** (`docs/notes/scalability.md`; on branch `scale`, `measurements/compact_rollup.json`).
- One bridge does ≈ 329,000 transfers per block between existing accounts (≈ 549 TPS) or ≈ 85,000 to new accounts when its settlement fills the block: 12 WU per transfer all-in against 616 WU for a base-layer payment (derived from measured DA sizes; a stand-in settlement with 3.68 MB of DA passes consensus, 3.99 MWU with the real verifier). Within the 400 kWU policy limit: 8,066 per block (a settlement of 7,225 transfers measured 80,820 B of DA). Before the diff-encoded DA (Q5): 920–1,840 per block. Repeat transfers among accounts already changed in the window add no weight.
- A settlement beats a base-layer payment per transfer above ≈ 510–540 transfers (derived).
- The guest takes only the touched part of the tree (Q12), so the number of accounts does not limit proving: 54k cycles per transfer in a batch of 1,024 (`measurements/guest_cycles.json`: 468k before the batch signature check, 296k before the level-by-level tree root and the lift_x hints, on the same inputs), 2.1 s on an M4 Pro (Metal), so one M4 Pro proves 288 transfers per block or ≈ 41,500 per day; a block-sized settlement every block needs ≈ 1,140 of them (derived). Before Q12 the guest rebuilt the whole tree (54,300 cycles per account): ≈ 41,000 accounts per M4 Pro at a daily settlement.

**Fee spikes (dim 53).**
- Smallest balance worth exiting at 500 sat/vB: 344,500 sat at depth 24.
- No deadline forces exits at high fees.

## 8. Verifier size (summary of VERIFIER_SIZE.md)

- Ekrem's RISC Zero verifier, ported to gsr-net, is 390,426 WU alone in a leaf (measured). Weight binds, not varops.
- **Below that without touching the proof** (measured): gsr-tooling's `gsr anchor` + `gsr compress` give the bridge's verifier, bound to `pi`, **306,605 WU** inside the settlement (−21%), which uses 60% of its varops budget on a real seal.
- Proof-side levers need a new recursion circuit: 26-byte digests ≈ −25.6 kWU, ≈ −4.2 kWU per query traded for grinding (estimated).
- **Extension-field opcodes do not help** a weight-bound verifier: ≤ 7% (RISC Zero).
  - Packed Script kernels (BabyBear⁴ / KoalaBear⁴: 70,164 varops; QM31: 113,102 varops; measured) beat the generic `OP_FIELD_MUL` draft pricing by 5–6×.
  - Dedicated small-field pricing would only matter near the ≈ 185k WU varops floor.
- **Stwo** (comparison): the same tools give 259,421 WU alone in a leaf, 15% lighter, but for a fixed upstream proof, not our program (VERIFIER_SIZE §C7).
- **Pairing opcodes** would cut the verifier to ≈ 1.9k WU (cited Groth16), at the price of P4 (trusted setup) and post-quantum security.

## 9. Threat model coverage

THREAT_MODEL §4 lists 43 attacks: theft, liveness, data withholding, miners/relay, proof system, griefing. Each maps to a mitigation with a residual:
- **accepted risks**: one censored user freezes everyone (L2); majority censorship (M1); fee-spike dust (M4); verifier/program bugs (T19, T20); quantum adversary (R-PQ); fallback proving cost (R-PROVE); pinning of the large settlement (M6);
- **none**: all other rows.

22 of them have a consensus or program test, offline (62 cases + 6 program checks) or live (standard-policy regtest): T1–T5, T7–T9, L1, L2, L4–L6, L8–L10, L12, D1, M2, M7, G3, G5.

## 10. Adversarial reviews

- **Round 1** (`docs/reviews/round1/REVIEW_ROUND1.md`): 3 high findings, all freezes or griefing, no theft:
  - H-1: version-1 `freeze_request` skipped BIP 68;
  - H-2: `last_settle_height` came from an unbound nLockTime;
  - H-3: a fake head could destroy certificates (moot since D-3 removed them).

  4 medium and 4 low findings. All were fixed (SPEC §11, D-18 to D-22), and each has a negative test that passes.
- **Round 2** (`docs/reviews/round2/REVIEW_ROUND2.md`): the reviewer verified every round-1 fix against gsr-net's consensus source and found:
  - **H-1 (demonstrated):** a third party running `freeze_request` captured the requester's bond through its change output. Theft of a user-chosen bond, not of L2 principal.
  - **L-1:** every exit needed an L1 sponsor.
  - **L-2:** the request-spam cost was overstated.
  - Info items.

  Fixes: the bond is returned to `0x5120 ‖ req.pk` in the freeze transaction, `exit_owner` is implemented, the economics are restated, and the withdrawal payouts get an on-chain sum check (D-24 to D-26). Each fix has a negative test and passes live.
- **Round 2b** (`docs/reviews/round2/REVIEW_ROUND2B.md`): a fresh reviewer checked the round-2 fixes (all sound) and found:
  - **M-1 (demonstrated):** a leaf of 1–329 sat makes every exit or split from the output it shares with a victim non-standard (a dust output with a non-zero fee). An attacker can park such a leaf next to a victim and split down to it; without an attacker, the last exiter from any output with a small remainder is stuck. Coins are not stolen; recovery needs a miner that accepts non-standard transactions. This contradicted the round-2 note that sub-dust balances were harmless.
  - **L-1 (demonstrated):** in the genesis case the grandparent items were not read, so a relayer could pad them and pin S1 or a genesis-head `freeze_request`.
  - **I-1 to I-6:** `exit_owner` signature not bound to the leaf, unsigned version (v3 re-wrap), ignored high index bits, a sum check that could lock under-funded payouts, raw-key payouts need `rawtr` wallets, `REQ_MIN ≥ 330`.

  Fixes (D-27 to D-31): a dust floor in the program (every balance 0 or ≥ 330); empty lineage items in the genesis case; `exit_owner` signs `bal ‖ nonce` and pins version 2; `idx = 0` after the path loop; documentation and assertions for I-5/I-6. Each has a test (offline suite; live regtest and gsr-net rerun with the final code). Cost: +37 WU per settlement, +22 WU per `exit_owner`.
- **Fix verification** (`docs/reviews/round2/REVIEW_ROUND2C.md`): a third reviewer checked the round-2b fixes. All sound except the first dust fix, which rejected a forced request whose remainder would be dust: a 1-sat credit from anyone then turned a forced full-balance request into "rejected" (demonstrated). Changed to paying out the whole balance; the reviewer's script now shows the request honoured.
- No theft path of L2 principal was found in any round.
- **2026-10-30 (D-32):** the signature-free `exit` was removed. `exit_owner` became the only exit (now named `exit`), and `freeze_request` returns the bond to the request's destination, so no output pays a raw key any more (I-5 is moot).
- **2026-10-30 (D-33):** withdrawals are paid as outputs of S; the I-1 sum check applies to them, and I-4 needs no fix (D-30).

## 11. Scorecard

Qualitative 0–5 scores; our assessment from the cited facts (`docs/notes/comparison-systems.md`, `docs/notes/coins-gsr-v1-and-l2-ideas.md`, `docs/notes/ekrem-gsr-stark-verifier.md`, `docs/notes/weikeng-bitcoinl2-gsr.md`). Not averaged. Dimension names from the CRSP reports (`projects/gsr-sovereign-payment/REPORT.md:720-791`, `SECOND_PASS_REPORT.md:751-822`).

Columns:
- **Ours**: gsr-bridge/v1 with the RISC Zero verifier.
- **BitVM2**: Citrea Clementine.
- **coins**: coins-gsr-v1.
- **Ekrem**: Ekrem's privacy rollup (PR #13).
- **Weikeng**: Weikeng's vault, as implemented, i.e. with the franker key.

| # | Dimension | Ours | Liquid | BitVM2 | coins | Ekrem | Weikeng |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 | Theft resistance | 4 | 1 | 3 | 3 | 4 | 1 |
| 2 | Unilateral liveness | 4 | 0 | 1 | 0 | 2 | 1 |
| 3 | Offline safety | 5 | 3 | 3 | 3 | 4 | 2 |
| 4 | Recoverability | 4 | 3 | 3 | 2 | 3 | 2 |
| 5 | Data-availability independence | 4 | 1 | 3 | 1 | 3 | 2 |
| 6 | Independent verification | 4 | 2 | 3 | 4 | 4 | 2 |
| 7 | Permissionlessness | 4 | 2 | 3 | 3 | 4 | 3 |
| 8 | Censorship resistance | 3 | 2 | 2 | 1 | 3 | 2 |
| 9 | Failure degradation | 3 | 1 | 2 | 2 | 2 | 2 |
| 10 | Sender privacy | 1 | 2 | 1 | 1 | 4 | 1 |
| 11 | Receiver privacy | 1 | 2 | 1 | 1 | 4 | 1 |
| 12 | Amount privacy | 1 | 4 | 1 | 1 | 4 | 1 |
| 13 | Transaction unlinkability | 1 | 2 | 1 | 1 | 4 | 1 |
| 14 | Balance privacy | 0 | 3 | 1 | 1 | 4 | 1 |
| 15 | Privacy by default | 1 | 3 | 1 | 1 | 4 | 1 |
| 16 | Payment cost | 3 | 4 | 4 | 1 | 2 | 2 |
| 17 | L1 footprint/payment | 3 | 5 | 4 | 1 | 2 | 2 |
| 18 | Persistent client storage | 4 | 4 | 4 | 4 | 3 | 4 |
| 19 | Steady-state client bandwidth | 3 | 3 | 3 | 3 | 2 | 3 |
| 20 | Catch-up bandwidth | 2 | 3 | 3 | 3 | 2 | 3 |
| 21 | Recovery bandwidth | 2 | 3 | 3 | 2 | 2 | 2 |
| 22 | Verification CPU | 3 | 4 | 3 | 3 | 3 | 3 |
| 23 | Proving CPU | 1 | 5 | 1 | 1 | 1 | 1 |
| 24 | Peak RAM | 1 | 5 | 1 | 1 | 1 | 1 |
| 25 | Capital efficiency | 5 | 4 | 2 | 5 | 5 | 4 |
| 26 | Throughput | 3 | 4 | 4 | 1 | 2 | 2 |
| 27 | State locality | 2 | 3 | 2 | 2 | 2 | 2 |
| 28 | Normal payment latency | 2 | 4 | 4 | 1 | 2 | 2 |
| 29 | Worst-case unilateral exit cost | 3 | 0 | 0 | 0 | 1 | 1 |
| 30 | Mass-exit scalability | 2 | 1 | 1 | 0 | 1 | 1 |
| 31 | Finality latency | 2 | 3 | 2 | 1 | 2 | 2 |
| 32 | Finality quality | 5 | 3 | 4 | 5 | 5 | 3 |
| 33 | Atomicity | 4 | 4 | 4 | 2 | 4 | 3 |
| 34 | Composability/interoperability | 2 | 3 | 4 | 1 | 2 | 2 |
| 35 | Payment availability | 3 | 3 | 3 | 1 | 3 | 2 |
| 36 | Liquidity management | 5 | 5 | 3 | 5 | 5 | 5 |
| 37 | Maintenance burden | 4 | 5 | 4 | 4 | 4 | 4 |
| 38 | Monitoring/watchtower burden | 4 | 5 | 3 | 5 | 4 | 4 |
| 39 | Online-key requirement | 5 | 5 | 5 | 5 | 5 | 5 |
| 40 | Backup burden | 5 | 5 | 5 | 5 | 4 | 5 |
| 41 | Receive while offline | 5 | 5 | 5 | 5 | 4 | 5 |
| 42 | User-visible complexity | 3 | 4 | 3 | 2 | 2 | 2 |
| 51 | Soundness blast radius | 2 (3 with caps) | 1 | 3 | 2 | 2 | 1 |
| 52 | Security-budget contribution | 3 | 1 | 2 | 4 | 4 | 3 |
| 53 | Fee-spike robustness | 3 | 3 | 2 | 1 | 1 | 2 |

**Gate** min(dims 1–5) ≥ 4:

| System | min(1–5) | Gate |
|---|---:|---|
| Ours | 4 (dims 1, 2, 4, 5) | **passes** |
| Liquid | 0 | fails |
| BitVM2 | 1 | fails |
| coins | 0 | fails |
| Ekrem | 2 | fails |
| Weikeng | 1 | fails |

Reasons for ours:
- **Dim 1 = 4, not 5**: it relies on verifier/program correctness and is not post-quantum.
- **Dim 2 = 4**: bounded by `K` and miner non-censorship.
- **Dim 5 = 4**: needs an archival node.
- **Privacy is L1-like or worse.** Balances are public in the DA. A shielded side system is Q3; the Shielded CSV module (§13, branch `shielded-csv`) publishes only nullifiers.
- **Dim 51 = 2.** One settlement can move the whole TVL under a verifier bug unless the optional cap or a second proof system is enabled.

**Unscored assumption vector (ours):**
- *Trusted parties*: none for safety; an operator for liveness (bounded).
- *DA*: Bitcoin witness plus an archival node.
- *Liveness*: miners include standard transactions within `K`.
- *Ordering*: the operator orders within its window; anyone after `T_op`.
- *Cryptographic*: SHA-256, STARK soundness (conjectured 100-bit), secp256k1 DL.
- *Economic*: `REQ_MIN` versus fee rate; prover cost for fallback.
- *Consensus changes*: GSR (BIP 440/441, OP_TX, OP_TWEAKADD, CSFS, macros).
- *Complexity*: about 13 leaves, a 2,027-byte settlement leaf, and a 44 kB verifier.

## 12. Disclosures and reproduction

- **Stand-in keys.** In the prototype the oracle, operator and prover keys are derived from public strings (review I-1). The oracle stand-in is a test fixture of the offline suite and the gsr-net run; every regtest run uses real RISC Zero receipts.
- **gsr-net side effects** (test coins only, no mainnet):
  - funding outputs for the verifier-port spends: 2 × 0.001 BTC (h 4492);
  - funding for real-V acceptance checks: `416989fe…` (h 4499), `34f52334…` (h 4512) and `ab54c296…` (h 4515), 0.0012 BTC each.

  These stay locked, because their spending transactions (≈ 270–390 kWU) cannot be mined under gsr-net's `blockmaxweight=5200`. Two earlier operator-gone runs were stopped part-way so that the final evidence uses the final code (one on the pre-review design; one at h 4531–4534, before the round-2b fixes). A complete run on the round-2 code (h 4508–4519) was superseded. Their outputs are unspent or spent test coins.
- **Read-only use of `core/gsr/`.** Binaries and sources there were only executed or read with absolute paths. Early in the session a few shell commands changed directory into the gsr-net worktree (read-only commands; nothing was modified).
- **Networks.** No mainnet transactions; nothing posted anywhere.

**Reproduce** (from `bridge/`):

```
python3 runs/test_offline.py                 # 62 consensus cases + 6 program checks -> measurements/offline_lifecycle.json
python3 runs/live_runs.py regtest             # standard-policy regtest lifecycle + attacks + reorg + mass exit
python3 runs/live_runs.py gsrnet              # operator-gone path on gsr-net
python3 measure/measure_costs.py             # cost model -> measurements/cost_model.json
python3 measure/amortize.py                  # derived per-transfer and min-exitable tables -> measurements/amortization.json
python3 measure/scalability.py               # guest cycles + throughput/users/cadence model -> measurements/scalability.json
python3 zkproof/regtest_all_runs.py          # the regtest scenarios with a real RISC Zero proof in every settlement (bridge/zkproof/README.md)
python3 runs/test_shielded.py                # Shielded CSV offline suite (branch shielded-csv) -> measurements/shielded_csv_offline.json
python3 zkproof/regtest_shielded.py          # Shielded CSV regtest lifecycle with real proofs -> measurements/shielded_csv_regtest.json
python3 measure/shielded_csv.py              # Shielded CSV cycles, sizes and proof times -> measurements/shielded_csv.json
```

Workstream C commands are listed in `VERIFIER_SIZE.md` §7.

## 13. Shielded CSV module (branch `shielded-csv`)

Shielded CSV (Nick, Eagen and Linus, ePrint 2025/068) runs as a side system of the peg on branch `shielded-csv`,
which is based on `scale`. The design and its measurements are in `docs/notes/shielded-csv.md`.
- **Off chain.** Each account proves its own transactions with RISC Zero: one step per transaction, verifying the
  receipts of the coins it spends.
- **On chain.** A payment costs only its nullifier: 48 WU in the settlement's DA, for a transaction that pays up to
  14 coins. The chain sees no balances, amounts or transaction graph.

How it works:
- **Settlement.** The settlement guest checks each nullifier's signature and first occurrence, mints deposits to
  hiding addresses, and pays burns by verifying their step receipts.
- **Forced requests.** A censored user forces a nullifier, or a burn certified by a shared verifier transaction V,
  through a 407 B request. The guest decides every request from chain data, so junk cannot force a freeze.
- **After a freeze** users leave through `rescue` and `rescue_shared` only.
- **Reorgs.** A transaction whose root a reorg replaced is void. If its nullifier was republished, the account
  proves a no-op back to its last final state, over any number of void transactions.
- **Privacy from receivers.** A receiver gets its coin's path in the sender's output tree, which shows nothing of
  the other outputs or the fee.
- **The wallet** checks every received coin against its receipt, builds its chain data from the user's own node,
  and hands off JSON. The operator checks each hand-off before publishing it.

Measured, Apple M4 Pro:

| Item | Value |
|---|---|
| Payment step (state and one received coin) | 167,228 user cycles (2^18); 16.5 s on Metal, 52.1 s on the CPU (10 threads) |
| New account from a mint | 109,114 user cycles (2^18) |
| Receipt a payee receives per coin | 222,668 B, off chain |
| Settlement: empty / 1 nullifier / 16 nullifiers | 65,892 / 539,885 / 1,730,247 user cycles |
| Settlement per further nullifier / per burn / per deposit | 61,190 / 29,246 / 7,339 user cycles |
| DA per payment / per operator burn | 48 / 6 WU |
| Settlement with 3 deposits, real verifier (regtest) | 312,358 WU |
| Settlement with 3 payments and a burn / a watcher's with 3 forced requests / rescue of 2 burns (regtest, real verifier) | 310,795 / 314,737 / 308,531 WU |
| Settlement of 16 nullifiers, proof | 84.7 s on Metal, 217.5 s on the CPU (10 threads) |

Tests:
- **The offline suite** (`bridge/runs/test_shielded.py`) passes all 94 checks: 24 consensus cases and 70 program
  checks, including reorgs that void one and two transactions in a row and the wallet's refusal of forged coins.
  The guests agree with the native programs on all 57 inputs.
- **The regtest lifecycle** (`bridge/zkproof/regtest_shielded.py`) uses real proofs throughout: deposits,
  payments, a burn, forced requests settled by a third party, a freeze and a rescue. One user drives the wallet
  CLI throughout, and at the end rebuilds the module root from her own node.

Limits:
- **Proving binds before block space does.**
  - A block of DA is ≈ 76,800 payments, ≈ 4.7G settlement cycles.
  - One M4 Pro on Metal proves ≈ 210 payments per 10-minute block at the margin (*estimated*).
  - Segments prove in parallel on separate machines.
- **Any settlement that carries a payment is at least a 2^20 proof**: the batch signature check costs ≈ 474k
  cycles for the first nullifier.
- The rescue resolves one receipt per burn.
