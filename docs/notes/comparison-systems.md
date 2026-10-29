# Comparison systems: production BTC bridges and L2s

Purpose: comparison points for the GSR trustless-bridge study (`../BRIEF.md` §2 definitions:
safety, unilateral exit, data availability, no trusted setup).

Conventions:

- Every external claim carries a URL. **All URLs accessed 2026-10-12.** The source's own
  publication or update date is given where the page shows one (in the source list at the end
  and inline where it matters).
- Numbers are **cited** unless marked **(our arithmetic)** or **(our assessment)**.
- **UNVERIFIED** = seen only in search snippets or secondary reporting; **CONFLICT** = sources
  disagree.
- PDFs (Clementine whitepaper, BitVM2 papers, BitVM3 paper) were read from text extracted
  locally; section numbers refer to those PDFs.

---

## 0. Summary table

| | Clementine (Citrea, BitVM2) | Bitlayer BitVM Bridge | Liquid | Ark (Arkade / Second bark) | Spark |
|---|---|---|---|---|---|
| Custody safety | 1-of-n honest signer (deletes key / does not collude) + 1 honest watchtower + 1 honest challenger; <50% (docs: <45%) hashrate over ~2 weeks | 1-of-n key deletion in attesting committee + 1 honest watcher; **plus a Security Council emergency spend path on peg-in outputs** | 11-of-15 functionaries (HSMs); Blockstream-held emergency keys after timelock | 1-of-n key deletion among round participants (clArk); arkoor: sender or server honest | Operator threshold (mainnet 2-of-3) must delete old key shares; "moment-in-time" trust |
| Who can freeze/censor | N-of-N signers can stall peg-ins; no operator => no peg-outs (users cannot self-exit to L1) | committee/brokers; bridge was shut by operator decision (May-June 2026) | 5 of 15 functionaries halt chain and pegs; PAK gate on peg-out | Server can refuse rounds/arkoor; users then exit on-chain | Operators can refuse to sign; exits still work |
| Unilateral exit | None for L2 users (peg-out needs an operator to front) | None | None | Yes: tree branch (log4 n txs on Second) + CSV (144 blocks on Second; ~7 d on Arkade mainnet); must refresh before expiry (28 d on Second) | Yes: branch + leaf refund, timelock ~2,000 blocks decreasing 100 per transfer; leaves <=16,348 sat uneconomic (docs) |
| Trusted setup | Groth16 CRS (SNARG.Setup in protocol setup) | Groth16 (BitVM2) | n/a | none | none |
| Status / incidents | Mainnet since 27 Jan 2026; 150 BTC bridged by Aug 2026; 10 BTC fixed deposits | Mainnet Jul 2025; **discontinued** (bridge-in off 28 May 2026, bridge-out closed 3 Jun 2026; secondary source) | **Sep 2026: ~4,000 BTC drained via inflation bug; ~602 BTC outstanding; peg-outs suspended** | Second lost 0.75 BTC own funds to boarding bug (Oct 2026) | No incidents found; exit is "beta" |

---

## 1. BitVM2 bridges

### 1.1 BitVM2 in general (the papers)

Sources: BitVM2 paper v1 (Linus, Aumayr, Zamyatin, Pelosi, Avarikioti, Maffei)
https://bitvm.org/bitvm_bridge.pdf ; extended version "Bridging Bitcoin to Second Layers via
BitVM2", ePrint 2025/1158 (received 2025-06-18, revised 2026-03-04)
https://eprint.iacr.org/2025/1158 , USENIX Security 2026 prepub
https://www.usenix.org/system/files/conference/usenixsecurity26/sec26_prepub_woll.pdf

Trust model

- Safety of deposits: reduced "from an honest majority (t-of-n) to existential honesty (1-of-n)
  during setup"; liveness needs "one active rational operator"; "Any user can act as
  challenger". https://bitvm.org/bitvm_bridge.pdf (abstract)
- Covenants are emulated by an n-of-n signer committee that presigns the transaction graph and
  then deletes keys: "as long as at least one of the signers deleted its key after peg-in, the
  covenant is sealed". For liveness the committee is assumed honest during setup of each
  instance; for safety against dynamic adversaries, at least one signer must honestly delete.
  https://www.usenix.org/system/files/conference/usenixsecurity26/sec26_prepub_woll.pdf (§1, §3)
- Trusted setup: the papers verify a SNARK (Groth16 cited as the example: "3GB for Groth16" in
  v1, "900MB for Groth16" in the USENIX version). Groth16 needs a circuit-specific CRS. The
  papers compare the signer-committee setup to "Ethereum's KZG trusted setup ceremony" (scale
  argument), not to the Groth16 CRS. https://bitvm.org/bitvm_bridge.pdf §8.1 ;
  https://www.usenix.org/system/files/conference/usenixsecurity26/sec26_prepub_woll.pdf §2-3, §8
- Light client in v1 ("PowPV" superblock measurement over a period such as 2000 blocks) offers
  economic, not absolute, security: "can still be attacked by non-rational adversaries with
  sufficient hashrate". https://bitvm.org/bitvm_bridge.pdf §7, §8.1

Mechanics and limitations (v1 §8.1)

- Fixed deposit amounts only; proposed mitigation: many instances of 0.5-100 BTC.
- "Operators must front BTC during peg-out", paid back after the challenge period; capital cost
  priced into the operator fee.
- Assert and Disprove "exceed the 400kB standardness rule" and must be sent directly to miners
  (e.g. MARA Slipstream).
- Dispute: "3 on-chain transactions that can be executed within 1-2 weeks"; elsewhere "a delay of
  no more than 2-3 weeks". https://bitvm.org/bitvm_bridge.pdf §1
- Happy path: Claim then PayoutOptimistic after challenge period D_B; disputed path: Challenge,
  Assert, Disprove within D_A. https://www.usenix.org/system/files/conference/usenixsecurity26/sec26_prepub_woll.pdf §4

On-chain cost of a disputed peg-out (measured on mainnet by the authors)

- 2025-06-03 full unhappy path on Bitcoin mainnet (Claim, Challenge, Assert, Disprove):
  confirmed in 42 blocks (7 h 36 min); total 14.9M sat (~$16,000 at June 2025 prices); Assert
  3.89M sat, Disprove 10.99M sat. https://www.usenix.org/system/files/conference/usenixsecurity26/sec26_prepub_woll.pdf §7
- 379 Disprove scripts span ~500 kB to 3.99 MB, mostly 2-3 MB. (same, §7)
- Collateral sizing: worst-case fee for 2-week inclusion "has rarely exceeded 50 sat/vB"; at that
  rate "a 4 MB Disprove entails roughly 2 BTC of collateral per operator". (same, §7)
- Happy path (PegOut, Claim, PayoutOptimistic): below 16.75 vkB, ~50k sat (~$53); reducible to
  534 vB (~1.6k sat) per §8. (same, §1, §7)
- Earlier estimate (Alpen, 2024-10-04): Groth16 verifier ~1.2 GB script; Assert ~4.8 MB;
  Disprove 3.5-4 MB; total operator stake = N x W x cost(Disprove).
  https://www.alpen.org/blog/state-of-snark-verification-with-bitvm2

Successor: BitVM3 (garbled circuits)

- BitVM3 paper (Linus, Alexopoulos, Aumayr, Avarikioti, Maffei, Tse; undated, cites 2026
  events): Assert 2.4 kvB (~$5), Disprove fraud proof 93 vB (370 WU); "a 3000x reduction over
  BitVM2's worst-case dispute". Off-chain cost: garbled Groth16 verifier ~41.2 GB per instance,
  288.4 GB storage for the cut-and-choose parameters, setup 3 h 24 min on 16 cores. Their
  comparison table marks Groth16-based variants "Post-quantum: no" and a "Yao-Style + STARK"
  variant (50-100 kB proof, 10 GB storage) "Post-quantum: yes". https://bitvm.org/bitvm3.pdf
  (§1, §8, Table 9)

### 1.2 Citrea Clementine

Primary sources: whitepaper (Bal, Aumayr, Iyidogan, Scaffino, Karakus, Aslan, Thyfronitis Litos;
ePrint 2025/776, received 2025-04-30) https://citrea.xyz/clementine_whitepaper.pdf and
https://eprint.iacr.org/2025/776 ; docs (undated)
https://docs.citrea.xyz/essentials/clementine-trust-minimized-bitcoin-bridge

Status

- Citrea mainnet with the Clementine bridge launched 2026-01-27.
  https://forklog.com/en/bitcoin-based-zk-rollup-citrea-launches-mainnet/
- "6 Months of Clementine" (2026-08-04): 150 BTC bridged in total over six months; peg-ins are "10
  BTC or multiples thereof"; no disputes, counts or incidents reported; a BitVM3-based redesign is
  in progress. https://www.blog.citrea.xyz/6-months-of-clementine-first-trust-minimized-bitcoin-bridge/
- Cantina audit competition Aug-Sep 2025 (scope: implementation).
  https://cantina.xyz/competitions/ce181972-2b40-4047-8ee9-89ec43527686

1. Trust model

- Roles: Operators, Watchtowers and Signers are "known, fixed sets of parties (permissioned
  set)"; "Anyone can be a Challenger or user". WP §4.
- Adversary: "controls strictly less than 50% of the total hashrate"; "existential honesty for
  Operators, Watchtowers, Challengers, and Signers". "While the Signers' existential honesty is
  required for safety of the bridge, for the bridge liveness during the peg in ... we need all
  Signers to sign"; withholding Signers "are removed from the committee after a timelock". WP §4.
- Docs restate: N-of-N Signers, one honest Signer, one honest Watchtower and one honest
  Challenger; secure while an attacker controls no more than 45% of hashrate for 2 weeks.
  https://docs.citrea.xyz/essentials/clementine-trust-minimized-bitcoin-bridge
- Light-client race: example with watchtower window t3 = 2 weeks, t7 = t3 + 1 day: failure
  probability ~0.005 at 45% adversarial hashrate, ~0.0002 at 44%, ~5e-6 at 43%. WP §9.
- **Optimistic payout weakens the key-deletion argument**: if all Signers are online they have
  ~1 hour to pay a peg-out from the vault directly; "Signers must not erase their keys, making the
  protocol secure against a non-adaptive adversary". WP §8.
- Critique (AdamISZ, Delving Bitcoin, 2026-04-28): a signer committee that keeps live keys could
  co-sign arbitrary withdrawals; "provable fraud after the fact" is not enough under N-of-N
  collusion, key theft or regulation; the set is "close to a multisig federation". Reply
  (ekrembal, Clementine lead): signers check that the batch proof is final on Bitcoin before
  signing; withdrawals are FIFO (i-th withdrawal paid from i-th deposit), so all deposits must
  be presigned by the same fixed signer set.
  https://delvingbitcoin.org/t/optimistic-payout-in-bitvm-implementations-like-citrea/2465
- Admin power in the Citrea bridge contract: the owner can change `optimisticWithdrawAmountSats`
  (default deposit minus a 240-sat anchor) via `setOptimisticWithdrawAmountSats()`.
  https://docs.citrea.xyz/developer-documentation/system-contracts/bridge
- Deployed-version gaps per docs: the Watchtower circuit omits a check that the chain contains
  `payout_tx_blockhash`; challenge-cost reimbursement is not implemented, so Challengers need
  their own capital. https://docs.citrea.xyz/essentials/clementine-trust-minimized-bitcoin-bridge
- Trusted setup: the protocol setup runs `crs <- SNARG.Setup(R_W)` and `SNARG.Setup(R_B)` (WP §7
  pseudocode); a WatchtowerChallenge carries a 128-byte Groth16 proof plus 16 bytes of total
  work (WP §6). Citrea's batch proofs are RISC Zero proofs wrapped in Groth16 (secondary:
  https://www.spark.money/research/citrea-zk-rollup-bitcoin-layer-2). RISC Zero's Groth16
  ceremony covers its STARK-verify circuit (artifacts dated 2024-04-04):
  https://dev.risczero.com/api/trusted-setup-ceremony . **UNVERIFIED:** which CRS the mainnet
  BitVM verifier uses and who generated it.
- Who can steal (our assessment from the above): all N Signers colluding (they keep keys for the
  optimistic path), or a <50%-hashrate-assumption failure, or a SNARK/CRS failure. Who can freeze:
  any single Signer stalls peg-ins until removed; peg-outs stop if no Operator fronts liquidity.

2. Unilateral exit

- None in the L2-user sense: a cBTC holder burns on Citrea and depends on an Operator (or the
  Signers' optimistic payout) to receive BTC. WP §5.1.
- Deposit refund: the depositor can reclaim after a 200-block CSV if the deposit is not moved to
  the vault. https://docs.citrea.xyz/essentials/clementine-trust-minimized-bitcoin-bridge

3. Peg-in / peg-out and capital

- Fixed denomination: "Clementine only supports 10 BTC per transaction".
  https://docs.citrea.xyz/welcome/bridge-to-citrea ; contract `depositAmount` set once at
  initialization. https://docs.citrea.xyz/developer-documentation/system-contracts/bridge
- Peg-in: MoveToVault must have 6+ confirmations before minting (mainnet light client uses 6
  confirmations). https://docs.citrea.xyz/essentials/clementine-trust-minimized-bitcoin-bridge ;
  https://docs.citrea.xyz/developer-documentation/system-contracts/bridge
- Peg-out: optimistic payout by Signers (~1 h window, WP §8); else an Operator fronts the payout
  if a Signer is offline 12 h; Operator posts KickOff, ~1.5-day challenge window, then
  NoChallenge and reimbursement. Docs (above).
- Collateral: Operator bond ~2 BTC per round, slashed entirely on one proven fraud. Docs.
  Whitepaper parameterization for 100k withdrawals: d = 2 BTC, 500 peg-outs per round,
  n_s = 42 mini-Asserts, m = 100 Watchtowers; with 330-sat connector outputs the Round setup
  would lock ~250 BTC, with 0-value outputs 2 BTC, at the cost of Round and KickOff being
  non-standard (Disprove is non-standard anyway). WP §8.
- Dispute timeline parameters t3..t9 are relative timelocks from KickOff: t5 = Challenge window
  (the docs' ~1.5 days), t3 = Watchtower challenge window (2 weeks in the WP's worked example),
  t6/t7/t8 = Assert, BlockHash and Disprove deadlines; the Operator can post a fresh blockhash
  commitment 2.1 weeks after its previous one. WP §6, §9. So an unchallenged reimbursement takes
  ~1.5 days after KickOff, a challenged one >2 weeks (our reading).
- Disputed peg-out on-chain cost: not tabulated in the WP. Citrea's v2 post gives v1 Asserts as
  1.3 MB (v2: 80 kB, also stated as ~20k vB: **CONFLICT** inside the post) and Disprove as the
  "4MB BitVM2 transaction". https://www.blog.citrea.xyz/clementine-v2-with-garbled-circuits-and-toop/ (2025-06-04)
- Clementine v2 plan (2025-06-04): garbled-circuit verifier, no operator collateral, TOOP removes
  operator prepayment; proving garbled-circuit correctness "currently takes about 14 days". Same URL.

4. Data availability

- Citrea checkpoints its state onto Bitcoin, "which guarantees both data availability and
  settlement". WP §2. Watchtowers write 144 bytes per challenge (one 80-byte OP_RETURN plus two
  32-byte P2TR keys). WP §6.

5. Throughput and fees

- Withdrawal throughput is bounded by 10 BTC denominations and operators' capital; no bridge
  fee is published (docs above). 150 BTC bridged in six months (blog above).

6. Criticism

- See AdamISZ thread above; launch commentary: "One bridge exploit would set the entire BitVM
  narrative back years". https://builtonbitcoin.beehiiv.com/p/citrea-mainnet-is-live-will-trust-minimization-actually-bring-btc-on-chain (2026-01-29)

### 1.3 Bitlayer BitVM Bridge

Status

- Mainnet launched 2025-07-16; "a built-in waiting period, typically seven days"; brokers pay
  users "within about one hour" and wait out the challenge period (front-and-reclaim); team
  "plans to establish a security committee, release audit reports ... bug bounties".
  https://www.coindesk.com/business/2025/07/16/bitlayer-s-bitvm-bridge-debuts-its-mainnet-offers-trust-minimized-bitcoin-defi
- **Discontinued** (secondary source only): announcement dated 2026-05-27; bridge-in disabled
  from 2026-05-28; holders had until 2026-06-03 to bridge YBTC back; framed as an "architecture
  rebuild", no relaunch date; bridge BTC balance held at 400.00023 BTC for 56 daily readings from
  2026-07-03. https://phemex.com/blogs/bitlayer-btr-bitcoin-bridge (updated 2026-08-27).
  **UNVERIFIED:** primary Bitlayer notice not found; a search snippet said the Security Council
  would withdraw remaining funds and burn outstanding YBTC, not confirmed on any fetched page.

1. Trust model

- Attesting/presigning committee = peg-in user + brokers + neutral members; committee "must be
  significantly larger than the number of brokers"; safe "as long as one participant deletes
  their private key"; "assumes the presence of at least one honest watcher".
  https://docs.bitlayer.org/docs/BitVMBridge/Concepts/protocol/
- **Peg-in output has a second spend path: "The Security Council's signature, used for emergency
  situation"**, alongside the Committee path for HappyTake/UnhappyTake.
  https://hackmd.io/@bitlayer/rJUnvSfRJl (Bitlayer BitVM Bridge workflow; undated). This is a
  custodial backstop: whoever holds the Security Council key(s) can move peg-in funds (our
  reading of that spend path).
- FAQ: "1-of-N security" (existential honesty); fixed peg-out denominations set at presigning;
  the non-Pro "Bridge" product mainly uses MPC swaps, which require trust in the MPC setup.
  https://docs.bitlayer.org/docs/BitVMBridge/Resources/faq/
- Audit scope excluded the ZK prover. https://hackmd.io/@bitlayer/rJUnvSfRJl
- The Bitlayer L2 chain itself (destination for some flows) is run by 21 permissioned validators;
  bitcoinlayers rates operators VeryHigh risk and notes no on-chain enforcement of state
  transitions. https://raw.githubusercontent.com/bitcoinlayers/bitcoinlayers-research/main/content/layers/bitlayer.ts

2-3. Exit, peg mechanics, capital

- No user unilateral exit; peg-out = burn YBTC, broker fronts BTC, broker reclaims after
  challenge window ("e.g., one week") or forfeits stake.
  https://docs.bitlayer.org/docs/BitVMBridge/Concepts/protocol/
- Design example (2024-07-05 post): operator collateral 2 BTC; Kickoff 2 two weeks after
  Kickoff 1; unchallenged capital return at least 2 weeks 3 days; challenged at least 4 weeks 3
  days; SNARK verifier split into ~43 sub-functions.
  https://blog.bitlayer.org/BitVM_Bridge_Becomes_Practical/
- Minting "typically takes 1-2 hours for institutional users". FAQ above.

4-6. DA, throughput, incidents

- No DA or throughput figures published on the fetched pages. Incident: shutdown above.

---

## 2. Liquid (Blockstream federation)

1. Trust model

- 15 functionaries, each holding one key "stored in their specialized HSM hardware"; peg-ins and
  peg-outs use an "11-of-15 multisig". Emergency backup keys "are held by Blockstream" and "also
  use a multisig model (but no timelocks)". Peg-in UTXOs get a 4,032-block (28-day) timelock;
  peg-out change 2,016 blocks; unrefreshed coins are refreshed after 1,008 blocks (7 days).
  Halting the multisig "would require at least five functionaries to stop operating at the same
  time". https://help.blockstream.com/liquid-network/faqs/how-does-the-liquid-federations-multisig-work.md (updated 2026-08-06)
- Emergency keys were described as "2-of-3 emergency backup keys" held "in extreme cold storage".
  https://blog.blockstream.com/patching-the-liquid-timelock-issue/ (2020-06-28)
- Block signing needs at least 2/3 of blocksigners; if 1/3 or more go offline the chain is
  "frozen until at least two-thirds" return (so 5 of 15 can halt).
  https://docs.liquid.net/docs/technical-overview (updated 2026-09-01)
- Who can steal: 11 of 15 (our reading of the threshold), or Blockstream's emergency keys after
  the timelock lapses, or a consensus bug (see Sep 2026). Who can censor/freeze: 5 of 15; peg-out
  additionally gated by PAK registration.
- No unilateral exit: "There is no way for users to withdraw their funds if the federation
  censors them." https://raw.githubusercontent.com/bitcoinlayers/bitcoinlayers-research/main/content/layers/liquid.ts
- No watchtower requirement found (absence of evidence).
- Dynamic Federations (activated 2021-10-04) put blocksigning/watchman policy and the PAK set in
  block headers. https://blog.blockstream.com/response-to-aj-towns-blog-post-about-liquid-consensus-changes/ (2021-10-28)

2-3. Peg mechanics

- Peg-in: "102 confirmations on the Bitcoin main chain", ~17 hours. Peg-out: "Only users with
  registered PAK entries can peg out"; "Typical processing time is 11 to 35 minutes, averaging ~17
  minutes per peg-out round". https://docs.liquid.net/docs/advanced-pegin-pegout (updated 2026-08-27)
- 1-minute blocks, final after 2 confirmations; PAK list update takes three days.
  https://docs.liquid.net/docs/technical-overview

4. Data availability

- Blocks are produced only by functionaries; Confidential Transactions hide amounts and assets.
  https://docs.liquid.net/docs/technical-overview . bitcoinlayers: "Full nodes must connect to the
  network via permissioned entities" (**CONFLICT** with Blockstream docs that anyone can run
  elementsd). liquid.ts URL above.

5. Throughput and fees

- Max block weight 4 vMB; typical tx 1,625-2,500 vB; 400-600 tx/block; ~7-10 TPS.
  https://help.blockstream.com/liquid-network/faqs/what-is-the-transaction-capacity-of-liquid.md (updated 2026-08-06)
- Minimum fee 0.1 sat/vB. https://docs.liquid.net/docs/liquid-features-and-benefits (updated 2026-06-23)

6. Incidents and criticism

- 2020 timelock bug: HSM and functionary timelock parameters were inconsistent; an 870 BTC UTXO's
  timelock "expired for 40 minutes"; emergency recovery became possible after 7 instead of 14
  days of inactivity. https://blog.blockstream.com/patching-the-liquid-timelock-issue/ (2020-06-28)
- 2021 DynaFed activation outage, ~22 hours (witness size limit 1416 in consensus vs 1325 in
  functionary software). https://blog.blockstream.com/response-to-aj-towns-blog-post-about-liquid-consensus-changes/
- **2026-09-06 inflation exploit**: a rangeproof-cache key collision ("Bug B", from the fix of a
  2018 "Bug A") let a transaction mint ~4,000 unbacked LBTC (block 4,050,336); it was pegged out
  through SideSwap's PAK, releasing 3,996.02 BTC; reserve fell from ~4,205 to 197 BTC; "no key was
  compromised"; SideSwap kept its peg-out key online contrary to the Federation Charter; attacker
  returned 3,400 BTC on 2026-09-07; "Approximately 602 BTC remain outstanding"; recovery used a
  reorganization; peg-outs remained disabled as of the 2026-09-17 update; fix in Elements v23.3.4
  (PR #1600). https://blog.blockstream.com/liquid-network-security-incident-assessment/ (2026-09-23)
  Peg-outs still down, no restart date, as of 2026-09-29:
  https://crypto.news/when-will-liquid-network-restore-bitcoin-peg-outs/
  Relevance: an 11-of-15 HSM federation signed a peg-out that its own consensus considered valid;
  multisig custody did not protect against a validation bug.
- bitcoinlayers: custody and operators VeryHigh risk; "The members of the federation have not
  been disclosed." liquid.ts URL above.

---

## 3. Ark (Arkade by Ark Labs; bark/captaind by Second)

1. Trust model

- Server cannot take custody: users "can always claim their bitcoin on-chain without depending on
  the Ark server"; out-of-round payments rely on "the sender and Ark server not colluding to
  double-spend". https://ark-protocol.org/
- clArk (covenant-less): all leaf owners presign the tree "using an all-of-all signature scheme";
  it is "a secure pseudo-covenant as long as at least one user in the entire group commits to
  deleting their key". https://ark-protocol.org/intro/clark/index.html
- Arkoor chains: receiver relies on "any one of the sending parties in the chain not colluding";
  a double-spend leaves cryptographic proof of server misbehaviour.
  https://ark-protocol.org/intro/oor/index.html ; Second: longer chains "increase exit costs and
  expand the trust surface area". https://second.tech/docs/learn/payments.md
- Arkade preconfirmations: "you're relying on the operator not to cosign a conflicting
  transaction"; operator "cannot steal funds or prevent withdrawals".
  https://docs.arkadeos.com/primer.md . Arkade's signer runs in a TEE; a compromised signer could
  "sign conflicting ownership claims". https://docs.arkadeos.com/learn/core-concepts/security-and-trust-model.md
- Liveness: if the operator is offline "Users can't perform new transactions".
  https://docs.arkadeos.com/learn/faq/what-if-the-operator-disappears-or-acts-maliciously.md
  Users "must take action during the expiry window to maintain unilateral exit rights"
  (delegates/watchtowers possible). https://docs.arkadeos.com/learn/core-concepts/vtxo-lifecycle-and-liveness.md
- After expiry, recovery only "with the server's cooperation"; the server sweeps the root.
  https://second.tech/docs/learn/lifetime.md . Delegated refresh currently trusts the server
  ("the only cosigner is the server itself"). https://second.tech/blog/hark-explained/ (2026-02-12)
- Trusted setup: none mentioned in any source (pre-signed transactions plus key deletion).

2. Unilateral exit

- Second: quad trees; exit = 1 tx + one per branch layer (4 users: 2 txs; 16: 3; 64: 4; 256: 5);
  leaves use `<144> OP_CHECKSEQUENCEVERIFY`; root/branches use an absolute expiry CLTV; each
  arkoor hop adds one transaction. https://second.tech/docs/learn/vtxo.md
- Second expiry: "28 day lifetime" for boards and refreshes; 1-3 days for Lightning-receive VTXOs;
  server-configurable. https://second.tech/docs/learn/lifetime.md
- Arkade mainnet server (live JSON): `unilateralExitDelay` 605184 s (~7.0 days, our arithmetic),
  `boardingExitDelay` 7776256 s (~90 days), `vtxoMinAmount`/`dust` 330 sat, `vtxoMaxAmount`
  50,000,000 sat, version v0.9.21; VTXO tree expiry not exposed. https://arkade.computer/v1/info
  (operator URL listed at https://docs.arkadeos.com/wallets/v0.3/resources.md)
- arkd source defaults: tree expiry 604672 s ("7 days"), exit delay 86400 s, max 128 participants
  per round, default tx builder "covenantless".
  https://raw.githubusercontent.com/arkade-os/arkd/master/internal/config/config.go
- Cost: "O(log n) transactions of roughly 150 vB" per exit, ~200 vB per batch commitment
  (Ark Labs co-authored paper, 2026-05-20). https://arxiv.org/abs/2605.20952 . No vendor-published
  minimum exitable balance; both warn small VTXOs can be uneconomic and "Mass exits may face high
  onchain transaction cost". https://docs.arkadeos.com/learn/faq/what-if-the-operator-disappears-or-acts-maliciously.md
- Rough exit size (our arithmetic from the 150 vB figure): a 256-user Second tree is 5 txs,
  ~750 vB plus CPFP/anchor spends, before arkoor hops.

3. Boarding, offboarding, liquidity, fees

- Second boarding: co-signed funding tx plus presigned exit; usable after 6 confirmations; no
  server liquidity. https://second.tech/docs/learn/board.md . Offboard: one on-chain tx, needs
  server cooperation. https://second.tech/docs/learn/offboard.md
- Liquidity: server fronts funds until old VTXOs expire; cost = amount x (expiry_delta/365) x
  rate (example: 100k sat, 5 days left, 5% gives ~68 sat + ~5 sat on-chain, ~0.07%).
  https://second.tech/docs/learn/liquidity.md
- Second fees: Ark payments 0%; refresh 0% under 2 days to expiry, then 0.2-0.5%; Lightning and
  on-chain sends 0.2-0.5%. https://second.tech/pricing
- Rounds: hourly, "roughly every six blocks". https://second.tech/docs/learn/rounds.md

4. Data availability

- "Possessing the presigned transactions is what guarantees your ability to exit."
  https://docs.arkadeos.com/learn/core-concepts/security-and-trust-model.md ; Second: users hold the
  full presigned path. https://second.tech/docs/learn/vtxo.md

5. Launches and throughput

- Arkade public beta on mainnet 2025-10-21. https://www.theblock.co/post/375271/ark-labs-arkade-public-beta-layer-2-bitcoin
- bark on mainnet 2026-06-09. https://second.tech/blog/bark-now-on-bitcoin-mainnet/
- No TPS or users-per-round figures published (none found).

6. Variants, incidents, criticism

- Erk (CTV+CSFS: no round interactivity, offline refresh) and hArk (CTV) proposed 2025-04-15;
  clArk "needs an extra phase where all clients sign their branch".
  https://delvingbitcoin.org/t/evolving-the-ark-protocol-using-ctv-and-csfs/1602
- Shipped hArk is covenant-less (hash-lock forfeits). https://second.tech/blog/hark-explained/ ;
  https://bitcoinops.org/en/newsletters/2026/02/20/
- CTV would remove ~900 lines and one of three round steps (Roose).
  https://bitcoinops.org/en/newsletters/2025/04/04/
- Paper found "two attacks affecting the testnet implementation", fixed for mainnet.
  https://arxiv.org/abs/2605.20952
- Second exploit (secondary reporting of Second's statements, 2026-10-08): boarding-flow bug let
  an attacker register boards with only his own signatures, exit them and also spend the same
  VTXOs via Lightning; Second lost 0.75 BTC of its own funds; "no user funds were affected".
  https://news.bitcoin.com/hackers-attack-another-bitcoin-project-as-arks-second-exploited
- bitcoinlayers: Arkade and Second "Under Review", no ratings.
  https://www.bitcoinlayers.org/layers/arkade ; https://www.bitcoinlayers.org/layers/second

---

## 4. Spark (Lightspark)

1. Trust model

- **CONFLICT** on operator count: two (Lightspark, Flashnet) per
  https://www.bitcoinlayers.org/layers/spark and
  https://www.spark.money/research/what-is-spark-bitcoin-layer-2 (2026-01-05); three founding
  operators (Lightspark, Flashnet, Breez) per https://docs.spark.money/learn/faq . The mainnet SDK
  config lists three operator endpoints with threshold 2 and Lightspark as coordinator.
  https://raw.githubusercontent.com/buildonspark/spark/main/sdks/js/packages/spark-sdk/src/services/wallet-config.ts
- Threshold formula t = floor((n+2)/2), "majority, not 1-of-n".
  https://docs.spark.money/learn/tokens/core-concepts
- FROST t-of-n with DKG; user key added on top so the user takes part in every signature.
  https://docs.spark.money/learn/frost-signing
- Moment-in-time trust: safe "as long as at least one (or a configurable threshold)" of operators
  is honest during a transfer and deletes its key afterwards. https://docs.spark.money/learn/trust-model
  Spark concedes "operators cannot cryptographically prove key deletion".
  https://www.spark.money/research/what-is-spark-bitcoin-layer-2
- Who can steal (our assessment): with 2-of-3, two operators that kept old shares plus a prior
  owner. bitcoinlayers: a retaining operator "can collude with a previous owner and double
  spend" (Finality: Very High risk). https://www.bitcoinlayers.org/layers/spark
- Liveness/censorship: if operators lose liveness Spark "will not be able to continue" (exits
  still work). https://docs.spark.money/learn/limitations ; operators can "delay transactions by
  refusing to sign". https://docs.spark.money/learn/tokens/core-concepts
- Watchtower: the current owner must answer an old-state broadcast; delegable because the
  "watchtower holds no toxic data". https://docs.spark.money/learn/limitations ;
  https://www.bitcoinlayers.org/layers/spark
- Trusted setup: none (DKG); no explicit statement found.

2. Unilateral exit

- Broadcast presigned branch txs root to leaf, wait for relative timelock, broadcast exit tx.
  https://docs.spark.money/learn/withdrawals . Beta; one session; needs Bitcoin Core v29
  (ephemeral anchors); "Only exit leaves > 16,348 sats".
  https://docs.spark.money/wallets/unilateral-exit
- Code: `INITIAL_TIMELOCK = 2000`, `TIME_LOCK_INTERVAL = 100`; renewal flagged below 200 and
  refresh at 100 or below; v3 txs with P2A anchor.
  https://raw.githubusercontent.com/buildonspark/spark/main/sdks/js/packages/spark-sdk/src/utils/transaction.ts
  (our arithmetic: ~18 transfers before a forced refresh)
- Mainnet exit case study (Blink, 2026-07-13): 100,000-sat wallet in 22 leaves, 253 packages at
  1 sat/vB; only 4 leaves (90,112 sat) economical; 18 dust leaves (9,888 sat) abandoned, each would
  cost ~2,100-4,600 sat to exit; ~9,400 sat fees to recover ~90,100 sat; fresh leaves ~2,000 blocks,
  renewed ones 1,400 blocks (~10 days); TRUC allows one level per block; recovery needed a bundle
  captured while operators were online. https://blink.sv/blog/case-study-spark-unilateral-exit-on-bitcoin-mainnet

3. Deposits, withdrawals, fees

- Deposit: user and operators presign branch and exit txs before broadcast.
  https://docs.spark.money/learn/deposits ; default 3 L1 confirmations.
  https://docs.spark.money/wallets/deposit-from-l1
- Cooperative exit fee 250 x sat/vB + 750 sat; Spark-to-Spark free; Spark to Lightning 0.25% +
  routing; Lightning to Spark 0.15%. https://docs.spark.money/wallets/estimate-fees.md
- "Lightspark provides liquidity for deposits and withdrawals." https://docs.spark.money/learn/faq

4. Data availability

- User and operators store the signed transactions. https://docs.spark.money/learn/deposits ;
  not recoverable from seed alone once operators are gone (Blink, above).

5. Launch, throughput

- Announced 2024-10-25. https://www.lightspark.com/news/spark/introducing-spark ; FAQ still says
  "beta mainnet", "highly experimental". https://docs.spark.money/learn/faq ; unilateral exit added
  2025-07-28 (existing users had to redeposit). https://www.spark.money/news/unilateral-exit
- No published TPS figures found.

6. Criticism

- bitcoinlayers: Very High risk for operators and finality.
  https://www.bitcoinlayers.org/layers/spark ; Blink: "Not trustless, and we do not claim it is"
  (Blink URL above); statechains lack provable finality (2026-01-26).
  https://januszgrze.substack.com/p/are-statechains-self-custodial
- No outages or security disclosures found.

---

## 5. Ethereum rollups: based sequencing and forced inclusion

- Based rollup: "sequencing is driven by the base L1"; same liveness as L1, no escape hatch
  needed, MEV goes to L1; drawbacks: no MEV income, constrained sequencing. Justin Drake,
  2023-03-10. https://ethresear.ch/t/based-rollups-superpowers-from-l1-sequencing/15016
- Taiko: "L1 validators are the sequencers", but proposing is currently "gated by the
  preconfirmation whitelist", with `saveForcedInclusion` as backstop.
  https://docs.taiko.xyz/protocol/based-rollups
- Arbitrum: delayed inbox plus `forceInclusion`; "`delayBlocks` is a constant currently set to 24
  hours"; with BoLD's delay buffer the window is "the lesser of `delayBuffer` and `delayBlocks`".
  https://docs.arbitrum.io/how-arbitrum-works/deep-dives/sequencer . Defaults (also on Arbitrum
  One): delayBlocks 5760, delaySeconds 86400, futureBlocks 12, futureSeconds 3600.
  https://docs.arbitrum.io/launch-arbitrum-chain/chain-config/additional-configuration-parameters
  (our arithmetic: 5760 x 12 s = 19.2 h; delaySeconds = 24 h). L2BEAT: forced txs "up to a 1d
  delay", Stage 1, Security Council 9/12. https://l2beat.com/scaling/projects/arbitrum
- OP Stack: sequencing window 3,600 L1 blocks ("12 hours ... assuming 12 second L1 blocktime").
  https://specs.optimism.io/protocol/configurability.html ; deposits via `OptimismPortal` are
  normally "included within 30 minutes"; forced inclusion after the 12-hour window.
  https://docs.optimism.io/stack/transactions/forced-transaction
- ZKsync Priority Mode (ZIP-16, 2026-07-06): after `PRIORITY_EXPIRATION = 4 days` anyone can
  activate priority mode and settle priority-queue batches permissionlessly.
  https://forum.zknation.io/t/zip-16-zksync-v31-upgrade/1033

## 6. L2BEAT Stages

Canonical text: https://forum.l2beat.com/t/the-stages-framework/291 (latest changelog 2026-04-30)

- Stage 0: self-identifies as rollup, state roots and DA on L1, state-reconstruction software,
  a proof system; fraud proofs must allow "a minimum of 5 external actors" (moved from Stage 1
  on 2025-06-20).
- Stage 1: Security Council "at least 8 participants" with "75% consensus threshold"; "Upgrades
  initiated by entities outside of the Security Council are allowed if they provide at least a 5
  days exit window"; challenge period "5 days or greater" (reduced from 7d on 2026-04-30).
  **CONFLICT:** https://l2beat.com/stages (last updated 2025-07-23) and
  https://l2beat.com/glossary still say 7 days.
- Stage 1 guiding principle (applied 2025-07-31): the only way to block L2-to-L1 messages
  indefinitely, apart from bugs, is compromising >=75% of the Security Council; requires forced
  transactions or a Security Council minority (<25%) as an alternative.
  https://forum.l2beat.com/t/stages-update-a-high-level-guiding-principle-for-stage-1/338
- Stage 2: permissionless fraud proofs; "at least 30 days to exit the system in case of unwanted
  upgrades"; Security Council limited to adjudicable on-chain bugs. (framework URL above)
- Proposed "walkaway test" (2025-12-19; status unclear): Stage 1 must hold "even if the Security
  Council is permanently inactive".
  https://forum.l2beat.com/t/stage-1-requirements-update-security-council-walkaway-test/412
- New Stage 1 proving-system rules proposed 2026-02-16: no red trusted setups, published prover
  sources, reproducible verifiers. https://forum.l2beat.com/t/new-stage-1-requirements-for-l2-proving-systems/413
- Recategorization (effective 2025-06-19): a rollup "must possess a fully functional proof
  system"; others are "Other". https://forum.l2beat.com/t/the-recategorization/377
- Bitcoin L2s: no L2BEAT assessment of BitVM bridges found; BOB is "Type: Other", "not even a
  Stage 0 project". https://l2beat.com/scaling/projects/bob . Bitcoin Layers uses four risk
  sections (BTC Custody, Data Availability, Network Operators, Finality Guarantees), no stages.
  https://www.bitcoinlayers.org/methodology

---

## 7. Mapping to BRIEF §2 (our assessment, from the facts above)

| Property | Clementine | Bitlayer | Liquid | Ark | Spark |
|---|---|---|---|---|---|
| Safety (no party/coalition can take or freeze beyond bounded delay) | No: N-of-N signers keep keys (optimistic payout); peg-in freeze by one signer until timelock; hashrate and CRS assumptions | No: Security Council path; shut down by operator | No: 11-of-15; emergency keys; bug drained reserve | Mostly: server cannot steal if user refreshes/exits in time; arkoor adds sender-or-server trust | No: operator threshold + prior owner can steal |
| Unilateral exit, bounded time and cost | No | No | No | Yes, ~1 day CSV (Second) to ~7 days (Arkade) plus log4(n) txs; must act before 28-day (Second) expiry | Yes, up to ~2,000 blocks; >16,348 sat leaves only (docs); 22-leaf wallet lost ~10% to dust at 1 sat/vB |
| DA from Bitcoin + seed | Rollup DA on Bitcoin; bridge needs no user data | n/a | No (federation chain) | No: user must hold presigned txs | No: recovery bundle needed |
| No trusted setup | No (Groth16) | No (Groth16) | n/a (trusted federation) | Yes | Yes |

Rollup analogues: forced inclusion after 24 h (Arbitrum) or 12 h (OP Stack); L2BEAT Stage 1
needs a >=5-day (forum) or >=7-day (site) exit window for non-Security-Council upgrades, Stage 2
>=30 days. None of the Bitcoin systems above has an L1-enforced forced-inclusion path for L2
transactions; Ark and Spark have unilateral exits instead.

---

## Sources (all accessed 2026-10-12)

| Source | Publication / update date |
|---|---|
| https://bitvm.org/bitvm_bridge.pdf | undated (v1 BitVM2 paper) |
| https://eprint.iacr.org/2025/1158 | 2025-06-18, rev. 2026-03-04 |
| https://www.usenix.org/system/files/conference/usenixsecurity26/sec26_prepub_woll.pdf | USENIX Sec 2026 prepub |
| https://bitvm.org/bitvm3.pdf | undated (cites 2026 events) |
| https://www.alpen.org/blog/state-of-snark-verification-with-bitvm2 | 2024-10-04 |
| https://citrea.xyz/clementine_whitepaper.pdf ; https://eprint.iacr.org/2025/776 | 2025-04-30, rev. 2025-05-02 |
| https://docs.citrea.xyz/essentials/clementine-trust-minimized-bitcoin-bridge | undated |
| https://docs.citrea.xyz/developer-documentation/system-contracts/bridge | undated |
| https://docs.citrea.xyz/welcome/bridge-to-citrea | undated |
| https://www.blog.citrea.xyz/6-months-of-clementine-first-trust-minimized-bitcoin-bridge/ | 2026-08-04 |
| https://www.blog.citrea.xyz/clementine-v2-with-garbled-circuits-and-toop/ | 2025-06-04 |
| https://forklog.com/en/bitcoin-based-zk-rollup-citrea-launches-mainnet/ | 2026-01-27 |
| https://delvingbitcoin.org/t/optimistic-payout-in-bitvm-implementations-like-citrea/2465 | 2026-04-28 |
| https://builtonbitcoin.beehiiv.com/p/citrea-mainnet-is-live-will-trust-minimization-actually-bring-btc-on-chain | 2026-01-29 |
| https://cantina.xyz/competitions/ce181972-2b40-4047-8ee9-89ec43527686 | Aug-Sep 2025 |
| https://www.spark.money/research/citrea-zk-rollup-bitcoin-layer-2 | undated (secondary) |
| https://dev.risczero.com/api/trusted-setup-ceremony | artifacts dated 2024-04-04 |
| https://www.coindesk.com/business/2025/07/16/bitlayer-s-bitvm-bridge-debuts-its-mainnet-offers-trust-minimized-bitcoin-defi | 2025-07-16 |
| https://phemex.com/blogs/bitlayer-btr-bitcoin-bridge | updated 2026-08-27 (secondary) |
| https://docs.bitlayer.org/docs/BitVMBridge/Concepts/protocol/ | undated |
| https://docs.bitlayer.org/docs/BitVMBridge/Resources/faq/ | undated |
| https://hackmd.io/@bitlayer/rJUnvSfRJl | undated |
| https://blog.bitlayer.org/BitVM_Bridge_Becomes_Practical/ | 2024-07-05 (upd. 2024-07-23) |
| https://raw.githubusercontent.com/bitcoinlayers/bitcoinlayers-research/main/content/layers/bitlayer.ts | undated |
| https://help.blockstream.com/liquid-network/faqs/how-does-the-liquid-federations-multisig-work.md | 2026-08-06 |
| https://help.blockstream.com/liquid-network/faqs/what-is-the-transaction-capacity-of-liquid.md | 2026-08-06 |
| https://docs.liquid.net/docs/technical-overview | 2026-09-01 |
| https://docs.liquid.net/docs/advanced-pegin-pegout | 2026-08-27 |
| https://docs.liquid.net/docs/liquid-features-and-benefits | 2026-06-23 |
| https://blog.blockstream.com/patching-the-liquid-timelock-issue/ | 2020-06-28 |
| https://blog.blockstream.com/response-to-aj-towns-blog-post-about-liquid-consensus-changes/ | 2021-10-28 |
| https://blog.blockstream.com/liquid-network-security-incident-assessment/ | 2026-09-23 |
| https://crypto.news/when-will-liquid-network-restore-bitcoin-peg-outs/ | 2026-09-29 |
| https://raw.githubusercontent.com/bitcoinlayers/bitcoinlayers-research/main/content/layers/liquid.ts | undated |
| https://ark-protocol.org/ ; /intro/clark/index.html ; /intro/oor/index.html | undated |
| https://docs.arkadeos.com/primer.md and linked /learn pages | undated |
| https://arkade.computer/v1/info | live, read 2026-10-12 |
| https://raw.githubusercontent.com/arkade-os/arkd/master/internal/config/config.go | master @ 2026-10-12 |
| https://second.tech/docs/learn/{vtxo,lifetime,payments,board,offboard,liquidity,rounds,exit}.md | undated |
| https://second.tech/pricing | undated |
| https://second.tech/blog/hark-explained/ | 2026-02-12 |
| https://second.tech/blog/bark-now-on-bitcoin-mainnet/ | 2026-06-09 |
| https://www.theblock.co/post/375271/ark-labs-arkade-public-beta-layer-2-bitcoin | 2025-10-21 |
| https://arxiv.org/abs/2605.20952 | 2026-05-20 |
| https://delvingbitcoin.org/t/evolving-the-ark-protocol-using-ctv-and-csfs/1602 | 2025-04-15 |
| https://bitcoinops.org/en/newsletters/2025/04/04/ ; /2026/02/20/ | as dated |
| https://news.bitcoin.com/hackers-attack-another-bitcoin-project-as-arks-second-exploited | 2026-10-08 (secondary) |
| https://www.bitcoinlayers.org/layers/spark ; /arkade ; /second ; /methodology | undated |
| https://docs.spark.money/learn/{faq,trust-model,frost-signing,limitations,withdrawals,deposits,lightning,tokens/core-concepts} | undated |
| https://docs.spark.money/wallets/{unilateral-exit,deposit-from-l1,estimate-fees.md} | undated |
| https://raw.githubusercontent.com/buildonspark/spark/main/sdks/js/packages/spark-sdk/src/services/wallet-config.ts and .../utils/transaction.ts | main @ 2026-10-12 |
| https://www.spark.money/research/what-is-spark-bitcoin-layer-2 | 2026-01-05 |
| https://www.spark.money/news/unilateral-exit | 2025-07-28 |
| https://www.lightspark.com/news/spark/introducing-spark | 2024-10-25 |
| https://blink.sv/blog/case-study-spark-unilateral-exit-on-bitcoin-mainnet | 2026-07-13 |
| https://januszgrze.substack.com/p/are-statechains-self-custodial | 2026-01-26 |
| https://ethresear.ch/t/based-rollups-superpowers-from-l1-sequencing/15016 | 2023-03-10 |
| https://docs.taiko.xyz/protocol/based-rollups | undated |
| https://docs.arbitrum.io/how-arbitrum-works/deep-dives/sequencer | undated |
| https://docs.arbitrum.io/launch-arbitrum-chain/chain-config/additional-configuration-parameters | undated |
| https://l2beat.com/scaling/projects/arbitrum ; /bob | live |
| https://specs.optimism.io/protocol/configurability.html | undated |
| https://docs.optimism.io/stack/transactions/forced-transaction | undated |
| https://forum.zknation.io/t/zip-16-zksync-v31-upgrade/1033 | 2026-07-06 |
| https://forum.l2beat.com/t/the-stages-framework/291 | 2024-06-06, changelog to 2026-04-30 |
| https://l2beat.com/stages ; https://l2beat.com/glossary | stages page 2025-07-23 |
| https://forum.l2beat.com/t/stages-update-a-high-level-guiding-principle-for-stage-1/338 | 2025-01-29 |
| https://forum.l2beat.com/t/stage-1-requirements-update-security-council-walkaway-test/412 | 2025-12-19 |
| https://forum.l2beat.com/t/new-stage-1-requirements-for-l2-proving-systems/413 | 2026-02-16 |
| https://forum.l2beat.com/t/the-recategorization/377 | effective 2025-06-19 |
