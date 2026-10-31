# Shielded CSV as a module of the peg

Branch `shielded-csv`, from `scale` at fe05494. Shielded CSV (Nick, Eagen and Linus, ePrint 2025/068) as a side
system of the trustless BTC peg. "Glasscoins" (glasscoins.com, GitHub org glasscoins) has only a landing page and no
spec, so this follows the paper.

Labels: **measured** (run here, command in "Reproduce"), **estimated** (our arithmetic, formula given), **cited**
(source given). Sizes are in WU; on-chain data sits in the settlement witness, so one byte is one WU. The numbers
are in `measurements/shielded_csv_spikes.json`.

Phase 0 (research and measurements before any module code) is the first part; "Phase 1: the module as built"
describes the code and its measurements.

## Summary of the decisions

| # | Question | Decision |
|---|---|---|
| 1, 2 | Client proof system | RISC Zero client steps (option 1a). A payment step (previous state and one received coin) proves end to end in **15.5 s on Metal and 46.7 s on the CPU** (*measured*, M4 Pro), under the 60 s bar on both. The step as built (Phase 1) is 2^18 cycles: 16.5 s on Metal, 52.1 s on 10 CPU threads. Plonky2 verification in the guest would cost ≈ 340M cycles per burn (*estimated* from 113,700 measured cycles per Poseidon permutation), 34 times the 10M bar |
| 3 | Nullifier encoding | A 16-byte key id H(P)[:16] and a 32-byte hash commitment c to the transaction: **48 WU per payment**, against 64 for the paper's (P, R) and 64 + 32/n with the aggregate s. The guest checks each BIP 340 signature, so neither R nor s is published |
| 4 | Accumulator | The indexed nullifier tree of `privacy`'s notes.rs (first occurrence at insert, membership against any later root), plus an append-only log of past roots (IsPrefix and DistinctElement by index). No RFC-6962 log |
| 5 | Forced peg-out | Option (i) without a new framework leaf: the request is created by the verifier transaction V that certifies the step receipt (its change output), or by a transaction that spends one of V's outputs. The guest checks that chain of transactions deterministically. Forced nullifier publication is a second request kind |
| 6 | Publisher fee | Nick's two-step fee: the init step debits the fee and outputs a fee label; the operator spends it directly in its own next step. The fee address of every nullifier a settlement inserts is that settlement's beneficiary |
| 7 | Rescue | One rescuer batches: users hand it (nullifier, burn receipt); one `rescue` or `rescue_shared` per block pays them all |
| 8 | Privacy | The operator sees nullifiers, deposits and withdrawals. Leaks: hand-off timing, peg-in and peg-out amounts and timing, the link from a burn to its own nullifier |
| 9 | zk-coins compatibility | Not possible: their accumulator is every inscription on L1, ours only the bridge's settlement data |

## Frame: what the framework fixes (checked in the code at fe05494)

- Config 177 B, `bid = H(config)`; the module byte (`C_D`) and the image ID are fixed at genesis.
- Head state `bid ‖ root ‖ seq`; the root is opaque to Script. `fstate` is exactly 65 B (`bid ‖ root ‖ module byte`).
  `F_ROOT` covers the module's own leaves plus `[rescue, rescue_shared]` (`covenants.use_verifier`).
- Deposit record 100 B: `bid ‖ recipient(32) ‖ refund_pk ‖ R`. The guest sees `outpoint ‖ amount ‖ dep`.
- Request record: `req[0:32] = bid`, `req[32:64]` the refund key, `req[76] = dest_len ≤ 34`,
  `req[77:77+dest_len]` the destination; bytes after 110 are the module's; `REQ_LEN` per module
  (`covenants.use_module`). A request with a bond of at least `REQ_MIN = 5,000` sat can force a freeze K blocks
  after it confirms, so the guest must honour or deterministically reject every request it spends.
- Journal `pi = H(bid ‖ H(T_rest))`; payouts standard and at least 330 sat; the DA blob is one witness item. A
  rescue has `seq = ffffffff` and `dep_hash = req_hash = H("")`.
- Receipts are succinct under the pinned stock control root (RISC Zero v3.0.6). `env::verify` only consumes a valid
  receipt; it can never show that a receipt is invalid.

## The protocol on the peg, in one page

The bridge (operator) is the only publisher. The settlement guest sees nothing of Bitcoin but its inputs, so the
only nullifiers that count are those in a settlement's DA and those in forced requests it processes.

**The module root** (the head's 32-byte root) commits to five structures, all tagged SHA-256, depth 32:

| Part | Kind | Leaves |
|---|---|---|
| Nullifier tree | indexed (sorted linked list, as notes.rs) | `id ‖ next ‖ next_idx ‖ c ‖ f`: key id, the next larger id and its index, the transaction commitment, the fee address |
| Root log | append-only | the module's earlier roots, in order (the paper's list of past accumulator values) |
| Mint tree | append-only | `outpoint ‖ amount ‖ address` per collected deposit |
| Burn set | indexed | the on-chain id of every coin the bridge has paid out |
| Counters | in the root | epoch (number of transitions), leaf counts |

`root = H("…/root", bid ‖ epoch ‖ nf_root ‖ nf_count ‖ log_root ‖ mint_root ‖ mint_count ‖ burn_root ‖ burn_count)`.
Every root is in the next root's log, so a root names its whole history (by collision resistance) and its index.

**A coin** carries an accumulator value, a root of this bridge. A receiver checks it against the roots it rebuilt
from the chain, and the peg guest against its own root log. This is the paper's `accept_payment`.

**Peg-in.** The deposit's recipient is the receiver's address (a hiding commitment to its account ID). The
settlement records `outpoint ‖ amount ‖ address` in the mint tree. The receiver's first step proves the mint
record's inclusion against a past root and spends it like a coin.

**A payment.** The sender proves one init step (below) before publication and hands the operator the nullifier
`(P, sig, c)` and the fee label. The settlement inserts `id = H(P)[:16] ↦ (c, f)` if `id` is new and the signature
verifies. The receiver gets the init receipt and its coin label off-chain, waits for the settlement's
confirmations, and checks natively that `id ↦ c` is in the tree. When it spends the coin, its own init step checks
the same membership (the paper's finalize, done inside the next step).

**Peg-out.** A burn is a payment to `address = H("…/burn", bid ‖ dest)`, which no account can open. The settlement
guest verifies the burn's init receipt with `env::verify`, checks the nullifier and the root log as a receiver
would, inserts the coin's on-chain id into the burn set and adds `(amount, dest)` to `wd_hash`.

**After a freeze** exits go through `rescue` and `rescue_shared` only (users bring their burn receipts; no Script
exit).

## 1. Spike A: one client step in RISC Zero (measured)

The spike guest (`methods/guest/src/bin/csv_spike_step.rs`) has the shape of a payment's init step:
- it takes its own image ID as input (a guest cannot embed it), calls `env::verify(id, H(id ‖ out_root))` for each
  previous step, and commits `journal = H(id ‖ out_root)`. A verifier checks the receipt under the step image and
  that the journal names that image, so by induction every earlier step ran the same program;
- it hashes 320 tree nodes the way the module will (a cached tag midstate, one aligned buffer, two compressions per
  node): the label paths, the nullifier membership and root-log prefix paths of the inputs and the spent-set insert
  of one received coin (§4; ≈ 9 paths of 32);
- `s1x` adds a BIP 340 check, to price the paper's sign-to-contract opening (one of its two scalar multiplications).

The host (`host/src/bin/csv_spike.rs`) runs it end to end: execute, prove the segment, lift, `resolve` each
assumption with the previous step's succinct receipt, verify natively. Apple M4 Pro, one run each:

| Step | Assumptions | Cycles (segment) | Prover | Segment | Lift | Resolves | **Total** | Peak memory |
|---|---:|---:|---|---:|---:|---:|---:|---:|
| s0 (new account, from a mint) | 0 | 191,533 (2^18) | CPU | 19.1 s | 9.5 s | — | **28.7 s** | 2.47 GB |
| | | | Metal | 7.7 s | 2.4 s | — | **10.1 s** | 2.60 GB |
| **s1 (a payment: previous state + 1 coin)** | 2 | 209,905 (2^18) | CPU | 18.6 s | 9.2 s | 9.4 + 9.4 s | **46.7 s** | 2.47 GB |
| | | | Metal | 7.5 s | 2.5 s | 2.6 + 2.8 s | **15.5 s** | 2.61 GB |
| s2 (previous state only) | 1 | 200,792 (2^18) | CPU | 18.8 s | 9.2 s | 9.5 s | **37.6 s** | 2.46 GB |
| | | | Metal | 7.7 s | 2.5 s | 2.6 s | **12.8 s** | 2.61 GB |
| s1x (s1 with a BIP 340 check) | 2 | 484,993 (2^20) | CPU | 78.7 s | 9.4 s | 9.5 + 9.7 s | **107.3 s** | 9.74 GB |
| | | | Metal | 33.4 s | 2.5 s | 2.6 + 2.7 s | **41.2 s** | 10.0 GB |

All *measured*. CPU is the stock RISC Zero v3.0.6 prover (`RISC0_SKIP_METAL=1`). Metal is the same host source built
against branch `metal`'s prover fork in a scratch workspace (Metal proving stays off `scale`); its receipts verify
under the same image ID, `356029ea…3144`. The machine was shared with other sessions' builds during the run, so the
times are upper bounds.

- **The receipt is 222,668 B** (seal; 223,206 B serialized), whatever the step: a client ships one per coin.
- `env::verify` costs ≈ 9,200 cycles in the guest; its price is the `resolve` at proving time, ≈ 9.5 s on the CPU,
  the same as a lift. A step with k inputs costs ≈ 28 + 9.5·k s on the CPU and ≈ 10 + 2.7·k s on Metal.
- A tree node costs ≈ 580 cycles with the aligned hash (≈ 1,460 through `bridge_core::sha`'s unaligned path).
- The sign-to-contract opening would push a payment from 2^18 to 2^19 cycles (≈ +20 s CPU, *estimated*: half of
  s1x's 275k-cycle check); the hash commitment of §3 avoids it.

**Decision for Q1: option 1a.** A payment step proves in 15.5 s on Metal and 46.7 s on the CPU, under the 60 s bar
on both, with every step a RISC Zero receipt under one image. The settlement guest then verifies a burn's step with
one `env::verify` (≈ 9,200 cycles, one resolve of ≈ 2.7 s Metal or 9.5 s CPU for the bridge), and a forced burn is
certified by the shared verifier V like any other receipt (§5). The cost a client pays is the receipt it hands to
the payee, 222,668 B off chain per coin; on chain a payment is only its nullifier (§3). A step stays near 2^18 cycles
as long as it avoids an in-guest scalar multiplication: the nullifier signature is checked by the settlement guest,
not the step (§3), and the sign-to-contract opening is replaced by a hash commitment.

## 2. Spike B: Plonky2 inside RISC Zero

Option 1b would let clients prove with Plonky2 (fast natively, as zk-coins does) and have the settlement guest verify
a Plonky2 proof for each burn. Its cost is dominated by Poseidon-Goldilocks.

- **One permutation: 113,700 cycles** (*measured*, `csv_spike_poseidon`, 100 permutations: 11,368,545 cycles). The
  guest runs Plonky2's native operation sequence (width 12, 4 + 22 + 4 rounds, x^7, the small-coefficient circulant
  MDS, the fast partial rounds); its constants are placeholders, which does not change the count, since nothing
  branches on values. rv32 has no 64-bit multiply, so each Goldilocks product is a u128 library call.
- **Permutations per verification: ≈ 3,000** (*estimated*, Plonky2's standard recursion config, a 2^13-row
  circuit: rate 3, cap height 4, 28 queries, arity 16). Per query: leaf hashing of the four oracles (82, 135, ≈ 24
  and 16 elements at rate 8: 33), their Merkle paths (4 × 12 = 48), three FRI layers (≈ 24). 28 × 105 ≈ 2,940, plus
  the transcript.
- **One Plonky2 verification ≈ 340M cycles** (*estimated*, 3,000 × 113,700, before the field arithmetic of the
  constraint and FRI checks). A hand-written Goldilocks multiply without u128 calls might gain 2–3×; that still
  leaves more than 100M.

**Decision: 1a, RISC Zero client proofs.** The rule was 1b only if Spike A is above ≈ 60 s per full step on M4
Metal and Spike B under ≈ 10M cycles. Spike B is ≈ 34× over its bar, and Spike A is under its own (§1).

## 3. Nullifier encoding

A nullifier says "the account state with nullifier key P is spent, by the transaction that c commits to". Its
parts do three jobs: identify the state (first occurrence is per state), bind the transaction (so one state cannot
be spent twice), and authorise (so only the holder of P's secret key can do either).

| Variant | On chain per payment | What the guest checks | What the client step opens |
|---|---:|---|---|
| Paper, as published: `P ‖ R` per key, `s` per aggregate | 64 + 32/n WU | the half-aggregate | `R = R' + H(R' ‖ tx)·G`: one fixed-base scalar multiplication, ≈ 140k cycles (half a BIP 340 check, measured 275k) |
| Paper, `s` private | 64 WU | each signature (R, s) | the same |
| **Hash commitment** (chosen) | **48 WU**: `id(16) ‖ c(32)` | BIP 340 by P over `H("…/nullify", bid ‖ c)`; P, R and s are private inputs | `c = H("…/txc", tx_hash)`: one SHA-256 compression |

Security of the chosen variant (the guest verifies every signature; `tx_hash` includes 32 bytes of randomness):
- **Authorisation**: BIP 340 EUF-CMA. Without the signature, whoever learns P (the operator, at hand-off) could
  insert `(id(P), c')` first and burn the account. With it, the operator can delay a nullifier but not change it.
- **Binding**: c must be collision resistant, or a sender could open one nullifier to two transactions (a double
  spend). A 32-byte c gives 2^128; 16 bytes would give 2^64, which is not enough.
- **Hiding**: tx_hash carries 256 bits of randomness, so c reveals nothing about the transaction (random oracle).
- **The id needs only second-preimage resistance.** First occurrence is enforced per id, so a state has at most
  one entry. A collision `id(P) = id(P')` that the attacker found for two keys of its own gains nothing: an entry
  `(id, c)` serves only the state whose essence c's transaction spends, so the other state is merely burned. A
  victim's key is random and private until hand-off; blocking it needs a 2^128 second preimage (16 bytes), as for
  the notes module's 16-byte nullifiers.
- **Replay**: the message includes bid, and the tags are this module's (`gsr-bridge/v1/csv/…`), so neither a
  signature nor an aggregate can be replayed into another bridge or into zk-coins.

Why not the paper's encoding here: sign-to-contract exists so that the signature, which has to be published for
everyone to verify, doubles as the commitment. Here only the guest verifies, so the signature need not be
published, and a separate hash commitment is both smaller and cheaper for the client. The CK-AEUF-CC-CMA
argument of the paper is not needed; plain EUF-CMA and SHA-256 suffice.

**Per payment:** 48 WU of DA, plus the varint count once per settlement. A payment can pay many receivers (one
nullifier per sending account, as in the paper). In a block-sized settlement (3.68 MB of DA, README) that is
≈ 76,600 payments per block (*estimated*, 3.68 M / 48); proving binds first (§7, Phase 1 measurements).

## 4. The accumulator

The paper's nullifier accumulator is a ToS-accumulator (§3.6, A.2): a tuple of sets with union membership, IsPrefix
and DistinctElement. Here one party maintains it, the settlement guest, which checks every insertion; clients only
read it. That changes what it needs:

| Need | Indexed tree (notes.rs) | SHA-256 RFC-6962 log (zk-coins `nflog.rs`, ported) |
|---|---|---|
| First occurrence | at insert: the low leaf proves the id absent | not provable; zk-coins keeps a separate index and folds off-circuit (`accumulator.rs`) |
| Union membership | path to the id's leaf against any root that contains it | inclusion proof of `(pos, P, R)` |
| IsPrefix | — | consistency proof |
| DistinctElement | — | not implemented in zk-coins |

**Chosen: the indexed tree for nullifiers, and an append-only root log for history.** The guest inserts an id only
after proving it absent, and never changes a leaf's id, c or f afterwards (inserts only rewrite a low leaf's `next`
pointer). So an id has one entry for ever, and a path to it against any root that contains it is a proof of first
occurrence. The log of past roots gives the rest:
- **IsPrefix(r_k, r_n)**: r_k is leaf k of r_n's log (or r_k = r_n). Each root commits to its epoch and its own log,
  so this shows that r_n's history up to k is r_k's.
- **DistinctElement(r_c, r_n)**: leaf c of r_n's log differs from r_c (c < epoch of r_n). That is the reorg case of
  the conditional NAV: the step may then only prove a no-op.
- An RFC-6962 log beside the tree would add nothing: first occurrence is already guaranteed by the guest.

**How coin proofs reference bridge roots, and how proof size grows.** A coin label carries the root it is valid for.
A step proves IsPrefix from each input's root (and from its conditional NAV) to the root it works against, with log
paths. Nothing a receiver gets grows with history:
- the coin proof is one succinct receipt (222,668 B, *measured*) plus the coin label and its path in the step's
  output root (a few hundred bytes);
- every path the steps use is 32 nodes, inside the step's private input;
- the client needs the bridge's data to build those paths: 48 B per payment and 32 B per settlement (the root log),
  replayed from the chain (`bridge/shielded.py`, Phase 1), so 10^6 payments are ≈ 48 MB. Asking an indexer for
  paths instead would tell it which entries the client cares about.

**What a receiver treats as final.** A coin is final when (1) its receipt verifies under the step image and its
journal names that image, (2) the creating nullifier `id ↦ c` is in the receiver's own replayed tree, at the
position the label claims, and (3) the settlement that inserted it has the receiver's confirmation depth (6 by
default). Payments complete at settlement cadence.

**A reorg of a settlement.** The proof binds `old_root` and `seq`, not outpoints, so a reorg that only re-mines S
(or S rebuilt on the same head, as `live_runs` shows) changes nothing. A reorg that replaces S_k by a different S'_k
(a fallback settler after `T_op`, or an equivocating operator) changes r_k:
- coins whose nullifier was in S_k only are gone; receivers drop roots from r_k on, as in `process_block`;
- a sender whose transaction's conditional NAV names r_k or later proves the no-op branch (DistinctElement), so
  the account keeps its balance (the paper's §2 "Dealing with blockchain reorganizations").

## 5. Forced peg-out

A censored user must be able to get a burn paid without the operator. A request is the only thing a settlement must
process, and the guest must decide it from data: `env::verify` can prove a receipt exists but never that it does not,
so a guest that tried `env::verify` on a request's receipt could not be proven for an invalid one, and anyone could
force a freeze with a 5,000-sat bond and a junk receipt.

**Option (ii), the proof in the request transaction's witness.** The seal is 222,668 B (*measured*), so the request
transaction carries ≈ 223 kWU (witness bytes are 1 WU each; the brief's "55 kWU" is the size in vbytes). The guest
cannot authenticate it by txid (txids do not commit to witnesses), so the request record would carry H(seal), the
settler would fetch the seal from the chain, and the guest would have to run RISC Zero's succinct verifier itself,
natively, to reject a bad seal: Poseidon2 FRI over BabyBear in rv32, tens of millions of cycles (*estimated*, not
measured), and verifier code in the guest that nothing else here uses. Rejected.

**Option (i), a claim certified by the shared verifier transaction V (Q13).** V's leaf runs the aggregation
verifier, whose guest calls `env::verify(STEP_ID, journal)` for each claim; V pays a certificate
`form(N_cert, h, cert_root)` for each claim `h = H(STEP_ID ‖ journal)` (SPEC §5.1). The step journal is 32 bytes, as
`aggregate.rs` requires. So if V is mined, a valid receipt for h exists.

**No new framework leaf is needed.** The brief's version spends the certificate in the request's transaction
through a new certificate leaf `with_request`. Instead, the guest checks the chain of transactions itself, and the
request is created by V:
- the request UTXO is **V's change output** (V's leaf leaves the change script free), or an output of a
  transaction T that spends any output of V (so a V prover can create several users' requests from its change);
- the guest gets the creating transaction's non-witness serialization X (and, for T, V's), checks `H256d(X)` against
  the request outpoint's txid, and finds V: one input, spending `G_v:0` with an empty scriptSig;
- it gets G_v's serialization and checks that its output 0 is `VSPK(ppk) = form(N_ver, ppk, VERIFY_ROOT)`
  (`VERIFY_ROOT` is a constant of the guest, as it is of the settle leaves);
- V's output j, with j below V's last output, is `form(N_cert, h, cr)` for the h the request names (the change is
  the last output, and its script is the prover's choice, so it proves nothing: `cert_auth` excludes it too).

This is what `cert_auth` does in Script for `settle_*_shared`, done in Rust. It is decidable from chain data for any
request bytes: every transaction it reads is an ancestor of the request UTXO, so it exists and is mined (V spends
G_v; X is V or spends V). A request that does not fit is rejected and its bond goes to the beneficiary, so junk
cannot force a freeze.

**Costs** (from measured weights; *estimated* sums):
- a lone user with its own V (m = 1): G_v (616 WU) + V (307,575 WU, its change being the request) ≈ **308 kWU**;
- 32 users sharing a V (307,896 WU for m = 2 measured; ≈ 320 WU per further claim) and one T spending V's change
  into 32 requests: ≈ 10 kWU each plus a request output (172 WU);
- the settler pays the request record in S: ≈ 1,049 WU for the account module's 179-byte record, here more (the
  record is ≈ 430 B, Phase 1 measures it).

The brief's `with_request` leaf would let a user spend a certificate of someone else's V without the V prover
creating the request. It is not needed for soundness, so it is not requested; it can be added later if third-party
Vs become common.

**Forced nullifier publication** is the second request kind: the record carries `P ‖ sig ‖ c`. The guest inserts
`id(P) ↦ (c, beneficiary)` if the signature verifies and id is new, and rejects otherwise: decidable from the record
alone. Is that enough against censorship of payments?
- **Senders**: yes. A payment needs only its nullifier published; the receiver needs nothing from the operator.
  Cost: a request (616 WU) and a 5,000-sat bond, which goes to the settler if processed (or forces a freeze).
- **Receivers**: nothing to censor (off-chain delivery, native acceptance).
- **Withdrawals**: the forced burn above, or a freeze followed by a rescue (§7).
- **Deposits**: cannot be forced (the framework has no forced deposit); an uncollected deposit is refunded after R,
  as with the account rollup.
- The order inside a settlement is fixed: DA nullifiers, then mints, then burns, then requests. The operator, who
  writes the DA, can always insert a nullifier it was handed before a conflicting forced one; its policy is to refuse
  a hand-off whose key is in a pending request.

## 6. The publisher fee

The paper's two-step fee (Nick's `payment_init` → `PaymentInitOutputFee` → `payment_finalize_fee`) with the operator
as the only publisher:
- **Init** debits `fee` from the sender's balance (`new_balance = balance + Σ in − Σ out − fee`, all checked) and
  outputs, besides the new state and the coins, a fee label `(tx_hash, id, c, r_init, fee)`. The sender hands the
  operator the nullifier, the init receipt and the fee label's path. The operator verifies the receipt natively and
  the fee amount before it publishes.
- **Finalize, folded into the next step.** The paper needs a finalize proof per output edge after publication. Here a
  label from an init step is spent directly by the next step, which checks what finalize would: the id ↦ c entry is
  in a root r_fin, r_init is a prefix of r_fin, r_fin a prefix of the current root (A.1.4's single outgoing edge
  plus a lazy finalize). So a payment costs the sender **one** proof, and the receiver none until it spends.
- **The fee coin** has the address f stored in the nullifier's entry, `idx = FEE_IDX = 0xffff` (refused for any
  other output), and on-chain id `(loc, FEE_IDX)`, so the operator's spent set lets it claim each fee once. Its
  value is `fee`, so the sum over all outputs is exactly the input.
- **f is the settlement's beneficiary.** The guest writes `f = beneficiary` (T_rest's last field) into every entry
  it inserts, from the DA or from a forced request, and mints the request bonds to the same address. So the DA
  carries no fee address, and whoever settles is paid: the operator, or a fallback settler after `T_op`. The
  beneficiary must be an address (a hiding commitment to the settler's account ID); the operator should use a
  fresh one per settlement.
- **Trust between sender and publisher**: none. The operator is paid iff it publishes first, and it is the only
  publisher apart from forced requests, which it sees on chain before it settles.
- **Cost to the operator**: claiming a fee is one input of its own next step: one `resolve` (≈ 9.5 s CPU,
  *measured*) and ≈ 40 tree nodes. It need not claim small fees one by one; it can let them wait.

## 7. Rescue throughput after a freeze

After a freeze F holds the pool; its leaves are `[rescue, rescue_shared]` only. A user leaves by a burn (an init step
paying to the burn address, which needs no publication beforehand) and hands a rescuer `(P, sig, c)` and the burn's
receipt and label. The rescue's guest is the settlement guest with `seq = ffffffff` and no deposits or requests: it
inserts the nullifiers, verifies each burn and pays it.

- **Rescues serialize**: each spends the last F', so two rescuers working from the same F conflict, and a proof made
  against F is stale after any other rescue lands. Users therefore batch through one rescuer per round (a public
  hand-off channel, like the operator's), not each on their own.
- **Per exit on chain**: the payout output (172 WU for P2TR) + its nullifier (48 WU) + its burn-set key (8 WU)
  ≈ **228 WU** (*estimated*). Per rescue: the verifier, 308,492 WU for a lone leaver (`measurements/rescue.json`), or
  `rescue_shared` with a certificate (≈ 3.3 kWU plus 1/32 of V, ≈ 13 kWU). One rescue with the real verifier can
  use a whole block: (4 MWU − 310 kWU − 10 kWU) / 228 ≈ 16,100 exits.
- **Proving binds.** Each burn is one `env::verify` in the guest, so one `resolve` of the rescue receipt
  (≈ 9.5 s CPU, *measured*), and the resolves of one receipt run one after another. 16,100 sequential resolves
  would take ≈ 42 h on one CPU. The lever is an aggregation tree: a small guest verifies two (or more) burn receipts
  and commits their journals, the tree is proven in parallel on many machines, and the rescue guest verifies one
  receipt per batch. Depth log2(N), each level ≈ one step (≈ 47 s CPU, *measured*). Phase 1 builds the direct form
  (one resolve per burn); the tree is the scaling step.
- With the direct form one M4 Pro (CPU) resolves ≈ 60 burns per 10-minute block (*estimated*). 10^6 users fit in
  ≈ 62 full blocks, if ≈ 270 machines keep up (with the tree); one machine with the direct form would take
  ≈ 16,700 blocks (≈ 4 months). Normal peg-outs have the same limit per settlement.

## 8. Privacy

What the operator sees, from what it is handed and what the settlement guest reads:
- **Nullifiers**: P, the signature and c. P is a fresh random key per account state (the first one is the account
  ID, as in the paper, which no address reveals without its randomness); c hides the transaction. Nothing links two
  nullifiers of one account.
- **Deposits**: the L1 funding transaction, the amount, the refund key, and the recipient address (a hiding
  commitment). The mint is spent later by a step that reveals only a nullifier.
- **Withdrawals**: amount and destination, and the burn's label: its tx_hash and id, so the operator learns which
  nullifier made the burn (the burner's own last state update), not the history behind it.
- **Fees**: each fee label's amount and its nullifier. The fee label's path (Phase 1) shows nothing of the
  transaction's coins.
- Receipts reveal only their journal, a hash. This relies on RISC Zero's receipts being zero-knowledge, as RISC
  Zero documents them (*cited*, not checked here).

Leaks:
- **Timing**: the hand-off time (and network address) of each nullifier; between a deposit and the first spend of
  its mint; between a burn's nullifier and its payout (the same settlement, usually). Use Tor or a relay for
  hand-offs.
- **Amounts**: peg-in and peg-out amounts are public, so a deposit of an unusual amount followed by a withdrawal of
  about the same amount links them. Wallets should pay out round amounts and wait.
- **Counts**: the number of payments per settlement, and the number of nullifiers per account update (always one).
- **Coins of one transaction** are linkable by their receivers (shared tx_hash and nullifier), as the paper's §6.3
  says. A receiver learns its own coin and the root the sender worked against, nothing of the other outputs or the
  fee (Phase 1: random coin indices, empty subtrees derived from the transaction's randomness, paths only).
- The settlement guest's inputs (P, signatures, burn receipts) are private to the prover and not on chain.

## 9. zk-coins' L1-inscribed nullifiers

zk-coins v1 (zk-coins/node, branch `staging`) reads aggregate nullifiers from a Taproot envelope in any input of
any transaction (`script-plonky2/src/inscription.rs`, payload marker `4242 03`), and its accumulator is a pure
function of every such envelope on the chain. Their design record makes self-publishing without a single writer
mandatory (`zkcoins-design/ACCUMULATOR_SELF_PUBLISH.md`). They cannot be compatible with this module:
- **Different source of truth.** Our accumulator is a function of this bridge's settlement chain only. Positions and
  roots differ, and their log leaves bind positions, so no membership or prefix proof carries over.
- **First occurrence needs one complete, agreed source.** If inscriptions also counted, a nullifier published on L1
  first would be invisible to the guest, which could then insert a different c for the same key, and two honest
  verifiers would disagree. Excluding that would need the guest to prove the absence of envelopes in every block,
  which Bitcoin does not validate and anyone can create.
- **Their hashing is Poseidon-Goldilocks** (log, state and coin hashes), ours SHA-256. Only their half-aggregation,
  sign-to-contract tweak and BIP 340 challenge are SHA-256 (their SDK vectors, `zksdk/test/v1/v8-fixture.test.ts`).
- Our tags and signed message are this module's own, so their signatures and aggregates cannot be replayed here.

## What the reference code gets wrong (read, not built or run)

Cloned into a scratch directory and read as untrusted data; nothing was built or run.

**ShieldedCSV/ShieldedCSV `src/lib.rs`** (Jonas Nick, MIT; the predicate skeleton, every primitive
`unimplemented!()`). Phase 1 takes its structure (init, finalize, finalize_fee, the no-op branch, FEE_IDX) and fixes:
1. `prev_coins.iter().map(..).sum()` and `balance + prev_coins_sum` are unchecked: they wrap in release builds.
2. `coins_sum = Σ new_coins − fee`, then `new_balance = balance + in − coins_sum`: the fee is added to the balance
   instead of debited, and `finalize_fee` mints it as well (2·fee created).
3. `coin_essences: w_loc.new_coins[1..]` drops the first new coin.
4. The index loop starts at 1, so `new_coins[0].idx` is never compared with its successor's order or with FEE_IDX.
5. `zip(prev_coins, acct_comm_rands)` stops at the shorter list: with no randomness given, no coin's owner is
   checked, so anyone holding a coin's proof (its sender) can spend it. Theft; the lengths must be equal.
6. `node.rs`: `Message::from_digest_slice` on the 26-byte "Shielded CSV: state update" panics (it needs 32 bytes).
7. `node.rs::accept_payment` commits to `acct_id.secret_bytes()`; the predicate opens addresses with the public
   account ID.
8. `Transaction::hash` hashes a `Debug` formatting (a TODO): not a canonical encoding.
9. `process_block(mut self, ..)` takes the node by value, so its updates are dropped.

**ZeroSync/ZKCoins** (SP1, SHA-256, no licence file, a simplified model). Useful: `sparse_merkle_tree.rs`
(non-membership by `verify_and_insert`) and `merkle_mountain_range.rs`; its SP1 calls map onto RISC Zero
(`verify_sp1_proof` → `env::verify`, the vkey in the public values → the image ID in the journal). Not copied: the
guest never binds the commitment-tree key to H(account pubkey), so an account can hold commitments under several
keys. Phase 1 uses the repository's own trees (notes.rs) instead, which the earlier reviews' style of tests covers.

**zk-coins/node `staging`** (v1, MIT). Its state hashing is Poseidon-Goldilocks with no SHA-256 reference, so
nothing ports byte for byte; the structure does (RFC-6962 log with position-bound leaves, consistency proofs,
fold-time first occurrence). Notes for the port:
- Half-aggregation (`half_agg.rs`): `z = SHA256("zkCoins/v1/HalfAgg" ‖ R_1 ‖ P_1 ‖ …)`, `a_j = SHA256(z ‖ j)`, no
  `a_1 = 1`; sign-to-contract `t = SHA256(R' ‖ m_sc)`, `R = R' + t·G`. Not used here (§3).
- Their circuit is looser than their host: t is reduced mod n in-circuit, R' and R parity unconstrained.
- Their SDK nonce `H(d ⊕ aux ‖ P ‖ m_state)` omits m_sc while m_state is constant: two signatures with one key and
  a failed RNG leak the key. Our wallet derives nonces BIP 340 style over the full message (which includes c).
- No no-op branch: reorg safety is node policy (six confirmations), so an account waits six blocks between updates.
- `skeleton.rs` checks what Nick's reference misses (overflow-safe sums, coin-nullifier distinctness, a blinded NAV
  commitment), which Phase 1 also needs.

## Phase 1: the module as built

Phase 1 builds the decisions above. Numbers are in `measurements/shielded_csv.json` (cycles, sizes, proofs),
`measurements/shielded_csv_offline.json` (the offline suite) and `measurements/shielded_csv_regtest.json` (the
regtest lifecycle with real proofs).

| Path | What it holds |
|---|---|
| `bridge/zkproof/csv/` (csv-core) | The tagged hashes, the trees (append-only and indexed, from notes.rs), the labels, the client step (`step.rs`), the settlement program (`settle.rs`) and the strict transaction parser that the forced-burn check needs (`btc.rs`). `examples/csv_step.rs` and `csv_ledger.rs` run the two programs natively for the Python side |
| `bridge/zkproof/methods/csv-guest/` | The guests `csv_step` and `csv_settle`. It is a package of its own, so the image IDs of `bridge-guest` (the account module, `afa39808…`, and the aggregation guest, `9862e642…`) are unchanged |
| `bridge/zkproof/host/src/bin/csv_host.rs` | `csv-host`: execute, prove (each assumption resolved with the step receipt it names), verify, the padded settlement receipt for the settle leaves, and `agg-prove` for a shared verifier V |
| `bridge/shielded.py` | The framework interface (module state, genesis blob, F leaves, request records), the operator's batch plan and program input, the client's step input, and the DA replay |
| `bridge/csv_wallet.py` | The client wallet and its CLI (`new`, `seed`, `chain`, `sync`, `status`, `address`, `balance`, `pay`, `burn`, `receive`, `noop`, `drop-pending`, `forced-nullifier`, and the operator's `vet`) |
| `bridge/runs/test_shielded.py` | The offline adversarial suite |
| `bridge/zkproof/regtest_shielded.py` | The regtest lifecycle with real proofs |
| `bridge/measure/shielded_csv.py` | Cycles by step shape and settlement content, sizes, proof times |

**What Phase 1 changed from the decisions above:**
- **The root also commits to the step image and the verifier root.** `root = H("…/root", bid ‖ epoch ‖ nf_root ‖
  nf_count ‖ log_root ‖ mint_root ‖ mint_count ‖ burn_root ‖ burn_count ‖ step_id ‖ vroot)`, 240 B hashed. The
  settlement guest needs STEP_ID to check a burn's journal and a certificate's h, and vroot to check G_v's output
  in a forced burn. Both are fixed at genesis, so one settlement image serves any step image and any verifier.
- **The genesis root names no bridge** (`bid = 0`): the bid is H(config) and the config holds the genesis root.
  The first settlement writes the bid into the root, and every nullifier signature is over `bid ‖ c`, so
  signatures do not carry over between bridges. The genesis blob is `step_id ‖ vroot ‖ 0 ‖ 0` (66 B).
- **The request record is 407 B** (Phase 0 estimated ≈ 430). It holds the framework's 111 B, a kind byte, and
  the fields for that kind:
  - a forced nullifier: P, sig and c;
  - a forced burn: the coin's amount, index, partial label, its path in the step's output tree (4 nodes), the log
    index of its root, and the certificate pointers (whether X is V or a T that spends V, V's input index in T, the
    prover key, j, cr).

  The transactions X, V and G_v come from the settler as private input, and the guest checks them by txid.
  - A wrong serialization is an error: no proof exists, and the settler must give the right one.
  - A chain of transactions that does not fit is a rejection, and the bond goes to the beneficiary.
- **A transaction has an output tree of depth 4**: the new state in slot 0, the fee label in slot 1, and up to 14
  coins. The tree hides what a receiver should not learn:
  - the sender puts each coin at a random index (coin idx in slot 2 + idx);
  - a subtree that holds no label is a hash of the transaction's randomness and its position, which only the sender
    can compute;
  - a receiver gets its label's path (4 nodes), not the tree.

  So a path shows nothing of the other outputs: an empty subtree looks like another receiver's coins, and the fee
  label sits behind the state's. Only the labels' paths are hashed.
- **Spent sets are per account.** Each state commits to an indexed tree of the keys of the coins, fees and mints
  it has spent. A coin's key is its nullifier's leaf index and its index (FEE_IDX for a fee); a mint's key is its
  index in the mint tree.
- **The no-op walks back over every void transaction.** A reorg can void several transactions of one account in a
  row: one that replaces two settlements voids a transaction against the first and the next one against the
  second. If their nullifiers are republished, the state before them cannot be spent directly, and the state
  between them is not final. The no-op step spends the newest state S_k with its key and opens the chain of
  transactions t_k, …, t_(b+1) back to a state S_b. For each t_i it proves that t_i made the state (its transaction
  hash), DistinctElement for t_i's root, and that t_i's nullifier is published. S_b must be final, or the chain
  must start with the account's creation; the no-op takes S_b's balance and spent set.
  - The chain is unique: each nullifier key maps to one transaction, and each state's key is spent only by the next
    link, so at most one no-op can take S_b's balance.
  - It cannot skip a valid transaction: S_b is the newest final state, and every later link must be void.
  - A no-op is a link like any other, so a no-op whose own root is replaced is walked back over by the next one.
  - A void transaction that was never republished leaves the state before it spendable: the wallet rolls back and
    spends that state again.
- **No Script exit and no exit tree.** `D = 0` and `TREE_DMAX = 0`. F's leaves are `rescue` and `rescue_shared`.
  The rescue guest is the settlement guest with `seq = ffffffff`.
- **Trees hash with compile-time constants.** The tags' midstates, the empty subtrees and the empty spent set's
  root are computed by a const SHA-256, and a node is one data block plus a constant padding block.
- **A step checks its reads with one multi-proof per tree.** The nullifier leaves, log leaves and mint leaves a step
  reads from its working root are checked at the end, each tree in one pass over its touched part. Inputs from one
  settlement share their log leaf, and their nullifier paths share everything above the level where they diverge.

**The wallet** (`bridge/csv_wallet.py`):
- **Accepting a coin.** The wallet recomputes the coin's label from its fields (address, amount, index, partial)
  and checks that its slot is 2 + index. It verifies the receipt for the out root that the label's path gives.
  So the receipt proves exactly this coin, and a sender cannot claim another amount. A coin already held is
  refused.
- **Finality.** A coin or state is final when its nullifier is in the replayed tree and its root is in the replayed
  history. `sync` replays settlements with at least 6 confirmations by default.
- **Chain data.** `chain` builds `chain.json` from the user's own node (`-txindex`). It follows the head from the
  genesis transaction through every settlement, the freeze and the rescues. A spend counts as a settlement only if
  its replay gives the root its witness commits to. `sync` checks the bid and those roots.
- **History.** The account's states form a chain. `confirm` takes the newest state once it is final. It rolls back
  over a void transaction that was never published, and `noop` proves the no-op when the void transactions were
  republished.
- **Inputs.** A payment spends just enough of the final coins, largest first; `all` spends every one.
- **Files.**
  - The wallet is a JSON file holding the seed, the states, the coins and the receipt paths.
  - Hand-offs are JSON with the receipt inside: `coin.json` for the receiver, `for-operator.json` for the
    operator (the nullifier, the fee label, a burn's label and destination).
  - Every field read from a hand-off is checked.
- **Burns.** The CLI refuses a burn to a non-standard destination or below dust before proving it.
- **The operator.** `vet` (`shielded.vet_handoff`) checks a hand-off before its nullifier is published. A hand-off
  fails if the key is already used or in a pending request, the signature is bad, the fee or burn label is not in
  the receipt's out root or not this nullifier's transaction's, the root is outside the history, or the burn is
  non-standard. The settlement plan names the item it refuses.
- **Not handled.**
  - A copy of the wallet must not spend: whichever of two copies spends a state second makes a void transaction,
    and that copy must be thrown away.
  - The seed alone recovers the account ID and its deposits, not the coins received; back up after every
    transaction.
  - A fee is the settler's: when a watcher settles a forced nullifier, the operator's fee label names an address
    that is not the operator's, and nobody can spend it.

**The reviews** (a usability review that ran the CLI on regtest, and a review against the paper) found these, and
Phase 1 fixed them:

| Finding | Fix |
|---|---|
| The wallet accepted a coin without checking its label against the receipt, so a sender could claim any amount | The label is recomputed from the coin's fields, and the receipt must prove its out root; duplicates are refused |
| Hand-offs were pickles holding a path into the sender's proof cache, and loading one ran arbitrary code | JSON with the receipt inside, every field checked |
| `sync` trusted any `chain.json` | `chain` builds it from the user's node; `sync` checks the bid and each committed root, at a confirmation depth |
| A burn to a non-standard destination, or below dust, was proven and then rejected | Refused before proving, and by `vet` |
| One bad hand-off rejected the whole batch with no reason | `vet` before publishing; the plan names the item |
| One reorg replacing two settlements in a row could leave an account stuck (the one-level no-op) | The no-op walks back over every void transaction |
| Receivers learned the number of outputs and could brute-force the fee | Random coin indices, empty subtrees from the transaction's randomness, paths only |
| No `noop`, no seed export, a balance that ignored the transaction in flight, every coin spent each time | `noop`, `drop-pending`, `seed`, `status`; `balance` shows the transaction in flight; just enough inputs |
| The notes gave the settlement's fixed cost as 65,892 cycles | That is an empty batch; the first nullifier adds ≈ 474k (below) |
| The payment step was 2^19 | 2^18 (below) |

**Cycles** (*measured*, `csv-host exec-step` and `exec-settle`). A segment holds the user cycles and the paging
cycles; it is proven at the next power of two. "Earlier" is the first Phase 1 build, before the review fixes:

| Step | User cycles | Paging | Segment | Earlier |
|---|---:|---:|---:|---:|
| New account from 1 mint, 1 coin out and a fee | 109,114 | 50,437 | 2^18 | 137,353 (2^18) |
| New account from 1 coin, 1 coin out | 146,692 | 58,090 | 2^18 | 181,460 (2^18) |
| New account from 1 fee label (the operator), 1 coin out | 145,823 | 58,412 | 2^18 | 181,393 (2^18) |
| State alone, 8 coins out | 109,515 | 51,120 | 2^18 | 139,511 (2^18) |
| **State and 1 received coin (a payment), 1 coin out and a fee** | **167,228** | 59,778 | **2^18** | 260,142 (2^19) |
| New account from 8 coins of one transaction, 1 coin out / 14 coins out | 296,835 / 323,112 | 66,182 / 68,166 | 2^19 | 740,979 / 765,146 (2^20) |
| No-op over one / two void transactions (offline suite) | 109,878 / 131,405 | | 2^18 | |

Where the savings came from:
- **The empty spent set's root** was folded at run time in every step, 32 node hashes (≈ 19k cycles). It is now
  a compile-time constant.
- **One multi-proof per tree.** The state and the coin of a payment usually come from one settlement, so they read
  the same log leaf, and their nullifier paths share everything above the level where they diverge. The 8 coins of
  one transaction share their out root, nullifier leaf and log leaf, so each further one costs ≈ 21k cycles
  (was ≈ 80k).
- **The out tree hashes only its labels' paths**: an empty subtree is one hash, not a subtree of hashes.

A no-op costs ≈ 21.5k per further void transaction.

| Settlement | User cycles |
|---|---:|
| Empty batch (bond mint, log append, root) | 65,892 |
| 1 nullifier / 2 nullifiers | 539,885 (2^20) / 634,103 |
| 16 / 64 nullifiers | 1,730,247 / 4,667,365 |
| Per further DA nullifier, from 16 to 64 (BIP 340, indexed insert) | 61,190 |
| Per operator burn (`env::verify`, membership, prefix, burn-set insert) | 29,246 |
| Per deposit (mint append) | 7,339 |

The first nullifier costs 474k cycles and the second 94k; from 16 on, each costs 61k. The difference is the batch
signature check: one multi-scalar multiplication over all of a batch's signatures, whose chain of 256 doublings
and bucket sums are paid once. So any settlement that carries a payment is at least a 2^20 proof.

**Proofs** (*measured*, Apple M4 Pro; `measure/shielded_csv.py --prove`):

| Proof | User cycles (segments) | Receipts resolved | Prover | Segments | Lift, join | Resolves | Padded receipt | **Wall clock** | Peak memory |
|---|---:|---:|---|---:|---:|---:|---:|---:|---:|
| New account from a mint | 109,114 (2^18) | 0 | CPU | 21.4 s | 10.1 s | — | — | **31.6 s** | 2.47 GB |
| | | | Metal | 8.2 s | 2.5 s | — | — | **10.7 s** | 2.58 GB |
| **Payment (state and 1 received coin)** | 167,228 (2^18) | 2 | CPU | 20.8 s | 10.1 s | 10.4 + 10.7 s | — | **52.1 s** | 2.47 GB |
| | | | Metal | 8.3 s | 2.5 s | 2.9 + 2.8 s | — | **16.5 s** | 2.61 GB |
| Settlement of 16 nullifiers | 1,730,247 (2 × 2^20) | 0 | CPU | 181.1 s | 30.6 s | — | 5.7 s | **217.5 s** | 9.77 GB |
| | | | Metal | 73.1 s | 7.7 s | — | 3.9 s | **84.7 s** | 9.98 GB |

The CPU prover ran with 10 threads (`RAYON_NUM_THREADS=10`, of 14 cores); Phase 0's spike used all cores. The Metal
host is the same source built in a scratch workspace against branch `metal`'s prover; its receipts verify under
the same image IDs.

- **The payment is under the 60 s bar on both provers**: 52.1 s on the CPU (10 threads) and 16.5 s on Metal. The
  first Phase 1 build was 2^19, 71.1 s and 23.3 s. Of the 52.1 s, 21 s are the two resolves, ≈ 10.5 s per receipt
  the step spends.
- **Settlement proving binds.** A nullifier costs ≈ 2.8 s of Metal proving at the margin (61k cycles at the
  16-nullifier rate, *estimated*), ≈ 210 payments per 10-minute block per machine. The segments of one settlement
  prove in parallel on separate machines.

**On chain** (*measured*, offline suite and regtest; WU):

| Item | WU |
|---|---:|
| A payment (its nullifier in the DA) | 48 |
| An operator burn (its DA entry; plus its payout output) | 6 |
| Settlement, 2 deposits / 2 payments and a burn / 8 forced requests (stand-in verifier) | 4,965 / 4,067 / 14,762 |
| Settlement with the real verifier (regtest): 3 deposits / 3 payments and a burn / a watcher's, with 3 forced requests | 312,358 / 310,795 / 314,737 |
| V with a real aggregation proof (one claim) / a rescue with the real verifier (2 burns) | 307,577 / 308,531 |
| Request (407 B record) / `freeze_request` / refund after 2K | 616 / 4,293 / 1,192 |
| `freeze_timeout` / `rescue` (2 burns, stand-in) / `rescue_shared` (1 burn, with V's certificate) | 1,432 / 2,065 / 3,276 |
| V certifying one step claim (stand-in) | 1,115 |

Leaf sizes: `settle_op` 1,875 B, `settle_any` 1,869 B, `freeze_request` 778 B, F's `rescue` 527 B and
`rescue_shared` 912 B.

A block of DA alone holds 4,000,000 / 48 ≈ 83,300 payments; a settlement with the real verifier leaves
≈ 3.69 MWU for DA, ≈ 76,800 payments. Proving binds first: at 61k cycles per nullifier, a full settlement is ≈ 4.7G
cycles.

**Tests.**
- **The offline suite** (`runs/test_shielded.py`, stand-in verifier, gsr-net's consensus code) passes all checks:
  - 24 consensus cases (17 passes, 7 refusals for the stated reason) and 70 program checks;
  - the lifecycle: deposits minted; payments and a burn; forced nullifiers and forced burns certified by V,
    including one through a T that spends V's change; the operator burning its fees and bonds; `freeze_request` and
    the refund; a freeze, a rescue and a lone `rescue_shared`;
  - the refusals: double spends, replays, stolen fees and mints, inflation, forged coins, nullifier leaves and
    multi-proof siblings, a dishonest operator's witness, a forced burn with a wrong certificate root or log index;
  - the wallet's refusals: a coin claimed at another amount or index than its receipt proves, a coin to someone
    else's address, a coin received twice; and the operator's `vet_handoff` on six bad hand-offs;
  - reorgs: a void transaction never republished (the wallet rolls back); one republished (the no-op restores the
    balance); two in a row, both republished (the one-level no-op is refused, the no-op over both restores it);
  - receivers' paths hold no empty slot; the wallet file round-trips;
  - the DA replay rebuilds the head's root;
  - the guests agree with the native programs on all 57 inputs.
- **The regtest lifecycle** (`zkproof/regtest_shielded.py`) has a real proof in every step, settlement, rescue and
  V. There is no oracle key. erin uses the wallet CLI throughout, as a user would.

The run, on a private regtest node from the gsr-net binary with standard policy:

| Step | WU | Height |
|---|---:|---:|
| Genesis (empty module root; settle and rescue leaves with the real verifier) | 928 | 112 |
| Deposits: alice 200k, bob 150k and erin 100k, each to their address (erin's from `csv_wallet.py address`) | 616 each | 113 |
| S1: the operator mints all three; erin's CLI builds `chain.json` from the node, syncs and sees 100k | 312,358 | 114 |
| S2: alice pays carol 50k and erin 5k; erin pays carol 20k through the CLI, and the operator checks her hand-off with `vet_handoff`; bob burns 30k, his step verified in the guest. erin receives alice's coin (`receive`) and syncs: 84,500 | 310,795 | 115 |
| Requests: carol forces her nullifier (a payment to dave), alice forces her burn step's nullifier | 616 each | 116, 117 |
| G_v, then V: certifies alice's burn step with a real aggregation proof; its change is the forced-burn request. Her burn step also pays bob 10k | 616 / 307,577 | 118, 119 |
| S3: a watcher's `settle_any` after T_op honours the 3 requests and pays alice's 40k | 314,737 | 123 |
| `freeze_timeout` after T_freeze | 1,432 | 130 |
| Rescue: dave's 20k and bob's 25k burns paid from F, F' keeps the rest. Bob's burn spends his state and alice's coin | 308,531 | 131 |

At the end erin's CLI rebuilds F''s module root and value from the node alone (`chain`, then `sync`). `chain`
finds each settlement and the rescue by their committed roots and marks the freeze.

Proofs in the run (CPU, 10 threads; a settlement's wall clock includes its padded receipt, ≈ 5.7 s):

| Proof | User cycles (segments) | Receipts resolved | Wall clock | Peak memory |
|---|---:|---:|---:|---:|
| S1 (3 deposits) | 119,647 (2^18) | 0 | 37.0 s | 2.46 GB |
| S2 (3 nullifiers, a burn) | 768,249 (2^20) | 1 | 116.8 s | 9.74 GB |
| V's aggregation proof | 10,670 | 1 | 31.6 s | 1.09 GB |
| S3 | 1,697,011 (2 × 2^20) | 0 | 213.9 s | 9.88 GB |
| Rescue (2 burns) | 730,806 (2^20) | 2 | 125.1 s | 9.76 GB |
| Steps from a mint (alice, bob, erin's CLI) | 106,755–112,081 (2^18) | 0 | 30.9–31.7 s | 2.47 GB |
| Steps from one state or coin (alice, carol, dave) | 93,757–147,190 (2^18) | 1 | 41.1–41.9 s | 2.47 GB |
| Bob's burn (his state and alice's coin) | 169,179 (2^18) | 2 | 51.1 s | 2.48 GB |

Bob's burn, the step with two receipts, was 259,312 cycles (2^19) and 70.6 s before the step savings.

Bob's two-receipt step found a bug in `csv-host`. It resolved the assumptions in the order of the guest's
`env::verify` calls, but RISC Zero takes the head of the claim's list, which the session orders. So every proof
with two or more assumptions failed. The host now follows the session's order.

**Left for later.**
- The rescue's aggregation tree (§7): the rescue guest resolves one receipt per burn.
- The settlement's fixed signature cost: a batch of one nullifier is 2^20 cycles. Below a few nullifiers, single
  BIP 340 checks (≈ 275k cycles each, Phase 0) instead of the batch check would bring it to 2^19 (*estimated*).
- A wallet with more than one transaction in flight.
- An indexer protocol, and a cache of the replayed state: the wallet replays the bridge's DA from the chain on
  every command.
- Deposits and forced burns from the CLI: they need L1 transactions, which the framework's tooling builds. The CLI
  prints a forced nullifier's request record.
- Metal proving stays on branch `metal`; the Metal numbers above come from a scratch build of the same host.

## Reproduce

From `bridge/` in a checkout of `shielded-csv`, with `RISC0_SKIP_METAL=1` and
`DYLD_LIBRARY_PATH=zkproof/build/capnp-shim`:

```bash
cargo build --release --manifest-path zkproof/Cargo.toml -p bridge-host --bin csv-spike
```

```bash
python3 measure/shielded_csv_spikes.py
```

The script runs the execute-only cases, Spike B (`csv-spike poseidon 1|10|100`) and the CPU chain s0a, s0b, s1 = (s0a,
s0b), s2 = (s1), s1x, each under `/usr/bin/time -l` for the peak memory, and writes
`measurements/shielded_csv_spikes.json`. With `--metal <csv-spike binary built against the metal branch's prover>` it
also runs the chain on Metal. A single step by hand:

```bash
zkproof/target/release/csv-spike step zkproof/build/spikes/cpu/s1 320 0 zkproof/build/spikes/cpu/s0a zkproof/build/spikes/cpu/s0b
```

Phase 1, from `bridge/` with the same environment, `GSR_BITCOIN_ROOT` pointing at the bitcoin checkout, and
`RAYON_NUM_THREADS=10` for the timings above:

```bash
cargo build --release --manifest-path zkproof/Cargo.toml -p bridge-host --bin csv-host
```

```bash
python3 runs/test_shielded.py
```

```bash
python3 zkproof/regtest_shielded.py
```

```bash
python3 measure/shielded_csv.py --prove cpu=zkproof/target/release/csv-host
```

The offline suite writes `measurements/shielded_csv_offline.json`, the regtest lifecycle
`measurements/shielded_csv_regtest.json` (proofs cached in `zkproof/build/csv-proofs`), and the measurement script
`measurements/shielded_csv.json`. Add `--prove metal=<csv-host built against the metal branch's prover>` for the
Metal times.

The wallet CLI against a running bridge, from `bridge/`. The regtest lifecycle runs these steps for erin. Create
the wallet and give a depositor its address:

```bash
python3 csv_wallet.py erin.json new erin <bid-hex> <step-id-hex>
```

```bash
python3 csv_wallet.py erin.json address
```

Build the chain data from your own node (`-txindex`) and sync to 6 confirmations:

```bash
python3 csv_wallet.py erin.json chain <genesis-txid> chain.json bitcoin-cli -regtest -rpcport=29043
```

```bash
python3 csv_wallet.py erin.json sync chain.json 6
```

Pay: `pay-out/coin.json` goes to the receiver and `pay-out/for-operator.json` to the operator. The receiver runs
`receive` on its file:

```bash
python3 csv_wallet.py erin.json pay <address-hex> 20000 500 pay-out
```

```bash
python3 csv_wallet.py carol.json receive pay-out/coin.json
```
