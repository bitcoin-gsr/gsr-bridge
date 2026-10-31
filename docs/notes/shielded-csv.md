# Shielded CSV as a module of the peg

Branch `shielded-csv`, from `scale` at fe05494. Shielded CSV (Nick, Eagen and Linus, ePrint 2025/068) as a side
system of the trustless BTC peg. "Glasscoins" (glasscoins.com, GitHub org glasscoins) has only a landing page and no
spec, so this follows the paper.

Labels: **measured** (run here, command in "Reproduce"), **estimated** (our arithmetic, formula given), **cited**
(source given). Sizes are in WU; on-chain data sits in the settlement witness, so one byte is one WU. The numbers
are in `measurements/shielded_csv_spikes.json`.

This note is Phase 0: research and measurements before any module code. Phase 1 builds what it decides.

## Summary of the decisions

| # | Question | Decision |
|---|---|---|
| 1, 2 | Client proof system | RISC Zero client steps (option 1a). A payment step (previous state and one received coin) proves end to end in **15.5 s on Metal and 46.7 s on the CPU** (*measured*, M4 Pro), under the 60 s bar on both. Plonky2 verification in the guest would cost ≈ 340M cycles per burn (*estimated* from 113,700 measured cycles per Poseidon permutation), 34 times the 10M bar |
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
- **Fees**: each fee label's amount and its nullifier.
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
  says.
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
