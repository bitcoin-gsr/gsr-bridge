# Side-system interface of gsr-bridge/v1

The bridge holds BTC in one head UTXO and moves it only through settlements that carry a proof. It does not know
what the side system is: an account rollup, a note pool, anything whose state transition a zkVM program can prove
and a gsr-net Script verifier can check. This file is everything a side system must provide and follow. The byte layouts are in
[SPEC.md](SPEC.md); `bridge/tests/example_side_system.py` is a complete side system in 60 lines (balances, no transfers), used by
the bridge's own tests.

## What the side system provides

| Item | What it is | Where the bridge uses it |
|---|---|---|
| Program | A zkVM program whose public output is exactly `pi` (32 B, below) | Its proof is the settlement's proof |
| Verifier (`vscript`) | A Script verifier for that program, meeting the contract below, with the program's identity (for RISC Zero, the image ID) compiled in | Compiled into the settle leaves, so `bridge_id` commits to it: one bridge instance runs one program |
| `REQ_LEN` | Length of its request record, at least 64 | The request leaves and the settle loop check it |
| `program_id` | The program's identity as the shared verifier names it (32 B; RISC Zero: the image ID) | The shared settle leaves' claim `H(program_id ‖ pi)` (SPEC §5.1) |
| Genesis | Initial `root` (32 B), value, and a DA blob | The genesis transaction: head with `seq = 0`, the DA blob in an OP_RETURN |

`covenants.use_side_system(REQ_LEN, vscript, program_id)` sets the side system, and `covenants.Instance(genesis
outpoint, operator_pk, T_op, K)` builds one bridge's leaves around it (SPEC §3); `vscript = None` gives the test
stand-in, an oracle signature over `pi`.

### The shared verifier

A settlement can also skip its own verifier and spend a certificate from a shared verifier transaction V, whose one
aggregation proof covers up to 32 settlements of any bridges (SPEC §5.1). The aggregation program certifies the
claim `H(program_id ‖ pi)` only after it has verified a proof of program `program_id` with public output `pi`. So
`program_id` must name the program `vscript` verifies: the bridge then accepts a transition through either path
only with a proof of that program. For RISC Zero, the aggregation program is a guest that checks each settlement
receipt by composition (`env::verify(image_id, pi)`); gsr-rollup builds it. A side system needs nothing else to
use it: the prover collects claims, proves the aggregation and publishes V before the settlements.

### The verifier slot

`vscript` is any Tapleaf 0xc2 script of this form:

```
vscript          = OP_MACRO declarations ‖ main
stack at main    = proof items (bottom, the leaf's first witness items) ‖ jd = SHA-256(pi) (top)
main             leaves exactly 01, and fails unless the proof items prove the program with public output pi
```

The settle leaf puts the settlement's own macro declarations after the verifier's (so the verifier's macro indices
do not move), runs the settlement checks, which consume their own items and leave `jd` above the proof items, and
ends with `main` (SPEC §5). The verifier's weight and varops add to every settlement's.

- **RISC Zero v3.0.6 (built and measured).** The guest commits journal = `pi`, so `jd` is the journal digest in
  RISC Zero's ReceiptClaim; the verifier computes the claim from `jd` and the image ID and checks a succinct receipt
  under the stock control root `a54dc85a…1f56`. The gsr-stark-verifier repository generates it for any guest
  image (`generate_script(receipt, image_id=...)`; gsr-rollup's `rollup/zkproof/verifier.py` calls it for its
  guest); it adds 281,341 WU to a settlement.
- **SP1 (not built here).** With public values = `pi`, SP1's committed-values digest is `jd` with its top 3 bits
  cleared. A short adapter in front of an SP1 Groth16 verifier clears them (`AND 1fff…ff`), reverses the digest to
  the verifier's byte order and compares it with the verifier's public-input item. Coins (coins-gsr-v1) binds its
  SP1 statement the same way, so its verifier fits behind such an adapter.

## Records the bridge fixes

```
state   (68 B)      = bridge_id ‖ root(32) ‖ seq u32           root is opaque to the bridge
deposit (100 B)     = bridge_id ‖ recipient(32) ‖ refund_h(32) ‖ R u32
request (REQ_LEN B) = bridge_id ‖ refund_h(32) ‖ body            body is the side system's
record              = outpoint(36) ‖ amount u64 ‖ deposit or request
```

`recipient` and `body` mean whatever the side system says: an account key, a note commitment, a signed
withdrawal. The bridge reads only `bridge_id`, `refund_h` and `R`. `refund_h` is the SHA-256 of the scriptPubKey
an unsettled deposit or request goes back to (SPEC §4.4); a side system that identifies a requester by a key puts
that key in `body`.

## What the program proves

```
T_rest = old_root ‖ new_root ‖ old_value u64 ‖ new_value u64 ‖ seq u32
       ‖ dep_hash ‖ req_hash ‖ wd_hash ‖ wd_total u64 ‖ da_hash ‖ beneficiary(32)
pi     = H(bridge_id ‖ H(T_rest))
```

The settlement recomputes every field from the transaction and its witness: the head's state and value, the
deposit and request inputs (`dep_hash`, `req_hash` over their records, in input order), the payout outputs
(`wd_hash`), the DA blob (`da_hash`) and the settler's `beneficiary`. A receipt for any other `pi` fails.

## Rules the program must follow

1. **Start from the head.** Its input state must hash to `old_root`, with `old_value` and `seq` as given.
2. **Credit each deposit record it is given, or refuse the batch.** Script has already checked `bridge_id`, the
   amount (≥ `MIN_DEP`) and `R`. Every deposit input is in `dep_hash`, so the program cannot skip one: a side
   system that cannot credit some deposits (say a closed membership, and a `recipient` who is not a member) proves
   no batch that contains one. The settler leaves that deposit out, and the depositor takes it back after `R`
   blocks.
3. **Honour or deterministically reject every request record** it is given. Exits without the operator rest on
   this: whoever settles a request decides only *when*, never *whether* it is paid.
4. **Pay with standard outputs, at most 250 per settlement.** Each payout is P2WPKH, P2WSH or P2TR and at least
   330 sat; `wd_hash` is the hash of their `amount u64 ‖ spk_len u8 ‖ spk` concatenation (`0^32` if there are
   none), `wd_total` their sum. The settle leaves refuse more than `PMAX = 250` payouts (D-35), so a batch with
   more withdrawals must be split.
5. **Keep the value.** `new_value = old_value + Σ deposits + Σ request bonds − wd_total`, and the new state must
   account for exactly `new_value`. Script checks the arithmetic; only the program can check that its state
   holds what the head holds.
6. **Publish enough DA.** The DA blob must let anyone rebuild the new state from chain data, because anyone who
   wants to settle without the operator has to prove from it.

The bridge does not care what `beneficiary` means. The rollup and the example side system credit the request bonds to it, which
pays whoever settles a request.

## Constants a side system inherits

Constants of the bridge's code (SPEC §10), the same for every side system. A side system whose own rules differ
must live with them.

| Constant | Value | What it means for the side system |
|---|---|---|
| `MIN_DEP` | 10,000 sat | Smaller deposits cannot be collected; they come back by refund only |
| Deposit refund | after `R` blocks, `2·T_op ≤ R ≤ 0xffff` (prototype 6) | No immediate refund: an uncollected deposit stays locked for `R` blocks |
| Payout floor | 330 sat, P2WPKH, P2WSH or P2TR (rule 4) | Smaller withdrawals cannot be paid: the settlement would not be standard |
| `DMAX`, `RMAX` | 32, 32 | Deposits and requests per settlement |
| `PMAX` | 250 | Payouts per settlement (D-35) |
| `REQ_MIN` | 5,000 sat (prototype) | The smallest bond whose request can force a settlement (`settle_forced`) |

Per bridge instance, in the leaves: `T_op` (blocks without a settlement before anyone may settle) and `K` (the
request age that opens `settle_forced`; the bond refund waits `2K`).

## What the bridge guarantees

- The head moves only by a valid proof for its own `bridge_id`, `seq` and `old_root`, checked in the settlement
  or by the shared verifier's aggregation proof. Lineage (SPEC §4.3) stops
  copies of the head from collecting deposits or consuming requests.
- Deposits are credited by a settlement or sent back to their refund script after `R` blocks.
- **Exits are proof-only.** A user posts a request. The operator includes it in a settlement (`settle_op`). If it
  does not, anyone may settle as soon as the request is `K` blocks old (`settle_forced`), and anyone may settle
  at all once `T_op` blocks pass without a settlement (`settle_any`). Both need only a prover and the chain's
  data, not the operator. A request nobody settles goes back to its refund script after `2K` blocks.
- The exit guarantee is only as strong as rule 6: an exit needs a proof, and a proof needs the state.
