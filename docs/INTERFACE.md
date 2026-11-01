# Side-system interface of gsr-bridge/v1

The bridge holds BTC in one head UTXO and moves it only through settlements that carry a proof. It does not know
what the side system is: an account rollup, a note pool, anything whose state transition a RISC Zero guest can
prove. This file is everything a side system must provide and follow. The byte layouts are in
[SPEC.md](SPEC.md); `bridge/tests/example_side_system.py` is a complete side system in 60 lines (balances, no transfers), used by
the bridge's own tests.

## What the side system provides

| Item | What it is | Where the bridge uses it |
|---|---|---|
| Program | A RISC Zero v3.0.6 guest whose journal is exactly `pi` (32 B, below) | The settle leaves verify its succinct receipt (stock control root `a54dc85a…1f56`) |
| Image ID | The guest's image ID | Compiled into the settle leaves, so `bridge_id` commits to it: one bridge instance runs one program |
| `REQ_LEN` | Length of its request record, at least 64 | The request leaves and the settle loop check it |
| Genesis | Initial `root` (32 B), value, and a DA blob | The genesis transaction: head with `seq = 0`, the DA blob in an OP_RETURN |

`covenants.use_side_system(REQ_LEN, vscript)` builds every leaf for one side system; `vscript` is the verifier for
the image (`bridge/verifier.py`: `real_verifier(image_id)`), or `None` for the test stand-in, an oracle
signature over `pi`.

## Records the bridge fixes

```
state   (68 B)      = bridge_id ‖ root(32) ‖ seq u32           root is opaque to the bridge
deposit (100 B)     = bridge_id ‖ recipient(32) ‖ refund_pk(32) ‖ R u32
request (REQ_LEN B) = bridge_id ‖ refund_pk(32) ‖ body           body is the side system's
record              = outpoint(36) ‖ amount u64 ‖ deposit or request
```

`recipient` and `body` mean whatever the side system says: an account key, a note commitment, a signed
withdrawal. The bridge reads only `bridge_id`, the refund keys and `R`.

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
2. **Credit every deposit record** it is given. Script has already checked `bridge_id`, the amount
   (≥ `MIN_DEP`) and `R`.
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

## What the bridge guarantees

- The head moves only by a valid proof for its own `bridge_id`, `seq` and `old_root`. Lineage (SPEC §4.3) stops
  copies of the head from collecting deposits or consuming requests.
- Deposits are credited by a settlement or refunded to `refund_pk` after `R` blocks.
- **Exits are proof-only.** A user posts a request. The operator includes it in a settlement (`settle_op`). If it
  does not, anyone may settle as soon as the request is `K` blocks old (`settle_forced`), and anyone may settle
  at all once `T_op` blocks pass without a settlement (`settle_any`). Both need only a prover and the chain's
  data, not the operator. A request nobody settles is refunded to `refund_pk` after `2K` blocks.
- The exit guarantee is only as strong as rule 6: an exit needs a proof, and a proof needs the state.
