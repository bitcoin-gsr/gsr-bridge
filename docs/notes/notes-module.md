# A notes module for the peg (built, branch `privacy`)

A shielded pool of notes as the second module of the generic peg (`docs/notes/client-side.md`). The chain sees
16-byte nullifiers and 32-byte note commitments; it does not see who pays whom or how much. Deposits, forced
requests, freezes and `rescue` are the framework's and unchanged; only the request record is longer (239 B).
Numbers are measured unless marked *derived*.

**v1 is private to the chain, not to the operator.** The operator proves every batch, so it sees the openings of the
notes it spends and creates. It cannot steal: every input needs the owner's signature over the batch's nullifiers,
outputs and withdrawal. v2 below removes the operator's view.

## State and program

| Part | What it is |
|---|---|
| Note | `cm = H_note(bid, value, pk, nkc, rho)`: `pk` signs spends; `nkc = H_nk(nk)` commits to the nullifier key; `rho` is the sender's randomness |
| Commitment tree | Append-only, depth 32, empty leaf 0^32 |
| Nullifier | `H_nf(nk, cm, pos)`, first 16 bytes; only the holder of nk can compute it, so a sender cannot tell when a note is spent |
| Nullifier tree | Indexed Merkle tree (Aztec style), depth 32: leaf `(value, next, next_idx)`, sentinel at index 0; an insert proves non-membership through the low leaf |
| State root (T_rest's root) | `H_state(cm_root, cm_count, nf_root, nf_count)` |
| Hashes | Tagged SHA-256, `gsr-bridge/v1/notes/<name>` |

The guest (`core/src/notes.rs`, image `422a7c8a…`) takes the touched leaves and their siblings, as Q12 does for
accounts. Per batch, in order:

1. **Deposits.** A deposit record's key field (`dep[32:64]`) is the note's commitment; the operator gets the opening
   and the guest checks it against the amount.
2. **Join-splits.** One or two inputs, up to two outputs, an optional public withdrawal. Each input is a member at its
   position, and its nullifier is inserted (a double spend fails here). Values are conserved:
   `Σin = Σout + wd`. All spend signatures go into one batch check (with the lift_x hints).
3. **Forced requests.** A request withdraws one whole note: the framework's prefix (bid, pk, amount, dest at their
   offsets), the note's position, the signature, then `rho` and `nk`. It is honoured if it is signed, standard, at
   least dust, the note is at that position and its nullifier is new. Every rejection follows from the witness, so
   the operator cannot refuse an honest request: a wrong `aux` leaf fails the whole batch (tested).
4. **Bonds** become one note for the settler's beneficiary opening; its commitment is T_rest's beneficiary.
5. **DA:** `varint(n) ‖ nullifiers ‖ varint(m) ‖ commitments`, in insertion order, with the deposits' commitments in
   their records. The state replays from the chain alone (tested).

Python (`bridge/notes.py`) keeps the operator's full trees, plans each batch's witness (the low leaf of each
nullifier, each request's outcome) and runs the program natively. `covenants.use_module(notes)` rebuilds every leaf
for the module.

## Measured

`bridge/measure/notes.py` (`measurements/notes_module.json`): state of 4,096 notes and 2,049 nullifiers, executor
cycles per join-split = (256 − 1 join-splits) / 255.

| Join-split | Bytes on chain (WU) | Cycles | Metal-s (*derived*) | Per block, verifier shared (*derived*) | M4 Pros for a block every 10 min (*derived*) |
|---|---:|---:|---:|---:|---:|
| 1-in-2-out (payment + change) | 80 | 84,933 | 3.3 | 49,673 | 270 |
| 2-in-2-out (merge + pay) | 96 | 125,505 | 4.8 | 41,395 | 332 |
| Compact rollup transfer (for comparison) | 11.2 | 54,166 | 2.1 | ≈ 329,000 | ≈ 1,140 |

- **About 7–9× the bytes and 1.6–2.3× the cycles of a compact-rollup transfer.** Privacy costs bytes because the
  chain must carry fresh nullifiers and commitments for each payment, where the rollup carries a balance diff.
- **An empty batch costs 137k cycles** (accounts: 49k): two depth-32 trees, old and new root.
- **Guest work on the way** (all on identical inputs, 2-in-2-out at 256):

  | Step | Cycles | WU |
  |---|---:|---:|
  | First version | 198,691 | 128 |
  | Tag midstate, shared empty-subtree table, 16-byte nullifiers | 142,815 | 96 |
  | One aligned `compress256` call per hash (the zkVM's sha2 copies unaligned blocks to the heap) | 125,505 | 96 |

  What is left: the signature MSM (the account module's code, ≈ 25%), copies (≈ 25%), SHA-256 (13%).
- **Lifecycle on gsr-net's consensus code** (`bridge/runs/test_notes.py`, `measurements/notes_lifecycle.json`, stand-in
  verifier). 20 transactions pass or fail as expected; 20 program checks pass, among them the guest agreeing with
  the native program on all 20 inputs.
  - Covered: genesis; deposits; a settlement with two join-splits and a withdrawal; settle_any with three forced
    requests (one honoured, two rejected); a 2-in-2-out settlement; freeze_request and the request refund at
    239 B; freeze_timeout; two rescues; a lone leaver's `rescue_shared` with a certificate of a shared V.
  - Refused: double spends (one batch, across batches, in a rescue); unsigned and wrongly signed spends; inflation;
    a forged note; a second nullifier key; dust withdrawals; three inputs; a mismatched deposit commitment; a
    dishonest operator's low leaf and request `aux`.
- **Stand-in weights:**
  - S1 (2 deposits, 2 join-splits, 1 withdrawal): 5,231 WU.
  - S3 (one 2-in-2-out): 4,055 WU.
  - A rescue with two withdrawals: 2,022 WU.
  - A lone `rescue_shared`: 3,238 WU, plus a share of V (≈ 9.9 kWU at 32 claims, so ≈ 13 kWU in all, *derived*).
  - The leaves are the account module's sizes (settle_op 1,871 B, rescue 527 B, rescue_shared 912 B).

## Decisions

- **The module plugs in without framework changes beyond the request length.** freeze_request and the request
  refund read `bid`, `pk`, `dest` at fixed offsets, so the note request keeps that prefix. The framework's
  `REQ_LEN` became a module constant (`covenants.use_module`).
- **Genesis holds a 330-sat anchor and empty trees.** Commitments bind the bridge ID, which exists only once genesis
  is built, so there are no initial notes. The anchor keeps the head output standard and stays in the pool for good.
- **16-byte nullifiers, 32-byte commitments.** Blocking someone's note means finding a second preimage of its
  nullifier (2^128). A 16-byte commitment would bind a note's value only up to a 2^64 collision search, which is
  inflation. This saves 16 B per input.
- **The position is in the nullifier**, so two identical notes (same opening) are two spendable notes. A sender
  cannot make a recipient's note unspendable ("faerie gold").
- **Exits after a freeze: `rescue` only, no Script note exit.** The state replays from the DA, so anyone can prove
  a rescue for users who bring their openings and signatures (175 WU per exit with the account module's numbers;
  a rescue of two withdrawals here is 2,022 WU with the stand-in).
  - A Script exit would need cm membership, nullifier non-membership and an insertion: three depth-32 paths, about
    6 kWU each.
  - A Script exit would also update the frozen root, so exits would run one after another.
  - A lone user does not pay the whole verifier (≈ 308 kWU). `rescue_shared` (framework, built on `scale` for this
    module) settles the rescue with a certificate of a shared V: ≈ 13 kWU (*derived*).
- **Signatures, not a revealed spend secret.** The operator sees the openings, so a spend must be bound to its
  outputs by the owner's signature, otherwise the operator could redirect it.
- **Forced requests reveal `nk`.** Anyone can then compute the nullifiers of that address's other notes and see
  which of them were spent. Wallets should use one address (one `nk`) per received note. Values stay hidden.
- **Note delivery is off-chain.** The sender hands the recipient the opening. The chain carries no encrypted notes
  (that would add ≈ 100 B per output), so a lost opening is a lost note. A wallet can derive its own change notes'
  `rho` from its seed, and only received notes need a backup.

## v2: private to the operator too (design)

- The user proves the join-split (membership, nullifiers, conservation, signature) in a guest of their own:
  about 260k cycles, under one segment, so at most 35 s on an M4 Pro and 90 s on a CPU (*derived*).
- The operator receives only `(nullifiers, commitments, withdrawal, receipt)`. The settlement guest verifies each
  receipt by composition (`env::verify`, as the Q13 aggregation guest does) and inserts the nullifiers.
- **The user's proof is against a recent commitment root.** The settlement guest keeps a short history of roots
  (or a root-of-roots in the state), so proofs stay valid while other batches land.
- **Cost moves to users.** The operator's per-join-split work becomes a receipt resolution plus the tree inserts.
  Requests and the rescue are unchanged, because a forced request already opens its note.
- Not built: the user guest, the root history and composition per join-split are a project of their own.

## Files

| File | What |
|---|---|
| `bridge/zkproof/core/src/notes.rs` | The program (parse, trees, join-split, requests, T_rest) |
| `bridge/zkproof/methods/guest/src/bin/notes_transition.rs` | Its guest |
| `bridge/zkproof/core/examples/notes_ledger.rs` | Native runner |
| `bridge/notes.py` | Module: fstate and F leaves, full trees, witness plan, requests, DA replay |
| `bridge/runs/test_notes.py` | Lifecycle, refusals, native-vs-guest |
| `bridge/measure/notes.py` | Bytes and cycles per join-split |
