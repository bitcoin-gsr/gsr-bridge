# Scalability improvements on `scale`

What branch `scale` changed against `main`, the simple showcase bridge, and what it buys. Labels: **measured**
(run here), **derived** (arithmetic on measured numbers), **estimated** (our assumption, stated). The baseline is
`docs/notes/scalability.md` (`main`, whole-tree guest).

## Answer

| | `main` | `scale` | Label |
|---|---|---|---|
| Guest cost per account in the tree | 54,300 cycles; an empty batch at 1M accounts ≈ 579 Metal-hours | 0; an empty batch is 36k cycles at 1k, 16k or 100k accounts | measured |
| Transfer to a new account (16k accounts) | 4.2M cycles | 38.2k cycles | measured |
| Transfer between distinct accounts, batch of 1,024 | 468k cycles | 32k cycles | measured, same inputs |
| On-chain data per changed account | 48 B | 5.6 B existing, 37 B new | measured |
| Transfers per 400 kWU settlement | 920 | 8,066 | derived |
| Transfers per block, one settlement filling the block | ≈ 37,600 (data only; the whole-tree guest could not prove them) | ≈ 329,000 (≈ 549 TPS, 12 WU per transfer all-in) | derived |
| Verifier cost per settlement | 309,820 WU | 15,971 WU when 32 settlements share one V (310,066 alone) | derived |
| Bridges that can settle in one block | 12 | 250 with a shared V | derived |

A base-layer payment is 616 WU; L1 carries 6,493 per block (10.8 TPS).

## Steps

1. **A generic peg** (4d0501f, `docs/notes/client-side.md`). The bridge is a BTC peg with pluggable side
   systems: the framework is shared, each module brings its guest, exit leaves and on-chain data format.
2. **Module boundary** (86605c2). Framework: `covlib.py`, `covenants.py`, `peg.py`, `transactions.py`. Account
   rollup: `accounts.py` and `zkproof/core`. Every leaf script stayed byte-identical.
3. **Q12, touched part of the tree** (3616e72). The guest takes the touched leaves, the siblings off their paths
   and an operator-chosen index for every credit, so its cost grows with the batch, not with the number of
   accounts. Forced requests name their account index (179 B). A key may end up with two accounts, which only
   splits its balance.
4. **Q5, diff-encoded on-chain data** (025b7e8, SPEC §8). Per changed leaf: varint index gap, varint (nonce delta
   << 1 | new), the key only for a new account, varint balance. A settlement grows by exactly these bytes.
5. **The consensus limit** (371cfe0). 400 kWU per transaction is policy. GSR's 0xc2 leaves take 4 MB stack
   elements, and a stand-in settlement with 3.68 MB of data passes the consensus code (154M of a 36.8B varops
   budget); with the real verifier it is 3.99 MWU and fits a block.
6. **Q13, shared verifier** (667b351, SPEC §5.1). One verifier transaction V certifies up to 32 settlements of any
   bridges and modules; each settlement spends a 330-sat certificate instead of running the verifier, and keeps
   its own verifier as a fallback. The config grows by 32 B (`CERT_ROOT`). The aggregation guest verifies each
   settlement's receipt (RISC Zero composition); V ran with the real verifier on a real aggregation receipt
   (307,896 WU, `measurements/zkproof_shared_v.json`).
7. **Q15, verifier size** (17e36dd, `docs/notes/verifier-size-levers.md`). 26-byte digests: 284 kWU. Blowup 16 and
   25 queries keep 100 bits: 222 kWU. Smallest at about 100 bits: 168 kWU (−46%). All need a RISC Zero prover
   fork; RISC Zero caps this circuit at 102.5 bits.
8. **Batch signature check** (9c95028). Transfer and withdrawal signatures are checked with one BIP 340 batch
   equation (Pippenger, RISC Zero's accelerated points): −37% per transfer at a batch of 1,024; 70 withdrawals take
   7.8M cycles instead of 20.6M (`measurements/batch_verify.json`).
9. **Guest cycles** (cd09afb, `measurements/guest_cycles.json`). The tree root is hashed once, level by level,
   instead of a path per update; the host passes the y of every lifted point, so the guest checks the curve
   equation instead of a square root; point additions write in place. 296k → 54k cycles per transfer.
10. **Q13 aggregation guest** (d0d9a5c). V ran with the real verifier on a real aggregation receipt of two
    settlements: 307,896 WU, passes consensus.
11. **Rescue** (5ec62ce, SPEC §7.4, `measurements/rescue.json`). After a freeze anyone with a proof settles signed
    withdrawals on the frozen pool: 175 WU per exit, 1M accounts in ≈ 48 blocks instead of 690.
12. **Caps** (dce70bd). 256 deposits and 256 requests per settlement instead of 32; forcing a freeze by request
    spam costs ≈ 3.7 BTC of bonds instead of 0.46. One V also covers consecutive settlements of one bridge (Q14).
13. **Rescue with a certificate** (`rescue_shared`, SPEC §7.4). A lone leaver rescues with a share of V instead of
    a whole verifier: ≈ 13 kWU instead of ≈ 308 kWU; one V covers successive rescues of one pool.
14. **Guest cycles, second pass** (`docs/notes/decisions-autonomous-run.md`, section 11). The batch check's MSM copies
    no points (two slots per sum, signed digits). The tree and signature hashes call the SHA-256 compression function
    on aligned buffers, and the touched leaves are a sorted vector. 54k → 32k cycles per transfer.

## Provers scale with the load

A transfer costs 1.2 s on an M4 Pro with Metal, so one machine proves about 70,500 transfers a day (derived). The
number of provers follows the sustained transfer rate, not the number of accounts or the block size:

| Sustained load | M4 Pros (Metal) |
|---|---:|
| 100,000 transfers a day | ≈ 2 |
| 1 TPS (86,400 a day) | ≈ 2 |
| About today's L1 volume, 500,000 a day (estimated volume) | ≈ 7 |
| L1 parity, 10.8 TPS | ≈ 13 |
| 100 TPS | ≈ 122 |
| One bridge filling every block, 549 TPS | ≈ 670 |

- **Cadence does not change the compute.** A daily settlement spreads the same proving over the day; it smooths
  peaks, it does not save machines.
- **Hardware cost per transfer** is about $0.00002 (estimated: a $1,400 Mac mini over three years), small next to
  an L1 fee. The machine count is a question of scale of operation, not of cost per payment.
- **The number can still fall, but less in the guest.**
  - The copy-free MSM gave 1.7× (54k → 32k), more than the 1.3× estimated here before.
  - At 1,024 transfers, RISC Zero's accelerated point additions are 35% of the cycles, SHA-256 compressions 13%, and
    copies and paging 11% each.
  - GLV would roughly break even in the guest (estimated).
  - NVIDIA GPUs with RISC Zero's CUDA prover, or a proving market, are several times faster per machine (estimated,
    not measured).

## Not scaled yet

- **Exits without a prover** are bound by L1: a Script exit is 2,753 WU, about 1,450 per block, so 1M accounts need
  about five days of full blocks to leave. With a prover, `rescue` (SPEC §7.4) takes 175 WU per exit: ≈ 48 blocks.
- **Real proofs.** Q13's V ran with real proofs (two small settlements and their aggregation, proven on CPU); a
  regtest rerun of the whole lifecycle with real proofs of the current guest is still to do. `rescue` and
  `rescue_shared` were mined on regtest with the stand-in verifier.
- **Measurement files refreshed on 2026-10-31:** `cost_model`, `zkproof_v`, `shared_verifier`, `amortization` and
  `rescue`. An empty settlement is now 310,066 WU (309,820 on `main`): the settle leaf grew by 232 B with the
  256-item caps and the Q13 config.
- **`scalability.json` is the pre-Q12 study.** Its scenarios give whole trees without nodes, which the Q12 guest
  rejects, and its cycles-against-accounts fits describe the old whole-tree guest. Current cycles are in
  `guest_cycles.json` and `compact_rollup.json`; only its proving seconds per segment are still read.

**Tests on `scale`:** offline suite 89 consensus cases (62 on `main`) and 6 program checks, difftest 62/62, MSM unit test against k256, regtest
lifecycle with DA replay from chain data, including `rescue`, `rescue_shared` and a stale rescue rejected after a
Script exit.
