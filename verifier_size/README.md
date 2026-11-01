# verifier_size/: Ekrem's STARK verifiers in gsr-net Script

**Origin.** The verifiers are Ekrem's: the committed single-spend verifiers of
[ekrembal/gsr-stark-verifier](https://github.com/ekrembal/gsr-stark-verifier) @ e555d6c, built for jmoik gsr-full
@ d279905. The converter and the checks are written here. Until 2026-10-30 this directory was
`prototype/verifier_port/`, then `bridge/stark_verifier/` (with `bridge/measure/measure_verifier_tx.py`) until
2026-11-01. The bridge does not import anything here.

**Role now.** The bridge's own verifier does not use this port: it is generated from gsr-stark-verifier's
`risc0-succinct/tools` (gsr-rollup's `rollup/zkproof/verifier.py`). This directory supplies two measurements:
- the RISC Zero verifier **as ported** (390,426 WU alone in a leaf), the baseline in `docs/VERIFIER_SIZE.md` §C1;
- the **Stwo** verifier, compressed by `measure_verifier_tx.py` with `gsr anchor` + `gsr compress`,
  for the comparison in §C7.

**Method.** The witness proof items are copied byte for byte from the committed spends (`fixtures/`). The
tapscript is converted, the control block is rebuilt (NUMS key, one 0xc2 leaf) and the funding outpoint is new.
Both ported spends pass consensus, were accepted by gsr-net's `testmempoolaccept` and were mined on a private regtest
node. The full record, including a static opcode histogram, is `measurements/stark_verifier.json`.

## Results (measured unless labelled)

| | Stwo | RISC Zero |
|---|---:|---:|
| **Weight, gsr-net port** | **364,611 WU** | **390,426 WU** |
| Weight on gsr-full (cited) | 370,387 WU | 388,398 WU |
| Varops / budget | 1.31 B / 3.65 B (35.8%) | 1.77 B / 3.90 B (45.3%) |
| Unrolled script / 4 MB limit | 1,054,095 B (26%) | 3,361,215 B (84%) |
| Tapscript (of which macro declarations) | 139,129 B (5,638 B) | 160,600 B (13,356 B) |
| Proof items (unchanged) | 224,896 B in 56 items | 227,724 B in 762 items |
| Regtest | mined, block 112 | mined, block 114 |

Cited rows: ekrem:recursive-stwo/README.md:9-19 and ekrem:risc0-succinct/reports/cost-report.json:2-16. Varops are
not comparable across the two nodes (different schedules); weight is.

`checks.py` (measured):
- a tampered proof byte fails (Stwo `EQUALVERIFY`, RISC Zero `VERIFY`), and so does a dropped last proof item;
- the inline unrolled script passes, and varops(macro) − varops(inline) equals the computed unrolling charge exactly.
  Inline, RISC Zero would weigh 3,591,041 WU, so macros are what make it fit;
- **the original gsr-full script, unconverted, succeeds on gsr-net with 0 varops**: 0xbb (gsr-full's OP_DEFINE) is
  OP_SUCCESS187 there. A byte-for-byte replay is anyone-can-spend; policy rejects it (DISCOURAGE_OP_SUCCESS).

## Converter (`convert.py`)

It tokenizes with full pushdata awareness, so data bytes are never rewritten:
1. The prologue `<body> <id> OP_DEFINE` triples become `OP_MACRO CompactSize(len) body`, in definition order.
2. `<id> OP_INVOKE` becomes `OP_CALLMACRO <index>`.
3. gsr-full's `<n> OP_MULTI OP_ADD | OP_DROP | OP_CAT` is expanded (gsr-net has no OP_MULTI; 0xbf is OP_TX there).
4. OP_TX 0xbd is renumbered to 0xbf (neither spend contains it).
5. It refuses non-literal ids or counts, forward or self references, OP_DEFINE outside the prologue, CODESEPARATOR in
   a body, and any gsr-net OP_SUCCESS in its output.

The gsr-full and gsr-net macro semantics differ (runtime functions vs static declarations, 4 MB of invoked bodies vs
4 MB of unrolled script, per-call vs per-script cost), but none of the differences matters for these scripts: all ids
are literals, there are no forward calls and no invokes inside IF arms.

## Reproduce

From the repository root. `VP_EXT` (default: the local gsr-stark-verifier checkout, `gsrlib.SV`) is read only if
`fixtures/` is missing; `VP_SCRATCH` (default `bridge/build/vp`) holds `state.json` and the regtest datadir.

```sh
P=verifier_size
python3 $P/convert.py $P/fixtures/stwo-spend.hex -o stwo.hex   # converter report (JSON)
python3 $P/port.py measure        # consensus: gsr test_bitcoin vector runner
python3 $P/checks.py              # the checks above
python3 $P/port.py gsrnet-fund    # 2 x 0.001 BTC from wallet "miner" on gsr-net
python3 $P/port.py gsrnet-accept  # testmempoolaccept on gsr-net (never broadcast)
python3 $P/port.py regtest        # private regtest (rpc 28543, p2p 28544): fund, send, mine, stop
```

Files: `tapscript.py` (tokenizer, tx parser), `convert.py`, `port.py` (build, measure, gsr-net, regtest), `checks.py`,
`measure_verifier_tx.py` (each verifier alone in a leaf, `stwo_c` compressed → `measurements/measure_verifier_tx.json`).
`histogram.py` and `report.py` were removed on 2026-10-30 (in git at e38061b); their results are in the JSON.

The 2026-10-12 gsr-net run left two 0.001 BTC outputs (`8deb8a29…3e30:0`, `24610667…8286:0`) locked in the verifier
addresses: spending them needs a transaction carrying the full verifier, which gsr-net's blocks cannot hold.
