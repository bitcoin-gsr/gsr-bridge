# Two-transaction settlement: an alternative to the verifier in S

On branch `scale` this design is back as an option next to the verifier in S, shared by up to 32 settlements
of any bridges (Q13, SPEC §5.1). The settlement S runs the STARK verifier in its own leaf (D-3). Until 2026-10-30 the bridge split this into two
transactions: a verifier transaction V ran the verifier and minted certificates, and a small S spent one. It was
implemented, reviewed and run with real proofs; the last commit with it is a3b4d1d. This note keeps the design and
its costs in case it is needed.

## Design

- **G_v → V.** A funding transaction G_v paid the verifier output `VSPK = form(N_verifier, prover_pk, VERIFY_ROOT)`.
  V spent it through a `verify_m` leaf (m ∈ {1, 2, 4}) with the witness `proof items, prover_sig, c_1 … c_m,
  prover_pk`, where `c_j = bridge_id_j ‖ th_j`. The leaf computed `PI = H(H(c_1) ‖ … ‖ H(c_m))` and ran the
  verifier on it (the guest's journal was `pi_1 ‖ … ‖ pi_m`, so `SHA-256(journal) = PI`). V then had to pay one
  330-sat certificate `form(N_cert, H(c_j), CERT_ROOT)` per `c_j`, plus change. V never spent the head.
- **Certificate.** Its one leaf required a head of that bridge at input 0, the certificate at input 1, and never
  the last input (review H-3: otherwise a fake head's 2-input `freeze_timeout` could destroy it).
- **S** spent head + certificate + deposits + requests + sponsor. It authenticated the certificate by reflecting V
  (non-witness serialization whose txid is input 1's prevout) and V's parent G_v (output 0 is the VSPK of the
  prover key in the witness), as the lineage check does for heads. Without the reflection anyone could pay to the
  certificate form (T3). The config carried `CERT_ROOT` and `VERIFY_ROOT` (209 B).

## Costs

Measured before D-3 (`measurements/zkproof_v.json`, `cost_model.json` at a3b4d1d) and after:

| | Two transactions | Verifier in S (D-3) |
|---|---|---|
| One settlement of an empty batch | G_v 616 + V 307,543 + S 4,401 WU ≈ 312.6 kWU | 309,820 WU |
| Room for the batch | S alone up to 400 kWU | ≈ 90 kWU |
| Settlements per block per bridge | several: settlements chain in the mempool once their V's confirmed | one: two exceed the 404 kWU cluster |
| Bridges or settlements per proof | up to 4 (`verify4`: 308,598 WU) | 1 |
| Forced requests per block per bridge | 32 per S, and the operator could add S's | 32 |
| Losing fallback settler | its V confirms anyway (≈ 308 kWU of fees) | conflicts on the head, pays nothing |
| Transaction types, leaves, keys | G_v, V, S; `verify1/2/4`, the certificate leaf, the check in S; a prover key | S |

The certificate cost S about 2.5 kWU per settlement (its input, its reflection, V's certificate output).

## When it pays off

- **Throughput above ≈ 90 kWU of batch per block per bridge**: more than about 1,840 transfers to new accounts or
  400 withdrawals per block. Deposits and requests hit DMAX = RMAX = 32 first; in the merged design they can rise
  to about 112 and 85 per settlement before the room runs out.
- **Request spam.** With chained settlements the operator can process as many requests per block as it pays for,
  so forcing a freeze costs more than 32·K bonds.
- **Several small bridges** sharing one proof: at m = 4 each settlement carries a quarter of V (≈ 77 kWU).
- **Two proof systems** (SPEC §9): two certificates from two verifier transactions. Two RISC Zero-size verifiers
  do not fit one standard transaction.

The price is everything in the last table rows: two more transaction types, the certificate leaf and its review
fix, the reflection check in S, and a prover key.
