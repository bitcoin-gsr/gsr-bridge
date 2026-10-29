Fixtures copied from ekrembal/gsr-stark-verifier @ e555d6c (MIT, see LICENSE-gsr-stark-verifier):
- stwo-spend.hex = recursive-stwo/reports/spend.hex
- risc0-spend.hex = risc0-succinct/reports/spend.hex
They are mined gsr-full spends; port.py converts their tapscripts to gsr-net and reuses their witness proof items unchanged.
