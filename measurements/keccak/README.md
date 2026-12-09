# Keccak-f[1600] in hand-written UPLC: reproducible measurement

The cheapest Keccak-f[1600] permutation we have in a Plutus script today, so anyone can check the per-permutation cost quoted in the proposal.

## Result (PV11 mainnet cost model, measured 8 Dec 2026)

| | CPU | Memory | Fee |
|---|---|---|---|
| Program with 1 permutation | 410.7M | 1,089,075 | 92,449 lovelace |
| Program with 2 permutations | 788.8M | 2,075,951 | 176,656 lovelace |
| **One permutation (difference)** | **378.1M** | **986,876** | **84,207 lovelace (~0.084 ADA)** |

- At 16.5M memory and 10B CPU per transaction, that's **at most 16 permutations per transaction** (memory-bound), before doing anything else.
- ML-DSA-44 needs about 99 permutations per verification when each SHAKE stream is hashed on its own.
- Fees exclude the script-size fee (15 lovelace per byte; the programs are 1,264 and 1,266 bytes).

All 5 test states match `reference/keccak_f1600.py` for 1 and 2 permutations (`result_x1.json`, `result_x2.json` against `expected.json`).

## Files

| File | What it is |
|---|---|
| `keccak_f1600_x1.uplc` | `\state -> keccak_f1600(state)`: 200 bytes in, 200 bytes out, FIPS 202 byte layout |
| `keccak_f1600_x2.uplc` | Same, applying the permutation twice (for the marginal cost) |
| `*.flat.hex` | The same programs flat-encoded, as the judge takes them |
| `cases.json` | 5 input states: all zero, all 0xFF, 3 random |
| `expected.json` | Reference outputs for 1 and 2 permutations |
| `result_x1.json`, `result_x2.json` | Judge output from our run |

## How it's built

- The state is one 200-byte string, kept byte-reversed internally so that lane rotations are plain `rotateByteString` calls (one conversion in and one out).
- Theta and chi work on the whole state with `xorByteString`, `andByteString`, `complementByteString` and shifts. Rho and pi slice the 25 lanes, rotate each and append them back together (25 slices, 24 rotations, 24 appends per round). That part is the floor of what the CIP-0122/0123 builtins allow.
- Round constants are full-state strings built once; the 24 rounds loop over them with `case` on a builtin list.
- A post-pass hoists builtin partial applications with constant arguments out of the loop, which saves about 2 CEK steps per constant per evaluation.
- Programs use UPLC 1.1.0 with `case` on builtin values (protocol version 11).

## Reproduce

Tools: Aiken v1.1.21 (for `aiken uplc encode`) and the `uplc-judge` from Ryun1's improve.blue repository (formerly cardano-pq-challenges), `challenges/plutus-slh-dsa/judge`, commit `dece57fc43ed7bfbe05ef4b0d7d760cfe4dcb2fb`, which pins the PV11 mainnet cost model.

Build the judge:

```
cd improve.blue/challenges/plutus-slh-dsa/judge
cargo build --release
```

Encode a program (or use the `.flat.hex` files as they are):

```
aiken uplc encode keccak_f1600_x1.uplc | od -An -v -tx1 | tr -d ' \n' > keccak_f1600_x1.flat.hex
```

Evaluate it on the cases:

```
uplc-judge eval --program keccak_f1600_x1.flat.hex --cases cases.json > result_x1.json
uplc-judge eval --program keccak_f1600_x2.flat.hex --cases cases.json > result_x2.json
```

Each case in the output carries `result`, `cpu`, `mem` and `fee_lovelace`. Compare `result` with `expected.json`, which holds `kf(state)` and `kf(kf(state))` from `reference/keccak_f1600.py` for each case.
