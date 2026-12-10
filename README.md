# plutus-keccak-builtin

**Plutus can't compute SHAKE, so the post-quantum signatures NIST standardized can't be verified in a Cardano script at a usable cost. One small builtin, the Keccak-f[1600] permutation, would fix that.**

- `CIP-draft.md`: the proposal, in CIP format.
- `reference/keccak_f1600.py`: a reference permutation and sponge, checked against Python's `hashlib`, which also prints the test vectors. Run `python3 reference/keccak_f1600.py`.
- `measurements/keccak/`: the hand-written UPLC permutation we measured, with test cases, judge results and the commands to reproduce the numbers.

## The gap

Plutus has `keccak_256` (CIP-0101) and `sha3_256`, but both fix the padding and return 32 bytes. ML-DSA, Falcon, ML-KEM, HAWK and the SHAKE sets of SLH-DSA need SHAKE128/SHAKE256: a different domain byte and output of any length. So a script has to build Keccak-f[1600] itself from the bitwise builtins (CIP-0122/0123).

As of 8 December 2026 I found no CIP, open PR or Plutus issue proposing a SHAKE or Keccak-f builtin.

## Measured cost today

| Source | Cost per permutation | Per transaction |
|---|---|---|
| Ryun1's Aiken spike, best variant (improve.blue #44) | 3.58M memory, 1.07B CPU, ~0.28 ADA | ~4.6 permutations |
| Our hand-written UPLC (challenge judge, PV11 mainnet cost model) | 0.99M memory, 378M CPU, ~0.084 ADA | 16 permutations |

Our measurement is reproducible: the program, test cases and commands are in `measurements/keccak/`.

ML-DSA-44 needs about 99 permutations per verification when each SHAKE stream is hashed on its own. (Our verifier below needs 24, because it runs ExpandA's 16 independent SHAKE128 streams together, bit-interleaved, in 5 wide permutations that each cost about 1.5 single ones. That only works for independent streams: tr, μ and c̃ are sequential.) Ryun1's estimate for Keccak alone is about 23 times a transaction's memory, about 31 ADA.

### A full ML-DSA-44 verifier, measured (8 Dec 2026)

We built a complete FIPS 204 ML-DSA-44 verifier in hand-written UPLC (12.4 KB, under the 16 KB script cap). It's correct on 66 cases: valid signatures for messages from 0 to 1,000 bytes, one-bit signature and key flips, and all 30 NIST ACVP ML-DSA-44 sigVer vectors.

| | Execution cost (short message) | Share |
|---|---|---|
| **Whole verification** | **~4.47 ADA, 31.1B CPU, 38.7M memory** | |
| SHAKE hashing (tr, ExpandA, c̃, μ, SampleInBall) | ~2.3 ADA | **~50%** |
| NTT and other arithmetic | ~2.2 ADA | ~50% |

- That's about **3.1 times one transaction's CPU limit and 2.3 times its memory limit**. Each extra 136 bytes of message adds one more permutation, about 0.085 ADA.
- **Estimated with a native permutation:** about 2–2.5 ADA per verification, roughly half of today's cost (estimate, not measured).
- **Half the cost is Keccak, and the permutation design has hit its floor.** A `keccak_f1600` builtin removes most of that half, and does the same for Falcon, ML-KEM and the SHAKE sets of SLH-DSA.
- For scale, Ryun1 converts CIP-0206's 0.84 ms ML-DSA-44 benchmark to about 0.06 ADA for a whole-scheme builtin.

### Falcon

Our Falcon-512 verifier (https://github.com/cardanobikes/plutus-falcon) costs about **0.56 ADA** and fits one transaction, but only because it uses EIP-8052's Keccak-PRNG hash-to-point on the existing `keccak_256` builtin. Standard Falcon hashes with SHAKE256: 9 permutations, **~1.32 ADA measured** (same repo, `falcon512_shake256.uplc`). A `keccak_f1600` builtin would bring the standard version down to about the variant's cost.

## The proposal

```
keccak_f1600 :: BuiltinByteString -> BuiltinByteString   -- exactly 200 bytes in and out
```

It has a fixed cost and covers every scheme, so it complements CIP-0206's whole-scheme ML-DSA and SLH-DSA builtins. Details, test vectors and rationale are in `CIP-draft.md`.

## Sources and credits

Everyone whose work this builds on or cites:

**Cardano**
- **Ryun1**: improve.blue and the cardano-pq-challenges harness (`uplc-judge`, pinned PV11 cost model) used for our measurements. Also the plutus-ml-dsa-44 proposal and Keccak spike with the Aiken measurements and permutation count above: https://github.com/Ryun1/improve.blue/issues/44 , and the plutus-slh-dsa builder issue that first flagged ML-DSA as blocked on SHAKE: https://github.com/Ryun1/auto-research-challenge-builder/issues/121
- **Quantova Inc** (quantova-inc): CIP-0206, ML-DSA and SLH-DSA verification builtins: https://github.com/cardano-foundation/CIPs/pull/1300 , and the ML-DSA-44 KES leaf proposal: https://github.com/cardano-foundation/CIPs/pull/1341
- **CIP-0206 reviewers and editors:** rphair, Crypto2099, perturbing, paweljakubas.
- **Koz Ross** (MLabs): CPS-0027, Approaches to post-quantum signatures, and the bitwise builtins this work runs on, CIP-0122 (logical operations) and CIP-0123 (shifts and rotations): https://cips.cardano.org/cip/CIP-0122 , https://cips.cardano.org/cip/CIP-0123
- **Sergei Patrikeev and Iñigo Querejeta-Azurmendi** (authors), **Michael Peyton Jones** (implementor): CIP-0101, `keccak_256` in Plutus: https://cips.cardano.org/cip/CIP-101
- **CIP-0035**, the process for Plutus Core changes: https://cips.cardano.org/cip/CIP-0035

**Keccak and standards**
- **Guido Bertoni, Joan Daemen, Michaël Peeters and Gilles Van Assche** (Keccak team): Keccak, the XKCP reference code, and the published intermediate values used to check our test vector: https://keccak.team/keccak_specs_summary.html
- **NIST**: FIPS 202 (SHA-3/SHAKE), FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA).
- **RFC 9861**: KangarooTwelve and TurboSHAKE: https://www.rfc-editor.org/rfc/rfc9861

**Other chains**
- **Oren Yomtov / Fireblocks**: ML-DSA-44 on the EVM with a hand-built Keccak: https://www.fireblocks.com/blog/post-quantum-signatures-ethereum-cheaper-gas
- **Renaud Dubois, Simon Masson, Antonio Sanso, Marius van der Wijden, Kevaundray Wedderburn, Zhenfei Zhang and Nicolas Consigny**: EIP-8052, Falcon precompile: https://eips.ethereum.org/EIPS/eip-8052
- **Renaud Dubois, Simon Masson and Yoon Hyoung Lee**: EIP-7885, NTT precompile: https://eips.ethereum.org/EIPS/eip-7885
- **Ralph Ankele**: SIMD-0095, extendable-output hashing on Solana: https://github.com/solana-foundation/solana-improvement-documents/pull/95

**This repository**
- cardanobikes (BIKES stake pool): author.
- Research, measurements, reference code and drafting were done with Claude (Anthropic) as an AI assistant.

## License

Documents CC-BY-4.0 (`LICENSE-docs`). Code Apache-2.0 (`LICENSE`).
