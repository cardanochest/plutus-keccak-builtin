---
CIP: ?
Title: Keccak-f[1600] permutation builtin for Plutus Core
Category: Plutus
Status: Proposed
Authors:
    - cardanochest (BIKES stake pool)
Implementors: []
Discussions:
    - https://github.com/cardanochest/plutus-keccak-builtin
Created: 2026-12-08
License: CC-BY-4.0
---

## Abstract

This CIP adds one builtin to Plutus Core: `keccak_f1600`, the Keccak-f[1600] permutation from FIPS 202. It takes a 200-byte state and returns the permuted 200-byte state. Scripts can then build SHAKE128, SHAKE256, cSHAKE, TurboSHAKE and KangarooTwelve themselves, at a cost of a few cheap bytestring operations per block. These extendable-output functions are needed for standard ML-DSA (FIPS 204), FN-DSA/Falcon, ML-KEM (FIPS 203), the SHAKE parameter sets of SLH-DSA (FIPS 205) and HAWK. Today Plutus can't verify any of these at a usable cost.

## Motivation: why is this CIP necessary?

Plutus already has `keccak_256` (CIP-0101) and `sha3_256`. Both return a fixed 32-byte digest of the whole message. Neither gives access to the sponge, so a script can't produce SHAKE output of arbitrary length or continue squeezing. Post-quantum schemes depend on exactly that:

| Scheme | Use of Keccak | Permutations per verification (approx.) |
|---|---|---|
| ML-DSA-44 (FIPS 204) | SHAKE128 to expand the public matrix A, SHAKE256 for tr, mu, c̃ and SampleInBall | ~99 [^batch] |
| FN-DSA-512 / Falcon (FIPS 206 draft) | SHAKE256 hash-to-point | 9 |
| SLH-DSA-SHAKE-128s (FIPS 205) | SHAKE256 for every F, H and T call | thousands |
| ML-KEM (FIPS 203) | SHAKE128/256, SHA3 | tens |

[^batch]: Counting each SHAKE stream on its own. Our ML-DSA-44 verifier below runs only 24 permutations, because it computes the 16 SHAKE128 streams of ExpandA together, bit-interleaved, in 5 wide permutations. Each wide permutation costs about 1.5 times a single one, so batching helps but doesn't remove the cost, and it only works for independent streams: tr, mu and c̃ are sequential.

Without a builtin, a script has to run the permutation out of the CIP-0122/0123 bitwise builtins, roughly a few thousand bytestring operations per permutation.

### Measured cost in a script today

Ryun1's "Keccak spike" on the plutus-ml-dsa-44 challenge proposal (improve.blue issue #44, 7 Dec 2026) measured SHAKE in Aiken v1.1.21 against hashlib vectors:

| Variant | Memory per permutation | CPU per permutation | Permutations per transaction (16.5M memory) | Fee per permutation |
|---|---|---|---|---|
| Naive (FIPS 202 as written) | 207.6M | 61.6B | 0 | ~16.4 ADA |
| Unrolled, one operation per lane | 3.85M | 1.28B | 4.3 | ~0.31 ADA |
| Rows (theta and chi on 40-byte rows) | 3.58M | 1.07B | 4.6 | ~0.28 ADA |

From his permutation count (~99 per ML-DSA-44 verification), Keccak alone comes to about **23 times one transaction's memory, about 31 ADA**, before any NTT or arithmetic.

Our own heavily optimized hand-written UPLC, measured with the challenge judge and the pinned PV11 mainnet cost model, reaches **about 0.084 ADA per permutation (378M CPU, 0.99M memory), at most 16 permutations per transaction**. The program, test cases and the commands to reproduce this are in `measurements/keccak/`.

We have also built a complete ML-DSA-44 verifier in hand-written UPLC (12.4 KB, under the script size cap). It's correct on valid signatures, one-bit signature and key flips, and all 30 NIST ACVP ML-DSA-44 sigVer vectors. It costs **about 4.47 ADA per verification for short messages (31.1B CPU, 38.7M memory)**, about 3.1 times one transaction's CPU limit and 2.3 times its memory limit. **SHAKE hashing is about 2.3 ADA of that, half the total**, even with batching of independent SHAKE streams, and the permutation itself is at the floor of what the current builtins allow. The NTT and other arithmetic make up the rest. Optimizing the script further doesn't close the gap; the hashing needs a builtin. With `keccak_f1600`, we estimate a verification would fall to about 2–2.5 ADA (not measured).

Falcon shows the same split. Our Falcon-512 verifier (https://github.com/cardanochest/plutus-falcon) costs about 0.56 ADA and fits one transaction, but only because it uses the Keccak-PRNG hash-to-point of EIP-8052, which runs on the existing `keccak_256` builtin. Standard Falcon hashes with SHAKE256: 9 permutations; measured, that version costs ~1.32 ADA for short messages and uses 86% of a transaction's memory (`falcon512_shake256.uplc` in the same repository). With `keccak_f1600` the standard version would cost about the same as the Keccak variant.

Other chains hit the same wall. On Ethereum, Fireblocks had to build Keccak-f[1600] from ordinary opcodes for its ML-DSA verifier because the KECCAK256 opcode can't compute SHAKE, and EIP-8052 (Falcon precompile) notes that SHAKE256 is inefficient on the EVM because the permutation has no opcode.

**With a builtin:** Keccak-f[1600] runs in about a microsecond in native code, so a constant cost comparable to a short `blake2b_256` call is expected. ML-DSA-44's hashing would go from not fitting in a transaction at all to a small part of the fee.

### Relation to CIP-0206

CIP-0206 (Quantova Inc, PR #1300, merged 8 Dec 2026) defines whole-scheme `verifyMlDsaSignature` and `verifySlhDsaSignature` builtins. This CIP complements it and doesn't compete:

- **Scheme-agnostic.** One primitive serves ML-DSA, Falcon, HAWK, ML-KEM, SLH-DSA-SHAKE, and schemes or parameter sets that aren't standardized yet (CIP-0206 itself defers Falcon and SQIsign). Each new scheme doesn't need its own hard fork.
- **Small and fixed-cost.** The input is always 200 bytes, so costing is a single constant.
- **Low risk.** It's a public, keyless, fixed-size function. There's no signature or key parsing, so there are no encoding or malleability decisions to make at the protocol level.
- **Useful alongside CIP-0206.** Scripts can verify variants that CIP-0206 doesn't cover: contexts, prehashing, hybrid constructions, and protocols such as zk transcripts that need SHAKE or cSHAKE for reasons other than signatures.

## Specification

### New builtin

```
keccak_f1600 :: BuiltinByteString -> BuiltinByteString
```

- **Input:** a bytestring of exactly 200 bytes, interpreted as the 1600-bit Keccak state using the FIPS 202 byte convention: lane `A[x, y]` (0 ≤ x, y < 5) is the 64-bit little-endian word at byte offset `8·(x + 5·y)`.
- **Output:** the 200-byte state after Keccak-p[1600, 24] (all 24 rounds, round constants and rotation offsets as in FIPS 202 §3), in the same layout.
- **Errors:** if the input length isn't 200, evaluation fails.

### Optional variant (for discussion)

```
keccak_p1600 :: BuiltinInteger -> BuiltinByteString -> BuiltinByteString
```

This applies the last `n` rounds of Keccak-p[1600, 24] (1 ≤ n ≤ 24; otherwise it fails), which gives 12-round TurboSHAKE and KangarooTwelve (RFC 9861). The author prefers to standardize `keccak_f1600` alone unless reviewers see demand.

### Costing

The input size is fixed, so CPU is a single constant set by benchmarking (CIP-0035 process), and memory is 25 (the output size in 64-bit words).

### Test vectors

From the reference implementation in this repository (`reference/keccak_f1600.py`), which is cross-checked against Python's `hashlib` SHA3-256, SHAKE128 and SHAKE256 through a sponge built on it:

- `keccak_f1600(0x00 × 200)` =
  `e7dde140798f25f18a47c033f9ccd584eea95aa61e2698d54d49806f304715bd57d05362054e288bd46f8e7f2da497ffc44746a4a0e5fe90762e19d60cda5b8c9c05191bf7a630ad64fc8fd0b75a933035d617233fa95aeb0321710d26e6a6a95f55cfdb167ca58126c84703cd31b8439f56a5111a2ff20161aed9215a63e505f270c98cf2febe641166c47b95703661cb0ed04f555a7cb8c832cf1c8ae83e8c14263aae22790c94e409c5a224f94118c26504e72635f5163ba1307fe944f67549a2ec5c7bfff1ea`
  (first lane `0xF1258F7940E1DDE7`, as in the Keccak team's published intermediate values)
- Applying `keccak_f1600` twice to the zero state gives
  `3ccb6ef94d955c2d6db55770d02c336a6c6bd770128d3d0994d06955b2d9208a56f1e7e5994f9c4f38fb65daa2b957f90daf7512ae3d7785f710d8c347f2f4fa59879af7e69e1b1f25b498ee0fccfee4a168ceb9b661ce684f978fbac466eadef5b1af6e833dc433d9db1927045406e065128309f0a9f87c434717bfa64954fd404b99d833addd9774e70b5dfcd5ea483cb0b755eec8b8e3e9429e646e22a0917bddbae729310e90e8cca3fac59e2a20b63d1c4e4602345b59104ca4624e9f605cbf8f6ad26cd020`
- Conformance: a script sponge (rate 136, suffix `0x06`) over `keccak_f1600` must equal `sha3_256` for any message. The existing builtin gives an on-chain cross-check.
- Failure: inputs of 0, 199 and 201 bytes must fail.

## Rationale: how does this CIP achieve its goals?

**Why the permutation, not `shake128`/`shake256`?**
- A SHAKE builtin needs an output-length argument, a cost model that depends on both input and output length, and a builtin or parameter per capacity and domain suffix. The permutation needs none of these.
- Schemes use the sponge in ways a one-shot hash doesn't cover: incremental squeezing during rejection sampling (ML-DSA ExpandA, Falcon hash-to-point), absorbing shared prefixes once, and cSHAKE/TurboSHAKE domain separation. All of these are simple script logic on top of the permutation.
- Padding, absorbing (XOR into the rate) and squeezing (slicing) use existing builtins (`xorByteString`, `sliceByteString`, `appendByteString`) and cost little next to the permutation.

**Why not a general lane-vector or SIMD builtin?** That's a much larger design question. Keccak-f[1600] is stable, standardized and widely implemented, with one obvious specification.

**Implementation.** cardano-base already links Keccak code for `keccak_256` and `sha3_256`. The permutation is about 100 lines of portable C (for example the XKCP reference). Constant-time execution doesn't matter because all inputs are public.

**Backward compatibility.** It's a new builtin with no change to existing ones, and it can be enabled across Plutus V1–V3 like the protocol-version-11 builtins.

## Path to Active

### Acceptance Criteria

- [ ] Plutus: specification, production implementation and costing of `keccak_f1600` merged in the Plutus repository.
- [ ] Plutus: the test vectors above, plus a property test that a Plutus sponge over `keccak_f1600` matches `sha3_256` and `keccak_256`.
- [ ] Ledger: the builtin enabled in a protocol version and cost model update.
- [ ] Released in a node version and enabled on mainnet by a hard fork.

### Implementation Plan

- [ ] Benchmark the native permutation on the reference machine to set the CPU constant.
- [x] In-script baselines measured (Ryun1's Aiken spike; our hand-written UPLC Keccak and full ML-DSA-44 verifier).
- [ ] A reference SHAKE128/SHAKE256 library on top of the builtin (Plinth and Aiken).

## Copyright

This CIP is licensed under [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/legalcode).
