## Areion-PQ & ASURA-PQ: Post-Quantum Signatures (FAEST, SLH-DSA) & Wide-Block Hybrid Encryption (HPKE, TEM2-SIV, ASURA-SIV) Go + Assembly Reference Library

Go + Assembly reference implementation of three post-quantum and beyond-birthday-bound cryptographic tracks built on the **Areion-256** and **Areion-512** permutations (TCHES 2023) and the **ASURA-256** tweakable block cipher (INDOCRYPT 2024):
1. **FAEST-Areion & FAEST-ASURA**: VOLE-in-the-Head (VOLEitH) and QuickSilver degree-2 polynomial zero-knowledge signatures with the **288-S-box Round-9 Free-Witness Theorem** (FAEST-Areion-128s/f, FAEST-Areion-256s/f, FAEST-Areion-EM2-256s/f) and the **352-S-box Sub-Round-11 Free-Witness Theorem** (FAEST-ASURA-128s/f, FAEST-ASURA-256s/f).
2. **SLH-DSA-Areion & SLH-DSA-ASURA**: NIST FIPS 205 stateless hash-based signatures instantiated with clamped-capacity `DM512`, middle-tweak `TEM`, 4-way batched ASURA-256 tweakable Davies-Meyer (`SLHFAsura128`, `SLHFAsura256`), and `SoEM256` PRFs (SLH-DSA-Areion-128f/s, SLH-DSA-Areion-256f/s, SLH-DSA-Areion-TEM-256f, SLH-DSA-ASURA-128f/s, SLH-DSA-ASURA-256f/s).
3. **Areion-HPKE / Areion-TEM2-SIV & HPKE-ASURA / ASURA-SIV**: Post-quantum Hybrid Public-Key Encryption (ML-KEM-768 + `KDFExpand`), 512-bit wide-block misuse-resistant authenticated encryption (`TEM2SIV*`, 2^341.3 classical / 2^170.7 quantum Beyond-Birthday-Bound security), and 256-bit wide-block misuse-resistant authenticated encryption (`AsuraSIV*`, 2-stage nonlinear KDF + 4-way ASURA-256 XEX, 2^128 classical / 2^64 quantum security).

Built on **[`everanium/areion`](https://github.com/everanium/areion)**. Companion C + Assembly reference library: **[`everanium/areion-pq-c`](https://github.com/everanium/areion-pq-c)**.

[![Go Reference](https://pkg.go.dev/badge/github.com/everanium/areion-pq.svg)](https://pkg.go.dev/github.com/everanium/areion-pq)
[![golangci-lint](https://img.shields.io/badge/golangci--lint-passing-green)](https://golangci-lint.run)
[![Coverage](https://img.shields.io/badge/coverage-99%25-brightgreen)](https://github.com/everanium/areion-pq)
[![License: Apache-2.0 / MIT](https://img.shields.io/badge/License-Apache_2.0_OR_MIT-blue.svg)](#license)

---

## Overview

`areion-pq` constructs post-quantum signatures, key derivation, and wide-block authenticated encryption directly over hardware-accelerated Areion-256 (10-round) and Areion-512 (15-round) permutations ([Isobe et al., TCHES 2023](https://doi.org/10.46586/tches.v2023.i2.115-154); [ePrint 2023/794](https://eprint.iacr.org/2023/794)) and the 12-sub-round ASURA-256 tweakable block cipher ([Tanaka et al., INDOCRYPT 2024, LNCS vol. 15495](https://doi.org/10.1007/978-3-031-80308-6_7)):

- **Track 1 — FAEST-Areion & FAEST-ASURA (VOLE-in-the-Head Zero-Knowledge Signatures)**: Exploits the 2-branch structure of 10-round Areion-256 and 12-sub-round ASURA-256 so that the final round or sub-round requires **zero committed witness bytes** (32 free S-boxes out of 320 total S-boxes -> 288 witness bytes = 2,304 bits in Areion-256; 64 free S-boxes out of 640 -> 576 witness bytes = 4,608 bits in 20-round Areion-EM2-256; and 32 free S-boxes out of 384 -> 352 witness bytes = 2,816 bits in ASURA-256). Every forward and inverse AES S-box transition `(X, S)` is verified over GF(2^8) via the coupled degree-2 bilinear equations `Sq(X) * Y ⊕ X = 0` and `Sq(Y) * X ⊕ Y = 0` (`Y = GF256AffineInv(S)`), achieving 100% completeness (256 / 256 valid pairs, including `(0x00, 0x63)`) and 100% soundness (65,280 / 65,280 invalid pairs rejected) under QuickSilver polynomial authentication over GF(2^128) (Category 1 128s/f, 128-bit soundness) and over the quadratic extension field GF(2^256) = GF(2^128)[Y] / (Y^2 + Y + x^127) with Tr(x^127) = 1 (Category 5 256s/f and EM2-256s/f, 256-bit soundness), with per-profile root-seed KDF domain separation (`"FAEST-AREION-<PROFILE>-ROOT"` and `"FAEST-ASURA-<PROFILE>-ROOT"`) across all 10 parameter sets.
- **Track 2 — SLH-DSA-Areion & SLH-DSA-ASURA (NIST FIPS 205 Stateless Hash-Based Signatures)**: Replaces sequential 64/80-round SHA-2 and SHAKE256 compression in NIST FIPS 205 with single-call `DM512` (60 hardware AES instructions per 64-byte compression), pre-expanded 4-way `AsuraEncryptx4RK` Davies-Meyer (24 hardware AES instructions per 32-byte compression in `SLHFAsura128x4` and `SLHFAsura256x4`), middle-tweak `TEMEncrypt256`, and 4-way batched `SoEM256x4` secret-key PRFs. All profiles preserve full address-tweak capacity rank and eliminate feed-forward tweak cancellation.
- **Track 3 — Areion-HPKE / Areion-TEM2-SIV & HPKE-ASURA / ASURA-SIV Wide-Block AEAD**: Combines NIST FIPS 203 ML-KEM-768 (`crypto/mlkem`), a domain-separated `DM512` + `SoEM512x4` sponge key derivation function (`KDFExpand`), 512-bit wide-block Synthetic IV authenticated encryption (`TEM2SIVEncrypt` / `TEM2SIVDecrypt`, 2^341.3 classical / 2^170.7 quantum BBB security), and 256-bit wide-block Synthetic IV authenticated encryption (`AsuraSIVEncrypt` / `AsuraSIVDecrypt`, 2-stage nonlinear KDF + pre-expanded 4-way `AsuraEncryptx4` / `AsuraDecryptx4` XEX, 2^128 classical / 2^64 quantum MRAE).
- **Multi-Tier Hardware Dispatch & Portable Fallback**: Automatic runtime selection across `avx512` (AVX-512 VAES + VPCLMULQDQ), `vaesavx2` (AVX2 + VAES + VPCLMULQDQ), `vex` (AVX + AES-NI + PCLMULQDQ), `aesni` (legacy SSE AES-NI + PCLMULQDQ), `arm64` (ARMv8 Cryptographic Extension `AESE`/`AESMC`/`AESD`/`AESIMC` + `PMULL`/`PMULL2`), and a constant-time 64-bit bitsliced software fallback (`purego`), verified at startup by `SelfTest()`.
- **Constant-Time, Zero-Allocation & Zeroization Hardening**: Zero secret-dependent branches or table lookups, zero heap allocations (0 B/op, 0 allocs/op) across all witness, tweakable hash, SLH-DSA verification, `KDFExpand`, and in-place AEAD hot paths, automatic zeroization of unauthenticated TEM2-SIV and ASURA-SIV plaintext buffers, and epilogue scrubbing of temporary stack frames, workspaces, SIMD vector registers, and volatile GPRs before every return.

---

## Public API

**See [`API.md`](API.md) for the complete function-by-function specification, exact Go signatures, type definitions, and parameter sizes.**

| Category | Exported Symbols | Key / Seed | State / Witness / Sig | Summary |
| :--- | :--- | :---: | :---: | :--- |
| **[Constants & Sizes](API.md#1-types-and-constants)** | `Version{,Major,Minor,Patch}`, `BlockSize`, `State{256,512}Size`, `Witness{256,EM2_256,Asura256}Size`, `FAEST*Size`, `FAESTAsura*Size`, `SLHDSA*Size`, `SLHDSAAsura*Size`, `TEM2SIV*Size`, `AsuraSIV*Size`, `HPKE*Size` | 32–128 B | 16–49,856 B | Semantic version constants and byte-length constants across all Areion-PQ and ASURA-PQ tracks |
| **[Tier Types & Dispatch](API.md#2-runtime-dispatch-self-test-and-memory-zeroization)** | `TierID`, `TierAuto`, `TierPureGo`, `TierAESNI`, `TierVEX`, `TierVAESAVX2`, `TierAVX512`, `TierARM64`, `TierARMCrypto`, `Tier`, `TierCode`, `AvailableTiers`, `SetTier`, `SetTierCode`, `UseHardwareAcceleration`, `SelfTest`, `Zeroize` | — | — | Runtime ISA tier introspection and override (synchronized with `areion`), FIPS 140-3 CAST `SelfTest`, and DSE-safe `Zeroize` |
| **[Finite Fields & Orthomorphisms](API.md#31-gf28-gf2128-gf2256-and-key-orthomorphisms)** | `GF256{Mul,Sq,Inv,Affine,AffineInv}`, `GF128{Mul,PolyMAC}`, `GF256FieldMul`, `MulOrtho256`, `OrthoSigma256` | 1–32 B | 1–32 B | Constant-time GF(2^8), GF(2^128), and GF(2^256) arithmetic, Horner PolyMAC, and GF(2)-linear key orthomorphisms |
| **[Witness Primitives](API.md#32-witness-extraction-and-algebraic-verification-288-b-576-b-and-352-b)** | `ExtractWitness256{,P2}`, `VerifyWitness256{,P2}`, `ExtractWitnessEM2_256`, `VerifyWitnessEM2_256`, `ExtractWitnessAsura256`, `VerifyWitnessAsura256` | 32–64 B | 288 / 352 / 576 B | Hardware-accelerated 288-byte (`P1`, `P2`), 576-byte (`2-EM`), and 352-byte (ASURA-256) witness extraction and constant-time degree-2 GF(2^8) verification |
| **[Track 1: FAEST Signatures](API.md#4-track-1-faest-areion-and-faest-asura-vole-in-the-head-zero-knowledge-signatures)** | `FAEST{Keygen,Sign,Verify}{128s,128f,256s,256f}`, `FAESTEM2{Keygen,Sign,Verify}{256s,256f}`, `FAESTAsura{Keygen,Sign,Verify}{128s,128f,256s,256f}` | 32–96 B | 6,448–30,368 B | VOLE-in-the-Head + QuickSilver zero-knowledge signatures over Areion-256, 20-round Areion-EM2-256, and 12-sub-round ASURA-256 |
| **[Track 2: SLH-DSA Hashes](API.md#51-seed-expansion-address-compression-and-tweakable-hash-primitives)** | `SLHExpandSeed{128,256}`, `SLHCompactADRS`, `SLHPRF{128,256,256x4}`, `SLHF{128,256,TEM256}`, `SLHFAsura{128,128x4,256,256x4}`, `SLHH{128,256}`, `SLHTl{128,256}` | 16–64 B | 16–128 B | FIPS 205 seed expansion, 128-bit injective ADRS compression, `SoEM256` PRFs, `DM512` / `TEM` hashes, and single / 4-way ASURA-256 chain hashes |
| **[Track 2: SLH-DSA Signatures](API.md#52-key-generation-signing-and-verification-entry-points)** | `SLHDSA{Keygen,Sign,Verify}{128f,128s,256f,256s}`, `SLHDSATEM{Keygen,Sign,Verify}256f`, `SLHDSAAsura{Keygen,Sign,Verify}{128f,128s,256f,256s}` | 32–128 B | 7,856–49,856 B | Stateless hash-based keygen, signing, and 0-alloc verification across Areion (DM512, TEM-256f) and ASURA (128f, 128s, 256f, 256s) |
| **[Track 3: HPKE, TEM2-SIV & ASURA-SIV](API.md#6-track-3-hybrid-public-key-encryption-areion-hpke--hpke-asura-kdfexpand-and-wide-block-aead-areion-tem2-siv--asura-siv)** | `KDFExpand`, `TEM2SIV{Encrypt,Decrypt}{,InPlace}`, `AsuraSIV{Encrypt,Decrypt}{,InPlace}`, `HPKEDeriveKeys`, `HPKE{Seal,Open}{Det,MLKEM768}`, `HPKEAsuraDeriveKeys`, `HPKEAsura{Seal,Open}{Det,MLKEM768}` | 32–128 B | 32 B tag | `DM512` + `SoEM512x4` KDF, 512-bit TEM2-SIV MRAE (2^341.3 BBB), 256-bit ASURA-SIV MRAE (2^128 XEX), and ML-KEM-768 hybrid encryption |
| **[`crypto.Signer` Wrappers](API.md#7-standard-library-cryptosigner-key-types-and-methods)** | `FAESTPublicKey`, `FAESTPrivateKey`, `SLHDSAPublicKey`, `SLHDSAPrivateKey` (`Equal`, `Verify`, `Public`, `Sign`) | 32–128 B | 6,448–49,856 B | Standard library `crypto.Signer` and `crypto.PublicKey` wrappers across all 10 FAEST and 9 SLH-DSA parameter sets (including `"asura-*"` variants) |

---

## Cryptographic Constructions & Security

### 1. Track 1: FAEST-Areion & FAEST-ASURA (VOLE-in-the-Head Zero-Knowledge Signatures)

FAEST-Areion and FAEST-ASURA adapt the FAEST ([Baum et al., CRYPTO 2023](https://eprint.iacr.org/2023/996)) VOLE-in-the-Head (VOLEitH) and QuickSilver ([Yang et al., CCS 2021](https://eprint.iacr.org/2021/076)) paradigm to the 10-round Areion-256 permutation and the 12-sub-round ASURA-256 tweakable block cipher.

#### Key Orthomorphisms (`MulOrtho256`, `OrthoSigma256`) and ASURA `rot5` Key Expansion
An unconstrained Even-Mansour relation `C = P1(M ⊕ K1) ⊕ K2` with independent `(K1, K2)` has 2^256 valid key pairs per `(M, C)` and admits a trivial 1-query forgery (`K2 = P1(M ⊕ K1) ⊕ C` for arbitrary `K1`). Setting `K2 = K1` eliminates extra key degrees of freedom in 1-round EM, but in 2-round EM2 (`C = P2(P1(M ⊕ K1) ⊕ K2) ⊕ K1 ⊕ K2`) causes the outer whitening mask `K1 ⊕ K2` to vanish. FAEST-Areion derives `K2 = L(K1)` via a GF(2)-linear orthomorphism `L` on GF(2)^256 (`rank(L) = 256 / 256` and `rank(I ⊕ L) = 256 / 256`), while FAEST-ASURA-128 eliminates key-schedule half-swap collisions via `rot5`:

- **Public-Tweak Orthomorphism (`MulOrtho256`, used in FAEST-Areion-128s/f and FAEST-Areion-256s/f)**:
  ```text
  K2 = (GF128Mul(T[0:16], K1[0:16]), GF128Mul(T[16:32], K1[16:32]))
  C  = P1_256(M ⊕ K1) ⊕ K2
  ```
  where `(T, M)` are expanded from `PK.seed` via `SoEM512` and clamped so `T[0] |= 0x02`, `T[16] |= 0x02` (`T_0, T_1` not in `{0, 1}`), guaranteeing that both `K1 -> K2` and `K1 -> K1 ⊕ K2` are bijections over GF(2)^256 while remaining strictly linear in the secret witness wires `K1`.
- **Fixed-Key Feistel Orthomorphism (`OrthoSigma256`, used in FAEST-Areion-EM2-256s/f)**:
  ```text
  K2 = sigma(K1_L || K1_R) = K1_R || (K1_L ⊕ K1_R)
  C  = P2_256(P1_256(M ⊕ K1) ⊕ K2) ⊕ K1 ⊕ K2
  ```
  Since `sigma^2 ⊕ sigma ⊕ id = 0`, all three whitening masks `(K1, K2, K1 ⊕ K2)` have full GF(2) rank 256 / 256 with zero multiplication gates.
- **Zero-Gate `rot5` 128-to-256 Key Expansion (used in FAEST-ASURA-128s/f and SLH-DSA-ASURA-128f/s)**:
  ```text
  K[0:16]   = k[0:16]
  K[16 + j] = k[(j + 5) & 15]   for j = 0..15
  C         = ASURA(K, T, M)
  ```
  In ASURA-256, the linear key-schedule permutation `kappa` commutes with 128-bit half-swapping (`i <-> i ^ 16`), so naive duplication `K = k || k` produces 208 / 208 byte collisions across all 13 sub-rounds. Rotating the upper half by 5 bytes (`rot5`, a pure wire alias in QuickSilver costing 0 gates and 0 XORs) yields 0 / 208 half collisions, full 128 / 128 round-key rank, and maximal 120 / 120 cyclic half-difference rank in every sub-round.

#### Free-Round and Free-Sub-Round Witness Theorems (288 B, 576 B, and 352 B)
- **Areion-256 (10 rounds, 320 S-boxes -> 288 witness bytes, 32 free S-boxes in Round 9)**:
  Each round `r` (0 <= `r` < 10) updates the 16-byte active branch `A_r` and passive branch `B_r` via two 16-byte S-box layers (32 S-boxes/round, 320 S-boxes total):
  ```text
  A_next_r = ShiftRows(SubBytes(A_r))
  U_r      = MixColumns(A_next_r) ⊕ RC[r]
  B_next_r = B_r ⊕ MixColumns(ShiftRows(SubBytes(U_r)))
  ```
  Recording the 32-byte post-round state `(A_next_r, B_next_r)` for rounds `r = 0..8` (9 × 32 = 288 bytes = 2,304 bits) fixes both the input to Round 9 and, via `(x0^(10), x1^(10)) = C ⊕ K2`, the output of Round 9 with **zero committed witness bits in Round 9 (32 free S-boxes = 256 bits saved)**. In 20-round FAEST-Areion-EM2-256, committing 576 witness bytes (288 B for P1 + 288 B for P2) determines all 640 S-boxes (64 free S-boxes = 512 bits saved).
- **ASURA-256 (12 sub-rounds, 384 S-boxes -> 352 witness bytes, 32 free S-boxes in sub-round 11)**:
  ASURA-256 processes a 32-byte block `(x0, x1)` across 6 full rounds (12 sub-rounds `s = 0..11`) under 13 round tweakeys `RTK[0..12]` whose key component advances linearly via `kappa` + `xtime` and whose public tweak schedule (`pubTK0`, `pubTK1`) advances in the clear via unkeyed `AESENC`:
  ```text
  Even sub-round 2r:   y0 = AESDEC(x0 ⊕ RTK[2r][0:16], 0),   y1 = AESDEC(x1 ⊕ RTK[2r][16:32], 0)
  Odd sub-round 2r+1:  p0 = AESENC(y0 ⊕ RTK[2r+1][0:16], 0), p1 = AESDEC(y1 ⊕ RTK[2r+1][16:32], 0)
  ```
  `ExtractWitnessAsura256` commits `(y0, y1)` for all 6 even sub-rounds (6 × 32 = 192 B) and `(x0^(r+1), x1^(r+1)) = Perm256(p0, p1)` for the first 5 odd sub-rounds `r = 0..4` (5 × 32 = 160 B, totaling 352 witness bytes = 2,816 bits). In final sub-round 11 (`r = 5`), `(p0, p1) = c ⊕ RTK[12]` is fixed directly by the public ciphertext `c` and linear key wires, requiring **zero witness bytes in sub-round 11 (32 free S-boxes = 256 bits saved)**.

#### Coupled Degree-2 QuickSilver S-Box Equations over GF(2^8), GF(2^128), and GF(2^256)
For every forward AES S-box input byte `X` and output byte `S = Affine(X^254)` — and every inverse AES S-box transition `Z = InvSubBytes(U)` in ASURA-256 via the swapped pair `(X, S) = (Z, U)` — let `Y = GF256AffineInv(S) = X^254` in GF(2^8) = GF(2)[z] / (z^8 + z^4 + z^3 + z + 1) (`0x11B`). The naive relation `X * Y ⊕ 1 = 0` fails when `X = 0x00` (`S = 0x63`, `Y = 0x00`), whereas a single degree-2 relation `Sq(X) * Y ⊕ X = 0` admits 255 spurious solutions `(X = 0x00, S != 0x63)`. `areion-pq` enforces the coupled bilinear pair:
```text
C1(X, S) = GF256Mul(GF256Sq(X), Y) ⊕ X = 0
C2(X, S) = GF256Mul(GF256Sq(Y), X) ⊕ Y = 0
```
Since `GF256Sq` and `GF256AffineInv` are GF(2)-linear on bit wires, `C1` and `C2` are quadratic (degree 2) in the committed VOLE bit tags and achieve 100% completeness (256 / 256 valid pairs) and 100% soundness (0 / 65,280 invalid pairs accepted; see [`analysis/README.md` (Section B)](analysis/README.md#b-quicksilver-gf28-degree-2-s-box-completeness-and-soundness)). The resulting bit-level quadratic constraints are accumulated via Horner's rule over GF(2^128) for FAEST-Areion-128s/f and FAEST-ASURA-128s/f (128-bit soundness) and over GF(2^256) = GF(2^128)[Y] / (Y^2 + Y + x^127) (Tr(x^127) = 1, via Karatsuba over `GF128Mul`) for FAEST-Areion-256s/f, FAEST-Areion-EM2-256s/f, and FAEST-ASURA-256s/f (256-bit soundness). During signing, the 32-byte signature salt and tau GGM tree root seeds are derived via `KDFExpand` under per-profile domain labels (`"FAEST-AREION-128S-ROOT"`, `"FAEST-AREION-128F-ROOT"`, `"FAEST-AREION-256S-ROOT"`, `"FAEST-AREION-256F-ROOT"`, `"FAEST-AREION-EM2-256S-ROOT"`, `"FAEST-AREION-EM2-256F-ROOT"`, `"FAEST-ASURA-128S-ROOT"`, `"FAEST-ASURA-128F-ROOT"`, `"FAEST-ASURA-256S-ROOT"`, and `"FAEST-ASURA-256F-ROOT"`).

#### Parameter Sets & Comparison with FAEST-256 and FAEST-EM-256 (Rijndael-256)

| Scheme / Parameter Set | Underlying OWF | S-Boxes (Free) | Witness L (Bytes / Bits) | GGM Trees (tau) | PK (B) | SK (B) | Signature (B) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **FAEST-Areion-128s** | 10r Areion-256 (`MulOrtho256`) | 320 (32 free) | 304 B (2,432 b) | 13 | 48 | 64 | **6,448** |
| **FAEST-Areion-128f** | 10r Areion-256 (`MulOrtho256`) | 320 (32 free) | 304 B (2,432 b) | 16 | 48 | 64 | **7,456** |
| **FAEST-Areion-256s** | 10r Areion-256 (`MulOrtho256`) | 320 (32 free) | 320 B (2,560 b) | 26 | 64 | 96 | **18,208** |
| **FAEST-Areion-256f** | 10r Areion-256 (`MulOrtho256`) | 320 (32 free) | 320 B (2,560 b) | 32 | 64 | 96 | **20,512** |
| **FAEST-Areion-EM2-256s** | 20r Areion-EM2-256 (`OrthoSigma256`) | 640 (64 free) | 608 B (4,864 b) | 26 | 64 | 96 | **25,696** |
| **FAEST-Areion-EM2-256f** | 20r Areion-EM2-256 (`OrthoSigma256`) | 640 (64 free) | 608 B (4,864 b) | 32 | 64 | 96 | **30,368** |
| **FAEST-ASURA-128s** | 12sr ASURA-256 TBC (`rot5`) | 384 (32 free) | 368 B (2,944 b) | 13 | 48 | 64 | **7,280** |
| **FAEST-ASURA-128f** | 12sr ASURA-256 TBC (`rot5`) | 384 (32 free) | 368 B (2,944 b) | 16 | 48 | 64 | **8,480** |
| **FAEST-ASURA-256s** | 12sr ASURA-256 TBC (256-bit key) | 384 (32 free) | 384 B (3,072 b) | 26 | 64 | 96 | **19,872** |
| **FAEST-ASURA-256f** | 12sr ASURA-256 TBC (256-bit key) | 384 (32 free) | 384 B (3,072 b) | 32 | 64 | 96 | **22,560** |
| FAEST-EM-256 (degree-2) | 14r Rijndael-256 | 448 (32 / 0 free) | 448 / 480 B (3,584 / 3,840 b) | 32 | 64 | 96 | 23,796 / ~25,100 |
| FAEST-256 (degree-2) | 2 × 14r AES-256 + KeySched | 500 (0 free) | 512 B (4,096 b) | 32 | 64 | 96 | ~26,700 |
| FAEST-EM-256 / FAEST-256 (degree-3) | 14r Rijndael-256 / 2 × 14r AES-256 | 448 / 500 (2r compressed) | 224 / 276 B (1,792 / 2,208 b) | 32 | 64 | 96 | 18,084 / 20,856 |

Compared to 14-round Rijndael-256 (448 S-boxes; 448 B / 480 B degree-2 witness) and 2 × 14-round AES-256 (500 S-boxes; 512 B degree-2 witness), FAEST-Areion-256 evaluates 320 S-boxes (320 B total witness, a **28.6%–37.5%** degree-2 witness reduction) and FAEST-ASURA-256 evaluates 384 S-boxes over a dedicated tweakable block cipher with a cryptanalyzed linear key schedule (384 B total witness, a **20.0%–25.0%** degree-2 witness reduction) without requiring degree-3 two-round witness compression.

---

### 2. Track 2: SLH-DSA-Areion & SLH-DSA-ASURA (NIST FIPS 205 Stateless Hash-Based Signatures)

SLH-DSA-Areion and SLH-DSA-ASURA instantiate the NIST FIPS 205 (SPHINCS+) framework with Areion-256, Areion-512, and ASURA-256 primitives:

1. **One-Time Seed Expansion (`SLHExpandSeed128` / `SLHExpandSeed256` and `AsuraExpandKey`)**: Expands `PK.seed` into a 64-byte public key schedule `K_pub = K_pub1 || K_pub2` via `(DM256(PK.seed), P2_256(PK.seed) ⊕ PK.seed)` and `SK.seed` into a 64-byte secret key schedule `K_sk`. In SLH-DSA-ASURA, `PK.seed` (expanded via `rot5` when n = 16) is also pre-expanded once per call into `rkPub [13][32]byte` via `areion.AsuraExpandKey`.
2. **Clamped-Capacity `DM512` Tweakable Hashes (Profile I — `SLHF128`, `SLHF256`, `SLHH128`, `SLHH256`, `SLHTl128`, `SLHTl256`)**:
   A naive feed-forward construction `F_naive(K_pub, ADRS, M1) = TEMEncrypt256(K_pub, ADRS, M1) ⊕ M1 = DM256(M1 ⊕ W(ADRS))` suffers total tweak cancellation (quotient rank = 0 / 256), allowing a 1-query multi-target collision `M1' = M1 ⊕ W(ADRS) ⊕ W(ADRS')`. Instead:
   - **`SLHF256` (`DM512`-Clamped)** evaluates `DM512((ADRS ⊕ K_pub1) || (M1 ⊕ K_pub2))`, clamping the 256-bit whitened address `ADRS ⊕ K_pub1` in the left 32-byte capacity half of `P1_512` (quotient rank = 256 / 256).
   - **`SLHF128` and `SLHH128`** pack `(PK.seed || ADRS || M1) ⊕ K_pub` and `(PK.seed || SLHCompactADRS(ADRS) || M1 || M2) ⊕ K_pub` into a single `DM512` call, where `SLHCompactADRS` extracts all 16 active FIPS 205 address bytes (GF(2) rank 128 / 128).
3. **Middle-Tweak `TEM` Tweakable Hash (Profile II — `SLHFTEM256` for SLH-DSA-Areion-TEM-256f)**:
   ```text
   SLHFTEM256(K_pub, ADRS, M1) = TEMEncrypt256(K_pub, M1, ADRS) ⊕ M1
                               = P1_256(ADRS ⊕ W(M1)) ⊕ W(M1) ⊕ M1,   W(M1) = P2_256(M1 ⊕ K_pub2) ⊕ K_pub1
   ```
   Feeding `M1` through `P2_256` as the nonlinear tweak mask while encrypting `ADRS` inside `P1_256` decouples `ADRS` from the outer feed-forward `⊕ W(M1) ⊕ M1` (quotient rank = 256 / 256; see [`analysis/README.md` (Section D)](analysis/README.md#d-slh-dsa-areion-tweak-cancellation-rank-audit-and-ipm-multi-target-bounds)).
4. **Dedicated ASURA-256 Tweakable Davies-Meyer (Profile III — `SLHFAsura128{,x4}` & `SLHFAsura256{,x4}` for SLH-DSA-ASURA)**:
   ```text
   SLHFAsura256(PK.seed, ADRS, M1) = ASURA(PK.seed, SLHCompactADRS(ADRS), M1) ⊕ M1
   SLHFAsura128(PK.seed, ADRS, M1) = (ASURA(PK.seed || rot5(PK.seed), SLHCompactADRS(ADRS), M1 || PK.seed) ⊕ (M1 || PK.seed))[0:16]
   ```
   Evaluating ASURA-256 with pre-expanded `rkPub` costs only 24 hardware AES instructions per 32-byte block (vs. 60 in `DM512`), passes the 128-bit `SLHCompactADRS` tweak through 12 unkeyed `AESENC` rounds across all 13 `RTK` sub-rounds (128 / 128 tweak rank), and batches 4-way via `areion.AsuraEncryptx4RK` across WOTS+ chains and FORS leaves.
5. **4-Way Batched WOTS+ Secret-Key PRFs (`SLHPRF256x4`)**: Evaluates `SoEM256x4` across 4 WOTS+ chain addresses in parallel.

#### Parameter Sets & Comparison with NIST FIPS 205 (SLH-DSA-SHA2 / SLH-DSA-SHAKE)

| Parameter Set | Category | n (B) | (h, d, h', a, k, len) | PK (B) | SK (B) | Signature (B) | Tweakable Chain Hash F |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **SLH-DSA-ASURA-128f** | Cat 1 | 16 | (66, 22, 3, 6, 33, 35) | 32 | 64 | **17,088** | 4-way 12sr ASURA-256 MMO (24 AES insts/blk) |
| **SLH-DSA-ASURA-128s** | Cat 1 | 16 | (63, 7, 9, 12, 14, 35) | 32 | 64 | **7,856** | 4-way 12sr ASURA-256 MMO (24 AES insts/blk) |
| **SLH-DSA-ASURA-256f** | Cat 5 | 32 | (68, 17, 4, 9, 35, 67) | 64 | 128 | **49,856** | 4-way 12sr ASURA-256 MMO (24 AES insts/blk) |
| **SLH-DSA-ASURA-256s** | Cat 5 | 32 | (64, 8, 8, 14, 22, 67) | 64 | 128 | **29,792** | 4-way 12sr ASURA-256 MMO (24 AES insts/blk) |
| **SLH-DSA-Areion-128f** | Cat 1 | 16 | (66, 22, 3, 6, 33, 35) | 32 | 64 | **17,088** | 1 × 15r `DM512` (60 AES insts) |
| **SLH-DSA-Areion-128s** | Cat 1 | 16 | (63, 7, 9, 12, 14, 35) | 32 | 64 | **7,856** | 1 × 15r `DM512` (60 AES insts) |
| **SLH-DSA-Areion-256f** | Cat 5 | 32 | (68, 17, 4, 9, 35, 67) | 64 | 128 | **49,856** | 1 × 15r `DM512`-Clamped (60 AES insts) |
| **SLH-DSA-Areion-256s** | Cat 5 | 32 | (64, 8, 8, 14, 22, 67) | 64 | 128 | **29,792** | 1 × 15r `DM512`-Clamped (60 AES insts) |
| **SLH-DSA-Areion-TEM-256f** | Cat 5 | 32 | (68, 17, 4, 9, 35, 67) | 64 | 128 | **49,856** | 1 × `TEM`-MiddleTweak (40 AES insts) |
| SLH-DSA-SHA2-128f / 256f | Cat 1 / 5 | 16 / 32 | FIPS 205 standard | 32 / 64 | 64 / 128 | 17,088 / 49,856 | 64r SHA-256 / 80r SHA-512 |
| SLH-DSA-SHAKE-128f / 256f | Cat 1 / 5 | 16 / 32 | FIPS 205 standard | 32 / 64 | 64 / 128 | 17,088 / 49,856 | 24r Keccak-f[1600] (136 B rate) |

---

### 3. Track 3: Hybrid Encryption (Areion-HPKE & HPKE-ASURA) and Wide-Block AEAD (Areion-TEM2-SIV & ASURA-SIV)

1. **`KDFExpand`**: Absorbs variable-length `secret` and `context` blocks through a domain-separated `DM512` sponge (32 B rate, 32 B capacity), derives a 128-byte `SoEM512` key via `P1_256` and `P2_256`, and expands arbitrary-length key material at 256 bytes per iteration using 4-way `SoEM512x4`.
2. **Areion-TEM2-SIV (`TEM2SIVEncrypt*` / `TEM2SIVDecrypt*`)**:
   - **SIV Authentication**: Absorbs the 32-byte `nonce`, `ad`, and `plaintext` in 256-byte (4 × 64 B) chunks via 4-way `SoEM512x4` with secret GF(2^512) PMAC masking and non-commutative GF(2^512) accumulation, finalized by whitened `DM512` into a 32-byte (256-bit) synthetic IV `tag`.
   - **512-Bit Wide-Block Encryption**: Encrypts full 64-byte (512-bit) blocks via 4-way `TEM2Encrypt512x4` / `TEM2Decrypt512x4` tweaked by `tag || nonce[0:16] || block_counter || domain` (and any partial tail < 64 B via `SoEM512`), achieving **Beyond-Birthday-Bound (BBB) security up to 2^341.3 classical queries (2^170.7 quantum queries)** and full 256-bit nonce-misuse resistance (MRAE).
3. **ASURA-SIV (`AsuraSIVEncrypt*` / `AsuraSIVDecrypt*`)**:
   - **SIV Authentication**: Under `K_mac = key[0:32]` (pre-expanded once via `AsuraExpandKey`), derives initial state `(acc, deltaAD, deltaPT, finMask)` from `nonce` via 4-way `AsuraEncryptx4RK`, absorbs `ad` and `plaintext` in 128-byte (4 × 32 B) chunks with secret GF(2^256) (`x^256 + x^10 + x^5 + x^2 + 1`, feedback `0x425`) masking and Horner accumulation, and finalizes through whitened length and tag calls into a 32-byte synthetic IV `tag`.
   - **2-Stage Nonlinear KDF & 256-Bit XEX Encryption**: Under `K_enc = key[32:64]`, derives `mSeed = ASURA(K_enc, "ASURASIV-KDF-ST1", tag) ⊕ tag ⊕ nonce`, expands per-message `(kMsg, msgTweak, L, tailKeyst)` via 4-way `AsuraEncryptx4OTF` (or a single-call fast path when payload length < 32 B), pre-expands `rtkMsg` via `AsuraExpandTweakey`, and transforms 128-byte chunks via 4-way `AsuraEncryptx4` / `AsuraDecryptx4` with GF(2^256) XEX masking (0.75 AES instructions per byte, 2^128 classical / 2^64 quantum wide-block MRAE).
4. **Post-Quantum Hybrid Public-Key Encryption (`HPKE{,Asura}SealMLKEM768` / `HPKE{,Asura}OpenMLKEM768`)**: Encapsulates a 32-byte shared secret using ML-KEM-768 (NIST FIPS 203), derives a DEM key and 32-byte base nonce via `HPKEDeriveKeys` (128 B + 32 B) or `HPKEAsuraDeriveKeys` (64 B + 32 B), and seals/opens payloads with Areion-TEM2-SIV or ASURA-SIV.

| AEAD Construction | Block Size | Key Size | Nonce / Tag | Classical Bound | Quantum Bound | Nonce-Misuse Behavior |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| AES-256-GCM (SP 800-38D) | 128 b | 256 b | 96 b / 128 b | 2^64.0 | 2^32.0 | Catastrophic (GHASH key recovery + stream reuse) |
| AES-256-GCM-SIV (RFC 8452) | 128 b | 256 b | 96 b / 128 b | 2^64.0 | 2^32.0 | 128-bit MRAE (capped by 128-bit block birthday bound) |
| **ASURA-SIV** (`AsuraSIVEncrypt`) | **256 b** | **512 b** | **256 b / 256 b** | **2^128.0** | **2^64.0** | **Full 256-bit SIV + 2-stage nonlinear KDF + 256-bit XEX MRAE** |
| **Areion-TEM2-SIV** (`TEM2SIVEncrypt`) | **512 b** | **1024 b** | **256 b / 256 b** | **2^341.3 (2n/3)** | **2^170.7** | **Full 256-bit SIV + 512-bit wide-block TPRP MRAE** |

---

## Hardware Acceleration & Repository Layout

At package initialization, `areion-pq` probes CPU capabilities (`cpu_amd64.go`, `cpu_arm64.go`) and synchronizes its active tier with `github.com/everanium/areion`:

| Tier | Architectures | Instructions Used | Accelerated Primitives |
| :--- | :--- | :--- | :--- |
| **`avx512`** | Intel Ice Lake, Tiger Lake, Rocket Lake, Xeon Ice Lake-SP+; AMD Zen 4+ (AVX-512F/DQ/BW/VL + VAES + VPCLMULQDQ) | `VAESENC`, `VAESENCLAST`, `VAESDEC`, `VPCLMULQDQ`, `VPXORQ`, `VMOVDQU64` | 512-bit ZMM VOLE row XOR (`voleXorRowAVX512Asm`), 4-way ZMM `SoEM{256,512}x4`, `TEM2{Encrypt,Decrypt}512x4`, & `Asura{Encrypt,Decrypt}x4{,RK,OTF}`, VEX `areion256ExtractWitnessVexAsm`, `asura256ExtractWitnessVexAsm`, & `GF128{Mul,PolyMAC}` |
| **`vaesavx2`** | Intel Alder Lake+; AMD Zen 3 (AVX2 + VAES + VPCLMULQDQ) | `VAESENC`, `VAESENCLAST`, `VAESDEC`, `VPCLMULQDQ`, `VPXOR`, `VMOVDQU` | 256-bit YMM VOLE row XOR (`voleXorRowAVX2Asm`), 4-way YMM `SoEM{256,512}x4`, `TEM2{Encrypt,Decrypt}512x4`, & `Asura{Encrypt,Decrypt}x4{,RK,OTF}`, VEX `areion256ExtractWitnessVexAsm`, `asura256ExtractWitnessVexAsm`, & `GF128{Mul,PolyMAC}` |
| **`vex`** | Intel Sandy Bridge+, AMD Bulldozer+ (AVX + AES-NI + PCLMULQDQ) | 3-operand VEX `VAESENC`, `VAESENCLAST`, `VAESDEC`, `VPCLMULQDQ`, `VPXOR`, `VPSRLDQ`, `VPSLLDQ` | Zero-copy VEX `areion256ExtractWitnessVexAsm`, `asura256ExtractWitnessVexAsm`, `gf128MulVPCLMULAsm`, `gf128PolyMACVPCLMULAsm`, SSE2 VOLE row XOR |
| **`aesni`** | Intel Westmere+ (AES-NI + PCLMULQDQ without AVX) | Legacy 2-operand `AESENC`, `AESENCLAST`, `AESDEC`, `PCLMULQDQ`, `PXOR`, `PSRLDQ`, `PSLLDQ` | `areion256ExtractWitnessAsm`, `asura256ExtractWitnessAsm`, `gf128MulPCLMULAsm`, `gf128PolyMACPCLMULAsm`, `voleXorRowSSE2Asm` |
| **`arm64`** | ARMv8 Cryptographic Extension, Apple Silicon, AWS Graviton (NEON + AES + PMULL) | `AESE`, `AESMC`, `AESD`, `AESIMC`, `VPMULL`, `VPMULL2`, `VTBL`, `VEXT`, `VEOR` | `areion256ExtractWitnessAsm`, `asura256ExtractWitnessAsm`, `gf128MulPMULLAsm`, `gf128PolyMACPMULLAsm`, 64-byte unrolled `voleXorRowNEONAsm` |
| **`purego`** | All architectures | Constant-time 64-bit bitsliced Boyar-Peralta forward/inverse S-boxes & maskless GF(2^128) arithmetic | Portable constant-time software implementations across all Areion-PQ and ASURA-PQ primitives |

> **Register and stack zeroization:** Every hardware assembly routine in `areion_pq_amd64.s`, `areion_pq_arm64.s`, `asura_pq_amd64.s`, and `asura_pq_arm64.s` executes with a 0-byte stack frame (`NOSPLIT`) and clears all touched vector registers (`PXOR` / `VPXOR` / `VPXORD` + `VZEROUPPER` on x86-64; `VEOR` on volatile `V0..V7, V16..V31` on ARM64, leaving callee-saved `V8..V15` untouched) and volatile general-purpose registers (`XORQ` on x86-64; `MOVD ZR` on ARM64) before returning. Composite Go routines scrub local buffers and workspaces via `clear(...)` + `runtime.KeepAlive(...)`, wipe their 4,096-byte software stack frame (`wipeSoftwareStack`), and clobber volatile registers (`clobberScratchGPRs`). Verified across all tiers by `TestFusedKernelsLeaveNoSecretInFrame` (`areion_pq_zeroize*_test.go`).

### Repository File Layout

| Files | Role |
| :--- | :--- |
| `constants.go`, `doc.go`, `cpu.go`, `cpu_{amd64,arm64,other}.go` | Package documentation, semantic version and Areion-PQ size constants, runtime ISA capability probing, synchronized tier dispatch, `SelfTest`, and `Zeroize` |
| `areion_pq.go`, `areion_pq_purego.go`, `areion_pq_{amd64,arm64,other}.go` | Finite-field arithmetic, key orthomorphisms, 288/576-byte witness extraction & verification, FAEST-Areion, SLH-DSA-Areion, `KDFExpand`, Areion-TEM2-SIV, Areion-HPKE, and `crypto.Signer` key wrappers |
| `areion_pq_amd64.s`, `areion_pq_arm64.s` | 0-byte-frame x86-64 (`AES-NI`, `VEX`, `AVX2`, `AVX-512`) and ARM64 (`AESE`/`AESMC`, `PMULL`) kernels for `areion256ExtractWitness{,Vex}Asm`, `GF128{Mul,PolyMAC}`, VOLE row XOR, and stack/register wiping |
| `asura_pq.go`, `asura_pq_purego.go`, `asura_pq_{amd64,arm64,other}.go` | ASURA-PQ constants, 352-byte `ExtractWitnessAsura256` & `VerifyWitnessAsura256`, FAEST-ASURA (`128s/f`, `256s/f` with `rot5` and GF(2^256) QuickSilver), SLH-DSA-ASURA (`SLHFAsura128{,x4}`, `SLHFAsura256{,x4}`, `128f/s`, `256f/s`), ASURA-SIV, and HPKE-ASURA |
| `asura_pq_amd64.s`, `asura_pq_arm64.s` | 0-byte-frame x86-64 (`asura256ExtractWitnessAsm`, `asura256ExtractWitnessVexAsm`, volatile `X0..X9, X15`) and ARM64 (`asura256ExtractWitnessAsm`, volatile `V0..V2, V4..V7, V16..V20`) hardware witness kernels |
| `areion_pq_test.go`, `asura_pq_test.go`, `areion_pq_zeroize*_test.go` | Cross-tier KAT parity, tamper/forgery rejection, `crypto.Signer` interop, canary-verified stack/register zeroization tests, and benchmarks |
| `analysis/` (`run.py`, `py/`, `go/`, `c/`, `results/`) | 9-check symbolic GF(2) Jacobian rank, QuickSilver soundness, orthomorphism/`rot5` bijectivity, SLH-DSA tweak-separation, avalanche, VOLE, and AES-NI Lambda-set integral verification suite |

---

## Benchmarks

### 1. Intel® Core™ i7-11700K @ 3.60GHz (Rocket Lake, x86-64)

3-run averaged throughput measured across all 5 execution tiers on the same physical CPU (3.60 GHz, `-count=3 -benchtime=500ms -benchmem`):

#### Finite-Field, Witness Extraction, Tweakable Hash, KDF & Wide-Block AEAD Primitives (MB/s, ns/op)

| Operation | `purego` | `aesni` | `vex` | `vaesavx2` | `avx512` | c/B (best) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`GF128Mul` (16 B)** | 35.6 (449.90 ns) | 3,398.5 (4.71 ns) | 4,145.0 (3.86 ns) | 4,122.0 (3.88 ns) | 4,150.5 (3.85 ns) | 0.87 |
| **`GF128PolyMAC` (16 blocks, 256 B)** | 33.6 (7,629.00 ns) | 2,576.8 (99.35 ns) | 2,611.2 (98.04 ns) | 2,609.3 (98.11 ns) | 2,608.4 (98.15 ns) | 1.38 |
| **`ExtractWitness256` (288 B)** | 220.5 (1,306.00 ns) | 39,292.3 (7.33 ns) | 38,577.6 (7.47 ns) | 39,246.2 (7.34 ns) | 39,393.9 (7.31 ns) | 0.09 |
| **`VerifyWitness256` (288 B)** | 23.4 (12,307.33 ns) | 11,274.6 (25.55 ns) | 11,266.8 (25.56 ns) | 11,247.2 (25.60 ns) | 11,242.2 (25.62 ns) | 0.32 |
| **`ExtractWitnessEM2_256` (576 B)** | 240.3 (2,396.67 ns) | 23,108.8 (24.93 ns) | 23,059.4 (24.98 ns) | 23,129.1 (24.90 ns) | 23,090.9 (24.94 ns) | 0.16 |
| **`VerifyWitnessEM2_256` (576 B)** | 23.7 (24,353.00 ns) | 9,683.8 (59.48 ns) | 9,744.3 (59.11 ns) | 9,727.1 (59.22 ns) | 9,749.9 (59.08 ns) | 0.37 |
| **`ExtractWitnessAsura256` (352 B)** | 141.7 (2,483.67 ns) | 12,019.8 (29.28 ns) | 12,463.1 (28.24 ns) | 12,401.7 (28.38 ns) | 12,474.7 (28.22 ns) | 0.29 |
| **`VerifyWitnessAsura256` (352 B)** | 21.6 (16,269.67 ns) | 7,317.8 (48.10 ns) | 7,377.8 (47.71 ns) | 7,368.9 (47.77 ns) | 7,296.8 (48.24 ns) | 0.49 |
| **`SLHFAsura128` (16 B)** | 5.8 (2,750.33 ns) | 55.6 (287.67 ns) | 55.7 (287.13 ns) | 55.9 (286.27 ns) | 54.9 (291.87 ns) | 64.41 |
| **`SLHFAsura128x4` (64 B)** | 15.5 (4,134.00 ns) | 202.8 (315.53 ns) | 202.0 (316.87 ns) | 207.4 (308.60 ns) | 202.7 (315.77 ns) | 17.36 |
| **`SLHFAsura256` (32 B)** | 11.8 (2,722.33 ns) | 116.6 (274.53 ns) | 116.9 (273.73 ns) | 116.7 (274.20 ns) | 117.1 (273.30 ns) | 30.75 |
| **`SLHFAsura256x4` (128 B)** | 30.9 (4,147.67 ns) | 417.2 (306.83 ns) | 415.3 (308.27 ns) | 425.3 (301.00 ns) | 422.2 (303.17 ns) | 8.47 |
| **`KDFExpand` (1,024 B)** | 38.6 (26,492.67 ns) | 1,287.4 (795.43 ns) | 1,312.5 (780.20 ns) | 1,561.1 (655.97 ns) | 1,541.5 (664.27 ns) | 2.31 |
| **`TEM2SIVEncrypt` (4,096 B)** | 19.6 (209,282.33 ns) | 591.5 (6,924.67 ns) | 600.5 (6,821.00 ns) | 837.8 (4,889.33 ns) | 894.0 (4,581.67 ns) | 4.03 |
| **`TEM2SIVDecrypt` (4,096 B)** | 18.7 (218,805.00 ns) | 438.3 (9,344.67 ns) | 446.0 (9,183.33 ns) | 658.2 (6,222.67 ns) | 766.4 (5,345.00 ns) | 4.70 |
| **`AsuraSIVEncrypt` (4,096 B)** | 19.4 (211,127.00 ns) | 1,083.3 (3,781.33 ns) | 1,144.9 (3,577.33 ns) | 1,342.2 (3,051.67 ns) | 1,249.3 (3,278.67 ns) | 2.68 |
| **`AsuraSIVDecrypt` (4,096 B)** | 19.9 (205,727.67 ns) | 1,007.1 (4,067.00 ns) | 1,058.3 (3,870.67 ns) | 1,201.4 (3,409.33 ns) | 1,130.1 (3,624.33 ns) | 3.00 |
| **`HPKEAsuraSealDet` (4,096 B)** | 18.1 (226,169.33 ns) | 791.0 (5,178.33 ns) | 847.6 (4,832.00 ns) | 943.1 (4,343.33 ns) | 917.8 (4,463.00 ns) | 3.82 |
| **`HPKEAsuraOpenDet` (4,096 B)** | 18.4 (222,763.67 ns) | 743.0 (5,513.33 ns) | 796.6 (5,141.67 ns) | 876.2 (4,674.67 ns) | 848.3 (4,828.67 ns) | 4.11 |

#### Post-Quantum Signatures: FAEST-Areion, FAEST-ASURA, SLH-DSA-Areion & SLH-DSA-ASURA (ops/s, ns/op)

| Operation | `purego` | `aesni` | `vex` | `vaesavx2` | `avx512` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`FAESTSign128f`** | 23.3 (42,859,717 ns) | 499.9 (2,000,486 ns) | 501.1 (1,995,560 ns) | 558.6 (1,790,036 ns) | 594.9 (1,681,087 ns) |
| **`FAESTVerify128f`** | 23.3 (42,892,533 ns) | 542.3 (1,844,036 ns) | 546.0 (1,831,575 ns) | 615.2 (1,625,411 ns) | 652.9 (1,531,684 ns) |
| **`FAESTSign256f`** | 8.6 (116,499,722 ns) | 203.2 (4,921,845 ns) | 203.1 (4,922,830 ns) | 221.8 (4,507,552 ns) | 225.9 (4,426,889 ns) |
| **`FAESTVerify256f`** | 8.8 (113,647,486 ns) | 224.6 (4,451,532 ns) | 223.1 (4,483,123 ns) | 249.6 (4,007,181 ns) | 254.8 (3,924,476 ns) |
| **`FAESTEM2Sign256f`** | 5.4 (184,949,865 ns) | 129.5 (7,719,841 ns) | 128.6 (7,776,938 ns) | 147.7 (6,771,663 ns) | 157.8 (6,337,429 ns) |
| **`FAESTEM2Verify256f`** | 5.5 (181,352,033 ns) | 136.8 (7,307,451 ns) | 138.1 (7,243,275 ns) | 157.2 (6,363,181 ns) | 168.7 (5,926,606 ns) |
| **`FAESTAsuraSign128s`** | 7.0 (143,152,351 ns) | 172.5 (5,797,132 ns) | 172.2 (5,807,106 ns) | 202.5 (4,937,446 ns) | 215.7 (4,636,080 ns) |
| **`FAESTAsuraVerify128s`** | 7.1 (140,444,197 ns) | 184.5 (5,420,120 ns) | 185.9 (5,379,057 ns) | 221.0 (4,523,995 ns) | 235.5 (4,246,155 ns) |
| **`FAESTAsuraSign128f`** | 19.1 (52,264,600 ns) | 421.2 (2,373,966 ns) | 424.1 (2,357,993 ns) | 475.1 (2,104,614 ns) | 497.7 (2,009,196 ns) |
| **`FAESTAsuraVerify128f`** | 19.6 (51,076,570 ns) | 471.0 (2,123,062 ns) | 477.8 (2,093,086 ns) | 545.8 (1,832,055 ns) | 575.3 (1,738,170 ns) |
| **`FAESTAsuraSign256s`** | 2.8 (357,879,864 ns) | 75.9 (13,179,903 ns) | 74.7 (13,379,495 ns) | 87.9 (11,375,822 ns) | 93.3 (10,722,567 ns) |
| **`FAESTAsuraVerify256s`** | 2.8 (355,067,474 ns) | 80.5 (12,416,417 ns) | 80.5 (12,419,719 ns) | 95.1 (10,515,672 ns) | 99.7 (10,025,890 ns) |
| **`FAESTAsuraSign256f`** | 7.3 (137,232,021 ns) | 181.8 (5,501,868 ns) | 181.7 (5,504,953 ns) | 202.1 (4,948,971 ns) | 209.1 (4,783,169 ns) |
| **`FAESTAsuraVerify256f`** | 7.4 (134,840,369 ns) | 194.9 (5,129,868 ns) | 193.9 (5,157,965 ns) | 207.6 (4,818,062 ns) | 214.7 (4,656,909 ns) |
| **`SLHDSASign128f`** | 5.3 (188,360,277 ns) | 263.5 (3,795,165 ns) | 263.8 (3,790,440 ns) | 264.5 (3,780,567 ns) | 263.1 (3,800,127 ns) |
| **`SLHDSAVerify128f`** | 85.8 (11,656,313 ns) | 4,266.8 (234,369 ns) | 4,256.8 (234,918 ns) | 4,260.0 (234,744 ns) | 4,250.2 (235,285 ns) |
| **`SLHDSASign256f`** | 3.1 (323,667,699 ns) | 151.6 (6,596,402 ns) | 152.1 (6,576,564 ns) | 174.3 (5,738,765 ns) | 166.7 (5,999,354 ns) |
| **`SLHDSAVerify256f`** | 60.0 (16,673,664 ns) | 3,484.6 (286,975 ns) | 3,469.3 (288,245 ns) | 3,473.6 (287,883 ns) | 3,465.2 (288,580 ns) |
| **`SLHDSATEMSign256f`** | 1.5 (673,219,825 ns) | 70.6 (14,169,856 ns) | 70.6 (14,158,603 ns) | 70.4 (14,195,677 ns) | 70.2 (14,240,114 ns) |
| **`SLHDSATEMVerify256f`** | 51.5 (19,427,084 ns) | 2,482.8 (402,764 ns) | 2,497.2 (400,455 ns) | 2,497.0 (400,482 ns) | 2,481.0 (403,065 ns) |
| **`SLHDSAAsuraSign128f`** | 8.6 (115,796,431 ns) | 549.9 (1,818,513 ns) | 564.7 (1,770,863 ns) | 677.5 (1,475,907 ns) | 608.4 (1,643,741 ns) |
| **`SLHDSAAsuraVerify128f`** | 95.8 (10,437,704 ns) | 5,754.3 (173,783 ns) | 5,872.5 (170,285 ns) | 6,795.7 (147,152 ns) | 6,506.7 (153,688 ns) |
| **`SLHDSAAsuraSign128s`** | — | 28.7 (34,895,544 ns) | 29.4 (33,959,505 ns) | 35.0 (28,612,232 ns) | 33.7 (29,664,561 ns) |
| **`SLHDSAAsuraVerify128s`** | 278.8 (3,587,036 ns) | 16,790.8 (59,556 ns) | 17,215.6 (58,087 ns) | 19,982.3 (50,044 ns) | 19,569.1 (51,101 ns) |
| **`SLHDSAAsuraSign256f`** | 2.6 (381,977,859 ns) | 165.4 (6,045,058 ns) | 168.7 (5,926,268 ns) | 201.1 (4,973,067 ns) | 197.2 (5,070,078 ns) |
| **`SLHDSAAsuraVerify256f`** | 65.6 (15,243,694 ns) | 4,152.2 (240,834 ns) | 4,268.3 (234,283 ns) | 5,164.5 (193,631 ns) | 5,073.9 (197,086 ns) |
| **`SLHDSAAsuraSign256s`** | — | 15.7 (63,871,770 ns) | 16.4 (60,999,192 ns) | 18.7 (53,515,325 ns) | 18.3 (54,600,630 ns) |
| **`SLHDSAAsuraVerify256s`** | 126.9 (7,879,679 ns) | 7,800.8 (128,191 ns) | 8,087.9 (123,641 ns) | 9,508.4 (105,171 ns) | 9,435.1 (105,987 ns) |

On Intel® Core™ i7-11700K, `SLHDSAAsuraVerify128s` completes in **50.0 us (19,982 ops/s)**, `SLHDSAAsuraSign128f` / `SLHDSAAsuraVerify128f` in **1.48 ms / 147.2 us** (`vaesavx2`) and **1.64 ms / 153.7 us** (`avx512`), and `SLHDSAAsuraSign256f` / `SLHDSAAsuraVerify256f` in **4.97 ms / 193.6 us** (`vaesavx2`); `FAESTSign128f` / `FAESTVerify128f` run in **1.68 ms / 1.53 ms** and `FAESTAsuraSign128f` / `FAESTAsuraVerify128f` in **2.01 ms / 1.74 ms** (`avx512`); `ExtractWitness256` reaches **39,393.9 MB/s (7.31 ns, 0.09 c/B)**, `ExtractWitnessAsura256` reaches **12,474.7 MB/s (28.22 ns, 0.29 c/B)**, `KDFExpand` reaches **1,561.1 MB/s (2.31 c/B)**, and `AsuraSIVEncrypt` reaches **1,342.2 MB/s (2.68 c/B)** with 0 B/op and 0 allocs/op across all 17 primitive/in-place benchmarks and all 7 SLH-DSA verifiers.

### 2. AWS Graviton 4 (`c8g.4xlarge`, Neoverse-V2, 16 vCPUs, ARM64)

3-run averaged throughput measured on AWS Graviton 4 (`purego` bitsliced fallback vs. `arm64` ARMv8 Cryptographic Extension at 2.80 GHz, `-count=3 -benchtime=500ms -benchmem`):

#### Finite-Field, Witness Extraction, Tweakable Hash, KDF & Wide-Block AEAD Primitives (MB/s, ns/op)

| Operation | `purego` | `arm64` | c/B (`arm64`) |
| :--- | :---: | :---: | :---: |
| **`GF128Mul` (16 B)** | 19.1 (835.57 ns) | 3,659.0 (4.37 ns) | 0.77 |
| **`GF128PolyMAC` (16 blocks, 256 B)** | 39.5 (6,478.00 ns) | 1,714.2 (149.30 ns) | 1.63 |
| **`ExtractWitness256` (288 B)** | 157.2 (1,832.33 ns) | 19,363.7 (14.87 ns) | 0.14 |
| **`VerifyWitness256` (288 B)** | 21.2 (13,593.33 ns) | 4,472.6 (64.39 ns) | 0.63 |
| **`ExtractWitnessEM2_256` (576 B)** | 189.7 (3,036.33 ns) | 10,866.6 (53.01 ns) | 0.26 |
| **`VerifyWitnessEM2_256` (576 B)** | 21.5 (26,740.33 ns) | 4,603.2 (125.10 ns) | 0.61 |
| **`ExtractWitnessAsura256` (352 B)** | 116.5 (3,020.67 ns) | 8,466.2 (41.58 ns) | 0.33 |
| **`VerifyWitnessAsura256` (352 B)** | 21.1 (16,643.00 ns) | 4,141.2 (85.00 ns) | 0.68 |
| **`SLHFAsura128` (16 B)** | 4.0 (4,011.00 ns) | 21.7 (736.50 ns) | 128.89 |
| **`SLHFAsura128x4` (64 B)** | 11.9 (5,362.33 ns) | 82.2 (778.73 ns) | 34.07 |
| **`SLHFAsura256` (32 B)** | 8.0 (4,004.00 ns) | 43.9 (729.33 ns) | 63.82 |
| **`SLHFAsura256x4` (128 B)** | 23.9 (5,365.33 ns) | 166.0 (771.13 ns) | 16.87 |
| **`KDFExpand` (1,024 B)** | 31.1 (32,947.67 ns) | 586.3 (1,746.67 ns) | 4.78 |
| **`TEM2SIVEncrypt` (4,096 B)** | 17.1 (240,188.00 ns) | 409.0 (10,015.33 ns) | 6.85 |
| **`TEM2SIVDecrypt` (4,096 B)** | 16.0 (255,469.33 ns) | 393.2 (10,418.00 ns) | 7.12 |
| **`AsuraSIVEncrypt` (4,096 B)** | 17.0 (240,921.00 ns) | 1,035.6 (3,955.00 ns) | 2.70 |
| **`AsuraSIVDecrypt` (4,096 B)** | 17.5 (233,499.33 ns) | 921.6 (4,444.33 ns) | 3.04 |
| **`HPKEAsuraSealDet` (4,096 B)** | 15.8 (259,770.00 ns) | 734.1 (5,579.67 ns) | 3.81 |
| **`HPKEAsuraOpenDet` (4,096 B)** | 16.2 (252,285.00 ns) | 682.0 (6,006.33 ns) | 4.11 |

#### Post-Quantum Signatures: FAEST-Areion, FAEST-ASURA, SLH-DSA-Areion & SLH-DSA-ASURA (ops/s, ns/op)

| Operation | `purego` | `arm64` |
| :--- | :---: | :---: |
| **`FAESTSign128f`** | 20.0 (50,049,733 ns) | 466.1 (2,145,567 ns) |
| **`FAESTVerify128f`** | 19.9 (50,186,396 ns) | 484.2 (2,065,219 ns) |
| **`FAESTSign256f`** | 7.4 (135,030,762 ns) | 180.9 (5,529,108 ns) |
| **`FAESTVerify256f`** | 7.6 (131,729,051 ns) | 188.0 (5,317,845 ns) |
| **`FAESTEM2Sign256f`** | 4.7 (211,238,401 ns) | 117.4 (8,521,185 ns) |
| **`FAESTEM2Verify256f`** | 4.8 (207,716,089 ns) | 122.7 (8,150,735 ns) |
| **`FAESTAsuraSign128s`** | 5.8 (172,692,848 ns) | 150.9 (6,627,438 ns) |
| **`FAESTAsuraVerify128s`** | 5.9 (170,497,002 ns) | 159.7 (6,261,229 ns) |
| **`FAESTAsuraSign128f`** | 16.3 (61,429,768 ns) | 395.7 (2,526,905 ns) |
| **`FAESTAsuraVerify128f`** | 16.7 (59,712,946 ns) | 417.1 (2,397,364 ns) |
| **`FAESTAsuraSign256s`** | 2.3 (434,503,307 ns) | 64.5 (15,499,276 ns) |
| **`FAESTAsuraVerify256s`** | 2.3 (431,179,187 ns) | 66.4 (15,052,522 ns) |
| **`FAESTAsuraSign256f`** | 6.3 (159,067,269 ns) | 157.7 (6,341,017 ns) |
| **`FAESTAsuraVerify256f`** | 6.4 (155,881,551 ns) | 164.2 (6,091,327 ns) |
| **`SLHDSASign128f`** | 4.2 (239,121,216 ns) | 147.6 (6,776,102 ns) |
| **`SLHDSAVerify128f`** | 67.5 (14,820,756 ns) | 2,469.3 (404,967 ns) |
| **`SLHDSASign256f`** | 2.5 (407,337,783 ns) | 98.4 (10,158,989 ns) |
| **`SLHDSAVerify256f`** | 47.6 (21,029,743 ns) | 2,124.6 (470,676 ns) |
| **`SLHDSATEMSign256f`** | 1.2 (844,566,283 ns) | 38.2 (26,158,100 ns) |
| **`SLHDSATEMVerify256f`** | 41.0 (24,415,769 ns) | 1,334.0 (749,609 ns) |
| **`SLHDSAAsuraSign128f`** | 7.5 (132,994,921 ns) | 464.6 (2,152,601 ns) |
| **`SLHDSAAsuraVerify128f`** | 82.7 (12,087,660 ns) | 5,145.3 (194,352 ns) |
| **`SLHDSAAsuraSign128s`** | — | 24.5 (40,882,215 ns) |
| **`SLHDSAAsuraVerify128s`** | 242.5 (4,124,516 ns) | 13,477.3 (74,199 ns) |
| **`SLHDSAAsuraSign256f`** | 2.3 (443,801,225 ns) | 132.9 (7,523,747 ns) |
| **`SLHDSAAsuraVerify256f`** | 57.7 (17,317,883 ns) | 3,601.0 (277,702 ns) |
| **`SLHDSAAsuraSign256s`** | — | 11.7 (85,196,082 ns) |
| **`SLHDSAAsuraVerify256s`** | 109.6 (9,126,984 ns) | 6,461.5 (154,763 ns) |

On AWS Graviton 4 (`arm64`), `SLHDSAAsuraVerify128s` completes in **74.2 us (13,477 ops/s)**, `SLHDSAAsuraSign128f` / `SLHDSAAsuraVerify128f` in **2.15 ms / 194.4 us**, and `SLHDSAAsuraSign256f` / `SLHDSAAsuraVerify256f` in **7.52 ms / 277.7 us**; `FAESTSign128f` / `FAESTVerify128f` run in **2.15 ms / 2.07 ms**, `FAESTAsuraSign128f` / `FAESTAsuraVerify128f` in **2.53 ms / 2.40 ms**, `FAESTSign256f` / `FAESTVerify256f` in **5.53 ms / 5.32 ms**, and `FAESTAsuraSign256f` / `FAESTAsuraVerify256f` in **6.34 ms / 6.09 ms**, while `AsuraSIVEncrypt` reaches **1,035.6 MB/s (2.70 c/B)** — 2.53× faster than 512-bit `TEM2SIVEncrypt` (409.0 MB/s) on 128-bit ARMv8 AES pipelines.

### 3. Comparison with Official NIST FIPS 205 (SLH-DSA-SHA2 / SHAKE), Official FAEST, & Wide-Block AEAD (ms/op)

3-run averaged Sign / Verify latencies (ms/op, >= 500 ms per benchmark pass) measured under identical conditions on the same **Intel® Core™ i7-11700K (3.60 GHz, x86-64)** and **AWS Graviton 4 (`c8g.4xlarge`, Neoverse-V2, 2.80 GHz, ARM64)** hosts against [`cloudflare/circl/sign/slhdsa`](https://github.com/cloudflare/circl), [`open-quantum-safe/liboqs`](https://github.com/open-quantum-safe/liboqs) (`-O3 -march=native` / `-mcpu=neoverse-v2` + OpenSSL hardware SHA-NI / ARMv8 Crypto + AVX-512 / NEON Keccak), and [`faest-sign/faest-ref`](https://github.com/faest-sign/faest-ref) (`-O3` + AES-NI / ARMv8 AES + PCLMULQDQ / PMULL + AVX2 / NEON SHA3):

#### A. Stateless Hash-Based Signatures: SLH-DSA-ASURA & SLH-DSA-Areion vs. SLH-DSA-SHA2 & SLH-DSA-SHAKE (NIST FIPS 205)

| Scheme / Implementation | Sig (B) | i7-11700K (`avx512`) Sign / Verify (ms) | Graviton 4 (`arm64`) Sign / Verify (ms) | Construction / Baseline |
| :--- | :---: | :---: | :---: | :--- |
| **`SLHDSAAsura{Sign,Verify}128f` (`areion-pq` Go)** | **17,088** | **1.64 / 0.15** (153.7 us) | **2.15 / 0.19** (194.4 us) | 12sr ASURA-256 MMO (4× batched) |
| **`areion_pq_slhdsa_asura_{sign,verify}128f` (`areion-pq-c` C)** | **17,088** | **1.41 / 0.13** (129.3 us) | **1.96 / 0.18** (180.0 us) | 12sr ASURA-256 MMO (4× batched) |
| **`SLHDSA{Sign,Verify}128f` (`areion-pq` Go)** | **17,088** | **3.80 / 0.24** (235.3 us) | **6.78 / 0.40** (405.0 us) | 15r `DM512` + `SoEM256x4` |
| **`areion_pq_slhdsa_{sign,verify}128f` (`areion-pq-c` C)** | **17,088** | **2.70 / 0.17** (166.0 us) | **5.22 / 0.32** (316.3 us) | 15r `areion_dm512` + `areion_soem256x4` |
| SLH-DSA-SHA2-128f (`cloudflare/circl` Go) | 17,088 | 12.21 / 0.74 | 12.88 / 0.79 | Official FIPS 205 Go SHA-256 baseline |
| SLH-DSA-SHA2-128f (`liboqs` C + OpenSSL) | 17,088 | 18.85 / 1.15 | 21.85 / 1.35 | Official FIPS 205 C SHA-NI / ARMv8 SHA2 |
| SLH-DSA-SHAKE-128f (`cloudflare/circl` Go) | 17,088 | 43.50 / 2.64 | 41.71 / 2.50 | Official FIPS 205 Go SHAKE256 baseline |
| SLH-DSA-SHAKE-128f (`liboqs` C + SIMD SHA3) | 17,088 | 29.52 / 1.73 | 31.86 / 1.89 | Official FIPS 205 C AVX-512 / NEON Keccak |
| **`SLHDSAAsura{Sign,Verify}256f` (`areion-pq` Go)** | **49,856** | **5.07 / 0.20** (197.1 us) | **7.52 / 0.28** (277.7 us) | 12sr ASURA-256 MMO (4× batched) |
| **`areion_pq_slhdsa_asura_{sign,verify}256f` (`areion-pq-c` C)** | **49,856** | **4.73 / 0.19** (188.3 us) | **6.61 / 0.25** (250.9 us) | 12sr ASURA-256 MMO (4× batched) |
| **`SLHDSA{Sign,Verify}256f` (`areion-pq` Go)** | **49,856** | **6.00 / 0.29** (288.6 us) | **10.16 / 0.47** (470.7 us) | 15r `DM512`-Clamped + `SoEM256x4` |
| **`areion_pq_slhdsa_{sign,verify}256f` (`areion-pq-c` C)** | **49,856** | **5.74 / 0.23** (225.5 us) | **8.91 / 0.43** (432.9 us) | 15r `DM512`-Clamped + `areion_soem256x4` |
| **`SLHDSATEM{Sign,Verify}256f` (`areion-pq` Go)** | **49,856** | **14.24 / 0.40** (403.1 us) | **26.16 / 0.75** (749.6 us) | 20r Areion-TEM-256 (P2 + P1) |
| **`areion_pq_slhdsa_tem_{sign,verify}256f` (`areion-pq-c` C)** | **49,856** | **11.61 / 0.33** (326.3 us) | **23.53 / 0.67** (665.3 us) | 20r `areion_tem_encrypt256` (P2 + P1) |
| SLH-DSA-SHA2-256f (`cloudflare/circl` Go) | 49,856 | 46.08 / 1.26 | 46.08 / 1.25 | Official FIPS 205 Go SHA-512 baseline |
| SLH-DSA-SHA2-256f (`liboqs` C + OpenSSL) | 49,856 | 63.50 / 1.72 | 73.63 / 1.97 | Official FIPS 205 C SHA-512 baseline |
| SLH-DSA-SHAKE-256f (`cloudflare/circl` Go) | 49,856 | 135.66 / 3.68 | 134.10 / 3.59 | Official FIPS 205 Go SHAKE256 baseline |
| SLH-DSA-SHAKE-256f (`liboqs` C + SIMD SHA3) | 49,856 | 100.45 / 2.76 | 109.39 / 2.83 | Official FIPS 205 C AVX-512 / NEON Keccak |
| **`SLHDSAAsura{Sign,Verify}128s` (`areion-pq` Go)** | **7,856** | **29.66 / 0.05** (51.1 us) | **40.88 / 0.07** (74.2 us) | Small-sig (128s) ASURA-256 MMO (4× batched) |
| **`areion_pq_slhdsa_asura_{sign,verify}128s` (`areion-pq-c` C)** | **7,856** | **27.38 / 0.04** (45.0 us) | **38.42 / 0.06** (65.0 us) | Small-sig (128s) ASURA-256 MMO (4× batched) |
| **`SLHDSAAsura{Sign,Verify}256s` (`areion-pq` Go)** | **29,792** | **54.60 / 0.11** (106.0 us) | **85.20 / 0.15** (154.8 us) | Small-sig (256s) ASURA-256 MMO (4× batched) |
| **`areion_pq_slhdsa_asura_{sign,verify}256s` (`areion-pq-c` C)** | **29,792** | **50.02 / 0.10** (99.6 us) | **74.54 / 0.14** (136.3 us) | Small-sig (256s) ASURA-256 MMO (4× batched) |
| SLH-DSA-SHA2-128s / 256s (`cloudflare/circl` Go) | 7,856 / 29,792 | 257.06 / 0.26 · 506.07 / 0.66 | 266.72 / 0.28 · 481.76 / 0.62 | Small-sig (s) Go SHA-2 baseline |
| SLH-DSA-SHA2-128s / 256s (`liboqs` C + OpenSSL) | 7,856 / 29,792 | 392.94 / 0.40 · 645.67 / 0.84 | 455.07 / 0.47 · 714.47 / 0.96 | Small-sig (s) C SHA-2 baseline |
| SLH-DSA-SHAKE-128s / 256s (`cloudflare/circl` Go) | 7,856 / 29,792 | 902.25 / 0.95 · 1,287.48 / 1.83 | 867.71 / 0.92 · 1,270.54 / 1.81 | Small-sig (s) Go SHAKE baseline |
| SLH-DSA-SHAKE-128s / 256s (`liboqs` C + SIMD SHA3) | 7,856 / 29,792 | 616.74 / 0.65 · 1,016.06 / 1.27 | 664.96 / 0.66 · 1,076.17 / 1.40 | Small-sig (s) C SHAKE baseline |

##### SLH-DSA-ASURA Speedup Multipliers vs. Official SLH-DSA-SHA2 & SLH-DSA-SHAKE

| SLH-DSA-ASURA Variant | vs. `circl` SHA2 (x86 Sign / Verify) | vs. `circl` SHA2 (ARM64 Sign / Verify) | vs. `liboqs` SHA2 (x86 Sign / Verify) | vs. `liboqs` SHA2 (ARM64 Sign / Verify) | vs. `circl` SHAKE (x86 / ARM64 Sign) | vs. `liboqs` SHAKE (x86 / ARM64 Sign) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Go `SLHDSAAsura*128f`** | 7.4× / 4.8× | 6.0× / 4.1× | 11.5× / 7.5× | 10.2× / 6.9× | 26.5× / 19.4× | 18.0× / 14.8× |
| **C `areion_pq_slhdsa_asura_*128f`** | 8.7× / 5.7× | 6.6× / 4.4× | 13.4× / 8.9× | 11.1× / 7.5× | 30.9× / 21.3× | 20.9× / 16.2× |
| **Go `SLHDSAAsura*256f`** | 9.1× / 6.4× | 6.1× / 4.5× | 12.5× / 8.7× | 9.8× / 7.1× | 26.8× / 17.8× | 19.8× / 14.5× |
| **C `areion_pq_slhdsa_asura_*256f`** | 9.7× / 6.7× | 7.0× / 5.0× | 13.4× / 9.1× | 11.1× / 7.9× | 28.7× / 20.3× | 21.2× / 16.5× |
| **Go `SLHDSAAsura*128s`** | 8.7× / 5.1× | 6.5× / 3.8× | 13.2× / 7.8× | 11.1× / 6.3× | 30.4× / 21.2× | 20.8× / 16.3× |
| **C `areion_pq_slhdsa_asura_*128s`** | 9.4× / 5.8× | 6.9× / 4.3× | 14.4× / 8.9× | 11.8× / 7.2× | 33.0× / 22.6× | 22.5× / 17.3× |
| **Go `SLHDSAAsura*256s`** | 9.3× / 6.2× | 5.7× / 4.0× | 11.8× / 7.9× | 8.4× / 6.2× | 23.6× / 14.9× | 18.6× / 12.6× |
| **C `areion_pq_slhdsa_asura_*256s`** | 10.1× / 6.6× | 6.5× / 4.5× | 12.9× / 8.4× | 9.6× / 7.0× | 25.7× / 17.0× | 20.3× / 14.4× |

#### B. VOLE-in-the-Head Signatures: FAEST-ASURA & FAEST-Areion vs. Official FAEST (`faest-ref`)

| Scheme / Implementation | Witness / Sig (B) | i7-11700K (`avx512`) Sign / Verify (ms) | Graviton 4 (`arm64`) Sign / Verify (ms) | OWF & GGM Tree PRG |
| :--- | :---: | :---: | :---: | :--- |
| **`FAESTAsura{Sign,Verify}128f` (`areion-pq` Go)** | **368 / 8,480** | **2.01 / 1.74** | **2.53 / 2.40** | 12sr ASURA-256 TBC (32 free S-boxes) + Areion PRG |
| **`areion_pq_faest_asura_{sign,verify}128f` (`areion-pq-c` C)** | **368 / 8,480** | **1.53 / 1.37** | **2.57 / 2.32** | 12sr ASURA-256 TBC (32 free S-boxes) + Areion PRG |
| **`FAEST{Sign,Verify}128f` (`areion-pq` Go)** | **304 / 7,456** | **1.68 / 1.53** | **2.15 / 2.07** | 10r Areion-256 OWF (32 free S-boxes) + Areion PRG |
| **`areion_pq_faest_{sign,verify}128f` (`areion-pq-c` C)** | **304 / 7,456** | **1.38 / 1.27** | **2.25 / 2.04** | 10r Areion-256 OWF (32 free S-boxes) + Areion PRG |
| `faest_128f` (`faest-ref` C) | 120 / 5,170 | 1.16 / 0.83 | 11.88 / 6.49 | 10r AES-128 OWF + SHAKE tree PRG |
| `faest_em_128f` (`faest-ref` C) | 80 / 4,170 | 1.13 / 0.72 | 9.17 / 4.46 | 10r AES-128-EM OWF + SHAKE tree PRG |
| **`FAESTAsura{Sign,Verify}256f` (`areion-pq` Go)** | **384 / 22,560** | **4.78 / 4.66** | **6.34 / 6.09** | 12sr ASURA-256 TBC (32 free S-boxes) + Areion PRG |
| **`areion_pq_faest_asura_{sign,verify}256f` (`areion-pq-c` C)** | **384 / 22,560** | **3.88 / 3.44** | **6.40 / 5.98** | 12sr ASURA-256 TBC (32 free S-boxes) + Areion PRG |
| **`FAEST{Sign,Verify}256f` (`areion-pq` Go)** | **320 / 20,512** | **4.43 / 3.92** | **5.53 / 5.32** | 10r Areion-256 OWF (32 free S-boxes) + Areion PRG |
| **`areion_pq_faest_{sign,verify}256f` (`areion-pq-c` C)** | **320 / 20,512** | **3.48 / 3.14** | **5.60 / 5.17** | 10r Areion-256 OWF (32 free S-boxes) + Areion PRG |
| **`FAESTEM2{Sign,Verify}256f` (`areion-pq` Go)** | **608 / 30,368** | **6.34 / 5.93** | **8.52 / 8.15** | 20r Areion-EM2-256 (2^170.7 BBB) |
| **`areion_pq_faest_em2_{sign,verify}256f` (`areion-pq-c` C)** | **608 / 30,368** | **5.28 / 4.58** | **9.07 / 8.27** | 20r Areion-EM2-256 (2^170.7 BBB) |
| `faest_256f` (`faest-ref` C) | 276 / 20,856 | 4.91 / 3.88 | 53.01 / 31.82 | 2 × 14r AES-256 OWF + SHAKE tree PRG |
| `faest_em_256f` (`faest-ref` C) | 224 / 18,084 | 3.90 / 3.14 | 40.52 / 21.16 | 14r Rijndael-256-EM + SHAKE tree PRG |
| **`FAESTAsura{Sign,Verify}128s` (`areion-pq` Go)** | **368 / 7,280** | **4.64 / 4.25** | **6.63 / 6.26** | Small-sig (128s) ASURA-256 TBC + Areion PRG |
| **`areion_pq_faest_asura_{sign,verify}128s` (`areion-pq-c` C)** | **368 / 7,280** | **3.61 / 3.40** | **5.52 / 5.21** | Small-sig (128s) ASURA-256 TBC + Areion PRG |
| **`FAESTAsura{Sign,Verify}256s` (`areion-pq` Go)** | **384 / 19,872** | **10.72 / 10.03** | **15.50 / 15.05** | Small-sig (256s) ASURA-256 TBC + Areion PRG |
| **`areion_pq_faest_asura_{sign,verify}256s` (`areion-pq-c` C)** | **384 / 19,872** | **8.81 / 8.36** | **13.36 / 12.81** | Small-sig (256s) ASURA-256 TBC + Areion PRG |
| `faest_128s` / `faest_em_128s` (`faest-ref` C) | 120 / 4,066 · 80 / 3,466 | 8.40 / 5.61 · 5.89 / 4.78 | 32.57 / 22.04 · 16.44 / 9.61 | Small-sig (128s) FAEST baseline |
| `faest_256s` / `faest_em_256s` (`faest-ref` C) | 276 / 16,626 · 224 / 14,554 | 33.18 / 27.91 · 23.53 / 21.96 | 160.16 / 135.65 · 70.29 / 49.32 | Small-sig (256s) FAEST baseline |

Because FAEST-Areion and FAEST-ASURA accelerate both the 256-bit OWF (`Areion-256` or `ASURA-256`) and the GGM tree / VOLE expansion (`Areion-512` / `SoEM512x4`) on hardware AES pipelines rather than SHAKE256, on AWS Graviton 4 (`arm64`) `FAESTAsuraSign256f` (6.34 ms / 6.09 ms) is **6.4×–8.4× faster at signing and 3.5×–5.2× faster at verification** than `faest_em_256f` (40.52 ms / 21.16 ms) and `faest_256f` (53.01 ms / 31.82 ms), `FAESTAsuraSign256s` (15.50 ms / 15.05 ms) is **4.5×–10.3× faster at signing and 3.3×–9.0× faster at verification** than `faest_em_256s` and `faest_256s`, `FAESTAsuraSign128f` (2.53 ms / 2.40 ms) is **3.6×–4.7× faster at signing and 1.9×–2.7× faster at verification**, and `FAESTSign256f` (5.53 ms / 5.32 ms) is **7.3×–9.6× faster at signing and 4.0×–6.0× faster at verification**.

#### C. Wide-Block Misuse-Resistant AEAD & Deterministic HPKE: ASURA-SIV vs. Areion-TEM2-SIV (4,096 B)

| Construction & Implementation | Key / Nonce / Tag (B) | i7-11700K Best (MB/s, c/B) | i7-11700K `avx512` (MB/s) | Graviton 4 `arm64` (MB/s, c/B) |
| :--- | :---: | :---: | :---: | :---: |
| **Go `AsuraSIVEncrypt` (4 KB)** | 64 / 32 / 32 | **1,342.2 MB/s** (2.68 c/B) | 1,249.3 MB/s | **1,035.6 MB/s** (2.70 c/B) |
| **Go `AsuraSIVDecrypt` (4 KB)** | 64 / 32 / 32 | **1,201.4 MB/s** (3.00 c/B) | 1,130.1 MB/s | **921.6 MB/s** (3.04 c/B) |
| **C `areion_pq_asura_siv_encrypt` (4 KB)** | 64 / 32 / 32 | **1,543.2 MB/s** (2.33 c/B) | 1,413.3 MB/s | **1,391.1 MB/s** (2.01 c/B) |
| **C `areion_pq_asura_siv_decrypt` (4 KB)** | 64 / 32 / 32 | **1,358.0 MB/s** (2.65 c/B) | 1,234.6 MB/s | **1,192.1 MB/s** (2.35 c/B) |
| **Go `HPKEAsuraSealDet` (4 KB)** | 32 / seq / 32 | **943.1 MB/s** (3.82 c/B) | 917.8 MB/s | **734.1 MB/s** (3.81 c/B) |
| **C `areion_pq_hpke_asura_seal_det` (4 KB)** | 32 / seq / 32 | **1,420.6 MB/s** (2.53 c/B) | 1,302.1 MB/s | **1,243.7 MB/s** (2.25 c/B) |
| **Go `TEM2SIVEncrypt` (4 KB)** | 128 / 32 / 32 | **894.0 MB/s** (4.03 c/B) | 894.0 MB/s | **409.0 MB/s** (6.85 c/B) |
| **Go `TEM2SIVDecrypt` (4 KB)** | 128 / 32 / 32 | **766.4 MB/s** (4.70 c/B) | 766.4 MB/s | **393.2 MB/s** (7.12 c/B) |
| **C `areion_pq_tem2_siv_encrypt` (4 KB)** | 128 / 32 / 32 | **1,531.7 MB/s** (2.35 c/B) | 1,531.7 MB/s | **579.1 MB/s** (4.84 c/B) |
| **C `areion_pq_tem2_siv_decrypt` (4 KB)** | 128 / 32 / 32 | **1,243.0 MB/s** (2.90 c/B) | 1,243.0 MB/s | **533.3 MB/s** (5.25 c/B) |

---

## Cryptanalytic & Algebraic Verification Suite (`analysis/`)

[`analysis/README.md`](analysis/README.md) contains 9 reproducible symbolic, algebraic, and empirical verification checks (9 / 9 checks passing across both Areion-PQ and ASURA-PQ: `rank`, `sbox_qs`, `ortho`, `tweak`, `bounds`, `witness`, `slh`, `vole`, `integral`):

- **`rank` (`py/round9_witness_rank.py`)**: Symbolic GF(2) Gaussian elimination proving full Jacobian rank d(Y)/d(w) = 2304 / 2304 and d(X,Y)/d(K1,w) = 2560 / 2560 for 10-round Areion-256 (32 free S-boxes in Round 9), 4608 / 4608 for 20-round Areion-EM2-256 (64 free S-boxes), 5376 / 5376 for 15-round Areion-512 (48 free S-boxes + 128 linear check bits), and 2816 / 2816 (full key+witness rank 3072 / 3072 for 256-bit keys and 2944 / 2944 under `rot5`) for 12-sub-round ASURA-256 (32 free S-boxes in sub-round 11).
- **`sbox_qs` (`py/quicksilver_sbox_soundness.py`)**: Exhaustive check over all 256 × 256 = 65,536 byte pairs `(X, S)` in GF(2^8) proving 100% completeness (256 / 256) and 100% soundness (65,280 / 65,280 invalid pairs rejected) of the coupled degree-2 QuickSilver equations for both forward and inverse AES S-boxes, plus GF(2^128) and GF(2^256) homomorphic VOLE evaluation (`B_V == A0 ⊕ A1 * Delta`).
- **`ortho` (`py/orthomorphism_bijectivity.py`)**: GF(2)^256 determinant and rank verification (rank(L) = 256 / 256, rank(I ⊕ L) = 256 / 256) for `OrthoSigma256` and clamped `MulOrtho256`, plus 0 / 208 half-swap collisions and 128 / 128 sub-round key rank across all 13 ASURA-256 sub-rounds under `rot5`.
- **`tweak` (`py/slh_tweak_separation.py`) & `slh` (`go/slh_collision.go`)**: Quotient-space rank proof and 10,000-trial empirical demonstration of 100% tweak cancellation in naive feed-forward TEM vs. 0 / 10,000 collisions and full tweak capacity rank across `SLHF256`, `SLHF128`, `SLHH128`, `SLHFTEM256`, `SLHFAsura128`, and `SLHFAsura256`.
- **`bounds` (`py/pq_bounds_comparison.py`), `witness` (`go/witness_check.go`), `vole` (`go/vole_check.go`), & `integral` (`c/pq_integral.c`)**: Exact witness/signature/AEAD parameter and security-margin verification, 100,000 random witness extractions per family, 46,080 Areion and 56,320 ASURA exhaustive single-bit witness corruptions (100% rejected), `TEM2SIV` and `AsuraSIV` 1-bit forgery rejection + buffer zeroization checks, 1,000,000 hardware PCLMULQDQ QuickSilver gate checks, and Order-1 / Order-2 AES-NI Lambda-set integral dissolution tests (5 rounds for `DM512`, 3 rounds for `SLHFTEM256`, and 3 sub-rounds for `SLHFAsura256`).

---

## Reproduce

### 1. Run Complete Test Suite
```bash
# Run all unit tests, cross-tier parity tests, tamper checks, and zeroization tests:
go test -v -count=1 ./...

# Verify clean vet and cross-architecture compilation:
go vet ./...
GOARCH=arm64 go vet ./...
go vet -tags purego ./...
```

### 2. Test Specific Execution Tiers & Cross-Architecture QEMU Targets
The environment variable `AREION_PQ_FORCE_TIER` forces the active execution tier:
```bash
# Portable Go bitsliced fallback:
AREION_PQ_FORCE_TIER=purego go test -v -count=1 ./...

# AES-NI + PCLMULQDQ (128-bit legacy SSE XMM):
AREION_PQ_FORCE_TIER=aesni go test -v -count=1 ./...

# VEX (128-bit 3-operand VEX XMM, AVX + AES-NI + PCLMULQDQ):
AREION_PQ_FORCE_TIER=vex go test -v -count=1 ./...

# 256-bit YMM Vector AES (AVX2 + VAES + VPCLMULQDQ):
AREION_PQ_FORCE_TIER=vaesavx2 go test -v -count=1 ./...

# 512-bit ZMM Vector AES (AVX-512 + VAES + VPCLMULQDQ):
AREION_PQ_FORCE_TIER=avx512 go test -v -count=1 ./...

# ARMv8 Cryptographic Extension (on arm64 hosts or under qemu-aarch64-static):
GOARCH=arm64 go test -c -o /tmp/areion_pq_arm64.test .
qemu-aarch64-static /tmp/areion_pq_arm64.test -test.v
```

### 3. Run Benchmarks
```bash
# Auto-selected tier:
go test -run=^none -bench=. -benchmem ./...

# Benchmark individual tiers:
AREION_PQ_FORCE_TIER=purego go test -run=^none -bench=. -benchtime=500ms .
AREION_PQ_FORCE_TIER=aesni go test -run=^none -bench=. -benchtime=500ms .
AREION_PQ_FORCE_TIER=vex go test -run=^none -bench=. -benchtime=500ms .
AREION_PQ_FORCE_TIER=vaesavx2 go test -run=^none -bench=. -benchtime=500ms .
AREION_PQ_FORCE_TIER=avx512 go test -run=^none -bench=. -benchtime=500ms .
AREION_PQ_FORCE_TIER=arm64 go test -run=^none -bench=. -benchtime=500ms .
```

### 4. Run Cryptanalytic & Algebraic Verification Suite
```bash
python3 analysis/run.py list
python3 analysis/run.py all --quick
```
See [`analysis/README.md`](analysis/README.md) for detailed results and logs (`analysis/results/*.txt`).

### 5. Reproduce Upstream Reference Baselines (`cloudflare/circl`, `liboqs`, `faest-ref`)
To benchmark the upstream NIST FIPS 205 (SLH-DSA-SHA2 / SHAKE) and FAEST reference implementations in an isolated temporary directory without modifying this repository:
```bash
# 1. Go FIPS 205 SLH-DSA (cloudflare/circl/sign/slhdsa):
mkdir -p /tmp/pq_ref_go && cd /tmp/pq_ref_go
go mod init pq_ref_go && go get github.com/cloudflare/circl@latest
go test -run=^none -bench=. -benchtime=500ms github.com/cloudflare/circl/sign/slhdsa

# 2. C FIPS 205 SLH-DSA (open-quantum-safe/liboqs with OpenSSL & native SIMD):
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs
cmake -S /tmp/liboqs -B /tmp/liboqs/build -DCMAKE_BUILD_TYPE=Release \
  -DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=native -DOQS_USE_OPENSSL=ON
cmake --build /tmp/liboqs/build --target speed_sig -j
/tmp/liboqs/build/tests/speed_sig SLH_DSA_PURE_SHA2_128F
/tmp/liboqs/build/tests/speed_sig SLH_DSA_PURE_SHAKE_128F
/tmp/liboqs/build/tests/speed_sig SLH_DSA_PURE_SHA2_256F
/tmp/liboqs/build/tests/speed_sig SLH_DSA_PURE_SHAKE_256F

# 3. Official C FAEST (faest-sign/faest-ref with native AES/PCLMUL/SHA3):
git clone --depth 1 https://github.com/faest-sign/faest-ref.git /tmp/faest-ref
meson setup /tmp/faest-ref/build /tmp/faest-ref -Dbuildtype=release -Dc_args="-O3 -march=native"
ninja -C /tmp/faest-ref/build
rm -rf /tmp/pq_ref_go /tmp/liboqs /tmp/faest-ref
```

---

## Usage Example

```go
package main

import (
	"crypto/mlkem"
	"fmt"

	areionpq "github.com/everanium/areion-pq"
)

func main() {
	// 0. Optional FIPS 140-3 Cryptographic Algorithm Self-Test (CAST)
	if err := areionpq.SelfTest(); err != nil {
		panic(err)
	}

	msg := []byte("post-quantum authenticated message")
	var opt16 [16]byte

	// 1. Track 1: FAEST-Areion-128f and FAEST-ASURA-128f zero-knowledge signatures
	var faestSeed [areionpq.FAEST128SeedSize]byte
	fPK, fSK := areionpq.FAESTKeygen128f(&faestSeed)
	fSig := areionpq.FAESTSign128f(&fSK, msg, &opt16)
	fmt.Printf("FAEST-Areion-128f verify: %v (sig=%d B)\n", areionpq.FAESTVerify128f(&fPK, msg, &fSig), len(fSig))

	var faestAsuraSeed [areionpq.FAESTAsura128SeedSize]byte
	faPK, faSK := areionpq.FAESTAsuraKeygen128f(&faestAsuraSeed)
	faSig := areionpq.FAESTAsuraSign128f(&faSK, msg, &opt16)
	fmt.Printf("FAEST-ASURA-128f verify: %v (sig=%d B)\n", areionpq.FAESTAsuraVerify128f(&faPK, msg, &faSig), len(faSig))

	// 2. Track 2: SLH-DSA-Areion-128f and SLH-DSA-ASURA-128f stateless hash-based signatures
	var slhSeed [areionpq.SLHDSA128SeedSize]byte
	sPK, sSK := areionpq.SLHDSAKeygen128f(&slhSeed)
	sSig := areionpq.SLHDSASign128f(&sSK, msg, &opt16)
	fmt.Printf("SLH-DSA-Areion-128f verify: %v (sig=%d B)\n", areionpq.SLHDSAVerify128f(&sPK, msg, &sSig), len(sSig))

	saPK, saSK := areionpq.SLHDSAAsuraKeygen128f(&slhSeed)
	saSig := areionpq.SLHDSAAsuraSign128f(&saSK, msg, &opt16)
	fmt.Printf("SLH-DSA-ASURA-128f verify: %v (sig=%d B)\n", areionpq.SLHDSAAsuraVerify128f(&saPK, msg, &saSig), len(saSig))

	// 3. Track 3: ML-KEM-768 + HPKE-ASURA (ASURA-SIV) and Areion-HPKE (TEM2-SIV)
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		panic(err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	info := []byte("areion-pq-hpke-context")
	ad := []byte("associated-header")
	kemCT, ct, tag, err := areionpq.HPKEAsuraSealMLKEM768(ekBytes, info, ad, msg)
	if err != nil {
		panic(err)
	}
	pt, err := areionpq.HPKEAsuraOpenMLKEM768(dk, kemCT, info, ad, ct, &tag)
	if err != nil {
		panic(err)
	}
	fmt.Printf("HPKE-ASURA roundtrip ok: %v\n", string(pt) == string(msg))

	// 4. Scrub sensitive secret keys and plaintext before returning
	areionpq.Zeroize(fSK[:])
	areionpq.Zeroize(faSK[:])
	areionpq.Zeroize(sSK[:])
	areionpq.Zeroize(saSK[:])
	areionpq.Zeroize(pt)
}
```

---

## References

1. **Areion: Highly-Efficient Permutations and Its Applications to Hash Functions for Short Input**
   Takanori Isobe, Ryoma Ito, Fukang Liu, Kazuhiko Minematsu, Motoki Nakahashi, Kosei Sakamoto, Rentaro Shiba.
   *IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES)*, Volume 2023, Issue 2, pp. 115–154, [doi:10.46586/tches.v2023.i2.115-154](https://doi.org/10.46586/tches.v2023.i2.115-154); extended version [IACR ePrint 2023/794](https://eprint.iacr.org/2023/794).

2. **ASURA: An Efficient Large-State Tweakable Block Cipher for ARM Environment**
   Atsushi Tanaka, Rentaro Shiba, Kosei Sakamoto, Mostafizar Rahman, Takuro Shiraya, Takanori Isobe.
   *Progress in Cryptology — INDOCRYPT 2024*, Lecture Notes in Computer Science, vol. 15495, pp. 143–164, Springer (2025), [doi:10.1007/978-3-031-80308-6_7](https://doi.org/10.1007/978-3-031-80308-6_7).

3. **Publicly Verifiable Zero-Knowledge and Post-Quantum Signatures from VOLE-in-the-Head (FAEST)**
   Carsten Baum, Lennart Braun, Cyprien Delpech de Saint Guilhem, Michael Klooß, Emmanuela Orsini, Lawrence Roy, Peter Scholl.
   *CRYPTO 2023*, Part V, Lecture Notes in Computer Science, vol. 14085, pp. 581–615, [doi:10.1007/978-3-031-38554-4_19](https://doi.org/10.1007/978-3-031-38554-4_19), [IACR ePrint 2023/996](https://eprint.iacr.org/2023/996).

4. **QuickSilver: Efficient and Affordable Zero-Knowledge Proofs for Circuits and Polynomials over Any Field**
   Kang Yang, Pratik Sarkar, Chenkai Weng, Xiao Wang.
   *ACM CCS 2021*, pp. 2986–3001, [doi:10.1145/3460120.3484556](https://doi.org/10.1145/3460120.3484556), [IACR ePrint 2021/076](https://eprint.iacr.org/2021/076).

5. **Stateless Hash-Based Digital Signature Standard (SLH-DSA)**
   National Institute of Standards and Technology (NIST).
   *Federal Information Processing Standards Publication 205 (FIPS 205)*, August 2024, [doi:10.6028/NIST.FIPS.205](https://doi.org/10.6028/NIST.FIPS.205).

6. **Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)**
   National Institute of Standards and Technology (NIST).
   *Federal Information Processing Standards Publication 203 (FIPS 203)*, August 2024, [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203).

7. **How to Build Pseudorandom Functions from Public Random Permutations (SoEM22)**
   Yu Long Chen, Eran Lambooij, Bart Mennink.
   *CRYPTO 2019*, Part I, LNCS vol. 11692, pp. 266–293, [IACR ePrint 2019/554](https://eprint.iacr.org/2019/554).

8. **Tweaking Even-Mansour Ciphers**
   Benoît Cogliati, Rodolphe Lampe, Yannick Seurin, *CRYPTO 2015*, Part I, LNCS vol. 9215, pp. 189–208; and Avijit Dutta, **Minimizing the Two-Round Tweakable Even-Mansour Cipher**, *ASIACRYPT 2020*, Part I, LNCS vol. 12491, pp. 601–629.

---

## Release Verification

Release tags, commits, and `SHA256SUMS` manifests (`SHA256SUMS.sig`) are signed with the project Ed25519 signing key:

- **Public key:** `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNXVn74pDakH4cj6+Qk5uDVFASGfPL4XdDihoeOlp/F andrew@encloud.blue`
- **Fingerprint:** `SHA256:Fo2/bsjgnGr4KtJZgr83Q4NE/ZGeY7dTOx7vzukqvAo`

```sh
printf 'andrew@encloud.blue ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNXVn74pDakH4cj6+Qk5uDVFASGfPL4XdDihoeOlp/F\n' > /tmp/areion-pq-allowed-signers
git -c gpg.ssh.allowedSignersFile=/tmp/areion-pq-allowed-signers verify-tag <tag>
ssh-keygen -Y verify -f /tmp/areion-pq-allowed-signers -I andrew@encloud.blue -n file -s SHA256SUMS.sig < SHA256SUMS
sha256sum --check SHA256SUMS
```

---

## License

Dual-licensed under either:
- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

Copyright (c) 2026 Andrey Kuvshinov.
