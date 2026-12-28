# Cryptanalytic and Algebraic Analysis of `areion-pq`

This directory contains the reproducible algebraic, structural, and empirical verification suite for the three post-quantum and beyond-birthday-bound cryptographic tracks of `areion-pq` across both the Areion wide-block permutation family and the ASURA-256 dedicated tweakable block cipher:

1. **Track 1 (FAEST-Areion & FAEST-ASURA):** Zero-knowledge VOLE-in-the-Head (VOLEitH) and QuickSilver degree-2 polynomial signatures built on the 10-round Areion-256 one-way function (TEM-Linear with `K2 = MulOrtho256(T, K1)` and 20-round EM2-Ortho with `K2 = OrthoSigma256(K1)`) and the 12-sub-round ASURA-256 tweakable block cipher (`C = ASURA(K, T, M)`, with `rot5` 128-to-256 key expansion `K = k || rot5(k)` for Category 1).
2. **Track 2 (SLH-DSA-Areion & SLH-DSA-ASURA):** Stateless hash-based signatures (NIST FIPS 205) instantiated with domain-separated Areion-512 Davies-Meyer (DM512), middle-tweak Areion-256 Tweakable Even-Mansour (TEM-MiddleTweak), ASURA-256 tweakable Davies-Meyer (`SLHFAsura128`, `SLHFAsura256`), and SoEM256 pseudorandom functions.
3. **Track 3 (Areion-HPKE / Areion-TEM2-SIV & HPKE-ASURA / ASURA-SIV):** Hybrid post-quantum key encapsulation (ML-KEM-768 + `KDFExpand`) and wide-block nonce-misuse-resistant authenticated encryption (`TEM2SIVEncrypt` 512-bit SoEM512 + TEM2-512, and `AsuraSIVEncrypt` 2-stage nonlinear KDF + 256-bit Mode-1 XEX).

Every check in `analysis/run.py` prints its verification summary to standard output; `--record` writes the deterministic reference logs to `analysis/results/<check>.txt`.

## Results

| Claim, within the stated model | Result | Check |
|---|---|---|
| **A.** **Free-Round and Free-Sub-Round Witness Theorems (Areion-256, Areion-EM2-256, Areion-512, ASURA-256):** Recording 288 witness bytes (2,304 bits, rounds 0..8) in 10-round Areion-256 fixes all 320 S-box input bytes and inverse-affine output bytes across rounds 0..9 as exact GF(2)-affine functions of `(K1, w[0..287], M, C ⊕ K2)` with 0 witness degrees of freedom in Round 9 (32 free S-boxes = 256 bits saved, Jacobian rank 2304 / 2304 and 2560 / 2560, boundary rank 256 / 256); in 20-round Areion-EM2-256, 576 witness bytes (4,608 bits) determine all 640 S-boxes (64 free S-boxes = 512 bits saved, Jacobian rank 4608 / 4608 and 4864 / 4864); in 15-round Areion-512, 672 witness bytes (5,376 bits) determine all 720 S-boxes (48 free S-boxes = 384 bits saved plus 128 passive-branch linear check bits, Jacobian rank 5376 / 5376 and 512 / 512); in 12-sub-round ASURA-256 (`ExtractWitnessAsura256`), 352 witness bytes (2,816 bits, sub-rounds 0..10) determine all 384 forward and inverse AES S-boxes with 32 free S-boxes in sub-round 11 (256 bits saved, Jacobian rank 2816 / 2816, full key+witness rank 3072 / 3072 for 256-bit keys and 2944 / 2944 under `rot5`, boundary rank 256 / 256) | holds | `rank`, `witness` |
| **B.** **QuickSilver GF(2^8) Degree-2 S-Box Completeness and Soundness:** Over all 256 x 256 = 65,536 byte pairs `(X, S)` in GF(2^8) modulo `0x11B`, the coupled degree-2 bilinear equations `C1(X, S) = Sq(X)*Y ⊕ X == 0` and `C2(X, S) = Sq(Y)*X ⊕ Y == 0` (with `Y = AffineInv(S ⊕ 0x63)`) achieve **100% completeness (256 / 256 valid pairs pass, including `X = 0x00, S = 0x63 -> Y = 0x00`)** and **100% soundness (0 / 65,280 invalid pairs pass; 65,280 / 65,280 rejected)** for both forward AES S-boxes and inverse AES S-boxes (verified via swapped `(Z, U)` pairs in `VerifyWitnessAsura256`), whereas `X*Y ⊕ 1 == 0` fails completeness at `(0x00, 0x63)` and `C1` or `C2` alone each admit 255 spurious solutions; both GF(2^128) and GF(2^256) VOLE homomorphic evaluations satisfy `B_V == A0 ⊕ A1*Delta` on 256 / 256 valid pairs and fail with `C_bit * Delta^2 != 0` on invalid pairs (1,000 / 1,000 random trials each) | holds | `sbox_qs`, `vole` |
| **C.** **Orthomorphism Bijectivity and Key-Schedule Half Separation (`MulOrtho256`, `OrthoSigma256`, `rot5`):** Over GF(2)^256, both `OrthoSigma256(K) = (K_R, K_L ⊕ K_R)` (order 3) and `MulOrtho256(T, K)` for clamped `T_0, T_1` (`T[0] \|= 0x02, T[16] \|= 0x02`) have exact GF(2) rank 256 / 256 (`det = 1`) for both `L` and `I ⊕ L`, eliminating the 2^256 unconstrained Even-Mansour key degeneracy; in ASURA-256, because the kappa byte permutation commutes with half-swapping (`i <-> i ^ 16`), naive 128-bit duplication `K = k \|\| k` induces 208 / 208 byte collisions across all 13 sub-rounds, whereas `rot5` (`K_R[j] = K_L[(j + 5) & 15]`) achieves 0 / 208 half collisions, full 128 / 128 round-key rank, and maximal 120 / 120 cyclic half-difference rank in all 13 sub-rounds | holds | `ortho`, `rank`, `vole` |
| **D.** **SLH-DSA Tweak-Cancellation Audit and Ideal Permutation / TBC Bounds:** Naive feed-forward `TEMEncrypt256(K_pub, ADRS, M1) ⊕ M1` suffers total tweak cancellation (quotient rank 0 / 256 modulo `Span(M1)`), allowing a deterministic 1-query multi-target collision across arbitrary distinct addresses (10,000 / 10,000 empirical collisions); `SLHF256` (quotient rank 256 / 256), `SLHF128` (384 / 384), `SLHH128` (`ADRS_compact` injective rank 128 / 128, quotient rank 256 / 256), `SLHFTEM256` (256 / 256), `SLHFAsura128` (128 / 128 TBC tweak rank, 256 / 256 combined `PK.seed` + `ADRS_compact` rank), and `SLHFAsura256` (128 / 128 across all 13 nonlinear `RTK` sub-rounds) preserve full tweak capacity rank and yield 0 / 10,000 shift collisions | holds | `tweak`, `slh` |
| **E.** **Post-Quantum Witness, Signature, and Wide-Block AEAD Bounds:** FAEST-Areion-256 commits to 320 B (2,560 bits, 32 free S-boxes) and FAEST-ASURA-256 commits to 384 B (3,072 bits, 32 free S-boxes), achieving 28.6%–37.5% and 20.0%–25.0% degree-2 witness reductions relative to 14-round Rijndael-256 (3,584 / 3,840 bits) and 2x AES-256 (4,096 bits), yielding 6,448 B / 7,456 B / 18,208 B / 20,512 B signatures for FAEST-Areion (128s, 128f, 256s, 256f) and 7,280 B / 8,480 B / 19,872 B / 22,560 B for FAEST-ASURA; SLH-DSA-Areion and SLH-DSA-ASURA match NIST FIPS 205 signature sizes (7,856 B to 49,856 B); Areion-TEM2-SIV (512-bit block, 2^341.3 classical / 2^170.7 quantum BBB) and ASURA-SIV (256-bit TBC XEX + 2-stage nonlinear KDF, 2^128 classical / 2^64 quantum wide-block MRAE) eliminate 128-bit GCM/GCM-SIV block birthday limits | holds | `bounds` |
| **F.** **Empirical Witness Extraction, Avalanche, QuickSilver VOLE, and Lambda-Set Integral Verification:** 100,000 random extractions each on Areion `P1`, `P2`, `EM2`, and ASURA-256 pass degree-2 GF(2^8) verification with 0 mismatches against `github.com/everanium/areion` and 100.0% rejection across all 46,080 Areion and 56,320 ASURA exhaustive 1-bit witness flips, boundary/output/key/tweak flips, and 100,000 multi-bit corruptions; all 8 SLH-DSA tweakable hashes/PRFs, TEM2-SIV, and ASURA-SIV satisfy strict bitwise avalanche (mean Hamming weight 0.49992 .. 0.50006, max chi-squared(255) <= 337.88) and 100.0% 1-bit ciphertext/tag forgery rejection with destination zeroization; AES-NI Lambda-set sums of orders 1 and 2 (256 and 65,536 texts) confirm exact zero-sum dissolution after 5 rounds (DM512), 3 rounds (`SLHFTEM256`), and 3 sub-rounds (`SLHFAsura256`), and 1,000,000 hardware PCLMULQDQ VOLE gate evaluations pass with 0 errors | holds | `witness`, `slh`, `vole`, `integral` |

---

### A. Free-Round Witness Theorem (Areion-256, Areion-EM2-256, and Areion-512)

In VOLE-in-the-Head (FAEST) signatures, signature size scales linearly with the number of committed witness bits `L_bits = 8 * (k_bytes + w_bytes)`. Check `rank` (`py/round9_witness_rank.py`, `results/rank.txt`) constructs the exact symbolic GF(2) bit-level circuit for 10-round Areion-256, 20-round Areion-EM2-256, 15-round Areion-512, and 12-sub-round ASURA-256, representing every state wire as an exact GF(2)-affine bitmask over the public inputs `(M, C)`, public tweak/constants, secret key, and witness bytes `w`.

#### 1. Areion-256 (10 rounds, 320 S-boxes -> 288 committed S-box bytes)

In round `r` (0 <= `r` < 10) of Areion-256, let `A_r` be the active 16-byte branch (`x0` for even `r`, `x1` for odd `r`) and `B_r` be the passive 16-byte branch (`x1` for even `r`, `x0` for odd `r`). The round transformation updates `(A_r, B_r) -> (A_next_r, B_next_r)` via two 16-byte S-box layers:

- **Layer 1 (16 S-boxes):** `A_next_r = ShiftRows(SubBytes(A_r))`.
  Applying `InvShiftRows` recovers the 16 S-box outputs `S^(r,1) = SubBytes(A_r) = InvShiftRows(A_next_r)` as an exact GF(2)-linear permutation of `A_next_r`.
- **Layer 2 (16 S-boxes):** `U_r = MixColumns(A_next_r) ⊕ RC[r]`, and `B_next_r = B_r ⊕ MixColumns(ShiftRows(SubBytes(U_r)))`.
  Applying `InvShiftRows` after `InvMixColumns` to `B_r ⊕ B_next_r` recovers the 16 S-box outputs `S^(r,2) = SubBytes(U_r)` as an exact GF(2)-linear function of `(B_r, B_next_r)`, while the 16 S-box inputs `X^(r,2) = MixColumns(A_next_r) ⊕ RC[r]` are an exact GF(2)-affine function of `A_next_r`.

Consequently, when the witness `w[0..287]` (288 bytes = 2,304 bits) records `(A_next_r, B_next_r)` for the first 9 rounds (`r = 0..8`), the state `(x0^(9), x1^(9)) = (A_next_8, B_next_8)` entering the final round `r = 9` (`A_9 = x1^(9)`, `B_9 = x0^(9)`) is already fixed in the witness, and the output of Round 9 is fixed by the boundary relation `(x0^(10), x1^(10)) = C ⊕ K2`:

- `A_next_9 = x1^(10) = (C ⊕ K2)[16:32]` (0 witness bits required)
- `B_next_9 = x0^(10) = (C ⊕ K2)[0:16]` (0 witness bits required)
- `X^(9,1) = x1^(9) = w_8[16:32]` and `S^(9,1) = InvShiftRows((C ⊕ K2)[16:32])`
- `X^(9,2) = MixColumns((C ⊕ K2)[16:32]) ⊕ RC[9]` and `S^(9,2) = InvShiftRows(InvMixColumns(w_8[0:16] ⊕ (C ⊕ K2)[0:16]))`

Gaussian elimination over GF(2) in `py/round9_witness_rank.py` confirms:

| Symbolic GF(2) Jacobian / Rank Metric | Areion-256 (10r) | ASURA-256 (12sr) | Areion-EM2-256 (20r) | Areion-512 (15r) |
| :--- | :---: | :---: | :---: | :---: |
| Total S-boxes across permutation / TBC | 320 (2,560 b) | 384 (3,072 b) | 640 (5,120 b) | 720 (5,760 b) |
| Committed witness bytes `w` | 288 B (2,304 b) | 352 B (2,816 b) | 576 B (4,608 b) | 672 B (5,376 b) |
| Uncommitted free S-boxes in final step | 32 (256 b, 0 DOF) | 32 (256 b, 0 DOF) | 64 (512 b, 0 DOF) | 48 (384 b, 0 DOF) |
| Witness output Jacobian rank `d(Y) / d(w)` | 2304 / 2304 | 2816 / 2816 | 4608 / 4608 | 5376 / 5376 |
| Full key+witness Jacobian rank `d(X, Y) / d(K, w)` | 2560 / 2560 | 3072 / 3072 (2944 `rot5`) | 4864 / 4864 | 5888 / 5888 |
| Final-step boundary rank w.r.t. output | 256 / 256 | 256 / 256 (512 joint) | 512 / 512 | 512 / 512 |
| Concrete trace mismatches (200 / 100 runs) | 0 | 0 | 0 | 0 |

#### 2. Areion-512 (15 rounds, 720 S-boxes -> 672 committed S-box bytes + 128 linear check bits)

In each round `r` (0 <= `r` < 15) of Areion-512 with word offset `o = r % 4` and `(a, b, c, d) = (x[o], x[(o+1)%4], x[(o+2)%4], x[(o+3)%4])`:

1. `a' = ShiftRows(SubBytes(a))` (16 S-boxes; `S^(r,1) = InvShiftRows(a')`).
2. `b' = b ⊕ MixColumns(a')` (0 new S-boxes: `b'` is an exact GF(2)-linear function of `(b, a')` in every round).
3. `u_r = ShiftRows(SubBytes(c))` and `d' = d ⊕ MixColumns(u_r)` (16 S-boxes; `u_r = InvMixColumns(d ⊕ d')` and `S^(r,2) = InvShiftRows(u_r)` are exact GF(2)-linear functions of `(d, d')`).
4. `X^(r,3) = u_r ⊕ RC[r]` and `c' = MixColumns(ShiftRows(SubBytes(X^(r,3))))` (16 S-boxes; `S^(r,3) = InvShiftRows(InvMixColumns(c'))`).

Each round `r = 0..13` therefore commits to 48 bytes `(a'_r, c'_r, d'_r)` (14 x 48 = 672 bytes = 5,376 bits), while in Round 14 (`r = 14`), `(a'_14, b'_14, c'_14, d'_14)` is fixed by the unrotated output `C ⊕ K2`. All 48 S-boxes of Round 14 (384 bits) require 0 witness bytes, and the passive branch `b'_14 ⊕ b_14 ⊕ MixColumns(a'_14) == 0` supplies 128 additional independent GF(2)-linear equations (384 + 128 = 512 / 512 full boundary rank).

#### 3. ASURA-256 (12 sub-rounds, 384 S-boxes -> 352 committed witness bytes)

ASURA-256 processes a 32-byte block `(x0, x1)` across 6 full rounds (12 sub-rounds `s = 0..11`) under 13 round tweakeys `RTK[0..12]` derived linearly over GF(2) from the secret 256-bit key `K` (iterated via the byte permutation `kappa` and bitwise `xtime`) and nonlinearly from the public 128-bit tweak `T` (iterated via unkeyed `AESENC` rounds):

- **Even sub-round `s = 2r` (32 inverse AES S-boxes):** Both halves apply `AESDEC(x_b ⊕ RTK[2r][b], 0) = InvMixColumns(InvShiftRows(InvSubBytes(U_b)))` to produce `(Y0_r, Y1_r)`, which `ExtractWitnessAsura256` commits into `w` (6 x 32 = 192 bytes across `r = 0..5`). Because `InvSubBytes(U_b) == Z_b` is equivalent to the forward S-box relation `SubBytes(Z_b) == U_b`, recovering `Z_b = ShiftRows(MixColumns(Y_b))` expresses both `(Z_b, U_b)` as exact GF(2)-affine functions of `(x_b, Y_b, K, T)`.
- **Odd sub-round `s = 2r + 1` (16 forward + 16 inverse AES S-boxes):** Branch 0 applies `P0_r = AESENC(V0_r, 0)` (forward S-box `SubBytes(V0_r) = InvShiftRows(InvMixColumns(P0_r))`) and branch 1 applies `P1_r = AESDEC(V1_r, 0)` (inverse S-box `SubBytes(ShiftRows(MixColumns(P1_r))) = V1_r`), where `V_b = Y_b ⊕ RTK[2r+1][b]`. For `r = 0..4`, the byte-interleaved state `(x0^(r+1), x1^(r+1)) = Perm256(P0_r, P1_r)` is committed into `w` (5 x 32 = 160 bytes, giving 192 + 160 = 352 witness bytes = 2,816 bits total).
- **Sub-round 11 free boundary (`r = 5`, 32 free S-boxes):** In the final odd sub-round `s = 11`, `(P0_5, P1_5) = C ⊕ RTK[12]` is fixed directly by the public ciphertext `C` and the GF(2)-linear final round tweakey `RTK[12]`. All 32 S-boxes of sub-round 11 (256 bits) therefore require 0 witness bytes (`d(Wires)/d(w) = 2816 / 2816`, `d(X, Y)/d(K, w) = 3072 / 3072` for 256-bit keys, and `d(X, Y)/d(k, w) = 2944 / 2944` under Category 1 `K = k || rot5(k)`).

---

### B. QuickSilver GF(2^8) Degree-2 S-Box Completeness and Soundness

Every forward AES S-box evaluation `S = Affine(Inv_GF256(X)) ⊕ 0x63` over GF(2^8) modulo `z^8 + z^4 + z^3 + z + 1` (`0x11B`) maps `X` to `Y = AffineInv(S ⊕ 0x63) = X^254`, and every inverse AES S-box transition `Z = InvSubBytes(U)` in ASURA-256 satisfies the identical relation on the swapped pair `(X, S) = (Z, U)`. Check `sbox_qs` (`py/quicksilver_sbox_soundness.py`, `results/sbox_qs.txt`) exhaustively evaluates all 256 x 256 = 65,536 byte pairs `(X, S)` against the coupled degree-2 bilinear equations:

- `C1(X, S) = Sq(X) * Y ⊕ X == 0` (8 bit constraints)
- `C2(X, S) = Sq(Y) * X ⊕ Y == 0` (8 bit constraints)

where `U = Sq_GF256(X)` and `W = Sq_GF256(Y)` are GF(2)-linear squaring maps in GF(2^8):

- `u[0] = x[0] ⊕ x[4] ⊕ x[6]`
- `u[1] = x[4] ⊕ x[6] ⊕ x[7]`
- `u[2] = x[1] ⊕ x[5]`
- `u[3] = x[4] ⊕ x[5] ⊕ x[6] ⊕ x[7]`
- `u[4] = x[2] ⊕ x[4] ⊕ x[7]`
- `u[5] = x[5] ⊕ x[6]`
- `u[6] = x[3] ⊕ x[5]`
- `u[7] = x[6] ⊕ x[7]`

and degree-14 bilinear product bits `d[k] = XOR(a[i] & b[j] for i + j = k)` reduce modulo `z^8 + z^4 + z^3 + z + 1` (`0x11B`) via `r6 = d[14]`, `r5 = d[13]`, `r4 = d[12]`, `r3 = d[11]`, `r2 = d[10] ⊕ r6`, `r1 = d[9] ⊕ r5 ⊕ r6`, `r0 = d[8] ⊕ r4 ⊕ r5`.

| Constraint System on `(X, S)` (65,536 total byte pairs) | Valid Pairs Accepted (/ 256) | `(X=0x00, S=0x63)` Accepted | Invalid Pairs Accepted (/ 65,280) | Spurious Failure Mode |
| :--- | :---: | :---: | :---: | :--- |
| Naive `X * Y ⊕ 1 == 0` (8 bits) | 255 / 256 | FAIL (`0 ⊕ 1 != 0`) | 0 / 65,280 | Rejects valid zero-input S-box transition `(0x00, 0x63)` |
| Single equation `C1(X, S) = Sq(X)*Y ⊕ X == 0` (8 bits) | 256 / 256 | PASS | 255 / 65,280 | Accepts all 255 invalid pairs `(X = 0x00, S != 0x63)` |
| Single equation `C2(X, S) = Sq(Y)*X ⊕ Y == 0` (8 bits) | 256 / 256 | PASS | 255 / 65,280 | Accepts 1 spurious solution `S = 0x63` (`Y = 0`) for every `X != 0x00` (255 pairs) |
| **Coupled `(C1 == 0) & (C2 == 0)` (16 bits)** | **256 / 256 (100%)** | **PASS** | **0 / 65,280 (100% sound)** | **None (65,280 / 65,280 invalid pairs rejected)** |

Under GF(2^128) VOLE correlations `V(z) = Q(z) ⊕ val(z) * Delta` modulo `x^128 + x^7 + x^2 + x + 1` (0x87, used in `FAESTSign128s`, `FAESTSign128f`, `FAESTAsuraSign128s`, and `FAESTAsuraSign128f`) and GF(2^256) = GF(2^128)[Y] / (Y^2 + Y + x^127) VOLE correlations (with Tr(x^127) = 1 and Frobenius conjugate Y^(2^128) = Y ⊕ 1, used in `FAESTSign256s`, `FAESTSign256f`, `FAESTEM2Sign256s`, `FAESTEM2Sign256f`, `FAESTAsuraSign256s`, and `FAESTAsuraSign256f` for full 256-bit algebraic soundness), Prover's degree-2 polynomial coefficients `(A0, A1)` and Verifier's evaluation `B_V` obey the exact algebraic error law:

`B_V ⊕ A0 ⊕ (A1 * Delta) == C_bit * (Delta^2)`

which vanishes across all 16 bit constraints on 256 / 256 valid pairs and equals `Delta^2 != 0` on every active constraint bit of all 65,280 invalid pairs (1,000 / 1,000 random GF(2^128) and 1,000 / 1,000 random GF(2^256) VOLE trials verified in `sbox_qs`).

---

### C. Public-Tweak and Fixed-Key Orthomorphisms (`MulOrtho256`, `OrthoSigma256`)

In an Even-Mansour one-way function `C = P1(M ⊕ K1) ⊕ K2` (1-EM) or `C = P2(P1(M ⊕ K1) ⊕ K2) ⊕ K1 ⊕ K2` (2-EM), leaving `(K1, K2)` in GF(2)^512 unconstrained creates 2^256 valid key pairs `(K1, K2)` per public `(M, C)` pair and admits a trivial 1-query key-recovery forgery: an attacker picks arbitrary `K1` and sets `K2 = P1(M ⊕ K1) ⊕ C`. Setting `K2 = K1` eliminates the extra key degrees of freedom in 1-EM, but in 2-EM causes the outer whitening key `K1 ⊕ K2` to vanish (`rank(I ⊕ L) = 0`).

To preserve both key uniqueness (256 key bits) and non-degenerate whitening across all rounds, `K2 = L(K1)` must be a **GF(2)-linear orthomorphism** on GF(2)^256: both `L` and `I ⊕ L` (`K -> K ⊕ L(K)`) must be invertible (`rank(L) = 256 / 256, det(L) = 1` and `rank(I ⊕ L) = 256 / 256, det(I ⊕ L) = 1`). In ASURA-256 Category 1 constructions (`FAESTAsuraKeygen128s`, `FAESTAsuraKeygen128f`, `SLHFAsura128`), the byte permutation `kappa` commutes with half-swapping (`i <-> i ^ 16`), so naive duplication `K = k || k` produces 208 / 208 byte collisions across all 13 sub-rounds; expanding via `rot5` (`K_R[j] = K_L[(j + 5) & 15]`) yields 0 / 208 half collisions, full 128 / 128 sub-round key rank, and the transitive 16-cycle maximum 120 / 120 half-difference rank in every sub-round (`py/orthomorphism_bijectivity.py` and `py/round9_witness_rank.py`):

| Orthomorphism / Key Expansion Mode | Key DOF | `rank(L)` (`det`) | `rank(I ⊕ L)` (`det`) | Whitening / Sub-Round Ranks | Valid Keys / `(M, C)` | Classical OWF Security |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Unconstrained `(K1, K2)` | 512 b | — | — | 256 / 256 / 256 (unlinked) | 2^256 (**broken**) | 2^0 (1 evaluation) |
| Identical `K2 = K1` (`L = I`) | 256 b | 256 / 256 (1) | 0 / 256 (0, **fails**) | 256 / 256 / 0 (**broken**) | ~1 | 2^128 (shift attack) |
| Zero mask `MulOrtho256((0, 0), K)` | 256 b | 0 / 256 (0, **fails**) | 256 / 256 (1) | 256 / 0 / 256 (**broken**) | ~1 | 2^128 (unwhitened) |
| **`OrthoSigma256(K) = (K_R, K_L ⊕ K_R)`** | 256 b | **256 / 256 (1)** | **256 / 256 (1)** | **256 / 256 / 256** | ~1 | **2^256** (2^128 quantum) |
| **`MulOrtho256(T, K)` (`T[0]\|=2, T[16]\|=2`)** | 256 b | **256 / 256 (1)** | **256 / 256 (1)** | **256 / 256 / 256** | ~1 | **2^256** (2^128 quantum) |
| **FAEST-Areion-128 (`K = k \|\| k, T * K`)** | 128 b | **128 / 128 (1)** | **128 / 128 (1)** | **128 / 128 / 128** | ~1 (2^-128 coll.) | **2^128** (2^64 quantum) |
| **FAEST-ASURA-128 (`K = k \|\| rot5(k)`)** | 128 b | **128 / 128** (all 13 sr) | **120 / 120** (0 / 208 coll.) | **128 / 128** across 13 `RTK` | ~1 (2^-128 coll.) | **2^128** (2^64 quantum) |

---

### D. SLH-DSA-Areion Tweak-Cancellation Rank Audit and IPM Multi-Target Bounds

In NIST FIPS 205 (SLH-DSA), the security reduction to single-function multi-target target-collision resistance (SM-TCR), preimage resistance (SM-PRE), and undetectability (SM-UD) over T <= 2^64 addressed tweakable hash calls requires that an attacker who controls the message input `M1` cannot cancel differences in the public address tweak `ADRS` inside the underlying permutation or tweakable block cipher query.

Check `tweak` (`py/slh_tweak_separation.py`, `results/tweak.txt`) and check `slh` (`go/slh_collision.go`, `results/slh.txt`) prove and empirically demonstrate why a naive feed-forward TEM mode fails catastrophically and how all `areion-pq` tweakable hash profiles prevent tweak cancellation:

1. **Why Naive Feed-Forward `F_naive(K_pub, ADRS, M1) = TEMEncrypt256(K_pub, ADRS, M1) ⊕ M1` Fails (Quotient Rank = 0 / 256):**
   In `TEMEncrypt256(K_pub, ADRS, M1)`, the tweak `ADRS` is whitened into `W(ADRS) = P2(ADRS ⊕ K_pub2) ⊕ K_pub1`, and the ciphertext is `P1(M1 ⊕ W(ADRS)) ⊕ W(ADRS)`. Adding the feed-forward `⊕ M1` yields `P1(M1 ⊕ W(ADRS)) ⊕ (M1 ⊕ W(ADRS)) = DM256(M1 ⊕ W(ADRS))`. Because `K_pub` is derived deterministically from the public key `PK.seed`, any party can compute `W(ADRS)` for any address `ADRS`. Given a target `(ADRS, M1)` and any distinct address `ADRS' != ADRS`, setting `M1' = M1 ⊕ W(ADRS) ⊕ W(ADRS')` produces a **deterministic 1-query multi-target collision** (10,000 / 10,000 empirical collisions in `go/slh_collision.go`).
2. **Profile I — `SLHF256` (DM512-Clamped, Quotient Rank = 256 / 256):**
   `SLHF256(K_pub, ADRS, M1) = DM512((ADRS ⊕ K_pub1) || (M1 ⊕ K_pub2))` places the 256-bit whitened address in bytes 0..31 and the 256-bit whitened message in bytes 32..63 of the 512-bit permutation. Varying `M1` leaves the 256-bit capacity lane invariant (quotient rank 256 / 256, 0 / 10,000 empirical shift collisions).
3. **Category 1 — `SLHF128` and `SLHH128` (Disjoint-Domain DM512, Quotient Rank = 384 / 384 and 256 / 256):**
   `SLHF128` packs `(PK.seed[0:16] || ADRS[0:32] || M1[0:16]) ⊕ K_pub` into DM512, clamping 384 bits outside `Span(M1)`. `SLHH128` packs `(PK.seed[0:16] || ADRS_compact(ADRS)[0:16] || M1[0:16] || M2[0:16]) ⊕ K_pub`, where `ADRS_compact` extracts all 128 active FIPS 205 address bits (layer 8b, tree 64b, type 8b, keypair 16b, chain/height 8b, hash/index 24b) with GF(2) rank 128 / 128 (quotient rank 256 / 256 for `PK.seed || ADRS_compact`).
4. **Profile II — `SLHFTEM256` (TEM-MiddleTweak, Quotient Rank = 256 / 256):**
   `SLHFTEM256(K_pub, ADRS, M1) = TEMEncrypt256(K_pub, M1, ADRS) ⊕ M1 = P1(ADRS ⊕ W(M1)) ⊕ W(M1) ⊕ M1`. Because `M1` passes through `P2` before XORing with `ADRS` inside `P1` while the outer feed-forward XORs `W(M1) ⊕ M1`, any message change shifts the outer feed-forward nonlinearly (quotient rank 256 / 256, 0 / 10,000 empirical shift collisions).
5. **Dedicated TBC — `SLHFAsura128` and `SLHFAsura256` (13-Sub-Round Nonlinear Tweak Schedule, Quotient Rank = 128 / 128 and 256 / 256):**
   `SLHFAsura256(PK.seed, ADRS, M1) = ASURA(PK.seed, ADRS_compact, M1) ⊕ M1` and `SLHFAsura128(PK.seed, ADRS, M1) = (ASURA(PK.seed || rot5(PK.seed), ADRS_compact, M1 || PK.seed) ⊕ (M1 || PK.seed))[0:16]` pass the 128-bit `ADRS_compact` tweak through 12 unkeyed `AESENC` rounds across all 13 `RTK` sub-rounds, preventing any input message variation from cancelling the tweak schedule (quotient rank 128 / 128 across all 13 sub-rounds, 256 / 256 joint clamped rank in `SLHFAsura128`, 0 / 10,000 empirical shift collisions).

| Construction | State `b` | Clamped Tweak Quotient Rank | Shift-Collision Rate (10,000 trials) | Classical Bound | Quantum / Grover Bound |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Naive `TEMEncrypt256(K_pub, ADRS, M1) ⊕ M1` | 256 b | 0 / 256 (**broken**) | 10,000 / 10,000 (100.0%) | 2^0 (1 query) | 2^0 (1 query) |
| `SLHF128` (Disjoint `PK.seed \|\| ADRS`) | 512 b | 384 / 384 | 0 / 10,000 (0.0%) | 2^128.0 | 2^64.0 (NIST Cat 1) |
| `SLHH128` (`PK.seed \|\| ADRS_compact`) | 512 b | 256 / 256 (128 / 128 `ADRS`) | 0 / 10,000 (0.0%) | 2^128.0 | 2^64.0 (NIST Cat 1) |
| `SLHFAsura128` (ASURA-256 `rot5` + 13-sr `RTK`) | 256 b | 128 / 128 (256 / 256 joint) | 0 / 10,000 (0.0%) | 2^128.0 | 2^64.0 (NIST Cat 1) |
| `SLHF256` (Profile I DM512-Clamped) | 512 b | 256 / 256 | 0 / 10,000 (0.0%) | 2^255.0 | 2^128.0 (NIST Cat 5) |
| `SLHFTEM256` (Profile II TEM-MiddleTweak) | 256 b | 256 / 256 | 0 / 10,000 (0.0%) | 2^254.0 | 2^127.0 (NIST Cat 5) |
| `SLHFAsura256` (ASURA-256 13-sr TBC DM) | 256 b | 128 / 128 (all 13 sub-rounds) | 0 / 10,000 (0.0%) | 2^255.0 | 2^128.0 (NIST Cat 5) |
| `SLHH256` (2-Step Cascaded DM512) | 512 b | 256 / 256 | 0 / 10,000 (0.0%) | 2^255.0 | 2^128.0 (NIST Cat 5) |
| `SLHPRF128` / `SLHPRF256` (SoEM256 BBB PRF) | 256 b | 512 b secret key | — | 2^170.7 (2n/3) | 2^85.3 |

---

### E. Post-Quantum Parameter, Witness, and Signature Size Comparison

Check `bounds` (`py/pq_bounds_comparison.py`, `results/bounds.txt`) tabulates the exact witness dimensions, S-box counts, GGM tree openings, and signature byte layouts across all `areion-pq` schemes:

#### 1. Track 1 (FAEST-Areion & FAEST-ASURA vs Rijndael-256 and AES-256 OWF baselines)

| Variant | Security | Key | Witness `w` | Total `L` (bits) | S-Boxes (Free) | `tau` | PK (B) | SK (B) | Sig (B) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **FAEST-Areion-128s** | 16 B | 16 B | 288 B | 304 B (2,432 b) | 320 (32 free) | 13 | 48 B | 64 B | 6,448 B |
| **FAEST-Areion-128f** | 16 B | 16 B | 288 B | 304 B (2,432 b) | 320 (32 free) | 16 | 48 B | 64 B | 7,456 B |
| **FAEST-Areion-256s** | 32 B | 32 B | 288 B | 320 B (2,560 b) | 320 (32 free) | 26 | 64 B | 96 B | 18,208 B |
| **FAEST-Areion-256f** | 32 B | 32 B | 288 B | 320 B (2,560 b) | 320 (32 free) | 32 | 64 B | 96 B | 20,512 B |
| **FAEST-Areion-EM2-256s** | 32 B | 32 B | 576 B | 608 B (4,864 b) | 640 (64 free) | 26 | 64 B | 96 B | 25,696 B |
| **FAEST-Areion-EM2-256f** | 32 B | 32 B | 576 B | 608 B (4,864 b) | 640 (64 free) | 32 | 64 B | 96 B | 30,368 B |
| **FAEST-ASURA-128s** | 16 B | 16 B | 352 B | 368 B (2,944 b) | 384 (32 free) | 13 | 48 B | 64 B | 7,280 B |
| **FAEST-ASURA-128f** | 16 B | 16 B | 352 B | 368 B (2,944 b) | 384 (32 free) | 16 | 48 B | 64 B | 8,480 B |
| **FAEST-ASURA-256s** | 32 B | 32 B | 352 B | 384 B (3,072 b) | 384 (32 free) | 26 | 64 B | 96 B | 19,872 B |
| **FAEST-ASURA-256f** | 32 B | 32 B | 352 B | 384 B (3,072 b) | 384 (32 free) | 32 | 64 B | 96 B | 22,560 B |
| FAEST-EM-256 (Rijndael-256 14r, degree-2) | 32 B | 32 B | 416 / 448 B | 448 / 480 B (3,584 / 3,840 b) | 448 (32 / 0 free) | 32 | 64 B | 96 B | 23,796 / ~25,100 B |
| FAEST-256 (2x AES-256 + KeySched, degree-2) | 32 B | 32 B | 480 B | 512 B (4,096 b) | 500 (0 free) | 32 | 64 B | 96 B | ~26,700 B |
| FAEST-EM-256 / FAEST-256 (2-round degree-3) | 32 B | 32 B | 192 / 244 B | 224 / 276 B (1,792 / 2,208 b) | 448 / 500 (2r compressed) | 32 | 64 B | 96 B | 18,084 / 20,856 B |

#### 2. Track 2 (SLH-DSA-Areion & SLH-DSA-ASURA NIST FIPS 205 Parameter Sets)

| Parameter Set | `n` | `h` | `d` | `h'` | `a` | `k` | `len` | PK (B) | SK (B) | Sig (B) | Sign Hash Calls | Verify Hash Calls (max) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **SLH-DSA-Areion-128f** / **SLH-DSA-ASURA-128f** | 16 | 66 | 22 | 3 | 6 | 33 | 35 | 32 B | 64 B | 17,088 B | 96,745 | 11,849 |
| **SLH-DSA-Areion-128s** / **SLH-DSA-ASURA-128s** | 16 | 63 | 7 | 9 | 12 | 14 | 35 | 32 B | 64 B | 7,856 B | 1,999,851 | 3,922 |
| **SLH-DSA-Areion-256f** / **SLH-DSA-ASURA-256f** | 32 | 68 | 17 | 4 | 9 | 35 | 67 | 64 B | 128 B | 49,856 B | 309,420 | 17,505 |
| **SLH-DSA-Areion-256s** / **SLH-DSA-ASURA-256s** | 32 | 64 | 8 | 8 | 14 | 22 | 67 | 64 B | 128 B | 29,792 B | 2,781,154 | 8,436 |
| **SLH-DSA-Areion-TEM-256f** | 32 | 68 | 17 | 4 | 9 | 35 | 67 | 64 B | 128 B | 49,856 B | 309,420 | 17,505 |

#### 3. Track 3 (Areion-TEM2-SIV & ASURA-SIV vs Classical AEAD Constructions)

| AEAD Construction | Block | Key | Nonce | Tag | Classical Bound | Quantum Bound | Nonce-Misuse Behavior |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| AES-256-GCM (NIST SP 800-38D) | 128 b | 256 b | 96 b | 128 b | 2^64.0 | 2^32.0 | Catastrophic (GHASH key recovery + stream reuse) |
| AES-256-GCM-SIV (RFC 8452) | 128 b | 256 b | 96 b | 128 b | 2^64.0 | 2^32.0 | 128-bit MRAE (capped by 128-bit block birthday bound) |
| **ASURA-SIV** (`AsuraSIVEncrypt`) | **256 b** | **512 b** | **256 b** | **256 b** | **2^128.0** | **2^64.0** | **Full 256-bit SIV + 2-stage nonlinear KDF + 256-bit XEX MRAE** |
| **Areion-TEM2-SIV** (`TEM2SIVEncrypt`) | **512 b** | **1024 b** | **256 b** | **256 b** | **2^341.3 (2n/3)** | **2^170.7** | **Full 256-bit SIV + 512-bit wide-block TPRP MRAE** |

---

### F. Empirical Go & C Verification (`witness`, `slh`, `vole`, `integral`)

1. **Witness Completeness & Single-Bit Corruption Soundness (`go/witness_check.go`, `results/witness.txt`):**
   - 100,000 / 100,000 random tuples each pass `ExtractWitness256` (`P1`), `ExtractWitness256P2` (`P2`), `ExtractWitnessEM2_256` (`EM2`), and `ExtractWitnessAsura256` / `VerifyWitnessAsura256` degree-2 GF(2^8) verification and match `areion.EMEncrypt256`, `areion.Permute256P2`, `areion.EM2Encrypt256`, and `areion.AsuraEncryptOTF` bit-for-bit.
   - Across 20 random instances, flipping each of the 2,304 Areion witness bits (46,080 flips, including all 5,120 Round 8->9 boundary bits), each of the 2,816 ASURA witness bits (56,320 flips, including all 5,120 sub-round 10->11 boundary bits), each output bit of `C` (5,120 Areion and 5,120 ASURA flips), each secret key bit (5,120 Areion and 5,120 ASURA flips), each ASURA tweak bit (2,560 flips), plus 100,000 random multi-bit witness corruptions, produces **100.0% rejection (0 soundness false positives)**.
2. **Bitwise Avalanche and Byte Uniformity (`go/slh_collision.go`, `results/slh.txt`):**
   - Over 4,096 samples per primitive (1,024 in `--quick`), single-bit input flips achieve strict bitwise avalanche across all 8 SLH-DSA primitives (`SLHF128`, `SLHF256`, `SLHFTEM256`, `SLHFAsura128`, `SLHFAsura256`, `SLHH128`, `SLHH256`, `SLHPRF256`), `TEM2SIVEncrypt`, and `AsuraSIVEncrypt` (mean Hamming weight 0.49992 .. 0.50006, min >= 0.49669, max <= 0.50295, max per-bit bias <= 0.04248, and per-byte uniformity max chi-squared(255) <= 337.88).
3. **QuickSilver GF(2^128) & GF(2^256) VOLE & SIV Forgery Rejection (`go/vole_check.go`, `results/vole.txt`):**
   - 10,000 / 10,000 random GF(2^128) triples and 10,000 / 10,000 random GF(2^256) = GF(2^128)[Y] / (Y^2 + Y + x^127) triples pass commutativity, associativity, distributivity, Frobenius linearity `(a ⊕ b)^2 == a^2 ⊕ b^2`, Tr(x^127) == 1, Y^(2^128) == Y ⊕ 1, Y^(2^256) == Y, non-zero GF(2^128) norm, and exact multiplicative inversion `z * z^-1 == 1`, and 10,000 / 10,000 distinct key pairs satisfy `L(K1 ⊕ K2) != 0` and `(I ⊕ L)(K1 ⊕ K2) != 0`.
   - 200 / 200 32-S-box QuickSilver VOLE aggregations over GF(2^128) and 200 / 200 over GF(2^256) pass `W_verif == W_poly` on valid witnesses and 200 / 200 each reject 1-bit S-box output corruptions (100.0%).
   - Both `TEM2SIVDecrypt` and `AsuraSIVDecrypt` reject 1,600 / 1,600 1-bit ciphertext forgeries (wiping 1,600 / 1,600 destination buffers to all-zero) and 256 / 256 1-bit tag forgeries (100.0%).
4. **Hardware AES-NI + PCLMULQDQ Lambda-Set Integral Check (`c/pq_integral.c`, `results/integral.txt`):**
   - Over Lambda-sets of Order 1 (256 texts) and Order 2 (65,536 texts), `SLHF128` (16 B) and `SLHF256` (32 B) balance 16 / 16 and 32 / 32 output bytes for `r = 1..4`, 8 / 16 and 12..16 / 32 at `r = 5` (matching the 5-round integral bound of Areion-512), and 0 / 16 and 0 / 32 from `r = 6` through full `r = 15`.
   - `SLHFTEM256` (32 B) balances 32 / 32 output bytes at `r = 1..2`, 16 / 32 at `r = 3` (matching the 3-round integral bound of Areion-256), and 0 / 32 from `r = 4` through full `r = 10`.
   - `SLHFAsura256` (32 B) balances 32 / 32 output bytes across sub-rounds `sr = 1..3` (1.5 ASURA rounds) and dissolves from `sr = 4` (2.0 rounds) through full `sr = 12` (0 / 32 balanced bytes at full 12 sub-rounds).
   - 1,000,000 / 1,000,000 hardware PCLMULQDQ QuickSilver VOLE AND-gate evaluations satisfy `B_V == A0 ⊕ (A1 * Delta)` with 0 errors.

---

## Reproducing

### Dependencies

Go at the version in `go.mod`, Python 3.9 or later (standard library only), and for `integral` a C compiler, `make`, and an x86-64 CPU with AES-NI and PCLMULQDQ.

### Running

```
python3 analysis/run.py list                        # list all checks with expected run times
python3 analysis/run.py all --quick                 # run every check with reduced sample sizes (~20 s)
python3 analysis/run.py all --record                # run full suite and write analysis/results/*.txt (~65 s)
python3 analysis/run.py <check> [--quick] [--record]
python3 analysis/run.py clean                       # remove analysis/build
```

Run from the module root. The Go binary (`analysis/build/analysis`) and C binary (`analysis/build/pq_integral`) are built automatically into `analysis/build/`, and `--record` writes deterministic logs to `analysis/results/<check>.txt`.

| Directory | Contents |
|---|---|
| `py/` | Symbolic GF(2) Jacobian rank verifier (`round9_witness_rank.py`), exhaustive 65,536-pair QuickSilver S-box verifier (`quicksilver_sbox_soundness.py`), GF(2)^256 orthomorphism rank verifier (`orthomorphism_bijectivity.py`), SLH-DSA tweak-cancellation rank and IPM/TBC bound calculator (`slh_tweak_separation.py`), and post-quantum parameter/bound tabulator (`pq_bounds_comparison.py`) |
| `go/` | Empirical 100,000-trial Areion and ASURA witness and single-bit soundness verifier (`witness_check.go`), SLH-DSA-Areion and SLH-DSA-ASURA avalanche, chi-squared(255), and shift-collision verifier (`slh_collision.go`), and GF(2^128) / GF(2^256) QuickSilver VOLE, TEM2-SIV, and ASURA-SIV verifier (`vole_check.go`) |
| `c/` | AES-NI + PCLMULQDQ Lambda-set zero-sum integral (`SLHF128`, `SLHF256`, `SLHFTEM256`, `SLHFAsura256`) and 1,000,000-gate QuickSilver VOLE verifier (`pq_integral.c`, `Makefile`) |
| `results/` | Deterministic reference outputs of all checks (`rank.txt`, `sbox_qs.txt`, `ortho.txt`, `tweak.txt`, `bounds.txt`, `witness.txt`, `slh.txt`, `vole.txt`, `integral.txt`) |
