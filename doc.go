// Package areionpq implements post-quantum cryptographic signature schemes,
// authenticated key encapsulation / hybrid public-key encryption (HPKE), and
// wide-block misuse-resistant authenticated encryption built on the Areion-256
// and Areion-512 cryptographic permutations and the ASURA-256 tweakable block
// cipher.
//
// All primitives execute in constant time with respect to secret inputs and
// scrub temporary stack buffers, SIMD vector registers, and scratch
// general-purpose registers before returning.
//
// # Cryptographic Constructions
//
// The package is organized into three post-quantum tracks:
//
//	Track 1 — FAEST-Areion & FAEST-ASURA (VOLE-in-the-Head Zero-Knowledge Signatures):
//	  - FAEST-Areion-128s, FAEST-Areion-128f (NIST Category 1, 48 B PK, 6,448 / 7,456 B Sig)
//	  - FAEST-Areion-256s, FAEST-Areion-256f (NIST Category 5, 64 B PK, 18,208 / 20,512 B Sig)
//	  - FAEST-Areion-EM2-256s, FAEST-Areion-EM2-256f (2-Round Even-Mansour with Orthomorphism)
//	  - FAEST-ASURA-128s, FAEST-ASURA-128f (NIST Category 1, rot5 key expansion, 48 B PK, 7,280 / 8,480 B Sig)
//	  - FAEST-ASURA-256s, FAEST-ASURA-256f (NIST Category 5, 64 B PK, 19,872 / 22,560 B Sig)
//	  Exploits the 2-branch round structure of 10-round Areion-256 and
//	  12-sub-round ASURA-256 so that the final round or sub-round requires zero
//	  committed witness bytes (288 committed bytes out of 320 S-boxes in
//	  Areion-256, 576 out of 640 in Areion-EM2-256, and 352 out of 384 in
//	  ASURA-256), verified via coupled degree-2 QuickSilver polynomial
//	  authentication over GF(2^8) and GF(2^128) (Category 1) or GF(2^256)
//	  (Category 5).
//
//	Track 2 — SLH-DSA-Areion & SLH-DSA-ASURA (NIST FIPS 205 Stateless Hash-Based Signatures):
//	  - SLH-DSA-Areion-128f, SLH-DSA-Areion-128s (32 B PK, 17,088 / 7,856 B Sig)
//	  - SLH-DSA-Areion-256f, SLH-DSA-Areion-256s (64 B PK, 49,856 / 29,792 B Sig)
//	  - SLH-DSA-Areion-TEM-256f (Tweakable Even-Mansour middle-tweak profile)
//	  - SLH-DSA-ASURA-128f, SLH-DSA-ASURA-128s (32 B PK, 17,088 / 7,856 B Sig)
//	  - SLH-DSA-ASURA-256f, SLH-DSA-ASURA-256s (64 B PK, 49,856 / 29,792 B Sig)
//	  Instantiates the FIPS 205 tweakable hash family (F, H, T_l, PRF, PRF_msg,
//	  H_msg) with single-call DM256, DM512, SoEM256, SoEM256x4, SoEM512,
//	  TEMEncrypt256, and 4-way batched ASURA-256 Davies-Meyer (SLHFAsura128,
//	  SLHFAsura128x4, SLHFAsura256, SLHFAsura256x4).
//
//	Track 3 — Hybrid Public-Key Encryption (Areion-HPKE & HPKE-ASURA), KDFExpand,
//	and Wide-Block AEAD (Areion-TEM2-SIV & ASURA-SIV):
//	  - KDFExpand: DM512 sponge absorption + 4-way SoEM512x4 counter keystream
//	  - TEM2SIVEncrypt / TEM2SIVDecrypt: 256-bit misuse-resistant SIV tag via
//	    SoEM512x4 followed by 512-bit wide-block TEM2Encrypt512x4 encryption
//	  - AsuraSIVEncrypt / AsuraSIVDecrypt: 256-bit misuse-resistant SIV tag via
//	    4-way AsuraEncryptx4RK + GF(2^256) Horner accumulation followed by a
//	    2-stage nonlinear KDF and 256-bit 4-way AsuraEncryptx4 XEX encryption
//	  - HPKEDeriveKeys, HPKESealDet / HPKEOpenDet, HPKESealMLKEM768 / HPKEOpenMLKEM768
//	  - HPKEAsuraDeriveKeys, HPKEAsuraSealDet / HPKEAsuraOpenDet,
//	    HPKEAsuraSealMLKEM768 / HPKEAsuraOpenMLKEM768
//
// # Hardware Acceleration and Runtime Dispatch
//
// At package initialization, the highest supported instruction-set tier is
// selected automatically:
//
//   - x86-64 (amd64): [TierAVX512] ("avx512"), [TierVAESAVX2] ("vaesavx2"),
//     [TierVEX] ("vex"), [TierAESNI] ("aesni"), or [TierPureGo] ("purego").
//   - ARM64 (arm64): [TierARM64] ("arm64") or [TierPureGo] ("purego").
//   - Other architectures: constant-time 64-bit bitsliced [TierPureGo] ("purego").
//
// Use [Tier], [TierCode], [AvailableTiers], [SetTier], [SetTierCode], or the
// AREION_PQ_FORCE_TIER environment variable to inspect or override the active
// tier at runtime.
package areionpq
