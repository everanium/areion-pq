package areionpq

import (
	"crypto/mlkem"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"runtime"

	"github.com/everanium/areion"
)

// Constants for ASURA-PQ witness extraction, FAEST-ASURA, SLH-DSA-ASURA, and ASURA-SIV.
const (
	WitnessAsura256Size = 352 // 11 sub-rounds * 32 bytes (12th sub-round has 32 free S-boxes)

	FAESTAsura128SeedSize      = 32
	FAESTAsura128PublicKeySize = 48
	FAESTAsura128SecretKeySize = 64
	FAESTAsura128sSigSize      = 7280
	FAESTAsura128fSigSize      = 8480

	FAESTAsura256SeedSize      = 64
	FAESTAsura256PublicKeySize = 64
	FAESTAsura256SecretKeySize = 96
	FAESTAsura256sSigSize      = 19872
	FAESTAsura256fSigSize      = 22560

	SLHDSAAsura128SeedSize      = 48
	SLHDSAAsura128PublicKeySize = 32
	SLHDSAAsura128SecretKeySize = 64
	SLHDSAAsura128fSigSize      = 17088
	SLHDSAAsura128sSigSize      = 7856

	SLHDSAAsura256SeedSize      = 96
	SLHDSAAsura256PublicKeySize = 64
	SLHDSAAsura256SecretKeySize = 128
	SLHDSAAsura256fSigSize      = 49856
	SLHDSAAsura256sSigSize      = 29792

	AsuraSIVKeySize   = 64 // K_mac(32) || K_enc(32)
	AsuraSIVNonceSize = 32
	AsuraSIVTagSize   = 32
)

// ============================================================================
// 1. ASURA-256 Witness Extraction & Algebraic Verification
// ============================================================================

// ExtractWitnessAsura256 computes c = ASURA(key, tweak, m) and writes the
// 32-byte ciphertext into c and the 352-byte committed S-box witness for
// sub-rounds 0..10 of 12-sub-round ASURA-256 into w.
// Sub-round 11 requires zero witness bytes because its output is c ^ RTK[12].
func ExtractWitnessAsura256(c *[32]byte, w *[352]byte, m, key *[32]byte, tweak *[16]byte) {
	dispatchExtractWitnessAsura256(c, w, m, key, tweak)
}

// VerifyWitnessAsura256 verifies all 384 S-box degree-2 GF(2^8) equations
// across all 12 sub-rounds of ASURA-256 for c = ASURA(key, tweak, m) in constant time.
func VerifyWitnessAsura256(m, c, key *[32]byte, tweak *[16]byte, w *[352]byte) bool {
	return verifyWitnessAsura256Internal(m, c, key, tweak, w)
}

// ============================================================================
// 2. Track 1: FAEST-ASURA (VOLE-in-the-Head Zero-Knowledge Signatures)
// ============================================================================

var (
	faestAsuraParams128s = faestParams{
		lambda: 16, kBytes: 16, wBytes: 352, lBytes: 368, lExt: 384, tau: 13,
		depths:  [32]int{10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 8},
		sigSize: FAESTAsura128sSigSize,
		rootDom: "FAEST-ASURA-128S-ROOT",
	}
	faestAsuraParams128f = faestParams{
		lambda: 16, kBytes: 16, wBytes: 352, lBytes: 368, lExt: 384, tau: 16,
		depths:  [32]int{8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8},
		sigSize: FAESTAsura128fSigSize,
		rootDom: "FAEST-ASURA-128F-ROOT",
	}
	faestAsuraParams256s = faestParams{
		lambda: 32, kBytes: 32, wBytes: 352, lBytes: 384, lExt: 416, tau: 26,
		depths: [32]int{
			10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
			10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
			8, 8,
		},
		sigSize: FAESTAsura256sSigSize,
		rootDom: "FAEST-ASURA-256S-ROOT",
	}
	faestAsuraParams256f = faestParams{
		lambda: 32, kBytes: 32, wBytes: 352, lBytes: 384, lExt: 416, tau: 32,
		depths: [32]int{
			8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
			8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
		},
		sigSize: FAESTAsura256fSigSize,
		rootDom: "FAEST-ASURA-256F-ROOT",
	}

	faestAsuraDomTwk0 = [16]byte{'F', 'A', 'E', 'S', 'T', '-', 'A', 'S', 'U', 'R', 'A', '-', 'T', 'W', 'K', '0'}
	faestAsuraDomMsg1 = [16]byte{'F', 'A', 'E', 'S', 'T', '-', 'A', 'S', 'U', 'R', 'A', '-', 'M', 'S', 'G', '1'}
	qsShiftRowsIdx    = [16]int{0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11}
)

func faestAsuraDeriveTM(pSeed *[32]byte) (tweak16 [16]byte, mPub [32]byte) {
	var tFull [32]byte
	areion.AsuraEncryptOTF(&tFull, pSeed, pSeed, &faestAsuraDomTwk0)
	xor32(&tFull, &tFull, pSeed)
	copy(tweak16[:], tFull[0:16])

	areion.AsuraEncryptOTF(&mPub, pSeed, pSeed, &faestAsuraDomMsg1)
	xor32(&mPub, &mPub, pSeed)
	return tweak16, mPub
}

//go:noinline
func faestAsuraKeygen128CoreBody(pk *[48]byte, sk *[64]byte, seed *[32]byte) {
	var k32, pSeed, c [32]byte
	asuraPadKey128(&k32, (*[16]byte)(seed[0:16]))
	copy(pSeed[0:16], seed[16:32])
	copy(pSeed[16:32], seed[16:32])

	tweak16, mPub := faestAsuraDeriveTM(&pSeed)
	areion.AsuraEncryptOTF(&c, &mPub, &k32, &tweak16)

	copy(pk[0:16], seed[16:32])
	copy(pk[16:48], c[:])

	copy(sk[0:16], seed[0:16])
	copy(sk[16:32], seed[16:32])
	copy(sk[32:64], c[:])

	clear(k32[:])
	runtime.KeepAlive(&k32)
}

func faestAsuraKeygen128Core(seed *[32]byte) (pk [48]byte, sk [64]byte) {
	preGrowSoftwareStack()
	faestAsuraKeygen128CoreBody(&pk, &sk, seed)
	wipeSoftwareStack()
	clobberScratchGPRs()
	return pk, sk
}

//go:noinline
func faestAsuraKeygen256CoreBody(pk *[64]byte, sk *[96]byte, seed *[64]byte) {
	var k32, pSeed, c [32]byte
	copy(k32[:], seed[0:32])
	copy(pSeed[:], seed[32:64])

	tweak16, mPub := faestAsuraDeriveTM(&pSeed)
	areion.AsuraEncryptOTF(&c, &mPub, &k32, &tweak16)

	copy(pk[0:32], pSeed[:])
	copy(pk[32:64], c[:])

	copy(sk[0:32], k32[:])
	copy(sk[32:64], pSeed[:])
	copy(sk[64:96], c[:])

	clear(k32[:])
	runtime.KeepAlive(&k32)
}

func faestAsuraKeygen256Core(seed *[64]byte) (pk [64]byte, sk [96]byte) {
	preGrowSoftwareStack()
	faestAsuraKeygen256CoreBody(&pk, &sk, seed)
	wipeSoftwareStack()
	clobberScratchGPRs()
	return pk, sk
}

func qsShiftRowsBlock(out, in *[16]qsByteWire) {
	for i := 0; i < 16; i++ {
		out[i] = in[qsShiftRowsIdx[i]]
	}
}

func qsAsuraKappaWires(kWires, next *[32]qsByteWire) {
	for j := 0; j < 32; j++ {
		qsXtimeByteWire(&next[j], &kWires[asuraKappaPerm[j]])
	}
	*kWires = *next
}

func asuraExpandPublicTweakSchedule(pubTK0, pubTK1 *[13][16]byte, tweak16 *[16]byte) {
	tCur := *tweak16
	var qT bsState
	xor16(&pubTK0[0], &tCur, &asuraRoundConstants[0])
	pubTK1[0] = tCur
	bsPack1(&qT, &tCur)
	for s := 1; s < 13; s++ {
		bsRoundNoKey(&qT)
		bsUnpack1(&qT, &tCur)
		xor16(&pubTK0[s], &tCur, &asuraRoundConstants[s])
		pubTK1[s] = tCur
	}
	clear(tCur[:])
	clear(qT[:])
	runtime.KeepAlive(&tCur)
	runtime.KeepAlive(&qT)
}

type qsAsura128Workspace struct {
	gate               qsGate128Scratch
	pubTK0, pubTK1     [13][16]byte
	kWires, nextKWires [32]qsByteWire
	x0, x1             [16]qsByteWire
	uv0, uv1, wy0, wy1 [16]qsByteWire
	t0, t1             [16]qsByteWire
	preIMC             [16]qsByteWire
	mcScratch          [12]qsByteWire
}

func faestAsuraEvalQuickSilver128(
	p *faestParams,
	mPub *[32]byte,
	tweak16 *[16]byte,
	cPub *[32]byte,
	wFull []byte,
	bitTags [][16]byte,
	isVerifier bool,
	deltaLane, chi *[16]byte,
) (a1Acc, a0OrBVAcc [16]byte) {
	qws := allocWorkspace[qsAsura128Workspace]()
	asuraExpandPublicTweakSchedule(&qws.pubTK0, &qws.pubTK1, tweak16)

	kWires := &qws.kWires
	for j := 0; j < 16; j++ {
		qsWireFromWitnessByte(&kWires[j], j, wFull, bitTags, isVerifier)
	}
	for j := 0; j < 16; j++ {
		kWires[16+j] = kWires[(j+5)&15]
	}

	x0 := &qws.x0
	x1 := &qws.x1
	uv0 := &qws.uv0
	uv1 := &qws.uv1
	wy0 := &qws.wy0
	wy1 := &qws.wy1
	t0 := &qws.t0
	t1 := &qws.t1

	for r := 0; r < 6; r++ {
		if r == 0 {
			for j := 0; j < 16; j++ {
				qsAddConstByte(&uv0[j], &kWires[j], mPub[j]^qws.pubTK0[0][j], isVerifier, deltaLane)
				qsAddConstByte(&uv1[j], &kWires[16+j], mPub[16+j]^qws.pubTK1[0][j], isVerifier, deltaLane)
			}
		} else {
			for j := 0; j < 16; j++ {
				qsXorByteWire(&uv0[j], &x0[j], &kWires[j])
				qsAddConstByte(&uv0[j], &uv0[j], qws.pubTK0[2*r][j], isVerifier, deltaLane)
				qsXorByteWire(&uv1[j], &x1[j], &kWires[16+j])
				qsAddConstByte(&uv1[j], &uv1[j], qws.pubTK1[2*r][j], isVerifier, deltaLane)
			}
		}

		baseEven := p.kBytes + 64*r
		for j := 0; j < 16; j++ {
			qsWireFromWitnessByte(&wy0[j], baseEven+j, wFull, bitTags, isVerifier)
			qsWireFromWitnessByte(&wy1[j], baseEven+16+j, wFull, bitTags, isVerifier)
		}

		qsMixColumnsBlock(t0, wy0, &qws.mcScratch)
		qsShiftRowsBlock(t1, t0)
		for j := 0; j < 16; j++ {
			qsEvalSBoxGate(&qws.gate, &t1[j], &uv0[j], isVerifier, deltaLane, chi, &a1Acc, &a0OrBVAcc)
		}

		qsMixColumnsBlock(t0, wy1, &qws.mcScratch)
		qsShiftRowsBlock(t1, t0)
		for j := 0; j < 16; j++ {
			qsEvalSBoxGate(&qws.gate, &t1[j], &uv1[j], isVerifier, deltaLane, chi, &a1Acc, &a0OrBVAcc)
		}

		qsAsuraKappaWires(kWires, &qws.nextKWires)

		for j := 0; j < 16; j++ {
			qsXorByteWire(&uv0[j], &wy0[j], &kWires[j])
			qsAddConstByte(&uv0[j], &uv0[j], qws.pubTK0[2*r+1][j], isVerifier, deltaLane)
			qsXorByteWire(&uv1[j], &wy1[j], &kWires[16+j])
			qsAddConstByte(&uv1[j], &uv1[j], qws.pubTK1[2*r+1][j], isVerifier, deltaLane)
		}

		qsAsuraKappaWires(kWires, &qws.nextKWires)

		if r < 5 {
			baseOdd := p.kBytes + 64*r + 32
			for j := 0; j < 16; j++ {
				qsWireFromWitnessByte(&x0[j], baseOdd+j, wFull, bitTags, isVerifier)
				qsWireFromWitnessByte(&x1[j], baseOdd+16+j, wFull, bitTags, isVerifier)
			}
			for i := 0; i < 8; i++ {
				wy0[2*i] = x0[i]
				wy0[2*i+1] = x1[i]
				wy1[2*i] = x0[8+i]
				wy1[2*i+1] = x1[8+i]
			}
		} else {
			for j := 0; j < 16; j++ {
				qsAddConstByte(&wy0[j], &kWires[j], cPub[j]^qws.pubTK0[12][j], isVerifier, deltaLane)
				qsAddConstByte(&wy1[j], &kWires[16+j], cPub[16+j]^qws.pubTK1[12][j], isVerifier, deltaLane)
			}
		}

		qsInvMixColumnsBlock(t0, wy0, &qws.preIMC, &qws.mcScratch)
		qsInvShiftRowsBlock(t1, t0)
		for j := 0; j < 16; j++ {
			qsEvalSBoxGate(&qws.gate, &uv0[j], &t1[j], isVerifier, deltaLane, chi, &a1Acc, &a0OrBVAcc)
		}

		qsMixColumnsBlock(t0, wy1, &qws.mcScratch)
		qsShiftRowsBlock(t1, t0)
		for j := 0; j < 16; j++ {
			qsEvalSBoxGate(&qws.gate, &t1[j], &uv1[j], isVerifier, deltaLane, chi, &a1Acc, &a0OrBVAcc)
		}
	}

	*qws = qsAsura128Workspace{}
	runtime.KeepAlive(qws)
	return a1Acc, a0OrBVAcc
}

type qsAsura256Workspace struct {
	gate                       qsGate256Scratch
	pubTK0, pubTK1             [13][16]byte
	kWires0, kWires1           [32]qsByteWire
	nextKWires                 [32]qsByteWire
	x0_0, x1_0, x0_1, x1_1     [16]qsByteWire
	uv0_0, uv1_0, uv0_1, uv1_1 [16]qsByteWire
	wy0_0, wy1_0, wy0_1, wy1_1 [16]qsByteWire
	t0_0, t1_0, t0_1, t1_1     [16]qsByteWire
	preIMC                     [16]qsByteWire
	mcScratch                  [12]qsByteWire
}

// faestAsuraEvalQuickSilver256 evaluates all 384 ASURA-256 S-box degree-2 gates
// over the quadratic extension field GF(2^256) = GF(2^128)[Y] / (Y^2 + Y + x^127).
func faestAsuraEvalQuickSilver256(
	p *faestParams,
	mPub *[32]byte,
	tweak16 *[16]byte,
	cPub *[32]byte,
	wFull []byte,
	bitTags0, bitTags1 [][16]byte,
	isVerifier bool,
	delta, chi *[32]byte,
) (a1Acc, a0OrBVAcc [32]byte) {
	qws := allocWorkspace[qsAsura256Workspace]()
	asuraExpandPublicTweakSchedule(&qws.pubTK0, &qws.pubTK1, tweak16)
	delta0 := (*[16]byte)(delta[0:16])
	delta1 := (*[16]byte)(delta[16:32])

	kWires0 := &qws.kWires0
	kWires1 := &qws.kWires1
	for j := 0; j < 32; j++ {
		qsWireFromWitnessByte(&kWires0[j], j, wFull, bitTags0, isVerifier)
		qsWireFromWitnessByte(&kWires1[j], j, wFull, bitTags1, isVerifier)
	}

	x0_0, x1_0 := &qws.x0_0, &qws.x1_0
	x0_1, x1_1 := &qws.x0_1, &qws.x1_1
	uv0_0, uv1_0 := &qws.uv0_0, &qws.uv1_0
	uv0_1, uv1_1 := &qws.uv0_1, &qws.uv1_1
	wy0_0, wy1_0 := &qws.wy0_0, &qws.wy1_0
	wy0_1, wy1_1 := &qws.wy0_1, &qws.wy1_1
	t0_0, t1_0 := &qws.t0_0, &qws.t1_0
	t0_1, t1_1 := &qws.t0_1, &qws.t1_1

	for r := 0; r < 6; r++ {
		if r == 0 {
			for j := 0; j < 16; j++ {
				c0 := mPub[j] ^ qws.pubTK0[0][j]
				c1 := mPub[16+j] ^ qws.pubTK1[0][j]
				qsAddConstByte(&uv0_0[j], &kWires0[j], c0, isVerifier, delta0)
				qsAddConstByte(&uv1_0[j], &kWires0[16+j], c1, isVerifier, delta0)
				qsAddConstByte(&uv0_1[j], &kWires1[j], c0, isVerifier, delta1)
				qsAddConstByte(&uv1_1[j], &kWires1[16+j], c1, isVerifier, delta1)
			}
		} else {
			for j := 0; j < 16; j++ {
				c0 := qws.pubTK0[2*r][j]
				c1 := qws.pubTK1[2*r][j]
				qsXorByteWire(&uv0_0[j], &x0_0[j], &kWires0[j])
				qsAddConstByte(&uv0_0[j], &uv0_0[j], c0, isVerifier, delta0)
				qsXorByteWire(&uv1_0[j], &x1_0[j], &kWires0[16+j])
				qsAddConstByte(&uv1_0[j], &uv1_0[j], c1, isVerifier, delta0)

				qsXorByteWire(&uv0_1[j], &x0_1[j], &kWires1[j])
				qsAddConstByte(&uv0_1[j], &uv0_1[j], c0, isVerifier, delta1)
				qsXorByteWire(&uv1_1[j], &x1_1[j], &kWires1[16+j])
				qsAddConstByte(&uv1_1[j], &uv1_1[j], c1, isVerifier, delta1)
			}
		}

		baseEven := p.kBytes + 64*r
		for j := 0; j < 16; j++ {
			qsWireFromWitnessByte(&wy0_0[j], baseEven+j, wFull, bitTags0, isVerifier)
			qsWireFromWitnessByte(&wy1_0[j], baseEven+16+j, wFull, bitTags0, isVerifier)
			qsWireFromWitnessByte(&wy0_1[j], baseEven+j, wFull, bitTags1, isVerifier)
			qsWireFromWitnessByte(&wy1_1[j], baseEven+16+j, wFull, bitTags1, isVerifier)
		}

		qsMixColumnsBlock(t0_0, wy0_0, &qws.mcScratch)
		qsShiftRowsBlock(t1_0, t0_0)
		qsMixColumnsBlock(t0_1, wy0_1, &qws.mcScratch)
		qsShiftRowsBlock(t1_1, t0_1)
		for j := 0; j < 16; j++ {
			qsEvalSBoxGate256(&qws.gate, &t1_0[j], &t1_1[j], &uv0_0[j], &uv0_1[j], isVerifier, delta, chi, &a1Acc, &a0OrBVAcc)
		}

		qsMixColumnsBlock(t0_0, wy1_0, &qws.mcScratch)
		qsShiftRowsBlock(t1_0, t0_0)
		qsMixColumnsBlock(t0_1, wy1_1, &qws.mcScratch)
		qsShiftRowsBlock(t1_1, t0_1)
		for j := 0; j < 16; j++ {
			qsEvalSBoxGate256(&qws.gate, &t1_0[j], &t1_1[j], &uv1_0[j], &uv1_1[j], isVerifier, delta, chi, &a1Acc, &a0OrBVAcc)
		}

		qsAsuraKappaWires(kWires0, &qws.nextKWires)
		qsAsuraKappaWires(kWires1, &qws.nextKWires)

		for j := 0; j < 16; j++ {
			c0 := qws.pubTK0[2*r+1][j]
			c1 := qws.pubTK1[2*r+1][j]
			qsXorByteWire(&uv0_0[j], &wy0_0[j], &kWires0[j])
			qsAddConstByte(&uv0_0[j], &uv0_0[j], c0, isVerifier, delta0)
			qsXorByteWire(&uv1_0[j], &wy1_0[j], &kWires0[16+j])
			qsAddConstByte(&uv1_0[j], &uv1_0[j], c1, isVerifier, delta0)

			qsXorByteWire(&uv0_1[j], &wy0_1[j], &kWires1[j])
			qsAddConstByte(&uv0_1[j], &uv0_1[j], c0, isVerifier, delta1)
			qsXorByteWire(&uv1_1[j], &wy1_1[j], &kWires1[16+j])
			qsAddConstByte(&uv1_1[j], &uv1_1[j], c1, isVerifier, delta1)
		}

		qsAsuraKappaWires(kWires0, &qws.nextKWires)
		qsAsuraKappaWires(kWires1, &qws.nextKWires)

		if r < 5 {
			baseOdd := p.kBytes + 64*r + 32
			for j := 0; j < 16; j++ {
				qsWireFromWitnessByte(&x0_0[j], baseOdd+j, wFull, bitTags0, isVerifier)
				qsWireFromWitnessByte(&x1_0[j], baseOdd+16+j, wFull, bitTags0, isVerifier)
				qsWireFromWitnessByte(&x0_1[j], baseOdd+j, wFull, bitTags1, isVerifier)
				qsWireFromWitnessByte(&x1_1[j], baseOdd+16+j, wFull, bitTags1, isVerifier)
			}
			for i := 0; i < 8; i++ {
				wy0_0[2*i] = x0_0[i]
				wy0_0[2*i+1] = x1_0[i]
				wy1_0[2*i] = x0_0[8+i]
				wy1_0[2*i+1] = x1_0[8+i]

				wy0_1[2*i] = x0_1[i]
				wy0_1[2*i+1] = x1_1[i]
				wy1_1[2*i] = x0_1[8+i]
				wy1_1[2*i+1] = x1_1[8+i]
			}
		} else {
			for j := 0; j < 16; j++ {
				c0 := cPub[j] ^ qws.pubTK0[12][j]
				c1 := cPub[16+j] ^ qws.pubTK1[12][j]
				qsAddConstByte(&wy0_0[j], &kWires0[j], c0, isVerifier, delta0)
				qsAddConstByte(&wy1_0[j], &kWires0[16+j], c1, isVerifier, delta0)
				qsAddConstByte(&wy0_1[j], &kWires1[j], c0, isVerifier, delta1)
				qsAddConstByte(&wy1_1[j], &kWires1[16+j], c1, isVerifier, delta1)
			}
		}

		qsInvMixColumnsBlock(t0_0, wy0_0, &qws.preIMC, &qws.mcScratch)
		qsInvShiftRowsBlock(t1_0, t0_0)
		qsInvMixColumnsBlock(t0_1, wy0_1, &qws.preIMC, &qws.mcScratch)
		qsInvShiftRowsBlock(t1_1, t0_1)
		for j := 0; j < 16; j++ {
			qsEvalSBoxGate256(&qws.gate, &uv0_0[j], &uv0_1[j], &t1_0[j], &t1_1[j], isVerifier, delta, chi, &a1Acc, &a0OrBVAcc)
		}

		qsMixColumnsBlock(t0_0, wy1_0, &qws.mcScratch)
		qsShiftRowsBlock(t1_0, t0_0)
		qsMixColumnsBlock(t0_1, wy1_1, &qws.mcScratch)
		qsShiftRowsBlock(t1_1, t0_1)
		for j := 0; j < 16; j++ {
			qsEvalSBoxGate256(&qws.gate, &t1_0[j], &t1_1[j], &uv1_0[j], &uv1_1[j], isVerifier, delta, chi, &a1Acc, &a0OrBVAcc)
		}
	}

	*qws = qsAsura256Workspace{}
	runtime.KeepAlive(qws)
	return a1Acc, a0OrBVAcc
}

//go:noinline
func faestAsuraSignCoreBody(p *faestParams, sk, msg, optRand, sigOut []byte) {
	ws := allocWorkspace[faestSignWorkspace]()
	var ws1 *faestLane1Workspace
	if p.lambda == 32 {
		ws1 = allocWorkspace[faestLane1Workspace]()
	}

	var k32, pSeed, cPub [32]byte
	var pkBytes [64]byte
	if p.kBytes == 16 {
		asuraPadKey128(&k32, (*[16]byte)(sk[0:16]))
		copy(pSeed[0:16], sk[16:32])
		copy(pSeed[16:32], sk[16:32])
	} else {
		copy(k32[:], sk[0:32])
		copy(pSeed[:], sk[32:64])
	}

	tweak16, mPub := faestAsuraDeriveTM(&pSeed)
	wFull := &ws.wFull
	copy(wFull[0:p.kBytes], sk[0:p.kBytes])
	// Canonical cPub re-derivation (ignores trailing sk[2*kBytes:]).
	dispatchExtractWitnessAsura256(&cPub, (*[352]byte)(wFull[p.kBytes:p.lBytes]), &mPub, &k32, &tweak16)

	pkLen := p.kBytes + 32
	copy(pkBytes[0:p.kBytes], sk[p.kBytes:2*p.kBytes])
	copy(pkBytes[p.kBytes:pkLen], cPub[:])

	skPrefixLen := 2 * p.kBytes
	canonSKLen := skPrefixLen + 32
	seedCtxLen := canonSKLen + p.lambda + len(msg)
	var seedCtx []byte
	heapSeedCtx := false
	if seedCtxLen <= len(ws.seedCtxStack) {
		seedCtx = ws.seedCtxStack[:seedCtxLen]
	} else {
		seedCtx = make([]byte, seedCtxLen)
		heapSeedCtx = true
	}
	copy(seedCtx[0:skPrefixLen], sk[0:skPrefixLen])
	copy(seedCtx[skPrefixLen:canonSKLen], cPub[:])
	if optRand != nil {
		copy(seedCtx[canonSKLen:canonSKLen+p.lambda], optRand[0:p.lambda])
	}
	copy(seedCtx[canonSKLen+p.lambda:], msg)

	rootBuf := &ws.rootBuf
	kdfExpandBody(seedCtx, []byte(p.rootDom), rootBuf[0:32+p.tau*p.lambda])
	if heapSeedCtx {
		clear(seedCtx)
		runtime.KeepAlive(seedCtx)
	}

	var salt [32]byte
	copy(salt[:], rootBuf[0:32])
	copy(sigOut[0:32], salt[:])

	u0 := &ws.u0
	cTrees := &ws.cTrees
	qRows0 := &ws.qRows0
	hTrees := &ws.hTrees
	curNodes := &ws.curNodes
	nextNodes := &ws.nextNodes
	comConcat := &ws.comConcat
	ut := &ws.ut
	rowJ := &ws.rowJ

	bitOff := 0
	for t := 0; t < p.tau; t++ {
		dt := p.depths[t]
		nt := 1 << dt
		copy(curNodes[0:p.lambda], rootBuf[32+t*p.lambda:32+(t+1)*p.lambda])

		for lvl := 0; lvl < dt; lvl++ {
			numNodes := 1 << lvl
			for idx := 0; idx < numNodes; idx++ {
				s := curNodes[idx*p.lambda : (idx+1)*p.lambda]
				c0 := nextNodes[(2*idx)*p.lambda : (2*idx+1)*p.lambda]
				c1 := nextNodes[(2*idx+1)*p.lambda : (2*idx+2)*p.lambda]
				faestExpandNode(p.lambda, &salt, t, lvl, idx, s, c0, c1)
			}
			copy(curNodes[0:(2*numNodes)*p.lambda], nextNodes[0:(2*numNodes)*p.lambda])
		}

		clear(ut[0:p.lExt])
		for j := 0; j < nt; j++ {
			sLeaf := curNodes[j*p.lambda : (j+1)*p.lambda]
			comJ := comConcat[j*p.lambda : (j+1)*p.lambda]
			faestExpandLeaf(p.lambda, p.lExt, &salt, t, j, sLeaf, rowJ[0:p.lExt], comJ)
			dispatchVOLEXorRowNoWipe(ut[0:p.lExt], rowJ[0:p.lExt])
			for b := 0; b < dt; b++ {
				if ((j >> b) & 1) != 0 {
					rIdx := bitOff + b
					if rIdx < 128 {
						dispatchVOLEXorRowNoWipe(qRows0[rIdx][0:p.lExt], rowJ[0:p.lExt])
					} else {
						dispatchVOLEXorRowNoWipe(ws1.rows1[rIdx-128][0:p.lExt], rowJ[0:p.lExt])
					}
				}
			}
		}

		if t < p.tau-1 {
			kdfExpandBody(comConcat[0:nt*p.lambda], salt[:], hTrees[t][:])
		}

		if t == 0 {
			copy(u0[0:p.lExt], ut[0:p.lExt])
		} else {
			for i := 0; i < p.lExt; i++ {
				cTrees[t][i] = u0[i] ^ ut[i]
			}
		}
		bitOff += dt
	}

	dExt := &ws.dExt
	for i := 0; i < p.lBytes; i++ {
		dExt[i] = wFull[i] ^ u0[i]
	}

	fsCap := pkLen + len(msg) + 32 + (p.tau-1)*32 + p.lBytes + (p.tau-1)*p.lExt
	var fsBuf []byte
	heapFSBuf := false
	if fsCap <= len(ws.fsStack) {
		fsBuf = ws.fsStack[:0]
	} else {
		fsBuf = make([]byte, 0, fsCap)
		heapFSBuf = true
	}
	fsBuf = append(fsBuf, pkBytes[0:pkLen]...)
	fsBuf = append(fsBuf, msg...)
	fsBuf = append(fsBuf, salt[:]...)
	for t := 0; t < p.tau-1; t++ {
		fsBuf = append(fsBuf, hTrees[t][:]...)
	}
	fsBuf = append(fsBuf, dExt[0:p.lBytes]...)
	for t := 1; t < p.tau; t++ {
		fsBuf = append(fsBuf, cTrees[t][0:p.lExt]...)
	}
	var chi [32]byte
	kdfExpandBody(fsBuf, []byte("FAEST-ASURA-FS-CHI"), chi[0:p.lambda])
	chi[0] |= 0x01
	if heapFSBuf {
		clear(fsBuf)
		runtime.KeepAlive(fsBuf)
	}

	var qsU, wPoly [32]byte
	bitTags0 := ws.bitTagsBuf0[:8*p.lExt]

	if p.lambda == 16 {
		faestTransposeRows(bitTags0, qRows0, p.lExt)
		var zeroDelta16 [16]byte
		a1Acc, a0Acc := faestAsuraEvalQuickSilver128(p, &mPub, &tweak16, &cPub, wFull[0:p.lBytes], bitTags0, false, &zeroDelta16, (*[16]byte)(chi[0:16]))
		qMask := faestFoldMask128(bitTags0, 8*p.lBytes)
		for i := 0; i < 16; i++ {
			qsU[i] = a1Acc[i] ^ u0[p.lBytes+i]
			dExt[p.lBytes+i] = qsU[i]
			wPoly[i] = a0Acc[i] ^ qMask[i]
		}
		clear(a1Acc[:])
		clear(a0Acc[:])
		clear(qMask[:])
		runtime.KeepAlive(&a1Acc)
		runtime.KeepAlive(&a0Acc)
		runtime.KeepAlive(&qMask)
	} else {
		bitTags1 := ws1.bitTagsBuf1[:8*p.lExt]
		faestTransposeRows(bitTags0, qRows0, p.lExt)
		faestTransposeRows(bitTags1, &ws1.rows1, p.lExt)
		var zeroDelta32 [32]byte
		a1Acc, a0Acc := faestAsuraEvalQuickSilver256(p, &mPub, &tweak16, &cPub, wFull[0:p.lBytes], bitTags0, bitTags1, false, &zeroDelta32, &chi)
		qMask256 := faestFoldMask256(bitTags0, bitTags1, 8*p.lBytes)
		for i := 0; i < 32; i++ {
			qsU[i] = a1Acc[i] ^ u0[p.lBytes+i]
			dExt[p.lBytes+i] = qsU[i]
			wPoly[i] = a0Acc[i] ^ qMask256[i]
		}
		clear(a1Acc[:])
		clear(a0Acc[:])
		clear(qMask256[:])
		runtime.KeepAlive(&a1Acc)
		runtime.KeepAlive(&a0Acc)
		runtime.KeepAlive(&qMask256)
	}

	var deltaIn [96]byte
	copy(deltaIn[0:p.lambda], chi[0:p.lambda])
	copy(deltaIn[p.lambda:2*p.lambda], qsU[0:p.lambda])
	copy(deltaIn[2*p.lambda:3*p.lambda], wPoly[0:p.lambda])
	var delta [32]byte
	kdfExpandBody(deltaIn[0:3*p.lambda], salt[:], delta[0:p.lambda])

	copy(sigOut[32:32+p.lExt], dExt[0:p.lExt])
	off := 32 + p.lExt
	for t := 1; t < p.tau; t++ {
		copy(sigOut[off:off+p.lExt], cTrees[t][0:p.lExt])
		off += p.lExt
	}

	comOff := off + (8*p.lambda)*p.lambda
	bitOff = 0
	var pathNode, c0, c1 [32]byte
	for t := 0; t < p.tau; t++ {
		dt := p.depths[t]
		deltaT := 0
		for b := 0; b < dt; b++ {
			gBit := uint(bitOff + b)
			if ((delta[gBit>>3] >> (gBit & 7)) & 1) != 0 {
				deltaT |= 1 << b
			}
		}
		copy(pathNode[0:p.lambda], rootBuf[32+t*p.lambda:32+(t+1)*p.lambda])
		for lvl := 0; lvl < dt; lvl++ {
			parentIdx := deltaT >> (dt - lvl)
			bit := (deltaT >> (dt - 1 - lvl)) & 1
			faestExpandNode(p.lambda, &salt, t, lvl, parentIdx, pathNode[0:p.lambda], c0[0:p.lambda], c1[0:p.lambda])
			if bit == 0 {
				copy(sigOut[off:off+p.lambda], c1[0:p.lambda])
				copy(pathNode[0:p.lambda], c0[0:p.lambda])
			} else {
				copy(sigOut[off:off+p.lambda], c0[0:p.lambda])
				copy(pathNode[0:p.lambda], c1[0:p.lambda])
			}
			off += p.lambda
		}
		if t < p.tau-1 {
			faestExpandLeaf(p.lambda, p.lExt, &salt, t, deltaT, pathNode[0:p.lambda], nil, sigOut[comOff+t*p.lambda:comOff+(t+1)*p.lambda])
		} else {
			copy(sigOut[comOff+t*p.lambda:comOff+(t+1)*p.lambda], delta[0:p.lambda])
		}
		bitOff += dt
	}

	*ws = faestSignWorkspace{}
	runtime.KeepAlive(ws)
	if ws1 != nil {
		*ws1 = faestLane1Workspace{}
		runtime.KeepAlive(ws1)
	}
	clear(k32[:])
	clear(pSeed[:])
	clear(cPub[:])
	clear(pkBytes[:])
	clear(tweak16[:])
	clear(mPub[:])
	clear(salt[:])
	clear(chi[:])
	clear(qsU[:])
	clear(wPoly[:])
	clear(deltaIn[:])
	clear(delta[:])
	clear(pathNode[:])
	clear(c0[:])
	clear(c1[:])
	runtime.KeepAlive(&k32)
	runtime.KeepAlive(&pSeed)
	runtime.KeepAlive(&cPub)
	runtime.KeepAlive(&pkBytes)
	runtime.KeepAlive(&tweak16)
	runtime.KeepAlive(&mPub)
	runtime.KeepAlive(&salt)
	runtime.KeepAlive(&chi)
	runtime.KeepAlive(&qsU)
	runtime.KeepAlive(&wPoly)
	runtime.KeepAlive(&deltaIn)
	runtime.KeepAlive(&delta)
	runtime.KeepAlive(&pathNode)
	runtime.KeepAlive(&c0)
	runtime.KeepAlive(&c1)
}

func faestAsuraSignCore(p *faestParams, sk, msg, optRand, sigOut []byte) {
	preGrowSoftwareStack()
	faestAsuraSignCoreBody(p, sk, msg, optRand, sigOut)
	wipeSoftwareStack()
	clobberScratchGPRs()
}

//go:noinline
func faestAsuraVerifyCoreBody(p *faestParams, pk, msg, sig []byte) bool {
	ws := allocWorkspace[faestVerifyWorkspace]()
	var ws1 *faestLane1Workspace
	if p.lambda == 32 {
		ws1 = allocWorkspace[faestLane1Workspace]()
	}

	var pSeed, cPub [32]byte
	if p.kBytes == 16 {
		copy(pSeed[0:16], pk[0:16])
		copy(pSeed[16:32], pk[0:16])
		copy(cPub[:], pk[16:48])
	} else {
		copy(pSeed[:], pk[0:32])
		copy(cPub[:], pk[32:64])
	}
	tweak16, mPub := faestAsuraDeriveTM(&pSeed)

	var salt [32]byte
	copy(salt[:], sig[0:32])
	dExt := sig[32 : 32+p.lExt]
	dWitness := dExt[0:p.lBytes]
	qsU := dExt[p.lBytes:p.lExt]

	cOff := 32 + p.lExt
	sibOff := cOff + (p.tau-1)*p.lExt
	comOff := sibOff + (8*p.lambda)*p.lambda
	deltaSig := sig[comOff+(p.tau-1)*p.lambda : comOff+p.tau*p.lambda]

	vRows0 := &ws.vRows0
	hTrees := &ws.hTrees
	curNodes := &ws.curNodes
	nextNodes := &ws.nextNodes
	comConcat := &ws.comConcat
	rowJ := &ws.rowJ
	curSibOff := sibOff
	bitOff := 0

	for t := 0; t < p.tau; t++ {
		dt := p.depths[t]
		nt := 1 << dt
		deltaT := 0
		for b := 0; b < dt; b++ {
			gBit := uint(bitOff + b)
			if ((deltaSig[gBit>>3] >> (gBit & 7)) & 1) != 0 {
				deltaT |= 1 << b
			}
		}

		for lvl := 0; lvl < dt; lvl++ {
			numNodes := 1 << lvl
			missingParent := deltaT >> (dt - lvl)
			for idx := 0; idx < numNodes; idx++ {
				if idx == missingParent {
					continue
				}
				s := curNodes[idx*p.lambda : (idx+1)*p.lambda]
				c0 := nextNodes[(2*idx)*p.lambda : (2*idx+1)*p.lambda]
				c1 := nextNodes[(2*idx+1)*p.lambda : (2*idx+2)*p.lambda]
				faestExpandNode(p.lambda, &salt, t, lvl, idx, s, c0, c1)
			}
			prefix := deltaT >> (dt - 1 - lvl)
			sibIdx := prefix ^ 1
			copy(nextNodes[sibIdx*p.lambda:(sibIdx+1)*p.lambda], sig[curSibOff:curSibOff+p.lambda])
			curSibOff += p.lambda
			copy(curNodes[0:(2*numNodes)*p.lambda], nextNodes[0:(2*numNodes)*p.lambda])
		}

		for j := 0; j < nt; j++ {
			if j == deltaT {
				if t < p.tau-1 {
					copy(comConcat[j*p.lambda:(j+1)*p.lambda], sig[comOff+t*p.lambda:comOff+(t+1)*p.lambda])
				}
				continue
			}
			sLeaf := curNodes[j*p.lambda : (j+1)*p.lambda]
			var comJ []byte
			if t < p.tau-1 {
				comJ = comConcat[j*p.lambda : (j+1)*p.lambda]
			}
			faestExpandLeaf(p.lambda, p.lExt, &salt, t, j, sLeaf, rowJ[0:p.lExt], comJ)
			diff := j ^ deltaT
			for b := 0; b < dt; b++ {
				if ((diff >> b) & 1) != 0 {
					rIdx := bitOff + b
					if rIdx < 128 {
						dispatchVOLEXorRowNoWipe(vRows0[rIdx][0:p.lExt], rowJ[0:p.lExt])
					} else {
						dispatchVOLEXorRowNoWipe(ws1.rows1[rIdx-128][0:p.lExt], rowJ[0:p.lExt])
					}
				}
			}
		}

		for b := 0; b < dt; b++ {
			if ((deltaT >> b) & 1) != 0 {
				rIdx := bitOff + b
				var vRow []byte
				if rIdx < 128 {
					vRow = vRows0[rIdx][0:p.lExt]
				} else {
					vRow = ws1.rows1[rIdx-128][0:p.lExt]
				}
				if t > 0 {
					ct := sig[cOff+(t-1)*p.lExt : cOff+t*p.lExt]
					dispatchVOLEXorRowNoWipe(vRow, ct)
				}
				dispatchVOLEXorRowNoWipe(vRow, dExt)
			}
		}

		if t < p.tau-1 {
			kdfExpandBody(comConcat[0:nt*p.lambda], salt[:], hTrees[t][:])
		}
		bitOff += dt
	}

	fsCap := len(pk) + len(msg) + 32 + (p.tau-1)*32 + p.lBytes + (p.tau-1)*p.lExt
	var fsBuf []byte
	heapFSBuf := false
	if fsCap <= len(ws.fsStack) {
		fsBuf = ws.fsStack[:0]
	} else {
		fsBuf = make([]byte, 0, fsCap)
		heapFSBuf = true
	}
	fsBuf = append(fsBuf, pk...)
	fsBuf = append(fsBuf, msg...)
	fsBuf = append(fsBuf, salt[:]...)
	for t := 0; t < p.tau-1; t++ {
		fsBuf = append(fsBuf, hTrees[t][:]...)
	}
	fsBuf = append(fsBuf, dWitness...)
	fsBuf = append(fsBuf, sig[cOff:sibOff]...)
	var chi [32]byte
	kdfExpandBody(fsBuf, []byte("FAEST-ASURA-FS-CHI"), chi[0:p.lambda])
	chi[0] |= 0x01
	if heapFSBuf {
		clear(fsBuf)
		runtime.KeepAlive(fsBuf)
	}

	var wVerif [32]byte
	bitTags0 := ws.bitTagsBuf0[:8*p.lExt]

	if p.lambda == 16 {
		faestTransposeRows(bitTags0, vRows0, p.lExt)
		var delta16 [16]byte
		copy(delta16[:], deltaSig[0:16])
		_, bvAcc := faestAsuraEvalQuickSilver128(p, &mPub, &tweak16, &cPub, nil, bitTags0, true, &delta16, (*[16]byte)(chi[0:16]))
		vMask := faestFoldMask128(bitTags0, 8*p.lBytes)
		for i := 0; i < 16; i++ {
			wVerif[i] = bvAcc[i] ^ vMask[i]
		}
		clear(delta16[:])
		clear(bvAcc[:])
		clear(vMask[:])
		runtime.KeepAlive(&delta16)
		runtime.KeepAlive(&bvAcc)
		runtime.KeepAlive(&vMask)
	} else {
		bitTags1 := ws1.bitTagsBuf1[:8*p.lExt]
		faestTransposeRows(bitTags0, vRows0, p.lExt)
		faestTransposeRows(bitTags1, &ws1.rows1, p.lExt)
		var delta32 [32]byte
		copy(delta32[:], deltaSig[0:32])
		_, bvAcc := faestAsuraEvalQuickSilver256(p, &mPub, &tweak16, &cPub, nil, bitTags0, bitTags1, true, &delta32, &chi)
		vMask256 := faestFoldMask256(bitTags0, bitTags1, 8*p.lBytes)
		for i := 0; i < 32; i++ {
			wVerif[i] = bvAcc[i] ^ vMask256[i]
		}
		clear(delta32[:])
		clear(bvAcc[:])
		clear(vMask256[:])
		runtime.KeepAlive(&delta32)
		runtime.KeepAlive(&bvAcc)
		runtime.KeepAlive(&vMask256)
	}

	var deltaIn [96]byte
	copy(deltaIn[0:p.lambda], chi[0:p.lambda])
	copy(deltaIn[p.lambda:2*p.lambda], qsU)
	copy(deltaIn[2*p.lambda:3*p.lambda], wVerif[0:p.lambda])
	var deltaPrime [32]byte
	kdfExpandBody(deltaIn[0:3*p.lambda], salt[:], deltaPrime[0:p.lambda])

	ok := subtle.ConstantTimeCompare(deltaSig, deltaPrime[0:p.lambda]) == 1

	*ws = faestVerifyWorkspace{}
	runtime.KeepAlive(ws)
	if ws1 != nil {
		*ws1 = faestLane1Workspace{}
		runtime.KeepAlive(ws1)
	}
	clear(pSeed[:])
	clear(cPub[:])
	clear(tweak16[:])
	clear(mPub[:])
	clear(salt[:])
	clear(chi[:])
	clear(wVerif[:])
	clear(deltaIn[:])
	clear(deltaPrime[:])
	runtime.KeepAlive(&pSeed)
	runtime.KeepAlive(&cPub)
	runtime.KeepAlive(&tweak16)
	runtime.KeepAlive(&mPub)
	runtime.KeepAlive(&salt)
	runtime.KeepAlive(&chi)
	runtime.KeepAlive(&wVerif)
	runtime.KeepAlive(&deltaIn)
	runtime.KeepAlive(&deltaPrime)
	return ok
}

func faestAsuraVerifyCore(p *faestParams, pk, msg, sig []byte) bool {
	preGrowSoftwareStack()
	ok := faestAsuraVerifyCoreBody(p, pk, msg, sig)
	wipeSoftwareStack()
	clobberScratchGPRs()
	return ok
}

// FAESTAsuraKeygen128s generates a FAEST-ASURA-128s keypair from a 32-byte seed.
func FAESTAsuraKeygen128s(seed *[32]byte) (pk [48]byte, sk [64]byte) {
	return faestAsuraKeygen128Core(seed)
}

// FAESTAsuraSign128s signs msg under a FAEST-ASURA-128s secret key.
func FAESTAsuraSign128s(sk *[64]byte, msg []byte, optRand *[16]byte) (sig [7280]byte) {
	var opt []byte
	if optRand != nil {
		opt = optRand[:]
	}
	faestAsuraSignCore(&faestAsuraParams128s, sk[:], msg, opt, sig[:])
	return sig
}

// FAESTAsuraVerify128s verifies a FAEST-ASURA-128s signature.
func FAESTAsuraVerify128s(pk *[48]byte, msg []byte, sig *[7280]byte) bool {
	return faestAsuraVerifyCore(&faestAsuraParams128s, pk[:], msg, sig[:])
}

// FAESTAsuraKeygen128f generates a FAEST-ASURA-128f keypair from a 32-byte seed.
func FAESTAsuraKeygen128f(seed *[32]byte) (pk [48]byte, sk [64]byte) {
	return faestAsuraKeygen128Core(seed)
}

// FAESTAsuraSign128f signs msg under a FAEST-ASURA-128f secret key.
func FAESTAsuraSign128f(sk *[64]byte, msg []byte, optRand *[16]byte) (sig [8480]byte) {
	var opt []byte
	if optRand != nil {
		opt = optRand[:]
	}
	faestAsuraSignCore(&faestAsuraParams128f, sk[:], msg, opt, sig[:])
	return sig
}

// FAESTAsuraVerify128f verifies a FAEST-ASURA-128f signature.
func FAESTAsuraVerify128f(pk *[48]byte, msg []byte, sig *[8480]byte) bool {
	return faestAsuraVerifyCore(&faestAsuraParams128f, pk[:], msg, sig[:])
}

// FAESTAsuraKeygen256s generates a FAEST-ASURA-256s keypair from a 64-byte seed.
func FAESTAsuraKeygen256s(seed *[64]byte) (pk [64]byte, sk [96]byte) {
	return faestAsuraKeygen256Core(seed)
}

// FAESTAsuraSign256s signs msg under a FAEST-ASURA-256s secret key.
func FAESTAsuraSign256s(sk *[96]byte, msg []byte, optRand *[32]byte) (sig [19872]byte) {
	var opt []byte
	if optRand != nil {
		opt = optRand[:]
	}
	faestAsuraSignCore(&faestAsuraParams256s, sk[:], msg, opt, sig[:])
	return sig
}

// FAESTAsuraVerify256s verifies a FAEST-ASURA-256s signature.
func FAESTAsuraVerify256s(pk *[64]byte, msg []byte, sig *[19872]byte) bool {
	return faestAsuraVerifyCore(&faestAsuraParams256s, pk[:], msg, sig[:])
}

// FAESTAsuraKeygen256f generates a FAEST-ASURA-256f keypair from a 64-byte seed.
func FAESTAsuraKeygen256f(seed *[64]byte) (pk [64]byte, sk [96]byte) {
	return faestAsuraKeygen256Core(seed)
}

// FAESTAsuraSign256f signs msg under a FAEST-ASURA-256f secret key.
func FAESTAsuraSign256f(sk *[96]byte, msg []byte, optRand *[32]byte) (sig [22560]byte) {
	var opt []byte
	if optRand != nil {
		opt = optRand[:]
	}
	faestAsuraSignCore(&faestAsuraParams256f, sk[:], msg, opt, sig[:])
	return sig
}

// FAESTAsuraVerify256f verifies a FAEST-ASURA-256f signature.
func FAESTAsuraVerify256f(pk *[64]byte, msg []byte, sig *[22560]byte) bool {
	return faestAsuraVerifyCore(&faestAsuraParams256f, pk[:], msg, sig[:])
}

// ============================================================================
// 3. Track 2: SLH-DSA-ASURA (NIST FIPS 205 Stateless Hash-Based Signatures)
// ============================================================================

func slhFAsura128RK(rkPub *[13][32]byte, pkSeed *[16]byte, adrs *[32]byte, m1 *[16]byte) [16]byte {
	tweak16 := SLHCompactADRS(adrs)
	var in32, enc [32]byte
	copy(in32[0:16], m1[:])
	copy(in32[16:32], pkSeed[:])
	areion.AsuraEncryptRK(rkPub, &enc, &in32, &tweak16)
	var out [16]byte
	xor16(&out, (*[16]byte)(enc[0:16]), m1)
	clear(tweak16[:])
	clear(in32[:])
	clear(enc[:])
	runtime.KeepAlive(&tweak16)
	runtime.KeepAlive(&in32)
	runtime.KeepAlive(&enc)
	return out
}

func slhFAsura256RK(rkPub *[13][32]byte, adrs *[32]byte, m1 *[32]byte) [32]byte {
	tweak16 := SLHCompactADRS(adrs)
	var enc, out [32]byte
	areion.AsuraEncryptRK(rkPub, &enc, m1, &tweak16)
	xor32(&out, &enc, m1)
	clear(tweak16[:])
	clear(enc[:])
	runtime.KeepAlive(&tweak16)
	runtime.KeepAlive(&enc)
	return out
}

//go:noinline
func slhFAsura128Body(out *[16]byte, pkSeed *[16]byte, adrs *[32]byte, m1 *[16]byte) {
	var pkSeed32 [32]byte
	var rkPub [13][32]byte
	asuraPadKey128(&pkSeed32, pkSeed)
	areion.AsuraExpandKey(&rkPub, &pkSeed32)
	*out = slhFAsura128RK(&rkPub, pkSeed, adrs, m1)
	clear(pkSeed32[:])
	clear(rkPub[:])
	runtime.KeepAlive(&pkSeed32)
	runtime.KeepAlive(&rkPub)
}

// SLHFAsura128 evaluates the ASURA-256 tweakable chain hash F(PK.seed, ADRS, M_1) -> 16 bytes.
func SLHFAsura128(pkSeed *[16]byte, adrs *[32]byte, m1 *[16]byte) [16]byte {
	var out [16]byte
	preGrowSoftwareStack()
	slhFAsura128Body(&out, pkSeed, adrs, m1)
	wipeSoftwareStack()
	clobberScratchGPRs()
	return out
}

//go:noinline
func slhFAsura128x4Body(out *[4][16]byte, pkSeed *[16]byte, adrs *[4][32]byte, m1 *[4][16]byte) {
	var pkSeed32 [32]byte
	var rkPub [13][32]byte
	var tweaks4 [4][16]byte
	var in4, enc4 [4][32]byte
	asuraPadKey128(&pkSeed32, pkSeed)
	areion.AsuraExpandKey(&rkPub, &pkSeed32)
	for lane := 0; lane < 4; lane++ {
		tweaks4[lane] = SLHCompactADRS(&adrs[lane])
		copy(in4[lane][0:16], m1[lane][:])
		copy(in4[lane][16:32], pkSeed[:])
	}
	areion.AsuraEncryptx4RK(&rkPub, &enc4, &in4, &tweaks4)
	for lane := 0; lane < 4; lane++ {
		xor16(&out[lane], (*[16]byte)(enc4[lane][0:16]), &m1[lane])
	}
	clear(pkSeed32[:])
	clear(rkPub[:])
	clear(in4[:])
	clear(enc4[:])
	runtime.KeepAlive(&pkSeed32)
	runtime.KeepAlive(&rkPub)
	runtime.KeepAlive(&in4)
	runtime.KeepAlive(&enc4)
}

// SLHFAsura128x4 evaluates SLHFAsura128 on four 16-byte inputs in parallel.
func SLHFAsura128x4(pkSeed *[16]byte, adrs *[4][32]byte, m1 *[4][16]byte) [4][16]byte {
	var out [4][16]byte
	preGrowSoftwareStack()
	slhFAsura128x4Body(&out, pkSeed, adrs, m1)
	wipeSoftwareStack()
	clobberScratchGPRs()
	return out
}

//go:noinline
func slhFAsura256Body(out *[32]byte, pkSeed *[32]byte, adrs *[32]byte, m1 *[32]byte) {
	var rkPub [13][32]byte
	areion.AsuraExpandKey(&rkPub, pkSeed)
	*out = slhFAsura256RK(&rkPub, adrs, m1)
	clear(rkPub[:])
	runtime.KeepAlive(&rkPub)
}

// SLHFAsura256 evaluates the ASURA-256 tweakable chain hash F(PK.seed, ADRS, M_1) -> 32 bytes.
func SLHFAsura256(pkSeed *[32]byte, adrs *[32]byte, m1 *[32]byte) [32]byte {
	var out [32]byte
	preGrowSoftwareStack()
	slhFAsura256Body(&out, pkSeed, adrs, m1)
	wipeSoftwareStack()
	clobberScratchGPRs()
	return out
}

//go:noinline
func slhFAsura256x4Body(out *[4][32]byte, pkSeed *[32]byte, adrs *[4][32]byte, m1 *[4][32]byte) {
	var rkPub [13][32]byte
	var tweaks4 [4][16]byte
	var enc4 [4][32]byte
	areion.AsuraExpandKey(&rkPub, pkSeed)
	for lane := 0; lane < 4; lane++ {
		tweaks4[lane] = SLHCompactADRS(&adrs[lane])
	}
	areion.AsuraEncryptx4RK(&rkPub, &enc4, m1, &tweaks4)
	for lane := 0; lane < 4; lane++ {
		xor32(&out[lane], &enc4[lane], &m1[lane])
	}
	clear(rkPub[:])
	clear(enc4[:])
	runtime.KeepAlive(&rkPub)
	runtime.KeepAlive(&enc4)
}

// SLHFAsura256x4 evaluates SLHFAsura256 on four 32-byte inputs in parallel.
func SLHFAsura256x4(pkSeed *[32]byte, adrs *[4][32]byte, m1 *[4][32]byte) [4][32]byte {
	var out [4][32]byte
	preGrowSoftwareStack()
	slhFAsura256x4Body(&out, pkSeed, adrs, m1)
	wipeSoftwareStack()
	clobberScratchGPRs()
	return out
}

type slhAsuraWorkspace struct {
	base  slhWorkspace
	rkPub [13][32]byte
}

func slhAsuraWOTSChainSingle(p *slhParams, rkPub *[13][32]byte, x *[32]byte, start, steps int, pkSeed16 *[16]byte, adrs *[32]byte) [32]byte {
	cur := *x
	adrsLocal := *adrs
	var m16 [16]byte
	for s := start; s < start+steps; s++ {
		slhSetHashAddress(&adrsLocal, uint32(s))
		if p.n == 16 {
			copy(m16[:], cur[0:16])
			res16 := slhFAsura128RK(rkPub, pkSeed16, &adrsLocal, &m16)
			copy(cur[0:16], res16[:])
		} else {
			cur = slhFAsura256RK(rkPub, &adrsLocal, &cur)
		}
	}
	out := cur
	clear(cur[:])
	clear(adrsLocal[:])
	clear(m16[:])
	runtime.KeepAlive(&cur)
	runtime.KeepAlive(&adrsLocal)
	runtime.KeepAlive(&m16)
	return out
}

func slhAsuraWOTSChain4x(p *slhParams, rkPub *[13][32]byte, cur *[4][32]byte, chAdrs4 *[4][32]byte, pkSeed16 *[16]byte, starts, steps *[4]uint32) {
	var maxSteps uint32
	var tweaks4 [4][16]byte
	for lane := 0; lane < 4; lane++ {
		if steps[lane] > maxSteps {
			maxSteps = steps[lane]
		}
		tweaks4[lane] = SLHCompactADRS(&chAdrs4[lane])
		if p.n == 16 {
			copy(cur[lane][16:32], pkSeed16[:])
		}
	}
	if maxSteps == 0 {
		clear(tweaks4[:])
		runtime.KeepAlive(&tweaks4)
		return
	}
	var enc4 [4][32]byte
	for s := uint32(0); s < maxSteps; s++ {
		for lane := 0; lane < 4; lane++ {
			activeBit := (s - steps[lane]) >> 31
			activeMask32 := -activeBit
			hAddr := (starts[lane] + s) & activeMask32
			tweaks4[lane][13] = byte(hAddr >> 16)
			tweaks4[lane][14] = byte(hAddr >> 8)
			tweaks4[lane][15] = byte(hAddr)
		}
		areion.AsuraEncryptx4RK(rkPub, &enc4, cur, &tweaks4)
		for lane := 0; lane < 4; lane++ {
			mask64 := -uint64((s - steps[lane]) >> 31)
			xor16Masked((*[16]byte)(cur[lane][0:16]), (*[16]byte)(enc4[lane][0:16]), mask64)
			if p.n == 32 {
				xor16Masked((*[16]byte)(cur[lane][16:32]), (*[16]byte)(enc4[lane][16:32]), mask64)
			}
		}
	}
	clear(tweaks4[:])
	clear(enc4[:])
	runtime.KeepAlive(&tweaks4)
	runtime.KeepAlive(&enc4)
}

func slhAsuraWOTSPKGen(p *slhParams, ws *slhAsuraWorkspace, pkSeed16 *[16]byte, kPub, kSK *[64]byte, adrs *[32]byte) [32]byte {
	tmp256 := &ws.base.wotsTmp256
	tmp128 := &ws.base.wotsTmp128
	clear(tmp256[:])
	clear(tmp128[:])

	skADRS := *adrs
	slhSetTypeAndClear(&skADRS, slhAdrsWOTSPRF)
	slhSetKeyPairAddress(&skADRS, slhGetKeyPairAddress(adrs))
	chainADRS := *adrs

	var adrs4, chAdrs4, sk4 [4][32]byte
	keys4 := [4][64]byte{*kSK, *kSK, *kSK, *kSK}
	starts := [4]uint32{0, 0, 0, 0}
	steps := [4]uint32{15, 15, 15, 15}

	i := 0
	for ; i+4 <= p.wotsL; i += 4 {
		for lane := 0; lane < 4; lane++ {
			adrs4[lane] = skADRS
			slhSetChainAddress(&adrs4[lane], uint32(i+lane))
			chAdrs4[lane] = chainADRS
			slhSetChainAddress(&chAdrs4[lane], uint32(i+lane))
		}
		sk4 = areion.SoEM256x4(&keys4, &adrs4)
		slhAsuraWOTSChain4x(p, &ws.rkPub, &sk4, &chAdrs4, pkSeed16, &starts, &steps)
		for lane := 0; lane < 4; lane++ {
			if p.n == 16 {
				copy(tmp128[i+lane][:], sk4[lane][0:16])
			} else {
				tmp256[i+lane] = sk4[lane]
			}
		}
	}

	var sk [32]byte
	for ; i < p.wotsL; i++ {
		slhSetChainAddress(&skADRS, uint32(i))
		sk = areion.SoEM256(kSK, &skADRS)
		slhSetChainAddress(&chainADRS, uint32(i))
		end := slhAsuraWOTSChainSingle(p, &ws.rkPub, &sk, 0, 15, pkSeed16, &chainADRS)
		if p.n == 16 {
			copy(tmp128[i][:], end[0:16])
		} else {
			tmp256[i] = end
		}
	}

	clear(keys4[:])
	clear(sk4[:])
	clear(sk[:])
	runtime.KeepAlive(&keys4)
	runtime.KeepAlive(&sk4)
	runtime.KeepAlive(&sk)

	wotspkADRS := *adrs
	slhSetTypeAndClear(&wotspkADRS, slhAdrsWOTSPK)
	slhSetKeyPairAddress(&wotspkADRS, slhGetKeyPairAddress(adrs))
	var out [32]byte
	if p.n == 16 {
		res16 := slhTl128Core(kPub, &wotspkADRS, tmp128[:p.wotsL])
		copy(out[0:16], res16[:])
	} else {
		out = slhTl256Core(kPub, &wotspkADRS, tmp256[:p.wotsL])
	}
	return out
}

func slhAsuraWOTSSign(p *slhParams, rkPub *[13][32]byte, m []byte, pkSeed16 *[16]byte, kSK *[64]byte, adrs *[32]byte, sigOut []byte) {
	var msgNibbles [67]uint32
	slhWOTSMsgNibbles(p, m, msgNibbles[:p.wotsL])

	skADRS := *adrs
	slhSetTypeAndClear(&skADRS, slhAdrsWOTSPRF)
	slhSetKeyPairAddress(&skADRS, slhGetKeyPairAddress(adrs))
	chainADRS := *adrs

	var adrs4, chAdrs4, sk4 [4][32]byte
	keys4 := [4][64]byte{*kSK, *kSK, *kSK, *kSK}
	starts := [4]uint32{0, 0, 0, 0}
	var steps [4]uint32

	i := 0
	for ; i+4 <= p.wotsL; i += 4 {
		for lane := 0; lane < 4; lane++ {
			adrs4[lane] = skADRS
			slhSetChainAddress(&adrs4[lane], uint32(i+lane))
			chAdrs4[lane] = chainADRS
			slhSetChainAddress(&chAdrs4[lane], uint32(i+lane))
			steps[lane] = msgNibbles[i+lane]
		}
		sk4 = areion.SoEM256x4(&keys4, &adrs4)
		slhAsuraWOTSChain4x(p, rkPub, &sk4, &chAdrs4, pkSeed16, &starts, &steps)
		for lane := 0; lane < 4; lane++ {
			copy(sigOut[(i+lane)*p.n:(i+lane+1)*p.n], sk4[lane][0:p.n])
		}
	}

	var sk, node [32]byte
	for ; i < p.wotsL; i++ {
		slhSetChainAddress(&skADRS, uint32(i))
		sk = areion.SoEM256(kSK, &skADRS)
		slhSetChainAddress(&chainADRS, uint32(i))
		node = slhAsuraWOTSChainSingle(p, rkPub, &sk, 0, int(msgNibbles[i]), pkSeed16, &chainADRS)
		copy(sigOut[i*p.n:(i+1)*p.n], node[0:p.n])
	}

	clear(keys4[:])
	clear(sk4[:])
	clear(sk[:])
	clear(node[:])
	clear(msgNibbles[:])
	runtime.KeepAlive(&keys4)
	runtime.KeepAlive(&sk4)
	runtime.KeepAlive(&sk)
	runtime.KeepAlive(&node)
	runtime.KeepAlive(&msgNibbles)
}

func slhAsuraWOTSPKFromSig(p *slhParams, rkPub *[13][32]byte, sig, m []byte, pkSeed16 *[16]byte, kPub *[64]byte, adrs *[32]byte) [32]byte {
	var msgNibbles [67]uint32
	slhWOTSMsgNibbles(p, m, msgNibbles[:p.wotsL])
	var tmp256 [67][32]byte
	var tmp128 [35][16]byte
	chainADRS := *adrs

	var chAdrs4, cur4 [4][32]byte
	var starts, steps [4]uint32

	i := 0
	for ; i+4 <= p.wotsL; i += 4 {
		for lane := 0; lane < 4; lane++ {
			clear(cur4[lane][:])
			copy(cur4[lane][0:p.n], sig[(i+lane)*p.n:(i+lane+1)*p.n])
			chAdrs4[lane] = chainADRS
			slhSetChainAddress(&chAdrs4[lane], uint32(i+lane))
			starts[lane] = msgNibbles[i+lane]
			steps[lane] = 15 - msgNibbles[i+lane]
		}
		slhAsuraWOTSChain4x(p, rkPub, &cur4, &chAdrs4, pkSeed16, &starts, &steps)
		for lane := 0; lane < 4; lane++ {
			if p.n == 16 {
				copy(tmp128[i+lane][:], cur4[lane][0:16])
			} else {
				tmp256[i+lane] = cur4[lane]
			}
		}
	}

	var sigNode [32]byte
	for ; i < p.wotsL; i++ {
		clear(sigNode[:])
		copy(sigNode[0:p.n], sig[i*p.n:(i+1)*p.n])
		slhSetChainAddress(&chainADRS, uint32(i))
		step := int(msgNibbles[i])
		end := slhAsuraWOTSChainSingle(p, rkPub, &sigNode, step, 15-step, pkSeed16, &chainADRS)
		if p.n == 16 {
			copy(tmp128[i][:], end[0:16])
		} else {
			tmp256[i] = end
		}
	}
	clear(cur4[:])
	clear(sigNode[:])
	runtime.KeepAlive(&cur4)
	runtime.KeepAlive(&sigNode)

	wotspkADRS := *adrs
	slhSetTypeAndClear(&wotspkADRS, slhAdrsWOTSPK)
	slhSetKeyPairAddress(&wotspkADRS, slhGetKeyPairAddress(adrs))
	var out [32]byte
	if p.n == 16 {
		res16 := slhTl128Core(kPub, &wotspkADRS, tmp128[:p.wotsL])
		copy(out[0:16], res16[:])
	} else {
		out = slhTl256Core(kPub, &wotspkADRS, tmp256[:p.wotsL])
	}
	return out
}

func slhAsuraXMSSNode(p *slhParams, ws *slhAsuraWorkspace, idx, z uint32, pkSeed16 *[16]byte, kPub, kSK *[64]byte, adrs *[32]byte) [32]byte {
	numLeaves := uint32(1) << z
	baseLeaf := idx * numLeaves
	nodes := &ws.base.nodes
	for l := uint32(0); l < numLeaves; l++ {
		leafADRS := *adrs
		slhSetTypeAndClear(&leafADRS, slhAdrsWOTSHash)
		slhSetKeyPairAddress(&leafADRS, baseLeaf+l)
		nodes[l] = slhAsuraWOTSPKGen(p, ws, pkSeed16, kPub, kSK, &leafADRS)
	}
	treeADRS := *adrs
	slhSetTypeAndClear(&treeADRS, slhAdrsTree)
	for h := uint32(1); h <= z; h++ {
		slhSetTreeHeight(&treeADRS, h)
		half := uint32(1) << (z - h)
		baseIdx := idx * half
		for i := uint32(0); i < half; i++ {
			slhSetTreeIndex(&treeADRS, baseIdx+i)
			nodes[i] = slhTreeHash(p, &nodes[2*i], &nodes[2*i+1], pkSeed16, kPub, &treeADRS)
		}
	}
	return nodes[0]
}

func slhAsuraXMSSSign(p *slhParams, ws *slhAsuraWorkspace, m *[32]byte, idx uint32, pkSeed16 *[16]byte, kPub, kSK *[64]byte, adrs *[32]byte, sigOut []byte) [32]byte {
	numLeaves := uint32(1) << uint32(p.hp)
	nodes := &ws.base.nodes
	for l := uint32(0); l < numLeaves; l++ {
		leafADRS := *adrs
		slhSetTypeAndClear(&leafADRS, slhAdrsWOTSHash)
		slhSetKeyPairAddress(&leafADRS, l)
		nodes[l] = slhAsuraWOTSPKGen(p, ws, pkSeed16, kPub, kSK, &leafADRS)
	}

	wotsADRS := *adrs
	slhSetTypeAndClear(&wotsADRS, slhAdrsWOTSHash)
	slhSetKeyPairAddress(&wotsADRS, idx)
	wotsSigBytes := p.wotsL * p.n
	slhAsuraWOTSSign(p, &ws.rkPub, m[0:p.n], pkSeed16, kSK, &wotsADRS, sigOut[0:wotsSigBytes])

	authOff := wotsSigBytes
	treeADRS := *adrs
	slhSetTypeAndClear(&treeADRS, slhAdrsTree)
	for h := uint32(0); h < uint32(p.hp); h++ {
		sib := (idx >> h) ^ 1
		copy(sigOut[authOff+int(h)*p.n:authOff+int(h+1)*p.n], nodes[sib][0:p.n])
		slhSetTreeHeight(&treeADRS, h+1)
		half := uint32(1) << (uint32(p.hp) - 1 - h)
		for i := uint32(0); i < half; i++ {
			slhSetTreeIndex(&treeADRS, i)
			nodes[i] = slhTreeHash(p, &nodes[2*i], &nodes[2*i+1], pkSeed16, kPub, &treeADRS)
		}
	}
	return nodes[0]
}

func slhAsuraXMSSPKFromSig(p *slhParams, rkPub *[13][32]byte, idx uint32, sig []byte, m *[32]byte, pkSeed16 *[16]byte, kPub *[64]byte, adrs *[32]byte) [32]byte {
	wotsADRS := *adrs
	slhSetTypeAndClear(&wotsADRS, slhAdrsWOTSHash)
	slhSetKeyPairAddress(&wotsADRS, idx)
	wotsSigBytes := p.wotsL * p.n
	node := slhAsuraWOTSPKFromSig(p, rkPub, sig[0:wotsSigBytes], m[0:p.n], pkSeed16, kPub, &wotsADRS)

	authOff := wotsSigBytes
	treeADRS := *adrs
	slhSetTypeAndClear(&treeADRS, slhAdrsTree)
	for k := uint32(0); k < uint32(p.hp); k++ {
		var authK [32]byte
		copy(authK[0:p.n], sig[authOff+int(k)*p.n:authOff+int(k+1)*p.n])
		slhSetTreeHeight(&treeADRS, k+1)
		slhSetTreeIndex(&treeADRS, idx>>(k+1))
		if ((idx >> k) & 1) == 0 {
			node = slhTreeHash(p, &node, &authK, pkSeed16, kPub, &treeADRS)
		} else {
			node = slhTreeHash(p, &authK, &node, pkSeed16, kPub, &treeADRS)
		}
	}
	return node
}

func slhAsuraFORSSign(p *slhParams, ws *slhAsuraWorkspace, md []byte, pkSeed16 *[16]byte, kPub, kSK *[64]byte, adrs *[32]byte, sigOut []byte) [32]byte {
	var indices [35]uint32
	slhBase2b(md, p.a, indices[:p.k])

	roots256 := &ws.base.roots256
	roots128 := &ws.base.roots128
	clear(roots256[:])
	clear(roots128[:])
	numLeaves := uint32(1) << uint32(p.a)

	var stackNode [16][32]byte
	var stackH [16]uint32
	var node [32]byte

	keys4 := [4][64]byte{*kSK, *kSK, *kSK, *kSK}
	var skAdrs4, sk4, in4, enc4 [4][32]byte
	var tweaks4 [4][16]byte
	if p.n == 16 {
		for lane := 0; lane < 4; lane++ {
			copy(in4[lane][16:32], pkSeed16[:])
		}
	}

	for i := 0; i < p.k; i++ {
		treeOffset := uint32(i) << uint32(p.a)
		idx := indices[i]
		sigTreeOff := i * (p.a + 1) * p.n
		authOff := sigTreeOff + p.n
		top := 0

		skADRS := *adrs
		slhSetTypeAndClear(&skADRS, slhAdrsFORSPRF)
		slhSetKeyPairAddress(&skADRS, slhGetKeyPairAddress(adrs))
		slhSetTreeHeight(&skADRS, 0)

		treeADRS := *adrs
		slhSetTypeAndClear(&treeADRS, slhAdrsFORSTree)
		slhSetKeyPairAddress(&treeADRS, slhGetKeyPairAddress(adrs))

		for lBase := uint32(0); lBase < numLeaves; lBase += 4 {
			slhSetTreeHeight(&treeADRS, 0)
			for lane := uint32(0); lane < 4; lane++ {
				l := lBase + lane
				skAdrs4[lane] = skADRS
				slhSetTreeIndex(&skAdrs4[lane], treeOffset+l)
				slhSetTreeIndex(&treeADRS, treeOffset+l)
				tweaks4[lane] = SLHCompactADRS(&treeADRS)
			}
			sk4 = areion.SoEM256x4(&keys4, &skAdrs4)
			for lane := uint32(0); lane < 4; lane++ {
				if lBase+lane == idx {
					copy(sigOut[sigTreeOff:sigTreeOff+p.n], sk4[lane][0:p.n])
				}
				if p.n == 16 {
					copy(in4[lane][0:16], sk4[lane][0:16])
				} else {
					in4[lane] = sk4[lane]
				}
			}
			areion.AsuraEncryptx4RK(&ws.rkPub, &enc4, &in4, &tweaks4)
			for lane := uint32(0); lane < 4; lane++ {
				l := lBase + lane
				h := uint32(0)
				j := l

				clear(node[:])
				if p.n == 16 {
					xor16((*[16]byte)(node[0:16]), (*[16]byte)(enc4[lane][0:16]), (*[16]byte)(sk4[lane][0:16]))
				} else {
					xor32(&node, &enc4[lane], &sk4[lane])
				}

				if j == (idx ^ 1) {
					copy(sigOut[authOff:authOff+p.n], node[0:p.n])
				}
				for top > 0 && stackH[top-1] == h {
					top--
					h++
					j >>= 1
					slhSetTreeHeight(&treeADRS, h)
					slhSetTreeIndex(&treeADRS, (uint32(i)<<(uint32(p.a)-h))+j)
					node = slhTreeHash(p, &stackNode[top], &node, pkSeed16, kPub, &treeADRS)
					if h < uint32(p.a) && j == ((idx>>h)^1) {
						copy(sigOut[authOff+int(h)*p.n:authOff+int(h+1)*p.n], node[0:p.n])
					}
				}
				stackNode[top] = node
				stackH[top] = h
				top++
			}
		}
		if p.n == 16 {
			copy(roots128[i][:], stackNode[0][0:16])
		} else {
			roots256[i] = stackNode[0]
		}
	}

	clear(stackNode[:])
	clear(stackH[:])
	clear(node[:])
	clear(indices[:])
	clear(keys4[:])
	clear(sk4[:])
	clear(in4[:])
	clear(enc4[:])
	clear(tweaks4[:])
	runtime.KeepAlive(&stackNode)
	runtime.KeepAlive(&stackH)
	runtime.KeepAlive(&node)
	runtime.KeepAlive(&indices)
	runtime.KeepAlive(&keys4)
	runtime.KeepAlive(&sk4)
	runtime.KeepAlive(&in4)
	runtime.KeepAlive(&enc4)
	runtime.KeepAlive(&tweaks4)

	forspkADRS := *adrs
	slhSetTypeAndClear(&forspkADRS, slhAdrsFORSRoots)
	slhSetKeyPairAddress(&forspkADRS, slhGetKeyPairAddress(adrs))
	var out [32]byte
	if p.n == 16 {
		res16 := slhTl128Core(kPub, &forspkADRS, roots128[:p.k])
		copy(out[0:16], res16[:])
	} else {
		out = slhTl256Core(kPub, &forspkADRS, roots256[:p.k])
	}
	return out
}

func slhAsuraFORSPKFromSig(p *slhParams, rkPub *[13][32]byte, sig, md []byte, pkSeed16 *[16]byte, kPub *[64]byte, adrs *[32]byte) [32]byte {
	var indices [35]uint32
	slhBase2b(md, p.a, indices[:p.k])

	var roots256 [35][32]byte
	var roots128 [35][16]byte
	treeADRS := *adrs
	slhSetTypeAndClear(&treeADRS, slhAdrsFORSTree)
	slhSetKeyPairAddress(&treeADRS, slhGetKeyPairAddress(adrs))

	for i := 0; i < p.k; i++ {
		treeOffset := uint32(i) << uint32(p.a)
		idx := indices[i]
		sigTreeOff := i * (p.a + 1) * p.n

		var sk, node [32]byte
		copy(sk[0:p.n], sig[sigTreeOff:sigTreeOff+p.n])
		slhSetTreeHeight(&treeADRS, 0)
		slhSetTreeIndex(&treeADRS, treeOffset+idx)
		if p.n == 16 {
			var m16 [16]byte
			copy(m16[:], sk[0:16])
			f16 := slhFAsura128RK(rkPub, pkSeed16, &treeADRS, &m16)
			copy(node[0:16], f16[:])
		} else {
			node = slhFAsura256RK(rkPub, &treeADRS, &sk)
		}

		authOff := sigTreeOff + p.n
		for h := uint32(0); h < uint32(p.a); h++ {
			var authH [32]byte
			copy(authH[0:p.n], sig[authOff+int(h)*p.n:authOff+int(h+1)*p.n])
			slhSetTreeHeight(&treeADRS, h+1)
			slhSetTreeIndex(&treeADRS, (treeOffset+idx)>>(h+1))
			if ((idx >> h) & 1) == 0 {
				node = slhTreeHash(p, &node, &authH, pkSeed16, kPub, &treeADRS)
			} else {
				node = slhTreeHash(p, &authH, &node, pkSeed16, kPub, &treeADRS)
			}
		}
		if p.n == 16 {
			copy(roots128[i][:], node[0:16])
		} else {
			roots256[i] = node
		}
	}

	forspkADRS := *adrs
	slhSetTypeAndClear(&forspkADRS, slhAdrsFORSRoots)
	slhSetKeyPairAddress(&forspkADRS, slhGetKeyPairAddress(adrs))
	var out [32]byte
	if p.n == 16 {
		res16 := slhTl128Core(kPub, &forspkADRS, roots128[:p.k])
		copy(out[0:16], res16[:])
	} else {
		out = slhTl256Core(kPub, &forspkADRS, roots256[:p.k])
	}
	return out
}

//go:noinline
func slhAsuraKeygenCoreBody(p *slhParams, seed, pk, sk []byte) {
	ws := allocWorkspace[slhAsuraWorkspace]()
	skSeed := seed[0:p.n]
	skPRF := seed[p.n : 2*p.n]
	pkSeed := seed[2*p.n : 3*p.n]

	var pkSeed16, skSeed16 [16]byte
	var pkSeed32, skSeed32 [32]byte
	var kPub, kSK [64]byte
	if p.n == 16 {
		copy(pkSeed16[:], pkSeed)
		copy(skSeed16[:], skSeed)
		slhExpandSeed128Body(&kPub, &kSK, &pkSeed16, &skSeed16)
		asuraPadKey128(&pkSeed32, &pkSeed16)
	} else {
		copy(pkSeed32[:], pkSeed)
		copy(skSeed32[:], skSeed)
		slhExpandSeed256Body(&kPub, &kSK, &pkSeed32, &skSeed32)
	}
	areion.AsuraExpandKey(&ws.rkPub, &pkSeed32)

	var adrs [32]byte
	slhSetLayerAddress(&adrs, uint32(p.d-1))
	root := slhAsuraXMSSNode(p, ws, 0, uint32(p.hp), &pkSeed16, &kPub, &kSK, &adrs)

	copy(pk[0:p.n], pkSeed)
	copy(pk[p.n:2*p.n], root[0:p.n])

	copy(sk[0:p.n], skSeed)
	copy(sk[p.n:2*p.n], skPRF)
	copy(sk[2*p.n:3*p.n], pkSeed)
	copy(sk[3*p.n:4*p.n], root[0:p.n])

	*ws = slhAsuraWorkspace{}
	clear(skSeed16[:])
	clear(skSeed32[:])
	clear(kSK[:])
	runtime.KeepAlive(ws)
	runtime.KeepAlive(&skSeed16)
	runtime.KeepAlive(&skSeed32)
	runtime.KeepAlive(&kSK)
}

func slhAsuraKeygenCore(p *slhParams, seed, pk, sk []byte) {
	preGrowSoftwareStack()
	slhAsuraKeygenCoreBody(p, seed, pk, sk)
	wipeSoftwareStack()
	clobberScratchGPRs()
}

//go:noinline
func slhAsuraSignCoreBody(p *slhParams, sk, msg, optRand, sigOut []byte) {
	ws := allocWorkspace[slhAsuraWorkspace]()
	skSeed := sk[0:p.n]
	skPRF := sk[p.n : 2*p.n]
	pkSeed := sk[2*p.n : 3*p.n]
	pkRoot := sk[3*p.n : 4*p.n]

	var pkSeed16, skSeed16 [16]byte
	var pkSeed32, skSeed32 [32]byte
	var kPub, kSK [64]byte
	if p.n == 16 {
		copy(pkSeed16[:], pkSeed)
		copy(skSeed16[:], skSeed)
		slhExpandSeed128Body(&kPub, &kSK, &pkSeed16, &skSeed16)
		asuraPadKey128(&pkSeed32, &pkSeed16)
	} else {
		copy(pkSeed32[:], pkSeed)
		copy(skSeed32[:], skSeed)
		slhExpandSeed256Body(&kPub, &kSK, &pkSeed32, &skSeed32)
	}
	areion.AsuraExpandKey(&ws.rkPub, &pkSeed32)

	var optLocal [32]byte
	if optRand != nil {
		copy(optLocal[0:p.n], optRand[0:p.n])
	} else {
		copy(optLocal[0:p.n], pkSeed)
	}

	r := sigOut[0:p.n]
	slhPRFMsg(p, skPRF, optLocal[0:p.n], msg, r)

	var digest [64]byte
	slhHMsg(p, r, pkSeed, pkRoot, &kPub, msg, digest[0:p.mBytes])
	md, idxTree, idxLeaf := slhSplitDigest(p, digest[0:p.mBytes])

	var adrs [32]byte
	slhSetTreeAddress(&adrs, idxTree)
	slhSetTypeAndClear(&adrs, slhAdrsFORSTree)
	slhSetKeyPairAddress(&adrs, idxLeaf)

	forsBytes := p.k * (p.a + 1) * p.n
	root := slhAsuraFORSSign(p, ws, md, &pkSeed16, &kPub, &kSK, &adrs, sigOut[p.n:p.n+forsBytes])

	xmssBytes := (p.wotsL + p.hp) * p.n
	htOff := p.n + forsBytes
	for layer := 0; layer < p.d; layer++ {
		slhSetLayerAddress(&adrs, uint32(layer))
		slhSetTreeAddress(&adrs, idxTree)
		root = slhAsuraXMSSSign(p, ws, &root, idxLeaf, &pkSeed16, &kPub, &kSK, &adrs, sigOut[htOff+layer*xmssBytes:htOff+(layer+1)*xmssBytes])
		idxLeaf = uint32(idxTree & ((uint64(1) << p.hp) - 1))
		idxTree >>= p.hp
	}

	*ws = slhAsuraWorkspace{}
	clear(skSeed16[:])
	clear(skSeed32[:])
	clear(kSK[:])
	clear(optLocal[:])
	clear(digest[:])
	clear(root[:])
	runtime.KeepAlive(ws)
	runtime.KeepAlive(&skSeed16)
	runtime.KeepAlive(&skSeed32)
	runtime.KeepAlive(&kSK)
	runtime.KeepAlive(&optLocal)
	runtime.KeepAlive(&digest)
	runtime.KeepAlive(&root)
}

func slhAsuraSignCore(p *slhParams, sk, msg, optRand, sigOut []byte) {
	preGrowSoftwareStack()
	slhAsuraSignCoreBody(p, sk, msg, optRand, sigOut)
	wipeSoftwareStack()
	clobberScratchGPRs()
}

//go:noinline
func slhAsuraVerifyCoreBody(p *slhParams, pk, msg, sig []byte) bool {
	var rkPub [13][32]byte
	pkSeed := pk[0:p.n]
	pkRoot := pk[p.n : 2*p.n]

	var pkSeed16 [16]byte
	var pkSeed32 [32]byte
	var kPub [64]byte
	if p.n == 16 {
		copy(pkSeed16[:], pkSeed)
		slhExpandSeed128Body(&kPub, nil, &pkSeed16, nil)
		asuraPadKey128(&pkSeed32, &pkSeed16)
	} else {
		copy(pkSeed32[:], pkSeed)
		slhExpandSeed256Body(&kPub, nil, &pkSeed32, nil)
	}
	areion.AsuraExpandKey(&rkPub, &pkSeed32)

	r := sig[0:p.n]
	var digest [64]byte
	slhHMsg(p, r, pkSeed, pkRoot, &kPub, msg, digest[0:p.mBytes])
	md, idxTree, idxLeaf := slhSplitDigest(p, digest[0:p.mBytes])

	var adrs [32]byte
	slhSetTreeAddress(&adrs, idxTree)
	slhSetTypeAndClear(&adrs, slhAdrsFORSTree)
	slhSetKeyPairAddress(&adrs, idxLeaf)

	forsBytes := p.k * (p.a + 1) * p.n
	node := slhAsuraFORSPKFromSig(p, &rkPub, sig[p.n:p.n+forsBytes], md, &pkSeed16, &kPub, &adrs)

	xmssBytes := (p.wotsL + p.hp) * p.n
	htOff := p.n + forsBytes
	for layer := 0; layer < p.d; layer++ {
		slhSetLayerAddress(&adrs, uint32(layer))
		slhSetTreeAddress(&adrs, idxTree)
		node = slhAsuraXMSSPKFromSig(p, &rkPub, idxLeaf, sig[htOff+layer*xmssBytes:htOff+(layer+1)*xmssBytes], &node, &pkSeed16, &kPub, &adrs)
		idxLeaf = uint32(idxTree & ((uint64(1) << p.hp) - 1))
		idxTree >>= p.hp
	}

	ok := subtle.ConstantTimeCompare(node[0:p.n], pkRoot) == 1
	clear(rkPub[:])
	clear(pkSeed16[:])
	clear(pkSeed32[:])
	clear(kPub[:])
	clear(digest[:])
	clear(node[:])
	runtime.KeepAlive(&rkPub)
	runtime.KeepAlive(&pkSeed16)
	runtime.KeepAlive(&pkSeed32)
	runtime.KeepAlive(&kPub)
	runtime.KeepAlive(&digest)
	runtime.KeepAlive(&node)
	return ok
}

func slhAsuraVerifyCore(p *slhParams, pk, msg, sig []byte) bool {
	preGrowSoftwareStack()
	ok := slhAsuraVerifyCoreBody(p, pk, msg, sig)
	wipeSoftwareStack()
	clobberScratchGPRs()
	return ok
}

// SLHDSAAsuraKeygen128f generates an SLH-DSA-ASURA-128f keypair from a 48-byte seed.
func SLHDSAAsuraKeygen128f(seed *[48]byte) (pk [32]byte, sk [64]byte) {
	slhAsuraKeygenCore(&slhParams128f, seed[:], pk[:], sk[:])
	return pk, sk
}

// SLHDSAAsuraSign128f signs msg under an SLH-DSA-ASURA-128f secret key.
func SLHDSAAsuraSign128f(sk *[64]byte, msg []byte, optRand *[16]byte) (sig [17088]byte) {
	var opt []byte
	if optRand != nil {
		opt = optRand[:]
	}
	slhAsuraSignCore(&slhParams128f, sk[:], msg, opt, sig[:])
	return sig
}

// SLHDSAAsuraVerify128f verifies an SLH-DSA-ASURA-128f signature.
func SLHDSAAsuraVerify128f(pk *[32]byte, msg []byte, sig *[17088]byte) bool {
	return slhAsuraVerifyCore(&slhParams128f, pk[:], msg, sig[:])
}

// SLHDSAAsuraKeygen128s generates an SLH-DSA-ASURA-128s keypair from a 48-byte seed.
func SLHDSAAsuraKeygen128s(seed *[48]byte) (pk [32]byte, sk [64]byte) {
	slhAsuraKeygenCore(&slhParams128s, seed[:], pk[:], sk[:])
	return pk, sk
}

// SLHDSAAsuraSign128s signs msg under an SLH-DSA-ASURA-128s secret key.
func SLHDSAAsuraSign128s(sk *[64]byte, msg []byte, optRand *[16]byte) (sig [7856]byte) {
	var opt []byte
	if optRand != nil {
		opt = optRand[:]
	}
	slhAsuraSignCore(&slhParams128s, sk[:], msg, opt, sig[:])
	return sig
}

// SLHDSAAsuraVerify128s verifies an SLH-DSA-ASURA-128s signature.
func SLHDSAAsuraVerify128s(pk *[32]byte, msg []byte, sig *[7856]byte) bool {
	return slhAsuraVerifyCore(&slhParams128s, pk[:], msg, sig[:])
}

// SLHDSAAsuraKeygen256f generates an SLH-DSA-ASURA-256f keypair from a 96-byte seed.
func SLHDSAAsuraKeygen256f(seed *[96]byte) (pk [64]byte, sk [128]byte) {
	slhAsuraKeygenCore(&slhParams256f, seed[:], pk[:], sk[:])
	return pk, sk
}

// SLHDSAAsuraSign256f signs msg under an SLH-DSA-ASURA-256f secret key.
func SLHDSAAsuraSign256f(sk *[128]byte, msg []byte, optRand *[32]byte) (sig [49856]byte) {
	var opt []byte
	if optRand != nil {
		opt = optRand[:]
	}
	slhAsuraSignCore(&slhParams256f, sk[:], msg, opt, sig[:])
	return sig
}

// SLHDSAAsuraVerify256f verifies an SLH-DSA-ASURA-256f signature.
func SLHDSAAsuraVerify256f(pk *[64]byte, msg []byte, sig *[49856]byte) bool {
	return slhAsuraVerifyCore(&slhParams256f, pk[:], msg, sig[:])
}

// SLHDSAAsuraKeygen256s generates an SLH-DSA-ASURA-256s keypair from a 96-byte seed.
func SLHDSAAsuraKeygen256s(seed *[96]byte) (pk [64]byte, sk [128]byte) {
	slhAsuraKeygenCore(&slhParams256s, seed[:], pk[:], sk[:])
	return pk, sk
}

// SLHDSAAsuraSign256s signs msg under an SLH-DSA-ASURA-256s secret key.
func SLHDSAAsuraSign256s(sk *[128]byte, msg []byte, optRand *[32]byte) (sig [29792]byte) {
	var opt []byte
	if optRand != nil {
		opt = optRand[:]
	}
	slhAsuraSignCore(&slhParams256s, sk[:], msg, opt, sig[:])
	return sig
}

// SLHDSAAsuraVerify256s verifies an SLH-DSA-ASURA-256s signature.
func SLHDSAAsuraVerify256s(pk *[64]byte, msg []byte, sig *[29792]byte) bool {
	return slhAsuraVerifyCore(&slhParams256s, pk[:], msg, sig[:])
}

// ============================================================================
// 4. Track 3: Wide-Block ASURA-SIV AEAD & HPKE-ASURA
// ============================================================================

var (
	asuraSIVInitTweaks4 = [4][16]byte{
		{'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'I', 'N', 'I', 'T', '-', '0', '0'},
		{'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'I', 'N', 'I', 'T', '-', '0', '1'},
		{'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'I', 'N', 'I', 'T', '-', '0', '2'},
		{'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'I', 'N', 'I', 'T', '-', '0', '3'},
	}
	asuraSIVDomADFull    = [8]byte{'A', 'S', 'U', 'R', 'A', '-', 'A', 'D'}
	asuraSIVDomADPad     = [8]byte{'A', 'S', 'U', 'R', 'A', '-', 'A', 'P'}
	asuraSIVDomPTFull    = [8]byte{'A', 'S', 'U', 'R', 'A', '-', 'P', 'T'}
	asuraSIVDomPTPad     = [8]byte{'A', 'S', 'U', 'R', 'A', '-', 'P', 'P'}
	asuraSIVTweakLenBlk5 = [16]byte{'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'L', 'E', 'N', 'B', 'L', 'K', '5'}
	asuraSIVTweakFinal06 = [16]byte{'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'F', 'I', 'N', 'A', 'L', '0', '6'}
	asuraSIVTweakKDFSt1  = [16]byte{'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'K', 'D', 'F', '-', 'S', 'T', '1'}
	asuraSIVTweakTailKS3 = [16]byte{'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'T', 'A', 'I', 'L', 'K', 'S', '3'}
	asuraSIVSubTweaks4   = [4][16]byte{
		{'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'S', 'U', 'B', 'K', 'E', 'Y', '0'},
		{'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'S', 'U', 'B', 'T', 'W', 'K', '1'},
		{'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'X', 'E', 'X', 'M', 'S', 'K', '2'},
		{'A', 'S', 'U', 'R', 'A', 'S', 'I', 'V', '-', 'T', 'A', 'I', 'L', 'K', 'S', '3'},
	}
)

func gf256PolyStep2(w0, w1, w2, w3 uint64) (uint64, uint64, uint64, uint64) {
	top := w3 >> 63
	n3 := (w3 << 1) | (w2 >> 63)
	n2 := (w2 << 1) | (w1 >> 63)
	n1 := (w1 << 1) | (w0 >> 63)
	n0 := (w0 << 1) ^ ((uint64(0) - top) & 0x425)
	return n0, n1, n2, n3
}

func gf256PolyMul2(w *[4]uint64) {
	w[0], w[1], w[2], w[3] = gf256PolyStep2(w[0], w[1], w[2], w[3])
}

func gf256PolyEnsureNonzero(w *[4]uint64) {
	z := w[0] | w[1] | w[2] | w[3]
	isZero := ((z | (uint64(0) - z)) >> 63) ^ 1
	w[0] |= isZero
}

type asuraSIVTagScratch struct {
	rkMac    [13][32]byte
	kMac     [32]byte
	initIn4  [4][32]byte
	initOut4 [4][32]byte
	in4      [4][32]byte
	mac4     [4][32]byte
	tweaks4  [4][16]byte
	inBlk    [32]byte
	macBlk   [32]byte
	tweak    [16]byte
	lenIn    [32]byte
	lenMask  [32]byte
	preTag   [32]byte
	acc      [4]uint64
	deltaAD  [4]uint64
	deltaPT  [4]uint64
	finMask  [4]uint64
}

func asuraSIVAbsorb(sc *asuraSIVTagScratch, data []byte, delta *[4]uint64, domFull64, domPad64 uint64) {
	if len(data) == 0 {
		return
	}
	blkIdx := uint64(0)
	off := 0
	if len(data) >= 128 {
		binary.LittleEndian.PutUint64(sc.tweaks4[0][8:16], domFull64)
		binary.LittleEndian.PutUint64(sc.tweaks4[1][8:16], domFull64)
		binary.LittleEndian.PutUint64(sc.tweaks4[2][8:16], domFull64)
		binary.LittleEndian.PutUint64(sc.tweaks4[3][8:16], domFull64)
	}

	d0, d1, d2, d3 := delta[0], delta[1], delta[2], delta[3]
	a0, a1, a2, a3 := sc.acc[0], sc.acc[1], sc.acc[2], sc.acc[3]

	for off+128 <= len(data) {
		blk := data[off : off+128 : off+128]

		d0, d1, d2, d3 = gf256PolyStep2(d0, d1, d2, d3)
		binary.LittleEndian.PutUint64(sc.in4[0][0:8], binary.LittleEndian.Uint64(blk[0:8])^d0)
		binary.LittleEndian.PutUint64(sc.in4[0][8:16], binary.LittleEndian.Uint64(blk[8:16])^d1)
		binary.LittleEndian.PutUint64(sc.in4[0][16:24], binary.LittleEndian.Uint64(blk[16:24])^d2)
		binary.LittleEndian.PutUint64(sc.in4[0][24:32], binary.LittleEndian.Uint64(blk[24:32])^d3)
		binary.LittleEndian.PutUint64(sc.tweaks4[0][0:8], blkIdx)

		d0, d1, d2, d3 = gf256PolyStep2(d0, d1, d2, d3)
		binary.LittleEndian.PutUint64(sc.in4[1][0:8], binary.LittleEndian.Uint64(blk[32:40])^d0)
		binary.LittleEndian.PutUint64(sc.in4[1][8:16], binary.LittleEndian.Uint64(blk[40:48])^d1)
		binary.LittleEndian.PutUint64(sc.in4[1][16:24], binary.LittleEndian.Uint64(blk[48:56])^d2)
		binary.LittleEndian.PutUint64(sc.in4[1][24:32], binary.LittleEndian.Uint64(blk[56:64])^d3)
		binary.LittleEndian.PutUint64(sc.tweaks4[1][0:8], blkIdx+1)

		d0, d1, d2, d3 = gf256PolyStep2(d0, d1, d2, d3)
		binary.LittleEndian.PutUint64(sc.in4[2][0:8], binary.LittleEndian.Uint64(blk[64:72])^d0)
		binary.LittleEndian.PutUint64(sc.in4[2][8:16], binary.LittleEndian.Uint64(blk[72:80])^d1)
		binary.LittleEndian.PutUint64(sc.in4[2][16:24], binary.LittleEndian.Uint64(blk[80:88])^d2)
		binary.LittleEndian.PutUint64(sc.in4[2][24:32], binary.LittleEndian.Uint64(blk[88:96])^d3)
		binary.LittleEndian.PutUint64(sc.tweaks4[2][0:8], blkIdx+2)

		d0, d1, d2, d3 = gf256PolyStep2(d0, d1, d2, d3)
		binary.LittleEndian.PutUint64(sc.in4[3][0:8], binary.LittleEndian.Uint64(blk[96:104])^d0)
		binary.LittleEndian.PutUint64(sc.in4[3][8:16], binary.LittleEndian.Uint64(blk[104:112])^d1)
		binary.LittleEndian.PutUint64(sc.in4[3][16:24], binary.LittleEndian.Uint64(blk[112:120])^d2)
		binary.LittleEndian.PutUint64(sc.in4[3][24:32], binary.LittleEndian.Uint64(blk[120:128])^d3)
		binary.LittleEndian.PutUint64(sc.tweaks4[3][0:8], blkIdx+3)

		areion.AsuraEncryptx4RK(&sc.rkMac, &sc.mac4, &sc.in4, &sc.tweaks4)

		a0, a1, a2, a3 = gf256PolyStep2(a0, a1, a2, a3)
		a0 ^= binary.LittleEndian.Uint64(sc.mac4[0][0:8]) ^ binary.LittleEndian.Uint64(sc.in4[0][0:8])
		a1 ^= binary.LittleEndian.Uint64(sc.mac4[0][8:16]) ^ binary.LittleEndian.Uint64(sc.in4[0][8:16])
		a2 ^= binary.LittleEndian.Uint64(sc.mac4[0][16:24]) ^ binary.LittleEndian.Uint64(sc.in4[0][16:24])
		a3 ^= binary.LittleEndian.Uint64(sc.mac4[0][24:32]) ^ binary.LittleEndian.Uint64(sc.in4[0][24:32])

		a0, a1, a2, a3 = gf256PolyStep2(a0, a1, a2, a3)
		a0 ^= binary.LittleEndian.Uint64(sc.mac4[1][0:8]) ^ binary.LittleEndian.Uint64(sc.in4[1][0:8])
		a1 ^= binary.LittleEndian.Uint64(sc.mac4[1][8:16]) ^ binary.LittleEndian.Uint64(sc.in4[1][8:16])
		a2 ^= binary.LittleEndian.Uint64(sc.mac4[1][16:24]) ^ binary.LittleEndian.Uint64(sc.in4[1][16:24])
		a3 ^= binary.LittleEndian.Uint64(sc.mac4[1][24:32]) ^ binary.LittleEndian.Uint64(sc.in4[1][24:32])

		a0, a1, a2, a3 = gf256PolyStep2(a0, a1, a2, a3)
		a0 ^= binary.LittleEndian.Uint64(sc.mac4[2][0:8]) ^ binary.LittleEndian.Uint64(sc.in4[2][0:8])
		a1 ^= binary.LittleEndian.Uint64(sc.mac4[2][8:16]) ^ binary.LittleEndian.Uint64(sc.in4[2][8:16])
		a2 ^= binary.LittleEndian.Uint64(sc.mac4[2][16:24]) ^ binary.LittleEndian.Uint64(sc.in4[2][16:24])
		a3 ^= binary.LittleEndian.Uint64(sc.mac4[2][24:32]) ^ binary.LittleEndian.Uint64(sc.in4[2][24:32])

		a0, a1, a2, a3 = gf256PolyStep2(a0, a1, a2, a3)
		a0 ^= binary.LittleEndian.Uint64(sc.mac4[3][0:8]) ^ binary.LittleEndian.Uint64(sc.in4[3][0:8])
		a1 ^= binary.LittleEndian.Uint64(sc.mac4[3][8:16]) ^ binary.LittleEndian.Uint64(sc.in4[3][8:16])
		a2 ^= binary.LittleEndian.Uint64(sc.mac4[3][16:24]) ^ binary.LittleEndian.Uint64(sc.in4[3][16:24])
		a3 ^= binary.LittleEndian.Uint64(sc.mac4[3][24:32]) ^ binary.LittleEndian.Uint64(sc.in4[3][24:32])

		blkIdx += 4
		off += 128
	}

	for off < len(data) {
		sc.inBlk = [32]byte{}
		rem := len(data) - off
		if rem > 32 {
			rem = 32
		}
		copy(sc.inBlk[:rem], data[off:off+rem])
		d0, d1, d2, d3 = gf256PolyStep2(d0, d1, d2, d3)
		dom64 := domFull64
		if rem < 32 {
			sc.inBlk[rem] = 0x80
			d0, d1, d2, d3 = gf256PolyStep2(d0, d1, d2, d3)
			dom64 = domPad64
		}
		binary.LittleEndian.PutUint64(sc.inBlk[0:8], binary.LittleEndian.Uint64(sc.inBlk[0:8])^d0)
		binary.LittleEndian.PutUint64(sc.inBlk[8:16], binary.LittleEndian.Uint64(sc.inBlk[8:16])^d1)
		binary.LittleEndian.PutUint64(sc.inBlk[16:24], binary.LittleEndian.Uint64(sc.inBlk[16:24])^d2)
		binary.LittleEndian.PutUint64(sc.inBlk[24:32], binary.LittleEndian.Uint64(sc.inBlk[24:32])^d3)
		binary.LittleEndian.PutUint64(sc.tweak[0:8], blkIdx)
		binary.LittleEndian.PutUint64(sc.tweak[8:16], dom64)
		areion.AsuraEncryptRK(&sc.rkMac, &sc.macBlk, &sc.inBlk, &sc.tweak)
		a0, a1, a2, a3 = gf256PolyStep2(a0, a1, a2, a3)
		a0 ^= binary.LittleEndian.Uint64(sc.macBlk[0:8]) ^ binary.LittleEndian.Uint64(sc.inBlk[0:8])
		a1 ^= binary.LittleEndian.Uint64(sc.macBlk[8:16]) ^ binary.LittleEndian.Uint64(sc.inBlk[8:16])
		a2 ^= binary.LittleEndian.Uint64(sc.macBlk[16:24]) ^ binary.LittleEndian.Uint64(sc.inBlk[16:24])
		a3 ^= binary.LittleEndian.Uint64(sc.macBlk[24:32]) ^ binary.LittleEndian.Uint64(sc.inBlk[24:32])
		blkIdx++
		off += rem
	}

	delta[0], delta[1], delta[2], delta[3] = d0, d1, d2, d3
	sc.acc[0], sc.acc[1], sc.acc[2], sc.acc[3] = a0, a1, a2, a3
}

func asuraSIVComputeTag(key *[64]byte, nonce *[32]byte, ad, plaintext []byte) [32]byte {
	var sc asuraSIVTagScratch
	copy(sc.kMac[:], key[0:32])
	areion.AsuraExpandKey(&sc.rkMac, &sc.kMac)

	sc.initIn4 = [4][32]byte{*nonce, *nonce, *nonce, *nonce}
	areion.AsuraEncryptx4RK(&sc.rkMac, &sc.initOut4, &sc.initIn4, &asuraSIVInitTweaks4)
	for lane := 0; lane < 4; lane++ {
		xor32(&sc.initOut4[lane], &sc.initOut4[lane], nonce)
	}

	for k := 0; k < 4; k++ {
		sc.acc[k] = binary.LittleEndian.Uint64(sc.initOut4[0][8*k : 8*(k+1)])
		sc.deltaAD[k] = binary.LittleEndian.Uint64(sc.initOut4[1][8*k : 8*(k+1)])
		sc.deltaPT[k] = binary.LittleEndian.Uint64(sc.initOut4[2][8*k : 8*(k+1)])
		sc.finMask[k] = binary.LittleEndian.Uint64(sc.initOut4[3][8*k : 8*(k+1)])
	}
	gf256PolyEnsureNonzero(&sc.deltaAD)
	gf256PolyEnsureNonzero(&sc.deltaPT)

	asuraSIVAbsorb(
		&sc, ad, &sc.deltaAD,
		binary.LittleEndian.Uint64(asuraSIVDomADFull[:]),
		binary.LittleEndian.Uint64(asuraSIVDomADPad[:]),
	)
	asuraSIVAbsorb(
		&sc, plaintext, &sc.deltaPT,
		binary.LittleEndian.Uint64(asuraSIVDomPTFull[:]),
		binary.LittleEndian.Uint64(asuraSIVDomPTPad[:]),
	)

	var tag [32]byte
	binary.LittleEndian.PutUint64(sc.lenIn[0:8], uint64(len(ad)))
	binary.LittleEndian.PutUint64(sc.lenIn[8:16], uint64(len(plaintext)))
	areion.AsuraEncryptRK(&sc.rkMac, &sc.lenMask, &sc.lenIn, &asuraSIVTweakLenBlk5)
	xor32(&sc.lenMask, &sc.lenMask, &sc.lenIn)

	binary.LittleEndian.PutUint64(sc.preTag[0:8], sc.acc[0]^sc.finMask[0]^binary.LittleEndian.Uint64(sc.lenMask[0:8]))
	binary.LittleEndian.PutUint64(sc.preTag[8:16], sc.acc[1]^sc.finMask[1]^binary.LittleEndian.Uint64(sc.lenMask[8:16]))
	binary.LittleEndian.PutUint64(sc.preTag[16:24], sc.acc[2]^sc.finMask[2]^binary.LittleEndian.Uint64(sc.lenMask[16:24]))
	binary.LittleEndian.PutUint64(sc.preTag[24:32], sc.acc[3]^sc.finMask[3]^binary.LittleEndian.Uint64(sc.lenMask[24:32]))

	areion.AsuraEncryptRK(&sc.rkMac, &tag, &sc.preTag, &asuraSIVTweakFinal06)
	xor32(&tag, &tag, &sc.preTag)

	sc = asuraSIVTagScratch{}
	runtime.KeepAlive(&sc)
	return tag
}

type asuraSIVTransformScratch struct {
	rtkMsg    [13][32]byte
	kEnc      [32]byte
	fTag      [32]byte
	mSeed     [32]byte
	tailKeyst [32]byte
	kMsg      [32]byte
	msgTweak  [16]byte
	inBlk     [32]byte
	outBlk    [32]byte
	subIn4    [4][32]byte
	sub4      [4][32]byte
	in4       [4][32]byte
	out4      [4][32]byte
	lWords    [4]uint64
	lWords4   [4][4]uint64
}

func asuraSIVTransformPayload(key *[64]byte, nonce, tag *[32]byte, dst, src []byte, decrypt bool) {
	var sc asuraSIVTransformScratch
	copy(sc.kEnc[:], key[32:64])

	areion.AsuraEncryptOTF(&sc.fTag, tag, &sc.kEnc, &asuraSIVTweakKDFSt1)
	binary.LittleEndian.PutUint64(sc.mSeed[0:8], binary.LittleEndian.Uint64(sc.fTag[0:8])^binary.LittleEndian.Uint64(tag[0:8])^binary.LittleEndian.Uint64(nonce[0:8]))
	binary.LittleEndian.PutUint64(sc.mSeed[8:16], binary.LittleEndian.Uint64(sc.fTag[8:16])^binary.LittleEndian.Uint64(tag[8:16])^binary.LittleEndian.Uint64(nonce[8:16]))
	binary.LittleEndian.PutUint64(sc.mSeed[16:24], binary.LittleEndian.Uint64(sc.fTag[16:24])^binary.LittleEndian.Uint64(tag[16:24])^binary.LittleEndian.Uint64(nonce[16:24]))
	binary.LittleEndian.PutUint64(sc.mSeed[24:32], binary.LittleEndian.Uint64(sc.fTag[24:32])^binary.LittleEndian.Uint64(tag[24:32])^binary.LittleEndian.Uint64(nonce[24:32]))

	if len(src) < 32 {
		areion.AsuraEncryptOTF(&sc.tailKeyst, &sc.mSeed, &sc.kEnc, &asuraSIVTweakTailKS3)
		xor32(&sc.tailKeyst, &sc.tailKeyst, &sc.mSeed)
		for i := 0; i < len(src); i++ {
			dst[i] = src[i] ^ sc.tailKeyst[i]
		}
		sc = asuraSIVTransformScratch{}
		runtime.KeepAlive(&sc)
		return
	}

	sc.subIn4 = [4][32]byte{sc.mSeed, sc.mSeed, sc.mSeed, sc.mSeed}
	areion.AsuraEncryptx4OTF(&sc.sub4, &sc.subIn4, &sc.kEnc, &asuraSIVSubTweaks4)
	for lane := 0; lane < 4; lane++ {
		xor32(&sc.sub4[lane], &sc.sub4[lane], &sc.mSeed)
	}

	sc.kMsg = sc.sub4[0]
	copy(sc.msgTweak[:], sc.sub4[1][0:16])
	sc.lWords[0] = binary.LittleEndian.Uint64(sc.sub4[2][0:8])
	sc.lWords[1] = binary.LittleEndian.Uint64(sc.sub4[2][8:16])
	sc.lWords[2] = binary.LittleEndian.Uint64(sc.sub4[2][16:24])
	sc.lWords[3] = binary.LittleEndian.Uint64(sc.sub4[2][24:32])
	gf256PolyEnsureNonzero(&sc.lWords)
	sc.tailKeyst = sc.sub4[3]

	areion.AsuraExpandTweakey(&sc.rtkMsg, &sc.kMsg, &sc.msgTweak)

	l0, l1, l2, l3 := sc.lWords[0], sc.lWords[1], sc.lWords[2], sc.lWords[3]
	off := 0
	for off+128 <= len(src) {
		sBlk := src[off : off+128 : off+128]
		dBlk := dst[off : off+128 : off+128]

		l0, l1, l2, l3 = gf256PolyStep2(l0, l1, l2, l3)
		sc.lWords4[0][0], sc.lWords4[0][1], sc.lWords4[0][2], sc.lWords4[0][3] = l0, l1, l2, l3
		binary.LittleEndian.PutUint64(sc.in4[0][0:8], binary.LittleEndian.Uint64(sBlk[0:8])^l0)
		binary.LittleEndian.PutUint64(sc.in4[0][8:16], binary.LittleEndian.Uint64(sBlk[8:16])^l1)
		binary.LittleEndian.PutUint64(sc.in4[0][16:24], binary.LittleEndian.Uint64(sBlk[16:24])^l2)
		binary.LittleEndian.PutUint64(sc.in4[0][24:32], binary.LittleEndian.Uint64(sBlk[24:32])^l3)

		l0, l1, l2, l3 = gf256PolyStep2(l0, l1, l2, l3)
		sc.lWords4[1][0], sc.lWords4[1][1], sc.lWords4[1][2], sc.lWords4[1][3] = l0, l1, l2, l3
		binary.LittleEndian.PutUint64(sc.in4[1][0:8], binary.LittleEndian.Uint64(sBlk[32:40])^l0)
		binary.LittleEndian.PutUint64(sc.in4[1][8:16], binary.LittleEndian.Uint64(sBlk[40:48])^l1)
		binary.LittleEndian.PutUint64(sc.in4[1][16:24], binary.LittleEndian.Uint64(sBlk[48:56])^l2)
		binary.LittleEndian.PutUint64(sc.in4[1][24:32], binary.LittleEndian.Uint64(sBlk[56:64])^l3)

		l0, l1, l2, l3 = gf256PolyStep2(l0, l1, l2, l3)
		sc.lWords4[2][0], sc.lWords4[2][1], sc.lWords4[2][2], sc.lWords4[2][3] = l0, l1, l2, l3
		binary.LittleEndian.PutUint64(sc.in4[2][0:8], binary.LittleEndian.Uint64(sBlk[64:72])^l0)
		binary.LittleEndian.PutUint64(sc.in4[2][8:16], binary.LittleEndian.Uint64(sBlk[72:80])^l1)
		binary.LittleEndian.PutUint64(sc.in4[2][16:24], binary.LittleEndian.Uint64(sBlk[80:88])^l2)
		binary.LittleEndian.PutUint64(sc.in4[2][24:32], binary.LittleEndian.Uint64(sBlk[88:96])^l3)

		l0, l1, l2, l3 = gf256PolyStep2(l0, l1, l2, l3)
		sc.lWords4[3][0], sc.lWords4[3][1], sc.lWords4[3][2], sc.lWords4[3][3] = l0, l1, l2, l3
		binary.LittleEndian.PutUint64(sc.in4[3][0:8], binary.LittleEndian.Uint64(sBlk[96:104])^l0)
		binary.LittleEndian.PutUint64(sc.in4[3][8:16], binary.LittleEndian.Uint64(sBlk[104:112])^l1)
		binary.LittleEndian.PutUint64(sc.in4[3][16:24], binary.LittleEndian.Uint64(sBlk[112:120])^l2)
		binary.LittleEndian.PutUint64(sc.in4[3][24:32], binary.LittleEndian.Uint64(sBlk[120:128])^l3)

		if decrypt {
			areion.AsuraDecryptx4(&sc.rtkMsg, &sc.out4, &sc.in4)
		} else {
			areion.AsuraEncryptx4(&sc.rtkMsg, &sc.out4, &sc.in4)
		}

		binary.LittleEndian.PutUint64(dBlk[0:8], binary.LittleEndian.Uint64(sc.out4[0][0:8])^sc.lWords4[0][0])
		binary.LittleEndian.PutUint64(dBlk[8:16], binary.LittleEndian.Uint64(sc.out4[0][8:16])^sc.lWords4[0][1])
		binary.LittleEndian.PutUint64(dBlk[16:24], binary.LittleEndian.Uint64(sc.out4[0][16:24])^sc.lWords4[0][2])
		binary.LittleEndian.PutUint64(dBlk[24:32], binary.LittleEndian.Uint64(sc.out4[0][24:32])^sc.lWords4[0][3])

		binary.LittleEndian.PutUint64(dBlk[32:40], binary.LittleEndian.Uint64(sc.out4[1][0:8])^sc.lWords4[1][0])
		binary.LittleEndian.PutUint64(dBlk[40:48], binary.LittleEndian.Uint64(sc.out4[1][8:16])^sc.lWords4[1][1])
		binary.LittleEndian.PutUint64(dBlk[48:56], binary.LittleEndian.Uint64(sc.out4[1][16:24])^sc.lWords4[1][2])
		binary.LittleEndian.PutUint64(dBlk[56:64], binary.LittleEndian.Uint64(sc.out4[1][24:32])^sc.lWords4[1][3])

		binary.LittleEndian.PutUint64(dBlk[64:72], binary.LittleEndian.Uint64(sc.out4[2][0:8])^sc.lWords4[2][0])
		binary.LittleEndian.PutUint64(dBlk[72:80], binary.LittleEndian.Uint64(sc.out4[2][8:16])^sc.lWords4[2][1])
		binary.LittleEndian.PutUint64(dBlk[80:88], binary.LittleEndian.Uint64(sc.out4[2][16:24])^sc.lWords4[2][2])
		binary.LittleEndian.PutUint64(dBlk[88:96], binary.LittleEndian.Uint64(sc.out4[2][24:32])^sc.lWords4[2][3])

		binary.LittleEndian.PutUint64(dBlk[96:104], binary.LittleEndian.Uint64(sc.out4[3][0:8])^sc.lWords4[3][0])
		binary.LittleEndian.PutUint64(dBlk[104:112], binary.LittleEndian.Uint64(sc.out4[3][8:16])^sc.lWords4[3][1])
		binary.LittleEndian.PutUint64(dBlk[112:120], binary.LittleEndian.Uint64(sc.out4[3][16:24])^sc.lWords4[3][2])
		binary.LittleEndian.PutUint64(dBlk[120:128], binary.LittleEndian.Uint64(sc.out4[3][24:32])^sc.lWords4[3][3])

		off += 128
	}

	for off+32 <= len(src) {
		sBlk := src[off : off+32 : off+32]
		dBlk := dst[off : off+32 : off+32]
		l0, l1, l2, l3 = gf256PolyStep2(l0, l1, l2, l3)
		binary.LittleEndian.PutUint64(sc.inBlk[0:8], binary.LittleEndian.Uint64(sBlk[0:8])^l0)
		binary.LittleEndian.PutUint64(sc.inBlk[8:16], binary.LittleEndian.Uint64(sBlk[8:16])^l1)
		binary.LittleEndian.PutUint64(sc.inBlk[16:24], binary.LittleEndian.Uint64(sBlk[16:24])^l2)
		binary.LittleEndian.PutUint64(sc.inBlk[24:32], binary.LittleEndian.Uint64(sBlk[24:32])^l3)
		if decrypt {
			areion.AsuraDecrypt(&sc.rtkMsg, &sc.outBlk, &sc.inBlk)
		} else {
			areion.AsuraEncrypt(&sc.rtkMsg, &sc.outBlk, &sc.inBlk)
		}
		binary.LittleEndian.PutUint64(dBlk[0:8], binary.LittleEndian.Uint64(sc.outBlk[0:8])^l0)
		binary.LittleEndian.PutUint64(dBlk[8:16], binary.LittleEndian.Uint64(sc.outBlk[8:16])^l1)
		binary.LittleEndian.PutUint64(dBlk[16:24], binary.LittleEndian.Uint64(sc.outBlk[16:24])^l2)
		binary.LittleEndian.PutUint64(dBlk[24:32], binary.LittleEndian.Uint64(sc.outBlk[24:32])^l3)
		off += 32
	}

	if rem := len(src) - off; rem > 0 {
		for i := 0; i < rem; i++ {
			dst[off+i] = src[off+i] ^ sc.tailKeyst[i]
		}
	}

	sc = asuraSIVTransformScratch{}
	runtime.KeepAlive(&sc)
}

//go:noinline
func asuraSIVEncryptInPlaceBody(tagOut *[32]byte, key *[64]byte, nonce *[32]byte, ad, dst, plaintext []byte) {
	tag := asuraSIVComputeTag(key, nonce, ad, plaintext)
	*tagOut = tag
	if len(plaintext) == 0 {
		return
	}
	asuraSIVTransformPayload(key, nonce, &tag, dst, plaintext, false)
	clear(tag[:])
	runtime.KeepAlive(&tag)
}

// AsuraSIVEncryptInPlace encrypts plaintext into dst (which must have length >= len(plaintext)
// and may alias plaintext) under a 64-byte key and 32-byte nonce, returning the 32-byte SIV tag.
func AsuraSIVEncryptInPlace(key *[64]byte, nonce *[32]byte, ad, dst, plaintext []byte) (tag [32]byte) {
	preGrowSoftwareStack()
	asuraSIVEncryptInPlaceBody(&tag, key, nonce, ad, dst, plaintext)
	wipeSoftwareStack()
	clobberScratchGPRs()
	return tag
}

//go:noinline
func asuraSIVDecryptInPlaceBody(key *[64]byte, nonce *[32]byte, ad, dst, ciphertext []byte, tag *[32]byte) bool {
	if len(ciphertext) > 0 {
		asuraSIVTransformPayload(key, nonce, tag, dst, ciphertext, true)
	}
	expectedTag := asuraSIVComputeTag(key, nonce, ad, dst[:len(ciphertext)])
	ok := subtle.ConstantTimeCompare(expectedTag[:], tag[:]) == 1
	if !ok {
		Zeroize(dst[:len(ciphertext)])
	}
	clear(expectedTag[:])
	runtime.KeepAlive(&expectedTag)
	return ok
}

// AsuraSIVDecryptInPlace decrypts ciphertext into dst (which must have length >= len(ciphertext)
// and may alias ciphertext) and verifies tag in constant time. On authentication failure,
// dst[0:len(ciphertext)] is zeroized and false is returned.
func AsuraSIVDecryptInPlace(key *[64]byte, nonce *[32]byte, ad, dst, ciphertext []byte, tag *[32]byte) bool {
	preGrowSoftwareStack()
	ok := asuraSIVDecryptInPlaceBody(key, nonce, ad, dst, ciphertext, tag)
	wipeSoftwareStack()
	clobberScratchGPRs()
	return ok
}

// AsuraSIVEncrypt encrypts plaintext using the wide-block ASURA-SIV AEAD.
func AsuraSIVEncrypt(key *[64]byte, nonce *[32]byte, ad, plaintext []byte) (ciphertext []byte, tag [32]byte) {
	ciphertext = make([]byte, len(plaintext))
	tag = AsuraSIVEncryptInPlace(key, nonce, ad, ciphertext, plaintext)
	return ciphertext, tag
}

// AsuraSIVDecrypt decrypts and authenticates ciphertext using ASURA-SIV.
func AsuraSIVDecrypt(key *[64]byte, nonce *[32]byte, ad, ciphertext []byte, tag *[32]byte) (plaintext []byte, ok bool) {
	plaintext = make([]byte, len(ciphertext))
	if !AsuraSIVDecryptInPlace(key, nonce, ad, plaintext, ciphertext, tag) {
		return nil, false
	}
	return plaintext, true
}

// HPKEAsuraDeriveKeys derives a 64-byte ASURA-SIV DEM key and 32-byte base nonce
// from a 32-byte KEM shared secret and application info string.
func HPKEAsuraDeriveKeys(sharedSecret *[32]byte, info []byte) (demKey [64]byte, baseNonce [32]byte) {
	var buf [96]byte
	KDFExpand(sharedSecret[:], info, buf[:])
	copy(demKey[:], buf[0:64])
	copy(baseNonce[:], buf[64:96])
	clear(buf[:])
	runtime.KeepAlive(&buf)
	return demKey, baseNonce
}

// HPKEAsuraSealDet deterministically seals plaintext under sharedSecret, info, and sequence number seq.
func HPKEAsuraSealDet(sharedSecret *[32]byte, info []byte, seq uint64, ad, plaintext []byte) (ciphertext []byte, tag [32]byte) {
	demKey, nonce := HPKEAsuraDeriveKeys(sharedSecret, info)
	w0 := binary.LittleEndian.Uint64(nonce[0:8]) ^ seq
	binary.LittleEndian.PutUint64(nonce[0:8], w0)
	ciphertext, tag = AsuraSIVEncrypt(&demKey, &nonce, ad, plaintext)
	clear(demKey[:])
	clear(nonce[:])
	runtime.KeepAlive(&demKey)
	runtime.KeepAlive(&nonce)
	return ciphertext, tag
}

// HPKEAsuraOpenDet opens and authenticates a ciphertext produced by HPKEAsuraSealDet.
func HPKEAsuraOpenDet(sharedSecret *[32]byte, info []byte, seq uint64, ad, ciphertext []byte, tag *[32]byte) (plaintext []byte, ok bool) {
	demKey, nonce := HPKEAsuraDeriveKeys(sharedSecret, info)
	w0 := binary.LittleEndian.Uint64(nonce[0:8]) ^ seq
	binary.LittleEndian.PutUint64(nonce[0:8], w0)
	plaintext, ok = AsuraSIVDecrypt(&demKey, &nonce, ad, ciphertext, tag)
	clear(demKey[:])
	clear(nonce[:])
	runtime.KeepAlive(&demKey)
	runtime.KeepAlive(&nonce)
	return plaintext, ok
}

// HPKEAsuraSealMLKEM768 encapsulates an ephemeral shared secret to an ML-KEM-768
// encapsulation key and seals plaintext with ASURA-SIV.
func HPKEAsuraSealMLKEM768(encapKeyBytes, info, ad, plaintext []byte) (kemCiphertext, ciphertext []byte, tag [32]byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(encapKeyBytes)
	if err != nil {
		return nil, nil, tag, err
	}
	sharedSecret, kemCT := ek.Encapsulate()
	var ss [32]byte
	copy(ss[:], sharedSecret)
	Zeroize(sharedSecret)
	ciphertext, tag = HPKEAsuraSealDet(&ss, info, 0, ad, plaintext)
	clear(ss[:])
	runtime.KeepAlive(&ss)
	return kemCT, ciphertext, tag, nil
}

// HPKEAsuraOpenMLKEM768 decapsulates kemCiphertext using an ML-KEM-768 decapsulation
// key and opens ciphertext with ASURA-SIV.
func HPKEAsuraOpenMLKEM768(decapKey *mlkem.DecapsulationKey768, kemCiphertext, info, ad, ciphertext []byte, tag *[32]byte) (plaintext []byte, err error) {
	if decapKey == nil {
		return nil, errors.New("areionpq: nil ML-KEM-768 decapsulation key")
	}
	sharedSecret, err := decapKey.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, err
	}
	var ss [32]byte
	copy(ss[:], sharedSecret)
	Zeroize(sharedSecret)
	pt, ok := HPKEAsuraOpenDet(&ss, info, 0, ad, ciphertext, tag)
	clear(ss[:])
	runtime.KeepAlive(&ss)
	if !ok {
		return nil, errors.New("areionpq: HPKE ASURA-SIV authentication failed")
	}
	return pt, nil
}
