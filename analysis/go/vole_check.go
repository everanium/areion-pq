package main

import (
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"math"
	"math/rand/v2"

	"github.com/everanium/areion"
	areionpq "github.com/everanium/areion-pq"
)

func clmul64(a, b uint64) (lo, hi uint64) {
	for i := 0; i < 64; i++ {
		mask := -((b >> i) & 1)
		v := a & mask
		lo ^= v << i
		if i > 0 {
			hi ^= v >> (64 - i)
		}
	}
	return lo, hi
}

// gf128MulRef multiplies two elements in GF(2^128) modulo x^128 + x^7 + x^2 + x + 1 (0x87).
func gf128MulRef(a, b *[16]byte) (out [16]byte) {
	a0 := binary.LittleEndian.Uint64(a[0:8])
	a1 := binary.LittleEndian.Uint64(a[8:16])
	b0 := binary.LittleEndian.Uint64(b[0:8])
	b1 := binary.LittleEndian.Uint64(b[8:16])

	z0Lo, z0Hi := clmul64(a0, b0)
	z2Lo, z2Hi := clmul64(a1, b1)
	z1Lo, z1Hi := clmul64(a0^a1, b0^b1)
	mLo := z1Lo ^ z0Lo ^ z2Lo
	mHi := z1Hi ^ z0Hi ^ z2Hi

	cLow0 := z0Lo
	cLow1 := z0Hi ^ mLo
	h0 := z2Lo ^ mHi
	h1 := z2Hi

	t1 := (h1 << 7) ^ (h1 << 2) ^ (h1 << 1) ^ h1
	t1Hi := (h1 >> 57) ^ (h1 >> 62) ^ (h1 >> 63)
	h0 ^= t1Hi
	r1 := cLow1 ^ t1 ^ (h0 >> 57) ^ (h0 >> 62) ^ (h0 >> 63)
	r0 := cLow0 ^ (h0 << 7) ^ (h0 << 2) ^ (h0 << 1) ^ h0

	binary.LittleEndian.PutUint64(out[0:8], r0)
	binary.LittleEndian.PutUint64(out[8:16], r1)
	return out
}

func gf128Xor(a, b *[16]byte) (out [16]byte) {
	for i := 0; i < 16; i++ {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func gf256Xor(a, b *[32]byte) (out [32]byte) {
	for i := 0; i < 32; i++ {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// gf256FieldMulRef multiplies two elements in GF(2^256) = GF(2^128)[Y] / (Y^2 + Y + x^127) (alpha = x^127, Tr(x^127) = 1).
func gf256FieldMulRef(a, b *[32]byte) (out [32]byte) {
	var a0, a1, b0, b1 [16]byte
	copy(a0[:], a[0:16])
	copy(a1[:], a[16:32])
	copy(b0[:], b[0:16])
	copy(b1[:], b[16:32])
	aSum := gf128Xor(&a0, &a1)
	bSum := gf128Xor(&b0, &b1)

	p0 := gf128MulRef(&a0, &b0)
	p1 := gf128MulRef(&a1, &b1)
	pMid := gf128MulRef(&aSum, &bSum)

	alpha := [16]byte{15: 0x80}
	p1Alpha := gf128MulRef(&p1, &alpha)
	c0 := gf128Xor(&p0, &p1Alpha)
	c1 := gf128Xor(&pMid, &p0)
	copy(out[0:16], c0[:])
	copy(out[16:32], c1[:])
	return out
}

func mulOrtho256Ref(t, k *[32]byte) (out [32]byte) {
	var t0, t1, k0, k1 [16]byte
	copy(t0[:], t[0:16])
	copy(t1[:], t[16:32])
	copy(k0[:], k[0:16])
	copy(k1[:], k[16:32])
	o0 := gf128MulRef(&t0, &k0)
	o1 := gf128MulRef(&t1, &k1)
	copy(out[0:16], o0[:])
	copy(out[16:32], o1[:])
	return out
}

func orthoSigma256Ref(k *[32]byte) (out [32]byte) {
	copy(out[0:16], k[16:32])
	for i := 0; i < 16; i++ {
		out[16+i] = k[i] ^ k[16+i]
	}
	return out
}

// --- Bit-level QuickSilver VOLE gate evaluation over GF(2^128) ---

func qsLiftSq(x *[8][16]byte) (u [8][16]byte) {
	// u[0] = x[0] ^ x[4] ^ x[6]
	// u[1] = x[4] ^ x[6] ^ x[7]
	// u[2] = x[1] ^ x[5]
	// u[3] = x[4] ^ x[5] ^ x[6] ^ x[7]
	// u[4] = x[2] ^ x[4] ^ x[7]
	// u[5] = x[5] ^ x[6]
	// u[6] = x[3] ^ x[5]
	// u[7] = x[6] ^ x[7]
	for i := 0; i < 16; i++ {
		u[0][i] = x[0][i] ^ x[4][i] ^ x[6][i]
		u[1][i] = x[4][i] ^ x[6][i] ^ x[7][i]
		u[2][i] = x[1][i] ^ x[5][i]
		u[3][i] = x[4][i] ^ x[5][i] ^ x[6][i] ^ x[7][i]
		u[4][i] = x[2][i] ^ x[4][i] ^ x[7][i]
		u[5][i] = x[5][i] ^ x[6][i]
		u[6][i] = x[3][i] ^ x[5][i]
		u[7][i] = x[6][i] ^ x[7][i]
	}
	return u
}

func qsReduceDeg14(d *[15][16]byte) (p [8][16]byte) {
	var r0, r1, r2, r3, r4, r5, r6 [16]byte
	r6 = d[14]
	r5 = d[13]
	r4 = d[12]
	r3 = d[11]
	for i := 0; i < 16; i++ {
		r2[i] = d[10][i] ^ r6[i]
		r1[i] = d[9][i] ^ r5[i] ^ r6[i]
		r0[i] = d[8][i] ^ r4[i] ^ r5[i]

		p[0][i] = d[0][i] ^ r0[i]
		p[1][i] = d[1][i] ^ r1[i] ^ r0[i]
		p[2][i] = d[2][i] ^ r2[i] ^ r1[i]
		p[3][i] = d[3][i] ^ r3[i] ^ r2[i] ^ r0[i]
		p[4][i] = d[4][i] ^ r4[i] ^ r3[i] ^ r1[i] ^ r0[i]
		p[5][i] = d[5][i] ^ r5[i] ^ r4[i] ^ r2[i] ^ r1[i]
		p[6][i] = d[6][i] ^ r6[i] ^ r5[i] ^ r3[i] ^ r2[i]
		p[7][i] = d[7][i] ^ r6[i] ^ r4[i] ^ r3[i]
	}
	return p
}

func qsEvalSBoxGateProver(xByte, sByte byte, xQ, sQ *[8][16]byte, chi, a0Acc, a1Acc *[16]byte) {
	var xVal, sVal, uVal, yVal, wVal [8]byte
	for b := 0; b < 8; b++ {
		xVal[b] = (xByte >> b) & 1
		sVal[b] = (sByte >> b) & 1
	}
	uVal[0] = xVal[0] ^ xVal[4] ^ xVal[6]
	uVal[1] = xVal[4] ^ xVal[6] ^ xVal[7]
	uVal[2] = xVal[1] ^ xVal[5]
	uVal[3] = xVal[4] ^ xVal[5] ^ xVal[6] ^ xVal[7]
	uVal[4] = xVal[2] ^ xVal[4] ^ xVal[7]
	uVal[5] = xVal[5] ^ xVal[6]
	uVal[6] = xVal[3] ^ xVal[5]
	uVal[7] = xVal[6] ^ xVal[7]

	var spVal [8]byte
	for b := 0; b < 8; b++ {
		spVal[b] = sVal[b] ^ ((0x63 >> b) & 1)
	}
	for b := 0; b < 8; b++ {
		yVal[b] = spVal[(b+2)%8] ^ spVal[(b+5)%8] ^ spVal[(b+7)%8]
	}
	wVal[0] = yVal[0] ^ yVal[4] ^ yVal[6]
	wVal[1] = yVal[4] ^ yVal[6] ^ yVal[7]
	wVal[2] = yVal[1] ^ yVal[5]
	wVal[3] = yVal[4] ^ yVal[5] ^ yVal[6] ^ yVal[7]
	wVal[4] = yVal[2] ^ yVal[4] ^ yVal[7]
	wVal[5] = yVal[5] ^ yVal[6]
	wVal[6] = yVal[3] ^ yVal[5]
	wVal[7] = yVal[6] ^ yVal[7]

	uQ := qsLiftSq(xQ)
	var yQ [8][16]byte
	for b := 0; b < 8; b++ {
		for i := 0; i < 16; i++ {
			yQ[b][i] = sQ[(b+2)%8][i] ^ sQ[(b+5)%8][i] ^ sQ[(b+7)%8][i]
		}
	}
	wQ := qsLiftSq(&yQ)

	var d1A0, d1A1, d2A0, d2A1 [15][16]byte
	for i := 0; i < 8; i++ {
		for j := 0; j < 8; j++ {
			p1 := gf128MulRef(&uQ[i], &yQ[j])
			p2 := gf128MulRef(&wQ[i], &xQ[j])
			for k := 0; k < 16; k++ {
				d1A0[i+j][k] ^= p1[k]
				if uVal[i] != 0 {
					d1A1[i+j][k] ^= yQ[j][k]
				}
				if yVal[j] != 0 {
					d1A1[i+j][k] ^= uQ[i][k]
				}
				d2A0[i+j][k] ^= p2[k]
				if wVal[i] != 0 {
					d2A1[i+j][k] ^= xQ[j][k]
				}
				if xVal[j] != 0 {
					d2A1[i+j][k] ^= wQ[i][k]
				}
			}
		}
	}
	c1A0 := qsReduceDeg14(&d1A0)
	c1A1 := qsReduceDeg14(&d1A1)
	c2A0 := qsReduceDeg14(&d2A0)
	c2A1 := qsReduceDeg14(&d2A1)
	for b := 0; b < 8; b++ {
		for k := 0; k < 16; k++ {
			c1A1[b][k] ^= xQ[b][k]
			c2A1[b][k] ^= yQ[b][k]
		}
		*a0Acc = gf128MulRef(a0Acc, chi)
		*a1Acc = gf128MulRef(a1Acc, chi)
		*a0Acc = gf128Xor(a0Acc, &c1A0[b])
		*a1Acc = gf128Xor(a1Acc, &c1A1[b])
	}
	for b := 0; b < 8; b++ {
		*a0Acc = gf128MulRef(a0Acc, chi)
		*a1Acc = gf128MulRef(a1Acc, chi)
		*a0Acc = gf128Xor(a0Acc, &c2A0[b])
		*a1Acc = gf128Xor(a1Acc, &c2A1[b])
	}
}

func qsEvalSBoxGateVerifier(xV, sV *[8][16]byte, delta, chi, bvAcc *[16]byte) {
	uV := qsLiftSq(xV)
	var spV, yV [8][16]byte
	for b := 0; b < 8; b++ {
		spV[b] = sV[b]
		if ((0x63 >> b) & 1) != 0 {
			spV[b] = gf128Xor(&spV[b], delta)
		}
	}
	for b := 0; b < 8; b++ {
		for i := 0; i < 16; i++ {
			yV[b][i] = spV[(b+2)%8][i] ^ spV[(b+5)%8][i] ^ spV[(b+7)%8][i]
		}
	}
	wV := qsLiftSq(&yV)

	var d1BV, d2BV [15][16]byte
	for i := 0; i < 8; i++ {
		for j := 0; j < 8; j++ {
			p1 := gf128MulRef(&uV[i], &yV[j])
			p2 := gf128MulRef(&wV[i], &xV[j])
			for k := 0; k < 16; k++ {
				d1BV[i+j][k] ^= p1[k]
				d2BV[i+j][k] ^= p2[k]
			}
		}
	}
	c1BV := qsReduceDeg14(&d1BV)
	c2BV := qsReduceDeg14(&d2BV)
	for b := 0; b < 8; b++ {
		xDel := gf128MulRef(&xV[b], delta)
		c1BV[b] = gf128Xor(&c1BV[b], &xDel)
		*bvAcc = gf128MulRef(bvAcc, chi)
		*bvAcc = gf128Xor(bvAcc, &c1BV[b])
	}
	for b := 0; b < 8; b++ {
		yDel := gf128MulRef(&yV[b], delta)
		c2BV[b] = gf128Xor(&c2BV[b], &yDel)
		*bvAcc = gf128MulRef(bvAcc, chi)
		*bvAcc = gf128Xor(bvAcc, &c2BV[b])
	}
}

func qsEvalBilinear256Ref(
	aVal, bVal [8]byte,
	aQ0, aQ1, bQ0, bQ1, cQ0, cQ1 *[8][16]byte,
	isVerifier bool,
	delta, chi, a0OrBVAcc, a1Acc *[32]byte,
) {
	var dLo, dHi, dMid [15][16]byte
	var aSum, bSum [8][16]byte
	for i := 0; i < 8; i++ {
		aSum[i] = gf128Xor(&aQ0[i], &aQ1[i])
		bSum[i] = gf128Xor(&bQ0[i], &bQ1[i])
	}
	for i := 0; i < 8; i++ {
		for j := 0; j < 8; j++ {
			pLo := gf128MulRef(&aQ0[i], &bQ0[j])
			pHi := gf128MulRef(&aQ1[i], &bQ1[j])
			pMid := gf128MulRef(&aSum[i], &bSum[j])
			dLo[i+j] = gf128Xor(&dLo[i+j], &pLo)
			dHi[i+j] = gf128Xor(&dHi[i+j], &pHi)
			dMid[i+j] = gf128Xor(&dMid[i+j], &pMid)
		}
	}
	rLo := qsReduceDeg14(&dLo)
	rHi := qsReduceDeg14(&dHi)
	rMid := qsReduceDeg14(&dMid)
	alpha := [16]byte{15: 0x80}

	if !isVerifier {
		var d1Lo, d1Hi [15][16]byte
		for i := 0; i < 8; i++ {
			for j := 0; j < 8; j++ {
				if aVal[i] != 0 {
					d1Lo[i+j] = gf128Xor(&d1Lo[i+j], &bQ0[j])
					d1Hi[i+j] = gf128Xor(&d1Hi[i+j], &bQ1[j])
				}
				if bVal[j] != 0 {
					d1Lo[i+j] = gf128Xor(&d1Lo[i+j], &aQ0[i])
					d1Hi[i+j] = gf128Xor(&d1Hi[i+j], &aQ1[i])
				}
			}
		}
		p1Lo := qsReduceDeg14(&d1Lo)
		p1Hi := qsReduceDeg14(&d1Hi)
		for m := 0; m < 8; m++ {
			pHiAlpha := gf128MulRef(&rHi[m], &alpha)
			c0 := gf128Xor(&rLo[m], &pHiAlpha)
			c1 := gf128Xor(&rMid[m], &rLo[m])
			var p0_256, p1_256 [32]byte
			copy(p0_256[0:16], c0[:])
			copy(p0_256[16:32], c1[:])
			l0 := gf128Xor(&p1Lo[m], &cQ0[m])
			l1 := gf128Xor(&p1Hi[m], &cQ1[m])
			copy(p1_256[0:16], l0[:])
			copy(p1_256[16:32], l1[:])

			*a0OrBVAcc = gf256FieldMulRef(a0OrBVAcc, chi)
			*a0OrBVAcc = gf256Xor(a0OrBVAcc, &p0_256)
			*a1Acc = gf256FieldMulRef(a1Acc, chi)
			*a1Acc = gf256Xor(a1Acc, &p1_256)
		}
	} else {
		for m := 0; m < 8; m++ {
			pHiAlpha := gf128MulRef(&rHi[m], &alpha)
			c0 := gf128Xor(&rLo[m], &pHiAlpha)
			c1 := gf128Xor(&rMid[m], &rLo[m])
			var p0_256, cTag256 [32]byte
			copy(p0_256[0:16], c0[:])
			copy(p0_256[16:32], c1[:])
			copy(cTag256[0:16], cQ0[m][:])
			copy(cTag256[16:32], cQ1[m][:])
			cDel := gf256FieldMulRef(&cTag256, delta)
			p0_256 = gf256Xor(&p0_256, &cDel)
			*a0OrBVAcc = gf256FieldMulRef(a0OrBVAcc, chi)
			*a0OrBVAcc = gf256Xor(a0OrBVAcc, &p0_256)
		}
	}
}

func qsEvalSBoxGate256Ref(
	xByte, sByte byte,
	xQ0, xQ1, sQ0, sQ1 *[8][16]byte,
	isVerifier bool,
	delta, chi, a0OrBVAcc, a1Acc *[32]byte,
) {
	var xVal, sVal, uVal, yVal, wVal, spVal [8]byte
	for b := 0; b < 8; b++ {
		xVal[b] = (xByte >> b) & 1
		sVal[b] = (sByte >> b) & 1
		spVal[b] = sVal[b] ^ ((0x63 >> b) & 1)
	}
	uVal[0] = xVal[0] ^ xVal[4] ^ xVal[6]
	uVal[1] = xVal[4] ^ xVal[6] ^ xVal[7]
	uVal[2] = xVal[1] ^ xVal[5]
	uVal[3] = xVal[4] ^ xVal[5] ^ xVal[6] ^ xVal[7]
	uVal[4] = xVal[2] ^ xVal[4] ^ xVal[7]
	uVal[5] = xVal[5] ^ xVal[6]
	uVal[6] = xVal[3] ^ xVal[5]
	uVal[7] = xVal[6] ^ xVal[7]
	for b := 0; b < 8; b++ {
		yVal[b] = spVal[(b+2)%8] ^ spVal[(b+5)%8] ^ spVal[(b+7)%8]
	}
	wVal[0] = yVal[0] ^ yVal[4] ^ yVal[6]
	wVal[1] = yVal[4] ^ yVal[6] ^ yVal[7]
	wVal[2] = yVal[1] ^ yVal[5]
	wVal[3] = yVal[4] ^ yVal[5] ^ yVal[6] ^ yVal[7]
	wVal[4] = yVal[2] ^ yVal[4] ^ yVal[7]
	wVal[5] = yVal[5] ^ yVal[6]
	wVal[6] = yVal[3] ^ yVal[5]
	wVal[7] = yVal[6] ^ yVal[7]

	uQ0 := qsLiftSq(xQ0)
	uQ1 := qsLiftSq(xQ1)
	var sp0, sp1, yQ0, yQ1 [8][16]byte
	var del0, del1 [16]byte
	copy(del0[:], delta[0:16])
	copy(del1[:], delta[16:32])
	for b := 0; b < 8; b++ {
		sp0[b] = sQ0[b]
		sp1[b] = sQ1[b]
		if isVerifier && ((0x63>>b)&1) != 0 {
			sp0[b] = gf128Xor(&sp0[b], &del0)
			sp1[b] = gf128Xor(&sp1[b], &del1)
		}
	}
	for b := 0; b < 8; b++ {
		for i := 0; i < 16; i++ {
			yQ0[b][i] = sp0[(b+2)%8][i] ^ sp0[(b+5)%8][i] ^ sp0[(b+7)%8][i]
			yQ1[b][i] = sp1[(b+2)%8][i] ^ sp1[(b+5)%8][i] ^ sp1[(b+7)%8][i]
		}
	}
	wQ0 := qsLiftSq(&yQ0)
	wQ1 := qsLiftSq(&yQ1)

	qsEvalBilinear256Ref(uVal, yVal, &uQ0, &uQ1, &yQ0, &yQ1, xQ0, xQ1, isVerifier, delta, chi, a0OrBVAcc, a1Acc)
	qsEvalBilinear256Ref(wVal, xVal, &wQ0, &wQ1, xQ0, xQ1, &yQ0, &yQ1, isVerifier, delta, chi, a0OrBVAcc, a1Acc)
}

// --- Track 3: Reference TEM2SIVEncrypt / TEM2SIVDecrypt ---

func gf512Mul2Ref(w *[8]uint64) {
	top := w[7] >> 63
	w[7] = (w[7] << 1) | (w[6] >> 63)
	w[6] = (w[6] << 1) | (w[5] >> 63)
	w[5] = (w[5] << 1) | (w[4] >> 63)
	w[4] = (w[4] << 1) | (w[3] >> 63)
	w[3] = (w[3] << 1) | (w[2] >> 63)
	w[2] = (w[2] << 1) | (w[1] >> 63)
	w[1] = (w[1] << 1) | (w[0] >> 63)
	w[0] = (w[0] << 1) ^ ((uint64(0) - top) & 0x125)
}

func gf512EnsureNonzeroRef(w *[8]uint64) {
	z := w[0] | w[1] | w[2] | w[3] | w[4] | w[5] | w[6] | w[7]
	isZero := ((z | (uint64(0) - z)) >> 63) ^ 1
	w[0] |= isZero
}

func tem2SIVTagRef(key *[128]byte, nonce *[32]byte, ad, plaintext []byte) [32]byte {
	var init0, init1, init2, init3 [64]byte
	copy(init0[0:32], nonce[:])
	binary.LittleEndian.PutUint64(init0[32:40], uint64(len(ad)))
	binary.LittleEndian.PutUint64(init0[40:48], uint64(len(plaintext)))
	binary.LittleEndian.PutUint64(init0[48:56], 0x54454D3253495630)

	copy(init1[0:32], nonce[:])
	binary.LittleEndian.PutUint64(init1[48:56], 0x54454D3253495641)
	binary.LittleEndian.PutUint64(init1[56:64], 0x4144000000000001)

	copy(init2[0:32], nonce[:])
	binary.LittleEndian.PutUint64(init2[48:56], 0x54454D3253495650)
	binary.LittleEndian.PutUint64(init2[56:64], 0x5054000000000002)

	copy(init3[0:32], nonce[:])
	binary.LittleEndian.PutUint64(init3[32:40], uint64(len(ad)))
	binary.LittleEndian.PutUint64(init3[40:48], uint64(len(plaintext)))
	binary.LittleEndian.PutUint64(init3[48:56], 0x54454D3253495646)
	binary.LittleEndian.PutUint64(init3[56:64], 0x46494E0000000003)

	out0 := areion.SoEM512(key, &init0)
	out1 := areion.SoEM512(key, &init1)
	out2 := areion.SoEM512(key, &init2)
	out3 := areion.SoEM512(key, &init3)

	var acc, deltaAD, deltaPT, finMask [8]uint64
	for k := 0; k < 8; k++ {
		acc[k] = binary.LittleEndian.Uint64(out0[8*k : 8*(k+1)])
		deltaAD[k] = binary.LittleEndian.Uint64(out1[8*k : 8*(k+1)])
		deltaPT[k] = binary.LittleEndian.Uint64(out2[8*k : 8*(k+1)])
		finMask[k] = binary.LittleEndian.Uint64(out3[8*k : 8*(k+1)])
	}
	gf512EnsureNonzeroRef(&deltaAD)
	gf512EnsureNonzeroRef(&deltaPT)

	absorb := func(data []byte, delta *[8]uint64) {
		for off := 0; off < len(data); off += 64 {
			var blk [64]byte
			rem := min(64, len(data)-off)
			copy(blk[:rem], data[off:off+rem])
			gf512Mul2Ref(delta)
			if rem < 64 {
				blk[rem] = 0x80
				gf512Mul2Ref(delta)
			}
			for k := 0; k < 8; k++ {
				w := binary.LittleEndian.Uint64(blk[8*k:8*(k+1)]) ^ delta[k]
				binary.LittleEndian.PutUint64(blk[8*k:8*(k+1)], w)
			}
			mac := areion.SoEM512(key, &blk)
			gf512Mul2Ref(&acc)
			for k := 0; k < 8; k++ {
				acc[k] ^= binary.LittleEndian.Uint64(mac[8*k : 8*(k+1)])
			}
		}
	}

	absorb(ad, &deltaAD)
	absorb(plaintext, &deltaPT)

	var accBytes [64]byte
	for k := 0; k < 8; k++ {
		binary.LittleEndian.PutUint64(accBytes[8*k:8*(k+1)], acc[k]^finMask[k])
	}
	return areion.DM512(&accBytes)
}

func tem2SIVEncryptRef(key *[128]byte, nonce *[32]byte, ad, plaintext []byte) (ciphertext []byte, tag [32]byte) {
	tag = tem2SIVTagRef(key, nonce, ad, plaintext)
	ciphertext = make([]byte, len(plaintext))
	kEnc := *key
	kEnc[0] ^= 0x5A

	nFull := len(plaintext) / 64
	for i := 0; i < nFull; i++ {
		var tweak, blk [64]byte
		copy(tweak[0:32], tag[:])
		copy(tweak[32:48], nonce[0:16])
		binary.LittleEndian.PutUint64(tweak[48:56], uint64(i))
		binary.LittleEndian.PutUint64(tweak[56:64], 0x54454D3253495601)
		copy(blk[:], plaintext[64*i:64*(i+1)])
		ctBlk := areion.TEM2Encrypt512(&kEnc, &tweak, &blk)
		copy(ciphertext[64*i:64*(i+1)], ctBlk[:])
	}
	if rem := len(plaintext) % 64; rem > 0 {
		var tweak [64]byte
		copy(tweak[0:32], tag[:])
		copy(tweak[32:48], nonce[16:32])
		binary.LittleEndian.PutUint64(tweak[48:56], uint64(nFull))
		binary.LittleEndian.PutUint64(tweak[56:64], 0x54454D3253495602)
		stream := areion.SoEM512(&kEnc, &tweak)
		for j := 0; j < rem; j++ {
			ciphertext[64*nFull+j] = plaintext[64*nFull+j] ^ stream[j]
		}
	}
	return ciphertext, tag
}

func tem2SIVDecryptRef(key *[128]byte, nonce *[32]byte, ad, ciphertext []byte, tag *[32]byte) (plaintext []byte, ok bool) {
	plaintext = make([]byte, len(ciphertext))
	kEnc := *key
	kEnc[0] ^= 0x5A

	nFull := len(ciphertext) / 64
	for i := 0; i < nFull; i++ {
		var tweak, blk [64]byte
		copy(tweak[0:32], tag[:])
		copy(tweak[32:48], nonce[0:16])
		binary.LittleEndian.PutUint64(tweak[48:56], uint64(i))
		binary.LittleEndian.PutUint64(tweak[56:64], 0x54454D3253495601)
		copy(blk[:], ciphertext[64*i:64*(i+1)])
		ptBlk := areion.TEM2Decrypt512(&kEnc, &tweak, &blk)
		copy(plaintext[64*i:64*(i+1)], ptBlk[:])
	}
	if rem := len(ciphertext) % 64; rem > 0 {
		var tweak [64]byte
		copy(tweak[0:32], tag[:])
		copy(tweak[32:48], nonce[16:32])
		binary.LittleEndian.PutUint64(tweak[48:56], uint64(nFull))
		binary.LittleEndian.PutUint64(tweak[56:64], 0x54454D3253495602)
		stream := areion.SoEM512(&kEnc, &tweak)
		for j := 0; j < rem; j++ {
			plaintext[64*nFull+j] = ciphertext[64*nFull+j] ^ stream[j]
		}
	}
	expTag := tem2SIVTagRef(key, nonce, ad, plaintext)
	if subtle.ConstantTimeCompare(tag[:], expTag[:]) != 1 {
		clear(plaintext)
		return plaintext, false
	}
	return plaintext, true
}

func runVOLECheck(quick bool) {
	nField := 10000
	nQS := 200
	nSIV := 1024
	if quick {
		nField = 2000
		nQS = 40
		nSIV = 256
	}
	rng := rand.New(rand.NewPCG(0x701E128, 0x517AEAD))

	// 1. GF(2^128) & GF(2^256) field axioms, irreducibility, invertibility & orthomorphism difference check
	var alpha128, one128, trAlpha [16]byte
	alpha128[15] = 0x80 // x^127
	one128[0] = 0x01
	curAlpha := alpha128
	for i := 0; i < 128; i++ {
		trAlpha = gf128Xor(&trAlpha, &curAlpha)
		curAlpha = gf128MulRef(&curAlpha, &curAlpha)
	}
	if trAlpha != one128 || curAlpha != alpha128 {
		panic("GF(2^128) trace check failed: Tr(x^127) != 1")
	}

	var one256, y256, yPlusOne256, alpha256 [32]byte
	one256[0] = 0x01
	y256[16] = 0x01
	yPlusOne256[0] = 0x01
	yPlusOne256[16] = 0x01
	alpha256[15] = 0x80
	ySq := gf256FieldMulRef(&y256, &y256)
	if gf256Xor(&ySq, &y256) != alpha256 {
		panic("GF(2^256) defining relation Y^2 ^ Y == x^127 failed")
	}
	frobY := y256
	for i := 0; i < 128; i++ {
		frobY = gf256FieldMulRef(&frobY, &frobY)
	}
	if frobY != yPlusOne256 {
		panic("GF(2^256) Frobenius conjugate check failed: Y^(2^128) != Y ^ 1")
	}
	frobY2 := frobY
	for i := 0; i < 128; i++ {
		frobY2 = gf256FieldMulRef(&frobY2, &frobY2)
	}
	if frobY2 != y256 {
		panic("GF(2^256) Frobenius closure check failed: Y^(2^256) != Y")
	}

	gf128InvRef := func(x *[16]byte) [16]byte {
		sq := gf128MulRef(x, x)
		acc := sq
		for i := 1; i < 127; i++ {
			sq = gf128MulRef(&sq, &sq)
			acc = gf128MulRef(&acc, &sq)
		}
		return acc
	}
	verifyGF256Invertible := func(z *[32]byte) bool {
		var z0, z1 [16]byte
		copy(z0[:], z[0:16])
		copy(z1[:], z[16:32])
		z0Sq := gf128MulRef(&z0, &z0)
		z0z1 := gf128MulRef(&z0, &z1)
		z1Sq := gf128MulRef(&z1, &z1)
		alphaZ1Sq := gf128MulRef(&alpha128, &z1Sq)
		t := gf128Xor(&z0Sq, &z0z1)
		norm := gf128Xor(&t, &alphaZ1Sq)
		if norm == ([16]byte{}) {
			return false
		}
		normInv := gf128InvRef(&norm)
		conj0 := gf128Xor(&z0, &z1)
		inv0 := gf128MulRef(&conj0, &normInv)
		inv1 := gf128MulRef(&z1, &normInv)
		var inv [32]byte
		copy(inv[0:16], inv0[:])
		copy(inv[16:32], inv1[:])
		if gf256FieldMulRef(z, &inv) != one256 || areionpq.GF256FieldMul(z, &inv) != one256 {
			return false
		}
		if *z != one256 {
			zXorOne := *z
			zXorOne[0] ^= 0x01
			if gf256FieldMulRef(z, &zXorOne) == ([32]byte{}) {
				return false
			}
		}
		return true
	}

	var zBoundary [32]byte
	binary.LittleEndian.PutUint64(zBoundary[0:8], 0x929959ae766bf512)
	binary.LittleEndian.PutUint64(zBoundary[8:16], 0xe5da5595ee970b88)
	zBoundary[16] = 0x01
	if !verifyGF256Invertible(&zBoundary) || !verifyGF256Invertible(&y256) || !verifyGF256Invertible(&yPlusOne256) {
		panic("GF(2^256) boundary element norm/inverse verification failed")
	}

	invRng := rand.New(rand.NewPCG(0x47463235, 0x49525245))
	field256InvPass := 0
	fieldPass := 0
	field256Pass := 0
	orthoPass := 0
	for i := 0; i < nField; i++ {
		var a, b, c [16]byte
		var a256, b256, c256 [32]byte
		var t, k1, k2 [32]byte
		for j := 0; j < 16; j++ {
			a[j] = byte(rng.Uint32())
			b[j] = byte(rng.Uint32())
			c[j] = byte(rng.Uint32())
		}
		for j := 0; j < 32; j++ {
			a256[j] = byte(rng.Uint32())
			b256[j] = byte(rng.Uint32())
			c256[j] = byte(rng.Uint32())
			t[j] = byte(rng.Uint32())
			k1[j] = byte(rng.Uint32())
			k2[j] = byte(rng.Uint32())
		}
		t[0] |= 0x02
		t[16] |= 0x02
		k2[0] ^= 0x01 // ensure k1 != k2

		ab := gf128MulRef(&a, &b)
		ba := gf128MulRef(&b, &a)
		bc := gf128Xor(&b, &c)
		a_bc := gf128MulRef(&a, &bc)
		ac := gf128MulRef(&a, &c)
		ab_ac := gf128Xor(&ab, &ac)

		// Frobenius: (a ^ b)^2 == a^2 ^ b^2
		apb := gf128Xor(&a, &b)
		sqApb := gf128MulRef(&apb, &apb)
		sqA := gf128MulRef(&a, &a)
		sqB := gf128MulRef(&b, &b)
		sqSum := gf128Xor(&sqA, &sqB)

		if ab == ba && a_bc == ab_ac && sqApb == sqSum {
			fieldPass++
		}

		ab256 := gf256FieldMulRef(&a256, &b256)
		ba256 := gf256FieldMulRef(&b256, &a256)
		bc256 := gf256Xor(&b256, &c256)
		a_bc256 := gf256FieldMulRef(&a256, &bc256)
		ac256 := gf256FieldMulRef(&a256, &c256)
		ab_ac256 := gf256Xor(&ab256, &ac256)
		apb256 := gf256Xor(&a256, &b256)
		sqApb256 := gf256FieldMulRef(&apb256, &apb256)
		sqA256 := gf256FieldMulRef(&a256, &a256)
		sqB256 := gf256FieldMulRef(&b256, &b256)
		sqSum256 := gf256Xor(&sqA256, &sqB256)
		// Associativity & norm invertibility over GF(2^256)
		ab_c256 := gf256FieldMulRef(&ab256, &c256)
		bMulC256 := gf256FieldMulRef(&b256, &c256)
		aMulBC256 := gf256FieldMulRef(&a256, &bMulC256)
		if ab256 == ba256 && ab_c256 == aMulBC256 && a_bc256 == ab_ac256 && sqApb256 == sqSum256 {
			field256Pass++
		}
		var zTest [32]byte
		for j := 0; j < 32; j++ {
			zTest[j] = byte(invRng.Uint32())
		}
		if i%2 == 0 {
			clear(zTest[16:32])
			zTest[16] = 0x01
		}
		if zTest == ([32]byte{}) {
			zTest[16] = 0x01
		}
		if verifyGF256Invertible(&zTest) {
			field256InvPass++
		}

		// Orthomorphism difference: L(dk) != 0 and (I ^ L)(dk) != 0
		var dk [32]byte
		for j := 0; j < 32; j++ {
			dk[j] = k1[j] ^ k2[j]
		}
		mL := mulOrtho256Ref(&t, &dk)
		sL := orthoSigma256Ref(&dk)
		var mIL, sIL [32]byte
		var zero32 [32]byte
		for j := 0; j < 32; j++ {
			mIL[j] = dk[j] ^ mL[j]
			sIL[j] = dk[j] ^ sL[j]
		}
		if mL != zero32 && mIL != zero32 && sL != zero32 && sIL != zero32 {
			orthoPass++
		}
	}

	// 2. QuickSilver VOLE 20-gate batch verification over GF(2^128) (with mask U_mask, Q_mask)
	qsValidPass := 0
	qsCorruptRej := 0
	for t := 0; t < nQS; t++ {
		var delta, chi [16]byte
		for i := 0; i < 16; i++ {
			delta[i] = byte(rng.Uint32())
			chi[i] = byte(rng.Uint32())
		}
		delta[0] |= 1
		chi[0] |= 1

		const nGates = 32 // 32 S-boxes (one full Areion-256 round)
		var xBytes, sBytes [nGates]byte
		var xQ, sQ, xV, sV [nGates][8][16]byte
		for g := 0; g < nGates; g++ {
			xb := byte(rng.Uint32())
			sb := gf256Affine(gf256Inv(xb))
			xBytes[g] = xb
			sBytes[g] = sb
			for b := 0; b < 8; b++ {
				for k := 0; k < 16; k++ {
					xQ[g][b][k] = byte(rng.Uint32())
					sQ[g][b][k] = byte(rng.Uint32())
				}
				xV[g][b] = xQ[g][b]
				if ((xb >> b) & 1) != 0 {
					xV[g][b] = gf128Xor(&xV[g][b], &delta)
				}
				sV[g][b] = sQ[g][b]
				if ((sb >> b) & 1) != 0 {
					sV[g][b] = gf128Xor(&sV[g][b], &delta)
				}
			}
		}

		// Generate 128 mask bits u_mask[0..127] and Q_mask_bit[0..127]
		var uMask [16]byte
		for i := 0; i < 16; i++ {
			uMask[i] = byte(rng.Uint32())
		}
		var qMaskBits, vMaskBits [128][16]byte
		var qMask [16]byte
		for m := 0; m < 128; m++ {
			for k := 0; k < 16; k++ {
				qMaskBits[m][k] = byte(rng.Uint32())
			}
			vMaskBits[m] = qMaskBits[m]
			if ((uMask[m/8] >> (m % 8)) & 1) != 0 {
				vMaskBits[m] = gf128Xor(&vMaskBits[m], &delta)
			}
			var basisZ [16]byte
			basisZ[m/8] = 1 << (m % 8)
			qm := gf128MulRef(&qMaskBits[m], &basisZ)
			qMask = gf128Xor(&qMask, &qm)
		}

		var a0Acc, a1Acc, bvAcc [16]byte
		for g := 0; g < nGates; g++ {
			qsEvalSBoxGateProver(xBytes[g], sBytes[g], &xQ[g], &sQ[g], &chi, &a0Acc, &a1Acc)
			qsEvalSBoxGateVerifier(&xV[g], &sV[g], &delta, &chi, &bvAcc)
		}
		qsU := gf128Xor(&a1Acc, &uMask)
		wPoly := gf128Xor(&a0Acc, &qMask)

		// Verifier reconstructs tilde_V_mask from vMaskBits and qsU = a1Acc ^ uMask:
		var tildeVMask [16]byte
		for m := 0; m < 128; m++ {
			dBit := (qsU[m/8] >> (m % 8)) & 1
			tv := vMaskBits[m]
			if dBit != 0 {
				tv = gf128Xor(&tv, &delta)
			}
			var basisZ [16]byte
			basisZ[m/8] = 1 << (m % 8)
			term := gf128MulRef(&tv, &basisZ)
			tildeVMask = gf128Xor(&tildeVMask, &term)
		}
		wVerif := gf128Xor(&bvAcc, &tildeVMask)
		if wVerif == wPoly {
			qsValidPass++
		}

		// Corrupt one S-box output bit in gate 0:
		sBytesBad := sBytes
		sBytesBad[0] ^= 0x01
		sVBad := sV
		sVBad[0][0] = gf128Xor(&sVBad[0][0], &delta)
		var bvBad [16]byte
		for g := 0; g < nGates; g++ {
			qsEvalSBoxGateVerifier(&xV[g], &sVBad[g], &delta, &chi, &bvBad)
		}
		wVerifBad := gf128Xor(&bvBad, &tildeVMask)
		if wVerifBad != wPoly {
			qsCorruptRej++
		}
	}

	// 2b. QuickSilver VOLE 32-S-box batch verification over GF(2^256) (with 256-bit mask folding)
	qs256ValidPass := 0
	qs256CorruptRej := 0
	for t := 0; t < nQS; t++ {
		var delta256, chi256 [32]byte
		for i := 0; i < 32; i++ {
			delta256[i] = byte(rng.Uint32())
			chi256[i] = byte(rng.Uint32())
		}
		delta256[0] |= 1
		chi256[0] |= 1
		var del0, del1 [16]byte
		copy(del0[:], delta256[0:16])
		copy(del1[:], delta256[16:32])

		const nGates = 32
		var xBytes, sBytes [nGates]byte
		var xQ0, xQ1, sQ0, sQ1, xV0, xV1, sV0, sV1 [nGates][8][16]byte
		for g := 0; g < nGates; g++ {
			xb := byte(rng.Uint32())
			sb := gf256Affine(gf256Inv(xb))
			xBytes[g] = xb
			sBytes[g] = sb
			for b := 0; b < 8; b++ {
				for k := 0; k < 16; k++ {
					xQ0[g][b][k] = byte(rng.Uint32())
					xQ1[g][b][k] = byte(rng.Uint32())
					sQ0[g][b][k] = byte(rng.Uint32())
					sQ1[g][b][k] = byte(rng.Uint32())
				}
				xV0[g][b] = xQ0[g][b]
				xV1[g][b] = xQ1[g][b]
				if ((xb >> b) & 1) != 0 {
					xV0[g][b] = gf128Xor(&xV0[g][b], &del0)
					xV1[g][b] = gf128Xor(&xV1[g][b], &del1)
				}
				sV0[g][b] = sQ0[g][b]
				sV1[g][b] = sQ1[g][b]
				if ((sb >> b) & 1) != 0 {
					sV0[g][b] = gf128Xor(&sV0[g][b], &del0)
					sV1[g][b] = gf128Xor(&sV1[g][b], &del1)
				}
			}
		}

		var uMask256, qMask256 [32]byte
		for i := 0; i < 32; i++ {
			uMask256[i] = byte(rng.Uint32())
		}
		var qMaskBits0, qMaskBits1, vMaskBits0, vMaskBits1 [256][16]byte
		for m := 0; m < 256; m++ {
			for k := 0; k < 16; k++ {
				qMaskBits0[m][k] = byte(rng.Uint32())
				qMaskBits1[m][k] = byte(rng.Uint32())
			}
			vMaskBits0[m] = qMaskBits0[m]
			vMaskBits1[m] = qMaskBits1[m]
			if ((uMask256[m/8] >> (m % 8)) & 1) != 0 {
				vMaskBits0[m] = gf128Xor(&vMaskBits0[m], &del0)
				vMaskBits1[m] = gf128Xor(&vMaskBits1[m], &del1)
			}
			var tag256, basis256 [32]byte
			copy(tag256[0:16], qMaskBits0[m][:])
			copy(tag256[16:32], qMaskBits1[m][:])
			basis256[m/8] = 1 << (m % 8)
			qm := gf256FieldMulRef(&tag256, &basis256)
			qMask256 = gf256Xor(&qMask256, &qm)
		}

		var a0Acc256, a1Acc256, bvAcc256, unused256 [32]byte
		for g := 0; g < nGates; g++ {
			qsEvalSBoxGate256Ref(xBytes[g], sBytes[g], &xQ0[g], &xQ1[g], &sQ0[g], &sQ1[g], false, &delta256, &chi256, &a0Acc256, &a1Acc256)
			qsEvalSBoxGate256Ref(0, 0, &xV0[g], &xV1[g], &sV0[g], &sV1[g], true, &delta256, &chi256, &bvAcc256, &unused256)
		}
		qsU256 := gf256Xor(&a1Acc256, &uMask256)
		wPoly256 := gf256Xor(&a0Acc256, &qMask256)

		var tildeVMask256 [32]byte
		for m := 0; m < 256; m++ {
			dBit := (qsU256[m/8] >> (m % 8)) & 1
			tv0 := vMaskBits0[m]
			tv1 := vMaskBits1[m]
			if dBit != 0 {
				tv0 = gf128Xor(&tv0, &del0)
				tv1 = gf128Xor(&tv1, &del1)
			}
			var tag256, basis256 [32]byte
			copy(tag256[0:16], tv0[:])
			copy(tag256[16:32], tv1[:])
			basis256[m/8] = 1 << (m % 8)
			term := gf256FieldMulRef(&tag256, &basis256)
			tildeVMask256 = gf256Xor(&tildeVMask256, &term)
		}
		wVerif256 := gf256Xor(&bvAcc256, &tildeVMask256)
		if wVerif256 == wPoly256 {
			qs256ValidPass++
		}

		sV0Bad := sV0
		sV1Bad := sV1
		sV0Bad[0][0] = gf128Xor(&sV0Bad[0][0], &del0)
		sV1Bad[0][0] = gf128Xor(&sV1Bad[0][0], &del1)
		var bv256Bad [32]byte
		for g := 0; g < nGates; g++ {
			qsEvalSBoxGate256Ref(0, 0, &xV0[g], &xV1[g], &sV0Bad[g], &sV1Bad[g], true, &delta256, &chi256, &bv256Bad, &unused256)
		}
		wVerif256Bad := gf256Xor(&bv256Bad, &tildeVMask256)
		if wVerif256Bad != wPoly256 {
			qs256CorruptRej++
		}
	}

	// 3. TEM2-SIV tag avalanche and forgery rejection
	var key128 [128]byte
	var nonce32 [32]byte
	for i := 0; i < 128; i++ {
		key128[i] = byte(rng.Uint32())
	}
	for i := 0; i < 32; i++ {
		nonce32[i] = byte(rng.Uint32())
	}
	stSIV := measureAvalanche(nSIV, 512, 32, func(in, out []byte) {
		var n [32]byte
		copy(n[:], in[0:32])
		tag := tem2SIVTagRef(&key128, &n, in[32:48], in[48:64])
		copy(out, tag[:])
	}, rng)

	// Verify roundtrip and 1-bit ciphertext / tag forgery rejection + zeroization
	ad := make([]byte, 96)
	pt := make([]byte, 200)
	for i := range ad {
		ad[i] = byte(rng.Uint32())
	}
	for i := range pt {
		pt[i] = byte(1 + rng.IntN(255))
	}
	ct, tag := tem2SIVEncryptRef(&key128, &nonce32, ad, pt)
	ctProd, tagProd := areionpq.TEM2SIVEncrypt(&key128, &nonce32, ad, pt)
	if tagProd != tag || string(ctProd) != string(ct) {
		panic("TEM2SIV reference/library mismatch")
	}
	for _, pair := range [][2]int{{0, 0}, {64, 128}, {65, 257}, {300, 520}} {
		adBuf := make([]byte, pair[0])
		ptBuf := make([]byte, pair[1])
		for i := range adBuf {
			adBuf[i] = byte(0x31 + i*7)
		}
		for i := range ptBuf {
			ptBuf[i] = byte(0x59 + i*11)
		}
		cRef, tRef := tem2SIVEncryptRef(&key128, &nonce32, adBuf, ptBuf)
		cLib, tLib := areionpq.TEM2SIVEncrypt(&key128, &nonce32, adBuf, ptBuf)
		if tLib != tRef || string(cLib) != string(cRef) {
			panic("TEM2SIV multi-block boundary reference/library mismatch")
		}
	}
	decPt, ok := tem2SIVDecryptRef(&key128, &nonce32, ad, ct, &tag)
	if !ok || string(decPt) != string(pt) {
		panic("TEM2SIV roundtrip failed")
	}

	ctBitRejects := 0
	ctBitZeroed := 0
	for bit := 0; bit < len(ct)*8; bit++ {
		ctBad := append([]byte(nil), ct...)
		ctBad[bit/8] ^= 1 << (bit % 8)
		badOut, ok := tem2SIVDecryptRef(&key128, &nonce32, ad, ctBad, &tag)
		if !ok {
			ctBitRejects++
			allZero := true
			for _, v := range badOut {
				if v != 0 {
					allZero = false
					break
				}
			}
			if allZero {
				ctBitZeroed++
			}
		}
	}
	tagBitRejects := 0
	for bit := 0; bit < 256; bit++ {
		tagBad := tag
		tagBad[bit/8] ^= 1 << (bit % 8)
		_, ok := tem2SIVDecryptRef(&key128, &nonce32, ad, ct, &tagBad)
		if !ok {
			tagBitRejects++
		}
	}

	// 4. ASURA-SIV tag avalanche, multi-length roundtrip, and forgery zeroization check
	var asuraKey [64]byte
	copy(asuraKey[:], key128[0:64])
	stAsuraSIV := measureAvalanche(nSIV, 512, 32, func(in, out []byte) {
		var n [32]byte
		copy(n[:], in[0:32])
		_, tAsura := areionpq.AsuraSIVEncrypt(&asuraKey, &n, in[32:48], in[48:64])
		copy(out, tAsura[:])
	}, rng)

	for _, pair := range [][2]int{{0, 0}, {19, 19}, {31, 32}, {64, 128}, {300, 333}} {
		adBuf := make([]byte, pair[0])
		ptBuf := make([]byte, pair[1])
		for i := range adBuf {
			adBuf[i] = byte(0x47 + i*5)
		}
		for i := range ptBuf {
			ptBuf[i] = byte(0x6D + i*9)
		}
		cA, tA := areionpq.AsuraSIVEncrypt(&asuraKey, &nonce32, adBuf, ptBuf)
		pA, okA := areionpq.AsuraSIVDecrypt(&asuraKey, &nonce32, adBuf, cA, &tA)
		if !okA || string(pA) != string(ptBuf) {
			panic("AsuraSIV boundary roundtrip failed")
		}
	}

	asuraCT, asuraTag := areionpq.AsuraSIVEncrypt(&asuraKey, &nonce32, ad, pt)
	asuraCTBitRejects := 0
	asuraCTBitZeroed := 0
	for bit := 0; bit < len(asuraCT)*8; bit++ {
		ctBad := append([]byte(nil), asuraCT...)
		ctBad[bit/8] ^= 1 << (bit % 8)
		dstBuf := make([]byte, len(asuraCT))
		for i := range dstBuf {
			dstBuf[i] = 0xEE
		}
		if !areionpq.AsuraSIVDecryptInPlace(&asuraKey, &nonce32, ad, dstBuf, ctBad, &asuraTag) {
			asuraCTBitRejects++
			allZero := true
			for _, v := range dstBuf {
				if v != 0 {
					allZero = false
					break
				}
			}
			if allZero {
				asuraCTBitZeroed++
			}
		}
	}
	asuraTagBitRejects := 0
	for bit := 0; bit < 256; bit++ {
		tagBad := asuraTag
		tagBad[bit/8] ^= 1 << (bit % 8)
		if _, ok := areionpq.AsuraSIVDecrypt(&asuraKey, &nonce32, ad, asuraCT, &tagBad); !ok {
			asuraTagBitRejects++
		}
	}

	fmt.Println("=== Go Empirical VOLE / QuickSilver, TEM2-SIV & ASURA-SIV Audit ===")
	fmt.Printf("GF(2^128) field axioms (comm/assoc/dist/Frob):    %d / %d PASS\n", fieldPass, nField)
	fmt.Printf("GF(2^256) field axioms (comm/assoc/dist/Frob):    %d / %d PASS\n", field256Pass, nField)
	fmt.Printf("GF(2^256) irreducibility & norm invertibility:    %d / %d PASS (Tr(x^127)=1, Y^(2^128)=Y^1)\n", field256InvPass, nField)
	fmt.Printf("Orthomorphism difference non-degeneracy:          %d / %d PASS\n", orthoPass, nField)
	fmt.Printf("QuickSilver GF(2^128) 32-S-box VOLE check:        %d / %d PASS\n", qsValidPass, nQS)
	fmt.Printf("QuickSilver GF(2^128) 1-bit corruption rejection: %d / %d (100.0%%)\n", qsCorruptRej, nQS)
	fmt.Printf("QuickSilver GF(2^256) 32-S-box VOLE check:        %d / %d PASS\n", qs256ValidPass, nQS)
	fmt.Printf("QuickSilver GF(2^256) 1-bit corruption rejection: %d / %d (100.0%%)\n", qs256CorruptRej, nQS)
	fmt.Printf("TEM2-SIV tag avalanche (meanHW / minHW / maxHW):  %.5f / %.5f / %.5f (maxChi2=%.2f)\n",
		stSIV.meanHW, stSIV.minHW, stSIV.maxHW, stSIV.maxChi2)
	fmt.Printf("TEM2-SIV 1-bit ciphertext forgery rejections:     %d / %d (zeroized: %d / %d)\n",
		ctBitRejects, len(ct)*8, ctBitZeroed, len(ct)*8)
	fmt.Printf("TEM2-SIV 1-bit tag forgery rejections:            %d / 256 (100.0%%)\n", tagBitRejects)
	fmt.Printf("ASURA-SIV tag avalanche (meanHW / minHW / maxHW): %.5f / %.5f / %.5f (maxChi2=%.2f)\n",
		stAsuraSIV.meanHW, stAsuraSIV.minHW, stAsuraSIV.maxHW, stAsuraSIV.maxChi2)
	fmt.Printf("ASURA-SIV 1-bit ciphertext forgery rejections:    %d / %d (zeroized: %d / %d)\n",
		asuraCTBitRejects, len(asuraCT)*8, asuraCTBitZeroed, len(asuraCT)*8)
	fmt.Printf("ASURA-SIV 1-bit tag forgery rejections:           %d / 256 (100.0%%)\n", asuraTagBitRejects)

	if fieldPass != nField || field256Pass != nField || field256InvPass != nField || orthoPass != nField ||
		qsValidPass != nQS || qsCorruptRej != nQS || qs256ValidPass != nQS || qs256CorruptRej != nQS ||
		math.Abs(stSIV.meanHW-0.5) > 0.006 || ctBitRejects != len(ct)*8 || ctBitZeroed != len(ct)*8 || tagBitRejects != 256 ||
		math.Abs(stAsuraSIV.meanHW-0.5) > 0.006 || asuraCTBitRejects != len(asuraCT)*8 || asuraCTBitZeroed != len(asuraCT)*8 || asuraTagBitRejects != 256 {
		panic("VOLE / TEM2-SIV / ASURA-SIV verification failed")
	}
}
