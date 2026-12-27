package areionpq

import (
	"crypto/subtle"
	"encoding/binary"
	"runtime"
)

var asuraRoundConstants = [13][16]byte{
	{0x9d, 0x7b, 0x81, 0x75, 0xf0, 0xfe, 0xc5, 0xb2, 0x0a, 0xc0, 0x20, 0xe6, 0x4c, 0x70, 0x84, 0x06},
	{0x8b, 0x66, 0x1b, 0x4b, 0x6a, 0x99, 0x2f, 0x5c, 0xb8, 0x21, 0x0c, 0x8a, 0xf8, 0x98, 0xb4, 0x98},
	{0x34, 0x02, 0x09, 0xc9, 0x21, 0x2f, 0x71, 0x55, 0x11, 0xdc, 0x94, 0xe4, 0x3b, 0x4b, 0x8f, 0x9d},
	{0xb7, 0x6b, 0x00, 0x4f, 0x5b, 0x7b, 0xd2, 0xd6, 0x0e, 0x6b, 0x82, 0xe3, 0x16, 0x4f, 0x86, 0x53},
	{0xcb, 0xb0, 0x24, 0x6b, 0xba, 0x99, 0x83, 0x3b, 0xb2, 0x72, 0xb4, 0x77, 0x33, 0x44, 0x92, 0xeb},
	{0x7e, 0xcd, 0x36, 0x9d, 0xe3, 0xa5, 0xb2, 0xa2, 0x42, 0x0c, 0x39, 0x89, 0xe7, 0x45, 0x0f, 0x29},
	{0x6c, 0xc2, 0x15, 0x41, 0x5e, 0x84, 0x8f, 0x79, 0x7b, 0x86, 0xbc, 0x92, 0x24, 0x53, 0x8b, 0x21},
	{0x29, 0xca, 0xa7, 0x6a, 0x9f, 0x65, 0xb6, 0x67, 0x70, 0x77, 0x5a, 0x9b, 0xd8, 0xd8, 0x8b, 0x7c},
	{0x4d, 0x0d, 0x63, 0x5f, 0x2b, 0x2f, 0x7f, 0xc9, 0x98, 0x48, 0x7f, 0x34, 0x29, 0x9a, 0x75, 0x7f},
	{0x86, 0x30, 0x84, 0x6b, 0xbb, 0x30, 0x3b, 0x84, 0xca, 0x18, 0x79, 0x58, 0x54, 0x22, 0x6d, 0x36},
	{0x82, 0x07, 0xbd, 0x47, 0x9e, 0x9d, 0x0b, 0xd9, 0x2f, 0x98, 0x38, 0x99, 0xc6, 0x92, 0x8b, 0x62},
	{0x3c, 0xdf, 0x87, 0x4b, 0x6a, 0x9e, 0xb5, 0x39, 0x46, 0xfa, 0x51, 0x16, 0xfa, 0x79, 0x23, 0x5c},
	{0xd6, 0x75, 0xa2, 0x2c, 0xb5, 0x28, 0xe7, 0xf2, 0xe4, 0xe9, 0x73, 0x6f, 0x88, 0x54, 0xb2, 0x58},
}

var asuraKappaPerm = [32]byte{
	11, 28, 1, 2, 31, 0, 21, 22, 3, 20, 9, 10, 23, 8, 29, 30,
	27, 12, 17, 18, 15, 16, 5, 6, 19, 4, 25, 26, 7, 24, 13, 14,
}

func asuraPadKey128(k32 *[32]byte, k16 *[16]byte) {
	copy(k32[0:16], k16[0:16])
	for j := 0; j < 16; j++ {
		k32[16+j] = k16[(j+5)&15]
	}
}

func asuraGFMul2Byte(b byte) byte {
	return (b << 1) ^ (-(b >> 7) & 0x1b)
}

func asuraKappaSoftware(k *[32]byte) {
	var next [32]byte
	for i := 0; i < 32; i++ {
		next[i] = asuraGFMul2Byte(k[asuraKappaPerm[i]])
	}
	*k = next
	clear(next[:])
	runtime.KeepAlive(&next)
}

func asuraPerm256Split(x0, x1, p0, p1 *[16]byte) {
	for i := 0; i < 8; i++ {
		x0[i] = p0[2*i]
		x0[8+i] = p1[2*i]
		x1[i] = p0[2*i+1]
		x1[8+i] = p1[2*i+1]
	}
}

// bsInvSubBytes evaluates the constant-time combinational AES inverse S-box circuit.
func bsInvSubBytes(q *bsState) {
	p05 := q[0] ^ q[5]
	p14 := q[1] ^ q[4]
	p27 := q[2] ^ q[7]
	p36 := q[3] ^ q[6]

	u7 := ^(p27 ^ q[5])
	u6 := p36 ^ q[0]
	u5 := ^(p14 ^ q[7])
	u4 := p05 ^ q[2]
	u3 := p36 ^ q[1]
	u2 := p27 ^ q[4]
	u1 := p05 ^ q[3]
	u0 := p14 ^ q[6]

	y14 := u3 ^ u5
	y13 := u0 ^ u6
	y9 := u0 ^ u3
	y8 := u0 ^ u5
	t0 := u1 ^ u2
	y1 := t0 ^ u7
	y4 := y1 ^ u3
	y12 := y13 ^ y14
	y2 := y1 ^ u0
	y5 := y1 ^ u6
	y3 := y5 ^ y8
	t1 := u4 ^ y12
	y15 := t1 ^ u5
	y20 := t1 ^ u1
	y6 := y15 ^ u7
	y10 := y15 ^ t0
	y11 := y20 ^ y9
	y7 := u7 ^ y11
	y17 := y10 ^ y11
	y19 := y10 ^ y8
	y16 := t0 ^ y11
	y21 := y13 ^ y16
	y18 := u0 ^ y16

	t2 := y12 & y15
	t3 := y3 & y6
	t4 := t3 ^ t2
	t5 := y4 & u7
	t6 := t5 ^ t2
	t7 := y13 & y16
	t8 := y5 & y1
	t9 := t8 ^ t7
	t10 := y2 & y7
	t11 := t10 ^ t7
	t12 := y9 & y11
	t13 := y14 & y17
	t14 := t13 ^ t12
	t15 := y8 & y10
	t16 := t15 ^ t12
	t17 := t4 ^ t14
	t18 := t6 ^ t16
	t19 := t9 ^ t14
	t20 := t11 ^ t16
	t21 := t17 ^ y20
	t22 := t18 ^ y19
	t23 := t19 ^ y21
	t24 := t20 ^ y18

	t25 := t21 ^ t22
	t26 := t21 & t23
	t27 := t24 ^ t26
	t28 := t25 & t27
	t29 := t28 ^ t22
	t30 := t23 ^ t24
	t31 := t22 ^ t26
	t32 := t31 & t30
	t33 := t32 ^ t24
	t34 := t23 ^ t33
	t35 := t27 ^ t33
	t36 := t24 & t35
	t37 := t36 ^ t34
	t38 := t27 ^ t36
	t39 := t29 & t38
	t40 := t25 ^ t39
	t41 := t40 ^ t37
	t42 := t29 ^ t33
	t43 := t29 ^ t40
	t44 := t33 ^ t37
	t45 := t42 ^ t41

	z0 := t44 & y15
	z1 := t37 & y6
	z2 := t33 & u7
	z3 := t43 & y16
	z4 := t40 & y1
	z5 := t29 & y7
	z6 := t42 & y11
	z7 := t45 & y17
	z8 := t41 & y10
	z9 := t44 & y12
	z10 := t37 & y3
	z11 := t33 & y4
	z12 := t43 & y13
	z13 := t40 & y5
	z14 := t29 & y2
	z15 := t42 & y9
	z16 := t45 & y14
	z17 := t41 & y8

	t46 := z15 ^ z16
	t47 := z10 ^ z11
	t48 := z5 ^ z13
	t49 := z9 ^ z10
	t50 := z2 ^ z12
	t51 := z2 ^ z5
	t52 := z7 ^ z8
	t53 := z0 ^ z3
	t54 := z6 ^ z7
	t55 := z16 ^ z17
	t56 := z12 ^ t48
	t57 := t50 ^ t53
	t58 := z4 ^ t46
	t59 := z3 ^ t54
	t60 := t46 ^ t57
	t61 := z14 ^ t57
	t62 := t52 ^ t58
	t63 := t49 ^ t58
	t64 := z4 ^ t59
	t65 := t61 ^ t62
	t66 := z1 ^ t63
	w7 := t59 ^ t63
	w1 := t56 ^ t62
	w0 := t48 ^ t60
	t67 := t64 ^ t65
	w4 := t53 ^ t66
	w3 := t51 ^ t66
	w2 := t47 ^ t65
	w6 := t64 ^ w4
	w5 := t55 ^ t67

	q05 := w0 ^ w5
	q14 := w1 ^ w4
	q27 := w2 ^ w7
	q36 := w3 ^ w6

	q[0] = q27 ^ w5
	q[1] = q36 ^ w0
	q[2] = q14 ^ w7
	q[3] = q05 ^ w2
	q[4] = q36 ^ w1
	q[5] = q27 ^ w4
	q[6] = q05 ^ w3
	q[7] = q14 ^ w6
}

func bsPack2(q *bsState, b0, b1 *[16]byte) {
	u00, u10 := bsPrepBlock(binary.LittleEndian.Uint64(b0[0:8]), binary.LittleEndian.Uint64(b0[8:16]))
	u01, u11 := bsPrepBlock(binary.LittleEndian.Uint64(b1[0:8]), binary.LittleEndian.Uint64(b1[8:16]))
	for k := uint(0); k < 8; k++ {
		c0 := ((u00 >> k) & bsByte0Mask) | (((u01 >> k) & bsByte0Mask) << 1)
		c1 := ((u10 >> k) & bsByte0Mask) | (((u11 >> k) & bsByte0Mask) << 1)
		q[k] = c0 | (c1 << 4)
	}
}

func bsUnpack2(q *bsState, b0, b1 *[16]byte) {
	var u00, u10, u01, u11 uint64
	for k := uint(0); k < 8; k++ {
		xk := q[k]
		u00 |= (xk & bsByte0Mask) << k
		u01 |= ((xk >> 1) & bsByte0Mask) << k
		u10 |= ((xk >> 4) & bsByte0Mask) << k
		u11 |= ((xk >> 5) & bsByte0Mask) << k
	}
	lo0, hi0 := bsUnprepBlock(u00, u10)
	lo1, hi1 := bsUnprepBlock(u01, u11)
	binary.LittleEndian.PutUint64(b0[0:8], lo0)
	binary.LittleEndian.PutUint64(b0[8:16], hi0)
	binary.LittleEndian.PutUint64(b1[0:8], lo1)
	binary.LittleEndian.PutUint64(b1[8:16], hi1)
}

func bsRoundNoKey(q *bsState) {
	bsSubBytes(q)
	bsShiftRows(q)
	bsMixColumns(q)
}

func bsInvRoundNoKey(q *bsState) {
	bsInvShiftRows(q)
	bsInvSubBytes(q)
	bsInvMixColumns(q)
}

func softSRMC2(out0, out1, in0, in1 *[16]byte) {
	var q bsState
	bsPack2(&q, in0, in1)
	bsMixColumns(&q)
	bsShiftRows(&q)
	bsUnpack2(&q, out0, out1)
	clear(q[:])
	runtime.KeepAlive(&q)
}

func softSRMC1(out, in *[16]byte) {
	var q bsState
	bsPack1(&q, in)
	bsMixColumns(&q)
	bsShiftRows(&q)
	bsUnpack1(&q, out)
	clear(q[:])
	runtime.KeepAlive(&q)
}

func softISRIMC1(out, in *[16]byte) {
	var q bsState
	bsPack1(&q, in)
	bsInvMixColumns(&q)
	bsInvShiftRows(&q)
	bsUnpack1(&q, out)
	clear(q[:])
	runtime.KeepAlive(&q)
}

//go:noinline
func extractWitnessAsura256SoftwareBody(c *[32]byte, w *[352]byte, m, key *[32]byte, tweak *[16]byte) {
	var k [32]byte
	var t, x0, x1, u0, u1, wy0, wy1, v0, v1, p0, p1 [16]byte
	var q bsState
	k = *key
	t = *tweak
	copy(x0[:], m[0:16])
	copy(x1[:], m[16:32])

	for r := 0; r < 6; r++ {
		for i := 0; i < 16; i++ {
			u0[i] = x0[i] ^ t[i] ^ k[i] ^ asuraRoundConstants[2*r][i]
			u1[i] = x1[i] ^ t[i] ^ k[16+i]
		}
		bsPack2(&q, &u0, &u1)
		bsInvRoundNoKey(&q)
		bsUnpack2(&q, &wy0, &wy1)
		copy(w[64*r:64*r+16], wy0[:])
		copy(w[64*r+16:64*r+32], wy1[:])

		bsPack1(&q, &t)
		bsRoundNoKey(&q)
		bsUnpack1(&q, &t)
		asuraKappaSoftware(&k)

		for i := 0; i < 16; i++ {
			v0[i] = wy0[i] ^ t[i] ^ k[i] ^ asuraRoundConstants[2*r+1][i]
			v1[i] = wy1[i] ^ t[i] ^ k[16+i]
		}
		bsPack2(&q, &v0, &t)
		bsRoundNoKey(&q)
		bsUnpack2(&q, &p0, &t)

		bsPack1(&q, &v1)
		bsInvRoundNoKey(&q)
		bsUnpack1(&q, &p1)

		asuraKappaSoftware(&k)

		if r < 5 {
			asuraPerm256Split(&x0, &x1, &p0, &p1)
			copy(w[64*r+32:64*r+48], x0[:])
			copy(w[64*r+48:64*r+64], x1[:])
		}
	}

	for i := 0; i < 16; i++ {
		c[i] = p0[i] ^ t[i] ^ k[i] ^ asuraRoundConstants[12][i]
		c[16+i] = p1[i] ^ t[i] ^ k[16+i]
	}

	clear(q[:])
	clear(k[:])
	clear(t[:])
	clear(x0[:])
	clear(x1[:])
	clear(u0[:])
	clear(u1[:])
	clear(wy0[:])
	clear(wy1[:])
	clear(v0[:])
	clear(v1[:])
	clear(p0[:])
	clear(p1[:])
	runtime.KeepAlive(&q)
	runtime.KeepAlive(&k)
	runtime.KeepAlive(&t)
	runtime.KeepAlive(&x0)
	runtime.KeepAlive(&x1)
	runtime.KeepAlive(&u0)
	runtime.KeepAlive(&u1)
	runtime.KeepAlive(&wy0)
	runtime.KeepAlive(&wy1)
	runtime.KeepAlive(&v0)
	runtime.KeepAlive(&v1)
	runtime.KeepAlive(&p0)
	runtime.KeepAlive(&p1)
}

func extractWitnessAsura256Software(c *[32]byte, w *[352]byte, m, key *[32]byte, tweak *[16]byte) {
	preGrowSoftwareStack()
	extractWitnessAsura256SoftwareBody(c, w, m, key, tweak)
	wipeSoftwareStack()
	clobberScratchGPRs()
}

func asuraCheckSBoxBlock(x, s *[16]byte) byte {
	var diff byte
	for j := 0; j < 16; j++ {
		xj := x[j]
		sj := s[j]
		uj := GF256Sq(xj)
		yj := GF256AffineInv(sj)
		wj := GF256Sq(yj)
		diff |= (GF256Mul(uj, yj) ^ xj) | (GF256Mul(wj, xj) ^ yj)
	}
	return diff
}

//go:noinline
func verifyWitnessAsura256SoftwareDiff(m, c, key *[32]byte, tweak *[16]byte, w *[352]byte) byte {
	var k [32]byte
	var t, x0, x1, u0, u1, y0, y1, v0, v1, p0, p1, z0, z1, s0 [16]byte
	var qT bsState
	k = *key
	t = *tweak
	copy(x0[:], m[0:16])
	copy(x1[:], m[16:32])
	bsPack1(&qT, &t)

	var diff byte
	for r := 0; r < 6; r++ {
		for i := 0; i < 16; i++ {
			u0[i] = x0[i] ^ t[i] ^ k[i] ^ asuraRoundConstants[2*r][i]
			u1[i] = x1[i] ^ t[i] ^ k[16+i]
		}
		copy(y0[:], w[64*r:64*r+16])
		copy(y1[:], w[64*r+16:64*r+32])

		softSRMC2(&z0, &z1, &y0, &y1)
		diff |= asuraCheckSBoxBlock(&z0, &u0)
		diff |= asuraCheckSBoxBlock(&z1, &u1)

		bsRoundNoKey(&qT)
		bsUnpack1(&qT, &t)
		asuraKappaSoftware(&k)

		for i := 0; i < 16; i++ {
			v0[i] = y0[i] ^ t[i] ^ k[i] ^ asuraRoundConstants[2*r+1][i]
			v1[i] = y1[i] ^ t[i] ^ k[16+i]
		}

		bsRoundNoKey(&qT)
		bsUnpack1(&qT, &t)
		asuraKappaSoftware(&k)

		if r < 5 {
			copy(x0[:], w[64*r+32:64*r+48])
			copy(x1[:], w[64*r+48:64*r+64])
			for i := 0; i < 8; i++ {
				p0[2*i] = x0[i]
				p0[2*i+1] = x1[i]
				p1[2*i] = x0[8+i]
				p1[2*i+1] = x1[8+i]
			}
		} else {
			for i := 0; i < 16; i++ {
				p0[i] = c[i] ^ t[i] ^ k[i] ^ asuraRoundConstants[12][i]
				p1[i] = c[16+i] ^ t[i] ^ k[16+i]
			}
		}

		softISRIMC1(&s0, &p0)
		softSRMC1(&z1, &p1)
		diff |= asuraCheckSBoxBlock(&v0, &s0)
		diff |= asuraCheckSBoxBlock(&z1, &v1)
	}

	clear(qT[:])
	clear(k[:])
	clear(t[:])
	clear(x0[:])
	clear(x1[:])
	clear(u0[:])
	clear(u1[:])
	clear(y0[:])
	clear(y1[:])
	clear(v0[:])
	clear(v1[:])
	clear(p0[:])
	clear(p1[:])
	clear(z0[:])
	clear(z1[:])
	clear(s0[:])
	runtime.KeepAlive(&qT)
	runtime.KeepAlive(&k)
	runtime.KeepAlive(&t)
	runtime.KeepAlive(&x0)
	runtime.KeepAlive(&x1)
	runtime.KeepAlive(&u0)
	runtime.KeepAlive(&u1)
	runtime.KeepAlive(&y0)
	runtime.KeepAlive(&y1)
	runtime.KeepAlive(&v0)
	runtime.KeepAlive(&v1)
	runtime.KeepAlive(&p0)
	runtime.KeepAlive(&p1)
	runtime.KeepAlive(&z0)
	runtime.KeepAlive(&z1)
	runtime.KeepAlive(&s0)
	return diff
}

//go:noinline
func verifyWitnessAsura256SoftwareBody(m, c, key *[32]byte, tweak *[16]byte, w *[352]byte) bool {
	diff := verifyWitnessAsura256SoftwareDiff(m, c, key, tweak, w)
	return subtle.ConstantTimeByteEq(diff, 0) == 1
}

func verifyWitnessAsura256Internal(m, c, key *[32]byte, tweak *[16]byte, w *[352]byte) bool {
	if hasHardwareExtractWitness256() {
		var cExp [32]byte
		var wExp [352]byte
		dispatchExtractWitnessAsura256(&cExp, &wExp, m, key, tweak)
		eq := hwCtEqBlocks32Asm(&c[0], &cExp[0], 1) & hwCtEqBlocks32Asm(&w[0], &wExp[0], 11)
		ok := eq == 1
		eq = 0
		clear(cExp[:])
		clear(wExp[:])
		runtime.KeepAlive(&cExp)
		runtime.KeepAlive(&wExp)
		clobberScratchGPRs()
		return ok
	}
	preGrowSoftwareStack()
	ok := verifyWitnessAsura256SoftwareBody(m, c, key, tweak, w)
	wipeSoftwareStack()
	clobberScratchGPRs()
	return ok
}
