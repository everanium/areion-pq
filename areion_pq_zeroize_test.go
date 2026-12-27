package areionpq

import (
	"encoding/binary"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"testing"
	"unsafe"
)

var areionPQSink uint64

//go:noinline
func leakyAreionFrame(secret uint64, i int) {
	var frame [64]uint64
	for j := range frame {
		frame[j] = secret
	}
	areionPQSink = frame[(i+1)%len(frame)]
}

func bytesToNonZeroWords(bufs ...[]byte) []uint64 {
	var out []uint64
	for _, b := range bufs {
		for i := 0; i+8 <= len(b); i += 8 {
			wLE := binary.LittleEndian.Uint64(b[i : i+8])
			if wLE != 0 {
				out = append(out, wLE)
			}
			if wNat := binary.NativeEndian.Uint64(b[i : i+8]); wNat != 0 && wNat != wLE {
				out = append(out, wNat)
			}
		}
	}
	return out
}

func isNonTrivialWord32(u uint32) bool {
	return u != 0 && u != uint32(areionResidueSentinel&0xFFFFFFFF) &&
		(u&0xff) != 0 && ((u>>8)&0xff) != 0 && ((u>>16)&0xff) != 0 && ((u>>24)&0xff) != 0
}

func matchWord32On32Bit(w, t uint64) (uint64, bool) {
	if unsafe.Sizeof(uintptr(0)) != 4 {
		return 0, false
	}
	wLo := uint32(w)
	wHi := uint32(w >> 32)
	tLo := uint32(t)
	tHi := uint32(t >> 32)
	if isNonTrivialWord32(tLo) && (wLo == tLo || wHi == tLo) {
		return uint64(tLo), true
	}
	if isNonTrivialWord32(tHi) && (wLo == tHi || wHi == tHi) {
		return uint64(tHi), true
	}
	return 0, false
}

func scanForAreionWords(window *[areionTotalWords]uint64, targets []uint64) (uint64, int, bool) {
	for i, w := range window {
		if w == 0 || (i < areionStackWords && w == areionResidueSentinel) {
			continue
		}
		for _, t := range targets {
			if t != 0 && w == t {
				return t, i * 8, true
			}
			if i < areionStackWords {
				if m32, ok := matchWord32On32Bit(w, t); ok {
					return m32, i * 8, true
				}
			}
		}
	}
	return 0, 0, false
}

func scanForAreionWordsInStack(window *[areionTotalWords]uint64, targets []uint64) (uint64, int, bool) {
	for i := 0; i < areionStackWords; i++ {
		w := window[i]
		if w == 0 || w == areionResidueSentinel {
			continue
		}
		for _, t := range targets {
			if t != 0 && w == t {
				return t, i * 8, true
			}
			if m32, ok := matchWord32On32Bit(w, t); ok {
				return m32, i * 8, true
			}
		}
	}
	return 0, 0, false
}

func scanForAreionWordsInRegs(window *[areionTotalWords]uint64, targets []uint64) (uint64, int, bool) {
	for i := areionStackWords; i < len(window); i++ {
		w := window[i]
		if w == 0 {
			continue
		}
		for _, t := range targets {
			if t != 0 && w == t {
				return t, i * 8, true
			}
		}
	}
	return 0, 0, false
}

// TestFusedKernelsLeaveNoSecretInFrame verifies that every hardware-accelerated
// and software-fallback primitive in areionpq wipes its vector registers,
// scratch GPRs, and stack frame slots before returning across all supported tiers.
func TestFusedKernelsLeaveNoSecretInFrame(t *testing.T) {
	if raceEnabled {
		t.Skip("skipping raw stack/register frame inspection under -race instrumentation")
	}
	res := new([areionTotalWords]uint64)

	t.Run("NegativeControl_Stack", func(t *testing.T) {
		const canary = uint64(0xCAFEBABE13579BDF)
		idx := 3
		written := captureAreionFrameAndRegResidue(func() {
			leakyAreionFrame(canary, idx)
		}, res)
		runtime.KeepAlive(areionPQSink)
		if written == 0 {
			t.Fatal("negative control failed: no stack words were written inside the probe window")
		}
		if _, _, found := scanForAreionWordsInStack(res, []uint64{canary}); !found {
			t.Fatal("negative control failed: stack canary written to callee frame was not observed in stack window")
		}
	})

	t.Run("NegativeControl_SIMDAndGPR", func(t *testing.T) {
		if !hasSIMDRegProbe {
			t.Skip("register probe assembly not active on this build target")
		}
		const mask = uint64(0x5555555555555555)
		const secret = uint64(0xFEEDFACECAFEBEEF)
		masked := secret ^ mask
		written := captureAreionFrameAndRegResidue(func() {
			dirtySIMDRegForTest(masked)
		}, res)
		if written == 0 {
			t.Fatal("negative control failed: no stack words were written inside the probe window")
		}
		if _, _, found := scanForAreionWordsInRegs(res, []uint64{secret}); !found {
			t.Fatal("negative control failed: register canary left in X2/V2/R12 was not observed by post-RET register dump")
		}
	})

	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	for _, tier := range AvailableTiers() {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			// 1. Direct architecture assembly kernels
			if tier != "purego" {
				testAreionPQArchAsmKernels(t, tier, res)
			}

			// 2. Dispatched internal hooks (pointer-based, zero stack/reg residue for all inputs & outputs)
			c := new([32]byte)
			w := new([288]byte)
			m := new([32]byte)
			k1 := new([32]byte)
			k2 := new([32]byte)
			for i := 0; i < 32; i++ {
				m[i] = byte(0x11 + i*3)
				k1[i] = byte(0x57 + i*5)
				k2[i] = byte(0x9B + i*7)
			}
			if written := captureAreionFrameAndRegResidue(func() {
				dispatchExtractWitness256(c, w, m, k1, k2, &roundConstantsP1)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchExtractWitness256: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(m[:], k1[:], k2[:], c[:], w[:])); found {
				t.Fatalf("[%s] dispatchExtractWitness256 leaked word %#016x at offset %d", tier, word, off)
			}

			if written := captureAreionFrameAndRegResidue(func() {
				_ = VerifyWitness256(m, c, k1, k2, w)
			}, res); written == 0 {
				t.Fatalf("[%s] VerifyWitness256: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(m[:], k1[:], k2[:], c[:])); found {
				t.Fatalf("[%s] VerifyWitness256 leaked word %#016x at offset %d", tier, word, off)
			}

			// 3. Dispatched GF(2^128) Mul and PolyMAC
			gfOut := new([16]byte)
			gfA := new([16]byte)
			gfB := new([16]byte)
			for i := 0; i < 16; i++ {
				gfA[i] = byte(0x29 + i*7)
				gfB[i] = byte(0x6D + i*11)
			}
			if written := captureAreionFrameAndRegResidue(func() {
				dispatchGF128Mul(gfOut, gfA, gfB)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchGF128Mul: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(gfA[:], gfB[:], gfOut[:])); found {
				t.Fatalf("[%s] dispatchGF128Mul leaked word %#016x at offset %d", tier, word, off)
			}

			pmAcc := new([16]byte)
			pmOrigAcc := new([16]byte)
			pmA := new([64]byte)
			pmB := new([64]byte)
			pmChi := new([16]byte)
			for i := 0; i < 16; i++ {
				pmOrigAcc[i] = byte(0x33 + i*5)
				pmChi[i] = byte(0x77 + i*9)
			}
			for i := 0; i < 64; i++ {
				pmA[i] = byte(0x43 + i*3)
				pmB[i] = byte(0x8B + i*7)
			}
			*pmAcc = *pmOrigAcc
			if written := captureAreionFrameAndRegResidue(func() {
				dispatchGF128PolyMAC(pmAcc, pmA[:], pmB[:], pmChi)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchGF128PolyMAC: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(pmOrigAcc[:], pmAcc[:], pmA[:], pmB[:], pmChi[:])); found {
				t.Fatalf("[%s] dispatchGF128PolyMAC leaked word %#016x at offset %d", tier, word, off)
			}

			// 4. Dispatched VOLE XOR Row & SLH WOTS Chain 256x4
			vxDst := new([137]byte)
			vxOrig := new([137]byte)
			vxSrc := new([137]byte)
			for i := range vxDst {
				vxOrig[i] = byte(0x1D + i*5)
				vxSrc[i] = byte(0xA9 + i*3)
			}
			*vxDst = *vxOrig
			if written := captureAreionFrameAndRegResidue(func() {
				dispatchVOLEXorRow(vxDst[:], vxSrc[:])
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchVOLEXorRow: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(vxOrig[:], vxDst[:], vxSrc[:])); found {
				t.Fatalf("[%s] dispatchVOLEXorRow leaked word %#016x at offset %d", tier, word, off)
			}

			wotsOut := new([4][32]byte)
			wotsIn := new([4][32]byte)
			wotsAdrs := new([4][32]byte)
			kpub1 := new([32]byte)
			kpub2 := new([32]byte)
			for i := 0; i < 32; i++ {
				kpub1[i] = byte(0x51 + i*3)
				kpub2[i] = byte(0x93 + i*5)
			}
			for l := 0; l < 4; l++ {
				for i := 0; i < 32; i++ {
					wotsIn[l][i] = byte(0x21 + l*17 + i*7)
					wotsAdrs[l][i] = byte(0x11 + l*13 + i*3)
				}
			}
			if written := captureAreionFrameAndRegResidue(func() {
				dispatchSLHWOTSChain256x4(wotsOut, wotsIn, wotsAdrs, kpub1, kpub2, 0, 3)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchSLHWOTSChain256x4: probe missed stack window", tier)
			}
			wotsTargets := bytesToNonZeroWords(kpub1[:], kpub2[:])
			for l := 0; l < 4; l++ {
				wotsTargets = append(wotsTargets, bytesToNonZeroWords(wotsIn[l][:], wotsOut[l][:])...)
			}
			if word, off, found := scanForAreionWords(res, wotsTargets); found {
				t.Fatalf("[%s] dispatchSLHWOTSChain256x4 leaked word %#016x at offset %d", tier, word, off)
			}

			// 5. Public API secret-input zeroization checks
			cPub := new([32]byte)
			wPub := new([288]byte)
			if written := captureAreionFrameAndRegResidue(func() {
				ExtractWitness256(cPub, wPub, m, k1, k2)
			}, res); written == 0 {
				t.Fatalf("[%s] ExtractWitness256: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(m[:], k1[:], k2[:], cPub[:], wPub[:])); found {
				t.Fatalf("[%s] ExtractWitness256 leaked word %#016x at offset %d", tier, word, off)
			}

			cP2 := new([32]byte)
			wP2 := new([288]byte)
			if written := captureAreionFrameAndRegResidue(func() {
				ExtractWitness256P2(cP2, wP2, m, k1, k2)
			}, res); written == 0 {
				t.Fatalf("[%s] ExtractWitness256P2: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(m[:], k1[:], k2[:], cP2[:], wP2[:])); found {
				t.Fatalf("[%s] ExtractWitness256P2 leaked word %#016x at offset %d", tier, word, off)
			}

			cEM2 := new([32]byte)
			wEM2 := new([576]byte)
			if written := captureAreionFrameAndRegResidue(func() {
				ExtractWitnessEM2_256(cEM2, wEM2, m, k1, k2)
			}, res); written == 0 {
				t.Fatalf("[%s] ExtractWitnessEM2_256: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(m[:], k1[:], k2[:], cEM2[:], wEM2[:])); found {
				t.Fatalf("[%s] ExtractWitnessEM2_256 leaked word %#016x at offset %d", tier, word, off)
			}

			wZero288 := new([288]byte)
			wZero576 := new([576]byte)
			if written := captureAreionFrameAndRegResidue(func() {
				if !VerifyWitness256(m, cPub, k1, k2, wPub) || VerifyWitness256(m, cPub, k1, k2, wZero288) {
					t.Errorf("[%s] VerifyWitness256 unexpected verdict", tier)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] VerifyWitness256: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(m[:], k1[:], k2[:], cPub[:], wPub[:])); found {
				t.Fatalf("[%s] VerifyWitness256 leaked word %#016x at offset %d", tier, word, off)
			}

			if written := captureAreionFrameAndRegResidue(func() {
				if !VerifyWitness256P2(m, cP2, k1, k2, wP2) || VerifyWitness256P2(m, cP2, k1, k2, wZero288) {
					t.Errorf("[%s] VerifyWitness256P2 unexpected verdict", tier)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] VerifyWitness256P2: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(m[:], k1[:], k2[:], cP2[:], wP2[:])); found {
				t.Fatalf("[%s] VerifyWitness256P2 leaked word %#016x at offset %d", tier, word, off)
			}

			if written := captureAreionFrameAndRegResidue(func() {
				if !VerifyWitnessEM2_256(m, cEM2, k1, k2, wEM2) || VerifyWitnessEM2_256(m, cEM2, k1, k2, wZero576) {
					t.Errorf("[%s] VerifyWitnessEM2_256 unexpected verdict", tier)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] VerifyWitnessEM2_256: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(m[:], k1[:], k2[:], cEM2[:], wEM2[:])); found {
				t.Fatalf("[%s] VerifyWitnessEM2_256 leaked word %#016x at offset %d", tier, word, off)
			}

			gfPubOut := new([16]byte)
			if written := captureAreionFrameAndRegResidue(func() {
				*gfPubOut = GF128Mul(gfA, gfB)
			}, res); written == 0 {
				t.Fatalf("[%s] GF128Mul: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(gfA[:], gfB[:])); found {
				t.Fatalf("[%s] GF128Mul leaked word %#016x at offset %d", tier, word, off)
			}

			pmSliceA := make([][16]byte, 4)
			pmSliceB := make([][16]byte, 4)
			for i := 0; i < 4; i++ {
				copy(pmSliceA[i][:], pmA[16*i:16*(i+1)])
				copy(pmSliceB[i][:], pmB[16*i:16*(i+1)])
			}
			if written := captureAreionFrameAndRegResidue(func() {
				*gfPubOut = GF128PolyMAC(pmSliceA, pmSliceB, pmChi)
			}, res); written == 0 {
				t.Fatalf("[%s] GF128PolyMAC: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(pmA[:], pmB[:], pmChi[:])); found {
				t.Fatalf("[%s] GF128PolyMAC leaked word %#016x at offset %d", tier, word, off)
			}

			// 6. KDFExpand and TEM2SIVEncryptInPlace / TEM2SIVDecryptInPlace
			secret := new([32]byte)
			ctx := new([16]byte)
			kdfOut := new([128]byte)
			for i := range secret {
				secret[i] = byte(0x63 + i*5)
			}
			for i := range ctx {
				ctx[i] = byte(0x41 + i*3)
			}
			if written := captureAreionFrameAndRegResidue(func() {
				KDFExpand(secret[:], ctx[:], kdfOut[:])
			}, res); written == 0 {
				t.Fatalf("[%s] KDFExpand: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(secret[:], ctx[:])); found {
				t.Fatalf("[%s] KDFExpand leaked word %#016x at offset %d", tier, word, off)
			}

			sivKey := new([128]byte)
			sivNonce := new([32]byte)
			sivAD := new([32]byte)
			sivPT := new([96]byte)
			sivCT := new([96]byte)
			sivDec := new([96]byte)
			sivTag := new([32]byte)
			for i := range sivKey {
				sivKey[i] = byte(0x71 + i*3)
			}
			for i := range sivNonce {
				sivNonce[i] = byte(0x83 + i*5)
				sivAD[i] = byte(0x97 + i*7)
			}
			for i := range sivPT {
				sivPT[i] = byte(0xA1 + i*11)
			}
			if written := captureAreionFrameAndRegResidue(func() {
				*sivTag = TEM2SIVEncryptInPlace(sivKey, sivNonce, sivAD[:], sivCT[:], sivPT[:])
			}, res); written == 0 {
				t.Fatalf("[%s] TEM2SIVEncryptInPlace: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(sivKey[:], sivNonce[:], sivAD[:], sivPT[:])); found {
				t.Fatalf("[%s] TEM2SIVEncryptInPlace leaked secret word %#016x at offset %d", tier, word, off)
			}

			if written := captureAreionFrameAndRegResidue(func() {
				_ = TEM2SIVDecryptInPlace(sivKey, sivNonce, sivAD[:], sivDec[:], sivCT[:], sivTag)
			}, res); written == 0 {
				t.Fatalf("[%s] TEM2SIVDecryptInPlace: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(sivKey[:], sivNonce[:], sivAD[:], sivCT[:])); found {
				t.Fatalf("[%s] TEM2SIVDecryptInPlace leaked word %#016x at offset %d", tier, word, off)
			}

			// 7. ASURA-PQ witness, SLHFAsura*, and AsuraSIV zeroization checks
			cAsura := new([32]byte)
			wAsura := new([352]byte)
			wZero352 := new([352]byte)
			tAsura := new([16]byte)
			for i := 0; i < 16; i++ {
				tAsura[i] = byte(0x6B + i*5)
			}
			if written := captureAreionFrameAndRegResidue(func() {
				dispatchExtractWitnessAsura256(cAsura, wAsura, m, k1, tAsura)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchExtractWitnessAsura256: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(m[:], k1[:], tAsura[:], cAsura[:], wAsura[:])); found {
				t.Fatalf("[%s] dispatchExtractWitnessAsura256 leaked word %#016x at offset %d", tier, word, off)
			}

			if written := captureAreionFrameAndRegResidue(func() {
				ExtractWitnessAsura256(cAsura, wAsura, m, k1, tAsura)
			}, res); written == 0 {
				t.Fatalf("[%s] ExtractWitnessAsura256: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(m[:], k1[:], tAsura[:], cAsura[:], wAsura[:])); found {
				t.Fatalf("[%s] ExtractWitnessAsura256 leaked word %#016x at offset %d", tier, word, off)
			}

			if written := captureAreionFrameAndRegResidue(func() {
				if !VerifyWitnessAsura256(m, cAsura, k1, tAsura, wAsura) || VerifyWitnessAsura256(m, cAsura, k1, tAsura, wZero352) {
					t.Errorf("[%s] VerifyWitnessAsura256 unexpected verdict", tier)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] VerifyWitnessAsura256: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(m[:], k1[:], tAsura[:], cAsura[:], wAsura[:])); found {
				t.Fatalf("[%s] VerifyWitnessAsura256 leaked word %#016x at offset %d", tier, word, off)
			}

			slhM16 := new([16]byte)
			slhM4_16 := new([4][16]byte)
			slhOut16 := new([16]byte)
			slhOut4_16 := new([4][16]byte)
			slhOut32 := new([32]byte)
			slhOut4_32 := new([4][32]byte)
			for i := 0; i < 16; i++ {
				slhM16[i] = byte(0x37 + i*9)
			}
			for l := 0; l < 4; l++ {
				for i := 0; i < 16; i++ {
					slhM4_16[l][i] = byte(0x41 + l*19 + i*5)
				}
			}
			if written := captureAreionFrameAndRegResidue(func() {
				*slhOut16 = SLHFAsura128(tAsura, &wotsAdrs[0], slhM16)
				*slhOut4_16 = SLHFAsura128x4(tAsura, wotsAdrs, slhM4_16)
				*slhOut32 = SLHFAsura256(kpub1, &wotsAdrs[0], m)
				*slhOut4_32 = SLHFAsura256x4(kpub1, wotsAdrs, wotsIn)
			}, res); written == 0 {
				t.Fatalf("[%s] SLHFAsura*: probe missed stack window", tier)
			}
			slhAsuraTargets := bytesToNonZeroWords(slhM16[:], m[:], kpub1[:], tAsura[:])
			for l := 0; l < 4; l++ {
				slhAsuraTargets = append(slhAsuraTargets, bytesToNonZeroWords(slhM4_16[l][:], wotsIn[l][:])...)
			}
			if word, off, found := scanForAreionWords(res, slhAsuraTargets); found {
				t.Fatalf("[%s] SLHFAsura* leaked word %#016x at offset %d", tier, word, off)
			}

			asuraSIVKey := new([64]byte)
			asuraSIVCT := new([165]byte)
			asuraSIVPT := new([165]byte)
			asuraSIVDec := new([165]byte)
			asuraSIVTag := new([32]byte)
			for i := range asuraSIVKey {
				asuraSIVKey[i] = byte(0x5D + i*3)
			}
			for i := range asuraSIVPT {
				asuraSIVPT[i] = byte(0xA7 + i*11)
			}
			if written := captureAreionFrameAndRegResidue(func() {
				*asuraSIVTag = AsuraSIVEncryptInPlace(asuraSIVKey, sivNonce, sivAD[:], asuraSIVCT[:], asuraSIVPT[:])
			}, res); written == 0 {
				t.Fatalf("[%s] AsuraSIVEncryptInPlace: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(asuraSIVKey[:], sivNonce[:], sivAD[:], asuraSIVPT[:])); found {
				t.Fatalf("[%s] AsuraSIVEncryptInPlace leaked word %#016x at offset %d", tier, word, off)
			}

			if written := captureAreionFrameAndRegResidue(func() {
				if !AsuraSIVDecryptInPlace(asuraSIVKey, sivNonce, sivAD[:], asuraSIVDec[:], asuraSIVCT[:], asuraSIVTag) {
					t.Errorf("[%s] AsuraSIVDecryptInPlace failed", tier)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] AsuraSIVDecryptInPlace: probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(res, bytesToNonZeroWords(asuraSIVKey[:], sivNonce[:], sivAD[:], asuraSIVCT[:])); found {
				t.Fatalf("[%s] AsuraSIVDecryptInPlace leaked word %#016x at offset %d", tier, word, off)
			}

			// 8. Standalone exported SLH-DSA-Areion tweakable hash & PRF zeroization checks
			slhKSK := new([64]byte)
			slhKPub := new([64]byte)
			slhM2_16 := new([16]byte)
			slhM2_32 := new([32]byte)
			slhBlocks16 := make([][16]byte, 4)
			slhBlocks32 := make([][32]byte, 4)
			for i := 0; i < 64; i++ {
				slhKSK[i] = byte(0x2B + i*5)
				slhKPub[i] = byte(0x7D + i*7)
			}
			for i := 0; i < 16; i++ {
				slhM2_16[i] = byte(0x59 + i*11)
			}
			for i := 0; i < 32; i++ {
				slhM2_32[i] = byte(0xA3 + i*13)
			}
			for l := 0; l < 4; l++ {
				slhBlocks16[l] = slhM4_16[l]
				slhBlocks32[l] = wotsIn[l]
			}
			if written := captureAreionFrameAndRegResidue(func() {
				*slhOut16 = SLHPRF128(slhKSK, &wotsAdrs[0])
				*slhOut32 = SLHPRF256(slhKSK, &wotsAdrs[0])
				*slhOut4_32 = SLHPRF256x4(slhKSK, wotsAdrs)
				*slhOut16 = SLHF128(tAsura, slhKPub, &wotsAdrs[0], slhM16)
				*slhOut32 = SLHF256(slhKPub, &wotsAdrs[0], m)
				*slhOut32 = SLHFTEM256(slhKPub, &wotsAdrs[0], m)
				*slhOut16 = SLHH128(tAsura, slhKPub, &wotsAdrs[0], slhM16, slhM2_16)
				*slhOut32 = SLHH256(slhKPub, &wotsAdrs[0], m, slhM2_32)
				*slhOut16 = SLHTl128(slhKPub, &wotsAdrs[0], slhBlocks16)
				*slhOut32 = SLHTl256(slhKPub, &wotsAdrs[0], slhBlocks32)
			}, res); written == 0 {
				t.Fatalf("[%s] SLH*: probe missed stack window", tier)
			}
			slhAreionTargets := bytesToNonZeroWords(
				slhKSK[:], slhKPub[:], tAsura[:],
				slhM16[:], slhM2_16[:], m[:], slhM2_32[:],
			)
			for l := 0; l < 4; l++ {
				slhAreionTargets = append(slhAreionTargets, bytesToNonZeroWords(slhBlocks16[l][:], slhBlocks32[l][:])...)
			}
			if word, off, found := scanForAreionWords(res, slhAreionTargets); found {
				t.Fatalf("[%s] SLH* leaked word %#016x at offset %d", tier, word, off)
			}
		})
	}
}

//go:noinline
func syncPreemptSafePoint(depth int) int {
	if depth <= 0 {
		return 0
	}
	return syncPreemptSafePoint(depth-1) + 1
}

func TestFreshGoroutineStackNoSplitDuringWipe(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	}
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()
	origTier := Tier()
	defer func() {
		stackWipeSPHookEnabled.Store(false)
		stackWipeSPHook.Store(nil)
		_ = SetTier(origTier)
	}()

	var secret, nonce, m, k1, k2 [32]byte
	secret[0] = 0x5A
	nonce[0] = 0xA5
	m[0] = 0x11
	k1[0] = 0x22
	k2[0] = 0x33
	var sivKey [128]byte
	sivKey[0] = 0x77
	ad := []byte("areion-pq-pregrow-ad")
	pt := make([]byte, 300)
	for i := range pt {
		pt[i] = byte(i)
	}
	ct, tag := TEM2SIVEncrypt(&sivKey, &nonce, ad, pt)

	checkFreshGoroutine := func(t *testing.T, tier, name string, fn func()) {
		t.Helper()
		var spBefore, spAfter uintptr
		var seenBefore, seenAfter bool
		hook := func(isWipe bool, sp uintptr) {
			if !isWipe {
				if !seenBefore {
					spBefore = sp
					seenBefore = true
				}
			} else {
				spAfter = sp
				seenAfter = true
			}
		}
		stackWipeSPHook.Store(&hook)
		stackWipeSPHookEnabled.Store(true)
		var ready, release atomic.Bool
		var ms runtime.MemStats
		done := make(chan struct{})
		go func() {
			defer close(done)
			ready.Store(true)
			for !release.Load() {
				_ = syncPreemptSafePoint(1)
			}
			fn()
		}()
		for !ready.Load() {
			runtime.Gosched()
		}
		runtime.ReadMemStats(&ms)
		release.Store(true)
		<-done
		stackWipeSPHookEnabled.Store(false)
		stackWipeSPHook.Store(nil)
		if !seenBefore || !seenAfter {
			t.Fatalf("[%s] %s: missing stackWipeSPHook observation (before=%v after=%v)", tier, name, seenBefore, seenAfter)
		}
		if spBefore != spAfter {
			t.Fatalf("[%s] %s: stack split occurred between preGrowSoftwareStack (%#x) and wipeSoftwareStack (%#x)", tier, name, spBefore, spAfter)
		}
	}

	tiersToTest := []string{"purego"}
	if origTier != "purego" {
		tiersToTest = append(tiersToTest, origTier)
	}
	for _, tier := range tiersToTest {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		checkFreshGoroutine(t, tier, "KDFExpand", func() {
			var out [128]byte
			KDFExpand(secret[:], ad, out[:])
		})
		checkFreshGoroutine(t, tier, "TEM2SIVEncrypt", func() {
			_, _ = TEM2SIVEncrypt(&sivKey, &nonce, ad, pt)
		})
		checkFreshGoroutine(t, tier, "TEM2SIVDecrypt", func() {
			_, _ = TEM2SIVDecrypt(&sivKey, &nonce, ad, ct, &tag)
		})
		checkFreshGoroutine(t, tier, "GF256FieldMul", func() {
			_ = GF256FieldMul(&k1, &k2)
		})
		checkFreshGoroutine(t, tier, "SLHExpandSeed256", func() {
			_, _ = SLHExpandSeed256(&k1, &k2)
		})
		checkFreshGoroutine(t, tier, "faestKeygen128Core", func() {
			_, _ = faestKeygen128Core(&secret)
		})
		var fSeed128 [32]byte
		var fOpt128 [16]byte
		fSeed128[0] = 0x51
		fOpt128[0] = 0x62
		_, fSK128 := FAESTKeygen128f(&fSeed128)
		checkFreshGoroutine(t, tier, "FAESTSign128f", func() {
			_ = FAESTSign128f(&fSK128, ad, &fOpt128)
		})
		var sSeed128 [48]byte
		sSeed128[0] = 0x73
		_, sSK128 := SLHDSAKeygen128f(&sSeed128)
		checkFreshGoroutine(t, tier, "SLHDSASign128f", func() {
			_ = SLHDSASign128f(&sSK128, ad, &fOpt128)
		})
		var asuraSIVKey64 [64]byte
		asuraSIVKey64[0] = 0x88
		asuraCT, asuraTag := AsuraSIVEncrypt(&asuraSIVKey64, &nonce, ad, pt)
		checkFreshGoroutine(t, tier, "AsuraSIVEncrypt", func() {
			_, _ = AsuraSIVEncrypt(&asuraSIVKey64, &nonce, ad, pt)
		})
		checkFreshGoroutine(t, tier, "AsuraSIVDecrypt", func() {
			_, _ = AsuraSIVDecrypt(&asuraSIVKey64, &nonce, ad, asuraCT, &asuraTag)
		})
		_, fAsuraSK128 := FAESTAsuraKeygen128f(&fSeed128)
		checkFreshGoroutine(t, tier, "FAESTAsuraSign128f", func() {
			_ = FAESTAsuraSign128f(&fAsuraSK128, ad, &fOpt128)
		})
		_, sAsuraSK128 := SLHDSAAsuraKeygen128f(&sSeed128)
		checkFreshGoroutine(t, tier, "SLHDSAAsuraSign128f", func() {
			_ = SLHDSAAsuraSign128f(&sAsuraSK128, ad, &fOpt128)
		})
		if tier == "purego" {
			checkFreshGoroutine(t, tier, "ExtractWitness256", func() {
				var c [32]byte
				var w [288]byte
				ExtractWitness256(&c, &w, &m, &k1, &k2)
			})
			checkFreshGoroutine(t, tier, "ExtractWitnessAsura256", func() {
				var c [32]byte
				var w [352]byte
				var tw [16]byte
				ExtractWitnessAsura256(&c, &w, &m, &k1, &tw)
			})
			checkFreshGoroutine(t, tier, "ExtractWitnessEM2_256", func() {
				var c [32]byte
				var w [576]byte
				ExtractWitnessEM2_256(&c, &w, &m, &k1, &k2)
			})
			checkFreshGoroutine(t, tier, "GF128Mul", func() {
				var a, b [16]byte
				_ = GF128Mul(&a, &b)
			})
		}
	}
}

const (
	areionDeepResidueWindow = 512 << 10
	areionDeepStackWords    = areionDeepResidueWindow / 8
)

//go:noinline
func areionDeepResidueGrow(depth, i int) byte {
	var pad [32 << 10]byte
	pad[i] = 1
	if depth > 1 {
		pad[0] ^= areionDeepResidueGrow(depth-1, i)
	}
	return pad[(i+1)%len(pad)]
}

//go:noinline
func leakyDeepQSWireFrame(depth int, pat, canaryTag *[16]byte, i int) uint64 {
	var pad [16 << 10]byte
	var wires [16]qsByteWire
	if depth > 1 {
		pad[0] = byte(leakyDeepQSWireFrame(depth-1, pat, canaryTag, i))
	} else {
		for k := 0; k < 16; k++ {
			wires[k].val = pat[k]
		}
		wires[3].tag[5] = *canaryTag
	}
	areionPQSink = uint64(wires[i&15].val) ^ uint64(wires[3].tag[5][0]) ^ uint64(pad[0])
	runtime.KeepAlive(&wires)
	return areionPQSink
}

func deepWordsToRawStackBytes(window []uint64, raw []byte) {
	n := len(window)
	for k := 0; k < n; k++ {
		*(*uint64)(unsafe.Pointer(&raw[8*k])) = window[n-1-k]
	}
}

func scanForStridedWireVals(raw []byte, patterns [][16]byte) (int, int, bool) {
	const stride = int(unsafe.Sizeof(qsByteWire{}))
	limit := len(raw) - 15*stride
	for off := 0; off < limit; off++ {
		b0 := raw[off]
		b1 := raw[off+stride]
		if (b0 == 0x5A && b1 == 0x5A) || (b0 == 0x00 && b1 == 0x00) {
			continue
		}
		for pIdx := range patterns {
			pat := &patterns[pIdx]
			if b0 != pat[0] || b1 != pat[1] {
				continue
			}
			match := true
			for k := 2; k < 16; k++ {
				if raw[off+k*stride] != pat[k] {
					match = false
					break
				}
			}
			if match {
				return pIdx, off, true
			}
		}
	}
	return 0, 0, false
}

func scanForUnalignedVOLETags(raw []byte, tags [][16]byte) ([16]byte, int, bool) {
	limit := len(raw) - 16
	for off := 0; off <= limit; off++ {
		b0 := raw[off]
		b1 := raw[off+1]
		if (b0 == 0x5A && b1 == 0x5A) || (b0 == 0x00 && b1 == 0x00) {
			continue
		}
		for tIdx := range tags {
			tag := &tags[tIdx]
			if b0 != tag[0] || b1 != tag[1] {
				continue
			}
			match := true
			for k := 2; k < 16; k++ {
				if raw[off+k] != tag[k] {
					match = false
					break
				}
			}
			if match {
				return *tag, off, true
			}
		}
	}
	return [16]byte{}, 0, false
}

func isNonTrivialTag16(tag *[16]byte) bool {
	allZero := true
	all5A := true
	for _, b := range tag {
		if b != 0 {
			allZero = false
		}
		if b != 0x5A {
			all5A = false
		}
	}
	return !allZero && !all5A
}

func deriveAsuraQSWireTargets(p *faestParams, sk, msg, optRand []byte) ([][16]byte, [][16]byte, []uint64) {
	var k32, pSeed, cPub [32]byte
	var wDummy [352]byte
	if p.kBytes == 16 {
		asuraPadKey128(&k32, (*[16]byte)(sk[0:16]))
		copy(pSeed[0:16], sk[16:32])
		copy(pSeed[16:32], sk[16:32])
	} else {
		copy(k32[:], sk[0:32])
		copy(pSeed[:], sk[32:64])
	}
	tweak16, mPub := faestAsuraDeriveTM(&pSeed)
	ExtractWitnessAsura256(&cPub, &wDummy, &mPub, &k32, &tweak16)

	skPrefixLen := 2 * p.kBytes
	canonSKLen := skPrefixLen + 32
	seedCtx := make([]byte, canonSKLen+p.lambda+len(msg))
	copy(seedCtx[0:skPrefixLen], sk[0:skPrefixLen])
	copy(seedCtx[skPrefixLen:canonSKLen], cPub[:])
	copy(seedCtx[canonSKLen:canonSKLen+p.lambda], optRand[0:p.lambda])
	copy(seedCtx[canonSKLen+p.lambda:], msg)

	rootBuf := make([]byte, 32+p.tau*p.lambda)
	kdfExpandBody(seedCtx, []byte("FAEST-ASURA-ROOT"), rootBuf)
	var salt [32]byte
	copy(salt[:], rootBuf[0:32])

	var qKeyRows [128][32]byte
	curNodes := make([]byte, 1024*p.lambda)
	nextNodes := make([]byte, 1024*p.lambda)
	rowJ := make([]byte, p.lExt)
	comJ := make([]byte, p.lambda)
	bitOff := 0
	for t := 0; t < p.tau && bitOff < 128; t++ {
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
		for j := 0; j < nt; j++ {
			sLeaf := curNodes[j*p.lambda : (j+1)*p.lambda]
			faestExpandLeaf(p.lambda, p.lExt, &salt, t, j, sLeaf, rowJ, comJ)
			for b := 0; b < dt && bitOff+b < 128; b++ {
				if ((j >> b) & 1) != 0 {
					for bi := 0; bi < p.kBytes; bi++ {
						qKeyRows[bitOff+b][bi] ^= rowJ[bi]
					}
				}
			}
		}
		bitOff += dt
	}

	var kWires, nextWires [32]qsByteWire
	for bi := 0; bi < p.kBytes; bi++ {
		kWires[bi].val = sk[bi]
		for bit := 0; bit < 8; bit++ {
			var tag [16]byte
			for tb := 0; tb < 128; tb++ {
				if ((qKeyRows[tb][bi] >> bit) & 1) != 0 {
					tag[tb>>3] |= 1 << (uint(tb) & 7)
				}
			}
			kWires[bi].tag[bit] = tag
		}
	}
	if p.kBytes == 16 {
		for j := 0; j < 16; j++ {
			kWires[16+j] = kWires[(j+5)&15]
		}
	}

	valPatterns := make([][16]byte, 0, 26)
	voleTags := make([][16]byte, 0, 64)
	var rkFlat [13 * 32]byte
	for s := 0; s < 13; s++ {
		var p0, p1 [16]byte
		for j := 0; j < 16; j++ {
			p0[j] = kWires[j].val
			p1[j] = kWires[16+j].val
			rkFlat[32*s+j] = kWires[j].val
			rkFlat[32*s+16+j] = kWires[16+j].val
		}
		valPatterns = append(valPatterns, p0, p1)
		if s == 0 || s == 1 || s == 2 || s == 5 || s == 8 || s == 11 || s == 12 {
			for j := 0; j < 32 && len(voleTags) < 64; j += 3 {
				tag := kWires[j].tag[(s+j)&7]
				if isNonTrivialTag16(&tag) {
					voleTags = append(voleTags, tag)
				}
			}
		}
		if s < 12 {
			qsAsuraKappaWires(&kWires, &nextWires)
		}
	}
	rkWords := bytesToNonZeroWords(rkFlat[:])
	clear(kWires[:])
	clear(nextWires[:])
	clear(qKeyRows[:])
	clear(rkFlat[:])
	return valPatterns, voleTags, rkWords
}

//go:noinline
func leakyDeepAreionFrame(depth int, secret uint64, i int) uint64 {
	var frame [4096]uint64
	if depth > 1 {
		frame[0] = leakyDeepAreionFrame(depth-1, secret, i)
	} else {
		frame[128] = secret
		frame[129] = secret
	}
	areionPQSink = frame[(128+i)%len(frame)]
	return areionPQSink
}

//go:noinline
//go:nocheckptr
func captureAreionDeepStackResidue(call func(), dst []uint64) int {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	done := make(chan struct{})
	go func() {
		defer close(done)
		areionDeepResidueGrow(32, 0)
		var anchor uint64
		top := unsafe.Add(unsafe.Pointer(&anchor), -areionResidueGap)
		for i := range dst {
			*(*uint64)(unsafe.Add(top, -8*(i+1))) = areionResidueSentinel
		}
		areionDeepCall(call, 0)
		for i := range dst {
			dst[i] = *(*uint64)(unsafe.Add(top, -8*(i+1)))
		}
	}()
	<-done
	written := 0
	for _, w := range dst {
		if w != areionResidueSentinel {
			written++
		}
	}
	return written
}

//go:noinline
func areionDeepCall(fn func(), i int) byte {
	var pad [areionResiduePad]byte
	pad[i] = 1
	fn()
	return pad[(i+7)%len(pad)]
}

func scanForAreionDeepWords(window []uint64, targets []uint64) (uint64, int, bool) {
	for i, w := range window {
		if w == 0 || w == areionResidueSentinel {
			continue
		}
		for _, t := range targets {
			if t != 0 && w == t {
				return t, i * 8, true
			}
			if m32, ok := matchWord32On32Bit(w, t); ok {
				return m32, i * 8, true
			}
		}
	}
	return 0, 0, false
}

func TestDeepSignatureStackAndRegZeroization(t *testing.T) {
	if raceEnabled {
		t.Skip("skipping raw stack/register frame inspection under -race instrumentation")
	}

	deepRes := make([]uint64, areionDeepStackWords)
	deepRaw := make([]byte, areionDeepResidueWindow)
	regRes := new([areionTotalWords]uint64)

	t.Run("NegativeControl_DeepStack", func(t *testing.T) {
		const canary = uint64(0xCAFEBABE2468ACE1)
		written := captureAreionDeepStackResidue(func() {
			_ = leakyDeepAreionFrame(7, canary, 0)
		}, deepRes)
		runtime.KeepAlive(areionPQSink)
		if written == 0 {
			t.Fatal("deep negative control failed: probe missed 512 KiB stack window")
		}
		if _, _, found := scanForAreionDeepWords(deepRes, []uint64{canary}); !found {
			t.Fatal("deep negative control failed: 200 KiB deep stack canary was not detected")
		}
	})

	t.Run("NegativeControl_DeepQuickSilverWire", func(t *testing.T) {
		var pat, tag [16]byte
		for i := 0; i < 16; i++ {
			pat[i] = byte(0xA3 + i*13)
			tag[i] = byte(0x3C ^ (i*19 + 7))
		}
		written := captureAreionDeepStackResidue(func() {
			_ = leakyDeepQSWireFrame(8, &pat, &tag, 0)
		}, deepRes)
		runtime.KeepAlive(areionPQSink)
		if written == 0 {
			t.Fatal("deep QuickSilver wire negative control failed: probe missed 512 KiB stack window")
		}
		deepWordsToRawStackBytes(deepRes, deepRaw)
		if _, _, found := scanForStridedWireVals(deepRaw, [][16]byte{pat}); !found {
			t.Fatal("deep QuickSilver wire negative control failed: strided .val bytes were not detected")
		}
		if _, _, found := scanForUnalignedVOLETags(deepRaw, [][16]byte{tag}); !found {
			t.Fatal("deep QuickSilver wire negative control failed: unaligned VOLE .tag bytes were not detected")
		}
	})

	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	tiersToTest := []string{"purego"}
	if origTier != "purego" {
		tiersToTest = append(tiersToTest, origTier)
	}

	msg := []byte("areion-pq-deep-zeroize-signature-message")

	// Prepare FAEST-128f secret key and raw internal witness targets
	fSeed128 := new([32]byte)
	fOpt128 := new([16]byte)
	for i := range fSeed128 {
		fSeed128[i] = byte(0x31 + i*5)
	}
	for i := range fOpt128 {
		fOpt128[i] = byte(0x91 + i*7)
	}
	_, fSK128 := FAESTKeygen128f(fSeed128)
	var k32_128, pSeed128, k2_128, cDummy [32]byte
	var w256_128 [288]byte
	copy(k32_128[0:16], fSK128[0:16])
	copy(k32_128[16:32], fSK128[0:16])
	copy(pSeed128[0:16], fSK128[16:32])
	copy(pSeed128[16:32], fSK128[16:32])
	tPub128, mPub128 := faestDeriveTM(&pSeed128)
	k2_128 = MulOrtho256(&tPub128, &k32_128)
	ExtractWitness256(&cDummy, &w256_128, &mPub128, &k32_128, &k2_128)
	faest128Targets := bytesToNonZeroWords(fSeed128[0:16], k32_128[:], k2_128[:], w256_128[:])

	// Prepare FAEST-EM2-256f secret key and raw internal 576-byte witness targets
	fSeed256 := new([64]byte)
	fOpt256 := new([32]byte)
	for i := range fSeed256 {
		fSeed256[i] = byte(0x43 + i*3)
	}
	for i := range fOpt256 {
		fOpt256[i] = byte(0xA7 + i*5)
	}
	_, fSKEM2 := FAESTEM2Keygen256f(fSeed256)
	var k32_256, pSeed256, k2_256 [32]byte
	var wEM2 [576]byte
	copy(k32_256[:], fSKEM2[0:32])
	copy(pSeed256[:], fSKEM2[32:64])
	_, mPub256 := faestDeriveTM(&pSeed256)
	k2_256 = OrthoSigma256(&k32_256)
	ExtractWitnessEM2_256(&cDummy, &wEM2, &mPub256, &k32_256, &k2_256)
	faestEM2Targets := bytesToNonZeroWords(fSeed256[0:32], k2_256[:], wEM2[:])

	// Prepare SLH-DSA-128f secret key and expanded kSK targets
	sSeed48 := new([48]byte)
	for i := range sSeed48 {
		sSeed48[i] = byte(0x57 + i*7)
	}
	_, sSK128 := SLHDSAKeygen128f(sSeed48)
	_, sKSK128 := SLHExpandSeed128((*[16]byte)(sSeed48[32:48]), (*[16]byte)(sSeed48[0:16]))
	slh128Targets := bytesToNonZeroWords(sSeed48[0:32], sKSK128[:])

	// Prepare FAEST-ASURA-128f, FAEST-ASURA-256f, and SLH-DSA-ASURA-128f secret targets
	_, fAsuraSK128 := FAESTAsuraKeygen128f(fSeed128)
	var k32Asura128 [32]byte
	var wAsura128 [352]byte
	asuraPadKey128(&k32Asura128, (*[16]byte)(fAsuraSK128[0:16]))
	twAsura128, mAsura128 := faestAsuraDeriveTM(&pSeed128)
	ExtractWitnessAsura256(&cDummy, &wAsura128, &mAsura128, &k32Asura128, &twAsura128)
	asura128ValPats, asura128VOLETags, asura128RKWords := deriveAsuraQSWireTargets(&faestAsuraParams128f, fAsuraSK128[:], msg, fOpt128[:])
	faestAsura128Targets := append(bytesToNonZeroWords(fSeed128[0:16], k32Asura128[:], wAsura128[:]), asura128RKWords...)

	_, fAsuraSK256 := FAESTAsuraKeygen256f(fSeed256)
	var wAsura256 [352]byte
	twAsura256, mAsura256 := faestAsuraDeriveTM(&pSeed256)
	ExtractWitnessAsura256(&cDummy, &wAsura256, &mAsura256, &k32_256, &twAsura256)
	asura256ValPats, asura256VOLETags, asura256RKWords := deriveAsuraQSWireTargets(&faestAsuraParams256f, fAsuraSK256[:], msg, fOpt256[:])
	faestAsura256Targets := append(bytesToNonZeroWords(fSeed256[0:32], wAsura256[:]), asura256RKWords...)

	_, sAsuraSK128 := SLHDSAAsuraKeygen128f(sSeed48)

	sig128Out := new([FAEST128fSigSize]byte)
	sigEM2Out := new([FAESTEM2256fSigSize]byte)
	sigSLHOut := new([SLHDSA128fSigSize]byte)
	sigAsura128Out := new([FAESTAsura128fSigSize]byte)
	sigAsura256Out := new([FAESTAsura256fSigSize]byte)
	sigSLHAsuraOut := new([SLHDSAAsura128fSigSize]byte)

	for _, tier := range tiersToTest {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			if written := captureAreionDeepStackResidue(func() {
				*sig128Out = FAESTSign128f(&fSK128, msg, fOpt128)
			}, deepRes); written == 0 {
				t.Fatalf("[%s] FAESTSign128f: deep probe missed stack window", tier)
			}
			if word, off, found := scanForAreionDeepWords(deepRes, faest128Targets); found {
				t.Fatalf("[%s] FAESTSign128f leaked secret word %#016x in 512 KiB stack at offset %d", tier, word, off)
			}
			if written := captureAreionFrameAndRegResidue(func() {
				*sig128Out = FAESTSign128f(&fSK128, msg, fOpt128)
			}, regRes); written == 0 {
				t.Fatalf("[%s] FAESTSign128f: reg probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(regRes, faest128Targets); found {
				t.Fatalf("[%s] FAESTSign128f leaked secret word %#016x in frame/regs at offset %d", tier, word, off)
			}

			if written := captureAreionDeepStackResidue(func() {
				*sigEM2Out = FAESTEM2Sign256f(&fSKEM2, msg, fOpt256)
			}, deepRes); written == 0 {
				t.Fatalf("[%s] FAESTEM2Sign256f: deep probe missed stack window", tier)
			}
			if word, off, found := scanForAreionDeepWords(deepRes, faestEM2Targets); found {
				t.Fatalf("[%s] FAESTEM2Sign256f leaked secret word %#016x in 512 KiB stack at offset %d", tier, word, off)
			}
			if written := captureAreionFrameAndRegResidue(func() {
				*sigEM2Out = FAESTEM2Sign256f(&fSKEM2, msg, fOpt256)
			}, regRes); written == 0 {
				t.Fatalf("[%s] FAESTEM2Sign256f: reg probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(regRes, faestEM2Targets); found {
				t.Fatalf("[%s] FAESTEM2Sign256f leaked secret word %#016x in frame/regs at offset %d", tier, word, off)
			}

			if written := captureAreionDeepStackResidue(func() {
				*sigSLHOut = SLHDSASign128f(&sSK128, msg, fOpt128)
			}, deepRes); written == 0 {
				t.Fatalf("[%s] SLHDSASign128f: deep probe missed stack window", tier)
			}
			if word, off, found := scanForAreionDeepWords(deepRes, slh128Targets); found {
				t.Fatalf("[%s] SLHDSASign128f leaked secret word %#016x in 512 KiB stack at offset %d", tier, word, off)
			}
			if written := captureAreionFrameAndRegResidue(func() {
				*sigSLHOut = SLHDSASign128f(&sSK128, msg, fOpt128)
			}, regRes); written == 0 {
				t.Fatalf("[%s] SLHDSASign128f: reg probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(regRes, slh128Targets); found {
				t.Fatalf("[%s] SLHDSASign128f leaked secret word %#016x in frame/regs at offset %d", tier, word, off)
			}

			if written := captureAreionDeepStackResidue(func() {
				*sigAsura128Out = FAESTAsuraSign128f(&fAsuraSK128, msg, fOpt128)
			}, deepRes); written == 0 {
				t.Fatalf("[%s] FAESTAsuraSign128f: deep probe missed stack window", tier)
			}
			if word, off, found := scanForAreionDeepWords(deepRes, faestAsura128Targets); found {
				t.Fatalf("[%s] FAESTAsuraSign128f leaked secret word %#016x in 512 KiB stack at offset %d", tier, word, off)
			}
			deepWordsToRawStackBytes(deepRes, deepRaw)
			if pIdx, off, found := scanForStridedWireVals(deepRaw, asura128ValPats); found {
				t.Fatalf("[%s] FAESTAsuraSign128f leaked strided QuickSilver .val pattern #%d at byte offset %d", tier, pIdx, off)
			}
			if _, off, found := scanForUnalignedVOLETags(deepRaw, asura128VOLETags); found {
				t.Fatalf("[%s] FAESTAsuraSign128f leaked QuickSilver VOLE .tag at byte offset %d", tier, off)
			}
			if written := captureAreionFrameAndRegResidue(func() {
				*sigAsura128Out = FAESTAsuraSign128f(&fAsuraSK128, msg, fOpt128)
			}, regRes); written == 0 {
				t.Fatalf("[%s] FAESTAsuraSign128f: reg probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(regRes, faestAsura128Targets); found {
				t.Fatalf("[%s] FAESTAsuraSign128f leaked secret word %#016x in frame/regs at offset %d", tier, word, off)
			}

			if written := captureAreionDeepStackResidue(func() {
				*sigAsura256Out = FAESTAsuraSign256f(&fAsuraSK256, msg, fOpt256)
			}, deepRes); written == 0 {
				t.Fatalf("[%s] FAESTAsuraSign256f: deep probe missed stack window", tier)
			}
			if word, off, found := scanForAreionDeepWords(deepRes, faestAsura256Targets); found {
				t.Fatalf("[%s] FAESTAsuraSign256f leaked secret word %#016x in 512 KiB stack at offset %d", tier, word, off)
			}
			deepWordsToRawStackBytes(deepRes, deepRaw)
			if pIdx, off, found := scanForStridedWireVals(deepRaw, asura256ValPats); found {
				t.Fatalf("[%s] FAESTAsuraSign256f leaked strided QuickSilver .val pattern #%d at byte offset %d", tier, pIdx, off)
			}
			if _, off, found := scanForUnalignedVOLETags(deepRaw, asura256VOLETags); found {
				t.Fatalf("[%s] FAESTAsuraSign256f leaked QuickSilver VOLE .tag at byte offset %d", tier, off)
			}
			if written := captureAreionFrameAndRegResidue(func() {
				*sigAsura256Out = FAESTAsuraSign256f(&fAsuraSK256, msg, fOpt256)
			}, regRes); written == 0 {
				t.Fatalf("[%s] FAESTAsuraSign256f: reg probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(regRes, faestAsura256Targets); found {
				t.Fatalf("[%s] FAESTAsuraSign256f leaked secret word %#016x in frame/regs at offset %d", tier, word, off)
			}

			if written := captureAreionDeepStackResidue(func() {
				*sigSLHAsuraOut = SLHDSAAsuraSign128f(&sAsuraSK128, msg, fOpt128)
			}, deepRes); written == 0 {
				t.Fatalf("[%s] SLHDSAAsuraSign128f: deep probe missed stack window", tier)
			}
			if word, off, found := scanForAreionDeepWords(deepRes, slh128Targets); found {
				t.Fatalf("[%s] SLHDSAAsuraSign128f leaked secret word %#016x in 512 KiB stack at offset %d", tier, word, off)
			}
			if written := captureAreionFrameAndRegResidue(func() {
				*sigSLHAsuraOut = SLHDSAAsuraSign128f(&sAsuraSK128, msg, fOpt128)
			}, regRes); written == 0 {
				t.Fatalf("[%s] SLHDSAAsuraSign128f: reg probe missed stack window", tier)
			}
			if word, off, found := scanForAreionWords(regRes, slh128Targets); found {
				t.Fatalf("[%s] SLHDSAAsuraSign128f leaked secret word %#016x in frame/regs at offset %d", tier, word, off)
			}
		})
	}
}
