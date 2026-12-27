package areionpq

import (
	"bytes"
	"crypto"
	"crypto/mlkem"
	"runtime"
	"sync"
	"testing"

	"github.com/everanium/areion"
)

func fillAsuraKATPattern(dst []byte, seed byte) {
	s := uint32(seed)
	for i := range dst {
		s = s*1664525 + 1013904223
		dst[i] = byte(s>>24) ^ byte(i*13+int(seed))
	}
}

func TestAsuraWitnessParityAndExhaustiveBitFlips(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	var m, key [32]byte
	var tweak [16]byte
	fillAsuraKATPattern(m[:], 0x80)
	fillAsuraKATPattern(key[:], 0x81)
	fillAsuraKATPattern(tweak[:], 0x82)

	var cOTF [32]byte
	areion.AsuraEncryptOTF(&cOTF, &m, &key, &tweak)

	if err := SetTier("purego"); err != nil {
		t.Fatal(err)
	}
	var refC [32]byte
	var refW [WitnessAsura256Size]byte
	ExtractWitnessAsura256(&refC, &refW, &m, &key, &tweak)
	if refC != cOTF {
		t.Fatalf("purego ExtractWitnessAsura256 ciphertext mismatch with areion.AsuraEncryptOTF")
	}
	if !VerifyWitnessAsura256(&m, &refC, &key, &tweak, &refW) {
		t.Fatal("purego VerifyWitnessAsura256 rejected valid witness")
	}

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		var gotC [32]byte
		var gotW [WitnessAsura256Size]byte
		ExtractWitnessAsura256(&gotC, &gotW, &m, &key, &tweak)
		if gotC != refC {
			t.Fatalf("[%s] ExtractWitnessAsura256 ciphertext mismatch with purego", tier)
		}
		if gotW != refW {
			t.Fatalf("[%s] ExtractWitnessAsura256 witness mismatch with purego", tier)
		}
		if !VerifyWitnessAsura256(&m, &gotC, &key, &tweak, &gotW) {
			t.Fatalf("[%s] VerifyWitnessAsura256 rejected valid witness", tier)
		}
	}

	// Verify 1-bit soundness across all 352*8 = 2816 witness bits and all C/M/K/T bits
	// on both the algebraic purego verifier and the active hardware fast-path tier.
	tiersToCheck := []string{"purego"}
	if orig != "purego" {
		tiersToCheck = append(tiersToCheck, orig)
	}
	for _, tier := range tiersToCheck {
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		for bit := 0; bit < WitnessAsura256Size*8; bit++ {
			badW := refW
			badW[bit/8] ^= 1 << (bit % 8)
			if VerifyWitnessAsura256(&m, &refC, &key, &tweak, &badW) {
				t.Fatalf("[%s] VerifyWitnessAsura256 accepted 1-bit witness flip at bit %d", tier, bit)
			}
		}
		for bit := 0; bit < 256; bit++ {
			badC := refC
			badC[bit/8] ^= 1 << (bit % 8)
			if VerifyWitnessAsura256(&m, &badC, &key, &tweak, &refW) {
				t.Fatalf("[%s] VerifyWitnessAsura256 accepted 1-bit C flip at bit %d", tier, bit)
			}

			badM := m
			badM[bit/8] ^= 1 << (bit % 8)
			if VerifyWitnessAsura256(&badM, &refC, &key, &tweak, &refW) {
				t.Fatalf("[%s] VerifyWitnessAsura256 accepted 1-bit M flip at bit %d", tier, bit)
			}

			badK := key
			badK[bit/8] ^= 1 << (bit % 8)
			if VerifyWitnessAsura256(&m, &refC, &badK, &tweak, &refW) {
				t.Fatalf("[%s] VerifyWitnessAsura256 accepted 1-bit K flip at bit %d", tier, bit)
			}
		}
		for bit := 0; bit < 128; bit++ {
			badT := tweak
			badT[bit/8] ^= 1 << (bit % 8)
			if VerifyWitnessAsura256(&m, &refC, &key, &badT, &refW) {
				t.Fatalf("[%s] VerifyWitnessAsura256 accepted 1-bit T flip at bit %d", tier, bit)
			}
		}
	}
}

func TestFAESTAsuraSignaturesAndInvariants(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	var seed32s, seed32f [32]byte
	var seed64s, seed64f [64]byte
	var opt16s, opt16f [16]byte
	var opt32s, opt32f [32]byte
	var msg128s, msg128f, msg256s, msg256f [33]byte

	fillAsuraKATPattern(seed32s[:], 0x83)
	fillAsuraKATPattern(msg128s[:], 0x84)
	fillAsuraKATPattern(opt16s[:], 0x85)

	fillAsuraKATPattern(seed32f[:], 0x86)
	fillAsuraKATPattern(msg128f[:], 0x87)
	fillAsuraKATPattern(opt16f[:], 0x88)

	fillAsuraKATPattern(seed64s[:], 0x89)
	fillAsuraKATPattern(msg256s[:], 0x8A)
	fillAsuraKATPattern(opt32s[:], 0x8B)

	fillAsuraKATPattern(seed64f[:], 0x8C)
	fillAsuraKATPattern(msg256f[:], 0x8D)
	fillAsuraKATPattern(opt32f[:], 0x8E)

	if err := SetTier("purego"); err != nil {
		t.Fatal(err)
	}
	refPK128s, refSK128s := FAESTAsuraKeygen128s(&seed32s)
	refSig128s := FAESTAsuraSign128s(&refSK128s, msg128s[:], &opt16s)
	if !FAESTAsuraVerify128s(&refPK128s, msg128s[:], &refSig128s) {
		t.Fatal("purego FAESTAsuraVerify128s failed")
	}

	refPK128f, refSK128f := FAESTAsuraKeygen128f(&seed32f)
	refSig128f := FAESTAsuraSign128f(&refSK128f, msg128f[:], &opt16f)
	if !FAESTAsuraVerify128f(&refPK128f, msg128f[:], &refSig128f) {
		t.Fatal("purego FAESTAsuraVerify128f failed")
	}

	refPK256s, refSK256s := FAESTAsuraKeygen256s(&seed64s)
	refSig256s := FAESTAsuraSign256s(&refSK256s, msg256s[:], &opt32s)
	if !FAESTAsuraVerify256s(&refPK256s, msg256s[:], &refSig256s) {
		t.Fatal("purego FAESTAsuraVerify256s failed")
	}

	refPK256f, refSK256f := FAESTAsuraKeygen256f(&seed64f)
	refSig256f := FAESTAsuraSign256f(&refSK256f, msg256f[:], &opt32f)
	if !FAESTAsuraVerify256f(&refPK256f, msg256f[:], &refSig256f) {
		t.Fatal("purego FAESTAsuraVerify256f failed")
	}

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		sk128f := refSK128f
		sk256f := refSK256f
		if tier != "purego" {
			pk128s, s128s := FAESTAsuraKeygen128s(&seed32s)
			sig128s := FAESTAsuraSign128s(&s128s, msg128s[:], &opt16s)
			if pk128s != refPK128s || s128s != refSK128s || sig128s != refSig128s {
				t.Fatalf("[%s] FAEST-ASURA-128s cross-tier parity mismatch", tier)
			}
			if !FAESTAsuraVerify128s(&pk128s, msg128s[:], &sig128s) {
				t.Fatalf("[%s] FAESTAsuraVerify128s failed", tier)
			}

			var pk128f [48]byte
			pk128f, sk128f = FAESTAsuraKeygen128f(&seed32f)
			sig128f := FAESTAsuraSign128f(&sk128f, msg128f[:], &opt16f)
			if pk128f != refPK128f || sk128f != refSK128f || sig128f != refSig128f {
				t.Fatalf("[%s] FAEST-ASURA-128f cross-tier parity mismatch", tier)
			}
			if !FAESTAsuraVerify128f(&pk128f, msg128f[:], &sig128f) {
				t.Fatalf("[%s] FAESTAsuraVerify128f failed", tier)
			}

			pk256s, s256s := FAESTAsuraKeygen256s(&seed64s)
			sig256s := FAESTAsuraSign256s(&s256s, msg256s[:], &opt32s)
			if pk256s != refPK256s || s256s != refSK256s || sig256s != refSig256s {
				t.Fatalf("[%s] FAEST-ASURA-256s cross-tier parity mismatch", tier)
			}
			if !FAESTAsuraVerify256s(&pk256s, msg256s[:], &sig256s) {
				t.Fatalf("[%s] FAESTAsuraVerify256s failed", tier)
			}

			var pk256f [64]byte
			pk256f, sk256f = FAESTAsuraKeygen256f(&seed64f)
			sig256f := FAESTAsuraSign256f(&sk256f, msg256f[:], &opt32f)
			if pk256f != refPK256f || sk256f != refSK256f || sig256f != refSig256f {
				t.Fatalf("[%s] FAEST-ASURA-256f cross-tier parity mismatch", tier)
			}
			if !FAESTAsuraVerify256f(&pk256f, msg256f[:], &sig256f) {
				t.Fatalf("[%s] FAESTAsuraVerify256f failed", tier)
			}
		}

		// FAEST-12 canonical cPub immunity: corrupting trailing sk[2*kBytes:]
		// MUST produce an identical valid signature.
		corruptSK128 := sk128f
		for i := 32; i < 64; i++ {
			corruptSK128[i] ^= 0xFF
		}
		if got := FAESTAsuraSign128f(&corruptSK128, msg128f[:], &opt16f); got != refSig128f {
			t.Fatalf("[%s] corrupted sk[32:64] altered FAESTAsuraSign128f output", tier)
		}

		corruptSK256 := sk256f
		for i := 64; i < 96; i++ {
			corruptSK256[i] ^= 0xFF
		}
		if got := FAESTAsuraSign256f(&corruptSK256, msg256f[:], &opt32f); got != refSig256f {
			t.Fatalf("[%s] corrupted sk[64:96] altered FAESTAsuraSign256f output", tier)
		}
	}

	_ = SetTier(orig)

	// Deterministic optRand == nil signing and large-message heap buffer coverage
	sigNil128 := FAESTAsuraSign128f(&refSK128f, msg128f[:], nil)
	if !FAESTAsuraVerify128f(&refPK128f, msg128f[:], &sigNil128) {
		t.Fatal("FAESTAsuraVerify128f failed on nil-optRand signature")
	}
	largeMsg := make([]byte, 18000)
	fillAsuraKATPattern(largeMsg, 0x55)
	sigLarge := FAESTAsuraSign128f(&refSK128f, largeMsg, nil)
	if !FAESTAsuraVerify128f(&refPK128f, largeMsg, &sigLarge) {
		t.Fatal("FAESTAsuraVerify128f failed on 18 KB message")
	}

	// Secret key slot sensitivity: every byte of sk[0:2*kBytes] affects signing
	step128, step256 := 1, 1
	if testing.Short() {
		step128, step256 = 15, 21
	}
	for byteIdx := 0; byteIdx < 32; byteIdx += step128 {
		modSK := refSK128f
		modSK[byteIdx] ^= 0x01
		modSig := FAESTAsuraSign128f(&modSK, msg128f[:], &opt16f)
		if modSig == refSig128f {
			t.Fatalf("FAESTAsuraSign128f invariant violation: sk byte %d had no effect", byteIdx)
		}
		if FAESTAsuraVerify128f(&refPK128f, msg128f[:], &modSig) {
			t.Fatalf("FAESTAsuraVerify128f accepted signature from wrong sk byte %d", byteIdx)
		}
	}
	for byteIdx := 0; byteIdx < 64; byteIdx += step256 {
		modSK := refSK256f
		modSK[byteIdx] ^= 0x01
		modSig := FAESTAsuraSign256f(&modSK, msg256f[:], &opt32f)
		if modSig == refSig256f {
			t.Fatalf("FAESTAsuraSign256f invariant violation: sk byte %d had no effect", byteIdx)
		}
		if FAESTAsuraVerify256f(&refPK256f, msg256f[:], &modSig) {
			t.Fatalf("FAESTAsuraVerify256f accepted signature from wrong sk byte %d", byteIdx)
		}
	}

	// Tamper rejection across every segment of 128s, 128f, 256s, and 256f
	// (including high-128-bit GF(2^256) Y-extension bytes in qsU and Delta for 256s/256f).
	for _, off := range []int{0, 32, 200, 32 + 368 + 8, 1200, 5500, FAESTAsura128sSigSize - 1} {
		bad := refSig128s
		bad[off] ^= 0x01
		if FAESTAsuraVerify128s(&refPK128s, msg128s[:], &bad) {
			t.Fatalf("FAESTAsuraVerify128s accepted tampered signature at offset %d", off)
		}
	}
	for _, off := range []int{0, 32, 250, 32 + 368 + 15, 1600, 6500, FAESTAsura128fSigSize - 1} {
		bad := refSig128f
		bad[off] ^= 0x01
		if FAESTAsuraVerify128f(&refPK128f, msg128f[:], &bad) {
			t.Fatalf("FAESTAsuraVerify128f accepted tampered signature at offset %d", off)
		}
	}
	for _, off := range []int{0, 32, 300, 32 + 384 + 24, 2500, 14000, FAESTAsura256sSigSize - 5, FAESTAsura256sSigSize - 1} {
		bad := refSig256s
		bad[off] ^= 0x01
		if FAESTAsuraVerify256s(&refPK256s, msg256s[:], &bad) {
			t.Fatalf("FAESTAsuraVerify256s accepted tampered signature at offset %d", off)
		}
	}
	for _, off := range []int{0, 32, 350, 32 + 384 + 31, 3000, 16000, FAESTAsura256fSigSize - 7, FAESTAsura256fSigSize - 1} {
		bad := refSig256f
		bad[off] ^= 0x01
		if FAESTAsuraVerify256f(&refPK256f, msg256f[:], &bad) {
			t.Fatalf("FAESTAsuraVerify256f accepted tampered signature at offset %d", off)
		}
	}
	if FAESTAsuraVerify128f(&refPK128f, []byte("wrong-msg"), &refSig128f) {
		t.Fatal("FAESTAsuraVerify128f accepted wrong message")
	}
	if FAESTAsuraVerify256f(&refPK256f, []byte("wrong-msg"), &refSig256f) {
		t.Fatal("FAESTAsuraVerify256f accepted wrong message")
	}
}

func TestSLHDSAAsuraHashesSignaturesAndInvariants(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	var pkSeed16, m1_16 [16]byte
	var pkSeed32, adrs32, m1_32 [32]byte
	var adrs4 [4][32]byte
	var m4_16 [4][16]byte
	var m4_32 [4][32]byte

	fillAsuraKATPattern(pkSeed16[:], 0x40)
	fillAsuraKATPattern(pkSeed32[:], 0x42)
	fillAsuraKATPattern(adrs32[:], 0x44)
	for lane := 0; lane < 4; lane++ {
		fillAsuraKATPattern(adrs4[lane][:], byte(0x45+lane))
		fillAsuraKATPattern(m4_16[lane][:], byte(0x90+lane))
		fillAsuraKATPattern(m4_32[lane][:], byte(0x94+lane))
	}
	fillAsuraKATPattern(m1_16[:], 0x49)
	fillAsuraKATPattern(m1_32[:], 0x4A)

	if err := SetTier("purego"); err != nil {
		t.Fatal(err)
	}
	refF128 := SLHFAsura128(&pkSeed16, &adrs32, &m1_16)
	refF128x4 := SLHFAsura128x4(&pkSeed16, &adrs4, &m4_16)
	refF256 := SLHFAsura256(&pkSeed32, &adrs32, &m1_32)
	refF256x4 := SLHFAsura256x4(&pkSeed32, &adrs4, &m4_32)

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		if got := SLHFAsura128(&pkSeed16, &adrs32, &m1_16); got != refF128 {
			t.Fatalf("[%s] SLHFAsura128 mismatch", tier)
		}
		got128x4 := SLHFAsura128x4(&pkSeed16, &adrs4, &m4_16)
		if got128x4 != refF128x4 {
			t.Fatalf("[%s] SLHFAsura128x4 cross-tier mismatch", tier)
		}
		for lane := 0; lane < 4; lane++ {
			if single := SLHFAsura128(&pkSeed16, &adrs4[lane], &m4_16[lane]); got128x4[lane] != single {
				t.Fatalf("[%s] SLHFAsura128x4 lane %d mismatch with SLHFAsura128", tier, lane)
			}
		}

		if got := SLHFAsura256(&pkSeed32, &adrs32, &m1_32); got != refF256 {
			t.Fatalf("[%s] SLHFAsura256 mismatch", tier)
		}
		got256x4 := SLHFAsura256x4(&pkSeed32, &adrs4, &m4_32)
		if got256x4 != refF256x4 {
			t.Fatalf("[%s] SLHFAsura256x4 cross-tier mismatch", tier)
		}
		for lane := 0; lane < 4; lane++ {
			if single := SLHFAsura256(&pkSeed32, &adrs4[lane], &m4_32[lane]); got256x4[lane] != single {
				t.Fatalf("[%s] SLHFAsura256x4 lane %d mismatch with SLHFAsura256", tier, lane)
			}
		}
	}

	// Zero-step guard on slhAsuraWOTSChain4x
	var rkDummy [13][32]byte
	curCopy := m4_32
	zeroBounds := [4]uint32{0, 0, 0, 0}
	slhAsuraWOTSChain4x(&slhParams256f, &rkDummy, &curCopy, &adrs4, &pkSeed16, &zeroBounds, &zeroBounds)
	if curCopy != m4_32 {
		t.Fatal("slhAsuraWOTSChain4x modified state on empty step range")
	}

	// Self-aliasing coverage for qsXtimeByteWire and qsAddConstByte
	var wSelf, wSep qsByteWire
	wSelf.val = 0x95
	wSelf.tag[7][0] = 0xA1
	wSelf.tag[0][0] = 0x12
	qsXtimeByteWire(&wSep, &wSelf)
	qsXtimeByteWire(&wSelf, &wSelf)
	if wSelf != wSep {
		t.Fatal("qsXtimeByteWire in-place self-aliasing mismatch")
	}

	// Every byte of pkSeed16 (with rot5) and pkSeed32 must alter SLHFAsura output
	_ = SetTier(orig)
	for i := 0; i < 16; i++ {
		modSeed := pkSeed16
		modSeed[i] ^= 0x01
		if SLHFAsura128(&modSeed, &adrs32, &m1_16) == refF128 {
			t.Fatalf("SLHFAsura128 insensitive to pkSeed16 byte %d", i)
		}
	}
	for i := 0; i < 32; i++ {
		modSeed := pkSeed32
		modSeed[i] ^= 0x01
		if SLHFAsura256(&modSeed, &adrs32, &m1_32) == refF256 {
			t.Fatalf("SLHFAsura256 insensitive to pkSeed32 byte %d", i)
		}
	}

	var seed48f, seed48s [48]byte
	var seed96f, seed96s [96]byte
	var opt16f, opt16s [16]byte
	var opt32f, opt32s [32]byte
	var msg128f, msg256f, msg128s, msg256s [33]byte

	fillAsuraKATPattern(seed48f[:], 0x98)
	fillAsuraKATPattern(msg128f[:], 0x99)
	fillAsuraKATPattern(opt16f[:], 0x9A)

	fillAsuraKATPattern(seed96f[:], 0x9B)
	fillAsuraKATPattern(msg256f[:], 0x9C)
	fillAsuraKATPattern(opt32f[:], 0x9D)

	fillAsuraKATPattern(seed48s[:], 0x9E)
	fillAsuraKATPattern(msg128s[:], 0x9F)
	fillAsuraKATPattern(opt16s[:], 0xA0)

	fillAsuraKATPattern(seed96s[:], 0xA1)
	fillAsuraKATPattern(msg256s[:], 0xA2)
	fillAsuraKATPattern(opt32s[:], 0xA3)

	if err := SetTier("purego"); err != nil {
		t.Fatal(err)
	}
	refPK128f, refSK128f := SLHDSAAsuraKeygen128f(&seed48f)
	refSig128f := SLHDSAAsuraSign128f(&refSK128f, msg128f[:], &opt16f)
	if !SLHDSAAsuraVerify128f(&refPK128f, msg128f[:], &refSig128f) {
		t.Fatal("purego SLHDSAAsuraVerify128f failed")
	}

	refPK256f, refSK256f := SLHDSAAsuraKeygen256f(&seed96f)
	refSig256f := SLHDSAAsuraSign256f(&refSK256f, msg256f[:], &opt32f)
	if !SLHDSAAsuraVerify256f(&refPK256f, msg256f[:], &refSig256f) {
		t.Fatal("purego SLHDSAAsuraVerify256f failed")
	}

	for _, tier := range AvailableTiers() {
		if tier == "purego" {
			continue
		}
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		pk128f, sk128f := SLHDSAAsuraKeygen128f(&seed48f)
		sig128f := SLHDSAAsuraSign128f(&sk128f, msg128f[:], &opt16f)
		if pk128f != refPK128f || sk128f != refSK128f || sig128f != refSig128f {
			t.Fatalf("[%s] SLH-DSA-ASURA-128f cross-tier parity mismatch", tier)
		}
		if !SLHDSAAsuraVerify128f(&pk128f, msg128f[:], &sig128f) {
			t.Fatalf("[%s] SLHDSAAsuraVerify128f failed", tier)
		}

		pk256f, sk256f := SLHDSAAsuraKeygen256f(&seed96f)
		sig256f := SLHDSAAsuraSign256f(&sk256f, msg256f[:], &opt32f)
		if pk256f != refPK256f || sk256f != refSK256f || sig256f != refSig256f {
			t.Fatalf("[%s] SLH-DSA-ASURA-256f cross-tier parity mismatch", tier)
		}
		if !SLHDSAAsuraVerify256f(&pk256f, msg256f[:], &sig256f) {
			t.Fatalf("[%s] SLHDSAAsuraVerify256f failed", tier)
		}
	}

	_ = SetTier(orig)

	// Deterministic nil-optRand check and tamper rejections
	sigDet128 := SLHDSAAsuraSign128f(&refSK128f, msg128f[:], nil)
	if !SLHDSAAsuraVerify128f(&refPK128f, msg128f[:], &sigDet128) {
		t.Fatal("SLHDSAAsuraVerify128f failed on deterministic nil-optRand signature")
	}
	for _, off := range []int{0, 16, 900, 8500, SLHDSAAsura128fSigSize - 1} {
		bad := refSig128f
		bad[off] ^= 0x01
		if SLHDSAAsuraVerify128f(&refPK128f, msg128f[:], &bad) {
			t.Fatalf("SLHDSAAsuraVerify128f accepted tampered signature at offset %d", off)
		}
	}
	for _, off := range []int{0, 32, 3000, 25000, SLHDSAAsura256fSigSize - 1} {
		bad := refSig256f
		bad[off] ^= 0x01
		if SLHDSAAsuraVerify256f(&refPK256f, msg256f[:], &bad) {
			t.Fatalf("SLHDSAAsuraVerify256f accepted tampered signature at offset %d", off)
		}
	}

	// SLH-DSA-ASURA-128s and SLH-DSA-ASURA-256s roundtrip + tamper rejection
	// (skip 4.78M-hash software-AES -s signing under -short on software-only/32-bit targets).
	if !((testing.Short() && orig == "purego") || runtime.GOARCH == "arm") {
		pk128s, sk128s := SLHDSAAsuraKeygen128s(&seed48s)
		sig128s := SLHDSAAsuraSign128s(&sk128s, msg128s[:], &opt16s)
		if !SLHDSAAsuraVerify128s(&pk128s, msg128s[:], &sig128s) {
			t.Fatal("SLHDSAAsuraVerify128s failed on valid signature")
		}
		bad128s := sig128s
		bad128s[400] ^= 0x01
		if SLHDSAAsuraVerify128s(&pk128s, msg128s[:], &bad128s) {
			t.Fatal("SLHDSAAsuraVerify128s accepted tampered signature")
		}

		pk256s, sk256s := SLHDSAAsuraKeygen256s(&seed96s)
		sig256s := SLHDSAAsuraSign256s(&sk256s, msg256s[:], &opt32s)
		if !SLHDSAAsuraVerify256s(&pk256s, msg256s[:], &sig256s) {
			t.Fatal("SLHDSAAsuraVerify256s failed on valid signature")
		}
		bad256s := sig256s
		bad256s[1200] ^= 0x01
		if SLHDSAAsuraVerify256s(&pk256s, msg256s[:], &bad256s) {
			t.Fatal("SLHDSAAsuraVerify256s accepted tampered signature")
		}
		if !testing.Short() {
			msgAlt := []byte("SLH-DSA-ASURA secondary message")
			sig128sAlt := SLHDSAAsuraSign128s(&sk128s, msgAlt, nil)
			if !SLHDSAAsuraVerify128s(&pk128s, msgAlt, &sig128sAlt) {
				t.Fatal("SLHDSAAsuraVerify128s failed on secondary message")
			}
		}
	}
}

func TestAsuraSIVAndHPKEAsuraAllLengthsAndInvariants(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	// Direct GF(2^256) polynomial helper tests
	var zPoly [4]uint64
	gf256PolyEnsureNonzero(&zPoly)
	if zPoly != ([4]uint64{1, 0, 0, 0}) {
		t.Fatalf("gf256PolyEnsureNonzero(0) = %v, want {1,0,0,0}", zPoly)
	}
	hiPoly := [4]uint64{0, 0, 0, 1 << 63}
	gf256PolyMul2(&hiPoly)
	if hiPoly != ([4]uint64{0x425, 0, 0, 0}) {
		t.Fatalf("gf256PolyMul2(x^255) = %#x, want 0x425", hiPoly)
	}

	var key [AsuraSIVKeySize]byte
	var nonce [AsuraSIVNonceSize]byte
	var adPool [300]byte
	var ptPool [512]byte
	fillAsuraKATPattern(key[:], 0xA4)
	fillAsuraKATPattern(nonce[:], 0xA5)
	fillAsuraKATPattern(adPool[:], 0xA6)
	fillAsuraKATPattern(ptPool[:], 0xA8)

	// 1. All lengths 0..512 roundtrip, in-place aliasing, and auth-fail zeroization
	for ptLen := 0; ptLen <= 512; ptLen++ {
		ad := adPool[:ptLen%len(adPool)]
		pt := ptPool[:ptLen]
		ct, tag := AsuraSIVEncrypt(&key, &nonce, ad, pt)
		dec, ok := AsuraSIVDecrypt(&key, &nonce, ad, ct, &tag)
		if !ok || !bytes.Equal(dec, pt) {
			t.Fatalf("AsuraSIV roundtrip failed at len=%d", ptLen)
		}

		// In-place aliasing (dst shares backing array with plaintext / ciphertext)
		inPlace := append([]byte(nil), pt...)
		tagIP := AsuraSIVEncryptInPlace(&key, &nonce, ad, inPlace, inPlace)
		if tagIP != tag || !bytes.Equal(inPlace, ct) {
			t.Fatalf("AsuraSIVEncryptInPlace aliasing mismatch at len=%d", ptLen)
		}
		if !AsuraSIVDecryptInPlace(&key, &nonce, ad, inPlace, inPlace, &tagIP) || !bytes.Equal(inPlace, pt) {
			t.Fatalf("AsuraSIVDecryptInPlace aliasing mismatch at len=%d", ptLen)
		}

		badTag := tag
		badTag[ptLen%32] ^= 0x01
		if decBad, ok := AsuraSIVDecrypt(&key, &nonce, ad, ct, &badTag); ok || decBad != nil {
			t.Fatalf("AsuraSIVDecrypt accepted tampered tag at len=%d", ptLen)
		}
		if ptLen > 0 {
			dirtyDst := make([]byte, ptLen)
			for i := range dirtyDst {
				dirtyDst[i] = 0xCC
			}
			badCT := append([]byte(nil), ct...)
			badCT[ptLen/2] ^= 0x80
			if AsuraSIVDecryptInPlace(&key, &nonce, ad, dirtyDst, badCT, &tag) {
				t.Fatalf("AsuraSIVDecryptInPlace accepted tampered ciphertext at len=%d", ptLen)
			}
			for i, b := range dirtyDst {
				if b != 0 {
					t.Fatalf("AsuraSIVDecryptInPlace failed to zeroize dst[%d] at len=%d", i, ptLen)
				}
			}
		}
	}

	// 2. Cross-tier bit-for-bit parity across lengths (empty, <32 short path, 32, 64, 128, 333)
	parityLengths := []int{0, 1, 15, 16, 19, 31, 32, 33, 64, 128, 129, 333}
	if err := SetTier("purego"); err != nil {
		t.Fatal(err)
	}
	refCTs := make([][]byte, len(parityLengths))
	refTags := make([][32]byte, len(parityLengths))
	for idx, l := range parityLengths {
		refCTs[idx], refTags[idx] = AsuraSIVEncrypt(&key, &nonce, adPool[:l%len(adPool)], ptPool[:l])
	}
	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		for idx, l := range parityLengths {
			ad := adPool[:l%len(adPool)]
			ct, tag := AsuraSIVEncrypt(&key, &nonce, ad, ptPool[:l])
			if tag != refTags[idx] || !bytes.Equal(ct, refCTs[idx]) {
				t.Fatalf("[%s] AsuraSIVEncrypt parity mismatch at len=%d", tier, l)
			}
			pt, ok := AsuraSIVDecrypt(&key, &nonce, ad, ct, &tag)
			if !ok || !bytes.Equal(pt, ptPool[:l]) {
				t.Fatalf("[%s] AsuraSIVDecrypt parity mismatch at len=%d", tier, l)
			}
		}
	}
	_ = SetTier(orig)

	// 3. Invariant 1 (Non-Affinity): f(a) ^ f(b) ^ f(c) ^ f(a ^ b ^ c) != 0
	// across all shipped lengths for SLHFAsura128, SLHFAsura256, and AsuraSIV.
	assertNonZero4 := func(name string, x0, x1, x2, x3 []byte) {
		t.Helper()
		var acc byte
		for i := range x0 {
			acc |= x0[i] ^ x1[i] ^ x2[i] ^ x3[i]
		}
		if acc == 0 {
			t.Fatalf("%s failed first-order non-affinity invariant", name)
		}
	}

	var pk16 [16]byte
	var pk32, adrsFixed [32]byte
	fillAsuraKATPattern(pk16[:], 0x11)
	fillAsuraKATPattern(pk32[:], 0x22)
	fillAsuraKATPattern(adrsFixed[:], 0x33)

	var m16A, m16B, m16C, m16ABC [16]byte
	fillAsuraKATPattern(m16A[:], 0x41)
	fillAsuraKATPattern(m16B[:], 0x42)
	fillAsuraKATPattern(m16C[:], 0x43)
	for i := 0; i < 16; i++ {
		m16ABC[i] = m16A[i] ^ m16B[i] ^ m16C[i]
	}
	f128A := SLHFAsura128(&pk16, &adrsFixed, &m16A)
	f128B := SLHFAsura128(&pk16, &adrsFixed, &m16B)
	f128C := SLHFAsura128(&pk16, &adrsFixed, &m16C)
	f128ABC := SLHFAsura128(&pk16, &adrsFixed, &m16ABC)
	assertNonZero4("SLHFAsura128(m1)", f128A[:], f128B[:], f128C[:], f128ABC[:])

	var m32A, m32B, m32C, m32ABC [32]byte
	fillAsuraKATPattern(m32A[:], 0x51)
	fillAsuraKATPattern(m32B[:], 0x52)
	fillAsuraKATPattern(m32C[:], 0x53)
	for i := 0; i < 32; i++ {
		m32ABC[i] = m32A[i] ^ m32B[i] ^ m32C[i]
	}
	f256A := SLHFAsura256(&pk32, &adrsFixed, &m32A)
	f256B := SLHFAsura256(&pk32, &adrsFixed, &m32B)
	f256C := SLHFAsura256(&pk32, &adrsFixed, &m32C)
	f256ABC := SLHFAsura256(&pk32, &adrsFixed, &m32ABC)
	assertNonZero4("SLHFAsura256(m1)", f256A[:], f256B[:], f256C[:], f256ABC[:])

	f256AdA := SLHFAsura256(&pk32, &m32A, &adrsFixed)
	f256AdB := SLHFAsura256(&pk32, &m32B, &adrsFixed)
	f256AdC := SLHFAsura256(&pk32, &m32C, &adrsFixed)
	f256AdABC := SLHFAsura256(&pk32, &m32ABC, &adrsFixed)
	assertNonZero4("SLHFAsura256(adrs)", f256AdA[:], f256AdB[:], f256AdC[:], f256AdABC[:])

	invariantLengths := []int{0, 1, 15, 16, 31, 32, 33, 64, 128, 129, 333}
	for _, l := range invariantLengths {
		// Nonce non-affinity (covers l == 0 as well as l > 0)
		_, tNA := AsuraSIVEncrypt(&key, &m32A, adPool[:16], ptPool[:l])
		_, tNB := AsuraSIVEncrypt(&key, &m32B, adPool[:16], ptPool[:l])
		_, tNC := AsuraSIVEncrypt(&key, &m32C, adPool[:16], ptPool[:l])
		_, tNABC := AsuraSIVEncrypt(&key, &m32ABC, adPool[:16], ptPool[:l])
		assertNonZero4("AsuraSIV.Tag(nonce)", tNA[:], tNB[:], tNC[:], tNABC[:])

		if l > 0 {
			aBuf := make([]byte, l)
			bBuf := make([]byte, l)
			cBuf := make([]byte, l)
			abcBuf := make([]byte, l)
			fillAsuraKATPattern(aBuf, 0x61)
			fillAsuraKATPattern(bBuf, 0x62)
			fillAsuraKATPattern(cBuf, 0x63)
			for i := 0; i < l; i++ {
				abcBuf[i] = aBuf[i] ^ bBuf[i] ^ cBuf[i]
			}

			ctA, tagA := AsuraSIVEncrypt(&key, &nonce, adPool[:17], aBuf)
			ctB, tagB := AsuraSIVEncrypt(&key, &nonce, adPool[:17], bBuf)
			ctC, tagC := AsuraSIVEncrypt(&key, &nonce, adPool[:17], cBuf)
			ctABC, tagABC := AsuraSIVEncrypt(&key, &nonce, adPool[:17], abcBuf)
			assertNonZero4("AsuraSIV.Tag(pt)", tagA[:], tagB[:], tagC[:], tagABC[:])
			assertNonZero4("AsuraSIV.CT(pt)", ctA, ctB, ctC, ctABC)

			_, tagADA := AsuraSIVEncrypt(&key, &nonce, aBuf, ptPool[:17])
			_, tagADB := AsuraSIVEncrypt(&key, &nonce, bBuf, ptPool[:17])
			_, tagADC := AsuraSIVEncrypt(&key, &nonce, cBuf, ptPool[:17])
			_, tagADABC := AsuraSIVEncrypt(&key, &nonce, abcBuf, ptPool[:17])
			assertNonZero4("AsuraSIV.Tag(ad)", tagADA[:], tagADB[:], tagADC[:], tagADABC[:])
		}
	}

	// 4. Invariant 2 (Compression & Collision Resistance):
	//    - Chunk swap (32-byte blocks in PT and AD)
	//    - AD/PT boundary shift
	//    - Trailing-zero extension and 0x80 padding-boundary distinction
	for _, l := range []int{64, 96, 128, 160, 333} {
		origBuf := append([]byte(nil), ptPool[:l]...)
		swapped := append([]byte(nil), origBuf...)
		copy(swapped[0:32], origBuf[32:64])
		copy(swapped[32:64], origBuf[0:32])
		if bytes.Equal(origBuf, swapped) {
			t.Fatal("degenerate test blocks")
		}
		_, tagOrig := AsuraSIVEncrypt(&key, &nonce, adPool[:24], origBuf)
		_, tagSwap := AsuraSIVEncrypt(&key, &nonce, adPool[:24], swapped)
		if tagOrig == tagSwap {
			t.Fatalf("AsuraSIV PT chunk-swap collision at len=%d", l)
		}
		_, tagADOrig := AsuraSIVEncrypt(&key, &nonce, origBuf, ptPool[:24])
		_, tagADSwap := AsuraSIVEncrypt(&key, &nonce, swapped, ptPool[:24])
		if tagADOrig == tagADSwap {
			t.Fatalf("AsuraSIV AD chunk-swap collision at len=%d", l)
		}
	}

	combined := append([]byte(nil), ptPool[:96]...)
	var prevTag [32]byte
	for split := 0; split <= len(combined); split += 7 {
		_, tag := AsuraSIVEncrypt(&key, &nonce, combined[:split], combined[split:])
		if split > 0 && tag == prevTag {
			t.Fatalf("AsuraSIV AD/PT boundary-shift collision at split=%d", split)
		}
		prevTag = tag
	}

	for _, l := range invariantLengths {
		base := append([]byte(nil), ptPool[:l]...)
		extZero := append(append([]byte(nil), base...), 0x00)
		_, t1 := AsuraSIVEncrypt(&key, &nonce, adPool[:19], base)
		_, t2 := AsuraSIVEncrypt(&key, &nonce, adPool[:19], extZero)
		if t1 == t2 {
			t.Fatalf("AsuraSIV PT trailing-zero collision at len=%d", l)
		}
		_, t3 := AsuraSIVEncrypt(&key, &nonce, base, ptPool[:19])
		_, t4 := AsuraSIVEncrypt(&key, &nonce, extZero, ptPool[:19])
		if t3 == t4 {
			t.Fatalf("AsuraSIV AD trailing-zero collision at len=%d", l)
		}
	}
	// Explicit 31-byte || 0x80 full-block vs 31-byte padded-block distinction
	blk31 := append([]byte(nil), ptPool[:31]...)
	blk32With80 := append(append([]byte(nil), blk31...), 0x80)
	_, tagPad31 := AsuraSIVEncrypt(&key, &nonce, nil, blk31)
	_, tagFull32 := AsuraSIVEncrypt(&key, &nonce, nil, blk32With80)
	if tagPad31 == tagFull32 {
		t.Fatal("AsuraSIV full-block vs padded-block domain separation failed")
	}

	// 5. Invariant 3 (Every Key & Nonce Slot Is Secret):
	//    - Every bit of K_mac (key[0:32]) alters tag & rejects decryption
	//    - Every bit of K_enc (key[32:64]) alters ciphertext (both short <32B and XEX >=32B) & rejects decryption
	//    - Every bit of Nonce (nonce[0:32]) alters tag & ciphertext
	ctShortRef, tagShortRef := AsuraSIVEncrypt(&key, &nonce, adPool[:21], ptPool[:19])
	ctFullRef, tagFullRef := AsuraSIVEncrypt(&key, &nonce, adPool[:45], ptPool[:165])
	for bit := 0; bit < 256; bit++ {
		badMacKey := key
		badMacKey[bit/8] ^= 1 << (bit % 8)
		_, badTag := AsuraSIVEncrypt(&badMacKey, &nonce, adPool[:21], ptPool[:19])
		if badTag == tagShortRef {
			t.Fatalf("AsuraSIV K_mac bit %d had no effect on tag", bit)
		}
		if _, ok := AsuraSIVDecrypt(&badMacKey, &nonce, adPool[:45], ctFullRef, &tagFullRef); ok {
			t.Fatalf("AsuraSIVDecrypt accepted wrong K_mac bit %d", bit)
		}

		badEncKey := key
		badEncKey[32+bit/8] ^= 1 << (bit % 8)
		badShortCT, _ := AsuraSIVEncrypt(&badEncKey, &nonce, adPool[:21], ptPool[:19])
		if bytes.Equal(badShortCT, ctShortRef) {
			t.Fatalf("AsuraSIV K_enc bit %d had no effect on short ciphertext", bit)
		}
		badFullCT, _ := AsuraSIVEncrypt(&badEncKey, &nonce, adPool[:45], ptPool[:165])
		if bytes.Equal(badFullCT, ctFullRef) {
			t.Fatalf("AsuraSIV K_enc bit %d had no effect on Mode-1 XEX ciphertext", bit)
		}
		if _, ok := AsuraSIVDecrypt(&badEncKey, &nonce, adPool[:45], ctFullRef, &tagFullRef); ok {
			t.Fatalf("AsuraSIVDecrypt accepted wrong K_enc bit %d", bit)
		}

		badNonce := nonce
		badNonce[bit/8] ^= 1 << (bit % 8)
		badNCT, badNTag := AsuraSIVEncrypt(&key, &badNonce, adPool[:45], ptPool[:165])
		if badNTag == tagFullRef || bytes.Equal(badNCT, ctFullRef) {
			t.Fatalf("AsuraSIV nonce bit %d had no effect", bit)
		}
	}

	// 6. HPKE-ASURA deterministic & ML-KEM-768 seal/open + tamper rejection
	var hpkeShared [32]byte
	var hpkeInfo [24]byte
	var hpkeAD [29]byte
	var hpkePT [145]byte
	fillAsuraKATPattern(hpkeShared[:], 0x76)
	fillAsuraKATPattern(hpkeInfo[:], 0x77)
	fillAsuraKATPattern(hpkeAD[:], 0x78)
	fillAsuraKATPattern(hpkePT[:], 0x79)

	const seq = uint64(0x0102030405060708)
	hCT, hTag := HPKEAsuraSealDet(&hpkeShared, hpkeInfo[:], seq, hpkeAD[:], hpkePT[:])
	hDec, ok := HPKEAsuraOpenDet(&hpkeShared, hpkeInfo[:], seq, hpkeAD[:], hCT, &hTag)
	if !ok || !bytes.Equal(hDec, hpkePT[:]) {
		t.Fatal("HPKEAsuraSealDet/OpenDet roundtrip failed")
	}
	if _, ok := HPKEAsuraOpenDet(&hpkeShared, hpkeInfo[:], seq+1, hpkeAD[:], hCT, &hTag); ok {
		t.Fatal("HPKEAsuraOpenDet accepted wrong sequence number")
	}

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("mlkem.GenerateKey768: %v", err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	kemCT, mCT, mTag, err := HPKEAsuraSealMLKEM768(ekBytes, hpkeInfo[:], hpkeAD[:], hpkePT[:])
	if err != nil {
		t.Fatalf("HPKEAsuraSealMLKEM768: %v", err)
	}
	mDec, err := HPKEAsuraOpenMLKEM768(dk, kemCT, hpkeInfo[:], hpkeAD[:], mCT, &mTag)
	if err != nil || !bytes.Equal(mDec, hpkePT[:]) {
		t.Fatalf("HPKEAsuraOpenMLKEM768 failed: %v", err)
	}
	badMTag := mTag
	badMTag[0] ^= 0x01
	if _, err := HPKEAsuraOpenMLKEM768(dk, kemCT, hpkeInfo[:], hpkeAD[:], mCT, &badMTag); err == nil {
		t.Fatal("HPKEAsuraOpenMLKEM768 accepted tampered tag")
	}
	if _, err := HPKEAsuraOpenMLKEM768(nil, kemCT, hpkeInfo[:], hpkeAD[:], mCT, &mTag); err == nil {
		t.Fatal("HPKEAsuraOpenMLKEM768 accepted nil decapsulation key")
	}
	if _, _, _, err := HPKEAsuraSealMLKEM768([]byte("short"), hpkeInfo[:], hpkeAD[:], hpkePT[:]); err == nil {
		t.Fatal("HPKEAsuraSealMLKEM768 accepted invalid encapsulation key")
	}
	if _, err := HPKEAsuraOpenMLKEM768(dk, []byte("short"), hpkeInfo[:], hpkeAD[:], mCT, &mTag); err == nil {
		t.Fatal("HPKEAsuraOpenMLKEM768 accepted invalid KEM ciphertext")
	}
}

func TestAsuraCryptoSignerAndSelfTest(t *testing.T) {
	if err := SelfTest(); err != nil {
		t.Fatalf("SelfTest failed: %v", err)
	}

	msg := []byte("crypto.Signer ASURA-PQ interface test")
	var fSeed32 [32]byte
	var fSeed64 [64]byte
	fillAsuraKATPattern(fSeed32[:], 0xB1)
	fillAsuraKATPattern(fSeed64[:], 0xB2)

	fPK128s, fSK128s := FAESTAsuraKeygen128s(&fSeed32)
	fPK128f, fSK128f := FAESTAsuraKeygen128f(&fSeed32)
	fPK256s, fSK256s := FAESTAsuraKeygen256s(&fSeed64)
	fPK256f, fSK256f := FAESTAsuraKeygen256f(&fSeed64)

	faestCases := []struct {
		variant string
		pk      []byte
		sk      []byte
	}{
		{"asura-128s", fPK128s[:], fSK128s[:]},
		{"asura-128f", fPK128f[:], fSK128f[:]},
		{"asura-256s", fPK256s[:], fSK256s[:]},
		{"asura-256f", fPK256f[:], fSK256f[:]},
	}
	for _, tc := range faestCases {
		priv := &FAESTPrivateKey{
			Variant: tc.variant,
			Bytes:   tc.sk,
			Pub:     FAESTPublicKey{Variant: tc.variant, Bytes: tc.pk},
		}
		var signer crypto.Signer = priv
		sig, err := signer.Sign(nil, msg, crypto.Hash(0))
		if err != nil {
			t.Fatalf("FAESTPrivateKey(%s).Sign: %v", tc.variant, err)
		}
		if !priv.Pub.Verify(msg, sig) {
			t.Fatalf("FAESTPublicKey(%s).Verify failed", tc.variant)
		}
		if priv.Pub.Verify(msg, sig[:10]) {
			t.Fatalf("FAESTPublicKey(%s).Verify accepted truncated sig", tc.variant)
		}
		badPub := FAESTPublicKey{Variant: tc.variant, Bytes: tc.pk[:10]}
		if badPub.Verify(msg, sig) {
			t.Fatalf("FAESTPublicKey(%s).Verify accepted truncated pk", tc.variant)
		}
		badPriv := &FAESTPrivateKey{Variant: tc.variant, Bytes: tc.sk[:10]}
		if _, err := badPriv.Sign(nil, msg, nil); err == nil {
			t.Fatalf("FAESTPrivateKey(%s).Sign accepted truncated sk", tc.variant)
		}
	}

	var sSeed48 [48]byte
	var sSeed96 [96]byte
	fillAsuraKATPattern(sSeed48[:], 0xB3)
	fillAsuraKATPattern(sSeed96[:], 0xB4)

	sPK128f, sSK128f := SLHDSAAsuraKeygen128f(&sSeed48)
	sPK256f, sSK256f := SLHDSAAsuraKeygen256f(&sSeed96)
	var sPK128s [32]byte
	var sSK128s [64]byte
	var sPK256s [64]byte
	var sSK256s [128]byte
	skipSlowSLH := (testing.Short() && Tier() == "purego") || runtime.GOARCH == "arm"
	if !skipSlowSLH {
		sPK128s, sSK128s = SLHDSAAsuraKeygen128s(&sSeed48)
		sPK256s, sSK256s = SLHDSAAsuraKeygen256s(&sSeed96)
	}

	slhCases := []struct {
		variant string
		pk      []byte
		sk      []byte
		slow    bool
	}{
		{"asura-128f", sPK128f[:], sSK128f[:], false},
		{"asura-256f", sPK256f[:], sSK256f[:], false},
		{"asura-128s", sPK128s[:], sSK128s[:], true},
		{"asura-256s", sPK256s[:], sSK256s[:], true},
	}
	for _, tc := range slhCases {
		badPub := SLHDSAPublicKey{Variant: tc.variant, Bytes: tc.pk[:8]}
		if badPub.Verify(msg, []byte("short")) {
			t.Fatalf("SLHDSAPublicKey(%s).Verify accepted truncated pk", tc.variant)
		}
		badPriv := &SLHDSAPrivateKey{Variant: tc.variant, Bytes: tc.sk[:8]}
		if _, err := badPriv.Sign(nil, msg, nil); err == nil {
			t.Fatalf("SLHDSAPrivateKey(%s).Sign accepted truncated sk", tc.variant)
		}
		if tc.slow && skipSlowSLH {
			continue
		}
		priv := &SLHDSAPrivateKey{
			Variant: tc.variant,
			Bytes:   tc.sk,
			Pub:     SLHDSAPublicKey{Variant: tc.variant, Bytes: tc.pk},
		}
		sig, err := priv.Sign(nil, msg, crypto.Hash(0))
		if err != nil {
			t.Fatalf("SLHDSAPrivateKey(%s).Sign: %v", tc.variant, err)
		}
		if !priv.Pub.Verify(msg, sig) {
			t.Fatalf("SLHDSAPublicKey(%s).Verify failed", tc.variant)
		}
		if priv.Pub.Verify(msg, sig[:10]) {
			t.Fatalf("SLHDSAPublicKey(%s).Verify accepted truncated sig", tc.variant)
		}
	}
}

func BenchmarkExtractWitnessAsura256(b *testing.B) {
	var c, m, key [32]byte
	var tweak [16]byte
	var w [WitnessAsura256Size]byte
	b.SetBytes(WitnessAsura256Size)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ExtractWitnessAsura256(&c, &w, &m, &key, &tweak)
	}
}

func BenchmarkVerifyWitnessAsura256(b *testing.B) {
	var c, m, key [32]byte
	var tweak [16]byte
	var w [WitnessAsura256Size]byte
	ExtractWitnessAsura256(&c, &w, &m, &key, &tweak)
	b.SetBytes(WitnessAsura256Size)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !VerifyWitnessAsura256(&m, &c, &key, &tweak, &w) {
			b.Fatal("VerifyWitnessAsura256 failed")
		}
	}
}

func BenchmarkFAESTAsuraSign128s(b *testing.B) {
	var seed [32]byte
	var opt [16]byte
	var msg [32]byte
	_, sk := FAESTAsuraKeygen128s(&seed)
	b.SetBytes(FAESTAsura128sSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = FAESTAsuraSign128s(&sk, msg[:], &opt)
	}
}

func BenchmarkFAESTAsuraVerify128s(b *testing.B) {
	var seed [32]byte
	var opt [16]byte
	var msg [32]byte
	pk, sk := FAESTAsuraKeygen128s(&seed)
	sig := FAESTAsuraSign128s(&sk, msg[:], &opt)
	b.SetBytes(FAESTAsura128sSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !FAESTAsuraVerify128s(&pk, msg[:], &sig) {
			b.Fatal("FAESTAsuraVerify128s failed")
		}
	}
}

func BenchmarkFAESTAsuraSign128f(b *testing.B) {
	var seed [32]byte
	var opt [16]byte
	var msg [32]byte
	_, sk := FAESTAsuraKeygen128f(&seed)
	b.SetBytes(FAESTAsura128fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = FAESTAsuraSign128f(&sk, msg[:], &opt)
	}
}

func BenchmarkFAESTAsuraVerify128f(b *testing.B) {
	var seed [32]byte
	var opt [16]byte
	var msg [32]byte
	pk, sk := FAESTAsuraKeygen128f(&seed)
	sig := FAESTAsuraSign128f(&sk, msg[:], &opt)
	b.SetBytes(FAESTAsura128fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !FAESTAsuraVerify128f(&pk, msg[:], &sig) {
			b.Fatal("FAESTAsuraVerify128f failed")
		}
	}
}

func BenchmarkFAESTAsuraSign256s(b *testing.B) {
	var seed [64]byte
	var opt [32]byte
	var msg [32]byte
	_, sk := FAESTAsuraKeygen256s(&seed)
	b.SetBytes(FAESTAsura256sSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = FAESTAsuraSign256s(&sk, msg[:], &opt)
	}
}

func BenchmarkFAESTAsuraVerify256s(b *testing.B) {
	var seed [64]byte
	var opt [32]byte
	var msg [32]byte
	pk, sk := FAESTAsuraKeygen256s(&seed)
	sig := FAESTAsuraSign256s(&sk, msg[:], &opt)
	b.SetBytes(FAESTAsura256sSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !FAESTAsuraVerify256s(&pk, msg[:], &sig) {
			b.Fatal("FAESTAsuraVerify256s failed")
		}
	}
}

func BenchmarkFAESTAsuraSign256f(b *testing.B) {
	var seed [64]byte
	var opt [32]byte
	var msg [32]byte
	_, sk := FAESTAsuraKeygen256f(&seed)
	b.SetBytes(FAESTAsura256fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = FAESTAsuraSign256f(&sk, msg[:], &opt)
	}
}

func BenchmarkFAESTAsuraVerify256f(b *testing.B) {
	var seed [64]byte
	var opt [32]byte
	var msg [32]byte
	pk, sk := FAESTAsuraKeygen256f(&seed)
	sig := FAESTAsuraSign256f(&sk, msg[:], &opt)
	b.SetBytes(FAESTAsura256fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !FAESTAsuraVerify256f(&pk, msg[:], &sig) {
			b.Fatal("FAESTAsuraVerify256f failed")
		}
	}
}

func BenchmarkSLHFAsura128(b *testing.B) {
	var pkSeed [16]byte
	var adrs [32]byte
	var m1 [16]byte
	b.SetBytes(16)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SLHFAsura128(&pkSeed, &adrs, &m1)
	}
}

func BenchmarkSLHFAsura128x4(b *testing.B) {
	var pkSeed [16]byte
	var adrs [4][32]byte
	var m1 [4][16]byte
	b.SetBytes(64)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SLHFAsura128x4(&pkSeed, &adrs, &m1)
	}
}

func BenchmarkSLHFAsura256(b *testing.B) {
	var pkSeed, adrs, m1 [32]byte
	b.SetBytes(32)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SLHFAsura256(&pkSeed, &adrs, &m1)
	}
}

func BenchmarkSLHFAsura256x4(b *testing.B) {
	var pkSeed [32]byte
	var adrs, m1 [4][32]byte
	b.SetBytes(128)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SLHFAsura256x4(&pkSeed, &adrs, &m1)
	}
}

func BenchmarkSLHDSAAsuraSign128f(b *testing.B) {
	var seed [48]byte
	var opt [16]byte
	var msg [32]byte
	_, sk := SLHDSAAsuraKeygen128f(&seed)
	b.SetBytes(SLHDSAAsura128fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SLHDSAAsuraSign128f(&sk, msg[:], &opt)
	}
}

func BenchmarkSLHDSAAsuraVerify128f(b *testing.B) {
	var seed [48]byte
	var opt [16]byte
	var msg [32]byte
	pk, sk := SLHDSAAsuraKeygen128f(&seed)
	sig := SLHDSAAsuraSign128f(&sk, msg[:], &opt)
	b.SetBytes(SLHDSAAsura128fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !SLHDSAAsuraVerify128f(&pk, msg[:], &sig) {
			b.Fatal("SLHDSAAsuraVerify128f failed")
		}
	}
}

var (
	benchSLHAsura128sOnce sync.Once
	benchSLHAsura128sPK   [32]byte
	benchSLHAsura128sSig  [SLHDSAAsura128sSigSize]byte

	benchSLHAsura256sOnce sync.Once
	benchSLHAsura256sPK   [64]byte
	benchSLHAsura256sSig  [SLHDSAAsura256sSigSize]byte
)

func initBenchSLHAsura128s() {
	benchSLHAsura128sOnce.Do(func() {
		orig := Tier()
		if orig == "purego" {
			if tiers := AvailableTiers(); len(tiers) > 1 {
				_ = SetTier(tiers[len(tiers)-1])
			}
		}
		var seed [48]byte
		var opt [16]byte
		var msg [32]byte
		var sk [64]byte
		benchSLHAsura128sPK, sk = SLHDSAAsuraKeygen128s(&seed)
		benchSLHAsura128sSig = SLHDSAAsuraSign128s(&sk, msg[:], &opt)
		_ = SetTier(orig)
	})
}

func initBenchSLHAsura256s() {
	benchSLHAsura256sOnce.Do(func() {
		orig := Tier()
		if orig == "purego" {
			if tiers := AvailableTiers(); len(tiers) > 1 {
				_ = SetTier(tiers[len(tiers)-1])
			}
		}
		var seed [96]byte
		var opt [32]byte
		var msg [32]byte
		var sk [128]byte
		benchSLHAsura256sPK, sk = SLHDSAAsuraKeygen256s(&seed)
		benchSLHAsura256sSig = SLHDSAAsuraSign256s(&sk, msg[:], &opt)
		_ = SetTier(orig)
	})
}

func BenchmarkSLHDSAAsuraSign128s(b *testing.B) {
	var seed [48]byte
	var opt [16]byte
	var msg [32]byte
	_, sk := SLHDSAAsuraKeygen128s(&seed)
	b.SetBytes(SLHDSAAsura128sSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SLHDSAAsuraSign128s(&sk, msg[:], &opt)
	}
}

func BenchmarkSLHDSAAsuraVerify128s(b *testing.B) {
	var msg [32]byte
	initBenchSLHAsura128s()
	b.SetBytes(SLHDSAAsura128sSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !SLHDSAAsuraVerify128s(&benchSLHAsura128sPK, msg[:], &benchSLHAsura128sSig) {
			b.Fatal("SLHDSAAsuraVerify128s failed")
		}
	}
}

func BenchmarkSLHDSAAsuraSign256f(b *testing.B) {
	var seed [96]byte
	var opt [32]byte
	var msg [32]byte
	_, sk := SLHDSAAsuraKeygen256f(&seed)
	b.SetBytes(SLHDSAAsura256fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SLHDSAAsuraSign256f(&sk, msg[:], &opt)
	}
}

func BenchmarkSLHDSAAsuraVerify256f(b *testing.B) {
	var seed [96]byte
	var opt [32]byte
	var msg [32]byte
	pk, sk := SLHDSAAsuraKeygen256f(&seed)
	sig := SLHDSAAsuraSign256f(&sk, msg[:], &opt)
	b.SetBytes(SLHDSAAsura256fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !SLHDSAAsuraVerify256f(&pk, msg[:], &sig) {
			b.Fatal("SLHDSAAsuraVerify256f failed")
		}
	}
}

func BenchmarkSLHDSAAsuraSign256s(b *testing.B) {
	var seed [96]byte
	var opt [32]byte
	var msg [32]byte
	_, sk := SLHDSAAsuraKeygen256s(&seed)
	b.SetBytes(SLHDSAAsura256sSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SLHDSAAsuraSign256s(&sk, msg[:], &opt)
	}
}

func BenchmarkSLHDSAAsuraVerify256s(b *testing.B) {
	var msg [32]byte
	initBenchSLHAsura256s()
	b.SetBytes(SLHDSAAsura256sSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !SLHDSAAsuraVerify256s(&benchSLHAsura256sPK, msg[:], &benchSLHAsura256sSig) {
			b.Fatal("SLHDSAAsuraVerify256s failed")
		}
	}
}

func BenchmarkAsuraSIVEncrypt4KB(b *testing.B) {
	var key [AsuraSIVKeySize]byte
	var nonce [AsuraSIVNonceSize]byte
	var ad [64]byte
	var pt, ct [4096]byte
	b.SetBytes(4096)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = AsuraSIVEncryptInPlace(&key, &nonce, ad[:], ct[:], pt[:])
	}
}

func BenchmarkAsuraSIVDecrypt4KB(b *testing.B) {
	var key [AsuraSIVKeySize]byte
	var nonce [AsuraSIVNonceSize]byte
	var ad [64]byte
	var pt, ct, dec [4096]byte
	tag := AsuraSIVEncryptInPlace(&key, &nonce, ad[:], ct[:], pt[:])
	b.SetBytes(4096)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !AsuraSIVDecryptInPlace(&key, &nonce, ad[:], dec[:], ct[:], &tag) {
			b.Fatal("AsuraSIVDecryptInPlace failed")
		}
	}
}

func BenchmarkHPKEAsuraSealDet4KB(b *testing.B) {
	var shared, info [32]byte
	var ad [64]byte
	var pt [4096]byte
	b.SetBytes(4096)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = HPKEAsuraSealDet(&shared, info[:], 1, ad[:], pt[:])
	}
}

func BenchmarkHPKEAsuraOpenDet4KB(b *testing.B) {
	var shared, info [32]byte
	var ad [64]byte
	var pt [4096]byte
	ct, tag := HPKEAsuraSealDet(&shared, info[:], 1, ad[:], pt[:])
	b.SetBytes(4096)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := HPKEAsuraOpenDet(&shared, info[:], 1, ad[:], ct, &tag); !ok {
			b.Fatal("HPKEAsuraOpenDet failed")
		}
	}
}

func TestSLHDSAAsuraVerifyZeroAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("skipping AllocsPerRun check under -race instrumentation")
	}
	var seed128 [48]byte
	var opt128 [16]byte
	var seed256 [96]byte
	var opt256 [32]byte
	msg := []byte("slh-dsa-asura-verify-zero-alloc-check")
	for i := range seed128 {
		seed128[i] = byte(0x21 + i*3)
	}
	for i := range seed256 {
		seed256[i] = byte(0x45 + i*5)
	}

	pk128, sk128 := SLHDSAAsuraKeygen128f(&seed128)
	sig128 := SLHDSAAsuraSign128f(&sk128, msg, &opt128)
	allocs128 := testing.AllocsPerRun(10, func() {
		if !SLHDSAAsuraVerify128f(&pk128, msg, &sig128) {
			t.Fatal("SLHDSAAsuraVerify128f failed")
		}
	})
	if allocs128 != 0 {
		t.Fatalf("SLHDSAAsuraVerify128f allocated %.2f allocs/op, want 0", allocs128)
	}

	pk256, sk256 := SLHDSAAsuraKeygen256f(&seed256)
	sig256 := SLHDSAAsuraSign256f(&sk256, msg, &opt256)
	allocs256 := testing.AllocsPerRun(10, func() {
		if !SLHDSAAsuraVerify256f(&pk256, msg, &sig256) {
			t.Fatal("SLHDSAAsuraVerify256f failed")
		}
	})
	if allocs256 != 0 {
		t.Fatalf("SLHDSAAsuraVerify256f allocated %.2f allocs/op, want 0", allocs256)
	}
}
