package areionpq

import (
	"bytes"
	"crypto"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"runtime/debug"
	"testing"
)

var raceEnabled = func() bool {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "-race" && s.Value == "true" {
				return true
			}
		}
	}
	return false
}()

func TestVersionAndConstants(t *testing.T) {
	if Version != "0.4.1" || VersionMajor != 0 || VersionMinor != 4 || VersionPatch != 1 {
		t.Fatalf("unexpected version %s (%d.%d.%d)", Version, VersionMajor, VersionMinor, VersionPatch)
	}
	if BlockSize != 16 || State256Size != 32 || State512Size != 64 {
		t.Fatalf("unexpected block/state sizes: %d, %d, %d", BlockSize, State256Size, State512Size)
	}
	if Witness256Size != 288 || WitnessEM2_256Size != 576 {
		t.Fatalf("unexpected witness sizes: %d, %d", Witness256Size, WitnessEM2_256Size)
	}
	if FAEST128SeedSize != 32 || FAEST128PublicKeySize != 48 || FAEST128SecretKeySize != 64 {
		t.Fatalf("unexpected FAEST-128 key sizes")
	}
	if FAEST128sSigSize != 6448 || FAEST128fSigSize != 7456 {
		t.Fatalf("unexpected FAEST-128 sig sizes: %d, %d", FAEST128sSigSize, FAEST128fSigSize)
	}
	if FAEST256SeedSize != 64 || FAEST256PublicKeySize != 64 || FAEST256SecretKeySize != 96 {
		t.Fatalf("unexpected FAEST-256 key sizes")
	}
	if FAEST256sSigSize != 18208 || FAEST256fSigSize != 20512 {
		t.Fatalf("unexpected FAEST-256 sig sizes: %d, %d", FAEST256sSigSize, FAEST256fSigSize)
	}
	if FAESTEM2256SeedSize != 64 || FAESTEM2256PublicKeySize != 64 || FAESTEM2256SecretKeySize != 96 {
		t.Fatalf("unexpected FAEST-EM2-256 key sizes")
	}
	if FAESTEM2256sSigSize != 25696 || FAESTEM2256fSigSize != 30368 {
		t.Fatalf("unexpected FAEST-EM2-256 sig sizes: %d, %d", FAESTEM2256sSigSize, FAESTEM2256fSigSize)
	}
	if SLHDSA128SeedSize != 48 || SLHDSA128PublicKeySize != 32 || SLHDSA128SecretKeySize != 64 {
		t.Fatalf("unexpected SLH-DSA-128 key sizes")
	}
	if SLHDSA128fSigSize != 17088 || SLHDSA128sSigSize != 7856 {
		t.Fatalf("unexpected SLH-DSA-128 sig sizes: %d, %d", SLHDSA128fSigSize, SLHDSA128sSigSize)
	}
	if SLHDSA256SeedSize != 96 || SLHDSA256PublicKeySize != 64 || SLHDSA256SecretKeySize != 128 {
		t.Fatalf("unexpected SLH-DSA-256 key sizes")
	}
	if SLHDSA256fSigSize != 49856 || SLHDSA256sSigSize != 29792 {
		t.Fatalf("unexpected SLH-DSA-256 sig sizes: %d, %d", SLHDSA256fSigSize, SLHDSA256sSigSize)
	}
	if TEM2SIVKeySize != 128 || TEM2SIVNonceSize != 32 || TEM2SIVTagSize != 32 {
		t.Fatalf("unexpected TEM2-SIV sizes")
	}
}

func TestTierControlAndSelfTest(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	tiers := AvailableTiers()
	if len(tiers) == 0 || tiers[0] != "purego" {
		t.Fatalf("AvailableTiers() must include purego first, got %v", tiers)
	}

	if err := SetTier("nonexistent-tier"); err == nil {
		t.Fatal("expected error for unknown tier")
	}
	if err := SetTierCode(TierID(999)); err == nil {
		t.Fatal("expected error for unknown TierID")
	}

	for _, tier := range tiers {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		if got := Tier(); got != tier {
			t.Fatalf("Tier() = %s, want %s", got, tier)
		}
		if err := SelfTest(); err != nil {
			t.Fatalf("[%s] SelfTest() failed: %v", tier, err)
		}
	}

	if err := SetTierCode(TierPureGo); err != nil || TierCode() != TierPureGo {
		t.Fatalf("SetTierCode(TierPureGo) failed: %v", err)
	}
	if UseHardwareAcceleration() {
		t.Fatal("UseHardwareAcceleration() should be false in purego tier")
	}
	if err := SetTierCode(TierAuto); err != nil {
		t.Fatalf("SetTierCode(TierAuto) failed: %v", err)
	}
	if (hasAESNI || hasARMCrypto) && !UseHardwareAcceleration() {
		t.Fatal("UseHardwareAcceleration() should be true when hardware tier is active")
	}

	// Test SetTierCode for all valid TierIDs (0..6) and simulated capability states.
	origAESNI, origVEX, origARM, origVAES, origAVX512 := hasAESNI, hasVEX, hasARMCrypto, hasVAESAVX2, hasAVX512
	restoreCaps := func() {
		hasAESNI, hasVEX, hasARMCrypto, hasVAESAVX2, hasAVX512 = origAESNI, origVEX, origARM, origVAES, origAVX512
		_ = SetTier(orig)
	}
	defer restoreCaps()

	hasAESNI, hasVEX, hasARMCrypto, hasVAESAVX2, hasAVX512 = false, false, false, false, false
	if err := SetTierCode(TierAuto); err != nil || Tier() != "purego" {
		t.Fatalf("auto with no caps: got %s, err=%v", Tier(), err)
	}
	for _, id := range []TierID{TierAESNI, TierVEX, TierVAESAVX2, TierAVX512, TierARM64} {
		if err := SetTierCode(id); err == nil {
			t.Fatalf("expected error for TierID %d when capability is disabled", id)
		}
	}

	hasARMCrypto = true
	if err := SetTierCode(TierAuto); err != nil || Tier() != "arm64" {
		t.Fatalf("auto with arm64: got %s, err=%v", Tier(), err)
	}
	if err := SetTierCode(TierARM64); err != nil || Tier() != "arm64" {
		t.Fatalf("SetTierCode(TierARM64): got %s, err=%v", Tier(), err)
	}
	_ = AvailableTiers()

	hasAESNI = true
	if err := SetTierCode(TierAuto); err != nil || Tier() != "aesni" {
		t.Fatalf("auto with aesni: got %s, err=%v", Tier(), err)
	}
	if err := SetTierCode(TierAESNI); err != nil || Tier() != "aesni" {
		t.Fatalf("SetTierCode(TierAESNI): got %s, err=%v", Tier(), err)
	}

	hasVEX = true
	if err := SetTierCode(TierAuto); err != nil || Tier() != "vex" {
		t.Fatalf("auto with vex: got %s, err=%v", Tier(), err)
	}
	if err := SetTierCode(TierVEX); err != nil || Tier() != "vex" {
		t.Fatalf("SetTierCode(TierVEX): got %s, err=%v", Tier(), err)
	}

	hasVAESAVX2 = true
	if err := SetTierCode(TierAuto); err != nil || Tier() != "vaesavx2" {
		t.Fatalf("auto with vaesavx2: got %s, err=%v", Tier(), err)
	}
	if err := SetTierCode(TierVAESAVX2); err != nil || Tier() != "vaesavx2" {
		t.Fatalf("SetTierCode(TierVAESAVX2): got %s, err=%v", Tier(), err)
	}

	hasAVX512 = true
	if err := SetTierCode(TierAuto); err != nil || Tier() != "avx512" {
		t.Fatalf("auto with avx512: got %s, err=%v", Tier(), err)
	}
	if err := SetTierCode(TierAVX512); err != nil || Tier() != "avx512" {
		t.Fatalf("SetTierCode(TierAVX512): got %s, err=%v", Tier(), err)
	}
	_ = AvailableTiers()
	restoreCaps()

	// Test applyEnvTier via environment variables.
	t.Setenv("AREION_PQ_FORCE_TIER", "purego")
	applyEnvTier()
	if Tier() != "purego" {
		t.Fatalf("applyEnvTier purego failed: got %s", Tier())
	}
	if hasAESNI {
		t.Setenv("AREION_PQ_FORCE_TIER", "aesni")
		applyEnvTier()
		if Tier() != "aesni" {
			t.Fatalf("applyEnvTier aesni failed: got %s", Tier())
		}
	}
	t.Setenv("AREION_PQ_FORCE_TIER", "auto")
	applyEnvTier()
	t.Setenv("AREION_PQ_FORCE_TIER", "invalid-tier-name")
	applyEnvTier()
	t.Setenv("AREION_PQ_FORCE_TIER", "")
	t.Setenv("AREION_FORCE_TIER", "purego")
	applyEnvTier()
	if Tier() != "purego" {
		t.Fatalf("applyEnvTier AREION_FORCE_TIER failed: got %s", Tier())
	}
	t.Setenv("AREION_FORCE_TIER", "")
	_ = SetTier(orig)

	buf := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	Zeroize(buf)
	for i, v := range buf {
		if v != 0 {
			t.Fatalf("Zeroize failed at byte %d: got %d", i, v)
		}
	}
}

func TestGF256FieldExhaustive(t *testing.T) {
	if GF256Inv(0) != 0 {
		t.Fatalf("GF256Inv(0) = %#x, want 0", GF256Inv(0))
	}
	if GF256Affine(0) != 0x63 {
		t.Fatalf("GF256Affine(0) = %#x, want 0x63", GF256Affine(0))
	}
	for a := 0; a < 256; a++ {
		ab := byte(a)
		sq := GF256Sq(ab)
		if sq != GF256Mul(ab, ab) {
			t.Fatalf("GF256Sq(%#x) = %#x != GF256Mul = %#x", ab, sq, GF256Mul(ab, ab))
		}
		aff := GF256Affine(ab)
		if got := GF256AffineInv(aff); got != ab {
			t.Fatalf("GF256AffineInv(GF256Affine(%#x)) = %#x", ab, got)
		}
		inv := GF256Inv(ab)
		if ab != 0 && GF256Mul(ab, inv) != 1 {
			t.Fatalf("GF256Mul(%#x, GF256Inv(%#x)=%#x) = %#x, want 1", ab, ab, inv, GF256Mul(ab, inv))
		}
		// S-box output s = Affine(Inv(a)); y = AffineInv(s) == Inv(a).
		// Must satisfy a^2 * y == a and y^2 * a == y for all a in 0..255.
		s := GF256Affine(inv)
		y := GF256AffineInv(s)
		if GF256Mul(GF256Sq(ab), y)^ab != 0 {
			t.Fatalf("degree-2 constraint 1 failed for a=%#x", ab)
		}
		if GF256Mul(GF256Sq(y), ab)^y != 0 {
			t.Fatalf("degree-2 constraint 2 failed for a=%#x", ab)
		}
	}
}

func TestGF128AndGF256CrossTier(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	var zero, one, x, a, b, c, chi [16]byte
	one[0] = 1
	x[0] = 2
	for i := 0; i < 16; i++ {
		a[i] = byte(0x13 + i*17)
		b[i] = byte(0x5B + i*29)
		c[i] = byte(0xA7 + i*11)
		chi[i] = byte(0x3D + i*7)
	}

	// Test x^127 * x == x^128 == 0x87 in GF(2^128)
	var x127, wantMod [16]byte
	x127[15] = 0x80
	wantMod[0] = 0x87

	if err := SetTier("purego"); err != nil {
		t.Fatal(err)
	}
	if got := GF128Mul(&x127, &x); got != wantMod {
		t.Fatalf("x^127 * x = %x, want %x", got, wantMod)
	}
	if got := GF128Mul(&a, &zero); got != zero {
		t.Fatalf("a * 0 = %x, want 0", got)
	}
	if got := GF128Mul(&a, &one); got != a {
		t.Fatalf("a * 1 = %x, want %x", got, a)
	}
	// Distributivity: a * (b ^ c) == (a * b) ^ (a * c)
	var bc, abXorAC [16]byte
	for i := 0; i < 16; i++ {
		bc[i] = b[i] ^ c[i]
	}
	ab := GF128Mul(&a, &b)
	ac := GF128Mul(&a, &c)
	for i := 0; i < 16; i++ {
		abXorAC[i] = ab[i] ^ ac[i]
	}
	if got := GF128Mul(&a, &bc); got != abXorAC {
		t.Fatalf("distributivity failed: got %x, want %x", got, abXorAC)
	}

	vecA := make([][16]byte, 19)
	vecB := make([][16]byte, 19)
	for idx := range vecA {
		for j := 0; j < 16; j++ {
			vecA[idx][j] = byte(0x21 + idx*13 + j*5)
			vecB[idx][j] = byte(0x79 + idx*19 + j*3)
		}
	}
	refMul := GF128Mul(&a, &b)
	refMAC := GF128PolyMAC(vecA, vecB, &chi)

	var a256, b256 [32]byte
	copy(a256[0:16], a[:])
	copy(a256[16:32], c[:])
	copy(b256[0:16], b[:])
	copy(b256[16:32], chi[:])
	refMul256 := GF256FieldMul(&a256, &b256)
	refOrtho := MulOrtho256(&a256, &b256)
	refSigma := OrthoSigma256(&a256)

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		if got := GF128Mul(&x127, &x); got != wantMod {
			t.Fatalf("[%s] x^127 * x = %x, want %x", tier, got, wantMod)
		}
		if got := GF128Mul(&a, &b); got != refMul {
			t.Fatalf("[%s] GF128Mul mismatch:\ngot  %x\nwant %x", tier, got, refMul)
		}
		if got := GF128PolyMAC(vecA, vecB, &chi); got != refMAC {
			t.Fatalf("[%s] GF128PolyMAC mismatch:\ngot  %x\nwant %x", tier, got, refMAC)
		}
		if got := GF256FieldMul(&a256, &b256); got != refMul256 {
			t.Fatalf("[%s] GF256FieldMul mismatch", tier)
		}
		if got := MulOrtho256(&a256, &b256); got != refOrtho {
			t.Fatalf("[%s] MulOrtho256 mismatch", tier)
		}
		if got := OrthoSigma256(&a256); got != refSigma {
			t.Fatalf("[%s] OrthoSigma256 mismatch", tier)
		}
	}
}

func TestWitnessExtractionAndVerificationCrossTier(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	var m, k1, k2 [32]byte
	for i := 0; i < 32; i++ {
		m[i] = byte(0x05 + i*3)
		k1[i] = byte(0x41 + i*7)
		k2[i] = byte(0x93 + i*11)
	}

	if err := SetTier("purego"); err != nil {
		t.Fatal(err)
	}
	var refC1, refC2, refCEM2 [32]byte
	var refW1, refW2 [288]byte
	var refWEM2 [576]byte
	ExtractWitness256(&refC1, &refW1, &m, &k1, &k2)
	ExtractWitness256P2(&refC2, &refW2, &m, &k1, &k2)
	ExtractWitnessEM2_256(&refCEM2, &refWEM2, &m, &k1, &k2)

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		var c1, c2, cEM2 [32]byte
		var w1, w2 [288]byte
		var wEM2 [576]byte
		ExtractWitness256(&c1, &w1, &m, &k1, &k2)
		if c1 != refC1 || w1 != refW1 {
			t.Fatalf("[%s] ExtractWitness256 mismatch with purego", tier)
		}
		if !VerifyWitness256(&m, &c1, &k1, &k2, &w1) {
			t.Fatalf("[%s] VerifyWitness256 rejected valid witness", tier)
		}

		ExtractWitness256P2(&c2, &w2, &m, &k1, &k2)
		if c2 != refC2 || w2 != refW2 {
			t.Fatalf("[%s] ExtractWitness256P2 mismatch with purego", tier)
		}
		if !VerifyWitness256P2(&m, &c2, &k1, &k2, &w2) {
			t.Fatalf("[%s] VerifyWitness256P2 rejected valid witness", tier)
		}

		ExtractWitnessEM2_256(&cEM2, &wEM2, &m, &k1, &k2)
		if cEM2 != refCEM2 || wEM2 != refWEM2 {
			t.Fatalf("[%s] ExtractWitnessEM2_256 mismatch with purego", tier)
		}
		if !VerifyWitnessEM2_256(&m, &cEM2, &k1, &k2, &wEM2) {
			t.Fatalf("[%s] VerifyWitnessEM2_256 rejected valid witness", tier)
		}

		// Tamper checks across all 288 witness bytes and c/m/k1/k2
		for idx := 0; idx < Witness256Size; idx += 19 {
			wBad := w1
			wBad[idx] ^= 0x01
			if VerifyWitness256(&m, &c1, &k1, &k2, &wBad) {
				t.Fatalf("[%s] VerifyWitness256 accepted tampered witness at byte %d", tier, idx)
			}
		}
		cBad := c1
		cBad[31] ^= 0x80
		if VerifyWitness256(&m, &cBad, &k1, &k2, &w1) {
			t.Fatalf("[%s] VerifyWitness256 accepted tampered ciphertext", tier)
		}
		for idx := 0; idx < WitnessEM2_256Size; idx += 37 {
			wEM2Bad := wEM2
			wEM2Bad[idx] ^= 0x04
			if VerifyWitnessEM2_256(&m, &cEM2, &k1, &k2, &wEM2Bad) {
				t.Fatalf("[%s] VerifyWitnessEM2_256 accepted tampered witness at byte %d", tier, idx)
			}
		}
	}
}

func TestFAESTSignaturesAllVariantsAndTamper(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	var seed128 [32]byte
	var opt128 [16]byte
	var seed256 [64]byte
	var opt256 [32]byte
	for i := range seed128 {
		seed128[i] = byte(i + 1)
	}
	for i := range opt128 {
		opt128[i] = byte(0xA0 + i)
	}
	for i := range seed256 {
		seed256[i] = byte(i + 1)
	}
	for i := range opt256 {
		opt256[i] = byte(0xB0 + i)
	}
	msg := []byte("FAEST-Areion post-quantum zero-knowledge signature test message")

	// 1. Cross-tier byte-for-byte parity on FAEST-128f and FAEST-256f
	if err := SetTier("purego"); err != nil {
		t.Fatal(err)
	}
	refPK128f, refSK128f := FAESTKeygen128f(&seed128)
	refSig128f := FAESTSign128f(&refSK128f, msg, &opt128)
	if !FAESTVerify128f(&refPK128f, msg, &refSig128f) {
		t.Fatal("purego FAESTVerify128f failed on valid signature")
	}

	refPK256f, refSK256f := FAESTKeygen256f(&seed256)
	refSig256f := FAESTSign256f(&refSK256f, msg, &opt256)
	if !FAESTVerify256f(&refPK256f, msg, &refSig256f) {
		t.Fatal("purego FAESTVerify256f failed on valid signature")
	}

	for _, tier := range AvailableTiers() {
		if tier == "purego" {
			continue
		}
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		pk128f, sk128f := FAESTKeygen128f(&seed128)
		sig128f := FAESTSign128f(&sk128f, msg, &opt128)
		if pk128f != refPK128f || sk128f != refSK128f || sig128f != refSig128f {
			t.Fatalf("[%s] FAEST-128f cross-tier parity mismatch", tier)
		}
		if !FAESTVerify128f(&pk128f, msg, &sig128f) {
			t.Fatalf("[%s] FAESTVerify128f failed", tier)
		}

		pk256f, sk256f := FAESTKeygen256f(&seed256)
		sig256f := FAESTSign256f(&sk256f, msg, &opt256)
		if pk256f != refPK256f || sk256f != refSK256f || sig256f != refSig256f {
			t.Fatalf("[%s] FAEST-256f cross-tier parity mismatch", tier)
		}
		if !FAESTVerify256f(&pk256f, msg, &sig256f) {
			t.Fatalf("[%s] FAESTVerify256f failed", tier)
		}
	}

	// Restore fastest tier for remaining variants and tamper tests
	_ = SetTier(orig)

	// 2. FAEST-128s roundtrip & tamper
	pk128s, sk128s := FAESTKeygen128s(&seed128)
	sig128s := FAESTSign128s(&sk128s, msg, &opt128)
	if !FAESTVerify128s(&pk128s, msg, &sig128s) {
		t.Fatal("FAESTVerify128s failed on valid signature")
	}
	for _, off := range []int{0, 32, 200, 1000, 4500, FAEST128sSigSize - 1} {
		bad := sig128s
		bad[off] ^= 0x01
		if FAESTVerify128s(&pk128s, msg, &bad) {
			t.Fatalf("FAESTVerify128s accepted tampered signature at offset %d", off)
		}
	}
	if FAESTVerify128s(&pk128s, []byte("tampered"), &sig128s) {
		t.Fatal("FAESTVerify128s accepted tampered message")
	}
	badPK128 := pk128s
	badPK128[20] ^= 0x01
	if FAESTVerify128s(&badPK128, msg, &sig128s) {
		t.Fatal("FAESTVerify128s accepted tampered public key")
	}

	// 3. FAEST-128f tamper
	for _, off := range []int{0, 32, 300, 2000, 5500, FAEST128fSigSize - 1} {
		bad := refSig128f
		bad[off] ^= 0x01
		if FAESTVerify128f(&refPK128f, msg, &bad) {
			t.Fatalf("FAESTVerify128f accepted tampered signature at offset %d", off)
		}
	}

	// 4. FAEST-256s roundtrip & tamper
	pk256s, sk256s := FAESTKeygen256s(&seed256)
	sig256s := FAESTSign256s(&sk256s, msg, &opt256)
	if !FAESTVerify256s(&pk256s, msg, &sig256s) {
		t.Fatal("FAESTVerify256s failed on valid signature")
	}
	for _, off := range []int{0, 32, 360, 5000, 12000, FAEST256sSigSize - 1} {
		bad := sig256s
		bad[off] ^= 0x01
		if FAESTVerify256s(&pk256s, msg, &bad) {
			t.Fatalf("FAESTVerify256s accepted tampered signature at offset %d", off)
		}
	}

	// 5. FAEST-EM2-256f and FAEST-EM2-256s roundtrip & tamper
	pkEM2f, skEM2f := FAESTEM2Keygen256f(&seed256)
	sigEM2f := FAESTEM2Sign256f(&skEM2f, msg, &opt256)
	if !FAESTEM2Verify256f(&pkEM2f, msg, &sigEM2f) {
		t.Fatal("FAESTEM2Verify256f failed on valid signature")
	}
	for _, off := range []int{0, 32, 400, 8000, 22000, FAESTEM2256fSigSize - 1} {
		bad := sigEM2f
		bad[off] ^= 0x01
		if FAESTEM2Verify256f(&pkEM2f, msg, &bad) {
			t.Fatalf("FAESTEM2Verify256f accepted tampered signature at offset %d", off)
		}
	}

	pkEM2s, skEM2s := FAESTEM2Keygen256s(&seed256)
	sigEM2s := FAESTEM2Sign256s(&skEM2s, msg, &opt256)
	if !FAESTEM2Verify256s(&pkEM2s, msg, &sigEM2s) {
		t.Fatal("FAESTEM2Verify256s failed on valid signature")
	}
	for _, off := range []int{0, 32, 500, 10000, FAESTEM2256sSigSize - 1} {
		bad := sigEM2s
		bad[off] ^= 0x01
		if FAESTEM2Verify256s(&pkEM2s, msg, &bad) {
			t.Fatalf("FAESTEM2Verify256s accepted tampered signature at offset %d", off)
		}
	}

	// Exercise QuickSilver evaluators across all parameter shapes
	var qsM, qsT, qsC, qsDelta32, qsChi32 [32]byte
	var qsDelta16, qsChi16 [16]byte
	var qsW [608]byte
	qsTags0 := make([][16]byte, 8*640)
	qsTags1 := make([][16]byte, 8*640)
	_, _ = faestEvalQuickSilver256(&faestParams128s, &qsM, &qsT, &qsC, qsW[:], qsTags0, qsTags1, false, &qsDelta32, &qsChi32)
	_, _ = faestEvalQuickSilverLane(&faestParams256s, &qsM, &qsT, &qsC, qsW[:], qsTags0, false, &qsDelta16, &qsChi16)
	_, _ = faestEvalQuickSilverLane(&faestParamsEM2256s, &qsM, &qsT, &qsC, qsW[:], qsTags0, false, &qsDelta16, &qsChi16)
	_, _ = faestEvalQuickSilverLane(&faestParamsEM2256s, &qsM, &qsT, &qsC, nil, qsTags0, true, &qsDelta16, &qsChi16)
}

func TestFAESTCorruptedSecretKeyPublicSuffixImmunity(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	var seed128, altSeed128 [32]byte
	var seed256, altSeed256 [64]byte
	for i := range seed128 {
		seed128[i] = byte(0x21 + i)
		altSeed128[i] = byte(0x91 + 3*i)
	}
	for i := range seed256 {
		seed256[i] = byte(0x41 + i)
		altSeed256[i] = byte(0xB1 + 5*i)
	}
	msgShort := []byte("FAEST-Areion canonical c_pub re-derivation regression message")
	msgLong := make([]byte, 600)
	for i := range msgLong {
		msgLong[i] = byte(0x37 + 13*i)
	}

	altPK128, _ := FAESTKeygen128f(&altSeed128)
	altPK256, _ := FAESTKeygen256f(&altSeed256)

	corrupt128 := func(sk [64]byte, mode int) [64]byte {
		out := sk
		switch mode {
		case 0:
			out[32] ^= 0x01
		case 1:
			out[63] ^= 0x80
		case 2:
			clear(out[32:64])
		case 3:
			for i := 32; i < 64; i++ {
				out[i] = 0xFF
			}
		default:
			copy(out[32:64], altPK128[16:48])
		}
		return out
	}

	corrupt256 := func(sk [96]byte, mode int) [96]byte {
		out := sk
		switch mode {
		case 0:
			out[64] ^= 0x01
		case 1:
			out[95] ^= 0x80
		case 2:
			clear(out[64:96])
		case 3:
			for i := 64; i < 96; i++ {
				out[i] = 0xFF
			}
		default:
			copy(out[64:96], altPK256[32:64])
		}
		return out
	}

	var opts128 [3][16]byte
	var opts256 [3][32]byte
	for q := 0; q < 3; q++ {
		for i := 0; i < 16; i++ {
			opts128[q][i] = byte(0x10*q + i + 1)
		}
		for i := 0; i < 32; i++ {
			opts256[q][i] = byte(0x20*q + i + 1)
		}
	}

	check128 := func(
		name string,
		variant string,
		keygen func(*[32]byte) ([48]byte, [64]byte),
		sign func(*[64]byte, []byte, *[16]byte) []byte,
		verify func(*[48]byte, []byte, []byte) bool,
		msg []byte,
		skipSlow bool,
	) {
		if skipSlow && raceEnabled {
			return
		}
		pk, sk := keygen(&seed128)
		refDet := sign(&sk, msg, nil)
		if !verify(&pk, msg, refDet) {
			t.Fatalf("%s: valid deterministic signature failed verify", name)
		}
		maxQ := 3
		modes := []int{0, 1, 2, 3, 4}
		if skipSlow {
			maxQ = 1
			modes = []int{0, 4}
		}
		var refHedged [3][]byte
		for q := 0; q < maxQ; q++ {
			refHedged[q] = sign(&sk, msg, &opts128[q])
			if !verify(&pk, msg, refHedged[q]) {
				t.Fatalf("%s: valid hedged signature %d failed verify", name, q)
			}
		}

		for idx, mode := range modes {
			badSK := corrupt128(sk, mode)
			var badPK [48]byte
			copy(badPK[0:16], pk[0:16])
			copy(badPK[16:48], badSK[32:64])

			gotDet := sign(&badSK, msg, nil)
			if !bytes.Equal(gotDet, refDet) {
				t.Fatalf("%s [mode=%d]: corrupted sk[32:64] altered deterministic signature", name, mode)
			}
			if idx == 0 && verify(&badPK, msg, gotDet) {
				t.Fatalf("%s [mode=%d]: signature unexpectedly verified under mismatched pk", name, mode)
			}

			for q := 0; q < maxQ; q++ {
				gotHedged := sign(&badSK, msg, &opts128[q])
				if !bytes.Equal(gotHedged, refHedged[q]) {
					t.Fatalf("%s [mode=%d q=%d]: corrupted sk[32:64] altered hedged signature", name, mode, q)
				}
			}

			if idx == 0 {
				priv := &FAESTPrivateKey{
					Variant: variant,
					Bytes:   append([]byte(nil), badSK[:]...),
					Pub:     FAESTPublicKey{Variant: variant, Bytes: append([]byte(nil), badPK[:]...)},
				}
				signerSig, err := priv.Sign(bytes.NewReader(opts128[0][:]), msg, crypto.Hash(0))
				if err != nil {
					t.Fatalf("%s [mode=%d]: FAESTPrivateKey.Sign error: %v", name, mode, err)
				}
				if !bytes.Equal(signerSig, refHedged[0]) {
					t.Fatalf("%s [mode=%d]: FAESTPrivateKey.Sign altered signature under corrupted sk suffix", name, mode)
				}
			}
		}
	}

	check256 := func(
		name string,
		variant string,
		keygen func(*[64]byte) ([64]byte, [96]byte),
		sign func(*[96]byte, []byte, *[32]byte) []byte,
		verify func(*[64]byte, []byte, []byte) bool,
		msg []byte,
		skipSlow bool,
	) {
		if skipSlow && raceEnabled {
			return
		}
		pk, sk := keygen(&seed256)
		refDet := sign(&sk, msg, nil)
		if !verify(&pk, msg, refDet) {
			t.Fatalf("%s: valid deterministic signature failed verify", name)
		}
		maxQ := 3
		modes := []int{0, 1, 2, 3, 4}
		if skipSlow {
			maxQ = 1
			modes = []int{0, 4}
		}
		var refHedged [3][]byte
		for q := 0; q < maxQ; q++ {
			refHedged[q] = sign(&sk, msg, &opts256[q])
			if !verify(&pk, msg, refHedged[q]) {
				t.Fatalf("%s: valid hedged signature %d failed verify", name, q)
			}
		}

		for idx, mode := range modes {
			badSK := corrupt256(sk, mode)
			var badPK [64]byte
			copy(badPK[0:32], pk[0:32])
			copy(badPK[32:64], badSK[64:96])

			gotDet := sign(&badSK, msg, nil)
			if !bytes.Equal(gotDet, refDet) {
				t.Fatalf("%s [mode=%d]: corrupted sk[64:96] altered deterministic signature", name, mode)
			}
			if idx == 0 && verify(&badPK, msg, gotDet) {
				t.Fatalf("%s [mode=%d]: signature unexpectedly verified under mismatched pk", name, mode)
			}

			for q := 0; q < maxQ; q++ {
				gotHedged := sign(&badSK, msg, &opts256[q])
				if !bytes.Equal(gotHedged, refHedged[q]) {
					t.Fatalf("%s [mode=%d q=%d]: corrupted sk[64:96] altered hedged signature", name, mode, q)
				}
			}

			if idx == 0 {
				priv := &FAESTPrivateKey{
					Variant: variant,
					Bytes:   append([]byte(nil), badSK[:]...),
					Pub:     FAESTPublicKey{Variant: variant, Bytes: append([]byte(nil), badPK[:]...)},
				}
				signerSig, err := priv.Sign(bytes.NewReader(opts256[0][:]), msg, crypto.Hash(0))
				if err != nil {
					t.Fatalf("%s [mode=%d]: FAESTPrivateKey.Sign error: %v", name, mode, err)
				}
				if !bytes.Equal(signerSig, refHedged[0]) {
					t.Fatalf("%s [mode=%d]: FAESTPrivateKey.Sign altered signature under corrupted sk suffix", name, mode)
				}
			}
		}
	}

	check128("FAEST-128s", "128s", FAESTKeygen128s,
		func(sk *[64]byte, m []byte, o *[16]byte) []byte { s := FAESTSign128s(sk, m, o); return s[:] },
		func(pk *[48]byte, m, s []byte) bool { return FAESTVerify128s(pk, m, (*[6448]byte)(s)) },
		msgShort, true)
	check128("FAEST-128f", "128f", FAESTKeygen128f,
		func(sk *[64]byte, m []byte, o *[16]byte) []byte { s := FAESTSign128f(sk, m, o); return s[:] },
		func(pk *[48]byte, m, s []byte) bool { return FAESTVerify128f(pk, m, (*[7456]byte)(s)) },
		msgLong, false)
	check256("FAEST-256s", "256s", FAESTKeygen256s,
		func(sk *[96]byte, m []byte, o *[32]byte) []byte { s := FAESTSign256s(sk, m, o); return s[:] },
		func(pk *[64]byte, m, s []byte) bool { return FAESTVerify256s(pk, m, (*[18208]byte)(s)) },
		msgShort, true)
	check256("FAEST-256f", "256f", FAESTKeygen256f,
		func(sk *[96]byte, m []byte, o *[32]byte) []byte { s := FAESTSign256f(sk, m, o); return s[:] },
		func(pk *[64]byte, m, s []byte) bool { return FAESTVerify256f(pk, m, (*[20512]byte)(s)) },
		msgShort, false)
	check256("FAEST-EM2-256s", "em2-256s", FAESTEM2Keygen256s,
		func(sk *[96]byte, m []byte, o *[32]byte) []byte { s := FAESTEM2Sign256s(sk, m, o); return s[:] },
		func(pk *[64]byte, m, s []byte) bool { return FAESTEM2Verify256s(pk, m, (*[25696]byte)(s)) },
		msgShort, true)
	check256("FAEST-EM2-256f", "em2-256f", FAESTEM2Keygen256f,
		func(sk *[96]byte, m []byte, o *[32]byte) []byte { s := FAESTEM2Sign256f(sk, m, o); return s[:] },
		func(pk *[64]byte, m, s []byte) bool { return FAESTEM2Verify256f(pk, m, (*[30368]byte)(s)) },
		msgLong, false)

	// Cross-tier parity under corrupted sk trailing c_pub bytes
	pk128, sk128 := FAESTKeygen128f(&seed128)
	bad128 := corrupt128(sk128, 4)
	if err := SetTier("purego"); err != nil {
		t.Fatal(err)
	}
	pureSig := FAESTSign128f(&bad128, msgShort, &opts128[1])
	for _, tier := range AvailableTiers() {
		if tier == "purego" {
			continue
		}
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		got := FAESTSign128f(&bad128, msgShort, &opts128[1])
		if got != pureSig || !FAESTVerify128f(&pk128, msgShort, &got) {
			t.Fatalf("[%s] cross-tier corrupted-sk FAESTSign128f mismatch", tier)
		}
	}
}

func TestSLHDSATweakableHashesAndSignatures(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	var pkSeed16, skSeed16, m1_16, m2_16 [16]byte
	var pkSeed32, skSeed32, adrs, m1_32, m2_32 [32]byte
	for i := 0; i < 16; i++ {
		pkSeed16[i] = byte(0x11 + i)
		skSeed16[i] = byte(0x31 + i)
		m1_16[i] = byte(0x51 + i)
		m2_16[i] = byte(0x71 + i)
	}
	for i := 0; i < 32; i++ {
		pkSeed32[i] = byte(0x11 + i)
		skSeed32[i] = byte(0x41 + i)
		adrs[i] = byte(i)
		m1_32[i] = byte(0x81 + i)
		m2_32[i] = byte(0xB1 + i)
	}

	var adrs4 [4][32]byte
	for l := 0; l < 4; l++ {
		adrs4[l] = adrs
		adrs4[l][31] = byte(l)
	}

	if err := SetTier("purego"); err != nil {
		t.Fatal(err)
	}
	refKPub128, refKSK128 := SLHExpandSeed128(&pkSeed16, &skSeed16)
	refKPub256, refKSK256 := SLHExpandSeed256(&pkSeed32, &skSeed32)
	refF128 := SLHF128(&pkSeed16, &refKPub128, &adrs, &m1_16)
	refF256 := SLHF256(&refKPub256, &adrs, &m1_32)
	refFTEM256 := SLHFTEM256(&refKPub256, &adrs, &m1_32)
	refH128 := SLHH128(&pkSeed16, &refKPub128, &adrs, &m1_16, &m2_16)
	refH256 := SLHH256(&refKPub256, &adrs, &m1_32, &m2_32)
	refTl128 := SLHTl128(&refKPub128, &adrs, [][16]byte{m1_16, m2_16, pkSeed16})
	refTl256 := SLHTl256(&refKPub256, &adrs, [][32]byte{m1_32, m2_32, pkSeed32})

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		kPub128, kSK128 := SLHExpandSeed128(&pkSeed16, &skSeed16)
		kPub256, kSK256 := SLHExpandSeed256(&pkSeed32, &skSeed32)
		if kPub128 != refKPub128 || kSK128 != refKSK128 || kPub256 != refKPub256 || kSK256 != refKSK256 {
			t.Fatalf("[%s] SLHExpandSeed mismatch", tier)
		}
		prf4 := SLHPRF256x4(&kSK256, &adrs4)
		for l := 0; l < 4; l++ {
			if single := SLHPRF256(&kSK256, &adrs4[l]); prf4[l] != single {
				t.Fatalf("[%s] SLHPRF256x4 lane %d mismatch", tier, l)
			}
		}
		if SLHF128(&pkSeed16, &kPub128, &adrs, &m1_16) != refF128 {
			t.Fatalf("[%s] SLHF128 mismatch", tier)
		}
		if SLHF256(&kPub256, &adrs, &m1_32) != refF256 {
			t.Fatalf("[%s] SLHF256 mismatch", tier)
		}
		if SLHFTEM256(&kPub256, &adrs, &m1_32) != refFTEM256 {
			t.Fatalf("[%s] SLHFTEM256 mismatch", tier)
		}
		if SLHH128(&pkSeed16, &kPub128, &adrs, &m1_16, &m2_16) != refH128 {
			t.Fatalf("[%s] SLHH128 mismatch", tier)
		}
		if SLHH256(&kPub256, &adrs, &m1_32, &m2_32) != refH256 {
			t.Fatalf("[%s] SLHH256 mismatch", tier)
		}
		if SLHTl128(&kPub128, &adrs, [][16]byte{m1_16, m2_16, pkSeed16}) != refTl128 {
			t.Fatalf("[%s] SLHTl128 mismatch", tier)
		}
		if SLHTl256(&kPub256, &adrs, [][32]byte{m1_32, m2_32, pkSeed32}) != refTl256 {
			t.Fatalf("[%s] SLHTl256 mismatch", tier)
		}
	}

	var seed48 [48]byte
	var opt16 [16]byte
	var seed96 [96]byte
	var opt32 [32]byte
	for i := range seed48 {
		seed48[i] = byte(i + 1)
	}
	for i := range opt16 {
		opt16[i] = byte(0xC0 + i)
	}
	for i := range seed96 {
		seed96[i] = byte(i + 1)
	}
	for i := range opt32 {
		opt32[i] = byte(0xD0 + i)
	}
	msg := []byte("SLH-DSA-Areion FIPS 205 stateless hash-based signature test message")

	// Cross-tier parity on SLH-DSA-128f and SLH-DSA-256f
	if err := SetTier("purego"); err != nil {
		t.Fatal(err)
	}
	refPK128f, refSK128f := SLHDSAKeygen128f(&seed48)
	refSig128f := SLHDSASign128f(&refSK128f, msg, &opt16)
	if !SLHDSAVerify128f(&refPK128f, msg, &refSig128f) {
		t.Fatal("purego SLHDSAVerify128f failed")
	}

	refPK256f, refSK256f := SLHDSAKeygen256f(&seed96)
	refSig256f := SLHDSASign256f(&refSK256f, msg, &opt32)
	if !SLHDSAVerify256f(&refPK256f, msg, &refSig256f) {
		t.Fatal("purego SLHDSAVerify256f failed")
	}

	for _, tier := range AvailableTiers() {
		if tier == "purego" {
			continue
		}
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		pk128f, sk128f := SLHDSAKeygen128f(&seed48)
		sig128f := SLHDSASign128f(&sk128f, msg, &opt16)
		if pk128f != refPK128f || sk128f != refSK128f || sig128f != refSig128f {
			t.Fatalf("[%s] SLH-DSA-128f cross-tier parity mismatch", tier)
		}
		if !SLHDSAVerify128f(&pk128f, msg, &sig128f) {
			t.Fatalf("[%s] SLHDSAVerify128f failed", tier)
		}

		pk256f, sk256f := SLHDSAKeygen256f(&seed96)
		sig256f := SLHDSASign256f(&sk256f, msg, &opt32)
		if pk256f != refPK256f || sk256f != refSK256f || sig256f != refSig256f {
			t.Fatalf("[%s] SLH-DSA-256f cross-tier parity mismatch", tier)
		}
		if !SLHDSAVerify256f(&pk256f, msg, &sig256f) {
			t.Fatalf("[%s] SLHDSAVerify256f failed", tier)
		}
	}

	_ = SetTier(orig)

	// Tamper checks on 128f and 256f
	for _, off := range []int{0, 16, 1000, 8000, SLHDSA128fSigSize - 1} {
		bad := refSig128f
		bad[off] ^= 0x01
		if SLHDSAVerify128f(&refPK128f, msg, &bad) {
			t.Fatalf("SLHDSAVerify128f accepted tampered signature at offset %d", off)
		}
	}
	if SLHDSAVerify128f(&refPK128f, []byte("wrong"), &refSig128f) {
		t.Fatal("SLHDSAVerify128f accepted wrong message")
	}

	// SLH-DSA-TEM-256f roundtrip & tamper
	pkTEM, skTEM := SLHDSATEMKeygen256f(&seed96)
	sigTEM := SLHDSATEMSign256f(&skTEM, msg, &opt32)
	if !SLHDSATEMVerify256f(&pkTEM, msg, &sigTEM) {
		t.Fatal("SLHDSATEMVerify256f failed on valid signature")
	}
	for _, off := range []int{0, 32, 4000, 25000, SLHDSA256fSigSize - 1} {
		bad := sigTEM
		bad[off] ^= 0x01
		if SLHDSATEMVerify256f(&pkTEM, msg, &bad) {
			t.Fatalf("SLHDSATEMVerify256f accepted tampered signature at offset %d", off)
		}
	}

	// SLH-DSA-128s and SLH-DSA-256s roundtrip & tamper
	if !((testing.Short() && orig == "purego") || ^uint(0)>>63 == 0) {
		pk128s, sk128s := SLHDSAKeygen128s(&seed48)
		sig128s := SLHDSASign128s(&sk128s, msg, &opt16)
		if !SLHDSAVerify128s(&pk128s, msg, &sig128s) {
			t.Fatal("SLHDSAVerify128s failed on valid signature")
		}
		bad128s := sig128s
		bad128s[500] ^= 0x01
		if SLHDSAVerify128s(&pk128s, msg, &bad128s) {
			t.Fatal("SLHDSAVerify128s accepted tampered signature")
		}

		pk256s, sk256s := SLHDSAKeygen256s(&seed96)
		sig256s := SLHDSASign256s(&sk256s, msg, &opt32)
		if !SLHDSAVerify256s(&pk256s, msg, &sig256s) {
			t.Fatal("SLHDSAVerify256s failed on valid signature")
		}
		bad256s := sig256s
		bad256s[1500] ^= 0x01
		if SLHDSAVerify256s(&pk256s, msg, &bad256s) {
			t.Fatal("SLHDSAVerify256s accepted tampered signature")
		}
	}
}

func TestKDFTEM2SIVAndHPKE(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	secret := []byte("areion-pq-kdf-master-secret-material")
	context := []byte("areion-pq-kdf-context-info")

	if err := SetTier("purego"); err != nil {
		t.Fatal(err)
	}
	refKDF := make([]byte, 320)
	KDFExpand(secret, context, refKDF)

	var key [128]byte
	var nonce [32]byte
	var shared [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	for i := range nonce {
		nonce[i] = byte(0x40 + i)
		shared[i] = byte(0x80 + i)
	}

	lengths := []int{0, 1, 15, 32, 63, 64, 65, 128, 255, 256, 257, 519}
	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		gotKDF := make([]byte, 320)
		KDFExpand(secret, context, gotKDF)
		if !bytes.Equal(gotKDF, refKDF) {
			t.Fatalf("[%s] KDFExpand mismatch with purego:\ngot  %s\nwant %s", tier, hex.EncodeToString(gotKDF[:32]), hex.EncodeToString(refKDF[:32]))
		}
		// Prefix consistency check
		shortKDF := make([]byte, 96)
		KDFExpand(secret, context, shortKDF)
		if !bytes.Equal(shortKDF, refKDF[:96]) {
			t.Fatalf("[%s] KDFExpand prefix mismatch", tier)
		}

		for _, ptLen := range lengths {
			pt := make([]byte, ptLen)
			for i := range pt {
				pt[i] = byte(0x31 + i*7)
			}
			ad := []byte("authenticated-additional-data-header")

			ct, tag := TEM2SIVEncrypt(&key, &nonce, ad, pt)
			dec, ok := TEM2SIVDecrypt(&key, &nonce, ad, ct, &tag)
			if !ok || !bytes.Equal(dec, pt) {
				t.Fatalf("[%s] TEM2SIV roundtrip failed for len=%d", tier, ptLen)
			}

			// Tamper tag
			badTag := tag
			badTag[0] ^= 0x01
			if decBad, ok := TEM2SIVDecrypt(&key, &nonce, ad, ct, &badTag); ok || decBad != nil {
				t.Fatalf("[%s] TEM2SIV accepted tampered tag for len=%d", tier, ptLen)
			}

			// Tamper AD
			if _, ok := TEM2SIVDecrypt(&key, &nonce, []byte("wrong-ad"), ct, &tag); ok {
				t.Fatalf("[%s] TEM2SIV accepted tampered AD for len=%d", tier, ptLen)
			}

			// Tamper ciphertext and verify in-place zeroization on failure
			if ptLen > 0 {
				badCT := append([]byte(nil), ct...)
				badCT[ptLen/2] ^= 0x80
				dstBuf := make([]byte, ptLen)
				for i := range dstBuf {
					dstBuf[i] = 0xAA
				}
				if TEM2SIVDecryptInPlace(&key, &nonce, ad, dstBuf, badCT, &tag) {
					t.Fatalf("[%s] TEM2SIVDecryptInPlace accepted tampered ciphertext for len=%d", tier, ptLen)
				}
				for i, b := range dstBuf {
					if b != 0 {
						t.Fatalf("[%s] TEM2SIVDecryptInPlace did not zeroize output at byte %d on auth failure", tier, i)
					}
				}
			}

			// HPKE deterministic seal/open
			hpkeCT, hpkeTag := HPKESealDet(&shared, context, 42, ad, pt)
			hpkePT, ok := HPKEOpenDet(&shared, context, 42, ad, hpkeCT, &hpkeTag)
			if !ok || !bytes.Equal(hpkePT, pt) {
				t.Fatalf("[%s] HPKESealDet/OpenDet roundtrip failed for len=%d", tier, ptLen)
			}
			if _, ok := HPKEOpenDet(&shared, context, 43, ad, hpkeCT, &hpkeTag); ok {
				t.Fatalf("[%s] HPKEOpenDet accepted wrong sequence number", tier)
			}
		}
	}
}

func TestCryptoSignerAndMLKEM768(t *testing.T) {
	// 1. ML-KEM-768 + Areion-HPKE roundtrip & tamper rejection
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("mlkem.GenerateKey768: %v", err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	info := []byte("areion-pq-mlkem768-hpke-info")
	ad := []byte("areion-pq-mlkem768-hpke-ad")
	pt := []byte("post-quantum hybrid public-key encryption payload")

	kemCT, ct, tag, err := HPKESealMLKEM768(ekBytes, info, ad, pt)
	if err != nil {
		t.Fatalf("HPKESealMLKEM768: %v", err)
	}
	dec, err := HPKEOpenMLKEM768(dk, kemCT, info, ad, ct, &tag)
	if err != nil || !bytes.Equal(dec, pt) {
		t.Fatalf("HPKEOpenMLKEM768 roundtrip failed: err=%v", err)
	}
	badTag := tag
	badTag[0] ^= 0x01
	if _, err := HPKEOpenMLKEM768(dk, kemCT, info, ad, ct, &badTag); err == nil {
		t.Fatal("HPKEOpenMLKEM768 accepted tampered tag")
	}
	if _, err := HPKEOpenMLKEM768(nil, kemCT, info, ad, ct, &tag); err == nil {
		t.Fatal("HPKEOpenMLKEM768 accepted nil decapsulation key")
	}
	if _, _, _, err := HPKESealMLKEM768([]byte("short"), info, ad, pt); err == nil {
		t.Fatal("HPKESealMLKEM768 accepted invalid encapsulation key")
	}
	if _, err := HPKEOpenMLKEM768(dk, []byte("short"), info, ad, ct, &tag); err == nil {
		t.Fatal("HPKEOpenMLKEM768 accepted invalid KEM ciphertext")
	}

	// Edge cases for KDFExpand, GF128PolyMAC, VOLEXorRow, WOTS chain, and ctDiff helpers
	KDFExpand(nil, nil, nil)
	var kdfOut [64]byte
	var sec64 [64]byte
	KDFExpand(nil, nil, kdfOut[:])
	KDFExpand(sec64[:], nil, kdfOut[:])

	var wotsOut, wotsIn, wotsAdrs [4][32]byte
	var kpub1, kpub2 [32]byte
	wotsIn[0][0] = 0x42
	slhWOTSChain256x4Software(&wotsOut, &wotsIn, &wotsAdrs, &kpub1, &kpub2, 0, 0)
	if wotsOut != wotsIn {
		t.Fatal("slhWOTSChain256x4Software with steps=0 modified input")
	}

	var d32a, d32b [32]byte
	var d288a, d288b [288]byte
	if ctDiff32(&d32a, &d32b) != 0 || ctDiff288(&d288a, &d288b) != 0 {
		t.Fatal("ctDiff returned non-zero for identical buffers")
	}
	d32b[15] = 1
	d288b[200] = 1
	if ctDiff32(&d32a, &d32b) == 0 || ctDiff288(&d288a, &d288b) == 0 {
		t.Fatal("ctDiff returned zero for differing buffers")
	}

	origTier := Tier()
	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		var chi, acc [16]byte
		chi[0] = 0x03
		if got := GF128PolyMAC(nil, nil, &chi); got != ([16]byte{}) {
			t.Fatalf("[%s] GF128PolyMAC(nil, nil) non-zero", tier)
		}
		dispatchGF128PolyMAC(&acc, nil, nil, &chi)
		if acc != ([16]byte{}) {
			t.Fatalf("[%s] dispatchGF128PolyMAC(nil, nil) non-zero", tier)
		}
		aBlocks := make([][16]byte, 2)
		bBlocks := make([][16]byte, 1)
		aBlocks[0][0] = 2
		bBlocks[0][0] = 3
		_ = GF128PolyMAC(aBlocks, bBlocks, &chi)
		dispatchGF128PolyMAC(&acc, make([]byte, 32), make([]byte, 16), &chi)

		dispatchVOLEXorRow(nil, nil)
		dispatchVOLEXorRowNoWipe(nil, nil)
		for _, n := range []int{7, 23, 71} {
			dst1 := make([]byte, n+5)
			dst2 := make([]byte, n+5)
			src := make([]byte, n)
			for i := range src {
				src[i] = byte(i + 1)
			}
			dispatchVOLEXorRow(dst1, src)
			dispatchVOLEXorRowNoWipe(dst2, src)
			if !bytes.Equal(dst1[:n], src) || !bytes.Equal(dst2[:n], src) {
				t.Fatalf("[%s] dispatchVOLEXorRow failed for len=%d", tier, n)
			}
		}
	}
	_ = SetTier(origTier)

	// 2. FAESTPrivateKey / FAESTPublicKey crypto.Signer interface across all variants
	msg := []byte("crypto.Signer test message")
	var fSeed32 [32]byte
	var fSeed64 [64]byte
	for i := range fSeed64 {
		fSeed64[i] = byte(0x11 + i)
	}
	copy(fSeed32[:], fSeed64[:32])

	fPK128s, fSK128s := FAESTKeygen128s(&fSeed32)
	fPK128f, fSK128f := FAESTKeygen128f(&fSeed32)
	fPK256s, fSK256s := FAESTKeygen256s(&fSeed64)
	fPK256f, fSK256f := FAESTKeygen256f(&fSeed64)
	fPKEM2s, fSKEM2s := FAESTEM2Keygen256s(&fSeed64)
	fPKEM2f, fSKEM2f := FAESTEM2Keygen256f(&fSeed64)

	// Large message (> 22528 bytes) to cover heap fallback in faestSignCoreBody & faestVerifyCoreBody
	largeMsg := make([]byte, 23000)
	var opt16Zero [16]byte
	largeSig := FAESTSign128f(&fSK128f, largeMsg, &opt16Zero)
	if !FAESTVerify128f(&fPK128f, largeMsg, &largeSig) {
		t.Fatal("FAESTVerify128f failed on 23000-byte message")
	}

	faestCases := []struct {
		variant string
		pk      []byte
		sk      []byte
	}{
		{"128s", fPK128s[:], fSK128s[:]},
		{"128f", fPK128f[:], fSK128f[:]},
		{"256s", fPK256s[:], fSK256s[:]},
		{"256f", fPK256f[:], fSK256f[:]},
		{"em2-256s", fPKEM2s[:], fSKEM2s[:]},
		{"em2-256f", fPKEM2f[:], fSKEM2f[:]},
	}
	for _, tc := range faestCases {
		signer := &FAESTPrivateKey{
			Variant: tc.variant,
			Bytes:   tc.sk,
			Pub:     FAESTPublicKey{Variant: tc.variant, Bytes: tc.pk},
		}
		var _ crypto.Signer = signer
		if !signer.Pub.Equal(signer.Public()) {
			t.Fatalf("FAESTPublicKey.Equal failed for %s", tc.variant)
		}
		if signer.Pub.Equal(&FAESTPublicKey{Variant: "other", Bytes: tc.pk}) {
			t.Fatalf("FAESTPublicKey.Equal matched different variant for %s", tc.variant)
		}
		if signer.Pub.Equal("not-a-faest-key") {
			t.Fatalf("FAESTPublicKey.Equal matched non-FAEST key for %s", tc.variant)
		}
		sig, err := signer.Sign(nil, msg, crypto.Hash(0))
		if err != nil {
			t.Fatalf("FAESTPrivateKey.Sign(%s): %v", tc.variant, err)
		}
		if !signer.Pub.Verify(msg, sig) {
			t.Fatalf("FAESTPublicKey.Verify(%s) failed on valid signature", tc.variant)
		}
		if signer.Pub.Verify(msg, sig[:10]) {
			t.Fatalf("FAESTPublicKey.Verify(%s) accepted truncated signature", tc.variant)
		}
		badPub := FAESTPublicKey{Variant: tc.variant, Bytes: tc.pk[:5]}
		if badPub.Verify(msg, sig) {
			t.Fatalf("FAESTPublicKey.Verify(%s) accepted truncated public key", tc.variant)
		}
		badPriv := FAESTPrivateKey{Variant: tc.variant, Bytes: tc.sk[:5]}
		if _, err := badPriv.Sign(nil, msg, nil); err == nil {
			t.Fatalf("FAESTPrivateKey.Sign(%s) accepted truncated secret key", tc.variant)
		}
	}
	if (&FAESTPublicKey{Variant: "unknown"}).Verify(msg, nil) {
		t.Fatal("FAESTPublicKey.Verify accepted unknown variant")
	}
	if _, err := (&FAESTPrivateKey{Variant: "unknown"}).Sign(nil, msg, nil); err == nil {
		t.Fatal("FAESTPrivateKey.Sign accepted unknown variant")
	}

	// 3. SLHDSAPrivateKey / SLHDSAPublicKey crypto.Signer interface across all variants
	var sSeed48 [48]byte
	var sSeed96 [96]byte
	for i := range sSeed96 {
		sSeed96[i] = byte(0x21 + i)
	}
	copy(sSeed48[:], sSeed96[:48])

	sPK128f, sSK128f := SLHDSAKeygen128f(&sSeed48)
	sPK256f, sSK256f := SLHDSAKeygen256f(&sSeed96)
	sPKTEM, sSKTEM := SLHDSATEMKeygen256f(&sSeed96)
	var sPK128s [32]byte
	var sSK128s [64]byte
	var sPK256s [64]byte
	var sSK256s [128]byte
	skipSlowSLH := (testing.Short() && Tier() == "purego") || ^uint(0)>>63 == 0
	if !skipSlowSLH {
		sPK128s, sSK128s = SLHDSAKeygen128s(&sSeed48)
		sPK256s, sSK256s = SLHDSAKeygen256s(&sSeed96)
	}

	// Cover optRand == nil in slhSignCoreBody
	sigNilOpt := SLHDSASign128f(&sSK128f, msg, nil)
	if !SLHDSAVerify128f(&sPK128f, msg, &sigNilOpt) {
		t.Fatal("SLHDSAVerify128f failed on nil-optRand signature")
	}

	slhCases := []struct {
		variant string
		pk      []byte
		sk      []byte
		slow    bool
	}{
		{"128f", sPK128f[:], sSK128f[:], false},
		{"128s", sPK128s[:], sSK128s[:], true},
		{"256f", sPK256f[:], sSK256f[:], false},
		{"256s", sPK256s[:], sSK256s[:], true},
		{"tem-256f", sPKTEM[:], sSKTEM[:], false},
	}
	for _, tc := range slhCases {
		if tc.slow && skipSlowSLH {
			continue
		}
		signer := &SLHDSAPrivateKey{
			Variant: tc.variant,
			Bytes:   tc.sk,
			Pub:     SLHDSAPublicKey{Variant: tc.variant, Bytes: tc.pk},
		}
		var _ crypto.Signer = signer
		if !signer.Pub.Equal(signer.Public()) {
			t.Fatalf("SLHDSAPublicKey.Equal failed for %s", tc.variant)
		}
		if signer.Pub.Equal(&SLHDSAPublicKey{Variant: "other", Bytes: tc.pk}) {
			t.Fatalf("SLHDSAPublicKey.Equal matched different variant for %s", tc.variant)
		}
		if signer.Pub.Equal("not-an-slhdsa-key") {
			t.Fatalf("SLHDSAPublicKey.Equal matched non-SLHDSA key for %s", tc.variant)
		}
		sig, err := signer.Sign(nil, msg, crypto.Hash(0))
		if err != nil {
			t.Fatalf("SLHDSAPrivateKey.Sign(%s): %v", tc.variant, err)
		}
		if !signer.Pub.Verify(msg, sig) {
			t.Fatalf("SLHDSAPublicKey.Verify(%s) failed on valid signature", tc.variant)
		}
		if signer.Pub.Verify(msg, sig[:10]) {
			t.Fatalf("SLHDSAPublicKey.Verify(%s) accepted truncated signature", tc.variant)
		}
		badPub := SLHDSAPublicKey{Variant: tc.variant, Bytes: tc.pk[:5]}
		if badPub.Verify(msg, sig) {
			t.Fatalf("SLHDSAPublicKey.Verify(%s) accepted truncated public key", tc.variant)
		}
		badPriv := SLHDSAPrivateKey{Variant: tc.variant, Bytes: tc.sk[:5]}
		if _, err := badPriv.Sign(nil, msg, nil); err == nil {
			t.Fatalf("SLHDSAPrivateKey.Sign(%s) accepted truncated secret key", tc.variant)
		}
	}
	if (&SLHDSAPublicKey{Variant: "unknown"}).Verify(msg, nil) {
		t.Fatal("SLHDSAPublicKey.Verify accepted unknown variant")
	}
	if _, err := (&SLHDSAPrivateKey{Variant: "unknown"}).Sign(nil, msg, nil); err == nil {
		t.Fatal("SLHDSAPrivateKey.Sign accepted unknown variant")
	}
}

func TestCryptographicInvariants(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	var key [128]byte
	var nonce, shared [32]byte
	for i := range key {
		key[i] = byte(0x13 + i*7)
	}
	for i := range nonce {
		nonce[i] = byte(0x59 + i*11)
		shared[i] = byte(0xA3 + i*13)
	}
	info := []byte("areion-pq-invariant-hpke-info")

	// 1. Invariant #2a: 2-block and 4-block AD & plaintext chunk-swap non-collision
	var b0, b1, b2, b3 [64]byte
	for i := 0; i < 64; i++ {
		b0[i] = byte(0x11 + i*3)
		b1[i] = byte(0x47 + i*5)
		b2[i] = byte(0x83 + i*7)
		b3[i] = byte(0xC9 + i*9)
	}

	ad2 := append(append([]byte(nil), b0[:]...), b1[:]...)
	ptFixed := []byte("invariant-fixed-payload")
	ct2, tag2 := TEM2SIVEncrypt(&key, &nonce, ad2, ptFixed)
	hpkeCT2, hpkeTag2 := HPKESealDet(&shared, info, 7, ad2, ptFixed)

	for _, cByte := range []byte{0, 1, 2, 3} {
		swappedAD := make([]byte, 128)
		copy(swappedAD[0:64], b1[:])
		copy(swappedAD[64:128], b0[:])
		swappedAD[0] ^= cByte
		swappedAD[64] ^= cByte
		if _, tagSwap := TEM2SIVEncrypt(&key, &nonce, swappedAD, ptFixed); tagSwap == tag2 {
			t.Fatalf("2-block AD chunk-swap collided for c=%d", cByte)
		}
		if _, ok := TEM2SIVDecrypt(&key, &nonce, swappedAD, ct2, &tag2); ok {
			t.Fatalf("TEM2SIVDecrypt accepted 2-block swapped AD for c=%d", cByte)
		}
		if _, ok := HPKEOpenDet(&shared, info, 7, swappedAD, hpkeCT2, &hpkeTag2); ok {
			t.Fatalf("HPKEOpenDet accepted 2-block swapped AD for c=%d", cByte)
		}

		swappedPT := make([]byte, 128)
		copy(swappedPT[0:64], b1[:])
		copy(swappedPT[64:128], b0[:])
		swappedPT[0] ^= cByte
		swappedPT[64] ^= cByte
		_, ptTagOrig := TEM2SIVEncrypt(&key, &nonce, ptFixed, ad2)
		_, ptTagSwap := TEM2SIVEncrypt(&key, &nonce, ptFixed, swappedPT)
		if ptTagOrig == ptTagSwap {
			t.Fatalf("2-block plaintext chunk-swap SIV tag collided for c=%d", cByte)
		}
	}

	// 4-block SIMD lane swap (B0, B1, B2, B3) vs (B2^c, B3^c, B0^c, B1^c) and (B1^c, B0^c, B3^c, B2^c)
	ad4 := make([]byte, 256)
	copy(ad4[0:64], b0[:])
	copy(ad4[64:128], b1[:])
	copy(ad4[128:192], b2[:])
	copy(ad4[192:256], b3[:])
	ct4, tag4 := TEM2SIVEncrypt(&key, &nonce, ad4, ad4)
	hpkeCT4, hpkeTag4 := HPKESealDet(&shared, info, 9, ad4, ptFixed)
	for _, cByte := range []byte{0, 1} {
		permAD := make([]byte, 256)
		copy(permAD[0:64], b1[:])
		copy(permAD[64:128], b0[:])
		copy(permAD[128:192], b3[:])
		copy(permAD[192:256], b2[:])
		permAD[0] ^= cByte
		permAD[64] ^= cByte
		permAD[128] ^= cByte
		permAD[192] ^= cByte
		if _, ok := TEM2SIVDecrypt(&key, &nonce, permAD, ct4, &tag4); ok {
			t.Fatalf("TEM2SIVDecrypt accepted 4-block swapped AD for c=%d", cByte)
		}
		if _, ok := HPKEOpenDet(&shared, info, 9, permAD, hpkeCT4, &hpkeTag4); ok {
			t.Fatalf("HPKEOpenDet accepted 4-block swapped AD for c=%d", cByte)
		}
		if _, permPTTag := TEM2SIVEncrypt(&key, &nonce, ad4, permAD); permPTTag == tag4 {
			t.Fatalf("4-block plaintext chunk-swap SIV tag collided for c=%d", cByte)
		}
	}

	// 2. Invariant #2b: Self-cancellation resistance A || (A ^ c) vs C || (C ^ c)
	for _, cByte := range []byte{0, 1, 2} {
		pairA := make([]byte, 128)
		pairC := make([]byte, 128)
		copy(pairA[0:64], b0[:])
		copy(pairA[64:128], b0[:])
		pairA[64] ^= cByte
		copy(pairC[0:64], b2[:])
		copy(pairC[64:128], b2[:])
		pairC[64] ^= cByte

		ctSelfA, tagSelfA := TEM2SIVEncrypt(&key, &nonce, pairA, ptFixed)
		_, tagSelfC := TEM2SIVEncrypt(&key, &nonce, pairC, ptFixed)
		if tagSelfA == tagSelfC {
			t.Fatalf("AD self-cancellation tag collided for c=%d", cByte)
		}
		if _, ok := TEM2SIVDecrypt(&key, &nonce, pairC, ctSelfA, &tagSelfA); ok {
			t.Fatalf("TEM2SIVDecrypt accepted self-cancelling AD substitution for c=%d", cByte)
		}
		_, tagPTSelfA := TEM2SIVEncrypt(&key, &nonce, ptFixed, pairA)
		_, tagPTSelfC := TEM2SIVEncrypt(&key, &nonce, ptFixed, pairC)
		if tagPTSelfA == tagPTSelfC {
			t.Fatalf("Plaintext self-cancellation tag collided for c=%d", cByte)
		}
	}

	// 3. Invariant #2c & #4: Trailing-zero-extension & 0..520 B length sweep cross-tier parity
	for _, baseLen := range []int{0, 1, 31, 32, 63, 64, 65, 127, 128, 255, 256, 257} {
		mBase := make([]byte, baseLen)
		for i := range mBase {
			mBase[i] = byte(0x21 + i*5)
		}
		mExt := append(append([]byte(nil), mBase...), 0x00)
		_, tagADBase := TEM2SIVEncrypt(&key, &nonce, mBase, ptFixed)
		_, tagADExt := TEM2SIVEncrypt(&key, &nonce, mExt, ptFixed)
		if tagADBase == tagADExt {
			t.Fatalf("AD trailing-zero-extension collided at baseLen=%d", baseLen)
		}
		_, tagPTBase := TEM2SIVEncrypt(&key, &nonce, ptFixed, mBase)
		_, tagPTExt := TEM2SIVEncrypt(&key, &nonce, ptFixed, mExt)
		if tagPTBase == tagPTExt {
			t.Fatalf("Plaintext trailing-zero-extension collided at baseLen=%d", baseLen)
		}
		var kdfBase, kdfExt [64]byte
		KDFExpand(mBase, ptFixed, kdfBase[:])
		KDFExpand(mExt, ptFixed, kdfExt[:])
		if kdfBase == kdfExt {
			t.Fatalf("KDFExpand secret trailing-zero-extension collided at baseLen=%d", baseLen)
		}
		KDFExpand(ptFixed, mBase, kdfBase[:])
		KDFExpand(ptFixed, mExt, kdfExt[:])
		if kdfBase == kdfExt {
			t.Fatalf("KDFExpand context trailing-zero-extension collided at baseLen=%d", baseLen)
		}
	}

	sweepBuf := make([]byte, 520)
	for i := range sweepBuf {
		sweepBuf[i] = byte(0x37 + i*13)
	}
	if err := SetTier("purego"); err != nil {
		t.Fatal(err)
	}
	refTags := make([][32]byte, 521)
	for n := 0; n <= 520; n++ {
		adSlice := sweepBuf[:(n*3)%521]
		ptSlice := sweepBuf[:n]
		_, refTags[n] = TEM2SIVEncrypt(&key, &nonce, adSlice, ptSlice)
	}
	for _, tier := range AvailableTiers() {
		if tier == "purego" {
			continue
		}
		if err := SetTier(tier); err != nil {
			t.Fatal(err)
		}
		for n := 0; n <= 520; n++ {
			adSlice := sweepBuf[:(n*3)%521]
			ptSlice := sweepBuf[:n]
			ct, gotTag := TEM2SIVEncrypt(&key, &nonce, adSlice, ptSlice)
			if gotTag != refTags[n] {
				t.Fatalf("[%s] TEM2SIV tag mismatch vs purego at len=%d", tier, n)
			}
			dec, ok := TEM2SIVDecrypt(&key, &nonce, adSlice, ct, &gotTag)
			if !ok || !bytes.Equal(dec, ptSlice) {
				t.Fatalf("[%s] TEM2SIV decrypt roundtrip failed at len=%d", tier, n)
			}
		}
	}
	_ = SetTier(orig)

	// 4. Invariant #1: First-order 4-point non-affinity f(a) ^ f(b) ^ f(c) ^ f(a^b^c) != 0
	assertNonZero := func(name string, slices ...[]byte) {
		t.Helper()
		var sum byte
		for i := range slices[0] {
			v := byte(0)
			for _, s := range slices {
				v ^= s[i]
			}
			sum |= v
		}
		if sum == 0 {
			t.Fatalf("first-order affinity violation (4-point XOR vanished) in %s", name)
		}
	}

	inA := make([]byte, 96)
	inB := make([]byte, 96)
	inC := make([]byte, 96)
	inABC := make([]byte, 96)
	for i := 0; i < 96; i++ {
		inA[i] = byte(0x15 + i*3)
		inB[i] = byte(0x6B + i*7)
		inC[i] = byte(0xC2 + i*11)
		inABC[i] = inA[i] ^ inB[i] ^ inC[i]
	}

	// KDFExpand (in secret and in context)
	var kOutA, kOutB, kOutC, kOutABC [64]byte
	KDFExpand(inA, info, kOutA[:])
	KDFExpand(inB, info, kOutB[:])
	KDFExpand(inC, info, kOutC[:])
	KDFExpand(inABC, info, kOutABC[:])
	assertNonZero("KDFExpand(secret)", kOutA[:], kOutB[:], kOutC[:], kOutABC[:])

	KDFExpand(info, inA, kOutA[:])
	KDFExpand(info, inB, kOutB[:])
	KDFExpand(info, inC, kOutC[:])
	KDFExpand(info, inABC, kOutABC[:])
	assertNonZero("KDFExpand(context)", kOutA[:], kOutB[:], kOutC[:], kOutABC[:])

	// TEM2SIVEncrypt (ciphertext and tag)
	sivCTA, sivTagA := TEM2SIVEncrypt(&key, &nonce, inA[:48], inA)
	sivCTB, sivTagB := TEM2SIVEncrypt(&key, &nonce, inA[:48], inB)
	sivCTC, sivTagC := TEM2SIVEncrypt(&key, &nonce, inA[:48], inC)
	sivCTABC, sivTagABC := TEM2SIVEncrypt(&key, &nonce, inA[:48], inABC)
	assertNonZero("TEM2SIVEncrypt(ciphertext)", sivCTA, sivCTB, sivCTC, sivCTABC)
	assertNonZero("TEM2SIVEncrypt(tag)", sivTagA[:], sivTagB[:], sivTagC[:], sivTagABC[:])

	// SLH-DSA tweakable hashes & PRFs
	var pkSeed16 [16]byte
	var kPub64, kSK64 [64]byte
	copy(pkSeed16[:], inA[:16])
	copy(kPub64[:], key[:64])
	copy(kSK64[:], key[64:128])
	adA := (*[32]byte)(inA[0:32])
	adB := (*[32]byte)(inB[0:32])
	adC := (*[32]byte)(inC[0:32])
	adABC := (*[32]byte)(inABC[0:32])

	p128A, p128B, p128C, p128ABC := SLHPRF128(&kSK64, adA), SLHPRF128(&kSK64, adB), SLHPRF128(&kSK64, adC), SLHPRF128(&kSK64, adABC)
	assertNonZero("SLHPRF128", p128A[:], p128B[:], p128C[:], p128ABC[:])

	p256A, p256B, p256C, p256ABC := SLHPRF256(&kSK64, adA), SLHPRF256(&kSK64, adB), SLHPRF256(&kSK64, adC), SLHPRF256(&kSK64, adABC)
	assertNonZero("SLHPRF256", p256A[:], p256B[:], p256C[:], p256ABC[:])

	adrs4A := [4][32]byte{*adA, *adA, *adA, *adA}
	adrs4B := [4][32]byte{*adB, *adB, *adB, *adB}
	adrs4C := [4][32]byte{*adC, *adC, *adC, *adC}
	adrs4ABC := [4][32]byte{*adABC, *adABC, *adABC, *adABC}
	px4A, px4B, px4C, px4ABC := SLHPRF256x4(&kSK64, &adrs4A), SLHPRF256x4(&kSK64, &adrs4B), SLHPRF256x4(&kSK64, &adrs4C), SLHPRF256x4(&kSK64, &adrs4ABC)
	assertNonZero("SLHPRF256x4", px4A[0][:], px4B[0][:], px4C[0][:], px4ABC[0][:])

	m16A, m16B, m16C, m16ABC := (*[16]byte)(inA[0:16]), (*[16]byte)(inB[0:16]), (*[16]byte)(inC[0:16]), (*[16]byte)(inABC[0:16])
	m16R := (*[16]byte)(inA[16:32])
	m32R := (*[32]byte)(inA[32:64])

	f128A, f128B, f128C, f128ABC := SLHF128(&pkSeed16, &kPub64, adA, m16A), SLHF128(&pkSeed16, &kPub64, adA, m16B), SLHF128(&pkSeed16, &kPub64, adA, m16C), SLHF128(&pkSeed16, &kPub64, adA, m16ABC)
	assertNonZero("SLHF128", f128A[:], f128B[:], f128C[:], f128ABC[:])

	f256A, f256B, f256C, f256ABC := SLHF256(&kPub64, adA, adA), SLHF256(&kPub64, adA, adB), SLHF256(&kPub64, adA, adC), SLHF256(&kPub64, adA, adABC)
	assertNonZero("SLHF256", f256A[:], f256B[:], f256C[:], f256ABC[:])

	ftA, ftB, ftC, ftABC := SLHFTEM256(&kPub64, adA, adA), SLHFTEM256(&kPub64, adA, adB), SLHFTEM256(&kPub64, adA, adC), SLHFTEM256(&kPub64, adA, adABC)
	assertNonZero("SLHFTEM256", ftA[:], ftB[:], ftC[:], ftABC[:])

	h128A, h128B, h128C, h128ABC := SLHH128(&pkSeed16, &kPub64, adA, m16A, m16R), SLHH128(&pkSeed16, &kPub64, adA, m16B, m16R), SLHH128(&pkSeed16, &kPub64, adA, m16C, m16R), SLHH128(&pkSeed16, &kPub64, adA, m16ABC, m16R)
	assertNonZero("SLHH128", h128A[:], h128B[:], h128C[:], h128ABC[:])

	h256A, h256B, h256C, h256ABC := SLHH256(&kPub64, adA, adA, m32R), SLHH256(&kPub64, adA, adB, m32R), SLHH256(&kPub64, adA, adC, m32R), SLHH256(&kPub64, adA, adABC, m32R)
	assertNonZero("SLHH256", h256A[:], h256B[:], h256C[:], h256ABC[:])

	tl128A := SLHTl128(&kPub64, adA, [][16]byte{*m16A, *m16R})
	tl128B := SLHTl128(&kPub64, adA, [][16]byte{*m16B, *m16R})
	tl128C := SLHTl128(&kPub64, adA, [][16]byte{*m16C, *m16R})
	tl128ABC := SLHTl128(&kPub64, adA, [][16]byte{*m16ABC, *m16R})
	assertNonZero("SLHTl128", tl128A[:], tl128B[:], tl128C[:], tl128ABC[:])

	tl256A := SLHTl256(&kPub64, adA, [][32]byte{*adA, *m32R})
	tl256B := SLHTl256(&kPub64, adA, [][32]byte{*adB, *m32R})
	tl256C := SLHTl256(&kPub64, adA, [][32]byte{*adC, *m32R})
	tl256ABC := SLHTl256(&kPub64, adA, [][32]byte{*adABC, *m32R})
	assertNonZero("SLHTl256", tl256A[:], tl256B[:], tl256C[:], tl256ABC[:])
}

func BenchmarkGF128Mul(b *testing.B) {
	var out, x, y [16]byte
	x[0] = 0x53
	y[0] = 0xCA
	b.SetBytes(16)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = GF128Mul(&x, &y)
	}
	_ = out
}

func BenchmarkGF128PolyMAC16(b *testing.B) {
	a := make([][16]byte, 16)
	y := make([][16]byte, 16)
	var chi [16]byte
	chi[0] = 0x19
	b.SetBytes(16 * 16)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = GF128PolyMAC(a, y, &chi)
	}
}

func BenchmarkExtractWitness256(b *testing.B) {
	var c, m, k1, k2 [32]byte
	var w [288]byte
	b.SetBytes(288)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ExtractWitness256(&c, &w, &m, &k1, &k2)
	}
}

func BenchmarkVerifyWitness256(b *testing.B) {
	var c, m, k1, k2 [32]byte
	var w [288]byte
	ExtractWitness256(&c, &w, &m, &k1, &k2)
	b.SetBytes(288)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !VerifyWitness256(&m, &c, &k1, &k2, &w) {
			b.Fatal("VerifyWitness256 failed")
		}
	}
}

func BenchmarkExtractWitnessEM2_256(b *testing.B) {
	var c, m, k1, k2 [32]byte
	var w [576]byte
	b.SetBytes(576)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ExtractWitnessEM2_256(&c, &w, &m, &k1, &k2)
	}
}

func BenchmarkVerifyWitnessEM2_256(b *testing.B) {
	var c, m, k1, k2 [32]byte
	var w [576]byte
	ExtractWitnessEM2_256(&c, &w, &m, &k1, &k2)
	b.SetBytes(576)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !VerifyWitnessEM2_256(&m, &c, &k1, &k2, &w) {
			b.Fatal("VerifyWitnessEM2_256 failed")
		}
	}
}

func BenchmarkFAESTSign128f(b *testing.B) {
	var seed [32]byte
	var opt [16]byte
	var msg [32]byte
	_, sk := FAESTKeygen128f(&seed)
	b.SetBytes(FAEST128fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = FAESTSign128f(&sk, msg[:], &opt)
	}
}

func BenchmarkFAESTVerify128f(b *testing.B) {
	var seed [32]byte
	var opt [16]byte
	var msg [32]byte
	pk, sk := FAESTKeygen128f(&seed)
	sig := FAESTSign128f(&sk, msg[:], &opt)
	b.SetBytes(FAEST128fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !FAESTVerify128f(&pk, msg[:], &sig) {
			b.Fatal("FAESTVerify128f failed")
		}
	}
}

func BenchmarkFAESTSign256f(b *testing.B) {
	var seed [64]byte
	var opt [32]byte
	var msg [32]byte
	_, sk := FAESTKeygen256f(&seed)
	b.SetBytes(FAEST256fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = FAESTSign256f(&sk, msg[:], &opt)
	}
}

func BenchmarkFAESTVerify256f(b *testing.B) {
	var seed [64]byte
	var opt [32]byte
	var msg [32]byte
	pk, sk := FAESTKeygen256f(&seed)
	sig := FAESTSign256f(&sk, msg[:], &opt)
	b.SetBytes(FAEST256fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !FAESTVerify256f(&pk, msg[:], &sig) {
			b.Fatal("FAESTVerify256f failed")
		}
	}
}

func BenchmarkFAESTEM2Sign256f(b *testing.B) {
	var seed [64]byte
	var opt [32]byte
	var msg [32]byte
	_, sk := FAESTEM2Keygen256f(&seed)
	b.SetBytes(FAESTEM2256fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = FAESTEM2Sign256f(&sk, msg[:], &opt)
	}
}

func BenchmarkFAESTEM2Verify256f(b *testing.B) {
	var seed [64]byte
	var opt [32]byte
	var msg [32]byte
	pk, sk := FAESTEM2Keygen256f(&seed)
	sig := FAESTEM2Sign256f(&sk, msg[:], &opt)
	b.SetBytes(FAESTEM2256fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !FAESTEM2Verify256f(&pk, msg[:], &sig) {
			b.Fatal("FAESTEM2Verify256f failed")
		}
	}
}

func BenchmarkSLHDSASign128f(b *testing.B) {
	var seed [48]byte
	var opt [16]byte
	var msg [32]byte
	_, sk := SLHDSAKeygen128f(&seed)
	b.SetBytes(SLHDSA128fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SLHDSASign128f(&sk, msg[:], &opt)
	}
}

func BenchmarkSLHDSAVerify128f(b *testing.B) {
	var seed [48]byte
	var opt [16]byte
	var msg [32]byte
	pk, sk := SLHDSAKeygen128f(&seed)
	sig := SLHDSASign128f(&sk, msg[:], &opt)
	b.SetBytes(SLHDSA128fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !SLHDSAVerify128f(&pk, msg[:], &sig) {
			b.Fatal("SLHDSAVerify128f failed")
		}
	}
}

func BenchmarkSLHDSASign256f(b *testing.B) {
	var seed [96]byte
	var opt [32]byte
	var msg [32]byte
	_, sk := SLHDSAKeygen256f(&seed)
	b.SetBytes(SLHDSA256fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SLHDSASign256f(&sk, msg[:], &opt)
	}
}

func BenchmarkSLHDSAVerify256f(b *testing.B) {
	var seed [96]byte
	var opt [32]byte
	var msg [32]byte
	pk, sk := SLHDSAKeygen256f(&seed)
	sig := SLHDSASign256f(&sk, msg[:], &opt)
	b.SetBytes(SLHDSA256fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !SLHDSAVerify256f(&pk, msg[:], &sig) {
			b.Fatal("SLHDSAVerify256f failed")
		}
	}
}

func BenchmarkSLHDSATEMSign256f(b *testing.B) {
	var seed [96]byte
	var opt [32]byte
	var msg [32]byte
	_, sk := SLHDSATEMKeygen256f(&seed)
	b.SetBytes(SLHDSA256fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SLHDSATEMSign256f(&sk, msg[:], &opt)
	}
}

func BenchmarkSLHDSATEMVerify256f(b *testing.B) {
	var seed [96]byte
	var opt [32]byte
	var msg [32]byte
	pk, sk := SLHDSATEMKeygen256f(&seed)
	sig := SLHDSATEMSign256f(&sk, msg[:], &opt)
	b.SetBytes(SLHDSA256fSigSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !SLHDSATEMVerify256f(&pk, msg[:], &sig) {
			b.Fatal("SLHDSATEMVerify256f failed")
		}
	}
}

func BenchmarkAreionKDF1KB(b *testing.B) {
	var secret, ctx [32]byte
	var out [1024]byte
	b.SetBytes(1024)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		KDFExpand(secret[:], ctx[:], out[:])
	}
}

func BenchmarkTEM2SIVEncrypt4KB(b *testing.B) {
	var key [128]byte
	var nonce [32]byte
	var ad [64]byte
	var pt, ct [4096]byte
	b.SetBytes(4096)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = TEM2SIVEncryptInPlace(&key, &nonce, ad[:], ct[:], pt[:])
	}
}

func BenchmarkTEM2SIVDecrypt4KB(b *testing.B) {
	var key [128]byte
	var nonce [32]byte
	var ad [64]byte
	var pt, ct, dec [4096]byte
	tag := TEM2SIVEncryptInPlace(&key, &nonce, ad[:], ct[:], pt[:])
	b.SetBytes(4096)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !TEM2SIVDecryptInPlace(&key, &nonce, ad[:], dec[:], ct[:], &tag) {
			b.Fatal("TEM2SIVDecryptInPlace failed")
		}
	}
}

type failingReader struct {
	err error
}

func (f failingReader) Read([]byte) (int, error) {
	return 0, f.err
}

func TestCryptoSignerReaderFailure(t *testing.T) {
	errRNG := errors.New("injected csprng failure")
	msg := []byte("areion-pq-signer-fail-closed")

	faestCases := []struct {
		variant string
		skSize  int
	}{
		{"128s", FAEST128SecretKeySize},
		{"128f", FAEST128SecretKeySize},
		{"256s", FAEST256SecretKeySize},
		{"256f", FAEST256SecretKeySize},
		{"em2-256s", FAESTEM2256SecretKeySize},
		{"em2-256f", FAESTEM2256SecretKeySize},
		{"asura-128s", FAESTAsura128SecretKeySize},
		{"asura-128f", FAESTAsura128SecretKeySize},
		{"asura-256s", FAESTAsura256SecretKeySize},
		{"asura-256f", FAESTAsura256SecretKeySize},
	}
	for _, tc := range faestCases {
		priv := &FAESTPrivateKey{
			Variant: tc.variant,
			Bytes:   make([]byte, tc.skSize),
		}
		if sig, err := priv.Sign(failingReader{err: errRNG}, msg, nil); !errors.Is(err, errRNG) || sig != nil {
			t.Fatalf("FAESTPrivateKey.Sign(%s) on immediate error = (%v, %v), want (nil, %v)", tc.variant, sig, err, errRNG)
		}
		shortReader := bytes.NewReader([]byte{0xA5, 0x5A, 0xC3})
		if sig, err := priv.Sign(shortReader, msg, nil); !errors.Is(err, io.ErrUnexpectedEOF) || sig != nil {
			t.Fatalf("FAESTPrivateKey.Sign(%s) on short read = (%v, %v), want (nil, io.ErrUnexpectedEOF)", tc.variant, sig, err)
		}
	}

	slhCases := []struct {
		variant string
		skSize  int
	}{
		{"128f", SLHDSA128SecretKeySize},
		{"128s", SLHDSA128SecretKeySize},
		{"256f", SLHDSA256SecretKeySize},
		{"256s", SLHDSA256SecretKeySize},
		{"tem-256f", SLHDSA256SecretKeySize},
		{"asura-128f", SLHDSAAsura128SecretKeySize},
		{"asura-128s", SLHDSAAsura128SecretKeySize},
		{"asura-256f", SLHDSAAsura256SecretKeySize},
		{"asura-256s", SLHDSAAsura256SecretKeySize},
	}
	for _, tc := range slhCases {
		priv := &SLHDSAPrivateKey{
			Variant: tc.variant,
			Bytes:   make([]byte, tc.skSize),
		}
		if sig, err := priv.Sign(failingReader{err: errRNG}, msg, nil); !errors.Is(err, errRNG) || sig != nil {
			t.Fatalf("SLHDSAPrivateKey.Sign(%s) on immediate error = (%v, %v), want (nil, %v)", tc.variant, sig, err, errRNG)
		}
		shortReader := bytes.NewReader([]byte{0x3C, 0x69, 0x96})
		if sig, err := priv.Sign(shortReader, msg, nil); !errors.Is(err, io.ErrUnexpectedEOF) || sig != nil {
			t.Fatalf("SLHDSAPrivateKey.Sign(%s) on short read = (%v, %v), want (nil, io.ErrUnexpectedEOF)", tc.variant, sig, err)
		}
	}
}

func gf128InvForTest(a *[16]byte) [16]byte {
	// a^(2^128 - 2) in GF(2^128) via 127 squarings and 126 multiplications.
	sq := GF128Mul(a, a)
	acc := sq
	for i := 1; i < 127; i++ {
		sq = GF128Mul(&sq, &sq)
		acc = GF128Mul(&acc, &sq)
	}
	return acc
}

func gf256FieldInvFermatForTest(z *[32]byte) [32]byte {
	// z^(2^256 - 2) in GF(2^256) via 255 squarings and 254 multiplications.
	sq := GF256FieldMul(z, z)
	acc := sq
	for i := 1; i < 255; i++ {
		sq = GF256FieldMul(&sq, &sq)
		acc = GF256FieldMul(&acc, &sq)
	}
	return acc
}

func gf256FieldInvNormForTest(t *testing.T, tier string, z *[32]byte) [32]byte {
	t.Helper()
	var a0, a1, alpha [16]byte
	copy(a0[:], z[0:16])
	copy(a1[:], z[16:32])
	alpha[15] = 0x80 // x^127

	// Norm N(a0 + a1*Y) = a0^2 ^ (a0 * a1) ^ (x^127 * a1^2) in GF(2^128).
	a0Sq := GF128Mul(&a0, &a0)
	a0a1 := GF128Mul(&a0, &a1)
	a1Sq := GF128Mul(&a1, &a1)
	alphaA1Sq := GF128Mul(&alpha, &a1Sq)
	var norm [16]byte
	for i := 0; i < 16; i++ {
		norm[i] = a0Sq[i] ^ a0a1[i] ^ alphaA1Sq[i]
	}
	if norm == ([16]byte{}) {
		t.Fatalf("[%s] non-zero GF(2^256) element %x produced zero GF(2^128) norm", tier, *z)
	}
	normInv := gf128InvForTest(&norm)

	// Frobenius conjugate z^(2^128) = (a0 ^ a1) + a1*Y; z^-1 = z^(2^128) * norm^-1.
	var conj0 [16]byte
	for i := 0; i < 16; i++ {
		conj0[i] = a0[i] ^ a1[i]
	}
	inv0 := GF128Mul(&conj0, &normInv)
	inv1 := GF128Mul(&a1, &normInv)
	var inv [32]byte
	copy(inv[0:16], inv0[:])
	copy(inv[16:32], inv1[:])
	return inv
}

func TestGF256FieldIrreducibility(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	var zero128, one128, alpha128 [16]byte
	one128[0] = 0x01
	alpha128[15] = 0x80 // x^127

	var zero256, one256, y256, yPlusOne256, alpha256 [32]byte
	one256[0] = 0x01
	y256[16] = 0x01
	yPlusOne256[0] = 0x01
	yPlusOne256[16] = 0x01
	alpha256[15] = 0x80

	// Boundary element z = (0xe5da5595ee970b88929959ae766bf512, 1) in little-endian GF(2^128) polynomial encoding.
	var zBoundaryLE, zBoundaryBE, zAlphaLo, zAlphaHi [32]byte
	binary.LittleEndian.PutUint64(zBoundaryLE[0:8], 0x929959ae766bf512)
	binary.LittleEndian.PutUint64(zBoundaryLE[8:16], 0xe5da5595ee970b88)
	zBoundaryLE[16] = 0x01

	binary.BigEndian.PutUint64(zBoundaryBE[0:8], 0xe5da5595ee970b88)
	binary.BigEndian.PutUint64(zBoundaryBE[8:16], 0x929959ae766bf512)
	zBoundaryBE[16] = 0x01

	zAlphaLo[15] = 0x80
	zAlphaLo[16] = 0x01
	zAlphaHi[0] = 0x01
	zAlphaHi[31] = 0x80

	candidates := [][32]byte{
		one256,
		y256,
		yPlusOne256,
		alpha256,
		zBoundaryLE,
		zBoundaryBE,
		zAlphaLo,
		zAlphaHi,
	}
	s := uint32(0x47463235)
	for k := 0; k < 16; k++ {
		var rnd [32]byte
		for i := range rnd {
			s = s*1664525 + 1013904223
			rnd[i] = byte(s>>24) ^ byte(k*19+i*7)
		}
		if k%2 == 0 {
			clear(rnd[16:32])
			rnd[16] = 0x01
		}
		if rnd != zero256 {
			candidates = append(candidates, rnd)
		}
	}

	// Deterministic GF256FieldMul KAT check across all hardware tiers.
	var katA, katB [32]byte
	for i := range katA {
		katA[i] = byte((uint(i)*37 + uint(0x0C)*13 + 0x5a) & 0xFF)
		katB[i] = byte((uint(i)*37 + uint(0x0D)*13 + 0x5a) & 0xFF)
	}
	wantKATBytes, err := hex.DecodeString("595ee569051edc615cd97b6f0c97896cce610b7ec55d73680ba3165d485f95cf")
	if err != nil || len(wantKATBytes) != 32 {
		t.Fatalf("invalid GF256FieldMul KAT literal: %v", err)
	}
	var wantKAT [32]byte
	copy(wantKAT[:], wantKATBytes)

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}

		if gotKAT := GF256FieldMul(&katA, &katB); gotKAT != wantKAT {
			t.Fatalf("[%s] GF256FieldMul KAT mismatch:\ngot  %x\nwant %x", tier, gotKAT, wantKAT)
		}

		// 1. Absolute trace Tr_(GF(2^128)/GF(2))(x^127) == 1.
		var tr [16]byte
		cur128 := alpha128
		for i := 0; i < 128; i++ {
			for b := 0; b < 16; b++ {
				tr[b] ^= cur128[b]
			}
			cur128 = GF128Mul(&cur128, &cur128)
		}
		if tr != one128 || tr == zero128 {
			t.Fatalf("[%s] Tr(x^127) = %x, want %x", tier, tr, one128)
		}
		if cur128 != alpha128 {
			t.Fatalf("[%s] (x^127)^(2^128) = %x, want %x", tier, cur128, alpha128)
		}

		// 2. Defining relation Y^2 ^ Y == x^127.
		ySq := GF256FieldMul(&y256, &y256)
		var ySqXorY [32]byte
		for i := 0; i < 32; i++ {
			ySqXorY[i] = ySq[i] ^ y256[i]
		}
		if ySqXorY != alpha256 {
			t.Fatalf("[%s] Y^2 ^ Y = %x, want %x", tier, ySqXorY, alpha256)
		}

		// 3. Frobenius automorphism Y^(2^128) == Y ^ 1 and Y^(2^256) == Y.
		frob := y256
		for i := 0; i < 128; i++ {
			frob = GF256FieldMul(&frob, &frob)
		}
		if frob != yPlusOne256 {
			t.Fatalf("[%s] Y^(2^128) = %x, want %x", tier, frob, yPlusOne256)
		}
		frob2 := frob
		for i := 0; i < 128; i++ {
			frob2 = GF256FieldMul(&frob2, &frob2)
		}
		if frob2 != y256 {
			t.Fatalf("[%s] Y^(2^256) = %x, want %x", tier, frob2, y256)
		}

		// 4. Non-zero norm, absence of zero divisors z * (z ^ 1) != 0, and exact invertibility.
		for idx, z := range candidates {
			invNorm := gf256FieldInvNormForTest(t, tier, &z)
			if idx < 8 {
				invFermat := gf256FieldInvFermatForTest(&z)
				if invFermat != invNorm {
					t.Fatalf("[%s] candidate %d Fermat inverse %x != norm inverse %x", tier, idx, invFermat, invNorm)
				}
			}
			if prod := GF256FieldMul(&z, &invNorm); prod != one256 {
				t.Fatalf("[%s] candidate %d GF256FieldMul(z, zInv) = %x, want 1", tier, idx, prod)
			}
			if prod := GF256FieldMul(&invNorm, &z); prod != one256 {
				t.Fatalf("[%s] candidate %d GF256FieldMul(zInv, z) = %x, want 1", tier, idx, prod)
			}
			if z != zero256 && z != one256 {
				var zXorOne [32]byte
				zXorOne = z
				zXorOne[0] ^= 0x01
				if prod := GF256FieldMul(&z, &zXorOne); prod == zero256 {
					t.Fatalf("[%s] zero-divisor failure: z * (z ^ 1) == 0 for candidate %d (%x)", tier, idx, z)
				}
			}
		}
	}
}

func TestFAESTCrossProfileDomainSeparation(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	tiers := AvailableTiers()
	if testing.Short() {
		tiers = []string{orig}
	}
	for _, tier := range tiers {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%q): %v", tier, err)
		}
		testFAESTCrossProfileDomainSeparationAtTier(t)
	}
}

func testFAESTCrossProfileDomainSeparationAtTier(t *testing.T) {

	var seed32 [32]byte
	var seed64 [64]byte
	for i := range seed32 {
		seed32[i] = byte(0x31 + i*7)
	}
	for i := range seed64 {
		seed64[i] = byte(0x53 + i*5)
	}
	msg := []byte("FAEST per-profile root-seed KDF domain separation verification message")

	// 1. Category-1 profiles under identical raw secret key material, identical msg, and nil vs all-zero optRand.
	pkAreion128s, skAreion128s := FAESTKeygen128s(&seed32)
	pkAreion128f, skAreion128f := FAESTKeygen128f(&seed32)
	pkAsura128s, skAsura128s := FAESTAsuraKeygen128s(&seed32)
	pkAsura128f, skAsura128f := FAESTAsuraKeygen128f(&seed32)
	if pkAreion128s != pkAreion128f || skAreion128s != skAreion128f {
		t.Fatal("Category-1 FAEST-Areion keygen mismatch between 128s and 128f")
	}
	if pkAsura128s != pkAsura128f || skAsura128s != skAsura128f {
		t.Fatal("Category-1 FAEST-ASURA keygen mismatch between 128s and 128f")
	}

	// Pass the exact same raw 64-byte sk buffer (shared K || PK.seed prefix; canonical cPub is recomputed per profile).
	rawSK128 := skAreion128s
	var zeroOpt16 [16]byte

	sigA128sNil := FAESTSign128s(&rawSK128, msg, nil)
	sigA128fNil := FAESTSign128f(&rawSK128, msg, nil)
	sigS128sNil := FAESTAsuraSign128s(&rawSK128, msg, nil)
	sigS128fNil := FAESTAsuraSign128f(&rawSK128, msg, nil)

	sigA128sZero := FAESTSign128s(&rawSK128, msg, &zeroOpt16)
	sigA128fZero := FAESTSign128f(&rawSK128, msg, &zeroOpt16)
	sigS128sZero := FAESTAsuraSign128s(&rawSK128, msg, &zeroOpt16)
	sigS128fZero := FAESTAsuraSign128f(&rawSK128, msg, &zeroOpt16)

	if sigA128sNil != sigA128sZero || sigA128fNil != sigA128fZero ||
		sigS128sNil != sigS128sZero || sigS128fNil != sigS128fZero {
		t.Fatal("Category-1 nil optRand did not match explicit all-zero optRand")
	}
	if !FAESTVerify128s(&pkAreion128s, msg, &sigA128sNil) {
		t.Fatal("FAESTVerify128s rejected valid signature")
	}
	if !FAESTVerify128f(&pkAreion128f, msg, &sigA128fNil) {
		t.Fatal("FAESTVerify128f rejected valid signature")
	}
	if !FAESTAsuraVerify128s(&pkAsura128s, msg, &sigS128sNil) {
		t.Fatal("FAESTAsuraVerify128s rejected valid signature")
	}
	if !FAESTAsuraVerify128f(&pkAsura128f, msg, &sigS128fNil) {
		t.Fatal("FAESTAsuraVerify128f rejected valid signature")
	}

	cat1Names := []string{
		"FAEST-Areion-128s",
		"FAEST-Areion-128f",
		"FAEST-ASURA-128s",
		"FAEST-ASURA-128f",
	}
	cat1Salts := [][32]byte{
		*(*[32]byte)(sigA128sNil[0:32]),
		*(*[32]byte)(sigA128fNil[0:32]),
		*(*[32]byte)(sigS128sNil[0:32]),
		*(*[32]byte)(sigS128fNil[0:32]),
	}
	for i := 0; i < len(cat1Salts); i++ {
		for j := i + 1; j < len(cat1Salts); j++ {
			if cat1Salts[i] == cat1Salts[j] {
				t.Fatalf("Category-1 salt collision between %s and %s: %x", cat1Names[i], cat1Names[j], cat1Salts[i])
			}
		}
	}

	// 2. Category-5 profiles under identical raw secret key material, identical msg, and nil vs all-zero optRand.
	pkAreion256s, skAreion256s := FAESTKeygen256s(&seed64)
	pkAreion256f, skAreion256f := FAESTKeygen256f(&seed64)
	pkEM2256s, skEM2256s := FAESTEM2Keygen256s(&seed64)
	pkEM2256f, skEM2256f := FAESTEM2Keygen256f(&seed64)
	pkAsura256s, skAsura256s := FAESTAsuraKeygen256s(&seed64)
	pkAsura256f, skAsura256f := FAESTAsuraKeygen256f(&seed64)
	if pkAreion256s != pkAreion256f || skAreion256s != skAreion256f {
		t.Fatal("Category-5 FAEST-Areion keygen mismatch between 256s and 256f")
	}
	if pkEM2256s != pkEM2256f || skEM2256s != skEM2256f {
		t.Fatal("Category-5 FAEST-Areion-EM2 keygen mismatch between 256s and 256f")
	}
	if pkAsura256s != pkAsura256f || skAsura256s != skAsura256f {
		t.Fatal("Category-5 FAEST-ASURA keygen mismatch between 256s and 256f")
	}

	rawSK256 := skAreion256s
	var zeroOpt32 [32]byte

	sigA256sNil := FAESTSign256s(&rawSK256, msg, nil)
	sigA256fNil := FAESTSign256f(&rawSK256, msg, nil)
	sigEM2sNil := FAESTEM2Sign256s(&rawSK256, msg, nil)
	sigEM2fNil := FAESTEM2Sign256f(&rawSK256, msg, nil)
	sigS256sNil := FAESTAsuraSign256s(&rawSK256, msg, nil)
	sigS256fNil := FAESTAsuraSign256f(&rawSK256, msg, nil)

	sigA256sZero := FAESTSign256s(&rawSK256, msg, &zeroOpt32)
	sigA256fZero := FAESTSign256f(&rawSK256, msg, &zeroOpt32)
	sigEM2sZero := FAESTEM2Sign256s(&rawSK256, msg, &zeroOpt32)
	sigEM2fZero := FAESTEM2Sign256f(&rawSK256, msg, &zeroOpt32)
	sigS256sZero := FAESTAsuraSign256s(&rawSK256, msg, &zeroOpt32)
	sigS256fZero := FAESTAsuraSign256f(&rawSK256, msg, &zeroOpt32)

	if sigA256sNil != sigA256sZero || sigA256fNil != sigA256fZero ||
		sigEM2sNil != sigEM2sZero || sigEM2fNil != sigEM2fZero ||
		sigS256sNil != sigS256sZero || sigS256fNil != sigS256fZero {
		t.Fatal("Category-5 nil optRand did not match explicit all-zero optRand")
	}
	if !FAESTVerify256s(&pkAreion256s, msg, &sigA256sNil) {
		t.Fatal("FAESTVerify256s rejected valid signature")
	}
	if !FAESTVerify256f(&pkAreion256f, msg, &sigA256fNil) {
		t.Fatal("FAESTVerify256f rejected valid signature")
	}
	if !FAESTEM2Verify256s(&pkEM2256s, msg, &sigEM2sNil) {
		t.Fatal("FAESTEM2Verify256s rejected valid signature")
	}
	if !FAESTEM2Verify256f(&pkEM2256f, msg, &sigEM2fNil) {
		t.Fatal("FAESTEM2Verify256f rejected valid signature")
	}
	if !FAESTAsuraVerify256s(&pkAsura256s, msg, &sigS256sNil) {
		t.Fatal("FAESTAsuraVerify256s rejected valid signature")
	}
	if !FAESTAsuraVerify256f(&pkAsura256f, msg, &sigS256fNil) {
		t.Fatal("FAESTAsuraVerify256f rejected valid signature")
	}

	cat5Names := []string{
		"FAEST-Areion-256s",
		"FAEST-Areion-256f",
		"FAEST-Areion-EM2-256s",
		"FAEST-Areion-EM2-256f",
		"FAEST-ASURA-256s",
		"FAEST-ASURA-256f",
	}
	cat5Salts := [][32]byte{
		*(*[32]byte)(sigA256sNil[0:32]),
		*(*[32]byte)(sigA256fNil[0:32]),
		*(*[32]byte)(sigEM2sNil[0:32]),
		*(*[32]byte)(sigEM2fNil[0:32]),
		*(*[32]byte)(sigS256sNil[0:32]),
		*(*[32]byte)(sigS256fNil[0:32]),
	}
	for i := 0; i < len(cat5Salts); i++ {
		for j := i + 1; j < len(cat5Salts); j++ {
			if cat5Salts[i] == cat5Salts[j] {
				t.Fatalf("Category-5 salt collision between %s and %s: %x", cat5Names[i], cat5Names[j], cat5Salts[i])
			}
		}
	}

	allNames := append(append([]string(nil), cat1Names...), cat5Names...)
	allSalts := append(append([][32]byte(nil), cat1Salts...), cat5Salts...)
	for i := 0; i < len(allSalts); i++ {
		for j := i + 1; j < len(allSalts); j++ {
			if allSalts[i] == allSalts[j] {
				t.Fatalf("Cross-category salt collision between %s and %s: %x", allNames[i], allNames[j], allSalts[i])
			}
		}
	}

	testFAESTDeterministicKATDigestsAtTier(t)
}

//go:noinline
func testFAESTDeterministicKATDigestsAtTier(t *testing.T) {
	// 3. Deterministic KAT digests across all 10 Track-1 FAEST parameter sets.
	fillKAT := func(buf []byte, seed byte) {
		for i := range buf {
			buf[i] = byte((uint(i)*37 + uint(seed)*13 + 0x5a) & 0xFF)
		}
	}
	checkKAT := func(name string, sig []byte, wantSaltHex, wantSHA256Hex string, ok bool) {
		t.Helper()
		if !ok {
			t.Fatalf("%s deterministic KAT signature failed verification", name)
		}
		if gotSalt := hex.EncodeToString(sig[0:32]); gotSalt != wantSaltHex {
			t.Fatalf("%s KAT salt mismatch:\ngot  %s\nwant %s", name, gotSalt, wantSaltHex)
		}
		sum := sha256.Sum256(sig)
		if gotSHA := hex.EncodeToString(sum[:]); gotSHA != wantSHA256Hex {
			t.Fatalf("%s KAT SHA-256 mismatch:\ngot  %s\nwant %s", name, gotSHA, wantSHA256Hex)
		}
	}

	var kSeed32, kOpt32 [32]byte
	var kSeed64 [64]byte
	var kOpt16 [16]byte
	var kMsg33 [33]byte

	fillKAT(kSeed32[:], 0x20)
	fillKAT(kMsg33[:], 0x21)
	fillKAT(kOpt16[:], 0x22)
	pk128s, sk128s := FAESTKeygen128s(&kSeed32)
	s128s := FAESTSign128s(&sk128s, kMsg33[:], &kOpt16)
	checkKAT("FAEST-Areion-128s", s128s[:],
		"acd7b0498bd36c12767bc07b17cde8a29f1d0b9bfda2f49e4cfa955611225c1d",
		"c80f3c231e320a1460a056846f42c465f9b64068993d64ede992d2c033489247",
		FAESTVerify128s(&pk128s, kMsg33[:], &s128s))

	fillKAT(kSeed32[:], 0x23)
	fillKAT(kMsg33[:], 0x24)
	fillKAT(kOpt16[:], 0x25)
	pk128f, sk128f := FAESTKeygen128f(&kSeed32)
	s128f := FAESTSign128f(&sk128f, kMsg33[:], &kOpt16)
	checkKAT("FAEST-Areion-128f", s128f[:],
		"a3cf34a5db805341cd082a422261dc0d9a96cf18784a0124fc0971c19e5b1ef2",
		"17381c1585a7e64b2b56bf0264d12cd1c1614cd09e017329906e43fe9973585f",
		FAESTVerify128f(&pk128f, kMsg33[:], &s128f))

	fillKAT(kSeed64[:], 0x26)
	fillKAT(kMsg33[:], 0x27)
	fillKAT(kOpt32[:], 0x28)
	pk256s, sk256s := FAESTKeygen256s(&kSeed64)
	s256s := FAESTSign256s(&sk256s, kMsg33[:], &kOpt32)
	checkKAT("FAEST-Areion-256s", s256s[:],
		"d0a62a0aa2d0e54f97375a28e0070db4a1c9c662c192f67713adeac65210fecb",
		"c98bbbbb80efd1d8e96ebc0ae753e0e1eff72ddf53a1ae4a011332d5107dbd47",
		FAESTVerify256s(&pk256s, kMsg33[:], &s256s))

	fillKAT(kSeed64[:], 0x29)
	fillKAT(kMsg33[:], 0x2A)
	fillKAT(kOpt32[:], 0x2B)
	pk256f, sk256f := FAESTKeygen256f(&kSeed64)
	s256f := FAESTSign256f(&sk256f, kMsg33[:], &kOpt32)
	checkKAT("FAEST-Areion-256f", s256f[:],
		"9c8f4fa8644cd315b71b2314b671fbad0f1c797f5c4898c3524db3a66370b5b4",
		"cde0e06fc049b547b8aade2e8ead391d52e501ecd1ed0541d15a5ad563550fa3",
		FAESTVerify256f(&pk256f, kMsg33[:], &s256f))

	fillKAT(kSeed64[:], 0x2C)
	fillKAT(kMsg33[:], 0x2D)
	fillKAT(kOpt32[:], 0x2E)
	pkEM2s, skEM2s := FAESTEM2Keygen256s(&kSeed64)
	sEM2s := FAESTEM2Sign256s(&skEM2s, kMsg33[:], &kOpt32)
	checkKAT("FAEST-Areion-EM2-256s", sEM2s[:],
		"aa63e681dec4908367e0ac1a4ec9b1e121c18a300c747afc5b23e3d9d101a17b",
		"09bc3fe2dac3397e018e67000b42fa265ab61d1f16551b44a8590b5796dbe2fd",
		FAESTEM2Verify256s(&pkEM2s, kMsg33[:], &sEM2s))

	fillKAT(kSeed64[:], 0x2F)
	fillKAT(kMsg33[:], 0x30)
	fillKAT(kOpt32[:], 0x31)
	pkEM2f, skEM2f := FAESTEM2Keygen256f(&kSeed64)
	sEM2f := FAESTEM2Sign256f(&skEM2f, kMsg33[:], &kOpt32)
	checkKAT("FAEST-Areion-EM2-256f", sEM2f[:],
		"d43fd63ea3f6f9c4328e6b474b93ef138025814ffa4866bdec0a262d8ca24fc8",
		"62efc9b67af8ed07f8940f3433ce7530a1b2a6c535e4fafbac9edcc192d75ba6",
		FAESTEM2Verify256f(&pkEM2f, kMsg33[:], &sEM2f))

	fillKAT(kSeed32[:], 0x83)
	fillKAT(kMsg33[:], 0x84)
	fillKAT(kOpt16[:], 0x85)
	pkAs128s, skAs128s := FAESTAsuraKeygen128s(&kSeed32)
	sAs128s := FAESTAsuraSign128s(&skAs128s, kMsg33[:], &kOpt16)
	checkKAT("FAEST-ASURA-128s", sAs128s[:],
		"e2797070d42cd6415bb2283c04d16198cc9f60891229c5313fe3ad84c8b570cb",
		"970bd29b44c1f8b3a1979a177b2d043074941a02fab44e34333f2699c613a379",
		FAESTAsuraVerify128s(&pkAs128s, kMsg33[:], &sAs128s))

	fillKAT(kSeed32[:], 0x86)
	fillKAT(kMsg33[:], 0x87)
	fillKAT(kOpt16[:], 0x88)
	pkAs128f, skAs128f := FAESTAsuraKeygen128f(&kSeed32)
	sAs128f := FAESTAsuraSign128f(&skAs128f, kMsg33[:], &kOpt16)
	checkKAT("FAEST-ASURA-128f", sAs128f[:],
		"272fe61f0e8a9455a38cdc12f83675bf39d6fa7685edbff8d5bfef398d28f426",
		"6a9d277e0be3c1c740dcafdb68404283536da541388db89ada3235a0267b6178",
		FAESTAsuraVerify128f(&pkAs128f, kMsg33[:], &sAs128f))

	fillKAT(kSeed64[:], 0x89)
	fillKAT(kMsg33[:], 0x8A)
	fillKAT(kOpt32[:], 0x8B)
	pkAs256s, skAs256s := FAESTAsuraKeygen256s(&kSeed64)
	sAs256s := FAESTAsuraSign256s(&skAs256s, kMsg33[:], &kOpt32)
	checkKAT("FAEST-ASURA-256s", sAs256s[:],
		"939c1e64e4cb24d6631fd0339aca094ef0008b5ec50de0bc32b06796cd0df3e5",
		"4351c8d959ea2b0ffa2b2f9f9623e006d665b43eb70cdcd52835f19533db41c9",
		FAESTAsuraVerify256s(&pkAs256s, kMsg33[:], &sAs256s))

	fillKAT(kSeed64[:], 0x8C)
	fillKAT(kMsg33[:], 0x8D)
	fillKAT(kOpt32[:], 0x8E)
	pkAs256f, skAs256f := FAESTAsuraKeygen256f(&kSeed64)
	sAs256f := FAESTAsuraSign256f(&skAs256f, kMsg33[:], &kOpt32)
	checkKAT("FAEST-ASURA-256f", sAs256f[:],
		"405da7430e7a7293dc7b5d263acd75f5cdc5e63aac266a8d605a6523d8afb6bc",
		"3e0ab10c65ea9e29620dec014e23eb534af8abc506a75c35d2e959c7f98f832b",
		FAESTAsuraVerify256f(&pkAs256f, kMsg33[:], &sAs256f))
}
