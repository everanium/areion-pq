//go:build arm64 && !purego

package areionpq

//go:noescape
func asura256ExtractWitnessAsm(c *[32]byte, w *[352]byte, m, key *[32]byte, tweak *[16]byte)

func dispatchExtractWitnessAsura256(c *[32]byte, w *[352]byte, m, key *[32]byte, tweak *[16]byte) {
	if TierCode() != TierPureGo {
		asura256ExtractWitnessAsm(c, w, m, key, tweak)
		return
	}
	extractWitnessAsura256Software(c, w, m, key, tweak)
}
