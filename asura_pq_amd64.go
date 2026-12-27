//go:build amd64 && !purego

package areionpq

//go:noescape
func asura256ExtractWitnessAsm(c *[32]byte, w *[352]byte, m, key *[32]byte, tweak *[16]byte)

//go:noescape
func asura256ExtractWitnessVexAsm(c *[32]byte, w *[352]byte, m, key *[32]byte, tweak *[16]byte)

func dispatchExtractWitnessAsura256(c *[32]byte, w *[352]byte, m, key *[32]byte, tweak *[16]byte) {
	tier := TierCode()
	if tier >= TierVEX {
		asura256ExtractWitnessVexAsm(c, w, m, key, tweak)
		return
	}
	if tier >= TierAESNI {
		asura256ExtractWitnessAsm(c, w, m, key, tweak)
		return
	}
	extractWitnessAsura256Software(c, w, m, key, tweak)
}
