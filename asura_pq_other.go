//go:build (!amd64 && !arm64) || purego

package areionpq

func dispatchExtractWitnessAsura256(c *[32]byte, w *[352]byte, m, key *[32]byte, tweak *[16]byte) {
	extractWitnessAsura256Software(c, w, m, key, tweak)
}
