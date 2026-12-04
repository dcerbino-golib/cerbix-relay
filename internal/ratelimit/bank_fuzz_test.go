package ratelimit

import "testing"

func FuzzBankRationalLifecycle(f *testing.F) {
	f.Add([]byte{1, 8, 7, 5, 0, 9, 13, 21, 0})
	f.Fuzz(func(t *testing.T, p []byte) {
		if len(p) > 128 {
			p = p[:128]
		}
		checkRationalSequence(t, p)
		seed := int64(1)
		for _, v := range p {
			seed = seed*131 + int64(v)
		}
		checkIndependentDelayedRational(t, seed, 1)
	})
}
