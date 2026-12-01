package wol_test

import (
	"testing"

	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

var (
	benchmarkPacket wol.Packet
	benchmarkData   [102]byte
	benchmarkError  error
)

func BenchmarkParse(b *testing.B) {
	badPrefix := fixture(syntheticMAC, false)
	badPrefix[0] = 0
	badRepetition := fixture(syntheticMAC, false)
	badRepetition[12] ^= 0x10
	badSuffix := fixture(syntheticMAC, true)
	badSuffix[112] ^= 1
	for _, tt := range []struct {
		name string
		data []byte
	}{
		{"Standard", fixture(syntheticMAC, false)},
		{"ThinQ", fixture(syntheticMAC, true)},
		{"InvalidLength", make([]byte, 103)},
		{"InvalidLargeLength", make([]byte, 1<<20)},
		{"InvalidPrefix", badPrefix},
		{"InvalidRepetition", badRepetition},
		{"InvalidSuffix", badSuffix},
	} {
		b.Run(tt.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				benchmarkPacket, benchmarkError = wol.Parse(tt.data)
			}
		})
	}
}

func BenchmarkBuildStandard(b *testing.B) {
	for _, tt := range []struct {
		name string
		mac  wol.MAC
	}{
		{"Valid", syntheticMAC},
		{"Invalid", wol.MAC{}},
	} {
		b.Run(tt.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				benchmarkData, benchmarkError = wol.BuildStandard(tt.mac)
			}
		})
	}
}
