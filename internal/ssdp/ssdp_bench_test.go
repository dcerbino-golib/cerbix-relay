package ssdp

import (
	"bytes"
	"testing"
)

var benchmarkMessages []Message
var benchmarkError error

func BenchmarkParseDatagram(b *testing.B) {
	response := synthetic("HTTP/1.1 200 OK", "ST: urn:example", "USN: uuid:synthetic", "LOCATION: http://192.0.2.10/device", "EXT:")
	for _, tt := range []struct {
		name string
		data []byte
	}{
		{"Search", synthetic("M-SEARCH * HTTP/1.1", "HOST: 239.255.255.250:1900", "MAN: \"ssdp:discover\"", "MX: 5", "ST: urn:example")},
		{"Notify", synthetic("NOTIFY * HTTP/1.1", "NT: urn:example", "NTS: ssdp:alive")},
		{"Response", response}, {"TwoResponses", bytes.Repeat(response, 2)}, {"EightResponses", bytes.Repeat(response, 8)},
		{"NearLimits", nearLimit()}, {"Malformed", synthetic("HTTP/1.1 200 OK", "ST: a", "st: a")},
		{"Oversize8193", make([]byte, 8193)}, {"Oversize1MiB", make([]byte, 1<<20)},
	} {
		b.Run(tt.name, func(b *testing.B) {
			b.ReportAllocs()
			l := DefaultLimits()
			for i := 0; i < b.N; i++ {
				benchmarkMessages, benchmarkError = ParseDatagram(tt.data, l)
			}
		})
	}
}
