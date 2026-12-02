package ssdp

import (
	"strings"
	"testing"
)

var benchmarkSemantic SemanticMessage
var benchmarkLocation Location

func semanticNearLimit() Message {
	m := semanticFixture(Response, 0, UPnP11)
	remaining := MaxDatagramBytes - len(m.StartLine) - 4
	for _, h := range m.Headers {
		remaining -= len(h.Name) + len(h.Value) + 3
	}
	for len(m.Headers) < 64 {
		left := 64 - len(m.Headers)
		line := remaining / left
		m.Headers = append(m.Headers, Header{"X", strings.Repeat("x", line-4)})
		remaining -= line
	}
	return m
}
func BenchmarkValidateMessage(b *testing.B) {
	for _, tt := range []struct {
		name string
		m    Message
	}{
		{"Search", semanticFixture(Search, 0, UPnP20)},
		{"Response", semanticFixture(Response, 0, UPnP11)},
		{"Update", semanticFixture(Notify, Update, UPnP11)},
		{"NearLimits", semanticNearLimit()},
		{"InvalidClaim", setSemantic(semanticFixture(Search, 0, Unspecified), "USER-AGENT", "os/1 UPnP/bad app/1")},
		{"Oversize", setSemantic(semanticFixture(Search, 0, Unspecified), "X", strings.Repeat("x", 1<<20))},
	} {
		b.Run(tt.name, func(b *testing.B) {
			b.ReportAllocs()
			l := DefaultLimits()
			_, err := ValidateMessage(tt.m, Strict, l)
			wantValid := tt.name != "InvalidClaim" && tt.name != "Oversize"
			if (err == nil) != wantValid {
				b.Fatal("benchmark fixture has unexpected validity")
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchmarkSemantic, benchmarkError = ValidateMessage(tt.m, Strict, l)
			}
		})
	}
}
func BenchmarkLocation(b *testing.B) {
	const prefix = "http://192.0.2.10/"
	for _, tt := range []struct{ name, raw string }{{"Valid", semanticURL}, {"NearLimit", prefix + strings.Repeat("a", MaxLineBytes-len(prefix))}, {"Invalid", "http://192.0.2.10/%2e"}, {"Oversize", strings.Repeat("x", 1<<20)}} {
		b.Run(tt.name, func(b *testing.B) {
			b.ReportAllocs()
			_, err := ParseLocation(tt.raw)
			wantValid := tt.name == "Valid" || tt.name == "NearLimit"
			if (err == nil) != wantValid {
				b.Fatal("benchmark fixture has unexpected validity")
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchmarkLocation, benchmarkError = ParseLocation(tt.raw)
			}
		})
	}
	b.Run("Match", func(b *testing.B) {
		l, _ := ParseLocation(semanticURL)
		r := syntheticLocationRule()
		if err := MatchLocation(l, r); err != nil {
			b.Fatal("benchmark rule has unexpected validity")
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			benchmarkError = MatchLocation(l, r)
		}
	})
}
