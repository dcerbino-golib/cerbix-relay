package preflight

import (
	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"runtime"
	"testing"
)

func BenchmarkAnalyze(b *testing.B) {
	bad := searchConfig(b, []string{"bad"})
	multi := generatedFeasible(example(b), 3, 2)
	for _, tt := range []struct {
		name string
		c    config.Config
	}{{"Inert", minimal(b)}, {"Example", example(b)}, {"MultiDevice", multi}, {"Maximum", maximum(b)}, {"Impossible", bad}} {
		b.Run(tt.name, func(b *testing.B) {
			b.ReportAllocs()
			var a Assessment
			var e error
			for i := 0; i < b.N; i++ {
				a, e = Analyze(tt.c)
			}
			if e != nil {
				b.Fatal(e)
			}
			runtime.KeepAlive(a)
		})
	}
}
func BenchmarkAssessment(b *testing.B) {
	c := documentConfig(b)
	c.Limits.SSDPDatagramBytes = 205
	c.Limits.SSDPLineBytes = 64
	a := mustAnalyze(b, c)
	max := mustAnalyze(b, maximum(b))
	b.Run("CoverageAt", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			v, ok := a.CoverageAt(1, UPnP11, EndpointRef{true, 0, 0})
			if !ok || !v.Fits {
				b.Fatal("query")
			}
		}
	})
	for _, tt := range []struct {
		name string
		a    Assessment
	}{{"PassesGate", a}, {"PassesGateMaximum", max}} {
		b.Run(tt.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if !tt.a.PassesGate() {
					b.Fatal("gate")
				}
			}
		})
	}
	b.Run("CapabilitiesCopy", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			runtime.KeepAlive(a.Capabilities())
		}
	})
	b.Run("IssuesCopy", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			runtime.KeepAlive(a.Issues())
		}
	})
	b.Run("EndpointsCopy", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			runtime.KeepAlive(a.Endpoints(0))
		}
	})
}
