package preflight

import (
	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
	"testing"
)

func TestMappingCrossPackage(t *testing.T) {
	c := minimal(t)
	got, e := MapSSDPLimits(c.Limits)
	literal := ssdp.Limits{DatagramBytes: 8192, Messages: 8, Headers: 64, LineBytes: 1024}
	if e != nil || got != literal || ssdp.DefaultLimits() != literal {
		t.Fatal("default drift")
	}
	for field, maximum := range []int{8192, 8, 64, 1024} {
		for _, n := range []int{-1, 0, 1, maximum - 1, maximum, maximum + 1, int(^uint(0) >> 1)} {
			l := c.Limits
			switch field {
			case 0:
				l.SSDPDatagramBytes = n
				l.SSDPLineBytes = 1
			case 1:
				l.SSDPMessages = n
			case 2:
				l.SSDPHeaders = n
			case 3:
				l.SSDPLineBytes = n
			}
			_, e := MapSSDPLimits(l)
			want := n >= 1 && n <= maximum
			if (e == nil) != want {
				t.Fatal(field, n, e)
			}
			formal := c
			formal.Limits = l
			if (config.Validate(formal) == nil) != want {
				t.Fatal("config/ssdp range drift", field, n)
			}
		}
	}
	l := c.Limits
	l.SSDPDatagramBytes = 1234
	l.SSDPMessages = 3
	l.SSDPHeaders = 17
	l.SSDPLineBytes = 321
	want := ssdp.Limits{DatagramBytes: 1234, Messages: 3, Headers: 17, LineBytes: 321}
	if got, e = MapSSDPLimits(l); e != nil || got != want {
		t.Fatal("mapping permutation")
	}
	l.SSDPDatagramBytes = 1
	l.SSDPLineBytes = 2
	if _, e = MapSSDPLimits(l); e != (Error{Mapping, "$.limits.ssdp_line_bytes"}) {
		t.Fatal(e)
	}
	for _, tt := range []struct {
		p    config.Profile
		want ssdp.Profile
	}{{config.Strict, ssdp.Strict}, {config.LGThinQ, ssdp.LGThinQ}} {
		p, e := mapProfile(tt.p)
		if e != nil || p != tt.want {
			t.Fatal("profile mapping")
		}
	}
	if p, e := mapProfile("unknown"); p != 0 || e == nil {
		t.Fatal("profile fallback")
	}
	if (Error{Code: Code(255), Path: "$"}).Error() != "preflight: unknown at $" {
		t.Fatal("unknown code")
	}
}
