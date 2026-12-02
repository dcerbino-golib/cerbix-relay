package preflight

import (
	"fmt"
	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// Public-result oracle: reconstruct scopes and budget predicates without the
// private gate, inventory constructor, summary, or config.Validate as truth.
func resultInvariant(t testing.TB, c config.Config, a Assessment) {
	t.Helper()
	caps := a.Capabilities()
	issues := a.Issues()
	failed, errs := 0, 0
	for _, cap := range caps {
		if !cap.Feasible {
			failed++
		}
		if cap.Device < 0 || cap.Device >= len(c.Devices) {
			t.Fatal("device index")
		}
	}
	for _, i := range issues {
		if i.Severity == Failure {
			errs++
		}
		if len(i.Path) > 128 || strings.Contains(i.Path, "PRIVATE") || strings.Contains(i.Path, "://") {
			t.Fatal("unsafe path")
		}
	}
	if errs != failed {
		t.Fatal("error cardinality")
	}
	want := Inert
	if len(caps) > 0 {
		want = Feasible
		if failed == len(caps) {
			want = Impossible
		} else if failed > 0 {
			want = Partial
		}
	}
	if a.State() != want || a.PassesGate() != (want == Inert || want == Feasible) {
		t.Fatal("independent state/gate")
	}
	for d := range c.Devices {
		for _, p := range []Protocol{SSDP, WoL} {
			n, f := 0, 0
			for _, cap := range caps {
				proto := SSDP
				if cap.Kind == Wake {
					proto = WoL
				}
				if cap.Device == d && proto == p {
					n++
					if !cap.Feasible {
						f++
					}
				}
			}
			want := Inert
			if n > 0 {
				want = Feasible
				if f == n {
					want = Impossible
				} else if f > 0 {
					want = Partial
				}
			}
			if a.DeviceProtocolState(d, p) != want {
				t.Fatal("scope oracle")
			}
		}
	}
	for ci, cap := range caps {
		if cap.Kind == Wake {
			continue
		}
		refs := []EndpointDescriptor{{}}
		if cap.Kind == Response || cap.Kind == Notify && cap.Subtype != Byebye {
			refs = a.Endpoints(cap.Device)
		}
		any := false
		for _, r := range cap.Cases {
			for _, ep := range refs {
				v, ok := a.CoverageAt(ci, r, ep.Ref)
				if !ok {
					t.Fatal("missing applicable query")
				}
				fits := int(v.Need.B) <= c.Limits.SSDPDatagramBytes && int(v.Need.H) <= c.Limits.SSDPHeaders && int(v.Need.L) <= c.Limits.SSDPLineBytes
				if cap.Kind == Response {
					fits = fits && int(v.Need.B) <= c.Limits.ResponseBytesPerRequest
				}
				if v.Fits != fits {
					t.Fatal("budget oracle")
				}
				any = any || fits
			}
		}
		if any != cap.WireFeasible {
			t.Fatal("wire existence")
		}
	}
	before := copyAssessment(a)
	if len(caps) > 0 {
		caps[0].Device = 99
		if len(caps[0].Cases) > 0 {
			caps[0].Cases[0] = 255
		}
	}
	if len(issues) > 0 {
		issues[0].Path = "changed"
	}
	ep := a.Endpoints(0)
	if len(ep) > 0 {
		ep[0].Ref.PortIndex = 255
	}
	if !reflect.DeepEqual(before, a) {
		t.Fatal("accessor ownership")
	}
}
func stableAnalyze(t testing.TB, c config.Config) (Assessment, error) {
	t.Helper()
	before := copyConfig(c)
	a, e := Analyze(c)
	b, e2 := Analyze(c)
	if !reflect.DeepEqual(a, b) || fmt.Sprint(e) != fmt.Sprint(e2) || !reflect.DeepEqual(c, before) {
		t.Fatal("determinism/input ownership")
	}
	if e != nil {
		err, ok := e.(Error)
		if !ok || err.Code == Internal || !reflect.DeepEqual(a, Assessment{}) || len(err.Path) > 128 {
			t.Fatal("unexpected/partial error", e)
		}
	} else {
		resultInvariant(t, c, a)
	}
	return a, e
}
func FuzzAnalyzeDirect(f *testing.F) {
	base := example(f)
	for i := byte(0); i < 16; i++ {
		f.Add(i, uint64(i), "synthetic")
	}
	f.Add(byte(2), ^uint64(0), "\xff\x00PRIVATE")
	f.Fuzz(func(t *testing.T, selector byte, n uint64, text string) {
		c := copyConfig(base)
		switch selector % 8 {
		case 0:
			c.SchemaVersion = int(n % 4)
		case 1:
			c.Limits.SSDPDatagramBytes = int(n % 9000)
			c.Limits.SSDPLineBytes = max(1, min(1024, c.Limits.SSDPDatagramBytes))
		case 2:
			c.Devices[0].SSDP.ST = []string{text[:min(len(text), 256)]}
		case 3:
			c.Devices[0].Address = netip.Addr{}
		case 4:
			c.SSDP.MXMaxSeconds = 1 + int(n%5)
			c.SSDP.PendingTTL = base.SSDP.PendingTTL
		case 5:
			c.Devices[0].SSDP.Location.Ports = []uint16{uint16(n)}
		case 6:
			c.SSDP.Enabled = selector&8 != 0
			c.WoL.Enabled = selector&16 != 0
		case 7:
			c.Devices[0].SSDP.NT = []string{"ssdp:all"}
			c.Devices[0].SSDP.NTS = []string{"ssdp:byebye"}
		}
		stableAnalyze(t, c)
	})
}
func generatedFeasible(base config.Config, selector byte, n uint64) config.Config {
	c := copyConfig(base)
	seed := c.Devices[0]
	c.Devices = nil
	c.SSDP.Enabled = selector&1 != 0
	c.WoL.Enabled = selector&2 != 0
	for i := 0; i < 1+int(n%3); i++ {
		d := copyConfig(config.Config{Devices: []config.Device{seed}}).Devices[0]
		d.ID = fmt.Sprintf("synthetic-%d", i)
		d.Address = netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + i)})
		d.SSDP.Location.Hosts = []netip.Addr{d.Address}
		d.WoL.MAC = wol.MAC{2, 0, 0, 0, 0, byte(i + 1)}
		target := fmt.Sprintf("urn:synthetic:service:Example%d:1", n%1000)
		d.SSDP.ST = []string{target}
		if selector&4 != 0 {
			d.SSDP.ST = append(d.SSDP.ST, "ssdp:all")
		}
		d.SSDP.NT = []string{target}
		d.SSDP.NTS = []string{"ssdp:alive", "ssdp:byebye", "ssdp:update"}
		if selector&8 != 0 {
			d.SSDP.Profile = config.Strict
		}
		c.Devices = append(c.Devices, d)
	}
	return c
}
func FuzzFeasibleAndNegative(f *testing.F) {
	base := example(f)
	for _, mode := range []byte{0, 32, 64, 96} {
		for i := byte(0); i < 16; i++ {
			f.Add(mode|i, uint64(i*7))
		}
	}
	f.Fuzz(func(t *testing.T, selector byte, n uint64) {
		c := generatedFeasible(base, selector, n)
		negative := selector&96 != 0
		if negative {
			c.SSDP.Enabled = true
			switch selector & 96 {
			case 32:
				c.Devices[0].SSDP.ST = []string{"not-a-target"}
			case 64:
				c.Devices[0].SSDP.ST = []string{"ssdp:all"}
			case 96:
				c.Limits.SSDPDatagramBytes = 1
				c.Limits.SSDPLineBytes = 1
			}
		}
		a, e := stableAnalyze(t, c)
		if e != nil || a.PassesGate() == negative {
			t.Fatal("constructed outcome", negative, e)
		}
		if !negative {
			want := Inert
			if c.SSDP.Enabled || c.WoL.Enabled {
				want = Feasible
			}
			if a.State() != want {
				t.Fatal("positive generator state")
			}
		}
	})
}
func FuzzCoverageQueries(f *testing.F) {
	base := documentConfig(f)
	for _, r := range []byte{0, 1, 2, 3, 4, 5, 6, 255} {
		for _, ep := range []byte{0, 1, 16, 17, 255} {
			f.Add(byte(1), r, ep, uint64(205))
		}
	}
	f.Add(byte(0), byte(Unspecified), byte(255), uint64(186))
	f.Fuzz(func(t *testing.T, ci, rc, encoded byte, n uint64) {
		c := copyConfig(base)
		c.Limits.SSDPDatagramBytes = 180 + int(n%100)
		c.Limits.SSDPHeaders = 4 + int(n%7)
		c.Limits.SSDPLineBytes = 47 + int(n%44)
		a, e := stableAnalyze(t, c)
		if e != nil {
			t.Fatal(e)
		}
		ref := EndpointRef{}
		if encoded != 255 {
			ref = EndpointRef{true, encoded / 16, encoded % 16}
		}
		r := RevisionCase(rc)
		v, ok := a.CoverageAt(int(ci), r, ref)
		kind := Search
		if ci == 1 {
			kind = Response
		}
		valid := ci <= 1
		found := false
		for _, known := range oracleCases(kind, 0) {
			found = found || known == r
		}
		valid = valid && found
		if ci == 0 {
			valid = valid && ref == (EndpointRef{})
		} else {
			valid = valid && ref.Present && ref.SchemeIndex < 2 && ref.PortIndex < 2
		}
		if ok != valid {
			t.Fatal("query applicability")
		}
		if !valid {
			if v != (Coverage{}) {
				t.Fatal("partial query")
			}
			return
		}
		url := ""
		if ref.Present {
			scheme := []string{"http", "https"}[ref.SchemeIndex]
			port := []uint16{80, 65535}[ref.PortIndex]
			url = scheme + "://192.0.2.1"
			if !(scheme == "http" && port == 80) {
				url += fmt.Sprintf(":%d", port)
			}
		}
		need := wireNeed(oracleWire(kind, 0, r, "upnp:rootdevice", url))
		fits := int(need.B) <= c.Limits.SSDPDatagramBytes && int(need.H) <= c.Limits.SSDPHeaders && int(need.L) <= c.Limits.SSDPLineBytes
		if v.Need != need || v.Fits != fits {
			t.Fatal("independent query oracle")
		}
	})
}
