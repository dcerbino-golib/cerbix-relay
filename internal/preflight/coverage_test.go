package preflight

import (
	"bytes"
	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Independent fixture assembly and delimiter counting, not witness/casesFor/need.
func oracleCases(k Kind, s Subtype) []RevisionCase {
	switch k {
	case Search:
		return []RevisionCase{Unspecified, UPnP10, UPnP11, UPnP20}
	case Response:
		return []RevisionCase{UPnP10, UPnP11, UPnP20}
	case Notify:
		switch s {
		case Alive:
			return []RevisionCase{UPnP10, UPnP11, UPnP20}
		case Byebye:
			return []RevisionCase{LegacyUnspecified, ModernUnspecified, UPnP10, UPnP11, UPnP20}
		case Update:
			return []RevisionCase{ModernUnspecified, UPnP11, UPnP20}
		}
	}
	return nil
}
func oracleWire(k Kind, s Subtype, r RevisionCase, target, url string) []byte {
	start := "NOTIFY * HTTP/1.1"
	lines := []string{}
	usn := "uuid:00000000-0000-0000-0000-000000000000::" + target
	if strings.HasPrefix(target, "uuid:") {
		usn = target
	}
	version := "1.0"
	if r == UPnP11 {
		version = "1.1"
	}
	if r == UPnP20 {
		version = "2.0"
	}
	agent := "a/0 UPnP/" + version + " a/0"
	switch k {
	case Search:
		start = "M-SEARCH * HTTP/1.1"
		lines = []string{"HOST:239.255.255.250:1900", "MAN:\"ssdp:discover\"", "MX:1", "ST:" + target}
		if r != Unspecified {
			lines = append(lines, "USER-AGENT:"+agent)
		}
		if r == UPnP20 {
			lines = append(lines, "CPFN.UPNP.ORG:A")
		}
	case Response:
		start = "HTTP/1.1 200 OK"
		lines = []string{"CACHE-CONTROL:max-age=0", "EXT:", "LOCATION:" + url, "SERVER:" + agent, "ST:" + target, "USN:" + usn}
		if r != UPnP10 {
			lines = append(lines, "BOOTID.UPNP.ORG:0")
		}
	case Notify:
		nts := "ssdp:alive"
		if s == Byebye {
			nts = "ssdp:byebye"
		}
		if s == Update {
			nts = "ssdp:update"
		}
		lines = []string{"HOST:239.255.255.250:1900", "NT:" + target, "NTS:" + nts, "USN:" + usn}
		if s != Byebye {
			lines = append(lines, "LOCATION:"+url)
		}
		if s == Alive {
			lines = append(lines, "CACHE-CONTROL:max-age=0")
		}
		if r == UPnP10 || r == UPnP11 || r == UPnP20 {
			lines = append(lines, "SERVER:"+agent)
		}
		if r == ModernUnspecified || r == UPnP11 || r == UPnP20 {
			lines = append(lines, "BOOTID.UPNP.ORG:0", "CONFIGID.UPNP.ORG:0")
		}
		if s == Update {
			lines = append(lines, "NEXTBOOTID.UPNP.ORG:1")
		}
	}
	return []byte(start + "\r\n" + strings.Join(lines, "\r\n") + "\r\n\r\n")
}
func wireNeed(raw []byte) Requirement {
	lines := bytes.Split(raw, []byte("\r\n"))
	l := 0
	sum := 0
	for _, line := range lines[:len(lines)-1] {
		l = max(l, len(line)+2)
		sum += len(line) + 2
	}
	return Requirement{uint16(sum), uint16(len(lines) - 3), uint16(l)}
}
func TestLiteralMinima(t *testing.T) {
	table := []struct {
		k       Kind
		s       Subtype
		r       RevisionCase
		b, h, l int
	}{{Search, 0, Unspecified, 90, 4, 27}, {Search, 0, UPnP10, 119, 5, 29}, {Search, 0, UPnP11, 119, 5, 29}, {Search, 0, UPnP20, 136, 6, 29}, {Response, 0, UPnP10, 186, 6, 64}, {Response, 0, UPnP11, 205, 7, 64}, {Response, 0, UPnP20, 205, 7, 64}, {Notify, Alive, UPnP10, 225, 7, 64}, {Notify, Alive, UPnP11, 265, 9, 64}, {Notify, Alive, UPnP20, 265, 9, 64}, {Notify, Byebye, LegacyUnspecified, 149, 4, 64}, {Notify, Byebye, ModernUnspecified, 189, 6, 64}, {Notify, Byebye, UPnP10, 174, 5, 64}, {Notify, Byebye, UPnP11, 214, 7, 64}, {Notify, Byebye, UPnP20, 214, 7, 64}, {Notify, Update, ModernUnspecified, 239, 8, 64}, {Notify, Update, UPnP11, 264, 9, 64}, {Notify, Update, UPnP20, 264, 9, 64}}
	for _, tt := range table {
		for _, uuid := range []bool{false, true} {
			target := "upnp:rootdevice"
			b, h, l := tt.b, tt.h, tt.l
			if tt.k == Search {
				target = "ssdp:all"
			}
			if uuid {
				target = "uuid:00000000-0000-0000-0000-000000000000"
				if tt.k == Search {
					b += 33
					l = 46
				} else {
					b += 9
					l = 47
				}
			}
			raw := oracleWire(tt.k, tt.s, tt.r, target, "http://192.0.2.1")
			want := Requirement{uint16(b), uint16(h), uint16(l)}
			if wireNeed(raw) != want {
				t.Fatal("literal minima", tt, wireNeed(raw), want)
			}
			for _, p := range []ssdp.Profile{ssdp.Strict, ssdp.LGThinQ} {
				r, e := buildWitness(tt.k, tt.s, tt.r, target, "http://192.0.2.1", p)
				if e != nil {
					t.Fatal(e)
				}
				actual := Requirement{r.b, r.h, r.other}
				if actual != want {
					t.Fatal("proof minima", actual, want)
				}
				lim := ssdp.Limits{DatagramBytes: b, Messages: 1, Headers: h, LineBytes: l}
				ms, e := ssdp.ParseDatagram(raw, lim)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = ssdp.ValidateMessage(ms[0], p, lim); e != nil {
					t.Fatal(e)
				}
				for f := 0; f < 3; f++ {
					low := lim
					switch f {
					case 0:
						low.DatagramBytes--
					case 1:
						low.Headers--
					case 2:
						low.LineBytes--
					}
					if _, e = ssdp.ParseDatagram(raw, low); e == nil {
						t.Fatal("minus one accepted")
					}
				}
			}
		}
	}
}
func documentConfig(t testing.TB) config.Config {
	c := searchConfig(t, []string{"upnp:rootdevice"})
	c.Interfaces.Client = config.Interface{Name: "client0", Address: netip.MustParseAddr("203.0.113.2"), Prefix: netip.MustParsePrefix("203.0.113.0/24"), Broadcast: netip.MustParseAddr("203.0.113.255")}
	c.Interfaces.Device = config.Interface{Name: "device0", Address: netip.MustParseAddr("192.0.2.2"), Prefix: netip.MustParsePrefix("192.0.2.0/24"), Broadcast: netip.MustParseAddr("192.0.2.255")}
	c.ClientSources = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	c.Devices[0].Address = netip.MustParseAddr("192.0.2.1")
	c.Devices[0].SSDP.Location = &config.LocationRule{Hosts: []netip.Addr{c.Devices[0].Address}, Schemes: []string{"http", "https"}, Ports: []uint16{80, 65535}}
	return c
}
func TestFactorizationIndependentEnumeration(t *testing.T) {
	long := "urn:" + strings.Repeat("a", 32) + ":service:" + strings.Repeat("A", 64) + ":2147483647"
	c := searchConfig(t, []string{"ssdp:all", "upnp:rootdevice", "uuid:00000000-0000-0000-0000-000000000000", long})
	s := c.Devices[0].SSDP
	s.NT = s.ST[1:]
	s.NTS = []string{"ssdp:update", "ssdp:alive", "ssdp:byebye"}
	s.Location.Schemes = []string{"https", "http"}
	s.Location.Ports = []uint16{65535, 80, 443, 1}
	for _, profile := range []config.Profile{config.Strict, config.LGThinQ} {
		c.Devices[0].SSDP.Profile = profile
		for _, lim := range []ssdp.Limits{{DatagramBytes: 8192, Messages: 8, Headers: 64, LineBytes: 1024}, {DatagramBytes: 400, Messages: 1, Headers: 7, LineBytes: 170}, {DatagramBytes: 200, Messages: 1, Headers: 6, LineBytes: 100}} {
			c.Limits.SSDPDatagramBytes = lim.DatagramBytes
			c.Limits.SSDPMessages = lim.Messages
			c.Limits.SSDPHeaders = lim.Headers
			c.Limits.SSDPLineBytes = lim.LineBytes
			a := mustAnalyze(t, c)
			for ci, cap := range a.Capabilities() {
				target := s.ST[cap.Index]
				if cap.Kind == Notify {
					target = s.NT[cap.Index]
				}
				for _, r := range oracleCases(cap.Kind, cap.Subtype) {
					refs := []EndpointDescriptor{{}}
					if cap.Kind == Response || cap.Kind == Notify && cap.Subtype != Byebye {
						refs = a.Endpoints(cap.Device)
					}
					for _, ep := range refs {
						url := ""
						if ep.Ref.Present {
							scheme := s.Location.Schemes[ep.Ref.SchemeIndex]
							port := s.Location.Ports[ep.Ref.PortIndex]
							url = scheme + "://" + c.Devices[0].Address.String()
							if !(scheme == "http" && port == 80 || scheme == "https" && port == 443) {
								url += ":" + strconv.Itoa(int(port))
							}
						}
						raw := oracleWire(cap.Kind, cap.Subtype, r, target, url)
						need := wireNeed(raw)
						want := int(need.B) <= lim.DatagramBytes && int(need.H) <= lim.Headers && int(need.L) <= lim.LineBytes
						actual, ok := a.CoverageAt(ci, r, ep.Ref)
						if !ok || actual.Need != need || actual.Fits != want {
							t.Fatal("joint oracle", ci, r, ep.Ref, actual, need, want)
						}
						ms, e := ssdp.ParseDatagram(raw, lim)
						if e == nil {
							_, e = ssdp.ValidateMessage(ms[0], ssdp.Strict, lim)
						}
						if (e == nil) != want {
							t.Fatal("independent wire acceptance")
						}
					}
				}
			}
		}
	}
}
func TestMarginalsAndAccessorQueries(t *testing.T) {
	c := documentConfig(t)
	c.Limits.SSDPDatagramBytes = 205
	c.Limits.SSDPHeaders = 7
	c.Limits.SSDPLineBytes = 64
	a := mustAnalyze(t, c)
	short := EndpointRef{true, 0, 0}
	long := EndpointRef{true, 1, 1}
	for _, tt := range []struct {
		r    RevisionCase
		e    EndpointRef
		b    int
		fits bool
	}{{UPnP10, short, 186, true}, {UPnP10, long, 193, true}, {UPnP11, short, 205, true}, {UPnP11, long, 212, false}} {
		v, ok := a.CoverageAt(1, tt.r, tt.e)
		if !ok || v.Fits != tt.fits || int(v.Need.B) != tt.b {
			t.Fatal(tt, v, ok)
		}
	}
	for _, q := range []struct {
		i int
		r RevisionCase
		e EndpointRef
	}{{-1, UPnP10, short}, {99, UPnP10, short}, {1, UPnP10, EndpointRef{}}, {1, UPnP10, EndpointRef{true, 9, 0}}, {1, Unspecified, short}, {0, Unspecified, short}, {0, Unspecified, EndpointRef{false, 1, 0}}, {0, RevisionCase(255), EndpointRef{}}} {
		if v, ok := a.CoverageAt(q.i, q.r, q.e); ok || v != (Coverage{}) {
			t.Fatal("query fallback")
		}
	}
	c.Limits.SSDPDatagramBytes = 186
	a = mustAnalyze(t, c)
	if !a.PassesGate() {
		t.Fatal("partial coverage blocked")
	}
	found := false
	for _, i := range a.Issues() {
		if i.Code == CoverageLimited && i.Capability == 1 {
			found = true
			if i.UncoveredEndpoints == 0 || i.UncoveredCells == 0 {
				t.Fatal("missing warning counts")
			}
		}
	}
	if !found {
		t.Fatal("no coverage warning")
	}
	eps := a.Endpoints(0)
	if len(eps) != 4 || eps[0].LengthDelta != 0 || eps[3].LengthDelta != 7 {
		t.Fatal("endpoint delta", eps)
	}
	c.Devices[0].SSDP.Location.Ports = []uint16{443, 80}
	c.Devices[0].SSDP.Location.Schemes = []string{"https"}
	a = mustAnalyze(t, c)
	if a.Endpoints(0)[0].LengthDelta != 0 {
		t.Fatal("HTTPS implicit")
	}
	if v, ok := (Assessment{}).CoverageAt(0, Unspecified, EndpointRef{}); ok || !reflect.DeepEqual(v, Coverage{}) {
		t.Fatal("zero coverage")
	}
}
func TestMaximumAndLayout(t *testing.T) {
	c := maximum(t)
	a := mustAnalyze(t, c)
	if !a.PassesGate() || len(a.caps) != 5184 || len(a.rows) != 18432 || len(a.endpoints) != 2048 || len(a.scopes) != 195 {
		t.Fatal("maximum", len(a.caps), len(a.rows), len(a.endpoints))
	}
	expanded := 0
	for _, cr := range a.caps {
		if cr.kind == Wake {
			expanded++
		} else if cr.location() {
			expanded += int(cr.rows) * int(a.devices[cr.device].epCount)
		} else {
			expanded += int(cr.rows)
		}
	}
	if expanded != 304192 {
		t.Fatal("expanded", expanded)
	}
	payload := 0
	for _, v := range []struct {
		name       string
		typ        reflect.Type
		n, ceiling int
	}{{"capability", reflect.TypeOf(capabilityRecord{}), len(a.caps), 32}, {"row", reflect.TypeOf(rowRecord{}), len(a.rows), 16}, {"endpoint", reflect.TypeOf(EndpointDescriptor{}), len(a.endpoints), 4}, {"scope", reflect.TypeOf(scope{}), len(a.scopes), 16}, {"issue", reflect.TypeOf(issueRecord{}), 7360, 32}, {"device", reflect.TypeOf(deviceRecord{}), len(a.devices), 32}} {
		size := int(v.typ.Size())
		if size > v.ceiling {
			t.Log("layout exceeds estimate", v.name, size, v.ceiling)
		}
		payload += size * v.n
		t.Logf("%s size=%d count=%d", v.name, size, v.n)
	}
	t.Logf("maximum JSON=%d numeric payload with conservative issue count=%d bytes", len(maximumJSON(t)), payload)
}

// Exercise the actual preflight at every exact joint boundary; parser-only
// boundaries and independently assembled bytes are covered separately above.
func TestPreflightJointBoundaries(t *testing.T) {
	for _, kind := range []Kind{Search, Response, Notify} {
		subs := []Subtype{NoSubtype}
		if kind == Notify {
			subs = []Subtype{Alive, Byebye, Update}
		}
		for _, sub := range subs {
			for _, rev := range oracleCases(kind, sub) {
				for _, profile := range []config.Profile{config.Strict, config.LGThinQ} {
					base := documentConfig(t)
					base.Devices[0].SSDP.Profile = profile
					target := "upnp:rootdevice"
					slot := 0
					if kind == Response {
						slot = 1
					}
					if kind == Notify {
						base.Devices[0].SSDP.ST = nil
						base.Devices[0].SSDP.NT = []string{target}
						nts := "ssdp:alive"
						if sub == Byebye {
							nts = "ssdp:byebye"
						}
						if sub == Update {
							nts = "ssdp:update"
						}
						base.Devices[0].SSDP.NTS = []string{nts}
					}
					ep := EndpointRef{}
					url := ""
					if kind == Response || kind == Notify && sub != Byebye {
						ep = EndpointRef{true, 0, 0}
						url = "http://192.0.2.1"
					}
					need := wireNeed(oracleWire(kind, sub, rev, target, url))
					for field := -1; field < 3; field++ {
						c := copyConfig(base)
						c.Limits.SSDPDatagramBytes = int(need.B)
						c.Limits.SSDPHeaders = int(need.H)
						c.Limits.SSDPLineBytes = int(need.L)
						switch field {
						case 0:
							c.Limits.SSDPDatagramBytes--
						case 1:
							c.Limits.SSDPHeaders--
						case 2:
							c.Limits.SSDPLineBytes--
						}
						a := mustAnalyze(t, c)
						v, ok := a.CoverageAt(slot, rev, ep)
						if !ok || v.Need != need || v.Fits != (field == -1) {
							t.Fatal("preflight boundary", kind, sub, rev, field, v, ok)
						}
					}
				}
			}
		}
	}
}
