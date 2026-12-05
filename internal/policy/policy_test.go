package policy

import (
	"bytes"
	"math"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/preflight"
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

const root = "upnp:rootdevice"
const typeA = "urn:example-org:device:Screen:1"
const typeB = "urn:example-org:service:Control:1"
const uid = "uuid:00112233-4455-6677-8899-aabbccddeeff"

func fixture(t testing.TB) config.Config {
	t.Helper()
	data, err := os.ReadFile("../../configs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	c.Devices[0].SSDP.ST = []string{root, "ssdp:all", typeA}
	c.Devices[0].SSDP.NT = []string{root, typeA}
	c.Devices[0].SSDP.NTS = []string{"ssdp:alive", "ssdp:byebye", "ssdp:update"}
	c.Devices[0].SSDP.Location = &config.LocationRule{Hosts: []netip.Addr{netip.MustParseAddr("198.51.100.10")}, Schemes: []string{"http", "https"}, Ports: []uint16{80, 443}}
	c.Devices = append(c.Devices, config.Device{ID: "second", Address: netip.MustParseAddr("198.51.100.11"), SSDP: &config.DeviceSSDP{Profile: config.Strict, ST: []string{typeB}, NT: []string{typeB}, NTS: []string{"ssdp:byebye"}, Location: &config.LocationRule{Hosts: []netip.Addr{netip.MustParseAddr("198.51.100.11")}, Schemes: []string{"http"}, Ports: []uint16{80}}}, WoL: &config.DeviceWoL{MAC: wol.MAC{2, 0, 0, 0, 0, 17}}})
	return c
}
func compile(t testing.TB, c config.Config) Plan {
	t.Helper()
	p, e := Compile(c)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func search(target string) []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + target + "\r\n\r\n")
}
func response(target, host string) []byte {
	return []byte("HTTP/1.1 200 OK\r\nST: " + target + "\r\nUSN: " + uid + "::" + target + "\r\nLOCATION: http://" + host + "/desc\r\nCACHE-CONTROL: max-age=60\r\nSERVER: Test/1 UPnP/1.0 Screen/1\r\nEXT:\r\n\r\n")
}
func notify(sub string) []byte {
	tail := ""
	if sub == "ssdp:alive" {
		tail = "LOCATION: http://198.51.100.10/desc\r\nSERVER: Test/1 UPnP/1.0 Screen/1\r\nCACHE-CONTROL: max-age=60\r\n"
	}
	if sub == "ssdp:update" {
		tail = "LOCATION: http://198.51.100.10/desc\r\nBOOTID.UPNP.ORG: 1\r\nCONFIGID.UPNP.ORG: 2\r\nNEXTBOOTID.UPNP.ORG: 3\r\n"
	}
	return []byte("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: " + root + "\r\nNTS: " + sub + "\r\nUSN: " + uid + "::" + root + "\r\n" + tail + "\r\n")
}
func meta(c config.Config, role Role, n int) Metadata {
	m := Metadata{Role: role, DatagramBytes: n, Origin: NonLocal, Truncation: Complete, Route: DeviceToClient, Side: DeviceSide, Interface: c.Interfaces.Device.Name, Source: netip.MustParseAddrPort("198.51.100.10:54321"), Destination: multicast}
	if role == SearchIngress || role == WakeIngress {
		m.Route = ClientToDevice
		m.Side = ClientSide
		m.Interface = c.Interfaces.Client.Name
		m.Source = netip.MustParseAddrPort("192.0.2.10:50000")
	}
	if role == QueryIngress {
		m.Destination = netip.AddrPortFrom(c.Interfaces.Device.Address, c.SSDP.QueryPort)
	}
	if role == WakeIngress {
		m.Destination = netip.AddrPortFrom(c.Interfaces.Client.Broadcast, 9)
	}
	return m
}
func eligible(t testing.TB, p Plan, c config.Config, role Role, data []byte) []Candidate {
	t.Helper()
	e, err := p.EvaluateSSDP(meta(c, role, len(data)), data)
	if err != nil {
		t.Fatal(err)
	}
	return e.Candidates()
}
func TestCompileGateAndOwnership(t *testing.T) {
	inert, err := config.Decode(strings.NewReader(`{"schema_version":1}`))
	if err != nil {
		t.Fatal(err)
	}
	p, err := Compile(inert)
	if err != nil || len(p.Devices()) != 0 {
		t.Fatal(p, err)
	}
	for _, kind := range []string{"invalid", "partial", "impossible"} {
		t.Run(kind, func(t *testing.T) {
			c := fixture(t)
			switch kind {
			case "invalid":
				c.SchemaVersion = 9
			case "partial":
				c.Devices[0].SSDP.ST = []string{"ssdp:all"}
			case "impossible":
				c.Devices[0].SSDP.ST = []string{"ssdp:all"}
				c.Devices = c.Devices[:1]
				c.WoL.Enabled = false
				c.Devices[0].SSDP.NT = nil
				c.Devices[0].SSDP.NTS = nil
			}
			a, _ := preflight.Analyze(c)
			if kind == "partial" && a.State() != preflight.Partial {
				t.Fatal(a.State())
			}
			if kind == "impossible" && a.State() != preflight.Impossible {
				t.Fatal(a.State())
			}
			bad, e := Compile(c)
			if e == nil || bad.state != nil {
				t.Fatal("gate passed")
			}
		})
	}
	c := fixture(t)
	p = compile(t, c)
	other := compile(t, c)
	refs := p.Devices()
	refs[0] = DeviceRef{}
	if !p.Owns(p.Devices()[0]) || other.Owns(p.Devices()[0]) || p.Owns(DeviceRef{}) {
		t.Fatal("reference domain")
	}
	// Mutate every pointer/slice that carries selectors, MACs or route identity.
	original := fixture(t)
	c.Interfaces.Client.Name = "changed"
	c.ClientSources[0] = netip.MustParsePrefix("203.0.113.0/24")
	c.Devices[0].Address = netip.MustParseAddr("198.51.100.99")
	c.Devices[0].SSDP.ST[0] = "wrong"
	c.Devices[0].SSDP.NT[0] = "wrong"
	c.Devices[0].SSDP.NTS[0] = "wrong"
	c.Devices[0].SSDP.Location.Hosts[0] = c.Devices[0].Address
	c.Devices[0].SSDP.Location.Schemes[0] = "bad"
	c.Devices[0].SSDP.Location.Ports[0] = 7
	c.Devices[0].WoL.MAC[5] = 99
	if len(eligible(t, p, original, SearchIngress, search(root))) != 1 || len(eligible(t, p, original, QueryIngress, response(root, "198.51.100.10"))) != 1 || len(eligible(t, p, original, NotifyIngress, notify("ssdp:alive"))) != 1 {
		t.Fatal("config alias")
	}
	data, _ := wol.BuildStandard(original.Devices[0].WoL.MAC)
	w, e := p.EvaluateWoL(meta(original, WakeIngress, len(data)), data[:])
	if e != nil {
		t.Fatal(e)
	}
	if _, e = other.PrepareWoL(w); e == nil {
		t.Fatal("foreign wake accepted")
	}
	a := eligible(t, p, original, SearchIngress, search(root))[0]
	if _, e = other.PrepareSSDP(a); e == nil {
		t.Fatal("foreign candidate accepted")
	}
}
func TestMetadataDeny(t *testing.T) {
	c := fixture(t)
	p := compile(t, c)
	data := search(root)
	base := meta(c, SearchIngress, len(data))
	tests := []struct {
		name   string
		change func(*Metadata)
	}{
		{"zero", func(m *Metadata) { *m = Metadata{} }}, {"route", func(m *Metadata) { m.Route = DeviceToClient }}, {"role", func(m *Metadata) { m.Role = 0 }}, {"side", func(m *Metadata) { m.Side = DeviceSide }}, {"interface", func(m *Metadata) { m.Interface = "other" }}, {"length", func(m *Metadata) { m.DatagramBytes++ }}, {"negative", func(m *Metadata) { m.DatagramBytes = -1 }}, {"overflow", func(m *Metadata) { m.DatagramBytes = math.MaxInt }}, {"truncated", func(m *Metadata) { m.Truncation = Truncated }}, {"unknown-trunc", func(m *Metadata) { m.Truncation = UnknownTruncation }}, {"local", func(m *Metadata) { m.Origin = Local }}, {"unknown", func(m *Metadata) { m.Origin = UnknownOrigin }}, {"own-ip", func(m *Metadata) { m.Source = netip.AddrPortFrom(c.Interfaces.Client.Address, 99) }}, {"device-own-ip", func(m *Metadata) { m.Source = netip.AddrPortFrom(c.Interfaces.Device.Address, 99) }}, {"port0", func(m *Metadata) { m.Source = netip.MustParseAddrPort("192.0.2.10:0") }}, {"broadcast", func(m *Metadata) { m.Source = netip.MustParseAddrPort("192.0.2.255:9") }}, {"network", func(m *Metadata) { m.Source = netip.MustParseAddrPort("192.0.2.0:9") }}, {"outside", func(m *Metadata) { m.Source = netip.MustParseAddrPort("203.0.113.1:99") }}, {"mapped", func(m *Metadata) { m.Source = netip.MustParseAddrPort("[::ffff:192.0.2.10]:99") }}, {"wrong-dst", func(m *Metadata) { m.Destination = netip.MustParseAddrPort("255.255.255.255:1900") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := base
			tt.change(&m)
			e, err := p.EvaluateSSDP(m, data)
			if err == nil || len(e.Candidates()) != 0 {
				t.Fatal("metadata passed")
			}
		})
	}
	c.ClientSources = []netip.Prefix{netip.MustParsePrefix("192.0.2.20/32")}
	p = compile(t, c)
	if _, err := p.EvaluateSSDP(base, data); err == nil {
		t.Fatal("source outside allowlist")
	}
}
func TestConjunctionAndTargets(t *testing.T) {
	c := fixture(t)
	p := compile(t, c)
	for _, target := range []string{root, "ssdp:all", typeA, typeB} {
		if len(eligible(t, p, c, SearchIngress, search(target))) != 1 {
			t.Fatal(target)
		}
	}
	for _, target := range []string{"upnp:RootDevice", "uuid:00112233-4455-6677-8899-aabbccddeeff", "urn:example-org:device:Screen:2"} {
		if len(eligible(t, p, c, SearchIngress, search(target))) != 0 {
			t.Fatal(target)
		}
	}
	for _, host := range []string{"198.51.100.11", "198.51.100.10:7"} {
		if len(eligible(t, p, c, QueryIngress, response(root, host))) != 0 {
			t.Fatal("cross URL")
		}
	}
	if len(eligible(t, p, c, QueryIngress, response(typeB, "198.51.100.10"))) != 0 {
		t.Fatal("cross ST")
	}
	data := response(root, "198.51.100.10")
	m := meta(c, QueryIngress, len(data))
	m.Source = netip.MustParseAddrPort("198.51.100.99:4567")
	e, err := p.EvaluateSSDP(m, data)
	if err != nil || len(e.Candidates()) != 0 || e.Issues()[0].Code != DeviceDenied {
		t.Fatal(e, err)
	}
	a := eligible(t, p, c, SearchIngress, search("ssdp:all"))[0]
	r := eligible(t, p, c, QueryIngress, data)[0]
	if !p.SearchMatchesResponse(a, r) || p.SearchMatchesResponse(r, a) {
		t.Fatal("static match")
	}
	s := eligible(t, p, c, SearchIngress, search(typeA))[0]
	if p.SearchMatchesResponse(s, r) {
		t.Fatal("different concrete ST")
	}
	other := compile(t, c)
	if other.SearchMatchesResponse(a, r) {
		t.Fatal("foreign match")
	}
	// Semantic MX validity is separate from the configured runtime maximum.
	c.SSDP.MXMaxSeconds = 1
	p = compile(t, c)
	if len(eligible(t, p, c, SearchIngress, search(root))) != 0 {
		t.Fatal("MX limit")
	}
}
func TestDisabledAndDirections(t *testing.T) {
	c := fixture(t)
	c.SSDP.Enabled = false
	p := compile(t, c)
	if _, e := p.EvaluateSSDP(meta(c, SearchIngress, len(search(root))), search(root)); e == nil {
		t.Fatal("disabled")
	}
	c = fixture(t)
	c.Devices[0].SSDP = nil
	c.Devices[1].SSDP = nil
	c.Directions = config.Directions{Wake: config.ClientToDevice}
	p = compile(t, c)
	if len(eligible(t, p, c, SearchIngress, search(root))) != 0 {
		t.Fatal("no selectors")
	}
	c = fixture(t)
	c.Directions.Notify = ""
	if _, e := Compile(c); e == nil {
		t.Fatal("missing direction")
	}
	c = fixture(t)
	c.Directions.Wake = config.DeviceToClient
	if _, e := Compile(c); e == nil {
		t.Fatal("wrong direction")
	}
	c = fixture(t)
	c.Devices[0].SSDP.ST = nil
	c.Devices[1].SSDP.ST = nil
	c.Directions.Search = ""
	c.Directions.Response = ""
	p = compile(t, c)
	if len(eligible(t, p, c, SearchIngress, search(root))) != 0 {
		t.Fatal("directionless search")
	}
	c = fixture(t)
	c.Devices[0].SSDP.NT = nil
	c.Devices[1].SSDP.NT = nil
	c.Directions.Notify = ""
	p = compile(t, c)
	if len(eligible(t, p, c, NotifyIngress, notify("ssdp:byebye"))) != 0 {
		t.Fatal("directionless notify")
	}
}
func TestWoL(t *testing.T) {
	c := fixture(t)
	p := compile(t, c)
	standard, _ := wol.BuildStandard(c.Devices[0].WoL.MAC)
	thin := append(append([]byte(nil), standard[:]...), []byte{0, 0, 0, 0, 0, 0, 'T', 'H', 'I', 'N', 'Q'}...)
	for _, data := range [][]byte{standard[:], thin} {
		w, e := p.EvaluateWoL(meta(c, WakeIngress, len(data)), data)
		if e != nil {
			t.Fatal(e)
		}
		out, e := p.PrepareWoL(w)
		if e != nil || out.Payload() != standard {
			t.Fatal(e)
		}
		ep := out.Endpoint()
		if !ep.EphemeralSource || ep.SourcePort != 0 || ep.SourceIP != c.Interfaces.Device.Address || ep.Destination != netip.AddrPortFrom(c.Interfaces.Device.Broadcast, 9) || out.Cost() != (Cost{1, 1, 102}) {
			t.Fatal(ep)
		}
		copy := out.Payload()
		copy[0] = 0
		if out.Payload()[0] != 255 {
			t.Fatal("alias")
		}
	}
	unknown, _ := wol.BuildStandard(wol.MAC{2, 1, 2, 3, 4, 5})
	if _, e := p.EvaluateWoL(meta(c, WakeIngress, 102), unknown[:]); e == nil {
		t.Fatal("unknown MAC")
	}
	if _, e := p.EvaluateWoL(meta(c, SearchIngress, 102), standard[:]); e == nil {
		t.Fatal("wrong role")
	}
	if _, e := p.EvaluateWoL(meta(c, WakeIngress, 1), []byte{1}); e == nil {
		t.Fatal("invalid packet")
	}
	c.WoL.Enabled = false
	p = compile(t, c)
	if _, e := p.EvaluateWoL(meta(c, WakeIngress, 102), standard[:]); e == nil {
		t.Fatal("disabled WoL")
	}
}
func TestConcurrentRead(t *testing.T) {
	c := fixture(t)
	p := compile(t, c)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 8 {
				out := eligible(t, p, c, QueryIngress, response(root, "198.51.100.10"))
				if len(out) != 1 {
					t.Error("read")
				}
			}
		}()
	}
	wg.Wait()
}
func TestBoundedTypedCopy(t *testing.T) {
	tests := []func(*config.Config){func(c *config.Config) { c.Devices = make([]config.Device, 65) }, func(c *config.Config) { c.ClientSources = make([]netip.Prefix, 65) }, func(c *config.Config) { c.Devices[0].SSDP.ST = make([]string, 65) }, func(c *config.Config) { c.Devices[0].SSDP.Location.Ports = make([]uint16, 65) }, func(c *config.Config) { c.Directions.Search = config.Direction(strings.Repeat("x", 1025)) }, func(c *config.Config) { c.Devices[0].ID = strings.Repeat("x", 1025) }}
	for _, change := range tests {
		c := fixture(t)
		change(&c)
		p, e := Compile(c)
		if e == nil || p.state != nil {
			t.Fatal("unbounded typed input")
		}
	}
}
func TestZeroValues(t *testing.T) {
	var p Plan
	var c Candidate
	var d PreparedDatagram
	var w PreparedWake
	var m PreparedMessage
	if p.Owns(DeviceRef{}) || c.RequiresPending() || c.MessageIndex() != -1 || d.RequiresPending() || d.Cost() != (Cost{}) || w.Cost() != (Cost{}) || m.Payload() != nil || d.Payload() != nil || !reflect.DeepEqual(m.Semantic(), ssdp.SemanticMessage{}) {
		t.Fatal("zero")
	}
	if _, e := p.EvaluateSSDP(Metadata{}, search(root)); e == nil {
		t.Fatal("zero plan")
	}
	if _, e := p.PrepareSSDP(c); e == nil {
		t.Fatal("zero prepare")
	}
	if _, e := p.PrepareWoL(WakeCandidate{}); e == nil {
		t.Fatal("zero wake")
	}
	if _, e := p.ComposeSSDP(nil); e == nil {
		t.Fatal("zero compose")
	}
	for _, e := range []Error{{0}, {255}, {InvalidConfig}} {
		if strings.Contains(e.Error(), "198.51") {
			t.Fatal("raw diagnostic")
		}
	}
}

func TestWakeAccessorIndependenceAndZero(t *testing.T) {
	c := fixture(t)
	p := compile(t, c)
	data, _ := wol.BuildStandard(c.Devices[0].WoL.MAC)
	w, err := p.EvaluateWoL(meta(c, WakeIngress, 102), data[:])
	if err != nil {
		t.Fatal(err)
	}
	packet := w.Packet()
	packet.MAC[0] = 0
	if w.Packet().MAC[0] != 2 || !p.Owns(w.Device()) {
		t.Fatal("packet alias")
	}
	out, err := p.PrepareWoL(w)
	if err != nil || out.Device() != w.Device() {
		t.Fatal(err)
	}
	var z PreparedWake
	if z.Endpoint() != (Endpoint{}) || z.Device() != (DeviceRef{}) || z.Payload() != ([102]byte{}) {
		t.Fatal("zero wake")
	}
	// WoL-only readiness must not inherit SSDP's byte ceiling.
	c.SSDP.Enabled = false
	c.Limits.SSDPDatagramBytes = 1
	c.Limits.SSDPLineBytes = 1
	p = compile(t, c)
	if _, err = p.EvaluateWoL(meta(c, WakeIngress, 102), data[:]); err != nil {
		t.Fatal(err)
	}
}

func TestWakeParametersOwned(t *testing.T) {
	c := fixture(t)
	c.WoL.SendCount = 1
	c.WoL.SendInterval = time.Millisecond
	p := compile(t, c)
	v, err := p.WakeParameters()
	if err != nil || v.SendCount != 1 || v.Interval != time.Millisecond {
		t.Fatal(v, err)
	}
	c.WoL.SendCount = 3
	c.WoL.SendInterval = time.Second
	again, _ := p.WakeParameters()
	if v != again {
		t.Fatal("caller mutation")
	}
	if _, err = (Plan{}).WakeParameters(); err == nil {
		t.Fatal("zero plan")
	}
}
