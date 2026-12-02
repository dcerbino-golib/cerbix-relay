package policy

import (
	"bytes"
	"math"
	"strings"
	"testing"

	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
)

func extra(data []byte, headers string) []byte {
	return append(append([]byte(nil), data[:len(data)-2]...), []byte(headers+"\r\n")...)
}
func TestEgressMatrixAndOwnership(t *testing.T) {
	c := fixture(t)
	p := compile(t, c)
	for _, sub := range []string{"ssdp:alive", "ssdp:byebye", "ssdp:update"} {
		data := notify(sub)
		cs := eligible(t, p, c, NotifyIngress, data)
		if len(cs) != 1 {
			t.Fatal(sub)
		}
		m, e := p.PrepareSSDP(cs[0])
		if e != nil {
			t.Fatal(sub, e)
		}
		out, e := p.ComposeSSDP([]PreparedMessage{m})
		if e != nil {
			t.Fatal(e)
		}
		if out.RequiresPending() || out.Endpoint().Destination != multicast {
			t.Fatal("notify endpoint")
		}
		if sub == "ssdp:byebye" && bytes.Contains(out.Payload(), []byte("location:")) {
			t.Fatal("byebye requires URL")
		}
	}
	data := extra(response(root, "198.51.100.10"), "Application-URL: http://203.0.113.1/elsewhere\r\nWAKEUP: opaque\r\nDATE:\r\nCPUUID.UPNP.ORG: not-an-identity\r\nSEARCHPORT.UPNP.ORG: 50000\r\nX-Private: first\r\nX-Private: second\r\nHOST: opaque\r\nCONTENT-LENGTH: \t0 \t\r\nSECURELOCATION.UPNP.ORG: \tHTTPS://198.51.100.10:443/Case?Q=A \t\r\n")
	e, err := p.EvaluateSSDP(meta(c, QueryIngress, len(data)), data)
	if err != nil || len(e.Candidates()) != 1 {
		t.Fatal(e.Issues(), err)
	}
	cs := e.Candidates()
	cs[0] = Candidate{}
	cs = e.Candidates()
	issues := e.Issues()
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	snapshot := cs[0].Semantic().Snapshot()
	snapshot.Headers[0].Value = "changed"
	for i := range data {
		data[i] = 'x'
	}
	out, err := p.PrepareSSDP(cs[0])
	if err != nil {
		t.Fatal(err)
	}
	wire := out.Payload()
	wire[0] = 'x'
	wire = out.Payload()
	for _, key := range []string{"application-url:", "wakeup:", "date:", "cpuuid.upnp.org:", "searchport.upnp.org:", "x-private:", "host:"} {
		if bytes.Contains(wire, []byte(key)) {
			t.Fatal("opaque forwarded", key)
		}
	}
	if !bytes.Contains(wire, []byte("securelocation.upnp.org: \tHTTPS://198.51.100.10:443/Case?Q=A \t\r\n")) || !bytes.Contains(wire, []byte("content-length: \t0 \t\r\n")) {
		t.Fatal("value bytes changed")
	}
	parsed, err := ssdp.ParseDatagram(wire, ssdp.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	sem, err := ssdp.ValidateMessage(parsed[0], ssdp.LGThinQ, ssdp.DefaultLimits())
	if err != nil || !sameMeaning(cs[0].Semantic(), sem) {
		t.Fatal("meaning", err)
	}
	dg, err := p.ComposeSSDP([]PreparedMessage{out})
	if err != nil || !dg.RequiresPending() || dg.Endpoint().Destination.IsValid() || dg.Cost() != (Cost{1, 1, len(wire)}) {
		t.Fatal("response must lack dispatch recipient", err)
	}
	b := dg.Payload()
	b[0] = 'x'
	if dg.Payload()[0] != 'H' {
		t.Fatal("datagram alias")
	}
}
func TestURLsEvenWhenOmitted(t *testing.T) {
	c := fixture(t)
	p := compile(t, c)
	for _, test := range []struct {
		role Role
		data []byte
	}{{QueryIngress, extra(response(root, "198.51.100.10"), "SECURELOCATION.UPNP.ORG: https://198.51.100.11/desc\r\n")}, {SearchIngress, extra(search(root), "LOCATION: http://198.51.100.11/desc\r\n")}, {NotifyIngress, extra(notify("ssdp:byebye"), "LOCATION: http://198.51.100.10:7/desc\r\n")}} {
		if len(eligible(t, p, c, test.role, test.data)) != 0 {
			t.Fatal("unauthorized optional URL")
		}
	}
	data := extra(search(root), "LOCATION: http://198.51.100.10/desc\r\nSECURELOCATION.UPNP.ORG: https://198.51.100.10/desc\r\nUSER-AGENT: Test/1 UPnP/2.0 Control/1\r\nCPFN.UPNP.ORG: Friendly Screen\r\n")
	cs := eligible(t, p, c, SearchIngress, data)
	if len(cs) != 1 {
		t.Fatal("search URLs")
	}
	out, e := p.PrepareSSDP(cs[0])
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(out.Payload(), []byte("location:")) || !bytes.Contains(out.Payload(), []byte("user-agent: Test/1 UPnP/2.0 Control/1")) {
		t.Fatal("context")
	}
	dg, e := p.ComposeSSDP([]PreparedMessage{out})
	if e != nil || dg.Endpoint().SourcePort != 41900 || dg.RequiresPending() {
		t.Fatal(e)
	}
}
func TestBatchSubsetsAndProvenance(t *testing.T) {
	c := fixture(t)
	p := compile(t, c)
	a := response(root, "198.51.100.10")
	b := response(typeA, "198.51.100.10")
	bad := response(typeB, "198.51.100.10")
	data := bytes.Join([][]byte{a, bad, b}, nil)
	e, err := p.EvaluateSSDP(meta(c, QueryIngress, len(data)), data)
	if err != nil || len(e.Candidates()) != 2 || len(e.Issues()) != 1 {
		t.Fatal(err, e.Issues())
	}
	issues := e.Issues()
	issues[0].Code = 0
	if e.Issues()[0].Code == 0 {
		t.Fatal("issues alias")
	}
	parts := []PreparedMessage{}
	for _, v := range e.Candidates() {
		part, err := p.PrepareSSDP(v)
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, part)
	}
	dg, err := p.ComposeSSDP(parts)
	if err != nil || dg.Cost().Messages != 2 || bytes.Contains(dg.Payload(), []byte(typeB)) {
		t.Fatal(err)
	}
	otherBatch := eligible(t, p, c, QueryIngress, a)[0]
	foreign, _ := p.PrepareSSDP(otherBatch)
	for _, subset := range [][]PreparedMessage{nil, {parts[0], parts[0]}, {parts[1], parts[0]}, {parts[0], foreign}, {{}}, {parts[0], {}}} {
		if _, err = p.ComposeSSDP(subset); err == nil {
			t.Fatal("invalid subset")
		}
	}
	otherPlan := compile(t, c)
	if _, err = otherPlan.ComposeSSDP(parts); err == nil {
		t.Fatal("foreign prepared")
	}
	data = append(append([]byte(nil), a...), []byte("HTTP/1.1 200 OK\r\n")...)
	e, err = p.EvaluateSSDP(meta(c, QueryIngress, len(data)), data)
	if err == nil || len(e.Candidates()) != 0 {
		t.Fatal("partial framing recovered")
	}
	// Valid framing but bad semantics is filtered individually.
	data = bytes.Join([][]byte{a, []byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n\r\n")}, nil)
	e, err = p.EvaluateSSDP(meta(c, QueryIngress, len(data)), data)
	if err != nil || len(e.Candidates()) != 1 {
		t.Fatal(err)
	}
}
func TestSerializationLimits(t *testing.T) {
	l := ssdp.DefaultLimits()
	m := ssdp.Message{Kind: ssdp.Search, StartLine: "M-SEARCH * HTTP/1.1", Headers: []ssdp.Header{{Name: "x", Value: "abc"}}}
	data, e := encode(m, l)
	if e != nil {
		t.Fatal(e)
	}
	l.DatagramBytes = len(data)
	l.LineBytes = len(m.StartLine) + 2
	if _, e = encode(m, l); e != nil {
		t.Fatal("exact boundary", e)
	}
	l.DatagramBytes--
	if _, e = encode(m, l); e == nil {
		t.Fatal("overflow datagram")
	}
	l = ssdp.DefaultLimits()
	l.Headers = 1
	m.Headers = append(m.Headers, ssdp.Header{Name: "y", Value: "z"})
	if _, e = encode(m, l); e == nil {
		t.Fatal("header count")
	}
	l = ssdp.DefaultLimits()
	m.Headers = []ssdp.Header{{Name: "x", Value: strings.Repeat("a", 1022)}}
	if _, e = encode(m, l); e == nil {
		t.Fatal("line bound")
	}
	if _, e = encode(m, ssdp.Limits{}); e == nil {
		t.Fatal("zero limits")
	}
	for _, x := range []struct{ a, b, l int }{{math.MaxInt, 1, math.MaxInt}, {1, math.MaxInt, math.MaxInt}, {-1, 1, 8}, {1, -1, 8}, {0, 0, 0}, {9, 0, 8}} {
		if _, ok := addSize(x.a, x.b, x.l); ok {
			t.Fatal("unsafe arithmetic", x)
		}
	}
	if n, ok := addSize(3, 5, 8); !ok || n != 8 {
		t.Fatal("exact sum")
	}
}
func TestRoleSemanticMismatchAndMissingRule(t *testing.T) {
	c := fixture(t)
	p := compile(t, c)
	if len(eligible(t, p, c, NotifyIngress, response(root, "198.51.100.10"))) != 0 {
		t.Fatal("wrong kind")
	}
	if len(eligible(t, p, c, QueryIngress, notify("ssdp:byebye"))) != 0 {
		t.Fatal("wrong kind")
	}
	if len(eligible(t, p, c, SearchIngress, notify("ssdp:byebye"))) != 0 {
		t.Fatal("wrong kind")
	}
	c.Devices[0].SSDP.ST = nil
	c.Devices[0].SSDP.NTS = []string{"ssdp:byebye"}
	c.Devices[0].SSDP.Location = nil
	p = compile(t, c)
	if len(eligible(t, p, c, NotifyIngress, notify("ssdp:byebye"))) != 1 {
		t.Fatal("byebye without rule")
	}
	if len(eligible(t, p, c, NotifyIngress, extra(notify("ssdp:byebye"), "LOCATION: http://198.51.100.10/desc\r\n"))) != 0 {
		t.Fatal("missing rule accepted")
	}
}

func TestCrossDeviceSubsetAndAccessorCopies(t *testing.T) {
	c := fixture(t)
	c.Devices[1].SSDP.ST = append(c.Devices[1].SSDP.ST, root)
	p := compile(t, c)
	data := search(root)
	cs := eligible(t, p, c, SearchIngress, data)
	if len(cs) != 2 {
		t.Fatal("expected two independently eligible devices")
	}
	a, e := p.PrepareSSDP(cs[0])
	if e != nil {
		t.Fatal(e)
	}
	b, e := p.PrepareSSDP(cs[1])
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.ComposeSSDP([]PreparedMessage{a, b}); e == nil {
		t.Fatal("cross device subset")
	}
	if a.Device() != cs[0].Device() || a.Semantic().Kind() != ssdp.Search || cs[0].MessageIndex() != 0 {
		t.Fatal("accessors")
	}
	ingress := cs[0].Ingress()
	ingress.Interface = "mutated"
	ingress.DatagramBytes = 0
	if cs[0].Ingress().Interface != c.Interfaces.Client.Name || cs[0].Ingress().DatagramBytes != len(data) {
		t.Fatal("ingress alias")
	}
	var z Candidate
	var pm PreparedMessage
	var pd PreparedDatagram
	if z.Ingress() != (Metadata{}) || z.Device() != (DeviceRef{}) || z.Semantic().Kind() != 0 || pm.Device() != (DeviceRef{}) || pd.Endpoint() != (Endpoint{}) {
		t.Fatal("zero accessors")
	}
}
