package policy

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
)

func FuzzPolicyDatagram(f *testing.F) {
	c := fixture(f)
	p := compile(f, c)
	f.Add(search(root), uint8(SearchIngress))
	f.Add(response(root, "198.51.100.10"), uint8(QueryIngress))
	f.Add(notify("ssdp:byebye"), uint8(NotifyIngress))
	f.Add([]byte("HTTP/1.1 200 OK\r\n\r\n"), uint8(QueryIngress))
	f.Fuzz(func(t *testing.T, data []byte, role uint8) {
		m := meta(c, Role(role), len(data))
		e, err := p.EvaluateSSDP(m, data)
		if err != nil {
			if len(e.Candidates()) != 0 || e.source != nil {
				t.Fatal("partial error")
			}
			return
		}
		for _, candidate := range e.Candidates() {
			if !p.Owns(candidate.Device()) {
				t.Fatal("unowned candidate")
			}
			s := candidate.Semantic()
			target, ok := s.Target()
			if !ok {
				t.Fatal("missing target")
			}
			d := c.Devices[candidate.Device().index]
			if s.Kind() == ssdp.Response {
				if m.Source.Addr() != d.Address || target.Raw() == "ssdp:all" {
					t.Fatal("cross device")
				}
			}
			prepared, err := p.PrepareSSDP(candidate)
			if err != nil {
				t.Fatal("eligible output failed", err)
			}
			dg, err := p.ComposeSSDP([]PreparedMessage{prepared})
			if err != nil {
				t.Fatal(err)
			}
			if dg.Cost().Bytes > len(data) || dg.Cost().Messages != 1 {
				t.Fatal("amplified subset")
			}
			if s.Kind() == ssdp.Response && (!dg.RequiresPending() || dg.Endpoint().Destination.IsValid()) {
				t.Fatal("implicit dispatch")
			}
		}
	})
}
func FuzzMetadata(f *testing.F) {
	c := fixture(f)
	p := compile(f, c)
	data := search(root)
	f.Add([]byte{192, 0, 2, 10, 1, 1, 1, 2, 1}, len(data))
	f.Add([]byte{}, -1)
	f.Add([]byte{127, 0, 0, 1, 0, 0, 0, 0, 0}, 0)
	f.Fuzz(func(t *testing.T, b []byte, n int) {
		m := meta(c, SearchIngress, len(data))
		m.DatagramBytes = n
		if len(b) >= 4 {
			m.Source = netip.AddrPortFrom(netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]}), 50000)
		}
		if len(b) >= 9 {
			m.Route = Route(b[4])
			m.Role = Role(b[5])
			m.Side = Side(b[6])
			m.Origin = Origin(b[7])
			m.Truncation = Truncation(b[8])
		}
		e, err := p.EvaluateSSDP(m, data)
		if err != nil {
			return
		}
		if m.Origin != NonLocal || m.Truncation != Complete || m.DatagramBytes != len(data) || m.Side != ClientSide || m.Role != SearchIngress || m.Route != ClientToDevice || !c.ClientSources[0].Contains(m.Source.Addr()) {
			t.Fatal("metadata bypass")
		}
		if len(e.Candidates()) == 0 {
			t.Fatal("valid search disappeared")
		}
	})
}
func FuzzEgress(f *testing.F) {
	c := fixture(f)
	p := compile(f, c)
	f.Add(response(root, "198.51.100.10"))
	f.Add(extra(response(root, "198.51.100.10"), "Application-URL: http://203.0.113.1/\r\nWAKEUP: opaque\r\nX-Test: a\r\nX-Test: b\r\n"))
	f.Add(bytes.Join([][]byte{response(root, "198.51.100.10"), response(typeA, "198.51.100.10")}, nil))
	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := p.EvaluateSSDP(meta(c, QueryIngress, len(data)), data)
		if err != nil {
			return
		}
		parts := []PreparedMessage{}
		for _, candidate := range e.Candidates() {
			m, err := p.PrepareSSDP(candidate)
			if err != nil {
				t.Fatal(err)
			}
			out, err := ssdp.ParseDatagram(m.Payload(), ssdp.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			original := candidate.Semantic().Snapshot()
			for _, h := range out[0].Headers {
				switch h.Name {
				case "application-url", "wakeup", "date", "cpuuid.upnp.org", "searchport.upnp.org":
					t.Fatal("opaque leak")
				}
				if !bytes.Equal([]byte(original.Values(h.Name)[0]), []byte(h.Value)) {
					t.Fatal("value changed")
				}
			}
			s, err := ssdp.ValidateMessage(out[0], ssdp.LGThinQ, ssdp.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			a, _ := s.Target()
			b, _ := candidate.Semantic().Target()
			if a.Raw() != b.Raw() || s.Revision() != candidate.Semantic().Revision() {
				t.Fatal("meaning changed")
			}
			parts = append(parts, m)
		}
		if len(parts) == 0 {
			return
		}
		dg, err := p.ComposeSSDP(parts)
		if err != nil {
			t.Fatal(err)
		}
		if len(dg.Payload()) > len(data) || dg.Cost().Messages != len(parts) {
			t.Fatal("subset bound")
		}
	})
}
