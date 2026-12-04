package policy

import (
	"net/netip"
	"testing"
)

func TestRateScopeOwnedAndFailClosed(t *testing.T) {
	c := fixture(t)
	p := compile(t, c)
	other := compile(t, c)
	raw := search("upnp:rootdevice")
	m := meta(c, SearchIngress, len(raw))
	q, err := p.ClassifyRateIngress(m, len(raw))
	if err != nil || !p.OwnsIngressScope(q) || other.OwnsIngressScope(q) || q.Role() != SearchIngress {
		t.Fatal(q, err)
	}
	ip, ok := q.ClientIPv4()
	if !ok || ip != m.Source.Addr().As4() {
		t.Fatal("client identity")
	}
	v, err := p.RateParameters()
	if err != nil || v.SearchClient != c.Limits.SearchPerClient {
		t.Fatal(v, err)
	}
	v.SearchClient.PerSecond = 0
	v2, _ := p.RateParameters()
	if v2.SearchClient.PerSecond == 0 {
		t.Fatal("mutable accessor")
	}
	for _, bad := range []Metadata{{}, func() Metadata { x := m; x.Truncation = Truncated; return x }(), func() Metadata { x := m; x.Origin = Local; return x }(), func() Metadata { x := m; x.Source = netip.AddrPortFrom(m.Source.Addr(), 0); return x }()} {
		q, e := p.ClassifyRateIngress(bad, len(raw))
		if e == nil || p.OwnsIngressScope(q) {
			t.Fatal("metadata authorized")
		}
	}
	if _, err = (Plan{}).RateParameters(); err == nil {
		t.Fatal("zero")
	}
	if (IngressScope{}).Role() != 0 {
		t.Fatal("zero scope")
	}
}
func TestRateDeviceScopeAndOriginalConfigMutation(t *testing.T) {
	c := fixture(t)
	p := compile(t, c)
	m := meta(c, QueryIngress, 300)
	q, e := p.ClassifyRateIngress(m, 300)
	if e != nil || q.Device() != p.Devices()[0] {
		t.Fatal(q, e)
	}
	c.Limits.SearchPerClient.PerSecond = 0
	c.Devices[0].Address = netip.MustParseAddr("198.51.100.99")
	v, _ := p.RateParameters()
	if v.SearchClient.PerSecond == 0 {
		t.Fatal("configuration alias")
	}
	if q, e = p.ClassifyRateIngress(m, 300); e != nil || !p.OwnsIngressScope(q) {
		t.Fatal("metadata/config mutation", e)
	}
	m.Source = netip.MustParseAddrPort("198.51.100.99:50000")
	if q, e = p.ClassifyRateIngress(m, 300); e == nil || p.OwnsIngressScope(q) {
		t.Fatal("unknown device")
	}
}
