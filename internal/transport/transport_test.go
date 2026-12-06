package transport

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/service"
)

// exampleConfig decodes the synthetic repository example (TEST-NET addresses).
func exampleConfig(t testing.TB) config.Config {
	t.Helper()
	f, err := os.Open("../../configs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c, err := config.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var (
	clientAddr  = netip.MustParseAddr("192.0.2.2")
	clientBcast = netip.MustParseAddr("192.0.2.255")
	deviceAddr  = netip.MustParseAddr("198.51.100.2")
	deviceBcast = netip.MustParseAddr("198.51.100.255")
	group       = netip.MustParseAddr("239.255.255.250")
)

func roles(specs []SocketSpec) []SocketRole {
	out := make([]SocketRole, len(specs))
	for i, s := range specs {
		out[i] = s.Role
	}
	return out
}

func TestTopologyFull(t *testing.T) {
	specs, caps, err := Topology(exampleConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if caps != (Capabilities{Search: true, Notify: true, Wake: true}) {
		t.Fatal(caps)
	}
	want := []SocketRole{ClientSSDP, DeviceSSDP, DeviceQuery, ClientWake, DeviceWake}
	if got := roles(specs); len(got) != len(want) {
		t.Fatal(got)
	}
	for i, r := range want {
		if specs[i].Role != r {
			t.Fatal(i, specs[i].Role)
		}
	}
	c, d, q, cw, dw := specs[0], specs[1], specs[2], specs[3], specs[4]
	check := func(ok bool, s SocketSpec) {
		t.Helper()
		if !ok {
			t.Fatalf("%+v", s)
		}
	}
	check(c.Bind == netip.AddrPortFrom(group, 1900) && c.Group == group && c.ReuseAddr && c.Interface.Name == "client0" && c.Ingress == policy.SearchIngress &&
		c.Route == policy.ClientToDevice && c.Side == policy.ClientSide && c.ExpectedDst == group && c.RecvLimit == 8192 &&
		c.MulticastEgr && c.MulticastTTL == 2 && c.EgressClasses == egressResponse|egressNotify && !c.Broadcast, c)
	check(d.Bind == netip.AddrPortFrom(group, 1900) && d.Group == group && d.ReuseAddr && d.Interface.Name == "device0" && d.Ingress == policy.NotifyIngress &&
		d.Route == policy.DeviceToClient && d.Side == policy.DeviceSide && d.EgressClasses == 0 && !d.MulticastEgr, d)
	check(q.Bind == netip.AddrPortFrom(deviceAddr, 41900) && !q.Group.IsValid() && !q.ReuseAddr && q.Ingress == policy.QueryIngress && q.ExpectedDst == deviceAddr &&
		q.MulticastEgr && q.MulticastTTL == 2 && q.EgressClasses == egressSearch, q)
	check(cw.Bind == netip.AddrPortFrom(clientBcast, 9) && cw.Ingress == policy.WakeIngress && cw.ExpectedDst == clientBcast && cw.RecvLimit == 113 &&
		cw.Route == policy.ClientToDevice && cw.EgressClasses == 0 && !cw.Broadcast, cw)
	check(dw.Bind == netip.AddrPortFrom(deviceAddr, 0) && dw.Ingress == 0 && dw.Broadcast && dw.EgressClasses == egressWake && dw.RecvLimit == 0, dw)
}

func TestTopologyCapabilities(t *testing.T) {
	base := exampleConfig(t)
	type tc struct {
		name string
		edit func(*config.Config)
		want []SocketRole
		err  error
	}
	for _, c := range []tc{
		{"ssdp disabled", func(c *config.Config) { c.SSDP.Enabled = false }, []SocketRole{ClientWake, DeviceWake}, nil},
		{"wol disabled", func(c *config.Config) { c.WoL.Enabled = false; c.Devices[0].WoL = nil }, []SocketRole{ClientSSDP, DeviceSSDP, DeviceQuery}, nil},
		{"search only", func(c *config.Config) {
			c.WoL.Enabled = false
			c.Devices[0].WoL = nil
			c.Devices[0].SSDP.NT = nil
			c.Devices[0].SSDP.NTS = nil
		}, []SocketRole{ClientSSDP, DeviceQuery}, nil},
		{"notify only", func(c *config.Config) { c.WoL.Enabled = false; c.Devices[0].WoL = nil; c.Devices[0].SSDP.ST = nil }, []SocketRole{ClientSSDP, DeviceSSDP}, nil},
		{"inert", func(c *config.Config) { c.SSDP.Enabled = false; c.WoL.Enabled = false }, nil, ErrConfig},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := cloneConfig(base)
			c.edit(&cfg)
			if err := config.Validate(cfg); err != nil {
				t.Skip("fixture edit not valid under schema:", err)
			}
			specs, _, err := Topology(cfg)
			if !errors.Is(err, c.err) {
				t.Fatal(err)
			}
			got := roles(specs)
			if len(got) != len(c.want) {
				t.Fatal(got)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatal(got)
				}
			}
			if c.name == "notify only" {
				s := specs[0]
				if s.Ingress != 0 || s.Group.IsValid() || s.Bind != netip.AddrPortFrom(clientAddr, 1900) || s.EgressClasses != egressNotify || s.ReuseAddr {
					t.Fatalf("notify-only client socket must be egress-only on client.address:1900: %+v", s)
				}
			}
		})
	}
	bad := cloneConfig(base)
	bad.SSDP.QueryPort = 1900
	if _, _, err := Topology(bad); err == nil {
		t.Fatal("invalid configuration accepted")
	}
}

func cloneConfig(c config.Config) config.Config {
	out := c
	ifs := *c.Interfaces
	out.Interfaces = &ifs
	out.Devices = make([]config.Device, len(c.Devices))
	for i, d := range c.Devices {
		out.Devices[i] = d
		if d.SSDP != nil {
			s := *d.SSDP
			out.Devices[i].SSDP = &s
		}
		if d.WoL != nil {
			w := *d.WoL
			out.Devices[i].WoL = &w
		}
	}
	return out
}

// Endpoints mirror policy's ssdpEndpoint and PrepareWoL shapes.
func searchEP() policy.Endpoint {
	return policy.Endpoint{Side: policy.DeviceSide, Interface: "device0", SourceIP: deviceAddr, SourcePort: 41900, Destination: netip.AddrPortFrom(group, 1900), MulticastTTL: 2}
}
func notifyEP() policy.Endpoint {
	return policy.Endpoint{Side: policy.ClientSide, Interface: "client0", SourceIP: clientAddr, SourcePort: 1900, Destination: netip.AddrPortFrom(group, 1900), MulticastTTL: 2}
}
func responseEP(dst string) policy.Endpoint {
	return policy.Endpoint{Side: policy.ClientSide, Interface: "client0", SourceIP: clientAddr, SourcePort: 1900, Destination: netip.MustParseAddrPort(dst)}
}
func wakeEP() policy.Endpoint {
	return policy.Endpoint{Side: policy.DeviceSide, Interface: "device0", SourceIP: deviceAddr, EphemeralSource: true, Destination: netip.AddrPortFrom(deviceBcast, 9)}
}

func TestEgressSocketMapping(t *testing.T) {
	specs, _, err := Topology(exampleConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	ok := map[string]struct {
		e    policy.Endpoint
		role SocketRole
	}{
		"search":   {searchEP(), DeviceQuery},
		"notify":   {notifyEP(), ClientSSDP},
		"response": {responseEP("192.0.2.50:50000"), ClientSSDP},
		"wake":     {wakeEP(), DeviceWake},
	}
	for name, c := range ok {
		if i := egressSocket(specs, c.e); i < 0 || specs[i].Role != c.role {
			t.Fatal(name, i)
		}
	}
	mut := func(e policy.Endpoint, f func(*policy.Endpoint)) policy.Endpoint { f(&e); return e }
	bad := map[string]policy.Endpoint{
		"zero":                {},
		"search ttl":          mut(searchEP(), func(e *policy.Endpoint) { e.MulticastTTL = 3 }),
		"search port":         mut(searchEP(), func(e *policy.Endpoint) { e.SourcePort = 1900 }),
		"search source":       mut(searchEP(), func(e *policy.Endpoint) { e.SourceIP = netip.MustParseAddr("198.51.100.3") }),
		"search side":         mut(searchEP(), func(e *policy.Endpoint) { e.Side = policy.ClientSide }),
		"search ephemeral":    mut(searchEP(), func(e *policy.Endpoint) { e.EphemeralSource = true }),
		"notify iface":        mut(notifyEP(), func(e *policy.Endpoint) { e.Interface = "device0" }),
		"notify other group":  mut(notifyEP(), func(e *policy.Endpoint) { e.Destination = netip.MustParseAddrPort("239.255.255.251:1900") }),
		"response off-link":   responseEP("203.0.113.5:50000"),
		"response broadcast":  responseEP("192.0.2.255:50000"),
		"response network":    responseEP("192.0.2.0:50000"),
		"response self":       responseEP("192.0.2.2:50000"),
		"response port 0":     responseEP("192.0.2.50:0"),
		"response ttl":        mut(responseEP("192.0.2.50:50000"), func(e *policy.Endpoint) { e.MulticastTTL = 2 }),
		"response on device":  {Side: policy.DeviceSide, Interface: "device0", SourceIP: deviceAddr, SourcePort: 41900, Destination: netip.MustParseAddrPort("198.51.100.10:50000")},
		"wake fixed port":     mut(wakeEP(), func(e *policy.Endpoint) { e.SourcePort = 9; e.EphemeralSource = false }),
		"wake limited bcast":  mut(wakeEP(), func(e *policy.Endpoint) { e.Destination = netip.MustParseAddrPort("255.255.255.255:9") }),
		"wake port 7":         mut(wakeEP(), func(e *policy.Endpoint) { e.Destination = netip.AddrPortFrom(deviceBcast, 7) }),
		"wake on client":      {Side: policy.ClientSide, Interface: "client0", SourceIP: clientAddr, EphemeralSource: true, Destination: netip.AddrPortFrom(clientBcast, 9)},
		"wake unicast device": mut(wakeEP(), func(e *policy.Endpoint) { e.Destination = netip.MustParseAddrPort("198.51.100.10:9") }),
	}
	for name, e := range bad {
		if i := egressSocket(specs, e); i >= 0 {
			t.Fatal(name, specs[i].Role)
		}
	}
	// A disabled class has no socket even if the endpoint is well formed.
	cfg := exampleConfig(t)
	cfg.Devices[0].SSDP.NT, cfg.Devices[0].SSDP.NTS = nil, nil
	specs, _, err = Topology(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if egressSocket(specs, notifyEP()) >= 0 {
		t.Fatal("notify egress without notify capability")
	}
}

// --- control messages -------------------------------------------------------

func cmsg(word int, level, typ uint32, data []byte, length int) []byte {
	hdr := cmsgAlign(word+8, word)
	if length < 0 {
		length = hdr + len(data)
	}
	b := make([]byte, cmsgAlign(hdr+len(data), word))
	if word == 8 {
		binary.NativeEndian.PutUint64(b, uint64(length))
	} else {
		binary.NativeEndian.PutUint32(b, uint32(length))
	}
	binary.NativeEndian.PutUint32(b[word:], level)
	binary.NativeEndian.PutUint32(b[word+4:], typ)
	copy(b[hdr:], data)
	return b
}

func pkt(ifindex int32, local, dst string) []byte {
	d := make([]byte, 12)
	binary.NativeEndian.PutUint32(d, uint32(ifindex))
	l, a := netip.MustParseAddr(local).As4(), netip.MustParseAddr(dst).As4()
	copy(d[4:], l[:])
	copy(d[8:], a[:])
	return d
}

func TestParsePktinfo(t *testing.T) {
	for _, word := range []int{8, 4} {
		good := cmsg(word, solIP, ipPktinfo, pkt(3, "192.0.2.2", "239.255.255.250"), -1)
		p, bad := parsePktinfo(good, word)
		if bad != 0 || p.ifindex != 3 || p.dst != group || p.local != clientAddr {
			t.Fatal(word, p, bad)
		}
		cases := map[string]struct {
			oob  []byte
			want RejectReason
		}{
			"empty":        {nil, RejectMissingPktinfo},
			"short header": {good[:word+4], RejectMalformedControl},
			"len < header": {cmsg(word, solIP, ipPktinfo, pkt(3, "192.0.2.2", "239.255.255.250"), word), RejectMalformedControl},
			"len > buffer": {cmsg(word, solIP, ipPktinfo, pkt(3, "192.0.2.2", "239.255.255.250"), 4096), RejectMalformedControl},
			"short data":   {cmsg(word, solIP, ipPktinfo, pkt(3, "192.0.2.2", "239.255.255.250")[:8], -1), RejectMalformedControl},
			"long data":    {cmsg(word, solIP, ipPktinfo, append(pkt(3, "192.0.2.2", "239.255.255.250"), 0, 0, 0, 0), -1), RejectMalformedControl},
			"wrong level":  {cmsg(word, 1, ipPktinfo, pkt(3, "192.0.2.2", "239.255.255.250"), -1), RejectMalformedControl},
			"wrong type":   {cmsg(word, solIP, 2, pkt(3, "192.0.2.2", "239.255.255.250"), -1), RejectMalformedControl},
			"duplicate":    {append(append([]byte{}, good...), good...), RejectMalformedControl},
			"ifindex zero": {cmsg(word, solIP, ipPktinfo, pkt(0, "192.0.2.2", "239.255.255.250"), -1), RejectMalformedControl},
			"ifindex neg":  {cmsg(word, solIP, ipPktinfo, pkt(-1, "192.0.2.2", "239.255.255.250"), -1), RejectMalformedControl},
			"trailing":     {append(append([]byte{}, good...), 1, 2, 3), RejectMalformedControl},
		}
		for name, c := range cases {
			if _, got := parsePktinfo(c.oob, word); got != c.want {
				t.Fatal(word, name, got)
			}
		}
		// encode/parse round trip; ipi_addr is zero on egress.
		buf := make([]byte, 64)
		enc := encodePktinfo(buf, 7, deviceAddr, word)
		p, bad = parsePktinfo(enc, word)
		if bad != 0 || p.ifindex != 7 || p.local != deviceAddr || p.dst != netip.IPv4Unspecified() {
			t.Fatal(word, p, bad)
		}
	}
	if oobSpace < len(cmsg(wordSize, solIP, ipPktinfo, pkt(1, "192.0.2.2", "192.0.2.2"), -1))*2 {
		t.Fatal("oob space")
	}
}

// --- ingress metadata ---------------------------------------------------------

func originAll(o policy.Origin) func(netip.Addr) policy.Origin {
	return func(netip.Addr) policy.Origin { return o }
}

func TestIngressMetadata(t *testing.T) {
	specs, _, err := Topology(exampleConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	c, q, w := specs[0], specs[2], specs[3]
	src := netip.MustParseAddrPort("192.0.2.50:50000")
	facts := func(n int, dst string, ifindex int32) ingressFacts {
		return ingressFacts{n: n, oob: cmsg(wordSize, solIP, ipPktinfo, pkt(ifindex, "192.0.2.2", dst), -1), from: src}
	}
	m, err := c.metadata(3, facts(100, "239.255.255.250", 3), wordSize, originAll(policy.NonLocal))
	want := policy.Metadata{Route: policy.ClientToDevice, Role: policy.SearchIngress, Side: policy.ClientSide, Interface: "client0", Source: src,
		Destination: netip.AddrPortFrom(group, 1900), DatagramBytes: 100, Truncation: policy.Complete, Origin: policy.NonLocal}
	if err != nil || m != want {
		t.Fatal(m, err)
	}
	m, err = q.metadata(4, ingressFacts{n: 8192, oob: cmsg(wordSize, solIP, ipPktinfo, pkt(4, "198.51.100.2", "198.51.100.2"), -1), from: netip.MustParseAddrPort("198.51.100.10:1900")}, wordSize, originAll(policy.NonLocal))
	if err != nil || m.Destination != netip.AddrPortFrom(deviceAddr, 41900) || m.Role != policy.QueryIngress || m.Route != policy.DeviceToClient || m.DatagramBytes != 8192 {
		t.Fatal(m, err)
	}
	m, err = w.metadata(3, ingressFacts{n: 113, oob: cmsg(wordSize, solIP, ipPktinfo, pkt(3, "192.0.2.2", "192.0.2.255"), -1), from: src}, wordSize, originAll(policy.NonLocal))
	if err != nil || m.Destination != netip.AddrPortFrom(clientBcast, 9) || m.Role != policy.WakeIngress {
		t.Fatal(m, err)
	}
	mut := func(f ingressFacts, g func(*ingressFacts)) ingressFacts { g(&f); return f }
	base := facts(100, "239.255.255.250", 3)
	cases := map[string]struct {
		s      SocketSpec
		f      ingressFacts
		origin policy.Origin
		want   RejectReason
	}{
		"ctrunc":          {c, mut(base, func(f *ingressFacts) { f.ctrunc = true }), policy.NonLocal, RejectControlTruncated},
		"msg_trunc":       {c, mut(base, func(f *ingressFacts) { f.truncated = true }), policy.NonLocal, RejectTruncated},
		"oversize":        {c, facts(8193, "239.255.255.250", 3), policy.NonLocal, RejectTruncated},
		"wake oversize":   {w, ingressFacts{n: 114, oob: base.oob, from: src}, policy.NonLocal, RejectTruncated},
		"empty":           {c, facts(0, "239.255.255.250", 3), policy.NonLocal, RejectEmpty},
		"missing pktinfo": {c, mut(base, func(f *ingressFacts) { f.oob = nil }), policy.NonLocal, RejectMissingPktinfo},
		"malformed":       {c, mut(base, func(f *ingressFacts) { f.oob = f.oob[:5] }), policy.NonLocal, RejectMalformedControl},
		"interface":       {c, facts(100, "239.255.255.250", 4), policy.NonLocal, RejectInterface},
		"destination":     {c, facts(100, "192.0.2.2", 3), policy.NonLocal, RejectDestination},
		"other group":     {c, facts(100, "239.255.255.251", 3), policy.NonLocal, RejectDestination},
		"wake unicast":    {w, ingressFacts{n: 102, oob: base.oob, from: src}, policy.NonLocal, RejectDestination},
		"src missing":     {c, mut(base, func(f *ingressFacts) { f.from = netip.AddrPort{} }), policy.NonLocal, RejectSource},
		"src port 0":      {c, mut(base, func(f *ingressFacts) { f.from = netip.MustParseAddrPort("192.0.2.50:0") }), policy.NonLocal, RejectSource},
		"src unspec":      {c, mut(base, func(f *ingressFacts) { f.from = netip.MustParseAddrPort("0.0.0.0:5") }), policy.NonLocal, RejectSource},
		"src multicast":   {c, mut(base, func(f *ingressFacts) { f.from = netip.MustParseAddrPort("239.1.1.1:5") }), policy.NonLocal, RejectSource},
		"src limited bc":  {c, mut(base, func(f *ingressFacts) { f.from = netip.MustParseAddrPort("255.255.255.255:5") }), policy.NonLocal, RejectSource},
		"local origin":    {c, base, policy.Local, RejectLocalOrigin},
		"unknown origin":  {c, base, policy.UnknownOrigin, RejectUnknownOrigin},
	}
	for name, k := range cases {
		_, err := k.s.metadata(3, k.f, wordSize, originAll(k.origin))
		var r Rejection
		if !errors.As(err, &r) || r.Reason != k.want || r.Error() == "" {
			t.Fatal(name, err)
		}
	}
}

// --- send -----------------------------------------------------------------------

type fakeConn struct {
	closed       bool
	sends        int
	payload, oob []byte
	to           netip.AddrPort
	n            int
	err          error
	refuse       bool // transport-level failure before the callback
	facts        ingressFacts
	recvErr      error
	closeErr     error
	closeOrder   *[]int
	id           int
	beforeCalled bool
}

func (f *fakeConn) recv(buf, oob []byte) (ingressFacts, error) {
	if f.recvErr != nil {
		return ingressFacts{}, f.recvErr
	}
	copy(buf, "payload!")
	return f.facts, nil
}
func (f *fakeConn) send(p, oob []byte, to netip.AddrPort, before func() bool) (bool, int, error) {
	if f.refuse || f.closed {
		return false, 0, ErrClosed
	}
	f.beforeCalled = true
	if !before() {
		return false, 0, nil
	}
	f.sends++
	f.payload, f.oob, f.to = append([]byte(nil), p...), append([]byte(nil), oob...), to
	if f.n < 0 {
		return true, len(p), f.err
	}
	return true, f.n, f.err
}
func (f *fakeConn) setReadDeadline(time.Time) error { return nil }
func (f *fakeConn) close() error {
	f.closed = true
	if f.closeOrder != nil {
		*f.closeOrder = append(*f.closeOrder, f.id)
	}
	return f.closeErr
}

func fakeTransport(t *testing.T) (*Transport, map[SocketRole]*fakeConn) {
	specs, caps, err := Topology(exampleConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	conns := map[SocketRole]*fakeConn{}
	socks, err := openAll(specs, func(s SocketSpec) (*Socket, error) {
		c := &fakeConn{n: -1}
		conns[s.Role] = c
		k := &Socket{spec: s, ifindex: int(s.Role) + 10, conn: c, origin: originAll(policy.NonLocal)}
		if s.Ingress != 0 {
			k.buf, k.oob = make([]byte, s.RecvLimit), make([]byte, oobSpace)
		}
		return k, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return newTransport(caps, socks), conns
}

func clock(v service.Tick) func() service.Tick { return func() service.Tick { return v } }

func TestSendSelectsExactSocket(t *testing.T) {
	tr, conns := fakeTransport(t)
	for name, c := range map[string]struct {
		e    policy.Endpoint
		role SocketRole
	}{"search": {searchEP(), DeviceQuery}, "notify": {notifyEP(), ClientSSDP}, "response": {responseEP("192.0.2.50:50000"), ClientSSDP}, "wake": {wakeEP(), DeviceWake}} {
		r := tr.send("M-SEARCH-bytes", c.e, 100, clock(99))
		f := conns[c.role]
		if r.Kind != service.Accepted || !r.Attempted || r.AttemptAt != 99 || r.Errno != 0 || r.Reason != 0 {
			t.Fatal(name, r)
		}
		if string(f.payload) != "M-SEARCH-bytes" || f.to != c.e.Destination {
			t.Fatal(name, string(f.payload), f.to)
		}
		p, bad := parsePktinfo(f.oob, wordSize)
		if bad != 0 || p.ifindex != int(c.role)+10 || p.local != c.e.SourceIP {
			t.Fatal(name, p, bad)
		}
		if o := r.Outcome(); o != (service.SendOutcome{Kind: service.Accepted, AttemptKnown: true, AttemptAt: 99}) {
			t.Fatal(o)
		}
	}
	total := 0
	for _, f := range conns {
		total += f.sends
	}
	if total != 4 {
		t.Fatal("each send must be exactly one syscall", total)
	}
}

func TestSendPreAttempt(t *testing.T) {
	tr, conns := fakeTransport(t)
	q := conns[DeviceQuery]
	check := func(r SendResult, reason PreAttempt) {
		t.Helper()
		if r.Attempted || r.Kind != service.NotSent || r.Reason != reason || r.Outcome() != (service.SendOutcome{Kind: service.NotSent}) {
			t.Fatal(r)
		}
	}
	// Exclusive deadline: sample == deadline aborts inside the syscall step.
	check(tr.send("x", searchEP(), 100, clock(100)), ReasonDeadline)
	check(tr.send("x", searchEP(), 100, clock(101)), ReasonDeadline)
	if q.sends != 0 || !q.beforeCalled {
		t.Fatal("deadline must be evaluated immediately before, without a syscall")
	}
	if r := tr.send("x", searchEP(), 100, clock(99)); !r.Attempted || r.AttemptAt != 99 {
		t.Fatal(r)
	}
	check(tr.send("", searchEP(), 100, clock(1)), ReasonPayload)
	check(tr.send(string(make([]byte, 8193)), searchEP(), 100, clock(1)), ReasonPayload)
	check(tr.send("x", policy.Endpoint{}, 100, clock(1)), ReasonEndpoint)
	check(tr.send("x", searchEP(), 100, nil), ReasonClosed)
	q.refuse = true
	check(tr.send("x", searchEP(), 100, clock(1)), ReasonClosed)
	q.refuse = false
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	check(tr.send("x", searchEP(), 100, clock(1)), ReasonClosed)
	var nilT *Transport
	check(nilT.send("x", searchEP(), 100, clock(1)), ReasonClosed)
	// The public entry point rejects a zero (unclaimed) Dispatch without an attempt.
	tr2, _ := fakeTransport(t)
	check(tr2.Send(service.Dispatch{}, clock(1)), ReasonEndpoint)
}

func TestSendErrnoMapping(t *testing.T) {
	failed := []syscall.Errno{syscall.EAGAIN, syscall.ENOBUFS, syscall.ENOMEM, syscall.EMSGSIZE, syscall.ENETUNREACH, syscall.EHOSTUNREACH,
		syscall.ENETDOWN, syscall.EHOSTDOWN, syscall.ENODEV, syscall.ENXIO, syscall.EADDRNOTAVAIL, syscall.EACCES, syscall.EPERM,
		syscall.EINVAL, syscall.EBADF, syscall.EDESTADDRREQ, syscall.ENOTCONN, syscall.EAFNOSUPPORT, syscall.EOPNOTSUPP}
	for _, e := range failed {
		if k, got := classifySend(0, 10, e); k != service.FailedSend || got != e {
			t.Fatal(e, k)
		}
	}
	for _, e := range []syscall.Errno{syscall.EINTR, syscall.EIO, syscall.ECONNREFUSED} {
		if k, got := classifySend(0, 10, e); k != service.Indeterminate || got != e {
			t.Fatal(e, k)
		}
	}
	if k, _ := classifySend(10, 10, nil); k != service.Accepted {
		t.Fatal(k)
	}
	if k, _ := classifySend(9, 10, nil); k != service.Indeterminate {
		t.Fatal("short datagram write", k)
	}
	if k, e := classifySend(0, 10, errors.New("opaque")); k != service.Indeterminate || e != 0 {
		t.Fatal(k)
	}
	// Through Send: an attempted failure is never NotSent and keeps its time.
	tr, conns := fakeTransport(t)
	conns[DeviceWake].n, conns[DeviceWake].err = 0, syscall.EPERM
	r := tr.send(string(make([]byte, 102)), wakeEP(), 10, clock(5))
	if r.Kind != service.FailedSend || !r.Attempted || r.AttemptAt != 5 || r.Errno != syscall.EPERM {
		t.Fatal(r)
	}
	if o := r.Outcome(); o != (service.SendOutcome{Kind: service.FailedSend, AttemptKnown: true, AttemptAt: 5}) {
		t.Fatal(o)
	}
	conns[DeviceWake].err = syscall.EINTR
	if r := tr.send(string(make([]byte, 102)), wakeEP(), 10, clock(6)); r.Kind != service.Indeterminate || !r.Attempted || r.AttemptAt != 6 {
		t.Fatal(r)
	}
	if conns[DeviceWake].sends != 2 {
		t.Fatal("no retries")
	}
}

// --- receive, lifecycle -----------------------------------------------------------

func TestReceive(t *testing.T) {
	tr, conns := fakeTransport(t)
	socks := tr.Sockets()
	if len(socks) != 5 {
		t.Fatal(len(socks))
	}
	var client, dw *Socket
	for _, s := range socks {
		switch s.Spec().Role {
		case ClientSSDP:
			client = s
		case DeviceWake:
			dw = s
		}
	}
	if _, err := dw.Receive(); err != ErrEgressOnly {
		t.Fatal(err)
	}
	src := netip.MustParseAddrPort("192.0.2.50:50000")
	f := conns[ClientSSDP]
	f.facts = ingressFacts{n: 8, oob: cmsg(wordSize, solIP, ipPktinfo, pkt(int32(ClientSSDP)+10, "192.0.2.2", "239.255.255.250"), -1), from: src}
	d, err := client.Receive()
	if err != nil || string(d.Payload) != "payload!" || d.Metadata.Source != src || d.Metadata.Role != policy.SearchIngress {
		t.Fatal(d, err)
	}
	if &d.Payload[0] != &client.buf[0] {
		t.Fatal("payload must alias the bounded socket buffer")
	}
	f.facts.oob = nil
	if _, err := client.Receive(); !errors.As(err, new(Rejection)) {
		t.Fatal(err)
	}
	f.recvErr = ErrClosed
	if _, err := client.Receive(); err != ErrClosed {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestOpenAllCleanup(t *testing.T) {
	specs, _, err := Topology(exampleConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	for fail := 0; fail < len(specs); fail++ {
		var order []int
		var conns []*fakeConn
		boom := errors.New("boom")
		socks, err := openAll(specs, func(s SocketSpec) (*Socket, error) {
			if len(conns) == fail {
				return nil, boom
			}
			c := &fakeConn{id: len(conns), closeOrder: &order}
			conns = append(conns, c)
			return &Socket{spec: s, conn: c}, nil
		})
		if socks != nil || !errors.Is(err, boom) || len(order) != fail {
			t.Fatal(fail, socks, err, order)
		}
		for i, id := range order {
			if id != fail-1-i || !conns[id].closed {
				t.Fatal("reverse cleanup", order)
			}
		}
	}
	// Close is idempotent, reverse ordered and reports close errors.
	tr, conns := fakeTransport(t)
	conns[ClientWake].closeErr = errors.New("close")
	if err := tr.Close(); err == nil {
		t.Fatal("close error lost")
	}
	for _, c := range conns {
		if !c.closed {
			t.Fatal("socket left open")
		}
	}
	if err := tr.Close(); err != nil {
		t.Fatal("second close", err)
	}
	if tr.Capabilities() != (Capabilities{true, true, true}) {
		t.Fatal(tr.Capabilities())
	}
}

func TestTransportBuffersBounded(t *testing.T) {
	tr, _ := fakeTransport(t)
	if len(tr.scratch) != 8192 || len(tr.oob) != oobSpace {
		t.Fatal(len(tr.scratch), len(tr.oob))
	}
	cfg := exampleConfig(t)
	cfg.SSDP.Enabled = false
	specs, caps, err := Topology(cfg)
	if err != nil {
		t.Fatal(err)
	}
	socks, _ := openAll(specs, func(s SocketSpec) (*Socket, error) { return &Socket{spec: s, conn: &fakeConn{}}, nil })
	if w := newTransport(caps, socks); len(w.scratch) != MaxWakeDatagram {
		t.Fatal(len(w.scratch))
	}
	for _, r := range []SocketRole{ClientSSDP, DeviceSSDP, DeviceQuery, ClientWake, DeviceWake, 0} {
		if r.String() == "" {
			t.Fatal(r)
		}
	}
}
