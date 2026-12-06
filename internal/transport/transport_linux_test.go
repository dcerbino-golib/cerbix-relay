//go:build linux

package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/service"
)

func TestCheckNonlocalBind(t *testing.T) {
	dir := t.TempDir()
	write := func(name, v string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := checkNonlocalBind(write("zero", "0\n")); err != nil {
		t.Fatal(err)
	}
	if err := checkNonlocalBind(write("one", "1\n")); !errors.Is(err, ErrNonlocalBind) {
		t.Fatal(err)
	}
	if err := checkNonlocalBind(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("unreadable setting accepted")
	}
}

func TestProbeOrigin(t *testing.T) {
	if probeOrigin(netip.MustParseAddr("127.0.0.1")) != policy.Local || probeOrigin(netip.MustParseAddr("127.9.9.9")) != policy.Local {
		t.Fatal("loopback")
	}
	if probeOrigin(netip.MustParseAddr("::1")) != policy.UnknownOrigin {
		t.Fatal("non-IPv4")
	}
	// TEST-NET-3 is assumed absent from the test namespace.
	if probeOrigin(netip.MustParseAddr("203.0.113.77")) != policy.NonLocal {
		t.Fatal("nonlocal")
	}
}

func openFDs(t *testing.T) int {
	t.Helper()
	e, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(e)
}

func TestOpenMissingInterfaceNoLeak(t *testing.T) {
	cfg := exampleConfig(t)
	cfg.Interfaces.Client.Name, cfg.Interfaces.Device.Name = "cbxmissing0", "cbxmissing1"
	before := openFDs(t)
	if tr, err := Open(cfg); tr != nil || err == nil {
		t.Fatal(tr, err)
	}
	if after := openFDs(t); after != before {
		t.Fatal("descriptor leak", before, after)
	}
}

// --- isolated network namespace integration ------------------------------------
//
// Enabled only with CERBIX_TRANSPORT_NETTEST=1 inside a disposable namespace
// prepared by testdata/netns.sh: veth client0<->client0p (192.0.2.2/24) and
// device0<->device0p (198.51.100.2/24). Frames are injected and captured on the
// peers with AF_PACKET, so the kernel produces genuine ingress metadata.

func netns(t *testing.T) {
	if os.Getenv("CERBIX_TRANSPORT_NETTEST") != "1" {
		t.Skip("set CERBIX_TRANSPORT_NETTEST=1 in an isolated namespace (testdata/netns.sh)")
	}
}

type peer struct {
	fd   int
	ifi  *net.Interface
	self net.HardwareAddr // MAC of the relay-side interface
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func openPeer(t *testing.T, name, relaySide string) *peer {
	t.Helper()
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	r, err := net.InterfaceByName(relaySide)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: ifi.Index}); err != nil {
		t.Fatal(err)
	}
	tv := syscall.NsecToTimeval(int64(50 * time.Millisecond))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		t.Fatal(err)
	}
	p := &peer{fd: fd, ifi: ifi, self: r.HardwareAddr}
	t.Cleanup(func() { syscall.Close(fd) })
	return p
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

func frame(dstMAC, srcMAC net.HardwareAddr, src, dst netip.AddrPort, ttl byte, payload []byte) []byte {
	b := make([]byte, 14+20+8+len(payload))
	copy(b, dstMAC)
	copy(b[6:], srcMAC)
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	ip := b[14:34]
	ip[0], ip[8], ip[9] = 0x45, ttl, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(20+8+len(payload)))
	s, d := src.Addr().As4(), dst.Addr().As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	binary.BigEndian.PutUint16(ip[10:], checksum(ip))
	u := b[34:42]
	binary.BigEndian.PutUint16(u, src.Port())
	binary.BigEndian.PutUint16(u[2:], dst.Port())
	binary.BigEndian.PutUint16(u[4:], uint16(8+len(payload)))
	copy(b[42:], payload)
	return b
}

func multicastMAC(a netip.Addr) net.HardwareAddr {
	b := a.As4()
	return net.HardwareAddr{0x01, 0x00, 0x5e, b[1] & 0x7f, b[2], b[3]}
}

var broadcastMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

func (p *peer) inject(t *testing.T, dstMAC net.HardwareAddr, src, dst netip.AddrPort, payload []byte) {
	t.Helper()
	f := frame(dstMAC, p.ifi.HardwareAddr, src, dst, 64, payload)
	if err := syscall.Sendto(p.fd, f, 0, &syscall.SockaddrLinklayer{Ifindex: p.ifi.Index, Halen: 6}); err != nil {
		t.Fatal(err)
	}
}

type captured struct {
	dstMAC   net.HardwareAddr
	src, dst netip.AddrPort
	ttl      byte
	payload  []byte
}

// capture returns the first IPv4/UDP frame received by the peer (sent by the
// relay side) whose destination port matches, or false after a short wait.
func (p *peer) capture(t *testing.T, dport uint16) (captured, bool) {
	t.Helper()
	buf := make([]byte, 65536)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		n, from, err := syscall.Recvfrom(p.fd, buf, 0)
		if err != nil {
			continue
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
			continue
		}
		b := buf[:n]
		if n < 42 || binary.BigEndian.Uint16(b[12:]) != 0x0800 || b[23] != 17 || b[14]&0x0f != 5 {
			continue
		}
		c := captured{dstMAC: append(net.HardwareAddr(nil), b[:6]...), ttl: b[22]}
		c.src = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[26:30])), binary.BigEndian.Uint16(b[34:]))
		c.dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[30:34])), binary.BigEndian.Uint16(b[36:]))
		if c.dst.Port() != dport {
			continue
		}
		c.payload = append([]byte(nil), b[42:n]...)
		return c, true
	}
	return captured{}, false
}

func (p *peer) drain() {
	buf := make([]byte, 65536)
	for {
		if _, _, err := syscall.Recvfrom(p.fd, buf, 0); err != nil {
			return
		}
	}
}

func socketByRole(t *testing.T, tr *Transport, r SocketRole) *Socket {
	t.Helper()
	for _, s := range tr.Sockets() {
		if s.Spec().Role == r {
			return s
		}
	}
	t.Fatal("missing role", r)
	return nil
}

func receive(t *testing.T, s *Socket, wait time.Duration) (Datagram, error) {
	t.Helper()
	if err := s.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatal(err)
	}
	return s.Receive()
}

func expectNothing(t *testing.T, s *Socket) {
	t.Helper()
	if d, err := receive(t, s, 150*time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("%s received unexpected datagram: %+v %v", s.Spec().Role, d.Metadata, err)
	}
}

func expectReject(t *testing.T, s *Socket, want RejectReason) {
	t.Helper()
	_, err := receive(t, s, time.Second)
	var r Rejection
	if !errors.As(err, &r) || r.Reason != want {
		t.Fatalf("%s: want %d, got %v", s.Spec().Role, want, err)
	}
}

func TestLinuxNamespaceIngress(t *testing.T) {
	netns(t)
	cp, dp := openPeer(t, "client0p", "client0"), openPeer(t, "device0p", "device0")
	before := openFDs(t)
	tr, err := Open(exampleConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := openFDs(t) - before; got != 5 {
		t.Fatal("socket count", got)
	}
	cs, ds, q, cw := socketByRole(t, tr, ClientSSDP), socketByRole(t, tr, DeviceSSDP), socketByRole(t, tr, DeviceQuery), socketByRole(t, tr, ClientWake)
	grp := netip.AddrPortFrom(group, 1900)
	client := netip.MustParseAddrPort("192.0.2.50:50000")
	device := netip.MustParseAddrPort("198.51.100.10:1900")

	// Search multicast on the client side reaches only ClientSSDP.
	cp.inject(t, multicastMAC(group), client, grp, []byte("M-SEARCH synthetic"))
	d, err := receive(t, cs, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ci, _ := net.InterfaceByName("client0")
	if d.Metadata != (policy.Metadata{Route: policy.ClientToDevice, Role: policy.SearchIngress, Side: policy.ClientSide, Interface: "client0", Source: client,
		Destination: grp, DatagramBytes: 18, Truncation: policy.Complete, Origin: policy.NonLocal}) || string(d.Payload) != "M-SEARCH synthetic" || cs.ifindex != ci.Index {
		t.Fatalf("%+v", d.Metadata)
	}
	expectNothing(t, ds)

	// Notify multicast on the device side reaches only DeviceSSDP.
	dp.inject(t, multicastMAC(group), device, grp, []byte("NOTIFY synthetic"))
	if d, err = receive(t, ds, time.Second); err != nil || d.Metadata.Role != policy.NotifyIngress || d.Metadata.Interface != "device0" || d.Metadata.Source != device {
		t.Fatal(d.Metadata, err)
	}
	expectNothing(t, cs)

	// Unicast response to the query port.
	qdst := netip.MustParseAddrPort("198.51.100.2:41900")
	dp.inject(t, dp.self, device, qdst, []byte("HTTP/1.1 200 OK synthetic"))
	if d, err = receive(t, q, time.Second); err != nil || d.Metadata.Role != policy.QueryIngress || d.Metadata.Destination != qdst || d.Metadata.Source != device {
		t.Fatal(d.Metadata, err)
	}

	// Wake broadcast to the client directed broadcast, port 9.
	wdst := netip.MustParseAddrPort("192.0.2.255:9")
	cp.inject(t, broadcastMAC, client, wdst, make([]byte, 102))
	if d, err = receive(t, cw, time.Second); err != nil || d.Metadata.Role != policy.WakeIngress || d.Metadata.DatagramBytes != 102 || d.Metadata.Destination != wdst {
		t.Fatal(d.Metadata, err)
	}

	// Oversized for the role: MSG_TRUNC is observed and the datagram dropped.
	cp.inject(t, broadcastMAC, client, wdst, make([]byte, 200))
	expectReject(t, cw, RejectTruncated)

	// Correct destination address but wrong ingress interface (weak host model).
	cp.inject(t, cp.self, client, qdst, []byte("cross-interface"))
	expectReject(t, q, RejectInterface)

	// Other multicast groups are neither joined nor delivered.
	cp.inject(t, multicastMAC(netip.MustParseAddr("239.255.255.251")), client, netip.MustParseAddrPort("239.255.255.251:1900"), []byte("other group"))
	expectNothing(t, cs)

	// Source port zero is structurally rejected.
	cp.inject(t, multicastMAC(group), netip.MustParseAddrPort("192.0.2.50:0"), grp, []byte("port zero"))
	expectReject(t, cs, RejectSource)

	// Origin oracle against this namespace's addresses.
	if probeOrigin(clientAddr) != policy.Local || probeOrigin(deviceAddr) != policy.Local || probeOrigin(client.Addr()) != policy.NonLocal {
		t.Fatal("origin oracle")
	}

	// Close unblocks a pending Receive and releases every descriptor.
	done := make(chan error, 1)
	go func() {
		cs.SetReadDeadline(time.Time{})
		_, err := cs.Receive()
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Receive not unblocked by Close")
	}
	if after := openFDs(t); after != before {
		t.Fatal("descriptor leak", before, after)
	}
}

func TestLinuxNamespaceEgress(t *testing.T) {
	netns(t)
	tr, err := Open(exampleConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	cp, dp := openPeer(t, "client0p", "client0"), openPeer(t, "device0p", "device0")
	cs := socketByRole(t, tr, ClientSSDP)
	now := clock(10)
	type tc struct {
		name    string
		e       policy.Endpoint
		at, not *peer
		dstMAC  net.HardwareAddr
		ttl     byte
		srcPort uint16
	}
	for _, c := range []tc{
		{"search", searchEP(), dp, cp, multicastMAC(group), 2, 41900},
		{"notify", notifyEP(), cp, dp, multicastMAC(group), 2, 1900},
		{"response", responseEP("192.0.2.50:50000"), cp, dp, cp.ifi.HardwareAddr, 0, 1900},
		{"wake", wakeEP(), dp, cp, broadcastMAC, 0, 0},
	} {
		cp.drain()
		dp.drain()
		payload := "synthetic " + c.name
		if c.name == "wake" {
			payload = string(make([]byte, 102))
		}
		r := tr.send(payload, c.e, 100, now)
		if r.Kind != service.Accepted || !r.Attempted || r.AttemptAt != 10 {
			t.Fatal(c.name, r)
		}
		got, ok := c.at.capture(t, c.e.Destination.Port())
		if !ok || got.dst != c.e.Destination || got.src.Addr() != c.e.SourceIP || string(got.payload) != payload || got.dstMAC.String() != c.dstMAC.String() {
			t.Fatalf("%s: %+v %v", c.name, got, ok)
		}
		if c.srcPort != 0 && got.src.Port() != c.srcPort || c.srcPort == 0 && got.src.Port() == 0 {
			t.Fatal(c.name, "source port", got.src)
		}
		if c.ttl != 0 && got.ttl != c.ttl {
			t.Fatal(c.name, "multicast TTL", got.ttl)
		}
		if leaked, ok := c.not.capture(t, c.e.Destination.Port()); ok {
			t.Fatalf("%s leaked to the other interface: %+v", c.name, leaked)
		}
	}
	// Multicast loopback is disabled: our own Notify is not received locally.
	expectNothing(t, cs)

	// Endpoint without an exact socket: NotSent, nothing on either wire.
	cp.drain()
	dp.drain()
	if r := tr.send("x", responseEP("203.0.113.5:50000"), 100, now); r.Attempted || r.Reason != ReasonEndpoint {
		t.Fatal(r)
	}
	if _, ok := cp.capture(t, 50000); ok {
		t.Fatal("off-link response transmitted")
	}
	// Deadline sampled immediately before the syscall.
	if r := tr.send("x", searchEP(), 10, now); r.Attempted || r.Reason != ReasonDeadline {
		t.Fatal(r)
	}
	if _, ok := dp.capture(t, 1900); ok {
		t.Fatal("expired search transmitted")
	}
}

func ipCmd(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatal(args, err, string(out))
	}
}

var clientBroadcast = netip.MustParseAddr("192.0.2.255")

// udpDrops returns the kernel drop column of /proc/net/udp for the socket
// bound to local port (host-wide diagnostic, used here only to cross-check).
func udpDrops(t *testing.T, port uint16) (uint64, bool) {
	t.Helper()
	b, err := os.ReadFile("/proc/net/udp")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(l)
		if len(f) < 13 || !strings.HasSuffix(f[1], fmt.Sprintf(":%04X", port)) {
			continue
		}
		n, err := strconv.ParseUint(f[len(f)-1], 10, 64)
		return n, err == nil
	}
	return 0, false
}

// TestLinuxNamespaceKernelDrops (F3): overflow a real receive queue, then show
// that SO_RXQ_OVFL reports the drops on the next received datagram and that
// the count matches the kernel's per-socket drop counter.
func TestLinuxNamespaceKernelDrops(t *testing.T) {
	netns(t)
	cp := openPeer(t, "client0p", "client0")
	tr, err := Open(exampleConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	wake := socketByRole(t, tr, ClientWake)
	src := netip.MustParseAddrPort("192.0.2.50:40000")
	dst := netip.AddrPortFrom(clientBroadcast, 9)
	payload := make([]byte, 102)
	for i := 0; i < 4000; i++ {
		cp.inject(t, broadcastMAC, src, dst, payload)
	}
	received := 0
	for {
		if _, err := receive(t, wake, 200*time.Millisecond); errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		received++
	}
	cp.inject(t, broadcastMAC, src, dst, payload) // carries the cumulative count
	if _, err := receive(t, wake, time.Second); err != nil {
		t.Fatal(err)
	}
	got := wake.KernelDrops()
	kernel, ok := udpDrops(t, 9)
	t.Logf("received=%d SO_RXQ_OVFL total=%d /proc/net/udp drops=%d (%v)", received, got, kernel, ok)
	if got == 0 || uint64(received)+got < 4000 {
		t.Fatal("drops not observed", received, got)
	}
	if ok && kernel != got {
		t.Fatal("mismatch with kernel socket counter", kernel, got)
	}
	if other := socketByRole(t, tr, ClientSSDP).KernelDrops(); other != 0 {
		t.Fatal("drops attributed to another socket", other)
	}
}

// TestLinuxNamespaceTopologyChange (F2) mutates the namespace; netns.sh runs
// it alone after the other tests. Removal, readdressing, link down and
// replacement with the same name are reported; restoration is accepted again.
func TestLinuxNamespaceTopologyChange(t *testing.T) {
	netns(t)
	if os.Getenv("CERBIX_TRANSPORT_TOPOLOGY") != "1" {
		t.Skip("topology step is performed by testdata/netns.sh")
	}
	tr, err := Open(exampleConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	ok := func(step string) {
		t.Helper()
		if err := tr.CheckTopology(); err != nil {
			t.Fatal(step, err)
		}
	}
	changed := func(step string) {
		t.Helper()
		err := tr.CheckTopology()
		if !errors.Is(err, ErrTopologyChanged) {
			t.Fatal(step, err)
		}
		t.Logf("%s: %v", step, err)
	}
	ok("initial")
	ipCmd(t, "addr", "del", "198.51.100.2/24", "dev", "device0")
	changed("address removed")
	ipCmd(t, "addr", "add", "198.51.100.3/24", "broadcast", "198.51.100.255", "dev", "device0")
	changed("address changed")
	ipCmd(t, "addr", "del", "198.51.100.3/24", "dev", "device0")
	ipCmd(t, "addr", "add", "198.51.100.2/24", "broadcast", "198.51.100.255", "dev", "device0")
	ok("address restored")
	ipCmd(t, "link", "set", "client0", "down")
	changed("link down")
	ipCmd(t, "link", "set", "client0", "up")
	ok("link up")
	ipCmd(t, "link", "del", "device0")
	changed("interface removed")
	ipCmd(t, "link", "add", "device0", "type", "veth", "peer", "name", "device0p")
	if _, err := os.Stat("/sys/class/net/device0p"); err != nil {
		ipCmd(t, "link", "set", "veth0", "name", "device0p") // BusyBox ip names the peer veth0
	}
	ipCmd(t, "addr", "add", "198.51.100.2/24", "broadcast", "198.51.100.255", "dev", "device0")
	ipCmd(t, "link", "set", "device0", "up")
	ipCmd(t, "link", "set", "device0p", "up")
	changed("interface replaced")
	// The process exits on a change; a new start succeeds only on a valid topology.
	tr.Close()
	if err := tr.CheckTopology(); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	tr2, err := Open(exampleConfig(t))
	if err != nil {
		t.Fatal("restart on the restored topology", err)
	}
	tr2.Close()
}

// Runs last: takes the device link down to observe a real attempted failure.
func TestLinuxNamespaceZAttemptedFailure(t *testing.T) {
	netns(t)
	if os.Getenv("CERBIX_TRANSPORT_LINKDOWN") != "1" {
		t.Skip("link-down step is performed by testdata/netns.sh")
	}
	tr, err := Open(exampleConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	ipCmd(t, "link", "set", "device0", "down")
	if err := tr.CheckTopology(); !errors.Is(err, ErrTopologyChanged) {
		t.Fatal("link down not detected", err)
	}
	if _, err := Open(exampleConfig(t)); err == nil {
		t.Fatal("opened on a down interface")
	}
	r := tr.send(string(make([]byte, 102)), wakeEP(), 100, clock(1))
	if !r.Attempted || r.Kind == service.Accepted || r.Kind == service.NotSent || r.Errno == 0 || r.Outcome().Kind == service.NotSent {
		t.Fatal(r)
	}
	t.Logf("link down: kind=%d errno=%v", r.Kind, r.Errno)
}

func TestLinuxNamespaceOpenFailures(t *testing.T) {
	netns(t)
	for name, edit := range map[string]func(*config.Config){
		"address mismatch": func(c *config.Config) { c.Interfaces.Device.Address = netip.MustParseAddr("198.51.100.3") },
		"prefix mismatch": func(c *config.Config) {
			c.Interfaces.Device.Prefix = netip.MustParsePrefix("198.51.100.0/25")
			c.Interfaces.Device.Broadcast = netip.MustParseAddr("198.51.100.127")
			c.Devices[0].Address = netip.MustParseAddr("198.51.100.10")
		},
		"late interface missing": func(c *config.Config) { c.Interfaces.Device.Name = "cbxmissing1" },
	} {
		cfg := cloneConfig(exampleConfig(t))
		edit(&cfg)
		if err := config.Validate(cfg); err != nil {
			t.Fatal(name, err)
		}
		before := openFDs(t)
		if tr, err := Open(cfg); tr != nil || err == nil {
			t.Fatal(name, tr, err)
		}
		if after := openFDs(t); after != before {
			t.Fatal(name, "descriptor leak", before, after)
		}
	}
	// A conflicting exclusive bind fails the whole topology after earlier sockets opened.
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: 41900, Addr: deviceAddr.As4()}); err != nil {
		t.Fatal(err)
	}
	before := openFDs(t)
	if tr, err := Open(exampleConfig(t)); tr != nil || !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatal(tr, err)
	}
	if after := openFDs(t); after != before {
		t.Fatal("partial initialization leaked", before, after)
	}
}

// Run by testdata/netns.sh as an unprivileged user: no capability is needed
// except binding WoL port 9, governed by net.ipv4.ip_unprivileged_port_start.
func TestLinuxNamespaceUnprivileged(t *testing.T) {
	netns(t)
	if os.Geteuid() == 0 {
		t.Skip("run as a non-root user without capabilities")
	}
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_unprivileged_port_start")
	if err != nil {
		t.Fatal(err)
	}
	start := strings.TrimSpace(string(b))
	tr, err := Open(exampleConfig(t))
	t.Logf("uid=%d ip_unprivileged_port_start=%s open error=%v", os.Geteuid(), start, err)
	if n, _ := strconv.Atoi(start); n <= 9 {
		if err != nil {
			t.Fatal(err)
		}
		tr.Close()
	} else if !errors.Is(err, syscall.EACCES) {
		t.Fatal("expected EACCES only for port 9", err)
	}
	cfg := exampleConfig(t)
	cfg.WoL.Enabled = false
	cfg.Devices[0].WoL = nil
	if tr, err = Open(cfg); err != nil {
		t.Fatal("SSDP-only topology must not need privileges", err)
	}
	tr.Close()
}
