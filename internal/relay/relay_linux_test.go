//go:build linux

package relay

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"os"
	goruntime "runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

// The packet helpers mirror internal/transport's namespace tests: frames are
// injected and captured with AF_PACKET on the veth peers of the relay's
// interfaces, so the relay sees genuine foreign traffic.

func netns(t *testing.T) {
	if os.Getenv("CERBIX_RELAY_NETTEST") != "1" {
		t.Skip("set CERBIX_RELAY_NETTEST=1 in an isolated namespace (testdata/netns.sh)")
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
	t.Cleanup(func() { syscall.Close(fd) })
	return &peer{fd: fd, ifi: ifi, self: r.HardwareAddr}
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

func frame(dstMAC, srcMAC net.HardwareAddr, src, dst netip.AddrPort, payload []byte) []byte {
	b := make([]byte, 42+len(payload))
	copy(b, dstMAC)
	copy(b[6:], srcMAC)
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	ip := b[14:34]
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(28+len(payload)))
	s, d := src.Addr().As4(), dst.Addr().As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	binary.BigEndian.PutUint16(ip[10:], checksum(ip))
	binary.BigEndian.PutUint16(b[34:], src.Port())
	binary.BigEndian.PutUint16(b[36:], dst.Port())
	binary.BigEndian.PutUint16(b[38:], uint16(8+len(payload)))
	copy(b[42:], payload)
	return b
}

var broadcastMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

func multicastMAC(a netip.Addr) net.HardwareAddr {
	b := a.As4()
	return net.HardwareAddr{0x01, 0x00, 0x5e, b[1] & 0x7f, b[2], b[3]}
}

func (p *peer) inject(t *testing.T, dstMAC net.HardwareAddr, src, dst netip.AddrPort, payload []byte) {
	t.Helper()
	if err := syscall.Sendto(p.fd, frame(dstMAC, p.ifi.HardwareAddr, src, dst, payload), 0, &syscall.SockaddrLinklayer{Ifindex: p.ifi.Index, Halen: 6}); err != nil {
		t.Fatal(err)
	}
}

type captured struct {
	src, dst netip.AddrPort
	ttl      byte
	payload  []byte
	at       time.Time
}

// capture returns the next IPv4/UDP frame the relay sent to this peer with
// destination port dport, or false after wait.
func (p *peer) capture(dport uint16, wait time.Duration) (captured, bool) {
	buf := make([]byte, 65536)
	deadline := time.Now().Add(wait)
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
		c := captured{ttl: b[22], at: time.Now()}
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

// quiet reports whether no relay-sent UDP frame reaches the peer for wait.
func (p *peer) quiet(t *testing.T, wait time.Duration) {
	t.Helper()
	buf := make([]byte, 65536)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		n, from, err := syscall.Recvfrom(p.fd, buf, 0)
		if err != nil {
			continue
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
			continue
		}
		if n >= 42 && binary.BigEndian.Uint16(buf[12:]) == 0x0800 && buf[23] == 17 {
			t.Fatalf("unexpected egress to %s: % x", p.ifi.Name, buf[30:38])
		}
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

func TestLinuxRelayEndToEnd(t *testing.T) {
	netns(t)
	cfg := testConfig(t)
	cp, dp := openPeer(t, "client0p", "client0"), openPeer(t, "device0p", "device0")
	fds, routines := openFDs(t), goruntime.NumGoroutine()
	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, cfg, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "relay started") {
		if time.Now().After(deadline) {
			t.Fatal("relay did not start", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	host := netip.MustParseAddrPort("192.0.2.50:50000")
	devSSDP := netip.AddrPortFrom(device, 1900)
	query := netip.AddrPortFrom(cfg.Interfaces.Device.Address, cfg.SSDP.QueryPort)
	mac := exampleMAC(t, cfg)
	unknown := mac
	unknown[5] ^= 1

	// Unauthorized traffic produces no egress on either side.
	cp.inject(t, multicastMAC(group.Addr()), host, group, searchWire("urn:example:not-allowed:1"))
	dp.inject(t, multicastMAC(group.Addr()), netip.MustParseAddrPort("198.51.100.99:1900"), group, notifyWire(1))
	dp.inject(t, dp.self, devSSDP, query, responseWire()) // no pending Search
	cp.inject(t, broadcastMAC, netip.MustParseAddrPort("192.0.2.50:40000"), netip.AddrPortFrom(cfg.Interfaces.Client.Broadcast, 9), wakeWire(t, unknown))
	dp.quiet(t, 300*time.Millisecond)
	cp.quiet(t, 100*time.Millisecond)

	// Search: client multicast -> device multicast from query_port, TTL 2.
	cp.inject(t, multicastMAC(group.Addr()), host, group, searchWire(root))
	s, ok := dp.capture(1900, time.Second)
	if !ok || s.dst != group || s.src != query || s.ttl != byte(cfg.SSDP.MulticastTTL) || !strings.HasPrefix(string(s.payload), "M-SEARCH") {
		t.Fatalf("search %+v %v", s, ok)
	}
	cp.quiet(t, 100*time.Millisecond) // no leak back to the client side

	// Response: device unicast to the query socket -> client unicast from 1900.
	dp.inject(t, dp.self, devSSDP, query, responseWire())
	r, ok := cp.capture(host.Port(), time.Second)
	if !ok || r.dst != host || r.src != netip.AddrPortFrom(cfg.Interfaces.Client.Address, 1900) || !strings.HasPrefix(string(r.payload), "HTTP/1.1 200 OK") {
		t.Fatalf("response %+v %v", r, ok)
	}

	// Notify: device multicast -> client multicast from 1900.
	dp.inject(t, multicastMAC(group.Addr()), devSSDP, group, notifyWire(2))
	n, ok := cp.capture(1900, time.Second)
	if !ok || n.dst != group || n.src != netip.AddrPortFrom(cfg.Interfaces.Client.Address, 1900) || !strings.HasPrefix(string(n.payload), "NOTIFY") {
		t.Fatalf("notify %+v %v", n, ok)
	}
	dp.quiet(t, 100*time.Millisecond)

	// Wake: client broadcast -> send_count standard frames to device broadcast.
	cp.inject(t, broadcastMAC, netip.MustParseAddrPort("192.0.2.50:40000"), netip.AddrPortFrom(cfg.Interfaces.Client.Broadcast, 9), wakeWire(t, mac))
	want, _ := wol.BuildStandard(mac)
	var times []time.Time
	for i := 0; i < cfg.WoL.SendCount; i++ {
		w, ok := dp.capture(9, 2*time.Second)
		if !ok || w.dst != netip.AddrPortFrom(cfg.Interfaces.Device.Broadcast, 9) || w.src.Addr() != cfg.Interfaces.Device.Address || string(w.payload) != string(want[:]) {
			t.Fatalf("wake %d %+v %v", i, w, ok)
		}
		times = append(times, w.at)
	}
	for i := 1; i < len(times); i++ {
		// Capture timestamps are coarse; the scheduler's spacing is exact in
		// the fake-clock tests. Here only a gross violation is rejected.
		if times[i].Sub(times[i-1]) < cfg.WoL.SendInterval/2 {
			t.Fatal("wake spacing", times)
		}
	}
	if _, ok := dp.capture(9, cfg.WoL.SendInterval*3); ok {
		t.Fatal("more wake frames than send_count")
	}
	cp.quiet(t, 100*time.Millisecond)

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown hung")
	}
	if got := openFDs(t); got != fds {
		t.Fatal("descriptor leak", fds, got)
	}
	deadline = time.Now().Add(2 * time.Second)
	for goruntime.NumGoroutine() > routines {
		if time.Now().After(deadline) {
			t.Fatal("goroutine leak", routines, goruntime.NumGoroutine())
		}
		time.Sleep(10 * time.Millisecond)
	}
	out := logs.String()
	for _, private := range []string{"192.0.2.50", "198.51.100.10", "02:00:00:00:00", "M-SEARCH", "not-allowed"} {
		if strings.Contains(out, private) {
			t.Fatal("logged", private, out)
		}
	}
	t.Log(out)
}
