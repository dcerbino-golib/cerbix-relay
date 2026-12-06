//go:build linux

package main

// Executable-level integration tests (M3.4). They start the real cerbix-relay
// binary named by CERBIX_RELAY_BIN as a separate process inside a DISPOSABLE
// network namespace prepared by testdata/exec-netns.sh, and observe it only
// through real packets on the veth peers, its exit code, stderr and /proc.
// They are skipped unless CERBIX_RELAY_EXECTEST=1. Never run them on a host or
// production namespace: they create and change synthetic links only.
//
// The packet helpers intentionally duplicate internal/relay's namespace test
// helpers: test code in different packages cannot share them without adding a
// production package for tests only.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

const (
	root  = "upnp:rootdevice"
	macA  = "02:00:00:00:00:10"
	macB  = "02:00:00:00:00:11"
	nobod = 65534
)

var (
	group      = netip.MustParseAddrPort("239.255.255.250:1900")
	query      = netip.MustParseAddrPort("198.51.100.2:41900")
	clientSSDP = netip.MustParseAddrPort("192.0.2.2:1900")
	clientBC   = netip.MustParseAddrPort("192.0.2.255:9")
	deviceBC   = netip.MustParseAddrPort("198.51.100.255:9")
	devA       = netip.MustParseAddrPort("198.51.100.10:1900")
	h50        = netip.MustParseAddrPort("192.0.2.50:50000")
	h51        = netip.MustParseAddrPort("192.0.2.51:50000")
	h52        = netip.MustParseAddrPort("192.0.2.52:50000")
	wakeHost   = netip.MustParseAddrPort("192.0.2.60:40000")
	outsider   = netip.MustParseAddrPort("192.0.2.200:50000") // outside client_sources
)

func execEnv(t *testing.T) string {
	t.Helper()
	if os.Getenv("CERBIX_RELAY_EXECTEST") != "1" {
		t.Skip("set CERBIX_RELAY_EXECTEST=1 in an isolated namespace (testdata/exec-netns.sh)")
	}
	bin := os.Getenv("CERBIX_RELAY_BIN")
	if bin == "" {
		t.Fatal("CERBIX_RELAY_BIN is required")
	}
	return bin
}

// ---- synthetic configuration ----

type edit func(m map[string]any)

// writeConfig derives a synthetic configuration from configs/example.json:
// client_sources narrowed to 192.0.2.0/25, a strict SSDP device A with a WoL
// MAC and a WoL-only device B. The file and its directory are world-readable
// so unprivileged runs can open it.
func writeConfig(t *testing.T, edits ...edit) string {
	t.Helper()
	data, err := os.ReadFile("../../configs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	m["client_sources"] = []any{"192.0.2.0/25"}
	m["limits"] = map[string]any{"ssdp_datagram_bytes": 1024}
	m["devices"] = []any{
		map[string]any{"id": "screen-a", "address": "198.51.100.10",
			"ssdp": map[string]any{"profile": "strict", "st": []any{root}, "nt": []any{root}, "nts": []any{"ssdp:alive", "ssdp:byebye"},
				"location": map[string]any{"hosts": []any{"198.51.100.10"}, "schemes": []any{"http"}, "ports": []any{80}}},
			"wol": map[string]any{"mac": macA}},
		map[string]any{"id": "screen-b", "address": "198.51.100.11", "wol": map[string]any{"mac": macB}},
	}
	for _, e := range edits {
		e(m)
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "cerbix-exec-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "relay.json")
	if err := os.WriteFile(p, out, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func section(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }

func ssdpOnly(m map[string]any) {
	section(m, "wol")["enabled"] = false
	delete(section(m, "directions"), "wake")
	m["devices"] = m["devices"].([]any)[:1]
	delete(m["devices"].([]any)[0].(map[string]any), "wol")
}

func slowWake(m map[string]any) { section(m, "wol")["send_interval_ms"] = 1000 }

// ---- process control ----

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type proc struct {
	cmd    *exec.Cmd
	logs   *lockedBuffer
	done   chan struct{}
	exitAt time.Time
}

func launch(t *testing.T, bin string, attr *syscall.SysProcAttr, args ...string) *proc {
	t.Helper()
	p := &proc{cmd: exec.Command(bin, args...), logs: &lockedBuffer{}, done: make(chan struct{})}
	p.cmd.Stdout, p.cmd.Stderr, p.cmd.SysProcAttr = p.logs, p.logs, attr
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		p.cmd.Wait()
		p.exitAt = time.Now()
		close(p.done)
	}()
	t.Cleanup(func() {
		select {
		case <-p.done:
		default:
			p.cmd.Process.Kill()
			<-p.done
		}
	})
	return p
}

// started waits for "relay started" or an early exit.
func (p *proc) started(t *testing.T) bool {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(p.logs.String(), "relay started") {
			return true
		}
		select {
		case <-p.done:
			return false
		case <-time.After(10 * time.Millisecond):
		}
	}
	return false
}

func (p *proc) ready(t *testing.T) {
	t.Helper()
	if !p.started(t) {
		t.Fatalf("relay did not start:\n%s", p.logs.String())
	}
}

// stop sends sig and returns the exit code and the shutdown latency.
func (p *proc) stop(t *testing.T, sig syscall.Signal) (int, time.Duration) {
	t.Helper()
	at := time.Now()
	if err := p.cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	return p.exit(t, at)
}

func (p *proc) exit(t *testing.T, since time.Time) (int, time.Duration) {
	t.Helper()
	select {
	case <-p.done:
	case <-time.After(10 * time.Second):
		t.Fatalf("process did not exit:\n%s", p.logs.String())
	}
	return p.cmd.ProcessState.ExitCode(), p.exitAt.Sub(since)
}

var countersRE = regexp.MustCompile(`relay counters" ingress=(\d+) rejected=(\d+) denied=(\d+) accepted=(\d+) failed=(\d+) indeterminate=(\d+) not_sent=(\d+)`)

type counters struct{ ingress, rejected, denied, accepted, failed, indeterminate, notSent uint64 }

func parseCounters(t *testing.T, logs string) counters {
	t.Helper()
	m := countersRE.FindStringSubmatch(logs)
	if m == nil {
		t.Fatalf("no counters summary:\n%s", logs)
	}
	var v [7]uint64
	for i := range v {
		v[i], _ = strconv.ParseUint(m[i+1], 10, 64)
	}
	return counters{v[0], v[1], v[2], v[3], v[4], v[5], v[6]}
}

// orderly checks the shutdown evidence common to every clean stop.
func orderly(t *testing.T, p *proc, code int, took time.Duration) counters {
	t.Helper()
	out := p.logs.String()
	if code != exitOK || took > 3*time.Second {
		t.Fatalf("exit %d after %v:\n%s", code, took, out)
	}
	if !strings.Contains(out, `msg="relay stopped"`) || strings.Contains(out, "relay stopped\" error") {
		t.Fatalf("no orderly stop:\n%s", out)
	}
	if strings.Contains(out, "unreconciled") {
		t.Fatalf("unreconciled registry records:\n%s", out)
	}
	private(t, out)
	return parseCounters(t, out)
}

// private fails if a log contains synthetic peer identifiers or payload text.
func private(t *testing.T, out string) {
	t.Helper()
	for _, s := range []string{"192.0.2.5", "192.0.2.6", "192.0.2.200", "198.51.100.10", "198.51.100.11", "02:00:00:00:00", "M-SEARCH", "NOTIFY *", "uuid:", "THINQ", "rootdevice", "not-allowed"} {
		if strings.Contains(out, s) {
			t.Fatalf("log contains %q:\n%s", s, out)
		}
	}
}

// udpBound reports whether any UDP socket in this namespace is bound to port.
func udpBound(t *testing.T, port uint16) bool {
	t.Helper()
	b, err := os.ReadFile("/proc/net/udp")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Contains(string(b), fmt.Sprintf(":%04X ", port))
}

// ---- packets (AF_PACKET on the veth peers) ----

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
	tv := syscall.NsecToTimeval(int64(20 * time.Millisecond))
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

// dstMAC picks the link destination a real sender would use.
func (p *peer) dstMAC(dst netip.Addr) net.HardwareAddr {
	switch {
	case dst.IsMulticast():
		return multicastMAC(dst)
	case dst.As4()[3] == 255:
		return broadcastMAC
	}
	return p.self
}

func (p *peer) send(src, dst netip.AddrPort, payload []byte) error {
	return syscall.Sendto(p.fd, frame(p.dstMAC(dst.Addr()), p.ifi.HardwareAddr, src, dst, payload), 0, &syscall.SockaddrLinklayer{Ifindex: p.ifi.Index, Halen: 6})
}

func (p *peer) inject(t *testing.T, src, dst netip.AddrPort, payload []byte) {
	t.Helper()
	if err := p.send(src, dst, payload); err != nil {
		t.Fatal(err)
	}
}

type captured struct {
	src, dst netip.AddrPort
	ttl      byte
	payload  []byte
	at       time.Time
}

// next returns the next IPv4/UDP frame received by this peer (not sent by
// it), or false once deadline passes.
func (p *peer) next(buf []byte, deadline time.Time) (captured, bool) {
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
		c.payload = append([]byte(nil), b[42:n]...)
		return c, true
	}
	return captured{}, false
}

// collect returns every UDP frame the relay sent to this peer within wait.
func (p *peer) collect(wait time.Duration) []captured {
	buf := make([]byte, 65536)
	var out []captured
	deadline := time.Now().Add(wait)
	for {
		c, ok := p.next(buf, deadline)
		if !ok {
			return out
		}
		out = append(out, c)
	}
}

// capture returns the next frame to dst, failing on any other UDP frame.
func (p *peer) capture(t *testing.T, dst netip.AddrPort, wait time.Duration) captured {
	t.Helper()
	c, ok := p.next(make([]byte, 65536), time.Now().Add(wait))
	if !ok {
		t.Fatalf("no frame to %v on %s", dst, p.ifi.Name)
	}
	if c.dst != dst {
		t.Fatalf("unexpected frame on %s: %v -> %v", p.ifi.Name, c.src, c.dst)
	}
	return c
}

// quiet fails if any UDP frame reaches this peer from the relay within wait.
func (p *peer) quiet(t *testing.T, wait time.Duration) {
	t.Helper()
	if got := p.collect(wait); len(got) > 0 {
		t.Fatalf("unexpected egress on %s: %v -> %v (%d frames)", p.ifi.Name, got[0].src, got[0].dst, len(got))
	}
}

// ---- synthetic wire payloads ----

func searchWire(st string) []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + st + "\r\n\r\n")
}

func responseMsg(id byte, location string) string {
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nST: %s\r\nUSN: uuid:00112233-4455-6677-8899-aabbccddee%02x::%s\r\nLOCATION: %s\r\nSERVER: os/1 UPnP/1.0 app/1\r\nEXT:\r\n\r\n", root, id, root, location)
}

const goodLocation = "http://198.51.100.10/desc"

func notifyWire(n int) []byte {
	return []byte(fmt.Sprintf("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:byebye\r\nUSN: uuid:00112233-4455-6677-8899-%012x::upnp:rootdevice\r\n\r\n", n))
}

func mustMAC(t testing.TB, s string) wol.MAC {
	t.Helper()
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		t.Fatal(err)
	}
	return wol.MAC(hw)
}

func standard(t testing.TB, mac string) []byte {
	t.Helper()
	b, err := wol.BuildStandard(mustMAC(t, mac))
	if err != nil {
		t.Fatal(err)
	}
	return b[:]
}

// thinQ is the 113-byte variant: standard packet, six zero bytes, "THINQ".
func thinQ(t testing.TB, mac string) []byte {
	b := append(standard(t, mac), 0, 0, 0, 0, 0, 0)
	return append(b, "THINQ"...)
}

// expectWake checks send_count canonical frames to the device broadcast with
// a gross spacing check, and no further frame.
func expectWake(t *testing.T, dp *peer, mac string, count int, interval time.Duration) []time.Time {
	t.Helper()
	want := standard(t, mac)
	var at []time.Time
	for i := 0; i < count; i++ {
		w := dp.capture(t, deviceBC, interval+2*time.Second)
		if w.src.Addr() != query.Addr() || !bytes.Equal(w.payload, want) {
			t.Fatalf("wake frame %d from %v, %d bytes", i, w.src, len(w.payload))
		}
		at = append(at, w.at)
	}
	for i := 1; i < len(at); i++ {
		// Capture timestamps are coarse; exact spacing is unit-tested with a
		// fake clock. Only a gross violation is rejected here.
		if at[i].Sub(at[i-1]) < interval/2 {
			t.Fatal("wake spacing", at)
		}
	}
	dp.quiet(t, 3*interval)
	return at
}

// ---- §1 integration ----

func TestExecIntegration(t *testing.T) {
	bin := execEnv(t)
	cfg := writeConfig(t)
	cp, dp := openPeer(t, "client0p", "client0"), openPeer(t, "device0p", "device0")
	p := launch(t, bin, nil, "--config", cfg)
	p.ready(t)
	cp.collect(50 * time.Millisecond)
	dp.collect(50 * time.Millisecond)

	t.Run("unauthorized", func(t *testing.T) {
		cp.inject(t, h50, group, searchWire("urn:example:not-allowed:1"))                 // ST outside allowlist
		cp.inject(t, outsider, group, searchWire(root))                                   // source outside client_sources
		dp.inject(t, netip.MustParseAddrPort("198.51.100.99:1900"), group, notifyWire(1)) // unknown device
		dp.inject(t, devA, query, []byte(responseMsg(1, goodLocation)))                   // no pending Search
		cp.inject(t, wakeHost, clientBC, standard(t, "02:00:00:00:00:99"))                // unknown MAC
		cp.inject(t, netip.MustParseAddrPort("192.0.2.200:40000"), clientBC, standard(t, macA))
		dp.quiet(t, 400*time.Millisecond)
		cp.quiet(t, 100*time.Millisecond)
	})

	t.Run("malformed and oversized", func(t *testing.T) {
		pad := "X-PAD: " + strings.Repeat("p", 600) + "\r\n" // two pads: > 1024 bytes, < veth MTU
		over := strings.Replace(string(searchWire(root)), "\r\n\r\n", "\r\n"+pad+pad+"\r\n", 1)
		bad := standard(t, macA)
		bad[40] ^= 0xff
		badThinQ := thinQ(t, macB)
		badThinQ[len(badThinQ)-1] = 'X'
		cp.inject(t, h50, group, []byte("M-SEARCH * HTTP/1.1\r\nHOST\r\n\r\n"))
		cp.inject(t, h50, group, []byte(over))
		cp.inject(t, h50, group, []byte{0, 1, 2, 3})
		cp.inject(t, wakeHost, clientBC, bad)
		cp.inject(t, wakeHost, clientBC, standard(t, macA)[:60])
		cp.inject(t, wakeHost, clientBC, badThinQ)
		dp.inject(t, devA, query, []byte(strings.Replace(responseMsg(1, goodLocation), "EXT:\r\n", "EXT:\r\n"+pad+pad, 1)))
		dp.quiet(t, 400*time.Millisecond)
		cp.quiet(t, 100*time.Millisecond)
	})

	t.Run("wrong interface", func(t *testing.T) {
		dp.inject(t, netip.MustParseAddrPort("198.51.100.10:50000"), group, searchWire(root)) // Search from device side
		cp.inject(t, netip.MustParseAddrPort("192.0.2.50:1900"), group, notifyWire(3))        // Notify from client side
		dp.inject(t, netip.MustParseAddrPort("198.51.100.10:40000"), deviceBC, standard(t, macA))
		cp.inject(t, h50, netip.AddrPortFrom(clientSSDP.Addr(), query.Port()), []byte(responseMsg(1, goodLocation)))
		dp.quiet(t, 400*time.Millisecond)
		cp.quiet(t, 100*time.Millisecond)
	})

	t.Run("search response fanout concatenated", func(t *testing.T) {
		cp.inject(t, h50, group, searchWire(root))
		s := dp.capture(t, group, time.Second)
		if s.src != query || s.ttl != 2 || !strings.HasPrefix(string(s.payload), "M-SEARCH") || !strings.Contains(strings.ToLower(string(s.payload)), root) {
			t.Fatalf("search egress %v -> %v ttl %d: %q", s.src, s.dst, s.ttl, s.payload)
		}
		cp.inject(t, h51, group, searchWire(root))
		extra := dp.collect(300 * time.Millisecond) // a second Search may or may not be sent
		for _, e := range extra {
			if e.dst != group || e.src != query {
				t.Fatalf("unexpected device egress %v -> %v", e.src, e.dst)
			}
		}
		t.Logf("device-side Search frames for two client Searches: %d", 1+len(extra))
		cp.quiet(t, 100*time.Millisecond) // nothing reflected to clients
		dp.inject(t, devA, query, []byte(responseMsg(1, goodLocation)+responseMsg(2, goodLocation)))
		got := map[netip.AddrPort]string{}
		frames := cp.collect(500 * time.Millisecond)
		for _, f := range frames {
			if f.src != clientSSDP || f.ttl == 0 || !strings.HasPrefix(string(f.payload), "HTTP/1.1 200 OK") {
				t.Fatalf("response egress %v -> %v", f.src, f.dst)
			}
			got[f.dst] += string(f.payload)
		}
		for _, h := range []netip.AddrPort{h50, h51} {
			if !strings.Contains(got[h], "aabbccddee01") || !strings.Contains(got[h], "aabbccddee02") {
				t.Fatalf("client %v did not receive both concatenated messages (%d frames total)", h, len(frames))
			}
		}
		if len(got) != 2 {
			t.Fatalf("responses to %d endpoints", len(got))
		}
		t.Logf("client-side Response frames for one 2-message datagram and 2 subscribers: %d (ttl %d)", len(frames), frames[0].ttl)
		dp.quiet(t, 100*time.Millisecond)
	})

	t.Run("location policy", func(t *testing.T) {
		cp.inject(t, h52, group, searchWire(root))
		dp.collect(300 * time.Millisecond)
		dp.inject(t, devA, query, []byte(responseMsg(3, "http://198.51.100.10:8080/desc"))) // port outside allowlist
		dp.inject(t, devA, query, []byte(responseMsg(3, "http://198.51.100.99/desc")))      // host outside allowlist
		cp.quiet(t, 300*time.Millisecond)
		dp.inject(t, devA, query, []byte(responseMsg(4, goodLocation)))
		seen := false
		for _, f := range cp.collect(500 * time.Millisecond) {
			seen = seen || f.dst == h52 && strings.Contains(string(f.payload), "aabbccddee04")
		}
		if !seen {
			t.Fatal("authorized Response after rejected LOCATIONs not delivered")
		}
	})

	t.Run("notify and duplicate", func(t *testing.T) {
		dp.inject(t, devA, group, notifyWire(7))
		n := cp.capture(t, group, time.Second)
		if n.src != clientSSDP || n.ttl != 2 || !strings.HasPrefix(string(n.payload), "NOTIFY") {
			t.Fatalf("notify egress %v -> %v ttl %d", n.src, n.dst, n.ttl)
		}
		dp.inject(t, devA, group, notifyWire(7)) // inside dedup_window_ms
		cp.quiet(t, 300*time.Millisecond)
		dp.quiet(t, 100*time.Millisecond)
	})

	t.Run("wake standard and thinq", func(t *testing.T) {
		cp.inject(t, wakeHost, clientBC, standard(t, macA))
		expectWake(t, dp, macA, 3, 200*time.Millisecond)
		cp.inject(t, wakeHost, clientBC, thinQ(t, macB))
		expectWake(t, dp, macB, 3, 200*time.Millisecond) // converted to 102 bytes
		cp.quiet(t, 100*time.Millisecond)
	})

	// Last: a real failed send on a down link (F2). The failed outcome is
	// attested and counted first; then the immediate topology check stops the
	// relay with exit code 1 instead of leaving it running degraded.
	time.Sleep(2200 * time.Millisecond) // device A cooldown from its last send
	if out, err := exec.Command("ip", "link", "set", "device0", "down").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	t.Cleanup(func() { exec.Command("ip", "link", "set", "device0", "up").Run() })
	down := time.Now()
	cp.inject(t, wakeHost, clientBC, standard(t, macA))
	code, took := p.exit(t, down)
	logs := p.logs.String()
	c := parseCounters(t, logs)
	t.Logf("exit %d %v after link down; counters %+v", code, took, c)
	if code != exitFailure || !strings.Contains(logs, "interface topology changed") || took > 3*time.Second {
		t.Fatalf("link down: exit %d after %v:\n%s", code, took, logs)
	}
	if c.rejected == 0 || c.denied == 0 || c.accepted == 0 || c.failed == 0 || c.indeterminate != 0 {
		t.Fatalf("counters %+v", c)
	}
	if udpBound(t, query.Port()) || udpBound(t, 1900) || udpBound(t, clientBC.Port()) {
		t.Fatal("sockets not released")
	}
	private(t, logs)
	if out, err := exec.Command("ip", "link", "set", "device0", "up").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
}

// ---- §2 lifecycle ----

func TestExecLifecycle(t *testing.T) {
	bin := execEnv(t)
	cfg := writeConfig(t)
	cp, dp := openPeer(t, "client0p", "client0"), openPeer(t, "device0p", "device0")

	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run("idle "+sig.String(), func(t *testing.T) {
			p := launch(t, bin, nil, "--config", cfg)
			p.ready(t)
			code, took := p.stop(t, sig)
			c := orderly(t, p, code, took)
			t.Logf("exit %d after %v counters %+v", code, took, c)
		})
	}

	t.Run("SIGTERM during traffic", func(t *testing.T) {
		p := launch(t, bin, nil, "--config", cfg)
		p.ready(t)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		var sent, failed int
		var lastErr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				h := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i%40)}), 50000)
				for _, err := range []error{
					cp.send(h, group, searchWire(root)),
					dp.send(devA, query, []byte(responseMsg(byte(i), goodLocation))),
					cp.send(h, group, []byte("garbage")),
				} {
					if err != nil {
						failed, lastErr = failed+1, err
					} else {
						sent++
					}
				}
				time.Sleep(time.Millisecond)
			}
		}()
		time.Sleep(time.Second)
		code, took := p.stop(t, syscall.SIGTERM)
		close(stop)
		wg.Wait()
		c := orderly(t, p, code, took)
		t.Logf("exit %d after %v counters %+v; injected %d, injection errors %d (%v)", code, took, c, sent, failed, lastErr)
	})

	t.Run("cancel pending search", func(t *testing.T) {
		p := launch(t, bin, nil, "--config", cfg)
		p.ready(t)
		cp.collect(20 * time.Millisecond)
		dp.collect(20 * time.Millisecond)
		cp.inject(t, h50, group, searchWire(root))
		dp.capture(t, group, time.Second) // the Search is pending for pending_ttl_ms
		code, took := p.stop(t, syscall.SIGTERM)
		c := orderly(t, p, code, took)
		dp.inject(t, devA, query, []byte(responseMsg(9, goodLocation)))
		cp.quiet(t, 300*time.Millisecond)
		t.Logf("exit %d after %v counters %+v", code, took, c)
	})

	t.Run("cancel wake sequence", func(t *testing.T) {
		p := launch(t, bin, nil, "--config", writeConfig(t, slowWake))
		p.ready(t)
		dp.collect(20 * time.Millisecond)
		cp.inject(t, wakeHost, clientBC, standard(t, macA))
		dp.capture(t, deviceBC, 2*time.Second) // first of three frames, 1 s apart
		code, took := p.stop(t, syscall.SIGTERM)
		c := orderly(t, p, code, took)
		dp.quiet(t, 2500*time.Millisecond) // the remaining frames are never sent
		if c.accepted != 1 {
			t.Fatalf("accepted %d, want 1 (%+v)", c.accepted, c)
		}
		t.Logf("exit %d after %v counters %+v", code, took, c)
	})

	t.Run("startup failure port in use", func(t *testing.T) {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: int(query.Port()), Addr: query.Addr().As4()}); err != nil {
			t.Fatal(err)
		}
		p := launch(t, bin, nil, "--config", cfg)
		code, took := p.exit(t, time.Now())
		out := p.logs.String()
		if code != exitFailure || !strings.Contains(out, "address already in use") || strings.Contains(out, "relay started") {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		private(t, out)
		t.Logf("exit %d after %v", code, took)
	})

	t.Run("socket release and restart", func(t *testing.T) {
		for i := 0; i < 3; i++ {
			if udpBound(t, query.Port()) || udpBound(t, clientBC.Port()) {
				t.Fatal("port still bound before start", i)
			}
			p := launch(t, bin, nil, "--config", cfg)
			p.ready(t)
			if !udpBound(t, query.Port()) {
				t.Fatal("query port not bound while running")
			}
			code, took := p.stop(t, syscall.SIGTERM)
			orderly(t, p, code, took)
		}
		if udpBound(t, query.Port()) || udpBound(t, 1900) || udpBound(t, clientBC.Port()) {
			t.Fatal("sockets not released after stop")
		}
	})
}

// TestExecNonlocalBind checks the fail-closed startup refusal when the
// disposable namespace allows nonlocal binds (docker --sysctl
// net.ipv4.ip_nonlocal_bind=1); it is skipped otherwise.
func TestExecNonlocalBind(t *testing.T) {
	bin := execEnv(t)
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_nonlocal_bind")
	if err != nil || strings.TrimSpace(string(b)) != "1" {
		t.Skip("requires net.ipv4.ip_nonlocal_bind=1 in the disposable namespace")
	}
	p := launch(t, bin, nil, "--config", writeConfig(t))
	code, took := p.exit(t, time.Now())
	out := p.logs.String()
	if code != exitFailure || !strings.Contains(out, "ip_nonlocal_bind") || strings.Contains(out, "relay started") || udpBound(t, query.Port()) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	private(t, out)
	t.Logf("exit %d after %v", code, took)
}

// TestExecRuntimeInterfaceRemoval deletes the device veth pair under a running,
// idle relay (F2). The periodic topology check must stop it by itself with
// exit code 1 within a bounded time, releasing every socket. It is
// destructive for the namespace and runs last, on its own.
func TestExecRuntimeInterfaceRemoval(t *testing.T) {
	bin := execEnv(t)
	if os.Getenv("CERBIX_RELAY_DESTRUCTIVE") != "1" {
		t.Skip("set CERBIX_RELAY_DESTRUCTIVE=1; deletes device0")
	}
	cfg := writeConfig(t)
	p := launch(t, bin, nil, "--config", cfg)
	p.ready(t)
	removed := time.Now()
	if out, err := exec.Command("ip", "link", "del", "device0").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	code, took := p.exit(t, removed)
	out := p.logs.String()
	if code != exitFailure || !strings.Contains(out, "interface topology changed") || took > 3*time.Second {
		t.Fatalf("exit %d after %v:\n%s", code, took, out)
	}
	if udpBound(t, query.Port()) || udpBound(t, 1900) || udpBound(t, clientBC.Port()) {
		t.Fatal("sockets not released after topology exit")
	}
	private(t, out)
	t.Logf("relay exited %d %v after interface removal", code, took)
	// A restart cannot resume on the invalid topology.
	r := launch(t, bin, nil, "--config", cfg)
	if code, _ := r.exit(t, time.Now()); code != exitFailure || strings.Contains(r.logs.String(), "relay started") {
		t.Fatalf("restart on invalid topology: exit %d\n%s", code, r.logs.String())
	}
}

// ---- §3 non-root ----

func portStart(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_unprivileged_port_start")
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func unprivileged(ambient ...uintptr) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobod, Gid: nobod, NoSetGroups: true}, AmbientCaps: ambient}
}

func procCaps(t *testing.T, pid int) string {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "Uid:") || strings.HasPrefix(l, "Cap") {
			out = append(out, strings.Join(strings.Fields(l), " "))
		}
	}
	return strings.Join(out, "; ")
}

func capField(caps, name string) string {
	for _, f := range strings.Split(caps, "; ") {
		if strings.HasPrefix(f, name+":") {
			return strings.TrimSpace(strings.TrimPrefix(f, name+":"))
		}
	}
	return ""
}

const capNetBindService = 10

func TestExecPrivileges(t *testing.T) {
	bin := execEnv(t)
	start := portStart(t)
	cp, dp := openPeer(t, "client0p", "client0"), openPeer(t, "device0p", "device0")
	t.Logf("harness: %s; ip_unprivileged_port_start=%d", procCaps(t, os.Getpid()), start)
	full := writeConfig(t)

	t.Run("check-config unprivileged", func(t *testing.T) {
		p := launch(t, bin, unprivileged(), "--check-config", "--config", full)
		if code, _ := p.exit(t, time.Now()); code != exitOK || !strings.Contains(p.logs.String(), "configuration valid (active)") {
			t.Fatalf("exit %d:\n%s", code, p.logs.String())
		}
	})

	t.Run("ssdp-only without capabilities", func(t *testing.T) {
		p := launch(t, bin, unprivileged(), "--config", writeConfig(t, ssdpOnly))
		p.ready(t)
		caps := procCaps(t, p.cmd.Process.Pid)
		if capField(caps, "CapEff") != "0000000000000000" {
			t.Fatal("capabilities", caps)
		}
		dp.collect(20 * time.Millisecond)
		cp.inject(t, h50, group, searchWire(root))
		dp.capture(t, group, time.Second)
		dp.inject(t, devA, query, []byte(responseMsg(1, goodLocation)))
		cp.capture(t, h50, time.Second)
		code, took := p.stop(t, syscall.SIGTERM)
		orderly(t, p, code, took)
		t.Log(caps)
	})

	wakeWorks := func(t *testing.T, p *proc) {
		t.Helper()
		dp.collect(20 * time.Millisecond)
		cp.inject(t, wakeHost, clientBC, standard(t, macB))
		expectWake(t, dp, macB, 3, 200*time.Millisecond)
		time.Sleep(2 * time.Second) // device B cooldown before the next subtest
	}

	if start == 0 {
		t.Run("full without capabilities port_start=0", func(t *testing.T) {
			p := launch(t, bin, unprivileged(), "--config", full)
			p.ready(t)
			caps := procCaps(t, p.cmd.Process.Pid)
			if capField(caps, "CapEff") != "0000000000000000" {
				t.Fatal("capabilities", caps)
			}
			wakeWorks(t, p)
			code, took := p.stop(t, syscall.SIGTERM)
			orderly(t, p, code, took)
			t.Log(caps)
		})
		return
	}

	t.Run("port 9 denied without capabilities", func(t *testing.T) {
		p := launch(t, bin, unprivileged(), "--config", full)
		code, _ := p.exit(t, time.Now())
		out := p.logs.String()
		if code != exitFailure || !strings.Contains(out, "permission denied") || strings.Contains(out, "relay started") {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		private(t, out)
		t.Log(out)
	})

	t.Run("full with only CAP_NET_BIND_SERVICE", func(t *testing.T) {
		p := launch(t, bin, unprivileged(capNetBindService), "--config", full)
		p.ready(t)
		caps := procCaps(t, p.cmd.Process.Pid)
		if capField(caps, "CapEff") != "0000000000000400" || capField(caps, "CapAmb") != "0000000000000400" {
			t.Fatal("capabilities", caps)
		}
		wakeWorks(t, p)
		code, took := p.stop(t, syscall.SIGTERM)
		orderly(t, p, code, took)
		t.Log(caps)
	})
}
