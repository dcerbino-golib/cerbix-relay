package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/service"
	"github.com/dcerbino-golib/cerbix-relay/internal/transport"
	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

const root = "upnp:rootdevice"

var (
	group   = netip.MustParseAddrPort("239.255.255.250:1900")
	device  = netip.MustParseAddr("198.51.100.10")
	client  = netip.MustParseAddrPort("192.0.2.10:50000")
	wakeSrc = netip.MustParseAddrPort("192.0.2.10:40000")
)

// testConfig is the public example with a strict synthetic SSDP device.
func testConfig(t testing.TB) config.Config {
	t.Helper()
	data, err := os.ReadFile("../../configs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	c.Devices[0].SSDP = &config.DeviceSSDP{Profile: config.Strict, ST: []string{root}, NT: []string{root}, NTS: []string{"ssdp:byebye"},
		Location: &config.LocationRule{Hosts: []netip.Addr{device}, Schemes: []string{"http"}, Ports: []uint16{80}}}
	return c
}

func searchWire(st string) []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + st + "\r\n\r\n")
}
func responseWire() []byte {
	return []byte("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nST: " + root + "\r\nUSN: uuid:00112233-4455-6677-8899-aabbccddeeff::" + root + "\r\nLOCATION: http://198.51.100.10/desc\r\nSERVER: os/1 UPnP/1.0 app/1\r\nEXT:\r\n\r\n")
}
func notifyWire(n int) []byte {
	return []byte(fmt.Sprintf("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:byebye\r\nUSN: uuid:00112233-4455-6677-8899-%012x::upnp:rootdevice\r\n\r\n", n))
}
func wakeWire(t testing.TB, mac wol.MAC) []byte {
	t.Helper()
	b, err := wol.BuildStandard(mac)
	if err != nil {
		t.Fatal(err)
	}
	return b[:]
}

// fakeClock is a deterministic Clock. Set moves time and fires an expired arm.
type fakeClock struct {
	mu    sync.Mutex
	now   service.Tick
	at    service.Tick
	armed bool
	c     chan time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{c: make(chan time.Time, 1)} }
func (c *fakeClock) Now() service.Tick {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *fakeClock) drainLocked() {
	select {
	case <-c.c:
	default:
	}
}
func (c *fakeClock) fireLocked() {
	if c.armed && c.now >= c.at {
		c.armed = false
		c.c <- time.Time{}
	}
}
func (c *fakeClock) Arm(at service.Tick) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drainLocked()
	c.at, c.armed = at, true
	c.fireLocked()
}
func (c *fakeClock) Disarm() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drainLocked()
	c.armed = false
}
func (c *fakeClock) Fired() <-chan time.Time { return c.c }
func (c *fakeClock) Set(t service.Tick) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
	c.fireLocked()
}
func (c *fakeClock) deadline() (service.Tick, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at, c.armed
}

type queued struct {
	meta    policy.Metadata
	payload []byte
	err     error
}

// fakeSource emulates one socket: a bounded backlog (the kernel buffer, whose
// overflow is dropped) and ONE receive buffer that each Receive poisons and
// overwrites, exactly like the aliasing contract of transport.Socket.
type fakeSource struct {
	spec     transport.SocketSpec
	q        chan queued
	buf      []byte
	closed   chan struct{}
	once     sync.Once
	receives atomic.Int64
	drops    atomic.Int64
	// handoffs, if set, is the owner's processed count; readyAt records it
	// when Receive returns (the reader is about to block on the handoff).
	handoffs *atomic.Int64
	readyAt  atomic.Int64
	kernel   atomic.Uint64 // simulated SO_RXQ_OVFL total (KernelDrops)
}

func newSource(spec transport.SocketSpec, backlog int) *fakeSource {
	return &fakeSource{spec: spec, q: make(chan queued, backlog), buf: make([]byte, max(spec.RecvLimit, transport.MaxWakeDatagram)), closed: make(chan struct{})}
}
func (s *fakeSource) Spec() transport.SocketSpec { return s.spec }
func (s *fakeSource) KernelDrops() uint64        { return s.kernel.Load() }
func (s *fakeSource) Receive() (transport.Datagram, error) {
	select {
	case p := <-s.q:
		if p.err != nil {
			return transport.Datagram{}, p.err
		}
		for i := range s.buf {
			s.buf[i] = 0xff
		}
		n := copy(s.buf, p.payload)
		s.receives.Add(1)
		if s.handoffs != nil {
			s.readyAt.Store(s.handoffs.Load())
		}
		p.meta.DatagramBytes = n
		return transport.Datagram{Metadata: p.meta, Payload: s.buf[:n]}, nil
	case <-s.closed:
		return transport.Datagram{}, transport.ErrClosed
	}
}
func (s *fakeSource) push(m policy.Metadata, payload []byte) {
	select {
	case s.q <- queued{meta: m, payload: payload}:
	default:
		s.drops.Add(1)
	}
}
func (s *fakeSource) close() { s.once.Do(func() { close(s.closed) }) }

type sent struct {
	payload  string
	ep       policy.Endpoint
	deadline service.Tick
	res      transport.SendResult
}

// behaviour configures one fake Send: stall advances the clock before the
// pre-syscall sample; lie reports an attempt time before the sample.
type behaviour struct {
	stall service.Tick
	kind  service.Outcome
	errno syscall.Errno
	lie   bool
}

type fakeLink struct {
	t       *testing.T
	clock   *fakeClock
	sources []*fakeSource
	behave  func(n int) behaviour
	out     chan sent
	mu      sync.Mutex
	seen    map[service.SendIntent]int
	n       int
	closes  atomic.Int32
	topo    atomic.Pointer[error] // CheckTopology result; nil means valid
	checks  atomic.Int64
}

func (l *fakeLink) Sources() []source {
	out := make([]source, len(l.sources))
	for i, s := range l.sources {
		out[i] = s
	}
	return out
}
func (l *fakeLink) CheckTopology() error {
	l.checks.Add(1)
	if e := l.topo.Load(); e != nil {
		return *e
	}
	return nil
}
func (l *fakeLink) Close() error {
	l.closes.Add(1)
	for _, s := range l.sources {
		s.close()
	}
	return nil
}

// Send mimics transport.Send: Endpoint is read first, the clock is sampled
// immediately before the (simulated) syscall and an expired sample aborts.
func (l *fakeLink) Send(d service.Dispatch, now func() service.Tick) transport.SendResult {
	ep := d.Endpoint()
	l.mu.Lock()
	l.seen[d.Intent()]++
	if l.seen[d.Intent()] > 1 {
		l.t.Error("dispatch sent twice")
	}
	n := l.n
	l.n++
	l.mu.Unlock()
	b := behaviour{kind: service.Accepted}
	if l.behave != nil {
		b = l.behave(n)
	}
	if b.stall > 0 {
		l.clock.Set(l.clock.Now() + b.stall)
	}
	at := now()
	var r transport.SendResult
	switch {
	case ep == (policy.Endpoint{}):
		r = transport.SendResult{Kind: service.NotSent, Reason: transport.ReasonEndpoint}
	case at >= d.Deadline():
		r = transport.SendResult{Kind: service.NotSent, Reason: transport.ReasonDeadline}
	default:
		r = transport.SendResult{Kind: b.kind, Attempted: true, AttemptAt: at, Errno: b.errno}
		if b.lie {
			r.AttemptAt = at - 1
		}
	}
	l.out <- sent{payload: d.Payload(), ep: ep, deadline: d.Deadline(), res: r}
	return r
}

type harness struct {
	t      *testing.T
	cfg    config.Config
	clock  *fakeClock
	link   *fakeLink
	src    map[transport.SocketRole]*fakeSource
	cancel context.CancelFunc
	done   chan error
	logs   *syncBuffer

	idle, ingress, timers         atomic.Int64
	settledIngress, settledTimers atomic.Int64
	pendingSettle                 bool // owner goroutine only
	registry                      atomic.Int64
	faulted                       atomic.Bool
	ahead                         atomic.Int64 // receives observed ahead of processing
	unfair                        atomic.Int64 // ready readers kept waiting too long
	order                         []transport.SocketRole
	watch                         chan time.Time // manual topology ticks
	orderMu                       sync.Mutex
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type option func(*harness)

func newHarness(t *testing.T, cfg config.Config, backlog int, opts ...option) *harness {
	t.Helper()
	specs, _, err := transport.Topology(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, cfg: cfg, clock: newFakeClock(), src: map[transport.SocketRole]*fakeSource{}, logs: &syncBuffer{}}
	h.link = &fakeLink{t: t, clock: h.clock, out: make(chan sent, 256), seen: map[service.SendIntent]int{}}
	for _, s := range specs {
		if s.Ingress != 0 {
			f := newSource(s, backlog)
			h.src[s.Role] = f
			h.link.sources = append(h.link.sources, f)
		}
	}
	for _, o := range opts {
		o(h)
	}
	return h
}

func (h *harness) observe(e event, _ transport.SocketRole, c service.Coordinator) {
	switch e {
	case evIngress:
		h.ingress.Add(1)
		h.pendingSettle = true
	case evTimer:
		h.timers.Add(1)
		h.pendingSettle = true
	case evIdle:
		h.idle.Add(1)
		if r, err := c.Resources(); err == nil {
			h.registry.Store(int64(r.RegistryUsed))
		}
		h.faulted.Store(c.Faulted())
		if h.pendingSettle {
			h.pendingSettle = false
			h.settledIngress.Store(h.ingress.Load())
			h.settledTimers.Store(h.timers.Load())
		}
	}
}

func (h *harness) start(ctx context.Context) {
	ctx, h.cancel = context.WithCancel(ctx)
	h.done = make(chan error, 1)
	d := deps{log: slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})), clock: h.clock,
		open:    func(config.Config) (link, error) { return h.link, nil },
		observe: h.observe, watch: h.watch}
	go func() { h.done <- run(ctx, h.cfg, d) }()
	h.waitFor("startup idle", func() bool { return h.idle.Load() > 0 })
}

func (h *harness) waitFor(what string, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second) // failure guard only
	for !cond() {
		if time.Now().After(deadline) {
			h.t.Fatal("timeout waiting for", what)
		}
		time.Sleep(time.Millisecond)
	}
}
func (h *harness) settled(n int64) {
	h.t.Helper()
	h.waitFor(fmt.Sprint("ingress ", n), func() bool { return h.settledIngress.Load() >= n })
}
func (h *harness) timerSettled(n int64) {
	h.t.Helper()
	h.waitFor(fmt.Sprint("timer ", n), func() bool { return h.settledTimers.Load() >= n })
}
func (h *harness) next() sent {
	h.t.Helper()
	select {
	case s := <-h.link.out:
		return s
	case <-time.After(10 * time.Second):
		h.t.Fatal("no dispatch")
	}
	return sent{}
}
func (h *harness) none() {
	h.t.Helper()
	select {
	case s := <-h.link.out:
		h.t.Fatalf("unexpected dispatch %+v", s.ep)
	default:
	}
}
func (h *harness) stop() error {
	h.t.Helper()
	h.cancel()
	select {
	case err := <-h.done:
		return err
	case <-time.After(10 * time.Second):
		h.t.Fatal("run did not return")
	}
	return nil
}
func (h *harness) wait() error {
	h.t.Helper()
	select {
	case err := <-h.done:
		return err
	case <-time.After(10 * time.Second):
		h.t.Fatal("run did not return")
	}
	return nil
}

func (h *harness) meta(role policy.Role, src netip.AddrPort) policy.Metadata {
	ci, di := h.cfg.Interfaces.Client, h.cfg.Interfaces.Device
	m := policy.Metadata{Role: role, Source: src, Truncation: policy.Complete, Origin: policy.NonLocal}
	switch role {
	case policy.SearchIngress:
		m.Route, m.Side, m.Interface, m.Destination = policy.ClientToDevice, policy.ClientSide, ci.Name, group
	case policy.WakeIngress:
		m.Route, m.Side, m.Interface, m.Destination = policy.ClientToDevice, policy.ClientSide, ci.Name, netip.AddrPortFrom(ci.Broadcast, 9)
	case policy.QueryIngress:
		m.Route, m.Side, m.Interface, m.Destination = policy.DeviceToClient, policy.DeviceSide, di.Name, netip.AddrPortFrom(di.Address, h.cfg.SSDP.QueryPort)
	case policy.NotifyIngress:
		m.Route, m.Side, m.Interface, m.Destination = policy.DeviceToClient, policy.DeviceSide, di.Name, group
	}
	return m
}
func (h *harness) search(src netip.AddrPort, st string) {
	h.src[transport.ClientSSDP].push(h.meta(policy.SearchIngress, src), searchWire(st))
}
func (h *harness) response() {
	h.src[transport.DeviceQuery].push(h.meta(policy.QueryIngress, netip.AddrPortFrom(device, 1900)), responseWire())
}
func (h *harness) notify(from netip.Addr, n int) {
	h.src[transport.DeviceSSDP].push(h.meta(policy.NotifyIngress, netip.AddrPortFrom(from, 1900)), notifyWire(n))
}
func (h *harness) wake(mac wol.MAC) {
	h.src[transport.ClientWake].push(h.meta(policy.WakeIngress, wakeSrc), wakeWire(h.t, mac))
}

func exampleMAC(t testing.TB, c config.Config) wol.MAC { return c.Devices[0].WoL.MAC }

func TestRelayAllClasses(t *testing.T) {
	cfg := testConfig(t)
	h := newHarness(t, cfg, 8)
	h.clock.Set(1_000_000)
	h.start(context.Background())

	// Search: client multicast -> device multicast from query_port.
	h.search(client, root)
	s := h.next()
	if s.ep.Side != policy.DeviceSide || s.ep.Destination != group || s.ep.SourcePort != cfg.SSDP.QueryPort || s.ep.SourceIP != cfg.Interfaces.Device.Address ||
		!strings.HasPrefix(s.payload, "M-SEARCH") || s.res.Kind != service.Accepted || s.res.AttemptAt != 1_000_000 {
		t.Fatalf("search %+v", s)
	}
	h.settled(1)

	// Response: unicast to the device query socket -> unicast to the client.
	h.clock.Set(2_000_000)
	h.response()
	s = h.next()
	if s.ep.Side != policy.ClientSide || s.ep.Destination != client || s.ep.SourcePort != 1900 || !strings.HasPrefix(s.payload, "HTTP/1.1 200 OK") || s.res.AttemptAt != 2_000_000 {
		t.Fatalf("response %+v", s)
	}
	h.settled(2)

	// Notify: device multicast -> client multicast from 1900.
	h.notify(device, 1)
	s = h.next()
	if s.ep.Side != policy.ClientSide || s.ep.Destination != group || s.ep.SourcePort != 1900 || !strings.HasPrefix(s.payload, "NOTIFY") {
		t.Fatalf("notify %+v", s)
	}
	h.settled(3)

	// Wake: client broadcast -> device directed broadcast, ephemeral source,
	// standard 102-byte wire, send_count slots spaced by send_interval.
	base := service.Tick(10_000_000)
	h.clock.Set(base)
	h.wake(exampleMAC(t, cfg))
	want := wakeWire(t, exampleMAC(t, cfg))
	var at []service.Tick
	for i := 0; i < cfg.WoL.SendCount; i++ {
		s = h.next()
		if s.ep.Side != policy.DeviceSide || s.ep.Destination != netip.AddrPortFrom(cfg.Interfaces.Device.Broadcast, 9) || !s.ep.EphemeralSource || s.payload != string(want) {
			t.Fatalf("wake %d %+v", i, s.ep)
		}
		at = append(at, s.res.AttemptAt)
		if i == 0 {
			h.settled(4)
		} else {
			h.timerSettled(int64(i))
		}
		if i+1 < cfg.WoL.SendCount {
			dl, armed := h.clock.deadline()
			if !armed || dl <= h.clock.Now() {
				t.Fatal("next wake slot not armed from Wake()", dl, armed)
			}
			h.clock.Set(dl)
		}
	}
	for i := 1; i < len(at); i++ {
		if at[i]-at[i-1] < service.Tick(cfg.WoL.SendInterval) {
			t.Fatal("wake spacing", at)
		}
	}
	h.none()
	if h.registry.Load() != 0 || h.faulted.Load() {
		t.Fatal("registry not reconciled", h.registry.Load(), h.faulted.Load())
	}
	if err := h.stop(); err != nil {
		t.Fatal(err)
	}
	if h.link.closes.Load() != 1 {
		t.Fatal("transport not closed once")
	}
	if strings.Contains(h.logs.String(), "unreconciled") {
		t.Fatal(h.logs.String())
	}
}

func TestRelayOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		b      behaviour
		repeat bool // NotSent establishes no NOTIFY history: a repeat is relayed
	}{
		{"accepted", behaviour{kind: service.Accepted}, false},
		{"failed", behaviour{kind: service.FailedSend, errno: syscall.ENOBUFS}, false},
		{"indeterminate", behaviour{kind: service.Indeterminate, errno: syscall.EINTR}, false},
		{"stalled-attempt", behaviour{kind: service.Accepted, stall: 400_000_000}, false},
		{"deadline", behaviour{kind: service.Accepted, stall: 1 << 40}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			h := newHarness(t, cfg, 8)
			calls := 0
			h.link.behave = func(n int) behaviour {
				calls++
				if n == 0 {
					return tc.b
				}
				return behaviour{kind: service.Accepted}
			}
			h.clock.Set(5_000)
			h.start(context.Background())
			h.notify(device, 7)
			s := h.next()
			h.settled(1)
			wantAttempt := tc.name != "deadline"
			if s.res.Attempted != wantAttempt || (wantAttempt && s.res.AttemptAt != 5_000+tc.b.stall) || (!wantAttempt && s.res.Reason != transport.ReasonDeadline) {
				t.Fatalf("%+v", s.res)
			}
			if h.registry.Load() != 0 || h.faulted.Load() {
				t.Fatal("not reconciled", h.registry.Load(), h.faulted.Load())
			}
			// The same NOTIFY again: suppressed by history only after an
			// attempted send; a NotSent leaves no history and is relayed.
			h.notify(device, 7)
			h.settled(2)
			select {
			case s2 := <-h.link.out:
				if !tc.repeat && tc.b.kind == service.Accepted {
					t.Fatalf("duplicate relayed after %s: %+v", tc.name, s2.res)
				}
			default:
				if tc.repeat {
					t.Fatal("NotSent created history")
				}
			}
			if err := h.stop(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRelayBufferOwnershipAndFairness(t *testing.T) {
	cfg := testConfig(t)
	cfg.SSDP.DedupWindow = time.Second
	h := newHarness(t, cfg, 8)
	processed := map[transport.SocketRole]int64{} // owner goroutine only
	var handoffs atomic.Int64
	for _, src := range h.src {
		src.handoffs = &handoffs
	}
	// Preload both backlogs beyond their capacity: overflow is dropped at the
	// "kernel" (fake socket), never queued by the runtime.
	for i := 0; i < 12; i++ {
		h.notify(device, 100+i)
		h.search(netip.AddrPortFrom(client.Addr(), uint16(50000+i)), root)
	}
	if h.src[transport.DeviceSSDP].drops.Load() != 4 || h.src[transport.ClientSSDP].drops.Load() != 4 {
		t.Fatal("backlog bound")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.done = make(chan error, 1)
	ctx, h.cancel = context.WithCancel(ctx)
	d := deps{log: slog.New(slog.NewTextHandler(h.logs, nil)), clock: h.clock,
		open: func(config.Config) (link, error) { return h.link, nil },
		observe: func(e event, r transport.SocketRole, c service.Coordinator) {
			if e == evIngress {
				// The buffer is still borrowed: its reader must not have
				// received again, and no reader may hold two datagrams.
				processed[r]++
				// Generous bound: startup skew and the Receive->send gap
				// can let another reader go first a few times.
				if wait := handoffs.Load() - h.src[r].readyAt.Load(); wait > 2*int64(len(h.src)) {
					h.unfair.Add(1)
				}
				handoffs.Add(1)
				if h.src[r].receives.Load() != processed[r] {
					h.ahead.Add(1)
				}
				for k, s := range h.src {
					if s.receives.Load() > processed[k]+1 {
						h.ahead.Add(1)
					}
				}
				h.orderMu.Lock()
				h.order = append(h.order, r)
				h.orderMu.Unlock()
			}
			h.observe(e, r, c)
		}}
	go func() { h.done <- run(ctx, cfg, d) }()
	h.settled(16)
	if h.ahead.Load() != 0 {
		t.Fatal("reader received again before the owner released its buffer")
	}
	// Every relayed NOTIFY carries its own intact USN (no buffer overwrite).
	got := map[string]bool{}
	for len(h.link.out) > 0 {
		s := <-h.link.out
		if strings.HasPrefix(s.payload, "NOTIFY") {
			if strings.ContainsRune(s.payload, 0xff) {
				t.Fatal("poisoned payload relayed")
			}
			i := strings.Index(strings.ToUpper(s.payload), "USN:")
			if i < 0 {
				t.Fatalf("notify without USN: %q", s.payload)
			}
			got[s.payload[i:]] = true
		}
	}
	if len(got) != 8 {
		t.Fatal("notify payloads", len(got))
	}
	// Fair progress: a ready reader waits behind at most a bounded number of
	// other handoffs (FIFO among blocked senders); none is starved.
	if h.unfair.Load() != 0 {
		h.orderMu.Lock()
		t.Fatal("ready reader starved", h.order)
	}
	if err := h.stop(); err != nil {
		t.Fatal(err)
	}
}

func TestRelayIdleNoPolling(t *testing.T) {
	h := newHarness(t, testConfig(t), 8)
	h.start(context.Background())
	if _, armed := h.clock.deadline(); armed {
		t.Fatal("timer armed with no work")
	}
	before := h.idle.Load()
	time.Sleep(50 * time.Millisecond) // detects spinning only; cannot false-fail
	if h.idle.Load() != before {
		t.Fatal("owner iterated without an event", before, h.idle.Load())
	}
	if err := h.stop(); err != nil {
		t.Fatal(err)
	}
}

func TestRelayUnauthorizedNoEgress(t *testing.T) {
	cfg := testConfig(t)
	h := newHarness(t, cfg, 16)
	h.start(context.Background())
	other := exampleMAC(t, cfg)
	other[5] ^= 1
	h.search(client, "urn:example:not-allowed:1")                                                                    // ST outside the allowlist
	h.search(netip.MustParseAddrPort("203.0.113.5:50000"), root)                                                     // source outside client_sources
	h.notify(netip.MustParseAddr("198.51.100.99"), 1)                                                                // not a configured device
	h.wake(other)                                                                                                    // unknown MAC
	h.src[transport.DeviceQuery].push(h.meta(policy.QueryIngress, netip.AddrPortFrom(device, 1900)), responseWire()) // no pending search
	h.settled(5)
	h.none()
	if err := h.stop(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(h.logs.String(), "02:00:00:00:00") || strings.Contains(h.logs.String(), "203.0.113") || strings.Contains(h.logs.String(), "not-allowed") {
		t.Fatal("private or untrusted data logged", h.logs.String())
	}
}

func TestRelayLogAmplificationBounded(t *testing.T) {
	cfg := testConfig(t)
	h := newHarness(t, cfg, 1100)
	other := exampleMAC(t, cfg)
	other[5] ^= 1
	for i := 0; i < 1000; i++ {
		h.wake(other)
		h.src[transport.DeviceSSDP].q <- queued{err: transport.Rejection{Reason: transport.RejectLocalOrigin}}
	}
	h.start(context.Background())
	h.settled(1000)
	h.waitFor("rejections", func() bool { return len(h.src[transport.DeviceSSDP].q) == 0 })
	if err := h.stop(); err != nil {
		t.Fatal(err)
	}
	logs := h.logs.String()
	// Unknown MAC policy denials and pre-admission rate denials have separate
	// fixed counters, each logging at most ten times for 1000 events.
	if n := strings.Count(logs, "service denied ingress"); n > 20 {
		t.Fatal("denial log amplification", n)
	}
	if n := strings.Count(logs, "transport rejected ingress"); n > 11 || n == 0 {
		t.Fatal("rejection log amplification", n)
	}
	if !strings.Contains(logs, "rejected=1000") || !strings.Contains(logs, "denied=1000") {
		t.Fatal("counters", logs)
	}
}

func TestRelayFaultStopsTraffic(t *testing.T) {
	cfg := testConfig(t)
	h := newHarness(t, cfg, 8)
	h.link.behave = func(int) behaviour { return behaviour{kind: service.Accepted, lie: true} }
	h.clock.Set(1_000)
	h.start(context.Background())
	h.notify(device, 1) // attempt "before" ClaimOnce: contradictory evidence (M27-F3)
	h.next()
	err := h.wait()
	if !errors.Is(err, ErrFault) {
		t.Fatal("fault not fatal", err)
	}
	if h.link.closes.Load() != 1 {
		t.Fatal("sockets not closed")
	}
	h.notify(device, 2)
	h.none()
}

func TestRelayClockRegressionFatal(t *testing.T) {
	h := newHarness(t, testConfig(t), 8)
	h.clock.Set(1_000_000)
	h.start(context.Background())
	h.clock.Set(10)
	h.notify(device, 1)
	if err := h.wait(); !errors.Is(err, ErrClock) {
		t.Fatal(err)
	}
	h.none()
}

func TestRelayReaderFailureAndCleanup(t *testing.T) {
	base := goruntime.NumGoroutine()
	h := newHarness(t, testConfig(t), 8)
	h.start(context.Background())
	h.src[transport.ClientWake].q <- queued{err: errors.New("synthetic I/O failure")}
	if err := h.wait(); !errors.Is(err, ErrReader) {
		t.Fatal(err)
	}
	if h.link.closes.Load() != 1 {
		t.Fatal("not closed")
	}
	h.waitFor("goroutines", func() bool { return goruntime.NumGoroutine() <= base })
}

func TestRelayUnexpectedCloseFatal(t *testing.T) {
	h := newHarness(t, testConfig(t), 8)
	h.start(context.Background())
	h.src[transport.DeviceQuery].q <- queued{err: transport.ErrClosed}
	if err := h.wait(); !errors.Is(err, ErrReader) {
		t.Fatal(err)
	}
}

func TestRelayCancelWithBlockedReaders(t *testing.T) {
	base := goruntime.NumGoroutine()
	h := newHarness(t, testConfig(t), 8)
	h.start(context.Background())
	if err := h.stop(); err != nil {
		t.Fatal(err)
	}
	if h.link.closes.Load() != 1 {
		t.Fatal("not closed")
	}
	h.waitFor("goroutines", func() bool { return goruntime.NumGoroutine() <= base })
}

func TestRelayStartupFailures(t *testing.T) {
	base := goruntime.NumGoroutine()
	log := slog.New(slog.NewTextHandler(&syncBuffer{}, nil))
	cfg := testConfig(t)
	boom := errors.New("synthetic open failure")
	err := run(context.Background(), cfg, deps{log: log, clock: newFakeClock(), open: func(config.Config) (link, error) { return nil, boom }})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	bad := cfg
	bad.SSDP.QueryPort = 1900
	if err = run(context.Background(), bad, deps{log: log, clock: newFakeClock(), open: func(config.Config) (link, error) { t.Fatal("opened"); return nil, nil }}); err == nil {
		t.Fatal("invalid config accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err = run(ctx, cfg, deps{log: log, clock: newFakeClock(), open: func(config.Config) (link, error) { t.Fatal("opened after cancel"); return nil, nil }}); err != nil {
		t.Fatal(err)
	}
	if goruntime.NumGoroutine() > base {
		t.Fatal("goroutine leak")
	}
	if Run(ctx, bad, nil) == nil {
		t.Fatal("Run accepted invalid config")
	}
}

func TestRelayInert(t *testing.T) {
	cfg := testConfig(t)
	cfg.SSDP.Enabled = false
	cfg.WoL.Enabled = false
	cfg.Directions = config.Directions{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, cfg, deps{log: slog.New(slog.NewTextHandler(&syncBuffer{}, nil)), clock: newFakeClock(),
			open: func(config.Config) (link, error) { t.Error("inert opened sockets"); return nil, nil }})
	}()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestShutdownIdempotent(t *testing.T) {
	cfg := testConfig(t)
	h := newHarness(t, cfg, 8)
	p, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := service.NewCoordinator(p)
	if err != nil {
		t.Fatal(err)
	}
	o := newOwner(cfg, c, h.link, deps{log: slog.New(slog.NewTextHandler(&syncBuffer{}, nil)), clock: h.clock})
	o.start()
	if err = o.shutdown(); err != nil {
		t.Fatal(err)
	}
	if err = o.shutdown(); err != nil || h.link.closes.Load() != 1 {
		t.Fatal("repeated shutdown", err)
	}
}

func TestMonotonicClock(t *testing.T) {
	c := NewMonotonicClock()
	a := c.Now()
	c.Arm(a + service.Tick(time.Millisecond))
	<-c.Fired()
	if b := c.Now(); b < a+service.Tick(time.Millisecond) {
		t.Fatal("fired early", a, b)
	}
	c.Arm(c.Now() + service.Tick(time.Hour))
	c.Disarm()
	select {
	case <-c.Fired():
		t.Fatal("disarmed timer fired")
	default:
	}
	c.Arm(0) // past deadline fires immediately
	<-c.Fired()
}

// Every outcome on every class leaves the registry reconciled and unfaulted.
func TestRelayOutcomesAllClasses(t *testing.T) {
	for _, b := range []behaviour{
		{kind: service.Accepted},
		{kind: service.FailedSend, errno: syscall.EAGAIN},
		{kind: service.Indeterminate, errno: syscall.EIO},
		{kind: service.Accepted, stall: 1 << 40}, // NotSent at the deadline
	} {
		t.Run(fmt.Sprint(b.kind, b.stall > 0), func(t *testing.T) {
			cfg := testConfig(t)
			h := newHarness(t, cfg, 8)
			h.link.behave = func(n int) behaviour {
				if n == 0 && b.stall > 0 {
					return behaviour{kind: service.Accepted} // let the Search through
				}
				return b
			}
			h.start(context.Background())
			h.search(client, root)
			h.next()
			h.settled(1)
			h.response()
			h.settled(2)
			h.notify(device, 3)
			h.settled(3)
			h.wake(exampleMAC(t, cfg))
			h.settled(4)
			for i := 1; i < cfg.WoL.SendCount; i++ {
				dl, armed := h.clock.deadline()
				if !armed {
					break // a failed or unknown slot may end the sequence
				}
				h.clock.Set(dl)
				h.timerSettled(int64(i))
			}
			if h.registry.Load() != 0 || h.faulted.Load() {
				t.Fatal("not reconciled", h.registry.Load(), h.faulted.Load())
			}
			classes := map[string]int{}
			for len(h.link.out) > 0 {
				s := <-h.link.out
				classes[strings.SplitN(s.payload, " ", 2)[0]]++
				if s.res.Kind != b.kind && !(b.stall > 0 && s.res.Kind == service.NotSent) {
					t.Fatal("outcome", s.res)
				}
			}
			// Search (taken above), Notify and at least one Wake always reach
			// Send; the Response only follows an Accepted Search.
			if classes["NOTIFY"] != 1 || len(classes) < 2 || b.kind == service.Accepted && b.stall == 0 && classes["HTTP/1.1"] != 1 {
				t.Fatal("classes", classes)
			}
			if err := h.stop(); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(h.logs.String(), "unreconciled") {
				t.Fatal(h.logs.String())
			}
		})
	}
}

// A ClaimOnce refusal (expired Notify reservation) revokes the unclaimed
// intent: nothing is sent and no credit or registry record leaks.
func TestDispatchClaimRefusedRevokes(t *testing.T) {
	cfg := testConfig(t)
	h := newHarness(t, cfg, 8)
	p, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := service.NewCoordinator(p)
	if err != nil {
		t.Fatal(err)
	}
	o := newOwner(cfg, c, h.link, deps{log: slog.New(slog.NewTextHandler(h.logs, nil)), clock: h.clock})
	raw := notifyWire(9)
	m := h.meta(policy.NotifyIngress, netip.AddrPortFrom(device, 1900))
	m.DatagramBytes = len(raw)
	id, err := c.Notify(0, m, raw)
	if err != nil {
		t.Fatal(err)
	}
	late := service.Tick(cfg.SSDP.PendingTTL + cfg.SSDP.DedupWindow)
	h.clock.Set(late)
	if err = o.dispatch(late, classNotify, id); err != nil {
		t.Fatal(err)
	}
	h.none()
	if err = o.drain(late); err != nil {
		t.Fatal(err)
	}
	if r, _ := c.Resources(); r.RegistryUsed != 0 || c.Faulted() || o.stats.claimErr[classNotify] != 1 {
		t.Fatal("claim refusal leaked", r.RegistryUsed, c.Faulted())
	}
	if err = o.dispatch(late, classNotify, id); err != nil { // stale identity: harmless
		t.Fatal(err)
	}
	h.none()
}

// Wake termination counters are fixed-size, logged only at powers of two per
// reason (Completed at Debug), and summarized at shutdown without identifiers.
func TestRelayWakeTerminationCountersBounded(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	var s stats
	var w service.WakeTerminations
	for i := 0; i < 1000; i++ {
		w.Capacity++
		if i%2 == 0 {
			w.Completed++
		}
		s.wake(log, w)
	}
	s.wake(log, w)                                                    // unchanged counters log nothing
	if n := strings.Count(buf.String(), `reason=capacity`); n != 10 { // 1,2,4,...,512
		t.Fatal("capacity lines", n, buf.String())
	}
	if strings.Contains(buf.String(), "reason=completed") {
		t.Fatal("completed logged above debug")
	}
	// A jump that skips a power of two is still logged once.
	w.Deadline = 3
	s.wake(log, w)
	w.Deadline = 5
	s.wake(log, w)
	if n := strings.Count(buf.String(), "reason=deadline"); n != 2 {
		t.Fatal("deadline lines", n)
	}
	buf.Reset()
	s.summary(log)
	if !strings.Contains(buf.String(), `msg="wake sequence terminations" completed=500 deadline=5 output_budget=0 capacity=1000 unknown_attempt=0 cancelled=0 fault=0`) {
		t.Fatal(buf.String())
	}
}
