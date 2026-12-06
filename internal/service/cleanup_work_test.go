package service

import (
	"net/netip"
	"testing"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

// M3.4-F (F1): cleanup work must follow live, dirty or expired state, not the
// configured capacity. These tests count primitive cleanup steps (the
// Progress.Steps reported by Advance) at the default maximum
// pending_total=1024 and ssdp_queue=128, so the regression is structural and
// independent of wall-clock speed.

const ms = Tick(time.Millisecond)

// maxCoordinator builds a Coordinator at the default structural limits with
// SSDP and WoL enabled (two devices, Wake send_count 3).
func maxCoordinator(t testing.TB) (config.Config, Coordinator) {
	t.Helper()
	cfg, _, _ := fixture(t, 2, 1024, 16, 128)
	cfg.WoL.Enabled = true
	cfg.Directions.Wake = config.ClientToDevice
	cfg.WoL.SendCount = 3
	for i := range cfg.Devices {
		cfg.Devices[i].WoL = &config.DeviceWoL{MAC: wol.MAC{2, 0, 0, 0, 0, byte(16 + i)}}
	}
	p, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCoordinator(p)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, c
}

// clientMeta is Search ingress from a distinct synthetic client host.
func clientMeta(c config.Config, host byte, n int) policy.Metadata {
	m := metadata(c, n, 50000)
	m.Source = netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, host}), 50000)
	return m
}

// workSteps and workDrains accumulate every drain of this file's tests.
var workSteps, workDrains int

// work drains Advance at one fixed Tick and returns the primitive steps used.
func work(t testing.TB, c Coordinator, now Tick) int {
	t.Helper()
	steps := 0
	defer func() { workSteps += steps; workDrains++ }()
	for n := 0; n < 1<<22; n++ {
		p, err := c.Advance(now)
		if err != nil {
			t.Fatal(err)
		}
		if p.Steps > CleanupQuantum {
			t.Fatal("quantum", p)
		}
		steps += p.Steps
		if !p.Runnable {
			return steps
		}
	}
	t.Fatal("not quiescent")
	return 0
}

// searchAccepted admits one Search from host, dispatches it and reports an
// Accepted attempt, all at now. It returns the subscriber.
func searchAccepted(t testing.TB, c Coordinator, cfg config.Config, now Tick, host byte) SubscriberID {
	t.Helper()
	raw := wire(root)
	a, err := c.AdmitSearch(now, clientMeta(cfg, host, len(raw)), raw)
	if err != nil {
		t.Fatal("admit", err)
	}
	work(t, c, now)
	id, err := c.NextSearch(now)
	if err != nil {
		t.Fatal("next search", err)
	}
	var tx fakeTransport
	tx.claim(t, c, now, id)
	complete(t, c, now, id, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: now})
	work(t, c, now)
	return a.Subscriber
}

// deliverAll sends every available Response dispatch at now and returns how
// many were dispatched.
func deliverAll(t testing.TB, c Coordinator, now Tick) int {
	t.Helper()
	n := 0
	for {
		work(t, c, now)
		v, err := c.Wake()
		if err != nil {
			t.Fatal(err)
		}
		if !v.Progress.ResponseWork {
			return n
		}
		id, err := c.NextResponse(now, policy.Cost{Datagrams: 1, Messages: 8, Bytes: 8192})
		if err != nil {
			return n
		}
		var tx fakeTransport
		tx.claim(t, c, now, id)
		complete(t, c, now, id, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: now})
		n++
	}
}

func TestCleanupWorkSparseAtMaximumCapacity(t *testing.T) {
	cfg, c := maxCoordinator(t)
	now := Tick(0)
	// Empty at maximum capacity: clock movement does no cleanup work.
	for i := 0; i < 3; i++ {
		now += ms
		if w := work(t, c, now); w != 0 {
			t.Fatal("empty engine cleanup work", w)
		}
	}
	searchAccepted(t, c, cfg, now, 10)
	raw := responseWire(t, root, 0)
	now += ms
	if _, err := c.ObserveResponse(now, queryMeta(cfg, len(raw)), raw); err != nil {
		t.Fatal(err)
	}
	event := work(t, c, now)
	// Clock movement with live but unexpired state: no deadline is reached.
	idle := 0
	for i := 0; i < 5; i++ {
		now += ms
		idle += work(t, c, now)
	}
	if got := deliverAll(t, c, now); got != 1 {
		t.Fatal("response deliveries", got)
	}
	t.Logf("one live batch at P=1024/Q=128: event drain %d steps, five clock advances %d steps", event, idle)
	if idle != 0 {
		t.Fatal("clock movement without a reached deadline re-armed cleanup", idle)
	}
	if limit := sparseLimit(c, 1); event > limit {
		t.Fatal("event drain is not occupancy-proportional", event, limit)
	}
	// Expiry still runs at the reached deadline and reclaims everything.
	now += Tick(cfg.SSDP.PendingTTL)
	work(t, c, now)
	auditCoordinator(t, c)
	if c.state.used != 0 || c.state.engine.Statistics().Work != 0 || c.state.engine.state.subsUsed != 0 || c.state.engine.state.responses.used != 0 {
		t.Fatal("expiry did not reclaim", c.state.used, c.state.engine.Statistics())
	}
}

// sparseLimit is the occupancy-proportional allowance for one dirty event with
// u live Response batches: the legacy ring allowance plus the response
// allowance computed over live rows instead of R*P cells.
func sparseLimit(c Coordinator, u int) int {
	s := c.state.engine.state
	p, ph, e := len(s.subs), len(s.phys), len(s.edges)
	r, q := len(s.responses.batches), len(s.responses.tickets)
	rows := r + u*p
	return 2*(p+ph+e) + 4*(32*r+3*rows+rows+q*(1+maxWitnesses))
}

// Repeated ingress at advancing Ticks from many clients, each Search answered,
// with Wake sequences interleaved: total cleanup work stays proportional to the
// events, and every structure is reclaimed after expiry.
func TestCleanupWorkRepeatedIngressAdvancingTicks(t *testing.T) {
	cfg, c := maxCoordinator(t)
	now := Tick(0)
	delivered, wakes := 0, 0
	steps0, drains0 := workSteps, workDrains
	for i := 0; i < 40; i++ {
		now += 25 * ms
		searchAccepted(t, c, cfg, now, byte(10+i))
		raw := responseWire(t, root, 0)
		now += ms
		if _, err := c.ObserveResponse(now, queryMeta(cfg, len(raw)), raw); err != nil {
			t.Fatal(err)
		}
		work(t, c, now)
		delivered += deliverAll(t, c, now)
		if i%20 == 0 { // two Wakes, one per device (cooldown is per device)
			wake := wakeRaw(t, cfg, i/20)
			if _, err := c.AdmitWake(now, wakeMeta(cfg, len(wake)), wake); err != nil {
				t.Fatal("wake", err)
			}
			// Drive the whole sequence at its due Ticks, as the owner loop does.
			for k := 0; k < cfg.WoL.SendCount; k++ {
				if k > 0 {
					now += Tick(cfg.WoL.SendInterval)
				}
				work(t, c, now)
				v, err := c.Wake()
				if err != nil || !v.Progress.WakeWork {
					t.Fatal("wake not runnable during SSDP activity", k, v, err)
				}
				id, err := c.NextWake(now)
				if err != nil {
					t.Fatal("next wake", i, k, err)
				}
				var tx fakeTransport
				tx.claim(t, c, now, id)
				complete(t, c, now, id, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: now})
				wakes++
			}
		}
	}
	auditCoordinator(t, c)
	total, drains := workSteps-steps0, workDrains-drains0
	t.Logf("40 answered Searches with fanout (%d deliveries) and %d Wake frames: %d cleanup steps over %d drains", delivered, wakes, total, drains)
	if delivered < 40 || wakes != 2*cfg.WoL.SendCount {
		t.Fatal("deliveries", delivered)
	}
	// The pre-fix engine needed about 4.2M steps per dirty event at this size.
	if total > drains*sparseLimit(c, 8) {
		t.Fatal("cleanup work not proportional to events", total)
	}
	now += Tick(cfg.SSDP.PendingTTL) + Tick(time.Minute)
	work(t, c, now)
	auditCoordinator(t, c)
	if c.state.used != 0 || c.state.engine.state.subsUsed != 0 || c.state.engine.state.physUsed != 0 || c.state.engine.state.responses.used != 0 {
		t.Fatal("not reclaimed after expiry", c.state.used, c.state.engine.Statistics())
	}
}

func wakeRaw(t testing.TB, cfg config.Config, device int) []byte {
	t.Helper()
	b, err := wol.BuildStandard(cfg.Devices[device].WoL.MAC)
	if err != nil {
		t.Fatal(err)
	}
	return b[:]
}

func wakeMeta(cfg config.Config, n int) policy.Metadata {
	return policy.Metadata{Route: policy.ClientToDevice, Role: policy.WakeIngress, Side: policy.ClientSide, Interface: cfg.Interfaces.Client.Name,
		Source: netip.MustParseAddrPort("192.0.2.60:40000"), Destination: netip.AddrPortFrom(cfg.Interfaces.Client.Broadcast, cfg.WoL.Port),
		DatagramBytes: n, Truncation: policy.Complete, Origin: policy.NonLocal}
}

// A Response held behind an in-flight Search becomes deliverable through the
// outcome fact alone, at the same Tick: work credit is not tied to clock moves.
func TestCleanupWorkHeldResponseCreditWithoutClock(t *testing.T) {
	cfg, c := maxCoordinator(t)
	now := 10 * ms
	raw := wire(root)
	if _, err := c.AdmitSearch(now, clientMeta(cfg, 10, len(raw)), raw); err != nil {
		t.Fatal(err)
	}
	work(t, c, now)
	id, err := c.NextSearch(now)
	if err != nil {
		t.Fatal(err)
	}
	var tx fakeTransport
	tx.claim(t, c, now, id)
	if err := c.Started(now, id, now); err != nil {
		t.Fatal(err)
	}
	resp := responseWire(t, root, 0)
	if _, err := c.ObserveResponse(now, queryMeta(cfg, len(resp)), resp); err != nil {
		t.Fatal(err)
	}
	work(t, c, now)
	if z := c.state.engine.ResponseStatistics(); z.Holds != 1 || z.Jobs != 0 {
		t.Fatal("response not held behind the in-flight Search", z)
	}
	if got := deliverAll(t, c, now); got != 0 {
		t.Fatal("held response delivered before its Search outcome", got)
	}
	if err := c.Outcome(now, id, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := c.Returned(now, id); err != nil {
		t.Fatal(err)
	}
	if got := deliverAll(t, c, now); got != 1 {
		t.Fatal("outcome fact did not release the held response", got)
	}
	work(t, c, now)
	auditCoordinator(t, c)
	if z := c.state.engine.ResponseStatistics(); z.Holds != 0 || z.Jobs != 0 || c.state.engine.Statistics().Work != 0 {
		t.Fatal("work credit not returned", z, c.state.engine.Statistics())
	}
}

// Events arriving while a sweep is only partly drained, at advancing Ticks, are
// not lost; after expiry a reused batch row starts clean.
func TestCleanupWorkDirtyDuringSweepAndSlotReuse(t *testing.T) {
	cfg, c := maxCoordinator(t)
	now := 10 * ms
	searchAccepted(t, c, cfg, now, 10)
	resp := responseWire(t, root, 0)
	if _, err := c.ObserveResponse(now, queryMeta(cfg, len(resp)), resp); err != nil {
		t.Fatal(err)
	}
	// Leave the event sweep partly drained, then change state at later Ticks.
	for i := 0; i < 3; i++ {
		if p, err := c.Advance(now); err != nil || !p.Runnable {
			t.Fatal("sweep finished too early for this test", p, err)
		}
	}
	r := c.state.engine.state.responses
	if r.sweep == 0 {
		t.Fatal("no sweep in progress")
	}
	now += ms
	raw := wire(root)
	if _, err := c.AdmitSearch(now, clientMeta(cfg, 11, len(raw)), raw); err != nil {
		t.Fatal(err)
	}
	now += ms
	if got := deliverAll(t, c, now); got != 1 {
		t.Fatal("first response lost across interleaved events", got)
	}
	id, err := c.NextSearch(now)
	if err != nil {
		t.Fatal(err)
	}
	var tx fakeTransport
	tx.claim(t, c, now, id)
	complete(t, c, now, id, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: now})
	if _, err := c.ObserveResponse(now, queryMeta(cfg, len(resp)), resp); err != nil {
		t.Fatal(err)
	}
	if got := deliverAll(t, c, now); got < 1 {
		t.Fatal("second response lost", got)
	}
	auditCoordinator(t, c)
	// Expiry frees every batch; phase 2 scrubs the residual endpoint prefix.
	now += Tick(cfg.SSDP.PendingTTL) + Tick(time.Minute)
	work(t, c, now)
	auditCoordinator(t, c)
	if r.used != 0 {
		t.Fatal("batches not reclaimed", r.used)
	}
	for i := range r.batches {
		if r.batches[i].endpoints != 0 {
			t.Fatal("freed batch kept an endpoint count", i)
		}
	}
	for i := range r.endpoints {
		if r.endpoints[i] != (responseEndpoint{}) {
			t.Fatal("endpoint cell not scrubbed", i)
		}
	}
	for i := range r.associations {
		if r.associations[i].sub != 0 {
			t.Fatal("association cell survived", i)
		}
	}
	// Reuse: the same rows serve a new Search with exact accounting.
	searchAccepted(t, c, cfg, now, 12)
	if _, err := c.ObserveResponse(now, queryMeta(cfg, len(resp)), resp); err != nil {
		t.Fatal(err)
	}
	work(t, c, now)
	if z := c.state.engine.ResponseStatistics(); z.Origins != 1 || z.Endpoints != 1 {
		t.Fatal("reused row accounting", z)
	}
	if got := deliverAll(t, c, now); got != 1 {
		t.Fatal("reused row delivery", got)
	}
	auditCoordinator(t, c)
}

// Fault revocation and shutdown with live state at maximum capacity are
// reconciled by explicitly armed, occupancy-bounded sweeps; later clock moves
// do no work.
func TestCleanupWorkFaultAndShutdownAtMaximumCapacity(t *testing.T) {
	live := func(t *testing.T) (config.Config, Coordinator, Tick) {
		cfg, c := maxCoordinator(t)
		now := 10 * ms
		searchAccepted(t, c, cfg, now, 10)
		resp := responseWire(t, root, 0)
		if _, err := c.ObserveResponse(now, queryMeta(cfg, len(resp)), resp); err != nil {
			t.Fatal(err)
		}
		work(t, c, now)
		return cfg, c, now + ms
	}
	t.Run("fault", func(t *testing.T) {
		_, c, now := live(t)
		_, _ = c.Advance(now)
		_ = c.state.engine.state.rateFault()
		if w := work(t, c, now); w > sparseLimit(c, 1) {
			t.Fatal("fault sweep not occupancy-bounded", w)
		}
		auditCoordinator(t, c)
		if _, err := c.NextResponse(now, policy.Cost{Datagrams: 1, Messages: 8, Bytes: 8192}); err == nil {
			t.Fatal("response authorized after fault")
		}
		if v, err := c.Wake(); err != nil || v.Progress.ResponseWork {
			t.Fatal("work survived fault", v, err)
		}
		// A public operation (here the refused NextResponse) conservatively
		// ends a fixed point: at most one confirming pass per ring.
		if w := work(t, c, now); w > sparseLimit(c, 1) {
			t.Fatal("confirming pass not bounded", w)
		}
		for i := 0; i < 5; i++ {
			now += ms
			if w := work(t, c, now); w != 0 {
				t.Fatal("clock movement after fault re-armed cleanup", w)
			}
		}
	})
	t.Run("shutdown", func(t *testing.T) {
		_, c, now := live(t)
		if err := c.Shutdown(now); err != nil {
			t.Fatal(err)
		}
		work(t, c, now)
		auditCoordinator(t, c)
		if _, err := c.NextSearch(now); err == nil {
			t.Fatal("shutdown reopened")
		}
		if w := work(t, c, now); w > sparseLimit(c, 1) {
			t.Fatal("confirming pass not bounded", w)
		}
		for i := 0; i < 5; i++ {
			now += ms
			if w := work(t, c, now); w != 0 {
				t.Fatal("clock movement after shutdown re-armed cleanup", w)
			}
		}
	})
}

// At max_devices=64 the legacy edge ring is P*64 cells; it is still armed only
// by events or reached deadlines.
func TestCleanupWorkMaximumDevices(t *testing.T) {
	cfg, _, _ := fixture(t, 64, 1024, 16, 128)
	p, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCoordinator(p)
	if err != nil {
		t.Fatal(err)
	}
	now := 10 * ms
	searchAccepted(t, c, cfg, now, 10)
	resp := responseWire(t, root, 0)
	if _, err := c.ObserveResponse(now, queryMeta(cfg, len(resp)), resp); err != nil {
		t.Fatal(err)
	}
	event := work(t, c, now)
	idle := 0
	for i := 0; i < 5; i++ {
		now += ms
		idle += work(t, c, now)
	}
	t.Logf("64 devices, one live batch: event drain %d steps, five clock advances %d steps", event, idle)
	if idle != 0 || event > sparseLimit(c, 1) {
		t.Fatal("work", event, idle, sparseLimit(c, 1))
	}
	if got := deliverAll(t, c, now); got != 1 {
		t.Fatal("delivery", got)
	}
	now += Tick(cfg.SSDP.PendingTTL) + Tick(time.Minute)
	work(t, c, now)
	auditCoordinator(t, c)
	if c.state.used != 0 || c.state.engine.state.subsUsed != 0 || c.state.engine.state.responses.used != 0 {
		t.Fatal("not reclaimed")
	}
}

// Notify dedup history at dedup_entries=4096: clock moves inside the window do
// no cleanup work; the history and reservation deadlines still reclaim.
func TestCleanupWorkNotifyHistoryWindow(t *testing.T) {
	c, e := notifyFixture(t, 4096, 128)
	steps := func(now Tick) int {
		n := 0
		for {
			p, err := e.Advance(now)
			if err != nil {
				t.Fatal(err)
			}
			n += p.Steps
			if !p.Runnable {
				return n
			}
		}
	}
	a := reserveNotify(t, e, c, 0, "")
	mustNotify(t, e.DispatchNotify(0, a.Lease))
	mustNotify(t, e.ObserveNotifyOutcome(0, a.Lease, SendOutcome{0, Accepted, true}))
	mustNotify(t, e.ReturnNotifyTX(0, a.Lease))
	steps(0)
	reserveNotify(t, e, c, 0, "CONTENT-LENGTH: 0\r\n") // reservation never dispatched
	steps(0)
	end := Tick(c.SSDP.DedupWindow)
	idle := 0
	for now := ms; now < end; now += end / 8 {
		idle += steps(now)
	}
	if idle != 0 || e.NotifyStatistics().Records != 2 {
		t.Fatal("clock moves inside the window re-armed Notify cleanup", idle, e.NotifyStatistics())
	}
	steps(end)
	notifyAudit(t, e)
	if st := e.NotifyStatistics(); st.Records != 0 || st.History != 0 || st.Reservations != 0 {
		t.Fatal("deadline did not reclaim", st)
	}
}
