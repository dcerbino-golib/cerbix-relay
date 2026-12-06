package service

import (
	"net/netip"
	"testing"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	r "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

// M3.4-F2 (F5): SSDP saturation (output budget or Q capacity) can no longer
// terminate an authorized Wake sequence. Wake has a dedicated output budget
// and one protected Q slot (work, registry record and ledger lease) per
// concurrently admissible sequence. Wake-specific denials still terminate.

// wolConfig is a synthetic plan with devices WoL targets and ssdp_queue q.
func wolConfig(t testing.TB, devices, total, q int, ssdp bool) config.Config {
	t.Helper()
	cfg, _, _ := fixture(t, devices, total, 16, 128)
	cfg.Limits.SSDPQueue = q
	cfg.SSDP.Enabled = ssdp
	if !ssdp {
		cfg.Directions.Search, cfg.Directions.Response, cfg.Directions.Notify = "", "", ""
		for i := range cfg.Devices {
			cfg.Devices[i].SSDP = nil
		}
	}
	cfg.WoL.Enabled = true
	cfg.Directions.Wake = config.ClientToDevice
	cfg.WoL.SendCount = 3
	for i := range cfg.Devices {
		cfg.Devices[i].WoL = &config.DeviceWoL{MAC: wol.MAC{2, 0, 0, 0, byte(i >> 8), byte(16 + i)}}
	}
	return cfg
}

func wolCoordinator(t testing.TB, cfg config.Config) Coordinator {
	t.Helper()
	p, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCoordinator(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// runWakes dispatches every due Wake frame (Accepted at the actual attempt),
// advancing the clock to each exclusive due time, until no sequence is left.
// It never dispatches SSDP work. It returns the final Tick and frames sent.
func runWakes(t testing.TB, c Coordinator, now Tick) (Tick, int) {
	t.Helper()
	frames := 0
	for i := 0; i < 1000; i++ {
		work(t, c, now)
		if c.state.engine.WakeStatistics().Sequences == 0 {
			return now, frames
		}
		id, err := c.NextWake(now)
		if err == nil {
			var tx fakeTransport
			tx.claim(t, c, now, id)
			complete(t, c, now, id, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: now})
			frames++
			continue
		}
		next := Tick(-1)
		for j := range c.state.engine.state.wake.records {
			x := &c.state.engine.state.wake.records[j]
			if x.id != 0 && x.phase == wakeScheduled && x.due > now && (next < 0 || x.due < next) {
				next = x.due
			}
		}
		if next < 0 {
			// A denied sequence was terminated: the next drain releases it.
			work(t, c, now)
			if c.state.engine.WakeStatistics().Sequences != 0 {
				t.Fatal("wake stuck", err, c.state.engine.WakeStatistics())
			}
			return now, frames
		}
		now = next
	}
	t.Fatal("wake did not finish")
	return now, frames
}

func admitWakes(t testing.TB, c Coordinator, cfg config.Config, now Tick, devices ...int) {
	t.Helper()
	for _, d := range devices {
		raw := wakeRaw(t, cfg, d)
		m := wakeMeta(cfg, len(raw))
		// One synthetic client per device keeps per-client admission apart.
		m.Source = netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(100 + d)}), 40000)
		if _, err := c.AdmitWake(now, m, raw); err != nil {
			t.Fatal("admit wake", d, err)
		}
	}
}

// SSDP output budget (responses_global, which every SSDP output charges)
// exhausted by one Search dispatch: the authorized Wake still sends every frame.
func TestWakeIsolationSSDPOutputBudgetExhausted(t *testing.T) {
	cfg := wolConfig(t, 2, 64, 16, true)
	cfg.Limits.ResponsesGlobal = config.Rate{PerSecond: 1, Burst: 1}
	cfg.Limits.ResponsesPerDevice = config.Rate{PerSecond: 1, Burst: 1}
	c := wolCoordinator(t, cfg)
	now := 10 * ms
	searchAccepted(t, c, cfg, now, 10)
	bank := c.state.engine.state.rates.bank
	for d := 0; d < 2; d++ {
		if a, err := bank.Availability(r.Tick(now), r.Output{Kind: r.NotifyOutput, Device: d}); err != nil || a.Status == r.Ready {
			t.Fatal("SSDP output budget not exhausted", d, a, err)
		}
	}
	admitWakes(t, c, cfg, now, 0, 1)
	_, frames := runWakes(t, c, now)
	if w := c.WakeTerminations(); frames != 6 || w.Completed != 2 || w.OutputBudget != 0 {
		t.Fatal("Wake denied by SSDP output exhaustion", frames, w)
	}
	auditCoordinator(t, c)
}

// SSDP holds every slot it may (work, registry, leases); both devices' Wake
// sequences still run concurrently to completion and SSDP stays bounded.
func TestWakeIsolationSSDPCapacitySaturated(t *testing.T) {
	cfg := wolConfig(t, 2, 64, 4, true) // Q 4 = 2 SSDP + 2 protected
	c := wolCoordinator(t, cfg)
	s := c.state.engine.state
	if s.wakeReserve != 2 {
		t.Fatal("reserve", s.wakeReserve)
	}
	now := 10 * ms
	admitted := 0
	for host := byte(10); host < 40; host++ {
		// Distinct targets need distinct physical Searches (Q work each).
		raw := wire([]string{root, other, "ssdp:all"}[host%3])
		if _, err := c.AdmitSearch(now, clientMeta(cfg, host, len(raw)), raw); err == nil {
			admitted++
		}
	}
	work(t, c, now)
	if s.workUsed() != 2 || s.ssdpWorkFree() != 0 || admitted == 0 {
		t.Fatal("SSDP not saturated at its share", s.workUsed(), admitted)
	}
	// Dispatch queued Searches into the registry and the ledger (claimed, not
	// completed) so SSDP also holds its registry records and leases.
	var held []SendIntent
	for {
		id, err := c.NextSearch(now)
		if err != nil {
			break
		}
		var tx fakeTransport
		tx.claim(t, c, now, id)
		held = append(held, id)
	}
	if len(held) != 2 || c.state.used != 2 {
		t.Fatal("SSDP registry share", len(held), c.state.used)
	}
	admitWakes(t, c, cfg, now, 0, 1)
	// Both sequences hold a frame at the same time: one protected slot each.
	a, err := c.NextWake(now)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.NextWake(now)
	if err != nil || s.workUsed() != 4 || c.state.used != 4 {
		t.Fatal("concurrent Wake frames", err, s.workUsed(), c.state.used)
	}
	if _, err := c.AdmitSearch(now, clientMeta(cfg, 99, len(wire(other))), wire(other)); err == nil {
		t.Fatal("SSDP took a Wake slot")
	}
	for _, id := range []SendIntent{a, b} {
		var tx fakeTransport
		tx.claim(t, c, now, id)
		complete(t, c, now, id, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: now})
	}
	now, frames := runWakes(t, c, now)
	if w := c.WakeTerminations(); frames != 4 || w.Completed != 2 || w.Capacity != 0 {
		t.Fatal("Wake terminated by SSDP saturation", frames, w)
	}
	for _, id := range held {
		complete(t, c, now, id, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: now})
	}
	work(t, c, now)
	auditCoordinator(t, c)
}

// The dedicated Wake budget is finite: narrowed below one sequence, it
// terminates the sequence (no retry, no catch-up) and is counted.
func TestWakeIsolationWakeBudgetExhausted(t *testing.T) {
	cfg := wolConfig(t, 1, 64, 8, true)
	c := wolCoordinator(t, cfg)
	s := c.state.engine.state
	v, err := s.plan.RateParameters()
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalog(v)
	if err != nil {
		t.Fatal(err)
	}
	cat.WakeOutput = [2]r.Spec{{PerSecond: 1, Burst: 1}, {PerSecond: 1, Burst: 1}}
	if s.rates.bank, err = r.New(cat, r.Limits{Clients: s.params.PendingTotal, Devices: s.params.Devices, Leases: s.params.SSDPQueue, Protected: int(s.wakeReserve)}); err != nil {
		t.Fatal(err)
	}
	now := 10 * ms
	admitWakes(t, c, cfg, now, 0)
	_, frames := runWakes(t, c, now)
	if w := c.WakeTerminations(); frames != 1 || w.OutputBudget != 1 || w.Completed != 0 {
		t.Fatal("Wake budget", frames, w)
	}
	auditCoordinator(t, c)
}

// Every termination reason is counted once per sequence, in a fixed table.
func TestWakeTerminationCounters(t *testing.T) {
	cfg := wolConfig(t, 2, 64, 3, true) // Q 3: one SSDP slot + two protected
	c := wolCoordinator(t, cfg)
	now := 10 * ms
	// Deadline: never dispatched before the exclusive end.
	admitWakes(t, c, cfg, now, 0)
	now += 10 * wakeFloor
	work(t, c, now)
	// Cancelled.
	raw := wakeRaw(t, cfg, 1)
	id, err := c.AdmitWake(now, wakeMeta(cfg, len(raw)), raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.CancelWake(now, id); err != nil {
		t.Fatal(err)
	}
	work(t, c, now)
	// UnknownAttempt: an outcome without a known attempt time.
	now += 10 * wakeFloor
	admitWakes(t, c, cfg, now, 0)
	w, err := c.NextWake(now)
	if err != nil {
		t.Fatal(err)
	}
	var tx fakeTransport
	tx.claim(t, c, now, w)
	complete(t, c, now, w, SendOutcome{Kind: Indeterminate})
	if err = c.Teardown(now, w); err != nil && err != ErrStale {
		t.Fatal(err)
	}
	work(t, c, now)
	// Completed.
	now += 10 * wakeFloor
	admitWakes(t, c, cfg, now, 1)
	now, _ = runWakes(t, c, now)
	// Capacity: injected (a valid plan cannot fill Q against Wake).
	now += 10 * wakeFloor
	c.state.engine.state.wakeReserve = 0
	var subs []SubscriberID
	for host := byte(10); host < 40 && c.state.engine.state.workUsed() < len(c.state.records); host++ {
		raw := wire([]string{root, other, "ssdp:all"}[host%3])
		if a, err := c.AdmitSearch(now, clientMeta(cfg, host, len(raw)), raw); err == nil {
			subs = append(subs, a.Subscriber)
		}
	}
	if c.state.engine.state.workUsed() != len(c.state.records) {
		t.Fatal("Q not full", c.state.engine.state.workUsed())
	}
	admitWakes(t, c, cfg, now, 0)
	if _, err = c.NextWake(now); err == nil {
		t.Fatal("full")
	}
	work(t, c, now)
	for _, id := range subs {
		_ = c.CancelSearch(now, id)
	}
	work(t, c, now)
	// Fault.
	c.state.engine.state.wakeReserve = 2
	now += 10 * wakeFloor
	admitWakes(t, c, cfg, now, 1)
	_ = c.state.engine.state.rateFault()
	work(t, c, now)
	got := c.WakeTerminations()
	want := WakeTerminations{Completed: 1, Deadline: 1, Capacity: 1, UnknownAttempt: 1, Cancelled: 1, Fault: 1}
	if got != want {
		t.Fatal(got, want)
	}
}

// Plan variants and minimum/maximum capacity: the reserve is one slot per
// concurrently admissible Wake sequence, min(wol_queue, devices); SSDP keeps
// at least one slot; an SSDP+WoL plan that cannot hold both is rejected.
func TestWakeReservePlansAndCapacity(t *testing.T) {
	reserve := func(cfg config.Config) (int, error) {
		p, err := policy.Compile(cfg)
		if err != nil {
			return 0, err
		}
		c, err := NewCoordinator(p)
		if err != nil {
			return 0, err
		}
		return int(c.state.engine.state.wakeReserve), nil
	}
	// Minimum: Q must exceed the reserve when both protocols are enabled.
	if _, err := reserve(wolConfig(t, 2, 64, 2, true)); err == nil {
		t.Fatal("SSDP+WoL with ssdp_queue == reserve accepted")
	}
	if n, err := reserve(wolConfig(t, 2, 64, 3, true)); err != nil || n != 2 {
		t.Fatal("minimum mixed", n, err)
	}
	cfg := wolConfig(t, 2, 64, 3, true)
	cfg.Limits.WoLQueue = 1 // one concurrent sequence: one protected slot
	if n, err := reserve(cfg); err != nil || n != 1 {
		t.Fatal("wol_queue bound", n, err)
	}
	// Wake-only: every slot is Wake's; nothing is held back.
	if n, err := reserve(wolConfig(t, 2, 64, 1, false)); err != nil || n != 0 {
		t.Fatal("wake-only", n, err)
	}
	// SSDP-only and inert plans: no reserve.
	ssdpOnly, _, _ := fixture(t, 2, 64, 16, 1)
	if n, err := reserve(ssdpOnly); err != nil || n != 0 {
		t.Fatal("ssdp-only", n, err)
	}
	inert, _, _ := fixture(t, 1, 8, 8, 1)
	inert.SSDP.Enabled = false
	inert.Directions = config.Directions{}
	inert.Devices = nil
	if n, err := reserve(inert); err != nil || n != 0 {
		t.Fatal("inert", n, err)
	}
	// Maximum: 64 WoL devices at Q 128 protect 64 slots; SSDP keeps 64, and
	// all 64 sequences hold a frame at once without reducing SSDP's share.
	maxCfg := wolConfig(t, 64, 1024, 128, true)
	c := wolCoordinator(t, maxCfg)
	s := c.state.engine.state
	if s.wakeReserve != 64 || s.ssdpWorkFree() != 64 {
		t.Fatal("maximum reserve", s.wakeReserve, s.ssdpWorkFree())
	}
	now := 10 * ms
	raw := wire(root)
	if _, err := c.AdmitSearch(now, clientMeta(maxCfg, 10, len(raw)), raw); err != nil {
		t.Fatal(err)
	}
	ssdp := s.workUsed()
	if ssdp == 0 || s.ssdpWorkFree() != 64-ssdp {
		t.Fatal("SSDP share", ssdp, s.ssdpWorkFree())
	}
	devices := make([]int, 64)
	for i := range devices {
		devices[i] = i
	}
	admitWakes(t, c, maxCfg, now, devices...)
	for i := range devices {
		if _, err := c.NextWake(now); err != nil {
			t.Fatal("protected frame", i, err)
		}
	}
	if s.workUsed() != ssdp+64 || s.ssdpWorkFree() != 64-ssdp || c.WakeTerminations().Capacity != 0 {
		t.Fatal("maximum", s.workUsed(), c.WakeTerminations())
	}
}
