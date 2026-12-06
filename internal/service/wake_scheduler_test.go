package service

import (
	"bytes"
	"fmt"
	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	r "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
	"math"
	"math/big"
	"net/netip"
	"testing"
	"time"
	"unsafe"
)

func wakeFixture(t testing.TB, n, ms, q, devices int) (config.Config, Engine, policy.Metadata, []byte) {
	t.Helper()
	c, _, _ := fixture(t, devices, 8, 4, q)
	c.WoL.Enabled = true
	c.Directions.Wake = config.ClientToDevice
	c.WoL.SendCount = n
	c.WoL.SendInterval = time.Duration(ms) * time.Millisecond
	for i := range c.Devices {
		c.Devices[i].WoL = &config.DeviceWoL{MAC: wol.MAC{2, 0, 0, 0, 0, byte(16 + i)}}
	}
	p, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewAccounted(p)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := wol.BuildStandard(c.Devices[0].WoL.MAC)
	m := metadata(c, len(raw), 50000)
	m.Role = policy.WakeIngress
	m.Destination = netip.AddrPortFrom(c.Interfaces.Client.Broadcast, 9)
	return c, e, m, raw[:]
}
func wakeAdmit(t testing.TB, e Engine, now Tick, m policy.Metadata, raw []byte) WakeSequenceID {
	t.Helper()
	id, err := e.AdmitWake(now, m, raw)
	if err != nil {
		t.Fatal("admit", err)
	}
	return id
}
func wakeHand(t testing.TB, e Engine, now Tick) (WakeAttempt, Offer) {
	t.Helper()
	a, err := e.NextWake(now)
	if err != nil {
		t.Fatal("next", err)
	}
	if err = e.HandoffWake(now, a); err != nil {
		t.Fatal("handoff", err)
	}
	o, err := e.WakeOffer(now, a)
	if err != nil {
		t.Fatal("offer", err)
	}
	return a, o
}
func wakeAudit(t testing.TB, e Engine) {
	t.Helper()
	s := e.state
	w := s.wake
	if w == nil {
		return
	}
	credits, used, blocked := 0, 0, 0
	// Independent graph counts; no cached statistics/transition helper as oracle.
	for i := range w.records {
		x := &w.records[i]
		if x.id == 0 {
			continue
		}
		used++
		if x.flags&wakeCredit != 0 {
			credits++
		}
		if x.phase == wakeHanded {
			blocked++
		}
		if x.ordinal > w.params.count || w.devices[x.deviceIndex].slot != int32(i) {
			t.Fatal("native conservation")
		}
	}
	legacy := 0
	for _, p := range s.phys {
		if p.credit {
			legacy++
		}
	}
	if s.responses != nil {
		for _, b := range s.responses.batches {
			if b.credit {
				legacy++
			}
		}
	}
	if credits != int(w.credits) || used != int(w.used) || blocked != int(w.blocked) || s.work != credits+legacy || s.work > s.params.SSDPQueue {
		t.Fatalf("credit conservation %d %d %d work%d legacy%d", credits, used, blocked, s.work, legacy)
	}
}
func wakeDrain(t testing.TB, e Engine, now Tick) Progress {
	t.Helper()
	for i := 0; i < 538181; i++ {
		p, err := e.Advance(now)
		if err != nil {
			t.Fatal(err)
		}
		wakeAudit(t, e)
		if p.Steps < 0 || p.Steps > 32 {
			t.Fatal(p)
		}
		if !p.Runnable {
			return p
		}
	}
	t.Fatal("cleanup bound")
	return Progress{}
}
func TestWakeScheduleIndependentTimes(t *testing.T) {
	for _, ms := range []int{1, 200, 1000} {
		for n := 1; n <= 3; n++ {
			t.Run(fmt.Sprintf("%d-%d", ms, n), func(t *testing.T) {
				_, e, m, raw := wakeFixture(t, n, ms, 4, 1)
				id := wakeAdmit(t, e, 0, m, raw)
				horizon := new(big.Int).Mul(big.NewInt(int64(n)), big.NewInt(1000000000))
				horizon.Add(horizon, new(big.Int).Mul(big.NewInt(int64(n-1)), big.NewInt(int64(ms)*1000000)))
				if int64(e.state.wake.records[id.key.slot].end) != horizon.Int64() {
					t.Fatal("horizon")
				}
				due := Tick(0)
				for j := 0; j < n; j++ {
					a, o := wakeHand(t, e, due)
					again, err := e.WakeOffer(due, a)
					if err != nil || again.Grant() != o.Grant() || &again.wire[0] != &o.wire[0] {
						t.Fatal("duplicate offer", err)
					}
					if e.HandoffWake(due, a) == nil {
						t.Fatal("double handoff")
					}
					if err = e.ObserveAttemptStarted(due, o.Grant(), due); err != nil {
						t.Fatal(err)
					}
					if err = e.ObserveWakeOutcome(due, a, SendOutcome{due, Accepted, true}); err != nil {
						t.Fatal(err)
					}
					wakeAudit(t, e)
					if err = e.ReturnWakeTX(due, a); err != nil {
						t.Fatal(err)
					}
					wakeAudit(t, e)
					due += Tick(ms) * 1000000
				}
				if _, err := e.NextWake(due); err == nil {
					t.Fatal("fourth")
				}
				wakeDrain(t, e, due)
				if e.WakeStatistics().Sequences != 0 {
					t.Fatal(e.WakeStatistics())
				}
			})
		}
	}
}
func TestWakeFormatsOwnershipAndAuthority(t *testing.T) {
	c, e, m, raw := wakeFixture(t, 1, 1, 4, 1)
	want := append([]byte(nil), raw...)
	id := wakeAdmit(t, e, 0, m, raw)
	raw[0] ^= 255
	c.Devices[0].WoL.MAC[5]++
	if _, err := e.AdmitWake(0, m, want); err == nil {
		t.Fatal("busy duplicate")
	}
	a, o := wakeHand(t, e, 0)
	if !bytes.Equal(o.wire, want) || len(o.wire) != 102 || !o.endpoint.EphemeralSource || o.endpoint.Destination.Port() != 9 {
		t.Fatal("wire")
	}
	_, other, _, _ := wakeFixture(t, 1, 1, 4, 1)
	if other.CancelWake(0, id) == nil || other.ReturnWakeTX(0, a) == nil {
		t.Fatal("foreign")
	}
	if e.ReturnWakeTX(0, WakeAttempt{}) == nil {
		t.Fatal("zero")
	}
	if err := e.TeardownWake(0, a); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, 0)
	if err := e.ReturnWakeTX(0, a); err != nil {
		t.Fatal("stale", err)
	}
	_, e, m, raw = wakeFixture(t, 1, 1, 4, 1)
	thinq := append(append([]byte(nil), raw...), make([]byte, 11)...)
	copy(thinq[108:], []byte("THINQ"))
	// Codec suffix: six zero bytes and the canonical THINQ marker.
	if _, err := wol.Parse(thinq); err != nil {
		t.Fatal(err)
	}
	m.DatagramBytes = len(thinq)
	wakeAdmit(t, e, 0, m, thinq)
	a, o = wakeHand(t, e, 0)
	if !bytes.Equal(o.wire, raw) {
		t.Fatal("ThinQ output")
	}
	_ = a
	p, _ := e.state.plan.WakeParameters()
	if p.SendCount != 1 || p.Interval != time.Millisecond {
		t.Fatal(p)
	}
	structural, _ := New(e.state.plan)
	if _, err := structural.AdmitWake(0, m, raw); err == nil {
		t.Fatal("structural")
	}
	raw[20] ^= 1
	if _, err := e.AdmitWake(0, m, raw); err == nil {
		t.Fatal("malformed")
	}
}
func TestWakeNotSentPacingNoSliding(t *testing.T) {
	_, e, m, raw := wakeFixture(t, 2, 200, 4, 1)
	wakeAdmit(t, e, 0, m, raw)
	a, _ := wakeHand(t, e, 0)
	if err := e.ObserveWakeOutcome(100, a, SendOutcome{Kind: NotSent}); err != nil {
		t.Fatal(err)
	}
	if err := e.ObserveWakeOutcome(150, a, SendOutcome{Kind: NotSent}); err != nil {
		t.Fatal(err)
	}
	if err := e.ReturnWakeTX(200, a); err != nil {
		t.Fatal(err)
	}
	x := e.state.wake.records[0]
	if x.due != 200000100 || x.ordinal != 1 || e.state.wake.devices[0].flags != 0 {
		t.Fatal(x)
	}
	if _, err := e.NextWake(x.due - 1); err == nil {
		t.Fatal("early")
	}
	b, _ := wakeHand(t, e, x.due)
	if err := e.TeardownWake(x.due, b); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, x.due)
}
func TestWakeLateNoCatchupAndCooldown(t *testing.T) {
	_, e, m, raw := wakeFixture(t, 3, 200, 4, 1)
	id := wakeAdmit(t, e, 0, m, raw)
	a, _ := wakeHand(t, e, 0)
	if err := e.ObserveWakeOutcome(0, a, SendOutcome{0, FailedSend, true}); err != nil {
		t.Fatal(err)
	}
	if err := e.ReturnWakeTX(1500000000, a); err != nil {
		t.Fatal(err)
	}
	b, o := wakeHand(t, e, 1500000000)
	if err := e.ObserveAttemptStarted(1500000000, o.Grant(), 1500000000); err != nil {
		t.Fatal(err)
	}
	if err := e.ObserveWakeOutcome(1500000000, b, SendOutcome{1500000000, Accepted, true}); err != nil {
		t.Fatal(err)
	}
	if err := e.ReturnWakeTX(1500000000, b); err != nil {
		t.Fatal(err)
	}
	if e.state.wake.records[0].due != 1700000000 {
		t.Fatal("catchup")
	}
	if _, err := e.NextWake(1699999999); err == nil {
		t.Fatal("spacing")
	}
	if err := e.CancelWake(1700000000, id); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, 1700000000)
	if _, err := e.AdmitWake(1700000000, m, raw); err == nil {
		t.Fatal("cooldown lost")
	}
}
func TestWakeTemporalFaultMatrix(t *testing.T) {
	for _, kind := range []string{"started-end", "outcome-end", "fence-started", "fence-outcome", "refunded-started"} {
		t.Run(kind, func(t *testing.T) {
			_, e, m, raw := wakeFixture(t, 2, 1, 4, 1)
			wakeAdmit(t, e, 0, m, raw)
			a, o := wakeHand(t, e, 0)
			end := e.state.wake.records[0].end
			var err error
			switch kind {
			case "started-end":
				err = e.ObserveAttemptStarted(end, o.Grant(), end)
			case "outcome-end":
				err = e.ObserveWakeOutcome(end, a, SendOutcome{end, Accepted, true})
			case "fence-started":
				if er := e.ObserveAttemptClosure(10, o.Grant()); er != nil {
					t.Fatal(er)
				}
				err = e.ObserveAttemptStarted(20, o.Grant(), 15)
			case "fence-outcome":
				if er := e.ObserveAttemptClosure(10, o.Grant()); er != nil {
					t.Fatal(er)
				}
				err = e.ObserveWakeOutcome(20, a, SendOutcome{15, FailedSend, true})
			case "refunded-started":
				if er := e.ObserveWakeOutcome(10, a, SendOutcome{Kind: NotSent}); er != nil {
					t.Fatal(er)
				}
				err = e.ObserveAttemptStarted(20, o.Grant(), 5)
			}
			if err == nil || !e.Statistics().Faulted {
				t.Fatal("missing fault", err)
			}
			before, _ := e.state.rates.bank.Usage(r.Tick(e.state.now))
			if e.ObserveWakeOutcome(e.state.now, a, SendOutcome{Kind: NotSent}) == nil && kind != "refunded-started" {
				t.Fatal("refund admitted")
			}
			after, _ := e.state.rates.bank.Usage(r.Tick(e.state.now))
			if before.Escrow != after.Escrow {
				t.Fatal("refund")
			}
			if _, err = e.NextWake(e.state.now); err == nil {
				t.Fatal("fault authority")
			}
			if err = e.TeardownWake(e.state.now, a); err != nil {
				t.Fatal("reconcile", err)
			}
			wakeDrain(t, e, e.state.now)
			if e.WakeStatistics().WorkCredits != 0 {
				t.Fatal("credit retained")
			}
		})
	}
}
func TestWakeUnknownFenceAndUpper(t *testing.T) {
	_, e, m, raw := wakeFixture(t, 3, 1, 4, 1)
	wakeAdmit(t, e, 0, m, raw)
	a, o := wakeHand(t, e, 0)
	if err := e.ObserveWakeOutcome(10, a, SendOutcome{Kind: Indeterminate}); err != nil {
		t.Fatal(err)
	}
	if err := e.ReturnWakeTX(20, a); err != nil {
		t.Fatal(err)
	}
	p := wakeDrain(t, e, 20)
	if p.Runnable || !p.BlockedTX {
		t.Fatal(p)
	}
	if err := e.ObserveAttemptClosure(100, o.Grant()); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, 100)
	d := e.state.wake.devices[0]
	if d.flags != wakeUpper || d.until != 2000000100 {
		t.Fatal(d)
	}
	if _, err := e.AdmitWake(101, m, raw); err == nil {
		t.Fatal("upper debt")
	}
	for _, tick := range []Tick{200, 500, 2000000100} {
		p = wakeDrain(t, e, tick)
		if p.Runnable || p.Steps != 0 {
			t.Fatal("idle rearm", p)
		}
	}
}
func TestWakeDeadlineHistoricalAndMax(t *testing.T) {
	_, e, m, raw := wakeFixture(t, 1, 1, 4, 1)
	wakeAdmit(t, e, 0, m, raw)
	a, o := wakeHand(t, e, 0)
	if err := e.ObserveAttemptStarted(wakeFloor+1, o.Grant(), wakeFloor-1); err != nil {
		t.Fatal(err)
	}
	if err := e.ObserveWakeOutcome(wakeFloor+1, a, SendOutcome{wakeFloor - 1, Accepted, true}); err != nil {
		t.Fatal(err)
	}
	if err := e.ReturnWakeTX(wakeFloor+1, a); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, wakeFloor+1)
	_, e, m, raw = wakeFixture(t, 1, 1, 4, 1)
	if _, err := e.AdmitWake(math.MaxInt64, m, raw); err == nil {
		t.Fatal("overflow")
	}
	if e.state.wake != nil {
		t.Fatal("partial")
	}
	_, e, m, raw = wakeFixture(t, 1, 1, 4, 1)
	now := Tick(math.MaxInt64) - wakeFloor
	wakeAdmit(t, e, now, m, raw)
	a, o = wakeHand(t, e, now)
	if err := e.ObserveAttemptStarted(now, o.Grant(), now); err == nil || !e.Statistics().Faulted {
		t.Fatal("cooldown overflow")
	}
	if err := e.TeardownWake(now, a); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, now)
}
func TestWakeFullCancelExpiryAndLayout(t *testing.T) {
	c, e, m, raw := wakeFixture(t, 2, 1, 3, 2)
	id := wakeAdmit(t, e, 0, m, raw)
	a, _ := wakeHand(t, e, 0)
	raw2, _ := wol.BuildStandard(c.Devices[1].WoL.MAC)
	wakeAdmit(t, e, 0, m, raw2[:])
	// A valid plan's reserve keeps Wake below Q; inject a full Q (reserve
	// removed, genuine Searches) to prove Wake never bypasses the Q ceiling.
	e.state.wakeReserve = 0
	admit(t, e, c, 0, 45000, root)
	admit(t, e, c, 0, 45001, other)
	if _, err := e.NextWake(0); err == nil {
		t.Fatal("Q bypass")
	}
	wakeAudit(t, e)
	if err := e.CancelWake(0, id); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, 0)
	if e.WakeStatistics().Borrowed != 1 {
		t.Fatal("premature release")
	}
	if err := e.TeardownWake(0, a); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, 0)
	t.Logf("sequence=%d device=%d root=%d ID=%d stats=%d progress=%d pending=%d", unsafe.Sizeof(wakeRecord{}), unsafe.Sizeof(wakeDevice{}), unsafe.Sizeof(wakeState{}), unsafe.Sizeof(WakeSequenceID{}), unsafe.Sizeof(WakeStatistics{}), unsafe.Sizeof(Progress{}), unsafe.Sizeof(pending{}))
	if unsafe.Sizeof(wakeRecord{}) > 224 || unsafe.Sizeof(wakeDevice{}) != 16 || unsafe.Sizeof(wakeState{})+8+24 > 256 {
		t.Fatal("layout")
	}
	_, e, m, raw = wakeFixture(t, 1, 1, 4, 1)
	wakeAdmit(t, e, 0, m, raw)
	a, err := e.NextWake(0)
	if err != nil {
		t.Fatal(err)
	}
	if e.HandoffWake(wakeFloor, a) == nil || e.Statistics().Faulted {
		t.Fatal("expiry is not attempted")
	}
	wakeDrain(t, e, wakeFloor)
	if e.state.work != 0 {
		t.Fatal("expired credit")
	}
}

func TestWakeCreditNoticeReleasesReadyHold(t *testing.T) {
	c, e, m, raw := wakeFixture(t, 1, 1, 2, 1)
	// With the protected reserve a Wake credit return refills only the
	// reserve; this regression keeps the notice path covered without it.
	e.state.wakeReserve = 0
	a := admit(t, e, c, 0, 45000, root)
	at := seal(t, e, 0, a.Searches[0])
	wakeAdmit(t, e, 0, m, raw)
	wa, _ := wakeHand(t, e, 0)
	observe(t, e, c, 0, responseWire(t, root, 300))
	if err := e.ObserveOutcome(0, at.ID(), SendOutcome{0, Accepted, true}); err != nil {
		t.Fatal(err)
	}
	// Keep both Q credits externally owned while the ready hold exhausts its sweep.
	wakeDrain(t, e, 0)
	if e.state.responses.jobs != 0 {
		t.Fatal("unexpected Q")
	}
	if err := e.ObserveWakeOutcome(0, wa, SendOutcome{Kind: NotSent}); err != nil {
		t.Fatal(err)
	}
	if err := e.ReturnWakeTX(0, wa); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, 0)
	if e.state.responses.jobs != 1 {
		t.Fatal("ready hold lost wake", e.state.responses.jobs)
	}
	if err := e.ReturnTX(0, at.ID()); err != nil {
		t.Fatal(err)
	}
}
func TestWakePartialSweepAndCache(t *testing.T) {
	_, e, m, raw := wakeFixture(t, 1, 1000, 128, 64)
	wakeAdmit(t, e, 0, m, raw)
	p, err := e.Advance(0)
	if err != nil || !p.Runnable || p.Steps != 32 {
		t.Fatal(p, err)
	}
	cursor := e.state.wake.cursor
	p, err = e.Advance(wakeFloor)
	if err != nil {
		t.Fatal(err)
	}
	if e.state.wake.cursor == cursor && p.Steps == 0 {
		t.Fatal("no cursor progress")
	}
	wakeDrain(t, e, wakeFloor)
	for i := Tick(1); i < 10; i++ {
		p = wakeDrain(t, e, wakeFloor+i)
		if p.Steps != 0 {
			t.Fatal("empty clock rearm", p)
		}
	}
}
func TestWakeKnownLateRefinementAndFenceEquality(t *testing.T) {
	_, e, m, raw := wakeFixture(t, 2, 1, 4, 1)
	wakeAdmit(t, e, 0, m, raw)
	a, o := wakeHand(t, e, 0)
	if err := e.ObserveWakeOutcome(10, a, SendOutcome{Kind: Indeterminate}); err != nil {
		t.Fatal(err)
	}
	if err := e.ObserveAttemptClosure(100, o.Grant()); err != nil {
		t.Fatal(err)
	}
	if err := e.ObserveAttemptClosure(150, o.Grant()); err != nil {
		t.Fatal(err)
	}
	if err := e.ObserveAttemptStarted(200, o.Grant(), 90); err != nil {
		t.Fatal(err)
	}
	if e.state.wake.devices[0].until != 2000000100 || e.state.wake.devices[0].flags != wakeUpper {
		t.Fatal("shortened debt")
	}
	if e.state.wake.records[0].firstFence != 100 {
		t.Fatal("sliding fence")
	}
	if err := e.ReturnWakeTX(200, a); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, 200)
	_, e, m, raw = wakeFixture(t, 1, 1, 4, 1)
	wakeAdmit(t, e, 0, m, raw)
	a, o = wakeHand(t, e, 0)
	if err := e.ObserveAttemptClosure(10, o.Grant()); err != nil {
		t.Fatal(err)
	}
	if err := e.ObserveAttemptStarted(10, o.Grant(), 10); err != nil {
		t.Fatal("equality", err)
	}
	if err := e.ObserveWakeOutcome(10, a, SendOutcome{10, Accepted, true}); err != nil {
		t.Fatal(err)
	}
	if err := e.ReturnWakeTX(10, a); err != nil {
		t.Fatal(err)
	}
}
func TestWakeResourcesSmallBytesAndCapacity(t *testing.T) {
	c, e, _, _ := wakeFixture(t, 1, 1, 128, 1)
	c.SSDP.Enabled = false
	c.Limits.SSDPDatagramBytes = 1
	c.Limits.SSDPLineBytes = 1
	for i := range c.Devices {
		c.Devices[i].SSDP = nil
	}
	p, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	small, err := NewAccounted(p)
	if err != nil {
		t.Fatal(err)
	}
	sv, err := small.Resources()
	if err != nil || sv.Capacity.ExternalPayload != 128*102 {
		t.Fatal(sv, err)
	}
	// Use owned parameters for the mixed configuration and explicit envelope substitution.
	v, err := e.Resources()
	if err != nil {
		t.Fatal(err)
	}
	if v.Capacity.WakeSlabs+v.Capacity.WakeControl != 256+16+252 {
		t.Fatal(v.Capacity)
	}
	old := e.Statistics().CapacityCharge
	_, _, m, raw := wakeFixture(t, 1, 1, 128, 1)
	wakeAdmit(t, e, 0, m, raw)
	v, err = e.Resources()
	if err != nil {
		t.Fatal(err)
	}
	if v.Usage.Wake.Sequences != 1 || v.Usage.RetainedUpper > v.Capacity.ScopedResident || e.Statistics().CapacityCharge != old {
		t.Fatal(v, err)
	}
}

func TestWakeIdleUnknownOverflowAndRegressiveClock(t *testing.T) {
	_, e, m, raw := wakeFixture(t, 1, 1, 4, 1)
	now := Tick(math.MaxInt64) - wakeFloor
	wakeAdmit(t, e, now, m, raw)
	a, o := wakeHand(t, e, now)
	if err := e.ObserveWakeOutcome(now, a, SendOutcome{Kind: Indeterminate}); err != nil {
		t.Fatal(err)
	}
	if err := e.ObserveAttemptClosure(now, o.Grant()); err == nil || !e.Statistics().Faulted {
		t.Fatal("unknown overflow")
	}
	if err := e.ReturnWakeTX(now, a); err != nil {
		t.Fatal("return after overflow", err)
	}
	wakeDrain(t, e, now)
	_, e, m, raw = wakeFixture(t, 1, 1, 4, 1)
	wakeAdmit(t, e, 100, m, raw)
	before := e.WakeStatistics()
	if _, err := e.NextWake(99); err == nil || e.WakeStatistics() != before {
		t.Fatal("regression")
	}
	a, o = wakeHand(t, e, 100)
	if err := e.ObserveAttemptStarted(100, o.Grant(), 100); err != nil {
		t.Fatal(err)
	}
	if err := e.TeardownWake(200, a); err != nil {
		t.Fatal(err)
	}
	if e.state.wake.devices[0].until != 2000000100 {
		t.Fatal("known actual lost")
	}
}

// A two-scope rational model: global capacity includes all outstanding escrow.
// Time is a rational number of seconds, not the production fixed-point helper.
func TestWakeEscrowIndependentRational(t *testing.T) {
	c, _, m, raw := wakeFixture(t, 3, 1, 4, 2)
	p, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewAccounted(p)
	if err != nil {
		t.Fatal(err)
	}
	// Wake output has a dedicated budget derived from the WoL configuration
	// (wakeOutputSpecs). This model narrows it, before any use, to aggregate
	// and per-device {1/s, burst 2} so the escrow arithmetic stays visible.
	v, err := p.RateParameters()
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalog(v)
	if err != nil {
		t.Fatal(err)
	}
	cat.WakeOutput = [2]r.Spec{{PerSecond: 1, Burst: 2}, {PerSecond: 1, Burst: 2}}
	if e.state.rates.bank, err = r.New(cat, r.Limits{Clients: e.state.params.PendingTotal, Devices: e.state.params.Devices, Leases: e.state.params.SSDPQueue}); err != nil {
		t.Fatal(err)
	}
	id := wakeAdmit(t, e, 0, m, raw)
	_ = id
	raw2, _ := wol.BuildStandard(c.Devices[1].WoL.MAC)
	id2 := wakeAdmit(t, e, 0, m, raw2[:])
	_ = id2
	available := big.NewRat(2, 1)
	held := int64(0)
	last := int64(0)
	refill := func(at int64) {
		available.Add(available, new(big.Rat).SetFrac(big.NewInt(at-last), big.NewInt(1000000000)))
		cap := big.NewRat(2-held, 1)
		if available.Cmp(cap) > 0 {
			available.Set(cap)
		}
		last = at
	}
	reserve := func(at int64) { refill(at); available.Sub(available, big.NewRat(1, 1)); held++ }
	check := func(at Tick) {
		t.Helper()
		refill(int64(at))
		a, err := e.state.rates.bank.Availability(r.Tick(at), r.Output{Kind: r.WakeOutput, Device: 0})
		if err != nil {
			t.Fatal(err)
		}
		want := available.Cmp(big.NewRat(1, 1)) >= 0
		if (a.Status == r.Ready) != want {
			t.Fatal("independent escrow model", available, held, a)
		}
	}
	a, o := wakeHand(t, e, 0)
	reserve(0)
	check(0)
	if err = e.ObserveWakeOutcome(1000000000, a, SendOutcome{Kind: Indeterminate}); err != nil {
		t.Fatal(err)
	}
	b, _ := wakeHand(t, e, 1000000000)
	reserve(1000000000)
	check(1000000000)
	if err = e.ObserveAttemptClosure(2000000000, o.Grant()); err != nil {
		t.Fatal(err)
	}
	refill(2000000000)
	held--
	check(2000000000)
	if available.Cmp(big.NewRat(1, 1)) >= 0 {
		t.Fatal("negative control failed: an illicit refund would be visible")
	}
	if err = e.ReturnWakeTX(2000000000, b); err != nil {
		t.Fatal(err)
	}
	if err = e.ObserveWakeOutcome(2000000000, b, SendOutcome{Kind: NotSent}); err != nil {
		t.Fatal(err)
	}
	refill(2000000000)
	held--
	available.Add(available, big.NewRat(1, 1))
	check(2000000000)
	if err = e.ReturnWakeTX(2000000000, a); err != nil {
		t.Fatal(err)
	}
	wakeAudit(t, e)
}
func TestWakeMaximumEnvelopeAndBacking(t *testing.T) {
	c, _, _, _ := wakeFixture(t, 1, 1, 128, 64)
	c.Limits.PendingTotal = 1024
	c.Limits.PendingPerClient = 16
	c.Limits.DedupEntries = 4096
	c.Limits.WoLQueue = 64
	p, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewAccounted(p)
	if err != nil {
		t.Fatal(err)
	}
	v, err := e.Resources()
	if err != nil {
		t.Fatal(err)
	}
	if v.Capacity.WakeSlabs+v.Capacity.WakeControl != 17408 || v.Capacity.ScopedResident != 40211536 || v.Capacity.ScratchUpper != 5070848 {
		t.Fatal(v.Capacity)
	}
	raw, _ := wol.BuildStandard(c.Devices[0].WoL.MAC)
	m := metadata(c, 102, 50000)
	m.Role = policy.WakeIngress
	m.Destination = netip.AddrPortFrom(c.Interfaces.Client.Broadcast, 9)
	wakeAdmit(t, e, 0, m, raw[:])
	w := e.state.wake
	if len(w.records) != 64 || cap(w.records) != 64 || len(w.devices) != 64 || cap(w.devices) != 64 || len(w.indices) != 64 || cap(w.indices) != 64 {
		t.Fatal("backing capacity")
	}
	v, err = e.Resources()
	if err != nil || v.Usage.RetainedUpper > v.Capacity.ScopedResident {
		t.Fatal(v, err)
	}
}

func TestWakeScratchTypeInventory(t *testing.T) {
	t.Logf("Metadata=%d Candidate=%d PreparedWakeWrapper=%d Parameters=%d SequenceID=%d Attempt=%d Scope=%d Grant=%d Offer=%d Outcome=%d ResourceAccounting=%d Capacity=%d Usage=%d",
		unsafe.Sizeof(policy.Metadata{}), unsafe.Sizeof(policy.WakeCandidate{}), unsafe.Sizeof(policy.PreparedWake{}), unsafe.Sizeof(policy.WakeParameters{}), unsafe.Sizeof(WakeSequenceID{}), unsafe.Sizeof(WakeAttempt{}), unsafe.Sizeof(policy.IngressScope{}), unsafe.Sizeof(Grant{}), unsafe.Sizeof(Offer{}), unsafe.Sizeof(SendOutcome{}), unsafe.Sizeof(ResourceAccounting{}), unsafe.Sizeof(CapacityBreakdown{}), unsafe.Sizeof(ResourceUsage{}))
}

func TestWakeTemporalLinearListOracle(t *testing.T) {
	// Each trial starts a fresh authenticated owner; expected state comes from a
	// list of observations and big.Int sums, never cached scheduler transitions.
	for seed := uint64(1); seed <= 64; seed++ {
		_, e, m, raw := wakeFixture(t, 3, 200, 4, 1)
		wakeAdmit(t, e, 0, m, raw)
		type observed struct {
			actual, notSent Tick
			known           bool
		}
		events := []observed{}
		due := Tick(0)
		debt := new(big.Int)
		random := seed
		next := func() uint64 { random = random*6364136223846793005 + 1; return random }
		for j := 0; j < 3; j++ {
			now := due + Tick(next()%1000000)
			a, o := wakeHand(t, e, now)
			current := observed{}
			if next()%3 == 0 {
				current.notSent = now + 100
				if err := e.ObserveWakeOutcome(current.notSent, a, SendOutcome{Kind: NotSent}); err != nil {
					t.Fatal(seed, err)
				}
				if err := e.ObserveWakeOutcome(current.notSent+10, a, SendOutcome{Kind: NotSent}); err != nil {
					t.Fatal(err)
				}
				if err := e.ReturnWakeTX(current.notSent+20, a); err != nil {
					t.Fatal(err)
				}
			} else {
				current.actual = now + 10
				current.known = true
				if err := e.ObserveAttemptClosure(now+20, o.Grant()); err != nil {
					t.Fatal(err)
				}
				if err := e.ObserveAttemptStarted(now+30, o.Grant(), current.actual); err != nil {
					t.Fatal(err)
				}
				if next()%2 == 0 {
					if err := e.ReturnWakeTX(now+40, a); err != nil {
						t.Fatal(err)
					}
					if err := e.ObserveWakeOutcome(now+50, a, SendOutcome{current.actual, FailedSend, true}); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := e.ObserveWakeOutcome(now+40, a, SendOutcome{current.actual, Accepted, true}); err != nil {
						t.Fatal(err)
					}
					if err := e.ReturnWakeTX(now+50, a); err != nil {
						t.Fatal(err)
					}
				}
			}
			events = append(events, current)
			anchor := current.notSent
			if current.known {
				anchor = current.actual
			}
			due = Tick(new(big.Int).Add(big.NewInt(int64(anchor)), big.NewInt(200000000)).Int64())
			debt.SetInt64(0)
			for _, fact := range events {
				if fact.known {
					end := new(big.Int).Add(big.NewInt(int64(fact.actual)), big.NewInt(2000000000))
					if end.Cmp(debt) > 0 {
						debt.Set(end)
					}
				}
			}
			if int64(e.state.wake.devices[0].until) != debt.Int64() {
				t.Fatal("independent debt", seed, events, debt)
			}
			if j < 2 {
				x := e.state.wake.records[0]
				if x.due != due || int(x.ordinal) != len(events) {
					t.Fatal("independent pacing/slots", seed, events, due, x.due, x.ordinal)
				}
			}
			wakeAudit(t, e)
		}
		if e.WakeStatistics().Sequences != 0 {
			t.Fatal("count", seed)
		}
	}
}

// Fault-injection cases retain only capabilities obtained at the real boundary.
// Expected denial is independent of the bookkeeping transition being tested.
func TestWakePrepublicationFailureInjection(t *testing.T) {
	for _, which := range []string{"certificate-retired", "certificate-live", "direct-retired", "direct-live", "device-slot", "device-index", "used-slots", "serial-overflow", "q-full", "ledger-full"} {
		t.Run(which, func(t *testing.T) {
			// SSDP+WoL needs ssdp_queue > the protected Wake reserve (1 here).
			n := 1
			if which == "ledger-full" {
				n = 3 // the dedicated Wake budget (burst n) outlasts the 2 leases
			}
			c, e, m, raw := wakeFixture(t, n, 1, 2, 1)
			id := wakeAdmit(t, e, 0, m, raw)
			x := &e.state.wake.records[id.key.slot]
			switch which {
			case "certificate-retired":
				x.certificate = rateRetired
			case "certificate-live":
				x.certificate = 0
			case "direct-retired":
				e.state.wake.indices[id.key.slot] = rateRetired
			case "direct-live":
				e.state.wake.indices[id.key.slot] = 0
			case "device-slot":
				e.state.wake.devices[0].slot = -1
			case "device-index":
				x.deviceIndex = 64
			case "used-slots":
				x.ordinal = 1
			case "serial-overflow":
				e.state.next = math.MaxUint64
			case "q-full":
				// The protected reserve keeps SSDP out of Wake's slot, so a
				// valid plan cannot fill Q against Wake. Remove the reserve to
				// inject a full Q with genuine Searches.
				e.state.wakeReserve = 0
				admit(t, e, c, 0, 45000, root)
				admit(t, e, c, 0, 45001, other)
				if e.state.workUsed() != e.state.params.SSDPQueue {
					t.Fatal("Q not full")
				}
			case "ledger-full":
				candidate, err := e.state.plan.EvaluateWoL(m, raw)
				if err != nil {
					t.Fatal(err)
				}
				p, err := e.state.plan.PrepareWoL(candidate)
				if err != nil {
					t.Fatal(err)
				}
				// Existing M2.4 private primitive fills the ledger without native work.
				for range 2 {
					if _, err = e.state.reserveWakeAccounted(p, wakeFloor); err != nil {
						t.Fatal(err)
					}
				}
			}
			ordinal := x.ordinal
			before, _ := e.state.rates.bank.Usage(0)
			work := e.state.work
			a, err := e.NextWake(0)
			if err == nil || a != (WakeAttempt{}) {
				t.Fatal("preflight accepted", which)
			}
			after, _ := e.state.rates.bank.Usage(0)
			if x.ordinal != ordinal || x.attempt != 0 || e.state.work != work || e.state.wake.credits != 0 || after.Leases != before.Leases || after.Escrow != before.Escrow {
				t.Fatal("partial publication", which, before, after)
			}
		})
	}
}

func TestWakeSettlementAllCoherentPermutations(t *testing.T) {
	var permute func([]int, []int)
	permute = func(prefix, rest []int) {
		if len(rest) > 0 {
			for i, v := range rest {
				tail := append([]int(nil), rest[:i]...)
				tail = append(tail, rest[i+1:]...)
				permute(append(append([]int(nil), prefix...), v), tail)
			}
			return
		}
		t.Run(fmt.Sprint(prefix), func(t *testing.T) {
			_, e, m, raw := wakeFixture(t, 1, 1, 4, 1)
			wakeAdmit(t, e, 0, m, raw)
			a, o := wakeHand(t, e, 0)
			for _, event := range prefix {
				var err error
				switch event {
				case 0:
					err = e.ObserveAttemptStarted(10, o.Grant(), 5)
				case 1:
					err = e.ObserveWakeOutcome(10, a, SendOutcome{5, Accepted, true})
				case 2:
					err = e.ReturnWakeTX(10, a)
				case 3:
					err = e.ObserveAttemptClosure(10, o.Grant())
				}
				if err != nil {
					t.Fatal(event, err)
				}
				wakeAudit(t, e)
			}
			wakeDrain(t, e, 10)
			if e.Statistics().Faulted || e.WakeStatistics().Sequences != 0 || e.state.wake.devices[0].until != 2000000005 {
				t.Fatal(e.WakeStatistics())
			}
		})
	}
	permute(nil, []int{0, 1, 2, 3})
}
func TestWakeW7ContradictionsBothOrders(t *testing.T) {
	for _, firstNS := range []bool{false, true} {
		for _, outcomeIngress := range []bool{false, true} {
			t.Run(fmt.Sprint(firstNS, outcomeIngress), func(t *testing.T) {
				_, e, m, raw := wakeFixture(t, 1, 1, 4, 1)
				wakeAdmit(t, e, 0, m, raw)
				a, o := wakeHand(t, e, 0)
				evidence := func() error {
					if outcomeIngress {
						return e.ObserveWakeOutcome(10, a, SendOutcome{5, Accepted, true})
					}
					return e.ObserveAttemptStarted(10, o.Grant(), 5)
				}
				if firstNS {
					if err := e.ObserveWakeOutcome(10, a, SendOutcome{Kind: NotSent}); err != nil {
						t.Fatal(err)
					}
					if evidence() == nil {
						t.Fatal("refund contradicted")
					}
				} else {
					if err := evidence(); err != nil {
						t.Fatal(err)
					}
					if e.ObserveWakeOutcome(10, a, SendOutcome{Kind: NotSent}) == nil {
						t.Fatal("NotSent after attempt")
					}
				}
				usage, _ := e.state.rates.bank.Usage(10)
				for i := 0; i < 3; i++ {
					_ = evidence()
					_ = e.ObserveWakeOutcome(10, a, SendOutcome{Kind: NotSent})
				}
				again, _ := e.state.rates.bank.Usage(10)
				if usage != again || !e.Statistics().Faulted || e.WakeStatistics().Borrowed != 1 {
					t.Fatal("repeat changed finances/ownership", usage, again)
				}
				if err := e.TeardownWake(10, a); err != nil {
					t.Fatal(err)
				}
				wakeDrain(t, e, 10)
			})
		}
	}
}
func TestWakeCertifiedClockAndIncreasingTickRing(t *testing.T) {
	_, e, m, raw := wakeFixture(t, 2, 200, 4, 1)
	wakeAdmit(t, e, 0, m, raw)
	a, _ := wakeHand(t, e, 0)
	if err := e.ObserveWakeOutcome(0, a, SendOutcome{Kind: NotSent}); err != nil {
		t.Fatal(err)
	}
	if err := e.ReturnWakeTX(0, a); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, 0)
	v, _ := e.Wake()
	if !v.HasDeadline || v.Deadline != 200000000 {
		t.Fatal(v)
	}
	p, err := e.Advance(200000000)
	if err != nil {
		t.Fatal(err)
	}
	if !p.WakeWork {
		t.Fatal("clock certification missed Due", p)
	}
	if _, err := e.NextWake(200000000); err != nil {
		t.Fatal(err)
	}
	// A real ring crosses an already collected deadline before certification.
	_, e, m, raw = wakeFixture(t, 1, 1, 128, 64)
	wakeAdmit(t, e, 0, m, raw)
	if _, err = e.Advance(0); err != nil {
		t.Fatal(err)
	}
	cursor := e.state.wake.cursor
	if _, err = e.Advance(wakeFloor); err != nil {
		t.Fatal(err)
	}
	if e.state.wake.cursor == 0 && cursor == 0 {
		t.Fatal("cursor reset")
	}
	wakeDrain(t, e, wakeFloor)
	if e.WakeStatistics().Sequences != 0 {
		t.Fatal("expiry lost")
	}
}
func TestWakeOfferDenialsAndStaleGeneration(t *testing.T) {
	_, e, m, raw := wakeFixture(t, 2, 1, 4, 1)
	id := wakeAdmit(t, e, 0, m, raw)
	a, err := e.NextWake(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.WakeOffer(0, a); err == nil {
		t.Fatal("before handoff")
	}
	if err = e.HandoffWake(0, a); err != nil {
		t.Fatal(err)
	}
	if _, err = e.WakeOffer(e.state.wake.records[0].end, a); err == nil {
		t.Fatal("expired offer")
	}
	if e.Statistics().Faulted {
		t.Fatal("expired request is not an attempt")
	}
	if err = e.TeardownWake(e.state.now, a); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, e.state.now)
	if _, err = e.WakeOffer(e.state.now, a); err == nil {
		t.Fatal("stale offer")
	}
	if err = e.CancelWake(e.state.now, id); err != nil {
		t.Fatal(err)
	}
}
func TestWakeFaultBidirectionalAndBorrow(t *testing.T) {
	for _, wakeFault := range []bool{false, true} {
		t.Run(fmt.Sprint(wakeFault), func(t *testing.T) {
			c, e, m, raw := wakeFixture(t, 1, 1, 4, 1)
			a := admit(t, e, c, 0, 45000, root)
			sa := seal(t, e, 0, a.Searches[0])
			wakeAdmit(t, e, 0, m, raw)
			wa, wo := wakeHand(t, e, 0)
			if wakeFault {
				if err := e.ObserveAttemptClosure(10, wo.Grant()); err != nil {
					t.Fatal(err)
				}
				if e.ObserveAttemptStarted(20, wo.Grant(), 15) == nil {
					t.Fatal("fault")
				}
			} else {
				if err := e.ObserveOutcome(10, sa.ID(), SendOutcome{0, Accepted, true}); err != nil {
					t.Fatal(err)
				}
				if e.ObserveOutcome(20, sa.ID(), SendOutcome{0, FailedSend, true}) == nil {
					t.Fatal("fault")
				}
			}
			if !e.Statistics().Faulted || e.WakeStatistics().Borrowed != 1 {
				t.Fatal("ownership/fault")
			}
			if _, err := e.WakeOffer(20, wa); err == nil {
				t.Fatal("new offer after fault")
			}
			if _, ok := e.NextSearch(); ok {
				t.Fatal("legacy authority")
			}
			if err := e.TeardownWake(20, wa); err != nil {
				t.Fatal(err)
			}
			if err := e.Teardown(20, sa.ID()); err != nil {
				t.Fatal(err)
			}
			wakeDrain(t, e, 20)
		})
	}
}
func TestWakeAdmissionFailureBoundaries(t *testing.T) {
	for _, which := range []string{"nil", "truncated", "unknown-mac", "disabled", "inert", "metadata", "overflow"} {
		t.Run(which, func(t *testing.T) {
			c, e, m, raw := wakeFixture(t, 1, 1, 4, 1)
			now := Tick(0)
			switch which {
			case "nil":
				raw = nil
				m.DatagramBytes = 0
			case "truncated":
				m.Truncation = policy.Truncated
			case "unknown-mac":
				packet, _ := wol.BuildStandard(wol.MAC{2, 0, 0, 0, 0, 99})
				raw = packet[:]
			case "disabled":
				c.WoL.Enabled = false
				p, err := policy.Compile(c)
				if err != nil {
					t.Fatal(err)
				}
				e, _ = NewAccounted(p)
			case "inert":
				c, _ = config.Decode(bytes.NewReader([]byte(`{"schema_version":1}`)))
				p, err := policy.Compile(c)
				if err != nil {
					t.Fatal(err)
				}
				e, _ = NewAccounted(p)
			case "metadata":
				m.Role = policy.SearchIngress
			case "overflow":
				now = math.MaxInt64
			}
			if id, err := e.AdmitWake(now, m, raw); err == nil || id != (WakeSequenceID{}) {
				t.Fatal("admission accepted")
			}
			if e.WakeStatistics().Sequences != 0 || e.state.work != 0 {
				t.Fatal("admission partial")
			}
		})
	}
}

func TestWakeUnknownAfterFenceOverflow(t *testing.T) {
	_, e, m, raw := wakeFixture(t, 1, 1, 4, 1)
	now := Tick(math.MaxInt64) - wakeFloor
	wakeAdmit(t, e, now, m, raw)
	a, o := wakeHand(t, e, now)
	if err := e.ObserveAttemptClosure(now, o.Grant()); err != nil {
		t.Fatal(err)
	}
	if err := e.ObserveWakeOutcome(now, a, SendOutcome{Kind: Indeterminate}); err == nil || !e.Statistics().Faulted {
		t.Fatal("upper overflow not reported", err)
	}
	if e.state.wake.devices[0].flags != wakeUnrepresentable || e.WakeStatistics().Borrowed != 1 {
		t.Fatal("lost debt/borrow")
	}
	if err := e.ReturnWakeTX(now, a); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, now)
}
