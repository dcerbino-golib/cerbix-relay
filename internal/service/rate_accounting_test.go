package service

import (
	"bytes"
	"fmt"
	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	r "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
	"math"
	"net/netip"
	"reflect"
	"testing"
	"time"
	"unsafe"
)

func accounted(t testing.TB) (config.Config, Engine) {
	t.Helper()
	c, p, _ := fixture(t, 1, 8, 4, 4)
	e, err := NewAccounted(p)
	if err != nil {
		t.Fatal(err)
	}
	return c, e
}
func TestAccountedSearchBridgeQuarantine(t *testing.T) {
	c, e := accounted(t)
	a := admit(t, e, c, 0, 45000, root)
	at := seal(t, e, 0, a.Searches[0])
	o, err := e.SearchOffer(0, at)
	if err != nil {
		t.Fatal(err)
	}
	again, err := e.SearchOffer(0, at)
	if err != nil || again.Grant() != o.Grant() || !bytes.Equal(again.wire, o.wire) {
		t.Fatal("offer duplicated", err)
	}
	clone := e
	if err = clone.ObserveOutcome(0, at.ID(), SendOutcome{Kind: Indeterminate}); err != nil {
		t.Fatal(err)
	}
	if err = e.ReturnTX(0, at.ID()); err != nil {
		t.Fatal(err)
	}
	p := responseDrain(t, e, Tick(c.SSDP.PendingTTL))
	u, _ := e.state.rates.bank.Usage(r.Tick(c.SSDP.PendingTTL))
	if !p.BlockedTX || u.Quarantined != 1 || e.Statistics().Physicals != 1 {
		t.Fatal("quarantine lost parent", p, u, e.Statistics())
	}
	if err = e.ObserveAttemptClosure(Tick(c.SSDP.PendingTTL), o.Grant()); err != nil {
		t.Fatal(err)
	}
	responseDrain(t, e, Tick(c.SSDP.PendingTTL))
	if e.Statistics().Physicals != 0 || e.Statistics().Subscribers != 0 {
		t.Fatal(e.Statistics())
	}
	if err = e.ReturnTX(Tick(c.SSDP.PendingTTL), at.ID()); err != nil {
		t.Fatal("stale", err)
	}
}
func TestAccountedResponseBindingAndContradiction(t *testing.T) {
	c, e := accounted(t)
	a := admit(t, e, c, 0, 45000, root)
	activate(t, e, 0, a)
	observe(t, e, c, 0, responseWire(t, root, 300))
	d := nextDelivery(t, e, 0)
	if err := e.CommitDelivery(0, d); err != nil {
		t.Fatal(err)
	}
	o, err := e.DeliveryOffer(0, d)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.ObserveAttemptStarted(0, o.Grant(), 0); err != nil {
		t.Fatal(err)
	}
	reserved, spent, _ := e.SubscriberResponseAccounting(a.Subscriber)
	if err = e.ResolveDelivery(0, d, DeliveryNotSent); err == nil {
		t.Fatal("Started/NotSent accepted")
	}
	reserved2, spent2, _ := e.SubscriberResponseAccounting(a.Subscriber)
	if reserved != reserved2 || spent != spent2 || !e.Statistics().Faulted {
		t.Fatal("partial refund")
	}
	if err = e.ResolveDelivery(0, d, DeliveryUncertain); err != nil {
		t.Fatal(err)
	}
	responseDrain(t, e, Tick(c.SSDP.PendingTTL))
	if e.Statistics().Subscribers != 0 {
		t.Fatal(e.Statistics())
	}
}
func TestAccountedResponseUnknownReturnRequiresClosure(t *testing.T) {
	c, e := accounted(t)
	a := admit(t, e, c, 0, 45000, root)
	activate(t, e, 0, a)
	observe(t, e, c, 0, responseWire(t, root, 300))
	d := nextDelivery(t, e, 0)
	if err := e.CommitDelivery(0, d); err != nil {
		t.Fatal(err)
	}
	o, err := e.DeliveryOffer(0, d)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.ResolveDelivery(0, d, DeliveryUncertain); err != nil {
		t.Fatal(err)
	}
	responseDrain(t, e, Tick(c.SSDP.PendingTTL))
	if e.Statistics().Subscribers != 1 {
		t.Fatal("witness not pinned")
	}
	if err = e.ObserveAttemptClosure(Tick(c.SSDP.PendingTTL), o.Grant()); err != nil {
		t.Fatal(err)
	}
	responseDrain(t, e, Tick(c.SSDP.PendingTTL))
	if e.Statistics().Subscribers != 0 {
		t.Fatal(e.Statistics())
	}
}
func TestAccountedPinLookupAndABA(t *testing.T) {
	c, e := accounted(t)
	a := admit(t, e, c, 0, 45000, root)
	copyE := e
	_, foreign := accounted(t)
	if err := foreign.Cancel(0, a.Subscriber); err == nil {
		t.Fatal("foreign subscriber")
	}
	if err := copyE.Cancel(0, a.Subscriber); err != nil {
		t.Fatal(err)
	}
	responseDrain(t, e, Tick(time.Second))
	u, _ := e.state.rates.bank.Usage(r.Tick(time.Second))
	if u.SubscriberPins != 0 {
		t.Fatal(u)
	}
	b := admit(t, e, c, Tick(time.Second), 45001, root)
	if b.Subscriber == a.Subscriber {
		t.Fatal("ABA")
	}
	if err := e.Cancel(Tick(time.Second), a.Subscriber); err != nil {
		t.Fatal(err)
	}
	u, _ = e.state.rates.bank.Usage(r.Tick(time.Second))
	if u.SubscriberPins != 1 {
		t.Fatal("stale unpin", u)
	}
}
func TestAccountedNotifyBridge(t *testing.T) {
	c, _ := notifyFixture(t, 8, 4)
	p, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewAccounted(p)
	if err != nil {
		t.Fatal(err)
	}
	raw := notifyRaw("")
	o, err := e.ReserveNotifyAccounted(0, notifyMeta(c, raw, 0, 50000), raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.DispatchNotifyOffer(0, o); err != nil {
		t.Fatal(err)
	}
	if err = e.DispatchNotifyOffer(0, o); err == nil {
		t.Fatal("double dispatch")
	}
	if err = e.ObserveNotifyOutcome(0, o.lease, SendOutcome{Kind: Indeterminate}); err != nil {
		t.Fatal(err)
	}
	if err = e.ReturnNotifyTX(0, o.lease); err != nil {
		t.Fatal(err)
	}
	responseDrain(t, e, Tick(time.Second))
	if e.NotifyStatistics().Pinned != 1 {
		t.Fatal("notify lost quarantine parent", e.NotifyStatistics())
	}
	if err = e.ObserveAttemptClosure(Tick(time.Second), o.Grant()); err != nil {
		t.Fatal(err)
	}
	responseDrain(t, e, Tick(time.Second))
	if e.NotifyStatistics().Records != 0 {
		t.Fatal(e.NotifyStatistics())
	}
}
func TestAccountedBindingReciprocityAndForeignGrant(t *testing.T) {
	c, e := accounted(t)
	a := admit(t, e, c, 0, 45000, root)
	at := seal(t, e, 0, a.Searches[0])
	o, err := e.SearchOffer(0, at)
	if err != nil {
		t.Fatal(err)
	}
	_, foreign := accounted(t)
	if err = foreign.ObserveAttemptStarted(0, o.Grant(), 0); err == nil {
		t.Fatal("foreign grant")
	}
	// Corrupt bookkeeping only after authentic admission/dispatch; never fabricate authority.
	i := e.state.rates.bank.Index(o.Grant().lease)
	e.state.rates.bindings[i].serial++
	if err = e.ObserveAttemptStarted(0, o.Grant(), 0); err == nil || !e.Statistics().Faulted {
		t.Fatal("binding mismatch")
	}
}
func TestAccountedLayout(t *testing.T) {
	t.Logf("work=%d rateRoot=%d pending=%d Offer=%d Grant=%d NotifyOffer=%d", unsafe.Sizeof(workBinding{}), unsafe.Sizeof(rateState{}), unsafe.Sizeof(pending{}), unsafe.Sizeof(Offer{}), unsafe.Sizeof(Grant{}), unsafe.Sizeof(NotifyOffer{}))
	if unsafe.Sizeof(workBinding{}) != 24 || unsafe.Sizeof(Grant{}) != 24 || unsafe.Sizeof(rateState{})+512+8 > 1024 {
		t.Fatal("allowance")
	}
}

func TestAccountedRelevantCostsE1E2E3(t *testing.T) {
	batch := append(append(responseWire(t, root, 300), responseWire(t, other, 360)...), responseWire(t, other, 420)...)
	if len(batch) != 1080 {
		t.Fatal("fixture size")
	}
	for _, tc := range []struct {
		name                                         string
		aresid, bresid, physical, want, awant, bwant int
	}{{"E1", 1000, 1000, 8192, 780, 0, 780}, {"E2", 1100, 800, 8192, 1080, 1080, 780}, {"E3", 1100, 800, 1079, 0, 0, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			c, e := newByteLimit(t, 8192)
			e, setupErr := NewAccounted(e.state.plan)
			if setupErr != nil {
				t.Fatal(setupErr)
			}
			b := admit(t, e, c, 0, 45000, other)
			activate(t, e, 0, b)
			bp := 8192 - tc.bresid
			prepay(t, e, c, other, bp)
			a := admit(t, e, c, 0, 45000, "ssdp:all")
			activate(t, e, 0, a)
			ap := 8192 - tc.aresid
			prepay(t, e, c, root, ap)
			observe(t, e, c, 0, batch)
			before := e.ResponseStatistics()
			d, err := e.NextDelivery(0, policy.Cost{Datagrams: 1, Messages: 8, Bytes: tc.physical})
			ar, as, _ := e.SubscriberResponseAccounting(a.Subscriber)
			br, bs, _ := e.SubscriberResponseAccounting(b.Subscriber)
			if ar.Bytes != tc.awant || br.Bytes != tc.bwant || as.Bytes != ap || bs.Bytes != bp {
				t.Fatal("logical costs", ar, br, as, bs)
			}
			am, bm, apacket, bpacket := 0, 0, 0, 0
			if tc.awant > 0 {
				am = 3
				apacket = 1
			}
			if tc.bwant > 0 {
				bm = 2
				bpacket = 1
			}
			if ar.Messages != am || br.Messages != bm || ar.Datagrams != apacket || br.Datagrams != bpacket {
				t.Fatal("independent logical packet/message costs", ar, br)
			}

			if tc.want == 0 {
				if err == nil || e.ResponseStatistics().Reserved != before.Reserved {
					t.Fatal("non-atomic physical failure")
				}
				if _, err := e.NextDelivery(0, physicalRoom); err == nil {
					t.Fatal("terminal deny reopened")
				}
				return
			}
			if err != nil || len(d.Payload()) != tc.want || d.Cost().Bytes != tc.want {
				t.Fatal("physical cost", d.Cost(), err)
			}
			physicalMessages := 3
			if tc.want == 780 {
				physicalMessages = 2
			}
			if d.Cost().Datagrams != 1 || d.Cost().Messages != physicalMessages {
				t.Fatal("independent physical packet/message cost", d.Cost())
			}

			want := expectedResponse(batch)
			if tc.name == "E1" {
				want = expectedResponse(batch[300:])
			}
			if !bytes.Equal(d.Payload(), want) {
				t.Fatal("subset/original order")
			}
			spend(t, e, 0, d)
			_, as, _ = e.SubscriberResponseAccounting(a.Subscriber)
			_, bs, _ = e.SubscriberResponseAccounting(b.Subscriber)
			if as.Bytes != tc.awant+ap || bs.Bytes != tc.bwant+bp {
				t.Fatal("consume once")
			}
			if tc.name == "E2" && as.Bytes+bs.Bytes-ap-bp != 1860 {
				t.Fatal("logical physical conflated")
			}
		})
	}
}

func TestAccountedPreParserAndResponseAdmission(t *testing.T) {
	c, e := accounted(t)
	raw := []byte("malformed")
	m := metadata(c, len(raw), 45000)
	m.Origin = policy.UnknownOrigin
	for i := 0; i < 2*c.Limits.SearchGlobal.Burst; i++ {
		if _, err := e.AdmitSearch(0, m, raw); err == nil {
			t.Fatal("malformed authorized")
		}
	}
	u, _ := e.state.rates.bank.Usage(0)
	if u.Clients != 0 || e.Statistics().Subscribers != 0 {
		t.Fatal("untrusted source allocated", u)
	}
	if _, a, err := e.state.rates.bank.SpendAdmission(0, r.Admission{Kind: r.PreGlobalSearch, Units: 1}); err != nil || a.Status == r.Ready {
		t.Fatal("preglobal bypass", a, err)
	}
	c, p, _ := fixture(t, 1, 8, 4, 4)
	c.Limits.ResponsesPerDevice = config.Rate{PerSecond: 1, Burst: 1}
	p, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err = NewAccounted(p)
	if err != nil {
		t.Fatal(err)
	}
	a := admit(t, e, c, 0, 45000, "ssdp:all")
	activate(t, e, 0, a)
	batch := append(responseWire(t, root, 300), responseWire(t, other, 360)...)
	if _, err = e.ObserveResponse(0, queryMeta(c, len(batch)), batch); err == nil || e.ResponseStatistics().Origins != 0 {
		t.Fatal("k exceeds burst")
	}
}
func TestAccountedStartedTimestampAndAtomicFacts(t *testing.T) {
	c, e := accounted(t)
	a := admit(t, e, c, 0, 45000, root)
	at := seal(t, e, 0, a.Searches[0])
	o, err := e.SearchOffer(0, at)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.ObserveAttemptStarted(2, o.Grant(), 1); err != nil {
		t.Fatal(err)
	}
	if err = e.ObserveOutcome(3, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: 2}); err == nil || !e.Statistics().Faulted {
		t.Fatal("inconsistent actual time")
	}
	p, _ := e.state.physRef(at.ID().key, true)
	if p.hasOutcome {
		t.Fatal("partial native outcome")
	}
}

func TestAccountedNotifyFullAndCrossPairing(t *testing.T) {
	for _, kind := range []Outcome{Accepted, Indeterminate} {
		t.Run(map[Outcome]string{Accepted: "history", Indeterminate: "pinned"}[kind], func(t *testing.T) {
			c, _ := notifyFixture(t, 1, 4)
			p, err := policy.Compile(c)
			if err != nil {
				t.Fatal(err)
			}
			e, err := NewAccounted(p)
			if err != nil {
				t.Fatal(err)
			}
			raw := notifyRaw("")
			o, err := e.ReserveNotifyAccounted(0, notifyMeta(c, raw, 0, 50000), raw)
			if err != nil {
				t.Fatal(err)
			}
			if err = e.DispatchNotifyOffer(0, o); err != nil {
				t.Fatal(err)
			}
			result := SendOutcome{Kind: kind}
			if kind == Accepted {
				result.AttemptKnown = true
			}
			if err = e.ObserveNotifyOutcome(0, o.lease, result); err != nil {
				t.Fatal(err)
			}
			if kind == Accepted {
				if err = e.ReturnNotifyTX(0, o.lease); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = e.ReserveNotifyAccounted(0, notifyMeta(c, raw, 0, 50001), raw); err == nil {
				t.Fatal("E full/history")
			}
			a := admit(t, e, c, 0, 45000, root)
			at := seal(t, e, 0, a.Searches[0])
			search, err := e.SearchOffer(0, at)
			if err != nil {
				t.Fatal(err)
			}
			bad := o
			bad.Offer = search
			if err = e.DispatchNotifyOffer(0, bad); err == nil {
				t.Fatal("cross-class")
			}
			if err = e.ObserveOutcome(0, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true}); err != nil {
				t.Fatal(err)
			}
			if err = e.ReturnTX(0, at.ID()); err != nil {
				t.Fatal(err)
			}
			observe(t, e, c, 0, responseWire(t, root, 300))
			d := nextDelivery(t, e, 0)
			spend(t, e, 0, d)
		})
	}
}
func TestAccountedNotifyFaultBidirectional(t *testing.T) {
	for _, notifyFault := range []bool{false, true} {
		c, _ := notifyFixture(t, 8, 4)
		p, _ := policy.Compile(c)
		e, err := NewAccounted(p)
		if err != nil {
			t.Fatal(err)
		}
		a := admit(t, e, c, 0, 45000, root)
		at := seal(t, e, 0, a.Searches[0])
		so, err := e.SearchOffer(0, at)
		if err != nil {
			t.Fatal(err)
		}
		raw := notifyRaw("")
		no, err := e.ReserveNotifyAccounted(0, notifyMeta(c, raw, 0, 50000), raw)
		if err != nil {
			t.Fatal(err)
		}
		if err = e.DispatchNotifyOffer(0, no); err != nil {
			t.Fatal(err)
		}
		if notifyFault {
			_ = e.ObserveAttemptStarted(0, no.Grant(), 0)
			err = e.ObserveNotifyOutcome(0, no.lease, SendOutcome{Kind: NotSent})
		} else {
			_ = e.ObserveAttemptStarted(0, so.Grant(), 0)
			err = e.ObserveOutcome(0, at.ID(), SendOutcome{Kind: NotSent})
		}
		if err == nil || !e.Statistics().Faulted {
			t.Fatal("no joint fault")
		}
		if _, err = e.AdmitSearch(0, metadata(c, len(wire(root)), 45001), wire(root)); err == nil {
			t.Fatal("search after fault")
		}
		if _, err = e.ReserveNotifyAccounted(0, notifyMeta(c, raw, 0, 50000), raw); err == nil {
			t.Fatal("notify after fault")
		}
		if err = e.Teardown(0, at.ID()); err != nil {
			t.Fatal(err)
		}
		if err = e.TeardownNotify(0, no.lease); err != nil {
			t.Fatal(err)
		}
		responseDrain(t, e, Tick(c.SSDP.PendingTTL))
		u, _ := e.state.rates.bank.Usage(r.Tick(c.SSDP.PendingTTL))
		if u.Leases != 0 {
			t.Fatal("fault lost reconciliation", u)
		}
	}
}
func TestAccountedWakePrimitives(t *testing.T) {
	c, _, _ := fixture(t, 1, 8, 4, 4)
	c.WoL.Enabled = true
	c.Directions.Wake = config.ClientToDevice
	mac := wol.MAC{2, 0, 0, 0, 0, 16}
	c.Devices[0].WoL = &config.DeviceWoL{MAC: mac}
	p, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewAccounted(p)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := wol.BuildStandard(mac)
	if err != nil {
		t.Fatal(err)
	}
	m := metadata(c, len(raw), 50000)
	m.Role = policy.WakeIngress
	m.Destination = netip.AddrPortFrom(c.Interfaces.Client.Broadcast, 9)
	w, err := e.admitWakeAccounted(0, m, raw[:])
	if err != nil {
		t.Fatal(err)
	}
	for j := 0; j < 3; j++ {
		l, err := e.state.reserveWakeAccounted(w, Tick(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if err = e.state.rates.bank.Apply(0, l, r.Handoff|r.Spent|r.Returned); err != nil {
			t.Fatal(err)
		}
	}
	if w.Cost().Bytes != 102 {
		t.Fatal(w.Cost())
	}
}
func TestAccountedRateWakeAndInversePreflight(t *testing.T) {
	c, _, _ := fixture(t, 1, 8, 4, 4)
	c.Limits.ResponsesGlobal = config.Rate{PerSecond: 1, Burst: 1}
	c.Limits.ResponsesPerDevice = config.Rate{PerSecond: 1, Burst: 1}
	p, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewAccounted(p)
	if err != nil {
		t.Fatal(err)
	}
	a := admit(t, e, c, 0, 45000, root)
	activate(t, e, 0, a)
	b := admit(t, e, c, 0, 45001, other)
	if _, err = e.SealSearch(0, b.Searches[0]); err == nil {
		t.Fatal("rate denied dispatch")
	}
	w, err := e.Wake()
	if err != nil || !w.HasDeadline || w.Deadline != Tick(time.Second) {
		t.Fatal("missing token wake", w, err)
	}
}

func TestAccountedNotifyCrossWorkAndCopiedOffer(t *testing.T) {
	c, _ := notifyFixture(t, 8, 4)
	p, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewAccounted(p)
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewAccounted(p)
	if err != nil {
		t.Fatal(err)
	}
	raw := notifyRaw("")
	m := notifyMeta(c, raw, 0, 50000)
	a, err := e.ReserveNotifyAccounted(0, m, raw)
	if err != nil {
		t.Fatal(err)
	}
	b, err := e.ReserveNotifyAccounted(0, m, raw)
	if err != nil {
		t.Fatal(err)
	}
	before := e.NotifyStatistics()
	bad := a
	bad.Offer = b.Offer
	if e.DispatchNotifyOffer(0, bad) == nil || e.NotifyStatistics() != before || e.Statistics().Faulted {
		t.Fatal("cross-work mutated ownership")
	}
	if other.DispatchNotifyOffer(0, a) == nil || other.Statistics().Faulted {
		t.Fatal("foreign work")
	}
	copyA := a
	if err = e.DispatchNotifyOffer(0, a); err != nil {
		t.Fatal(err)
	}
	if e.DispatchNotifyOffer(0, copyA) == nil {
		t.Fatal("copy duplicated handoff")
	}
	if err = e.DispatchNotifyOffer(0, b); err != nil {
		t.Fatal(err)
	}
	if err = e.TeardownNotify(0, a.lease); err != nil {
		t.Fatal(err)
	}
	if err = e.TeardownNotify(0, b.lease); err != nil {
		t.Fatal(err)
	}
	responseDrain(t, e, 0)
	if e.NotifyStatistics().Records != 0 {
		t.Fatal(e.NotifyStatistics())
	}
	if err = e.ObserveAttemptClosure(0, a.Grant()); err != nil {
		t.Fatal("retired closure", err)
	}
}
func TestAccountedInverseCorruptionPreflight(t *testing.T) {
	c, e := accounted(t)
	a := admit(t, e, c, 0, 45000, root)
	at := seal(t, e, 0, a.Searches[0])
	o, err := e.SearchOffer(0, at)
	if err != nil {
		t.Fatal(err)
	}
	i := e.state.rates.bank.Index(o.Grant().lease)
	e.state.rates.searches[at.ID().key.slot] = int32((i + 1) % len(e.state.rates.bindings))
	if err = e.ReturnTX(0, at.ID()); err == nil || !e.Statistics().Faulted {
		t.Fatal("inverse corruption")
	}
	p, _ := e.state.physRef(at.ID().key, true)
	u, _ := e.state.rates.bank.Usage(0)
	if !p.borrowed || !p.credit || u.Escrow != 1 || u.Leases != 1 {
		t.Fatal("partial reconciliation", p, u)
	}
}

func TestAccountedLateObservationVersusLateAttempt(t *testing.T) {
	for _, lateAttempt := range []bool{false, true} {
		c, e := accounted(t)
		a := admit(t, e, c, 0, 45000, root)
		at := seal(t, e, 0, a.Searches[0])
		when := Tick(c.SSDP.PendingTTL)
		actual := Tick(0)
		if lateAttempt {
			actual = when
		}
		err := e.ObserveOutcome(when, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: actual})
		if lateAttempt {
			if err == nil || !e.Statistics().Faulted {
				t.Fatal("attempt at exclusive end")
			}
			p, _ := e.state.physRef(at.ID().key, true)
			if p.hasOutcome {
				t.Fatal("partial outcome")
			}
		} else if err != nil || e.Statistics().Faulted {
			t.Fatal("late observation of valid attempt", err)
		}
		if err = e.Teardown(when, at.ID()); err != nil {
			t.Fatal(err)
		}
		responseDrain(t, e, when)
	}
}

// Remediation fixtures always acquire policy, native identities and Grants at
// the authentic boundary. Corruption below is isolated bookkeeping injection.
type remediationWork struct {
	e          Engine
	g          Grant
	kind       uint8
	slot       int32
	serial     uint64
	first      func() error
	teardown   func() error
	outcome    func(Tick, Outcome) error
	notSent    func(Tick) error
	teardownAt func(Tick) error
}

func remediationFixture(t *testing.T, kind r.OutputKind) remediationWork {
	t.Helper()
	if kind == r.NotifyOutput {
		c, _ := notifyFixture(t, 8, 4)
		p, err := policy.Compile(c)
		if err != nil {
			t.Fatal(err)
		}
		e, err := NewAccounted(p)
		if err != nil {
			t.Fatal(err)
		}
		raw := notifyRaw("")
		o, err := e.ReserveNotifyAccounted(0, notifyMeta(c, raw, 0, 50000), raw)
		if err != nil {
			t.Fatal(err)
		}
		if err = e.DispatchNotifyOffer(0, o); err != nil {
			t.Fatal(err)
		}
		return remediationWork{e, o.Grant(), uint8(kind), o.lease.slot, o.lease.serial, func() error { return e.ReturnNotifyTX(0, o.lease) }, func() error { return e.TeardownNotify(0, o.lease) }, func(at Tick, k Outcome) error {
			return e.ObserveNotifyOutcome(max(at, 20), o.lease, SendOutcome{Kind: k, AttemptKnown: true, AttemptAt: at})
		}, func(now Tick) error { return e.ObserveNotifyOutcome(now, o.lease, SendOutcome{Kind: NotSent}) }, func(now Tick) error { return e.TeardownNotify(now, o.lease) }}
	}
	c, e := accounted(t)
	a := admit(t, e, c, 0, 45000, root)
	if kind == r.SearchOutput {
		at := seal(t, e, 0, a.Searches[0])
		o, err := e.SearchOffer(0, at)
		if err != nil {
			t.Fatal(err)
		}
		return remediationWork{e, o.Grant(), uint8(kind), at.ID().key.slot, at.ID().key.serial, func() error { return e.ReturnTX(0, at.ID()) }, func() error { return e.Teardown(0, at.ID()) }, func(atTime Tick, k Outcome) error {
			return e.ObserveOutcome(max(atTime, 20), at.ID(), SendOutcome{Kind: k, AttemptKnown: true, AttemptAt: atTime})
		}, func(now Tick) error { return e.ObserveOutcome(now, at.ID(), SendOutcome{Kind: NotSent}) }, func(now Tick) error { return e.Teardown(now, at.ID()) }}
	}
	activate(t, e, 0, a)
	observe(t, e, c, 0, responseWire(t, root, 300))
	d := nextDelivery(t, e, 0)
	if err := e.CommitDelivery(0, d); err != nil {
		t.Fatal(err)
	}
	o, err := e.DeliveryOffer(0, d)
	if err != nil {
		t.Fatal(err)
	}
	return remediationWork{e, o.Grant(), uint8(kind), d.key.slot, d.key.serial, func() error { return e.ResolveDelivery(0, d, DeliveryNotSent) }, func() error { return e.ResolveDelivery(0, d, DeliveryUncertain) }, nil, func(now Tick) error { return e.ResolveDelivery(now, d, DeliveryNotSent) }, func(now Tick) error { return e.ResolveDelivery(now, d, DeliveryUncertain) }}
}
func TestRemediationMissingBridgeAndReconciliation(t *testing.T) {
	for _, kind := range []r.OutputKind{r.SearchOutput, r.ResponseOutput, r.NotifyOutput} {
		for _, bad := range []int32{rateNever, rateRetired, -17} {
			for _, started := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/%d/%v", kind, bad, started), func(t *testing.T) {
					w := remediationFixture(t, kind)
					clone := w.e
					g := w.g
					if started {
						if err := clone.ObserveAttemptStarted(0, g, 0); err != nil {
							t.Fatal(err)
						}
					}
					before := clone.Statistics()
					rs := clone.ResponseStatistics()
					ns := clone.NotifyStatistics()
					*clone.state.rateIndex(w.kind, w.slot) = bad
					if err := w.first(); err == nil || !clone.Statistics().Faulted {
						t.Fatal("missing bridge not denied/faulted")
					}
					after := clone.Statistics()
					if before.Work != after.Work || before.TXOwned != after.TXOwned || before.WireBytes != after.WireBytes || rs != clone.ResponseStatistics() || ns != clone.NotifyStatistics() {
						t.Fatal("partial release", before, after)
					}
					// After fault, native certificate + complete authentic bridge enables facts;
					// the missing forward link remains broken until proven retirement, not repaired.
					if err := clone.ObserveAttemptClosure(0, g); err != nil {
						t.Fatal("authentic closure unavailable", err)
					}
					if *clone.state.rateIndex(w.kind, w.slot) != bad {
						t.Fatal("live repair")
					}
					if err := w.teardown(); err != nil {
						t.Fatal("reconciliation", err)
					}
					responseDrain(t, clone, Tick(time.Second))
					u, err := clone.state.rates.bank.Usage(r.Tick(time.Second))
					if err != nil || u.Leases != 0 || u.Escrow != 0 || u.SubscriberPins != 0 {
						t.Fatal("retirement/pin", u, err)
					}
					if err := clone.ObserveAttemptClosure(Tick(time.Second), g); err != nil {
						t.Fatal("stale grant", err)
					}
				})
			}
		}
	}
}
func TestRemediationCertificateCannotBeInventedByNegativeIndex(t *testing.T) {
	w := remediationFixture(t, r.ResponseOutput)
	cookie, _, _ := w.e.state.rateCertificate(w.kind, w.slot)
	*cookie = rateRetired
	if err := w.first(); err == nil || !w.e.Statistics().Faulted || !w.e.state.rates.bank.Owns(w.g.lease) {
		t.Fatal("unproven retired certificate")
	}
	// The native reference alone cannot repair a corrupted certificate/binding.
	if err := w.teardown(); err == nil {
		t.Fatal("forged retirement accepted")
	}
}
func TestRemediationNeverRetiredRecycleAndABA(t *testing.T) {
	c, e := accounted(t)
	a := admit(t, e, c, 0, 45000, root)
	if e.state.phys[a.Searches[0].key.slot].free != rateNever {
		t.Fatal("Never")
	}
	if err := e.Cancel(0, a.Subscriber); err != nil {
		t.Fatal(err)
	}
	responseDrain(t, e, 0)
	if e.Statistics().Faulted || e.Statistics().Work != 0 {
		t.Fatal(e.Statistics())
	}
	a = admit(t, e, c, 0, 45001, root)
	at := seal(t, e, 0, a.Searches[0])
	o, err := e.SearchOffer(0, at)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.ObserveOutcome(0, at.ID(), SendOutcome{Kind: NotSent}); err != nil {
		t.Fatal(err)
	}
	if err = e.ReturnTX(0, at.ID()); err != nil {
		t.Fatal(err)
	}
	if e.state.phys[at.ID().key.slot].free != rateRetired {
		t.Fatal("retirement certificate")
	}
	if err = e.Teardown(0, at.ID()); err != nil {
		t.Fatal(err)
	}
	_ = e.Cancel(0, a.Subscriber)
	responseDrain(t, e, 0)
	a2 := admit(t, e, c, 0, 45002, root)
	if err = e.ReturnTX(0, at.ID()); err != nil {
		t.Fatal(err)
	}
	if err = e.ObserveAttemptClosure(0, o.Grant()); err != nil {
		t.Fatal(err)
	}
	if v, ok := e.Subscriber(a2.Subscriber); !ok || v.State != Reserved || e.Statistics().Faulted {
		t.Fatal("ABA")
	}
}
func TestRemediationFenceWatermark(t *testing.T) {
	cases := []struct {
		name                string
		first, last, actual Tick
		deny                bool
	}{
		{"future", 10, 10, 20, true}, {"past", 10, 10, 5, false}, {"sameTick", 10, 10, 10, false},
		{"notSliding", 10, 15, 12, true}, {"laterDuplicate", 10, 15, 5, false},
	}
	for _, kind := range []r.OutputKind{r.SearchOutput, r.ResponseOutput, r.NotifyOutput} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("%d/%s", kind, tc.name), func(t *testing.T) {
				w := remediationFixture(t, kind)
				if err := w.e.ObserveAttemptClosure(tc.first, w.g); err != nil {
					t.Fatal(err)
				}
				if err := w.e.ObserveAttemptClosure(tc.last, w.g); err != nil {
					t.Fatal(err)
				}
				err := w.e.ObserveAttemptStarted(20, w.g, tc.actual)
				if tc.deny {
					if err == nil || !w.e.Statistics().Faulted {
						t.Fatal("future attempt accepted")
					}
				} else {
					if err != nil || w.e.Statistics().Faulted {
						t.Fatal(err)
					}
				}
			})
		}
	}
}
func TestRemediationKnownOutcomeFence(t *testing.T) {
	for _, kind := range []r.OutputKind{r.SearchOutput, r.NotifyOutput} {
		for _, out := range []Outcome{Accepted, FailedSend, Indeterminate} {
			for _, actual := range []Tick{5, 10, 15} {
				t.Run(fmt.Sprintf("%d/%d/%d", kind, out, actual), func(t *testing.T) {
					w := remediationFixture(t, kind)
					if err := w.e.ObserveAttemptClosure(10, w.g); err != nil {
						t.Fatal(err)
					}
					if err := w.e.ObserveAttemptClosure(12, w.g); err != nil {
						t.Fatal(err)
					}
					err := w.outcome(actual, out)
					if actual > 10 {
						if err == nil || !w.e.Statistics().Faulted {
							t.Fatal("outcome after first fence")
						}
					} else if err != nil || w.e.Statistics().Faulted {
						t.Fatal(err)
					}
				})
			}
		}
	}
}
func TestRemediationStartedThenFenceAndLateDuplicates(t *testing.T) {
	for _, kind := range []r.OutputKind{r.SearchOutput, r.ResponseOutput, r.NotifyOutput} {
		w := remediationFixture(t, kind)
		if err := w.e.ObserveAttemptStarted(3, w.g, 2); err != nil {
			t.Fatal(err)
		}
		if err := w.e.ObserveAttemptClosure(10, w.g); err != nil {
			t.Fatal(err)
		}
		if err := w.e.ObserveAttemptStarted(20, w.g, 2); err != nil {
			t.Fatal(err)
		}
		if err := w.e.ObserveAttemptStarted(20, w.g, 5); err == nil || !w.e.Statistics().Faulted {
			t.Fatal("timestamp changed")
		}
	}
}
func TestRemediationResponseNativeDispatchWords(t *testing.T) {
	d := delivery{}
	for _, at := range []Tick{0, 1, 1 << 32, math.MaxInt64} {
		d.setDispatchTick(at)
		if d.dispatchTick() != at {
			t.Fatal("lossy Tick", at)
		}
	}
	if unsafe.Sizeof(deliveryWitness{}) != 32 || unsafe.Sizeof(delivery{}) != 688 || unsafe.Sizeof(physical{}) != 200 || unsafe.Sizeof(notifyRecord{}) != 112 {
		t.Fatal("native allowance")
	}
}

func TestRemediationRefundContradictionOnce(t *testing.T) {
	for _, kind := range []r.OutputKind{r.SearchOutput, r.NotifyOutput} {
		w := remediationFixture(t, kind)
		if err := w.notSent(0); err != nil {
			t.Fatal(err)
		}
		if err := w.e.ObserveAttemptClosure(10, w.g); err != nil {
			t.Fatal(err)
		}
		for n := 0; n < 2; n++ {
			if err := w.e.ObserveAttemptStarted(20, w.g, 15); err == nil {
				t.Fatal("NotSent contradicted")
			}
		}
		corrections := reflect.ValueOf(w.e.state.rates.bank).Elem().FieldByName("state").Elem().FieldByName("corrections").Uint()
		if corrections != 1 {
			t.Fatal("one-use correction", corrections)
		}
		if err := w.teardownAt(20); err != nil {
			t.Fatal(err)
		}
	}
}
func TestRemediationLateFenceNearMax(t *testing.T) {
	for _, kind := range []r.OutputKind{r.SearchOutput, r.ResponseOutput, r.NotifyOutput} {
		w := remediationFixture(t, kind)
		if err := w.e.ObserveAttemptClosure(math.MaxInt64-1, w.g); err != nil {
			t.Fatal(err)
		}
		if err := w.e.ObserveAttemptStarted(math.MaxInt64, w.g, 5); err != nil {
			t.Fatal("late observation of past attempt", err)
		}
		if err := w.e.ObserveAttemptClosure(math.MaxInt64, w.g); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRemediationFaultDuringCleanupQuiesces(t *testing.T) {
	w := remediationFixture(t, r.ResponseOutput)
	cookie, _, _ := w.e.state.rateCertificate(w.kind, w.slot)
	*cookie = rateRetired // certificate corruption is not a valid retirement
	if err := w.first(); err == nil {
		t.Fatal("corruption")
	}
	p := responseDrain(t, w.e, 0)
	if p.Runnable || !p.BlockedTX || !w.e.state.rates.bank.Owns(w.g.lease) {
		t.Fatal("fault lost borrow or busy-looped", p)
	}
	for n := 0; n < 10; n++ {
		p, err := w.e.Advance(0)
		if err != nil || p.Steps != 0 || p.Runnable {
			t.Fatal(p, err)
		}
	}
}

// Authentic references only; reflection below reads accounting for assertions,
// never manufactures a lease, Grant, witness or policy authority.
func deadlineFixEnd(w remediationWork) Tick {
	s := w.e.state
	switch r.OutputKind(w.kind) {
	case r.SearchOutput:
		return s.phys[w.slot].deadline
	case r.ResponseOutput:
		return s.responses.tickets[w.slot].end
	default:
		return s.notify.records[w.slot].reserveEnd
	}
}
func deadlineFixBalances(e Engine) string {
	s := reflect.ValueOf(e.state.rates.bank).Elem().FieldByName("state").Elem()
	var values []uint64
	var visit func(reflect.Value)
	visit = func(v reflect.Value) {
		if v.Type().Name() == "Bucket" {
			values = append(values, v.FieldByName("available").Uint(), v.FieldByName("held").Uint(), uint64(v.FieldByName("last").Int()))
			return
		}
		switch v.Kind() {
		case reflect.Array, reflect.Slice:
			for i := 0; i < v.Len(); i++ {
				visit(v.Index(i))
			}
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				visit(v.Field(i))
			}
		}
	}
	for _, name := range []string{"globals", "clients", "devices"} {
		visit(s.FieldByName(name))
	}
	return fmt.Sprint(values)
}
func TestDeadlineFixAttestedAttempt(t *testing.T) {
	for _, kind := range []r.OutputKind{r.SearchOutput, r.ResponseOutput, r.NotifyOutput} {
		for _, offset := range []Tick{-1, 0, 1} {
			for _, fence := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/%d/fence%v", kind, offset, fence), func(t *testing.T) {
					w := remediationFixture(t, kind)
					end := deadlineFixEnd(w)
					if fence {
						if err := w.e.ObserveAttemptClosure(end-1, w.g); err != nil {
							t.Fatal(err)
						}
					}
					now, actual := end+2, end+offset
					err := w.e.ObserveAttemptStarted(now, w.g, actual)
					if offset < 0 {
						if err != nil || w.e.Statistics().Faulted {
							t.Fatal("valid actual observed after expiry", err)
						}
						if err = w.e.ObserveAttemptStarted(now, w.g, actual); err != nil {
							t.Fatal("duplicate", err)
						}
					} else {
						if err == nil || !w.e.Statistics().Faulted {
							t.Fatal("attested late attempt must fault", err)
						}
						i := w.e.state.rates.bank.Index(w.g.lease)
						if i < 0 {
							t.Fatal("borrowed lease lost")
						}
						b := w.e.state.rates.bindings[i]
						if fence && b.stamp != end-1 {
							t.Fatal("first fence overwritten")
						}
						if b.flags&rateStarted != 0 {
							t.Fatal("invalid timestamp became Started authority")
						}
						if err = w.e.ObserveAttemptStarted(now, w.g, actual); err == nil {
							t.Fatal("duplicate bad attestation accepted")
						}
					}
					u, err := w.e.state.rates.bank.Usage(r.Tick(now))
					if err != nil || u.Escrow != 0 || !w.e.state.rates.bank.Owns(w.g.lease) {
						t.Fatal("attempt evidence/borrow", u, err)
					}
					before := deadlineFixBalances(w.e)
					var reserved, spent responseCost
					if kind == r.ResponseOutput {
						sub := &w.e.state.subs[int(w.e.state.responses.tickets[w.slot].witnesses[0].association)%len(w.e.state.subs)]
						reserved, spent = sub.responseReserved, sub.responseSpent
					}
					if err = w.notSent(now); err == nil {
						t.Fatal("refund after attested attempt")
					}
					if before != deadlineFixBalances(w.e) {
						t.Fatal("NotSent modified bucket balances")
					}
					if kind == r.ResponseOutput {
						sub := &w.e.state.subs[int(w.e.state.responses.tickets[w.slot].witnesses[0].association)%len(w.e.state.subs)]
						a, b := sub.responseReserved, sub.responseSpent
						if a != reserved || b != spent {
							t.Fatal("partial Rp/Rb refund")
						}
					}
					if err = w.teardownAt(now); err != nil {
						t.Fatal("reconciliation", err)
					}
					if err = w.teardownAt(now); err != nil {
						t.Fatal("duplicate teardown", err)
					}
					if w.e.state.rates.bank.Owns(w.g.lease) {
						t.Fatal("lease not retired after return")
					}
					responseDrain(t, w.e, now)
				})
			}
		}
	}
}
func TestDeadlineFixKnownOutcome(t *testing.T) {
	for _, kind := range []r.OutputKind{r.SearchOutput, r.NotifyOutput} {
		for _, out := range []Outcome{Accepted, FailedSend, Indeterminate} {
			for _, fence := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/%d/%v", kind, out, fence), func(t *testing.T) {
					w := remediationFixture(t, kind)
					end := deadlineFixEnd(w)
					if fence {
						if err := w.e.ObserveAttemptClosure(end-1, w.g); err != nil {
							t.Fatal(err)
						}
					}
					if err := w.outcome(end, out); err == nil || !w.e.Statistics().Faulted {
						t.Fatal("late outcome")
					}
					before := deadlineFixBalances(w.e)
					if err := w.notSent(end); err == nil {
						t.Fatal("known late attempt refunded")
					}
					if before != deadlineFixBalances(w.e) {
						t.Fatal("changed balances")
					}
					if kind == r.SearchOutput && w.e.state.phys[w.slot].hasOutcome {
						t.Fatal("published native outcome")
					}
					if kind == r.NotifyOutput && w.e.state.notify.records[w.slot].outcome != 0 {
						t.Fatal("published native history/outcome")
					}
					if err := w.teardownAt(end); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}
func TestDeadlineFixRefundCorrectionOnce(t *testing.T) {
	for _, kind := range []r.OutputKind{r.SearchOutput, r.NotifyOutput} {
		w := remediationFixture(t, kind)
		end := deadlineFixEnd(w)
		if err := w.notSent(0); err != nil {
			t.Fatal(err)
		}
		// Ledger still resident because storage has not returned.
		if _, err := w.e.begin(end); err != nil {
			t.Fatal(err)
		}
		before := deadlineFixBalances(w.e)
		for i := 0; i < 2; i++ {
			if err := w.e.ObserveAttemptStarted(end, w.g, end); err == nil {
				t.Fatal("refunded attempt contradiction")
			}
		}
		if before != deadlineFixBalances(w.e) {
			t.Fatal("unfunded correction debited another bucket")
		}
		n := reflect.ValueOf(w.e.state.rates.bank).Elem().FieldByName("state").Elem().FieldByName("corrections").Uint()
		if n != 1 {
			t.Fatal("correction not one-use", n)
		}
		if err := w.teardownAt(end); err != nil {
			t.Fatal(err)
		}
	}
}
func TestDeadlineFixMaxTickAndExpiredDispatch(t *testing.T) {
	for _, kind := range []r.OutputKind{r.SearchOutput, r.ResponseOutput, r.NotifyOutput} {
		w := remediationFixture(t, kind)
		if err := w.e.ObserveAttemptStarted(math.MaxInt64, w.g, math.MaxInt64); err == nil || !w.e.Statistics().Faulted {
			t.Fatal("max actual")
		}
		if err := w.notSent(math.MaxInt64); err == nil {
			t.Fatal("max actual refunded")
		}
		if err := w.teardownAt(math.MaxInt64); err != nil {
			t.Fatal(err)
		}
	}
	c, e := accounted(t)
	a := admit(t, e, c, 0, 45000, root)
	end := e.state.phys[a.Searches[0].key.slot].deadline
	if _, err := e.SealSearch(end, a.Searches[0]); err == nil || e.Statistics().Faulted {
		t.Fatal("expired dispatch is not an attested attempt", err)
	}
}

func TestDeadlineFixReturnedBeforeAttestation(t *testing.T) {
	for _, kind := range []r.OutputKind{r.SearchOutput, r.ResponseOutput, r.NotifyOutput} {
		w := remediationFixture(t, kind)
		if kind == r.ResponseOutput {
			// Return with genuinely unknown attempt; this is not a fence.
			if err := w.teardown(); err != nil {
				t.Fatal(err)
			}
		} else if err := w.first(); err != nil {
			t.Fatal(err)
		}
		if !w.e.state.rates.bank.Owns(w.g.lease) {
			t.Fatal("premature retirement before attestation")
		}
		end := deadlineFixEnd(w)
		if err := w.e.ObserveAttemptStarted(end, w.g, end); err == nil || !w.e.Statistics().Faulted {
			t.Fatal("deadline after storage return")
		}
		if kind == r.ResponseOutput && w.e.state.responses.tickets[w.slot].state != deliveryDone {
			t.Fatal("prior return and disposition must complete without another external fact")
		}
		if err := w.teardownAt(end); err != nil {
			t.Fatal("reconciliation after prior return", err)
		}
		if w.e.state.rates.bank.Owns(w.g.lease) {
			t.Fatal("unresolved accounting")
		}
	}
}

func TestWakeReciprocalBridgeMissingIndex(t *testing.T) {
	_, e, m, raw := wakeFixture(t, 1, 1, 4, 1)
	wakeAdmit(t, e, 0, m, raw)
	a, o := wakeHand(t, e, 0)
	before := e.WakeStatistics()
	i := e.state.rates.bank.Index(o.Grant().lease)
	if i < 0 || e.state.rates.bindings[i].serial != a.key.serial {
		t.Fatal("bridge")
	}
	// Fault injection changes bookkeeping, never fabricates an authentic handle.
	e.state.wake.indices[a.key.slot] = rateNever
	if err := e.ReturnWakeTX(0, a); err == nil || !e.Statistics().Faulted {
		t.Fatal("missing index")
	}
	if e.WakeStatistics() != before || e.state.work != 1 {
		t.Fatal("partial return")
	}
	if err := e.TeardownWake(0, a); err != nil {
		t.Fatal("certificate reconciliation", err)
	}
	wakeDrain(t, e, 0)
	if e.WakeStatistics().Sequences != 0 {
		t.Fatal(e.WakeStatistics())
	}
}
func TestWakeCopiedOwnerAndCrossGrant(t *testing.T) {
	_, e, m, raw := wakeFixture(t, 1, 1, 4, 1)
	wakeAdmit(t, e, 0, m, raw)
	a, o := wakeHand(t, e, 0)
	clone := e
	_, foreign, _, _ := wakeFixture(t, 1, 1, 4, 1)
	if _, err := foreign.WakeOffer(0, a); err == nil {
		t.Fatal("foreign native")
	}
	if err := foreign.ObserveAttemptStarted(0, o.Grant(), 0); err == nil {
		t.Fatal("foreign grant")
	}
	if err := clone.ObserveAttemptStarted(0, o.Grant(), 0); err != nil {
		t.Fatal(err)
	}
	if err := e.ObserveWakeOutcome(0, a, SendOutcome{0, FailedSend, true}); err != nil {
		t.Fatal(err)
	}
	if err := clone.ReturnWakeTX(0, a); err != nil {
		t.Fatal(err)
	}
	wakeDrain(t, e, 0)
	if e.state.work != 0 {
		t.Fatal("alias ownership")
	}
}

// Read-only test introspection snapshots all scalar Bank state, including every
// bucket and ledger field, without forging or extracting opaque references.
func wakeBankScalarSnapshot(b *r.Bank) []uint64 {
	var out []uint64
	var visit func(reflect.Value)
	visit = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				visit(v.Field(i))
			}
		case reflect.Array, reflect.Slice:
			out = append(out, uint64(v.Len()))
			for i := 0; i < v.Len(); i++ {
				visit(v.Index(i))
			}
		case reflect.Bool:
			if v.Bool() {
				out = append(out, 1)
			} else {
				out = append(out, 0)
			}
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			out = append(out, uint64(v.Int()))
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			out = append(out, v.Uint())
		default:
			panic("unexpected Bank scalar snapshot kind")
		}
	}
	visit(reflect.ValueOf(b).Elem().Field(0).Elem())
	return out
}
func TestWakeGrantDeviceAuthenticationMatrix(t *testing.T) {
	for _, entry := range []string{"started", "closure"} {
		for _, stage := range []string{"fresh", "unknown", "returned", "started", "outcome"} {
			for _, alreadyFaulted := range []bool{false, true} {
				for _, injection := range []string{"other-device", "out-of-range", "backlink", "zero-device-ref", "foreign-device-ref", "certificate", "binding"} {
					t.Run(fmt.Sprint(entry, "/", stage, "/", alreadyFaulted, "/", injection), func(t *testing.T) {
						_, e, m, raw := wakeFixture(t, 3, 200, 4, 2)
						wakeAdmit(t, e, 0, m, raw)
						a, o := wakeHand(t, e, 0)
						switch stage {
						case "unknown":
							if err := e.ObserveWakeOutcome(0, a, SendOutcome{Kind: Indeterminate}); err != nil {
								t.Fatal(err)
							}
						case "returned":
							if err := e.ReturnWakeTX(0, a); err != nil {
								t.Fatal(err)
							}
						case "started":
							if err := e.ObserveAttemptStarted(0, o.Grant(), 0); err != nil {
								t.Fatal(err)
							}
						case "outcome":
							if err := e.ObserveWakeOutcome(0, a, SendOutcome{0, Accepted, true}); err != nil {
								t.Fatal(err)
							}
						}
						s := e.state
						x := &s.wake.records[a.key.slot]
						original := *x
						devicesOriginal := append([]wakeDevice(nil), s.wake.devices...)
						bindingsOriginal := append([]workBinding(nil), s.rates.bindings...)
						if alreadyFaulted {
							s.rateFault()
						} // explicit fault-latch injection; not a new capability
						switch injection {
						case "other-device":
							x.deviceIndex = 1
						case "out-of-range":
							x.deviceIndex = 200
						case "backlink":
							s.wake.devices[0].slot = 1
						case "zero-device-ref":
							x.device = policy.DeviceRef{}
						case "foreign-device-ref":
							_, foreign, _, _ := wakeFixture(t, 1, 1, 4, 1)
							x.device = foreign.state.plan.Devices()[0]
						case "certificate":
							x.certificate = rateNever
						case "binding":
							s.rates.bindings[x.certificate].serial++
						}
						_, _ = s.rates.bank.Usage(2) // align observed clock before the read-only snapshot
						bank := wakeBankScalarSnapshot(s.rates.bank)
						native := *x
						devices := append([]wakeDevice(nil), s.wake.devices...)
						bindings := append([]workBinding(nil), s.rates.bindings...)
						work := s.work
						credits := s.wake.credits
						blocked := s.wake.blocked
						for duplicate := 0; duplicate < 2; duplicate++ {
							var err error
							func() {
								defer func() {
									if p := recover(); p != nil {
										t.Fatalf("panic before authentication: %v", p)
									}
								}()
								g := o.Grant()
								if entry == "started" {
									err = e.ObserveAttemptStarted(2, g, 0)
								} else {
									err = e.ObserveAttemptClosure(2, g)
								}
							}()
							if err == nil || !s.fault {
								t.Fatal("structural incoherence accepted", err)
							}
							if !reflect.DeepEqual(bank, wakeBankScalarSnapshot(s.rates.bank)) || *x != native || !reflect.DeepEqual(devices, s.wake.devices) || !reflect.DeepEqual(bindings, s.rates.bindings) {
								t.Fatal("financial/native/debt mutation before authentication")
							}
							if s.work != work || s.wake.credits != credits || s.wake.blocked != blocked {
								t.Fatal("ownership/Q changed")
							}
						}
						if _, err := e.NextWake(2); err == nil {
							t.Fatal("authority after fault")
						}
						// Device association remains unauthenticated even after fault: neither
						// a claimed return nor teardown may discard the borrowed parent.
						if injection != "certificate" && injection != "binding" {
							if err := e.ReturnWakeTX(2, a); err == nil {
								t.Fatal("return accepted without association")
							}
							if err := e.TeardownWake(2, a); err == nil {
								t.Fatal("teardown accepted without association")
							}
							if !reflect.DeepEqual(bank, wakeBankScalarSnapshot(s.rates.bank)) || *x != native || s.work != work {
								t.Fatal("lost ownership while incoherent")
							}
						}
						// No automatic repair: restoring only the injected metadata is a TEST action.
						// It demonstrates existing reconciliation when authentic proof is sufficient.
						*x = original
						copy(s.wake.devices, devicesOriginal)
						copy(s.rates.bindings, bindingsOriginal)
						if err := e.TeardownWake(2, a); err != nil {
							t.Fatal("reconciliation", err)
						}
						wakeDrain(t, e, 2)
						if s.work != 0 || s.wake.credits != 0 || s.wake.used != 0 || !s.fault {
							t.Fatal("lost reconciliation or reactivated owner")
						}
					})
				}
			}
		}
	}
}
func TestWakeGrantAuthenticCopiesForeignAndStale(t *testing.T) {
	for _, entry := range []string{"started", "closure"} {
		t.Run(entry, func(t *testing.T) {
			_, e, m, raw := wakeFixture(t, 1, 1, 4, 1)
			wakeAdmit(t, e, 0, m, raw)
			a, o := wakeHand(t, e, 0)
			clone := e
			g := o.Grant()
			_, foreign, _, _ := wakeFixture(t, 1, 1, 4, 1)
			call := func(target Engine, grant Grant) error {
				if entry == "started" {
					return target.ObserveAttemptStarted(0, grant, 0)
				}
				return target.ObserveAttemptClosure(0, grant)
			}
			if call(foreign, g) == nil || foreign.Statistics().Faulted {
				t.Fatal("foreign grant handling")
			}
			if call(e, Grant{}) == nil || e.Statistics().Faulted {
				t.Fatal("zero grant handling")
			}
			if err := call(clone, g); err != nil {
				t.Fatal("authentic copy", err)
			}
			if err := e.ObserveWakeOutcome(0, a, SendOutcome{0, Accepted, true}); err != nil {
				t.Fatal(err)
			}
			if err := e.ReturnWakeTX(0, a); err != nil {
				t.Fatal(err)
			}
			wakeDrain(t, e, 0)
			if err := call(clone, g); err != nil || e.Statistics().Faulted || e.state.work != 0 {
				t.Fatal("stale handling", err)
			}
		})
	}
}
