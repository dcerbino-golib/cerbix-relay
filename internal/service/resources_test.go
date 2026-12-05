package service

import (
	"math"
	"reflect"
	"testing"
	"unsafe"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
)

func TestResourceFormulasAndLayouts(t *testing.T) {
	for _, n := range []int{1, 8, 1024} {
		for _, d := range []int{0, 1, 64} {
			for _, q := range []int{1, 128} {
				p := policy.CorrelationParameters{PendingTotal: n, Devices: d, SSDPQueue: q, Messages: 8, DatagramBytes: 8192}
				v, err := capacityBreakdown(p)
				r := min(n, q) + q
				// Independent substitution of occupied byte ranges; no use of
				// the production summation helper as the test oracle.
				c2 := 328 + 112*n + 200*n + 48*n*d
				c3 := 344 + 144*r + 112*r*n + 688*q + 16*r*8 + 18*d
				want := c2 + c3 + 2097152 + 159*(n+r) + r*8192 + 2*q*8192 + 48*q
				if err != nil || v.PendingSlabs != c2 || v.ResponseSlabs != c3 || v.ScopedResident != want || want > 45694976 {
					t.Fatal(n, d, q, v, err, want)
				}
				if n == 1024 && d == 64 && q == 128 && (c2 != 3465544 || c3 != 29519320 || want != 39485984) {
					t.Fatal("maximum", v)
				}
			}
		}
	}
	if unsafe.Sizeof(pending{}) != 360 || unsafe.Sizeof(responseState{}) != 344 || unsafe.Sizeof(subscriber{}) != 112 || unsafe.Sizeof(physical{}) != 200 || unsafe.Sizeof(membership{}) != 48 || unsafe.Sizeof(responseBatch{}) != 144 || unsafe.Sizeof(responseAssociation{})+unsafe.Sizeof(holdLink{}) != 64 || unsafe.Sizeof(responseEndpoint{}) != 48 || unsafe.Sizeof(delivery{}) != 688 {
		t.Fatal("accounted layout changed")
	}
	if unsafe.Sizeof(SearchAttempt{})+unsafe.Sizeof([]byte{}) != 48 || unsafe.Sizeof(DeliveryCandidate{})+unsafe.Sizeof([]byte{}) != 48 {
		t.Fatal("external descriptor allowance")
	}
	for _, terms := range [][][2]int{{{math.MaxInt, 2}}, {{1, math.MaxInt}, {1, 1}}, {{-1, 1}}, {{1, -1}}} {
		if n, err := byteTerms(terms...); err == nil || n != 0 {
			t.Fatal("unchecked arithmetic", n, err)
		}
	}
	if _, err := capacityBreakdown(policy.CorrelationParameters{PendingTotal: math.MaxInt, Devices: 64}); err == nil {
		t.Fatal("capacity overflow")
	}
	if _, err := (Engine{}).Resources(); err == nil {
		t.Fatal("zero owner")
	}
}

func TestResourceUsageAndEmptyWake(t *testing.T) {
	c, _, e := fixture(t, 1, 8, 8, 2)
	initial, _ := e.Resources()
	if initial.Usage.AllocatedSlabs != initial.Capacity.PendingSlabs+16+8+8 || initial.Usage.WorkCredits != 0 {
		t.Fatal(initial)
	}
	legacy := e.Statistics().CapacityCharge
	for now := Tick(1); now < 100; now++ {
		p, err := e.Advance(now)
		if err != nil || p.Steps != 0 || p.Runnable {
			t.Fatal("empty clock rearmed", p, err)
		}
		w, err := e.Wake()
		if err != nil || w.HasDeadline || w.Progress != p {
			t.Fatal("empty wake", w, err)
		}
	}
	a := admit(t, e, c, 100, 45000, root)
	v, _ := e.Subscriber(a.Subscriber)
	w, err := e.Wake()
	if err != nil || !w.HasDeadline || w.Deadline != v.End {
		t.Fatal("subscriber wake", w, err)
	}
	u, _ := e.Resources()
	if u.Usage.Subscribers != 1 || u.Usage.WorkCredits != 1 || u.Usage.SearchWire != len(wire(root)) || e.Statistics().CapacityCharge != legacy {
		t.Fatal("usage/legacy", u)
	}
	// Cancelled parents still occupy slots; the empty fast-path must not hide
	// their required unlink/reclamation or suppress an external lease.
	at := seal(t, e, 100, a.Searches[0])
	_ = e.Cancel(100, a.Subscriber)
	drain(t, e, 100)
	w, _ = e.Wake()
	if w.Progress.Runnable || !w.Progress.BlockedTX || !w.Progress.AwaitingOutcome {
		t.Fatal("external wait", w)
	}
	if err := e.Teardown(100, at.ID()); err != nil {
		t.Fatal(err)
	}
	drain(t, e, 100)
	p, err := e.Advance(101)
	if err != nil || p.Steps != 0 || p.Runnable {
		t.Fatal("drained empty", p, err)
	}
	u, _ = e.Resources()
	if u.Usage.Subscribers != 0 || u.Usage.Physicals != 0 || u.Usage.SearchWire != 0 {
		t.Fatal("retention", u)
	}
	if _, err := (Engine{}).Wake(); err == nil {
		t.Fatal("zero wake")
	}
}

func TestResponseResourcesWakeAndPinning(t *testing.T) {
	c, _, e := fixture(t, 1, 8, 8, 2)
	a := admit(t, e, c, 0, 45000, root)
	activate(t, e, 0, a)
	raw := responseWire(t, root, 300)
	observe(t, e, c, 0, raw)
	u, err := e.Resources()
	if err != nil || u.Usage.ResponseRaw != 300 || u.Usage.ResponseProofBacking != 16*e.state.params.Messages || u.Usage.ResponseOrigins != 1 || u.Usage.HoldOrigins != 0 {
		t.Fatal(u, err)
	}
	allocated := u.Usage.AllocatedSlabs
	if allocated <= u.Capacity.PendingSlabs || u.Usage.RetainedUpper > u.Capacity.ScopedResident {
		t.Fatal("capacity/occupancy", u)
	}
	d := nextDelivery(t, e, 0)
	responseDrain(t, e, 0)
	w, _ := e.Wake()
	if !w.HasDeadline || !w.Progress.ResponseWork || w.Progress.Runnable {
		t.Fatal("reserved ticket wake", w)
	}
	if err := e.CommitDelivery(0, d); err != nil {
		t.Fatal(err)
	}
	_ = e.Cancel(0, a.Subscriber)
	responseDrain(t, e, 0)
	u, _ = e.Resources()
	if u.Usage.ResponseWire != 300 || u.Usage.ResponseRaw != 300 {
		t.Fatal("borrowed pin", u)
	}
	w, _ = e.Wake()
	if !w.Progress.BlockedTX {
		t.Fatal("external response return", w)
	}
	if err := e.ResolveDelivery(0, d, DeliveryNotSent); err != nil {
		t.Fatal(err)
	}
	responseDrain(t, e, 0)
	u, _ = e.Resources()
	if u.Usage.AllocatedSlabs != allocated || u.Usage.ResponseRaw != 0 || u.Usage.ResponseProofBacking != 0 || u.Usage.WorkCredits != 0 {
		t.Fatal("empty persistent slabs", u)
	}
	p, err := e.Advance(1)
	if err != nil || p.Runnable || p.Steps != 0 {
		t.Fatal("empty Response clock rearm", p, err)
	}

	c, _, e = fixture(t, 1, 8, 8, 2)
	a = admit(t, e, c, 0, 45000, root)
	w, _ = e.Wake()
	at := seal(t, e, 0, a.Searches[0])
	_ = at
	// Crossing exactly the exclusive boundary must still schedule cleanup,
	// even though this owner has no Response slabs and a TX cannot return itself.
	p, err = e.Advance(w.Deadline)
	if err != nil || p.Steps == 0 {
		t.Fatal("missed expiry", p, err)
	}
	drain(t, e, w.Deadline)
	w, _ = e.Wake()
	if w.HasDeadline || !w.Progress.BlockedTX || !w.Progress.AwaitingOutcome {
		t.Fatal("expired external wait", w)
	}
}

func TestRuntimeScratchDimensionalPremises(t *testing.T) {
	if unsafe.Sizeof(ssdp.SemanticMessage{})+unsafe.Sizeof(ssdp.Message{})+reflect.TypeOf(policy.Candidate{}).Field(0).Type.Elem().Size() > 4096 {
		t.Fatal("fixed domain")
	}
	var opaque []ssdp.OpaqueField
	var headers []ssdp.Header
	for i := 0; i < 64; i++ {
		opaque = append(opaque, ssdp.OpaqueField{})
		headers = append(headers, ssdp.Header{})
	}
	if cap(opaque) > 128 || cap(headers) > 128 || reflect.TypeOf(ssdp.OpaqueField{}).Size() != 40 || reflect.TypeOf(ssdp.Header{}).Size() != 32 {
		t.Fatal("scratch backing premise")
	}
	semantic := 4096 + 8192 + 32*64 + 80*64 + 2*(256+32+64) + 512 + 4*1024 + 3*1024 + 16*257 + 2*1024 + 4*1024
	parser := 2*8192 + 2*8*64*32 + 2*8*128 + 4096
	if semantic > 49152 || parser > 131072 {
		t.Fatal("domains", semantic, parser)
	}
	want := (64+8+4)*49152 + 3*131072 + (64+8+8)*8192 + 262144 + 8192
	if want+4096 != RuntimeScratchUpper || want >= RuntimeScratchAllowance {
		t.Fatal("runtime scratch proof", want)
	}
}

func TestRateResourceEnvelopes(t *testing.T) {
	v, err := rateCapacity(1024, 64, 128, 4096)
	if err != nil || v.ClientDevice != 156672 || v.Globals != 264 || v.LedgerBinding != 16384 || v.SubscriberPins != 16384 || v.Indices != 20992 || v.Root != 1024 || v.Total != 211720 {
		t.Fatal(v, err)
	}
	for _, x := range []int{-1, math.MaxInt} {
		if _, err = rateCapacity(x, 64, 128, 4096); err == nil {
			t.Fatal("overflow")
		}
	}
	_, e := accounted(t)
	u, err := e.Resources()
	if err != nil || u.Usage.Rate.Leases != 0 || u.Usage.RetainedUpper > u.Capacity.ScopedResident || u.Capacity.ScratchUpper != 5066752 {
		t.Fatal(u, err)
	}
}
