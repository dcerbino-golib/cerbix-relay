package ratelimit

import (
	"math/big"
	"math/rand"
	"sort"
	"testing"
	"unsafe"
)

func testCatalog(r, b uint64) Catalog {
	var c Catalog
	s := Spec{r, b}
	for i := range c.PreGlobal {
		c.PreGlobal[i] = s
		c.AdmissionGlobal[i] = s
	}
	c.OutputGlobal = s
	for i := range c.Multicast {
		c.Multicast[i] = s
	}
	for i := range c.Client {
		c.Client[i] = s
	}
	for i := range c.Device {
		c.Device[i] = s
	}
	c.WakeOutput = [2]Spec{s, s}
	return c
}
func testBank(t *testing.T, clients, leases int) *Bank {
	t.Helper()
	b, e := New(testCatalog(1, 1), Limits{clients, 1, leases, 0})
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func testClient(t *testing.T, b *Bank, now Tick, ip byte) ClientRef {
	t.Helper()
	c, a, e := b.SpendAdmission(now, Admission{Kind: PreClientSearch, Client: [4]byte{192, 0, 2, ip}, Units: 1})
	if e != nil || a.Status != Ready {
		t.Fatal(a, e)
	}
	return c
}
func TestSubscriberPinBoundary(t *testing.T) {
	b := testBank(t, 2, 1)
	c := testClient(t, b, 0, 10)
	other := testBank(t, 2, 1)
	foreign := testClient(t, other, 0, 10)
	for _, slot := range []int{-1, 2} {
		if b.PinSubscriberAt(c, slot) == nil {
			t.Fatal("bounds")
		}
	}
	if b.PinSubscriberAt(foreign, 0) == nil {
		t.Fatal("foreign")
	}
	if e := b.PinSubscriberAt(c, 0); e != nil {
		t.Fatal(e)
	}
	if b.PinSubscriberAt(c, 0) == nil || b.UnpinSubscriber(c) == nil {
		t.Fatal("duplicate/low-level stole managed pin")
	}
	if e := b.PinSubscriberAt(c, 1); e != nil {
		t.Fatal(e)
	}
	if e := b.PinSubscriber(c); e != nil {
		t.Fatal(e)
	}
	if e := b.UnpinSubscriber(c); e != nil {
		t.Fatal(e)
	}
	if b.UnpinSubscriber(c) == nil {
		t.Fatal("stole managed pin")
	}
	copyBank := *b
	if e := copyBank.UnpinSubscriberAt(0); e != nil {
		t.Fatal(e)
	}
	if b.UnpinSubscriberAt(0) == nil {
		t.Fatal("double unpin")
	}
	u, _ := b.Usage(0)
	if u.SubscriberPins != 1 {
		t.Fatal(u)
	}
	if e := b.UnpinSubscriberAt(1); e != nil {
		t.Fatal(e)
	}
	u, _ = b.Usage(0)
	if u.SubscriberPins != 0 {
		t.Fatal(u)
	}
	if unsafe.Sizeof(ClientRef{}) != 24 || unsafe.Sizeof(subscriberPin{}) != 16 || len(b.state.pins) != 2 || cap(b.state.pins) != 2 {
		t.Fatal("layout")
	}
}
func TestPinFullReclamationAndGeneration(t *testing.T) {
	b := testBank(t, 1, 1)
	c := testClient(t, b, 0, 10)
	if e := b.PinSubscriberAt(c, 0); e != nil {
		t.Fatal(e)
	}
	_, a, e := b.SpendAdmission(1000000000, Admission{Kind: PreClientSearch, Client: [4]byte{192, 0, 2, 11}, Units: 1})
	if e != nil || a.Status != Full {
		t.Fatal(a, e)
	}
	if e = b.UnpinSubscriberAt(0); e != nil {
		t.Fatal(e)
	}
	next := testClient(t, b, 1000000000, 11)
	if b.PinSubscriberAt(c, 0) == nil {
		t.Fatal("stale client generation")
	}
	if e = b.PinSubscriberAt(next, 0); e != nil {
		t.Fatal(e)
	}
	if b.PinSubscriberAt(c, 0) == nil {
		t.Fatal("old generation replaced binding")
	}
	if e = b.UnpinSubscriberAt(0); e != nil {
		t.Fatal(e)
	}
	if b.UnpinSubscriberAt(0) == nil {
		t.Fatal("second recycle")
	}
}
func TestPinInconsistencyLatchesFault(t *testing.T) {
	b := testBank(t, 1, 1)
	c := testClient(t, b, 0, 10)
	if e := b.PinSubscriberAt(c, 0); e != nil {
		t.Fatal(e)
	}
	// Internal corruption is not an authority fixture; the public boundary tests
	// above construct every valid reference through admission.
	b.state.pins[0].serial++
	before := b.state.clients[0].subs
	if b.UnpinSubscriberAt(0) == nil || !b.state.fault || b.state.clients[0].subs != before {
		t.Fatal("partial corrupt recycle")
	}
}

func TestPinnedClientReadOnlyLookup(t *testing.T) {
	b := testBank(t, 2, 1)
	c := testClient(t, b, 0, 10)
	for _, slot := range []int{-1, 0, 2} {
		if got, e := b.ClientForSubscriberAt(slot); e == nil || got != (ClientRef{}) {
			t.Fatal("invalid slot/binding")
		}
	}
	if e := b.PinSubscriber(c); e != nil {
		t.Fatal(e)
	}
	if _, e := b.ClientForSubscriberAt(0); e == nil {
		t.Fatal("low pin is not a binding")
	}
	if e := b.PinSubscriberAt(c, 0); e != nil {
		t.Fatal(e)
	}
	if e := b.PinSubscriberAt(c, 1); e != nil {
		t.Fatal(e)
	}
	rootBefore := *b.state
	var globalsBefore [12]Bucket
	copy(globalsBefore[:], b.state.globals)
	var ledgerBefore [1]record
	copy(ledgerBefore[:], b.state.records)
	clientsBefore := [2]client{b.state.clients[0], b.state.clients[1]}
	pinsBefore := [2]subscriberPin{b.state.pins[0], b.state.pins[1]}
	clone := *b
	for i := 0; i < 100; i++ {
		got, e := clone.ClientForSubscriberAt(i % 2)
		if e != nil || got != c {
			t.Fatal(got, e)
		}
	}
	if b.state.now != rootBefore.now || b.state.next != rootBefore.next || b.state.clients[0] != clientsBefore[0] || b.state.clients[1] != clientsBefore[1] || b.state.pins[0] != pinsBefore[0] || b.state.pins[1] != pinsBefore[1] {
		t.Fatal("lookup mutated state")
	}
	for i, v := range globalsBefore {
		if b.state.globals[i] != v {
			t.Fatal("global credit mutated")
		}
	}
	for i, v := range ledgerBefore {
		if b.state.records[i] != v {
			t.Fatal("ledger mutated")
		}
	}
	if n := testing.AllocsPerRun(100, func() { _, _ = b.ClientForSubscriberAt(0) }); n != 0 {
		t.Fatal("lookup allocation", n)
	}
	if e := b.UnpinSubscriberAt(0); e != nil {
		t.Fatal(e)
	}
	if got, e := b.ClientForSubscriberAt(0); e == nil || got != (ClientRef{}) {
		t.Fatal("unpin lookup")
	}
	if e := b.UnpinSubscriberAt(1); e != nil {
		t.Fatal(e)
	}
	if e := b.UnpinSubscriber(c); e != nil {
		t.Fatal(e)
	}
	if _, e := (*Bank)(nil).ClientForSubscriberAt(0); e == nil {
		t.Fatal("nil")
	}
	if _, e := (&Bank{}).ClientForSubscriberAt(0); e == nil {
		t.Fatal("zero")
	}
}
func TestPinnedClientLookupCorruptionAndFault(t *testing.T) {
	for _, corrupt := range []func(*bank){func(s *bank) { s.pins[0].serial++ }, func(s *bank) { s.pins[0].slot = 99 }, func(s *bank) { s.clients[0].subs = s.clients[0].loose }} {
		b := testBank(t, 1, 1)
		c := testClient(t, b, 0, 10)
		if e := b.PinSubscriberAt(c, 0); e != nil {
			t.Fatal(e)
		}
		corrupt(b.state)
		if got, e := b.ClientForSubscriberAt(0); e == nil || got != (ClientRef{}) || !b.state.fault {
			t.Fatal("corruption did not fault")
		}
		if got, e := b.ClientForSubscriberAt(0); e == nil || got != (ClientRef{}) {
			t.Fatal("fault lookup")
		}
		if _, _, e := b.Reserve(0, Output{Kind: ResponseOutput, Client: c, Device: 0}, 100); e == nil {
			t.Fatal("fault reservation")
		}
	}
}
func TestPinnedClientLookupRecycledGeneration(t *testing.T) {
	b := testBank(t, 1, 1)
	c := testClient(t, b, 0, 10)
	if e := b.PinSubscriberAt(c, 0); e != nil {
		t.Fatal(e)
	}
	if e := b.UnpinSubscriberAt(0); e != nil {
		t.Fatal(e)
	}
	next := testClient(t, b, 1000000000, 11)
	if e := b.PinSubscriberAt(next, 0); e != nil {
		t.Fatal(e)
	}
	got, e := b.ClientForSubscriberAt(0)
	if e != nil || got != next || got == c {
		t.Fatal("generation")
	}
	if e := b.PinSubscriberAt(c, 0); e == nil {
		t.Fatal("stale client")
	}
	// Subscriber-ID generation is a service boundary, not a Bank guarantee.
}

// This regression uses only exported APIs and a directly specified catalog.
func TestPublicPinnedLookupWithoutAdmission(t *testing.T) {
	var c Catalog
	spec := Spec{PerSecond: 1, Burst: 1}
	for i := range c.PreGlobal {
		c.PreGlobal[i] = spec
		c.AdmissionGlobal[i] = spec
	}
	c.OutputGlobal = spec
	for i := range c.Multicast {
		c.Multicast[i] = spec
	}
	for i := range c.Client {
		c.Client[i] = spec
	}
	for i := range c.Device {
		c.Device[i] = spec
	}
	c.WakeOutput = [2]Spec{spec, spec}
	b, err := New(c, Limits{Clients: 1, Devices: 1, Leases: 1})
	if err != nil {
		t.Fatal(err)
	}
	ip := [4]byte{192, 0, 2, 10}
	var first ClientRef
	kinds := []AdmissionKind{PreClientSearch, PreClientWake, SearchAdmission, WakeAdmission}
	for _, kind := range kinds {
		ref, a, e := b.SpendAdmission(0, Admission{Kind: kind, Client: ip, Device: 0, Units: 1})
		if e != nil || a.Status != Ready {
			t.Fatal(kind, a, e)
		}
		first = ref
	}
	if err = b.PinSubscriberAt(first, 0); err != nil {
		t.Fatal(err)
	}
	ref, e := b.ClientForSubscriberAt(0)
	if e != nil || ref != first {
		t.Fatal(e)
	}
	for _, kind := range kinds {
		_, a, e := b.SpendAdmission(0, Admission{Kind: kind, Client: ip, Device: 0, Units: 1})
		if e != nil || a.Status == Ready {
			t.Fatal("admission should remain exhausted", kind, a, e)
		}
	}
	a, e := b.Availability(0, Output{Kind: ResponseOutput, Client: ref, Device: 0})
	if e != nil || a.Status != Ready {
		t.Fatal(a, e)
	}
	l, a, e := b.Reserve(0, Output{Kind: ResponseOutput, Client: ref, Device: 0}, 100)
	if e != nil || a.Status != Ready || !b.Owns(l) {
		t.Fatal(a, e)
	}
	u, e := b.Usage(0)
	if e != nil || u.SubscriberPins != 1 || u.LeasePins != 1 || u.Leases != 1 {
		t.Fatal(u, e)
	}
}

func TestLeaseReadbackAndReconciliation(t *testing.T) {
	b := testBank(t, 1, 1)
	for _, slot := range []int{-1, 0, 1} {
		if l, e := b.LeaseAt(slot); e == nil || l != (Lease{}) {
			t.Fatal("bounds/empty")
		}
	}
	l, a, e := b.Reserve(0, Output{Kind: SearchOutput}, 100)
	if e != nil || a.Status != Ready {
		t.Fatal(a, e)
	}
	idx := b.Index(l)
	copyBank := *b
	before := b.state.records[idx]
	globals := append([]Bucket(nil), b.state.globals...)
	now, next := b.state.now, b.state.next
	for i := 0; i < 100; i++ {
		got, e := copyBank.LeaseAt(idx)
		if e != nil || got != l {
			t.Fatal(e)
		}
	}
	if b.state.records[idx] != before || b.state.now != now || b.state.next != next {
		t.Fatal("lookup mutation")
	}
	for i, v := range globals {
		if v != b.state.globals[i] {
			t.Fatal("credit mutation")
		}
	}
	if n := testing.AllocsPerRun(100, func() { _, _ = b.LeaseAt(idx) }); n != 0 {
		t.Fatal(n)
	}
	foreign := testBank(t, 1, 1)
	if foreign.Owns(l) || foreign.Apply(0, l, Handoff) == nil {
		t.Fatal("foreign")
	}
	if e = b.Apply(0, l, Handoff|Uncertain|Returned); e != nil {
		t.Fatal(e)
	}
	u, _ := b.Usage(0)
	if u.Quarantined != 1 || !b.Owns(l) {
		t.Fatal("returned invented fence", u)
	}
	// A resident contradictory attestation latches fault without returning escrow.
	if b.Apply(0, l, NotSent) == nil {
		t.Fatal("contradiction")
	}
	got, e := b.LeaseAt(idx)
	if e != nil || got != l {
		t.Fatal("fault reconciliation lookup", e)
	}
	if _, _, e = b.Reserve(0, Output{Kind: SearchOutput}, 100); e == nil {
		t.Fatal("fault reserve")
	}
	if e = b.Apply(0, l, Handoff); e == nil {
		t.Fatal("fault handoff")
	}
	if e = b.Apply(0, l, NoFutureAttempt); e != nil {
		t.Fatal(e)
	}
	if b.Owns(l) {
		t.Fatal("not retired")
	}
	if got, e = b.LeaseAt(idx); e == nil || got != (Lease{}) {
		t.Fatal("retired lookup")
	}
}
func TestLeaseReadbackSlotReuseAndCorruption(t *testing.T) {
	b := testBank(t, 1, 1)
	l, _, e := b.Reserve(0, Output{Kind: SearchOutput}, 100)
	if e != nil {
		t.Fatal(e)
	}
	idx := b.Index(l)
	if e = b.Apply(0, l, RevokedBeforeHandoff); e != nil {
		t.Fatal(e)
	}
	next, _, e := b.Reserve(0, Output{Kind: SearchOutput}, 100)
	if e != nil {
		t.Fatal(e)
	}
	got, e := b.LeaseAt(idx)
	if e != nil || got != next || got == l || b.Owns(l) {
		t.Fatal("ABA")
	}
	if e = b.Apply(0, l, Handoff); e != nil {
		t.Fatal("retired no-op", e)
	}
	b.state.records[idx].count = 4
	if got, e = b.LeaseAt(idx); e == nil || got != (Lease{}) || !b.state.fault {
		t.Fatal("corruption")
	}
	if _, e := (*Bank)(nil).LeaseAt(0); e == nil {
		t.Fatal("nil")
	}
	if _, e := (&Bank{}).LeaseAt(0); e == nil {
		t.Fatal("zero")
	}
}

// A rational free balance and a linear list of held permits are independent
// of bucket refill/availability helpers, indices and private production flags.
func checkRationalSequence(t testing.TB, data []byte) {
	t.Helper()
	b, e := New(testCatalog(7, 3), Limits{Clients: 1, Devices: 1, Leases: 8})
	if e != nil {
		t.Fatal(e)
	}
	free := big.NewRat(3, 1)
	var held []Lease
	var now, last Tick
	var attempts []Tick
	for _, v := range data {
		now += Tick(v%7) * 1234567
		gain := new(big.Rat).SetFrac(big.NewInt(int64(now-last)*7), big.NewInt(1000000000))
		free.Add(free, gain)
		cap := big.NewRat(int64(3-len(held)), 1)
		if free.Cmp(cap) > 0 {
			free.Set(cap)
		}
		last = now
		if v%3 == 0 && len(held) > 0 {
			l := held[0]
			held = held[1:]
			if v&8 == 0 {
				if e = b.Apply(now, l, RevokedBeforeHandoff); e != nil {
					t.Fatal(e)
				}
				free.Add(free, big.NewRat(1, 1))
			} else {
				if e = b.Apply(now, l, Handoff|Spent|Returned); e != nil {
					t.Fatal(e)
				}
				attempts = append(attempts, now)
			}
		} else {
			l, a, e := b.Reserve(now, Output{Kind: SearchOutput}, now+1000000000000)
			if e != nil {
				t.Fatal(e)
			}
			ready := free.Cmp(big.NewRat(1, 1)) >= 0
			if (a.Status == Ready) != ready {
				t.Fatalf("rational disagreement %v free=%s held=%d", a, free, len(held))
			}
			if ready {
				held = append(held, l)
				free.Sub(free, big.NewRat(1, 1))
			}
		}
		for i := range attempts {
			for j := i; j < len(attempts); j++ {
				bound := new(big.Rat).Add(big.NewRat(3, 1), new(big.Rat).SetFrac(big.NewInt(int64(attempts[j]-attempts[i])*7), big.NewInt(1000000000)))
				if bound.Cmp(big.NewRat(int64(j-i+1), 1)) < 0 {
					t.Fatal("real-attempt interval bound")
				}
			}
		}
	}
}
func TestBankRationalLifecycle(t *testing.T) {
	for seed := uint64(1); seed <= 64; seed++ {
		x := seed
		data := make([]byte, 128)
		for i := range data {
			x = x*6364136223846793005 + 1
			data[i] = byte(x >> 32)
		}
		checkRationalSequence(t, data)
	}
}

func TestBankCopyAndAtomicMultiScope(t *testing.T) {
	c := testCatalog(1, 1)
	c.OutputGlobal.Burst = 2
	b, e := New(c, Limits{2, 1, 2, 0})
	if e != nil {
		t.Fatal(e)
	}
	a := testClient(t, b, 0, 10)
	// Notify shares the SSDP device output bucket with Response (Wake does not).
	first, v, e := b.Reserve(0, Output{Kind: NotifyOutput, Device: 0}, 100)
	if e != nil || v.Status != Ready {
		t.Fatal(v, e)
	}
	globals := append([]Bucket(nil), b.state.globals...)
	client := b.state.clients[0]
	clone := *b
	if _, v, e = clone.Reserve(0, Output{Kind: ResponseOutput, Device: 0, Client: a}, 100); e != nil || v.Status == Ready {
		t.Fatal(v, e)
	}
	if client != b.state.clients[0] {
		t.Fatal("partial client charge")
	}
	for i, x := range globals {
		if b.state.globals[i] != x {
			t.Fatal("partial global charge")
		}
	}
	if e = clone.Apply(0, first, RevokedBeforeHandoff); e != nil || b.Owns(first) {
		t.Fatal("copy duplicated ledger", e)
	}
	next, v, e := b.Reserve(0, Output{Kind: ResponseOutput, Device: 0, Client: a}, 100)
	if e != nil || v.Status != Ready || next == first {
		t.Fatal(v, e)
	}
	if _, v, e = clone.Reserve(0, Output{Kind: ResponseOutput, Device: 0, Client: a}, 100); e != nil || v.Status == Ready {
		t.Fatal("copy duplicated credit")
	}
	before := append([]Bucket(nil), b.state.globals...)
	if e = b.Apply(0, next, Handoff|Started|NotSent); e == nil {
		t.Fatal("contradiction accepted")
	}
	for i, x := range before {
		if b.state.globals[i] != x {
			t.Fatal("partial contradictory facts")
		}
	}
}
func TestRefundContradictionCorrectionOnce(t *testing.T) {
	b := testBank(t, 1, 1)
	l, _, err := b.Reserve(0, Output{Kind: SearchOutput}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Apply(0, l, Handoff|NotSent); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if b.Apply(0, l, Started) == nil {
			t.Fatal("contradiction")
		}
	}
	if b.state.corrections != 1 {
		t.Fatal("duplicate correction", b.state.corrections)
	}
	if err = b.Apply(0, l, Returned); err != nil {
		t.Fatal("reconciliation", err)
	}
}

// Independent multi-scope delayed model promoted verbatim from M2.4-R; only
// package qualification/imports change. No production arithmetic is its oracle.
type reviewBucket struct {
	free      *big.Rat
	held      int
	rate, cap int64
}
type reviewPermit struct {
	lease            Lease
	scopes           []int
	reserved, actual int64
	mode             int
}

func TestReviewIndependentDelayedRational(t *testing.T) { checkIndependentDelayedRational(t, 1, 96) }
func checkIndependentDelayedRational(t testing.TB, first int64, count int) {
	// All identity/binding references are obtained through exported Bank APIs.
	for iteration := 0; iteration < count; iteration++ {
		seed := first + int64(iteration)
		rng := rand.New(rand.NewSource(seed))
		var cat Catalog
		s := Spec{PerSecond: 100, Burst: 100}
		for i := range cat.PreGlobal {
			cat.PreGlobal[i] = s
			cat.AdmissionGlobal[i] = s
		}
		for i := range cat.Client {
			cat.Client[i] = s
		}
		for i := range cat.Device {
			cat.Device[i] = s
		}
		rates := []int64{7, 11, 6, 5, 4, 9, 8}
		caps := []int64{3, 2, 2, 2, 2, 2, 3}
		// Wake output has its own aggregate (5) and device (6) buckets.
		cat.WakeOutput = [2]Spec{{9, 2}, {8, 3}}
		cat.OutputGlobal = Spec{7, 3}
		cat.Device[4] = Spec{11, 2}
		cat.Client[4] = Spec{6, 2}
		cat.Multicast[1] = Spec{5, 2}
		cat.Multicast[0] = Spec{4, 2}
		// Device output slot is selected by the normative catalogue, not a bucket helpe
		cat.Device[5] = Spec{11, 2}
		b, err := New(cat, Limits{Clients: 1, Devices: 1, Leases: 8})
		if err != nil {
			t.Fatal(err)
		}
		client, a, err := b.SpendAdmission(0, Admission{Kind: PreClientSearch, Client: [4]byte{192, 0, 2, 10}, Units: 1})
		if err != nil || a.Status != Ready {
			t.Fatal(a, err)
		}
		model := make([]reviewBucket, 7)
		for i := range model {
			model[i] = reviewBucket{big.NewRat(caps[i], 1), 0, rates[i], caps[i]}
		}
		var list []reviewPermit
		var now, last int64
		attempts := make([][]int64, 7)
		for step := 0; step < 220; step++ {
			now += int64(rng.Intn(19)) * 1234567
			for i := range model {
				m := &model[i]
				m.free.Add(m.free, new(big.Rat).SetFrac(big.NewInt((now-last)*m.rate), big.NewInt(1000000000)))
				cap := big.NewRat(m.cap-int64(m.held), 1)
				if m.free.Cmp(cap) > 0 {
					m.free.Set(cap)
				}
			}
			last = now
			if len(list) > 0 && rng.Intn(3) == 0 {
				idx := rng.Intn(len(list))
				p := list[idx]
				list = append(list[:idx], list[idx+1:]...)
				var fact Fact
				if p.mode == 0 {
					fact = NotSent | Returned
				} else if p.mode == 1 {
					fact = Started | Spent | Returned
				} else {
					fact = Uncertain | Returned
				}
				if err = b.Apply(Tick(now), p.lease, fact); err != nil {
					t.Fatal(seed, step, err)
				}
				if p.mode == 2 {
					u, _ := b.Usage(Tick(now))
					if u.Quarantined < 1 {
						t.Fatal("missing quarantine")
					}
					if err = b.Apply(Tick(now), p.lease, NoFutureAttempt); err != nil {
						t.Fatal(err)
					}
				}
				for _, i := range p.scopes {
					m := &model[i]
					m.held--
					if p.mode == 0 {
						m.free.Add(m.free, big.NewRat(1, 1))
					} else {
						attempts[i] = append(attempts[i], p.actual)
					}
				}
			} else {
				kind := OutputKind(1 + rng.Intn(4))
				scopes := [][]int{{0, 3}, {0, 1, 2}, {0, 1, 4}, {5, 6}}[int(kind)-1]
				ready := len(list) < 8
				for _, i := range scopes {
					if model[i].free.Cmp(big.NewRat(1, 1)) < 0 {
						ready = false
					}
				}
				out := Output{Kind: kind, Client: client, Device: 0}
				v, err := b.Availability(Tick(now), out)
				if err != nil {
					t.Fatal(err)
				}
				if (v.Status == Ready) != ready {
					t.Fatalf("availability seed=%d step=%d got=%v wantReady=%v", seed, step, v, ready)
				}
				lease, v, err := b.Reserve(Tick(now), out, Tick(now+1000000000000))
				if err != nil {
					t.Fatal(err)
				}
				if (v.Status == Ready) != ready {
					t.Fatalf("reserve seed=%d step=%d got=%v wantReady=%v", seed, step, v, ready)
				}
				if ready {
					for _, i := range scopes {
						model[i].free.Sub(model[i].free, big.NewRat(1, 1))
						model[i].held++
					}
					if err = b.Apply(Tick(now), lease, Handoff); err != nil {
						t.Fatal(err)
					}
					list = append(list, reviewPermit{lease, scopes, now, now, int(rng.Intn(3))})
				}
			}
			// Attempt is delayed within reservation/observation interval and can be observed out of orde
			for i := range list {
				if list[i].actual == list[i].reserved && now > list[i].reserved {
					list[i].actual = list[i].reserved + (now-list[i].reserved)/2
				}
			}
		}
		for _, p := range list {
			if p.mode != 0 {
				for _, scope := range p.scopes {
					attempts[scope] = append(attempts[scope], p.actual)
				}
			}
		}
		for scope, xs := range attempts {
			sort.Slice(xs, func(i, j int) bool { return xs[i] < xs[j] })
			for i := range xs {
				for j := i; j < len(xs); j++ {
					bound := new(big.Rat).Add(big.NewRat(caps[scope], 1), new(big.Rat).SetFrac(big.NewInt((xs[j]-xs[i])*rates[scope]), big.NewInt(1000000000)))
					if bound.Cmp(big.NewRat(int64(j-i+1), 1)) < 0 {
						t.Fatal("actual attempt interval bound", seed, scope, i, j)
					}
				}
			}
		}
	}
}

// Wake output charges only its dedicated aggregate and device buckets: an
// exhausted SSDP output budget never denies Wake, and Wake never consumes the
// SSDP budget. The Wake budget itself stays finite.
func TestWakeOutputBudgetIsolated(t *testing.T) {
	c := testCatalog(1, 1)
	c.WakeOutput = [2]Spec{{PerSecond: 1, Burst: 3}, {PerSecond: 1, Burst: 2}}
	b, e := New(c, Limits{Clients: 2, Devices: 2, Leases: 8})
	if e != nil {
		t.Fatal(e)
	}
	a := testClient(t, b, 0, 10)
	// Exhaust SSDP output: global OutputGlobal (burst 1) via one Response.
	if _, v, e := b.Reserve(0, Output{Kind: ResponseOutput, Device: 0, Client: a}, 100); e != nil || v.Status != Ready {
		t.Fatal(v, e)
	}
	if v, e := b.Availability(0, Output{Kind: NotifyOutput, Device: 1}); e != nil || v.Status == Ready {
		t.Fatal("SSDP budget not exhausted", v, e)
	}
	ssdp := b.state.globals[8]
	for i := 0; i < 2; i++ {
		if _, v, e := b.Reserve(0, Output{Kind: WakeOutput, Device: 0}, 100); e != nil || v.Status != Ready {
			t.Fatal("Wake denied by SSDP exhaustion", i, v, e)
		}
	}
	if b.state.globals[8] != ssdp {
		t.Fatal("Wake charged the SSDP output budget")
	}
	if v, e := b.Availability(0, Output{Kind: WakeOutput, Device: 0}); e != nil || v.Status == Ready {
		t.Fatal("per-device Wake budget unbounded", v, e)
	}
	if _, v, e := b.Reserve(0, Output{Kind: WakeOutput, Device: 1}, 100); e != nil || v.Status != Ready {
		t.Fatal("other device", v, e)
	}
	if v, e := b.Availability(0, Output{Kind: WakeOutput, Device: 1}); e != nil || v.Status == Ready {
		t.Fatal("aggregate Wake budget unbounded", v, e)
	}
	if _, _, e := b.Reserve(0, Output{Kind: WakeOutput, Device: 2}, 100); e == nil {
		t.Fatal("unknown device")
	}
}
