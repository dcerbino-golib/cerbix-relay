package service

import (
	"bytes"
	"testing"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
)

// Recompute the resident graph and reservations from records instead of using
// cleanup helpers, their cached counters or the transition under test as oracle.
func verifyResponses(t testing.TB, e Engine) {
	t.Helper()
	s := e.state
	r := s.responses
	if r == nil {
		return
	}
	refs := make([]int, len(s.subs))
	reserved := make([]responseCost, len(s.subs))
	origins, holds, jobs, borrowed, raw, wire := 0, 0, 0, 0, 0, 0
	physical := policy.Cost{}
	deviceHolds := make([]int, len(r.devices))
	physicalHolds := make([]int, len(s.phys))
	physicalBytes := make([]int, len(s.phys))
	for bi, b := range r.batches {
		if b.id == 0 {
			continue
		}
		origins++
		raw += b.rawBytes
		if b.credit {
			jobs++
		}
		if b.held {
			holds++
		}
		ac, ready, pending := 0, 0, 0
		linkRefs := make([]int, len(s.phys))
		linkPending := make([]int, len(s.phys))
		for si := range s.subs {
			a := r.associations[bi*len(s.subs)+si]
			if a.sub == 0 {
				continue
			}
			if si >= int(b.assocEnd) {
				t.Fatal("association beyond the row bound used by cleanup", si, b.assocEnd)
			}
			ac++
			linkRefs[a.physSlot]++
			if a.pending {
				linkPending[a.physSlot]++
			}
			refs[si]++
			if s.subs[si].id != a.sub {
				t.Fatal("unpinned subscriber reused")
			}
			if a.pending {
				pending++
			} else {
				ready++
			}
		}
		if ac != b.associations || ready != b.ready || pending != b.pending || b.held != (pending > 0 || !b.credit) {
			t.Fatal("batch accounting", ac, ready, pending, b)
		}
		if pending > 0 || !b.credit {
			deviceHolds[b.deviceIndex]++
		}
		for pi := range s.phys {
			l := r.links[bi*len(s.subs)+pi]
			if int(l.refs) != linkRefs[pi] || int(l.pending) != linkPending[pi] {
				t.Fatal("link refs/pending")
			}
			if linkRefs[pi] > 0 && l.physical == s.phys[pi].id && (linkPending[pi] > 0 || !b.credit) {
				physicalHolds[pi]++
				physicalBytes[pi] += b.rawBytes
			}
		}
	}
	for i, n := range deviceHolds {
		if n != int(r.deviceHolds[i]) || n > r.perHold {
			t.Fatal("device hold charge")
		}
	}
	for i, n := range physicalHolds {
		if n > r.perHold || physicalBytes[i] > r.bytesHold {
			t.Fatal("physical hold charge")
		}
	}
	for _, d := range r.tickets {
		if d.id == 0 {
			continue
		}
		wire += cap(d.wire)
		if len(d.wire) != cap(d.wire) {
			t.Fatal("wire capacity")
		}
		if d.state == deliveryCommitted {
			borrowed++
		}
		if d.state != deliveryDone {
			physical.Datagrams += d.cost.Datagrams
			physical.Messages += d.cost.Messages
			physical.Bytes += d.cost.Bytes
		}
		for i := 0; i < int(d.count); i++ {
			w := d.witnesses[i]
			if w.released {
				continue
			}
			si := int(w.association) % len(s.subs)
			reserved[si].packets += w.cost.packets
			reserved[si].messages += w.cost.messages
			reserved[si].bytes += w.cost.bytes
		}
	}
	searchWork := 0
	for _, p := range s.phys {
		if p.credit {
			searchWork++
		}
	}
	if origins != r.used || holds != r.held || jobs != r.jobs || borrowed != r.borrowed || raw != r.rawBytes || wire != r.wireBytes || physical != r.reserved || searchWork+jobs != s.work {
		t.Fatal("shared/resident accounting mismatch")
	}
	for i, sub := range s.subs {
		if int(sub.responseRefs) != refs[i] || sub.responseReserved != reserved[i] {
			t.Fatal("logical reservation mismatch")
		}
		if int(sub.responseSpent.packets)+int(sub.responseReserved.packets) > s.params.ResponsePacketsPerRequest || int(sub.responseSpent.bytes)+int(sub.responseReserved.bytes) > s.params.ResponseBytesPerRequest {
			t.Fatal("logical overspend")
		}
	}
	if origins > len(r.batches) || holds > r.h || s.work > s.params.SSDPQueue || wire > s.params.SSDPQueue*s.params.DatagramBytes {
		t.Fatal("structural cap")
	}
}

func FuzzResponseFanoutAccounting(f *testing.F) {
	c, _, _ := fixture(f, 1, 4, 4, 4)
	c.Limits.ResponseBytesPerRequest = 8192
	p, err := policy.Compile(c)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(uint16(1000), uint16(1000), uint16(8192))
	f.Add(uint16(1100), uint16(800), uint16(1079))
	batch := append(append(responseWire(f, root, 300), responseWire(f, other, 360)...), responseWire(f, other, 420)...)
	f.Fuzz(func(t *testing.T, ab, bb, physical uint16) {
		ar, br := 1+int(ab)%2000, 1+int(bb)%2000
		capBytes := int(physical) % 1400
		e, err := New(p)
		if err != nil {
			t.Fatal(err)
		}
		b := admit(t, e, c, 0, 45000, other)
		activate(t, e, 0, b)
		prepay(t, e, c, other, 8192-br)
		a := admit(t, e, c, 0, 45000, "ssdp:all")
		activate(t, e, 0, a)
		prepay(t, e, c, root, 8192-ar)
		observe(t, e, c, 0, batch)
		// Literal independent mask/cost oracle: no totalMask/Compose/selector helper.
		logicalA, logicalB := 0, 0
		var expected []byte
		if ar >= 1080 {
			logicalA = 1080
			expected = expectedResponse(batch)
		}
		if br >= 780 {
			logicalB = 780
			if expected == nil {
				expected = expectedResponse(batch[300:])
			}
		}
		if len(expected) > capBytes {
			logicalA, logicalB = 0, 0
			expected = nil
		}
		d, err := e.NextDelivery(0, policy.Cost{Datagrams: 1, Messages: 8, Bytes: capBytes})
		ra, _, _ := e.SubscriberResponseAccounting(a.Subscriber)
		rb, _, _ := e.SubscriberResponseAccounting(b.Subscriber)
		if ra.Bytes != logicalA || rb.Bytes != logicalB {
			t.Fatal("independent relevant costs", ar, br, capBytes, ra, rb)
		}
		if expected == nil {
			if err == nil {
				t.Fatal("expected terminal deny")
			}
		} else {
			if err != nil || !bytes.Equal(d.Payload(), expected) || d.Cost().Bytes != len(expected) {
				t.Fatal("union/order/physical oracle", err)
			}
			spend(t, e, 0, d)
		}
		if _, err := e.NextDelivery(0, physicalRoom); err == nil {
			t.Fatal("second decision")
		}
		verifyResponses(t, e)
		_ = e.Cancel(0, a.Subscriber)
		_ = e.Cancel(0, b.Subscriber)
		responseDrain(t, e, 0)
		verifyResponses(t, e)
		if e.ResponseStatistics().Origins != 0 {
			t.Fatal("quiescent leak")
		}
	})
}

func FuzzResponseLifecycle(f *testing.F) {
	c, p, _ := fixture(f, 1, 4, 4, 4)
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6})
	f.Add([]byte{1, 0, 4, 7, 5})
	f.Fuzz(func(t *testing.T, events []byte) {
		e, _ := New(p)
		a := admit(t, e, c, 0, 45000, root)
		at := seal(t, e, 0, a.Searches[0])
		now := Tick(0)
		first := -1
		active, cancelled, fault := false, false, false
		tickets := []DeliveryCandidate{}
		for i, b := range events {
			if i >= 48 {
				break
			}
			now += Tick(b>>6) * Tick(time.Second)
			if now >= Tick(c.SSDP.PendingTTL) {
				active = false
			}
			switch b % 9 {
			case 0:
				_, _ = e.ObserveResponse(now, queryMeta(c, 300), responseWire(t, root, 300))
			case 1, 2:
				kind := Accepted
				v := 0
				if b%9 == 2 {
					kind = NotSent
					v = 1
				}
				o := SendOutcome{Kind: kind}
				if kind == Accepted {
					o.AttemptKnown = true
				}
				_ = e.ObserveOutcome(now, at.ID(), o)
				if first < 0 {
					first = v
					active = v == 0 && !cancelled && now < Tick(c.SSDP.PendingTTL)
				} else if first != v {
					fault = true
					active = false
				}
			case 3:
				_, _ = e.Advance(now)
			case 4:
				d, err := e.NextDelivery(now, physicalRoom)
				if err == nil {
					if !active || cancelled || fault || now >= Tick(c.SSDP.PendingTTL) {
						t.Fatal("delivery without causal live authority")
					}
					tickets = append(tickets, d)
				}
			case 5:
				if len(tickets) > 0 {
					_ = e.ResolveDelivery(now, tickets[len(tickets)-1], DeliveryNotSent)
				}
			case 6:
				_ = e.ReturnTX(now, at.ID())
			case 7:
				_ = e.Cancel(now, a.Subscriber)
				cancelled = true
				active = false
			case 8:
				if len(tickets) > 0 {
					d := tickets[len(tickets)-1]
					err := e.CommitDelivery(now, d)
					if err == nil {
						if !active || cancelled || fault {
							t.Fatal("commit stale authority")
						}
						_ = e.ResolveDelivery(now, d, DeliveryUncertain)
					}
				}
			}
			verifyResponses(t, e)
		}
		for _, d := range tickets {
			_ = e.ResolveDelivery(now, d, DeliveryNotSent)
		}
		_ = e.Teardown(now, at.ID())
		_ = e.Cancel(now, a.Subscriber)
		responseDrain(t, e, now+Tick(c.SSDP.PendingTTL))
		verifyResponses(t, e)
		if z := e.ResponseStatistics(); z.Origins != 0 || z.WireBytes != 0 || z.Reserved.Bytes != 0 {
			t.Fatal("terminal response leak", z)
		}
	})
}

func FuzzResponseHoldPromotion(f *testing.F) {
	f.Add(uint8(2), []byte{0, 1, 2, 0})
	f.Add(uint8(1), []byte{2, 1})
	f.Fuzz(func(t *testing.T, width uint8, sizes []byte) {
		q := 1 + int(width%8)
		c, _, e := fixture(t, 1, 8, 8, q)
		a := admit(t, e, c, 0, 45000, root)
		at := seal(t, e, 0, a.Searches[0])
		want := make([]int, q)
		for i := range want {
			v := 0
			if len(sizes) > 0 {
				v = int(sizes[i%len(sizes)] % 3)
			}
			want[i] = 300 + 60*v
			observe(t, e, c, 0, responseWire(t, root, want[i]))
		}
		_ = e.ObserveOutcome(0, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
		responseDrain(t, e, 0)
		if z := e.ResponseStatistics(); z.Origins-z.Jobs > q || z.Holds != q-z.Jobs {
			t.Fatal("uncredited storage", z)
		}
		verifyResponses(t, e)
		_ = e.ReturnTX(0, at.ID())
		responseDrain(t, e, 0)
		for _, bytes := range want {
			d := nextDelivery(t, e, 0)
			if d.Cost().Bytes != bytes {
				t.Fatal("independent FIFO", d.Cost(), bytes)
			}
			_ = e.ResolveDelivery(0, d, DeliveryNotSent)
			responseDrain(t, e, 0)
			verifyResponses(t, e)
		}
		if z := e.ResponseStatistics(); z.Origins != 0 || z.Holds != 0 || e.Statistics().Work != 0 {
			t.Fatal("terminal conservation", z)
		}
	})
}

func FuzzResponseHoldStorage(f *testing.F) {
	f.Add([]byte{0, 0, 1, 0, 2, 0})
	f.Add([]byte{1, 0, 3, 0, 4})
	c, p, _ := fixture(f, 1, 8, 8, 2)
	f.Fuzz(func(t *testing.T, events []byte) {
		e, _ := New(p)
		a := admit(t, e, c, 0, 45000, root)
		aa := seal(t, e, 0, a.Searches[0])
		b := admit(t, e, c, 0, 45001, other)
		bb := seal(t, e, 0, b.Searches[0])
		observe(t, e, c, 0, responseWire(t, root, 300))
		_ = e.ObserveOutcome(0, aa.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
		responseDrain(t, e, 0)
		for i, v := range events {
			if i >= 24 {
				break
			}
			switch v % 6 {
			case 0:
				raw := responseWire(t, other, 300)
				_, _ = e.ObserveResponse(0, queryMeta(c, len(raw)), raw)
			case 1:
				_ = e.ReturnTX(0, aa.ID())
			case 2:
				_ = e.ObserveOutcome(0, bb.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
			case 3:
				_ = e.Cancel(0, a.Subscriber)
			case 4:
				_ = e.Cancel(0, b.Subscriber)
			case 5:
				_, _ = e.Advance(0)
			}
			z := e.ResponseStatistics()
			if z.Origins-z.Jobs > 2 || z.Holds > 2 || z.Holds < z.Origins-z.Jobs {
				t.Fatal("independent non-job storage bound", z)
			}
			verifyResponses(t, e)
		}
		_ = e.Teardown(0, aa.ID())
		_ = e.Teardown(0, bb.ID())
		_ = e.Cancel(0, a.Subscriber)
		_ = e.Cancel(0, b.Subscriber)
		responseDrain(t, e, 0)
		verifyResponses(t, e)
	})
}

func FuzzResponseFreshness(f *testing.F) {
	f.Add(false, []byte{0, 1, 2, 3})
	f.Add(true, []byte{2, 0, 1, 0})
	f.Fuzz(func(t *testing.T, repair bool, events []byte) {
		P, Q, n := 32, 16, 40
		if repair {
			P, Q, n = 5, 4, 3
		}
		c, e := freshnessFixture(t, P, Q)
		a := admit(t, e, c, 0, 45000, root)
		aa := seal(t, e, 0, a.Searches[0])
		b := admit(t, e, c, 0, 45001, other)
		bb := seal(t, e, 0, b.Searches[0])
		ids := []SubscriberID{}
		for i := 2; i < Q; i++ {
			x := admit(t, e, c, 0, 45000+i, freshnessFiller)
			seal(t, e, 0, x.Searches[0])
			ids = append(ids, x.Subscriber)
		}
		observe(t, e, c, 0, responseWire(t, root, 300))
		observe(t, e, c, 0, responseWire(t, other, 360))
		if repair {
			observe(t, e, c, 0, responseWire(t, other, 420))
		}
		_ = e.ObserveOutcome(0, bb.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
		if repair {
			_ = e.ReturnTX(0, bb.ID())
		}
		for i := 0; i < n; i++ {
			freshnessQuantum(t, e, 0)
		}
		if repair && e.ResponseStatistics().Jobs != 1 {
			t.Fatal("pre-event grant")
		}
		now := Tick(0)
		for i, v := range events {
			if i >= 16 {
				break
			}
			now++
			switch v % 3 {
			case 0:
				freshnessQuantum(t, e, now)
			case 1:
				_ = e.ObserveOutcome(now, bb.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
			case 2:
				_ = e.Cancel(now, ids[int(v)%len(ids)])
			}
			verifyResponses(t, e)
		}
		_ = e.ObserveOutcome(now, aa.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
		if repair {
			_ = e.ReturnTX(now, aa.ID())
		} else {
			_ = e.ReturnTX(now, bb.ID())
		}
		for i := 0; i < 10000; i++ {
			if !freshnessQuantum(t, e, now).Runnable {
				break
			}
			if i == 9999 {
				t.Fatal("unbounded reconciliation")
			}
		}
		want := []int{300}
		if repair {
			want = []int{360, 300}
		}
		for _, bytes := range want {
			d := nextDelivery(t, e, now)
			if d.Cost().Bytes != bytes {
				t.Fatal("independent observed grant/ingress order", d.Cost(), bytes)
			}
		}
	})
}
