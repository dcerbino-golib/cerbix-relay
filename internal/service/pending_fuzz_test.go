package service

import (
	"testing"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
)

// checkGraph recomputes counts/link membership from the resident arrays instead
// of using lifecycle helpers or the cached statistics as its oracle.
func checkGraph(t testing.TB, e Engine, plan policy.Plan) {
	t.Helper()
	s := e.state
	ns, np, ne, work, tx, unresolved, wire, queued := 0, 0, 0, 0, 0, 0, 0, 0
	subSeen, physSeen := map[int32]bool{}, map[int32]bool{}
	for i, sub := range s.subs {
		if sub.id == 0 {
			continue
		}
		ns++
		count := 0
		devices := map[policy.DeviceRef]bool{}
		for j := sub.head; j >= 0; j = s.edges[j].subNext {
			if subSeen[j] || count >= s.params.Devices {
				t.Fatal("subscriber link cycle or duplicate edge")
			}
			subSeen[j] = true
			x := s.edges[j]
			if x.sub != int32(i) || !plan.OwnsProof(x.proof) || x.proof.IngressRef() != sub.ingress || devices[x.proof.Device()] {
				t.Fatal("resident provenance or device duplication")
			}
			devices[x.proof.Device()] = true
			count++
		}
		if count != int(sub.count) {
			t.Fatal("subscriber count")
		}
	}
	for i, p := range s.phys {
		if p.id == 0 {
			continue
		}
		np++
		if p.state == Reserved {
			queued++
		}
		if p.credit {
			work++
		}
		if p.borrowed {
			tx++
		}
		if p.attempt != 0 && !p.hasOutcome {
			unresolved++
		}
		if len(p.wire) != cap(p.wire) || len(p.wire) > s.params.DatagramBytes {
			t.Fatal("wire capacity")
		}
		wire += cap(p.wire)
		count := 0
		for j := p.head; j >= 0; j = s.edges[j].physNext {
			if physSeen[j] || count >= len(s.edges) || s.edges[j].phys != int32(i) {
				t.Fatal("physical link cycle")
			}
			physSeen[j] = true
			count++
		}
		if count != int(p.count) {
			t.Fatal("physical count")
		}
	}
	for i, edge := range s.edges {
		if edge.sub >= 0 {
			ne++
			if !subSeen[int32(i)] || !physSeen[int32(i)] {
				t.Fatal("orphan membership")
			}
		}
	}
	st := e.Statistics()
	if ns != st.Subscribers || np != st.Physicals || ne != st.Memberships || work != st.Work || tx != st.TXOwned || wire != st.WireBytes || unresolved != s.unresolved || queued != st.Queued {
		t.Fatal("non-atomic accounting or broken links")
	}
	if ns > s.params.PendingTotal || np > s.params.PendingTotal || ne > s.params.PendingTotal*s.params.Devices || work > s.params.SSDPQueue || tx > work {
		t.Fatal("structural cap exceeded")
	}
}

func FuzzPendingLifecycle(f *testing.F) {
	c, plan, _ := fixture(f, 1, 4, 4, 4)
	f.Add([]byte{0, 1, 4, 5, 6})
	f.Add([]byte{0, 2, 1, 4, 5})
	f.Add([]byte{5, 7, 0, 1})
	f.Fuzz(func(t *testing.T, events []byte) {
		e, _ := New(plan)
		a := admit(t, e, c, 0, 45000, root)
		var at SearchAttempt
		var first SendOutcome
		sealed, hasOutcome, cancelled, failed, fault := false, false, false, false, false
		now := Tick(0)
		for i, event := range events {
			if i >= 96 {
				break
			}
			now += Tick(event>>4) * Tick(time.Second)
			switch event % 8 {
			case 0:
				ticket, err := e.SealSearch(now, a.Searches[0])
				if err == nil {
					if sealed || cancelled || now+Tick(2*time.Second) >= Tick(c.SSDP.PendingTTL) {
						t.Fatal("independent model: impossible dispatch")
					}
					at, sealed = ticket, true
				}
			case 1, 2, 3:
				kind := Accepted
				if event%8 == 2 {
					kind = FailedSend
				} else if event%8 == 3 {
					kind = NotSent
				}
				o := SendOutcome{Kind: kind}
				if kind != NotSent && sealed {
					p, ok := e.Physical(a.Searches[0])
					if ok {
						o.AttemptKnown, o.AttemptAt = true, p.Dispatch
					}
				}
				_ = e.ObserveOutcome(now, at.ID(), o)
				if sealed {
					if hasOutcome && first != o {
						fault = true
					} else if !hasOutcome {
						first, hasOutcome = o, true
						failed = kind != Accepted
					}
				}
			case 4:
				_ = e.Cancel(now, a.Subscriber)
				cancelled = true
			case 5:
				p, err := e.Advance(now)
				if err != nil || p.Steps > 32 {
					t.Fatal("cleanup quantum")
				}
			case 6:
				_ = e.ReturnTX(now, at.ID())
			case 7:
				_ = e.Teardown(now, at.ID())
				if sealed && !hasOutcome {
					first, hasOutcome, failed = SendOutcome{Kind: Indeterminate}, true, true
				}
			}
			checkGraph(t, e, plan)
			if p, ok := e.Physical(a.Searches[0]); ok && p.State == Active {
				if !sealed || !hasOutcome || first.Kind != Accepted || cancelled || failed || fault || now >= Tick(c.SSDP.PendingTTL) {
					t.Fatal("independent model: Active without causal/liveness conditions")
				}
			}
		}
		drain(t, e, now+Tick(c.SSDP.PendingTTL))
		if sealed {
			_ = e.Teardown(now+Tick(c.SSDP.PendingTTL), at.ID())
		}
		drain(t, e, now+Tick(c.SSDP.PendingTTL))
		checkGraph(t, e, plan)
		if st := e.Statistics(); st.Physicals != 0 || st.Memberships != 0 || st.Subscribers != 0 || st.Work != 0 {
			t.Fatal("quiescent teardown did not reclaim resources")
		}
	})
}

func FuzzPendingAdmission(f *testing.F) {
	c, plan, _ := fixture(f, 8, 4, 3, 2)
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7})
	f.Add([]byte{7, 7, 0, 4, 0})
	f.Fuzz(func(t *testing.T, events []byte) {
		e, _ := New(plan)
		ids := []SubscriberID{}
		for i, b := range events {
			if i >= 64 {
				break
			}
			now := Tick(i) * Tick(time.Second)
			if b%5 == 0 && len(ids) > 0 {
				_ = e.Cancel(now, ids[int(b)%len(ids)])
			} else if b%5 == 1 {
				_, _ = e.Advance(now)
			} else {
				target := root
				if b%2 == 0 {
					target = other
				}
				raw := wire(target)
				before := e.Statistics()
				a, err := e.AdmitSearch(now, metadata(c, len(raw), 45000+int(b%4)), raw)
				if err != nil && e.Statistics() != before {
					t.Fatal("failed admission changed resource accounting")
				}
				if err == nil {
					ids = append(ids, a.Subscriber)
				}
			}
			checkGraph(t, e, plan)
		}
		drain(t, e, Tick(len(events)+11)*Tick(time.Second))
		if e.Statistics().Subscribers != 0 || e.Statistics().Work != 0 {
			t.Fatal("Reserved cleanup leaked")
		}
	})
}
