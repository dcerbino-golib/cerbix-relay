package service

import (
	r "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"testing"
	"time"
)

func FuzzAccountedLifecycle(f *testing.F) {
	f.Add([]byte{1, 3, 7, 2, 6})
	f.Add([]byte{16, 48, 80, 112})
	f.Fuzz(func(t *testing.T, p []byte) {
		if len(p) > 32 {
			p = p[:32]
		}
		c, e := accounted(t)
		var now Tick
		for _, v := range p {
			raw := wire(root)
			a, err := e.AdmitSearch(now, metadata(c, len(raw), 45000+int(v)), raw)
			if err != nil {
				now += Tick(time.Second)
				continue
			}
			at, err := e.SealSearch(now, a.Searches[0])
			if err != nil {
				_ = e.Cancel(now, a.Subscriber)
				now += Tick(time.Second)
				continue
			}
			o, err := e.SearchOffer(now, at)
			if err != nil {
				t.Fatal(err)
			}
			// A timestamp-list oracle: first fence never slides. Same Tick is
			// admissible absent another contradictory fact, future actual is not.
			if v&16 != 0 {
				actual := now + 5
				bad := v&32 != 0
				if bad {
					actual = now + 15
				}
				if err = e.ObserveAttemptClosure(now+10, o.Grant()); err != nil {
					t.Fatal(err)
				}
				if err = e.ObserveAttemptClosure(now+12, o.Grant()); err != nil {
					t.Fatal(err)
				}
				err = e.ObserveAttemptStarted(now+20, o.Grant(), actual)
				if bad {
					if err == nil || !e.Statistics().Faulted {
						t.Fatal("first fence lost")
					}
				} else if err != nil {
					t.Fatal(err)
				}
				now += 20
				if err = e.Teardown(now, at.ID()); err != nil {
					t.Fatal(err)
				}
				_ = e.Cancel(now, a.Subscriber)
				responseDrain(t, e, now)
				u, _ := e.state.rates.bank.Usage(r.Tick(now))
				if u.Leases != 0 || u.Escrow != 0 {
					t.Fatal("fenced reconciliation", u)
				}
				if bad {
					return
				} // irreversible fault, not a reset/retry
				now += Tick(time.Second)
				continue
			}
			// Linear independent disposition model: only NotSent refunds; unknown return
			// remains quarantined until the explicit closure fact.
			kind := []Outcome{NotSent, Accepted, FailedSend, Indeterminate}[v%4]
			out := SendOutcome{Kind: kind}
			if kind == Accepted || kind == FailedSend {
				out.AttemptKnown = true
				out.AttemptAt = now
			}
			if v&4 != 0 {
				if err = e.ReturnTX(now, at.ID()); err != nil {
					t.Fatal(err)
				}
			}
			if err = e.ObserveOutcome(now, at.ID(), out); err != nil {
				t.Fatal(err)
			}
			if err = e.ReturnTX(now, at.ID()); err != nil {
				t.Fatal(err)
			}
			u, _ := e.state.rates.bank.Usage(r.Tick(now))
			if kind == Indeterminate && u.Quarantined != 1 {
				t.Fatal("quarantine", u)
			}
			if kind == Indeterminate {
				if err = e.ObserveAttemptClosure(now, o.Grant()); err != nil {
					t.Fatal(err)
				}
			}
			_ = e.Cancel(now, a.Subscriber)
			responseDrain(t, e, now)
			u, _ = e.state.rates.bank.Usage(r.Tick(now))
			if u.Leases != 0 || u.SubscriberPins != e.Statistics().Subscribers {
				t.Fatal("conservation", u, e.Statistics())
			}
			now += Tick(time.Second)
		}
	})
}
