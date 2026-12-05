package service

import (
	"math/big"
	"testing"
)

// A linear event log owns only genuine references returned by public calls.
// Invalid ordering and contradictory facts are deliberately retained in seeds.
func FuzzWakeLifecycle(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	f.Add([]byte{0, 1, 1, 4, 6, 2, 8, 5, 3})
	f.Fuzz(func(t *testing.T, events []byte) {
		if len(events) > 128 {
			events = events[:128]
		}
		_, e, m, raw := wakeFixture(t, 3, 1, 4, 1)
		type entry struct {
			id    WakeSequenceID
			a     WakeAttempt
			offer Offer
		}
		log := []entry{{}}
		now := Tick(0)
		for _, v := range events {
			cur := &log[len(log)-1]
			now += Tick(v%7) * 100000000
			switch v % 12 {
			case 0:
				id, err := e.AdmitWake(now, m, raw)
				if err == nil {
					log = append(log, entry{id: id})
				}
			case 1:
				a, err := e.NextWake(now)
				if err == nil {
					cur.a = a
				}
			case 2:
				_ = e.HandoffWake(now, cur.a)
				o, err := e.WakeOffer(now, cur.a)
				if err == nil {
					cur.offer = o
				}
			case 3:
				_ = e.ObserveAttemptStarted(now, cur.offer.Grant(), now)
			case 4:
				_ = e.ObserveWakeOutcome(now, cur.a, SendOutcome{now, Accepted, true})
			case 5:
				_ = e.ObserveWakeOutcome(now, cur.a, SendOutcome{Kind: NotSent})
			case 6:
				_ = e.ObserveWakeOutcome(now, cur.a, SendOutcome{Kind: Indeterminate})
			case 7:
				_ = e.ReturnWakeTX(now, cur.a)
			case 8:
				_ = e.ObserveAttemptClosure(now, cur.offer.Grant())
			case 9:
				_ = e.CancelWake(now, cur.id)
			case 10:
				_ = e.TeardownWake(now, cur.a)
			case 11:
				p, err := e.Advance(now)
				if err != nil || p.Steps > 32 {
					t.Fatal(p, err)
				}
			}
			wakeAudit(t, e)
		}
		wakeDrain(t, e, now)
	})
}

func FuzzWakeHorizonBigInt(f *testing.F) {
	f.Add(uint8(3), uint16(200), int64(0))
	f.Add(uint8(1), uint16(1), int64(9223372036854775807))
	f.Fuzz(func(t *testing.T, count uint8, interval uint16, start int64) {
		n := 1 + int(count%3)
		ms := 1 + int(interval%1000)
		_, e, m, raw := wakeFixture(t, n, ms, 4, 1)
		now := Tick(start)
		if now < 0 {
			now = 0
		}
		expected := big.NewInt(int64(now))
		for i := 0; i < n; i++ {
			expected.Add(expected, big.NewInt(1000000000))
			if i > 0 {
				expected.Add(expected, big.NewInt(int64(ms)*1000000))
			}
		}
		id, err := e.AdmitWake(now, m, raw)
		if !expected.IsInt64() {
			if err == nil {
				t.Fatal("overflow accepted")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if int64(e.state.wake.records[id.key.slot].end) != expected.Int64() {
			t.Fatal("horizon mismatch")
		}
		wakeAudit(t, e)
	})
}
