package service

import "testing"

// A linear, event-based oracle: no bucket, cached counters, production phase
// predicates or clock helpers. Retired entries remain only in this test list.
type notifyModel struct {
	lease                    NotifyLease
	state                    string
	dispatched, end, history Tick
	borrowed, known, retired bool
	result                   SendOutcome
	device                   int
}

func notifySequence(t testing.TB, data []byte) {
	t.Helper()
	if len(data) > 512 {
		data = data[:512]
	}
	c, e := notifyFixture(t, 8, 4)
	var list []*notifyModel
	now := Tick(0)
	for i := 0; i+2 < len(data); i += 3 {
		now += Tick(data[i]%5) * 100000000
		// Independently observe expiration before any operation.
		for _, m := range list {
			if !m.retired && m.state == "R" && now >= m.end {
				m.state = "X"
			}
		}
		op := data[i+1] % 8
		if op == 0 || len(list) == 0 {
			device := int(data[i+2] % 2)
			history, slots, open := false, 0, 0
			for _, m := range list {
				if m.retired {
					continue
				}
				slots++
				pin := (m.state == "D" || m.state == "S") && (!m.known || m.borrowed)
				if m.state == "R" || pin {
					open++
				}
				if m.device == device && m.known && m.result.Kind == Accepted && now < m.history {
					history = true
				}
			}
			// Reclaim first, so oracle counts match physical reusable capacity exactly.
			notifyDrain(t, e, now)
			slots, open = 0, 0
			for _, m := range list {
				if m.retired {
					continue
				}
				pin := (m.state == "D" || m.state == "S") && (!m.known || m.borrowed)
				h := m.known && m.result.Kind == Accepted && now < m.history
				if m.state != "R" && !pin && !h {
					m.retired = true
					continue
				}
				slots++
				if m.state == "R" || pin {
					open++
				}
			}
			raw := notifyRaw("")
			r, err := e.ReserveNotify(now, notifyMeta(c, raw, device, 50123), raw)
			if history {
				codeNotify(t, err, Denied)
			} else if slots == 8 || open == 4 {
				codeNotify(t, err, Full)
			} else {
				mustNotify(t, err)
				list = append(list, &notifyModel{lease: r.Lease, state: "R", end: now + 1000000000, device: device})
			}
		} else {
			m := list[int(data[i+2])%len(list)]
			switch op {
			case 1: // Dispatch rechecks only accepted history, never other reservations.
				err := e.DispatchNotify(now, m.lease)
				if m.retired {
					codeNotify(t, err, Reference)
				} else if m.state != "R" {
					if m.state == "X" {
						if err != nil && err != (Error{Transition}) && err != (Error{ExpiredTime}) {
							t.Fatal(err)
						}
					} else {
						codeNotify(t, err, Transition)
					}
				} else {
					hit := false
					for _, x := range list {
						if !x.retired && x.device == m.device && x.known && x.result.Kind == Accepted && now < x.history {
							hit = true
						}
					}
					if hit {
						codeNotify(t, err, Denied)
						m.state = "X"
					} else {
						mustNotify(t, err)
						m.state = "D"
						m.borrowed = true
						m.dispatched = now
					}
				}
			case 2, 3, 4:
				if m.retired || m.state != "D" && m.state != "S" {
					break
				}
				out := SendOutcome{AttemptAt: m.dispatched, AttemptKnown: true, Kind: Outcome(op - 1)}
				if m.known {
					out = m.result
				}
				mustNotify(t, e.ObserveNotifyOutcome(now, m.lease, out))
				if !m.known {
					m.known = true
					m.result = out
					m.state = "S"
					if out.Kind == Accepted {
						m.history = m.dispatched + 1000000000
					}
				}
			case 5:
				err := e.ReturnNotifyTX(now, m.lease)
				if m.retired {
					mustNotify(t, err)
				} else if m.state == "D" || m.state == "S" {
					mustNotify(t, err)
					m.borrowed = false
				} else {
					if err != (Error{Transition}) {
						t.Fatal(err)
					}
				}
			case 6:
				mustNotify(t, e.CancelNotify(now, m.lease))
				if !m.retired && m.state == "R" {
					m.state = "X"
				}
			case 7:
				mustNotify(t, e.TeardownNotify(now, m.lease))
				if !m.retired {
					if m.state == "R" {
						m.state = "X"
					}
					if m.state == "D" {
						m.state = "S"
						m.known = true
						m.result = SendOutcome{Kind: Indeterminate}
					}
					m.borrowed = false
				}
			}
		}
		// Check conservation after a SINGLE quantum as well as after full drain.
		p, err := e.Advance(now)
		mustNotify(t, err)
		if p.Steps > 32 {
			t.Fatal("quantum")
		}
		notifyAudit(t, e)
		notifyDrain(t, e, now)
		expected := NotifyStatistics{Capacity: 8}
		for _, m := range list {
			if m.retired {
				continue
			}
			pin := (m.state == "D" || m.state == "S") && (!m.known || m.borrowed)
			h := m.known && m.result.Kind == Accepted && now < m.history
			if m.state != "R" && !pin && !h {
				m.retired = true
				continue
			}
			expected.Records++
			if pin {
				expected.Pinned++
			}
			if h {
				expected.History++
			}
			if m.state == "R" {
				expected.Reservations++
			}
			if m.state == "D" && !m.known {
				expected.AwaitingOutcome++
			}
		}
		got := e.NotifyStatistics()
		if got != expected {
			t.Fatalf("linear oracle step=%d got=%+v want=%+v", i, got, expected)
		}
	}
}

func TestNotifyIndependentLifecycleSequences(t *testing.T) {
	for seed := uint32(1); seed <= 256; seed++ {
		x := seed
		data := make([]byte, 192)
		for i := range data {
			x = x*1664525 + 1013904223
			data[i] = byte(x >> 24)
		}
		notifySequence(t, data)
	}
}

func FuzzNotifyLifecycle(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 1, 0, 0, 2, 0, 0, 5, 0, 1, 0, 0, 2, 6, 0})
	f.Add([]byte{0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 1, 1, 0, 2, 1, 4, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) { notifySequence(t, data) })
}
