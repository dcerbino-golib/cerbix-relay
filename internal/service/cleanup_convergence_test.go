package service

import (
	"math/rand"
	"reflect"
	"testing"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
)

// M3.4-F2 (F1): cleanup stops at a genuine fixed point. The reference model
// is the same Coordinator with fixed-point termination disabled
// (fullAllowance), i.e. the M3.4-F behaviour that always consumes the whole
// sweep allowance. Both receive identical public operations and must reach
// identical observable state after every drain; only the primitive work may
// differ.

type convergencePair struct {
	cfg      config.Config
	c        [2]Coordinator // 0: fixed point, 1: full-allowance reference
	steps    [2]int
	subs     [2][]SubscriberID
	inflight [2][]SendIntent
}

func newConvergencePair(t *testing.T) *convergencePair {
	t.Helper()
	p := &convergencePair{}
	p.cfg, p.c[0] = maxCoordinator(t)
	_, p.c[1] = maxCoordinator(t)
	p.c[1].state.engine.state.fullAllowance = true
	return p
}

// observable is everything a caller can learn without private slot indices
// (free-list order legitimately differs when the cursors differ).
func observable(t *testing.T, c Coordinator) []any {
	t.Helper()
	v, err := c.Resources()
	if err != nil {
		t.Fatal(err)
	}
	w, err := c.Wake()
	if err != nil {
		t.Fatal(err)
	}
	u := v.Engine.Usage
	held, used := 0, 0
	if r := c.state.engine.state.responses; r != nil {
		held, used = r.held, r.used
	}
	return []any{c.state.engine.Statistics(), u.Rate, u.Subscribers, u.Physicals, u.Memberships, u.WorkCredits,
		u.ResponseOrigins, u.HoldOrigins, u.ResponseJobs, u.ResponseRaw, u.Wake, c.WakeTerminations(),
		v.RegistryUsed, v.WorkCredits, w.Progress.QueuedWork, w.Progress.ResponseWork, w.Progress.WakeWork,
		w.HasDeadline, w.Deadline, used, held}
}

func (p *convergencePair) drain(t *testing.T, now Tick) {
	t.Helper()
	for i := range p.c {
		p.steps[i] += work(t, p.c[i], now)
	}
	a, b := observable(t, p.c[0]), observable(t, p.c[1])
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("fixed point diverged from full allowance at %d:\n%v\n%v", now, a, b)
	}
	auditCoordinator(t, p.c[0])
	auditCoordinator(t, p.c[1])
}

// both applies one operation to both coordinators and requires the same
// success or failure from each.
func (p *convergencePair) both(t *testing.T, what string, op func(i int, c Coordinator) error) {
	t.Helper()
	e0, e1 := op(0, p.c[0]), op(1, p.c[1])
	if (e0 == nil) != (e1 == nil) || (e0 != nil && e0.Error() != e1.Error()) {
		t.Fatalf("%s: fixed point %v, reference %v", what, e0, e1)
	}
}

func TestCleanupFixedPointMatchesFullAllowance(t *testing.T) {
	seeds := 12
	if testing.Short() {
		seeds = 3
	}
	var total [2]int
	for seed := int64(1); seed <= int64(seeds); seed++ {
		p := newConvergencePair(t)
		rng := rand.New(rand.NewSource(seed))
		now := Tick(0)
		cost := policy.Cost{Datagrams: 1, Messages: 8, Bytes: 8192}
		for step := 0; step < 160; step++ {
			switch k := rng.Intn(10); {
			case k < 3: // Search from one of 24 hosts, dispatched or left queued
				host := byte(10 + rng.Intn(24))
				raw := wire([]string{root, other}[rng.Intn(2)])
				p.both(t, "admit", func(i int, c Coordinator) error {
					a, err := c.AdmitSearch(now, clientMeta(p.cfg, host, len(raw)), raw)
					if err == nil {
						p.subs[i] = append(p.subs[i], a.Subscriber)
					}
					return err
				})
			case k < 5: // dispatch Search, Response or Wake and complete it
				outcome := []SendOutcome{{Kind: Accepted, AttemptKnown: true, AttemptAt: now}, {Kind: NotSent}, {Kind: FailedSend, AttemptKnown: true, AttemptAt: now}}[rng.Intn(3)]
				which := rng.Intn(3)
				p.both(t, "dispatch", func(i int, c Coordinator) error {
					var id SendIntent
					var err error
					switch which {
					case 0:
						id, err = c.NextSearch(now)
					case 1:
						id, err = c.NextResponse(now, cost)
					default:
						id, err = c.NextWake(now)
					}
					if err != nil {
						return err
					}
					var tx fakeTransport
					tx.claim(t, c, now, id)
					complete(t, c, now, id, outcome)
					return nil
				})
			case k < 7: // Response from the device
				raw := responseWire(t, []string{root, other}[rng.Intn(2)], 0)
				p.both(t, "response", func(i int, c Coordinator) error {
					_, err := c.ObserveResponse(now, queryMeta(p.cfg, len(raw)), raw)
					return err
				})
			case k < 8: // Wake ingress for one of the two devices
				raw := wakeRaw(t, p.cfg, rng.Intn(2))
				p.both(t, "wake", func(i int, c Coordinator) error {
					_, err := c.AdmitWake(now, wakeMeta(p.cfg, len(raw)), raw)
					return err
				})
			case k < 9: // cancel the oldest subscriber still known
				if len(p.subs[0]) > 0 {
					p.both(t, "cancel", func(i int, c Coordinator) error {
						id := p.subs[i][0]
						p.subs[i] = p.subs[i][1:]
						return c.CancelSearch(now, id)
					})
				}
			default: // clock: short steps and occasional jumps past deadlines
				if rng.Intn(4) == 0 {
					now += Tick(p.cfg.SSDP.PendingTTL) / 2
				} else {
					now += Tick(rng.Intn(300)) * ms
				}
			}
			p.drain(t, now)
		}
		now += Tick(p.cfg.SSDP.PendingTTL) + 120*Tick(time.Second)
		p.drain(t, now)
		for i := range p.c {
			if s := p.c[i].state.engine.state; s.subsUsed != 0 || (s.responses != nil && s.responses.used != 0) || p.c[i].state.used != 0 {
				t.Fatal("not reclaimed", seed, i)
			}
			total[i] += p.steps[i]
		}
	}
	t.Logf("cleanup primitives over %d seeds: fixed point %d, full allowance %d (%.1fx)", seeds, total[0], total[1], float64(total[1])/float64(max(1, total[0])))
	// Mutating events legitimately restart the clean window; only redundant
	// confirming work is removed, so the mixed workload must at least halve.
	if total[0]*2 > total[1] {
		t.Fatal("fixed point did not remove the redundant allowance work", total)
	}
}

// One confirming pass, sparse or dense: after a public operation that changes
// nothing, each ring runs at most its partial pass plus one complete pass,
// never the whole allowance.
func TestCleanupFixedPointPassBound(t *testing.T) {
	for _, dense := range []bool{false, true} {
		cfg, c := maxCoordinator(t)
		now := Tick(10 * ms)
		n := 1
		if dense {
			n = 60 // 60 live Searches (each two physicals) and live Responses
		}
		for i := 0; i < n; i++ {
			searchAccepted(t, c, cfg, now, byte(10+i))
			raw := responseWire(t, root, 0)
			if _, err := c.ObserveResponse(now, queryMeta(cfg, len(raw)), raw); err != nil {
				t.Fatal(err)
			}
			work(t, c, now)
		}
		s := c.state.engine.state
		r := s.responses
		a, e := r.rowWork()
		ring := len(s.subs) + len(s.phys) + len(s.edges)
		pass := len(r.batches) + a + 1 + 2*len(r.batches) + 1 + e + len(r.tickets)*(1+maxWitnesses)
		// The refused operation is a public event: a confirming pass only.
		_, _ = c.NextSearch(now)
		got := work(t, c, now)
		allowance := 2*ring + 4*(32*len(r.batches)+3*a+e+len(r.tickets)*(1+maxWitnesses))
		t.Logf("dense=%v live=%d batches=%d: confirming drain %d steps; bound 2 passes %d; full allowance %d", dense, s.subsUsed, r.used, got, 2*(ring+pass), allowance)
		if got > 2*(ring+pass) || got*4 > allowance {
			t.Fatal("confirming drain exceeds two passes", got)
		}
		_ = deliverAll(t, c, now)
	}
}
