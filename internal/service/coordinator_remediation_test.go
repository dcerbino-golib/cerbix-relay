package service

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	r "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

const registryLagCrasher = "2B!C2C87Y222b000Y000"

// Replay the original public event prefix through the first registry lag (step16).
// No native/registry state is edited and no authority is fabricated.
// With two protected Wake slots (two WoL devices) Q 6 replays the original
// prefix into the same kind of window: the registry is full for SSDP (its
// limit is Q minus the unused part of the reserve) while one record is
// complete, so only the lagging retirement can relieve it.
func coordinatorRegistryLag(t *testing.T) (config.Config, Coordinator, Tick, []SendIntent) {
	t.Helper()
	cfg, c := composed(t, 6, 2)
	var now Tick
	var ids [48]SendIntent
	count := 0
	var last SendIntent
	for _, v := range []byte(registryLagCrasher)[:17] {
		var id SendIntent
		var err error
		switch v % 15 {
		case 3:
			raw := notifyRaw("")
			id, err = c.Notify(now, notifyMeta(cfg, raw, 0, 50000), raw)
		case 5:
			raw, _ := wol.BuildStandard(cfg.Devices[0].WoL.MAC)
			m := metadata(cfg, len(raw), 50000)
			m.Role = policy.WakeIngress
			m.Destination = notifyWakeDestination(cfg)
			_, _ = c.AdmitWake(now, m, raw[:])
		case 6:
			id, err = c.NextWake(now)
		case 7:
			_, _ = c.ClaimOnce(now, last)
		case 8:
			_ = c.Started(now, last, now)
		case 10:
			_ = c.Outcome(now, last, SendOutcome{Kind: Indeterminate})
		case 11:
			_ = c.Returned(now, last)
		case 14:
			p, e := c.Advance(now)
			if e != nil || p.Steps > 32 {
				t.Fatal(p, e)
			}
		default:
			t.Fatalf("unexpected original crasher operation %d", v%15)
		}
		if err == nil && id.serial != 0 {
			ids[count] = id
			count++
			last = id
		}
		if count > 0 && v&32 != 0 {
			last = ids[int(v)%count]
		}
		if v&64 != 0 {
			now += 1000000
		}
	}
	completed, wakes := 0, 0
	for i := range c.state.records {
		x := &c.state.records[i]
		if x.id != 0 && coordinatorCompleteForAudit(c.state, x) {
			completed++
		}
		if x.id != 0 && r.OutputKind(x.native.kind) == r.WakeOutput {
			wakes++
		}
	}
	ssdpLimit := len(c.state.records) - max(0, int(c.state.engine.state.wakeReserve)-wakes)
	if c.state.used != ssdpLimit || c.state.used != 5 || completed != 1 || c.state.engine.state.workUsed() != 4 || c.state.engine.state.fault {
		t.Fatalf("original window changed: used%d completed%d work%d", c.state.used, completed, c.state.engine.state.workUsed())
	}
	return cfg, c, now, ids[:count]
}
func TestCoordinatorCompletedRegistryDoesNotDenyWake(t *testing.T) {
	cfg, c, now, original := coordinatorRegistryLag(t)
	raw, _ := wol.BuildStandard(cfg.Devices[1].WoL.MAC)
	m := metadata(cfg, 102, 50001)
	m.Role = policy.WakeIngress
	m.Destination = notifyWakeDestination(cfg)
	if _, err := c.AdmitWake(now, m, raw[:]); err != nil {
		t.Fatal(err)
	}
	id, err := c.NextWake(now)
	if err != nil {
		t.Fatal("free native Q credit denied/sequence terminated", err)
	}
	var tx fakeTransport
	tx.claim(t, c, now, id)
	auditCoordinator(t, c)
	complete(t, c, now, id, SendOutcome{Kind: NotSent})
	if err = c.Shutdown(now); err != nil {
		t.Fatal(err)
	}
	for _, old := range original {
		if err := c.Teardown(now, old); err != nil && err != ErrStale {
			t.Fatal("claimed original reconciliation", err)
		}
	}
	coordDrain(t, c, now)
	if c.state.used != 0 {
		t.Fatal("eventual retirement")
	}
}
func TestCoordinatorCompletedRegistryDoesNotDenyNotify(t *testing.T) {
	cfg, c, now, original := coordinatorRegistryLag(t)
	raw := notifyRaw("")
	// SSDP already holds Q minus the protected reserve: Full is the correct
	// answer, but it must come from native work, after the lagging completed
	// record was retired (the registry no longer counts it).
	if _, err := c.Notify(now, notifyMeta(cfg, raw, 0, 50000), raw); err != fail(Full) || c.state.used != 4 {
		t.Fatal("protected reserve or lagging retirement", err, c.state.used)
	}
	auditCoordinator(t, c)
	if err := c.Shutdown(now); err != nil {
		t.Fatal(err)
	}
	for _, old := range original {
		if err := c.Teardown(now, old); err != nil && err != ErrStale {
			t.Fatal("claimed original reconciliation", err)
		}
	}
	coordDrain(t, c, now)
	if c.state.used != 0 {
		t.Fatal("eventual retirement")
	}
}

// Independent registry oracle: class-specific native terminal/borrow/outcome
// predicates and resident financial ownership, not nativeDone/retire or used.
func coordinatorCompleteForAudit(s *coordinator, x *sendRecord) bool {
	if s.engine.state.rates.bank.Owns(x.grant.lease) {
		return false
	}
	p, w := s.engine.state, x.native
	switch r.OutputKind(w.kind) {
	case r.SearchOutput:
		n := &p.phys[w.slot]
		return n.id == 0 || n.attempt != w.serial || (n.hasOutcome && !n.borrowed)
	case r.ResponseOutput:
		n := &p.responses.tickets[w.slot]
		return n.id != w.serial || n.state == deliveryDone
	case r.NotifyOutput:
		n := &p.notify.records[w.slot]
		if n.serial != w.serial {
			return true
		}
		pinned := (n.phase == notifyDispatched || n.phase == notifySettled) && (n.outcome == 0 || n.flags&(notifyBorrowed|notifyRateHeld) != 0)
		return n.phase != notifyReserved && !pinned
	case r.WakeOutput:
		n := &p.wake.records[w.slot]
		return n.id == 0 || n.attempt != w.serial || n.phase != wakeHanded
	default:
		panic(fmt.Sprintf("unknown registry class %d", w.kind))
	}
}

func remediationAcquire(t *testing.T, kind string, cfg config.Config, c Coordinator) SendIntent {
	t.Helper()
	switch kind {
	case "notify":
		raw := notifyRaw("")
		id, err := c.Notify(0, notifyMeta(cfg, raw, 0, 50000), raw)
		if err != nil {
			t.Fatal(err)
		}
		return id
	case "wake":
		raw, _ := wol.BuildStandard(cfg.Devices[0].WoL.MAC)
		m := metadata(cfg, 102, 50000)
		m.Role = policy.WakeIngress
		m.Destination = notifyWakeDestination(cfg)
		if _, err := c.AdmitWake(0, m, raw[:]); err != nil {
			t.Fatal(err)
		}
		id, err := c.NextWake(0)
		if err != nil {
			t.Fatal(err)
		}
		return id
	case "response":
		_, search := coordSearch(t, c, cfg, 0)
		var tx fakeTransport
		tx.claim(t, c, 0, search)
		complete(t, c, 0, search, SendOutcome{Kind: Accepted, AttemptKnown: true})
		raw := responseWire(t, root, 300)
		if _, err := c.ObserveResponse(0, queryMeta(cfg, len(raw)), raw); err != nil {
			t.Fatal(err)
		}
		coordDrain(t, c, 0)
		id, err := c.NextResponse(0, policy.Cost{Datagrams: 1, Messages: 8, Bytes: 8192})
		if err != nil {
			t.Fatal(err)
		}
		return id
	default:
		_, id := coordSearch(t, c, cfg, 0)
		return id
	}
}
func TestCoordinatorAttemptCannotPrecedeClaim(t *testing.T) {
	for _, kind := range []string{"search", "response", "notify", "wake"} {
		for _, knownOutcome := range []bool{false, true} {
			for _, returnedFirst := range []bool{false, true} {
				for _, at := range []Tick{4, 5, 6} {
					t.Run(fmt.Sprintf("%s/outcome%v/return%v/at%d", kind, knownOutcome, returnedFirst, at), func(t *testing.T) {
						cfg, c := composed(t, 4, 1)
						id := remediationAcquire(t, kind, cfg, c)
						packet, err := c.ClaimOnce(5, id)
						if err != nil {
							t.Fatal(err)
						}
						if c.state.records[id.slot].claimAt != 5 {
							t.Fatal("claim time not retained")
						}
						if _, err = c.ClaimOnce(6, id); err == nil {
							t.Fatal("copy re-claimed")
						}
						if c.state.records[id.slot].claimAt != 5 {
							t.Fatal("duplicate renewed claim time")
						}
						if returnedFirst {
							if err = c.Returned(6, id); err != nil {
								t.Fatal(err)
							}
						}
						if knownOutcome {
							err = c.Outcome(6, id, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: at})
						} else {
							err = c.Started(6, id, at)
						}
						if at < 5 {
							if err == nil || !c.state.engine.Statistics().Faulted {
								t.Fatal("pre-claim attempt accepted", err)
							}
							u, _ := c.state.engine.state.rates.bank.Usage(6)
							if u.Escrow != 0 {
								t.Fatal("attempt evidence remained refundable", u)
							}
							for i := 0; i < 2; i++ {
								if err = c.Outcome(6, id, SendOutcome{Kind: NotSent}); err == nil {
									t.Fatal("incompatible refund")
								}
							}
							if _, err = c.NextSearch(6); err == nil {
								t.Fatal("fault not irreversible")
							}
						} else {
							if err != nil || c.state.engine.Statistics().Faulted {
								t.Fatal("valid claim-boundary attempt rejected", err)
							}
						}
						if err = c.Teardown(6, id); err != nil && err != ErrStale {
							t.Fatal("reconciliation", err)
						}
						coordDrain(t, c, 6)
						auditCoordinator(t, c)
						if c.state.used != 0 || packet.Endpoint().Destination.IsValid() {
							t.Fatal("retirement/old endpoint")
						}
					})
				}
			}
		}
	}
}
func TestCoordinatorFullScanPreservesBorrowAndQuarantine(t *testing.T) {
	// Q 3 = one SSDP slot + two protected Wake slots: SSDP sees Full at one.
	cfg, c := composed(t, 3, 1)
	_, id := coordSearch(t, c, cfg, 0)
	var tx fakeTransport
	tx.claim(t, c, 0, id)
	for _, unknown := range []bool{false, true} {
		if unknown {
			if err := c.Outcome(0, id, SendOutcome{Kind: Indeterminate}); err != nil {
				t.Fatal(err)
			}
			if err := c.Returned(0, id); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := c.NextSearch(0); err != fail(Full) {
			t.Fatal("genuine Full changed", err)
		}
		if c.state.used != 1 || coordinatorCompleteForAudit(c.state, &c.state.records[id.slot]) {
			t.Fatal("borrowed/unreconciled record retired")
		}
		auditCoordinator(t, c)
	}
	if err := c.Teardown(0, id); err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, 0)
}

func TestCoordinatorPreClaimAttemptCorrectionOneUse(t *testing.T) {
	for _, kind := range []string{"search", "response", "notify", "wake"} {
		for _, outcome := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/outcome%v", kind, outcome), func(t *testing.T) {
				cfg, c := composed(t, 4, 1)
				id := remediationAcquire(t, kind, cfg, c)
				if _, err := c.ClaimOnce(5, id); err != nil {
					t.Fatal(err)
				}
				if err := c.Outcome(6, id, SendOutcome{Kind: NotSent}); err != nil {
					t.Fatal(err)
				}
				// Read-only accounting observation; no fabricated refs or private mutation.
				corrections := func() uint64 {
					return reflect.ValueOf(c.state.engine.state.rates.bank).Elem().Field(0).Elem().FieldByName("corrections").Uint()
				}
				before := corrections()
				for i := 0; i < 2; i++ {
					var err error
					if outcome {
						err = c.Outcome(6, id, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: 4})
					} else {
						err = c.Started(6, id, 4)
					}
					if err == nil || !c.state.engine.Statistics().Faulted {
						t.Fatal("post-refund contradiction")
					}
					if corrections() != before+1 {
						t.Fatal("correction was not one-use")
					}
				}
				if err := c.Teardown(6, id); err != nil {
					t.Fatal(err)
				}
				coordDrain(t, c, 6)
			})
		}
	}
}

func TestCoordinatorFaultedObservation(t *testing.T) {
	if (Coordinator{}).Faulted() {
		t.Fatal("zero coordinator reported a fault")
	}
	_, c := composed(t, 4, 1)
	if c.Faulted() {
		t.Fatal("fresh coordinator faulted")
	}
	c.state.engine.state.rateFault()
	if !c.Faulted() || !c.state.engine.Statistics().Faulted {
		t.Fatal("fault not observed")
	}
}
