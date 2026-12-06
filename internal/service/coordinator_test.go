package service

import (
	"bytes"
	"fmt"
	"math"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	r "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

func composed(t testing.TB, q, count int) (config.Config, Coordinator) {
	t.Helper()
	cfg, _ := notifyFixture(t, 8, q)
	cfg.WoL.Enabled = true
	cfg.Directions.Wake = config.ClientToDevice
	cfg.WoL.SendCount = count
	for i := range cfg.Devices {
		cfg.Devices[i].WoL = &config.DeviceWoL{MAC: wol.MAC{2, 0, 0, 0, 0, byte(16 + i)}}
	}
	p, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCoordinator(p)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, c
}
func coordSearch(t testing.TB, c Coordinator, cfg config.Config, now Tick) (Admission, SendIntent) {
	t.Helper()
	raw := wire(root)
	a, err := c.AdmitSearch(now, metadata(cfg, len(raw), 45000), raw)
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.NextSearch(now)
	if err != nil {
		t.Fatal(err)
	}
	return a, id
}

type fakeTransport struct {
	wire     []byte
	dispatch Dispatch
}

func (f *fakeTransport) claim(t testing.TB, c Coordinator, now Tick, id SendIntent) {
	t.Helper()
	d, err := c.ClaimOnce(now, id)
	if err != nil {
		t.Fatal("claim", err)
	}
	f.wire = []byte(d.Payload())
	f.dispatch = d
}
func complete(t testing.TB, c Coordinator, now Tick, id SendIntent, o SendOutcome) {
	t.Helper()
	if o.AttemptKnown {
		if err := c.Started(now, id, o.AttemptAt); err != nil {
			t.Fatal("start", err)
		}
	}
	if err := c.Outcome(now, id, o); err != nil {
		t.Fatal("outcome", err)
	}
	if err := c.Returned(now, id); err != nil {
		t.Fatal("return", err)
	}
}
func coordDrain(t testing.TB, c Coordinator, now Tick) {
	t.Helper()
	for n := 0; n < 600000; n++ {
		p, err := c.Advance(now)
		if err != nil {
			t.Fatal(err)
		}
		if p.Steps > 32 {
			t.Fatal("quantum", p)
		}
		auditCoordinator(t, c)
		if !p.Runnable {
			for i := range c.state.records {
				x := &c.state.records[i]
				if x.id != 0 && coordinatorCompleteForAudit(c.state, x) {
					t.Fatal("completed registry record survived drain", i)
				}
			}
			return
		}
	}
	t.Fatal("not quiescent")
}
func auditCoordinator(t testing.TB, c Coordinator) {
	t.Helper()
	s := c.state
	p := s.engine.state
	used, notify, live := 0, 0, 0
	for _, x := range s.records {
		if x.id == 0 {
			continue
		}
		used++
		if !coordinatorCompleteForAudit(s, &x) {
			live++
		}
		if r.OutputKind(x.native.kind) == r.NotifyOutput {
			notify++
		}
	}
	if used != s.used || notify != p.rates.operationalNotify || used > len(s.records) || live > p.workUsed() || p.workUsed() > p.params.SSDPQueue || p.workUsed() < 0 {
		t.Fatal("Q conservation", used, live, notify, p.workUsed())
	}
	if live < used && s.remaining == 0 && !p.progress(0).Runnable {
		t.Fatal("completed registry records have no retirement work")
	}
}
func TestCoordinatorSearchResponse(t *testing.T) {
	cfg, c := composed(t, 4, 1)
	a, id := coordSearch(t, c, cfg, 0)
	var tx fakeTransport
	tx.claim(t, c, 0, id)
	original := append([]byte(nil), tx.wire...)
	clear(tx.wire)
	if tx.dispatch.Payload() != string(original) {
		t.Fatal("mutable transport copy altered immutable packet")
	}
	if !bytes.Equal(c.state.engine.state.phys[a.Searches[0].key.slot].wire, original) {
		t.Fatal("transport mutated authoritative wire")
	}
	if _, err := c.ClaimOnce(0, id); err == nil {
		t.Fatal("second claim")
	}
	complete(t, c, 0, id, SendOutcome{Kind: Accepted, AttemptKnown: true})
	if err := c.Returned(0, id); err != ErrStale {
		t.Fatal("retired", err)
	}
	raw := responseWire(t, root, 300)
	if _, err := c.ObserveResponse(0, queryMeta(cfg, len(raw)), raw); err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, 0)
	response, err := c.NextResponse(0, policy.Cost{Datagrams: 1, Messages: 8, Bytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	tx.claim(t, c, 0, response)
	if len(tx.wire) != 300 || tx.dispatch.Endpoint().Destination.Port() != 45000 {
		t.Fatal("fanout endpoint", tx.dispatch)
	}
	if err = c.Returned(0, response); err != nil {
		t.Fatal("return first", err)
	}
	if err = c.Outcome(0, response, SendOutcome{Kind: FailedSend, AttemptKnown: true}); err != nil {
		t.Fatal(err)
	}
	_, spent, ok := c.state.engine.SubscriberResponseAccounting(a.Subscriber)
	if !ok || spent.Bytes != 300 {
		t.Fatal("P7-R", spent)
	}
	coordDrain(t, c, Tick(cfg.SSDP.PendingTTL))
	if c.state.used != 0 || c.state.engine.Statistics().Work != 0 {
		t.Fatal("leak")
	}
}
func TestCoordinatorNotifyBindingDedup(t *testing.T) {
	cfg, c := composed(t, 4, 1)
	raw := notifyRaw("")
	m := notifyMeta(cfg, raw, 0, 50000)
	id, err := c.Notify(0, m, raw)
	if err != nil {
		t.Fatal(err)
	}
	second, err := c.Notify(0, m, raw)
	if err != nil {
		t.Fatal(err)
	}
	clear(raw)
	cfg.Devices[0].Address = cfg.Devices[1].Address // caller data cannot re-pair the Plan
	var tx fakeTransport
	tx.claim(t, c, 0, id)
	complete(t, c, 0, id, SendOutcome{Kind: Accepted, AttemptKnown: true})
	if _, err = c.ClaimOnce(0, second); err == nil {
		t.Fatal("history dispatch veto")
	}
	coordDrain(t, c, 0)
	if c.state.engine.state.rates.operationalNotify != 0 {
		t.Fatal("veto credit leak")
	}
	raw = notifyRaw("")
	if _, err = c.Notify(0, m, raw); err == nil {
		t.Fatal("dedup miss")
	}
	auditCoordinator(t, c)
}
func TestCoordinatorWakeStandardThinQ(t *testing.T) {
	for _, thin := range []bool{false, true} {
		t.Run(fmt.Sprint(thin), func(t *testing.T) {
			cfg, c := composed(t, 4, 3)
			raw, _ := wol.BuildStandard(cfg.Devices[0].WoL.MAC)
			data := append([]byte(nil), raw[:]...)
			if thin {
				data = append(data, 0, 0, 0, 0, 0, 0, 'T', 'H', 'I', 'N', 'Q')
			}
			m := metadata(cfg, len(data), 50000)
			m.Role = policy.WakeIngress
			m.Destination = notifyWakeDestination(cfg)
			if _, err := c.AdmitWake(0, m, data); err != nil {
				t.Fatal(err)
			}
			clear(data)
			for i := 0; i < 3; i++ {
				now := Tick(time.Duration(i) * cfg.WoL.SendInterval)
				id, err := c.NextWake(now)
				if err != nil {
					t.Fatal(err)
				}
				var tx fakeTransport
				tx.claim(t, c, now, id)
				if !bytes.Equal(tx.wire, raw[:]) || tx.dispatch.Endpoint().Destination.Port() != 9 {
					t.Fatal("wire")
				}
				complete(t, c, now, id, SendOutcome{Kind: FailedSend, AttemptKnown: true, AttemptAt: now})
				coordDrain(t, c, now)
			}
			if _, err := c.NextWake(Tick(time.Second)); err == nil {
				t.Fatal("fourth attempt")
			}
			if _, err := c.AdmitWake(Tick(time.Second), m, append([]byte(nil), raw[:]...)); err == nil {
				t.Fatal("cooldown")
			}
		})
	}
}
func TestCoordinatorSharedQAndCancel(t *testing.T) {
	// Q 3 = two protected Wake slots (two WoL devices) + one shared SSDP slot.
	cfg, c := composed(t, 3, 1)
	raw := notifyRaw("")
	id, err := c.Notify(0, notifyMeta(cfg, raw, 0, 50000), raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.AdmitSearch(0, metadata(cfg, len(wire(root)), 45000), wire(root)); err == nil {
		t.Fatal("Notify failed to occupy shared Q")
	}
	if err = c.CancelIntent(0, id); err != nil {
		t.Fatal(err)
	}
	auditCoordinator(t, c)
	_, search := coordSearch(t, c, cfg, 0)
	if _, err = c.Notify(0, notifyMeta(cfg, raw, 0, 50000), raw); err == nil {
		t.Fatal("Search failed to occupy shared Q")
	}
	var tx fakeTransport
	tx.claim(t, c, 0, search)
	if err = c.Outcome(0, search, SendOutcome{Kind: Indeterminate}); err != nil {
		t.Fatal(err)
	}
	if err = c.Returned(0, search); err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, Tick(cfg.SSDP.PendingTTL))
	u, _ := c.Resources()
	if u.RegistryUsed != 1 || u.Engine.Usage.Rate.Quarantined != 1 {
		t.Fatal("quarantine", u)
	}
	if err = c.Closure(Tick(cfg.SSDP.PendingTTL), search); err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, Tick(cfg.SSDP.PendingTTL))
	if c.state.used != 0 {
		t.Fatal("not reconciled")
	}
}
func TestCoordinatorForeignStaleCopiesShutdown(t *testing.T) {
	cfg, c := composed(t, 4, 1)
	_, id := coordSearch(t, c, cfg, 0)
	_, other := composed(t, 4, 1)
	if _, err := other.ClaimOnce(0, id); err == nil {
		t.Fatal("foreign")
	}
	if err := c.Started(0, SendIntent{}, 0); err == nil {
		t.Fatal("zero")
	}
	alias := c
	var tx fakeTransport
	tx.claim(t, alias, 0, id)
	if err := c.Shutdown(0); err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, 0)
	if c.state.used != 1 {
		t.Fatal("shutdown invented return")
	}
	if err := c.Teardown(0, id); err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, 0)
	if err := c.Teardown(0, id); err != ErrStale {
		t.Fatal("stale", err)
	}
	if _, err := c.NextSearch(0); err == nil {
		t.Fatal("shutdown reopened")
	}
	if _, err := c.Advance(-1); err == nil {
		t.Fatal("regression")
	}
	for i := 1; i < 10; i++ {
		p, err := c.Advance(Tick(i))
		if err != nil || p.Runnable {
			t.Fatal("idle rearm", p, err)
		}
	}
}
func TestCoordinatorExpiryAndCancelBeforeClaim(t *testing.T) {
	cfg, c := composed(t, 4, 1)
	a, id := coordSearch(t, c, cfg, 0)
	if err := c.CancelSearch(0, a.Subscriber); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ClaimOnce(0, id); err == nil {
		t.Fatal("cancelled witness")
	}
	if err := c.CancelIntent(0, id); err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, Tick(cfg.SSDP.PendingTTL))
	raw := notifyRaw("")
	n, err := c.Notify(Tick(cfg.SSDP.PendingTTL), notifyMeta(cfg, raw, 0, 50000), raw)
	if err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, Tick(cfg.SSDP.PendingTTL+cfg.SSDP.DedupWindow))
	if _, err = c.ClaimOnce(Tick(cfg.SSDP.PendingTTL+cfg.SSDP.DedupWindow), n); err != ErrStale {
		t.Fatal("expired", err)
	}
}
func TestCoordinatorFirstFencePrudentialSettlement(t *testing.T) {
	for _, kind := range []string{"search", "notify", "response"} {
		for _, viaOutcome := range []bool{false, true} {
			t.Run(fmt.Sprint(kind, viaOutcome), func(t *testing.T) {
				cfg, c := composed(t, 4, 1)
				var id SendIntent
				if kind == "notify" {
					raw := notifyRaw("")
					var err error
					id, err = c.Notify(0, notifyMeta(cfg, raw, 0, 50000), raw)
					if err != nil {
						t.Fatal(err)
					}
				} else {
					_, id = coordSearch(t, c, cfg, 0)
					if kind == "response" {
						var tx fakeTransport
						tx.claim(t, c, 0, id)
						complete(t, c, 0, id, SendOutcome{Kind: Accepted, AttemptKnown: true})
						raw := responseWire(t, root, 300)
						_, err := c.ObserveResponse(0, queryMeta(cfg, len(raw)), raw)
						if err != nil {
							t.Fatal(err)
						}
						coordDrain(t, c, 0)
						id, err = c.NextResponse(0, policy.Cost{Datagrams: 1, Messages: 8, Bytes: 8192})
						if err != nil {
							t.Fatal(err)
						}
					}
				}
				var tx fakeTransport
				tx.claim(t, c, 0, id)
				if err := c.Closure(10, id); err != nil {
					t.Fatal(err)
				}
				var err error
				if viaOutcome {
					err = c.Outcome(20, id, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: 15})
				} else {
					err = c.Started(20, id, 15)
				}
				if err == nil || !c.state.engine.Statistics().Faulted {
					t.Fatal("fence contradiction ignored")
				}
				u, _ := c.state.engine.state.rates.bank.Usage(20)
				if u.Escrow != 0 {
					t.Fatal("authentic attempted evidence left refundable", u)
				}
				before := u.Escrow
				if err = c.Outcome(20, id, SendOutcome{Kind: NotSent}); err == nil {
					t.Fatal("invalid refund")
				}
				u, _ = c.state.engine.state.rates.bank.Usage(20)
				if u.Escrow != 0 || u.Escrow != before {
					t.Fatal("refund/correction", u)
				}
				if _, err = c.NextSearch(20); err == nil {
					t.Fatal("fault authority")
				}
				if err = c.Teardown(20, id); err != nil {
					t.Fatal("reconciliation", err)
				}
				auditCoordinator(t, c)
			})
		}
	}
}
func TestCoordinatorLayoutAndResourceEnvelope(t *testing.T) {
	cfg, c := composed(t, 4, 1)
	_ = cfg
	t.Logf("record=%d root=%d intent=%d rateRoot=%d", unsafe.Sizeof(sendRecord{}), unsafe.Sizeof(coordinator{}), unsafe.Sizeof(SendIntent{}), unsafe.Sizeof(rateState{}))
	if unsafe.Sizeof(Dispatch{}) != 48 {
		t.Fatal("external descriptor allowance")
	}
	if unsafe.Sizeof(sendRecord{}) != 208 || unsafe.Sizeof(coordinator{}) != 72 || unsafe.Sizeof(rateState{})+512+8 > 1024 {
		t.Fatal("layout")
	}
	maxRegistry := 128 + 224*128
	if maxRegistry > CoordinatorResidentAllowance {
		t.Fatal("registry allowance")
	}
	if 40211536+maxRegistry > ResidentAllowance || 5070848+CoordinatorScratchAllowance > RuntimeScratchAllowance {
		t.Fatal("global allowance")
	}
	v, err := c.Resources()
	if err != nil || v.RegistryCapacity != 4 || v.RegistryUsed != 0 || v.WorkCredits != 0 {
		t.Fatal(v, err)
	}
	if _, err = c.NextSearch(Tick(math.MaxInt64)); err == nil {
		t.Fatal("no work")
	}
	if _, err = c.Advance(0); err == nil {
		t.Fatal("regressive")
	}
}

func notifyWakeDestination(c config.Config) netip.AddrPort {
	return netip.AddrPortFrom(c.Interfaces.Client.Broadcast, 9)
}

func TestCoordinatorMixedFourClassesAndReplay(t *testing.T) {
	// Q 5 = three SSDP slots + two protected Wake slots (one used below).
	cfg, c := composed(t, 5, 1)
	_, search := coordSearch(t, c, cfg, 0)
	var tx fakeTransport
	tx.claim(t, c, 0, search)
	complete(t, c, 0, search, SendOutcome{Kind: Accepted, AttemptKnown: true})
	raw := responseWire(t, root, 300)
	if _, err := c.ObserveResponse(0, queryMeta(cfg, len(raw)), raw); err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, 0)
	response, err := c.NextResponse(0, policy.Cost{Datagrams: 1, Messages: 8, Bytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	_, search = coordSearch(t, c, cfg, 0)
	nr := notifyRaw("")
	notify, err := c.Notify(0, notifyMeta(cfg, nr, 0, 50000), nr)
	if err != nil {
		t.Fatal(err)
	}
	wr, _ := wol.BuildStandard(cfg.Devices[0].WoL.MAC)
	m := metadata(cfg, 102, 50000)
	m.Role = policy.WakeIngress
	m.Destination = notifyWakeDestination(cfg)
	if _, err = c.AdmitWake(0, m, wr[:]); err != nil {
		t.Fatal(err)
	}
	wake, err := c.NextWake(0)
	if err != nil {
		t.Fatal(err)
	}
	auditCoordinator(t, c)
	u, _ := c.Resources()
	if u.WorkCredits != 4 || u.RegistryUsed != 4 {
		t.Fatal(u)
	}
	if _, err = c.Notify(0, notifyMeta(cfg, nr, 1, 50000), nr); err == nil {
		t.Fatal("global Q full")
	}
	for _, id := range []SendIntent{response, search, notify, wake} {
		tx.claim(t, c, 0, id)
		complete(t, c, 0, id, SendOutcome{Kind: NotSent})
	}
	coordDrain(t, c, 0)
	auditCoordinator(t, c)
	if _, err = c.ClaimOnce(0, search); err != ErrStale {
		t.Fatal(err)
	}
}
func TestCoordinatorCompletionPermutations(t *testing.T) {
	for _, kind := range []Outcome{Accepted, FailedSend, NotSent, Indeterminate} {
		for _, returnFirst := range []bool{false, true} {
			t.Run(fmt.Sprint(kind, returnFirst), func(t *testing.T) {
				cfg, c := composed(t, 4, 1)
				_, id := coordSearch(t, c, cfg, 0)
				var tx fakeTransport
				tx.claim(t, c, 0, id)
				o := SendOutcome{Kind: kind}
				if kind == Accepted || kind == FailedSend {
					o.AttemptKnown = true
				}
				if returnFirst {
					if err := c.Returned(0, id); err != nil {
						t.Fatal(err)
					}
				}
				if err := c.Outcome(0, id, o); err != nil {
					t.Fatal(err)
				}
				if !returnFirst {
					if err := c.Outcome(0, id, o); err != nil {
						t.Fatal("coherent duplicate", err)
					}
					if err := c.Returned(0, id); err != nil {
						t.Fatal(err)
					}
				}
				if kind == Indeterminate {
					coordDrain(t, c, 0)
					if c.state.used != 1 {
						t.Fatal("unknown return is not fence")
					}
					if err := c.Closure(0, id); err != nil {
						t.Fatal(err)
					}
				}
				auditCoordinator(t, c)
				if c.state.used != 0 {
					t.Fatal("leak")
				}
			})
		}
	}
}
func TestCoordinatorPayloadEndpointPairing(t *testing.T) {
	cfg, c := composed(t, 4, 1)
	_, id := coordSearch(t, c, cfg, 0)
	x := &c.state.records[id.slot]
	saved := x.endpoint
	x.endpoint.Destination = notifyWakeDestination(cfg)
	if _, err := c.ClaimOnce(0, id); err == nil || !c.state.engine.Statistics().Faulted {
		t.Fatal("substituted endpoint")
	}
	x.endpoint = saved
	if c.state.engine.state.rates.bank.Index(x.grant.lease) < 0 {
		t.Fatal("lost reconciliation")
	}
	// Separate owner: wire substitution and copied token cannot create a second claim.
	cfg, c = composed(t, 4, 1)
	_, id = coordSearch(t, c, cfg, 0)
	x = &c.state.records[id.slot]
	x.wire = []byte("substitute")
	if _, err := c.ClaimOnce(0, id); err == nil {
		t.Fatal("substituted payload")
	}
}

func TestCoordinatorWakeFullTerminatesAndCancellationDrains(t *testing.T) {
	// Q 3 = one SSDP slot + two protected Wake slots (two WoL devices).
	cfg, c := composed(t, 3, 1)
	nr := notifyRaw("")
	id, err := c.Notify(0, notifyMeta(cfg, nr, 0, 50000), nr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.AdmitSearch(0, metadata(cfg, len(wire(root)), 45000), wire(root)); err == nil {
		t.Fatal("SSDP entered the protected Wake reserve")
	}
	wakeMeta := func(dev int) (policy.Metadata, []byte) {
		wr, _ := wol.BuildStandard(cfg.Devices[dev].WoL.MAC)
		m := metadata(cfg, 102, 50000)
		m.Role = policy.WakeIngress
		m.Destination = notifyWakeDestination(cfg)
		return m, wr[:]
	}
	m, wr := wakeMeta(0)
	if _, err = c.AdmitWake(0, m, wr); err != nil {
		t.Fatal(err)
	}
	// Saturated SSDP cannot exhaust the protected capacity.
	w, err := c.NextWake(0)
	if err != nil {
		t.Fatal("SSDP saturation denied Wake", err)
	}
	var tx fakeTransport
	tx.claim(t, c, 0, w)
	complete(t, c, 0, w, SendOutcome{Kind: NotSent})
	coordDrain(t, c, 0)
	// A Wake-specific Full still terminates without retry. A valid plan cannot
	// reach it from SSDP: inject it by removing the reserve and filling Q.
	c.state.engine.state.wakeReserve = 0
	var fill []SubscriberID
	for i, st := range []string{root, other} {
		if c.state.engine.state.workUsed() == len(c.state.records) {
			break
		}
		a, err := c.AdmitSearch(0, metadata(cfg, len(wire(st)), 45000+i), wire(st))
		if err != nil {
			t.Fatal("fill", err)
		}
		fill = append(fill, a.Subscriber)
	}
	if c.state.engine.state.workUsed() != len(c.state.records) {
		t.Fatal("Q not full")
	}
	m, wr = wakeMeta(1)
	if _, err = c.AdmitWake(0, m, wr); err != nil {
		t.Fatal(err)
	}
	if _, err = c.NextWake(0); err == nil {
		t.Fatal("full")
	}
	if err = c.CancelIntent(0, id); err != nil {
		t.Fatal(err)
	}
	for _, sub := range fill {
		if err = c.CancelSearch(0, sub); err != nil {
			t.Fatal(err)
		}
	}
	coordDrain(t, c, 0)
	if c.state.engine.WakeStatistics().Sequences != 0 {
		t.Fatal("Full became retry")
	}
	a, _ := coordSearch(t, c, cfg, 0)
	if err = c.CancelSearch(0, a.Subscriber); err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, 0)
	if c.state.used != 0 || c.state.engine.Statistics().Work != 0 {
		t.Fatal("cancelled unclaimed borrow not reconciled")
	}
}
func TestCoordinatorNotifySubstitutionAndBindingFault(t *testing.T) {
	for _, what := range []string{"wire", "endpoint", "binding"} {
		t.Run(what, func(t *testing.T) {
			cfg, c := composed(t, 4, 1)
			raw := notifyRaw("")
			id, err := c.Notify(0, notifyMeta(cfg, raw, 0, 50000), raw)
			if err != nil {
				t.Fatal(err)
			}
			x := &c.state.records[id.slot]
			before, _ := c.state.engine.state.rates.bank.Usage(0)
			switch what {
			case "wire":
				x.wire = []byte("substitute")
			case "endpoint":
				x.endpoint.Destination = notifyWakeDestination(cfg)
			case "binding":
				x.native.serial++
			}
			if _, err = c.ClaimOnce(0, id); err == nil || !c.state.engine.Statistics().Faulted {
				t.Fatal("corruption not denied", err)
			}
			after, _ := c.state.engine.state.rates.bank.Usage(0)
			if before != after {
				t.Fatal("partial accounting", before, after)
			}
		})
	}
}

func TestCoordinatorNotifyAdmissionOnOperationalFull(t *testing.T) {
	// Q 3 = one SSDP slot + two protected Wake slots.
	cfg, _ := composed(t, 3, 1)
	cfg.Limits.ResponsesPerDevice = config.Rate{PerSecond: 1, Burst: 1}
	p, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCoordinator(p)
	if err != nil {
		t.Fatal(err)
	}
	raw := wire(root)
	a, err := c.AdmitSearch(0, metadata(cfg, len(raw), 45000), raw)
	if err != nil {
		t.Fatal(err)
	}
	nr := notifyRaw("")
	if _, err = c.Notify(0, notifyMeta(cfg, nr, 0, 50000), nr); err != fail(Full) {
		t.Fatal("capacity", err)
	}
	if c.state.engine.state.notify != nil {
		t.Fatal("capacity denial created fake terminal")
	}
	if err = c.CancelSearch(0, a.Subscriber); err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, 0)
	if _, err = c.Notify(0, notifyMeta(cfg, nr, 0, 50000), nr); err == nil {
		t.Fatal("Full refunded admission")
	}
}

func TestCoordinatorMaximumCapacityAndSerialPreflight(t *testing.T) {
	cfg, _, _ := fixture(t, 64, 1024, 16, 128)
	cfg.WoL.Enabled = true
	cfg.Directions.Wake = config.ClientToDevice
	for i := range cfg.Devices {
		cfg.Devices[i].WoL = &config.DeviceWoL{MAC: wol.MAC{2, 0, 0, 0, 0, byte(16 + i)}}
	}
	p, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCoordinator(p)
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.Resources()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("resident=%d scratch=%d registry=%d allocated=%d", v.ResidentUpper, v.ScratchUpper, v.RegistryBytes, v.AllocatedRegistry)
	if v.RegistryBytes != 28800 || v.AllocatedRegistry != 26696 || v.ResidentUpper > ResidentAllowance || v.ScratchUpper > RuntimeScratchAllowance {
		t.Fatal(v)
	}
	raw := wire(root)
	a, err := c.AdmitSearch(0, metadata(cfg, len(raw), 45000), raw)
	if err != nil {
		t.Fatal(err)
	}
	c.state.next = math.MaxUint64
	if _, err = c.NextSearch(0); err != fail(Overflow) {
		t.Fatal(err)
	}
	view, ok := c.state.engine.Physical(a.Searches[0])
	if !ok || view.State != Reserved || view.TXOwned {
		t.Fatal("partial overflow", view)
	}
}

func TestCoordinatorWakeViewAndCancellation(t *testing.T) {
	for _, phase := range []string{"scheduled", "unclaimed", "claimed"} {
		t.Run(phase, func(t *testing.T) {
			cfg, c := composed(t, 4, 3)
			raw, _ := wol.BuildStandard(cfg.Devices[0].WoL.MAC)
			m := metadata(cfg, 102, 50000)
			m.Role = policy.WakeIngress
			m.Destination = notifyWakeDestination(cfg)
			seq, err := c.AdmitWake(0, m, raw[:])
			if err != nil {
				t.Fatal(err)
			}
			var id SendIntent
			if phase != "scheduled" {
				id, err = c.NextWake(0)
				if err != nil {
					t.Fatal(err)
				}
			}
			if phase == "claimed" {
				var tx fakeTransport
				tx.claim(t, c, 0, id)
			}
			if err = c.CancelWake(0, seq); err != nil {
				t.Fatal(err)
			}
			coordDrain(t, c, 0)
			v, err := c.Wake()
			if err != nil || v.Progress.Runnable {
				t.Fatal(v, err)
			}
			if phase == "claimed" {
				if !v.Progress.BlockedTX || c.state.used != 1 {
					t.Fatal("borrow lost", v)
				}
				if err = c.Teardown(0, id); err != nil {
					t.Fatal(err)
				}
				coordDrain(t, c, 0)
			}
			if c.state.used != 0 || c.state.engine.WakeStatistics().Sequences != 0 {
				t.Fatal("cancelled authority")
			}
		})
	}
}
func TestCoordinatorWakeUnknownNeedsFence(t *testing.T) {
	cfg, c := composed(t, 4, 3)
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
	var tx fakeTransport
	tx.claim(t, c, 0, id)
	if err = c.Outcome(0, id, SendOutcome{Kind: Indeterminate}); err != nil {
		t.Fatal(err)
	}
	if err = c.Returned(0, id); err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, 0)
	if c.state.used != 1 {
		t.Fatal("return became fence")
	}
	if err = c.Closure(10, id); err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, 10)
	v, err := c.Wake()
	if err != nil || v.Progress.Runnable || v.HasDeadline || c.state.used != 0 {
		t.Fatal("cooldown polling", v, err)
	}
	if c.state.engine.WakeStatistics().CoolingUpper != 1 {
		t.Fatal("prudential upper missing")
	}
}
func TestCoordinatorWakeSearchRefillAndShutdown(t *testing.T) {
	cfg, _ := composed(t, 4, 1)
	cfg.Limits.ResponsesPerDevice = config.Rate{PerSecond: 1, Burst: 1}
	p, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCoordinator(p)
	if err != nil {
		t.Fatal(err)
	}
	_, first := coordSearch(t, c, cfg, 0)
	var tx fakeTransport
	tx.claim(t, c, 0, first)
	complete(t, c, 0, first, SendOutcome{Kind: Accepted, AttemptKnown: true})
	raw := wire(root)
	if _, err = c.AdmitSearch(0, metadata(cfg, len(raw), 45001), raw); err != nil {
		t.Fatal(err)
	}
	if _, err = c.NextSearch(0); err == nil {
		t.Fatal("rate bypass")
	}
	coordDrain(t, c, 0)
	v, err := c.Wake()
	if err != nil || !v.HasDeadline || v.Deadline != Tick(time.Second) || v.Progress.Runnable {
		t.Fatal("refill without polling", v, err)
	}
	if err = c.Shutdown(0); err != nil {
		t.Fatal(err)
	}
	coordDrain(t, c, 0)
	if _, err = c.NextSearch(Tick(time.Second)); err == nil {
		t.Fatal("shutdown reopen")
	}
	var zero Coordinator
	if _, err = zero.Wake(); err == nil {
		t.Fatal("zero")
	}
	if _, err = zero.Resources(); err == nil {
		t.Fatal("zero")
	}
}

func TestCoordinatorAttemptEvidenceSurvivesLeaseRetirement(t *testing.T) {
	for _, kind := range []string{"search", "notify", "response", "wake"} {
		for _, knownOutcome := range []bool{false, true} {
			t.Run(fmt.Sprint(kind, knownOutcome), func(t *testing.T) {
				cfg, c := composed(t, 4, 1)
				var id SendIntent
				var sub SubscriberID
				switch kind {
				case "notify":
					raw := notifyRaw("")
					var err error
					id, err = c.Notify(0, notifyMeta(cfg, raw, 0, 50000), raw)
					if err != nil {
						t.Fatal(err)
					}
				case "wake":
					raw, _ := wol.BuildStandard(cfg.Devices[0].WoL.MAC)
					m := metadata(cfg, 102, 50000)
					m.Role = policy.WakeIngress
					m.Destination = notifyWakeDestination(cfg)
					if _, err := c.AdmitWake(0, m, raw[:]); err != nil {
						t.Fatal(err)
					}
					var err error
					id, err = c.NextWake(0)
					if err != nil {
						t.Fatal(err)
					}
				default:
					a, search := coordSearch(t, c, cfg, 0)
					id = search
					sub = a.Subscriber
					if kind == "response" {
						var tx fakeTransport
						tx.claim(t, c, 0, search)
						complete(t, c, 0, search, SendOutcome{Kind: Accepted, AttemptKnown: true})
						raw := responseWire(t, root, 300)
						if _, err := c.ObserveResponse(0, queryMeta(cfg, len(raw)), raw); err != nil {
							t.Fatal(err)
						}
						coordDrain(t, c, 0)
						var err error
						id, err = c.NextResponse(0, policy.Cost{Datagrams: 1, Messages: 8, Bytes: 8192})
						if err != nil {
							t.Fatal(err)
						}
					}
				}
				var tx fakeTransport
				tx.claim(t, c, 0, id)
				if err := c.Closure(10, id); err != nil {
					t.Fatal(err)
				}
				if err := c.Returned(10, id); err != nil {
					t.Fatal(err)
				}
				var err error
				if knownOutcome {
					err = c.Outcome(20, id, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: 15})
				} else {
					err = c.Started(20, id, 15)
				}
				if err == nil || !c.state.engine.Statistics().Faulted {
					t.Fatal("incompatible attempt")
				}
				u, _ := c.state.engine.state.rates.bank.Usage(20)
				if u.Escrow != 0 || u.Leases != 0 {
					t.Fatal("expected financial retirement", u)
				}
				for i := 0; i < 2; i++ {
					if err = c.Outcome(20, id, SendOutcome{Kind: NotSent}); err == nil {
						t.Fatal("retired ledger enabled refund")
					}
				}
				if kind == "response" {
					reserved, spent, _ := c.state.engine.SubscriberResponseAccounting(sub)
					if reserved.Bytes != 300 || spent.Bytes != 0 {
						t.Fatal("premature witness/refund", reserved, spent)
					}
				}
				if err = c.Teardown(20, id); err != nil {
					t.Fatal("reconciliation", err)
				}
				if kind == "response" {
					reserved, spent, _ := c.state.engine.SubscriberResponseAccounting(sub)
					if reserved.Bytes != 0 || spent.Bytes != 300 {
						t.Fatal("physical evidence lost", reserved, spent)
					}
				}
				auditCoordinator(t, c)
				if c.state.used != 0 {
					t.Fatal("registry leak")
				}
			})
		}
	}
}
