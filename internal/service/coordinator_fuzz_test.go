package service

import (
	"testing"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

// The event driver intentionally includes invalid order, duplicate, stale and
// contradictory facts. The independent graph audit counts native work and all
// Notify registry credits after every event; it does not trust usage counters.
func FuzzCoordinatorLifecycle(f *testing.F) {
	f.Add([]byte(registryLagCrasher))
	f.Add([]byte{0, 1, 2, 3, 7, 8, 9, 10, 11, 12})
	f.Add([]byte{3, 4, 5, 6, 7, 7, 9, 8, 10, 11})
	f.Fuzz(func(t *testing.T, events []byte) {
		if len(events) > 48 {
			events = events[:48]
		}
		cfg, c := composed(t, 4, 2)
		var now Tick
		var ids [48]SendIntent
		count := 0
		var last SendIntent
		for _, v := range events {
			var id SendIntent
			var err error
			switch v % 15 {
			case 0:
				raw := wire(root)
				_, _ = c.AdmitSearch(now, metadata(cfg, len(raw), 45000), raw)
			case 1:
				id, err = c.NextSearch(now)
			case 2:
				id, err = c.NextResponse(now, policy.Cost{Datagrams: 1, Messages: 8, Bytes: 8192})
			case 3:
				raw := notifyRaw("")
				id, err = c.Notify(now, notifyMeta(cfg, raw, 0, 50000), raw)
			case 4:
				raw := responseWire(t, root, 300)
				_, _ = c.ObserveResponse(now, queryMeta(cfg, len(raw)), raw)
			case 5:
				_, _ = c.AdmitWake(now, func() policy.Metadata {
					raw, _ := wol.BuildStandard(cfg.Devices[0].WoL.MAC)
					m := metadata(cfg, len(raw), 50000)
					m.Role = policy.WakeIngress
					m.Destination = notifyWakeDestination(cfg)
					return m
				}(), func() []byte { raw, _ := wol.BuildStandard(cfg.Devices[0].WoL.MAC); return raw[:] }())
			case 6:
				id, err = c.NextWake(now)
			case 7:
				_, _ = c.ClaimOnce(now, last)
			case 8:
				_ = c.Started(now, last, now)
			case 9:
				_ = c.Outcome(now, last, SendOutcome{Kind: NotSent})
			case 10:
				_ = c.Outcome(now, last, SendOutcome{Kind: Indeterminate})
			case 11:
				_ = c.Returned(now, last)
			case 12:
				_ = c.Closure(now, last)
			case 13:
				_ = c.Teardown(now, last)
			case 14:
				p, e := c.Advance(now)
				if e == nil && p.Steps > 32 {
					t.Fatal("quantum")
				}
			}
			if err == nil && id.serial != 0 && count < len(ids) {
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
			auditCoordinator(t, c)
			s := c.state.engine.state
			native := 0
			for _, x := range s.phys {
				if x.credit {
					native++
				}
			}
			if s.responses != nil {
				for _, x := range s.responses.batches {
					if x.credit {
						native++
					}
				}
			}
			if s.wake != nil {
				for _, x := range s.wake.records {
					if x.flags&wakeCredit != 0 {
						native++
					}
				}
			}
			if native != s.work {
				t.Fatal("independent native credit conservation", native, s.work)
			}
		}
	})
}
