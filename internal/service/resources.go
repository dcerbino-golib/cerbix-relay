package service

import (
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	r "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
)

// These controlled byte sizes are checked against the actual Go layouts by
// tests. They exclude allocator rounding, stacks, garbage, runtime and RSS.
const (
	ResidentAllowance       = 45694976
	RuntimeScratchAllowance = 8388608
	RuntimeScratchUpper     = 5058560
	planAllowance           = 2097152
	originAllowance         = 159 // compact origin144 + owned interface name <=15
)

// CapacityBreakdown reports configured controlled-data envelopes, including
// capacity not yet allocated. Plan is an allowance, not a measured heap size.
// InternalWire is ONE Q bank shared by Search and Response. ResponseSlabs also
// includes the separately allocated bounded proof backings, once per origin.
type CapacityBreakdown struct {
	WakeSlabs, WakeControl                             int
	Rate                                               RateCapacity
	PendingSlabs, ResponseSlabs, Plan                  int
	NotifySlabs, NotifyRegistry                        int
	SearchOrigins, ResponseOrigins, ResponseRaw        int
	InternalWire, ExternalPayload, ExternalDescriptors int
	ScopedResident                                     int
	ResidentLimit, ScratchUpper, ScratchLimit          int
}

// ResourceUsage reports internal occupancy separately from configured capacity.
// RetainedUpper includes Plan allowance and owned string envelopes; it is not
// a heap measurement. External copies are unknown to this pure owner and are
// deliberately reported only as capacity in CapacityBreakdown.
type ResourceUsage struct {
	Wake                                             WakeStatistics
	Rate                                             r.Usage
	AllocatedSlabs, ResponseProofBacking             int
	SearchWire, ResponseWire, ResponseRaw            int
	Subscribers, Physicals, Memberships, WorkCredits int
	ResponseOrigins, HoldOrigins, ResponseJobs       int
	RetainedUpper                                    int
	Notify                                           NotifyStatistics
}

type ResourceAccounting struct {
	Capacity CapacityBreakdown
	Usage    ResourceUsage
}

// byteTerms checks every multiplication and addition before using the sum.
func byteTerms(terms ...[2]int) (int, error) {
	total := 0
	for _, term := range terms {
		n, ok := mul(term[0], term[1])
		if !ok {
			return 0, fail(Overflow)
		}
		total, ok = add(total, n)
		if !ok {
			return 0, fail(Overflow)
		}
	}
	return total, nil
}

func capacityBreakdown(p policy.CorrelationParameters) (CapacityBreakdown, error) {
	j, ok := mul(p.PendingTotal, p.Devices)
	if !ok {
		return CapacityBreakdown{}, fail(Overflow)
	}
	r, ok := add(min(p.PendingTotal, p.SSDPQueue), p.SSDPQueue)
	if !ok {
		return CapacityBreakdown{}, fail(Overflow)
	}
	rp, ok := mul(r, p.PendingTotal)
	if !ok {
		return CapacityBreakdown{}, fail(Overflow)
	}
	rm, ok := mul(r, p.Messages)
	if !ok {
		return CapacityBreakdown{}, fail(Overflow)
	}
	v := CapacityBreakdown{Plan: planAllowance, ResidentLimit: ResidentAllowance, ScratchUpper: RuntimeScratchUpper, ScratchLimit: RuntimeScratchAllowance}
	var err error
	v.PendingSlabs, err = byteTerms([2]int{1, 328}, [2]int{p.PendingTotal, 312}, [2]int{j, 48})
	if err != nil {
		return CapacityBreakdown{}, err
	}
	v.ResponseSlabs, err = byteTerms([2]int{1, 360}, [2]int{r, 144}, [2]int{rp, 112}, [2]int{p.SSDPQueue, 688}, [2]int{rm, 16}, [2]int{p.Devices, 18})
	if err != nil {
		return CapacityBreakdown{}, err
	}
	fields := []struct {
		dst          *int
		count, width int
	}{
		{&v.SearchOrigins, p.PendingTotal, originAllowance}, {&v.ResponseOrigins, r, originAllowance},
		{&v.ResponseRaw, r, p.DatagramBytes}, {&v.InternalWire, p.SSDPQueue, p.DatagramBytes},
		{&v.ExternalPayload, p.SSDPQueue, p.DatagramBytes}, {&v.ExternalDescriptors, p.SSDPQueue, 48},
	}
	for _, f := range fields {
		*f.dst, err = byteTerms([2]int{f.count, f.width})
		if err != nil {
			return CapacityBreakdown{}, err
		}
	}
	v.ScopedResident, err = byteTerms([2]int{1, v.PendingSlabs}, [2]int{1, v.ResponseSlabs}, [2]int{1, v.Plan}, [2]int{1, v.SearchOrigins}, [2]int{1, v.ResponseOrigins}, [2]int{1, v.ResponseRaw}, [2]int{1, v.InternalWire}, [2]int{1, v.ExternalPayload}, [2]int{1, v.ExternalDescriptors})
	if err != nil {
		return CapacityBreakdown{}, err
	}
	return v, nil
}

// Resources is an O(E), allocation-bounded snapshot of capacity and occupancy.
// It preserves Statistics.CapacityCharge's original C.2 meaning. It creates no
// reservation or send authority and imposes no new configuration requirements.
func (e Engine) Resources() (ResourceAccounting, error) {
	s := e.state
	if s == nil {
		return ResourceAccounting{}, fail(Invalid)
	}
	c, err := capacityBreakdown(s.params)
	if err != nil {
		return ResourceAccounting{}, err
	}
	dp, err := s.plan.DedupParameters()
	if err != nil {
		return ResourceAccounting{}, fail(Invalid)
	}
	c.NotifySlabs, err = byteTerms([2]int{1, 256}, [2]int{dp.Entries, 112}, [2]int{notifyBuckets(dp.Entries), 4})
	if err != nil {
		return ResourceAccounting{}, err
	}
	c.NotifyRegistry, err = byteTerms([2]int{min(dp.Entries, s.params.SSDPQueue), 24})
	if err != nil {
		return ResourceAccounting{}, err
	}
	c.ScopedResident, err = byteTerms([2]int{1, c.ScopedResident}, [2]int{1, c.NotifySlabs}, [2]int{1, c.NotifyRegistry})
	if err != nil {
		return ResourceAccounting{}, err
	}
	if s.rates != nil {
		c.Rate, err = rateCapacity(s.params.PendingTotal, s.params.Devices, s.params.SSDPQueue, dp.Entries)
		if err != nil {
			return ResourceAccounting{}, err
		}
		c.ScopedResident, err = byteTerms([2]int{1, c.ScopedResident}, [2]int{1, c.Rate.Total})
		if err != nil {
			return ResourceAccounting{}, err
		}
		c.ScratchUpper += 8192
	}
	wp, err := s.plan.WakeParameters()
	if err != nil {
		return ResourceAccounting{}, fail(Invalid)
	}
	c.WakeSlabs = 8 // integration pointer exists even when WoL is disabled
	if !wp.Enabled {
		c.ScopedResident, err = byteTerms([2]int{1, c.ScopedResident}, [2]int{1, 8})
		if err != nil {
			return ResourceAccounting{}, err
		}
	}
	if wp.Enabled {
		l := min(wp.Queue, s.params.Devices)
		c.WakeSlabs, err = byteTerms([2]int{1, 256}, [2]int{s.params.Devices, 16}, [2]int{l, 228})
		if err != nil {
			return ResourceAccounting{}, err
		}
		c.WakeControl, err = byteTerms([2]int{l, 24})
		if err != nil {
			return ResourceAccounting{}, err
		}
		external, err := byteTerms([2]int{s.params.SSDPQueue, max(s.params.DatagramBytes, 102)})
		if err != nil {
			return ResourceAccounting{}, err
		}
		c.ScopedResident, err = byteTerms([2]int{1, c.ScopedResident - c.ExternalPayload}, [2]int{1, external}, [2]int{1, c.WakeSlabs}, [2]int{1, c.WakeControl})
		if err != nil {
			return ResourceAccounting{}, err
		}
		c.ExternalPayload = external
		c.ScratchUpper += 4096
	}
	u := ResourceUsage{AllocatedSlabs: c.PendingSlabs, SearchWire: s.wireBytes, Subscribers: s.subsUsed, Physicals: s.physUsed, Memberships: s.edgesUsed, WorkCredits: s.work}
	if r := s.responses; r != nil {
		// Only proof backings of occupied batches exist; all other Response
		// slabs have exact configured capacity, even after the last drain.
		proofCapacity, err := byteTerms([2]int{len(r.batches), s.params.Messages * 16})
		if err != nil {
			return ResourceAccounting{}, err
		}
		u.AllocatedSlabs, err = byteTerms([2]int{1, c.PendingSlabs}, [2]int{1, c.ResponseSlabs - proofCapacity})
		if err != nil {
			return ResourceAccounting{}, err
		}
		u.ResponseProofBacking, err = byteTerms([2]int{r.used, s.params.Messages * 16})
		if err != nil {
			return ResourceAccounting{}, err
		}
		u.ResponseOrigins, u.HoldOrigins, u.ResponseJobs = r.used, r.held, r.jobs
		u.ResponseRaw, u.ResponseWire = r.rawBytes, r.wireBytes
	}
	// Actual backing differs from the 256-byte capacity envelope: integration
	// adds 16 bytes to the historical pending root; notifyState owns 112 bytes.
	// The future registry and its header are never reported as allocated.
	notifyAllocated := 16
	if s.notify != nil {
		notifyAllocated += 112 + 112*cap(s.notify.records) + 4*cap(s.notify.buckets)
	}
	u.AllocatedSlabs, err = byteTerms([2]int{1, u.AllocatedSlabs}, [2]int{1, notifyAllocated})
	if err != nil {
		return ResourceAccounting{}, err
	}
	rateAllocated := 8 // nil or non-nil rate pointer in the actual Engine root
	if s.rates != nil {
		rateAllocated, err = byteTerms([2]int{1, 640}, [2]int{s.params.PendingTotal + s.params.Devices, 144}, [2]int{11, 24}, [2]int{s.params.SSDPQueue, 128}, [2]int{s.params.PendingTotal, 16}, [2]int{cap(s.rates.searches) + cap(s.rates.deliveries) + cap(s.rates.notifies), 4})
		if err != nil {
			return ResourceAccounting{}, err
		}
		u.Rate, err = s.rates.bank.Usage(r.Tick(s.now))
		if err != nil {
			return ResourceAccounting{}, s.rateError(err)
		}
	}
	u.AllocatedSlabs, err = byteTerms([2]int{1, u.AllocatedSlabs}, [2]int{1, rateAllocated})
	if err != nil {
		return ResourceAccounting{}, err
	}
	wakeAllocated := 8 // Engine's Wake pointer, even before lazy allocation.
	if s.wake != nil {
		wakeAllocated += 224 + 224*cap(s.wake.records) + 16*cap(s.wake.devices) + 4*cap(s.wake.indices)
	}
	u.AllocatedSlabs, err = byteTerms([2]int{1, u.AllocatedSlabs}, [2]int{1, wakeAllocated})
	if err != nil {
		return ResourceAccounting{}, err
	}
	u.Wake = e.WakeStatistics()
	u.Notify = e.NotifyStatistics()
	u.RetainedUpper, err = byteTerms([2]int{1, u.AllocatedSlabs}, [2]int{1, u.ResponseProofBacking}, [2]int{1, c.Plan}, [2]int{u.Subscribers, originAllowance}, [2]int{u.ResponseOrigins, originAllowance}, [2]int{1, u.ResponseRaw}, [2]int{1, u.SearchWire}, [2]int{1, u.ResponseWire})
	if err != nil {
		return ResourceAccounting{}, err
	}
	return ResourceAccounting{c, u}, nil
}

// RateCapacity is an envelope, not heap/RSS or another operational credit pool.
type RateCapacity struct{ ClientDevice, Globals, LedgerBinding, SubscriberPins, Indices, Root, Total int }

func rateCapacity(p, d, q, e int) (RateCapacity, error) {
	var v RateCapacity
	var err error
	fields := []struct {
		dst   *int
		terms [][2]int
	}{
		{&v.ClientDevice, [][2]int{{p, 144}, {d, 168}}}, {&v.Globals, [][2]int{{12, 24}}}, {&v.LedgerBinding, [][2]int{{q, 128}}},
		{&v.SubscriberPins, [][2]int{{p, 16}}}, {&v.Indices, [][2]int{{p, 4}, {q, 4}, {e, 4}}}, {&v.Root, [][2]int{{1, 1024}}}}
	for _, f := range fields {
		*f.dst, err = byteTerms(f.terms...)
		if err != nil {
			return RateCapacity{}, err
		}
	}
	v.Total, err = byteTerms([2]int{1, v.ClientDevice}, [2]int{1, v.Globals}, [2]int{1, v.LedgerBinding}, [2]int{1, v.SubscriberPins}, [2]int{1, v.Indices}, [2]int{1, v.Root})
	if err != nil {
		return RateCapacity{}, err
	}
	return v, nil
}
