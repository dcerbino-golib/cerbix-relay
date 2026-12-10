package service

import (
	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	r "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"math"
)

// Work identity, not a second lease or a retained policy object. Owner is implicit.
type workBinding struct {
	serial uint64
	stamp  Tick
	slot   int32
	kind   uint8
	flags  uint8
	_      [2]byte
}

const (
	rateHanded uint8 = 1 << iota
	rateStarted
	rateClosed
	rateReturned
	rateSettled
)

type rateState struct {
	bank                           *r.Bank
	bindings                       []workBinding
	searches, deliveries, notifies []int32
	blocked                        int
	// Coordinator-only Notify credits join the existing native work bank.
	operationalNotify int
}
type Grant struct{ lease r.Lease }
type Offer struct {
	grant    Grant
	wire     []byte
	endpoint policy.Endpoint
}

func (o Offer) Grant() Grant { return o.grant }

type NotifyOffer struct {
	Offer
	lease NotifyLease
}

func catalog(p policy.RateParameters) (r.Catalog, error) {
	spec := func(v config.Rate, m uint64) (r.Spec, error) {
		if v.PerSecond <= 0 || v.Burst <= 0 || uint64(v.PerSecond) > math.MaxUint64/m || uint64(v.Burst) > math.MaxUint64/m {
			return r.Spec{}, fail(Overflow)
		}
		return r.Spec{PerSecond: uint64(v.PerSecond) * m, Burst: uint64(v.Burst) * m}, nil
	}
	sc, e := spec(p.SearchClient, 1)
	if e != nil {
		return r.Catalog{}, e
	}
	sg, e := spec(p.SearchGlobal, 1)
	if e != nil {
		return r.Catalog{}, e
	}
	rd, e := spec(p.ResponseDevice, 1)
	if e != nil {
		return r.Catalog{}, e
	}
	rg, e := spec(p.ResponseGlobal, 1)
	if e != nil {
		return r.Catalog{}, e
	}
	sc2, e := spec(p.SearchClient, 2)
	if e != nil {
		return r.Catalog{}, e
	}
	sg2, e := spec(p.SearchGlobal, 2)
	if e != nil {
		return r.Catalog{}, e
	}
	rd2, e := spec(p.ResponseDevice, 2)
	if e != nil {
		return r.Catalog{}, e
	}
	rg2, e := spec(p.ResponseGlobal, 2)
	if e != nil {
		return r.Catalog{}, e
	}
	return r.Catalog{PreGlobal: [4]r.Spec{sg2, sg2, rg2, rg2}, AdmissionGlobal: [4]r.Spec{sg, rg, rg, sg}, OutputGlobal: rg, Multicast: [2]r.Spec{rd, rd}, Client: [5]r.Spec{sc2, sc2, sc, sc, rd}, Device: [6]r.Spec{rd2, rd2, rd, rd, sc, rd}}, nil
}

// wakeOutputSpecs derives the dedicated Wake output budget from the validated
// WoL configuration; no new configuration field is needed. Per device, the
// burst is one full sequence (send_count frames) and the refill restores it
// within one cooldown: ceil(send_count*1000/cooldown_ms) frames/s, at least 1.
// The aggregate admits that budget for every concurrent sequence, at most
// min(wol_queue, devices). Validated bounds (send_count<=3, cooldown>=2 s,
// devices<=64) cap it at 2 frames/s and burst 3 per device, and at 128
// frames/s and burst 192 overall. A disabled WoL keeps an inert minimal spec.
func wakeOutputSpecs(w policy.WakeParameters, devices int) [2]r.Spec {
	ms := uint64(w.Cooldown.Milliseconds())
	if !w.Enabled || w.SendCount < 1 || ms == 0 {
		return [2]r.Spec{{PerSecond: 1, Burst: 1}, {PerSecond: 1, Burst: 1}}
	}
	n := uint64(w.SendCount)
	rate := max(1, (n*1000+ms-1)/ms)
	l := uint64(max(1, min(w.Queue, devices)))
	return [2]r.Spec{{PerSecond: rate * l, Burst: n * l}, {PerSecond: rate, Burst: n}}
}
func direct(n int) []int32 {
	a := make([]int32, n)
	for i := range a {
		a[i] = -1
	}
	return a
}
func NewAccounted(p policy.Plan) (Engine, error) {
	e, err := New(p)
	if err != nil {
		return Engine{}, err
	}
	v, err := p.RateParameters()
	if err != nil {
		return Engine{}, fail(Invalid)
	}
	c, err := catalog(v)
	if err != nil {
		return Engine{}, err
	}
	s := e.state
	w, err := p.WakeParameters()
	if err != nil {
		return Engine{}, fail(Invalid)
	}
	c.WakeOutput = wakeOutputSpecs(w, s.params.Devices)
	b, err := r.New(c, r.Limits{Clients: s.params.PendingTotal, Devices: s.params.Devices, Leases: s.params.SSDPQueue, Protected: int(s.wakeReserve)})
	if err != nil {
		return Engine{}, fail(Invalid)
	}
	s.rates = &rateState{bank: b, bindings: make([]workBinding, s.params.SSDPQueue), searches: direct(s.params.PendingTotal), deliveries: direct(s.params.SSDPQueue)}
	return e, nil
}
func (s *pending) rateError(err error) error {
	if e, ok := err.(r.Error); ok && (e.Code == r.Contradiction || e.Code == r.Faulted) {
		if !s.fault {
			s.fault = true
			s.dirty()
		}
		return fail(Lifecycle)
	}
	return fail(RateDenied)
}
func (s *pending) rateSpend(a r.Admission) (r.ClientRef, error) {
	if s.rates == nil {
		return r.ClientRef{}, nil
	}
	c, v, err := s.rates.bank.SpendAdmission(r.Tick(s.now), a)
	if err != nil {
		return r.ClientRef{}, s.rateError(err)
	}
	if v.Status != r.Ready {
		return r.ClientRef{}, fail(RateDenied)
	}
	return c, nil
}

// Global role charge precedes D2 and every allocation/parser depending on raw.
func (s *pending) ratePre(m policy.Metadata, n int) (policy.IngressScope, error) {
	if s.rates == nil {
		return policy.IngressScope{}, nil
	}
	var g, k r.AdmissionKind
	switch m.Role {
	case policy.SearchIngress:
		g, k = r.PreGlobalSearch, r.PreClientSearch
	case policy.WakeIngress:
		g, k = r.PreGlobalWake, r.PreClientWake
	case policy.QueryIngress:
		g, k = r.PreGlobalQuery, r.PreDeviceQuery
	case policy.NotifyIngress:
		g, k = r.PreGlobalNotify, r.PreDeviceNotify
	default:
		return policy.IngressScope{}, fail(MetadataDenied)
	}
	if _, err := s.rateSpend(r.Admission{Kind: g, Units: 1}); err != nil {
		return policy.IngressScope{}, err
	}
	scope, err := s.plan.ClassifyRateIngress(m, n)
	if err != nil {
		return policy.IngressScope{}, policyFailure(err)
	}
	ip, _ := scope.ClientIPv4()
	dev := -1
	if scope.Device() != (policy.DeviceRef{}) {
		dev = s.rateDevice(scope.Device())
	}
	if _, err = s.rateSpend(r.Admission{Kind: k, Client: ip, Device: dev, Units: 1}); err != nil {
		return policy.IngressScope{}, err
	}
	return scope, nil
}
func (s *pending) rateDevice(d policy.DeviceRef) int {
	for i, x := range s.plan.Devices() {
		if x == d {
			return i
		}
	}
	return -1
}
func (s *pending) rateSemantic(scope policy.IngressScope, k r.AdmissionKind, n int) (r.ClientRef, error) {
	if s.rates == nil {
		return r.ClientRef{}, nil
	}
	if !s.plan.OwnsIngressScope(scope) || n <= 0 {
		return r.ClientRef{}, fail(RateDenied)
	}
	ip, _ := scope.ClientIPv4()
	dev := -1
	if scope.Device() != (policy.DeviceRef{}) {
		dev = s.rateDevice(scope.Device())
	}
	return s.rateSpend(r.Admission{Kind: k, Client: ip, Device: dev, Units: uint64(n)})
}
func (s *pending) rateIndex(kind uint8, slot int32) *int32 {
	if s.rates == nil || slot < 0 {
		return nil
	}
	var a []int32
	switch r.OutputKind(kind) {
	case r.SearchOutput:
		a = s.rates.searches
	case r.ResponseOutput:
		a = s.rates.deliveries
	case r.WakeOutput:
		if s.wake != nil {
			a = s.wake.indices
		}
	case r.NotifyOutput:
		a = s.rates.notifies
	}
	if int(slot) >= len(a) {
		return nil
	}
	return &a[slot]
}
func (s *pending) rateNative(w workBinding) bool {
	if w.serial == 0 || w.slot < 0 {
		return false
	}
	switch r.OutputKind(w.kind) {
	case r.SearchOutput:
		return int(w.slot) < len(s.phys) && s.phys[w.slot].id != 0 && s.phys[w.slot].attempt == w.serial
	case r.ResponseOutput:
		return s.responses != nil && int(w.slot) < len(s.responses.tickets) && s.responses.tickets[w.slot].id == w.serial
	case r.WakeOutput:
		return s.wake != nil && int(w.slot) < len(s.wake.records) && s.wake.records[w.slot].id != 0 && s.wake.records[w.slot].attempt == w.serial
	case r.NotifyOutput:
		return s.notify != nil && int(w.slot) < len(s.notify.records) && s.notify.records[w.slot].serial == w.serial
	}
	return false
}
func (s *pending) rateFault() error {
	if !s.fault {
		s.fault = true
		s.dirty()
		s.wakeArm()
	}
	return fail(Lifecycle)
}

const (
	rateNever   int32 = -1
	rateRetired int32 = -2
)

// Native certificates share storage with freelist links only while the slot is
// occupied. Empty slots are never authenticated as work. No extra backing exists.
func (s *pending) rateCertificate(kind uint8, slot int32) (*int32, uint64, bool) {
	if slot < 0 {
		return nil, 0, false
	}
	switch r.OutputKind(kind) {
	case r.SearchOutput:
		if int(slot) < len(s.phys) && s.phys[slot].id != 0 {
			return &s.phys[slot].free, s.phys[slot].attempt, true
		}
	case r.ResponseOutput:
		if s.responses != nil && int(slot) < len(s.responses.tickets) && s.responses.tickets[slot].id != 0 {
			return &s.responses.tickets[slot].rateCookie, s.responses.tickets[slot].id, true
		}
	case r.WakeOutput:
		if s.wake != nil && int(slot) < len(s.wake.records) && s.wake.records[slot].id != 0 {
			return &s.wake.records[slot].certificate, s.wake.records[slot].attempt, true
		}
	case r.NotifyOutput:
		if s.notify != nil && int(slot) < len(s.notify.records) && s.notify.records[slot].serial != 0 {
			return &s.notify.records[slot].free, s.notify.records[slot].serial, true
		}
	}
	return nil, 0, false
}

func (s *pending) rateLease(kind uint8, slot int32, serial uint64) (r.Lease, int, error) {
	if s.rates == nil {
		return r.Lease{}, -1, nil
	}
	p := s.rateIndex(kind, slot)
	certificate, current, ok := s.rateCertificate(kind, slot)
	if p == nil || !ok || current != serial {
		return r.Lease{}, -1, s.rateFault()
	}
	// An independent certificate is tied to the current native generation. The
	// first mismatch never mutates funds/ownership. After fault it can reconcile
	// that same work without reconstructing or republishing a Live forward link.
	if *p != *certificate && !s.fault {
		return r.Lease{}, -1, s.rateFault()
	}
	if *certificate == rateNever {
		if *p != rateNever || (r.OutputKind(kind) != r.SearchOutput && r.OutputKind(kind) != r.WakeOutput) || serial != 0 {
			return r.Lease{}, -1, s.rateFault()
		}
		return r.Lease{}, -1, nil
	}
	if *certificate == rateRetired {
		if serial == 0 || *p >= 0 {
			return r.Lease{}, -1, s.rateFault()
		}
		return r.Lease{}, -1, nil
	}
	i := int(*certificate)
	if i < 0 || i >= len(s.rates.bindings) {
		return r.Lease{}, -1, s.rateFault()
	}
	w := s.rates.bindings[i]
	if w.kind != kind || w.slot != slot || w.serial != serial || !s.rateNative(w) {
		return r.Lease{}, -1, s.rateFault()
	}
	l, err := s.rates.bank.LeaseAt(i)
	if err != nil || s.rates.bank.Index(l) != i {
		return r.Lease{}, -1, s.rateFault()
	}
	return l, i, nil
}

// Only the authoritative native recycle may change the certificate back to a
// freelist link. A live or incoherent lease keeps the parent resident.
func (s *pending) rateRecycle(kind uint8, slot int32) bool {
	if s.rates == nil {
		return true
	}
	_, serial, ok := s.rateCertificate(kind, slot)
	if !ok {
		s.rateFault()
		return false
	}
	_, i, err := s.rateLease(kind, slot, serial)
	if err != nil || i >= 0 {
		return false
	}
	*s.rateIndex(kind, slot) = rateNever
	return true
}

func (s *pending) rateReserve(kind uint8, slot int32, serial uint64, out r.Output, end Tick) (Grant, error) {
	if s.rates == nil {
		return Grant{}, nil
	}
	p := s.rateIndex(kind, slot)
	if p == nil || *p != rateNever || serial == 0 {
		return Grant{}, s.rateFault()
	}
	// The native constructor has already reserved this empty slot. Search is
	// resident but unsealed; its certificate must still be NeverReserved.
	if r.OutputKind(kind) == r.SearchOutput {
		certificate, current, ok := s.rateCertificate(kind, slot)
		if !ok || current != 0 || *certificate != rateNever {
			return Grant{}, s.rateFault()
		}
	}
	l, a, err := s.rates.bank.Reserve(r.Tick(s.now), out, r.Tick(end))
	if err != nil {
		return Grant{}, s.rateError(err)
	}
	if a.Status != r.Ready {
		return Grant{}, fail(Denied)
	}
	i := s.rates.bank.Index(l)
	if i < 0 || i >= len(s.rates.bindings) || s.rates.bindings[i].serial != 0 {
		_ = s.rates.bank.Apply(r.Tick(s.now), l, r.RevokedBeforeHandoff)
		return Grant{}, s.rateFault()
	}
	s.rates.bindings[i] = workBinding{serial: serial, stamp: s.now, slot: slot, kind: kind}
	*p = int32(i)
	return Grant{l}, nil
}
func (s *pending) rateApply(kind uint8, slot int32, serial uint64, f r.Fact) error {
	if s.rates == nil {
		return nil
	}
	l, i, err := s.rateLease(kind, slot, serial)
	if err != nil || i < 0 {
		return err
	}
	return s.rateApplyIndex(l, i, f)
}
func (s *pending) rateApplyIndex(l r.Lease, i int, f r.Fact) error {
	x := s.rates.bindings[i]
	p := s.rateIndex(x.kind, x.slot)
	certificate, serial, ok := s.rateCertificate(x.kind, x.slot)
	if !ok || (serial != x.serial && !(f == r.Handoff && r.OutputKind(x.kind) == r.SearchOutput && serial == 0)) || certificate == nil || *certificate != int32(i) || p == nil || (*p != int32(i) && !s.fault) {
		return s.rateFault()
	}
	old := x.flags&rateHanded != 0
	if err := s.rates.bank.Apply(r.Tick(s.now), l, f); err != nil {
		return s.rateError(err)
	}
	if !s.rates.bank.Owns(l) {
		*p = rateRetired
		*certificate = rateRetired
		s.rates.bindings[i] = workBinding{}
		s.rateClearNotify(x)
		if old {
			s.rates.blocked--
		}
		return nil
	}
	if f&r.Handoff != 0 {
		x.flags |= rateHanded
		x.stamp = s.now
	}
	if f&r.Started != 0 {
		x.flags |= rateStarted
	}
	if f&r.NoFutureAttempt != 0 {
		if x.flags&(rateClosed|rateStarted) == 0 {
			x.stamp = s.now
		}
		x.flags |= rateClosed
	}
	if f&r.Returned != 0 {
		x.flags |= rateReturned
	}
	if f&(r.Spent|r.Uncertain|r.NotSent|r.RevokedBeforeHandoff) != 0 {
		x.flags |= rateSettled
	}
	if !old && x.flags&rateHanded != 0 {
		s.rates.blocked++
	}
	s.rates.bindings[i] = x
	return nil
}
func (s *pending) ratePending(kind uint8, slot int32) bool {
	if s.rates == nil {
		return false
	}
	_, serial, ok := s.rateCertificate(kind, slot)
	if !ok {
		s.rateFault()
		return true
	}
	_, i, err := s.rateLease(kind, slot, serial)
	return err != nil || i >= 0
}

func (s *pending) rateKnownNotSent(kind uint8, slot int32) bool {
	switch r.OutputKind(kind) {
	case r.SearchOutput:
		return s.phys[slot].hasOutcome && s.phys[slot].outcome.Kind == NotSent
	case r.NotifyOutput:
		return s.notify.records[slot].outcome == NotSent
	}
	return false
}
func (s *pending) rateAttemptContradiction(kind uint8, slot int32, serial uint64) error {
	if s.rates != nil && s.rateKnownNotSent(kind, slot) {
		l, i, err := s.rateLease(kind, slot, serial)
		if err != nil {
			return err
		}
		if i >= 0 {
			// Both facts are attestations already received. The combined set ALWAYS
			// contradicts before financial mutation; the core counts correction once.
			_ = s.rates.bank.Apply(r.Tick(s.now), l, r.Started|r.NotSent)
		}
	}
	return s.rateFault()
}
func (s *pending) rateDispatch(w workBinding) Tick {
	switch r.OutputKind(w.kind) {
	case r.SearchOutput:
		return s.phys[w.slot].dispatch
	case r.NotifyOutput:
		return s.notify.records[w.slot].dispatchAt
	case r.ResponseOutput:
		return s.responses.tickets[w.slot].dispatchTick()
	}
	return -1
}

// rateExpiredAttempt retains the financial evidence of an authentic attempted
// send rejected by the native deadline or first fence. Fault alone would leave
// it refundable. Invalid temporal authority is never published.
// Spent is accounting for the received attestation, not a synthetic Started or
// Accepted. Keep the first fence/validated actualAt unchanged: this invalid
// timestamp must never become temporal authority. Storage still requires return.
func (s *pending) rateExpiredAttempt(kind uint8, slot int32, serial uint64) error {
	l, i, err := s.rateLease(kind, slot, serial)
	if err != nil {
		return err
	}
	fault := s.rateFault()
	if i >= 0 {
		w := s.rates.bindings[i]
		if err := s.rateApplyIndex(l, i, r.Spent); err != nil {
			return err
		}
		// A prior attested return/uncertain result may complete retirement now.
		// The same completion path still keeps unresolved or borrowed parents.
		s.rateAfterFacts(w)
	}
	return fault
}
func (s *pending) rateOutcome(kind uint8, slot int32, serial uint64, o SendOutcome) error {
	if s.rates == nil {
		return nil
	}
	if o.AttemptKnown {
		var end Tick
		switch r.OutputKind(kind) {
		case r.SearchOutput:
			end = s.phys[slot].deadline
		case r.NotifyOutput:
			end = s.notify.records[slot].reserveEnd
		default:
			return fail(Invalid)
		}
		if o.AttemptAt >= end {
			return s.rateExpiredAttempt(kind, slot, serial)
		}
	}
	var f r.Fact
	switch o.Kind {
	case Accepted, FailedSend:
		f = r.Spent
	case Indeterminate:
		if o.AttemptKnown {
			f = r.Spent
		} else {
			f = r.Uncertain
		}
	case NotSent:
		f = r.NotSent
	default:
		return fail(Invalid)
	}
	if o.AttemptKnown {
		_, i, err := s.rateLease(kind, slot, serial)
		if err != nil {
			return err
		}
		if i >= 0 {
			w := s.rates.bindings[i]
			if (w.flags&rateStarted != 0 && w.stamp != o.AttemptAt) || (w.flags&rateStarted == 0 && w.flags&rateClosed != 0 && o.AttemptAt > w.stamp) {
				return s.rateExpiredAttempt(kind, slot, serial)
			}
		}
	}
	err := s.rateApply(kind, slot, serial, f)
	if err != nil {
		return err
	}
	if o.AttemptKnown {
		_, i, err := s.rateLease(kind, slot, serial)
		if err != nil {
			return err
		}
		if i >= 0 {
			s.rates.bindings[i].stamp = o.AttemptAt
			s.rates.bindings[i].flags |= rateStarted
		}
	}
	return nil

}
func (s *pending) rateGrant(g Grant) (workBinding, int, error) {
	if s.rates == nil || !s.rates.bank.Owns(g.lease) {
		return workBinding{}, -1, fail(Reference)
	}
	i := s.rates.bank.Index(g.lease)
	w := s.rates.bindings[i]
	l, j, err := s.rateLease(w.kind, w.slot, w.serial)
	if err != nil {
		return workBinding{}, -1, err
	}
	if j != i || l != g.lease {
		return workBinding{}, -1, s.rateFault()
	}

	return w, i, nil
}
func (e Engine) SearchOffer(now Tick, a SearchAttempt) (Offer, error) {
	s, err := e.begin(now)
	if err != nil {
		return Offer{}, err
	}
	if s.fault || s.rates == nil {
		return Offer{}, fail(Lifecycle)
	}
	p, err := s.physRef(a.id.key, true)
	if err != nil || p == nil || !p.borrowed || s.effective(p) != Dispatched {
		return Offer{}, fail(Reference)
	}
	l, _, err := s.rateLease(uint8(r.SearchOutput), a.id.key.slot, p.attempt)
	if err != nil || !s.rates.bank.Owns(l) {
		return Offer{}, fail(Reference)
	}
	return Offer{Grant{l}, p.wire, p.endpoint}, nil
}
func (e Engine) DeliveryOffer(now Tick, d DeliveryCandidate) (Offer, error) {
	s, err := e.begin(now)
	if err != nil {
		return Offer{}, err
	}
	if s.fault || s.rates == nil {
		return Offer{}, fail(Lifecycle)
	}
	p, err := s.deliveryRef(d)
	if err != nil || p == nil || p.state != deliveryCommitted || now >= p.end {
		return Offer{}, fail(Reference)
	}
	for j := 0; j < int(p.count); j++ {
		if !s.validWitness(p, &p.witnesses[j]) {
			return Offer{}, fail(Reference)
		}
	}
	l, _, err := s.rateLease(uint8(r.ResponseOutput), d.key.slot, p.id)
	if err != nil || !s.rates.bank.Owns(l) {
		return Offer{}, fail(Reference)
	}
	return Offer{Grant{l}, p.wire, p.endpoint}, nil
}
func (e Engine) ObserveAttemptStarted(now Tick, g Grant, at Tick) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	if s.rates != nil && !s.rates.bank.Owns(g.lease) {
		if err := s.rates.bank.Apply(r.Tick(now), g.lease, r.Started); err != nil {
			return s.rateError(err)
		}
		return nil
	}
	w, i, err := s.rateGrant(g)
	if err != nil {
		return err
	}
	if r.OutputKind(w.kind) == r.WakeOutput {
		x, err := s.wakeGrantRef(w)
		if err != nil {
			return err
		}
		return s.wakeStarted(w.slot, x, at)
	}
	if at < 0 || at > now {
		return fail(Invalid)
	}
	start := s.rateDispatch(w)
	if w.flags&rateHanded == 0 {
		return fail(Transition)
	}
	if w.flags&rateStarted != 0 {
		if at != w.stamp {
			return s.rateFault()
		}
	} else if at < start {
		return fail(Invalid)
	}
	// The native deadline remains authoritative, even if observed later.
	var end Tick
	switch r.OutputKind(w.kind) {
	case r.SearchOutput:
		end = s.phys[w.slot].deadline
	case r.ResponseOutput:
		end = s.responses.tickets[w.slot].end
	case r.NotifyOutput:
		end = s.notify.records[w.slot].reserveEnd
	}
	if at >= end {
		return s.rateExpiredAttempt(w.kind, w.slot, w.serial)
	}
	if w.flags&rateStarted == 0 && w.flags&rateClosed != 0 && at > w.stamp {
		return s.rateExpiredAttempt(w.kind, w.slot, w.serial)
	}
	if err = s.rateApplyIndex(g.lease, i, r.Started); err != nil {
		return err
	}
	if s.rates.bank.Owns(g.lease) {
		s.rates.bindings[i].stamp = at
	}
	s.rateAfterFacts(w)
	s.dirty()
	return nil
}
func (e Engine) ObserveAttemptClosure(now Tick, g Grant) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	if s.rates != nil && !s.rates.bank.Owns(g.lease) {
		if err := s.rates.bank.Apply(r.Tick(now), g.lease, r.NoFutureAttempt); err != nil {
			return s.rateError(err)
		}
		return nil
	}
	w, i, err := s.rateGrant(g)
	if err != nil {
		return err
	}
	if r.OutputKind(w.kind) == r.WakeOutput {
		x, err := s.wakeGrantRef(w)
		if err != nil {
			return err
		}
		return s.wakeClosure(w.slot, x)
	}
	if err = s.rateApplyIndex(g.lease, i, r.NoFutureAttempt); err != nil {
		return err
	}
	s.rateAfterFacts(w)
	s.dirty()
	return nil
}

// Retirement and native storage return are different. An unresolved rate parent
// remains resident; completion here is driven only by attested public facts.
func (s *pending) rateAfterFacts(w workBinding) {
	if s.ratePending(w.kind, w.slot) {
		return
	}
	switch r.OutputKind(w.kind) {
	case r.SearchOutput:
		s.releaseWork(w.slot, &s.phys[w.slot])
	case r.ResponseOutput:
		d := &s.responses.tickets[w.slot]
		if d.state == deliveryCommitted && d.disposition != 0 {
			for i := 0; i < int(d.count); i++ {
				s.releaseWitness(d, &d.witnesses[i], d.disposition != DeliveryNotSent)
			}
			s.finishDelivery(d, d.disposition)
		}
	case r.NotifyOutput:
		s.notify.dirty()
	}
}
func (s *pending) rateClearNotify(w workBinding) {
	if r.OutputKind(w.kind) != r.NotifyOutput || s.notify == nil {
		return
	}
	n := s.notify
	x := &n.records[w.slot]
	if x.serial != w.serial {
		return
	}
	open, pin := x.unfinished(), x.pinned()
	x.flags &^= notifyRateHeld
	if open && !x.unfinished() {
		n.open--
	}
	if pin && !x.pinned() {
		n.pins--
	}
}

func (e Engine) ReserveNotifyAccounted(now Tick, m policy.Metadata, raw []byte) (NotifyOffer, error) {
	if e.state == nil || e.state.rates == nil {
		return NotifyOffer{}, fail(Invalid)
	}
	v, err := e.ReserveNotify(now, m, raw)
	if err != nil {
		return NotifyOffer{}, err
	}
	l, _, err := e.state.rateLease(uint8(r.NotifyOutput), v.Lease.slot, v.Lease.serial)
	if err != nil {
		return NotifyOffer{}, err
	}
	return NotifyOffer{Offer{Grant{l}, v.Payload, v.Endpoint}, v.Lease}, nil
}
func (e Engine) DispatchNotifyOffer(now Tick, o NotifyOffer) error {
	s := e.state
	if s == nil {
		return fail(Invalid)
	}
	w, _, err := s.rateGrant(o.Grant())
	if err != nil {
		return err
	}
	if r.OutputKind(w.kind) != r.NotifyOutput || o.lease.owner != s || o.lease.serial != w.serial || o.lease.slot != w.slot {
		return fail(Reference)
	}
	return e.DispatchNotify(now, o.lease)
}

// These private primitives have no scheduling, timer, cooldown or send rights.
// M2.5 will own the sequence and authenticate every event before using its lease.
func (e Engine) admitWakeAccounted(now Tick, m policy.Metadata, raw []byte) (policy.PreparedWake, error) {
	s, err := e.begin(now)
	if err != nil {
		return policy.PreparedWake{}, err
	}
	if s.fault || s.rates == nil {
		return policy.PreparedWake{}, fail(Lifecycle)
	}
	scope, err := s.ratePre(m, len(raw))
	if err != nil {
		return policy.PreparedWake{}, err
	}
	w, err := s.plan.EvaluateWoL(m, raw)
	if err != nil {
		return policy.PreparedWake{}, fail(Denied)
	}
	p, err := s.plan.PrepareWoL(w)
	if err != nil {
		return policy.PreparedWake{}, fail(Denied)
	}
	ip, _ := scope.ClientIPv4()
	if _, err = s.rateSpend(r.Admission{Kind: r.WakeAdmission, Client: ip, Device: s.rateDevice(p.Device()), Units: 1}); err != nil {
		return policy.PreparedWake{}, err
	}
	return p, nil
}
func (s *pending) reserveWakeAccounted(w policy.PreparedWake, end Tick) (r.Lease, error) {
	if s == nil || s.rates == nil || s.fault || !s.plan.Owns(w.Device()) || w.Cost() != (policy.Cost{Datagrams: 1, Messages: 1, Bytes: 102}) {
		return r.Lease{}, fail(Denied)
	}
	l, a, err := s.rates.bank.Reserve(r.Tick(s.now), r.Output{Kind: r.WakeOutput, Device: s.rateDevice(w.Device())}, r.Tick(end))
	if err != nil {
		return r.Lease{}, s.rateError(err)
	}
	if a.Status != r.Ready {
		return r.Lease{}, fail(Denied)
	}
	return l, nil
}

// A revocation preflight authenticates BOTH links before any logical refund.
// The unhanded record can then only be revoked, never spent by cleanup.
func (s *pending) ratePreflightRevoke(kind uint8, slot int32, serial uint64) error {
	if s.rates == nil {
		return nil
	}
	_, i, err := s.rateLease(kind, slot, serial)
	if err != nil {
		return err
	}
	if i >= 0 && s.rates.bindings[i].flags&rateHanded != 0 {
		return s.rateFault()
	}
	return nil
}

// workUsed includes operational Notify borrows without a second Q bank. The
// structural Engine leaves this mirror zero; only its private Coordinator owns it.
func (s *pending) workUsed() int {
	n := s.work
	if s.rates != nil {
		n += s.rates.operationalNotify
	}
	return n
}

// wakeShortfall is the part of the protected Wake reserve not currently used
// by Wake itself: SSDP may never occupy it.
func (s *pending) wakeShortfall() int {
	used := 0
	if s.wake != nil {
		used = int(s.wake.credits)
	}
	return max(0, int(s.wakeReserve)-used)
}

// ssdpWorkFree is the native Q work SSDP (Search, Response, Notify) may still
// acquire. Wake acquires against the whole of Q; the reserve is never evicted
// from live SSDP work, it is only kept free.
func (s *pending) ssdpWorkFree() int {
	return max(0, s.params.SSDPQueue-s.workUsed()-s.wakeShortfall())
}
