package service

import (
	"math"
	"slices"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	r "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
)

// Coordinator is single-owner, not concurrency-safe. Copies share the same
// private Engine, Plan, ledger and registry. No Engine/Offer escapes this boundary.
// A transport serializes ingress, claims and completion attestations.
type Coordinator struct{ state *coordinator }
type coordinator struct {
	engine                  Engine
	records                 []sendRecord
	next                    uint64
	cursor, remaining, used int
	stopped                 bool
}

type sendRecord struct {
	native             workBinding
	grant              Grant
	wire               []byte // private borrowed native wire, or owned Notify wire until claim
	endpoint           policy.Endpoint
	id                 uint64
	responseOutcome    SendOutcome
	claimAt            Tick // full monotone Tick, within the existing record layout
	claimed, revoked   bool
	responseHasOutcome bool
	attemptEvidence    bool // resident evidence, not temporal authority or historical tombstone
}

// SendIntent is opaque identity, not bytes, endpoint or permission to send.
// Copies share one ClaimOnce. Retired IDs return ErrStale; no history is retained.
type SendIntent struct {
	owner  *coordinator
	serial uint64
	slot   int32
}

// Dispatch is an immutable transport association. Its private payload is the
// only external payload copy; Endpoint is derived from its still-borrowed registry
// entry. Copies cannot re-pair identity, payload, endpoint or deadline. M3 converts
// Payload to bytes in bounded synchronous TX scratch, never another Q payload pool.
type Dispatch struct {
	intent   SendIntent
	payload  string
	deadline Tick
}

func (d Dispatch) Intent() SendIntent { return d.intent }
func (d Dispatch) Payload() string    { return d.payload }
func (d Dispatch) Deadline() Tick     { return d.deadline }
func (d Dispatch) Endpoint() policy.Endpoint {
	if d.intent.owner == nil {
		return policy.Endpoint{}
	}
	x, err := d.intent.owner.ref(d.intent)
	if err != nil || !x.claimed {
		return policy.Endpoint{}
	}
	return x.endpoint
}

// ErrStale distinguishes a retired reference without historical fault detection.
// It never grants credit or permits reuse. Foreign/zero references are Reference.
var ErrStale = Error{Stale}

// NewCoordinator acquires a private accounted Engine from this immutable Plan.
func NewCoordinator(plan policy.Plan) (Coordinator, error) {
	e, err := NewAccounted(plan)
	if err != nil {
		return Coordinator{}, err
	}
	return Coordinator{&coordinator{engine: e, records: make([]sendRecord, e.state.params.SSDPQueue)}}, nil
}
func (c Coordinator) enter(now Tick) (*coordinator, error) {
	if c.state == nil {
		return nil, fail(Invalid)
	}
	advanced := now > c.state.engine.state.now
	if _, err := c.state.engine.begin(now); err != nil {
		return nil, err
	}
	if advanced {
		c.state.arm()
	}
	return c.state, nil
}
func (s *coordinator) arm() {
	if s.used > 0 {
		s.remaining = len(s.records)
	}
}

// vacant returns a free registry record. SSDP callers (wake false) may not
// take the protected Wake records: at most len(records)-wakeShortfall of them
// are SSDP-occupied, counted in the same bounded pass. Wake may use any.
func (s *coordinator) vacant(wake bool) (int, error) {
	if s.stopped || s.engine.state.fault {
		return -1, fail(Lifecycle)
	}
	if s.next == math.MaxUint64 || s.engine.state.seq > math.MaxUint64-3 {
		return -1, fail(Overflow)
	}
	// Native cleanup may have released Q before the registry cursor reached
	// the matching record. Reuse the authenticated retirement path, not a
	// second completion predicate. One bounded Q pass also releases completed
	// Notify mirrors before callers test shared work capacity.
	first, used, wakes := -1, 0, 0
	for i := range s.records {
		if s.records[i].id != 0 {
			s.retire(i)
		}
		if s.engine.state.fault {
			return -1, fail(Lifecycle)
		}
		if x := &s.records[i]; x.id == 0 {
			if first < 0 {
				first = i
			}
		} else {
			used++
			if r.OutputKind(x.native.kind) == r.WakeOutput {
				wakes++
			}
		}
	}
	if first >= 0 && (wake || used < len(s.records)-max(0, int(s.engine.state.wakeReserve)-wakes)) {
		return first, nil
	}
	return -1, fail(Full)
}
func (s *coordinator) bind(slot int, o Offer) (SendIntent, error) {
	w, _, err := s.engine.state.rateGrant(o.grant)
	if err != nil {
		return SendIntent{}, err
	}
	if r.OutputKind(w.kind) == r.NotifyOutput {
		// Payload() may have allocator-rounded cap. Normalize the sole retained
		// Notify copy to an exact backing; the temporary old copy dies on return.
		exact := make([]byte, len(o.wire))
		copy(exact, o.wire)
		o.wire = exact
	}
	// All failure checks precede POD publication. The authentic Offer is a local
	// variable only: callers cannot pair a Grant with substitute bytes/endpoints.
	s.next++
	s.records[slot] = sendRecord{native: w, grant: o.grant, wire: o.wire, endpoint: o.endpoint, id: s.next}
	s.used++
	s.arm()
	return SendIntent{s, s.next, int32(slot)}, nil
}
func (s *coordinator) ref(id SendIntent) (*sendRecord, error) {
	if id.owner != s || id.serial == 0 || id.slot < 0 || int(id.slot) >= len(s.records) {
		return nil, fail(Reference)
	}
	x := &s.records[id.slot]
	if x.id != id.serial {
		return nil, ErrStale
	}
	return x, nil
}

// authenticate checks the private native generation and both ledger links even
// after global fault. A legitimately retired certificate is reconciliation only.
func (s *coordinator) authenticate(x *sendRecord) error {
	p := s.engine.state
	if !p.rateNative(x.native) {
		return p.rateFault()
	}
	l, i, err := p.rateLease(x.native.kind, x.native.slot, x.native.serial)
	if err != nil {
		return err
	}
	if i >= 0 && l != x.grant.lease {
		return p.rateFault()
	}
	if r.OutputKind(x.native.kind) == r.WakeOutput {
		_, err = p.wakeGrantRef(x.native)
	}
	return err
}
func (s *coordinator) nativeDone(x *sendRecord) bool {
	p, w := s.engine.state, x.native
	if !p.rateNative(w) {
		if p.rates.bank.Owns(x.grant.lease) {
			p.rateFault()
			return false
		}
		return true
	} // cleanup/recycle only after native ownership released
	if err := s.authenticate(x); err != nil {
		return false
	}
	if p.ratePending(w.kind, w.slot) {
		return false
	}
	switch r.OutputKind(w.kind) {
	case r.SearchOutput:
		n := &p.phys[w.slot]
		return n.hasOutcome && !n.borrowed
	case r.ResponseOutput:
		return p.responses.tickets[w.slot].state == deliveryDone
	case r.NotifyOutput:
		n := &p.notify.records[w.slot]
		return !n.unfinished()
	case r.WakeOutput:
		n := &p.wake.records[w.slot]
		return n.attempt != w.serial || n.phase != wakeHanded
	}
	return false
}
func (s *coordinator) retire(slot int) {
	x := &s.records[slot]
	if x.id == 0 || !s.nativeDone(x) {
		return
	}
	if r.OutputKind(x.native.kind) == r.NotifyOutput {
		s.engine.state.rates.operationalNotify--
		p := s.engine.state
		if !p.fault && p.responses != nil && p.responses.used > 0 {
			p.cleanupCtl |= wakeNotice
		}
	}
	*x = sendRecord{}
	s.used--
}

func (c Coordinator) AdmitSearch(now Tick, m policy.Metadata, raw []byte) (Admission, error) {
	s, err := c.enter(now)
	if err != nil {
		return Admission{}, err
	}
	if s.stopped {
		return Admission{}, fail(Lifecycle)
	}
	a, err := s.engine.AdmitSearch(now, m, raw)
	s.arm()
	return a, err
}
func (c Coordinator) ObserveResponse(now Tick, m policy.Metadata, raw []byte) (ResponseAdmission, error) {
	s, err := c.enter(now)
	if err != nil {
		return ResponseAdmission{}, err
	}
	if s.stopped {
		return ResponseAdmission{}, fail(Lifecycle)
	}
	a, err := s.engine.ObserveResponse(now, m, raw)
	s.arm()
	return a, err
}
func (c Coordinator) AdmitWake(now Tick, m policy.Metadata, raw []byte) (WakeSequenceID, error) {
	s, err := c.enter(now)
	if err != nil {
		return WakeSequenceID{}, err
	}
	if s.stopped {
		return WakeSequenceID{}, fail(Lifecycle)
	}
	a, err := s.engine.AdmitWake(now, m, raw)
	s.arm()
	return a, err
}
func (c Coordinator) CancelSearch(now Tick, id SubscriberID) error {
	s, err := c.enter(now)
	if err != nil {
		return err
	}
	err = s.engine.Cancel(now, id)
	s.arm()
	return err
}
func (c Coordinator) CancelWake(now Tick, id WakeSequenceID) error {
	s, err := c.enter(now)
	if err != nil {
		return err
	}
	err = s.engine.CancelWake(now, id)
	s.arm()
	return err
}
func (c Coordinator) NextSearch(now Tick) (SendIntent, error) {
	s, err := c.enter(now)
	if err != nil {
		return SendIntent{}, err
	}
	i, err := s.vacant(false)
	if err != nil {
		return SendIntent{}, err
	}
	id, ok := s.engine.NextSearch()
	if !ok {
		return SendIntent{}, fail(Denied)
	}
	a, err := s.engine.SealSearch(now, id)
	if err != nil {
		return SendIntent{}, err
	}
	o, err := s.engine.SearchOffer(now, a)
	if err != nil {
		return SendIntent{}, err
	}
	return s.bind(i, o)
}

// NextResponse preserves the Engine's logical and physical P7-R decision. A
// restrictive physical capacity remains explicit and cannot create rate credit.
func (c Coordinator) NextResponse(now Tick, capacity policy.Cost) (SendIntent, error) {
	s, err := c.enter(now)
	if err != nil {
		return SendIntent{}, err
	}
	i, err := s.vacant(false)
	if err != nil {
		return SendIntent{}, err
	}
	d, err := s.engine.NextDelivery(now, capacity)
	if err != nil {
		return SendIntent{}, err
	}
	if err = s.engine.CommitDelivery(now, d); err != nil {
		return SendIntent{}, err
	}
	o, err := s.engine.DeliveryOffer(now, d)
	if err != nil {
		return SendIntent{}, err
	}
	return s.bind(i, o)
}
func (c Coordinator) NextWake(now Tick) (SendIntent, error) {
	s, err := c.enter(now)
	if err != nil {
		return SendIntent{}, err
	}
	i, err := s.vacant(true)
	if err != nil {
		if err == fail(Full) && s.engine.state.wake != nil {
			p := s.engine.state
			best := p.nextWakeSlot(now)
			if best >= 0 {
				p.wake.records[best].stop(wakeEndCapacity)
				p.wakeArm()
			}
		}
		return SendIntent{}, err
	}
	a, err := s.engine.NextWake(now)
	if err != nil {
		return SendIntent{}, err
	}
	if err = s.engine.HandoffWake(now, a); err != nil {
		return SendIntent{}, err
	}
	o, err := s.engine.WakeOffer(now, a)
	if err != nil {
		return SendIntent{}, err
	}
	return s.bind(i, o)
}

// Notify acquires the call-scoped authentic association privately. History is
// rechecked by DispatchNotify at ClaimOnce, not at an invented Accepted event.
func (c Coordinator) Notify(now Tick, m policy.Metadata, raw []byte) (SendIntent, error) {
	s, err := c.enter(now)
	if err != nil {
		return SendIntent{}, err
	}
	i, err := s.vacant(false)
	if err != nil {
		if err == fail(Full) {
			return SendIntent{}, s.notifyFull(m, raw)
		}
		return SendIntent{}, err
	}
	if s.engine.state.ssdpWorkFree() == 0 {
		return SendIntent{}, s.notifyFull(m, raw)
	}
	o, err := s.engine.ReserveNotifyAccounted(now, m, raw)
	if err != nil {
		return SendIntent{}, err
	}
	id, err := s.bind(i, o.Offer)
	if err != nil {
		return SendIntent{}, err
	}
	s.engine.state.rates.operationalNotify++
	return id, nil
}

// ClaimOnce privately freezes exact authorized bytes into an immutable Dispatch.
// It accepts no supplied payload/endpoint and exposes no mutable authoritative
// backing. No Started is synthesized; M3 must attempt before the exclusive end.
func (c Coordinator) ClaimOnce(now Tick, id SendIntent) (Dispatch, error) {
	s, err := c.enter(now)
	if err != nil {
		return Dispatch{}, err
	}
	x, err := s.ref(id)
	if err != nil {
		return Dispatch{}, err
	}
	if x.claimed || x.revoked || s.stopped || s.engine.state.fault {
		return Dispatch{}, fail(Lifecycle)
	}
	if err = s.authenticate(x); err != nil {
		return Dispatch{}, err
	}
	p, w := s.engine.state, x.native
	var o Offer
	switch r.OutputKind(w.kind) {
	case r.SearchOutput:
		o, err = s.engine.SearchOffer(now, SearchAttempt{AttemptID{key{p, w.serial, w.slot}}})
	case r.ResponseOutput:
		o, err = s.engine.DeliveryOffer(now, DeliveryCandidate{key{p, w.serial, w.slot}})
	case r.WakeOutput:
		o, err = s.engine.WakeOffer(now, WakeAttempt{key{p, w.serial, w.slot}})
	case r.NotifyOutput:
		n := &p.notify.records[w.slot]
		if len(x.wire) != int(n.key.bytes) || notifyDigest(x.wire) != n.key.digest || (!x.endpoint.Destination.Addr().Is4() || x.endpoint.Destination.Addr().As4() != n.key.recipient) || x.endpoint.Destination.Port() != n.key.port {
			return Dispatch{}, p.rateFault()
		}
		if n.phase != notifyReserved || now >= n.reserveEnd {
			err = fail(ExpiredTime)
		}
		o = Offer{x.grant, x.wire, x.endpoint}
	}
	if err != nil {
		return Dispatch{}, err
	}
	if o.grant != x.grant || o.endpoint != x.endpoint || !slices.Equal(o.wire, x.wire) {
		return Dispatch{}, p.rateFault()
	}
	if r.OutputKind(w.kind) == r.NotifyOutput {
		if err = s.engine.DispatchNotify(now, NotifyLease{p, w.serial, w.slot}); err != nil {
			s.arm()
			return Dispatch{}, err
		}
	}
	packet := Dispatch{intent: id, payload: string(x.wire), deadline: s.deadline(x.native)}
	x.claimAt = now
	x.claimed = true
	x.wire = nil
	return packet, nil
}

func (s *coordinator) event(id SendIntent) (*sendRecord, error) {
	x, err := s.ref(id)
	if err != nil {
		return nil, err
	}
	if !x.claimed {
		return nil, fail(Transition)
	}
	if err = s.authenticate(x); err != nil {
		return nil, err
	}
	return x, nil
}
func (c Coordinator) Started(now Tick, id SendIntent, actualAt Tick) error {
	s, err := c.enter(now)
	if err != nil {
		return err
	}
	x, err := s.event(id)
	if err != nil {
		return err
	}
	err = s.noteAttempt(x, now, actualAt)
	if err == nil {
		err = s.engine.ObserveAttemptStarted(now, x.grant, actualAt)
	}
	s.arm()
	s.retire(int(id.slot))
	return err
}
func (c Coordinator) Closure(now Tick, id SendIntent) error {
	s, err := c.enter(now)
	if err != nil {
		return err
	}
	x, err := s.event(id)
	if err != nil {
		return err
	}
	err = s.engine.ObserveAttemptClosure(now, x.grant)
	s.arm()
	s.retire(int(id.slot))
	return err
}

// Outcome never attests storage return. Response outcomes provide only physical
// accounting (Accepted is not correlation authority for a Response).
func (c Coordinator) Outcome(now Tick, id SendIntent, o SendOutcome) error {
	s, err := c.enter(now)
	if err != nil {
		return err
	}
	x, err := s.event(id)
	if err != nil {
		return err
	}
	if o.Kind == NotSent && x.attemptEvidence {
		err = s.engine.state.rateExpiredAttempt(x.native.kind, x.native.slot, x.native.serial)
	} else {
		if o.AttemptKnown && o.Kind != NotSent && o.Kind >= Accepted && o.Kind <= Indeterminate {
			err = s.noteAttempt(x, now, o.AttemptAt)
		}
		if err == nil {
			err = s.outcome(now, x, o)
		}
	}
	s.arm()
	s.retire(int(id.slot))
	return err
}
func (s *coordinator) outcome(now Tick, x *sendRecord, o SendOutcome) error {
	p, w := s.engine.state, x.native
	switch r.OutputKind(w.kind) {
	case r.SearchOutput:
		return s.engine.ObserveOutcome(now, AttemptID{key{p, w.serial, w.slot}}, o)
	case r.NotifyOutput:
		return s.engine.ObserveNotifyOutcome(now, NotifyLease{p, w.serial, w.slot}, o)
	case r.WakeOutput:
		return s.engine.ObserveWakeOutcome(now, WakeAttempt{key{p, w.serial, w.slot}}, o)
	case r.ResponseOutput:
		d := &p.responses.tickets[w.slot]
		if !validOutcome(&physical{dispatch: d.dispatchTick()}, now, o) {
			return fail(Invalid)
		}
		if x.responseHasOutcome {
			if x.responseOutcome == o {
				return nil
			}
			if o.AttemptKnown {
				return p.rateExpiredAttempt(w.kind, w.slot, w.serial)
			}
			return p.rateFault()
		}
		if o.AttemptKnown {
			if err := s.engine.ObserveAttemptStarted(now, x.grant, o.AttemptAt); err != nil {
				return err
			}
		}
		disposition, f := DeliveryUncertain, r.Uncertain
		switch o.Kind {
		case Accepted, FailedSend:
			disposition, f = DeliveryAttempted, r.Spent
		case NotSent:
			disposition, f = DeliveryNotSent, r.NotSent
		}
		if d.disposition != 0 && d.disposition != disposition {
			return p.rateFault()
		}
		// No Returned fact here. Ownership remains borrowed until explicit return.
		if err := p.rateApply(w.kind, w.slot, w.serial, f); err != nil {
			return err
		}
		d.disposition = disposition
		x.responseOutcome = o
		x.responseHasOutcome = true
		p.rateAfterFacts(w)
	}
	return nil
}
func (c Coordinator) Returned(now Tick, id SendIntent) error {
	s, err := c.enter(now)
	if err != nil {
		return err
	}
	x, err := s.event(id)
	if err != nil {
		return err
	}
	err = s.returned(now, x)
	s.arm()
	s.retire(int(id.slot))
	return err
}
func (s *coordinator) returned(now Tick, x *sendRecord) error {
	p, w := s.engine.state, x.native
	switch r.OutputKind(w.kind) {
	case r.SearchOutput:
		return s.engine.ReturnTX(now, AttemptID{key{p, w.serial, w.slot}})
	case r.NotifyOutput:
		return s.engine.ReturnNotifyTX(now, NotifyLease{p, w.serial, w.slot})
	case r.WakeOutput:
		return s.engine.ReturnWakeTX(now, WakeAttempt{key{p, w.serial, w.slot}})
	case r.ResponseOutput:
		d := &p.responses.tickets[w.slot]
		if err := p.rateApply(w.kind, w.slot, w.serial, r.Returned); err != nil {
			return err
		}
		if d.disposition != 0 {
			return s.engine.ResolveDelivery(now, DeliveryCandidate{key{p, w.serial, w.slot}}, d.disposition)
		}
	}
	return nil
}

// Teardown is a transport attestation of final no-future-attempt and return, not
// administrative cancellation. A missing outcome stays conservatively uncertain.
func (c Coordinator) Teardown(now Tick, id SendIntent) error {
	s, err := c.enter(now)
	if err != nil {
		return err
	}
	x, err := s.event(id)
	if err != nil {
		return err
	}
	err = s.teardown(now, x)
	s.arm()
	s.retire(int(id.slot))
	return err
}
func (s *coordinator) teardown(now Tick, x *sendRecord) error {
	p, w := s.engine.state, x.native
	switch r.OutputKind(w.kind) {
	case r.SearchOutput:
		return s.engine.Teardown(now, AttemptID{key{p, w.serial, w.slot}})
	case r.NotifyOutput:
		return s.engine.TeardownNotify(now, NotifyLease{p, w.serial, w.slot})
	case r.WakeOutput:
		return s.engine.TeardownWake(now, WakeAttempt{key{p, w.serial, w.slot}})
	case r.ResponseOutput:
		d := &p.responses.tickets[w.slot]
		if err := s.engine.ObserveAttemptClosure(now, x.grant); err != nil {
			return err
		}
		result := d.disposition
		if result == 0 {
			result = DeliveryUncertain
		}
		return s.engine.ResolveDelivery(now, DeliveryCandidate{key{p, w.serial, w.slot}}, result)
	}
	return fail(Invalid)
}

// revoke revokes the private unclaimed association first. The coordinator can
// prove it never exposed a dispatch buffer: NotSent is not a guessed TX outcome.
func (s *coordinator) revoke(now Tick, x *sendRecord) error {
	x.revoked = true
	if err := s.authenticate(x); err != nil {
		return err
	}
	p, w := s.engine.state, x.native
	if r.OutputKind(w.kind) == r.NotifyOutput {
		return s.engine.CancelNotify(now, NotifyLease{p, w.serial, w.slot})
	}
	if err := s.outcome(now, x, SendOutcome{Kind: NotSent}); err != nil {
		return err
	}
	return s.returned(now, x)
}
func (c Coordinator) CancelIntent(now Tick, id SendIntent) error {
	s, err := c.enter(now)
	if err != nil {
		return err
	}
	x, err := s.ref(id)
	if err != nil {
		return err
	}
	if x.claimed {
		return fail(Transition)
	}
	err = s.revoke(now, x)
	s.arm()
	s.retire(int(id.slot))
	return err
}

// Shutdown revokes future authority and cancels native requests. It does NOT
// pretend a claimed buffer was returned, fence it, or invent an outcome.
// It visits at most P+L+Q records, invoking existing bounded event hooks;
// external reconciliation remains mandatory.
func (c Coordinator) Shutdown(now Tick) error {
	s, err := c.enter(now)
	if err != nil {
		return err
	}
	s.stopped = true
	p := s.engine.state
	for i := range p.subs {
		if p.subs[i].id != 0 {
			if err = s.engine.Cancel(now, SubscriberID{key{p, p.subs[i].id, int32(i)}}); err != nil {
				return err
			}
		}
	}
	if p.wake != nil {
		for i := range p.wake.records {
			if p.wake.records[i].id != 0 {
				if err = s.engine.CancelWake(now, WakeSequenceID{key{p, p.wake.records[i].id, int32(i)}}); err != nil {
					return err
				}
			}
		}
	}
	for i := range s.records {
		x := &s.records[i]
		if x.id != 0 && !x.claimed {
			if err = s.revoke(now, x); err != nil {
				return err
			}
			s.retire(i)
		}
	}
	s.arm()
	return nil
}

// Advance spends at most31 Engine primitives and one bounded registry event. Its cursor
// persists across events. Native invalidation hooks can cost O(R log R); this
// public reconciliation cost is separate from O(1) Engine cleanup primitives.
// Pins do not rearm the registry without a new fact/time or completed Engine sweep.
func (c Coordinator) Advance(now Tick) (Progress, error) {
	if c.state == nil {
		return Progress{}, fail(Invalid)
	}
	s := c.state
	if now > s.engine.state.now {
		s.arm()
	}
	wasRunnable := s.engine.state.progress(0).Runnable
	progress, err := s.engine.advanceBudget(now, CleanupQuantum-1)
	if err != nil {
		return Progress{}, err
	}
	if wasRunnable && !progress.Runnable {
		s.arm()
	}
	if s.remaining > 0 {
		i := s.cursor
		s.cursor = (i + 1) % len(s.records)
		s.remaining--
		progress.Steps++
		x := &s.records[i]
		if x.id != 0 {
			if !s.nativeDone(x) && !x.claimed {
				if err = s.authenticate(x); err != nil {
					return progress, err
				}
				// Native logical liveness may have changed during cleanup. Never renew it.
				p, w := s.engine.state, x.native
				end := s.deadline(w)
				invalid := false
				switch r.OutputKind(w.kind) {
				case r.SearchOutput:
					invalid = terminal(p.phys[w.slot].state)
				case r.WakeOutput:
					invalid = p.wake.records[w.slot].flags&wakeStop != 0
				}
				if invalid || s.stopped || p.fault || now >= end {
					if err = s.revoke(now, x); err != nil {
						return progress, err
					}
				}
			}
			s.retire(i)
		}
	}
	progress = s.engine.state.progress(progress.Steps)
	progress.Runnable = progress.Runnable || s.remaining > 0
	return progress, nil
}

// Faulted reports the global fail-closed fault. It is a read-only observation:
// it grants no authority, clears nothing and reads no Tick. A runtime uses it
// to stop operational traffic and exit; a faulted Coordinator is never reused.
// WakeTerminations returns the bounded Wake sequence termination counters.
func (c Coordinator) WakeTerminations() WakeTerminations {
	if c.state == nil {
		return WakeTerminations{}
	}
	return c.state.engine.WakeTerminations()
}

func (c Coordinator) Faulted() bool {
	return c.state != nil && c.state.engine.state != nil && c.state.engine.state.fault
}

func (c Coordinator) Wake() (WakeView, error) {
	if c.state == nil {
		return WakeView{}, fail(Invalid)
	}
	v, err := c.state.engine.Wake()
	v.Progress.Runnable = v.Progress.Runnable || c.state.remaining > 0
	return v, err
}

// CoordinatorResources separates the new registry backing from the existing
// external payload/descriptor allowance, conservatively retaining those terms.
// Registry/root capacity is bounded by32768 B, with no second Plan/Bank copy.
type CoordinatorResources struct {
	Engine                                                                                     ResourceAccounting
	RegistryCapacity, RegistryUsed, NotifyCredits, WorkCredits                                 int
	RegistryBytes, AllocatedRegistry, PayloadBytes, RetainedUpper, ResidentUpper, ScratchUpper int
}

const CoordinatorResidentAllowance = 32768
const CoordinatorScratchAllowance = 4096

func (c Coordinator) Resources() (CoordinatorResources, error) {
	if c.state == nil {
		return CoordinatorResources{}, fail(Invalid)
	}
	s := c.state
	v, err := s.engine.Resources()
	if err != nil {
		return CoordinatorResources{}, err
	}
	// Layout ceilings are verified on both toolchains. No dynamic payload copying
	// is done here; Notify wire is covered by the existing Q*max(B,102) term.
	registry := 128 + len(s.records)*224
	resident, err := byteTerms([2]int{1, v.Capacity.ScopedResident}, [2]int{1, registry})
	if err != nil {
		return CoordinatorResources{}, err
	}
	payload := 0
	for i := range s.records {
		if r.OutputKind(s.records[i].native.kind) == r.NotifyOutput {
			payload += cap(s.records[i].wire)
		}
	}
	allocated := 72 + 208*cap(s.records)
	return CoordinatorResources{Engine: v, RegistryCapacity: len(s.records), RegistryUsed: s.used, NotifyCredits: s.engine.state.rates.operationalNotify, WorkCredits: s.engine.state.workUsed(), RegistryBytes: registry, AllocatedRegistry: allocated, PayloadBytes: payload, RetainedUpper: v.Usage.RetainedUpper + allocated + payload, ResidentUpper: resident, ScratchUpper: v.Capacity.ScratchUpper + CoordinatorScratchAllowance}, nil
}

func (s *coordinator) deadline(w workBinding) Tick {
	p := s.engine.state
	switch r.OutputKind(w.kind) {
	case r.SearchOutput:
		return p.phys[w.slot].deadline
	case r.ResponseOutput:
		return p.responses.tickets[w.slot].end
	case r.NotifyOutput:
		return p.notify.records[w.slot].reserveEnd
	case r.WakeOutput:
		return p.wake.records[w.slot].end
	}
	return 0
}

// Operational capacity denial still pays the existing ingress gates, but never
// publishes an artificial cache record/lease solely to roll it back.
func (s *coordinator) notifyFull(m policy.Metadata, raw []byte) error {
	p := s.engine.state
	scope, err := p.ratePre(m, len(raw))
	if err != nil {
		return err
	}
	if _, _, _, err = p.notifyPrepare(m, raw); err != nil {
		return err
	}
	if _, err = p.rateSemantic(scope, r.NotifyAdmission, 1); err != nil {
		return err
	}
	return fail(Full)
}

// A real attempt can be financially settled before the native outcome is known.
// Keep that evidence until registry retirement even if the Bank already retired
// its lease. It must not be forgotten by a subsequent native NotSent resolver.
// This flag confers no temporal authority and cannot extend any deadline.
func (s *coordinator) noteAttempt(x *sendRecord, now, at Tick) error {
	p := s.engine.state
	if at >= 0 && at <= now && at < x.claimAt {
		// Authentic attempted evidence is retained financially, not promoted
		// to valid time. In particular it cannot enable a later NotSent refund.
		x.attemptEvidence = true
		return p.rateExpiredAttempt(x.native.kind, x.native.slot, x.native.serial)
	}
	dispatch := p.rateDispatch(x.native)
	if r.OutputKind(x.native.kind) == r.WakeOutput {
		dispatch = p.wake.records[x.native.slot].dispatch
	}
	if at >= 0 && at >= dispatch && at <= now {
		x.attemptEvidence = true
	}
	return nil
}
