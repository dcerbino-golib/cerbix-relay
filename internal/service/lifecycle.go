package service

import (
	r "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"math"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
)

type Outcome uint8

const (
	Accepted Outcome = iota + 1
	FailedSend
	Indeterminate
	NotSent
)

type SendOutcome struct {
	AttemptAt    Tick
	Kind         Outcome
	AttemptKnown bool
}

// SearchAttempt is an abstract lifecycle record, NOT a SendIntent or permission
// to transmit. A future final admission/egress gate must precede real dispatch.
type SearchAttempt struct{ id AttemptID }

func (a SearchAttempt) ID() AttemptID { return a.id }
func (a SearchAttempt) Payload() []byte {
	s := a.id.key.owner
	if s == nil {
		return nil
	}
	p, _ := s.physRef(a.id.key, true)
	if p == nil || !p.borrowed {
		return nil
	}
	out := make([]byte, len(p.wire))
	copy(out, p.wire)
	return out
}

func (a SearchAttempt) Endpoint() policy.Endpoint {
	s := a.id.key.owner
	if s == nil {
		return policy.Endpoint{}
	}
	p, _ := s.physRef(a.id.key, true)
	if p == nil || !p.borrowed {
		return policy.Endpoint{}
	}
	return p.endpoint
}

// NextSearch reports the oldest useful Reserved search, without sealing it.
func (e Engine) NextSearch() (PhysicalID, bool) {
	s := e.state
	if s == nil || s.fault {
		return PhysicalID{}, false
	}
	best := -1
	for i := range s.phys {
		p := &s.phys[i]
		if p.id != 0 && p.state == Reserved && s.now < p.deadline && s.anyLive(p) && (best < 0 || p.order < s.phys[best].order) {
			best = i
		}
	}
	if best < 0 {
		return PhysicalID{}, false
	}
	return PhysicalID{key{s, s.phys[best].id, int32(best)}}, true
}

// SealSearch records the caller's abstract dispatch event after sealing
// membership. It does not create sockets, workers, timers or runtime send rights.
func (e Engine) SealSearch(now Tick, id PhysicalID) (SearchAttempt, error) {
	s, err := e.begin(now)
	if err != nil {
		return SearchAttempt{}, err
	}
	if s.fault {
		return SearchAttempt{}, fail(Lifecycle)
	}
	p, err := s.physRef(id.key, false)
	if err != nil || p == nil {
		return SearchAttempt{}, fail(Reference)
	}
	if p.state != Reserved {
		return SearchAttempt{}, fail(Transition)
	}
	if now >= p.deadline {
		p.state = Expired
		s.queued--
		s.dirty()
		return SearchAttempt{}, fail(ExpiredTime)
	}
	first, ok := e.NextSearch()
	if ok && first != id {
		return SearchAttempt{}, fail(NotFirst)
	}
	if s.next == math.MaxUint64 {
		return SearchAttempt{}, fail(Overflow)
	}
	deadline := Tick(0)
	for i := p.head; i >= 0; i = s.edges[i].physNext {
		x := &s.edges[i]
		if !s.liveEdge(i) {
			continue
		}
		mx, _ := x.proof.MXSeconds()
		delay := int64(mx) * 1000000000
		if int64(now) > math.MaxInt64-delay || now+Tick(delay) >= s.subs[x.sub].end {
			x.disabled = true
			continue
		}
		if s.subs[x.sub].end > deadline {
			deadline = s.subs[x.sub].end
		}
	}
	if deadline == 0 {
		p.state = Cancelled
		s.queued--
		if now >= p.deadline {
			p.state = Expired
		}
		s.dirty()
		return SearchAttempt{}, fail(ExpiredTime)
	}
	g, err := s.rateReserve(uint8(r.SearchOutput), id.key.slot, s.next+1, r.Output{Kind: r.SearchOutput}, deadline)
	if err != nil {
		return SearchAttempt{}, err
	}
	if s.rates != nil {
		i := s.rates.bank.Index(g.lease)
		p.free = int32(i)
		if err = s.rateApplyIndex(g.lease, i, r.Handoff); err != nil {
			return SearchAttempt{}, err
		}
	}
	s.next++
	p.attempt, p.dispatchSeq, p.dispatch = s.next, s.seq, now
	p.deadline = deadline // fixed ack deadline = max expiry at seal
	p.state, p.borrowed = Dispatched, true
	s.queued--
	s.tx++
	s.unresolved++
	s.dirty()
	return SearchAttempt{AttemptID{key{s, p.attempt, id.key.slot}}}, nil
}

func validOutcome(p *physical, now Tick, o SendOutcome) bool {
	if o.Kind < Accepted || o.Kind > NotSent {
		return false
	}
	if o.Kind == NotSent {
		return !o.AttemptKnown && o.AttemptAt == 0
	}
	if o.AttemptKnown {
		return o.AttemptAt >= p.dispatch && o.AttemptAt <= now
	}
	return o.Kind == Indeterminate && o.AttemptAt == 0
}

func (s *pending) outcome(slot int32, p *physical, now Tick, o SendOutcome) error {
	if !validOutcome(p, now, o) {
		return fail(Invalid)
	}
	if p.hasOutcome {
		if p.outcome == o {
			return nil
		}
		if s.rates != nil && p.outcome.Kind == NotSent && o.AttemptKnown {
			return s.rateAttemptContradiction(uint8(r.SearchOutput), slot, p.attempt)
		}
		s.fault = true
		s.dirty()
		return fail(Lifecycle)
	}
	if err := s.rateOutcome(uint8(r.SearchOutput), slot, p.attempt, o); err != nil {
		return err
	}
	p.state = s.effective(p)
	p.hasOutcome, p.outcome = true, o
	s.unresolved--
	s.dirty()
	if o.Kind != NotSent && s.attempted != math.MaxUint64 {
		s.attempted++ // conservative for an indeterminate possible attempt
	}
	if !terminal(p.state) {
		if o.Kind == Accepted {
			p.state = Active
		} else {
			p.state = Failed
		}
	}
	s.responsePhysicalChanged(slot, p.id)
	s.releaseWork(slot, p)
	return nil
}

func (s *pending) releaseWork(slot int32, p *physical) {
	if s.ratePending(uint8(r.SearchOutput), slot) {
		return
	}
	if p.credit && !p.borrowed && (p.hasOutcome || (p.attempt == 0 && terminal(p.state))) {
		p.credit = false
		s.work--
		s.wireBytes -= cap(p.wire)
		p.wire = nil
	}
}

// ObserveOutcome never infers delivery from Accepted. Unknown retired attempt IDs
// are harmless no-ops; foreign/zero IDs are rejected. Duplicates are idempotent.
func (e Engine) ObserveOutcome(now Tick, id AttemptID, o SendOutcome) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	p, err := s.physRef(id.key, true)
	if err != nil || p == nil {
		return err
	}
	return s.outcome(id.key.slot, p, now, o)
}

// ReturnTX confirms that no borrower uses the TX storage. It alone does NOT
// supply an outcome or refund an attempted send. Credit waits for both facts.
func (e Engine) ReturnTX(now Tick, id AttemptID) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	p, err := s.physRef(id.key, true)
	if err != nil || p == nil {
		return err
	}
	if p.borrowed {
		if err = s.rateApply(uint8(r.SearchOutput), id.key.slot, p.attempt, r.Returned); err != nil {
			return err
		}
		p.borrowed = false
		s.tx--
		s.dirty()
	}
	s.releaseWork(id.key.slot, p)
	return nil
}

// Teardown confirms final TX ownership return. If no outcome was received, it
// records Indeterminate conservatively; it never invents NotSent or Accepted.
func (e Engine) Teardown(now Tick, id AttemptID) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	p, err := s.physRef(id.key, true)
	if err != nil || p == nil {
		return err
	}
	var facts r.Fact = r.Returned | r.NoFutureAttempt
	if !p.hasOutcome {
		facts |= r.Uncertain
	}
	if err = s.rateApply(uint8(r.SearchOutput), id.key.slot, p.attempt, facts); err != nil {
		return err
	}
	if !p.hasOutcome {
		if err := s.outcome(id.key.slot, p, now, SendOutcome{Kind: Indeterminate}); err != nil {
			return err
		}
	}
	if p.borrowed {
		p.borrowed = false
		s.tx--
		s.dirty()
	}
	s.releaseWork(id.key.slot, p)
	return nil
}

func (e Engine) Cancel(now Tick, id SubscriberID) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	r, err := s.subRef(id)
	if err != nil || r == nil {
		return err
	}
	if !terminal(r.state) {
		r.state = Cancelled
		s.responseSubscriberChanged(id.key.slot, r.id)
		s.dirty()
	}
	return nil
}
