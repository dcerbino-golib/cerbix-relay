// Package service contains pure, single-owner lifecycle components. It performs
// no I/O. Coordinator claims bind authorized work to a future transport attempt.
package service

import (
	"math"
	"net/netip"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
)

// Tick is caller-injected process-local monotonic nanoseconds. Zero is valid.
type Tick int64

type Code uint8

const (
	Invalid Code = iota + 1
	Clock
	Overflow
	Denied
	Full
	Reference
	Transition
	NotFirst
	ExpiredTime
	Lifecycle
	Stale
	ParseDenied
	SemanticDenied
	PolicyDenied
	CorrelationDenied
	RateDenied
	EgressDenied
	MetadataDenied
)

// Error contains no input identifiers, payload, addresses or wrapped errors.
type Error struct{ Code Code }

func (e Error) Error() string {
	names := [...]string{"unknown", "invalid", "clock", "overflow", "denied", "full", "reference", "transition", "order", "expired", "lifecycle", "stale", "parse", "semantic", "policy", "correlation", "rate-limit", "egress", "metadata"}
	if e.Code < Invalid || e.Code > MetadataDenied {
		return "pending: unknown"
	}
	return "pending: " + names[e.Code]
}
func fail(c Code) error { return Error{c} }

type State uint8

const (
	Reserved State = iota + 1
	Dispatched
	Active
	Failed
	Cancelled
	Expired
)

func terminal(s State) bool { return s >= Failed }

type key struct {
	owner  *pending
	serial uint64
	slot   int32
}

type SubscriberID struct{ key key }
type PhysicalID struct{ key key }
type AttemptID struct{ key key }

// Engine copies share a single owner; concurrent calls are forbidden. Plan and
// proofs are immutable, but all runtime state is owned by this engine alone.
type Engine struct{ state *pending }

type subscriber struct {
	id                              uint64
	client                          netip.AddrPort
	ingress                         policy.IngressRef
	created, end                    Tick
	head, count                     int32
	free                            int32
	state                           State
	responseRefs                    int32
	responseReserved, responseSpent responseCost
}

type physical struct {
	id, attempt, order, dispatchSeq uint64
	dispatch, deadline              Tick
	endpoint                        policy.Endpoint
	wire                            []byte
	outcome                         SendOutcome
	head, count, free               int32
	state                           State
	credit, borrowed, hasOutcome    bool
}

// Link storage plus proof must fit the approved combined 32+32 byte allowance.
type membership struct {
	proof              policy.CorrelationProof
	sub, phys          int32
	subNext, subPrev   int32
	physNext, physPrev int32
	disabled           bool
}

type pending struct {
	rates                         *rateState
	notify                        *notifyState
	cleanupCtl                    uint8
	legacyTurn                    bool
	wakeReserve                   uint8 // Q work/registry/lease slots protected for Wake
	fullAllowance                 bool  // test reference only: no fixed-point stop
	wake                          *wakeState
	responses                     *responseState
	plan                          policy.Plan
	params                        policy.CorrelationParameters
	subs                          []subscriber
	phys                          []physical
	edges                         []membership
	freeSub, freePhys, freeEdge   int32
	subsUsed, physUsed, edgesUsed int
	work, tx                      int
	unresolved                    int
	queued                        int
	wireBytes                     int
	now                           Tick
	next, seq, attempted          uint64
	fault                         bool
	phase                         uint8
	cursor                        int
	sweep                         int
	capacityCharge                int
	// epoch counts every state change that may enable further cleanup: each
	// public operation (begin), each dirty() and each mutating cleanup
	// primitive. A cleanup ring stays dormant while it has completed one full
	// pass without any change (fixed point) and epoch is unchanged since.
	epoch      uint64
	legacyMark uint64
	legacyCalm int
	wakeEnds   [wakeEnds]uint64 // WakeTerminations, by wakeEnd* reason
}

func mul(a, b int) (int, bool) {
	if a < 0 || b < 0 || (b != 0 && a > math.MaxInt/b) {
		return 0, false
	}
	return a * b, true
}
func add(a, b int) (int, bool) {
	if a < 0 || b < 0 || a > math.MaxInt-b {
		return 0, false
	}
	return a + b, true
}

// New acquires limits only from this Plan. No independent config or assessment
// can be combined with it. An inert Plan produces an engine with no traffic.
func New(plan policy.Plan) (Engine, error) {
	p, err := plan.CorrelationParameters()
	if err != nil {
		return Engine{}, fail(Invalid)
	}
	j, ok := mul(p.PendingTotal, p.Devices)
	if !ok {
		return Engine{}, fail(Overflow)
	}
	// Approved structural charges, not sizeof/RSS or the final C.4 budget.
	charge := 0
	indices, ok := mul(p.PendingTotal, 2)
	if !ok {
		return Engine{}, fail(Overflow)
	}
	indices, ok = add(indices, p.Devices)
	if !ok {
		return Engine{}, fail(Overflow)
	}
	for _, term := range [][2]int{{p.PendingTotal, 256 * 3}, {j, 64}, {p.SSDPQueue, p.DatagramBytes}, {indices, 256}} {
		n, good := mul(term[0], term[1])
		if !good {
			return Engine{}, fail(Overflow)
		}
		charge, good = add(charge, n)
		if !good {
			return Engine{}, fail(Overflow)
		}
	}
	s := &pending{plan: plan, params: p, freeSub: 0, freePhys: 0, freeEdge: -1, capacityCharge: charge}
	if w, err := plan.WakeParameters(); err == nil && w.Enabled {
		// One protected Q slot per concurrently admissible Wake sequence (each
		// holds at most one frame credit, registry record and lease at a
		// time). SSDP always keeps at least one slot; configuration validation
		// rejects an SSDP+WoL plan whose ssdp_queue cannot cover both.
		s.wakeReserve = uint8(max(0, min(w.Queue, p.Devices, p.SSDPQueue-1)))
	}
	s.subs = make([]subscriber, p.PendingTotal)
	s.phys = make([]physical, p.PendingTotal)
	s.edges = make([]membership, j)
	for i := range s.subs {
		s.subs[i].free = int32(i + 1)
		s.phys[i].free = int32(i + 1)
	}
	s.subs[len(s.subs)-1].free = -1
	s.phys[len(s.phys)-1].free = -1
	if j > 0 {
		s.freeEdge = 0
		for i := range s.edges {
			s.edges[i] = membership{sub: -1, subNext: int32(i + 1)}
		}
		s.edges[j-1].subNext = -1
	}
	return Engine{s}, nil
}

// begin enters every public operation except Advance. Any such operation may
// mutate state that cleanup reads, so it conservatively ends every fixed point.
func (e Engine) begin(now Tick) (*pending, error) {
	s, err := e.observe(now)
	if err == nil {
		s.epoch++
	}
	return s, err
}

// observe validates and applies the clock. Advance uses it directly: moving the
// clock changes cleanup state only by reaching a deadline, which calls dirty.
func (e Engine) observe(now Tick) (*pending, error) {
	s := e.state
	if s == nil {
		return nil, fail(Invalid)
	}
	if now < 0 || now < s.now {
		return nil, fail(Clock)
	}
	if s.seq == math.MaxUint64 {
		return nil, fail(Overflow)
	}
	if now > s.now {
		// Structural changes arm cleanup explicitly when they happen. Clock
		// movement can only change state when it reaches a live deadline, so
		// it re-arms the capacity rings only then (as wakeClock does for WoL).
		if s.hasResidents() && s.deadlineReached(now) {
			s.dirty()
		}
		if n := s.notify; n != nil && n.used > 0 && n.deadlineReached(s.now, now) {
			n.dirty()
		}
	}
	s.wakeClock(now)
	s.now = now
	s.seq++
	return s, nil
}

// deadlineReached reports whether moving the clock from s.now to now reaches
// any deadline that legacy or Response cleanup compares against the clock:
// subscriber ends, physical deadlines (which also bound edges and every
// association end), per-batch association minima and delivery ticket ends.
// It is O(P+P+R+Q) comparisons without allocation and is conservative: a
// stale or terminal record can only cause an extra sweep, never a missed one.
func (s *pending) deadlineReached(now Tick) bool {
	reached := func(d Tick) bool { return d > s.now && d <= now }
	for i := range s.subs {
		if r := &s.subs[i]; r.id != 0 && reached(r.end) {
			return true
		}
	}
	for i := range s.phys {
		if r := &s.phys[i]; r.id != 0 && reached(r.deadline) {
			return true
		}
	}
	if r := s.responses; r != nil {
		for i := range r.batches {
			if b := &r.batches[i]; b.id != 0 && reached(b.nextDeadline) {
				return true
			}
		}
		for i := range r.tickets {
			if d := &r.tickets[i]; d.id != 0 && reached(d.end) {
				return true
			}
		}
	}
	return false
}

// Existing sweeps are still drained after the last resident disappears. Clock
// movement alone need not start a new sweep of empty, already reclaimed slabs.
func (s *pending) hasResidents() bool {
	return s.subsUsed != 0 || s.physUsed != 0 || s.edgesUsed != 0 ||
		s.legacyWork() != 0 || s.tx != 0 || s.unresolved != 0 ||
		(s.responses != nil && (s.responses.used != 0 || s.responses.borrowed != 0 || s.responses.jobs != 0))
}

func (s *pending) subRef(id SubscriberID) (*subscriber, error) {
	k := id.key
	if k.owner != s || k.serial == 0 || k.slot < 0 || int(k.slot) >= len(s.subs) {
		return nil, fail(Reference)
	}
	r := &s.subs[k.slot]
	if r.id != k.serial {
		return nil, nil
	}
	return r, nil
}
func (s *pending) physRef(k key, attempt bool) (*physical, error) {
	if k.owner != s || k.serial == 0 || k.slot < 0 || int(k.slot) >= len(s.phys) {
		return nil, fail(Reference)
	}
	r := &s.phys[k.slot]
	v := r.id
	if attempt {
		v = r.attempt
	}
	if r.id == 0 || v != k.serial {
		return nil, nil
	}
	return r, nil
}
func (s *pending) liveSub(i int32) bool {
	r := &s.subs[i]
	return !s.fault && r.id != 0 && !terminal(r.state) && s.now < r.end
}
func (s *pending) liveEdge(i int32) bool {
	r := &s.edges[i]
	return r.sub >= 0 && !r.disabled && s.liveSub(r.sub)
}
func (s *pending) anyLive(r *physical) bool {
	for i := r.head; i >= 0; i = s.edges[i].physNext {
		if s.liveEdge(i) {
			return true
		}
	}
	return false
}
func (s *pending) effective(r *physical) State {
	if terminal(r.state) {
		return r.state
	}
	if s.fault {
		return Cancelled
	}
	if s.now >= r.deadline {
		return Expired
	}
	if !s.anyLive(r) {
		return Cancelled
	}
	return r.state
}

type MembershipView struct {
	Proof    policy.CorrelationProof
	Physical PhysicalID
}
type SubscriberView struct {
	State        State
	Client       netip.AddrPort
	Ingress      policy.IngressRef
	Created, End Tick
	Memberships  []MembershipView
}
type PhysicalView struct {
	State                 State
	Deadline, Dispatch    Tick
	DispatchSequence      uint64
	Members               int
	TXOwned, WorkReserved bool
}

// Views observe the last injected Tick; Advance or another event observes time.
// They are diagnostic snapshots, never response eligibility or send authority.
func (e Engine) Subscriber(id SubscriberID) (SubscriberView, bool) {
	s := e.state
	if s == nil {
		return SubscriberView{}, false
	}
	r, err := s.subRef(id)
	if err != nil || r == nil {
		return SubscriberView{}, false
	}
	v := SubscriberView{State: r.state, Client: r.client, Ingress: r.ingress, Created: r.created, End: r.end}
	if !terminal(v.State) && (s.fault || s.now >= r.end) {
		v.State = Cancelled
		if s.now >= r.end {
			v.State = Expired
		}
	}
	for i := r.head; i >= 0; i = s.edges[i].subNext {
		x := s.edges[i]
		p := &s.phys[x.phys]
		if s.liveEdge(i) && !terminal(s.effective(p)) {
			v.Memberships = append(v.Memberships, MembershipView{x.proof, PhysicalID{key{s, p.id, x.phys}}})
		}
	}
	return v, true
}
func (e Engine) Physical(id PhysicalID) (PhysicalView, bool) {
	s := e.state
	if s == nil {
		return PhysicalView{}, false
	}
	r, err := s.physRef(id.key, false)
	if err != nil || r == nil {
		return PhysicalView{}, false
	}
	return PhysicalView{s.effective(r), r.deadline, r.dispatch, r.dispatchSeq, int(r.count), r.borrowed, r.credit}, true
}

type Statistics struct {
	Subscribers, Physicals, Memberships, Work, TXOwned, WireBytes int
	Queued                                                        int
	CapacityCharge                                                int
	Attempted                                                     uint64
	Faulted                                                       bool
}

func (e Engine) Statistics() Statistics {
	if e.state == nil {
		return Statistics{}
	}
	s := e.state
	return Statistics{s.subsUsed, s.physUsed, s.edgesUsed, s.work, s.tx, s.wireBytes, s.queued, s.capacityCharge, s.attempted, s.fault}
}

// policyFailure preserves a closed rejection stage without exposing input text.
func policyFailure(err error) error {
	if e, ok := err.(policy.Error); ok {
		return policyCodeFailure(e.Code)
	}
	return fail(PolicyDenied)
}
func policyCodeFailure(c policy.Code) error {
	switch c {
	case policy.SyntaxDenied:
		return fail(ParseDenied)
	case policy.SemanticDenied:
		return fail(SemanticDenied)
	case policy.InvalidMetadata, policy.SourceDenied, policy.DestinationDenied:
		return fail(MetadataDenied)
	case policy.OutputDenied, policy.LimitDenied:
		return fail(EgressDenied)
	default:
		return fail(PolicyDenied)
	}
}

// With no candidates, report the first issue in deterministic message/device
// order. Partial evaluation still forwards only its authorized candidates.
func evaluationFailure(e policy.Evaluation) error {
	issues := e.Issues()
	if len(issues) != 0 {
		return policyCodeFailure(issues[0].Code)
	}
	return fail(PolicyDenied)
}
