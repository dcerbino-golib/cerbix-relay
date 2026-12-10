package service

import (
	ratelimit "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"math"
	"math/bits"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
)

const maxWitnesses = 16 // existing schema ceiling PendingPerClient, not a new cap

type responseCost struct{ packets, messages, bytes uint32 }

func (c responseCost) value() policy.Cost {
	return policy.Cost{Datagrams: int(c.packets), Messages: int(c.messages), Bytes: int(c.bytes)}
}

type deliveryWitness struct {
	sub         uint64
	association int32
	cost        responseCost
	mask        uint8
	released    bool
	// Two fixed words in the first two witnesses hold the native dispatch Tick.
	// These use existing padding, independently of witness count/mask/release.
	dispatchWord uint32
}
type deliveryState uint8

const (
	deliveryReserved deliveryState = iota + 1
	deliveryCommitted
	deliveryReleasing
	deliveryDone
)

type delivery struct {
	id                   uint64
	endpoint             policy.Endpoint
	wire                 []byte
	cost                 policy.Cost
	witnesses            [maxWitnesses]deliveryWitness
	end                  Tick
	batch, endpointIndex int32
	count, released      uint8
	state                deliveryState
	disposition          DeliveryDisposition
	rateCookie           int32
}

// The fixed witness array always has16 cells, even for one witness. Encoding
// the Tick in two padding words is lossless over the full nonnegative Tick domain.
func (d *delivery) setDispatchTick(t Tick) {
	d.witnesses[0].dispatchWord = uint32(uint64(t))
	d.witnesses[1].dispatchWord = uint32(uint64(t) >> 32)
}
func (d *delivery) dispatchTick() Tick {
	return Tick(uint64(d.witnesses[0].dispatchWord) | uint64(d.witnesses[1].dispatchWord)<<32)
}

// DeliveryCandidate is a finite reservation and static preparation, not a
// SendIntent. M2.4/M2.6 must still apply actual multi-pool, dedup and loop gates.
// A copy holds only identity, never an old wire or parsed candidate.
type DeliveryCandidate struct{ key key }

// DeliveryDisposition attests only an abstract attempt/return fact, never UDP
// Accepted or device delivery. Resolution also attests final storage return.
type DeliveryDisposition uint8

const (
	DeliveryNotSent DeliveryDisposition = iota + 1
	DeliveryAttempted
	DeliveryUncertain
)

func (s *pending) deliveryRef(c DeliveryCandidate) (*delivery, error) {
	k := c.key
	r := s.responses
	if r == nil || k.owner != s || k.serial == 0 || k.slot < 0 || int(k.slot) >= len(r.tickets) {
		return nil, fail(Reference)
	}
	d := &r.tickets[k.slot]
	if d.id != k.serial {
		return nil, nil
	}
	return d, nil
}
func (s *pending) validWitness(d *delivery, w *deliveryWitness) bool {
	if w.released {
		return false
	}
	r := s.responses
	b := &r.batches[d.batch]
	if b.id == 0 || s.now >= d.end {
		return false
	}
	a := &r.associations[w.association]
	si := int(w.association) % len(s.subs)
	return a.selected && a.sub == w.sub && w.mask != 0 && w.mask&a.mask == w.mask && s.associationValid(b, a, si) && s.phys[a.physSlot].state == Active
}
func (s *pending) validDelivery(d *delivery) bool {
	if d.state != deliveryReserved || s.fault || s.now >= d.end {
		return false
	}
	for i := 0; i < int(d.count); i++ {
		if !s.validWitness(d, &d.witnesses[i]) {
			return false
		}
	}
	return d.count > 0
}
func (c DeliveryCandidate) Payload() []byte {
	s := c.key.owner
	if s == nil {
		return nil
	}
	d, _ := s.deliveryRef(c)
	if d == nil || !(s.validDelivery(d) || d.state == deliveryCommitted) {
		return nil
	}
	out := make([]byte, len(d.wire))
	copy(out, d.wire)
	return out
}
func (c DeliveryCandidate) Endpoint() policy.Endpoint {
	s := c.key.owner
	if s == nil {
		return policy.Endpoint{}
	}
	d, _ := s.deliveryRef(c)
	if d == nil || !(s.validDelivery(d) || d.state == deliveryCommitted) {
		return policy.Endpoint{}
	}
	return d.endpoint
}
func (c DeliveryCandidate) Cost() policy.Cost {
	s := c.key.owner
	if s == nil {
		return policy.Cost{}
	}
	d, _ := s.deliveryRef(c)
	if d == nil || d.state == deliveryDone {
		return policy.Cost{}
	}
	return d.cost
}
func (c DeliveryCandidate) Origin() policy.IngressRef {
	s := c.key.owner
	if s == nil {
		return policy.IngressRef{}
	}
	d, _ := s.deliveryRef(c)
	if d == nil || d.state == deliveryDone {
		return policy.IngressRef{}
	}
	return s.responses.batches[d.batch].origin
}

func (s *pending) supports(sub *subscriber, c responseCost) bool {
	return int(c.packets) <= s.params.ResponsePacketsPerRequest-int(sub.responseReserved.packets)-int(sub.responseSpent.packets) &&
		int(c.bytes) <= s.params.ResponseBytesPerRequest-int(sub.responseReserved.bytes)-int(sub.responseSpent.bytes)
}
func plus(a *responseCost, b responseCost) {
	a.packets += b.packets
	a.messages += b.messages
	a.bytes += b.bytes
}
func minus(a *responseCost, b responseCost) {
	a.packets -= b.packets
	a.messages -= b.messages
	a.bytes -= b.bytes
}
func totalMask(mask uint8, lengths *[8]int) (responseCost, error) {
	n := 0
	for i, l := range lengths {
		if mask&(1<<i) != 0 {
			var ok bool
			n, ok = add(n, l)
			if !ok {
				return responseCost{}, fail(Overflow)
			}
		}
	}
	return responseCost{1, uint32(bits.OnesCount8(mask)), uint32(n)}, nil
}

// NextDelivery freezes one decision for the oldest granted job and first ready
// endpoint in AddrPort order. available is an explicit restrictive physical
// capacity snapshot from the owner, not a rate-limit grant or authority source.
// Zero/insufficient capacity CLOSES the decision, without reservations. Actual
// physical pools must still be atomically reserved by M2.4/M2.6 before real TX.
func (e Engine) NextDelivery(now Tick, available policy.Cost) (DeliveryCandidate, error) {
	s, err := e.begin(now)
	if err != nil {
		return DeliveryCandidate{}, err
	}
	if s.fault {
		return DeliveryCandidate{}, fail(Lifecycle)
	}
	if available.Datagrams < 0 || available.Messages < 0 || available.Bytes < 0 {
		return DeliveryCandidate{}, fail(Invalid)
	}
	r := s.responses
	if r == nil {
		return DeliveryCandidate{}, fail(Denied)
	}
	bi, ei := -1, -1
	for i := range r.batches {
		b := &r.batches[i]
		if b.id == 0 || !b.credit || b.ticket >= 0 {
			continue
		}
		for j := 0; j < int(b.endpoints); j++ {
			ep := &r.endpoints[i*len(s.subs)+j]
			if ep.state == endpointOpen && ep.ready > 0 {
				if bi < 0 || b.workSequence < r.batches[bi].workSequence || (b.workSequence == r.batches[bi].workSequence && b.seq < r.batches[bi].seq) {
					bi, ei = i, j
				}
				break
			}
		}
	}
	if bi < 0 {
		return DeliveryCandidate{}, fail(Denied)
	}
	b := &r.batches[bi]
	ep := &r.endpoints[bi*len(s.subs)+ei]
	// Endpoint becomes irrevocable even when validation or capacity fails.
	closeDecision := func() { ep.state = endpointClosed; s.dirty() }
	ev, err := s.plan.ReevaluateResponse(b.origin)
	if err != nil {
		closeDecision()
		return DeliveryCandidate{}, fail(EgressDenied)
	}
	var parts [8]policy.PreparedMessage
	var lengths [8]int
	var verified uint8
	for _, c := range ev.Candidates() {
		q, err := s.plan.ProveCorrelation(c)
		i := c.MessageIndex()
		if err != nil || i < 0 || i >= len(b.proofs) || q != b.proofs[i] || q.IngressRef() != b.origin || q.Device() != b.device {
			continue
		}
		p, err := s.plan.PrepareSSDP(c)
		if err != nil {
			continue
		}
		parts[i] = p
		lengths[i] = len(p.Payload())
		verified |= 1 << i
	}
	var ws [maxWitnesses]deliveryWitness
	count := 0
	var union uint8
	end := Tick(math.MaxInt64)
	// Slots are bounded P. Final order uses subscriber serial, independent of maps.
	for si := range s.subs {
		ai := bi*len(s.subs) + si
		a := &r.associations[ai]
		if int(a.endpoint) != ei || a.pending || !s.associationValid(b, a, si) || s.phys[a.physSlot].state != Active {
			continue
		}
		mask := a.mask & verified
		if mask == 0 {
			continue
		}
		cost, err := totalMask(mask, &lengths)
		if err != nil {
			closeDecision()
			return DeliveryCandidate{}, err
		}
		if !s.supports(&s.subs[si], cost) {
			continue
		} // one relevant-cost check, no fixed point
		if count >= s.params.PendingPerClient || count >= maxWitnesses {
			closeDecision()
			return DeliveryCandidate{}, fail(Full)
		}
		ws[count] = deliveryWitness{sub: a.sub, association: int32(ai), cost: cost, mask: mask}
		count++
		union |= mask
		end = min(end, a.end)
	}
	if count == 0 {
		closeDecision()
		return DeliveryCandidate{}, fail(Denied)
	}
	// The serial sort is tiny (Pc<=16), never part of a cleanup step.
	for i := 1; i < count; i++ {
		for j := i; j > 0 && ws[j].sub < ws[j-1].sub; j-- {
			ws[j], ws[j-1] = ws[j-1], ws[j]
		}
	}
	selected := make([]policy.PreparedMessage, 0, s.params.Messages)
	for i := range parts {
		if union&(1<<i) != 0 {
			selected = append(selected, parts[i])
		}
	}
	dg, err := s.plan.ComposeSSDP(selected)
	if err != nil {
		closeDecision()
		return DeliveryCandidate{}, fail(EgressDenied)
	}
	cost := dg.Cost()
	if available.Datagrams < cost.Datagrams || available.Messages < cost.Messages || available.Bytes < cost.Bytes {
		closeDecision()
		return DeliveryCandidate{}, fail(Full)
	}
	ti := -1
	for i := range r.tickets {
		if r.tickets[i].id == 0 {
			ti = i
			break
		}
	}
	if ti < 0 {
		closeDecision()
		return DeliveryCandidate{}, fail(Full)
	}
	if s.next == math.MaxUint64 {
		closeDecision()
		return DeliveryCandidate{}, fail(Overflow)
	}
	if s.rates != nil {
		var first int32 = -1
		for j := 0; j < count; j++ {
			w := ws[j]
			si := int32(int(w.association) % len(s.subs))
			sub, er := s.subRef(SubscriberID{key{s, w.sub, si}})
			if er != nil || sub == nil || !s.liveSub(si) || sub.client != ep.address || !s.associationValid(b, &r.associations[w.association], int(si)) {
				return DeliveryCandidate{}, s.rateFault()
			}
			if first < 0 {
				first = si
			}
		}
		client, er := s.rates.bank.ClientForSubscriberAt(int(first))
		if er != nil {
			return DeliveryCandidate{}, s.rateFault()
		}
		if _, er = s.rateReserve(uint8(ratelimit.ResponseOutput), int32(ti), s.next+1, ratelimit.Output{Kind: ratelimit.ResponseOutput, Client: client, Device: int(b.deviceIndex)}, end); er != nil {
			closeDecision()
			return DeliveryCandidate{}, er
		}
	}
	// Atomic reservation: all logical tests and physical restriction succeeded.
	wire := dg.Payload()
	owned := make([]byte, len(wire))
	copy(owned, wire)
	endpoint := dg.Endpoint()
	endpoint.Destination = ep.address
	s.next++
	d := delivery{id: s.next, endpoint: endpoint, wire: owned, cost: cost, end: end, batch: int32(bi), endpointIndex: int32(ei), count: uint8(count), state: deliveryReserved, witnesses: ws, rateCookie: rateNever}
	if s.rates != nil {
		d.rateCookie = *s.rateIndex(uint8(ratelimit.ResponseOutput), int32(ti))
	}
	for i := 0; i < count; i++ {
		w := &d.witnesses[i]
		si := int(w.association) % len(s.subs)
		plus(&s.subs[si].responseReserved, w.cost)
		r.associations[w.association].selected = true
	}
	r.tickets[ti] = d
	b.ticket = int32(ti)
	ep.state = endpointFrozen
	r.wireBytes += cap(owned)
	r.reserved.Datagrams += cost.Datagrams
	r.reserved.Messages += cost.Messages
	r.reserved.Bytes += cost.Bytes
	s.dirty()
	return DeliveryCandidate{key{s, d.id, int32(ti)}}, nil
}

// CommitDelivery consumes the one-use C.3 ticket after a fresh liveness check,
// and lends its wire lifetime until ResolveDelivery. It is NOT a transport gate
// or permission to send; actual dedup/rate/output gates remain mandatory.
func (e Engine) CommitDelivery(now Tick, c DeliveryCandidate) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	d, err := s.deliveryRef(c)
	if err != nil || d == nil {
		return fail(Reference)
	}
	if !s.validDelivery(d) {
		if d.state == deliveryReserved {
			d.state = deliveryReleasing
			s.dirty()
		}
		return fail(Transition)
	}
	if err = s.rateApply(uint8(ratelimit.ResponseOutput), c.key.slot, d.id, ratelimit.Handoff); err != nil {
		return err
	}
	d.setDispatchTick(now)
	d.state = deliveryCommitted
	s.responses.borrowed++
	s.dirty()
	return nil
}
func (s *pending) releaseWitness(d *delivery, w *deliveryWitness, spent bool) {
	if w.released {
		return
	}
	si := int(w.association) % len(s.subs)
	sub := &s.subs[si]
	// Association pins this subscriber slot until ticket resolution.
	minus(&sub.responseReserved, w.cost)
	if spent {
		plus(&sub.responseSpent, w.cost)
	}
	w.released = true
	d.released++
}
func (s *pending) finishDelivery(d *delivery, disposition DeliveryDisposition) {
	r := s.responses
	b := &r.batches[d.batch]
	if d.state == deliveryCommitted {
		r.borrowed--
	}
	r.reserved.Datagrams -= d.cost.Datagrams
	r.reserved.Messages -= d.cost.Messages
	r.reserved.Bytes -= d.cost.Bytes
	if disposition != DeliveryNotSent {
		if r.consumed.Datagrams > math.MaxInt-d.cost.Datagrams || r.consumed.Messages > math.MaxInt-d.cost.Messages || r.consumed.Bytes > math.MaxInt-d.cost.Bytes {
			r.saturated = true
		}
		r.consumed.Datagrams = saturating(r.consumed.Datagrams, d.cost.Datagrams)
		r.consumed.Messages = saturating(r.consumed.Messages, d.cost.Messages)
		r.consumed.Bytes = saturating(r.consumed.Bytes, d.cost.Bytes)
	}
	r.wireBytes -= cap(d.wire)
	d.wire = nil
	d.state = deliveryDone
	d.disposition = disposition
	b.ticket = -1
	r.endpoints[int(d.batch)*len(s.subs)+int(d.endpointIndex)].state = endpointClosed
}
func saturating(a, b int) int {
	n, ok := add(a, b)
	if !ok {
		return math.MaxInt
	}
	return n
}

// ResolveDelivery attests final storage return, and whether an attempt occurred
// (including uncertain). It never fabricates Accepted. NotSent refunds only
// outstanding reservations; a contradictory resident result latches global fault.
func (e Engine) ResolveDelivery(now Tick, c DeliveryCandidate, disposition DeliveryDisposition) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	d, err := s.deliveryRef(c)
	if err != nil || d == nil {
		return err
	}
	if disposition < DeliveryNotSent || disposition > DeliveryUncertain {
		return fail(Invalid)
	}
	if d.state == deliveryDone {
		if d.disposition == disposition {
			return nil
		}
		s.fault = true
		s.dirty()
		return fail(Lifecycle)
	}
	if disposition != DeliveryNotSent && d.state != deliveryCommitted {
		return fail(Transition)
	}
	if d.disposition != 0 && d.disposition != disposition {
		return s.rateFault()
	}
	if s.rates != nil {
		f := ratelimit.Returned
		switch disposition {
		case DeliveryNotSent:
			if d.state == deliveryCommitted {
				f |= ratelimit.NotSent
			} else {
				f = ratelimit.RevokedBeforeHandoff
			}
		case DeliveryAttempted:
			f |= ratelimit.Spent
		case DeliveryUncertain:
			f |= ratelimit.Uncertain
		}
		if err = s.rateApply(uint8(ratelimit.ResponseOutput), c.key.slot, d.id, f); err != nil {
			return err
		}
		if s.ratePending(uint8(ratelimit.ResponseOutput), c.key.slot) {
			d.disposition = disposition
			return nil
		}
	}
	for i := 0; i < int(d.count); i++ {
		s.releaseWitness(d, &d.witnesses[i], disposition != DeliveryNotSent)
	}
	s.finishDelivery(d, disposition)
	s.dirty()
	return nil
}
func (e Engine) SubscriberResponseAccounting(id SubscriberID) (reserved, spent policy.Cost, ok bool) {
	if e.state == nil {
		return
	}
	sub, err := e.state.subRef(id)
	if err != nil || sub == nil {
		return
	}
	return sub.responseReserved.value(), sub.responseSpent.value(), true
}
