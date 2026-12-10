package service

import (
	r "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"math"
	"net/netip"
	"slices"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
)

// ResponseID identifies an owned ingress, not a parsed instance or send right.
type ResponseID struct{ key key }
type ResponseAdmission struct {
	ID           ResponseID
	Held, Queued bool
}

type responseBatch struct {
	id, seq                                uint64
	origin                                 policy.IngressRef
	device                                 policy.DeviceRef
	proofs                                 []policy.CorrelationProof
	rawBytes, associations, ready, pending int
	// endpoints counts the compacted endpoint prefix of the row; assocEnd is
	// one past the highest subscriber index associated at admission. Cells at
	// or beyond it stay zero (cells are only removed afterwards), so cleanup
	// scans of a live row stop there. int32 keeps the 144 B layout.
	endpoints, assocEnd int32
	ticket              int32
	deviceIndex         int32
	credit, held        bool
	// Tournament nodes use existing tail padding: 2R uint16 entries, no slab.
	promotion    [2]uint16
	dirty        bool
	revision     uint64
	workSequence uint64
	nextDeadline Tick
}

// Association + holdLink fit the combined approved 64 byte association charge.
// IDs and slots refer only to this owner. An edge is an original pending edge,
// never authority reconstructed from its target or from the response wire.
type responseAssociation struct {
	sub, physical, attempt uint64
	end                    Tick
	physSlot, edge         int32
	endpoint               uint16
	mask                   uint8
	pending, selected      bool
}
type holdLink struct {
	physical      uint64
	refs, pending uint16
}
type endpointState uint8

const (
	endpointOpen endpointState = iota + 1
	endpointFrozen
	endpointClosed
)

type responseEndpoint struct {
	address        netip.AddrPort
	ready, pending int32
	state          endpointState
}
type responseState struct {
	saturated                  bool
	batches                    []responseBatch
	associations               []responseAssociation
	links                      []holdLink
	endpoints                  []responseEndpoint
	tickets                    []delivery
	devices                    []policy.DeviceRef
	deviceHolds                []uint16
	h, perHold, bytesHold      int
	used, held, jobs, borrowed int
	rawBytes, wireBytes        int
	reserved, consumed         policy.Cost
	phase, cursor, sweep       int
	reconciling                int
	scanRevision               uint64
	scanDeadline               Tick
	// passMark is the epoch when the current pass started at phase 0, cursor
	// 0; quiet is epoch+1 once a pass completed without any change (0: none).
	passMark, quiet uint64
}

func (s *pending) newResponses() (*responseState, error) {
	p := s.params
	h := min(p.PendingTotal, p.SSDPQueue)
	r, ok := add(h, p.SSDPQueue)
	if !ok {
		return nil, fail(Overflow)
	}
	cells, ok := mul(r, p.PendingTotal)
	if !ok {
		return nil, fail(Overflow)
	}
	bytes, ok := mul(min(h, p.ResponsePacketsPerRequest), p.DatagramBytes)
	if !ok {
		return nil, fail(Overflow)
	}
	q := &responseState{h: h, perHold: min(h, p.ResponsePacketsPerRequest), bytesHold: min(bytes, p.ResponseBytesPerRequest)}
	q.batches = make([]responseBatch, r)
	q.associations = make([]responseAssociation, cells)
	q.links = make([]holdLink, cells)
	q.endpoints = make([]responseEndpoint, cells)
	q.tickets = make([]delivery, p.SSDPQueue)
	q.devices = s.plan.Devices()
	q.deviceHolds = make([]uint16, len(q.devices))
	return q, nil
}
func (r *responseState) dirty() {
	// Conservative quiescent allowance: normal graph passes, one interrupted
	// reconciliation plus one stable scan per live batch, and <=9-level
	// tournament repairs. Association passes visit the assocEnd prefix of live
	// rows, endpoint passes the compacted endpoints (rowExtent, rowWork); a
	// batch admitted later re-arms through dirty. At most the historical
	// R*P terms: validated R<=256, P<=1024, Q<=128 keep it below 2^23.
	associations, endpoints := r.rowWork()
	r.sweep = 4 * (32*len(r.batches) + 3*associations + endpoints + len(r.tickets)*(1+maxWitnesses))
}
func (s *pending) associationValid(b *responseBatch, a *responseAssociation, si int) bool {
	if a.sub == 0 || s.fault || s.now >= a.end || !s.liveSub(int32(si)) {
		return false
	}
	sub := &s.subs[si]
	if sub.id != a.sub {
		return false
	}
	if a.physSlot < 0 || int(a.physSlot) >= len(s.phys) || a.edge < 0 || int(a.edge) >= len(s.edges) {
		return false
	}
	p := &s.phys[a.physSlot]
	x := &s.edges[a.edge]
	return p.id == a.physical && p.attempt == a.attempt && p.dispatchSeq < b.seq && s.now < p.deadline &&
		(p.state == Dispatched || p.state == Active) && s.liveEdge(a.edge) && x.sub == int32(si) && x.phys == a.physSlot && x.proof.Device() == b.device
}

// ObserveResponse takes original bytes/metadata only. Framing is atomic; denied
// semantic indices are absent from the snapshot. No caller-supplied recipient,
// proof/raw pair or pending assertion can enter the state.
func (e Engine) ObserveResponse(now Tick, meta policy.Metadata, raw []byte) (ResponseAdmission, error) {
	s, err := e.begin(now)
	if err != nil {
		return ResponseAdmission{}, err
	}
	if s.fault {
		return ResponseAdmission{}, fail(Lifecycle)
	}
	scope, err := s.ratePre(meta, len(raw))
	if err != nil {
		return ResponseAdmission{}, err
	}
	if meta.Role != policy.QueryIngress || len(raw) > s.params.DatagramBytes {
		return ResponseAdmission{}, fail(MetadataDenied)
	}
	ev, err := s.plan.EvaluateSSDP(meta, raw)
	if err != nil {
		return ResponseAdmission{}, policyFailure(err)
	}
	cs := ev.Candidates()
	if len(cs) == 0 {
		return ResponseAdmission{}, evaluationFailure(ev)
	}
	if _, err = s.rateSemantic(scope, r.ResponseAdmission, len(cs)); err != nil {
		return ResponseAdmission{}, err
	}
	b := responseBatch{seq: s.seq, revision: s.seq, workSequence: s.seq, nextDeadline: Tick(math.MaxInt64), rawBytes: len(raw), ticket: -1}
	proofs := make([]policy.CorrelationProof, s.params.Messages)
	for _, c := range cs {
		proof, err := s.plan.ProveCorrelation(c)
		if err != nil {
			return ResponseAdmission{}, fail(CorrelationDenied)
		}
		if b.origin == (policy.IngressRef{}) {
			b.origin = proof.IngressRef()
			b.device = proof.Device()
		}
		if proof.IngressRef() != b.origin || proof.Device() != b.device {
			return ResponseAdmission{}, fail(CorrelationDenied)
		}
		proofs[proof.MessageIndex()] = proof
	}
	b.proofs = proofs
	// These arrays are synchronous scratch, never retained as Candidate storage.
	as := make([]responseAssociation, len(s.subs))
	addresses := make([]netip.AddrPort, 0, len(s.subs))
	for si := range s.subs {
		if !s.liveSub(int32(si)) {
			continue
		}
		sub := &s.subs[si]
		for edge := sub.head; edge >= 0; edge = s.edges[edge].subNext {
			x := &s.edges[edge]
			p := &s.phys[x.phys]
			if !s.liveEdge(edge) || x.proof.Device() != b.device || p.dispatchSeq == 0 || p.dispatchSeq >= s.seq || now >= p.deadline ||
				(p.state != Active && p.state != Dispatched) {
				continue
			}
			var mask uint8
			for _, c := range cs {
				if s.plan.SearchProofMatchesResponse(x.proof, c) {
					mask |= 1 << c.MessageIndex()
				}
			}
			if mask == 0 {
				continue
			}
			as[si] = responseAssociation{sub: sub.id, physical: p.id, attempt: p.attempt, end: min(sub.end, p.deadline), physSlot: x.phys, edge: edge, mask: mask, pending: p.state == Dispatched}
			addresses = append(addresses, sub.client)
			break // exactly one edge per device/subscriber
		}
	}
	if len(addresses) == 0 {
		return ResponseAdmission{}, fail(CorrelationDenied)
	}
	slices.SortFunc(addresses, func(a, b netip.AddrPort) int { return a.Compare(b) })
	addresses = slices.Compact(addresses)
	if s.responses == nil {
		s.responses, err = s.newResponses()
		if err != nil {
			return ResponseAdmission{}, err
		}
	}
	r := s.responses
	slot := -1
	for i := range r.batches {
		if r.batches[i].id == 0 {
			slot = i
			break
		}
	}
	if slot < 0 {
		return ResponseAdmission{}, fail(Full)
	}
	for i, d := range r.devices {
		if d == b.device {
			b.deviceIndex = int32(i)
			break
		}
	}
	eps := make([]responseEndpoint, len(addresses))
	for i, a := range addresses {
		eps[i] = responseEndpoint{address: a, state: endpointOpen}
	}
	for si := range as {
		a := &as[si]
		if a.sub == 0 {
			continue
		}
		i, _ := slices.BinarySearchFunc(addresses, s.subs[si].client, func(a, b netip.AddrPort) int { return a.Compare(b) })
		a.endpoint = uint16(i)
		if a.pending {
			eps[i].pending++
		} else {
			eps[i].ready++
		}
	}
	// Active decisions cannot wait for Q. An in-flight-only endpoint may hold.
	workAvailable := s.ssdpWorkFree() > 0
	for si := range as {
		a := &as[si]
		if a.sub != 0 && !workAvailable && eps[a.endpoint].ready > 0 {
			*a = responseAssociation{}
		}
	}
	holdPhysical := make([]bool, len(s.phys))
	pending := 0
	for i := range as {
		a := &as[i]
		if a.sub != 0 && a.pending {
			pending++
			holdPhysical[a.physSlot] = true
		}
	}
	holdOK := pending > 0 && r.held < r.h && int(r.deviceHolds[b.deviceIndex]) < r.perHold
	for i, yes := range holdPhysical {
		if !yes {
			continue
		}
		count, bytes := s.responseHoldCharge(i)
		if count >= r.perHold || len(raw) > r.bytesHold-bytes {
			holdOK = false
		}
	}
	if !holdOK {
		for i := range as {
			if as[i].pending {
				as[i] = responseAssociation{}
			}
		}
	}
	// Recompute selected branch counts before any resource reservation.
	for i := range eps {
		eps[i].ready = 0
		eps[i].pending = 0
	}
	for i := range as {
		a := &as[i]
		if a.sub == 0 {
			continue
		}
		b.nextDeadline = min(b.nextDeadline, a.end)
		b.associations++
		b.assocEnd = int32(i + 1)
		if a.pending {
			b.pending++
			eps[a.endpoint].pending++
		} else {
			b.ready++
			eps[a.endpoint].ready++
		}
	}
	for i := range eps {
		if eps[i].ready == 0 && eps[i].pending == 0 {
			eps[i].state = endpointClosed
		}
	}
	if b.associations == 0 {
		return ResponseAdmission{}, fail(Full)
	}
	if s.next == math.MaxUint64 {
		return ResponseAdmission{}, fail(Overflow)
	}
	b.endpoints = int32(len(eps))
	b.held = b.pending > 0
	b.credit = b.ready > 0
	// Commit: all proportional arrays and bounds checked, no fallible callbacks.
	s.next++
	b.id = s.next
	base := slot * len(s.subs)
	b.promotion = r.batches[slot].promotion
	clear(r.endpoints[base : base+len(s.subs)])
	copy(r.endpoints[base:], eps)
	copy(r.associations[base:], as)
	r.batches[slot] = b
	r.used++
	r.rawBytes += len(raw)
	if b.credit {
		s.work++
		r.jobs++
	}
	if b.held {
		r.held++
		r.deviceHolds[b.deviceIndex]++
	}
	for si, a := range as {
		if a.sub == 0 {
			continue
		}
		s.subs[si].responseRefs++
		link := &r.links[base+int(a.physSlot)]
		link.physical = a.physical
		link.refs++
		if a.pending {
			link.pending++
		}
	}
	r.updatePromotion(slot) // public mutation, not a cleanup primitive
	s.dirty()
	return ResponseAdmission{ResponseID{key{s, b.id, int32(slot)}}, b.held, b.credit}, nil
}

// ResponseStatistics separates actual structural storage, outstanding physical
// reservations and consumed abstract attempt facts. No rate limiter is implied.
type ResponseStatistics struct {
	Saturated                                                                             bool
	Origins, Holds, Jobs, Tickets, Borrowed, Associations, Endpoints, RawBytes, WireBytes int
	Reserved, Consumed                                                                    policy.Cost
}

func (e Engine) ResponseStatistics() ResponseStatistics {
	if e.state == nil || e.state.responses == nil {
		return ResponseStatistics{}
	}
	r := e.state.responses
	v := ResponseStatistics{Saturated: r.saturated, Origins: r.used, Holds: r.held, Jobs: r.jobs, Borrowed: r.borrowed, RawBytes: r.rawBytes, WireBytes: r.wireBytes, Reserved: r.reserved, Consumed: r.consumed}
	for _, b := range r.batches {
		if b.id != 0 {
			v.Associations += b.associations
			v.Endpoints += int(b.endpoints)
		}
	}
	for _, d := range r.tickets {
		if d.id != 0 {
			v.Tickets++
		}
	}
	return v
}
