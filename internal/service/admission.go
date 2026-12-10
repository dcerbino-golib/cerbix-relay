package service

import (
	"bytes"
	r "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"math"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
)

type Admission struct {
	Subscriber SubscriberID
	Searches   []PhysicalID
	Duplicate  bool
}
type searchGroup struct {
	wire     []byte
	endpoint policy.Endpoint
	existing int32
}
type searchProof struct {
	proof policy.CorrelationProof
	group int
}

// prepare is a closed provenance boundary. Every proof and wire is derived from
// the SAME authentic Candidate. No API admits externally paired proof/payloads.
// Candidates and parsed/prepared representations exist only on this call stack.
func (s *pending) prepare(meta policy.Metadata, raw []byte) ([]searchGroup, []searchProof, error) {
	if meta.Role != policy.SearchIngress || len(raw) > s.params.DatagramBytes {
		return nil, nil, fail(MetadataDenied)
	}
	e, err := s.plan.EvaluateSSDP(meta, raw)
	if err != nil {
		return nil, nil, policyFailure(err)
	}
	groups := []searchGroup{}
	proofs := []searchProof{}
	var origin policy.IngressRef
	for _, candidate := range e.Candidates() {
		q, err := s.plan.ProveCorrelation(candidate)
		if err != nil || q.MessageIndex() != 0 {
			return nil, nil, fail(CorrelationDenied)
		}
		if len(proofs) == 0 {
			origin = q.IngressRef()
		} else if q.IngressRef() != origin {
			return nil, nil, fail(CorrelationDenied)
		}
		part, err := s.plan.PrepareSSDP(candidate)
		if err != nil {
			return nil, nil, fail(EgressDenied)
		}
		dg, err := s.plan.ComposeSSDP([]policy.PreparedMessage{part})
		if err != nil {
			return nil, nil, fail(EgressDenied)
		}
		wire, endpoint := dg.Payload(), dg.Endpoint()
		g := -1
		for i := range groups {
			if groups[i].endpoint == endpoint && bytes.Equal(groups[i].wire, wire) {
				g = i
				break
			}
		}
		if g < 0 {
			g = len(groups)
			groups = append(groups, searchGroup{wire, endpoint, -1})
		}
		proofs = append(proofs, searchProof{q, g})
	}
	if len(proofs) == 0 {
		return nil, nil, evaluationFailure(e)
	}
	return groups, proofs, nil
}

func (s *pending) duplicate(r *subscriber, groups []searchGroup, proofs []searchProof) bool {
	if int(r.count) != len(proofs) {
		return false
	}
	for _, q := range proofs {
		found := false
		g := groups[q.group]
		for i := r.head; i >= 0; i = s.edges[i].subNext {
			edge := s.edges[i]
			p := &s.phys[edge.phys]
			if !edge.disabled && edge.proof.Device() == q.proof.Device() && p.state == Reserved && s.now < p.deadline &&
				p.endpoint == g.endpoint && bytes.Equal(p.wire, g.wire) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// AdmitSearch reserves ALL new subscriber/group/membership resources or none.
// Denials can advance observed time/sequence, but do not alter reservations.
// Cleanup is explicit: expired resident slots can conservatively cause Full.
func (e Engine) AdmitSearch(now Tick, meta policy.Metadata, raw []byte) (Admission, error) {
	s, err := e.begin(now)
	if err != nil {
		return Admission{}, err
	}
	if s.fault {
		return Admission{}, fail(Lifecycle)
	}
	scope, err := s.ratePre(meta, len(raw))
	if err != nil {
		return Admission{}, err
	}
	if int64(now) > math.MaxInt64-int64(s.params.PendingTTL) {
		return Admission{}, fail(Overflow)
	}
	groups, proofs, err := s.prepare(meta, raw)
	if err != nil {
		return Admission{}, err
	}
	clientRef, err := s.rateSemantic(scope, r.SearchAdmission, 1)
	if err != nil {
		return Admission{}, err
	}
	client := proofs[0].proof.Ingress().Source
	perIP := 0
	for i := range s.subs {
		r := &s.subs[i]
		if !s.liveSub(int32(i)) {
			continue
		}
		if r.client.Addr() == client.Addr() {
			perIP++
		}
		if r.client == client && s.duplicate(r, groups, proofs) {
			out := Admission{Subscriber: SubscriberID{key{s, r.id, int32(i)}}, Duplicate: true}
			for _, g := range groups {
				for j := r.head; j >= 0; j = s.edges[j].subNext {
					p := &s.phys[s.edges[j].phys]
					if p.endpoint == g.endpoint && bytes.Equal(p.wire, g.wire) {
						out.Searches = append(out.Searches, PhysicalID{key{s, p.id, s.edges[j].phys}})
						break
					}
				}
			}
			return out, nil
		}
	}
	newPhysical, newBytes := 0, 0
	for i := range groups {
		g := &groups[i]
		for j := range s.phys {
			p := &s.phys[j]
			if p.id != 0 && p.state == Reserved && s.now < p.deadline && s.anyLive(p) &&
				p.endpoint == g.endpoint && bytes.Equal(p.wire, g.wire) {
				g.existing = int32(j)
				break
			}
		}
		if g.existing < 0 {
			newPhysical++
			var ok bool
			newBytes, ok = add(newBytes, len(g.wire))
			if !ok {
				return Admission{}, fail(Overflow)
			}
		}
	}
	if s.subsUsed >= len(s.subs) || perIP >= s.params.PendingPerClient || newPhysical > len(s.phys)-s.physUsed ||
		len(proofs) > len(s.edges)-s.edgesUsed || newPhysical > s.ssdpWorkFree() {
		return Admission{}, fail(Full)
	}
	if uint64(1+newPhysical) > math.MaxUint64-s.next {
		return Admission{}, fail(Overflow)
	}
	maxWire, ok := mul(s.params.SSDPQueue, s.params.DatagramBytes)
	if !ok || newBytes > maxWire-s.wireBytes {
		return Admission{}, fail(Full)
	}
	if s.rates != nil {
		if err = s.rates.bank.PinSubscriberAt(clientRef, int(s.freeSub)); err != nil {
			return Admission{}, s.rateError(err)
		}
	}
	// Commit: no callbacks, parsers or fallible operations beyond this point.
	si := s.freeSub
	s.freeSub = s.subs[si].free
	s.next++
	end := now + Tick(s.params.PendingTTL)
	s.subs[si] = subscriber{id: s.next, client: client, ingress: proofs[0].proof.IngressRef(), created: now, end: end, head: -1, state: Reserved}
	s.subsUsed++
	out := Admission{Subscriber: SubscriberID{key{s, s.next, si}}}
	for i := range groups {
		g := &groups[i]
		if g.existing < 0 {
			pi := s.freePhys
			s.freePhys = s.phys[pi].free
			s.next++
			wire := make([]byte, len(g.wire))
			copy(wire, g.wire)
			s.phys[pi] = physical{free: rateNever, id: s.next, order: s.next, endpoint: g.endpoint, wire: wire, deadline: end, head: -1, state: Reserved, credit: true}
			s.physUsed++
			s.work++
			s.queued++
			s.wireBytes += len(wire)
			g.existing = pi
		}
		p := &s.phys[g.existing]
		out.Searches = append(out.Searches, PhysicalID{key{s, p.id, g.existing}})
	}
	for _, q := range proofs {
		pi := groups[q.group].existing
		ei := s.freeEdge
		s.freeEdge = s.edges[ei].subNext
		sub, phys := &s.subs[si], &s.phys[pi]
		s.edges[ei] = membership{proof: q.proof, sub: si, phys: pi, subNext: sub.head, subPrev: -1, physNext: phys.head, physPrev: -1}
		if sub.head >= 0 {
			s.edges[sub.head].subPrev = ei
		}
		if phys.head >= 0 {
			s.edges[phys.head].physPrev = ei
		}
		sub.head, phys.head = ei, ei
		sub.count++
		phys.count++
		s.edgesUsed++
	}
	s.dirty()
	return out, nil
}
