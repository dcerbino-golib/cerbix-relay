package service

import (
	ratelimit "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"math"
)

func (s *pending) dropPending(bi int, a *responseAssociation) {
	if !a.pending {
		return
	}
	r := s.responses
	b := &r.batches[bi]
	a.pending = false
	b.pending--
	r.endpoints[bi*len(s.subs)+int(a.endpoint)].pending--
	r.links[bi*len(s.subs)+int(a.physSlot)].pending--
	s.syncResponseHold(b)
}
func (s *pending) removeAssociation(bi, si int) {
	r := s.responses
	b := &r.batches[bi]
	a := &r.associations[bi*len(s.subs)+si]
	if a.sub == 0 {
		return
	}
	if a.pending {
		s.dropPending(bi, a)
	} else {
		b.ready--
		r.endpoints[bi*len(s.subs)+int(a.endpoint)].ready--
	}
	link := &r.links[bi*len(s.subs)+int(a.physSlot)]
	link.refs--
	if link.refs == 0 {
		*link = holdLink{}
	}
	sub := &s.subs[si]
	sub.responseRefs--
	if sub.responseRefs == 0 { // wake only C.2 parent reclamation, not another response sweep
		s.sweep = max(s.sweep, 2*(len(s.subs)+len(s.phys)+len(s.edges)))
	}
	*a = responseAssociation{}
	b.associations--
	s.syncResponseHold(b)
}

// One response primitive visits one association, endpoint, batch, witness or
// ticket. It never evaluates/parses a Response or walks a witness list.
func (s *pending) cleanResponseOne() {
	r := s.responses
	p := len(s.subs)
	i := r.cursor
	switch r.phase {
	case 0:
		b := &r.batches[i]
		if b.id == 0 {
			return
		}
		if b.associations == 0 && b.ticket < 0 {
			if b.credit {
				s.work--
				r.jobs--
			}
			if b.held {
				r.held--
				r.deviceHolds[b.deviceIndex]--
			}
			r.rawBytes -= b.rawBytes
			r.used--
			s.epoch++
			// Keep the endpoint count so phase 2 still scrubs this row prefix.
			*b = responseBatch{promotion: b.promotion, endpoints: b.endpoints}
			return
		}
		if b.credit && b.ticket < 0 && b.ready == 0 {
			b.credit = false
			s.work--
			r.jobs--
			s.syncResponseHold(b)
			s.epoch++
		}
	case 1:
		bi, si := i/p, i%p
		b := &r.batches[bi]
		if si == 0 {
			r.scanRevision, r.scanDeadline = b.revision, Tick(math.MaxInt64)
		}
		s.cleanResponseAssociation(bi, si)
		if a := &r.associations[i]; a.sub != 0 {
			r.scanDeadline = min(r.scanDeadline, a.end)
		}
		if si == p-1 && b.id != 0 {
			s.finishResponseScan(b)
		}
	case 2:
		bi := i / p
		b := &r.batches[bi]
		ep := &r.endpoints[i]
		if b.id == 0 {
			if *ep != (responseEndpoint{}) {
				*ep = responseEndpoint{}
				s.epoch++
			}
			return
		}
		if ep.state == endpointOpen && ep.ready == 0 && ep.pending == 0 {
			ep.state = endpointClosed
			s.epoch++
		}
	case 3:
		ti, wi := i/maxWitnesses, i%maxWitnesses
		d := &r.tickets[ti]
		if d.id == 0 || wi >= int(d.count) || d.state == deliveryDone || d.state == deliveryCommitted {
			return
		}
		w := &d.witnesses[wi]
		if d.state == deliveryReserved && !s.validWitness(d, w) {
			d.state = deliveryReleasing
			s.epoch++
		}
		if d.state == deliveryReleasing {
			if err := s.ratePreflightRevoke(uint8(ratelimit.ResponseOutput), int32(ti), d.id); err != nil {
				return
			}
			s.releaseWitness(d, w, false)
			s.epoch++
		}
	case 4:
		d := &r.tickets[i]
		if d.id == 0 {
			return
		}
		if d.state == deliveryReleasing && d.released == d.count {
			if err := s.rateApply(uint8(ratelimit.ResponseOutput), int32(i), d.id, ratelimit.RevokedBeforeHandoff); err != nil {
				return
			}
			s.finishDelivery(d, DeliveryNotSent)
			s.epoch++
		} else if d.state == deliveryDone {
			if !s.rateRecycle(uint8(ratelimit.ResponseOutput), int32(i)) {
				return
			}
			*d = delivery{}
			s.epoch++
		}
	}
}

// A single association visit is shared by the normal graph pass and targeted
// freshness reconciliation. It never advances or resets any cursor.
func (s *pending) cleanResponseAssociation(bi, si int) {
	r := s.responses
	p := len(s.subs)
	b := &r.batches[bi]
	a := &r.associations[bi*p+si]
	if b.id == 0 || a.sub == 0 {
		return
	}
	ep := &r.endpoints[bi*p+int(a.endpoint)]
	if ep.state == endpointFrozen && a.selected {
		return
	} // pins accounting until ticket is done
	if ep.state != endpointOpen || !s.associationValid(b, a, si) {
		s.removeAssociation(bi, si)
		s.epoch++
		return
	}
	if a.pending && s.phys[a.physSlot].state == Active {
		s.dropPending(bi, a)
		b.ready++
		ep.ready++
		s.epoch++
	}
}

// syncResponseHold changes global/device storage charge in O(1). Physical
// charges are projected from link refs/pending and this same credit bit, so a Q
// handoff releases ready storage atomically even across many physical searches.
func (s *pending) syncResponseHold(b *responseBatch) {
	r := s.responses
	held := b.pending > 0 || !b.credit
	if held == b.held {
		return
	}
	delta := 1
	if !held {
		delta = -1
	}
	b.held = held
	r.held += delta
	r.deviceHolds[b.deviceIndex] = uint16(int(r.deviceHolds[b.deviceIndex]) + delta)
}

// Only admission scans these bounded links. Cleanup never scans a physical's
// associations. No stale cached physical counter can release or renew a charge.
func (s *pending) responseHoldCharge(pi int) (count, bytes int) {
	r := s.responses
	for bi := range r.batches {
		b := &r.batches[bi]
		l := &r.links[bi*len(s.subs)+pi]
		if b.id != 0 && l.physical == s.phys[pi].id && l.refs > 0 && (l.pending > 0 || !b.credit) {
			count++
			bytes += b.rawBytes // <=R*B, checked finite constructor bounds
		}
	}
	return
}

// A tournament of 2R uint16 slot+1 entries lives in existing batch padding.
// Its leaves are rebuilt after the association pass; each primitive reads at
// most two nodes. Grants repair one ancestor per subsequent primitive. During
// these phases no cleanup changes readiness, credit or slot identity elsewhere.
func (r *responseState) promotionNode(n int) *uint16 {
	return &r.batches[n/2].promotion[n%2]
}
func (r *responseState) repairPromotion(n int) bool {
	if n >= len(r.batches) {
		i := n - len(r.batches)
		b := &r.batches[i]
		v := uint16(0)
		if b.id != 0 && (b.ready > 0 || b.dirty) && !b.credit {
			v = uint16(i + 1)
		}
		return r.setPromotion(n, v)
	}
	a, b := *r.promotionNode(2 * n), *r.promotionNode(2*n + 1)
	if a == 0 || (b != 0 && r.batches[b-1].seq < r.batches[a-1].seq) {
		a = b
	}
	return r.setPromotion(n, a)
}

// setPromotion reports whether the tournament node changed (a cleanup change).
func (r *responseState) setPromotion(n int, v uint16) bool {
	p := r.promotionNode(n)
	if *p == v {
		return false
	}
	*p = v
	return true
}

// Public-event repair is finite O(log R), outside the O(1) cleanup quantum.
func (r *responseState) updatePromotion(bi int) {
	for n := len(r.batches) + bi; n > 0; n /= 2 {
		r.repairPromotion(n)
	}
}
func (s *pending) markResponseChanged(bi int) {
	r := s.responses
	b := &r.batches[bi]
	b.dirty, b.revision = true, s.seq
	r.updatePromotion(bi)
}
func (s *pending) responsePhysicalChanged(slot int32, id uint64) {
	r := s.responses
	if r == nil {
		return
	}
	for bi := range r.batches {
		l := &r.links[bi*len(s.subs)+int(slot)]
		if r.batches[bi].id != 0 && l.physical == id && l.refs > 0 {
			s.markResponseChanged(bi)
		}
	}
}
func (s *pending) responseSubscriberChanged(slot int32, id uint64) {
	r := s.responses
	if r == nil {
		return
	}
	for bi := range r.batches {
		if r.batches[bi].id != 0 && r.associations[bi*len(s.subs)+int(slot)].sub == id {
			s.markResponseChanged(bi)
		}
	}
}

// A complete row pass is a freshness certificate only when its captured
// revision still matches and no retained deadline has since been reached.
func (s *pending) finishResponseScan(b *responseBatch) {
	r := s.responses
	dirty := b.revision != r.scanRevision || (b.associations > 0 && s.now >= r.scanDeadline)
	if dirty != b.dirty || b.nextDeadline != r.scanDeadline {
		s.epoch++
	}
	b.dirty, b.nextDeadline = dirty, r.scanDeadline
}
func (s *pending) responseStep() {
	r := s.responses
	if r.phase == 7 {
		b := &r.batches[r.reconciling]
		if r.cursor < int(b.assocEnd) {
			s.cleanResponseAssociation(r.reconciling, r.cursor)
			a := &r.associations[r.reconciling*len(s.subs)+r.cursor]
			if a.sub != 0 {
				r.scanDeadline = min(r.scanDeadline, a.end)
			}
			r.cursor++
		} else {
			// Finish even an invalidated pass: repeated events do not reset it.
			s.finishResponseScan(b)
			leaf := len(r.batches) + r.reconciling
			if r.repairPromotion(leaf) {
				s.epoch++
			}
			r.phase, r.cursor = 6, leaf/2
		}
	} else if r.phase == 5 { // bottom-up rebuild, one leaf/interior node per step
		if r.repairPromotion(r.cursor) {
			s.epoch++
		}
		r.cursor--
		if r.cursor == 0 {
			r.phase = 6
		}
	} else if r.phase == 6 {
		if r.cursor > 0 { // repair one ancestor after a grant
			if r.repairPromotion(r.cursor) {
				s.epoch++
			}
			r.cursor /= 2
		} else if i := *r.promotionNode(1); !s.fault && i != 0 && s.ssdpWorkFree() > 0 {
			b := &r.batches[i-1]
			if b.dirty || s.now >= b.nextDeadline {
				r.reconciling, r.scanRevision, r.scanDeadline = int(i)-1, b.revision, Tick(math.MaxInt64)
				r.phase, r.cursor = 7, 0
				r.sweep--
				return
			}
			b.workSequence = s.seq
			b.credit = true
			s.work++
			r.jobs++
			s.syncResponseHold(b)
			s.epoch++
			leaf := len(r.batches) + int(i) - 1
			*r.promotionNode(leaf) = 0
			r.cursor = leaf / 2
		} else {
			r.phase, r.cursor = 2, 0
		}
	} else {
		limits := [5]int{len(r.batches), len(r.associations), len(r.endpoints), len(r.tickets) * maxWitnesses, len(r.tickets)}
		for r.cursor == limits[r.phase] {
			if r.phase == 1 {
				r.phase, r.cursor = 5, 2*len(r.batches)-1
				// Phase transition itself is one bounded primitive.
				r.sweep--
				return
			}
			r.phase = (r.phase + 1) % 5
			r.cursor = 0
		}
		if r.phase == 0 && r.cursor == 0 {
			r.passMark = s.epoch // a complete pass starts here
		}
		if r.phase == 1 || r.phase == 2 {
			if p := len(s.subs); r.cursor%p >= r.rowExtent(r.cursor/p, r.phase) {
				// The rest of this row holds nothing to clean: one primitive
				// moves to the next row (see rowExtent).
				bi := r.cursor / p
				b := &r.batches[bi]
				if r.phase == 2 && b.id == 0 && b.endpoints != 0 {
					b.endpoints = 0 // residual endpoints of a freed batch are scrubbed
					s.epoch++
				}
				if r.phase == 1 && b.id != 0 {
					// A live row ends early: complete its scan as the last
					// cell would (finishResponseScan), from a valid start.
					if r.cursor%p == 0 {
						r.scanRevision, r.scanDeadline = b.revision, Tick(math.MaxInt64)
					}
					s.finishResponseScan(b)
				}
				r.cursor = (bi + 1) * p
				r.sweep--
				return
			}
		}
		s.cleanResponseOne()
		r.cursor++
		if r.phase == 4 && r.cursor == len(r.tickets) && r.passMark == s.epoch {
			// One complete pass from phase 0 changed nothing anywhere: the
			// next pass would replay it exactly. Dormant until the next change.
			r.quiet = s.epoch + 1
		}
	}
	r.sweep--
}

// rowExtent is the prefix of batch row bi that phase 1 (associations) or
// phase 2 (endpoints) must visit. A free batch has no associations: it is
// reclaimed only at zero, removeAssociation zeroes each cell and admission
// rewrites the whole row. A live row has non-zero cells only below assocEnd
// (admission writes the row once; cells are only removed afterwards).
// Endpoints are stored compacted at the start of the row (admission clears
// the row first), so only the first b.endpoints cells can be non-zero; a
// freed batch keeps that count until phase 2 scrubs them.
func (r *responseState) rowExtent(bi, phase int) int {
	b := &r.batches[bi]
	if phase == 2 {
		return int(b.endpoints)
	}
	if b.id == 0 {
		return 0
	}
	return int(b.assocEnd)
}

// rowWork is the number of phase 1 and phase 2 primitives of one complete
// pass (and the bound of one phase 7 reconciliation of a row): the associated
// prefix of every live row, the compacted endpoints, and one row-skip
// primitive per row prefix boundary. Each term is at most the historical P.
func (r *responseState) rowWork() (associations, endpoints int) {
	for i := range r.batches {
		b := &r.batches[i]
		associations++
		if b.id != 0 {
			associations += int(b.assocEnd)
		}
		endpoints += 1 + int(b.endpoints)
	}
	return associations, endpoints
}
func (s *pending) responseProgress() (runnable, blocked, ready bool) {
	r := s.responses
	if r == nil {
		return
	}
	runnable = s.responseRunnable()
	blocked = r.borrowed > 0
	// Conservative O(1) work flag: unborrowed jobs include reserved tickets.
	ready = r.jobs > r.borrowed && !s.fault
	return
}
