package service

import ratelimit "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"

const CleanupQuantum = 32

// Progress distinguishes runnable cleanup (call Advance again without waiting)
// from resources awaiting a TX return/outcome, and from complete immediate idle.
type Progress struct {
	Steps           int
	Runnable        bool
	BlockedTX       bool
	AwaitingOutcome bool
	QueuedWork      bool
	ResponseWork    bool
	WakeWork        bool
}

func (s *pending) dirty() {
	s.epoch++
	if s.fault {
		s.wakeArm()
	}
	if s.fault && s.notify != nil {
		s.notify.dirty()
	}
	// Two complete rings cover unlink followed by parent reclamation, regardless
	// of the current cursor. New events do not reset cursor or allocate timers.
	s.sweep = 2 * (len(s.subs) + len(s.phys) + len(s.edges))
	if s.responses != nil && s.responses.used > 0 {
		s.responses.dirty()
	}
}

func (s *pending) unlink(i int32) {
	x := s.edges[i]
	sub, phys := &s.subs[x.sub], &s.phys[x.phys]
	if x.subPrev >= 0 {
		s.edges[x.subPrev].subNext = x.subNext
	} else {
		sub.head = x.subNext
	}
	if x.subNext >= 0 {
		s.edges[x.subNext].subPrev = x.subPrev
	}
	if x.physPrev >= 0 {
		s.edges[x.physPrev].physNext = x.physNext
	} else {
		phys.head = x.physNext
	}
	if x.physNext >= 0 {
		s.edges[x.physNext].physPrev = x.physPrev
	}
	sub.count--
	phys.count--
	s.edges[i] = membership{sub: -1, subNext: s.freeEdge}
	s.freeEdge = i
	s.edgesUsed--
}

// cleanupOne does constant link/slot work. It never walks a secondary list.
func (s *pending) cleanupOne() {
	i := s.cursor
	switch s.phase {
	case 0:
		r := &s.subs[i]
		if r.id == 0 {
			return
		}
		was := r.state
		if s.now >= r.end {
			r.state = Expired
		} else if s.fault {
			r.state = Cancelled
		}
		if r.state != was {
			s.epoch++
		}
		if r.count == 0 && r.responseRefs == 0 {
			if s.rates != nil {
				current, err := s.subRef(SubscriberID{key{s, r.id, int32(i)}})
				if err != nil || current != r {
					s.rateFault()
					return
				}
				if err = s.rates.bank.UnpinSubscriberAt(i); err != nil {
					s.rateFault()
					return
				}
			}
			s.subs[i] = subscriber{free: s.freeSub}
			s.freeSub = int32(i)
			s.subsUsed--
			s.epoch++
		}
	case 1:
		r := &s.phys[i]
		if r.id == 0 {
			return
		}
		// Lack of children is known in O(1). The edge pass, not this step,
		// handles parents whose children became invalid but are still linked.
		was, credit := r.state, r.credit
		wasReserved := was == Reserved
		if !terminal(r.state) {
			if s.now >= r.deadline {
				r.state = Expired
			} else if r.count == 0 || s.fault {
				r.state = Cancelled
			}
		}
		if wasReserved && r.state != Reserved {
			s.queued--
		}
		s.releaseWork(int32(i), r)
		if r.state != was || r.credit != credit {
			s.epoch++
		}
		if terminal(r.state) && r.count == 0 && !r.credit && !r.borrowed && (r.attempt == 0 || r.hasOutcome) {
			if !s.rateRecycle(uint8(ratelimit.SearchOutput), int32(i)) {
				return
			}
			s.phys[i] = physical{free: s.freePhys}
			s.freePhys = int32(i)
			s.physUsed--
			s.epoch++
		}
	case 2:
		x := &s.edges[i]
		if x.sub < 0 {
			return
		}
		p := &s.phys[x.phys]
		if !s.liveEdge(int32(i)) || terminal(p.state) || s.now >= p.deadline {
			s.unlink(int32(i))
			s.epoch++
		}
	}
}

// Advance executes at most K primitive steps. K is a quantum, NOT a limit on
// Advance frequency. No real clock, sleep, goroutine or timer is involved.
func (e Engine) Advance(now Tick) (Progress, error) {
	return e.advanceBudget(now, CleanupQuantum)
}

func (e Engine) advanceBudget(now Tick, budget int) (Progress, error) {
	s, err := e.observe(now)
	if err != nil {
		return Progress{}, err
	}
	n := 0
	for n < budget {
		legacy := s.legacyRunnable() || s.responseRunnable()
		notify := s.notify != nil && s.notify.sweep > 0
		wake := (s.wake != nil && s.wake.remaining > 0) || s.cleanupCtl&wakeNotice != 0
		chosen := -1
		for j := 0; j < 3; j++ {
			d := (int(s.cleanupCtl&3) + j) % 3
			if (d == 0 && legacy) || (d == 1 && notify) || (d == 2 && wake) {
				chosen = d
				break
			}
		}
		if chosen < 0 {
			break
		}
		switch chosen {
		case 0:
			s.legacyStep()
		case 1:
			s.notifyStep()
		case 2:
			s.wakeStep()
		}
		s.cleanupCtl = (s.cleanupCtl &^ 3) | uint8((chosen+1)%3)
		n++
	}

	return s.progress(n), nil
}

// legacyStep preserves a separate C.2/C.3 turn; Notify steps never change it.
func (s *pending) legacyStep() {
	if s.responseRunnable() && (!s.legacyRunnable() || s.legacyTurn) {
		s.responseStep()
		s.legacyTurn = false
		return
	}
	if s.epoch != s.legacyMark {
		s.legacyMark, s.legacyCalm = s.epoch, 0
	}
	limits := [3]int{len(s.subs), len(s.phys), len(s.edges)}
	// At most three phase transitions (including the possibly empty edge slab).
	for s.cursor == limits[s.phase] {
		s.phase = (s.phase + 1) % 3
		s.cursor = 0
	}
	s.cleanupOne()
	s.cursor++
	s.sweep--
	s.legacyTurn = true
	if s.epoch == s.legacyMark {
		s.legacyCalm++
	} else {
		s.legacyMark, s.legacyCalm = s.epoch, 0
	}
}

// legacyRunnable is false once the last P+P+E consecutive legacy primitives,
// one visit per slot of the ring, changed nothing and nothing changed since:
// every further primitive would be a no-op until the next epoch. The sweep
// allowance remains the worst-case bound; a fixed point only ends it early.
func (s *pending) legacyRunnable() bool {
	return s.sweep > 0 && (s.fullAllowance || !(s.legacyMark == s.epoch && s.legacyCalm >= len(s.subs)+len(s.phys)+len(s.edges)))
}

// responseRunnable is false once one complete Response pass (phase 0 through
// 4, including grants and reconciliations) changed nothing and nothing has
// changed since (see responseStep).
func (s *pending) responseRunnable() bool {
	r := s.responses
	return r != nil && r.sweep > 0 && (s.fullAllowance || r.quiet != s.epoch+1)
}

func (s *pending) progress(steps int) Progress {
	rr, rb, ready := s.responseProgress()
	nr, nb := false, false
	if s.notify != nil {
		nr, nb = s.notify.sweep > 0, s.notify.pins > 0
	}
	return Progress{Steps: steps, Runnable: s.legacyRunnable() || rr || nr || ((s.wake != nil && s.wake.remaining > 0) || s.cleanupCtl&wakeNotice != 0), BlockedTX: (s.rates != nil && s.rates.blocked > 0) || s.tx > 0 || s.unresolved > 0 || rb || nb || (s.wake != nil && s.wake.blocked > 0), AwaitingOutcome: s.unresolved > 0, QueuedWork: s.queued > 0, ResponseWork: ready, WakeWork: s.cleanupCtl&wakeWork != 0}
}

// WakeView is a read-only scheduling snapshot at the last observed Tick. A
// deadline is exclusive: observe it with Advance, then drain Runnable at that
// same Tick. Flags are not dispatch authority or a promise of a new ticket.
type WakeView struct {
	Progress    Progress
	Deadline    Tick
	HasDeadline bool
}

// Wake scans at most P+W+Q+E primary records, without allocation or a new index.
// Response association deadlines are minima of their pinned subscriber and
// physical deadlines; reserved ticket deadlines are included explicitly. Past
// deadlines are handled by already runnable cleanup, never by polling Wake.
// Recompute after each observed event; committed borrows require external facts.
func (e Engine) Wake() (WakeView, error) {
	s := e.state
	if s == nil {
		return WakeView{}, fail(Invalid)
	}
	v := WakeView{Progress: s.progress(0)}
	include := func(end Tick) {
		if end > s.now && (!v.HasDeadline || end < v.Deadline) {
			v.Deadline, v.HasDeadline = end, true
		}
	}
	if !s.fault {
		for i := range s.subs {
			r := &s.subs[i]
			if r.id != 0 && !terminal(r.state) {
				include(r.end)
			}
		}
		for i := range s.phys {
			r := &s.phys[i]
			if r.id != 0 && !terminal(r.state) {
				include(r.deadline)
				if s.rates != nil && r.state == Reserved {
					a, err := s.rates.bank.Availability(ratelimit.Tick(s.now), ratelimit.Output{Kind: ratelimit.SearchOutput})
					if err == nil && a.Status == ratelimit.TemporaryUnavailable && a.HasAt && Tick(a.At) < r.deadline {
						include(Tick(a.At))
					}
				}
			}
		}
		if s.responses != nil {
			for i := range s.responses.tickets {
				r := &s.responses.tickets[i]
				if r.id != 0 && r.state == deliveryReserved {
					include(r.end)
				}
			}
		}
	}
	if s.notify != nil && !s.fault {
		for i := range s.notify.records {
			r := &s.notify.records[i]
			if r.phase == notifyReserved {
				include(r.reserveEnd)
			}
			if r.outcome == Accepted {
				include(r.historyEnd)
			}
		}
	}
	if s.wake != nil {
		v.Progress.WakeWork = false
		for i := range s.wake.records {
			if s.wakeCollect(&s.wake.records[i], include) {
				v.Progress.WakeWork = true
			}
		}
	}
	return v, nil
}
