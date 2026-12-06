package service

import (
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	r "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"math"
)

// Wake references authenticate the shared Engine owner, generation and slot.
// Neither a reference nor an Offer is operational transport authority.
type WakeSequenceID struct{ key key }
type WakeAttempt struct{ key key }
type WakeStatistics struct {
	Sequences, Scheduled, Reserved, Handed, Terminal                      int
	WorkCredits, Borrowed, AwaitingOutcome, AwaitingReturn, AwaitingFence int
	CoolingKnown, CoolingUpper                                            int
}

// WakeTerminations counts ended Wake sequences by a closed set of reasons,
// once per sequence when its record is released. It is bounded (fixed size),
// carries no identifier and is distinct from ingress denial (AdmitWake errors)
// and from attempted frame outcomes (ObserveWakeOutcome).
type WakeTerminations struct {
	// Completed: every configured frame was attempted.
	Completed uint64
	// Deadline: the exclusive sequence end was reached, or the next frame
	// could not be paced before it. No catch-up is attempted.
	Deadline uint64
	// OutputBudget: the dedicated Wake output budget denied a frame.
	OutputBudget uint64
	// Capacity: native work, registry record or ledger lease was full.
	Capacity uint64
	// UnknownAttempt: a frame outcome without a known attempt time (failed or
	// indeterminate) ended it, since pacing cannot be derived from it.
	UnknownAttempt uint64
	// Cancelled: explicit cancel, teardown or shutdown.
	Cancelled uint64
	// Fault: an engine fault or contradictory fact.
	Fault uint64
}

const (
	wakeEndCompleted uint8 = iota + 1
	wakeEndDeadline
	wakeEndOutputBudget
	wakeEndCapacity
	wakeEndUnknownAttempt
	wakeEndCancelled
	wakeEndFault
	wakeEnds = wakeEndFault
)

// stop terminates a sequence, keeping the first reason it was given.
func (x *wakeRecord) stop(why uint8) {
	if x.flags&wakeStop == 0 {
		x.stopWhy = why
	}
	x.flags |= wakeStop
}

// WakeTerminations returns the cumulative counters.
func (e Engine) WakeTerminations() WakeTerminations {
	if e.state == nil {
		return WakeTerminations{}
	}
	n := e.state.wakeEnds
	return WakeTerminations{n[0], n[1], n[2], n[3], n[4], n[5], n[6]}
}

type wakeParameters struct {
	interval, cooldown Tick
	count              uint8
}
type wakeDevice struct {
	until Tick
	slot  int32
	flags uint32
}
type wakeRecord struct {
	id, attempt                                                        uint64
	device                                                             policy.DeviceRef
	admitted, due, end, sequenceEnd, dispatch, lastAttempt, firstFence Tick
	outcome                                                            SendOutcome
	wire                                                               [102]byte
	certificate                                                        int32
	flags                                                              uint16
	ordinal, phase, deviceIndex                                        uint8
	stopWhy                                                            uint8 // wakeEnd* reason, in padding
}
type wakeState struct {
	params                                    wakeParameters
	endpoint                                  policy.Endpoint
	records                                   []wakeRecord
	devices                                   []wakeDevice
	indices                                   []int32
	used, cursor, remaining, credits, blocked int32
	nextTime                                  Tick
}

const (
	wakeScheduled uint8 = iota + 1
	wakeReserved
	wakeHanded
)
const (
	wakeStop uint16 = 1 << iota
	wakeCredit
	wakeBorrow
	wakeHasOutcome
	wakeStarted
	wakeFenced
	wakeLastKnown
	wakeBadAttempt
)
const (
	wakeKnown uint32 = iota + 1
	wakeUpper
	wakeUnrepresentable
)
const (
	wakeNotice   uint8 = 1 << 2
	wakeDirty    uint8 = 1 << 3
	wakeHasTime  uint8 = 1 << 4
	wakeWork     uint8 = 1 << 5
	wakeScanWork uint8 = 1 << 6
)
const wakeFloor Tick = 1000000000

func (s *pending) legacyWork() int {
	if s.wake == nil {
		return s.work
	}
	return s.work - int(s.wake.credits)
}
func tickSum(a, b Tick) (Tick, bool) {
	if a < 0 || b < 0 || a > math.MaxInt64-b {
		return 0, false
	}
	return a + b, true
}
func (s *pending) wakeArm() {
	w := s.wake
	if w == nil {
		return
	}
	s.cleanupCtl &^= wakeDirty | wakeHasTime | wakeWork | wakeScanWork
	if w.used == 0 {
		w.remaining = 0
		return
	}
	w.remaining = int32(len(w.records))
	s.cleanupCtl |= wakeDirty
	if w.used > w.blocked {
		s.cleanupCtl |= wakeWork
	}
}
func (s *pending) wakeClock(now Tick) {
	if s.wake != nil && s.cleanupCtl&wakeDirty == 0 && s.cleanupCtl&wakeHasTime != 0 && now >= s.wake.nextTime {
		s.wakeArm()
	}
}
func (s *pending) wakeRef(k key, attempt bool) (*wakeRecord, error) {
	if k.owner != s || k.serial == 0 || s.wake == nil || k.slot < 0 || int(k.slot) >= len(s.wake.records) {
		return nil, fail(Reference)
	}
	x := &s.wake.records[k.slot]
	serial := x.id
	if attempt {
		serial = x.attempt
	}
	if x.id == 0 || serial != k.serial {
		return nil, nil
	}
	if int(x.deviceIndex) >= len(s.wake.devices) || s.wake.devices[x.deviceIndex].slot != k.slot || !s.plan.Owns(x.device) {
		return nil, s.rateFault()
	}
	return x, nil
}

// wakeGrantRef joins a previously authenticated lease/binding to the same
// native device proof used by WakeAttempt entries. Neither the binding's slot
// nor deviceIndex alone is authority. A missing current native is incoherence,
// not a stale Grant: retired Grants were handled before rateGrant.
func (s *pending) wakeGrantRef(w workBinding) (*wakeRecord, error) {
	x, err := s.wakeRef(key{s, w.serial, w.slot}, true)
	if err != nil || x == nil {
		return nil, s.rateFault()
	}
	return x, nil
}

// AdmitWake charges semantic admission only for the published sequence. The
// pre-parser charges remain non-refundable even when a later gate denies it.
func (e Engine) AdmitWake(now Tick, m policy.Metadata, raw []byte) (WakeSequenceID, error) {
	s, err := e.begin(now)
	if err != nil {
		return WakeSequenceID{}, err
	}
	if s.rates == nil || s.fault {
		return WakeSequenceID{}, fail(Lifecycle)
	}
	scope, err := s.ratePre(m, len(raw))
	if err != nil {
		return WakeSequenceID{}, err
	}
	candidate, err := s.plan.EvaluateWoL(m, raw)
	if err != nil {
		return WakeSequenceID{}, fail(Denied)
	}
	prepared, err := s.plan.PrepareWoL(candidate)
	if err != nil {
		return WakeSequenceID{}, fail(Denied)
	}
	params, err := s.plan.WakeParameters()
	if err != nil || !params.Enabled {
		return WakeSequenceID{}, fail(Denied)
	}
	dev := s.rateDevice(prepared.Device())
	if dev < 0 || dev >= s.params.Devices {
		return WakeSequenceID{}, fail(Reference)
	}
	horizon := Tick(params.SendCount)*wakeFloor + Tick(params.SendCount-1)*Tick(params.Interval)
	end, ok := tickSum(now, horizon)
	if !ok || s.next == math.MaxUint64 {
		return WakeSequenceID{}, fail(Overflow)
	}
	if s.wake == nil {
		l := min(params.Queue, s.params.Devices)
		w := &wakeState{params: wakeParameters{Tick(params.Interval), Tick(params.Cooldown), uint8(params.SendCount)}, endpoint: prepared.Endpoint(), records: make([]wakeRecord, l), devices: make([]wakeDevice, s.params.Devices), indices: direct(l)}
		for i := range w.devices {
			w.devices[i].slot = -1
		}
		s.wake = w
	}
	w := s.wake
	d := &w.devices[dev]
	if d.slot >= 0 || d.flags == wakeUnrepresentable || (d.flags != 0 && now < d.until) {
		return WakeSequenceID{}, fail(Denied)
	}
	slot := -1
	for i := range w.records {
		if w.records[i].id == 0 {
			slot = i
			break
		}
	}
	if slot < 0 {
		return WakeSequenceID{}, fail(Full)
	}
	if w.indices[slot] != rateNever {
		return WakeSequenceID{}, s.rateFault()
	}
	ip, _ := scope.ClientIPv4()
	if _, err = s.rateSpend(r.Admission{Kind: r.WakeAdmission, Client: ip, Device: dev, Units: 1}); err != nil {
		return WakeSequenceID{}, err
	}
	// All validation/allocation precedes this non-fallible publication.
	s.next++
	w.records[slot] = wakeRecord{id: s.next, device: prepared.Device(), deviceIndex: uint8(dev), admitted: now, due: now, end: end, sequenceEnd: end, certificate: rateNever, phase: wakeScheduled, wire: prepared.Payload()}
	d.slot = int32(slot)
	w.used++
	s.wakeArm()
	return WakeSequenceID{key{s, s.next, int32(slot)}}, nil
}

// nextWakeSlot is shared with the coordinator's registry-Full preflight:
// denial terminates the same eligible sequence without publishing a reservation.
func (s *pending) nextWakeSlot(now Tick) int {
	w := s.wake
	best := -1
	for i := range w.records {
		x := &w.records[i]
		if x.id == 0 || x.phase != wakeScheduled || x.flags&wakeStop != 0 {
			continue
		}
		if now >= x.end {
			x.stop(wakeEndDeadline)
			s.wakeArm()
			continue
		}
		if now >= x.due && (best < 0 || x.due < w.records[best].due || (x.due == w.records[best].due && x.id < w.records[best].id)) {
			best = i
		}
	}
	return best
}

func (e Engine) NextWake(now Tick) (WakeAttempt, error) {
	s, err := e.begin(now)
	if err != nil {
		return WakeAttempt{}, err
	}
	if s.rates == nil || s.fault {
		return WakeAttempt{}, fail(Lifecycle)
	}
	w := s.wake
	if w == nil {
		return WakeAttempt{}, fail(Denied)
	}
	best := s.nextWakeSlot(now)
	if best < 0 {
		return WakeAttempt{}, fail(Denied)
	}
	x := &w.records[best]
	// Scheduled is a NeverReserved generation. Authenticate both independent
	// certificates and the device link before allocating any ledger/escrow.
	if x.attempt != 0 || x.certificate != rateNever || w.indices[best] != rateNever ||
		x.flags&wakeCredit != 0 || x.ordinal >= w.params.count ||
		int(x.deviceIndex) >= len(w.devices) || w.devices[x.deviceIndex].slot != int32(best) || !s.plan.Owns(x.device) {
		return WakeAttempt{}, s.rateFault()
	}
	if s.workUsed() >= s.params.SSDPQueue {
		x.stop(wakeEndCapacity)
		s.wakeArm()
		return WakeAttempt{}, fail(Full)
	}
	if s.next == math.MaxUint64 {
		return WakeAttempt{}, fail(Overflow)
	}
	out := r.Output{Kind: r.WakeOutput, Device: int(x.deviceIndex)}
	g, err := s.rateReserve(uint8(r.WakeOutput), int32(best), s.next+1, out, x.end)
	if err != nil {
		// A denial with Ready budget availability was a full ledger.
		why := uint8(wakeEndOutputBudget)
		if s.fault {
			why = wakeEndFault
		} else if a, e := s.rates.bank.Availability(r.Tick(s.now), out); e == nil && a.Status == r.Ready {
			why = wakeEndCapacity
		}
		x.stop(why)
		s.wakeArm()
		return WakeAttempt{}, err
	}
	// Reserve has authenticated the ledger index; POD publication cannot fail.
	x.certificate = int32(s.rates.bank.Index(g.lease))
	s.next++
	x.attempt = s.next
	x.ordinal++
	x.phase = wakeReserved
	x.flags |= wakeCredit
	w.credits++
	s.work++
	s.wakeArm()
	return WakeAttempt{key{s, x.attempt, int32(best)}}, nil
}
func (e Engine) HandoffWake(now Tick, a WakeAttempt) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	x, err := s.wakeRef(a.key, true)
	if err != nil || x == nil {
		return fail(Reference)
	}
	if s.fault || x.flags&wakeStop != 0 {
		return fail(Lifecycle)
	}
	if x.phase != wakeReserved {
		return fail(Transition)
	}
	if now >= x.end {
		x.stop(wakeEndDeadline)
		s.wakeArm()
		return fail(ExpiredTime)
	}
	if err = s.rateApply(uint8(r.WakeOutput), a.key.slot, x.attempt, r.Handoff); err != nil {
		return err
	}
	x.dispatch = now
	x.phase = wakeHanded
	x.flags |= wakeBorrow
	s.wake.blocked++
	s.wakeArm()
	return nil
}
func (e Engine) WakeOffer(now Tick, a WakeAttempt) (Offer, error) {
	s, err := e.begin(now)
	if err != nil {
		return Offer{}, err
	}
	x, err := s.wakeRef(a.key, true)
	if err != nil || x == nil {
		return Offer{}, fail(Reference)
	}
	if s.rates == nil || s.fault || x.flags&wakeStop != 0 {
		return Offer{}, fail(Lifecycle)
	}
	if x.phase != wakeHanded || x.flags&wakeBorrow == 0 {
		return Offer{}, fail(Transition)
	}
	if now >= x.end {
		return Offer{}, fail(ExpiredTime)
	}
	l, i, err := s.rateLease(uint8(r.WakeOutput), a.key.slot, x.attempt)
	if err != nil {
		return Offer{}, err
	}
	if i < 0 {
		return Offer{}, fail(Reference)
	}
	return Offer{Grant{l}, x.wire[:], s.wake.endpoint}, nil
}

// wakeEvidence rejects illegal temporal authority while retaining financial
// evidence. Spent is not a native Started nor a replacement timestamp.
func (s *pending) wakeEvidence(slot int32, x *wakeRecord) error {
	l, i, err := s.rateLease(uint8(r.WakeOutput), slot, x.attempt)
	if err != nil {
		return err
	}
	fault := s.rateFault()
	if i >= 0 {
		if err = s.rateApplyIndex(l, i, r.Spent); err != nil {
			return err
		}
	}
	x.stop(wakeEndFault)
	x.flags |= wakeBadAttempt
	s.wakeArm()
	return fault
}
func (s *pending) wakeTimeValid(x *wakeRecord, at Tick) bool {
	if at < x.dispatch || at > s.now || at < 0 || at >= x.end || (x.flags&wakeFenced != 0 && at > x.firstFence) {
		return false
	}
	if x.flags&wakeStarted != 0 {
		return at == x.lastAttempt
	}
	if x.flags&wakeLastKnown != 0 && (at < x.lastAttempt || at-x.lastAttempt < s.wake.params.interval) {
		return false
	}
	return true
}
func (s *pending) wakeDebt(x *wakeRecord, at Tick, upper bool) bool {
	d := &s.wake.devices[x.deviceIndex]
	end, ok := tickSum(at, s.wake.params.cooldown)
	if !ok {
		d.flags = wakeUnrepresentable
		s.rateFault()
		return false
	}
	if d.flags == wakeUnrepresentable {
		return false
	}
	if end >= d.until {
		d.until = end
		if upper {
			d.flags = wakeUpper
		} else {
			d.flags = wakeKnown
		}
	}
	return true
}
func (s *pending) wakePace(x *wakeRecord, at Tick) {
	if x.ordinal >= s.wake.params.count || x.flags&wakeStop != 0 {
		return
	}
	if at >= x.end || s.wake.params.interval >= x.end-at {
		x.stop(wakeEndDeadline)
		return
	}
	x.due = at + s.wake.params.interval
}
func (s *pending) wakeStarted(slot int32, x *wakeRecord, at Tick) error {
	if x.phase != wakeHanded {
		return fail(Transition)
	}
	if x.flags&wakeHasOutcome != 0 && x.outcome.Kind == NotSent {
		return s.wakeEvidence(slot, x)
	}
	if !s.wakeTimeValid(x, at) {
		return s.wakeEvidence(slot, x)
	}
	if x.flags&wakeStarted != 0 {
		return nil
	}
	// Overflow is preflighted before accepting temporal authority. It is still
	// attempted evidence, so it cannot make a later NotSent refundable.
	if _, ok := tickSum(at, s.wake.params.cooldown); !ok {
		s.wake.devices[x.deviceIndex].flags = wakeUnrepresentable
		return s.wakeEvidence(slot, x)
	}
	if err := s.rateApply(uint8(r.WakeOutput), slot, x.attempt, r.Started); err != nil {
		return err
	}
	x.lastAttempt = at
	x.flags |= wakeStarted | wakeLastKnown
	s.wakeDebt(x, at, false)
	s.wakePace(x, at)
	s.wakeArm()
	return nil
}
func (e Engine) ObserveWakeOutcome(now Tick, a WakeAttempt, o SendOutcome) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	x, err := s.wakeRef(a.key, true)
	if err != nil || x == nil {
		return err
	}
	if x.phase != wakeHanded {
		return fail(Transition)
	}
	if o.Kind < Accepted || o.Kind > NotSent || (o.Kind == NotSent && (o.AttemptKnown || o.AttemptAt != 0)) || (!o.AttemptKnown && (o.AttemptAt != 0 || (o.Kind != NotSent && o.Kind != Indeterminate))) {
		return fail(Invalid)
	}
	if _, _, err = s.rateLease(uint8(r.WakeOutput), a.key.slot, x.attempt); err != nil {
		return err
	}
	if x.flags&wakeHasOutcome != 0 {
		if x.outcome == o {
			return nil
		}
		if o.AttemptKnown {
			return s.wakeEvidence(a.key.slot, x)
		}
		return s.rateFault()
	}
	if o.AttemptKnown && !s.wakeTimeValid(x, o.AttemptAt) {
		return s.wakeEvidence(a.key.slot, x)
	}
	if o.Kind == NotSent && x.flags&(wakeStarted|wakeBadAttempt) != 0 {
		return s.wakeEvidence(a.key.slot, x)
	}
	if o.AttemptKnown {
		if _, ok := tickSum(o.AttemptAt, s.wake.params.cooldown); !ok {
			s.wake.devices[x.deviceIndex].flags = wakeUnrepresentable
			return s.wakeEvidence(a.key.slot, x)
		}
	}
	// Unknown outcome may arrive after an already attested first fence.
	// Preflight its prudential debt before committing financial/native facts.
	overflow := false
	if o.Kind == Indeterminate && !o.AttemptKnown && x.flags&wakeStarted == 0 && x.flags&wakeFenced != 0 && s.wake.devices[x.deviceIndex].flags != wakeUnrepresentable {
		_, ok := tickSum(x.firstFence, s.wake.params.cooldown)
		overflow = !ok
		if overflow {
			s.rateFault()
		}
	}
	facts := r.Uncertain
	switch o.Kind {
	case Accepted, FailedSend:
		facts = r.Spent
	case NotSent:
		facts = r.NotSent
	case Indeterminate:
		if o.AttemptKnown {
			facts = r.Spent
		}
	}
	if err = s.rateApply(uint8(r.WakeOutput), a.key.slot, x.attempt, facts); err != nil {
		return err
	}
	x.outcome = o
	x.flags |= wakeHasOutcome
	if o.AttemptKnown {
		x.lastAttempt = o.AttemptAt
		x.flags |= wakeStarted | wakeLastKnown
		s.wakeDebt(x, o.AttemptAt, false)
		s.wakePace(x, o.AttemptAt)
	} else if o.Kind == NotSent {
		s.wakePace(x, now)
	} else {
		x.stop(wakeEndUnknownAttempt)
		if x.flags&wakeFenced != 0 && x.flags&wakeStarted == 0 {
			s.wakeDebt(x, x.firstFence, true)
		}
	}
	s.wakeFinish(a.key.slot, x)
	s.wakeArm()
	if overflow {
		return fail(Lifecycle)
	}
	return nil
}
func (s *pending) wakeClosure(slot int32, x *wakeRecord) error {
	if x.phase != wakeHanded {
		return fail(Transition)
	}
	if x.flags&wakeFenced != 0 {
		return nil
	}
	if _, _, err := s.rateLease(uint8(r.WakeOutput), slot, x.attempt); err != nil {
		return err
	}
	overflow := false
	if s.wake.devices[x.deviceIndex].flags != wakeUnrepresentable && x.flags&wakeHasOutcome != 0 && x.outcome.Kind == Indeterminate && !x.outcome.AttemptKnown && x.flags&wakeStarted == 0 {
		_, ok := tickSum(s.now, s.wake.params.cooldown)
		overflow = !ok
		if overflow {
			s.rateFault()
		}
	}
	if err := s.rateApply(uint8(r.WakeOutput), slot, x.attempt, r.NoFutureAttempt); err != nil {
		return err
	}
	x.flags |= wakeFenced
	x.firstFence = s.now
	if x.flags&wakeHasOutcome != 0 && x.outcome.Kind == Indeterminate && !x.outcome.AttemptKnown && x.flags&wakeStarted == 0 {
		s.wakeDebt(x, x.firstFence, true)
	}
	s.wakeFinish(slot, x)
	s.wakeArm()
	if overflow {
		return fail(Lifecycle)
	}
	return nil
}
func (e Engine) ReturnWakeTX(now Tick, a WakeAttempt) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	x, err := s.wakeRef(a.key, true)
	if err != nil || x == nil {
		return err
	}
	if x.phase != wakeHanded {
		return fail(Transition)
	}
	if _, _, err = s.rateLease(uint8(r.WakeOutput), a.key.slot, x.attempt); err != nil {
		return err
	}
	if x.flags&wakeBorrow == 0 {
		return nil
	}
	if err = s.rateApply(uint8(r.WakeOutput), a.key.slot, x.attempt, r.Returned); err != nil {
		return err
	}
	x.flags &^= wakeBorrow
	s.wakeFinish(a.key.slot, x)
	s.wakeArm()
	return nil
}
func (e Engine) CancelWake(now Tick, id WakeSequenceID) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	x, err := s.wakeRef(id.key, false)
	if err != nil || x == nil {
		return err
	}
	if x.attempt != 0 {
		if _, _, err = s.rateLease(uint8(r.WakeOutput), id.key.slot, x.attempt); err != nil {
			return err
		}
	}
	if x.flags&wakeStop != 0 {
		return nil
	}
	x.stop(wakeEndCancelled)
	s.wakeArm()
	return nil
}
func (e Engine) TeardownWake(now Tick, a WakeAttempt) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	x, err := s.wakeRef(a.key, true)
	if err != nil || x == nil {
		return err
	}
	if x.phase != wakeHanded {
		return fail(Transition)
	}
	facts := r.Returned | r.NoFutureAttempt
	if x.flags&wakeHasOutcome == 0 {
		facts |= r.Uncertain
	}
	overflow := false
	if s.wake.devices[x.deviceIndex].flags != wakeUnrepresentable && x.flags&wakeStarted == 0 && (x.flags&wakeHasOutcome == 0 || x.outcome.Kind == Indeterminate) {
		at := now
		if x.flags&wakeFenced != 0 {
			at = x.firstFence
		}
		_, ok := tickSum(at, s.wake.params.cooldown)
		overflow = !ok
		if overflow {
			s.rateFault()
		}
	}
	if err = s.rateApply(uint8(r.WakeOutput), a.key.slot, x.attempt, facts); err != nil {
		return err
	}
	x.stop(wakeEndCancelled)
	if x.flags&wakeFenced == 0 {
		x.flags |= wakeFenced
		x.firstFence = now
	}
	if x.flags&wakeHasOutcome == 0 {
		x.flags |= wakeHasOutcome
		x.outcome = SendOutcome{Kind: Indeterminate}
	}
	if x.outcome.Kind == Indeterminate && !x.outcome.AttemptKnown && x.flags&wakeStarted == 0 {
		s.wakeDebt(x, x.firstFence, true)
	}
	x.flags &^= wakeBorrow
	s.wakeFinish(a.key.slot, x)
	s.wakeArm()
	if overflow {
		return fail(Lifecycle)
	}
	return nil
}

// Final native retirement is later than ledger retirement when a result or
// borrower is unresolved. The wire is never reused until that final boundary.
func (s *pending) wakeFinish(slot int32, x *wakeRecord) {
	w := s.wake
	if x.id == 0 {
		return
	}
	if int(x.deviceIndex) >= len(w.devices) || w.devices[x.deviceIndex].slot != slot {
		s.rateFault()
		return
	}
	if x.attempt == 0 {
		if _, _, err := s.rateLease(uint8(r.WakeOutput), slot, 0); err != nil {
			return
		}
	}
	if x.attempt != 0 {
		if s.ratePending(uint8(r.WakeOutput), slot) {
			return
		}
		if x.phase == wakeHanded && (x.flags&wakeBorrow != 0 || x.flags&wakeHasOutcome == 0) {
			return
		}
		if !s.rateRecycle(uint8(r.WakeOutput), slot) {
			return
		}
		if x.phase == wakeHanded {
			w.blocked--
		}
		if x.flags&wakeCredit != 0 {
			s.work--
			w.credits--
			x.flags &^= wakeCredit
			if !s.fault && s.responses != nil && s.responses.used > 0 {
				s.cleanupCtl |= wakeNotice
			}
		}
		s.epoch++ // a recycled lease (and possibly a work credit) is free again
		x.attempt = 0
		x.certificate = rateNever
		x.phase = wakeScheduled
		x.flags &^= wakeStarted | wakeFenced | wakeBorrow | wakeHasOutcome | wakeBadAttempt
		x.outcome = SendOutcome{}
		x.firstFence = 0
	}
	switch {
	case s.fault:
		x.stop(wakeEndFault)
	case x.ordinal >= w.params.count:
		x.stop(wakeEndCompleted)
	case s.now >= x.end:
		x.stop(wakeEndDeadline)
	}
	if x.flags&wakeStop != 0 {
		if x.stopWhy >= 1 && x.stopWhy <= wakeEnds {
			s.wakeEnds[x.stopWhy-1]++
		}
		w.devices[x.deviceIndex].slot = -1
		*x = wakeRecord{}
		w.used--
		s.epoch++
	}
}
func (s *pending) wakeCollect(x *wakeRecord, include func(Tick)) bool {
	if x.id == 0 || x.flags&wakeStop != 0 || s.fault {
		return false
	}
	include(x.end)
	if x.phase == wakeScheduled {
		if x.due > s.now {
			include(x.due)
		} else {
			return true
		}
	}
	return x.phase == wakeReserved
}
func (s *pending) wakeStep() {
	w := s.wake
	if w == nil || w.remaining == 0 {
		s.cleanupCtl &^= wakeNotice
		if !s.fault && s.responses != nil && s.responses.used > 0 {
			s.dirty()
		}
		return
	}
	slot := w.cursor
	x := &w.records[slot]
	w.cursor = (w.cursor + 1) % int32(len(w.records))
	w.remaining--
	if x.id != 0 {
		if s.fault {
			x.stop(wakeEndFault)
		} else if s.now >= x.end {
			x.stop(wakeEndDeadline)
		}
		if x.flags&wakeStop != 0 && x.phase == wakeReserved {
			if err := s.rateApply(uint8(r.WakeOutput), slot, x.attempt, r.RevokedBeforeHandoff); err == nil {
				s.wakeFinish(slot, x)
			}
		} else {
			s.wakeFinish(slot, x)
		}
	}
	include := func(t Tick) {
		if t > s.now && (s.cleanupCtl&wakeHasTime == 0 || t < w.nextTime) {
			w.nextTime = t
			s.cleanupCtl |= wakeHasTime
		}
	}
	if s.wakeCollect(x, include) {
		s.cleanupCtl |= wakeScanWork
	}
	if w.remaining == 0 {
		if s.cleanupCtl&wakeHasTime != 0 && w.nextTime <= s.now {
			w.remaining = int32(len(w.records))
			s.cleanupCtl &^= wakeHasTime | wakeScanWork
		} else {
			s.cleanupCtl &^= wakeDirty | wakeWork
			if s.cleanupCtl&wakeScanWork != 0 {
				s.cleanupCtl |= wakeWork
			}
		}
	}
}
func (e Engine) WakeStatistics() WakeStatistics {
	s := e.state
	if s == nil || s.wake == nil {
		return WakeStatistics{}
	}
	w := s.wake
	v := WakeStatistics{Sequences: int(w.used), WorkCredits: int(w.credits)}
	for i := range w.records {
		x := &w.records[i]
		if x.id == 0 {
			continue
		}
		switch x.phase {
		case wakeScheduled:
			v.Scheduled++
		case wakeReserved:
			v.Reserved++
		case wakeHanded:
			v.Handed++
		}
		if x.flags&wakeStop != 0 {
			v.Terminal++
		}
		if x.flags&wakeBorrow != 0 {
			v.Borrowed++
			v.AwaitingReturn++
		}
		if x.phase == wakeHanded && x.flags&wakeHasOutcome == 0 {
			v.AwaitingOutcome++
		}
		if x.phase == wakeHanded && x.flags&wakeHasOutcome != 0 && x.outcome.Kind == Indeterminate && !x.outcome.AttemptKnown && x.flags&(wakeFenced|wakeStarted) == 0 {
			v.AwaitingFence++
		}
	}
	for _, d := range w.devices {
		if s.now < d.until {
			if d.flags == wakeKnown {
				v.CoolingKnown++
			}
			if d.flags == wakeUpper {
				v.CoolingUpper++
			}
		}
	}
	return v
}
