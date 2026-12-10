package service

import (
	"crypto/sha256"
	"encoding/binary"
	ratelimit "github.com/dcerbino-golib/cerbix-relay/internal/ratelimit"
	"math"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
)

const notifyWireDomain = "cerbix-relay:ssdp:wire:v1"

// notifyKey is exactly 48 bytes on both supported ARM64 toolchains. Only the
// digest is probabilistic. Plan/owner and fixed interface bindings are implicit.
type notifyKey struct {
	digest                                                                   [32]byte
	recipient                                                                [4]byte
	port, bytes                                                              uint16
	device, protocol, kind, subtype, route, ingressSide, egressSide, version uint8
}

type notifyRecord struct {
	key                                                       notifyKey
	serial                                                    uint64
	reservedAt, reserveEnd, dispatchAt, attemptAt, historyEnd Tick
	prev, next, free                                          int32
	phase                                                     uint8
	outcome                                                   Outcome
	flags                                                     uint16
}

const (
	notifyReserved uint8 = iota + 1
	notifyDispatched
	notifySettled
	notifyTerminal
)
const (
	notifyBorrowed uint16 = 1 << iota
	notifyAttemptKnown
	notifyRateHeld
)

type notifyState struct {
	records []notifyRecord
	buckets []int32
	// Future operational registry backing is NOT allocated here. Its slice
	// header and 24*min(E,Q) backing are reserved in the resource envelope.
	window           Tick
	next             uint64
	free             int32
	used, open, pins int
	cursor, sweep    int
}

// NotifyLease identifies one abstract operation, never a SendIntent. Copies do
// not create another dispatch. A stale serial cannot affect a reused slot.
type NotifyLease struct {
	owner  *pending
	serial uint64
	slot   int32
}

// NotifyReservation transfers one owned egress payload to the caller. The
// engine retains no payload, Candidate or parsed graph. M2.6 must bound external
// copies/lease retention and ClaimOnce before any operational transmission.
type NotifyReservation struct {
	Lease    NotifyLease
	Payload  []byte
	Endpoint policy.Endpoint
}

func notifyDigest(wire []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(notifyWireDomain))
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(wire)))
	h.Write(n[:])
	h.Write(wire)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// bucket uses an explicit byte encoding, never native Go memory/padding. The
// table is bounded even under adversarial bucket collisions (lookup <= E).
func (k notifyKey) bucket(count int) int {
	var b [48]byte
	copy(b[:32], k.digest[:])
	copy(b[32:36], k.recipient[:])
	binary.BigEndian.PutUint16(b[36:38], k.port)
	binary.BigEndian.PutUint16(b[38:40], k.bytes)
	copy(b[40:], []byte{k.device, k.protocol, k.kind, k.subtype, k.route, k.ingressSide, k.egressSide, k.version})
	h := uint64(14695981039346656037)
	for _, c := range b {
		h = (h ^ uint64(c)) * 1099511628211
	}
	return int(h & uint64(count-1))
}

func notifyBuckets(entries int) int {
	c := 1
	for c < 2*entries {
		c *= 2
	}
	return c
}

// notifyPrepare is the closed raw/metadata boundary. No key, device ordinal,
// prepared representation or recipient supplied by the caller is trusted.
func (s *pending) notifyPrepare(meta policy.Metadata, raw []byte) (notifyKey, []byte, policy.Endpoint, error) {
	bad := func(err error) (notifyKey, []byte, policy.Endpoint, error) {
		return notifyKey{}, nil, policy.Endpoint{}, err
	}
	if meta.Role != policy.NotifyIngress || len(raw) > s.params.DatagramBytes {
		return bad(fail(MetadataDenied))
	}
	ev, err := s.plan.EvaluateSSDP(meta, raw)
	if err != nil {
		return bad(policyFailure(err))
	}
	cs := ev.Candidates()
	// NOTIFY framing is a single message; device IPv4 addresses are unique.
	if len(cs) != 1 || cs[0].Semantic().Kind() != ssdp.Notify {
		return bad(evaluationFailure(ev))
	}
	c := cs[0]
	device := -1
	for i, d := range s.plan.Devices() {
		if d == c.Device() {
			device = i
			break
		}
	}
	if device < 0 || device > 63 {
		return bad(fail(EgressDenied))
	}
	part, err := s.plan.PrepareSSDP(c)
	if err != nil {
		return bad(fail(EgressDenied))
	}
	dg, err := s.plan.ComposeSSDP([]policy.PreparedMessage{part})
	if err != nil {
		return bad(fail(EgressDenied))
	}
	ep := dg.Endpoint()
	// All binding fields originate in the same Plan, after complete D2 checks.
	if ep.Side != policy.ClientSide || ep.Interface == "" || !ep.SourceIP.Is4() || ep.SourcePort != 1900 || ep.EphemeralSource || !ep.Destination.Addr().Is4() || ep.Destination.Port() == 0 || ep.MulticastTTL < 1 {
		return bad(fail(EgressDenied))
	}
	wire := dg.Payload()
	if len(wire) == 0 || len(wire) > 8192 {
		return bad(fail(EgressDenied))
	}
	k := notifyKey{digest: notifyDigest(wire), recipient: ep.Destination.Addr().As4(), port: ep.Destination.Port(), bytes: uint16(len(wire)), device: uint8(device), protocol: 1, kind: uint8(ssdp.Notify), subtype: uint8(c.Semantic().Subtype()), route: uint8(meta.Route), ingressSide: uint8(meta.Side), egressSide: uint8(ep.Side), version: 1}
	return k, wire, ep, nil
}

func (r *notifyRecord) pinned() bool {
	return (r.phase == notifyDispatched || r.phase == notifySettled) && (r.outcome == 0 || r.flags&(notifyBorrowed|notifyRateHeld) != 0)
}
func (r *notifyRecord) history(now Tick, fault bool) bool {
	return !fault && r.serial != 0 && r.outcome == Accepted && now < r.historyEnd
}
func (r *notifyRecord) unfinished() bool { return r.phase == notifyReserved || r.pinned() }
func (n *notifyState) dirty()            { n.sweep = len(n.records) }

// deadlineReached reports whether the clock move (from, to] reaches the only
// time-based Notify conditions: reservation expiry and history expiry. Other
// transitions (outcomes, rate facts, cancellation, fault) re-arm explicitly.
// It is O(E) comparisons, conservative for terminal or stale records.
func (n *notifyState) deadlineReached(from, to Tick) bool {
	for i := range n.records {
		if r := &n.records[i]; r.serial != 0 &&
			((r.reserveEnd > from && r.reserveEnd <= to) || (r.historyEnd > from && r.historyEnd <= to)) {
			return true
		}
	}
	return false
}
func (n *notifyState) hit(k notifyKey, now Tick, fault bool) bool {
	for i := n.buckets[k.bucket(len(n.buckets))]; i >= 0; i = n.records[i].next {
		r := &n.records[i]
		if r.key == k && r.history(now, fault) {
			return true
		}
	}
	return false
}

// ReserveNotify reserves metadata only. A miss does not establish runtime send
// permission or acquire Q. Full is atomic; no live entry is evicted.
func (e Engine) ReserveNotify(now Tick, meta policy.Metadata, raw []byte) (NotifyReservation, error) {
	s, err := e.begin(now)
	if err != nil {
		return NotifyReservation{}, err
	}
	if s.fault {
		return NotifyReservation{}, fail(Lifecycle)
	}
	scope, err := s.ratePre(meta, len(raw))
	if err != nil {
		return NotifyReservation{}, err
	}
	p, err := s.plan.DedupParameters()
	if err != nil || !p.SSDPEnabled {
		return NotifyReservation{}, fail(Denied)
	}
	if now > Tick(math.MaxInt64-int64(p.Window)) {
		return NotifyReservation{}, fail(Overflow)
	}
	k, wire, ep, err := s.notifyPrepare(meta, raw)
	if err != nil {
		return NotifyReservation{}, err
	}
	if _, err = s.rateSemantic(scope, ratelimit.NotifyAdmission, 1); err != nil {
		return NotifyReservation{}, err
	}
	n := s.notify
	if n == nil {
		n = &notifyState{records: make([]notifyRecord, p.Entries), buckets: make([]int32, notifyBuckets(p.Entries)), window: Tick(p.Window)}
		for i := range n.records {
			n.records[i].free = int32(i + 1)
		}
		n.records[len(n.records)-1].free = -1
		for i := range n.buckets {
			n.buckets[i] = -1
		}
		s.notify = n
	}
	if n.hit(k, now, s.fault) {
		return NotifyReservation{}, fail(Denied)
	}
	if n.free < 0 || n.open >= min(p.Entries, s.params.SSDPQueue) {
		return NotifyReservation{}, fail(Full)
	}
	if n.next == math.MaxUint64 {
		return NotifyReservation{}, fail(Overflow)
	}
	if s.rates != nil && s.rates.notifies == nil {
		s.rates.notifies = direct(p.Entries)
	}
	grant, reserveErr := s.rateReserve(uint8(ratelimit.NotifyOutput), n.free, n.next+1, ratelimit.Output{Kind: ratelimit.NotifyOutput, Device: int(k.device)}, now+n.window)
	if reserveErr != nil {
		return NotifyReservation{}, reserveErr
	}
	cookie := rateNever
	if s.rates != nil {
		cookie = int32(s.rates.bank.Index(grant.lease))
	}
	slot := n.free
	n.free = n.records[slot].free
	n.next++
	bucket := k.bucket(len(n.buckets))
	next := n.buckets[bucket]
	n.records[slot] = notifyRecord{key: k, serial: n.next, reservedAt: now, reserveEnd: now + n.window, prev: -1, next: next, free: cookie, phase: notifyReserved}
	if s.rates != nil {
		n.records[slot].flags |= notifyRateHeld
	}
	if next >= 0 {
		n.records[next].prev = slot
	}
	n.buckets[bucket] = slot
	n.used++
	n.open++
	n.dirty()
	return NotifyReservation{NotifyLease{s, n.next, slot}, wire, ep}, nil
}

func (s *pending) notifyRef(id NotifyLease) (*notifyRecord, error) {
	if id.owner != s || id.serial == 0 || s.notify == nil || id.slot < 0 || int(id.slot) >= len(s.notify.records) {
		return nil, fail(Reference)
	}
	r := &s.notify.records[id.slot]
	if r.serial != id.serial {
		return nil, nil
	}
	return r, nil
}

// notifyChanged maintains counts from independent before/after predicates.
func (n *notifyState) changed(r *notifyRecord, open, pin bool) {
	if open != r.unfinished() {
		if open {
			n.open--
		} else {
			n.open++
		}
	}
	if pin != r.pinned() {
		if pin {
			n.pins--
		} else {
			n.pins++
		}
	}
	n.dirty()
}

// DispatchNotify is a one-use abstract handoff, not an actual attempt. A history
// confirmed since reservation vetoes this operation before ownership is lent.
func (e Engine) DispatchNotify(now Tick, id NotifyLease) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	if s.fault {
		return fail(Lifecycle)
	}
	r, err := s.notifyRef(id)
	if err != nil {
		return err
	}
	if r == nil {
		return fail(Reference)
	}
	if r.phase != notifyReserved {
		return fail(Transition)
	}
	if now >= r.reserveEnd || s.notify.hit(r.key, now, s.fault) {
		if err = s.ratePreflightRevoke(uint8(ratelimit.NotifyOutput), id.slot, r.serial); err != nil {
			return err
		}
		r.phase = notifyTerminal
		s.notify.changed(r, true, false)
		if err = s.rateApply(uint8(ratelimit.NotifyOutput), id.slot, r.serial, ratelimit.RevokedBeforeHandoff); err != nil {
			return err
		}
		if now >= r.reserveEnd {
			return fail(ExpiredTime)
		}
		return fail(Denied)
	}
	if err = s.rateApply(uint8(ratelimit.NotifyOutput), id.slot, r.serial, ratelimit.Handoff); err != nil {
		return err
	}
	r.phase = notifyDispatched
	r.dispatchAt = now
	r.flags |= notifyBorrowed
	s.notify.changed(r, true, false)
	return nil
}

func (s *pending) notifyOutcome(slot int32, r *notifyRecord, o SendOutcome) error {
	if r.phase != notifyDispatched && r.phase != notifySettled {
		return fail(Transition)
	}
	// Reuse the same causal outcome rules as Search without persisting a physical.
	if !validOutcome(&physical{dispatch: r.dispatchAt}, s.now, o) {
		return fail(Invalid)
	}
	if r.outcome != 0 {
		known := r.flags&notifyAttemptKnown != 0
		if r.outcome == o.Kind && known == o.AttemptKnown && r.attemptAt == o.AttemptAt {
			return nil
		}
		if s.rates != nil && r.outcome == NotSent && o.AttemptKnown {
			return s.rateAttemptContradiction(uint8(ratelimit.NotifyOutput), slot, r.serial)
		}
		s.fault = true
		s.dirty()
		return fail(Lifecycle)
	}
	if err := s.rateOutcome(uint8(ratelimit.NotifyOutput), slot, r.serial, o); err != nil {
		return err
	}
	open, pin := r.unfinished(), r.pinned()
	r.outcome = o.Kind
	r.attemptAt = o.AttemptAt
	r.phase = notifySettled
	if o.AttemptKnown {
		r.flags |= notifyAttemptKnown
	}
	// Preserve ownership/outcome even when a post-handoff time sum overflows.
	overflow := o.Kind == Accepted && o.AttemptAt > Tick(math.MaxInt64-int64(s.notify.window))
	if overflow {
		s.fault = true
		s.dirty()
	} else if o.Kind == Accepted {
		r.historyEnd = o.AttemptAt + s.notify.window
	}
	s.notify.changed(r, open, pin)
	if overflow {
		return fail(Overflow)
	}
	return nil
}

func (e Engine) ObserveNotifyOutcome(now Tick, id NotifyLease, o SendOutcome) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	r, err := s.notifyRef(id)
	if err != nil || r == nil {
		return err
	}
	return s.notifyOutcome(id.slot, r, o)
}

func (e Engine) ReturnNotifyTX(now Tick, id NotifyLease) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	r, err := s.notifyRef(id)
	if err != nil || r == nil {
		return err
	}
	if r.phase == notifyReserved || r.phase == notifyTerminal {
		return fail(Transition)
	}
	if r.flags&notifyBorrowed != 0 {
		if err = s.rateApply(uint8(ratelimit.NotifyOutput), id.slot, r.serial, ratelimit.Returned); err != nil {
			return err
		}
		open, pin := r.unfinished(), r.pinned()
		r.flags &^= notifyBorrowed
		s.notify.changed(r, open, pin)
	}
	return nil
}

// CancelNotify revokes only unattempted authority. After handoff it cannot
// attest NotSent or a storage return, and cannot erase a genuine Accepted.
func (e Engine) CancelNotify(now Tick, id NotifyLease) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	r, err := s.notifyRef(id)
	if err != nil || r == nil {
		return err
	}
	if r.phase == notifyReserved {
		if err = s.ratePreflightRevoke(uint8(ratelimit.NotifyOutput), id.slot, r.serial); err != nil {
			return err
		}
		r.phase = notifyTerminal
		s.notify.changed(r, true, false)
		if err = s.rateApply(uint8(ratelimit.NotifyOutput), id.slot, r.serial, ratelimit.RevokedBeforeHandoff); err != nil {
			return err
		}
	}
	return nil
}

// TeardownNotify attests final return. Missing outcomes become Indeterminate,
// never Accepted/NotSent. Known outcomes and their original timestamps persist.
func (e Engine) TeardownNotify(now Tick, id NotifyLease) error {
	s, err := e.begin(now)
	if err != nil {
		return err
	}
	r, err := s.notifyRef(id)
	if err != nil || r == nil {
		return err
	}
	if r.phase == notifyReserved {
		if err = s.ratePreflightRevoke(uint8(ratelimit.NotifyOutput), id.slot, r.serial); err != nil {
			return err
		}
		r.phase = notifyTerminal
		s.notify.changed(r, true, false)
		if err = s.rateApply(uint8(ratelimit.NotifyOutput), id.slot, r.serial, ratelimit.RevokedBeforeHandoff); err != nil {
			return err
		}
		return nil
	}
	if r.phase == notifyTerminal {
		return nil
	}
	var facts ratelimit.Fact = ratelimit.NoFutureAttempt | ratelimit.Returned
	if r.outcome == 0 {
		facts |= ratelimit.Uncertain
	}
	if err = s.rateApply(uint8(ratelimit.NotifyOutput), id.slot, r.serial, facts); err != nil {
		return err
	}
	if r.outcome == 0 {
		if err := s.notifyOutcome(id.slot, r, SendOutcome{Kind: Indeterminate}); err != nil {
			return err
		}
	}
	if r.flags&notifyBorrowed == 0 {
		return nil
	}
	open, pin := r.unfinished(), r.pinned()
	r.flags &^= notifyBorrowed
	s.notify.changed(r, open, pin)
	return nil
}

// notifyStep touches one slot, plus O(1) intrusive links. It NEVER changes Q,
// legacy sweep flags, subscriber membership, Response tickets or authority.
func (s *pending) notifyStep() {
	n := s.notify
	i := n.cursor
	r := &n.records[i]
	if r.serial != 0 {
		if r.phase == notifyReserved && (s.fault || s.now >= r.reserveEnd) {
			if err := s.ratePreflightRevoke(uint8(ratelimit.NotifyOutput), int32(i), r.serial); err != nil {
				return
			}
			r.phase = notifyTerminal
			n.open--
			s.epoch++
		}
		if r.phase == notifyTerminal && s.ratePending(uint8(ratelimit.NotifyOutput), int32(i)) {
			if err := s.rateApply(uint8(ratelimit.NotifyOutput), int32(i), r.serial, ratelimit.RevokedBeforeHandoff); err != nil {
				return
			}
			s.epoch++
		}
		if !s.ratePending(uint8(ratelimit.NotifyOutput), int32(i)) && !r.unfinished() && !r.history(s.now, s.fault) {
			if r.prev >= 0 {
				n.records[r.prev].next = r.next
			} else {
				n.buckets[r.key.bucket(len(n.buckets))] = r.next
			}
			if r.next >= 0 {
				n.records[r.next].prev = r.prev
			}
			if !s.rateRecycle(uint8(ratelimit.NotifyOutput), int32(i)) {
				return
			}
			*r = notifyRecord{free: n.free}
			n.free = int32(i)
			n.used--
			s.epoch++
		}
	}
	n.cursor = (i + 1) % len(n.records)
	n.sweep--
}

// NotifyStatistics scans <= E slots. History/Pinned are overlapping dimensions;
// Recoverable records occupy storage until cleanup. AwaitingOutcome here is
// NOT Progress.AwaitingOutcome, whose historical Search meaning is preserved.
type NotifyStatistics struct {
	Capacity, Records, Reservations, History, Pinned, Recoverable, AwaitingOutcome int
}

func (e Engine) NotifyStatistics() NotifyStatistics {
	if e.state == nil || e.state.notify == nil {
		return NotifyStatistics{}
	}
	s, n := e.state, e.state.notify
	v := NotifyStatistics{Capacity: len(n.records), Records: n.used}
	for i := range n.records {
		r := &n.records[i]
		if r.serial == 0 {
			continue
		}
		liveReserve := r.phase == notifyReserved && !s.fault && s.now < r.reserveEnd
		if liveReserve {
			v.Reservations++
		}
		if r.history(s.now, s.fault) {
			v.History++
		}
		if r.pinned() {
			v.Pinned++
		}
		if r.phase == notifyDispatched && r.outcome == 0 {
			v.AwaitingOutcome++
		}
		if !r.pinned() && !liveReserve && !r.history(s.now, s.fault) {
			v.Recoverable++
		}
	}
	return v
}
