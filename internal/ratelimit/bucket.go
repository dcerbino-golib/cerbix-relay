// Package ratelimit provides pure single-owner temporal accounting. A token or
// lease never establishes policy eligibility or operational send authority.
package ratelimit

import "math"

type Tick int64

const scale uint64 = 1000000000

type Spec struct{ PerSecond, Burst uint64 }
type Bucket struct {
	available, held uint64
	last            Tick
}
type Status uint8

const (
	Ready Status = iota + 1
	Impossible
	TemporaryUnavailable
	BlockedExternal
	NoRepresentableTick
	Full
)

type Availability struct {
	Status Status
	At     Tick
	HasAt  bool
}
type Code uint8

const (
	Invalid Code = iota + 1
	Clock
	Overflow
	Reference
	Transition
	Contradiction
	Faulted
)

type Error struct{ Code Code }

func (e Error) Error() string {
	switch e.Code {
	case Clock:
		return "ratelimit: clock"
	case Overflow:
		return "ratelimit: overflow"
	case Reference:
		return "ratelimit: reference"
	case Transition:
		return "ratelimit: transition"
	case Contradiction:
		return "ratelimit: contradiction"
	case Faulted:
		return "ratelimit: fault"
	}
	return "ratelimit: invalid"
}
func fail(c Code) error { return Error{c} }
func valid(s Spec) bool { return s.PerSecond > 0 && s.Burst > 0 && s.Burst <= math.MaxUint64/scale }
func ceil(a, b uint64) uint64 {
	q := a / b
	if a%b != 0 {
		q++
	}
	return q
}
func fresh(s Spec, now Tick) Bucket { return Bucket{available: s.Burst * scale, last: now} }
func (v Bucket) refill(s Spec, now Tick) (Bucket, error) {
	if !valid(s) || v.held > s.Burst || v.available > (s.Burst-v.held)*scale {
		return Bucket{}, fail(Invalid)
	}
	if now < 0 || now < v.last {
		return Bucket{}, fail(Clock)
	}
	cap := (s.Burst - v.held) * scale
	need := cap - v.available
	dt := uint64(now - v.last)
	if dt >= ceil(need, s.PerSecond) {
		v.available = cap
	} else {
		v.available += dt * s.PerSecond
	}
	v.last = now
	return v, nil
}
func (v Bucket) availability(s Spec, now Tick, n uint64) Availability {
	if n > s.Burst {
		return Availability{Status: Impossible}
	}
	if n > s.Burst-v.held {
		return Availability{Status: BlockedExternal}
	}
	if v.available >= n*scale {
		return Availability{Ready, now, true}
	}
	wait := ceil(n*scale-v.available, s.PerSecond)
	if wait > uint64(math.MaxInt64-int64(now)) {
		return Availability{Status: NoRepresentableTick}
	}
	return Availability{TemporaryUnavailable, now + Tick(wait), true}
}
