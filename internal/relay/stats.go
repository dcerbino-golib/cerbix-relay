package relay

import (
	"context"
	"errors"
	"log/slog"
	"math/bits"
	"sync/atomic"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/service"
	"github.com/dcerbino-golib/cerbix-relay/internal/transport"
)

// class is one outbound dispatch class.
type class uint8

const (
	classSearch class = iota
	classResponse
	classNotify
	classWake
	classes
)

var classNames = [classes]string{"search", "response", "notify", "wake"}

func (c class) String() string { return classNames[c] }

// Closed label tables in the order of transport.PreAttempt and policy.Role.
var preAttemptNames = [preAttempts]string{"unknown", "closed", "endpoint", "payload", "deadline"}
var outcomeNames = [outcomes]string{"unknown", "accepted", "failed", "indeterminate", "not-sent"}
var roleNames = [roles]string{"unknown", "search", "query", "notify", "wake"}

// Bounded counter tables. Indexes are closed codes; nothing grows with traffic.
const (
	roles       = 5                               // policy.Role 1..4
	rejectCodes = 11                              // transport.RejectReason 1..10
	serviceCode = int(service.MetadataDenied) + 2 // closed service codes plus non-service error
	outcomes    = 5                               // service.Outcome 1..4
	preAttempts = 5                               // transport.PreAttempt 1..4
)

// socketRoles indexes transport.SocketRole 1..5 (0 unused).
const socketRoles = 6

// stats holds fixed-size counters. Reader goroutines touch only the atomic
// rejection and kernel-drop tables; every other field belongs to the owner
// goroutine.
type stats struct {
	rejects  [rejectCodes]atomic.Uint64
	drops    [socketRoles]atomic.Uint64 // kernel receive-queue drops per socket role
	ingress  [roles]uint64
	denied   [roles][serviceCode]uint64
	outcome  [classes][outcomes]uint64
	notSent  [classes][preAttempts]uint64
	claims   [classes]uint64
	claimErr [classes]uint64
	wakeEnds [wakeEndKinds]uint64 // last observed service.WakeTerminations
}

// Wake sequence termination reasons, in service.WakeTerminations field order.
const wakeEndKinds = 7

var wakeEndNames = [wakeEndKinds]string{"completed", "deadline", "output-budget", "capacity", "unknown-attempt", "cancelled", "fault"}

func wakeEndCounts(t service.WakeTerminations) [wakeEndKinds]uint64 {
	return [wakeEndKinds]uint64{t.Completed, t.Deadline, t.OutputBudget, t.Capacity, t.UnknownAttempt, t.Cancelled, t.Fault}
}

// wake logs a termination reason only when its counter crosses a power of
// two, so the log stays O(log n) per reason; Completed is logged at Debug.
func (s *stats) wake(log *slog.Logger, t service.WakeTerminations) {
	now := wakeEndCounts(t)
	for i, n := range now {
		last := s.wakeEnds[i]
		if n <= last {
			continue
		}
		s.wakeEnds[i] = n
		if bits.Len64(n) == bits.Len64(last) && !logged(n) {
			continue
		}
		level := slog.LevelInfo
		if i == 0 {
			level = slog.LevelDebug
		}
		log.Log(context.Background(), level, "wake sequence ended", "reason", wakeEndNames[i], "count", n)
	}
}

// logged reports whether a counter that just reached n should be logged:
// only at powers of two, so sustained invalid traffic yields O(log n) lines.
func logged(n uint64) bool { return n&(n-1) == 0 }

func (s *stats) reject(log *slog.Logger, role transport.SocketRole, r transport.RejectReason) {
	i := int(r)
	if i <= 0 || i >= rejectCodes {
		i = 0
	}
	if n := s.rejects[i].Add(1); logged(n) {
		log.Warn("transport rejected ingress", "socket", role.String(), "reason", transport.Rejection{Reason: r}.Error(), "count", n)
	}
}

// kernelDrops adds n newly observed kernel receive-queue drops (SO_RXQ_OVFL)
// for one socket role. They are counted apart from transport rejections,
// policy and rate denials and send failures, and logged only when the role's
// total crosses a power of two.
func (s *stats) kernelDrops(log *slog.Logger, role transport.SocketRole, n uint64) {
	i := int(role)
	if i <= 0 || i >= socketRoles || n == 0 {
		return
	}
	total := s.drops[i].Add(n)
	if bits.Len64(total) != bits.Len64(total-n) {
		log.Warn("kernel receive queue drops", "socket", role.String(), "count", total)
	}
}

func codeOf(err error) int {
	var e service.Error
	if errors.As(err, &e) && e.Code >= service.Invalid && e.Code <= service.MetadataDenied {
		return int(e.Code)
	}
	return serviceCode - 1
}

func (s *stats) deny(log *slog.Logger, role policy.Role, err error) {
	r, c := int(role), codeOf(err)
	if r <= 0 || r >= roles {
		r = 0
	}
	s.denied[r][c]++
	if n := s.denied[r][c]; logged(n) {
		log.Info("service denied ingress", "role", roleNames[r], "reason", errLabel(err), "count", n)
	}
}

// errLabel never includes payload, addresses or identifiers: service errors
// carry only a closed code by contract; other errors are labelled generically.
func errLabel(err error) string {
	var e service.Error
	if errors.As(err, &e) {
		return e.Error()
	}
	return "other"
}

func (s *stats) sent(log *slog.Logger, c class, r transport.SendResult) {
	k := int(r.Kind)
	if k <= 0 || k >= outcomes {
		k = 0
	}
	s.outcome[c][k]++
	n := s.outcome[c][k]
	switch {
	case r.Kind == service.Accepted:
		log.Debug("dispatch accepted", "class", c.String())
	case r.Kind == service.NotSent:
		p := int(r.Reason)
		if p <= 0 || p >= preAttempts {
			p = 0
		}
		s.notSent[c][p]++
		if logged(s.notSent[c][p]) {
			log.Warn("dispatch not sent", "class", c.String(), "reason", preAttemptNames[p], "count", s.notSent[c][p])
		}
	case logged(n):
		log.Warn("dispatch attempt failed", "class", c.String(), "outcome", outcomeNames[k], "errno", int(r.Errno), "count", n)
	}
}

func (s *stats) summary(log *slog.Logger) {
	var rejected, denied, accepted, failed, unknown, notSent uint64
	for i := range s.rejects {
		rejected += s.rejects[i].Load()
	}
	for r := range s.denied {
		for c := range s.denied[r] {
			denied += s.denied[r][c]
		}
	}
	for c := range s.outcome {
		accepted += s.outcome[c][service.Accepted]
		failed += s.outcome[c][service.FailedSend]
		unknown += s.outcome[c][service.Indeterminate]
		notSent += s.outcome[c][service.NotSent]
	}
	var ingress uint64
	for _, n := range s.ingress {
		ingress += n
	}
	log.Info("relay counters", "ingress", ingress, "rejected", rejected, "denied", denied,
		"accepted", accepted, "failed", failed, "indeterminate", unknown, "not_sent", notSent)
	var drops [socketRoles]uint64
	for i := range s.drops {
		drops[i] = s.drops[i].Load()
	}
	log.Info("kernel receive queue drops", "client_ssdp", drops[transport.ClientSSDP], "device_ssdp", drops[transport.DeviceSSDP],
		"device_query", drops[transport.DeviceQuery], "client_wake", drops[transport.ClientWake])
	w := s.wakeEnds
	log.Info("wake sequence terminations", "completed", w[0], "deadline", w[1], "output_budget", w[2],
		"capacity", w[3], "unknown_attempt", w[4], "cancelled", w[5], "fault", w[6])
}
