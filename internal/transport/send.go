package transport

import (
	"errors"
	"syscall"

	"github.com/dcerbino-golib/cerbix-relay/internal/service"
)

// PreAttempt explains a NotSent result: no syscall was made and none will be
// made for this Dispatch by the transport.
type PreAttempt uint8

const (
	ReasonClosed   PreAttempt = iota + 1 // transport closed or socket unusable before the syscall
	ReasonEndpoint                       // no socket matches the exact endpoint (no fallback)
	ReasonPayload                        // empty or larger than the role's datagram limit
	ReasonDeadline                       // sampled Tick >= Dispatch.Deadline() (exclusive)
)

// SendResult is the transport fact for one Dispatch. Attempted reports whether
// the sendmsg syscall was entered; AttemptAt is the authentic monotonic sample
// taken immediately before it (never adjusted).
type SendResult struct {
	Kind      service.Outcome
	Attempted bool
	AttemptAt service.Tick
	Errno     syscall.Errno // zero unless the syscall returned an errno
	Reason    PreAttempt    // nonzero only for NotSent
}

// Outcome converts the result to the Coordinator fact. NotSent is produced only
// when no attempt occurred; an attempted syscall is never reported NotSent.
func (r SendResult) Outcome() service.SendOutcome {
	if !r.Attempted {
		return service.SendOutcome{Kind: service.NotSent}
	}
	return service.SendOutcome{Kind: r.Kind, AttemptKnown: true, AttemptAt: r.AttemptAt}
}

func notSent(r PreAttempt) SendResult { return SendResult{Kind: service.NotSent, Reason: r} }

// classifySend maps an attempted sendmsg to an outcome.
//
//   - nil error and n == size: Accepted (local UDP acceptance, not delivery).
//   - nil error and n != size: Indeterminate (a datagram is atomic; a short
//     count is unexplained, so the wire state is unknown).
//   - EAGAIN/EWOULDBLOCK, ENOBUFS, ENOMEM, EMSGSIZE, ENETUNREACH, EHOSTUNREACH,
//     ENETDOWN, EHOSTDOWN, ENODEV, ENXIO, EADDRNOTAVAIL, EACCES, EPERM
//     (e.g. netfilter), EINVAL, EBADF, EDESTADDRREQ, ENOTCONN, EAFNOSUPPORT,
//     EOPNOTSUPP: FailedSend. The kernel reports the datagram was not queued,
//     but the attempt happened and keeps its timestamp (no refund).
//   - EINTR and any other errno: Indeterminate.
func classifySend(n, size int, err error) (service.Outcome, syscall.Errno) {
	if err == nil {
		if n == size {
			return service.Accepted, 0
		}
		return service.Indeterminate, 0
	}
	var e syscall.Errno
	if !errors.As(err, &e) {
		return service.Indeterminate, 0
	}
	switch e {
	case syscall.EAGAIN, syscall.ENOBUFS, syscall.ENOMEM, syscall.EMSGSIZE,
		syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN, syscall.EHOSTDOWN,
		syscall.ENODEV, syscall.ENXIO, syscall.EADDRNOTAVAIL, syscall.EACCES, syscall.EPERM,
		syscall.EINVAL, syscall.EBADF, syscall.EDESTADDRREQ, syscall.ENOTCONN,
		syscall.EAFNOSUPPORT, syscall.EOPNOTSUPP:
		return service.FailedSend, e
	}
	return service.Indeterminate, e
}
