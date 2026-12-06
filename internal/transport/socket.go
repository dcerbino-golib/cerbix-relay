package transport

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/service"
)

// ErrClosed is returned by Receive after Close.
var ErrClosed = errors.New("transport: closed")

// ErrEgressOnly is returned by Receive on a socket without an ingress role.
var ErrEgressOnly = errors.New("transport: egress-only socket")

// sysConn is the platform socket. recv blocks on the runtime poller until a
// datagram, deadline or close; send never waits for writability: before is
// called immediately before the syscall and may veto it.
type sysConn interface {
	recv(buf, oob []byte) (ingressFacts, error)
	send(payload, oob []byte, to netip.AddrPort, before func() bool) (attempted bool, n int, err error)
	setReadDeadline(time.Time) error
	close() error
}

// Socket is one opened socket of the topology. Receive may be called by one
// reader goroutine per socket; its Payload aliases the socket's own buffer and
// is valid only until the next Receive on the same Socket.
type Socket struct {
	spec    SocketSpec
	ifindex int
	conn    sysConn
	buf     []byte // exactly RecvLimit bytes
	oob     []byte
	origin  func(netip.Addr) policy.Origin
	drops   dropCounter   // reader goroutine only
	dropped atomic.Uint64 // published copy of drops.total
}

func (s *Socket) Spec() SocketSpec { return s.spec }

// Datagram is one accepted ingress datagram with kernel-attested metadata.
// Acceptance here is structural only; policy and service still decide.
type Datagram struct {
	Metadata policy.Metadata
	Payload  []byte
}

// Receive blocks for the next datagram. A Rejection means one datagram was
// consumed and dropped; other errors are I/O or lifecycle errors.
func (s *Socket) Receive() (Datagram, error) {
	if s.spec.Ingress == 0 {
		return Datagram{}, ErrEgressOnly
	}
	f, err := s.conn.recv(s.buf, s.oob)
	if err != nil {
		return Datagram{}, err
	}
	s.observeDrops(f)
	m, err := s.spec.metadata(s.ifindex, f, wordSize, s.origin)
	if err != nil {
		return Datagram{}, err
	}
	return Datagram{Metadata: m, Payload: s.buf[:f.n]}, nil
}

// observeDrops records the kernel receive-queue drop count carried by any
// received datagram whose control data is intact, including datagrams that
// are rejected afterwards: the count is a fact about the socket, not about
// the datagram. Truncated or malformed control data is never trusted.
func (s *Socket) observeDrops(f ingressFacts) {
	if f.ctrunc {
		return
	}
	if c, bad := parseControl(f.oob, wordSize); bad == 0 && c.hasDrops {
		if s.drops.observe(c.drops) != 0 {
			s.dropped.Store(s.drops.total)
		}
	}
}

// KernelDrops returns the datagrams the kernel dropped because this socket's
// receive queue was full (SO_RXQ_OVFL), as observed so far. A drop becomes
// visible only when a later datagram is received on the same socket. It is
// safe to call from any goroutine.
func (s *Socket) KernelDrops() uint64 { return s.dropped.Load() }

// SetReadDeadline bounds a blocked Receive (for orderly shutdown in M3.2).
func (s *Socket) SetReadDeadline(t time.Time) error { return s.conn.setReadDeadline(t) }

// Transport owns every socket of one topology. Send and Close belong to the
// single Coordinator owner (T1); Receive runs on per-socket readers.
type Transport struct {
	caps    Capabilities
	specs   []SocketSpec
	sockets []*Socket
	scratch []byte // one bounded payload copy for the synchronous syscall
	oob     []byte
	closed  bool
}

func (t *Transport) Capabilities() Capabilities { return t.caps }

// Sockets returns the opened sockets (ingress and egress-only) in topology order.
func (t *Transport) Sockets() []*Socket { return append([]*Socket(nil), t.sockets...) }

// Close closes every socket once; blocked Receive calls return an error.
func (t *Transport) Close() error {
	if t.closed {
		return nil
	}
	t.closed = true
	return closeAll(t.sockets)
}

func closeAll(socks []*Socket) error {
	var errs []error
	for i := len(socks) - 1; i >= 0; i-- {
		if err := socks[i].conn.close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// openAll opens every spec in order. On any failure all sockets already opened
// are closed (reverse order) and no partial topology is returned.
func openAll(specs []SocketSpec, open func(SocketSpec) (*Socket, error)) ([]*Socket, error) {
	out := make([]*Socket, 0, len(specs))
	for _, s := range specs {
		k, err := open(s)
		if err != nil {
			return nil, errors.Join(err, closeAll(out))
		}
		out = append(out, k)
	}
	return out, nil
}

func newTransport(caps Capabilities, socks []*Socket) *Transport {
	limit := MaxWakeDatagram
	for _, s := range socks {
		limit = max(limit, s.spec.RecvLimit)
	}
	specs := make([]SocketSpec, len(socks))
	for i, s := range socks {
		specs[i] = s.spec
	}
	return &Transport{caps: caps, specs: specs, sockets: socks, scratch: make([]byte, limit), oob: make([]byte, oobSpace)}
}

// Send transmits exactly one claimed Dispatch on the unique socket that matches
// its endpoint. now is sampled immediately before the syscall; a sample at or
// after Dispatch.Deadline() aborts without an attempt. The payload is never
// rewritten, retried or rerouted. Send does not report facts to the
// Coordinator; the caller attests Started/Outcome/Returned/Closure (M3.2).
func (t *Transport) Send(d service.Dispatch, now func() service.Tick) SendResult {
	return t.send(d.Payload(), d.Endpoint(), d.Deadline(), now)
}

func (t *Transport) send(payload string, e policy.Endpoint, deadline service.Tick, now func() service.Tick) SendResult {
	if t == nil || t.closed || now == nil {
		return notSent(ReasonClosed)
	}
	i := egressSocket(t.specs, e)
	if i < 0 {
		return notSent(ReasonEndpoint)
	}
	s := t.sockets[i]
	if len(payload) == 0 || len(payload) > len(t.scratch) || s.spec.RecvLimit > 0 && len(payload) > s.spec.RecvLimit {
		return notSent(ReasonPayload)
	}
	n := copy(t.scratch, payload)
	oob := encodePktinfo(t.oob, s.ifindex, e.SourceIP, wordSize)
	var at service.Tick
	late := false
	attempted, written, err := s.conn.send(t.scratch[:n], oob, e.Destination, func() bool {
		at = now()
		late = at >= deadline
		return !late
	})
	if !attempted {
		if late {
			return notSent(ReasonDeadline)
		}
		return notSent(ReasonClosed)
	}
	kind, errno := classifySend(written, n, err)
	return SendResult{Kind: kind, Attempted: true, AttemptAt: at, Errno: errno}
}
