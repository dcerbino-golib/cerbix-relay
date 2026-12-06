// Package relay is the M3.2 runtime: it connects the Linux UDP transport to the
// pure service.Coordinator through one serialized owner goroutine. It adds no
// protocol policy, correlation, rate accounting or scheduling of its own.
//
// The package is named relay rather than runtime to avoid shadowing the
// standard library package.
package relay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"syscall"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/preflight"
	"github.com/dcerbino-golib/cerbix-relay/internal/service"
	"github.com/dcerbino-golib/cerbix-relay/internal/transport"
)

var (
	// ErrFault reports a global Coordinator fault. Operational traffic stopped;
	// the process should exit non-zero for a supervised restart (T8).
	ErrFault = errors.New("relay: coordinator fault")
	// ErrClock reports a monotonic clock regression (T2).
	ErrClock = errors.New("relay: clock regression")
	// ErrPreflight reports a configuration rejected by the static preflight gate.
	ErrPreflight = errors.New("relay: configuration rejected by preflight")
	// ErrQuiescence reports Advance still runnable after maxDrain calls at one Tick.
	ErrQuiescence = errors.New("relay: coordinator did not quiesce")
	// ErrReader reports an unexpected ingress socket error.
	ErrReader = errors.New("relay: ingress socket failed")
)

// maxDrain bounds Advance calls at one fixed Tick. It exceeds the documented
// loose composed bound (2Q+1)*ceil(B/31)+(2Q+2)*Q = 142807061 at Q=128; reaching
// it means the Coordinator contract was violated, which is treated as fatal.
const maxDrain = 1 << 28

// TopologyInterval bounds how long a change of the live interface topology
// (F2) can go unnoticed while the relay is otherwise idle.
const TopologyInterval = time.Second

// source is one ingress socket. Receive's payload aliases the socket buffer
// and stays valid only until the next Receive on the same source.
// KernelDrops is the socket's observed kernel receive-queue drop total.
type source interface {
	Spec() transport.SocketSpec
	Receive() (transport.Datagram, error)
	KernelDrops() uint64
}

// link is the opened transport as used by the owner: Send, Close and
// CheckTopology belong to the owner goroutine only.
type link interface {
	Sources() []source
	Send(service.Dispatch, func() service.Tick) transport.SendResult
	CheckTopology() error
	Close() error
}

type transportLink struct{ t *transport.Transport }

func (l transportLink) Sources() []source {
	var out []source
	for _, s := range l.t.Sockets() {
		if s.Spec().Ingress != 0 {
			out = append(out, s)
		}
	}
	return out
}
func (l transportLink) Send(d service.Dispatch, now func() service.Tick) transport.SendResult {
	return l.t.Send(d, now)
}
func (l transportLink) CheckTopology() error { return l.t.CheckTopology() }
func (l transportLink) Close() error         { return l.t.Close() }

func openTransport(cfg config.Config) (link, error) {
	t, err := transport.Open(cfg)
	if err != nil {
		return nil, err
	}
	return transportLink{t}, nil
}

// deps are the injectable collaborators; tests replace clock and open.
type deps struct {
	log   *slog.Logger
	clock Clock
	open  func(config.Config) (link, error)
	// observe, if set, is called on the owner goroutine (tests only).
	observe func(event, transport.SocketRole, service.Coordinator)
	// watch, if set, delivers the periodic topology checks (F2); nil disables
	// them (tests). Errno-triggered checks run regardless.
	watch <-chan time.Time
}

// event is a test observation point on the owner goroutine.
type event uint8

const (
	evIdle    event = iota + 1 // about to block in select
	evIngress                  // one datagram processed, buffer not yet released
	evTimer                    // the armed timer fired
)

// Run validates cfg, opens the transport and serves until ctx is cancelled or
// a fatal condition occurs. It returns nil after an orderly cancellation and a
// non-nil error (ErrFault, ErrClock, ...) when the process should exit non-zero.
// An inert configuration opens no socket and starts no goroutine.
func Run(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	tk := time.NewTicker(TopologyInterval)
	defer tk.Stop()
	return run(ctx, cfg, deps{log: log, clock: NewMonotonicClock(), open: openTransport, watch: tk.C})
}

func run(ctx context.Context, cfg config.Config, d deps) error {
	if err := config.Validate(cfg); err != nil {
		return err
	}
	a, err := preflight.Analyze(cfg)
	if err != nil {
		return err
	}
	if !a.PassesGate() {
		return ErrPreflight
	}
	_, caps, err := transport.Topology(cfg)
	if errors.Is(err, transport.ErrConfig) && caps == (transport.Capabilities{}) {
		d.log.Info("relay inert: no capability enabled; no socket opened")
		<-ctx.Done()
		return nil
	}
	if err != nil {
		return err
	}
	plan, err := policy.Compile(cfg)
	if err != nil {
		return err
	}
	coord, err := service.NewCoordinator(plan)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return nil
	}
	lk, err := d.open(cfg) // all-or-nothing: no partial topology on error
	if err != nil {
		return fmt.Errorf("relay: open transport: %w", err)
	}
	o := newOwner(cfg, coord, lk, d)
	o.start()
	d.log.Info("relay started", "search", caps.Search, "notify", caps.Notify, "wake", caps.Wake,
		"readers", len(o.readers), "queue", cfg.Limits.SSDPQueue)
	loopErr := o.loop(ctx)
	shutErr := o.shutdown()
	err = errors.Join(loopErr, shutErr)
	if err != nil {
		d.log.Error("relay stopped", "error", err.Error())
	} else {
		d.log.Info("relay stopped")
	}
	return err
}

type reader struct {
	src     source
	role    transport.SocketRole
	release chan struct{} // cap 1: owner returns the borrowed buffer
	drops   uint64        // last KernelDrops seen; reader goroutine only
}

type item struct {
	r *reader
	d transport.Datagram
}

// owner is the single goroutine owning the Coordinator, Send and Close (T1).
type owner struct {
	log      *slog.Logger
	clock    Clock
	coord    service.Coordinator
	link     link
	capacity policy.Cost
	observe  func(event, transport.SocketRole, service.Coordinator)
	watch    <-chan time.Time

	readers []*reader
	in      chan item  // unbuffered: at most one datagram in flight per reader
	errs    chan error // cap len(readers): reader failures never block
	stop    chan struct{}
	wg      sync.WaitGroup

	last    service.Tick
	anomaly bool
	stopped bool
	stats   stats
}

func newOwner(cfg config.Config, coord service.Coordinator, lk link, d deps) *owner {
	o := &owner{log: d.log, clock: d.clock, coord: coord, link: lk, observe: d.observe, watch: d.watch,
		capacity: policy.Cost{Datagrams: 1, Messages: cfg.Limits.SSDPMessages, Bytes: cfg.Limits.SSDPDatagramBytes},
		in:       make(chan item), stop: make(chan struct{})}
	for _, s := range lk.Sources() {
		o.readers = append(o.readers, &reader{src: s, role: s.Spec().Role, release: make(chan struct{}, 1)})
	}
	o.errs = make(chan error, len(o.readers))
	o.last = o.clock.Now()
	return o
}

func (o *owner) start() {
	for _, r := range o.readers {
		o.wg.Add(1)
		go o.read(r)
	}
}

// read is the only goroutine calling Receive on its source. After a handoff it
// waits for the owner's release before receiving again, so the borrowed buffer
// is never overwritten while the owner uses it. Backlog stays in the kernel
// socket buffer, whose overflow the kernel drops.
func (o *owner) read(r *reader) {
	defer o.wg.Done()
	for {
		d, err := r.src.Receive()
		if n := r.src.KernelDrops(); n > r.drops {
			o.stats.kernelDrops(o.log, r.role, n-r.drops)
			r.drops = n
		}
		if err != nil {
			var rej transport.Rejection
			if errors.As(err, &rej) {
				o.stats.reject(o.log, r.role, rej.Reason)
				continue
			}
			select {
			case <-o.stop:
				return
			default:
			}
			// Any other error, including an unexpected close before shutdown,
			// would silently disable this capability: it is fatal.
			o.errs <- fmt.Errorf("%w: %s", ErrReader, r.role)
			return
		}
		select {
		case o.in <- item{r, d}:
		case <-o.stop:
			return
		}
		select {
		case <-r.release:
		case <-o.stop:
			return
		}
	}
}

// tick samples the clock for an owner step. A regression is fatal (T2).
func (o *owner) tick() (service.Tick, error) {
	t := o.clock.Now()
	if t < o.last || t < 0 {
		o.anomaly = true
		return o.last, ErrClock
	}
	o.last = t
	return t, nil
}

// sample is passed to transport.Send and runs on the owner goroutine
// immediately before the syscall. It returns the authentic reading; a
// regression is recorded and never hidden by adjusting the value.
func (o *owner) sample() service.Tick {
	t := o.clock.Now()
	if t < o.last || t < 0 {
		o.anomaly = true
		return t
	}
	o.last = t
	return t
}

// fatal converts a Coordinator error into a loop-terminating error, or nil if
// the error is an ordinary denial to be counted.
func (o *owner) fatal(err error) error {
	if o.coord.Faulted() {
		return ErrFault
	}
	if o.anomaly {
		return ErrClock
	}
	var e service.Error
	if errors.As(err, &e) && (e.Code == service.Clock || e.Code == service.Overflow) {
		return fmt.Errorf("relay: coordinator %w", err)
	}
	return nil
}

func (o *owner) loop(ctx context.Context) error {
	fired := o.clock.Fired()
	for {
		now, err := o.tick()
		if err != nil {
			return err
		}
		if err = o.settle(now); err != nil {
			return err
		}
		if err = o.arm(); err != nil {
			return err
		}
		o.note(evIdle, 0)
		select {
		case <-ctx.Done():
			return nil
		case err := <-o.errs:
			return err
		case <-fired:
			o.note(evTimer, 0)
		case <-o.watch:
			if err := o.checkTopology(); err != nil {
				return err
			}
		case it := <-o.in:
			err := o.ingress(it)
			o.note(evIngress, it.r.role)
			it.d = transport.Datagram{}
			it.r.release <- struct{}{}
			if err != nil {
				return err
			}
		}
	}
}

// checkTopology re-validates the live interface topology (F2). A change is
// fatal: the loop stops, no further dispatch is attempted, and the process
// exits non-zero so that the supervisor's readiness checks gate any restart.
// It never rebinds, reroutes or selects another interface.
func (o *owner) checkTopology() error {
	if err := o.link.CheckTopology(); err != nil {
		return fmt.Errorf("relay: %w", err)
	}
	return nil
}

// interfaceErrno reports send errors that typically mean the interface or
// its address went away; they trigger an immediate topology check.
func interfaceErrno(e syscall.Errno) bool {
	switch e {
	case syscall.ENODEV, syscall.ENXIO, syscall.ENETDOWN, syscall.EADDRNOTAVAIL, syscall.ENETUNREACH:
		return true
	}
	return false
}

func (o *owner) note(e event, r transport.SocketRole) {
	if o.observe != nil {
		o.observe(e, r, o.coord)
	}
}

// arm schedules the next wake from Wake(); no deadline means no timer (T8).
func (o *owner) arm() error {
	v, err := o.coord.Wake()
	if err != nil {
		return fmt.Errorf("relay: wake view: %w", err)
	}
	if v.HasDeadline {
		o.clock.Arm(v.Deadline)
	} else {
		o.clock.Disarm()
	}
	return nil
}

// drain runs Advance at one fixed Tick until it is no longer runnable.
func (o *owner) drain(now service.Tick) error {
	for i := 0; i < maxDrain; i++ {
		p, err := o.coord.Advance(now)
		if err != nil {
			if f := o.fatal(err); f != nil {
				return f
			}
			return fmt.Errorf("relay: advance: %w", err)
		}
		if o.coord.Faulted() {
			return ErrFault
		}
		if !p.Runnable {
			return nil
		}
	}
	return ErrQuiescence
}

// settle drains cleanup, then dispatches owned work round-robin across Search,
// Response and Wake (one attempt per class per round) until a round makes no
// progress. Each dispatch completes synchronously, so the next round samples a
// fresh Tick and drains again at it.
func (o *owner) settle(now service.Tick) error {
	if err := o.drain(now); err != nil {
		return err
	}
	for {
		v, err := o.coord.Wake()
		if err != nil {
			return fmt.Errorf("relay: wake view: %w", err)
		}
		progressed := false
		for c := classSearch; c < classes; c++ {
			var id service.SendIntent
			switch {
			case c == classSearch && v.Progress.QueuedWork:
				id, err = o.coord.NextSearch(now)
			case c == classResponse && v.Progress.ResponseWork:
				id, err = o.coord.NextResponse(now, o.capacity)
			case c == classWake && v.Progress.WakeWork:
				id, err = o.coord.NextWake(now)
			default:
				continue
			}
			if err != nil {
				if f := o.fatal(err); f != nil {
					return f
				}
				continue
			}
			if err = o.dispatch(now, c, id); err != nil {
				return err
			}
			progressed = true
			if now, err = o.tick(); err != nil {
				return err
			}
		}
		if !progressed {
			o.stats.wake(o.log, o.coord.WakeTerminations())
			return nil
		}
		if err = o.drain(now); err != nil {
			return err
		}
	}
}

// ingress maps authenticated transport metadata to the matching Coordinator
// operation (T9). The payload is borrowed and not retained past this call.
func (o *owner) ingress(it item) error {
	now, err := o.tick()
	if err != nil {
		return err
	}
	m, raw := it.d.Metadata, it.d.Payload
	if r := int(m.Role); r > 0 && r < roles {
		o.stats.ingress[r]++
	}
	switch m.Role {
	case policy.SearchIngress:
		_, err = o.coord.AdmitSearch(now, m, raw)
	case policy.QueryIngress:
		_, err = o.coord.ObserveResponse(now, m, raw)
	case policy.WakeIngress:
		_, err = o.coord.AdmitWake(now, m, raw)
	case policy.NotifyIngress:
		var id service.SendIntent
		if id, err = o.coord.Notify(now, m, raw); err == nil {
			return o.dispatch(now, classNotify, id)
		}
	default:
		return fmt.Errorf("relay: ingress role %d from %s", m.Role, it.r.role)
	}
	if err != nil {
		if f := o.fatal(err); f != nil {
			return f
		}
		o.stats.deny(o.log, m.Role, err)
	}
	return nil
}

// dispatch performs the complete lifecycle of one SendIntent: ClaimOnce, one
// Transport.Send (which reads Endpoint before any retirement fact), then the
// independent facts. Started is reported only for a real attempt with its
// authentic sample; NotSent only when no attempt occurred. Nothing is retried.
func (o *owner) dispatch(now service.Tick, c class, id service.SendIntent) error {
	o.stats.claims[c]++
	d, err := o.coord.ClaimOnce(now, id)
	if err != nil {
		// Unclaimed: no buffer was exposed, so the Coordinator can revoke it.
		o.stats.claimErr[c]++
		cerr := o.coord.CancelIntent(now, id)
		if errors.Is(cerr, service.ErrStale) {
			cerr = nil
		}
		if f := o.fatal(err); f != nil {
			return f
		}
		if cerr != nil {
			if f := o.fatal(cerr); f != nil {
				return f
			}
			return fmt.Errorf("relay: revoke unclaimed %s: %w", c, cerr)
		}
		return nil
	}
	res := o.link.Send(d, o.sample)
	o.stats.sent(o.log, c, res)
	// Facts use the latest valid Tick; after an anomaly that is the last valid
	// reading. AttemptAt is always the authentic sample, never adjusted.
	at, _ := o.tick()
	err = o.facts(at, id, res)
	if f := o.fatal(err); f != nil {
		return f
	}
	if err != nil {
		return fmt.Errorf("relay: %s facts: %w", c, err)
	}
	// The outcome above is already attested truthfully; only then may an
	// interface-related errno end the loop early.
	if res.Attempted && interfaceErrno(res.Errno) {
		return o.checkTopology()
	}
	return nil
}

// facts attests Started (attempts only), Outcome, Closure and Returned. A
// stale identity means the record already retired; later facts are skipped.
// If Returned cannot be attested, Teardown is the final return attestation.
func (o *owner) facts(now service.Tick, id service.SendIntent, res transport.SendResult) error {
	var first error
	stale := false
	step := func(f func() error) bool {
		if stale {
			return false
		}
		err := f()
		if errors.Is(err, service.ErrStale) {
			stale = true
			return false
		}
		if err != nil && first == nil {
			first = err
		}
		return err == nil
	}
	if res.Attempted {
		step(func() error { return o.coord.Started(now, id, res.AttemptAt) })
	}
	step(func() error { return o.coord.Outcome(now, id, res.Outcome()) })
	step(func() error { return o.coord.Closure(now, id) })
	if !step(func() error { return o.coord.Returned(now, id) }) && !stale {
		step(func() error { return o.coord.Teardown(now, id) })
	}
	return first
}

// shutdown stops ingress and dispatch, revokes unclaimed work, drains cleanup,
// closes the sockets to unblock readers and waits for every reader. It is
// idempotent. A faulted Coordinator is reconciled but never reused.
func (o *owner) shutdown() error {
	if o.stopped {
		return nil
	}
	o.stopped = true
	close(o.stop)
	o.clock.Disarm()
	now := o.last
	if t, err := o.tick(); err == nil {
		now = t
	}
	var errs []error
	if err := o.coord.Shutdown(now); err != nil && !o.coord.Faulted() {
		errs = append(errs, fmt.Errorf("relay: coordinator shutdown: %w", err))
	}
	if err := o.drain(now); err != nil && !errors.Is(err, ErrFault) {
		errs = append(errs, err)
	}
	if err := o.link.Close(); err != nil {
		errs = append(errs, fmt.Errorf("relay: close transport: %w", err))
	}
	o.wg.Wait()
	if r, err := o.coord.Resources(); err == nil && r.RegistryUsed != 0 {
		o.log.Warn("relay shutdown with unreconciled registry records", "records", r.RegistryUsed)
	}
	o.stats.wake(o.log, o.coord.WakeTerminations())
	o.stats.summary(o.log)
	return errors.Join(errs...)
}
