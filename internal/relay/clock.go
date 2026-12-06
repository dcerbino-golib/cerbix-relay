package relay

import (
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/service"
)

// Clock supplies process-local monotonic Ticks and one rearmable one-shot timer.
// It is used only by the owner goroutine. Arm replaces any earlier arm; Fired
// delivers at most one value per arm, at or after the armed Tick.
type Clock interface {
	Now() service.Tick
	Arm(at service.Tick)
	Disarm()
	Fired() <-chan time.Time
}

// monotonic derives Ticks from time.Since(start), which uses Go's monotonic
// reading and never wall time (T2).
type monotonic struct {
	start time.Time
	timer *time.Timer
}

// NewMonotonicClock returns the production clock. Tick 0 is its creation.
func NewMonotonicClock() Clock {
	t := time.NewTimer(time.Hour)
	t.Stop()
	return &monotonic{start: time.Now(), timer: t}
}

func (c *monotonic) Now() service.Tick { return service.Tick(time.Since(c.start)) }

// Arm uses Go >= 1.23 timer semantics (module go 1.26): Reset discards any
// stale value, so a fired channel always belongs to the latest arm.
func (c *monotonic) Arm(at service.Tick) {
	d := time.Duration(at - c.Now())
	if d < 0 {
		d = 0
	}
	c.timer.Reset(d)
}

func (c *monotonic) Disarm()                 { c.timer.Stop() }
func (c *monotonic) Fired() <-chan time.Time { return c.timer.C }
