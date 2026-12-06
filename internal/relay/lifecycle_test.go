package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/service"
	"github.com/dcerbino-golib/cerbix-relay/internal/transport"
)

func withWatch(h *harness) { h.watch = make(chan time.Time) }

func (h *harness) topology(err error) {
	if err == nil {
		h.link.topo.Store(nil)
		return
	}
	h.link.topo.Store(&err)
}

// TestRelayTopologyCheck (F2): a valid periodic check keeps the relay
// running; a failed one stops it with ErrTopologyChanged, closes the transport
// and no further dispatch is attempted.
func TestRelayTopologyCheck(t *testing.T) {
	h := newHarness(t, testConfig(t), 8, withWatch)
	h.start(context.Background())
	h.watch <- time.Now()
	h.waitFor("first check", func() bool { return h.link.checks.Load() == 1 })
	h.notify(device, 1)
	if s := h.next(); !s.res.Attempted {
		t.Fatal(s.res)
	}
	h.topology(fmt.Errorf("%w: device-ssdp: interface device0 replaced", transport.ErrTopologyChanged))
	h.watch <- time.Now()
	err := h.wait()
	if !errors.Is(err, transport.ErrTopologyChanged) {
		t.Fatal(err)
	}
	if h.link.closes.Load() != 1 {
		t.Fatal("transport not closed")
	}
	h.notify(device, 2)
	time.Sleep(20 * time.Millisecond)
	h.none()
	if logs := h.logs.String(); !strings.Contains(logs, "interface topology changed") {
		t.Fatal(logs)
	}
}

// TestRelayInterfaceErrnoTriggersCheck: an attempted send failing with an
// interface errno is attested first, then checked at once. A valid topology
// continues; an invalid one stops the relay without waiting for the ticker.
func TestRelayInterfaceErrnoTriggersCheck(t *testing.T) {
	for _, tc := range []struct {
		name    string
		errno   syscall.Errno
		invalid bool
		checks  int64
	}{
		{"enobufs no check", syscall.ENOBUFS, false, 0},
		{"enetunreach valid", syscall.ENETUNREACH, false, 1},
		{"enodev invalid", syscall.ENODEV, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, testConfig(t), 8)
			h.link.behave = func(n int) behaviour {
				if n == 0 {
					return behaviour{kind: service.FailedSend, errno: tc.errno}
				}
				return behaviour{kind: service.Accepted}
			}
			if tc.invalid {
				h.topology(transport.ErrTopologyChanged)
			}
			h.start(context.Background())
			h.notify(device, 1)
			if s := h.next(); !s.res.Attempted || s.res.Errno != tc.errno {
				t.Fatal(s.res)
			}
			if tc.invalid {
				if err := h.wait(); !errors.Is(err, transport.ErrTopologyChanged) {
					t.Fatal(err)
				}
				if !strings.Contains(h.logs.String(), "failed=1") {
					t.Fatal("failed outcome not attested before stopping", h.logs.String())
				}
			} else {
				h.settled(1)
				if err := h.stop(); err != nil {
					t.Fatal(err)
				}
			}
			if got := h.link.checks.Load(); got != tc.checks {
				t.Fatal("checks", got)
			}
		})
	}
}

// TestRelayKernelDropsCounted (F3): kernel queue drops reported by a source
// are aggregated per socket role, logged only at powers of two and kept apart
// from rejections, denials and send outcomes.
func TestRelayKernelDropsCounted(t *testing.T) {
	h := newHarness(t, testConfig(t), 8)
	h.start(context.Background())
	src := h.src[transport.DeviceSSDP]
	src.kernel.Store(5)
	h.notify(device, 1)
	h.next()
	h.settled(1)
	src.kernel.Store(6)
	h.notify(device, 2)
	h.next()
	h.settled(2)
	src.kernel.Store(6) // unchanged: nothing new
	h.notify(device, 3)
	h.next()
	h.settled(3)
	if err := h.stop(); err != nil {
		t.Fatal(err)
	}
	logs := h.logs.String()
	if n := strings.Count(logs, `msg="kernel receive queue drops" socket=device-ssdp`); n != 1 {
		t.Fatal("power-of-two logging", n, logs)
	}
	if !strings.Contains(logs, "count=5") || !strings.Contains(logs, "device_ssdp=6") || !strings.Contains(logs, "client_ssdp=0") {
		t.Fatal(logs)
	}
	if !strings.Contains(logs, "rejected=0 denied=0") {
		t.Fatal("drops leaked into other counters", logs)
	}
}

// TestKernelDropsBounded: unknown roles are ignored and the table is fixed.
func TestKernelDropsBounded(t *testing.T) {
	var s stats
	log := discard()
	s.kernelDrops(log, 0, 10)
	s.kernelDrops(log, transport.SocketRole(200), 10)
	s.kernelDrops(log, transport.ClientWake, 0)
	for i := range s.drops {
		if s.drops[i].Load() != 0 {
			t.Fatal(i)
		}
	}
	s.kernelDrops(log, transport.ClientWake, 1<<40)
	s.kernelDrops(log, transport.ClientWake, 1)
	if s.drops[transport.ClientWake].Load() != 1<<40+1 {
		t.Fatal(s.drops[transport.ClientWake].Load())
	}
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
