//go:build !linux

package transport

import (
	"errors"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
)

// ErrUnsupported is returned by Open on platforms without the Linux transport.
var ErrUnsupported = errors.New("transport: sockets are implemented only on Linux")

// Open validates cfg and its topology, then reports ErrUnsupported. No socket
// is opened on non-Linux platforms.
func Open(cfg config.Config) (*Transport, error) {
	if _, _, err := Topology(cfg); err != nil {
		return nil, err
	}
	return nil, ErrUnsupported
}

// CheckTopology is never reached on non-Linux platforms, where Open fails.
func (t *Transport) CheckTopology() error { return ErrUnsupported }
