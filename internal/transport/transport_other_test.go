//go:build !linux

package transport

import (
	"errors"
	"testing"
)

func TestOpenUnsupported(t *testing.T) {
	if tr, err := Open(exampleConfig(t)); tr != nil || !errors.Is(err, ErrUnsupported) {
		t.Fatal(tr, err)
	}
	bad := exampleConfig(t)
	bad.SSDP.QueryPort = 1900
	if _, err := Open(bad); err == nil || errors.Is(err, ErrUnsupported) {
		t.Fatal("configuration must be validated before the platform check", err)
	}
}
