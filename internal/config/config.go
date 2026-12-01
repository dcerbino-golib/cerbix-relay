// Package config decodes and validates the versioned, default-deny configuration.
// It performs no host inspection, DNS resolution, or network operations.
package config

import (
	"net/netip"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

// Decoder ceilings cannot be changed by JSON input.
const (
	MaxBytes  = 65536
	MaxDepth  = 12
	maxString = 1024
	maxKey    = 64
)

// Error contains only a fixed code and a schema-derived path, never input values.
type Error struct{ Code, Path string }

func (e *Error) Error() string     { return "config: " + e.Code + " at " + e.Path }
func fail(code, path string) error { return &Error{code, path} }

// Config contains normalized values. Call Validate after programmatic changes.
// Validity alone does not grant runtime traffic authorization.
type Config struct {
	SchemaVersion int
	Interfaces    *Interfaces
	ClientSources []netip.Prefix
	Directions    Directions
	SSDP          SSDP
	WoL           WoL
	Limits        Limits
	LoggingLevel  string
	Devices       []Device
}
type Interfaces struct{ Client, Device Interface }
type Interface struct {
	Name      string
	Address   netip.Addr
	Prefix    netip.Prefix
	Broadcast netip.Addr
}
type Direction string

const (
	ClientToDevice Direction = "client-to-device"
	DeviceToClient Direction = "device-to-client"
)

type Directions struct{ Search, Response, Notify, Wake Direction }
type Profile string

const (
	Strict  Profile = "strict"
	LGThinQ Profile = "lg-thinq"
)

type SSDP struct {
	Enabled                    bool
	QueryPort                  uint16
	MulticastTTL, MXMaxSeconds int
	PendingTTL, DedupWindow    time.Duration
}
type WoL struct {
	Enabled                bool
	Port                   uint16
	SendCount, RetryCount  int
	SendInterval, Cooldown time.Duration
}
type Device struct {
	ID      string
	Address netip.Addr
	SSDP    *DeviceSSDP
	WoL     *DeviceWoL
}
type DeviceSSDP struct {
	Profile     Profile
	ST, NT, NTS []string
	Location    *LocationRule
}
type LocationRule struct {
	Hosts   []netip.Addr
	Schemes []string
	Ports   []uint16
}
type DeviceWoL struct{ MAC wol.MAC }
type Rate struct{ PerSecond, Burst int }
type Limits struct {
	MaxDevices, SSDPDatagramBytes, SSDPMessages, SSDPHeaders, SSDPLineBytes            int
	PendingTotal, PendingPerClient, ResponsePacketsPerRequest, ResponseBytesPerRequest int
	DedupEntries, SSDPQueue, WoLQueue                                                  int
	SearchPerClient, SearchGlobal, ResponsesPerDevice, ResponsesGlobal                 Rate
}
