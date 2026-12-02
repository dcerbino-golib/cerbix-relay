package policy

import "net/netip"

type Route uint8

const (
	ClientToDevice Route = iota + 1
	DeviceToClient
)

type Role uint8

const (
	SearchIngress Role = iota + 1
	QueryIngress
	NotifyIngress
	WakeIngress
)

type Side uint8

const (
	ClientSide Side = iota + 1
	DeviceSide
)

type Origin uint8

const (
	UnknownOrigin Origin = iota
	Local
	NonLocal
)

type Truncation uint8

const (
	UnknownTruncation Truncation = iota
	Complete
	Truncated
)

// Metadata is a transport assertion, never derived from payload headers. M3
// must attest origin against all local addresses and bind logical interface
// identity to the actual ingress. This package cannot prove those assertions.
type Metadata struct {
	Route               Route
	Role                Role
	Side                Side
	Interface           string
	Source, Destination netip.AddrPort
	DatagramBytes       int
	Truncation          Truncation
	Origin              Origin
}

var multicast = netip.MustParseAddrPort("239.255.255.250:1900")

func usable(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsLinkLocalUnicast() {
		return false
	}
	b := a.As4()
	return b[0] != 0 && b[0] < 224
}
func (p Plan) metadata(m Metadata, n int) error {
	if p.state == nil {
		return deny(InvalidPlan)
	}
	c := p.state.cfg
	if c.Interfaces == nil || n <= 0 || m.DatagramBytes != n || m.Truncation != Complete || m.Origin != NonLocal || !usable(m.Source.Addr()) || m.Source.Port() == 0 || !m.Destination.Addr().Is4() || m.Destination.Port() == 0 {
		return deny(InvalidMetadata)
	}
	if m.Source.Addr() == c.Interfaces.Client.Address || m.Source.Addr() == c.Interfaces.Device.Address {
		return deny(SourceDenied)
	}
	client := m.Role == SearchIngress || m.Role == WakeIngress
	device := m.Role == QueryIngress || m.Role == NotifyIngress
	if !client && !device {
		return deny(InvalidMetadata)
	}
	i := c.Interfaces.Device
	side := DeviceSide
	route := DeviceToClient
	if client {
		i = c.Interfaces.Client
		side = ClientSide
		route = ClientToDevice
	}
	if m.Side != side || m.Route != route || m.Interface != i.Name {
		return deny(InvalidMetadata)
	}
	if !i.Prefix.Contains(m.Source.Addr()) || m.Source.Addr() == i.Prefix.Addr() || m.Source.Addr() == i.Broadcast {
		return deny(SourceDenied)
	}
	if client {
		ok := false
		for _, prefix := range c.ClientSources {
			if prefix.Contains(m.Source.Addr()) {
				ok = true
				break
			}
		}
		if !ok {
			return deny(SourceDenied)
		}
	}
	dst := multicast
	switch m.Role {
	case QueryIngress:
		dst = netip.AddrPortFrom(i.Address, c.SSDP.QueryPort)
	case WakeIngress:
		dst = netip.AddrPortFrom(i.Broadcast, c.WoL.Port)
	}
	if m.Destination != dst {
		return deny(DestinationDenied)
	}
	return nil
}

// Endpoint is an abstract output scope, not a SendIntent. Response preparation
// deliberately has no destination; a future correlator must choose subscribers.
// SourcePort==0 only with EphemeralSource means allocate a local ephemeral port.
type Endpoint struct {
	Side            Side
	Interface       string
	SourceIP        netip.Addr
	SourcePort      uint16
	EphemeralSource bool
	Destination     netip.AddrPort
	MulticastTTL    int
}
