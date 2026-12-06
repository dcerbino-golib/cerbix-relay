// Package transport implements the M3.1 IPv4 UDP datagram layer: an explicit
// socket topology derived from a validated Config, kernel-attested ingress
// metadata and nonblocking egress of Coordinator-claimed dispatches. It does not
// parse SSDP/WoL, authorize traffic, run an event loop or administer the host.
// Sockets exist only on Linux; the pure parts below are portable and tested on
// every platform.
package transport

import (
	"errors"
	"net/netip"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

// SSDP well-known group and port; WoL port fixed by the validated schema.
var ssdpGroup = netip.MustParseAddrPort("239.255.255.250:1900")

const wakePort = 9

// MaxWakeDatagram is the largest accepted WoL ingress payload (ThinQ variant).
const MaxWakeDatagram = wol.ThinQSize

// SocketRole names one explicit socket of the topology.
type SocketRole uint8

const (
	// ClientSSDP: client-side source port 1900. With Search enabled it is bound
	// to 239.255.255.250:1900, joined on the client interface and receives
	// SearchIngress; otherwise it is bound to client.address:1900 for egress
	// only. Egress: Response (unicast) and Notify (multicast).
	ClientSSDP SocketRole = iota + 1
	// DeviceSSDP: bound to 239.255.255.250:1900, joined on the device
	// interface; NotifyIngress only, never used for egress.
	DeviceSSDP
	// DeviceQuery: bound to device.address:query_port. QueryIngress (unicast
	// responses) and Search multicast egress from that same source port.
	DeviceQuery
	// ClientWake: bound to client.broadcast:9; WakeIngress only.
	ClientWake
	// DeviceWake: bound to device.address with an ephemeral port; Wake
	// broadcast egress only (SO_BROADCAST). It is never read.
	DeviceWake
)

func (r SocketRole) String() string {
	switch r {
	case ClientSSDP:
		return "client-ssdp"
	case DeviceSSDP:
		return "device-ssdp"
	case DeviceQuery:
		return "device-query"
	case ClientWake:
		return "client-wake"
	case DeviceWake:
		return "device-wake"
	}
	return "invalid"
}

// SocketSpec is the complete, configuration-derived description of one socket.
// No field is discovered from the host except the interface index, which is
// resolved by name at Open and never used to broaden the configured scope.
type SocketSpec struct {
	Role      SocketRole
	Side      policy.Side
	Interface config.Interface // configured logical/OS interface
	Bind      netip.AddrPort   // exact local bind; port 0 only for DeviceWake
	Group     netip.Addr       // multicast membership on Interface, if valid
	// Ingress is zero for egress-only sockets.
	Ingress       policy.Role
	Route         policy.Route
	ExpectedDst   netip.Addr // header destination required on ingress
	RecvLimit     int        // receive buffer, equal to the role's datagram limit
	MulticastTTL  int        // >0 only for multicast egress sockets
	Broadcast     bool       // SO_BROADCAST, Wake egress only
	ReuseAddr     bool       // shared group:1900 binds only
	MulticastEgr  bool       // sets IP_MULTICAST_IF/TTL/LOOP=0
	EgressClasses uint8      // bitmask of egress kinds this socket may carry
}

// Egress classes carried by a socket.
const (
	egressSearch uint8 = 1 << iota
	egressResponse
	egressNotify
	egressWake
)

// Capabilities are derived only from the validated Config; nothing enables a
// socket that the configuration does not require.
type Capabilities struct{ Search, Notify, Wake bool }

func capabilities(c config.Config) Capabilities {
	var k Capabilities
	for _, d := range c.Devices {
		if c.SSDP.Enabled && d.SSDP != nil {
			k.Search = k.Search || len(d.SSDP.ST) > 0
			k.Notify = k.Notify || len(d.SSDP.NT) > 0 && len(d.SSDP.NTS) > 0
		}
		if c.WoL.Enabled && d.WoL != nil {
			k.Wake = true
		}
	}
	return k
}

// ErrTopologyChanged reports that the live host no longer matches the
// topology validated at Open (interface removed, replaced, down or readdressed).
var ErrTopologyChanged = errors.New("transport: interface topology changed")

// ErrConfig reports an invalid or inert configuration for transport topology.
var ErrConfig = errors.New("transport: configuration does not define a transport topology")

// Topology validates cfg and returns the exact sockets for its enabled
// capabilities, in a fixed order. An inert configuration yields ErrConfig.
func Topology(cfg config.Config) ([]SocketSpec, Capabilities, error) {
	if err := config.Validate(cfg); err != nil {
		return nil, Capabilities{}, err
	}
	k := capabilities(cfg)
	if cfg.Interfaces == nil || !k.Search && !k.Notify && !k.Wake {
		return nil, k, ErrConfig
	}
	ci, di := cfg.Interfaces.Client, cfg.Interfaces.Device
	ssdpLimit := cfg.Limits.SSDPDatagramBytes
	var out []SocketSpec
	if k.Search || k.Notify {
		s := SocketSpec{Role: ClientSSDP, Side: policy.ClientSide, Interface: ci, Bind: netip.AddrPortFrom(ci.Address, ssdpGroup.Port())}
		if k.Search {
			s.Bind, s.Group, s.ReuseAddr = ssdpGroup, ssdpGroup.Addr(), true
			s.Ingress, s.Route, s.ExpectedDst, s.RecvLimit = policy.SearchIngress, policy.ClientToDevice, ssdpGroup.Addr(), ssdpLimit
			s.EgressClasses |= egressResponse
		}
		if k.Notify {
			s.EgressClasses |= egressNotify
			s.MulticastEgr, s.MulticastTTL = true, cfg.SSDP.MulticastTTL
		}
		out = append(out, s)
	}
	if k.Notify {
		out = append(out, SocketSpec{Role: DeviceSSDP, Side: policy.DeviceSide, Interface: di, Bind: ssdpGroup, Group: ssdpGroup.Addr(), ReuseAddr: true,
			Ingress: policy.NotifyIngress, Route: policy.DeviceToClient, ExpectedDst: ssdpGroup.Addr(), RecvLimit: ssdpLimit})
	}
	if k.Search {
		out = append(out, SocketSpec{Role: DeviceQuery, Side: policy.DeviceSide, Interface: di, Bind: netip.AddrPortFrom(di.Address, cfg.SSDP.QueryPort),
			Ingress: policy.QueryIngress, Route: policy.DeviceToClient, ExpectedDst: di.Address, RecvLimit: ssdpLimit,
			MulticastEgr: true, MulticastTTL: cfg.SSDP.MulticastTTL, EgressClasses: egressSearch})
	}
	if k.Wake {
		out = append(out,
			SocketSpec{Role: ClientWake, Side: policy.ClientSide, Interface: ci, Bind: netip.AddrPortFrom(ci.Broadcast, cfg.WoL.Port),
				Ingress: policy.WakeIngress, Route: policy.ClientToDevice, ExpectedDst: ci.Broadcast, RecvLimit: MaxWakeDatagram},
			SocketSpec{Role: DeviceWake, Side: policy.DeviceSide, Interface: di, Bind: netip.AddrPortFrom(di.Address, 0),
				Broadcast: true, EgressClasses: egressWake})
	}
	return out, k, nil
}

// egressSocket selects the unique socket that may carry endpoint e, or -1.
// It requires an exact match of side, interface, source address/port, TTL and
// destination class; there is no fallback to another socket or source.
func egressSocket(specs []SocketSpec, e policy.Endpoint) int {
	if !e.SourceIP.Is4() || !e.Destination.Addr().Is4() || e.Destination.Port() == 0 {
		return -1
	}
	for i, s := range specs {
		if s.Side != e.Side || s.Interface.Name != e.Interface || s.Interface.Address != e.SourceIP {
			continue
		}
		dst := e.Destination
		var class uint8
		switch {
		case dst == ssdpGroup && s.MulticastEgr && e.MulticastTTL == s.MulticastTTL && !e.EphemeralSource && e.SourcePort == s.Bind.Port():
			if s.Role == DeviceQuery {
				class = egressSearch
			} else {
				class = egressNotify
			}
		case s.Role == ClientSSDP && e.MulticastTTL == 0 && !e.EphemeralSource && e.SourcePort == s.Bind.Port() && onLinkHost(s.Interface, dst.Addr()):
			class = egressResponse
		case s.Role == DeviceWake && e.MulticastTTL == 0 && e.EphemeralSource && e.SourcePort == 0 && dst == netip.AddrPortFrom(s.Interface.Broadcast, wakePort):
			class = egressWake
		}
		if class != 0 && s.EgressClasses&class != 0 {
			return i
		}
	}
	return -1
}

// onLinkHost rejects destinations that would need a gateway (routing
// fallback) or that are the network/broadcast address of the interface.
func onLinkHost(i config.Interface, a netip.Addr) bool {
	return a.Is4() && i.Prefix.Contains(a) && a != i.Prefix.Masked().Addr() && a != i.Broadcast && a != i.Address
}
