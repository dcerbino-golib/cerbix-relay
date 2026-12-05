package policy

import (
	"net/netip"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

// WakeCandidate certifies a parsed MAC's static association to one Plan/device.
// It does not reserve the device or authorize bypass of future cooldown/budgets.
type WakeCandidate struct {
	owner  *plan
	device DeviceRef
	packet wol.Packet
}

func (w WakeCandidate) Device() DeviceRef  { return w.device }
func (w WakeCandidate) Packet() wol.Packet { return w.packet }

type preparedWake struct {
	data     [wol.StandardSize]byte
	endpoint Endpoint
	device   DeviceRef
}
type PreparedWake struct{ state *preparedWake }

func (w PreparedWake) Payload() [wol.StandardSize]byte {
	if w.state == nil {
		return [wol.StandardSize]byte{}
	}
	return w.state.data
}
func (w PreparedWake) Endpoint() Endpoint {
	if w.state == nil {
		return Endpoint{}
	}
	return w.state.endpoint
}
func (w PreparedWake) Device() DeviceRef {
	if w.state == nil {
		return DeviceRef{}
	}
	return w.state.device
}
func (w PreparedWake) Cost() Cost {
	if w.state == nil {
		return Cost{}
	}
	return Cost{1, 1, wol.StandardSize}
}
func (p Plan) EvaluateWoL(meta Metadata, data []byte) (WakeCandidate, error) {
	if err := p.metadata(meta, len(data)); err != nil {
		return WakeCandidate{}, err
	}
	c := p.state.cfg
	if meta.Role != WakeIngress {
		return WakeCandidate{}, deny(InvalidMetadata)
	}
	if !c.WoL.Enabled {
		return WakeCandidate{}, deny(Disabled)
	}
	if c.Directions.Wake != config.ClientToDevice {
		return WakeCandidate{}, deny(DirectionDenied)
	}
	packet, err := wol.Parse(data)
	if err != nil {
		return WakeCandidate{}, deny(SyntaxDenied)
	}
	for i, d := range c.Devices {
		if d.WoL != nil && d.WoL.MAC == packet.MAC {
			return WakeCandidate{p.state, DeviceRef{p.state, i}, packet}, nil
		}
	}
	return WakeCandidate{}, deny(DeviceDenied)
}
func (p Plan) PrepareWoL(w WakeCandidate) (PreparedWake, error) {
	if p.state == nil || w.owner != p.state || !p.Owns(w.device) {
		return PreparedWake{}, deny(ReferenceDenied)
	}
	d := p.state.cfg.Devices[w.device.index]
	if !p.state.cfg.WoL.Enabled || d.WoL == nil || d.WoL.MAC != w.packet.MAC {
		return PreparedWake{}, deny(ReferenceDenied)
	}
	data, err := wol.BuildStandard(d.WoL.MAC)
	if err != nil {
		return PreparedWake{}, deny(OutputDenied)
	}
	i := p.state.cfg.Interfaces.Device
	e := Endpoint{Side: DeviceSide, Interface: i.Name, SourceIP: i.Address, EphemeralSource: true, Destination: netip.AddrPortFrom(i.Broadcast, 9)}
	return PreparedWake{&preparedWake{data, e, w.device}}, nil
}

// WakeParameters is a scalar snapshot of this Plan's owned configuration.
// It grants no scheduling or transmission authority.
type WakeParameters struct {
	Enabled            bool
	SendCount          int
	Interval, Cooldown time.Duration
	Queue              int
}

func (p Plan) WakeParameters() (WakeParameters, error) {
	if p.state == nil {
		return WakeParameters{}, deny(InvalidPlan)
	}
	c := p.state.cfg.WoL
	return WakeParameters{c.Enabled, c.SendCount, c.SendInterval, c.Cooldown, p.state.cfg.Limits.WoLQueue}, nil
}
