package policy

import "github.com/dcerbino-golib/cerbix-relay/internal/config"

// RateParameters belongs to the same immutable configuration as every proof.
// This snapshot is not runtime readiness or a token grant.
type RateParameters struct {
	SSDPEnabled, WoLEnabled                                    bool
	SearchClient, SearchGlobal, ResponseDevice, ResponseGlobal config.Rate
}

func (p Plan) RateParameters() (RateParameters, error) {
	if p.state == nil {
		return RateParameters{}, deny(InvalidPlan)
	}
	c := p.state.cfg
	l := c.Limits
	return RateParameters{c.SSDP.Enabled, c.WoL.Enabled, l.SearchPerClient, l.SearchGlobal, l.ResponsesPerDevice, l.ResponsesGlobal}, nil
}

// IngressScope certifies metadata classification only, never payload validity.
type IngressScope struct {
	owner  *plan
	client [4]byte
	device int16
	role   Role
}

func (p Plan) ClassifyRateIngress(m Metadata, n int) (IngressScope, error) {
	if err := p.metadata(m, n); err != nil {
		return IngressScope{}, err
	}
	c := p.state.cfg
	v := IngressScope{owner: p.state, device: -1, role: m.Role}
	switch m.Role {
	case SearchIngress:
		if !c.SSDP.Enabled {
			return IngressScope{}, deny(Disabled)
		}
		if c.Directions.Search != config.ClientToDevice || c.Directions.Response != config.DeviceToClient {
			return IngressScope{}, deny(DirectionDenied)
		}
		v.client = m.Source.Addr().As4()
	case WakeIngress:
		if !c.WoL.Enabled {
			return IngressScope{}, deny(Disabled)
		}
		if c.Directions.Wake != config.ClientToDevice {
			return IngressScope{}, deny(DirectionDenied)
		}
		v.client = m.Source.Addr().As4()
	case QueryIngress, NotifyIngress:
		if !c.SSDP.Enabled {
			return IngressScope{}, deny(Disabled)
		}
		if (m.Role == QueryIngress && c.Directions.Response != config.DeviceToClient) || (m.Role == NotifyIngress && c.Directions.Notify != config.DeviceToClient) {
			return IngressScope{}, deny(DirectionDenied)
		}
		for i, d := range c.Devices {
			if d.Address == m.Source.Addr() && d.SSDP != nil {
				v.device = int16(i)
				return v, nil
			}
		}
		return IngressScope{}, deny(DeviceDenied)
	default:
		return IngressScope{}, deny(InvalidMetadata)
	}
	return v, nil
}
func (p Plan) OwnsIngressScope(s IngressScope) bool {
	if p.state == nil || s.owner != p.state {
		return false
	}
	if s.role == SearchIngress || s.role == WakeIngress {
		return s.device == -1 && s.client != ([4]byte{})
	}
	return (s.role == QueryIngress || s.role == NotifyIngress) && s.device >= 0 && int(s.device) < len(p.state.cfg.Devices) && p.state.cfg.Devices[s.device].SSDP != nil
}
func (s IngressScope) Role() Role {
	if !(Plan{s.owner}).OwnsIngressScope(s) {
		return 0
	}
	return s.role
}
func (s IngressScope) ClientIPv4() ([4]byte, bool) {
	if s.Role() != SearchIngress && s.Role() != WakeIngress {
		return [4]byte{}, false
	}
	return s.client, true
}
func (s IngressScope) Device() DeviceRef {
	if s.Role() != QueryIngress && s.Role() != NotifyIngress {
		return DeviceRef{}
	}
	return DeviceRef{s.owner, int(s.device)}
}
