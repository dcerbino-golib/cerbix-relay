// Package policy compiles static, default-deny selectors and prepares owned
// egress payloads. Candidates and prepared bytes are NOT dispatch authority.
// Pending, causal acceptance, expiry, deduplication and runtime budgets must be
// enforced by a future coordinator. No API in this package authorizes a send.
package policy

import (
	"net/netip"
	"strings"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/preflight"
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
)

type Code uint8

const (
	InvalidPlan Code = iota + 1
	InvalidConfig
	PreflightDenied
	InvalidMetadata
	Disabled
	SourceDenied
	DestinationDenied
	DirectionDenied
	SyntaxDenied
	SemanticDenied
	DeviceDenied
	SelectorDenied
	LocationDenied
	ReferenceDenied
	OutputDenied
	LimitDenied
)

// Error contains only a closed diagnostic code, never input or wrapped causes.
type Error struct{ Code Code }

func (e Error) Error() string {
	names := [...]string{"unknown", "plan", "config", "preflight", "metadata", "disabled", "source", "destination", "direction", "syntax", "semantic", "device", "selector", "location", "reference", "output", "limit"}
	if e.Code < 1 || int(e.Code) >= len(names) {
		return "policy: unknown"
	}
	return "policy: " + names[e.Code]
}
func deny(c Code) error { return Error{c} }

type plan struct {
	cfg    config.Config
	limits ssdp.Limits
}

// Plan is immutable and safe for concurrent reads. Copies share its immutable
// identity; separate Compile calls always create distinct reference domains.
type Plan struct{ state *plan }

// DeviceRef is an opaque reference to one device in one compiled Plan.
// It is not a traffic capability. Its zero value is invalid.
type DeviceRef struct {
	owner *plan
	index int
}

func (p Plan) Owns(d DeviceRef) bool {
	return p.state != nil && d.owner == p.state && d.index >= 0 && d.index < len(p.state.cfg.Devices)
}

// Devices returns an independent list, retaining no caller-mutable aliases.
func (p Plan) Devices() []DeviceRef {
	if p.state == nil {
		return nil
	}
	out := make([]DeviceRef, len(p.state.cfg.Devices))
	for i := range out {
		out[i] = DeviceRef{p.state, i}
	}
	return out
}

// Compile copies before validating/analyzing that same copy. Callers must not
// mutate c concurrently with the copy. No host or runtime readiness is implied.
func Compile(c config.Config) (Plan, error) {
	owned, err := copyConfig(c)
	if err != nil {
		return Plan{}, err
	}
	if config.Validate(owned) != nil {
		return Plan{}, deny(InvalidConfig)
	}
	a, err := preflight.Analyze(owned)
	if err != nil || !a.PassesGate() {
		return Plan{}, deny(PreflightDenied)
	}
	l, err := preflight.MapSSDPLimits(owned.Limits)
	if err != nil {
		return Plan{}, deny(InvalidConfig)
	}
	return Plan{&plan{owned, l}}, nil
}

// copyConfig bounds traversal/copies even for invalid typed input. These are
// existing decoder envelope ceilings, not new runtime capacity settings.
func copyConfig(c config.Config) (config.Config, error) {
	if len(c.Devices) > 64 || len(c.ClientSources) > 64 {
		return config.Config{}, deny(InvalidConfig)
	}
	bounded := func(s string) bool { return len(s) <= 1024 }
	if !bounded(c.LoggingLevel) {
		return config.Config{}, deny(InvalidConfig)
	}
	for _, v := range []config.Direction{c.Directions.Search, c.Directions.Response, c.Directions.Notify, c.Directions.Wake} {
		if !bounded(string(v)) {
			return config.Config{}, deny(InvalidConfig)
		}
	}
	c.LoggingLevel = strings.Clone(c.LoggingLevel)
	if c.Interfaces != nil {
		i := *c.Interfaces
		if !bounded(i.Client.Name) || !bounded(i.Device.Name) {
			return config.Config{}, deny(InvalidConfig)
		}
		i.Client.Name = strings.Clone(i.Client.Name)
		i.Device.Name = strings.Clone(i.Device.Name)
		c.Interfaces = &i
	}
	c.ClientSources = append([]netip.Prefix(nil), c.ClientSources...)
	c.Directions = config.Directions{Search: config.Direction(strings.Clone(string(c.Directions.Search))), Response: config.Direction(strings.Clone(string(c.Directions.Response))), Notify: config.Direction(strings.Clone(string(c.Directions.Notify))), Wake: config.Direction(strings.Clone(string(c.Directions.Wake)))}
	devices := make([]config.Device, len(c.Devices))
	for i, d := range c.Devices {
		if !bounded(d.ID) {
			return config.Config{}, deny(InvalidConfig)
		}
		d.ID = strings.Clone(d.ID)
		if d.WoL != nil {
			w := *d.WoL
			d.WoL = &w
		}
		if d.SSDP != nil {
			s := *d.SSDP
			if !bounded(string(s.Profile)) {
				return config.Config{}, deny(InvalidConfig)
			}
			s.Profile = config.Profile(strings.Clone(string(s.Profile)))
			lists := []*[]string{&s.ST, &s.NT, &s.NTS}
			for _, list := range lists {
				if len(*list) > 64 {
					return config.Config{}, deny(InvalidConfig)
				}
				out := make([]string, len(*list))
				for j, v := range *list {
					if !bounded(v) {
						return config.Config{}, deny(InvalidConfig)
					}
					out[j] = strings.Clone(v)
				}
				*list = out
			}
			if s.Location != nil {
				r := *s.Location
				if len(r.Hosts) > 64 || len(r.Schemes) > 64 || len(r.Ports) > 64 {
					return config.Config{}, deny(InvalidConfig)
				}
				r.Hosts = append([]netip.Addr(nil), r.Hosts...)
				r.Ports = append([]uint16(nil), r.Ports...)
				out := make([]string, len(r.Schemes))
				for j, v := range r.Schemes {
					if !bounded(v) {
						return config.Config{}, deny(InvalidConfig)
					}
					out[j] = strings.Clone(v)
				}
				r.Schemes = out
				s.Location = &r
			}
			d.SSDP = &s
		}
		devices[i] = d
	}
	c.Devices = devices
	return c, nil
}
func profile(d config.Device) ssdp.Profile {
	if d.SSDP != nil {
		switch d.SSDP.Profile {
		case config.Strict:
			return ssdp.Strict
		case config.LGThinQ:
			return ssdp.LGThinQ
		}
	}
	return 0
}
func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
func (p Plan) urls(d config.Device, m ssdp.SemanticMessage) bool {
	for _, get := range []func() (ssdp.Location, bool){m.Location, m.SecureLocation} {
		l, ok := get()
		if !ok {
			continue
		}
		if d.SSDP == nil || d.SSDP.Location == nil {
			return false
		}
		r := d.SSDP.Location
		if ssdp.MatchLocation(l, ssdp.LocationRule{Host: d.Address, Schemes: r.Schemes, Ports: r.Ports}) != nil {
			return false
		}
	}
	return true
}
