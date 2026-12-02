package preflight

import (
	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
	"strconv"
	"strings"
)

// Analyze checks an already normalized Config, including directly built values.
// A nil error can describe Partial/Impossible: callers must also use PassesGate.
// The caller must not concurrently mutate c. No reference to c is retained.
func Analyze(c config.Config) (Assessment, error) { return analyze(c, buildWitness) }
func analyze(c config.Config, build witnessBuilder) (Assessment, error) {
	if e := config.Validate(c); e != nil {
		if ce, ok := e.(*config.Error); ok {
			return Assessment{}, Error{Formal, strings.Clone(ce.Path)}
		}
		return Assessment{}, Error{Internal, "$"}
	}
	l, e := MapSSDPLimits(c.Limits)
	if e != nil {
		return Assessment{}, e
	}
	a := Assessment{limits: l, responseBytes: uint32(c.Limits.ResponseBytesPerRequest), devices: make([]deviceRecord, len(c.Devices)), scopes: make([]scope, 3+3*len(c.Devices))}
	for di, d := range c.Devices {
		dr := &a.devices[di]
		dr.capStart = uint16(len(a.caps))
		dr.epStart = uint16(len(a.endpoints))
		var p ssdp.Profile
		url := ""
		if d.SSDP != nil {
			dr.stCount = uint8(len(d.SSDP.ST))
			dr.ntCount = uint8(len(d.SSDP.NT))
			dr.activeST = c.SSDP.Enabled
			dr.activeNT = c.SSDP.Enabled && len(d.SSDP.NTS) > 0
			if dr.activeNT {
				for _, n := range d.SSDP.NTS {
					switch n {
					case "ssdp:alive":
						dr.ntsMask |= 1
					case "ssdp:byebye":
						dr.ntsMask |= 2
					case "ssdp:update":
						dr.ntsMask |= 4
					}
				}
			}
			p, e = mapProfile(d.SSDP.Profile)
			if e != nil {
				return Assessment{}, e
			}
			eps, u, ue := prepareEndpoints(d)
			if ue != nil {
				return Assessment{}, Error{Internal, schemaPath(uint8(di), 0, listSSDP) + ".location"}
			}
			dr.epCount = uint8(len(eps))
			dr.urlMin = uint8(len(u))
			a.endpoints = append(a.endpoints, eps...)
			url = u
			if c.SSDP.Enabled {
				for i, t := range d.SSDP.ST {
					parsed, valid, err := referenceTarget(t, p)
					if err != nil {
						return Assessment{}, err
					}
					all := valid && parsed.Kind() == ssdp.TargetAll
					qi := len(a.caps)
					if err = a.add(di, i, Search, NoSubtype, all, valid, t, url, p, build); err != nil {
						return Assessment{}, err
					}
					if !all {
						ri := len(a.caps)
						if err = a.add(di, i, Response, NoSubtype, false, valid, t, url, p, build); err != nil {
							return Assessment{}, err
						}
						a.caps[qi].peer = uint16(ri)
						a.caps[ri].peer = uint16(qi)
					}
				}
				if len(d.SSDP.NTS) > 0 {
					for i, t := range d.SSDP.NT {
						parsed, valid, err := referenceTarget(t, p)
						if err != nil {
							return Assessment{}, err
						}
						valid = valid && parsed.Kind() != ssdp.TargetAll
						for _, ns := range []struct {
							text string
							sub  Subtype
						}{{"ssdp:alive", Alive}, {"ssdp:byebye", Byebye}, {"ssdp:update", Update}} {
							for _, n := range d.SSDP.NTS {
								if n == ns.text {
									if err = a.add(di, i, Notify, ns.sub, false, valid, t, url, p, build); err != nil {
										return Assessment{}, err
									}
								}
							}
						}
					}
				}
			}
		}
		if c.WoL.Enabled && d.WoL != nil {
			dr.wake = true
			if _, err := wol.BuildStandard(d.WoL.MAC); err != nil {
				return Assessment{}, Error{Internal, "$"}
			}
			a.caps = append(a.caps, capabilityRecord{start: uint16(len(a.rows)), peer: noPeer, device: uint8(di), kind: Wake, wire: true, final: true})
		}
		dr.capCount = uint16(len(a.caps) - int(dr.capStart))
		if err := a.link(di); err != nil {
			return Assessment{}, err
		}
		for i := int(dr.capStart); i < int(dr.capStart+dr.capCount); i++ {
			cr := a.caps[i]
			ir := issueRecord{capability: int16(i), device: cr.device, index: cr.index, list: cr.list()}
			if !cr.final {
				ir.severity = Failure
				ir.code = cr.reason
				a.issues = append(a.issues, ir)
			} else if cr.missed > 0 {
				ir.severity = Warning
				ir.code = CoverageLimited
				ir.missed = cr.missed
				ir.uncovered = cr.uncovered
				a.issues = append(a.issues, ir)
			}
		}
		if d.SSDP != nil {
			for _, ls := range []struct {
				values []string
				list   uint8
				active bool
			}{{d.SSDP.ST, listST, c.SSDP.Enabled}, {d.SSDP.NT, listNT, c.SSDP.Enabled && len(d.SSDP.NTS) > 0}} {
				if ls.active {
					continue
				}
				for i, t := range ls.values {
					parsed, valid, err := referenceTarget(t, p)
					if err != nil {
						return Assessment{}, err
					}
					if !valid || ls.list == listNT && parsed.Kind() == ssdp.TargetAll {
						a.issues = append(a.issues, issueRecord{capability: -1, device: uint8(di), index: uint8(i), list: ls.list, severity: Warning, code: Dormant})
					}
				}
			}
		}
		for _, proto := range []Protocol{SSDP, WoL} {
			found := false
			for _, cr := range a.caps[int(dr.capStart):int(dr.capStart+dr.capCount)] {
				found = found || cr.protocol() == proto
			}
			if !found {
				list := listSSDP
				if proto == WoL {
					list = listWake
				}
				a.issues = append(a.issues, issueRecord{capability: -1, device: uint8(di), list: list, severity: Info, code: NoCapabilities})
			}
		}
	}
	if len(a.caps) > MaxCapabilities || len(a.rows) > MaxRows || len(a.endpoints) > MaxEndpoints || len(a.issues) > MaxIssues {
		return Assessment{}, Error{Internal, "$"}
	}
	a.scopes = a.derivedScopes()
	a.complete = true
	if !a.consistent() {
		return Assessment{}, Error{Internal, "$"}
	}
	return a, nil
}
func prepareEndpoints(d config.Device) ([]EndpointDescriptor, string, error) {
	loc := d.SSDP.Location
	if loc == nil {
		return nil, "", nil
	}
	var out []EndpointDescriptor
	shortest := ""
	rule := ssdp.LocationRule{Host: d.Address, Schemes: loc.Schemes, Ports: loc.Ports}
	for si, s := range loc.Schemes {
		for pi, p := range loc.Ports {
			u := s + "://" + d.Address.String()
			if !(s == "http" && p == 80 || s == "https" && p == 443) {
				u += ":" + strconv.Itoa(int(p))
			}
			v, e := ssdp.ParseLocation(u)
			if e != nil {
				return nil, "", e
			}
			if e = ssdp.MatchLocation(v, rule); e != nil {
				return nil, "", e
			}
			if shortest == "" || len(u) < len(shortest) {
				shortest = u
			}
			out = append(out, EndpointDescriptor{Ref: EndpointRef{true, uint8(si), uint8(pi)}, LengthDelta: uint8(len(u))})
		}
	}
	for i := range out {
		out[i].LengthDelta -= uint8(len(shortest))
	}
	return out, shortest, nil
}
func (a *Assessment) add(d, i int, k Kind, s Subtype, all, valid bool, t, u string, p ssdp.Profile, build witnessBuilder) error {
	c := capabilityRecord{start: uint16(len(a.rows)), peer: noPeer, device: uint8(d), index: uint8(i), kind: k, sub: s, all: all}
	if !valid {
		c.reason = Target
	} else if c.location() && u == "" {
		c.reason = Endpoint
	} else {
		cases, n := casesFor(k, s)
		for _, r := range cases[:n] {
			row, e := build(k, s, r, t, u, p)
			if e != nil {
				return Error{Internal, "$"}
			}
			if row.revision != r || !validRow(row) {
				return Error{Internal, "$"}
			}
			a.rows = append(a.rows, row)
		}
		c.rows = uint8(n)
		c.wire, c.missed, c.uncovered = a.summary(c)
		c.final = c.wire
		if !c.wire {
			need := a.need(c, a.rows[c.start], 0)
			c.reason = a.budgetReason(c, need)
			if c.reason == 0 {
				return Error{Internal, "$"}
			}
		}
	}
	a.caps = append(a.caps, c)
	return nil
}
func (a *Assessment) link(d int) error {
	dr := a.devices[d]
	lo, hi := int(dr.capStart), int(dr.capStart+dr.capCount)
	nr, nf := 0, 0
	for _, c := range a.caps[lo:hi] {
		if c.kind == Response {
			nr++
			if c.wire {
				nf++
			}
		}
	}
	for i := lo; i < hi; i++ {
		c := &a.caps[i]
		switch {
		case c.kind == Search && c.all:
			c.final = c.wire && nf > 0
			if c.wire && !c.final {
				c.reason = NoConcreteResponse
				if nr == 0 {
					c.reason = OrphanSearch
				}
			}
		case c.kind == Search:
			r := a.caps[c.peer]
			if r.wire && !c.wire {
				return Error{Internal, "$"}
			}
			c.final = c.wire && r.wire
			if c.wire && !c.final {
				c.reason = DependentResponse
			}
		case c.kind == Response:
			c.final = c.wire && a.caps[c.peer].wire
		}
	}
	return nil
}
