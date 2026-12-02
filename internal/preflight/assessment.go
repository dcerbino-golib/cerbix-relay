package preflight

import "github.com/dcerbino-golib/cerbix-relay/internal/ssdp"

// Assessment is immutable through its public API. Scope and capability counts
// describe proof obligations, never runtime packet counts. The zero value fails.
type Assessment struct {
	caps          []capabilityRecord
	rows          []rowRecord
	endpoints     []EndpointDescriptor
	devices       []deviceRecord
	scopes        []scope
	issues        []issueRecord
	limits        ssdp.Limits
	responseBytes uint32
	complete      bool
}

func (a Assessment) State() State { return a.scopeState(0) }
func (a Assessment) scopeState(i int) State {
	if !a.complete || i < 0 || i >= len(a.scopes) {
		return Invalid
	}
	s := a.scopes[i].state
	if s < Inert || s > Impossible {
		return Invalid
	}
	return s
}
func (a Assessment) ProtocolState(p Protocol) State {
	if p != SSDP && p != WoL {
		return Invalid
	}
	return a.scopeState(int(p))
}
func (a Assessment) DeviceState(d int) State {
	if d < 0 || d >= len(a.devices) {
		return Invalid
	}
	return a.scopeState(3 + 3*d)
}
func (a Assessment) DeviceProtocolState(d int, p Protocol) State {
	if d < 0 || d >= len(a.devices) || p != SSDP && p != WoL {
		return Invalid
	}
	return a.scopeState(3 + 3*d + int(p))
}

// PassesGate checks this static gate only, including completion and hierarchy.
// A true value is neither permission to transmit nor a host-readiness verdict.
func (a Assessment) PassesGate() bool {
	return (a.State() == Inert || a.State() == Feasible) && a.consistent()
}
func (a Assessment) Issues() []Issue {
	var out []Issue
	for _, i := range a.issues {
		kind := Kind(0)
		if i.capability >= 0 {
			kind = a.caps[i.capability].kind
		}
		out = append(out, Issue{Severity: i.severity, Code: i.code, Path: schemaPath(i.device, i.index, i.list), Capability: int(i.capability), Device: int(i.device), Kind: kind, UncoveredEndpoints: int(i.uncovered), UncoveredCells: int(i.missed)})
	}
	return out
}
func (a Assessment) Capabilities() []Capability {
	var out []Capability
	for _, c := range a.caps {
		var cases []RevisionCase
		for _, r := range a.rows[int(c.start) : int(c.start)+int(c.rows)] {
			cases = append(cases, r.revision)
		}
		out = append(out, Capability{Device: int(c.device), Index: int(c.index), Kind: c.kind, Subtype: c.sub, WireFeasible: c.wire, Feasible: c.final, Cases: cases})
	}
	return out
}
func (a Assessment) Endpoints(d int) []EndpointDescriptor {
	if !a.complete || d < 0 || d >= len(a.devices) {
		return nil
	}
	v := a.devices[d]
	return append([]EndpointDescriptor(nil), a.endpoints[int(v.epStart):int(v.epStart)+int(v.epCount)]...)
}

// CoverageAt answers a joint revision/endpoint query. ok means applicable and
// recognized, even if Fits is false. EndpointRef{} is required for Search/byebye.
func (a Assessment) CoverageAt(i int, r RevisionCase, e EndpointRef) (Coverage, bool) {
	if !a.complete || i < 0 || i >= len(a.caps) {
		return Coverage{}, false
	}
	c := a.caps[i]
	delta := uint8(0)
	if c.location() {
		if !e.Present {
			return Coverage{}, false
		}
		d := a.devices[c.device]
		found := false
		for _, v := range a.endpoints[int(d.epStart) : int(d.epStart)+int(d.epCount)] {
			if v.Ref == e {
				found = true
				delta = v.LengthDelta
				break
			}
		}
		if !found {
			return Coverage{}, false
		}
	} else if e != (EndpointRef{}) {
		return Coverage{}, false
	}
	for _, row := range a.rows[int(c.start) : int(c.start)+int(c.rows)] {
		if row.revision == r {
			need := a.need(c, row, delta)
			return Coverage{need, a.budgetReason(c, need) == 0}, true
		}
	}
	return Coverage{}, false
}
func (a Assessment) need(c capabilityRecord, r rowRecord, delta uint8) Requirement {
	l := r.other
	if c.location() {
		l = max(l, uint16(11)+uint16(a.devices[c.device].urlMin)+uint16(delta))
	}
	return Requirement{B: r.b + uint16(delta), H: r.h, L: l}
}
func (a Assessment) budgetReason(c capabilityRecord, n Requirement) Code {
	if int(n.B) > a.limits.DatagramBytes || c.kind == Response && uint32(n.B) > a.responseBytes {
		return DatagramBudget
	}
	if int(n.H) > a.limits.Headers {
		return HeaderBudget
	}
	if int(n.L) > a.limits.LineBytes {
		return LineBudget
	}
	return 0
}
func (a Assessment) summary(c capabilityRecord) (bool, uint16, uint8) {
	if c.kind == Wake {
		return true, 0, 0
	}
	if c.rows == 0 {
		return false, 0, 0
	}
	count := 1
	var eps []EndpointDescriptor
	if c.location() {
		d := a.devices[c.device]
		eps = a.endpoints[int(d.epStart) : int(d.epStart)+int(d.epCount)]
		count = len(eps)
	}
	any := false
	var missed uint16
	var uncovered uint8
	for ep := 0; ep < count; ep++ {
		delta := uint8(0)
		if c.location() {
			delta = eps[ep].LengthDelta
		}
		epFits := false
		for _, r := range a.rows[int(c.start) : int(c.start)+int(c.rows)] {
			fits := a.budgetReason(c, a.need(c, r, delta)) == 0
			if !fits {
				missed++
			}
			epFits = epFits || fits
		}
		any = any || epFits
		if c.location() && !epFits {
			uncovered++
		}
	}
	return any, missed, uncovered
}
func (a Assessment) derivedScopes() []scope {
	s := make([]scope, 3+3*len(a.devices))
	for _, c := range a.caps {
		for _, i := range [4]int{0, int(c.protocol()), 3 + 3*int(c.device), 3 + 3*int(c.device) + int(c.protocol())} {
			s[i].total++
			if !c.final {
				s[i].failed++
			}
		}
	}
	for i := range s {
		s[i].state = stateFor(s[i].total, s[i].failed)
	}
	return s
}
func validRow(r rowRecord) bool {
	return r.h >= 1 && r.h <= 64 && r.other >= 2 && r.other <= 1024 && int(r.b) >= int(r.other)+2 && r.b <= 8192
}
func validReason(c Code) bool { return c == 0 || c >= Target && c <= DependentResponse }

// consistent validates every bounded record before indexing by its contents.
// It checks inventory, factors, dependencies, diagnostics and disjoint scopes.
func (a Assessment) consistent() bool {
	if !a.complete || len(a.devices) > 64 || len(a.caps) > MaxCapabilities || len(a.rows) > MaxRows || len(a.endpoints) > MaxEndpoints || len(a.issues) > MaxIssues || len(a.scopes) != 3+3*len(a.devices) || a.limits.Validate() != nil || a.responseBytes < uint32(a.limits.DatagramBytes) || a.responseBytes > 65536 {
		return false
	}
	nextCap, nextEP, nextRow := 0, 0, 0
	for di, d := range a.devices {
		if int(d.capStart) != nextCap || int(d.epStart) != nextEP || d.capCount > 81 || d.epCount > 32 || d.stCount > 16 || d.ntCount > 16 || d.ntsMask > 7 || !d.activeNT && d.ntsMask != 0 {
			return false
		}
		nextCap += int(d.capCount)
		nextEP += int(d.epCount)
		if nextCap > len(a.caps) || nextEP > len(a.endpoints) {
			return false
		}
		if d.epCount == 0 {
			if d.urlMin != 0 {
				return false
			}
		} else if d.urlMin < 14 || d.urlMin > 29 {
			return false
		}
		zero := d.epCount == 0
		prev := -1
		for _, e := range a.endpoints[int(d.epStart):nextEP] {
			key := int(e.Ref.SchemeIndex)*16 + int(e.Ref.PortIndex)
			if !e.Ref.Present || e.Ref.SchemeIndex >= 2 || e.Ref.PortIndex >= 16 || key <= prev || e.LengthDelta > 7 {
				return false
			}
			prev = key
			zero = zero || e.LengthDelta == 0
		}
		if !zero {
			return false
		}
		nq, nr, nn, nw, na := 0, 0, 0, 0, 0
		keyBefore := -1
		for i := int(d.capStart); i < nextCap; i++ {
			c := a.caps[i]
			if int(c.device) != di || int(c.start) != nextRow || !validReason(c.reason) {
				return false
			}
			key := 80
			switch c.kind {
			case Search, Response:
				if !d.activeST || c.index >= d.stCount || c.sub != NoSubtype {
					return false
				}
				key = int(c.index) * 2
				if c.kind == Search {
					nq++
					if c.all {
						na++
					}
				} else {
					nr++
					key++
					if c.all {
						return false
					}
				}
				if c.all {
					if c.peer != noPeer {
						return false
					}
				} else {
					if int(c.peer) < int(d.capStart) || int(c.peer) >= nextCap {
						return false
					}
					peer := a.caps[c.peer]
					if peer.peer != uint16(i) || peer.index != c.index || peer.all || peer.device != c.device || !(c.kind == Search && peer.kind == Response || c.kind == Response && peer.kind == Search) {
						return false
					}
				}
			case Notify:
				if !d.activeNT || c.index >= d.ntCount || c.sub < Alive || c.sub > Update || d.ntsMask&(1<<uint(c.sub-1)) == 0 || c.all || c.peer != noPeer {
					return false
				}
				nn++
				key = 32 + int(c.index)*3 + int(c.sub-1)
			case Wake:
				if !d.wake || c.index != 0 || c.sub != 0 || c.all || c.peer != noPeer || c.rows != 0 || !c.wire || !c.final || c.reason != 0 {
					return false
				}
				nw++
			default:
				return false
			}
			if key <= keyBefore {
				return false
			}
			keyBefore = key
			cases, n := casesFor(c.kind, c.sub)
			if c.rows == 0 && c.kind != Wake {
				if c.reason != Target && c.reason != Endpoint {
					return false
				}
			} else if int(c.rows) != n {
				return false
			}
			nextRow += int(c.rows)
			if nextRow > len(a.rows) {
				return false
			}
			for ri, row := range a.rows[int(c.start):nextRow] {
				if !validRow(row) || row.revision != cases[ri] {
					return false
				}
			}
			if c.location() && c.rows > 0 && d.epCount == 0 {
				return false
			}
			wire, missed, uncovered := a.summary(c)
			if wire != c.wire || missed != c.missed || uncovered != c.uncovered {
				return false
			}
		}
		wantQ := 0
		if d.activeST {
			wantQ = int(d.stCount)
		}
		wantN := 0
		if d.activeNT {
			for j := 0; j < 3; j++ {
				if d.ntsMask&(1<<uint(j)) != 0 {
					wantN += int(d.ntCount)
				}
			}
		}
		wantW := 0
		if d.wake {
			wantW = 1
		}
		if nq != wantQ || nr != nq-na || na > 1 || nn != wantN || nw != wantW {
			return false
		}
	}
	if nextCap != len(a.caps) || nextEP != len(a.endpoints) || nextRow != len(a.rows) {
		return false
	}
	// Dependencies use same-device response witnesses, never other devices.
	for _, d := range a.devices {
		nr, nf := 0, 0
		for _, c := range a.caps[int(d.capStart):int(d.capStart+d.capCount)] {
			if c.kind == Response {
				nr++
				if c.wire {
					nf++
				}
			}
		}
		for _, c := range a.caps[int(d.capStart):int(d.capStart+d.capCount)] {
			want := c.wire
			reason := c.reason
			if c.wire {
				reason = 0
			}
			switch {
			case c.kind == Search && c.all:
				want = c.wire && nf > 0
				if c.wire && !want {
					reason = NoConcreteResponse
					if nr == 0 {
						reason = OrphanSearch
					}
				}
			case c.kind == Search:
				peer := a.caps[c.peer]
				if peer.wire && !c.wire {
					return false
				}
				want = c.wire && peer.wire
				if c.wire && !want {
					reason = DependentResponse
				}
			case c.kind == Response:
				want = c.wire && a.caps[c.peer].wire
			}
			if !c.wire && c.rows > 0 {
				reason = a.budgetReason(c, a.need(c, a.rows[c.start], 0))
				if reason == 0 {
					return false
				}
			}
			if c.final != want || c.reason != reason {
				return false
			}
		}
	}
	derived := a.derivedScopes()
	for i, s := range a.scopes {
		if s != derived[i] {
			return false
		}
	}
	var seen [MaxCapabilities]uint8
	var warnings [MaxCapabilities]uint8
	var dormant [64][2]uint16
	var summaries [64]uint8
	for _, ir := range a.issues {
		if int(ir.device) >= len(a.devices) || ir.code < Formal || ir.code > NoCapabilities || ir.severity < Info || ir.severity > Failure {
			return false
		}
		if ir.capability >= 0 {
			if int(ir.capability) >= len(a.caps) {
				return false
			}
			c := a.caps[ir.capability]
			if c.device != ir.device || c.index != ir.index || c.list() != ir.list {
				return false
			}
			if ir.severity == Failure {
				if c.final || ir.code != c.reason || ir.uncovered != 0 || ir.missed != 0 {
					return false
				}
				if seen[ir.capability] != 0 {
					return false
				}
				seen[ir.capability] = 1
			} else if ir.severity == Warning {
				if !c.final || ir.code != CoverageLimited || c.missed == 0 || ir.missed != c.missed || ir.uncovered != c.uncovered {
					return false
				}
				if warnings[ir.capability] != 0 {
					return false
				}
				warnings[ir.capability] = 1
			} else {
				return false
			}
		} else if ir.capability != -1 {
			return false
		} else {
			d := a.devices[ir.device]
			if ir.missed != 0 || ir.uncovered != 0 {
				return false
			}
			if ir.code == Dormant {
				if ir.severity != Warning || !(ir.list == listST && !d.activeST && ir.index < d.stCount || ir.list == listNT && !d.activeNT && ir.index < d.ntCount) {
					return false
				}
				mask := uint16(1) << uint(ir.index)
				li := 0
				if ir.list == listNT {
					li = 1
				}
				if dormant[ir.device][li]&mask != 0 {
					return false
				}
				dormant[ir.device][li] |= mask
			} else if ir.code == NoCapabilities {
				p := SSDP
				if ir.list == listWake {
					p = WoL
				} else if ir.list != listSSDP {
					return false
				}
				bit := uint8(1) << uint(p-1)
				if summaries[ir.device]&bit != 0 {
					return false
				}
				summaries[ir.device] |= bit
				if ir.severity != Info || ir.index != 0 || a.scopes[3+3*int(ir.device)+int(p)].total != 0 {
					return false
				}
			} else {
				return false
			}
		}
	}
	for i, c := range a.caps {
		wantE, wantW := uint8(0), uint8(0)
		if !c.final {
			wantE = 1
		} else if c.missed > 0 {
			wantW = 1
		}
		if seen[i] != wantE || warnings[i] != wantW {
			return false
		}
	}
	return true
}
