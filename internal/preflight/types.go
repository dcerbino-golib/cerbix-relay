// Package preflight checks static semantic feasibility, not traffic authorization,
// host readiness, delivery, or device interoperability. It performs no IO.
package preflight

import "strconv"

const (
	MaxCapabilities = 5184
	MaxRows         = 18432
	MaxEndpoints    = 2048
	MaxScopes       = 195
	MaxExpanded     = 304192
	MaxIssues       = 7360
)

type State uint8

const (
	Invalid State = iota
	Inert
	Feasible
	Partial
	Impossible
)

type Protocol uint8

const (
	SSDP Protocol = iota + 1
	WoL
)

type Kind uint8

const (
	Search Kind = iota + 1
	Response
	Notify
	Wake
)

type RevisionCase uint8

const (
	Unspecified RevisionCase = iota + 1
	LegacyUnspecified
	ModernUnspecified
	UPnP10
	UPnP11
	UPnP20
)

type Subtype uint8

const (
	NoSubtype Subtype = iota
	Alive
	Byebye
	Update
)

type Severity uint8

const (
	Info Severity = iota + 1
	Warning
	Failure
)

type Code uint8

const (
	Formal Code = iota + 1
	Mapping
	Internal
	Target
	Endpoint
	DatagramBudget
	HeaderBudget
	LineBudget
	OrphanSearch
	NoConcreteResponse
	DependentResponse
	CoverageLimited
	Dormant
	NoCapabilities
)

func (c Code) String() string {
	switch c {
	case Formal:
		return "formal"
	case Mapping:
		return "mapping"
	case Internal:
		return "internal"
	case Target:
		return "target"
	case Endpoint:
		return "endpoint"
	case DatagramBudget:
		return "datagram_budget"
	case HeaderBudget:
		return "header_budget"
	case LineBudget:
		return "line_budget"
	case OrphanSearch:
		return "orphan_search"
	case NoConcreteResponse:
		return "no_concrete_response"
	case DependentResponse:
		return "dependent_response"
	case CoverageLimited:
		return "coverage_limited"
	case Dormant:
		return "dormant"
	case NoCapabilities:
		return "no_capabilities"
	default:
		return "unknown"
	}
}

// Error contains only a closed code and a schema-derived path, never a cause's
// raw text. Analyze returns a zero Assessment on formal/mapping/internal errors.
type Error struct {
	Code Code
	Path string
}

func (e Error) Error() string { return "preflight: " + e.Code.String() + " at " + e.Path }

type Requirement struct{ B, H, L uint16 }
type Coverage struct {
	Need Requirement
	Fits bool
}
type EndpointRef struct {
	Present                bool
	SchemeIndex, PortIndex uint8
}
type EndpointDescriptor struct {
	Ref         EndpointRef
	LengthDelta uint8
}

// Capability is an owned numeric description. Cases is an independent copy.
// WireFeasible and Feasible distinguish a local witness from its dependencies.
type Capability struct {
	Device, Index          int
	Kind                   Kind
	Subtype                Subtype
	WireFeasible, Feasible bool
	Cases                  []RevisionCase
}
type Issue struct {
	Severity                           Severity
	Code                               Code
	Path                               string
	Capability, Device                 int
	Kind                               Kind
	UncoveredEndpoints, UncoveredCells int
}

const noPeer uint16 = 65535

// All persistent records are numeric. No Config, target, URL, IP or MAC is kept.
type capabilityRecord struct {
	start, peer         uint16
	missed              uint16
	device, index, rows uint8
	kind                Kind
	sub                 Subtype
	reason              Code
	uncovered           uint8
	all, wire, final    bool
}
type rowRecord struct {
	b, h, other uint16
	revision    RevisionCase
}
type deviceRecord struct {
	epStart, capStart, capCount                uint16
	epCount, urlMin, stCount, ntCount, ntsMask uint8
	activeST, activeNT, wake                   bool
}
type scope struct {
	total, failed uint16
	state         State
}
type issueRecord struct {
	capability          int16
	missed              uint16
	device, index, list uint8
	severity            Severity
	code                Code
	uncovered           uint8
}

const (
	listST uint8 = iota + 1
	listNT
	listWoL
	listSSDP
	listWake
)

func schemaPath(device, index uint8, list uint8) string {
	p := "$.devices[" + strconv.Itoa(int(device)) + "]"
	switch list {
	case listST:
		return p + ".ssdp.st[" + strconv.Itoa(int(index)) + "]"
	case listNT:
		return p + ".ssdp.nt[" + strconv.Itoa(int(index)) + "]"
	case listWoL:
		return p + ".wol"
	case listSSDP:
		return p + ".ssdp"
	default:
		return p + ".wol"
	}
}
func (c capabilityRecord) protocol() Protocol {
	if c.kind == Wake {
		return WoL
	}
	return SSDP
}
func (c capabilityRecord) list() uint8 {
	if c.kind == Notify {
		return listNT
	}
	if c.kind == Wake {
		return listWoL
	}
	return listST
}
func (c capabilityRecord) location() bool {
	return c.kind == Response || c.kind == Notify && c.sub != Byebye
}
func stateFor(total, failed uint16) State {
	if total == 0 {
		return Inert
	}
	if failed == 0 {
		return Feasible
	}
	if total == failed {
		return Impossible
	}
	return Partial
}
