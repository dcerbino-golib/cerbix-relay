package policy

import (
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
)

// CorrelationParameters is a value snapshot of existing configuration limits.
// It adds no defaults, runtime state, resource reservation or readiness verdict.
type CorrelationParameters struct {
	PendingTTL                                         time.Duration
	MXMaxSeconds                                       int
	DatagramBytes, Messages, Headers, LineBytes        int
	Devices, PendingTotal, PendingPerClient            int
	ResponsePacketsPerRequest, ResponseBytesPerRequest int
	SSDPQueue                                          int
}

// CorrelationParameters returns values from the very configuration Compile owns.
func (p Plan) CorrelationParameters() (CorrelationParameters, error) {
	if p.state == nil {
		return CorrelationParameters{}, deny(InvalidPlan)
	}
	c, l := p.state.cfg, p.state.limits
	return CorrelationParameters{
		PendingTTL: c.SSDP.PendingTTL, MXMaxSeconds: c.SSDP.MXMaxSeconds,
		DatagramBytes: l.DatagramBytes, Messages: l.Messages, Headers: l.Headers, LineBytes: l.LineBytes,
		Devices: len(c.Devices), PendingTotal: c.Limits.PendingTotal, PendingPerClient: c.Limits.PendingPerClient,
		ResponsePacketsPerRequest: c.Limits.ResponsePacketsPerRequest, ResponseBytesPerRequest: c.Limits.ResponseBytesPerRequest,
		SSDPQueue: c.Limits.SSDPQueue,
	}, nil
}

// correlationIngress has no backlink to a batch, candidate or semantic snapshot.
// Search retains only metadata and Plan. Query additionally owns one raw copy,
// shared by every proof and reevaluation of that ingress. All fields are immutable
// after evaluation returns. Nonzero-sized allocation supplies process-local identity.
type correlationIngress struct {
	owner    *plan
	metadata Metadata
	raw      []byte
	messages uint8
	kind     ssdp.MessageKind
}

// IngressRef identifies one owned ingress, not a dispatch or pending capability.
// Copies compare equal; separate EvaluateSSDP calls always have distinct identities.
// A Response reference retains its raw datagram, but never parsed header storage.
type IngressRef struct{ origin *correlationIngress }

// CorrelationProof certifies only original static eligibility and provenance.
// The selector indexes immutable configuration, retaining no Target or snapshot.
// MX is a scalar copied from the validated Search, not an externally supplied value.
type CorrelationProof struct {
	origin   *correlationIngress
	mx       uint32
	device   uint8
	selector uint8
	index    uint8
	kind     ssdp.MessageKind
}

// ProveCorrelation derives a compact proof exclusively from an authentic Candidate
// belonging to this Plan. Notifications cannot create correlation proofs.
func (p Plan) ProveCorrelation(c Candidate) (CorrelationProof, error) {
	if !p.validCandidate(c) {
		return CorrelationProof{}, deny(ReferenceDenied)
	}
	s := c.state
	kind := s.semantic.Kind()
	if kind != ssdp.Search && kind != ssdp.Response {
		return CorrelationProof{}, deny(ReferenceDenied)
	}
	target, _ := s.semantic.Target()
	for i, st := range p.state.cfg.Devices[s.device].SSDP.ST {
		if st == target.Raw() {
			mx, _ := s.semantic.MXSeconds()
			q := CorrelationProof{s.batch.origin, mx, uint8(s.device), uint8(i), uint8(s.index), kind}
			if p.OwnsProof(q) {
				return q, nil
			}
		}
	}
	return CorrelationProof{}, deny(ReferenceDenied)
}

// OwnsProof checks this Plan's opaque reference domain, never runtime authority.
func (p Plan) OwnsProof(q CorrelationProof) bool {
	o := q.origin
	if p.state == nil || o == nil || o.owner != p.state || !p.Owns(DeviceRef{o.owner, int(q.device)}) ||
		o.messages == 0 || int(o.messages) > p.state.limits.Messages || q.index >= o.messages || q.kind != o.kind {
		return false
	}
	d := p.state.cfg.Devices[q.device].SSDP
	if d == nil || int(q.selector) >= len(d.ST) {
		return false
	}
	switch q.kind {
	case ssdp.Search:
		return o.metadata.Role == SearchIngress && len(o.raw) == 0 && q.mx > 0 && q.mx <= uint32(p.state.cfg.SSDP.MXMaxSeconds)
	case ssdp.Response:
		return validResponseOrigin(p, o) && q.mx == 0 && d.ST[q.selector] != "ssdp:all"
	default:
		return false
	}
}

func (q CorrelationProof) valid() bool {
	return q.origin != nil && (Plan{q.origin.owner}).OwnsProof(q)
}

func (q CorrelationProof) Device() DeviceRef {
	if !q.valid() {
		return DeviceRef{}
	}
	return DeviceRef{q.origin.owner, int(q.device)}
}

func (q CorrelationProof) IngressRef() IngressRef {
	if !q.valid() {
		return IngressRef{}
	}
	return IngressRef{q.origin}
}

// Ingress returns metadata by value; the interface name is an owned immutable string.
func (q CorrelationProof) Ingress() Metadata {
	if !q.valid() {
		return Metadata{}
	}
	return q.origin.metadata
}

func (q CorrelationProof) MessageIndex() int {
	if !q.valid() {
		return -1
	}
	return int(q.index)
}

// TargetRaw returns the exact selector lexeme in the owned configuration.
func (q CorrelationProof) TargetRaw() string {
	if !q.valid() {
		return ""
	}
	return q.origin.owner.cfg.Devices[q.device].SSDP.ST[q.selector]
}

func (q CorrelationProof) MXSeconds() (uint32, bool) {
	if !q.valid() || q.kind != ssdp.Search {
		return 0, false
	}
	return q.mx, true
}

// SearchProofMatchesResponse checks only static Plan/device/target compatibility.
// Pending membership, causal Accepted, expiry and budgets remain mandatory future
// runtime checks. In particular, true is NOT permission to dispatch a Response.
func (p Plan) SearchProofMatchesResponse(q CorrelationProof, r Candidate) bool {
	if !p.OwnsProof(q) || q.kind != ssdp.Search || !p.validCandidate(r) ||
		r.state.semantic.Kind() != ssdp.Response || q.Device() != r.Device() {
		return false
	}
	t, _ := r.state.semantic.Target()
	return q.TargetRaw() == "ssdp:all" || q.TargetRaw() == t.Raw()
}

func validResponseOrigin(p Plan, o *correlationIngress) bool {
	return p.state != nil && o != nil && o.owner == p.state && o.metadata.Role == QueryIngress &&
		o.kind == ssdp.Response && len(o.raw) > 0 && len(o.raw) == o.metadata.DatagramBytes && len(o.raw) <= p.state.limits.DatagramBytes
}

// ReevaluateResponse reruns atomic parsing and per-device policy on the private
// original bytes and metadata, preserving the original IngressRef. It accepts no
// replacement raw or assertions. Results grant no pending or dispatch authority.
func (p Plan) ReevaluateResponse(i IngressRef) (Evaluation, error) {
	if p.state == nil {
		return Evaluation{}, deny(InvalidPlan)
	}
	if !validResponseOrigin(p, i.origin) {
		return Evaluation{}, deny(ReferenceDenied)
	}
	return p.evaluateSSDP(i.origin.metadata, i.origin.raw, i.origin)
}

// DedupParameters is a copy of the existing SSDP dedup configuration. It does
// not establish service readiness or reserve operational work.
type DedupParameters struct {
	SSDPEnabled bool
	Entries     int
	Window      time.Duration
}

func (p Plan) DedupParameters() (DedupParameters, error) {
	if p.state == nil {
		return DedupParameters{}, deny(InvalidPlan)
	}
	c := p.state.cfg
	return DedupParameters{c.SSDP.Enabled, c.Limits.DedupEntries, c.SSDP.DedupWindow}, nil
}
