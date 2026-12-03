package policy

import (
	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
	"strings"
)

type batch struct {
	owner    *plan
	metadata Metadata
	messages []ssdp.Message
	origin   *correlationIngress
}
type candidate struct {
	batch    *batch
	device   int
	index    int
	semantic ssdp.SemanticMessage
}

// Candidate proves only static eligibility of one message for one device.
// It contains no pending state, recipient selection or runtime dispatch token.
type Candidate struct{ state *candidate }

// Ingress returns the immutable ingress assertions associated with this candidate.
func (c Candidate) Ingress() Metadata {
	if c.state == nil {
		return Metadata{}
	}
	return c.state.batch.metadata
}
func (c Candidate) Device() DeviceRef {
	if c.state == nil {
		return DeviceRef{}
	}
	return DeviceRef{c.state.batch.owner, c.state.device}
}
func (c Candidate) MessageIndex() int {
	if c.state == nil {
		return -1
	}
	return c.state.index
}
func (c Candidate) Semantic() ssdp.SemanticMessage {
	if c.state == nil {
		return ssdp.SemanticMessage{}
	}
	return c.state.semantic
}
func (c Candidate) RequiresPending() bool {
	return c.state != nil && c.state.semantic.Kind() == ssdp.Response
}

// Issue identifies a denied message/device by numeric position, never input text.
type Issue struct {
	MessageIndex, DeviceIndex int
	Code                      Code
}

// Evaluation retains a syntactically atomic datagram and per-message decisions.
// Zero eligible messages is a normal negative result. Syntax/metadata failure
// instead returns zero Evaluation and a sanitized error, never partial results.
type Evaluation struct {
	source     *batch
	candidates []Candidate
	issues     []Issue
}

func (e Evaluation) Candidates() []Candidate { return append([]Candidate(nil), e.candidates...) }
func (e Evaluation) Issues() []Issue         { return append([]Issue(nil), e.issues...) }

// EvaluateSSDP validates the datagram before selecting candidates. Caller input
// may be changed after this call; it must not be changed concurrently with it.
func (p Plan) EvaluateSSDP(meta Metadata, data []byte) (Evaluation, error) {
	return p.evaluateSSDP(meta, data, nil)
}

// origin is supplied only by ReevaluateResponse, from its private owned raw.
func (p Plan) evaluateSSDP(meta Metadata, data []byte, origin *correlationIngress) (Evaluation, error) {
	if err := p.metadata(meta, len(data)); err != nil {
		return Evaluation{}, err
	}
	if !p.state.cfg.SSDP.Enabled {
		return Evaluation{}, deny(Disabled)
	}
	if meta.Role == WakeIngress {
		return Evaluation{}, deny(InvalidMetadata)
	}
	msgs, err := ssdp.ParseDatagram(data, p.state.limits)
	if err != nil {
		return Evaluation{}, deny(SyntaxDenied)
	}
	if origin == nil {
		meta.Interface = strings.Clone(meta.Interface)
		if meta.Role == SearchIngress || meta.Role == QueryIngress {
			origin = &correlationIngress{owner: p.state, metadata: meta, messages: uint8(len(msgs)), kind: msgs[0].Kind}
			if meta.Role == QueryIngress {
				origin.raw = make([]byte, len(data))
				copy(origin.raw, data)
			}
		}
	}
	b := &batch{p.state, meta, msgs, origin}
	e := Evaluation{source: b}
	for j, m := range msgs {
		for i, d := range p.state.cfg.Devices {
			if meta.Role != SearchIngress && d.Address != meta.Source.Addr() {
				continue
			}
			sem, code := p.selectMessage(meta, m, d)
			if code != 0 {
				e.issues = append(e.issues, Issue{j, i, code})
				continue
			}
			e.candidates = append(e.candidates, Candidate{&candidate{b, i, j, sem}})
		}
	}
	if len(e.candidates) == 0 && len(e.issues) == 0 {
		e.issues = []Issue{{0, -1, DeviceDenied}}
	}
	return e, nil
}
func (p Plan) selectMessage(meta Metadata, m ssdp.Message, d config.Device) (ssdp.SemanticMessage, Code) {
	bad := func(c Code) (ssdp.SemanticMessage, Code) { return ssdp.SemanticMessage{}, c }
	if d.SSDP == nil {
		return bad(DeviceDenied)
	}
	c := p.state.cfg
	switch meta.Role {
	case SearchIngress:
		if m.Kind != ssdp.Search {
			return bad(SemanticDenied)
		}
		if c.Directions.Search != config.ClientToDevice || c.Directions.Response != config.DeviceToClient {
			return bad(DirectionDenied)
		}
	case QueryIngress:
		if m.Kind != ssdp.Response {
			return bad(SemanticDenied)
		}
		if c.Directions.Response != config.DeviceToClient {
			return bad(DirectionDenied)
		}
	case NotifyIngress:
		if m.Kind != ssdp.Notify {
			return bad(SemanticDenied)
		}
		if c.Directions.Notify != config.DeviceToClient {
			return bad(DirectionDenied)
		}
	default:
		return bad(InvalidMetadata)
	}
	sem, err := ssdp.ValidateMessage(m, profile(d), p.state.limits)
	if err != nil {
		return bad(SemanticDenied)
	}
	t, ok := sem.Target()
	if !ok {
		return bad(SemanticDenied)
	}
	switch sem.Kind() {
	case ssdp.Search:
		mx, _ := sem.MXSeconds()
		if mx > uint32(c.SSDP.MXMaxSeconds) || !contains(d.SSDP.ST, t.Raw()) {
			return bad(SelectorDenied)
		}
		if t.Kind() == ssdp.TargetAll {
			concrete := false
			for _, s := range d.SSDP.ST {
				if s != "ssdp:all" {
					concrete = true
				}
			}
			if !concrete {
				return bad(SelectorDenied)
			}
		}
	case ssdp.Response:
		if t.Kind() == ssdp.TargetAll || !contains(d.SSDP.ST, t.Raw()) {
			return bad(SelectorDenied)
		}
	case ssdp.Notify:
		nts := ""
		switch sem.Subtype() {
		case ssdp.Alive:
			nts = "ssdp:alive"
		case ssdp.Byebye:
			nts = "ssdp:byebye"
		case ssdp.Update:
			nts = "ssdp:update"
		}
		if !contains(d.SSDP.NT, t.Raw()) || !contains(d.SSDP.NTS, nts) {
			return bad(SelectorDenied)
		}
	}
	if !p.urls(d, sem) {
		return bad(LocationDenied)
	}
	return sem, 0
}

// SearchMatchesResponse checks only static target/device compatibility. It
// cannot establish pending membership, causal acceptance or expiry and grants
// no dispatch authority. Both candidates must belong to this Plan/device.
func (p Plan) SearchMatchesResponse(search, response Candidate) bool {
	if !p.validCandidate(search) || !p.validCandidate(response) || search.Device() != response.Device() {
		return false
	}
	a, b := search.state.semantic, response.state.semantic
	if a.Kind() != ssdp.Search || b.Kind() != ssdp.Response {
		return false
	}
	q, _ := a.Target()
	t, _ := b.Target()
	return q.Kind() == ssdp.TargetAll || q.Raw() == t.Raw()
}
func (p Plan) validCandidate(c Candidate) bool { return c.state != nil && p.Owns(c.Device()) }
