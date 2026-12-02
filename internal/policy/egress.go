package policy

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
)

type preparedMessage struct {
	candidate Candidate
	semantic  ssdp.SemanticMessage
	data      []byte
}

// PreparedMessage is an immutable egress representation, not a send permission.
type PreparedMessage struct{ state *preparedMessage }

func (m PreparedMessage) Payload() []byte {
	if m.state == nil {
		return nil
	}
	return append([]byte(nil), m.state.data...)
}
func (m PreparedMessage) Semantic() ssdp.SemanticMessage {
	if m.state == nil {
		return ssdp.SemanticMessage{}
	}
	return m.state.semantic
}
func (m PreparedMessage) Device() DeviceRef {
	if m.state == nil {
		return DeviceRef{}
	}
	return m.state.candidate.Device()
}

// Cost counts UDP payload only. It does not reserve or consume runtime budgets.
type Cost struct{ Datagrams, Messages, Bytes int }
type preparedDatagram struct {
	data            []byte
	cost            Cost
	endpoint        Endpoint
	requiresPending bool
}

// PreparedDatagram contains a same-ingress subset. Response destinations are
// deliberately unspecified; no API accepts a caller-supplied pending verdict.
type PreparedDatagram struct{ state *preparedDatagram }

func (d PreparedDatagram) Payload() []byte {
	if d.state == nil {
		return nil
	}
	return append([]byte(nil), d.state.data...)
}
func (d PreparedDatagram) Cost() Cost {
	if d.state == nil {
		return Cost{}
	}
	return d.state.cost
}
func (d PreparedDatagram) Endpoint() Endpoint {
	if d.state == nil {
		return Endpoint{}
	}
	return d.state.endpoint
}
func (d PreparedDatagram) RequiresPending() bool { return d.state != nil && d.state.requiresPending }

// keepHeader implements the approved restrictive contextual egress matrix.
// Unknown extensions (including Application-URL and WAKEUP) are omitted.
func keepHeader(name string, m ssdp.SemanticMessage) bool {
	s := m.Kind() == ssdp.Search
	r := m.Kind() == ssdp.Response
	n := m.Kind() == ssdp.Notify
	a := n && m.Subtype() == ssdp.Alive
	u := n && m.Subtype() == ssdp.Update
	switch name {
	case "host":
		return s || n
	case "man", "mx", "user-agent", "cpfn.upnp.org":
		return s
	case "st":
		return s || r
	case "nt", "nts":
		return n
	case "usn", "server", "bootid.upnp.org", "configid.upnp.org":
		return r || n
	case "location", "securelocation.upnp.org":
		return r || a || u
	case "cache-control":
		return r || a
	case "ext":
		return r
	case "nextbootid.upnp.org":
		return u
	case "content-length":
		return true
	default:
		return false
	}
}

// addSize uses subtraction to avoid integer overflow, including adversarial
// max-int inputs. It never interprets zero as unlimited capacity.
func addSize(total, n, limit int) (int, bool) {
	if limit <= 0 || total < 0 || n < 0 || total > limit || n > limit-total {
		return 0, false
	}
	return total + n, true
}
func encode(m ssdp.Message, l ssdp.Limits) ([]byte, error) {
	if l.Validate() != nil {
		return nil, deny(LimitDenied)
	}
	total := 0
	add := func(n int) bool {
		v, ok := addSize(total, n, l.DatagramBytes)
		if ok {
			total = v
		}
		return ok
	}
	if len(m.Headers) > l.Headers || len(m.StartLine) > l.LineBytes-2 || !add(len(m.StartLine)) || !add(2) {
		return nil, deny(LimitDenied)
	}
	for _, h := range m.Headers {
		line, ok := addSize(len(h.Name), len(h.Value), l.LineBytes)
		if !ok {
			return nil, deny(LimitDenied)
		}
		line, ok = addSize(line, 3, l.LineBytes)
		if !ok || !add(line) {
			return nil, deny(LimitDenied)
		}
	}
	if !add(2) {
		return nil, deny(LimitDenied)
	}
	out := make([]byte, 0, total)
	out = append(out, m.StartLine...)
	out = append(out, '\r', '\n')
	for _, h := range m.Headers {
		out = append(out, strings.ToLower(h.Name)...)
		out = append(out, ':')
		out = append(out, h.Value...)
		out = append(out, '\r', '\n')
	}
	out = append(out, '\r', '\n')
	return out, nil
}

// PrepareSSDP derives solely from the candidate's owned SemanticMessage,
// revalidates under its configured profile and checks URLs BEFORE omission.
func (p Plan) PrepareSSDP(c Candidate) (PreparedMessage, error) {
	if !p.validCandidate(c) {
		return PreparedMessage{}, deny(ReferenceDenied)
	}
	d := p.state.cfg.Devices[c.state.device]
	sem, err := ssdp.ValidateMessage(c.state.semantic.Snapshot(), profile(d), p.state.limits)
	if err != nil || !p.urls(d, sem) {
		return PreparedMessage{}, deny(OutputDenied)
	}
	filtered := sem.Snapshot()
	headers := make([]ssdp.Header, 0, len(filtered.Headers))
	for _, h := range filtered.Headers {
		name := strings.ToLower(h.Name)
		if keepHeader(name, sem) {
			headers = append(headers, ssdp.Header{Name: name, Value: h.Value})
		}
	}
	filtered.Headers = headers
	data, err := encode(filtered, p.state.limits)
	if err != nil {
		return PreparedMessage{}, err
	}
	msgs, err := ssdp.ParseDatagram(data, p.state.limits)
	if err != nil || len(msgs) != 1 {
		return PreparedMessage{}, deny(OutputDenied)
	}
	out, err := ssdp.ValidateMessage(msgs[0], profile(d), p.state.limits)
	if err != nil || !p.urls(d, out) || !sameMeaning(sem, out) || msgs[0].StartLine != filtered.StartLine || !slices.Equal(msgs[0].Headers, filtered.Headers) {
		return PreparedMessage{}, deny(OutputDenied)
	}
	return PreparedMessage{&preparedMessage{c, out, data}}, nil
}
func sameMeaning(a, b ssdp.SemanticMessage) bool {
	at, ap := a.Target()
	bt, bp := b.Target()
	au, aup := a.USN()
	bu, bup := b.USN()
	return a.Kind() == b.Kind() && a.Subtype() == b.Subtype() && a.Revision() == b.Revision() && a.Evidence() == b.Evidence() && ap == bp && at == bt && aup == bup && au == bu
}

// ComposeSSDP accepts a nonempty, ordered, duplicate-free subset prepared from
// the same datagram AND device. It does not choose recipients or perform fanout.
// It never splits, reorders, merges ingress datagrams or adds denied messages.
func (p Plan) ComposeSSDP(parts []PreparedMessage) (PreparedDatagram, error) {
	if p.state == nil {
		return PreparedDatagram{}, deny(InvalidPlan)
	}
	if len(parts) == 0 || len(parts) > p.state.limits.Messages {
		return PreparedDatagram{}, deny(LimitDenied)
	}
	var first *candidate
	total := 0
	previous := -1
	for _, part := range parts {
		if part.state == nil || !p.validCandidate(part.state.candidate) {
			return PreparedDatagram{}, deny(ReferenceDenied)
		}
		c := part.state.candidate.state
		if first == nil {
			first = c
		}
		if c.batch != first.batch || c.device != first.device || c.index <= previous {
			return PreparedDatagram{}, deny(ReferenceDenied)
		}
		previous = c.index
		next, ok := addSize(total, len(part.state.data), p.state.limits.DatagramBytes)
		if !ok {
			return PreparedDatagram{}, deny(LimitDenied)
		}
		total = next
	}
	data := make([]byte, 0, total)
	for _, part := range parts {
		data = append(data, part.state.data...)
	}
	msgs, err := ssdp.ParseDatagram(data, p.state.limits)
	if err != nil || len(msgs) != len(parts) {
		return PreparedDatagram{}, deny(OutputDenied)
	}
	d := p.state.cfg.Devices[first.device]
	for i, m := range msgs {
		out, err := ssdp.ValidateMessage(m, profile(d), p.state.limits)
		expected := parts[i].state.semantic.Snapshot()
		if err != nil || !p.urls(d, out) || !sameMeaning(parts[i].state.semantic, out) || m.StartLine != expected.StartLine || !slices.Equal(m.Headers, expected.Headers) {
			return PreparedDatagram{}, deny(OutputDenied)
		}
	}
	endpoint := p.ssdpEndpoint(first.semantic.Kind())
	return PreparedDatagram{&preparedDatagram{data, Cost{1, len(parts), len(data)}, endpoint, first.semantic.Kind() == ssdp.Response}}, nil
}
func (p Plan) ssdpEndpoint(k ssdp.MessageKind) Endpoint {
	c := p.state.cfg
	i := c.Interfaces.Client
	e := Endpoint{Side: ClientSide, Interface: i.Name, SourceIP: i.Address, SourcePort: 1900}
	if k == ssdp.Search {
		i = c.Interfaces.Device
		e = Endpoint{Side: DeviceSide, Interface: i.Name, SourceIP: i.Address, SourcePort: c.SSDP.QueryPort}
	}
	if k != ssdp.Response {
		e.Destination = multicast
		e.MulticastTTL = c.SSDP.MulticastTTL
	} else {
		e.Destination = netip.AddrPort{}
	}
	return e
}
