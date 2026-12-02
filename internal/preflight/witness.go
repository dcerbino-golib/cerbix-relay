package preflight

import (
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
	"strings"
)

const witnessUUID = "uuid:00000000-0000-0000-0000-000000000000"

// casesFor is a value, not mutable global state. Only minimal observable cases
// are represented; arbitrary optional metadata and real paths are not certified.
func casesFor(k Kind, s Subtype) ([5]RevisionCase, int) {
	switch k {
	case Search:
		return [5]RevisionCase{Unspecified, UPnP10, UPnP11, UPnP20}, 4
	case Response:
		return [5]RevisionCase{UPnP10, UPnP11, UPnP20}, 3
	case Notify:
		switch s {
		case Alive:
			return [5]RevisionCase{UPnP10, UPnP11, UPnP20}, 3
		case Byebye:
			return [5]RevisionCase{LegacyUnspecified, ModernUnspecified, UPnP10, UPnP11, UPnP20}, 5
		case Update:
			return [5]RevisionCase{ModernUnspecified, UPnP11, UPnP20}, 3
		}
	}
	return [5]RevisionCase{}, 0
}

// referenceTarget delegates grammar to SSDP at hard ceilings, independently of
// configured budgets. Only the expected ST-value error denotes an invalid target.
func referenceTarget(text string, p ssdp.Profile) (ssdp.Target, bool, error) {
	m := witness(Search, NoSubtype, Unspecified, text, "")
	v, e := checkWitness(m, p)
	if e != nil {
		if e == (ssdp.SemanticError{Code: ssdp.CodeValue, Field: ssdp.FieldST}) {
			return ssdp.Target{}, false, nil
		}
		return ssdp.Target{}, false, Error{Internal, "$"}
	}
	t, ok := v.Target()
	if !ok {
		return ssdp.Target{}, false, Error{Internal, "$"}
	}
	return t, true, nil
}
func witness(k Kind, sub Subtype, r RevisionCase, target, url string) ssdp.Message {
	m := ssdp.Message{}
	add := func(n, v string) { m.Headers = append(m.Headers, ssdp.Header{Name: n, Value: v}) }
	version := "1.0"
	if r == UPnP11 {
		version = "1.1"
	}
	if r == UPnP20 {
		version = "2.0"
	}
	server := func() { add("SERVER", "a/0 UPnP/"+version+" a/0") }
	boot := func() { add("BOOTID.UPNP.ORG", "0") }
	conf := func() { add("CONFIGID.UPNP.ORG", "0") }
	usn := witnessUUID + "::" + target
	if strings.HasPrefix(target, "uuid:") {
		usn = target
	}
	switch k {
	case Search:
		m.Kind = ssdp.Search
		m.StartLine = "M-SEARCH * HTTP/1.1"
		add("HOST", "239.255.255.250:1900")
		add("MAN", "\"ssdp:discover\"")
		add("MX", "1")
		add("ST", target)
		if r != Unspecified {
			add("USER-AGENT", "a/0 UPnP/"+version+" a/0")
		}
		if r == UPnP20 {
			add("CPFN.UPNP.ORG", "A")
		}
	case Response:
		m.Kind = ssdp.Response
		m.StartLine = "HTTP/1.1 200 OK"
		add("CACHE-CONTROL", "max-age=0")
		add("EXT", "")
		add("LOCATION", url)
		server()
		add("ST", target)
		add("USN", usn)
		if r != UPnP10 {
			boot()
		}
	case Notify:
		m.Kind = ssdp.Notify
		m.StartLine = "NOTIFY * HTTP/1.1"
		add("HOST", "239.255.255.250:1900")
		add("NT", target)
		nts := "ssdp:alive"
		if sub == Byebye {
			nts = "ssdp:byebye"
		}
		if sub == Update {
			nts = "ssdp:update"
		}
		add("NTS", nts)
		add("USN", usn)
		if sub != Byebye {
			add("LOCATION", url)
		}
		if sub == Alive {
			add("CACHE-CONTROL", "max-age=0")
		}
		if r >= UPnP10 {
			server()
		}
		if r == UPnP11 || r == UPnP20 || r == ModernUnspecified {
			boot()
			conf()
		}
		if sub == Update {
			add("NEXTBOOTID.UPNP.ORG", "1")
		}
	}
	return m
}

// This private, header-only proof encoder is not an egress serializer. No bytes
// or Message escape Analyze, and it has no authorization or transport role.
func checkWitness(m ssdp.Message, p ssdp.Profile) (ssdp.SemanticMessage, error) {
	var b strings.Builder
	b.WriteString(m.StartLine)
	b.WriteString("\r\n")
	for _, h := range m.Headers {
		b.WriteString(h.Name)
		b.WriteByte(':')
		b.WriteString(h.Value)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	ms, e := ssdp.ParseDatagram([]byte(b.String()), ssdp.DefaultLimits())
	if e != nil {
		return ssdp.SemanticMessage{}, e
	}
	if len(ms) != 1 {
		return ssdp.SemanticMessage{}, Error{Internal, "$"}
	}
	return ssdp.ValidateMessage(ms[0], p, ssdp.DefaultLimits())
}

// A concrete function dependency permits internal fault-injection tests without
// exported hooks, interfaces, or mutable process-global state.
type witnessBuilder func(Kind, Subtype, RevisionCase, string, string, ssdp.Profile) (rowRecord, error)

func buildWitness(k Kind, s Subtype, r RevisionCase, target, url string, p ssdp.Profile) (rowRecord, error) {
	return proofRow(witness(k, s, r, target, url), k, s, r, target, url, p)
}

// Check the observable semantics as well as acceptance: equal byte counts must
// not conceal a constructor emitting a different revision or target.
func proofRow(m ssdp.Message, k Kind, s Subtype, r RevisionCase, target, url string, p ssdp.Profile) (rowRecord, error) {
	sem, e := checkWitness(m, p)
	if e != nil {
		return rowRecord{}, Error{Internal, "$"}
	}
	expectedKind := ssdp.Search
	switch k {
	case Search:
	case Response:
		expectedKind = ssdp.Response
	case Notify:
		expectedKind = ssdp.Notify
	default:
		return rowRecord{}, Error{Internal, "$"}
	}
	expectedSub := ssdp.NoNotification
	switch s {
	case NoSubtype:
	case Alive:
		expectedSub = ssdp.Alive
	case Byebye:
		expectedSub = ssdp.Byebye
	case Update:
		expectedSub = ssdp.Update
	default:
		return rowRecord{}, Error{Internal, "$"}
	}
	rev := ssdp.Unspecified
	switch r {
	case Unspecified, LegacyUnspecified, ModernUnspecified:
	case UPnP10:
		rev = ssdp.UPnP10
	case UPnP11:
		rev = ssdp.UPnP11
	case UPnP20:
		rev = ssdp.UPnP20
	default:
		return rowRecord{}, Error{Internal, "$"}
	}
	evidence := ssdp.NoRevisionEvidence
	switch {
	case r == LegacyUnspecified:
		evidence = ssdp.LegacyUnspecified
	case r == ModernUnspecified:
		evidence = ssdp.ModernUnspecified
	case r >= UPnP10:
		evidence = ssdp.DeclaredByServer
		if k == Search {
			evidence = ssdp.DeclaredByUserAgent
		}
	}
	t, hasTarget := sem.Target()
	loc, hasLocation := sem.Location()
	needsLocation := k == Response || k == Notify && s != Byebye
	if sem.Kind() != expectedKind || sem.Subtype() != expectedSub || sem.Revision() != rev || sem.Evidence() != evidence || !hasTarget || t.Raw() != target || hasLocation != needsLocation || hasLocation && loc.Original() != url {
		return rowRecord{}, Error{Internal, "$"}
	}
	if k == Search {
		mx, ok := sem.MXSeconds()
		if !ok || mx != 1 {
			return rowRecord{}, Error{Internal, "$"}
		}
	}
	b := len(m.StartLine) + 4
	o := len(m.StartLine) + 2
	for _, h := range m.Headers {
		n := len(h.Name) + len(h.Value) + 3
		b += n
		if h.Name != "LOCATION" {
			o = max(o, n)
		}
	}
	if b > ssdp.MaxDatagramBytes || len(m.Headers) > ssdp.MaxHeaders || o > ssdp.MaxLineBytes {
		return rowRecord{}, Error{Internal, "$"}
	}
	return rowRecord{b: uint16(b), h: uint16(len(m.Headers)), other: uint16(o), revision: r}, nil
}
