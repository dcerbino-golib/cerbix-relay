package ssdp

import "strings"

type TargetKind uint8

const (
	TargetAll TargetKind = iota + 1
	TargetRoot
	TargetUUID
	TargetDevice
	TargetService
)

// Target preserves the original post-OWS lexeme. Structural UUID comparison is
// distinct from exact textual allowlist matching. A parsed target grants no trust.
type Target struct {
	kind                 TargetKind
	raw, namespace, name string
	version              uint32
	uuid                 [16]byte
}

func (t Target) Kind() TargetKind       { return t.kind }
func (t Target) Raw() string            { return t.raw }
func (t Target) Namespace() string      { return t.namespace }
func (t Target) Name() string           { return t.name }
func (t Target) Version() uint32        { return t.version }
func (t Target) UUID() ([16]byte, bool) { return t.uuid, t.kind == TargetUUID }

type USN struct {
	raw    string
	uuid   [16]byte
	suffix Target
	valid  bool
}

func (u USN) Raw() string            { return u.raw }
func (u USN) UUID() ([16]byte, bool) { return u.uuid, u.valid }
func (u USN) Suffix() (Target, bool) { return u.suffix, u.suffix.kind != 0 }

func alpha(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }
func digit(c byte) bool { return c >= '0' && c <= '9' }
func alnum(c byte) bool { return alpha(c) || digit(c) }
func hexNibble(c byte) (byte, bool) {
	switch {
	case digit(c):
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}
func uuid36(s string) ([16]byte, bool) {
	var id [16]byte
	if len(s) != 36 {
		return id, false
	}
	at := 0
	for i := 0; i < len(s); {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return [16]byte{}, false
			}
			i++
			continue
		}
		hi, a := hexNibble(s[i])
		lo, b := hexNibble(s[i+1])
		if !a || !b {
			return [16]byte{}, false
		}
		id[at] = hi<<4 | lo
		at++
		i += 2
	}
	return id, true
}

const maxSemanticInteger uint32 = 1<<31 - 1

func decimal(s string, max uint32, canonical bool) (uint32, bool) {
	if len(s) == 0 || canonical && len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	var n uint32
	for i := 0; i < len(s); i++ {
		if !digit(s[i]) {
			return 0, false
		}
		d := uint32(s[i] - '0')
		if d > max || n > (max-d)/10 {
			return 0, false
		}
		n = n*10 + d
	}
	return n, true
}
func parseTarget(s string, allowAll bool) (Target, bool) {
	if len(s) == 0 || len(s) > 256 {
		return Target{}, false
	}
	t := Target{raw: strings.Clone(s)}
	switch {
	case s == "ssdp:all":
		if !allowAll {
			return Target{}, false
		}
		t.kind = TargetAll
	case s == "upnp:rootdevice":
		t.kind = TargetRoot
	case strings.HasPrefix(s, "uuid:"):
		id, ok := uuid36(s[5:])
		if !ok {
			return Target{}, false
		}
		t.kind = TargetUUID
		t.uuid = id
	default:
		if !strings.HasPrefix(s, "urn:") {
			return Target{}, false
		}
		parts := strings.Split(s[4:], ":")
		if len(parts) != 4 {
			return Target{}, false
		}
		ns, name := parts[0], parts[2]
		if len(ns) < 1 || len(ns) > 32 || !alnum(ns[0]) || !alnum(ns[len(ns)-1]) || asciiEqual(ns, "urn") {
			return Target{}, false
		}
		for i := 0; i < len(ns); i++ {
			if !alnum(ns[i]) && ns[i] != '-' {
				return Target{}, false
			}
		}
		if len(name) < 1 || len(name) > 64 || !alpha(name[0]) && name[0] != '_' {
			return Target{}, false
		}
		for i := 0; i < len(name); i++ {
			if !alnum(name[i]) && !strings.ContainsRune("_.-", rune(name[i])) {
				return Target{}, false
			}
		}
		switch parts[1] {
		case "device":
			t.kind = TargetDevice
		case "service":
			t.kind = TargetService
		default:
			return Target{}, false
		}
		n, ok := decimal(parts[3], maxSemanticInteger, true)
		if !ok || n == 0 {
			return Target{}, false
		}
		t.namespace = strings.Clone(ns)
		t.name = strings.Clone(name)
		t.version = n
	}
	return t, true
}
func parseUSN(s string) (USN, bool) {
	if len(s) > 512 || !strings.HasPrefix(s, "uuid:") {
		return USN{}, false
	}
	prefix, suffix, has := strings.Cut(s[5:], "::")
	id, ok := uuid36(prefix)
	if !ok {
		return USN{}, false
	}
	u := USN{raw: strings.Clone(s), uuid: id, valid: true}
	if has {
		t, ok := parseTarget(suffix, false)
		if !ok || t.kind != TargetRoot && t.kind != TargetDevice && t.kind != TargetService {
			return USN{}, false
		}
		u.suffix = t
	}
	return u, true
}
func coherentUSN(t Target, u USN, response bool) bool {
	switch t.kind {
	case TargetUUID:
		return u.valid && t.uuid == u.uuid && u.suffix.kind == 0
	case TargetRoot:
		return u.suffix.kind == TargetRoot
	case TargetDevice, TargetService:
		s := u.suffix
		return s.kind == t.kind && s.namespace == t.namespace && s.name == t.name && (s.version == t.version || response && s.version > t.version)
	default:
		return false
	}
}
