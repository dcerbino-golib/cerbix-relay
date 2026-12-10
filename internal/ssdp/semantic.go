package ssdp

import (
	"net/netip"
	"strings"
)

// Profile is selected by configuration, never by received metadata. LGThinQ
// permits only the documented legacy SERVER declarations in addition to Strict.
type Profile uint8

const (
	Strict Profile = iota + 1
	LGThinQ
)

type Revision uint8

const (
	Unspecified Revision = iota
	UPnP10
	UPnP11
	UPnP20
)

// RevisionEvidence describes untrusted declarations, not authenticated identity.
type RevisionEvidence uint8

const (
	NoRevisionEvidence RevisionEvidence = iota
	DeclaredByUserAgent
	DeclaredByServer
	LegacyUnspecified
	ModernUnspecified
)

type NotificationSubtype uint8

const (
	NoNotification NotificationSubtype = iota
	Alive
	Byebye
	Update
)

// Field is a fixed diagnostic/schema identifier, never an input field name.
type Field uint8

const (
	NoField Field = iota
	FieldHost
	FieldMAN
	FieldMX
	FieldST
	FieldNT
	FieldNTS
	FieldUSN
	FieldLocation
	FieldCacheControl
	FieldServer
	FieldEXT
	FieldDate
	FieldContentLength
	FieldUserAgent
	FieldBootID
	FieldConfigID
	FieldNextBootID
	FieldSearchPort
	FieldSecureLocation
	FieldCPFN
	FieldCPUUID
	FieldScheme
	FieldAddress
	FieldPort
)
const fieldCount = int(FieldCPUUID) + 1

var semanticFieldNames = [...]string{"message", "host", "man", "mx", "st", "nt", "nts", "usn", "location", "cache-control", "server", "ext", "date", "content-length", "user-agent", "bootid.upnp.org", "configid.upnp.org", "nextbootid.upnp.org", "searchport.upnp.org", "securelocation.upnp.org", "cpfn.upnp.org", "cpuuid.upnp.org", "scheme", "address", "port"}

type ErrorCode uint8

const (
	CodeProfile ErrorCode = iota + 1
	CodeLimits
	CodeShape
	CodeSize
	CodeDuplicate
	CodeForbidden
	CodeMissing
	CodeValue
	CodeRelation
	CodeRule
	CodeDenied
)

// SemanticError is comparable and contains no received bytes or operational IDs.
type SemanticError struct {
	Code  ErrorCode
	Field Field
}

func (e SemanticError) Error() string {
	codes := [...]string{"unknown", "profile", "limits", "shape", "size", "duplicate", "forbidden", "missing", "value", "relation", "rule", "denied"}
	code, field := "unknown", "unknown"
	if int(e.Code) < len(codes) {
		code = codes[e.Code]
	}
	if int(e.Field) < len(semanticFieldNames) {
		field = semanticFieldNames[e.Field]
	}
	return "ssdp: semantic " + code + " at " + field
}
func semanticError(c ErrorCode, f Field) error { return SemanticError{c, f} }
func fieldMask(f Field) uint32 {
	if f < FieldHost || f > FieldCPUUID {
		return 0
	}
	return 1 << (f - 1)
}
func fieldFor(name string) Field {
	// The parser's ASCII predicates and singleton registry remain authoritative.
	bit := criticalBit(strings.ToLower(name))
	if bit == 0 {
		return NoField
	}
	for f := FieldHost; f <= FieldCPUUID; f++ {
		if bit == fieldMask(f) {
			return f
		}
	}
	return NoField
}
func ows(s string) string { return strings.Trim(s, " \t") }

type MetadataClass uint8

const (
	Informational MetadataClass = iota + 1
	UnknownExtension
)

// OpaqueField is syntactically checked only. It is not safe/authorized for
// forwarding, logging, identity, version inference, or policy consumption.
type OpaqueField struct {
	Header Header
	Class  MetadataClass
}

// SemanticMessage owns a snapshot of the exact validated representation.
// Typed accessors certify only consumed fields, not every opaque extension.
// M2 must use a representation consistent with this snapshot: validating one
// Message and later forwarding a modified original is a TOCTOU error. No egress
// policy or serializer is provided here. Callers must not mutate inputs during
// validation; concurrent input mutation is the caller's data race.
type SemanticMessage struct {
	kind                     MessageKind
	subtype                  NotificationSubtype
	revision                 Revision
	evidence                 RevisionEvidence
	target                   Target
	usn                      USN
	location, secureLocation Location
	used                     uint32
	numbers                  [fieldCount]uint32
	server, agent, cpfn      string
	snapshot                 Message
	opaque                   []OpaqueField
}

func (s SemanticMessage) Kind() MessageKind            { return s.kind }
func (s SemanticMessage) Subtype() NotificationSubtype { return s.subtype }
func (s SemanticMessage) Revision() Revision           { return s.revision }
func (s SemanticMessage) Evidence() RevisionEvidence   { return s.evidence }
func (s SemanticMessage) Target() (Target, bool)       { return s.target, s.target.kind != 0 }
func (s SemanticMessage) USN() (USN, bool)             { return s.usn, s.usn.valid }
func (s SemanticMessage) Location() (Location, bool)   { return s.location, s.location.valid }
func (s SemanticMessage) SecureLocation() (Location, bool) {
	return s.secureLocation, s.secureLocation.valid
}
func (s SemanticMessage) number(f Field) (uint32, bool) {
	return s.numbers[f], s.used&fieldMask(f) != 0
}
func (s SemanticMessage) MXSeconds() (uint32, bool)       { return s.number(FieldMX) }
func (s SemanticMessage) CacheAgeSeconds() (uint32, bool) { return s.number(FieldCacheControl) }
func (s SemanticMessage) ContentLength() (uint32, bool)   { return s.number(FieldContentLength) }
func (s SemanticMessage) BootID() (uint32, bool)          { return s.number(FieldBootID) }
func (s SemanticMessage) ConfigID() (uint32, bool)        { return s.number(FieldConfigID) }
func (s SemanticMessage) NextBootID() (uint32, bool)      { return s.number(FieldNextBootID) }
func (s SemanticMessage) SearchPort() (uint16, bool) {
	n, ok := s.number(FieldSearchPort)
	return uint16(n), ok
}
func (s SemanticMessage) Server() (string, bool) { return s.server, s.used&fieldMask(FieldServer) != 0 }
func (s SemanticMessage) UserAgent() (string, bool) {
	return s.agent, s.used&fieldMask(FieldUserAgent) != 0
}
func (s SemanticMessage) CPFN() (string, bool) { return s.cpfn, s.used&fieldMask(FieldCPFN) != 0 }
func (s SemanticMessage) Discovery() bool      { return s.used&fieldMask(FieldMAN) != 0 }
func (s SemanticMessage) EXT() bool            { return s.used&fieldMask(FieldEXT) != 0 }
func (s SemanticMessage) Host() (netip.AddrPort, bool) {
	if s.used&fieldMask(FieldHost) == 0 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{239, 255, 255, 250}), 1900), true
}

// Snapshot returns an independent Message, not serialized or authorized output.
func (s SemanticMessage) Snapshot() Message {
	m := s.snapshot
	m.Headers = append([]Header(nil), m.Headers...)
	return m
}
func (s SemanticMessage) OpaqueMetadata() []OpaqueField {
	return append([]OpaqueField(nil), s.opaque...)
}
