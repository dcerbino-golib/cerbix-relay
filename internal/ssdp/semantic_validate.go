package ssdp

import "strings"

type semanticFields struct {
	values  [fieldCount]string
	present uint32
}

func (f semanticFields) has(k Field) bool     { return f.present&fieldMask(k) != 0 }
func (f semanticFields) value(k Field) string { return ows(f.values[k]) }
func fieldSet(fields ...Field) uint32 {
	var result uint32
	for _, f := range fields {
		result |= fieldMask(f)
	}
	return result
}
func startLine(kind MessageKind) string {
	switch kind {
	case Search:
		return "M-SEARCH * HTTP/1.1"
	case Notify:
		return "NOTIFY * HTTP/1.1"
	case Response:
		return "HTTP/1.1 200 OK"
	default:
		return ""
	}
}
func validFieldValue(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x20 && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}

// directShape applies parser-equivalent name/value/singleton/framing guards to
// programmatically constructed messages without serializing them or modifying
// the existing parser. All cardinalities/lengths are checked before traversal
// or copies that could scale with invalid input. No sum of unbounded ints occurs.
func directShape(m Message, l Limits) (semanticFields, error) {
	var f semanticFields
	start := startLine(m.Kind)
	if start == "" || m.StartLine != start {
		return f, semanticError(CodeShape, NoField)
	}
	if len(start) > l.LineBytes-2 || len(start)+4 > l.DatagramBytes || len(m.Headers) > l.Headers {
		return f, semanticError(CodeSize, NoField)
	}
	remaining := l.DatagramBytes - len(start) - 4
	for _, h := range m.Headers {
		if len(h.Name) > l.LineBytes-3 || len(h.Value) > l.LineBytes-3-len(h.Name) {
			return semanticFields{}, semanticError(CodeSize, NoField)
		}
		charge := len(h.Name) + len(h.Value) + 3
		if charge > remaining {
			return semanticFields{}, semanticError(CodeSize, NoField)
		}
		remaining -= charge
		if !token(h.Name) || !validFieldValue(h.Value) {
			return semanticFields{}, semanticError(CodeShape, NoField)
		}
		if asciiEqual(h.Name, "transfer-encoding") || asciiEqual(h.Name, "tcpport.upnp.org") {
			return semanticFields{}, semanticError(CodeForbidden, NoField)
		}
		k := fieldFor(h.Name)
		if k == NoField {
			continue
		}
		if f.has(k) {
			return semanticFields{}, semanticError(CodeDuplicate, k)
		}
		f.present |= fieldMask(k)
		f.values[k] = h.Value
		if k == FieldContentLength && f.value(k) != "0" {
			return semanticFields{}, semanticError(CodeValue, k)
		}
	}
	return f, nil
}

// messageMatrix is contextual. I fields stay opaque, including known fields
// outside their consuming context. Recognized URLs and Content-Length remain V
// in every context. Required modern fields depend on the untrusted declaration.
func messageMatrix(kind MessageKind, sub NotificationSubtype, modern bool, rev Revision) (required, consumed uint32) {
	consumed = fieldSet(FieldLocation, FieldSecureLocation, FieldContentLength)
	switch kind {
	case Search:
		required = fieldSet(FieldHost, FieldMAN, FieldMX, FieldST)
		consumed |= required | fieldSet(FieldUserAgent, FieldCPFN)
		if rev == UPnP20 {
			required |= fieldMask(FieldCPFN)
		}
	case Response:
		required = fieldSet(FieldST, FieldUSN, FieldLocation, FieldCacheControl, FieldServer, FieldEXT)
		consumed |= required | fieldSet(FieldBootID, FieldConfigID, FieldSearchPort)
		if modern {
			required |= fieldMask(FieldBootID)
		}
	case Notify:
		required = fieldSet(FieldHost, FieldNT, FieldNTS, FieldUSN)
		consumed |= required | fieldSet(FieldServer, FieldBootID, FieldConfigID)
		switch sub {
		case Alive:
			required |= fieldSet(FieldLocation, FieldCacheControl, FieldServer)
			consumed |= required | fieldMask(FieldSearchPort)
		case Update:
			required |= fieldSet(FieldLocation, FieldBootID, FieldConfigID, FieldNextBootID)
			consumed |= required | fieldMask(FieldSearchPort)
		}
		if modern {
			required |= fieldSet(FieldBootID, FieldConfigID)
		}
	}
	return required, consumed
}

// ValidateMessage validates a single, possibly directly constructed Message.
// This grants no authorization, correlation, forwarding rights or real-device
// compatibility. LGThinQ permits documented legacy SERVER declarations. No IO or clock.
// Error precedence (P2): profile/limits; shape and global prohibitions in header
// order; NTS; contextual NEXTBOOTID; relevant declaration; required fields in
// Field order; V grammars in Field order; USN and NEXT/BOOT relations.
func ValidateMessage(m Message, profile Profile, limits Limits) (SemanticMessage, error) {
	if profile != Strict && profile != LGThinQ {
		return SemanticMessage{}, semanticError(CodeProfile, NoField)
	}
	if limits.Validate() != nil {
		return SemanticMessage{}, semanticError(CodeLimits, NoField)
	}
	fields, err := directShape(m, limits)
	if err != nil {
		return SemanticMessage{}, err
	}
	var out SemanticMessage
	out.kind = m.Kind
	if m.Kind == Notify {
		if !fields.has(FieldNTS) {
			return SemanticMessage{}, semanticError(CodeMissing, FieldNTS)
		}
		switch fields.value(FieldNTS) {
		case "ssdp:alive":
			out.subtype = Alive
		case "ssdp:byebye":
			out.subtype = Byebye
		case "ssdp:update":
			out.subtype = Update
		default:
			return SemanticMessage{}, semanticError(CodeValue, FieldNTS)
		}
	}
	// NTS is interpreted first. Missing/malformed NTS cannot be mistaken for an
	// update merely to permit NEXTBOOTID; it produces the earlier NTS error.
	if fields.has(FieldNextBootID) && out.subtype != Update {
		return SemanticMessage{}, semanticError(CodeForbidden, FieldNextBootID)
	}
	declaration := NoField
	if m.Kind == Search {
		if fields.has(FieldUserAgent) {
			declaration = FieldUserAgent
		}
	} else if fields.has(FieldServer) {
		declaration = FieldServer
	}
	if declaration != NoField {
		rev, ok := agentRevision(fields.value(declaration), declaration == FieldServer)
		if !ok && profile == LGThinQ && declaration == FieldServer {
			rev, ok = lgServerRevision(fields.value(declaration))
		}
		if !ok {
			return SemanticMessage{}, semanticError(CodeValue, declaration)
		}
		out.revision = rev
		if rev != Unspecified {
			out.evidence = DeclaredByServer
			if declaration == FieldUserAgent {
				out.evidence = DeclaredByUserAgent
			}
		}
	}
	if out.subtype == Update && out.revision == UPnP10 {
		return SemanticMessage{}, semanticError(CodeRelation, FieldServer)
	}
	modern := out.revision == UPnP11 || out.revision == UPnP20 || out.subtype == Update
	if m.Kind == Notify && !fields.has(FieldServer) {
		if out.subtype == Byebye {
			modern = fields.has(FieldBootID) || fields.has(FieldConfigID)
			out.evidence = LegacyUnspecified
			if modern {
				out.evidence = ModernUnspecified
			}
		} else if out.subtype == Update {
			out.evidence = ModernUnspecified
		}
	}
	required, consumed := messageMatrix(m.Kind, out.subtype, modern, out.revision)
	for k := FieldHost; k <= FieldCPUUID; k++ {
		if required&fieldMask(k) != 0 && !fields.has(k) {
			return SemanticMessage{}, semanticError(CodeMissing, k)
		}
	}
	out.used = fields.present & consumed
	for k := FieldHost; k <= FieldCPUUID; k++ {
		if out.used&fieldMask(k) == 0 {
			continue
		}
		v := fields.value(k)
		if v == "" && k != FieldEXT {
			return SemanticMessage{}, semanticError(CodeValue, k)
		}
		ok := true
		switch k {
		case FieldHost:
			ok = v == "239.255.255.250:1900"
		case FieldMAN:
			ok = v == "\"ssdp:discover\""
		case FieldMX:
			ok = len(v) == 1 && v[0] >= '1' && v[0] <= '5'
			if ok {
				out.numbers[k] = uint32(v[0] - '0')
			}
		case FieldST, FieldNT:
			out.target, ok = parseTarget(v, m.Kind == Search && k == FieldST)
		case FieldUSN:
			out.usn, ok = parseUSN(v)
		case FieldLocation, FieldSecureLocation:
			loc, e := ParseLocation(v)
			ok = e == nil
			if k == FieldSecureLocation {
				ok = ok && loc.Scheme() == "https"
				out.secureLocation = loc
			} else {
				out.location = loc
			}
		case FieldCacheControl:
			out.numbers[k], ok = cacheAge(v)
		case FieldServer:
			out.server = strings.Clone(v)
		case FieldEXT:
			ok = v == ""
		case FieldContentLength: // Already checked globally, including I contexts.
		case FieldUserAgent:
			out.agent = strings.Clone(v)
		case FieldBootID, FieldConfigID, FieldNextBootID:
			out.numbers[k], ok = decimal(v, maxSemanticInteger, false)
		case FieldSearchPort:
			out.numbers[k], ok = decimal(v, 65535, false)
			ok = ok && out.numbers[k] >= 49152
		case FieldCPFN:
			ok = validCPFN(v)
			if ok {
				out.cpfn = strings.Clone(v)
			}
		}
		if !ok {
			return SemanticMessage{}, semanticError(CodeValue, k)
		}
	}
	if out.usn.valid && !coherentUSN(out.target, out.usn, m.Kind == Response) {
		return SemanticMessage{}, semanticError(CodeRelation, FieldUSN)
	}
	if out.subtype == Update && out.numbers[FieldNextBootID] <= out.numbers[FieldBootID] {
		return SemanticMessage{}, semanticError(CodeRelation, FieldNextBootID)
	}
	// Own every retained string, even when a short input string references a huge
	// caller allocation. Separate opaque accessors do not certify its contents.
	out.snapshot = Message{Kind: m.Kind, StartLine: strings.Clone(m.StartLine), Headers: make([]Header, len(m.Headers))}
	for i, h := range m.Headers {
		owned := Header{strings.Clone(h.Name), strings.Clone(h.Value)}
		out.snapshot.Headers[i] = owned
		k := fieldFor(h.Name)
		if out.used&fieldMask(k) == 0 {
			class := Informational
			if k == NoField {
				class = UnknownExtension
			}
			out.opaque = append(out.opaque, OpaqueField{owned, class})
		}
	}
	return out, nil
}
