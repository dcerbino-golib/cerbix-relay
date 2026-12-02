package ssdp

import (
	"net/netip"
	"strings"
)

// Location is a structurally valid, owned URL, not an authorized destination.
// The zero value is invalid. No URL is fetched, resolved, cleaned or rewritten.
type Location struct {
	original, scheme, path, query string
	host                          netip.Addr
	port                          uint16
	hasQuery, valid               bool
}

func (l Location) Original() string      { return l.original }
func (l Location) Scheme() string        { return l.scheme }
func (l Location) Host() netip.Addr      { return l.host }
func (l Location) Port() uint16          { return l.port }
func (l Location) Path() string          { return l.path }
func (l Location) Query() (string, bool) { return l.query, l.hasQuery }

// LocationRule is a bounded, explicit endpoint rule. The future config adapter
// must bind Host to the configured Device.Address, not to received metadata.
// MatchLocation revalidates directly constructed rules and retains no references.
// Schemes and Ports form the cross-product approved in configuration schema v1.
type LocationRule struct {
	Host    netip.Addr
	Schemes []string
	Ports   []uint16
}

func usableIPv4(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsLinkLocalUnicast() {
		return false
	}
	b := a.As4()
	return b[0] != 0 && b[0] < 224
}
func unreserved(c byte) bool { return alnum(c) || c == '-' || c == '_' || c == '~' }
func uriPart(s string, query bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			if len(s)-i < 3 {
				return false
			}
			hi, a := hexNibble(s[i+1])
			lo, b := hexNibble(s[i+2])
			if !a || !b || !unreserved(hi<<4|lo) {
				return false
			}
			i += 2
			continue
		}
		if !unreserved(c) && c != '.' && c != '/' && !(query && c == '?') && !strings.ContainsRune("!$&'()*+,;=:@", rune(c)) {
			return false
		}
	}
	return true
}
func noDotSegments(path string) bool {
	for {
		segment, rest, found := strings.Cut(path, "/")
		if segment == "." || segment == ".." {
			return false
		}
		if !found {
			return true
		}
		path = rest
	}
}

// ParseLocation checks the raw size before trimming/scanning or allocating. Its
// standalone ceiling is 1024 bytes; Message validation also counts name/colon/
// CRLF against the configured line bound. Scheme/implicit port normalization is
// only for comparison; Original preserves the exact post-OWS URL.
func ParseLocation(raw string) (Location, error) {
	bad := func() (Location, error) { return Location{}, semanticError(CodeValue, FieldLocation) }
	if len(raw) > MaxLineBytes {
		return Location{}, semanticError(CodeSize, FieldLocation)
	}
	s := ows(raw)
	if len(s) == 0 {
		return bad()
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e || s[i] == '\\' || s[i] == '#' {
			return bad()
		}
	}
	rawScheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		return bad()
	}
	scheme := ""
	switch {
	case asciiEqual(rawScheme, "http"):
		scheme = "http"
	case asciiEqual(rawScheme, "https"):
		scheme = "https"
	default:
		return bad()
	}
	end := strings.IndexAny(rest, "/?")
	if end < 0 {
		end = len(rest)
	}
	authority, tail := rest[:end], rest[end:]
	if strings.ContainsAny(authority, "@%[]") {
		return bad()
	}
	hostText, portText, explicitPort := strings.Cut(authority, ":")
	host, err := netip.ParseAddr(hostText)
	if err != nil || !usableIPv4(host) || host.String() != hostText {
		return bad()
	}
	var port uint32 = 80
	if scheme == "https" {
		port = 443
	}
	if explicitPort {
		var valid bool
		port, valid = decimal(portText, 65535, true)
		if !valid || port == 0 {
			return bad()
		}
	}
	path, query, hasQuery := strings.Cut(tail, "?")
	if path != "" && path[0] != '/' || !uriPart(path, false) || !uriPart(query, true) || !noDotSegments(path) {
		return bad()
	}
	return Location{original: strings.Clone(s), scheme: scheme, host: host, port: uint16(port), path: strings.Clone(path), query: strings.Clone(query), hasQuery: hasQuery, valid: true}, nil
}
func validLocationRule(r LocationRule) bool {
	if !usableIPv4(r.Host) || len(r.Schemes) < 1 || len(r.Schemes) > 2 || len(r.Ports) < 1 || len(r.Ports) > 16 {
		return false
	}
	for i, s := range r.Schemes {
		if s != "http" && s != "https" {
			return false
		}
		for j := 0; j < i; j++ {
			if r.Schemes[j] == s {
				return false
			}
		}
	}
	for i, p := range r.Ports {
		if p == 0 {
			return false
		}
		for j := 0; j < i; j++ {
			if r.Ports[j] == p {
				return false
			}
		}
	}
	return true
}

// MatchLocation is pure endpoint matching, not full traffic authorization. Error
// order: rule, location object, scheme, host, effective port. In particular a
// missing rule never means unrestricted access. It does not retain rule slices.
func MatchLocation(l Location, r LocationRule) error {
	if !validLocationRule(r) {
		return semanticError(CodeRule, FieldLocation)
	}
	if !l.valid {
		return semanticError(CodeValue, FieldLocation)
	}
	permitted := false
	for _, s := range r.Schemes {
		if s == l.scheme {
			permitted = true
		}
	}
	if !permitted {
		return semanticError(CodeDenied, FieldScheme)
	}
	if l.host != r.Host {
		return semanticError(CodeDenied, FieldAddress)
	}
	for _, p := range r.Ports {
		if p == l.port {
			return nil
		}
	}
	return semanticError(CodeDenied, FieldPort)
}
