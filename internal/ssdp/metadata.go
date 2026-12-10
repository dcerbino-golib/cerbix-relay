package ssdp

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

type productToken struct {
	name, version string
	hasVersion    bool
}

// agentRevision recognizes declarations only in top-level products, never in
// comment substrings. Explicit malformed/unsupported/duplicate claims fail;
// they cannot fall back to Unspecified. The parser is iterative and bounded by
// the already checked line ceiling, with comment depth at most four.
func agentRevision(s string, server bool) (Revision, bool) {
	if len(s) == 0 || len(s) > MaxLineBytes {
		return Unspecified, false
	}
	var first [3]productToken
	elements, products, claims := 0, 0, 0
	claimAt := -1
	revision := Unspecified
	for i := 0; i < len(s); {
		if s[i] == '(' {
			if elements == 0 {
				return Unspecified, false
			}
			depth := 1
			i++
			for depth > 0 {
				if i >= len(s) {
					return Unspecified, false
				}
				c := s[i]
				i++
				switch c {
				case '(':
					depth++
					if depth > 4 {
						return Unspecified, false
					}
				case ')':
					depth--
				case '\\':
					if i >= len(s) || s[i] < 0x20 && s[i] != '\t' || s[i] == 0x7f {
						return Unspecified, false
					}
					i++
				default:
					if c < 0x20 && c != '\t' || c == 0x7f {
						return Unspecified, false
					}
				}
			}
		} else {
			start := i
			for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '(' && s[i] != ')' {
				i++
			}
			raw := s[start:i]
			name, version, has := strings.Cut(raw, "/")
			if !token(name) || has && !token(version) {
				return Unspecified, false
			}
			p := productToken{name, version, has}
			if elements < 3 {
				first[elements] = p
			}
			products++
			if asciiEqual(name, "UPnP") {
				claims++
				claimAt = elements
				if name != "UPnP" || !has {
					return Unspecified, false
				}
				switch version {
				case "1.0":
					revision = UPnP10
				case "1.1":
					revision = UPnP11
				case "2.0":
					revision = UPnP20
				default:
					return Unspecified, false
				}
			}
		}
		elements++
		if i == len(s) {
			break
		}
		if s[i] != ' ' && s[i] != '\t' {
			return Unspecified, false
		}
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i == len(s) {
			return Unspecified, false
		}
	}
	if claims == 0 {
		return Unspecified, !server
	}
	if claims != 1 || claimAt != 1 || products < 3 || first[0].name == "" || !first[0].hasVersion || first[1].name != "UPnP" || first[2].name == "" || !first[2].hasVersion {
		return Unspecified, false
	}
	return revision, true
}
func validCPFN(s string) bool {
	if len(s) == 0 || len(s) > 256 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Cs, unicode.Zl, unicode.Zp) || unicode.Is(unicode.Zs, r) && r != ' ' || r >= 0xfdd0 && r <= 0xfdef || r&0xffff == 0xfffe || r&0xffff == 0xffff {
			return false
		}
	}
	return true
}
func cacheAge(s string) (uint32, bool) {
	name, value, ok := strings.Cut(s, "=")
	if !ok || !asciiEqual(ows(name), "max-age") {
		return 0, false
	}
	return decimal(ows(value), maxSemanticInteger, false)
}

// lgServerRevision recognizes only the legacy SERVER declarations reproduced
// from LG interoperability evidence. This is a configured compatibility rule,
// never device authentication. Keep the original value for egress; do not repair
// arbitrary malformed declarations or apply this exception to USER-AGENT.
func lgServerRevision(s string) (Revision, bool) {
	switch s {
	case "WebOS/4.0.0 UPnP/1.0", "WebOS/4.1.0 UPnP/1.0",
		"Linux/i686 UPnP/1,0 DLNADOC/1.50 LGE WebOS TV/Version 0.9":
		return UPnP10, true
	default:
		return Unspecified, false
	}
}
