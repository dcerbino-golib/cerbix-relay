package ssdp

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func syntheticLocationRule() LocationRule {
	return LocationRule{netip.MustParseAddr("192.0.2.10"), []string{"http", "https"}, []uint16{80, 443, 8080}}
}
func TestLocationValidAndEndpointPolicy(t *testing.T) {
	for _, tt := range []struct {
		raw, original, scheme, path, query string
		port                               uint16
		hasQuery                           bool
	}{
		{"http://192.0.2.10", "http://192.0.2.10", "http", "", "", 80, false},
		{" \thTtP://192.0.2.10:80/path?a=%41 ", "hTtP://192.0.2.10:80/path?a=%41", "http", "/path", "a=%41", 80, true},
		{"https://192.0.2.10?", "https://192.0.2.10?", "https", "", "", 443, true},
		{"https://192.0.2.10:443/a//b?x=/?:@!$&'()*+,;=", "https://192.0.2.10:443/a//b?x=/?:@!$&'()*+,;=", "https", "/a//b", "x=/?:@!$&'()*+,;=", 443, true},
		{"http://192.0.2.10:8080/a%41%7a%30%2D%5f%7E.xml", "http://192.0.2.10:8080/a%41%7a%30%2D%5f%7E.xml", "http", "/a%41%7a%30%2D%5f%7E.xml", "", 8080, false},
	} {
		t.Run(tt.raw, func(t *testing.T) {
			l, err := ParseLocation(tt.raw)
			again, e2 := ParseLocation(tt.raw)
			if err != nil || err != e2 || l != again {
				t.Fatal("valid URL/determinism", err)
			}
			q, has := l.Query()
			if l.Original() != tt.original || l.Scheme() != tt.scheme || l.Port() != tt.port || l.Path() != tt.path || q != tt.query || has != tt.hasQuery || l.Host() != netip.MustParseAddr("192.0.2.10") {
				t.Fatal("URL components changed")
			}
			rule := syntheticLocationRule()
			before := ruleCopy(rule)
			if err := MatchLocation(l, rule); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, rule) {
				t.Fatal("rule mutated")
			}
			rule.Ports[0] = 1
			if l.Port() != tt.port {
				t.Fatal("retained policy alias")
			}
		})
	}
	// Structural success must not synthesize authorization or pick a default rule.
	l, _ := ParseLocation("http://192.0.2.10")
	if MatchLocation(l, LocationRule{}) != (SemanticError{CodeRule, FieldLocation}) {
		t.Fatal("missing rule authorized")
	}
	for _, tt := range []struct {
		rule  LocationRule
		field Field
	}{
		{LocationRule{l.Host(), []string{"https"}, []uint16{80}}, FieldScheme},
		{LocationRule{netip.MustParseAddr("198.51.100.10"), []string{"http"}, []uint16{80}}, FieldAddress},
		{LocationRule{l.Host(), []string{"http"}, []uint16{8080}}, FieldPort},
	} {
		if MatchLocation(l, tt.rule) != (SemanticError{CodeDenied, tt.field}) {
			t.Fatal("policy/denial order")
		}
	}
	if MatchLocation(Location{}, syntheticLocationRule()) != (SemanticError{CodeValue, FieldLocation}) {
		t.Fatal("zero location")
	}
	// The schema models the explicit cross-product, not invented scheme/port pairs.
	l, _ = ParseLocation("https://192.0.2.10:80/")
	if MatchLocation(l, syntheticLocationRule()) != nil {
		t.Fatal("cross-product")
	}
}
func ruleCopy(r LocationRule) LocationRule {
	r.Schemes = append([]string(nil), r.Schemes...)
	r.Ports = append([]uint16(nil), r.Ports...)
	return r
}
func TestLocationInvalid(t *testing.T) {
	values := []string{"", " \t", "/relative", "//192.0.2.10/path", "http:192.0.2.10", "ftp://192.0.2.10", "http:///path", "http://example.invalid/x", "http://192.0.2.10./", "http://192.000.2.10", "http://0xc000020a", "http://3221225994", "http://192.0.2", "http://[192.0.2.10]", "http://[2001:db8::1]/", "http://[::ffff:192.0.2.10]", "http://user@192.0.2.10", "http://user:pass@192.0.2.10", "http://192.0.2.10%2f.example.invalid", "http://192.0.2.10:", "http://192.0.2.10:0", "http://192.0.2.10:080", "http://192.0.2.10:+80", "http://192.0.2.10:65536", "http://192.0.2.10:80:90", "http://192.0.2.10:99999999999999999999", "http://192.0.2.10/#", "http://192.0.2.10/#fragment", "http://192.0.2.10/a\\b", "http://192.0.2.10/a b", "http://192.0.2.10/a\tb", "http://192.0.2.10/é", "http://192.0.2.10/\xff", "http://192.0.2.10/.", "http://192.0.2.10/a/../b", "http://192.0.2.10/a/./b", "http://192.0.2.10/%", "http://192.0.2.10/%4", "http://192.0.2.10/%gg", "http://192.0.2.10/a{b}", "http://192.0.2.10/a|b"}
	for _, ip := range []string{"0.0.0.0", "0.1.2.3", "127.0.0.1", "169.254.1.1", "224.0.0.1", "240.0.0.1", "255.255.255.255"} {
		values = append(values, "http://"+ip)
	}
	for _, hex := range []string{"00", "09", "0a", "0d", "20", "2e", "2F", "3a", "3f", "23", "5c", "25", "40", "26", "3d", "7f", "80", "ff"} {
		values = append(values, "http://192.0.2.10/%"+hex, "http://192.0.2.10/?x=%"+hex)
	}
	for _, raw := range values {
		l, err := ParseLocation(raw)
		again, e2 := ParseLocation(raw)
		if err == nil || l != (Location{}) || again != l || e2 != err {
			t.Fatalf("invalid URL accepted or nondeterministic (length %d)", len(raw))
		}
	}
	for c := byte(0); c < 32; c++ {
		if c == '\t' {
			continue
		}
		raw := "http://192.0.2.10/a" + string([]byte{c}) + "b"
		if _, err := ParseLocation(raw); err == nil {
			t.Fatal("URL control")
		}
	}
	short := "http://192.0.2.10/"
	exact := short + strings.Repeat("a", 1024-len(short))
	if _, err := ParseLocation(exact); err != nil {
		t.Fatal("exact standalone ceiling", err)
	}
	for _, raw := range []string{exact + "a", strings.Repeat(" ", 1<<20)} {
		if l, e := ParseLocation(raw); l != (Location{}) || e != (SemanticError{CodeSize, FieldLocation}) {
			t.Fatal("raw bound before trim")
		}
	}
}
func TestLocationRulesInvalid(t *testing.T) {
	for _, change := range []func(*LocationRule){
		func(r *LocationRule) { r.Host = netip.Addr{} }, func(r *LocationRule) { r.Host = netip.MustParseAddr("::ffff:192.0.2.10") },
		func(r *LocationRule) { r.Schemes = nil }, func(r *LocationRule) { r.Schemes = []string{"http", "http"} }, func(r *LocationRule) { r.Schemes = []string{"HTTP"} }, func(r *LocationRule) { r.Schemes = make([]string, 3) },
		func(r *LocationRule) { r.Ports = nil }, func(r *LocationRule) { r.Ports = []uint16{0} }, func(r *LocationRule) { r.Ports = []uint16{80, 80} }, func(r *LocationRule) { r.Ports = make([]uint16, 17) },
	} {
		r := syntheticLocationRule()
		change(&r)
		before := ruleCopy(r)
		err := MatchLocation(Location{}, r)
		if err != (SemanticError{CodeRule, FieldLocation}) || !reflect.DeepEqual(before, r) {
			t.Fatal("rule precedence or mutation")
		}
	}
}
