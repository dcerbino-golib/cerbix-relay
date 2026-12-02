package ssdp

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestConsolidatedSemanticConfigIDAndNumbers(t *testing.T) {
	for _, field := range []string{"BOOTID.UPNP.ORG", "CONFIGID.UPNP.ORG", "NEXTBOOTID.UPNP.ORG", "SEARCHPORT.UPNP.ORG", "MX", "CACHE-CONTROL"} {
		vals := []string{"0", "1", "5", "6", "01", "49151", "49152", "65535", "65536", "16777215", "16777216", "2147483647", "2147483648", "4294967295", "-1", "+1", "", "1.0", strings.Repeat("0", 900) + "1", strings.Repeat("9", 900)}
		for _, v := range vals {
			m := semanticFixture(Response, 0, UPnP11)
			max := uint64(2147483647)
			min := uint64(0)
			canonical := false
			switch field {
			case "NEXTBOOTID.UPNP.ORG":
				m = semanticFixture(Notify, Update, UPnP11)
				min = 1
			case "SEARCHPORT.UPNP.ORG":
				max = 65535
				min = 49152
			case "MX":
				m = semanticFixture(Search, 0, Unspecified)
				max = 5
				min = 1
				canonical = true
			}
			raw := v
			if field == "CACHE-CONTROL" {
				raw = "max-age=" + v
			}
			m = setSemantic(m, field, raw)
			_, err := ValidateMessage(m, Strict, DefaultLimits())
			n, e := strconv.ParseUint(v, 10, 64)
			allDigits := len(v) > 0
			for i := range v {
				allDigits = allDigits && v[i] >= '0' && v[i] <= '9'
			}
			want := e == nil && allDigits && n >= min && n <= max && (!canonical || len(v) == 1)
			if (err == nil) != want {
				t.Fatalf("numeric oracle divergence field=%s length=%d", field, len(v))
			}
		}
	}
	for _, v := range []string{"16777215", "16777216", "2147483647"} {
		s, e := ValidateMessage(setSemantic(semanticFixture(Response, 0, UPnP11), "CONFIGID.UPNP.ORG", v), Strict, DefaultLimits())
		n, ok := s.ConfigID()
		if e != nil || !ok || strconv.FormatUint(uint64(n), 10) != v {
			t.Fatal("CONFIGID boundary")
		}
		t.Logf("CONFIGID %s: accepted", v)
	}
}
func TestConsolidatedSemanticURLDifferential(t *testing.T) {
	count := 0
	check := func(raw string) {
		l, e := ParseLocation(raw)
		if e != nil {
			return
		}
		count++
		u, e := url.Parse(l.Original())
		if e != nil || u.User != nil || u.Fragment != "" || u.Hostname() != l.Host().String() || !strings.EqualFold(u.Scheme, l.Scheme()) || u.EscapedPath() != l.Path() {
			t.Fatal("URL component divergence")
		}
		port := uint64(80)
		if l.Scheme() == "https" {
			port = 443
		}
		if u.Port() != "" {
			port, e = strconv.ParseUint(u.Port(), 10, 16)
		}
		q, has := l.Query()
		if e != nil || uint16(port) != l.Port() || q != u.RawQuery || has != (u.ForceQuery || u.RawQuery != "") {
			t.Fatal("URL port/query divergence")
		}
	}
	for a := byte(0x21); a < 0x7f; a++ {
		for b := byte(0x21); b < 0x7f; b++ {
			check("http://192.0.2.10/a" + string([]byte{a, b}) + "/b")
			check("HTTPS://192.0.2.10:443/?a=" + string([]byte{a, b}))
		}
	}
	for b := 0; b < 256; b++ {
		allowed := b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_' || b == '~'
		for _, prefix := range []string{"http://192.0.2.10/a", "http://192.0.2.10/?a="} {
			for _, esc := range []string{fmt.Sprintf("%%%02X", b), fmt.Sprintf("%%%02x", b)} {
				raw := prefix + esc
				_, e := ParseLocation(raw)
				if (e == nil) != allowed {
					t.Fatal("percent oracle")
				}
				check(raw)
			}
		}
	}
	t.Logf("accepted differential URLs: %d; percent cases: 1024", count)
}
func TestConsolidatedSemanticShapeBudgets(t *testing.T) {
	count := 0
	for _, kind := range []MessageKind{Search, Notify, Response} {
		for _, n := range []int{0, 1, 16, 63, 64, 65} {
			for _, length := range []int{0, 1, 20, 255, 1000, 1019, 1020, 1021, 1022} {
				m := Message{kind, startLine(kind), nil}
				var w strings.Builder
				w.WriteString(m.StartLine + "\r\n")
				for i := 0; i < n; i++ {
					h := Header{"X", strings.Repeat("a", length)}
					m.Headers = append(m.Headers, h)
					w.WriteString(h.Name + ":" + h.Value + "\r\n")
				}
				w.WriteString("\r\n")
				data := []byte(w.String())
				for _, line := range []int{17, 19, 21, 64, 1023, 1024} {
					for _, d := range []int{len(data) - 1, len(data), len(data) + 1, 8192} {
						l := Limits{d, 1, 64, line}
						if l.Validate() != nil {
							continue
						}
						_, de := directShape(m, l)
						_, we := ParseDatagram(data, l)
						if (de == nil) != (we == nil) {
							t.Fatalf("shape divergence kind=%d n=%d length=%d line=%d datagram=%d", kind, n, length, line, d)
						}
						count++
					}
				}
			}
		}
	}
	t.Logf("shape/budget combinations: %d", count)
}
func TestConsolidatedSemanticUUIDAndClaims(t *testing.T) {
	id := "aabbccdd-0011-2233-4455-66778899aabb"
	flat := strings.ReplaceAll(id, "-", "")
	expected, _ := hex.DecodeString(flat)
	for i := range id {
		for c := byte(0x21); c < 0x7f; c++ {
			s := id[:i] + string(c) + id[i+1:]
			_, e := ValidateMessage(setSemantic(semanticFixture(Search, 0, Unspecified), "ST", "uuid:"+s), Strict, DefaultLimits())
			want := false
			if i == 8 || i == 13 || i == 18 || i == 23 {
				want = c == '-'
			} else {
				want = c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
			}
			if (e == nil) != want {
				t.Fatal("UUID oracle")
			}
		}
	}
	s, e := ValidateMessage(setSemantic(semanticFixture(Search, 0, Unspecified), "ST", "uuid:"+id), Strict, DefaultLimits())
	if e != nil {
		t.Fatal(e)
	}
	target, _ := s.Target()
	u, _ := target.UUID()
	if !reflect.DeepEqual(u[:], expected) {
		t.Fatal("UUID bytes")
	}
	for _, tt := range []struct {
		ua    string
		valid bool
		rev   Revision
	}{{"a/1 UPnP/1.1 b/1 (UPnP/bad)", true, UPnP11}, {"a/1 UPnP/1.1 (c) b/1", false, 0}, {"a/1 (UPnP/1.1)", true, Unspecified}, {"a/1 UPnP/1.1 b/1 UPnP/2.0", false, 0}, {"a/1 UPnP/1.1 b/1 upnp/1.1", false, 0}, {"a (\\) \\( \\x \xff)", true, Unspecified}, {"a (\"quoted\")", true, Unspecified}} {
		got, e := ValidateMessage(setSemantic(semanticFixture(Search, 0, Unspecified), "USER-AGENT", tt.ua), Strict, DefaultLimits())
		if (e == nil) != tt.valid || e == nil && got.Revision() != tt.rev {
			t.Fatal("declaration oracle", tt.ua, e)
		}
	}
}
func TestConsolidatedSemanticModernRelations(t *testing.T) {
	for _, tt := range []struct {
		server, boot, config string
		valid                bool
		evidence             RevisionEvidence
	}{
		{"", "", "", true, LegacyUnspecified}, {"", "1", "", false, 0}, {"", "", "1", false, 0}, {"", "1", "1", true, ModernUnspecified},
		{"a/1 UPnP/1.0 b/1", "1", "", true, DeclaredByServer}, {"a/1 UPnP/1.1 b/1", "1", "", false, 0}, {"a/1 UPnP/bad b/1", "1", "1", false, 0},
	} {
		m := removeSemantic(semanticFixture(Notify, Byebye, UPnP10), "SERVER")
		for _, h := range []Header{{"SERVER", tt.server}, {"BOOTID.UPNP.ORG", tt.boot}, {"CONFIGID.UPNP.ORG", tt.config}} {
			if h.Value != "" {
				m = setSemantic(m, h.Name, h.Value)
			}
		}
		s, e := ValidateMessage(m, Strict, DefaultLimits())
		if (e == nil) != tt.valid || e == nil && s.Evidence() != tt.evidence {
			t.Fatal("byebye context")
		}
	}
	for _, tt := range []struct {
		boot, next string
		valid      bool
	}{{"2147483646", "2147483647", true}, {"2147483647", "2147483647", false}, {"0", "0", false}, {"0", "0001", true}} {
		m := removeSemantic(semanticFixture(Notify, Update, UPnP11), "SERVER")
		m = setSemantic(setSemantic(m, "BOOTID.UPNP.ORG", tt.boot), "NEXTBOOTID.UPNP.ORG", tt.next)
		_, e := ValidateMessage(m, Strict, DefaultLimits())
		if (e == nil) != tt.valid {
			t.Fatal("update boundary")
		}
	}
}

func TestConsolidatedSemanticObservedOwnership(t *testing.T) {
	m := setSemantic(semanticFixture(Response, 0, UPnP11), "X-Example", "opaque")
	s, e := ValidateMessage(m, Strict, DefaultLimits())
	if e != nil {
		t.Fatal(e)
	}
	before := s.Snapshot()
	metadata := s.OpaqueMetadata()
	target, _ := s.Target()
	u, _ := s.USN()
	loc, _ := s.Location()
	m.Headers[0].Value = "changed"
	out := s.Snapshot()
	out.Headers[0].Value = "changed"
	opaque := s.OpaqueMetadata()
	opaque[0].Header.Value = "changed"
	if !reflect.DeepEqual(before, s.Snapshot()) || !reflect.DeepEqual(metadata, s.OpaqueMetadata()) {
		t.Fatal("observable collection alias")
	}
	st, _ := oracleHeader(before, "st")
	usn, _ := oracleHeader(before, "usn")
	url, _ := oracleHeader(before, "location")
	if target.Raw() != st || u.Raw() != usn || loc.Original() != url {
		t.Fatal("typed/snapshot coherence")
	}
}

func TestConsolidatedPositiveGeneratorCoverage(t *testing.T) {
	seen := map[[3]uint8]bool{}
	for i := 0; i < 20; i++ {
		for _, text := range []string{"", "a", "ab", "abc"} {
			m := generatedSemantic(byte(i*8), text)
			for _, profile := range []Profile{Strict, LGThinQ} {
				s, e := ValidateMessage(m, profile, Limits{8192, 8, 64, 1024})
				if e != nil {
					t.Fatal("positive generator", i, e)
				}
				semanticInvariant(t, m, s)
				seen[[3]uint8{uint8(s.Kind()), uint8(s.Subtype()), uint8(s.Revision())}] = true
			}
		}
	}
	for _, rev := range []Revision{UPnP10, UPnP11, UPnP20} {
		for _, pair := range [][2]uint8{{uint8(Search), 0}, {uint8(Response), 0}, {uint8(Notify), uint8(Alive)}, {uint8(Notify), uint8(Byebye)}, {uint8(Notify), uint8(Update)}} {
			if rev == UPnP10 && pair[1] == uint8(Update) {
				continue
			}
			if !seen[[3]uint8{pair[0], pair[1], uint8(rev)}] {
				t.Fatal("missing generated revision/kind/subtype")
			}
		}
	}
	for _, pair := range [][2]uint8{{uint8(Search), 0}, {uint8(Notify), uint8(Byebye)}, {uint8(Notify), uint8(Update)}} {
		if !seen[[3]uint8{pair[0], pair[1], 0}] {
			t.Fatal("missing unspecified")
		}
	}
}
