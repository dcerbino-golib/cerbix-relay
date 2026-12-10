package ssdp

import (
	"bytes"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var semanticTargetOracle = regexp.MustCompile(`^(ssdp:all|upnp:rootdevice|uuid:[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}|urn:[A-Za-z0-9]([A-Za-z0-9-]{0,30}[A-Za-z0-9])?:(device|service):[A-Za-z_][A-Za-z0-9_.-]{0,63}:[1-9][0-9]*)$`)

// oracleHeader deliberately uses no production Field/matrix/lookup helpers.
func oracleHeader(m Message, name string) (string, bool) {
	for _, h := range m.Headers {
		if strings.EqualFold(name, h.Name) {
			return strings.Trim(h.Value, " \t"), true
		}
	}
	return "", false
}
func semanticInvariant(t testing.TB, m Message, s SemanticMessage) {
	t.Helper()
	if !reflect.DeepEqual(s.Snapshot(), m) || s.Kind() != m.Kind {
		t.Fatal("snapshot invariant")
	}
	required := []string{}
	switch m.StartLine {
	case "M-SEARCH * HTTP/1.1":
		required = []string{"host", "man", "mx", "st"}
	case "HTTP/1.1 200 OK":
		required = []string{"cache-control", "ext", "location", "server", "st", "usn"}
	case "NOTIFY * HTTP/1.1":
		required = []string{"host", "nt", "nts", "usn"}
		nts, _ := oracleHeader(m, "nts")
		switch nts {
		case "ssdp:alive":
			required = append(required, "location", "cache-control", "server")
		case "ssdp:byebye":
		case "ssdp:update":
			required = append(required, "location", "bootid.upnp.org", "configid.upnp.org", "nextbootid.upnp.org")
		default:
			t.Fatal("accepted unknown subtype")
		}
	default:
		t.Fatal("accepted start-line")
	}
	declaration, present := oracleHeader(m, "server")
	if m.Kind == Search {
		declaration, present = oracleHeader(m, "user-agent")
	}
	wantRevision := Unspecified
	if present {
		parts := strings.Fields(declaration)
		if len(parts) >= 3 {
			switch parts[1] {
			case "UPnP/1.0":
				wantRevision = UPnP10
			case "UPnP/1.1":
				wantRevision = UPnP11
			case "UPnP/2.0":
				wantRevision = UPnP20
			}
		}
		if m.Kind != Search && oracleLGDeclaration(declaration) {
			wantRevision = UPnP10
		}
		if m.Kind != Search && wantRevision == Unspecified {
			t.Fatal("accepted SERVER without supported declaration")
		}
	}
	if s.Revision() != wantRevision {
		t.Fatal("typed revision oracle")
	}
	modern := wantRevision == UPnP11 || wantRevision == UPnP20
	if m.Kind == Search && wantRevision == UPnP20 {
		required = append(required, "cpfn.upnp.org")
	}
	if m.Kind == Response && modern {
		required = append(required, "bootid.upnp.org")
	}
	if m.Kind == Notify {
		nts, _ := oracleHeader(m, "nts")
		var subtype NotificationSubtype
		switch nts {
		case "ssdp:alive":
			subtype = Alive
		case "ssdp:byebye":
			subtype = Byebye
		case "ssdp:update":
			subtype = Update
			modern = true
		}
		if s.Subtype() != subtype {
			t.Fatal("typed subtype oracle")
		}
		_, boot := oracleHeader(m, "bootid.upnp.org")
		_, config := oracleHeader(m, "configid.upnp.org")
		if nts == "ssdp:byebye" && !present && (boot || config) {
			modern = true
		}
		if modern {
			required = append(required, "bootid.upnp.org", "configid.upnp.org")
		}
	}
	for _, name := range required {
		if _, ok := oracleHeader(m, name); !ok {
			t.Fatal("required invariant")
		}
	}
	target, has := s.Target()
	if !has || !semanticTargetOracle.MatchString(target.Raw()) || len(target.Raw()) > 256 {
		t.Fatal("target oracle")
	}
	field := "nt"
	if m.Kind != Notify {
		field = "st"
	}
	raw, _ := oracleHeader(m, field)
	if raw != target.Raw() {
		t.Fatal("target rewrite")
	}
	if strings.HasPrefix(raw, "urn:") {
		parts := strings.Split(raw, ":")
		n, e := strconv.ParseUint(parts[len(parts)-1], 10, 31)
		if e != nil || n == 0 || uint32(n) != target.Version() {
			t.Fatal("typed version oracle")
		}
	}
	if m.Kind != Search && raw == "ssdp:all" {
		t.Fatal("response wildcard")
	}
	// Independent structural relation based on lexemes and strconv, not Target or
	// USN parsing helpers. Exact target policy matching is not inferred here.
	if m.Kind != Search {
		usn, _ := oracleHeader(m, "usn")
		prefix, suffix, hasSuffix := strings.Cut(usn, "::")
		if !strings.HasPrefix(prefix, "uuid:") || len(prefix) != 41 {
			t.Fatal("USN prefix")
		}
		if strings.HasPrefix(raw, "uuid:") {
			if hasSuffix || !strings.EqualFold(raw, prefix) {
				t.Fatal("UUID relation")
			}
		} else {
			if !hasSuffix {
				t.Fatal("missing USN suffix")
			}
			if strings.HasPrefix(raw, "urn:") {
				a, b := strings.Split(raw, ":"), strings.Split(suffix, ":")
				if len(a) != 5 || len(b) != 5 || strings.Join(a[:4], ":") != strings.Join(b[:4], ":") {
					t.Fatal("USN type relation")
				}
				requested, e1 := strconv.ParseUint(a[4], 10, 31)
				advertised, e2 := strconv.ParseUint(b[4], 10, 31)
				if e1 != nil || e2 != nil || advertised < requested || m.Kind == Notify && advertised != requested {
					t.Fatal("USN version relation")
				}
			} else if suffix != raw {
				t.Fatal("root relation")
			}
		}
	}
	if n, ok := s.MXSeconds(); ok && (n < 1 || n > 5) {
		t.Fatal("MX invariant")
	}
	if next, ok := s.NextBootID(); ok {
		boot, has := s.BootID()
		if !has || next <= boot || s.Subtype() != Update {
			t.Fatal("boot invariant")
		}
	}
	if s.Revision() == UPnP20 && m.Kind == Search {
		if v, ok := oracleHeader(m, "cpfn.upnp.org"); !ok || v == "" {
			t.Fatal("declared modern request missing CPFN")
		}
	}
	if l, ok := s.Location(); ok {
		locationInvariant(t, l)
	}
	if l, ok := s.SecureLocation(); ok {
		locationInvariant(t, l)
		if l.Scheme() != "https" {
			t.Fatal("secure URL")
		}
	}
	// These properties run with nonempty, multi-field positive seeds. Mutation of
	// both original and returned slices must leave the owned result unchanged.
	before := cloneMessages([]Message{m})[0]
	opaqueBefore := append([]OpaqueField(nil), s.OpaqueMetadata()...)
	typedTarget, _ := s.Target()
	typedUSN, _ := s.USN()
	typedLocation, _ := s.Location()
	original := append([]Header(nil), m.Headers...)
	if len(m.Headers) > 0 {
		m.Headers[0].Value = "modified source"
	}
	snapshot := s.Snapshot()
	if len(snapshot.Headers) > 0 {
		snapshot.Headers[0].Value = "modified snapshot"
	}
	opaque := s.OpaqueMetadata()
	if len(opaque) > 0 {
		opaque[0].Header.Value = "modified opaque"
	}
	if !reflect.DeepEqual(s.Snapshot(), before) || !reflect.DeepEqual(s.OpaqueMetadata(), opaqueBefore) {
		t.Fatal("owned snapshot alias")
	}
	targetAgain, _ := s.Target()
	usnAgain, _ := s.USN()
	locationAgain, _ := s.Location()
	if targetAgain != typedTarget || usnAgain != typedUSN || locationAgain != typedLocation {
		t.Fatal("typed ownership")
	}
	// Restore this test's local input; no concurrent input mutation is exercised.
	copy(m.Headers, original)
}
func locationInvariant(t testing.TB, l Location) {
	t.Helper()
	u, err := url.Parse(l.Original())
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(l.Original(), "#\\") {
		t.Fatal("URL oracle")
	}
	host, err := netip.ParseAddr(u.Hostname())
	if err != nil || !host.Is4() || host != l.Host() || host.String() != u.Hostname() {
		t.Fatal("URL host invariant")
	}
	port := uint64(80)
	if strings.EqualFold(u.Scheme, "https") {
		port = 443
	}
	if u.Port() != "" {
		port, err = strconv.ParseUint(u.Port(), 10, 16)
	}
	if err != nil || port == 0 || uint16(port) != l.Port() {
		t.Fatal("effective port invariant")
	}
	if u.EscapedPath() != l.Path() {
		t.Fatal("path rewrite")
	}
	q, has := l.Query()
	if q != u.RawQuery || has != (u.ForceQuery || u.RawQuery != "") {
		t.Fatal("query rewrite")
	}
}

// Independent finite exception oracle; does not call production metadata code.
func oracleLGDeclaration(s string) bool {
	return s == "WebOS/4.0.0 UPnP/1.0" || s == "WebOS/4.1.0 UPnP/1.0" || s == "Linux/i686 UPnP/1,0 DLNADOC/1.50 LGE WebOS TV/Version 0.9"
}
func checkSemanticFuzz(t *testing.T, m Message, expectedValid bool) {
	t.Helper()
	before := cloneMessages([]Message{m})
	a, err := ValidateMessage(m, Strict, DefaultLimits())
	b, e2 := ValidateMessage(m, LGThinQ, DefaultLimits())
	server, _ := oracleHeader(m, "server")
	if m.Kind != Search && oracleLGDeclaration(server) {
		// Compare errors against an independent strict message with a canonical
		// declaration. Other fields, including invalid shape/relations, still apply.
		canonical := m
		canonical.Headers = append([]Header(nil), m.Headers...)
		for i, h := range canonical.Headers {
			if strings.EqualFold(h.Name, "server") && oracleLGDeclaration(strings.Trim(h.Value, " \t")) {
				canonical.Headers[i].Value = "s/1 UPnP/1.0 t/1" + strings.Repeat(" ", len(h.Value)-len("s/1 UPnP/1.0 t/1"))
			}
		}
		_, expected := ValidateMessage(canonical, Strict, DefaultLimits())
		if e2 != expected {
			t.Fatal("LG exception changed other validation", e2, expected)
		}
		if e2 == nil {
			semanticInvariant(t, m, b)
		}
	} else if err != e2 || !reflect.DeepEqual(a, b) {
		t.Fatal("unexpected profile divergence")
	}
	if !reflect.DeepEqual([]Message{m}, before) {
		t.Fatal("input mutation")
	}
	if err != nil {
		e, ok := err.(SemanticError)
		if !ok || e.Code < CodeProfile || e.Code > CodeDenied || !reflect.DeepEqual(a, SemanticMessage{}) {
			t.Fatal("error invariant")
		}
		if expectedValid {
			t.Fatal("positive generator rejected", err)
		}
		return
	}
	semanticInvariant(t, m, a)
}
func FuzzSemanticMessage(f *testing.F) {
	for _, rev := range []Revision{UPnP10, UPnP11, UPnP20} {
		for _, pair := range []struct {
			k MessageKind
			s NotificationSubtype
		}{{Search, 0}, {Response, 0}, {Notify, Alive}, {Notify, Byebye}, {Notify, Update}} {
			if pair.s == Update && rev == UPnP10 {
				continue
			}
			m := semanticFixture(pair.k, pair.s, rev)
			lines := make([]string, len(m.Headers))
			for i, h := range m.Headers {
				lines[i] = h.Name + ":" + h.Value
			}
			f.Add(synthetic(m.StartLine, lines...))
		}
	}
	for _, name := range []string{"webos-response", "renderer-response", "webos-notify"} {
		b, err := os.ReadFile("../../testdata/ssdp/lg-thinq/" + name + ".ssdp")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte("M-SEARCH * HTTP/1.1\r\nHOST:invalid\r\n\r\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		before := bytes.Clone(data)
		messages, err := ParseDatagram(data, DefaultLimits())
		if !bytes.Equal(data, before) {
			t.Fatal("wire input changed on error or success")
		}
		if err != nil {
			if messages != nil {
				t.Fatal("partial wire result")
			}
			return
		}
		for _, m := range messages {
			checkSemanticFuzz(t, m, false)
		}
		if !bytes.Equal(data, before) {
			t.Fatal("wire input changed")
		}
	})
}

// Twenty variants include all declared revisions and pertinent unspecified forms.
// This builds literal fields without messageMatrix, startLine, or semantic parsers.
func generatedSemantic(selector byte, text string) Message {
	variant := int(selector) / 8 % 20
	cases := []struct {
		k    MessageKind
		s    NotificationSubtype
		r    Revision
		omit bool
	}{
		{Search, 0, UPnP10, false}, {Response, 0, UPnP10, false}, {Notify, Alive, UPnP10, false}, {Notify, Byebye, UPnP10, false},
		{Search, 0, UPnP11, false}, {Response, 0, UPnP11, false}, {Notify, Alive, UPnP11, false}, {Notify, Byebye, UPnP11, false}, {Notify, Update, UPnP11, false},
		{Search, 0, UPnP20, false}, {Response, 0, UPnP20, false}, {Notify, Alive, UPnP20, false}, {Notify, Byebye, UPnP20, false}, {Notify, Update, UPnP20, false},
		{Search, 0, Unspecified, false}, {Search, 0, Unspecified, false}, {Notify, Byebye, Unspecified, true}, {Notify, Byebye, Unspecified, true}, {Notify, Update, Unspecified, true}, {Search, 0, Unspecified, false},
	}
	c := cases[variant]
	kind, sub, rev, omitServer := c.k, c.s, c.r, c.omit
	m := Message{Kind: kind}
	switch kind {
	case Search:
		m.StartLine = "M-SEARCH * HTTP/1.1"
	case Response:
		m.StartLine = "HTTP/1.1 200 OK"
	case Notify:
		m.StartLine = "NOTIFY * HTTP/1.1"
	}
	add := func(n, v string) { m.Headers = append(m.Headers, Header{n, v}) }
	n := len(text)%9 + 1
	target := fmt.Sprintf("urn:synthetic:service:Example:%d", n)
	switch len(text) % 4 {
	case 0:
		target = "upnp:rootdevice"
	case 1:
		target = "uuid:" + semanticUUID
	case 2:
		target = fmt.Sprintf("urn:synthetic:device:Example:%d", n)
	}
	version := "1.0"
	if rev == UPnP11 {
		version = "1.1"
	}
	if rev == UPnP20 {
		version = "2.0"
	}
	agent := "synthetic/1 UPnP/" + version + " test/1"
	if kind == Search {
		add("HOST", "239.255.255.250:1900")
		add("MAN", "\"ssdp:discover\"")
		add("MX", "5")
		add("ST", target)
		if rev != Unspecified {
			add("USER-AGENT", agent)
		} else if variant == 15 {
			add("USER-AGENT", "Synthetic/1 (opaque)")
			add("CPUUID.UPNP.ORG", "opaque")
		}
		if rev == UPnP20 || variant == 19 {
			add("CPFN.UPNP.ORG", "Synthetic controller")
		}
	} else {
		if kind == Notify {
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
		} else {
			add("ST", target)
			add("EXT", "")
		}
		usn := "uuid:" + semanticUUID + "::" + target
		if strings.HasPrefix(target, "uuid:") {
			usn = target
		} else if kind == Response && strings.HasPrefix(target, "urn:") {
			usn = "uuid:" + semanticUUID + "::" + target[:strings.LastIndex(target, ":")+1] + strconv.Itoa(n+1)
		}
		add("USN", usn)
		if kind == Response || sub == Alive || sub == Update {
			add("LOCATION", semanticURL)
		}
		if kind == Response || sub == Alive {
			add("CACHE-CONTROL", "max-age=0")
		}
		if !omitServer {
			add("SERVER", agent)
		}
		modern := rev == UPnP11 || rev == UPnP20 || sub == Update || variant == 17
		if modern {
			add("BOOTID.UPNP.ORG", "0")
			if kind == Notify {
				add("CONFIGID.UPNP.ORG", "16777216")
			}
		}
		if sub == Update {
			add("NEXTBOOTID.UPNP.ORG", "1")
		}
	}
	add("DATE", "opaque") // Ownership is exercised on every positive generated case.
	return m
}
func FuzzDirectMessages(f *testing.F) {
	for i := byte(0); i < 16; i++ {
		f.Add(i, "synthetic")
	}
	for i := 0; i < 20; i++ {
		for _, text := range []string{"", "a", "ab", "abc"} {
			f.Add(byte(i*8), text)
		}
	}
	f.Add(byte(1), "\x00")
	f.Add(byte(2), strings.Repeat("a", 1025))
	f.Add(byte(5), "opaque\xff")
	f.Fuzz(func(t *testing.T, selector byte, text string) {
		m := generatedSemantic(selector, text)
		expected := false
		switch selector % 8 {
		case 0:
			expected = true
		case 1:
			m.Headers = append(m.Headers, Header{text, "value"})
		case 2:
			m.Headers[int(selector)%len(m.Headers)].Value = text
		case 3:
			m.StartLine = text
		case 4:
			m.Kind = MessageKind(selector)
		case 5:
			m = setSemantic(m, "DATE", text) // opaque grammar, never type inference
		case 6:
			m = setSemantic(m, "LOCATION", text)
		case 7:
			m = semanticFixture(Search, 0, Unspecified)
			m = setSemantic(m, "CPFN.UPNP.ORG", strings.Repeat("é", len(text)%128+1))
			expected = true
		}
		checkSemanticFuzz(t, m, expected)
	})
}
func FuzzLocationPolicy(f *testing.F) {
	for _, raw := range []string{semanticURL, "https://192.0.2.10?", "http://example.invalid", "http://192.0.2.10/%2e", "", "http://192.0.2.10/#"} {
		for i := byte(0); i < 10; i++ {
			f.Add(raw, i)
		}
	}
	f.Fuzz(func(t *testing.T, raw string, selector byte) {
		expected := selector%2 == 0
		if expected {
			scheme := "http"
			if selector&2 != 0 {
				scheme = "https"
			}
			port := uint16(len(raw)%65535 + 1)
			raw = fmt.Sprintf("%s://192.0.2.10:%d/a?x=%%41", scheme, port)
		}
		l, err := ParseLocation(raw)
		again, e2 := ParseLocation(raw)
		if err != e2 || l != again {
			t.Fatal("URL determinism")
		}
		if err != nil {
			if expected || l != (Location{}) {
				t.Fatal("generated URL rejected or partial")
			}
			// Rule validation precedes even an invalid/zero Location.
			if MatchLocation(l, LocationRule{}) != (SemanticError{CodeRule, FieldLocation}) {
				t.Fatal("rule precedence")
			}
			return
		}
		locationInvariant(t, l)
		rule := LocationRule{l.Host(), []string{l.Scheme()}, []uint16{l.Port()}}
		want := error(nil)
		switch (selector / 2) % 5 {
		case 1:
			rule.Schemes = []string{"http"}
			if l.Scheme() == "http" {
				rule.Schemes[0] = "https"
			}
			want = SemanticError{CodeDenied, FieldScheme}
		case 2:
			rule.Host = netip.MustParseAddr("198.51.100.10")
			if rule.Host == l.Host() {
				rule.Host = netip.MustParseAddr("203.0.113.10")
			}
			want = SemanticError{CodeDenied, FieldAddress}
		case 3:
			rule.Ports = []uint16{l.Port()%65535 + 1}
			want = SemanticError{CodeDenied, FieldPort}
		case 4:
			rule.Ports = []uint16{80, 80}
			want = SemanticError{CodeRule, FieldLocation}
		}
		before := ruleCopy(rule)
		got := MatchLocation(l, rule)
		if got != want || !reflect.DeepEqual(before, rule) {
			t.Fatal("independent policy oracle or rule ownership")
		}
	})
}
