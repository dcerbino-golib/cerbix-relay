package ssdp

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestSemanticTargetsAndUSNs(t *testing.T) {
	for _, target := range []string{"ssdp:all", "upnp:rootdevice", "uuid:" + semanticUUID, "urn:lge-com:service:webos-second-screen:1", "urn:schemas-upnp-org:device:MediaRenderer:1", "urn:schemas-upnp-org:device:mediarenderer:1", "urn:lge-com:device:lglink:1", "urn:dial-multiscreen-org:service:dial:1", "urn:a:device:a.b:2147483647", "urn:" + strings.Repeat("a", 32) + ":service:_name:1"} {
		m := setSemantic(semanticFixture(Search, 0, Unspecified), "ST", " \t"+target+"\t ")
		s := mustSemantic(t, m)
		v, ok := s.Target()
		if !ok || v.Raw() != target {
			t.Fatal("target changed")
		}
		if target == "ssdp:all" {
			continue
		}
		r := setSemantic(semanticFixture(Response, 0, UPnP10), "ST", target)
		usn := "uuid:" + semanticUUID + "::" + target
		if strings.HasPrefix(target, "uuid:") {
			usn = target
		}
		r = setSemantic(r, "USN", usn)
		value := mustSemantic(t, r)
		u, ok := value.USN()
		if !ok || u.Raw() != usn {
			t.Fatal("USN changed")
		}
	}
	invalid := []string{"", "ssdp:ALL", "upnp:RootDevice", "uuid:bad", "urn:bad.example:service:name:1", "urn:-a:device:a:1", "urn:a-:device:a:1", "urn:urn:device:a:1", "urn:URN:device:a:1", "urn::device:a:1", "urn:" + strings.Repeat("a", 33) + ":device:a:1", "urn:a:Device:a:1", "urn:a:device:1name:1", "urn:a:device:" + strings.Repeat("a", 65) + ":1", "urn:a:device:a:0", "urn:a:device:a:01", "urn:a:device:a:+1", "urn:a:device:a:2147483648", "urn:a:device:a:1:extra", "urn:a%41:device:a:1", "urn:a:device:a/evil:1", "urn:a:device:é:1", strings.Repeat("x", 257)}
	for _, v := range invalid {
		wantSemantic(t, setSemantic(semanticFixture(Search, 0, Unspecified), "ST", v), DefaultLimits(), CodeValue, FieldST)
	}
	for _, sub := range []NotificationSubtype{Alive, Byebye, Update} {
		wantSemantic(t, setSemantic(semanticFixture(Notify, sub, UPnP11), "NT", "ssdp:all"), DefaultLimits(), CodeValue, FieldNT)
	}
	wantSemantic(t, setSemantic(semanticFixture(Response, 0, UPnP10), "ST", "ssdp:all"), DefaultLimits(), CodeValue, FieldST)
	for _, u := range []string{"uuid:", "uuid:::", "uuid:bad", "uuid:" + semanticUUID + "::", "uuid:" + semanticUUID + "::uuid:" + semanticUUID, "uuid:" + semanticUUID + "::ssdp:all", "uuid:" + semanticUUID + "::" + semanticTarget + "::extra", strings.Repeat("x", 513)} {
		wantSemantic(t, setSemantic(semanticFixture(Response, 0, UPnP10), "USN", u), DefaultLimits(), CodeValue, FieldUSN)
	}
	for _, u := range []string{"uuid:" + semanticUUID, "uuid:" + semanticUUID + "::upnp:rootdevice", "uuid:" + semanticUUID + "::urn:other:device:MediaRenderer:1", "uuid:" + semanticUUID + "::urn:schemas-upnp-org:service:MediaRenderer:1", "uuid:" + semanticUUID + "::urn:schemas-upnp-org:device:mediarenderer:1"} {
		wantSemantic(t, setSemantic(semanticFixture(Response, 0, UPnP10), "USN", u), DefaultLimits(), CodeRelation, FieldUSN)
	}
	// Higher USN version is a structural response rule, not a version wildcard.
	higher := "uuid:" + semanticUUID + "::urn:schemas-upnp-org:device:MediaRenderer:2"
	r := setSemantic(semanticFixture(Response, 0, UPnP10), "USN", higher)
	s := mustSemantic(t, r)
	target, _ := s.Target()
	u, _ := s.USN()
	suffix, _ := u.Suffix()
	if target.Version() != 1 || suffix.Version() != 2 || target.Raw() != semanticTarget {
		t.Fatal("implicit version rewrite")
	}
	wantSemantic(t, setSemantic(semanticFixture(Notify, Alive, UPnP11), "USN", higher), DefaultLimits(), CodeRelation, FieldUSN)
	r = setSemantic(r, "ST", "urn:schemas-upnp-org:device:MediaRenderer:3")
	wantSemantic(t, r, DefaultLimits(), CodeRelation, FieldUSN)
	// Structural UUID hex comparison does not change the lexeme used by allowlists.
	text := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	r = setSemantic(setSemantic(semanticFixture(Response, 0, UPnP10), "ST", "uuid:"+text), "USN", "uuid:"+strings.ToUpper(text))
	mustSemantic(t, r)
	wantSemantic(t, setSemantic(r, "USN", "uuid:"+semanticUUID), DefaultLimits(), CodeRelation, FieldUSN)
}
func TestSemanticMetadata(t *testing.T) {
	search := semanticFixture(Search, 0, Unspecified)
	for _, ua := range []string{"A", "Example/1", "Example/1 Other", "Example\t(comment (nested))", "Example (opaque\xff\\\x80)", "Example (UPnP/bad)", "AppUPnP/1", "os/1 UPnP/1.1 app/2", "os/1\tUPnP/2.0\tapp/1 (more) additional/1"} {
		m := setSemantic(search, "USER-AGENT", " \t"+ua+" \t")
		if strings.Contains(ua, "UPnP/2.0") {
			m = setSemantic(m, "CPFN.UPNP.ORG", "controller")
		}
		s := mustSemantic(t, m)
		agent, ok := s.UserAgent()
		if !ok || agent != ua {
			t.Fatal("agent ownership/OWS")
		}
		if !strings.HasPrefix(ua, "os/") && s.Revision() != Unspecified {
			t.Fatal("generic agent inferred revision")
		}
	}
	for _, ua := range []string{"", "(leading)", "app/", "app/1/2", "app(comment)", "app )", "app (unfinished", "app (bad\\)", "app (((((too deep)))))", "app/é", "UPnP", "UPnP/1.1", "os UPnP/1.1 app/1", "os/1 (comment) UPnP/1.1 app/1", "os/1 UPnP app/1", "os/1 upnp/1.1 app/1", "os/1 UPnP/bad app/1", "os/1 UPnP/1.2 app/1", "os/1 UPnP/1.1 app/1 UPnP/1.1", "a/1 b/1 UPnP/1.1"} {
		wantSemantic(t, setSemantic(search, "USER-AGENT", ua), DefaultLimits(), CodeValue, FieldUserAgent)
	}
	mustSemantic(t, setSemantic(search, "USER-AGENT", "app ((((four))))"))
	m := setSemantic(setSemantic(search, "CPFN.UPNP.ORG", "name"), "CPUUID.UPNP.ORG", "UPnP/2.0")
	if mustSemantic(t, m).Revision() != Unspecified {
		t.Fatal("CP metadata inferred version")
	}
	wantSemantic(t, setSemantic(search, "USER-AGENT", "os/1 UPnP/2.0 app/1"), DefaultLimits(), CodeMissing, FieldCPFN)
	for _, server := range []string{"", "generic/1", "UPnP/1.1", "os/1 UPnP/9.0 app/1", "os/1 UPnP/1.1 app/1 UPnP/1.1"} {
		wantSemantic(t, setSemantic(semanticFixture(Response, 0, UPnP10), "SERVER", server), DefaultLimits(), CodeValue, FieldServer)
	}
	for _, text := range []string{"é", "e\u0301", "控制器", "😀", "internal space", strings.Repeat("é", 128)} {
		m = setSemantic(search, "CPFN.UPNP.ORG", " \t"+text+"\t ")
		s := mustSemantic(t, m)
		got, ok := s.CPFN()
		if !ok || got != text {
			t.Fatal("CPFN normalized")
		}
	}
	for _, text := range []string{"", " \t", "\xff", "x\ty", "a\u0085b", "a\u00a0b", "a\u200bb", "a\u202eb", "a\u2028b", "a\u2029b", "a\ufeffb", "a\ufdd0b", "a\uffffb", "a\U0001fffeb", strings.Repeat("a", 257), strings.Repeat("é", 127) + "\xc3"} {
		wantSemantic(t, setSemantic(search, "CPFN.UPNP.ORG", text), DefaultLimits(), CodeValue, FieldCPFN)
	}
	for _, header := range []string{"DATE", "CPUUID.UPNP.ORG"} {
		for _, value := range []string{"", "not a date or UUID", "Sun, 06 Nov 1994 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994", "uuid:" + semanticUUID, "opaque\xff"} {
			m = setSemantic(search, header, value)
			s := mustSemantic(t, m)
			o := s.OpaqueMetadata()
			if len(o) != 1 || o[0].Header.Value != value {
				t.Fatal("opaque metadata parsed/changed")
			}
		}
	}
}
func TestSemanticNumericAndAccessors(t *testing.T) {
	search := setSemantic(semanticFixture(Search, 0, Unspecified), "Content-Length", " \t0 ")
	s := mustSemantic(t, search)
	mx, ok := s.MXSeconds()
	if mx != 5 || !ok || !s.Discovery() {
		t.Fatal("search accessors")
	}
	if _, ok = s.Host(); !ok {
		t.Fatal("host accessor")
	}
	if _, ok = s.ContentLength(); !ok {
		t.Fatal("CL presence")
	}
	if _, ok = s.Server(); ok {
		t.Fatal("server synthesized")
	}
	if _, ok = s.UserAgent(); ok {
		t.Fatal("agent synthesized")
	}
	var zero SemanticMessage
	if _, ok = zero.Host(); ok {
		t.Fatal("zero host")
	}
	if _, ok = zero.Target(); ok {
		t.Fatal("zero target")
	}
	if _, ok = zero.USN(); ok {
		t.Fatal("zero USN")
	}
	if _, ok = zero.SecureLocation(); ok {
		t.Fatal("zero URL")
	}
	for _, v := range []string{"1", "5"} {
		mustSemantic(t, setSemantic(search, "MX", v))
	}
	for _, v := range []string{"0", "6", "01", "+1", "-1", "1.0", "1e0", "1 1"} {
		wantSemantic(t, setSemantic(search, "MX", v), DefaultLimits(), CodeValue, FieldMX)
	}
	for _, field := range []string{"BOOTID.UPNP.ORG", "CONFIGID.UPNP.ORG"} {
		for _, v := range []string{"0", "1", "0000", "2147483647", strings.Repeat("0", 900) + "1"} {
			mustSemantic(t, setSemantic(semanticFixture(Response, 0, UPnP11), field, v))
		}
		for _, v := range []string{"", "-1", "+1", "2147483648", "1.0", "1 0", strings.Repeat("9", 900)} {
			wantSemantic(t, setSemantic(semanticFixture(Response, 0, UPnP11), field, v), DefaultLimits(), CodeValue, fieldFor(field))
		}
	}
	for _, v := range []string{"1", "2147483647", "0001"} {
		mustSemantic(t, setSemantic(semanticFixture(Notify, Update, UPnP11), "NEXTBOOTID.UPNP.ORG", v))
	}
	wantSemantic(t, setSemantic(semanticFixture(Notify, Update, UPnP11), "NEXTBOOTID.UPNP.ORG", "0"), DefaultLimits(), CodeRelation, FieldNextBootID)
	wantSemantic(t, setSemantic(semanticFixture(Notify, Update, UPnP11), "NEXTBOOTID.UPNP.ORG", "2147483648"), DefaultLimits(), CodeValue, FieldNextBootID)
	for _, v := range []string{"49152", "65535", "00049152"} {
		mustSemantic(t, setSemantic(semanticFixture(Response, 0, UPnP11), "SEARCHPORT.UPNP.ORG", v))
	}
	for _, v := range []string{"0", "1900", "49151", "65536", "+49152"} {
		wantSemantic(t, setSemantic(semanticFixture(Response, 0, UPnP11), "SEARCHPORT.UPNP.ORG", v), DefaultLimits(), CodeValue, FieldSearchPort)
	}
	for _, v := range []string{"max-age=0", "MAX-AGE \t=\t 2147483647", "max-age=0001"} {
		mustSemantic(t, setSemantic(semanticFixture(Response, 0, UPnP10), "CACHE-CONTROL", v))
	}
	for _, v := range []string{"max-age", "max-age=-1", "max-age=2147483648", "max-age=\"1\"", "max-age=1, max-age=2", "max-age=1, public", "no-cache", "max-age=1 0"} {
		wantSemantic(t, setSemantic(semanticFixture(Response, 0, UPnP10), "CACHE-CONTROL", v), DefaultLimits(), CodeValue, FieldCacheControl)
	}
	for _, v := range []string{"00", "+0", "0,0", "", "1"} {
		wantSemantic(t, setSemantic(search, "Content-Length", v), DefaultLimits(), CodeValue, FieldContentLength)
	}
	r := setSemantic(setSemantic(setSemantic(semanticFixture(Response, 0, UPnP11), "CONFIGID.UPNP.ORG", "0"), "SEARCHPORT.UPNP.ORG", "49152"), "SECURELOCATION.UPNP.ORG", "https://192.0.2.10")
	s = mustSemantic(t, r)
	if !s.EXT() {
		t.Fatal("EXT accessor")
	}
	if n, ok := s.CacheAgeSeconds(); !ok || n != 1800 {
		t.Fatal("cache accessor")
	}
	if n, ok := s.BootID(); !ok || n != 0 {
		t.Fatal("zero boot")
	}
	if n, ok := s.ConfigID(); !ok || n != 0 {
		t.Fatal("zero config")
	}
	if n, ok := s.SearchPort(); !ok || n != 49152 {
		t.Fatal("searchport accessor")
	}
	if _, ok := s.Server(); !ok {
		t.Fatal("server accessor")
	}
	if _, ok := s.Location(); !ok {
		t.Fatal("location accessor")
	}
	if _, ok := s.SecureLocation(); !ok {
		t.Fatal("secure URL")
	}
	update := mustSemantic(t, semanticFixture(Notify, Update, UPnP11))
	if n, ok := update.NextBootID(); !ok || n != 1 {
		t.Fatal("next accessor")
	}
}
func TestSemanticShapeEquivalence(t *testing.T) {
	for c := 0; c < 256; c++ {
		for _, value := range []bool{false, true} {
			h := Header{"X-Example", "a" + string([]byte{byte(c)}) + "b"}
			if !value {
				if c == ':' || c == '\r' || c == '\n' {
					continue
				}
				h = Header{"A" + string([]byte{byte(c)}) + "B", "value"}
			}
			m := Message{Response, "HTTP/1.1 200 OK", []Header{h}}
			_, directErr := directShape(m, DefaultLimits())
			_, wireErr := ParseDatagram(synthetic(m.StartLine, h.Name+":"+h.Value), DefaultLimits())
			if (directErr == nil) != (wireErr == nil) {
				t.Fatalf("guard divergence byte %d value=%v", c, value)
			}
		}
	}
	// Exact reconstructed message/line budgets, including CRLF and final blank.
	m := semanticFixture(Search, 0, Unspecified)
	b := len(m.StartLine) + 4
	line := len(m.StartLine) + 2
	for _, h := range m.Headers {
		n := len(h.Name) + len(h.Value) + 3
		b += n
		if n > line {
			line = n
		}
	}
	l := Limits{b, 1, len(m.Headers), line}
	must := wantSemantic(t, m, l, 0, 0)
	if !reflect.DeepEqual(must.Snapshot(), m) {
		t.Fatal("snapshot")
	}
	for _, field := range []string{"DatagramBytes", "Headers", "LineBytes"} {
		bad := l
		v := reflect.ValueOf(&bad).Elem().FieldByName(field)
		v.SetInt(v.Int() - 1)
		wantSemantic(t, m, bad, CodeSize, NoField)
	}
	// Reuse of the parser's singleton mapping is checked against an independent list.
	for i, name := range criticalNames {
		if fieldFor(strings.ToUpper(name)) != Field(i+1) {
			t.Fatal("field mapping")
		}
	}
	if fieldMask(Field(255)) != 0 || fieldFor("x-unknown") != 0 {
		t.Fatal("unknown field mask")
	}
}

func TestSemanticMatrixVI(t *testing.T) {
	// Independent literal V/I/X matrix: no call to messageMatrix to choose the
	// expected treatment. Modern requiredness is exercised separately by deletion.
	for _, tt := range []struct {
		kind      MessageKind
		sub       NotificationSubtype
		rev       Revision
		validated string
	}{
		{Search, 0, Unspecified, "host man mx st location securelocation.upnp.org content-length user-agent cpfn.upnp.org"},
		{Response, 0, UPnP10, "st usn location securelocation.upnp.org cache-control server ext content-length bootid.upnp.org configid.upnp.org searchport.upnp.org"},
		{Notify, Alive, UPnP10, "host nt nts usn location securelocation.upnp.org cache-control server content-length bootid.upnp.org configid.upnp.org searchport.upnp.org"},
		{Notify, Byebye, UPnP10, "host nt nts usn location securelocation.upnp.org server content-length bootid.upnp.org configid.upnp.org"},
		{Notify, Update, UPnP11, "host nt nts usn location securelocation.upnp.org server content-length bootid.upnp.org configid.upnp.org nextbootid.upnp.org searchport.upnp.org"},
	} {
		for _, name := range criticalNames {
			t.Run(fmt.Sprintf("%d/%d/%s", tt.kind, tt.sub, name), func(t *testing.T) {
				m := setSemantic(semanticFixture(tt.kind, tt.sub, tt.rev), name, "untrusted\xff")
				if name == "nextbootid.upnp.org" && tt.sub != Update {
					wantSemantic(t, m, DefaultLimits(), CodeForbidden, FieldNextBootID)
					return
				}
				isV := strings.Contains(" "+tt.validated+" ", " "+name+" ")
				if isV {
					wantSemantic(t, m, DefaultLimits(), CodeValue, fieldFor(name))
					return
				}
				s := mustSemantic(t, m)
				found := false
				for _, h := range s.OpaqueMetadata() {
					if asciiEqual(h.Header.Name, name) {
						found = true
						if h.Header.Value != "untrusted\xff" || h.Class != Informational {
							t.Fatal("opaque field changed")
						}
					}
				}
				if !found {
					t.Fatal("I field consumed")
				}
			})
		}
	}
}
func TestSemanticValueAccessors(t *testing.T) {
	for _, tt := range []struct {
		raw      string
		kind     TargetKind
		ns, name string
		version  uint32
	}{
		{semanticTarget, TargetDevice, "schemas-upnp-org", "MediaRenderer", 1},
		{"urn:lge-com:service:webos-second-screen:1", TargetService, "lge-com", "webos-second-screen", 1},
		{"upnp:rootdevice", TargetRoot, "", "", 0},
		{"uuid:" + semanticUUID, TargetUUID, "", "", 0},
		{"ssdp:all", TargetAll, "", "", 0},
	} {
		s := mustSemantic(t, setSemantic(semanticFixture(Search, 0, Unspecified), "ST", tt.raw))
		target, _ := s.Target()
		if target.Kind() != tt.kind || target.Namespace() != tt.ns || target.Name() != tt.name || target.Version() != tt.version {
			t.Fatal("typed target fields")
		}
		id, has := target.UUID()
		if has != (tt.kind == TargetUUID) {
			t.Fatal("UUID presence")
		}
		if has && id[15] != 1 {
			t.Fatal("UUID bytes")
		}
		id[0] ^= 255
		again, _ := target.UUID()
		if has && again[0] != 0 {
			t.Fatal("UUID array alias")
		}
	}
	s := mustSemantic(t, semanticFixture(Response, 0, UPnP11))
	u, _ := s.USN()
	id, has := u.UUID()
	if !has || id[15] != 1 {
		t.Fatal("USN UUID")
	}
	suffix, has := u.Suffix()
	if !has || suffix.Raw() != semanticTarget {
		t.Fatal("USN suffix")
	}
	var noUSN USN
	if _, ok := noUSN.Suffix(); ok {
		t.Fatal("zero suffix")
	}
	if _, ok := noUSN.UUID(); ok {
		t.Fatal("zero UUID")
	}
}
