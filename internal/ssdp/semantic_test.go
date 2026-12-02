package ssdp

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// Synthetic protocol fixtures; never network captures or real device identities.
const semanticUUID = "00000000-0000-4000-8000-000000000001"
const semanticTarget = "urn:schemas-upnp-org:device:MediaRenderer:1"
const semanticURL = "http://192.0.2.10:8080/device.xml?a=%41"

func semanticFixture(kind MessageKind, sub NotificationSubtype, rev Revision) Message {
	m := Message{Kind: kind, StartLine: startLine(kind)}
	add := func(n, v string) { m.Headers = append(m.Headers, Header{n, v}) }
	version := "1.0"
	if rev == UPnP11 {
		version = "1.1"
	}
	if rev == UPnP20 {
		version = "2.0"
	}
	server := "example/1 UPnP/" + version + " example/1"
	switch kind {
	case Search:
		add("HOST", "239.255.255.250:1900")
		add("MAN", "\"ssdp:discover\"")
		add("MX", "5")
		add("ST", semanticTarget)
		if rev != Unspecified {
			add("USER-AGENT", server)
		}
		if rev == UPnP20 {
			add("CPFN.UPNP.ORG", "Synthetic controller")
		}
	case Response:
		add("CACHE-CONTROL", "max-age=1800")
		add("EXT", "")
		add("LOCATION", semanticURL)
		add("SERVER", server)
		add("ST", semanticTarget)
		add("USN", "uuid:"+semanticUUID+"::"+semanticTarget)
		if rev == UPnP11 || rev == UPnP20 {
			add("BOOTID.UPNP.ORG", "0")
		}
	case Notify:
		add("HOST", "239.255.255.250:1900")
		add("NT", semanticTarget)
		nts := "ssdp:alive"
		if sub == Byebye {
			nts = "ssdp:byebye"
		}
		if sub == Update {
			nts = "ssdp:update"
		}
		add("NTS", nts)
		add("USN", "uuid:"+semanticUUID+"::"+semanticTarget)
		if sub == Alive || sub == Update {
			add("LOCATION", semanticURL)
		}
		if sub == Alive {
			add("CACHE-CONTROL", "max-age=1800")
		}
		add("SERVER", server)
		if rev == UPnP11 || rev == UPnP20 || sub == Update {
			add("BOOTID.UPNP.ORG", "0")
			add("CONFIGID.UPNP.ORG", "0")
		}
		if sub == Update {
			add("NEXTBOOTID.UPNP.ORG", "1")
		}
	}
	return m
}
func setSemantic(m Message, name, value string) Message {
	m.Headers = append([]Header(nil), m.Headers...)
	for i, h := range m.Headers {
		if asciiEqual(h.Name, name) {
			m.Headers[i].Value = value
			return m
		}
	}
	m.Headers = append(m.Headers, Header{name, value})
	return m
}
func removeSemantic(m Message, name string) Message {
	out := m
	out.Headers = nil
	for _, h := range m.Headers {
		if !asciiEqual(h.Name, name) {
			out.Headers = append(out.Headers, h)
		}
	}
	return out
}
func wantSemantic(t testing.TB, m Message, l Limits, code ErrorCode, field Field) SemanticMessage {
	t.Helper()
	before := cloneMessages([]Message{m})
	a, err := ValidateMessage(m, Strict, l)
	b, err2 := ValidateMessage(m, Strict, l)
	if err != err2 || !reflect.DeepEqual(a, b) || !reflect.DeepEqual([]Message{m}, before) {
		t.Fatal("determinism/input ownership")
	}
	if code != 0 {
		if err != (SemanticError{code, field}) || !reflect.DeepEqual(a, SemanticMessage{}) {
			t.Fatalf("error %v; want code=%d field=%d with zero result", err, code, field)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	return a
}
func mustSemantic(t testing.TB, m Message) SemanticMessage {
	t.Helper()
	return wantSemantic(t, m, DefaultLimits(), 0, NoField)
}
func TestSemanticKindsRevisionsAndRequired(t *testing.T) {
	for _, rev := range []Revision{UPnP10, UPnP11, UPnP20} {
		for _, tt := range []struct {
			kind     MessageKind
			sub      NotificationSubtype
			required []string
		}{
			{Search, NoNotification, []string{"HOST", "MAN", "MX", "ST"}},
			{Response, NoNotification, []string{"CACHE-CONTROL", "EXT", "LOCATION", "SERVER", "ST", "USN"}},
			{Notify, Alive, []string{"HOST", "NT", "NTS", "USN", "LOCATION", "CACHE-CONTROL", "SERVER"}},
			{Notify, Byebye, []string{"HOST", "NT", "NTS", "USN"}},
			{Notify, Update, []string{"HOST", "NT", "NTS", "USN", "LOCATION", "BOOTID.UPNP.ORG", "CONFIGID.UPNP.ORG", "NEXTBOOTID.UPNP.ORG"}},
		} {
			if tt.sub == Update && rev == UPnP10 {
				continue
			}
			t.Run(fmt.Sprintf("%d/%d/%d", tt.kind, tt.sub, rev), func(t *testing.T) {
				m := semanticFixture(tt.kind, tt.sub, rev)
				s := mustSemantic(t, m)
				if s.Kind() != tt.kind || s.Subtype() != tt.sub || s.Revision() != rev || !reflect.DeepEqual(s.Snapshot(), m) {
					t.Fatal("kind/revision/snapshot")
				}
				other, err := ValidateMessage(m, LGThinQ, DefaultLimits())
				if err != nil || !reflect.DeepEqual(s, other) {
					t.Fatal("profile divergence")
				}
				req := append([]string(nil), tt.required...)
				if tt.kind == Search && rev == UPnP20 {
					req = append(req, "CPFN.UPNP.ORG")
				}
				if rev != UPnP10 && tt.sub != Update {
					if tt.kind == Response {
						req = append(req, "BOOTID.UPNP.ORG")
					}
					if tt.kind == Notify {
						req = append(req, "BOOTID.UPNP.ORG", "CONFIGID.UPNP.ORG")
					}
				}
				for _, name := range req {
					t.Run("missing/"+name, func(t *testing.T) {
						wantSemantic(t, removeSemantic(m, name), DefaultLimits(), CodeMissing, fieldFor(name))
					})
				}
			})
		}
	}
}
func TestSemanticUnspecifiedAndContext(t *testing.T) {
	search := semanticFixture(Search, 0, Unspecified)
	search = setSemantic(search, "CPUUID.UPNP.ORG", "arbitrary legacy text")
	s := mustSemantic(t, search)
	if s.Revision() != Unspecified || s.Evidence() != NoRevisionEvidence {
		t.Fatal("metadata inferred revision")
	}
	bye := removeSemantic(semanticFixture(Notify, Byebye, UPnP10), "SERVER")
	s = mustSemantic(t, bye)
	if s.Evidence() != LegacyUnspecified {
		t.Fatal("legacy evidence")
	}
	wantSemantic(t, setSemantic(bye, "BOOTID.UPNP.ORG", "0"), DefaultLimits(), CodeMissing, FieldConfigID)
	wantSemantic(t, setSemantic(bye, "CONFIGID.UPNP.ORG", "0"), DefaultLimits(), CodeMissing, FieldBootID)
	s = mustSemantic(t, setSemantic(setSemantic(bye, "BOOTID.UPNP.ORG", "0"), "CONFIGID.UPNP.ORG", "0"))
	if s.Evidence() != ModernUnspecified {
		t.Fatal("modern evidence")
	}
	update := removeSemantic(semanticFixture(Notify, Update, UPnP11), "SERVER")
	s = mustSemantic(t, update)
	if s.Revision() != Unspecified || s.Evidence() != ModernUnspecified {
		t.Fatal("update evidence")
	}
	wantSemantic(t, semanticFixture(Notify, Update, UPnP10), DefaultLimits(), CodeRelation, FieldServer)
	// Known but non-consuming fields cannot overwrite consumed selectors.
	response := setSemantic(semanticFixture(Response, 0, UPnP10), "NT", "invalid opaque\xff")
	response = setSemantic(response, "HOST", "not a multicast endpoint")
	response = setSemantic(response, "USER-AGENT", "UPnP/bad")
	s = mustSemantic(t, response)
	target, _ := s.Target()
	if target.Raw() != semanticTarget || len(s.OpaqueMetadata()) != 3 {
		t.Fatal("context contamination")
	}
	for _, h := range []Header{{"LOCATION", "http://example.invalid/x"}, {"SECURELOCATION.UPNP.ORG", "http://192.0.2.10/x"}} {
		wantSemantic(t, setSemantic(bye, h.Name, h.Value), DefaultLimits(), CodeValue, fieldFor(h.Name))
	}
	s = mustSemantic(t, setSemantic(bye, "LOCATION", semanticURL))
	if _, ok := s.Location(); !ok {
		t.Fatal("optional URL not validated")
	}
	// All 21 critical duplicates still fail, including I fields and casing variants.
	for _, name := range criticalNames {
		m := semanticFixture(Notify, Update, UPnP11)
		value := "opaque"
		if name == "content-length" {
			value = "0"
		}
		m = removeSemantic(m, name)
		m.Headers = append(m.Headers, Header{name, value}, Header{strings.ToUpper(name), value})
		wantSemantic(t, m, DefaultLimits(), CodeDuplicate, fieldFor(name))
	}
}
func TestSemanticPrecedenceAndDirectBounds(t *testing.T) {
	base := semanticFixture(Search, 0, Unspecified)
	got, err := ValidateMessage(Message{}, 0, Limits{})
	if err != (SemanticError{CodeProfile, NoField}) || !reflect.DeepEqual(got, SemanticMessage{}) {
		t.Fatal("profile precedence")
	}
	wantSemantic(t, Message{}, Limits{}, CodeLimits, NoField)
	m := base
	m.Kind = Response
	wantSemantic(t, m, DefaultLimits(), CodeShape, NoField)
	for _, header := range []Header{{"bad name", "x"}, {"X", "a\nb"}, {"X", "a\rb"}, {"X", "\x00"}, {"X", "\x7f"}} {
		m = base
		m.Headers = append(append([]Header(nil), base.Headers...), header)
		wantSemantic(t, m, DefaultLimits(), CodeShape, NoField)
	}
	for _, name := range []string{"Transfer-Encoding", "TCPPORT.UPNP.ORG"} {
		wantSemantic(t, setSemantic(base, name, "arbitrary"), DefaultLimits(), CodeForbidden, NoField)
	}
	l := DefaultLimits()
	l.Headers = 3
	wantSemantic(t, base, l, CodeSize, NoField)
	l = DefaultLimits()
	l.LineBytes = 20
	wantSemantic(t, base, l, CodeSize, NoField)
	l = DefaultLimits()
	l.LineBytes = 100
	l.DatagramBytes = 100
	wantSemantic(t, base, l, CodeSize, NoField)
	wantSemantic(t, setSemantic(base, "X", strings.Repeat("a", 1<<20)), DefaultLimits(), CodeSize, NoField)
	huge := base
	huge.Headers = make([]Header, 1<<16)
	wantSemantic(t, huge, DefaultLimits(), CodeSize, NoField)
	notify := setSemantic(semanticFixture(Notify, Alive, UPnP10), "NEXTBOOTID.UPNP.ORG", "1")
	wantSemantic(t, removeSemantic(notify, "NTS"), DefaultLimits(), CodeMissing, FieldNTS)
	wantSemantic(t, setSemantic(notify, "NTS", "bad"), DefaultLimits(), CodeValue, FieldNTS)
	wantSemantic(t, setSemantic(notify, "SERVER", "bad"), DefaultLimits(), CodeForbidden, FieldNextBootID)
	wantSemantic(t, setSemantic(setSemantic(notify, "NTS", "bad"), "TCPPORT.UPNP.ORG", "1"), DefaultLimits(), CodeForbidden, NoField)
	wantSemantic(t, setSemantic(semanticFixture(Notify, Update, UPnP11), "SERVER", "bad"), DefaultLimits(), CodeValue, FieldServer)
	wantSemantic(t, setSemantic(removeSemantic(base, "HOST"), "USER-AGENT", "UPnP/bad"), DefaultLimits(), CodeValue, FieldUserAgent)
	wantSemantic(t, setSemantic(removeSemantic(base, "HOST"), "MX", "0"), DefaultLimits(), CodeMissing, FieldHost)
	wantSemantic(t, setSemantic(setSemantic(base, "ST", "bad"), "MX", "0"), DefaultLimits(), CodeValue, FieldMX)
	broken := setSemantic(setSemantic(semanticFixture(Notify, Update, UPnP11), "USN", "uuid:"+semanticUUID), "NEXTBOOTID.UPNP.ORG", "0")
	wantSemantic(t, broken, DefaultLimits(), CodeRelation, FieldUSN)
}
func TestSemanticOwnershipAndPrivacy(t *testing.T) {
	m := setSemantic(semanticFixture(Response, 0, UPnP11), "DATE", "DO_NOT_DISCLOSE_opaque\xff")
	m = setSemantic(m, "X-Example", "one")
	m.Headers = append(m.Headers, Header{"X-Example", "two"})
	s := mustSemantic(t, m)
	snapshot := s.Snapshot()
	opaque := s.OpaqueMetadata()
	m.Headers[0].Value = "modified"
	snapshot.Headers[0].Value = "modified"
	opaque[0].Header.Value = "modified"
	if s.Snapshot().Headers[0].Value != "max-age=1800" || s.OpaqueMetadata()[0].Header.Value != "DO_NOT_DISCLOSE_opaque\xff" {
		t.Fatal("mutable alias")
	}
	for _, change := range []Message{setSemantic(m, "LOCATION", "http://DO_NOT_DISCLOSE.invalid"), setSemantic(m, "ST", "DO_NOT_DISCLOSE"), setSemantic(m, "SERVER", "DO_NOT_DISCLOSE")} {
		_, err := ValidateMessage(change, Strict, DefaultLimits())
		if err == nil || strings.Contains(err.Error(), "DO_NOT_DISCLOSE") {
			t.Fatal("error privacy")
		}
	}
	if s.OpaqueMetadata()[0].Class != Informational || s.OpaqueMetadata()[1].Class != UnknownExtension {
		t.Fatal("opaque classification")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				v, e := ValidateMessage(s.Snapshot(), Strict, DefaultLimits())
				if e != nil || !reflect.DeepEqual(v, s) {
					t.Error("shared state")
				}
				v.Snapshot().Headers[0].Value = "owned"
			}
		}()
	}
	wg.Wait()
	// Arbitrary error enums remain bounded and never panic while rendering.
	if strings.Contains((SemanticError{255, 255}).Error(), "DO_NOT_DISCLOSE") {
		t.Fatal("error rendering")
	}
}
