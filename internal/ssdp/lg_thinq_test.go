package ssdp

import "testing"

// Synthetic messages reproduce observed SERVER declarations, never identities
// or captured payloads. EXT remains present and empty, including OWS.
func TestLGThinQServerDeclarations(t *testing.T) {
	for _, server := range []string{"WebOS/4.0.0 UPnP/1.0", "WebOS/4.1.0 UPnP/1.0", "Linux/i686 UPnP/1,0 DLNADOC/1.50 LGE WebOS TV/Version 0.9"} {
		for _, kind := range []MessageKind{Response, Notify} {
			m := setSemantic(semanticFixture(kind, Alive, UPnP10), "SERVER", server)
			if kind == Response {
				m = setSemantic(m, "EXT", " \t")
			}
			if _, err := ValidateMessage(m, Strict, DefaultLimits()); err != (SemanticError{CodeValue, FieldServer}) {
				t.Fatalf("strict: %v", err)
			}
			sem, err := ValidateMessage(m, LGThinQ, DefaultLimits())
			if err != nil {
				t.Fatalf("LG declaration: %v", err)
			}
			if sem.Revision() != UPnP10 || sem.Evidence() != DeclaredByServer {
				t.Fatal("revision evidence")
			}
			if got := sem.Snapshot().Values("server"); len(got) != 1 || got[0] != server {
				t.Fatal("declaration rewritten")
			}
			bad := setSemantic(m, "USN", "uuid:"+semanticUUID+"::upnp:rootdevice")
			if _, err := ValidateMessage(bad, LGThinQ, DefaultLimits()); err != (SemanticError{CodeRelation, FieldUSN}) {
				t.Fatalf("USN relation: %v", err)
			}
		}
	}
}

func TestLGThinQServerExceptionBoundary(t *testing.T) {
	for _, server := range []string{
		"WebOS/4.2.0 UPnP/1.0", "Other/4.1.0 UPnP/1.0", "WebOS/4.1.0 UPnP/1,0",
		"WebOS/4.1.0 UPnP/1.1", "WebOS/4.1.0 UPnP/1.0 UPnP/1.0",
		"Linux/i686 UPnP/1,0 DLNADOC/1.50 LGE WebOS TV/Version 0.9 extra",
	} {
		m := setSemantic(semanticFixture(Response, 0, UPnP10), "SERVER", server)
		if _, err := ValidateMessage(m, LGThinQ, DefaultLimits()); err != (SemanticError{CodeValue, FieldServer}) {
			t.Fatalf("boundary %q: %v", server, err)
		}
	}
	m := setSemantic(semanticFixture(Search, 0, Unspecified), "USER-AGENT", "WebOS/4.1.0 UPnP/1.0")
	if _, err := ValidateMessage(m, LGThinQ, DefaultLimits()); err != (SemanticError{CodeValue, FieldUserAgent}) {
		t.Fatalf("search exception: %v", err)
	}
}
