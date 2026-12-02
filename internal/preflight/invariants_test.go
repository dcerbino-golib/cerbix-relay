package preflight

import (
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
	"strings"
	"testing"
)

// Faults are local copies of owned internal records, never public test hooks.
func TestGateRejectsMalformedAssessments(t *testing.T) {
	good := mustAnalyze(t, example(t))
	orphan := mustAnalyze(t, searchConfig(t, []string{"ssdp:all"}))
	dormantC := searchConfig(t, []string{"bad"})
	dormantC.SSDP.Enabled = false
	dormant := mustAnalyze(t, dormantC)
	cases := []struct {
		name   string
		base   Assessment
		change func(*Assessment)
	}{
		{"incomplete", good, func(a *Assessment) { a.complete = false }}, {"scope unknown", good, func(a *Assessment) { a.scopes[0].state = State(255) }},
		{"hierarchy", good, func(a *Assessment) { a.scopes[1].state = Impossible }}, {"counts", good, func(a *Assessment) { a.scopes[0].total++ }},
		{"scopes absent", good, func(a *Assessment) { a.scopes = nil }}, {"limits", good, func(a *Assessment) { a.limits.Messages = 0 }}, {"response budget", good, func(a *Assessment) { a.responseBytes = 0 }},
		{"cap offset", good, func(a *Assessment) { a.devices[0].capStart = 1 }}, {"endpoint offset", good, func(a *Assessment) { a.devices[0].epStart = 1 }}, {"cap bound", good, func(a *Assessment) { a.devices[0].capCount = 82 }},
		{"missing capabilities", good, func(a *Assessment) { a.caps = a.caps[:1] }}, {"missing endpoints", good, func(a *Assessment) { a.endpoints = nil }}, {"URL min", good, func(a *Assessment) { a.devices[0].urlMin = 0 }},
		{"endpoint reference", good, func(a *Assessment) { a.endpoints[0].Ref.Present = false }}, {"endpoint delta", good, func(a *Assessment) { a.endpoints[0].LengthDelta = 8 }}, {"no minimum", good, func(a *Assessment) { a.endpoints[0].LengthDelta = 1 }},
		{"device", good, func(a *Assessment) { a.caps[0].device = 64 }}, {"row start", good, func(a *Assessment) { a.caps[0].start = 1 }}, {"reason unknown", good, func(a *Assessment) { a.caps[0].reason = Code(255) }},
		{"direction metadata", good, func(a *Assessment) { a.devices[0].activeST = false }}, {"target index", good, func(a *Assessment) { a.caps[0].index = 16 }}, {"search subtype", good, func(a *Assessment) { a.caps[0].sub = Alive }},
		{"response all", good, func(a *Assessment) { a.caps[1].all = true }}, {"all peer", orphan, func(a *Assessment) { a.caps[0].peer = 0 }}, {"peer index", good, func(a *Assessment) { a.caps[0].peer = noPeer }},
		{"peer inverse", good, func(a *Assessment) { a.caps[1].peer = 2 }}, {"notify type", good, func(a *Assessment) { a.caps[4].sub = Subtype(255) }}, {"wake final", good, func(a *Assessment) { a.caps[6].final = false }},
		{"unknown kind", good, func(a *Assessment) { a.caps[0].kind = Kind(255) }}, {"row count", good, func(a *Assessment) { a.caps[0].rows = 1 }}, {"zero rows", good, func(a *Assessment) { a.caps[0].rows = 0 }},
		{"missing rows", good, func(a *Assessment) { a.rows = a.rows[:1] }}, {"row numeric", good, func(a *Assessment) { a.rows[0].b = 0 }}, {"row revision", good, func(a *Assessment) { a.rows[0].revision = RevisionCase(255) }},
		{"wire", good, func(a *Assessment) { a.caps[0].wire = false }}, {"missed", good, func(a *Assessment) { a.caps[0].missed++ }}, {"inventory", good, func(a *Assessment) { a.devices[0].stCount++ }},
		{"extra rows", good, func(a *Assessment) { a.rows = append(a.rows, a.rows[0]) }}, {"extra endpoint", good, func(a *Assessment) { a.endpoints = append(a.endpoints, a.endpoints[0]) }},
		{"final dependency", good, func(a *Assessment) { a.caps[0].final = false }}, {"primary reason", good, func(a *Assessment) { a.caps[0].reason = Target }},
		{"unknown severity", orphan, func(a *Assessment) { a.issues[0].severity = Severity(255) }}, {"unknown issue code", orphan, func(a *Assessment) { a.issues[0].code = Code(255) }}, {"issue device", orphan, func(a *Assessment) { a.issues[0].device = 64 }},
		{"issue capability", orphan, func(a *Assessment) { a.issues[0].capability = 30000 }}, {"issue negative", orphan, func(a *Assessment) { a.issues[0].capability = -2 }}, {"issue identity", orphan, func(a *Assessment) { a.issues[0].index = 1 }},
		{"Error in Feasible", good, func(a *Assessment) {
			a.issues = append(a.issues, issueRecord{capability: 0, device: 0, list: listST, severity: Failure, code: Target})
		}},
		{"missing Error", orphan, func(a *Assessment) { a.issues = a.issues[1:] }}, {"duplicate Error", orphan, func(a *Assessment) { a.issues = append(a.issues, a.issues[0]) }},
		{"Error counter overflow", orphan, func(a *Assessment) {
			v := a.issues[0]
			for i := 0; i < 256; i++ {
				a.issues = append(a.issues, v)
			}
		}},
		{"cap info", good, func(a *Assessment) {
			a.issues = append(a.issues, issueRecord{capability: 0, list: listST, severity: Info, code: CoverageLimited})
		}},
		{"warning mismatch", good, func(a *Assessment) {
			a.issues = append(a.issues, issueRecord{capability: 0, list: listST, severity: Warning, code: CoverageLimited})
		}},
		{"uncounted summary", dormant, func(a *Assessment) { a.issues[0].missed = 1 }}, {"dormant error", dormant, func(a *Assessment) { a.issues[0].severity = Failure }},
		{"dormant active", dormant, func(a *Assessment) { a.issues[0].list = listWoL }}, {"dormant duplicate", dormant, func(a *Assessment) { a.issues = append(a.issues, a.issues[0]) }},
		{"summary path", orphan, func(a *Assessment) { a.issues[1].list = listNT }}, {"summary severity", orphan, func(a *Assessment) { a.issues[1].severity = Warning }},
		{"duplicate summary", orphan, func(a *Assessment) { a.issues = append(a.issues, a.issues[1]) }}, {"no capability issue", orphan, func(a *Assessment) { a.issues[1].code = Target }},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			a := copyAssessment(tt.base)
			tt.change(&a)
			if a.PassesGate() || a.consistent() {
				t.Fatal("malformed Assessment accepted")
			}
		})
	}
	c := documentConfig(t)
	c.Limits.SSDPDatagramBytes = 186
	c.Limits.SSDPLineBytes = 64
	warn := mustAnalyze(t, c)
	var index int
	for i, x := range warn.issues {
		if x.code == CoverageLimited {
			index = i
			break
		}
	}
	for _, mode := range []string{"count", "duplicate", "missing", "overflow"} {
		a := copyAssessment(warn)
		switch mode {
		case "count":
			a.issues[index].missed++
		case "duplicate":
			a.issues = append(a.issues, a.issues[index])
		case "missing":
			a.issues = append(a.issues[:index], a.issues[index+1:]...)
		case "overflow":
			v := a.issues[index]
			for i := 0; i < 256; i++ {
				a.issues = append(a.issues, v)
			}
		}
		if a.PassesGate() || a.consistent() {
			t.Fatal("warning coherence", mode)
		}
	}
}
func TestSanitizedNamesAndDefensiveHelpers(t *testing.T) {
	names := []string{"formal", "mapping", "internal", "target", "endpoint", "datagram_budget", "header_budget", "line_budget", "orphan_search", "no_concrete_response", "dependent_response", "coverage_limited", "dormant", "no_capabilities"}
	for i, n := range names {
		if Code(i+1).String() != n {
			t.Fatal("diagnostic vocabulary")
		}
	}
	if schemaPath(0, 0, listWoL) != "$.devices[0].wol" || schemaPath(0, 0, 255) != "$.devices[0].wol" {
		t.Fatal("schema path")
	}
	if _, _, e := referenceTarget("anything", ssdp.Profile(255)); e == nil {
		t.Fatal("reference profile")
	}
	a := mustAnalyze(t, example(t))
	a.scopes[0].state = State(255)
	if a.State() != Invalid {
		t.Fatal("unknown state accessor")
	}
	c := example(t)
	c.Devices[0].SSDP.Location.Schemes = []string{"ftp"}
	if _, _, e := prepareEndpoints(c.Devices[0]); e == nil {
		t.Fatal("endpoint scheme")
	}
	c = example(t)
	c.Devices[0].SSDP.Location.Ports = []uint16{0}
	if _, _, e := prepareEndpoints(c.Devices[0]); e == nil {
		t.Fatal("endpoint port")
	}
	c = example(t)
	c.Devices[0].SSDP.Location.Schemes = []string{"http", "http"}
	if _, _, e := prepareEndpoints(c.Devices[0]); e == nil {
		t.Fatal("invalid endpoint rule")
	}
	b := Assessment{devices: make([]deviceRecord, 1), limits: ssdp.DefaultLimits(), responseBytes: 65536}
	if e := b.add(0, 0, Response, 0, false, true, "upnp:rootdevice", "", ssdp.Strict, buildWitness); e != nil || b.caps[0].reason != Endpoint {
		t.Fatal("missing endpoint proof")
	}
	b = mustAnalyze(t, searchConfig(t, []string{"upnp:rootdevice"}))
	b.caps[0].wire = false
	if e := b.link(0); e == nil {
		t.Fatal("contradictory link")
	}
	c = searchConfig(t, []string{"upnp:rootdevice"})
	c.Limits.SSDPHeaders = 1
	if a = mustAnalyze(t, c); a.State() != Impossible {
		t.Fatal("header-only failure")
	}
	c.Limits.SSDPHeaders = 64
	c.Limits.SSDPLineBytes = 20
	if a = mustAnalyze(t, c); a.State() != Impossible {
		t.Fatal("line-only failure")
	}
	if _, e := buildWitness(Search, 0, Unspecified, strings.Repeat("a", 9000), "", ssdp.Strict); e == nil {
		t.Fatal("oversize proof")
	}
}

func TestProofObservables(t *testing.T) {
	target := "upnp:rootdevice"
	url := "http://192.0.2.1"
	for _, tt := range []struct {
		name   string
		change func(*ssdp.Message)
		k      Kind
		s      Subtype
		r      RevisionCase
		t, u   string
	}{
		{"claim", func(m *ssdp.Message) {
			for i := range m.Headers {
				if m.Headers[i].Name == "SERVER" {
					m.Headers[i].Value = "a/0 UPnP/1.1 a/0"
				}
			}
		}, Response, 0, UPnP20, target, url},
		{"kind", func(*ssdp.Message) {}, Search, 0, UPnP20, target, url},
		{"subtype", func(*ssdp.Message) {}, Response, Alive, UPnP20, target, url},
		{"target", func(*ssdp.Message) {}, Response, 0, UPnP20, "urn:a:device:A:1", url},
		{"URL", func(*ssdp.Message) {}, Response, 0, UPnP20, target, "http://192.0.2.2"},
		{"kind enum", func(*ssdp.Message) {}, Kind(255), 0, UPnP20, target, url},
		{"sub enum", func(*ssdp.Message) {}, Response, Subtype(255), UPnP20, target, url},
		{"revision enum", func(*ssdp.Message) {}, Response, 0, RevisionCase(255), target, url},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := witness(Response, 0, UPnP20, target, url)
			tt.change(&m)
			if _, e := proofRow(m, tt.k, tt.s, tt.r, tt.t, tt.u, ssdp.Strict); e != (Error{Internal, "$"}) {
				t.Fatal("wrong observable accepted", e)
			}
		})
	}
	m := witness(Search, 0, Unspecified, target, "")
	for i := range m.Headers {
		if m.Headers[i].Name == "MX" {
			m.Headers[i].Value = "2"
		}
	}
	if _, e := proofRow(m, Search, 0, Unspecified, target, "", ssdp.Strict); e == nil {
		t.Fatal("nonminimal MX")
	}
}
