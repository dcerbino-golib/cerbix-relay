package preflight

import (
	"errors"
	"fmt"
	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestStatesAndDefaultDeny(t *testing.T) {
	inert := minimal(t)
	deny := searchConfig(t, nil)
	deny.Devices[0].SSDP.Location = nil
	deny.Directions = config.Directions{}
	deny.Limits.SSDPDatagramBytes = 1
	deny.Limits.SSDPLineBytes = 1
	deny.Limits.SSDPHeaders = 1
	deny.Limits.SSDPMessages = 1
	wol := example(t)
	wol.SSDP.Enabled = false
	wol.Devices[0].SSDP = nil
	wol.Limits = deny.Limits
	impossible := searchConfig(t, []string{"upnp:rootdevice"})
	impossible.Limits.SSDPDatagramBytes = 150
	impossible.Limits.SSDPLineBytes = 100
	partial := copyConfig(impossible)
	partial.WoL.Enabled = true
	partial.Devices[0].WoL = example(t).Devices[0].WoL
	for _, tt := range []struct {
		name string
		c    config.Config
		s    State
	}{{"inert", inert, Inert}, {"default-deny", deny, Inert}, {"wol-only", wol, Feasible}, {"example", example(t), Feasible}, {"impossible", impossible, Impossible}, {"partial", partial, Partial}} {
		t.Run(tt.name, func(t *testing.T) {
			before := copyConfig(tt.c)
			a, e := Analyze(tt.c)
			if e != nil || a.State() != tt.s || !a.consistent() {
				t.Fatal(a.State(), e)
			}
			pass := tt.s == Inert || tt.s == Feasible
			if a.PassesGate() != pass || !reflect.DeepEqual(before, tt.c) {
				t.Fatal("gate/mutation")
			}
			if tt.name == "partial" && (a.ProtocolState(SSDP) != Impossible || a.ProtocolState(WoL) != Feasible || a.DeviceState(0) != Partial || a.DeviceProtocolState(0, SSDP) != Impossible) {
				t.Fatal("scope masking")
			}
		})
	}
	if a, e := Analyze(config.Config{}); !reflect.DeepEqual(a, Assessment{}) || e != (Error{Formal, "$.schema_version"}) {
		t.Fatal("formal error", e)
	}
	var zero Assessment
	if zero.PassesGate() || zero.State() != Invalid || zero.ProtocolState(SSDP) != Invalid || zero.DeviceState(0) != Invalid || zero.DeviceProtocolState(0, WoL) != Invalid || zero.Endpoints(0) != nil {
		t.Fatal("zero value")
	}
	a := mustAnalyze(t, example(t))
	if a.ProtocolState(Protocol(255)) != Invalid || a.DeviceState(-1) != Invalid || a.DeviceProtocolState(0, Protocol(255)) != Invalid || a.DeviceProtocolState(99, WoL) != Invalid || a.Endpoints(-1) != nil {
		t.Fatal("invalid scope")
	}
}
func TestAllMatrix(t *testing.T) {
	long := "urn:a:service:" + strings.Repeat("A", 64) + ":1"
	for _, tt := range []struct {
		name       string
		lists      [][]string
		bytes      int
		caps, errs int
		state      State
		code       Code
	}{{"both", [][]string{{"ssdp:all", "upnp:rootdevice"}, {"ssdp:all", "urn:a:device:B:1"}}, 8192, 6, 0, Feasible, 0}, {"orphan", [][]string{{"ssdp:all"}, {"upnp:rootdevice"}}, 8192, 3, 1, Partial, OrphanSearch}, {"concrete", [][]string{{"upnp:rootdevice"}}, 8192, 2, 0, Feasible, 0}, {"no-response", [][]string{{"ssdp:all", "upnp:rootdevice", "urn:a:device:B:1"}}, 150, 5, 5, Impossible, NoConcreteResponse}, {"one-impossible", [][]string{{"ssdp:all", "upnp:rootdevice", long}}, 250, 5, 2, Partial, DependentResponse}} {
		t.Run(tt.name, func(t *testing.T) {
			c := searchConfig(t, tt.lists...)
			c.Limits.SSDPDatagramBytes = tt.bytes
			c.Limits.SSDPLineBytes = min(1024, tt.bytes)
			a := mustAnalyze(t, c)
			if len(a.Capabilities()) != tt.caps || errorCount(a) != tt.errs || a.State() != tt.state {
				t.Fatal(len(a.caps), errorCount(a), a.State())
			}
			found := tt.code == 0
			for _, i := range a.Issues() {
				found = found || i.Code == tt.code
			}
			if !found {
				t.Fatal("missing dependency diagnostic")
			}
			for _, cap := range a.caps {
				if cap.kind == Response && cap.all {
					t.Fatal("R(all)")
				}
			}
		})
	}
}
func TestTargetsAndDormant(t *testing.T) {
	for _, target := range []string{"ssdp:all", "uuid:00000000-0000-0000-0000-000000000000", "upnp:rootdevice", "urn:a:device:A:1", "urn:a:service:A:2147483647", "urn:a.b:service:A:1", "URN:a:device:A:1", "urn:urn:device:A:1", "urn:a:device:A:01", "urn:a:device:A:2147483648", strings.Repeat("a", 256)} {
		c := searchConfig(t, []string{target})
		a := mustAnalyze(t, c)
		valid := target == "ssdp:all" || target == "upnp:rootdevice" || strings.HasPrefix(target, "uuid:") || target == "urn:a:device:A:1" || target == "urn:a:service:A:2147483647"
		if valid && target != "ssdp:all" && !a.PassesGate() || !valid && a.PassesGate() {
			t.Fatal(target)
		}
		c.SSDP.Enabled = false
		c.Devices[0].SSDP.NT = []string{target}
		a = mustAnalyze(t, c)
		if !a.PassesGate() || a.State() != Inert {
			t.Fatal("dormant blocked")
		}
		warnings := 0
		for _, i := range a.Issues() {
			if i.Code == Dormant {
				warnings++
			}
		}
		want := 0
		if !valid {
			want = 2
		} else if target == "ssdp:all" {
			want = 1
		}
		if warnings != want {
			t.Fatal("dormant warnings", warnings, want)
		}
	}
	c := searchConfig(t, nil)
	s := c.Devices[0].SSDP
	s.NT = []string{"ssdp:all"}
	s.NTS = []string{"ssdp:byebye"}
	a := mustAnalyze(t, c)
	if a.State() != Impossible || errorCount(a) != 1 {
		t.Fatal("NT all")
	}
	s.NTS = nil
	a = mustAnalyze(t, c)
	if a.State() != Inert || !a.PassesGate() {
		t.Fatal("half-list default deny")
	}
	s.NT = []string{"upnp:rootdevice"}
	s.NTS = []string{"ssdp:byebye"}
	s.Location = nil
	a = mustAnalyze(t, c)
	if !a.PassesGate() {
		t.Fatal("byebye without location")
	}
}
func TestOwnershipPrivacyAndConcurrency(t *testing.T) {
	c := example(t)
	a := mustAnalyze(t, c)
	before := copyAssessment(a)
	caps := a.Capabilities()
	issues := a.Issues()
	eps := a.Endpoints(0)
	if len(caps[0].Cases) == 0 {
		t.Fatal("vacuous ownership")
	}
	caps[0].Cases[0] = RevisionCase(255)
	caps[0].Device = 99
	if len(issues) > 0 {
		issues[0].Path = "changed"
	}
	eps[0].LengthDelta = 99
	c.Devices[0].ID = "PRIVATE_DEVICE_VALUE"
	c.Devices[0].SSDP.ST[0] = "PRIVATE_TARGET_VALUE"
	c.Devices[0].SSDP.Location.Hosts[0] = netip.Addr{}
	c.Interfaces.Client.Name = "other"
	c.ClientSources[0] = netip.Prefix{}
	if !reflect.DeepEqual(a, before) || !reflect.DeepEqual(a.Capabilities(), before.Capabilities()) || !a.PassesGate() {
		t.Fatal("ownership")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if !a.PassesGate() || a.State() != Feasible {
					t.Error("concurrent read")
				}
				_ = a.Issues()
				_ = a.Capabilities()
				_ = a.Endpoints(0)
			}
		}()
	}
	wg.Wait()
	bad := searchConfig(t, []string{"PRIVATE_TARGET_VALUE"})
	out := mustAnalyze(t, bad)
	printed := fmt.Sprint(out.Issues())
	if strings.Contains(printed, "PRIVATE") || strings.Contains(printed, "198.51") {
		t.Fatal("raw diagnostics")
	}
	_, e := Analyze(c)
	if e == nil || strings.Contains(e.Error(), "PRIVATE") {
		t.Fatal("raw formal error")
	}
	var visit func(reflect.Type)
	visit = func(typ reflect.Type) {
		switch typ.Kind() {
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				visit(typ.Field(i).Type)
			}
		case reflect.Slice:
			visit(typ.Elem())
		case reflect.String, reflect.Pointer, reflect.Map, reflect.Interface:
			t.Fatal("raw/reference persistent field", typ)
		}
	}
	visit(reflect.TypeOf(a))
}
func TestInternalErrors(t *testing.T) {
	c := example(t)
	for _, build := range []witnessBuilder{func(Kind, Subtype, RevisionCase, string, string, ssdp.Profile) (rowRecord, error) {
		return rowRecord{}, errors.New("PRIVATE_INTERNAL")
	}, func(Kind, Subtype, RevisionCase, string, string, ssdp.Profile) (rowRecord, error) {
		return rowRecord{}, nil
	}, func(k Kind, s Subtype, r RevisionCase, t, u string, p ssdp.Profile) (rowRecord, error) {
		v, e := buildWitness(k, s, r, t, u, p)
		v.b = 0
		return v, e
	}} {
		a, e := analyze(c, build)
		if e != (Error{Internal, "$"}) || !reflect.DeepEqual(a, Assessment{}) {
			t.Fatal("partial internal error", e)
		}
	}
	if _, e := buildWitness(Search, 0, Unspecified, "bad", "", ssdp.Strict); e == nil {
		t.Fatal("unexpected witness accepted")
	}
	if _, e := checkWitness(ssdp.Message{}, ssdp.Strict); e == nil {
		t.Fatal("bad proof frame")
	}
}
