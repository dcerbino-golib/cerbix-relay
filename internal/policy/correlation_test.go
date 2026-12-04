package policy

import (
	"bytes"
	"fmt"
	"net/netip"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
)

func proof(t testing.TB, p Plan, c Candidate) CorrelationProof {
	t.Helper()
	q, err := p.ProveCorrelation(c)
	if err != nil || !p.OwnsProof(q) {
		t.Fatal("authentic candidate lost", err)
	}
	return q
}

func TestCorrelationParameters(t *testing.T) {
	if v, err := (Plan{}).CorrelationParameters(); err == nil || v != (CorrelationParameters{}) {
		t.Fatal("zero Plan parameters")
	}
	c := fixture(t)
	p := compile(t, c)
	l := c.Limits
	want := CorrelationParameters{c.SSDP.PendingTTL, c.SSDP.MXMaxSeconds,
		l.SSDPDatagramBytes, l.SSDPMessages, l.SSDPHeaders, l.SSDPLineBytes,
		len(c.Devices), l.PendingTotal, l.PendingPerClient, l.ResponsePacketsPerRequest, l.ResponseBytesPerRequest, l.SSDPQueue}
	got, err := p.CorrelationParameters()
	if err != nil || got != want {
		t.Fatal("parameters differ from owned config", err)
	}
	c.Limits.PendingTotal = 1
	c.SSDP.PendingTTL = 0
	c.Devices = nil
	got.PendingTotal = 0
	again, _ := p.CorrelationParameters()
	if again != want {
		t.Fatal("parameters alias caller or accessor")
	}
	inert, err := config.Decode(strings.NewReader(`{"schema_version":1}`))
	if err != nil {
		t.Fatal(err)
	}
	ip := compile(t, inert)
	params, err := ip.CorrelationParameters()
	if err != nil || params.Devices != 0 || ip.OwnsProof(CorrelationProof{}) {
		t.Fatal("inert gained authority", err)
	}
}

func TestCorrelationReferenceDomainAndZero(t *testing.T) {
	c := fixture(t)
	p, other := compile(t, c), compile(t, c)
	searchC := eligible(t, p, c, SearchIngress, search(root))[0]
	q := proof(t, p, searchC)
	if q.Device() != searchC.Device() || q.Ingress() != searchC.Ingress() || q.MessageIndex() != 0 || q.TargetRaw() != root {
		t.Fatal("proof provenance mismatch")
	}
	if mx, ok := q.MXSeconds(); !ok || mx != 2 {
		t.Fatal("Search MX lost")
	}
	if (Plan{}).OwnsProof(q) || other.OwnsProof(q) || !(p == Plan{q.origin.owner}) {
		t.Fatal("Plan domain mismatch")
	}
	for _, candidate := range []Candidate{{}, eligible(t, other, c, SearchIngress, search(root))[0], eligible(t, p, c, NotifyIngress, notify("ssdp:byebye"))[0]} {
		if v, err := p.ProveCorrelation(candidate); err == nil || v != (CorrelationProof{}) {
			t.Fatal("invalid candidate proved")
		}
	}
	if v, err := (Plan{}).ProveCorrelation(searchC); err == nil || v != (CorrelationProof{}) {
		t.Fatal("zero Plan proved")
	}
	z := CorrelationProof{}
	if p.OwnsProof(z) || z.Device() != (DeviceRef{}) || z.IngressRef() != (IngressRef{}) || z.Ingress() != (Metadata{}) || z.MessageIndex() != -1 || z.TargetRaw() != "" {
		t.Fatal("zero proof accessor")
	}
	if mx, ok := z.MXSeconds(); mx != 0 || ok {
		t.Fatal("zero MX")
	}
	for _, ref := range []IngressRef{{}, q.IngressRef()} {
		if e, err := p.ReevaluateResponse(ref); err == nil || e.source != nil {
			t.Fatal("zero/Search reference restored a response")
		}
	}
	if e, err := (Plan{}).ReevaluateResponse(IngressRef{}); err == nil || e.source != nil {
		t.Fatal("zero Plan restored response")
	}
	// Accessors return values; mutating those copies cannot change the proof.
	m := q.Ingress()
	m.Source = netip.MustParseAddrPort("192.0.2.99:50001")
	m.Interface = "changed"
	if q.Ingress() != searchC.Ingress() {
		t.Fatal("metadata accessor aliases")
	}
}

func sharedSearchConfig(t testing.TB, n int) config.Config {
	t.Helper()
	c := fixture(t)
	base := c.Devices[0]
	c.Devices = nil
	for i := 0; i < n; i++ {
		d := base
		d.ID = fmt.Sprintf("synthetic%d", i)
		d.Address = netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", 10+i))
		d.WoL = nil
		s := *base.SSDP
		r := *s.Location
		r.Hosts = []netip.Addr{d.Address}
		s.Location = &r
		d.SSDP = &s
		c.Devices = append(c.Devices, d)
	}
	return c
}

func TestCorrelationSharedSearchAndMatcher(t *testing.T) {
	c := sharedSearchConfig(t, 8)
	p := compile(t, c)
	other := compile(t, c)
	for _, target := range []string{root, typeA, "ssdp:all"} {
		cs := eligible(t, p, c, SearchIngress, search(target))
		if len(cs) != 8 {
			t.Fatal("multi-device search lost")
		}
		first := proof(t, p, cs[0])
		for i, candidate := range cs {
			q := proof(t, p, candidate)
			if q.IngressRef() != first.IngressRef() || q.Device() != p.Devices()[i] || q.TargetRaw() != target || q.origin.raw != nil {
				t.Fatal("Search origin/device/selector mismatch")
			}
			// The TargetRaw backing string comes from Plan, not a semantic snapshot.
			if unsafe.StringData(q.TargetRaw()) != unsafe.StringData(p.state.cfg.Devices[i].SSDP.ST[q.selector]) {
				t.Fatal("target not represented by configured selector")
			}
			for j, device := range c.Devices {
				for _, rt := range []string{root, typeA} {
					wire := response(rt, device.Address.String())
					m := meta(c, QueryIngress, len(wire))
					m.Source = netip.AddrPortFrom(device.Address, 54321)
					e, err := p.EvaluateSSDP(m, wire)
					if err != nil || len(e.Candidates()) != 1 {
						t.Fatal("unreachable positive response fixture", err)
					}
					r := e.Candidates()[0]
					want := i == j && (target == "ssdp:all" || target == rt)
					if p.SearchMatchesResponse(candidate, r) != want || p.SearchProofMatchesResponse(q, r) != want {
						t.Fatal("matcher differs from independent device/lexeme oracle")
					}
					if other.SearchProofMatchesResponse(q, r) || p.SearchProofMatchesResponse(proof(t, p, r), r) {
						t.Fatal("foreign Plan or Response-as-Search matched")
					}
				}
			}
			if p.SearchProofMatchesResponse(q, Candidate{}) || p.SearchProofMatchesResponse(q, candidate) {
				t.Fatal("zero or Search-as-Response matched")
			}
		}
	}
	q := proof(t, p, eligible(t, p, c, SearchIngress, search(root))[0])
	again := proof(t, p, eligible(t, p, c, SearchIngress, search(root))[0])
	if q.IngressRef() == again.IngressRef() {
		t.Fatal("distinct identical ingress collapsed")
	}
	foreignResponse := eligible(t, other, c, QueryIngress, response(root, "198.51.100.10"))[0]
	if p.SearchProofMatchesResponse(q, foreignResponse) || p.SearchProofMatchesResponse(CorrelationProof{}, foreignResponse) {
		t.Fatal("foreign response or zero proof matched")
	}
}

func TestCorrelationResponseOwnershipAndReevaluation(t *testing.T) {
	c := fixture(t)
	p := compile(t, c)
	other := compile(t, c)
	// The middle message is syntactically valid but semantically invalid.
	bad := []byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n\r\n")
	wire := bytes.Join([][]byte{response(root, "198.51.100.10"), bad, response(typeA, "198.51.100.10")}, nil)
	wantRaw := bytes.Clone(wire)
	original, err := p.EvaluateSSDP(meta(c, QueryIngress, len(wire)), wire)
	if err != nil {
		t.Fatal(err)
	}
	cs := original.Candidates()
	if len(cs) != 2 || cs[0].MessageIndex() != 0 || cs[1].MessageIndex() != 2 {
		t.Fatal("semantic individual filtering lost")
	}
	qs := []CorrelationProof{proof(t, p, cs[0]), proof(t, p, cs[1])}
	ref := qs[0].IngressRef()
	if qs[1].IngressRef() != ref || qs[0].origin != cs[0].state.batch.origin || qs[1].origin != cs[1].state.batch.origin {
		t.Fatal("raw/origin replicated per message")
	}
	if len(ref.origin.raw) != len(wire) || cap(ref.origin.raw) != len(wire) || &ref.origin.raw[0] == &wire[0] {
		t.Fatal("raw not precisely owned")
	}
	if mx, ok := qs[0].MXSeconds(); mx != 0 || ok {
		t.Fatal("Response acquired MX")
	}
	if e, err := other.ReevaluateResponse(ref); err == nil || e.source != nil {
		t.Fatal("foreign origin restored")
	}
	duplicate := proof(t, p, eligible(t, p, c, QueryIngress, wire)[0])
	if duplicate.IngressRef() == ref {
		t.Fatal("distinct identical Response ingress collapsed")
	}
	clear(wire)
	if !bytes.Equal(ref.origin.raw, wantRaw) {
		t.Fatal("caller changed private raw")
	}
	oldPart, err := p.PrepareSSDP(cs[0])
	if err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 3; round++ {
		e, err := p.ReevaluateResponse(ref)
		if err != nil || len(e.Candidates()) != 2 || !reflect.DeepEqual(e.Issues(), original.Issues()) {
			t.Fatal("reevaluation failed", err)
		}
		if len(e.Issues()) == 0 || e.Issues()[0].MessageIndex != 1 || e.Issues()[0].Code != SemanticDenied {
			t.Fatal("semantic denial no longer at original message index")
		}
		parts := []PreparedMessage{}
		for i, candidate := range e.Candidates() {
			q := proof(t, p, candidate)
			if q != qs[i] || q.IngressRef() != ref || !reflect.DeepEqual(candidate.Semantic().Snapshot(), cs[i].Semantic().Snapshot()) {
				t.Fatal("provenance or semantics changed")
			}
			part, err := p.PrepareSSDP(candidate)
			if err != nil {
				t.Fatal(err)
			}
			parts = append(parts, part)
		}
		dg, err := p.ComposeSSDP(parts)
		if err != nil || dg.Cost().Messages != 2 || !dg.RequiresPending() || dg.Endpoint().Destination.IsValid() {
			t.Fatal("prepared result gained dispatch authority", err)
		}
		out := dg.Payload()
		clear(out)
		clear(e.Candidates())
		clear(e.Issues())
		if !bytes.Equal(ref.origin.raw, wantRaw) {
			t.Fatal("accessor changed raw")
		}
		if _, err := p.ComposeSSDP([]PreparedMessage{oldPart, parts[1]}); err == nil {
			t.Fatal("parsed batch instances mixed despite original origin identity")
		}
	}
	// Any syntactic error still rejects the complete batch with no reference.
	broken := append(bytes.Clone(wantRaw), 'x')
	if e, err := p.EvaluateSSDP(meta(c, QueryIngress, len(broken)), broken); err == nil || e.source != nil {
		t.Fatal("framing ceased to be atomic")
	}
}

func TestCorrelationConcurrentImmutableCopies(t *testing.T) {
	c := fixture(t)
	p := compile(t, c)
	q := proof(t, p, eligible(t, p, c, QueryIngress, response(root, "198.51.100.10"))[0])
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(copyQ CorrelationProof) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				e, err := p.ReevaluateResponse(copyQ.IngressRef())
				if err != nil || len(e.Candidates()) != 1 {
					t.Error("concurrent immutable proof changed")
					return
				}
				got, err := p.ProveCorrelation(e.Candidates()[0])
				if err != nil || got != q {
					t.Error("concurrent proof changed")
					return
				}
				m := copyQ.Ingress()
				m.Interface = "copy"
				params, _ := p.CorrelationParameters()
				params.PendingTotal = 0
			}
		}(q)
	}
	wg.Wait()
}

func TestCorrelationLayoutAndReachability(t *testing.T) {
	if unsafe.Sizeof(CorrelationProof{}) > 32 || unsafe.Sizeof(correlationIngress{}) > 256 {
		t.Fatal("NO-GO: compact correlation allowance exceeded")
	}
	t.Logf("darwin/arm64 when run natively: proof=%d ingressRef=%d origin=%d parameters=%d bytes; raw excluded", unsafe.Sizeof(CorrelationProof{}), unsafe.Sizeof(IngressRef{}), unsafe.Sizeof(correlationIngress{}), unsafe.Sizeof(CorrelationParameters{}))
	// Exhaustively inspect the Go type graph, stopping only at the separately
	// accounted immutable Plan. No complete candidate/header/snapshot may be reachable.
	seen := map[reflect.Type]bool{}
	var visit func(reflect.Type)
	visit = func(typ reflect.Type) {
		if typ == reflect.TypeOf((*plan)(nil)) || seen[typ] {
			return
		}
		seen[typ] = true
		for _, forbidden := range []reflect.Type{reflect.TypeOf(candidate{}), reflect.TypeOf(batch{}), reflect.TypeOf(ssdp.Message{}), reflect.TypeOf(ssdp.SemanticMessage{}), reflect.TypeOf(ssdp.Header{}), reflect.TypeOf(preparedMessage{})} {
			if typ == forbidden {
				t.Fatalf("complete representation reachable: %s", typ)
			}
		}
		switch typ.Kind() {
		case reflect.Pointer, reflect.Array, reflect.Slice:
			visit(typ.Elem())
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				visit(typ.Field(i).Type)
			}
		case reflect.Interface, reflect.Map, reflect.Func, reflect.UnsafePointer:
			t.Fatalf("unbounded or opaque graph edge: %s", typ)
		}
	}
	// Metadata's netip values contain library-internal interned zone handles.
	// IPv4 assertions have no zones and Metadata itself is audited separately.
	seen[reflect.TypeOf(Metadata{})] = true
	visit(reflect.TypeOf(CorrelationProof{}))
	visit(reflect.TypeOf(IngressRef{}))
	c := fixture(t)
	p := compile(t, c)
	small := proof(t, p, eligible(t, p, c, SearchIngress, search(root))[0])
	largeData := extra(search(root), strings.Repeat("X-Synthetic: "+strings.Repeat("a", 980)+"\r\n", 7))
	large := proof(t, p, eligible(t, p, c, SearchIngress, largeData)[0])
	if small.origin.raw != nil || large.origin.raw != nil || cap(small.origin.raw) != 0 || cap(large.origin.raw) != 0 {
		t.Fatal("Search retains raw")
	}
	if small.TargetRaw() != large.TargetRaw() || len(small.Ingress().Interface) != len(large.Ingress().Interface) {
		t.Fatal("header-dependent compact storage")
	}
}

func TestCorrelationRetentionPostGC(t *testing.T) {
	c := sharedSearchConfig(t, 8)
	p := compile(t, c)
	small := search(root)
	large := extra(small, strings.Repeat("X-Synthetic: "+strings.Repeat("a", 980)+"\r\n", 7))
	// Measurements are diagnostic, not flaky heap thresholds. The type graph and
	// nil Search raw assertions above establish the header-independent retention.
	for sample := 0; sample < 3; sample++ {
		for _, data := range [][]byte{small, large} {
			m := meta(c, SearchIngress, len(data))
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			proofs := make([]CorrelationProof, 0, 256*8)
			for i := 0; i < 256; i++ {
				e, err := p.EvaluateSSDP(m, data)
				if err != nil || len(e.Candidates()) != 8 {
					t.Fatal("retention fixture", err)
				}
				for _, candidate := range e.Candidates() {
					proofs = append(proofs, proof(t, p, candidate))
				}
			}
			runtime.GC()
			runtime.ReadMemStats(&after)
			runtime.KeepAlive(proofs)
			runtime.KeepAlive(data)
			runtime.KeepAlive(p)
			t.Logf("sample=%d input=%dB origins=256 proofs=%d HeapAlloc delta=%dB TotalAlloc delta=%dB (GC noise, not RSS)", sample, len(data), len(proofs), int64(after.HeapAlloc)-int64(before.HeapAlloc), after.TotalAlloc-before.TotalAlloc)
		}
	}
}

func TestDedupParametersOwned(t *testing.T) {
	if v, err := (Plan{}).DedupParameters(); err == nil || v != (DedupParameters{}) {
		t.Fatal("zero Plan")
	}
	c := fixture(t)
	p := compile(t, c)
	want := DedupParameters{c.SSDP.Enabled, c.Limits.DedupEntries, c.SSDP.DedupWindow}
	c.SSDP.DedupWindow = 0
	c.Limits.DedupEntries = 1
	got, err := p.DedupParameters()
	if err != nil || got != want {
		t.Fatal(got, err)
	}
	got.Entries = 0
	again, _ := p.DedupParameters()
	if again != want {
		t.Fatal("alias")
	}
	inert, err := config.Decode(strings.NewReader(`{"schema_version":1}`))
	if err != nil {
		t.Fatal(err)
	}
	ip := compile(t, inert)
	v, err := ip.DedupParameters()
	if err != nil || v.SSDPEnabled || v.Entries != 4096 {
		t.Fatal(v, err)
	}
}
