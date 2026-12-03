package policy

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
)

func FuzzCorrelationProof(f *testing.F) {
	c := fixture(f)
	p, other := compile(f, c), compile(f, c)
	f.Add(search(root), uint8(SearchIngress))
	f.Add(search("ssdp:all"), uint8(SearchIngress))
	f.Add(response(root, "198.51.100.10"), uint8(QueryIngress))
	f.Add(notify("ssdp:byebye"), uint8(NotifyIngress))
	f.Add([]byte{}, uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, role uint8) {
		e, err := p.EvaluateSSDP(meta(c, Role(role), len(data)), data)
		if err != nil {
			if e.source != nil {
				t.Fatal("partial syntax result")
			}
			return
		}
		var origin IngressRef
		for i, candidate := range e.Candidates() {
			q, err := p.ProveCorrelation(candidate)
			if candidate.Semantic().Kind() == ssdp.Notify {
				if err == nil || q != (CorrelationProof{}) {
					t.Fatal("Notify proof")
				}
				continue
			}
			if err != nil || !p.OwnsProof(q) || other.OwnsProof(q) || q.Device() != candidate.Device() || q.MessageIndex() != candidate.MessageIndex() || q.Ingress() != candidate.Ingress() {
				t.Fatal("proof provenance")
			}
			if i == 0 {
				origin = q.IngressRef()
			} else if q.IngressRef() != origin {
				t.Fatal("origin replicated")
			}
			target, _ := candidate.Semantic().Target()
			if q.TargetRaw() != target.Raw() {
				t.Fatal("selector changed")
			}
			if v, err := other.ProveCorrelation(candidate); err == nil || v != (CorrelationProof{}) {
				t.Fatal("foreign candidate proved")
			}
			if candidate.Semantic().Kind() == ssdp.Search {
				if q.origin.raw != nil {
					t.Fatal("Search raw retained")
				}
				for _, rt := range []string{root, typeA} {
					r := eligible(t, p, c, QueryIngress, response(rt, "198.51.100.10"))[0]
					want := candidate.Device() == r.Device() && (q.TargetRaw() == "ssdp:all" || q.TargetRaw() == rt)
					if p.SearchMatchesResponse(candidate, r) != want || p.SearchProofMatchesResponse(q, r) != want {
						t.Fatal("matcher drift")
					}
				}
			}
		}
	})
}

func FuzzCorrelationReevaluation(f *testing.F) {
	c := fixture(f)
	p := compile(f, c)
	f.Add(response(root, "198.51.100.10"))
	f.Add(bytes.Join([][]byte{response(root, "198.51.100.10"), response(typeA, "198.51.100.10")}, nil))
	f.Add(bytes.Join([][]byte{response(root, "198.51.100.10"), []byte("HTTP/1.1 200 OK\r\nST: unknown\r\n\r\n")}, nil))
	f.Add([]byte("HTTP/1.1 200 OK\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := p.EvaluateSSDP(meta(c, QueryIngress, len(data)), data)
		if err != nil || len(e.Candidates()) == 0 {
			return
		}
		qs := make([]CorrelationProof, 0, len(e.Candidates()))
		for _, candidate := range e.Candidates() {
			qs = append(qs, proof(t, p, candidate))
		}
		ref := qs[0].IngressRef()
		// Mutate only an owned copy, not the fuzz engine's corpus buffer.
		mutable := bytes.Clone(data)
		em, err := p.EvaluateSSDP(meta(c, QueryIngress, len(mutable)), mutable)
		if err != nil {
			t.Fatal(err)
		}
		qm := proof(t, p, em.Candidates()[0])
		clear(mutable)
		if !bytes.Equal(qm.origin.raw, data) || qm.IngressRef() == ref {
			t.Fatal("raw alias or provenance collapse")
		}
		r, err := p.ReevaluateResponse(ref)
		if err != nil || len(r.Candidates()) != len(qs) || !reflect.DeepEqual(r.Issues(), e.Issues()) {
			t.Fatal("reevaluation changed selection")
		}
		for i, candidate := range r.Candidates() {
			if proof(t, p, candidate) != qs[i] || !reflect.DeepEqual(candidate.Semantic().Snapshot(), e.Candidates()[i].Semantic().Snapshot()) {
				t.Fatal("reevaluation changed origin/index/snapshot")
			}
			before, err := p.PrepareSSDP(e.Candidates()[i])
			if err != nil {
				t.Fatal(err)
			}
			after, err := p.PrepareSSDP(candidate)
			if err != nil || !bytes.Equal(before.Payload(), after.Payload()) {
				t.Fatal("egress changed on reevaluation")
			}
		}
	})
}
