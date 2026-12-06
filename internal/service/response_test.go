package service

import (
	"bytes"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
)

func responseWire(t testing.TB, target string, n int) []byte {
	t.Helper()
	b := "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nST: " + target + "\r\nUSN: uuid:00112233-4455-6677-8899-aabbccddeeff::" + target + "\r\nLOCATION: http://198.51.100.10/desc\r\nSERVER: os/1 UPnP/1.0 app/1\r\nEXT:\r\n\r\n"
	if n > 0 {
		if len(b) > n {
			t.Fatal("fixture too short", len(b), n)
		}
		b = strings.Replace(b, "/desc", "/desc"+strings.Repeat("a", n-len(b)), 1)
	}
	return []byte(b)
}
func queryMeta(c config.Config, n int) policy.Metadata {
	return policy.Metadata{Route: policy.DeviceToClient, Role: policy.QueryIngress, Side: policy.DeviceSide, Interface: c.Interfaces.Device.Name, Source: netip.MustParseAddrPort("198.51.100.10:54321"), Destination: netip.AddrPortFrom(c.Interfaces.Device.Address, c.SSDP.QueryPort), DatagramBytes: n, Truncation: policy.Complete, Origin: policy.NonLocal}
}
func observe(t testing.TB, e Engine, c config.Config, now Tick, raw []byte) ResponseAdmission {
	t.Helper()
	a, err := e.ObserveResponse(now, queryMeta(c, len(raw)), raw)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func activate(t testing.TB, e Engine, now Tick, a Admission) SearchAttempt {
	t.Helper()
	at := seal(t, e, now, a.Searches[0])
	if err := e.ObserveOutcome(now, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := e.ReturnTX(now, at.ID()); err != nil {
		t.Fatal(err)
	}
	return at
}
func responseDrain(t testing.TB, e Engine, now Tick) Progress {
	t.Helper()
	limit := 200000
	for i := 0; i < limit; i++ {
		v, err := e.Advance(now)
		if err != nil || v.Steps > 32 {
			t.Fatal("quantum", v, err)
		}
		if !v.Runnable {
			return v
		}
	}
	t.Fatal("response cleanup did not terminate")
	return Progress{}
}

var physicalRoom = policy.Cost{Datagrams: 1, Messages: 8, Bytes: 8192}

func nextDelivery(t testing.TB, e Engine, now Tick) DeliveryCandidate {
	t.Helper()
	d, err := e.NextDelivery(now, physicalRoom)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
func spend(t testing.TB, e Engine, now Tick, d DeliveryCandidate) {
	t.Helper()
	if err := e.CommitDelivery(now, d); err != nil {
		t.Fatal(err)
	}
	if err := e.ResolveDelivery(now, d, DeliveryAttempted); err != nil {
		t.Fatal(err)
	}
}

// Independent renderer: exact known whitelist names, preserving original order
// and values. It never uses the serializer or snapshot as the expected output.
func expectedResponse(b []byte) []byte {
	out := bytes.Clone(b)
	for _, name := range []string{"CACHE-CONTROL", "ST", "USN", "LOCATION", "SERVER", "EXT"} {
		out = bytes.ReplaceAll(out, []byte("\r\n"+name+":"), []byte("\r\n"+strings.ToLower(name)+":"))
	}
	return out
}
func TestResponseCausalBoundaryAndOwnership(t *testing.T) {
	c, pl, e := fixture(t, 1, 8, 8, 8)
	raw := responseWire(t, root, 300)
	if _, err := e.ObserveResponse(0, queryMeta(c, len(raw)), raw); err == nil {
		t.Fatal("without pending")
	}
	a := admit(t, e, c, 0, 45000, root)
	if _, err := e.ObserveResponse(0, queryMeta(c, len(raw)), raw); err == nil {
		t.Fatal("Reserved authority")
	}
	at := seal(t, e, 0, a.Searches[0])
	ingress := observe(t, e, c, 0, raw)
	if !ingress.Held || ingress.Queued {
		t.Fatal(ingress)
	}
	clear(raw)
	if _, err := e.NextDelivery(0, physicalRoom); err == nil {
		t.Fatal("Dispatched delivery")
	}
	_ = e.ObserveOutcome(0, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	_ = e.ReturnTX(0, at.ID())
	responseDrain(t, e, 0)
	d := nextDelivery(t, e, 0)
	want := expectedResponse(responseWire(t, root, 300))
	if !bytes.Equal(d.Payload(), want) || d.Cost().Bytes != 300 || d.Endpoint().Destination.Port() != 45000 {
		t.Fatal("owned ordered output")
	}
	if d.Origin() != e.state.responses.batches[ingress.ID.key.slot].origin {
		t.Fatal("origin replaced")
	}
	e1, err := pl.ReevaluateResponse(d.Origin())
	if err != nil {
		t.Fatal(err)
	}
	e2, err := pl.ReevaluateResponse(d.Origin())
	if err != nil || e1.Candidates()[0].Ingress() != e2.Candidates()[0].Ingress() {
		t.Fatal("reevaluation")
	}
	copy := d.Payload()
	clear(copy)
	if !bytes.Equal(d.Payload(), want) {
		t.Fatal("accessor alias")
	}
	spend(t, e, 0, d)
	if err := e.ResolveDelivery(0, d, DeliveryAttempted); err != nil {
		t.Fatal("duplicate", err)
	}
	if d.Payload() != nil {
		t.Fatal("resolved handle wire")
	}
	responseDrain(t, e, 0)
	if z := e.ResponseStatistics(); z.Origins != 0 || z.Holds != 0 || z.Jobs != 0 || z.WireBytes != 0 || z.Reserved != (policy.Cost{}) || z.Consumed.Bytes != 300 {
		t.Fatal(z)
	}
	r, spent, ok := e.SubscriberResponseAccounting(a.Subscriber)
	if !ok || r.Bytes != 0 || spent.Bytes != 300 || spent.Messages != 1 {
		t.Fatal(r, spent, ok)
	}
}
func TestResponseHoldTerminalAndExpiry(t *testing.T) {
	for _, kind := range []Outcome{FailedSend, NotSent, Indeterminate} {
		t.Run(fmt.Sprint(kind), func(t *testing.T) {
			c, _, e := fixture(t, 1, 4, 4, 2)
			a := admit(t, e, c, 0, 45000, root)
			at := seal(t, e, 0, a.Searches[0])
			observe(t, e, c, 0, responseWire(t, root, 300))
			o := SendOutcome{Kind: kind}
			if kind == FailedSend {
				o.AttemptKnown = true
			}
			_ = e.ObserveOutcome(0, at.ID(), o)
			_ = e.ReturnTX(0, at.ID())
			responseDrain(t, e, 0)
			if _, err := e.NextDelivery(0, physicalRoom); err == nil || e.ResponseStatistics().Origins != 0 {
				t.Fatal("failed hold retained")
			}
		})
	}
	for _, cancel := range []bool{false, true} {
		c, _, e := fixture(t, 1, 4, 4, 2)
		a := admit(t, e, c, 0, 45000, root)
		at := seal(t, e, 0, a.Searches[0])
		observe(t, e, c, 0, responseWire(t, root, 300))
		now := Tick(c.SSDP.PendingTTL)
		if cancel {
			now = 1
			_ = e.Cancel(now, a.Subscriber)
		}
		_ = e.ObserveOutcome(now, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
		_ = e.ReturnTX(now, at.ID())
		responseDrain(t, e, now)
		if _, err := e.NextDelivery(now, physicalRoom); err == nil || e.ResponseStatistics().Origins != 0 {
			t.Fatal("expired/cancelled hold delivered")
		}
	}
}
func TestResponseSnapshotNoRetroactiveMembership(t *testing.T) {
	c, _, e := fixture(t, 1, 8, 8, 8)
	a := admit(t, e, c, 0, 45000, root)
	at := seal(t, e, 0, a.Searches[0])
	observe(t, e, c, 0, responseWire(t, root, 300))
	later := admit(t, e, c, 0, 45001, root)
	activate(t, e, 0, later)
	_ = e.ObserveOutcome(0, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	_ = e.ReturnTX(0, at.ID())
	responseDrain(t, e, 0)
	d := nextDelivery(t, e, 0)
	if d.Endpoint().Destination.Port() != 45000 {
		t.Fatal("retroactive subscriber")
	}
	_ = e.ResolveDelivery(0, d, DeliveryNotSent)
	responseDrain(t, e, 0)
	if _, err := e.NextDelivery(0, physicalRoom); err == nil {
		t.Fatal("second subscriber retroactive")
	}
}
func TestResponseFanoutAndSharedEndpoint(t *testing.T) {
	c, _, e := fixture(t, 2, 8, 8, 8)
	// Different device eligibility, same physical Search. Only device0 response
	// can use the original device0 membership of these subscribers.
	a := admit(t, e, c, 0, 45002, root)
	admit(t, e, c, 0, 45001, root)
	activate(t, e, 0, a)
	raw := responseWire(t, root, 300)
	observe(t, e, c, 0, raw)
	for _, port := range []uint16{45001, 45002} {
		d := nextDelivery(t, e, 0)
		if d.Endpoint().Destination.Port() != port {
			t.Fatal("endpoint order")
		}
		_ = e.ResolveDelivery(0, d, DeliveryNotSent)
	}
	responseDrain(t, e, 0)
	if _, err := e.NextDelivery(0, physicalRoom); err == nil {
		t.Fatal("duplicate endpoint")
	}
	// One Active and one in-flight request on the SAME endpoint: immediate Active
	// closes the endpoint decision, even if a later Accepted arrives.
	c, _, e = fixture(t, 1, 8, 8, 8)
	a = admit(t, e, c, 0, 45000, root)
	activate(t, e, 0, a)
	b := admit(t, e, c, 0, 45000, root)
	at := seal(t, e, 0, b.Searches[0])
	observe(t, e, c, 0, raw)
	d := nextDelivery(t, e, 0)
	_ = e.ResolveDelivery(0, d, DeliveryNotSent)
	_ = e.ObserveOutcome(0, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	_ = e.ReturnTX(0, at.ID())
	responseDrain(t, e, 0)
	if _, err := e.NextDelivery(0, physicalRoom); err == nil {
		t.Fatal("second decision after delayed Accepted")
	}
}
func newByteLimit(t testing.TB, limit int) (config.Config, Engine) {
	c, _, _ := fixture(t, 1, 8, 8, 8)
	c.Limits.ResponseBytesPerRequest = limit
	if limit < c.Limits.SSDPDatagramBytes {
		c.Limits.SSDPDatagramBytes = limit
		c.Limits.SSDPLineBytes = min(c.Limits.SSDPLineBytes, limit)
	}
	p, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	return c, e
}

// prepay uses authentic earlier responses; residual budgets are not injected
// into private fields. Eight messages keep both datagram and line limits valid.
func prepay(t testing.TB, e Engine, c config.Config, target string, n int) {
	t.Helper()
	var raw []byte
	for i := 0; i < 8; i++ {
		size := n / 8
		if i == 0 {
			size += n % 8
		}
		raw = append(raw, responseWire(t, target, size)...)
	}
	observe(t, e, c, 0, raw)
	d := nextDelivery(t, e, 0)
	if d.Cost().Bytes != n {
		t.Fatal("prepay fixture")
	}
	spend(t, e, 0, d)
	responseDrain(t, e, 0)
}
func TestResponseRelevantCostsE1E2E3(t *testing.T) {
	batch := append(append(responseWire(t, root, 300), responseWire(t, other, 360)...), responseWire(t, other, 420)...)
	if len(batch) != 1080 {
		t.Fatal("fixture size")
	}
	for _, tc := range []struct {
		name                                         string
		aresid, bresid, physical, want, awant, bwant int
	}{{"E1", 1000, 1000, 8192, 780, 0, 780}, {"E2", 1100, 800, 8192, 1080, 1080, 780}, {"E3", 1100, 800, 1079, 0, 0, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			c, e := newByteLimit(t, 8192)
			b := admit(t, e, c, 0, 45000, other)
			activate(t, e, 0, b)
			bp := 8192 - tc.bresid
			prepay(t, e, c, other, bp)
			a := admit(t, e, c, 0, 45000, "ssdp:all")
			activate(t, e, 0, a)
			ap := 8192 - tc.aresid
			prepay(t, e, c, root, ap)
			observe(t, e, c, 0, batch)
			before := e.ResponseStatistics()
			d, err := e.NextDelivery(0, policy.Cost{Datagrams: 1, Messages: 8, Bytes: tc.physical})
			ar, as, _ := e.SubscriberResponseAccounting(a.Subscriber)
			br, bs, _ := e.SubscriberResponseAccounting(b.Subscriber)
			if ar.Bytes != tc.awant || br.Bytes != tc.bwant || as.Bytes != ap || bs.Bytes != bp {
				t.Fatal("logical costs", ar, br, as, bs)
			}
			am, bm, apacket, bpacket := 0, 0, 0, 0
			if tc.awant > 0 {
				am = 3
				apacket = 1
			}
			if tc.bwant > 0 {
				bm = 2
				bpacket = 1
			}
			if ar.Messages != am || br.Messages != bm || ar.Datagrams != apacket || br.Datagrams != bpacket {
				t.Fatal("independent logical packet/message costs", ar, br)
			}

			if tc.want == 0 {
				if err == nil || e.ResponseStatistics().Reserved != before.Reserved {
					t.Fatal("non-atomic physical failure")
				}
				if _, err := e.NextDelivery(0, physicalRoom); err == nil {
					t.Fatal("terminal deny reopened")
				}
				return
			}
			if err != nil || len(d.Payload()) != tc.want || d.Cost().Bytes != tc.want {
				t.Fatal("physical cost", d.Cost(), err)
			}
			physicalMessages := 3
			if tc.want == 780 {
				physicalMessages = 2
			}
			if d.Cost().Datagrams != 1 || d.Cost().Messages != physicalMessages {
				t.Fatal("independent physical packet/message cost", d.Cost())
			}

			want := expectedResponse(batch)
			if tc.name == "E1" {
				want = expectedResponse(batch[300:])
			}
			if !bytes.Equal(d.Payload(), want) {
				t.Fatal("subset/original order")
			}
			spend(t, e, 0, d)
			_, as, _ = e.SubscriberResponseAccounting(a.Subscriber)
			_, bs, _ = e.SubscriberResponseAccounting(b.Subscriber)
			if as.Bytes != tc.awant+ap || bs.Bytes != tc.bwant+bp {
				t.Fatal("consume once")
			}
			if tc.name == "E2" && as.Bytes+bs.Bytes-ap-bp != 1860 {
				t.Fatal("logical physical conflated")
			}
		})
	}
}
func TestResponseIndividualFilteringAndReferences(t *testing.T) {
	c, p, e := fixture(t, 1, 8, 8, 8)
	a := admit(t, e, c, 0, 45000, "ssdp:all")
	activate(t, e, 0, a)
	valid := responseWire(t, root, 300)
	bad := bytes.Replace(responseWire(t, other, 360), []byte("max-age=1800"), []byte("max-age=nope"), 1)
	raw := append(append(bytes.Clone(valid), bad...), responseWire(t, other, 420)...)
	observe(t, e, c, 0, raw)
	d := nextDelivery(t, e, 0)
	if !bytes.Equal(d.Payload(), append(expectedResponse(valid), expectedResponse(responseWire(t, other, 420))...)) {
		t.Fatal("denied index resurrected")
	}
	otherOwner, _ := New(p)
	if err := otherOwner.CommitDelivery(0, d); err == nil {
		t.Fatal("foreign ticket")
	}
	if err := e.CommitDelivery(0, DeliveryCandidate{}); err == nil {
		t.Fatal("zero ticket")
	}
	_ = e.ResolveDelivery(0, d, DeliveryNotSent)
	responseDrain(t, e, 0)
	// Framing cannot be partially admitted, even with eligible first message.
	before := e.ResponseStatistics()
	broken := append(bytes.Clone(valid), 'x')
	if _, err := e.ObserveResponse(0, queryMeta(c, len(broken)), broken); err == nil || e.ResponseStatistics() != before {
		t.Fatal("atomic framing")
	}
	unknown := queryMeta(c, len(valid))
	unknown.Source = netip.MustParseAddrPort("198.51.100.99:45678")
	if _, err := e.ObserveResponse(0, unknown, valid); err == nil {
		t.Fatal("unknown device")
	}
	observe(t, e, c, 0, valid)
	fresh := nextDelivery(t, e, 0)
	z := e.ResponseStatistics()
	_ = e.ResolveDelivery(0, d, DeliveryUncertain)
	if d.Payload() != nil || fresh.key == d.key || e.ResponseStatistics() != z {
		t.Fatal("stale ticket ABA")
	}
}
func TestResponseTicketInvalidationAndFault(t *testing.T) {
	for _, afterCommit := range []bool{false, true} {
		c, _, e := fixture(t, 1, 8, 8, 8)
		a := admit(t, e, c, 0, 45000, root)
		at := activate(t, e, 0, a)
		observe(t, e, c, 0, responseWire(t, root, 300))
		d := nextDelivery(t, e, 0)
		if afterCommit {
			if err := e.CommitDelivery(0, d); err != nil {
				t.Fatal(err)
			}
		}
		// Contradict a resident Search outcome: global irreversible fault.
		if err := e.ObserveOutcome(0, at.ID(), SendOutcome{Kind: NotSent}); err == nil {
			t.Fatal("fault not latched")
		}
		if _, err := e.NextDelivery(0, physicalRoom); err == nil {
			t.Fatal("fault Next")
		}
		if _, err := e.ObserveResponse(0, queryMeta(c, 300), responseWire(t, root, 300)); err == nil {
			t.Fatal("fault admission")
		}
		if err := e.CommitDelivery(0, d); err == nil {
			t.Fatal("fault commit")
		}
		v := responseDrain(t, e, 0)
		if afterCommit {
			if !v.BlockedTX || d.Payload() == nil || e.ResponseStatistics().Borrowed != 1 {
				t.Fatal("premature release")
			}
			_ = e.ResolveDelivery(0, d, DeliveryUncertain)
			responseDrain(t, e, 0)
		} else {
			if d.Payload() != nil {
				t.Fatal("unattempted authority retained")
			}
		}
		if z := e.ResponseStatistics(); z.Origins != 0 || z.WireBytes != 0 || z.Reserved.Bytes != 0 {
			t.Fatal(z)
		}
	}
	// Ordinary cancel and exclusive deadline both invalidate prepared tickets.
	for _, expired := range []bool{false, true} {
		c, _, e := fixture(t, 1, 4, 4, 4)
		a := admit(t, e, c, 0, 45000, root)
		activate(t, e, 0, a)
		observe(t, e, c, 0, responseWire(t, root, 300))
		d := nextDelivery(t, e, 0)
		now := Tick(c.SSDP.PendingTTL)
		if !expired {
			now = 1
			_ = e.Cancel(now, a.Subscriber)
		} else {
			_, _ = e.Advance(now)
		}
		if err := e.CommitDelivery(now, d); err == nil {
			t.Fatal("invalid ticket commit")
		}
		responseDrain(t, e, now)
		if e.ResponseStatistics().Reserved.Bytes != 0 {
			t.Fatal("refund once")
		}
	}
}
func TestResponseStructuralLimitsAndLayout(t *testing.T) {
	for _, bytesLimit := range []int{600, 65536} {
		c, e := newByteLimit(t, bytesLimit)
		a := admit(t, e, c, 0, 45000, root)
		at := seal(t, e, 0, a.Searches[0])
		accepted := 0
		for i := 0; i < 9; i++ {
			_, err := e.ObserveResponse(0, queryMeta(c, 300), responseWire(t, root, 300))
			if err == nil {
				accepted++
			}
		}
		want := 8
		if bytesLimit == 600 {
			want = 2
		}
		if accepted != want {
			t.Fatal("H/hW/hD/bW", accepted, want)
		}
		_ = e.Teardown(0, at.ID())
		responseDrain(t, e, 0)
		if e.ResponseStatistics().Origins != 0 {
			t.Fatal("hold leak")
		}
	}
	for _, x := range []struct {
		name        string
		size, limit uintptr
	}{{"association+link", unsafe.Sizeof(responseAssociation{}) + unsafe.Sizeof(holdLink{}), 64}, {"endpoint", unsafe.Sizeof(responseEndpoint{}), 64}, {"cursor", unsafe.Sizeof(responseBatch{}), 256}, {"delivery", unsafe.Sizeof(delivery{}), 1024}, {"subscriber", unsafe.Sizeof(subscriber{}), 256}, {"physical", unsafe.Sizeof(physical{}), 256}} {
		t.Log(x.name, x.size, "allowance", x.limit)
		if x.size > x.limit {
			t.Fatal("NO-GO allowance", x)
		}
	}
	c, _, e := fixture(t, 1, 4, 4, 1)
	a := admit(t, e, c, 0, 45000, root)
	at := seal(t, e, 0, a.Searches[0])
	observe(t, e, c, 0, responseWire(t, root, 300))
	if e.Statistics().Work != 1 || e.ResponseStatistics().Jobs != 0 {
		t.Fatal("Q duplicated")
	}
	_ = e.ObserveOutcome(0, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	responseDrain(t, e, 0)
	if e.ResponseStatistics().Jobs != 0 {
		t.Fatal("borrowed Q released")
	}
	_ = e.ReturnTX(0, at.ID())
	responseDrain(t, e, 0)
	d := nextDelivery(t, e, 0)
	if e.Statistics().Work != 1 {
		t.Fatal("Q not transferred")
	}
	_ = e.ResolveDelivery(0, d, DeliveryNotSent)
	responseDrain(t, e, 0)
	// Inspect the resident type graph, with Plan/proofs/origins already audited C.1.
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(t0 reflect.Type) {
		if seen[t0] || t0 == reflect.TypeOf(policy.Plan{}) || t0 == reflect.TypeOf(policy.CorrelationProof{}) || t0 == reflect.TypeOf(policy.IngressRef{}) {
			return
		}
		seen[t0] = true
		if t0 == reflect.TypeOf(policy.Candidate{}) || t0 == reflect.TypeOf(policy.PreparedMessage{}) {
			t.Fatal("full candidate retained")
		}
		if t0.Kind() == reflect.Struct {
			for i := 0; i < t0.NumField(); i++ {
				walk(t0.Field(i).Type)
			}
		}
		if t0.Kind() == reflect.Pointer || t0.Kind() == reflect.Slice {
			walk(t0.Elem())
		}
	}
	walk(reflect.TypeOf(pending{}))
}
func TestResponseZeroAndTime(t *testing.T) {
	var z Engine
	if _, err := z.ObserveResponse(0, policy.Metadata{}, nil); err == nil {
		t.Fatal("zero")
	}
	if _, err := z.NextDelivery(0, physicalRoom); err == nil {
		t.Fatal("zero next")
	}
	if (DeliveryCandidate{}).Payload() != nil || (DeliveryCandidate{}).Origin() != (policy.IngressRef{}) {
		t.Fatal("zero accessor")
	}
	c, _, e := fixture(t, 1, 4, 4, 4)
	a := admit(t, e, c, 0, 45000, root)
	activate(t, e, 0, a)
	observe(t, e, c, Tick(time.Second), responseWire(t, root, 300))
	if _, err := e.NextDelivery(0, physicalRoom); err == nil {
		t.Fatal("regression")
	}
}

func TestResponseIndependentHoldCapsAndResidentR(t *testing.T) {
	// R reaches H+Q using accepted-but-not-yet-cleaned holds, then Active jobs.
	c, _, e := fixture(t, 1, 4, 4, 2)
	a := admit(t, e, c, 0, 45000, root)
	at := seal(t, e, 0, a.Searches[0])
	raw := responseWire(t, root, 300)
	observe(t, e, c, 0, raw)
	observe(t, e, c, 0, raw)
	_ = e.ObserveOutcome(0, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	_ = e.ReturnTX(0, at.ID())
	observe(t, e, c, 0, raw)
	observe(t, e, c, 0, raw)
	if e.ResponseStatistics().Origins != 4 || e.Statistics().Work != 2 {
		t.Fatal("R fixture")
	}
	before := e.ResponseStatistics()
	if _, err := e.ObserveResponse(0, queryMeta(c, len(raw)), raw); err == nil || e.ResponseStatistics() != before {
		t.Fatal("R reservation rollback")
	}
	_ = e.Cancel(0, a.Subscriber)
	responseDrain(t, e, 0)
	if e.ResponseStatistics().Origins != 0 {
		t.Fatal("R leak")
	}
	// Global H before either device/physical's individual hold quota.
	c, _, e = fixture(t, 2, 8, 8, 2)
	a = admit(t, e, c, 0, 45000, root)
	seal(t, e, 0, a.Searches[0])
	b := admit(t, e, c, 0, 45001, other)
	seal(t, e, 0, b.Searches[0])
	observe(t, e, c, 0, raw)
	raw2 := bytes.ReplaceAll(responseWire(t, other, 360), []byte("198.51.100.10"), []byte("198.51.100.11"))
	m2 := queryMeta(c, len(raw2))
	m2.Source = netip.MustParseAddrPort("198.51.100.11:54321")
	if _, err := e.ObserveResponse(0, m2, raw2); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ObserveResponse(0, queryMeta(c, 300), raw); err == nil {
		t.Fatal("global H")
	}
	// hW independent of hD: two devices contribute one hold each to one physical.
	c, _, _ = fixture(t, 2, 8, 8, 8)
	c.Limits.ResponsePacketsPerRequest = 2
	p, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	e, _ = New(p)
	a = admit(t, e, c, 0, 45000, root)
	seal(t, e, 0, a.Searches[0])
	observe(t, e, c, 0, raw)
	rr := bytes.ReplaceAll(raw, []byte("198.51.100.10"), []byte("198.51.100.11"))
	m2 = queryMeta(c, len(rr))
	m2.Source = netip.MustParseAddrPort("198.51.100.11:54321")
	if _, err := e.ObserveResponse(0, m2, rr); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ObserveResponse(0, queryMeta(c, 300), raw); err == nil {
		t.Fatal("hW")
	}
	// hD independent of hW: new physical with no hold, but device already full.
	b = admit(t, e, c, 0, 45001, other)
	seal(t, e, 0, b.Searches[0])
	if _, err := e.ObserveResponse(0, queryMeta(c, 360), responseWire(t, other, 360)); err != nil {
		t.Fatal("device still has one slot", err)
	}
	// The third device0 hold now exceeds hD despite a new target/physical.
	if _, err := e.ObserveResponse(0, queryMeta(c, 360), responseWire(t, other, 360)); err == nil {
		t.Fatal("hD")
	}
}
func TestResponsePacketQuotaAndDisposition(t *testing.T) {
	c, _, _ := fixture(t, 1, 4, 4, 4)
	c.Limits.ResponsePacketsPerRequest = 1
	p, _ := policy.Compile(c)
	e, _ := New(p)
	a := admit(t, e, c, 0, 45000, root)
	activate(t, e, 0, a)
	observe(t, e, c, 0, responseWire(t, root, 300))
	d := nextDelivery(t, e, 0)
	if err := e.ResolveDelivery(0, d, DeliveryAttempted); err == nil {
		t.Fatal("attempt before commit")
	}
	if err := e.CommitDelivery(0, d); err != nil {
		t.Fatal(err)
	}
	if err := e.CommitDelivery(0, d); err == nil {
		t.Fatal("double commit")
	}
	_ = e.ResolveDelivery(0, d, DeliveryNotSent)
	responseDrain(t, e, 0)
	r, spent, _ := e.SubscriberResponseAccounting(a.Subscriber)
	if r.Datagrams != 0 || spent.Datagrams != 0 {
		t.Fatal("NotSent refund", r, spent)
	}
	observe(t, e, c, 0, responseWire(t, root, 300))
	d = nextDelivery(t, e, 0)
	spend(t, e, 0, d)
	responseDrain(t, e, 0)
	observe(t, e, c, 0, responseWire(t, root, 300))
	if _, err := e.NextDelivery(0, physicalRoom); err == nil {
		t.Fatal("Rp exhausted")
	}
	r, spent, _ = e.SubscriberResponseAccounting(a.Subscriber)
	if r.Datagrams != 0 || spent.Datagrams != 1 {
		t.Fatal("packet accounting")
	}
}

func TestResponseMembershipIsolationAndAtomicQ(t *testing.T) {
	c, p, e := fixture(t, 2, 8, 8, 8)
	search := wire(root)
	search = append(bytes.Clone(search[:len(search)-2]), []byte("LOCATION: http://198.51.100.10/desc\r\n\r\n")...)
	a, err := e.AdmitSearch(0, metadata(c, len(search), 45000), search)
	if err != nil {
		t.Fatal(err)
	}
	b := admit(t, e, c, 0, 45001, root)
	if a.Searches[0] != b.Searches[0] {
		t.Fatal("Search coalescing")
	}
	activate(t, e, 0, a)
	raw := bytes.ReplaceAll(responseWire(t, root, 300), []byte("198.51.100.10"), []byte("198.51.100.11"))
	m := queryMeta(c, len(raw))
	m.Source = netip.MustParseAddrPort("198.51.100.11:55000")
	if _, err := e.ObserveResponse(0, m, raw); err != nil {
		t.Fatal(err)
	}
	d := nextDelivery(t, e, 0)
	if d.Endpoint().Destination.Port() != 45001 {
		t.Fatal("authority transferred between device memberships")
	}
	_ = e.ResolveDelivery(0, d, DeliveryNotSent)
	responseDrain(t, e, 0)
	if _, err := e.NextDelivery(0, physicalRoom); err == nil {
		t.Fatal("extra endpoint from unauthorized subscriber")
	}
	foreign, _ := New(p)
	if _, err := foreign.ObserveResponse(0, m, raw); err == nil {
		t.Fatal("Plan equality reconstructed pending")
	}
	// Q full from an Active response job; another Active ingress has no useful hold.
	c, _, e = fixture(t, 1, 4, 4, 1)
	a = admit(t, e, c, 0, 45000, root)
	activate(t, e, 0, a)
	observe(t, e, c, 0, responseWire(t, root, 300))
	before := e.ResponseStatistics()
	if _, err := e.ObserveResponse(0, queryMeta(c, 300), responseWire(t, root, 300)); err == nil || e.ResponseStatistics() != before {
		t.Fatal("Q admission not atomic")
	}
	d = nextDelivery(t, e, 0)
	_ = e.ResolveDelivery(0, d, DeliveryNotSent)
	responseDrain(t, e, 0)
	observe(t, e, c, 0, responseWire(t, root, 300))
	if _, err := e.NextDelivery(0, policy.Cost{}); err == nil {
		t.Fatal("zero physical budget")
	}
	before = e.ResponseStatistics()
	if before.Reserved != (policy.Cost{}) {
		t.Fatal("zero capacity partially reserved")
	}
	if _, err := e.NextDelivery(0, physicalRoom); err == nil {
		t.Fatal("deny was not terminal")
	}
}

// These regressions create authority only through the ordinary ingress and
// lifecycle methods. Expected storage follows admitted origins and Q ownership,
// independently of the cached held/pending projection in production.
func TestResponseHoldHandoffStorage(t *testing.T) {
	for _, q := range []int{1, 2} {
		for _, bound := range []struct{ packets, bytes int }{{1, 8192}, {8, 600}, {8, 8192}} {
			t.Run(fmt.Sprint(q, "/", bound), func(t *testing.T) {
				c, _, _ := fixture(t, 1, 8, 8, q)
				c.Limits.ResponsePacketsPerRequest = bound.packets
				c.Limits.ResponseBytesPerRequest = bound.bytes
				c.Limits.SSDPDatagramBytes = min(c.Limits.SSDPDatagramBytes, bound.bytes)
				c.Limits.SSDPLineBytes = min(c.Limits.SSDPLineBytes, bound.bytes)
				p, err := policy.Compile(c)
				if err != nil {
					t.Fatal(err)
				}
				e, _ := New(p)
				a := admit(t, e, c, 0, 45000, root)
				at := seal(t, e, 0, a.Searches[0])
				var second SearchAttempt
				if q == 2 {
					b := admit(t, e, c, 0, 45001, other)
					second = seal(t, e, 0, b.Searches[0])
				}
				raw := responseWire(t, root, 300)
				observe(t, e, c, 0, raw)
				if err := e.ObserveOutcome(0, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true}); err != nil {
					t.Fatal(err)
				}
				responseDrain(t, e, 0)
				if z := e.ResponseStatistics(); z.Holds != 1 || z.Jobs != 0 {
					t.Fatal("uncredited ready storage uncharged", z)
				}
				// With Q full the first origin remains storage; a new hold may use
				// only the remaining H/hD/hW/bytes allowance, never a hidden queue.
				want := min(q, bound.packets, bound.bytes/300)
				accepted := 1
				target := root
				if q == 2 {
					target = other
				}
				for i := 0; i < 3; i++ {
					raw2 := responseWire(t, target, 300)
					before := e.ResponseStatistics()
					_, err := e.ObserveResponse(0, queryMeta(c, len(raw2)), raw2)
					// Active-only endpoints cannot hold new ingress at full Q.
					if q == 2 && accepted < want {
						if err != nil {
							t.Fatal(err)
						}
						accepted++
					} else if err == nil || e.ResponseStatistics() != before {
						t.Fatal("atomic hold denial", err)
					}
					z := e.ResponseStatistics()
					if z.Holds != accepted || z.Origins-z.Jobs > q {
						t.Fatal("storage conservation", z, accepted)
					}
					verifyResponses(t, e)
				}
				if err := e.ReturnTX(0, at.ID()); err != nil {
					t.Fatal(err)
				}
				responseDrain(t, e, 0)
				z := e.ResponseStatistics()
				if z.Jobs != 1 || z.Holds != accepted-1 || e.Statistics().Work != q {
					t.Fatal("Q handoff", z)
				}
				d := nextDelivery(t, e, 0)
				_ = e.ResolveDelivery(0, d, DeliveryNotSent)
				_ = e.Cancel(0, a.Subscriber)
				if q == 2 {
					_ = e.Teardown(0, second.ID())
				}
				responseDrain(t, e, 0)
				verifyResponses(t, e)
				if z := e.ResponseStatistics(); z.Origins != 0 || z.Holds != 0 || e.Statistics().Work != 0 {
					t.Fatal("charge leak", z)
				}
			})
		}
	}
}

func TestResponseMixedPendingReadyHandoff(t *testing.T) {
	c, _, _ := fixture(t, 1, 8, 8, 2)
	c.Limits.ResponsePacketsPerRequest = 1
	p, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := New(p)
	a := admit(t, e, c, 0, 45000, root)
	aa := seal(t, e, 0, a.Searches[0])
	b := admit(t, e, c, 0, 45001, "ssdp:all")
	bb := seal(t, e, 0, b.Searches[0])
	observe(t, e, c, 0, responseWire(t, root, 300))
	_ = e.ObserveOutcome(0, aa.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	responseDrain(t, e, 0)
	if z := e.ResponseStatistics(); z.Holds != 1 || z.Jobs != 0 {
		t.Fatal("mixed uncredited", z)
	}
	_ = e.ReturnTX(0, aa.ID())
	responseDrain(t, e, 0)
	if z := e.ResponseStatistics(); z.Holds != 1 || z.Jobs != 1 {
		t.Fatal("pending branch charge lost", z)
	}
	verifyResponses(t, e)
	before := e.ResponseStatistics()
	raw := responseWire(t, root, 300)
	if _, err := e.ObserveResponse(0, queryMeta(c, 300), raw); err == nil || e.ResponseStatistics() != before {
		t.Fatal("mixed hD/hW rollback")
	}
	_ = e.ObserveOutcome(0, bb.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	responseDrain(t, e, 0)
	if z := e.ResponseStatistics(); z.Holds != 0 || z.Jobs != 1 {
		t.Fatal("last pending charge", z)
	}
	verifyResponses(t, e)
	_ = e.Teardown(0, bb.ID())
	_ = e.Cancel(0, a.Subscriber)
	_ = e.Cancel(0, b.Subscriber)
	responseDrain(t, e, 0)
	verifyResponses(t, e)
}

func TestResponseWaitingQDrop(t *testing.T) {
	for _, mode := range []string{"cancel", "expiry", "fault"} {
		t.Run(mode, func(t *testing.T) {
			c, _, e := fixture(t, 1, 8, 8, 1)
			a := admit(t, e, c, 0, 45000, root)
			at := seal(t, e, 0, a.Searches[0])
			observe(t, e, c, 0, responseWire(t, root, 300))
			_ = e.ObserveOutcome(0, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
			responseDrain(t, e, 0)
			now := Tick(0)
			switch mode {
			case "cancel":
				_ = e.Cancel(now, a.Subscriber)
			case "expiry":
				now = Tick(c.SSDP.PendingTTL)
			case "fault":
				if err := e.ObserveOutcome(now, at.ID(), SendOutcome{Kind: NotSent}); err == nil {
					t.Fatal("contradiction")
				}
			}
			responseDrain(t, e, now)
			verifyResponses(t, e)
			if z := e.ResponseStatistics(); z.Origins != 0 || z.Holds != 0 || z.Jobs != 0 {
				t.Fatal("terminal storage", z)
			}
			if e.Statistics().Work != 1 {
				t.Fatal("borrowed Search Q released early")
			}
			_ = e.Teardown(now, at.ID())
			responseDrain(t, e, now)
			if e.Statistics().Work != 0 {
				t.Fatal("Q leak")
			}
		})
	}
}

func TestResponsePromotionSlotReuse(t *testing.T) {
	c, _, e := fixture(t, 1, 8, 8, 2)
	a := admit(t, e, c, 0, 45000, root)
	activate(t, e, 0, a)
	observe(t, e, c, 0, responseWire(t, root, 300))
	dummy := nextDelivery(t, e, 0)
	b := admit(t, e, c, 0, 45001, root)
	at := seal(t, e, 0, b.Searches[0])
	observe(t, e, c, 0, responseWire(t, root, 300))
	_ = e.ResolveDelivery(0, dummy, DeliveryNotSent)
	_ = e.Cancel(0, a.Subscriber)
	responseDrain(t, e, 0)
	observe(t, e, c, 0, responseWire(t, root, 360))
	_ = e.ObserveOutcome(0, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	responseDrain(t, e, 0)
	for _, want := range []int{300, 360} {
		d := nextDelivery(t, e, 0)
		if d.Cost().Bytes != want {
			t.Fatal("slot order replaced chronology", d.Cost(), want)
		}
		// An obsolete delivery handle cannot affect a new occupant.
		_ = e.ResolveDelivery(0, dummy, DeliveryNotSent)
		if d.Cost().Bytes != want {
			t.Fatal("obsolete handle changed ticket")
		}
		_ = e.ResolveDelivery(0, d, DeliveryNotSent)
		responseDrain(t, e, 0)
		verifyResponses(t, e)
	}
}

func TestResponsePromotionSkipsUnreadyAndTerminal(t *testing.T) {
	for _, drop := range []string{"unready", "cancel", "expiry"} {
		t.Run(drop, func(t *testing.T) {
			c, _, e := fixture(t, 1, 8, 8, 2)
			a := admit(t, e, c, 0, 45000, root)
			aa := seal(t, e, 0, a.Searches[0])
			observe(t, e, c, 0, responseWire(t, root, 300))
			now := Tick(0)
			if drop == "expiry" {
				now = Tick(time.Second)
			}
			b := admit(t, e, c, now, 45001, other)
			bb := seal(t, e, now, b.Searches[0])
			observe(t, e, c, now, responseWire(t, other, 360))
			_ = e.ObserveOutcome(now, bb.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: now})
			if drop != "unready" {
				_ = e.ObserveOutcome(now, aa.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
			}
			if drop == "cancel" {
				_ = e.Cancel(now, a.Subscriber)
			}
			if drop == "expiry" {
				now = Tick(c.SSDP.PendingTTL)
			}
			_ = e.ReturnTX(now, bb.ID())
			responseDrain(t, e, now)
			d := nextDelivery(t, e, now)
			if d.Cost().Bytes != 360 {
				t.Fatal("older unavailable origin blocked ready", d.Cost())
			}
			verifyResponses(t, e)
		})
	}
}

const freshnessFiller = "urn:example:device:Filler:1"

func freshnessFixture(t testing.TB, p, q int) (config.Config, Engine) {
	t.Helper()
	c, _, _ := fixture(t, 1, p, min(p, 16), q)
	c.Devices[0].SSDP.ST = append(c.Devices[0].SSDP.ST, freshnessFiller)
	pl, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(pl)
	if err != nil {
		t.Fatal(err)
	}
	return c, e
}
func freshnessQuantum(t testing.TB, e Engine, now Tick) Progress {
	t.Helper()
	return freshnessBudget(t, e, now, CleanupQuantum)
}

// freshnessBudget runs at most budget primitives. A budget of one observes
// a targeted row scan between cells even when the associated prefix of the
// row (assocEnd, M3.4-F) is shorter than one quantum.
func freshnessBudget(t testing.TB, e Engine, now Tick, budget int) Progress {
	t.Helper()
	p, err := e.advanceBudget(now, budget)
	if err != nil || p.Steps > budget {
		t.Fatal(p, err)
	}
	verifyResponses(t, e)
	z := e.ResponseStatistics()
	if z.Origins-z.Jobs > min(e.state.params.PendingTotal, e.state.params.SSDPQueue) {
		t.Fatal("uncovered storage", z)
	}
	return p
}

// Both schedules use only public mutations. Chronological expectations come
// from ingress and the observed grant before the later Accepted, not the tree.
func TestResponseFreshnessPublicRebuild(t *testing.T) {
	c, e := freshnessFixture(t, 32, 16)
	a := admit(t, e, c, 0, 45000, root)
	aa := seal(t, e, 0, a.Searches[0])
	b := admit(t, e, c, 0, 45001, other)
	bb := seal(t, e, 0, b.Searches[0])
	for i := 2; i < 16; i++ {
		x := admit(t, e, c, 0, 45000+i, freshnessFiller)
		seal(t, e, 0, x.Searches[0])
	}
	observe(t, e, c, 0, responseWire(t, root, 300))
	observe(t, e, c, 0, responseWire(t, other, 360))
	_ = e.ObserveOutcome(0, bb.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	for i := 0; i < 40; i++ {
		freshnessQuantum(t, e, 0)
	}
	if e.Statistics().Work != 16 || e.ResponseStatistics().Jobs != 0 {
		t.Fatal("grant before causal event")
	}
	_ = e.ObserveOutcome(0, aa.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	_ = e.ReturnTX(0, bb.ID())
	responseDrain(t, e, 0)
	verifyResponses(t, e)
	d := nextDelivery(t, e, 0)
	if d.Cost().Bytes != 300 {
		t.Fatal("stale rebuild minimum", d.Cost())
	}
}
func TestResponseFreshnessPublicRepair(t *testing.T) {
	c, e := freshnessFixture(t, 5, 4)
	a := admit(t, e, c, 0, 45000, root)
	aa := seal(t, e, 0, a.Searches[0])
	b := admit(t, e, c, 0, 45001, other)
	bb := seal(t, e, 0, b.Searches[0])
	for i := 2; i < 4; i++ {
		x := admit(t, e, c, 0, 45000+i, freshnessFiller)
		seal(t, e, 0, x.Searches[0])
	}
	observe(t, e, c, 0, responseWire(t, root, 300))
	observe(t, e, c, 0, responseWire(t, other, 360))
	observe(t, e, c, 0, responseWire(t, other, 420))
	_ = e.ObserveOutcome(0, bb.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	_ = e.ReturnTX(0, bb.ID())
	for i := 0; i < 3; i++ {
		freshnessQuantum(t, e, 0)
	}
	if e.ResponseStatistics().Jobs != 1 {
		t.Fatal("first observed grant missing")
	}
	_ = e.ObserveOutcome(0, aa.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	_ = e.ReturnTX(0, aa.ID())
	responseDrain(t, e, 0)
	verifyResponses(t, e)
	for _, want := range []int{360, 300} {
		d := nextDelivery(t, e, 0)
		if d.Cost().Bytes != want {
			t.Fatal("retroactive or stale grant order", d.Cost(), want)
		}
	}
}

func TestResponseFreshnessContinuousUnrelatedEvents(t *testing.T) {
	c, e := freshnessFixture(t, 32, 16)
	a := admit(t, e, c, 0, 45000, root)
	aa := seal(t, e, 0, a.Searches[0])
	b := admit(t, e, c, 0, 45001, other)
	bb := seal(t, e, 0, b.Searches[0])
	for i := 2; i < 16; i++ {
		x := admit(t, e, c, 0, 45000+i, freshnessFiller)
		seal(t, e, 0, x.Searches[0])
	}
	observe(t, e, c, 0, responseWire(t, root, 300))
	observe(t, e, c, 0, responseWire(t, other, 360))
	_ = e.ObserveOutcome(0, bb.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	for i := 0; i < 40; i++ {
		freshnessQuantum(t, e, 0)
	}
	_ = e.ObserveOutcome(0, aa.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
	_ = e.ReturnTX(0, bb.ID())
	// New younger pending-only origins and repeated public calls cannot restart
	// the old origin's certificate. Tick advances do not reach any deadline.
	for i := 1; i <= 500; i++ {
		now := Tick(i)
		_ = e.ObserveOutcome(now, bb.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
		_ = e.ReturnTX(now, bb.ID())
		raw := responseWire(t, freshnessFiller, 300)
		_, _ = e.ObserveResponse(now, queryMeta(c, len(raw)), raw)
		freshnessQuantum(t, e, now)
		if e.ResponseStatistics().Jobs > 0 {
			d := nextDelivery(t, e, now)
			if d.Cost().Bytes != 300 {
				t.Fatal("younger origin bypassed old snapshot", d.Cost())
			}
			return
		}
	}
	t.Fatal("starved despite Q and continued cleanup")
}

func TestResponseFreshnessDuringTargetedScan(t *testing.T) {
	for _, mode := range []string{"accepted", "expiry", "cancel", "fault"} {
		t.Run(mode, func(t *testing.T) {
			c, e := freshnessFixture(t, 64, 16)
			now := Tick(time.Second)
			roots := make([]Admission, 8)
			attempts := make([]SearchAttempt, 8)
			for i := range roots {
				roots[i] = admit(t, e, c, 0, 45000+i, root)
				attempts[i] = seal(t, e, 0, roots[i].Searches[0])
			}
			b := admit(t, e, c, now, 45008, other)
			bb := seal(t, e, now, b.Searches[0])
			for i := 9; i < 16; i++ {
				x := admit(t, e, c, now, 45000+i, freshnessFiller)
				seal(t, e, now, x.Searches[0])
			}
			observe(t, e, c, now, responseWire(t, root, 300))
			observe(t, e, c, now, responseWire(t, other, 360))
			_ = e.ObserveOutcome(now, bb.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: now})
			for i := 0; i < 500; i++ {
				if e.state.responses.phase == 5 {
					break
				}
				freshnessQuantum(t, e, now)
				if i == 499 {
					t.Fatal("no rebuild")
				}
			}
			_ = e.ObserveOutcome(now, attempts[0].ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
			_ = e.ReturnTX(now, bb.ID())
			for i := 0; i < 500; i++ {
				if e.state.responses.phase == 7 && e.state.responses.cursor > 0 {
					break
				}
				freshnessBudget(t, e, now, 1)
				if i == 499 {
					t.Fatal("no targeted scan")
				}
			}
			switch mode {
			case "accepted":
				for i := 1; i < len(attempts); i++ {
					r := e.state.responses
					phase, cursor, rev := r.phase, r.cursor, r.scanRevision
					_ = e.ObserveOutcome(now, attempts[i].ID(), SendOutcome{Kind: Accepted, AttemptKnown: true})
					freshnessBudget(t, e, now, 1)
					if phase == 7 && r.phase == 7 && r.scanRevision == rev && r.cursor < cursor {
						t.Fatal("event reset running cursor")
					}
				}
			case "expiry":
				now = Tick(c.SSDP.PendingTTL)
			case "cancel":
				for _, a := range roots {
					_ = e.Cancel(now, a.Subscriber)
				}
			case "fault":
				if e.ObserveOutcome(now, bb.ID(), SendOutcome{Kind: NotSent}) == nil {
					t.Fatal("missing fault")
				}
			}
			for i := 0; i < 10000; i++ {
				if !freshnessQuantum(t, e, now).Runnable {
					break
				}
				if i == 9999 {
					t.Fatal("no bounded finish")
				}
			}
			d, err := e.NextDelivery(now, physicalRoom)
			if mode == "fault" {
				if err == nil || !e.Statistics().Faulted {
					t.Fatal("fault allowed work")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := 360
			if mode == "accepted" {
				want = 300
			}
			if d.Cost().Bytes != want {
				t.Fatal("revoked or stale minimum", d.Cost(), want)
			}
		})
	}
}
