package service

import (
	"bytes"
	"fmt"
	"math"
	"net/netip"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
)

const root = "upnp:rootdevice"
const other = "urn:example:device:Player:1"

func fixture(t testing.TB, devices, total, pc, queue int) (config.Config, policy.Plan, Engine) {
	t.Helper()
	data, err := os.ReadFile("../../configs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	c.WoL.Enabled = false
	c.Directions.Notify = ""
	c.Devices = nil
	for i := 0; i < devices; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", 10+i))
		c.Devices = append(c.Devices, config.Device{ID: fmt.Sprintf("synthetic%d", i), Address: ip, SSDP: &config.DeviceSSDP{Profile: config.Strict, ST: []string{root, other, "ssdp:all"}, Location: &config.LocationRule{Hosts: []netip.Addr{ip}, Schemes: []string{"http"}, Ports: []uint16{80}}}})
	}
	c.Limits.PendingTotal, c.Limits.PendingPerClient, c.Limits.SSDPQueue = total, pc, queue
	p, err := policy.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	return c, p, e
}
func wire(target string) []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + target + "\r\n\r\n")
}
func metadata(c config.Config, n, port int) policy.Metadata {
	return policy.Metadata{Route: policy.ClientToDevice, Role: policy.SearchIngress, Side: policy.ClientSide, Interface: c.Interfaces.Client.Name,
		Source: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), uint16(port)), Destination: netip.MustParseAddrPort("239.255.255.250:1900"),
		DatagramBytes: n, Truncation: policy.Complete, Origin: policy.NonLocal}
}
func admit(t testing.TB, e Engine, c config.Config, now Tick, port int, target string) Admission {
	t.Helper()
	raw := wire(target)
	a, err := e.AdmitSearch(now, metadata(c, len(raw), port), raw)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func seal(t testing.TB, e Engine, now Tick, id PhysicalID) SearchAttempt {
	t.Helper()
	a, err := e.SealSearch(now, id)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func drain(t testing.TB, e Engine, now Tick) Progress {
	t.Helper()
	bound := 2*(len(e.state.subs)+len(e.state.phys)+len(e.state.edges))/CleanupQuantum + 2
	for i := 0; i < bound; i++ {
		p, err := e.Advance(now)
		if err != nil || p.Steps > 32 {
			t.Fatal("cleanup quantum", p, err)
		}
		if !p.Runnable {
			return p
		}
	}
	t.Fatal("cleanup did not make bounded progress")
	return Progress{}
}

func TestPendingOwnershipCoalescingAndProvenance(t *testing.T) {
	c, plan, e := fixture(t, 8, 8, 8, 8)
	raw := wire(root)
	a, err := e.AdmitSearch(0, metadata(c, len(raw), 45000), raw)
	if err != nil || len(a.Searches) != 1 || e.Statistics().Memberships != 8 || e.Statistics().Work != 1 {
		t.Fatal("eight devices must share a physical search", a, err)
	}
	clear(raw)
	v, _ := e.Subscriber(a.Subscriber)
	if len(v.Memberships) != 8 || v.Client.Port() != 45000 {
		t.Fatal("membership or recipient lost")
	}
	for _, m := range v.Memberships {
		if !plan.OwnsProof(m.Proof) || m.Proof.IngressRef() != v.Ingress || m.Proof.TargetRaw() != root || m.Physical != a.Searches[0] {
			t.Fatal("provenance lost")
		}
	}
	// Accessors cannot mutate resident membership or work.
	v.Memberships[0] = MembershipView{}
	dup := admit(t, e, c, 1, 45000, root)
	if !dup.Duplicate || dup.Subscriber != a.Subscriber {
		t.Fatal("Reserved duplicate not suppressed")
	}
	b := admit(t, e, c, 2, 45001, root)
	if b.Subscriber == a.Subscriber || b.Searches[0] != a.Searches[0] {
		t.Fatal("inter-client Reserved coalescing failed")
	}
	av, _ := e.Subscriber(a.Subscriber)
	bv, _ := e.Subscriber(b.Subscriber)
	if av.End != Tick(c.SSDP.PendingTTL) || bv.End != Tick(c.SSDP.PendingTTL)+2 || av.Ingress == bv.Ingress {
		t.Fatal("join renewed deadline or collapsed provenance")
	}
	attempt := seal(t, e, 3, a.Searches[0])
	if p, _ := e.Physical(a.Searches[0]); p.State != Dispatched || !p.TXOwned || p.DispatchSequence == 0 {
		t.Fatal("dispatch activated pending")
	}
	// Start-line is exact M-SEARCH, not lowercase; render names independently.
	want := wire(root)
	for _, h := range []string{"HOST", "MAN", "MX", "ST"} {
		want = bytes.ReplaceAll(want, []byte("\r\n"+h+":"), []byte("\r\n"+strings.ToLower(h)+":"))
	}
	if !bytes.Equal(attempt.Payload(), want) || attempt.Endpoint().Destination.String() != "239.255.255.250:1900" {
		t.Fatal("wire is not the prepared original Search")
	}
	copyWire := attempt.Payload()
	clear(copyWire)
	if !bytes.Equal(attempt.Payload(), want) {
		t.Fatal("wire accessor alias")
	}
	retry := admit(t, e, c, 4, 45000, root)
	if retry.Duplicate || retry.Subscriber == a.Subscriber || retry.Searches[0] == a.Searches[0] {
		t.Fatal("post-seal retry joined retroactively")
	}
	if err := e.ObserveOutcome(5, attempt.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: 3}); err != nil {
		t.Fatal(err)
	}
	if p, _ := e.Physical(a.Searches[0]); p.State != Active || !p.WorkReserved {
		t.Fatal("Accepted/ownership separation")
	}
	if err := e.ReturnTX(5, attempt.ID()); err != nil || e.Statistics().Work != 1 {
		t.Fatal("shared work credit incorrectly duplicated/released", err)
	}
	// No proof+wire public input exists. A changed target creates NEW proofs.
	changed := admit(t, e, c, 6, 45002, other)
	cv, _ := e.Subscriber(changed.Subscriber)
	if cv.Memberships[0].Proof.TargetRaw() != other || cv.Ingress == av.Ingress {
		t.Fatal("authority reconstructed from prior proof")
	}
	foreign, _ := New(plan)
	if _, err := foreign.SealSearch(0, a.Searches[0]); err == nil {
		t.Fatal("foreign owner handle accepted")
	}
	if _, err := (Engine{}).AdmitSearch(0, policy.Metadata{}, nil); err == nil {
		t.Fatal("zero engine")
	}
	bad := wire("urn:unknown:device:NotAllowed:1")
	before := e.Statistics()
	if _, err := e.AdmitSearch(6, metadata(c, len(bad), 45003), bad); err == nil || e.Statistics() != before {
		t.Fatal("foreign/zero/unconfigured authority admitted")
	}
	for _, broken := range [][]byte{wire(""), append(wire(root), 'x')} {
		if _, err := e.AdmitSearch(6, metadata(c, len(broken), 45003), broken); err == nil {
			t.Fatal("malformed wire admitted")
		}
	}
}

func TestPendingMembershipDifferences(t *testing.T) {
	c, _, _ := fixture(t, 2, 8, 8, 8)
	c.Devices[1].SSDP.ST = []string{other}
	p, _ := policy.Compile(c)
	e, _ := New(p)
	a := admit(t, e, c, 0, 45000, root)
	b := admit(t, e, c, 1, 45001, root)
	if e.Statistics().Memberships != 2 || a.Searches[0] != b.Searches[0] {
		t.Fatal("unauthorized device membership")
	}
	// LOCATION is omitted on Search, but must first authorize the same device.
	c.Devices[1].SSDP.ST = []string{root, other}
	p, _ = policy.Compile(c)
	e, _ = New(p)
	raw := []byte(string(wire(root)[:len(wire(root))-2]) + "LOCATION: http://198.51.100.10/desc\r\n\r\n")
	a, err := e.AdmitSearch(0, metadata(c, len(raw), 45000), raw)
	if err != nil {
		t.Fatal(err)
	}
	b = admit(t, e, c, 1, 45001, root)
	va, _ := e.Subscriber(a.Subscriber)
	vb, _ := e.Subscriber(b.Subscriber)
	if len(va.Memberships) != 1 || len(vb.Memberships) != 2 || a.Searches[0] != b.Searches[0] {
		t.Fatal("wire equality merged logical permissions")
	}
	// Same ST alone cannot coalesce different retained header values.
	raw = bytes.Replace(wire(root), []byte("MX: 2"), []byte("MX: 3"), 1)
	x, err := e.AdmitSearch(1, metadata(c, len(raw), 45002), raw)
	if err != nil || x.Searches[0] == a.Searches[0] {
		t.Fatal("ST-only aggregation")
	}
}

func TestPendingOutcomesAndRetry(t *testing.T) {
	for _, kind := range []Outcome{Accepted, FailedSend, Indeterminate, NotSent} {
		t.Run(fmt.Sprint(kind), func(t *testing.T) {
			c, _, e := fixture(t, 1, 8, 8, 8)
			a := admit(t, e, c, 0, 45000, root)
			if p, _ := e.Physical(a.Searches[0]); p.State != Reserved {
				t.Fatal("Reserved Active")
			}
			at := seal(t, e, 1, a.Searches[0])
			o := SendOutcome{Kind: kind}
			if kind == Accepted || kind == FailedSend {
				o.AttemptKnown, o.AttemptAt = true, 1
			}
			if err := e.ObserveOutcome(2, at.ID(), o); err != nil {
				t.Fatal(err)
			}
			want := Failed
			if kind == Accepted {
				want = Active
			}
			if p, _ := e.Physical(a.Searches[0]); p.State != want {
				t.Fatal("outcome incorrectly activated")
			}
			before := e.Statistics()
			if err := e.ObserveOutcome(2, at.ID(), o); err != nil || e.Statistics() != before {
				t.Fatal("duplicate completion charged twice")
			}
			if kind == NotSent && before.Attempted != 0 || kind != NotSent && before.Attempted != 1 {
				t.Fatal("attempt/refund semantics")
			}
			if err := e.ReturnTX(3, at.ID()); err != nil || e.Statistics().Work != 0 || e.Statistics().WireBytes != 0 {
				t.Fatal("TX release", err)
			}
			if err := e.ReturnTX(3, at.ID()); err != nil || e.Statistics().Work != 0 {
				t.Fatal("double release")
			}
			retry := admit(t, e, c, 4, 45000, root)
			if retry.Duplicate || retry.Subscriber == a.Subscriber || retry.Searches[0] == a.Searches[0] {
				t.Fatal("client retry suppressed after outcome")
			}
		})
	}
}

func TestPendingExpiryCancellationAndTX(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		c, _, e := fixture(t, 1, 4, 4, 1)
		a := admit(t, e, c, 0, 45000, root)
		at := seal(t, e, 1, a.Searches[0])
		now := Tick(c.SSDP.PendingTTL)
		if cancel {
			now = 2
			if err := e.Cancel(now, a.Subscriber); err != nil {
				t.Fatal(err)
			}
		}
		progress := drain(t, e, now)
		if progress.Runnable || !progress.BlockedTX || !progress.AwaitingOutcome || e.Statistics().Work != 1 {
			t.Fatal("blocked TX mistaken for runnable or freed")
		}
		before := e.Statistics()
		if _, err := e.AdmitSearch(now, metadata(c, len(wire(root)), 45001), wire(root)); err == nil || e.Statistics() != before {
			t.Fatal("Q bypass after logical termination")
		}
		if err := e.ReturnTX(now, at.ID()); err != nil || e.Statistics().Work != 1 {
			t.Fatal("return alone supplied outcome")
		}
		if err := e.ObserveOutcome(now, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: 1}); err != nil {
			t.Fatal(err)
		}
		if p, _ := e.Physical(a.Searches[0]); p.State == Active {
			t.Fatal("late/cancelled Accepted reactivated")
		}
		drain(t, e, now)
		if e.Statistics().Work != 0 || e.Statistics().Physicals != 0 {
			t.Fatal("terminal TX not reclaimed")
		}
		// Retired IDs cannot address a new occupant of the reused slot.
		b := admit(t, e, c, now, 45001, root)
		if b.Searches[0] == a.Searches[0] || b.Subscriber == a.Subscriber {
			t.Fatal("ABA")
		}
		before = e.Statistics()
		if err := e.ObserveOutcome(now, at.ID(), SendOutcome{Kind: NotSent}); err != nil || e.Statistics() != before {
			t.Fatal("obsolete outcome touched new slot")
		}
	}
	// Shared cancellation invalidates only one subscriber.
	c, _, e := fixture(t, 1, 4, 4, 4)
	a := admit(t, e, c, 0, 45000, root)
	b := admit(t, e, c, 1, 45001, root)
	_ = e.Cancel(2, a.Subscriber)
	at := seal(t, e, 3, b.Searches[0])
	_ = e.ObserveOutcome(4, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: 3})
	if p, _ := e.Physical(b.Searches[0]); p.State != Active {
		t.Fatal("shared cancellation removed other authority")
	}
	_ = e.Teardown(4, at.ID())
	_ = e.Cancel(5, b.Subscriber)
	drain(t, e, 5)
	if e.Statistics().Memberships != 0 || e.Statistics().Subscribers != 0 {
		t.Fatal("active cancel cleanup")
	}
}

func TestPendingTimeFaultsAndTeardown(t *testing.T) {
	c, _, e := fixture(t, 1, 4, 4, 4)
	a := admit(t, e, c, 0, 45000, root)
	at := seal(t, e, 1, a.Searches[0])
	before := e.Statistics()
	for _, o := range []SendOutcome{{Kind: Accepted}, {Kind: Accepted, AttemptKnown: true, AttemptAt: 0}, {Kind: FailedSend, AttemptKnown: true, AttemptAt: 3}, {Kind: NotSent, AttemptKnown: true}, {Kind: 99}} {
		if err := e.ObserveOutcome(2, at.ID(), o); err == nil || e.Statistics() != before {
			t.Fatal("invalid timestamp/outcome altered state")
		}
	}
	if err := e.ObserveOutcome(1, at.ID(), SendOutcome{Kind: NotSent}); err == nil {
		t.Fatal("time regression")
	}
	_ = e.ObserveOutcome(2, at.ID(), SendOutcome{Kind: NotSent})
	if err := e.ObserveOutcome(2, at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: 1}); err == nil || !e.Statistics().Faulted {
		t.Fatal("contradictory outcome did not latch")
	}
	if _, err := e.AdmitSearch(2, metadata(c, len(wire(root)), 45001), wire(root)); err == nil {
		t.Fatal("faulted admission")
	}
	_ = e.Teardown(2, at.ID())
	drain(t, e, 2)
	if e.Statistics().Work != 0 || e.Statistics().TXOwned != 0 {
		t.Fatal("fault teardown leaked TX")
	}
	_, _, e = fixture(t, 1, 4, 4, 4)
	a = admit(t, e, c, 0, 45000, root)
	at = seal(t, e, 1, a.Searches[0])
	_ = e.Teardown(2, at.ID())
	if p, _ := e.Physical(a.Searches[0]); p.State != Failed || e.Statistics().Attempted != 1 {
		t.Fatal("teardown invented success or NotSent")
	}
	_, _, e = fixture(t, 1, 4, 4, 4)
	if _, err := e.AdmitSearch(Tick(math.MaxInt64), metadata(c, len(wire(root)), 45000), wire(root)); err == nil || e.Statistics().Subscribers != 0 {
		t.Fatal("expiry overflow")
	}
	_, _, e = fixture(t, 1, 4, 4, 4)
	e.state.next = math.MaxUint64
	if _, err := e.AdmitSearch(0, metadata(c, len(wire(root)), 45000), wire(root)); err == nil {
		t.Fatal("ID overflow")
	}
	e.state.seq = math.MaxUint64
	if _, err := e.Advance(0); err == nil {
		t.Fatal("sequence overflow")
	}
	if _, err := (Engine{}).Advance(0); err == nil {
		t.Fatal("zero advance")
	}
	if _, err := New(policy.Plan{}); err == nil {
		t.Fatal("zero Plan")
	}
	// At the exact latest dispatch allowing MX, the strict boundary denies it.
	_, _, e = fixture(t, 1, 4, 4, 4)
	a = admit(t, e, c, 0, 45000, root)
	if _, err := e.SealSearch(Tick(c.SSDP.PendingTTL-2*time.Second), a.Searches[0]); err == nil {
		t.Fatal("MX boundary inclusive")
	}
}

func TestPendingLimitsAtomicAdmissionAndCleanup(t *testing.T) {
	for _, test := range []struct{ p, pc, q int }{{1, 1, 4}, {4, 1, 4}, {4, 4, 1}} {
		c, _, e := fixture(t, 2, test.p, test.pc, test.q)
		a := admit(t, e, c, 0, 45000, root)
		_ = seal(t, e, 1, a.Searches[0])
		before := e.Statistics()
		if _, err := e.AdmitSearch(2, metadata(c, len(wire(root)), 45001), wire(root)); err == nil || e.Statistics() != before {
			t.Fatal("P/Pc/Q saturation not atomic", test)
		}
	}
	c, _, e := fixture(t, 8, 2, 2, 2)
	_ = admit(t, e, c, 0, 45000, root)
	_ = admit(t, e, c, 0, 45001, other)
	if e.Statistics().Memberships != 16 || e.Statistics().Physicals != 2 {
		t.Fatal("J=P*D and W=P exact maxima")
	}
	before := e.Statistics()
	if _, err := e.AdmitSearch(0, metadata(c, len(wire(root)), 45002), wire(root)); err == nil || e.Statistics() != before {
		t.Fatal("J/W saturation")
	}
	progress, _ := e.Advance(Tick(c.SSDP.PendingTTL))
	if progress.Steps > 32 || !progress.Runnable {
		t.Fatal("cleanup secondary edges not incremental")
	}
	drain(t, e, Tick(c.SSDP.PendingTTL))
	if e.Statistics().Memberships != 0 || e.Statistics().Work != 0 || e.Statistics().WireBytes != 0 {
		t.Fatal("reserved expiry leaked resources")
	}
	// FIFO and no renewal: later join never moves the first job behind another.
	a := admit(t, e, c, Tick(c.SSDP.PendingTTL), 45000, root)
	b := admit(t, e, c, Tick(c.SSDP.PendingTTL), 45001, other)
	if _, err := e.SealSearch(Tick(c.SSDP.PendingTTL), b.Searches[0]); err == nil {
		t.Fatal("FIFO bypass")
	}
	_ = e.Cancel(Tick(c.SSDP.PendingTTL), a.Subscriber)
	drain(t, e, Tick(c.SSDP.PendingTTL))
	_ = seal(t, e, Tick(c.SSDP.PendingTTL), b.Searches[0])
}

func TestPendingLayoutAndResidentGraph(t *testing.T) {
	if unsafe.Sizeof(subscriber{}) > 256 || unsafe.Sizeof(physical{}) > 256 || unsafe.Sizeof(membership{}) > 64 || unsafe.Sizeof(membership{})-unsafe.Sizeof(policy.CorrelationProof{}) > 32 {
		t.Fatal("NO-GO: approved layout allowance exceeded")
	}
	t.Logf("%s/%s subscriber=%d physical=%d membership=%d proof=%d root=%d", runtime.GOOS, runtime.GOARCH, unsafe.Sizeof(subscriber{}), unsafe.Sizeof(physical{}), unsafe.Sizeof(membership{}), unsafe.Sizeof(policy.CorrelationProof{}), unsafe.Sizeof(pending{}))
	seen := map[reflect.Type]bool{}
	var check func(reflect.Type)
	check = func(typ reflect.Type) {
		if seen[typ] || typ == reflect.TypeOf(policy.Plan{}) || typ == reflect.TypeOf(policy.CorrelationProof{}) || typ == reflect.TypeOf(policy.IngressRef{}) || typ == reflect.TypeOf(policy.Endpoint{}) || typ == reflect.TypeOf(netip.AddrPort{}) {
			return
		}
		seen[typ] = true
		for _, forbidden := range []reflect.Type{reflect.TypeOf(policy.Candidate{}), reflect.TypeOf(policy.PreparedMessage{}), reflect.TypeOf(ssdp.SemanticMessage{}), reflect.TypeOf(ssdp.Message{})} {
			if typ == forbidden {
				t.Fatal("resident full representation", typ)
			}
		}
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice:
			check(typ.Elem())
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				check(typ.Field(i).Type)
			}
		}
	}
	check(reflect.TypeOf(pending{}))
	if _, ok := mul(math.MaxInt, 2); ok {
		t.Fatal("unchecked multiplication")
	}
	if _, ok := add(math.MaxInt, 1); ok {
		t.Fatal("unchecked addition")
	}
	inert, _ := config.Decode(strings.NewReader(`{"schema_version":1}`))
	p, _ := policy.Compile(inert)
	e, err := New(p)
	if err != nil || e.Statistics().Memberships != 0 {
		t.Fatal("inert engine", err)
	}
}

func TestPendingIndividualDeadlinesAndLease(t *testing.T) {
	c, _, e := fixture(t, 1, 4, 4, 4)
	a := admit(t, e, c, 0, 45000, root)
	b := admit(t, e, c, Tick(time.Second), 45001, root)
	if p, _ := e.Physical(a.Searches[0]); p.Deadline != Tick(c.SSDP.PendingTTL) {
		t.Fatal("join extended Reserved queue lifetime")
	}
	at := seal(t, e, Tick(2*time.Second), a.Searches[0])
	if p, _ := e.Physical(a.Searches[0]); p.Deadline != Tick(c.SSDP.PendingTTL+time.Second) || p.Deadline-p.Dispatch > Tick(c.SSDP.PendingTTL) {
		t.Fatal("ack deadline not max individual expiry at seal")
	}
	drain(t, e, Tick(c.SSDP.PendingTTL))
	if _, ok := e.Subscriber(a.Subscriber); ok {
		t.Fatal("old subscriber renewed by coalescing")
	}
	if v, ok := e.Subscriber(b.Subscriber); !ok || len(v.Memberships) != 1 {
		t.Fatal("younger subscriber lost its own lifetime")
	}
	_ = e.ObserveOutcome(Tick(c.SSDP.PendingTTL), at.ID(), SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: Tick(2 * time.Second)})
	if p, _ := e.Physical(b.Searches[0]); p.State != Active {
		t.Fatal("late Accepted before max expiry lost live younger member")
	}
	drain(t, e, Tick(c.SSDP.PendingTTL+time.Second))
	if p, ok := e.Physical(b.Searches[0]); !ok || p.State != Expired || !p.TXOwned {
		t.Fatal("exclusive deadline / ownership")
	}
	_ = e.Teardown(Tick(c.SSDP.PendingTTL+time.Second), at.ID())
	drain(t, e, Tick(c.SSDP.PendingTTL+time.Second))
	if p := e.Statistics(); p.Physicals != 0 || p.Work != 0 {
		t.Fatal("definitive teardown leaked resources")
	}
	// W may be full while subscriber and Q slots are available: a failed TX
	// whose borrower has not returned still owns its physical slot.
	c, _, e = fixture(t, 1, 1, 1, 2)
	a = admit(t, e, c, 0, 45000, root)
	at = seal(t, e, 1, a.Searches[0])
	_ = e.ObserveOutcome(2, at.ID(), SendOutcome{Kind: FailedSend, AttemptKnown: true, AttemptAt: 1})
	drain(t, e, 2)
	if e.Statistics().Subscribers != 0 || e.Statistics().Physicals != 1 || e.Statistics().Work != 1 {
		t.Fatal("W saturation fixture")
	}
	before := e.Statistics()
	if _, err := e.AdmitSearch(2, metadata(c, len(wire(root)), 45001), wire(root)); err == nil || e.Statistics() != before {
		t.Fatal("W overallocated")
	}
}

func TestPendingExpiredReservedRetry(t *testing.T) {
	c, _, e := fixture(t, 1, 4, 4, 4)
	a := admit(t, e, c, 0, 45000, root)
	b := admit(t, e, c, Tick(9*time.Second), 45001, root)
	if a.Searches[0] != b.Searches[0] {
		t.Fatal("pre-seal join")
	}
	retry := admit(t, e, c, Tick(11*time.Second), 45001, root)
	if retry.Duplicate || retry.Subscriber == b.Subscriber || retry.Searches[0] == b.Searches[0] {
		t.Fatal("logically expired Reserved job suppressed client retry")
	}
}
