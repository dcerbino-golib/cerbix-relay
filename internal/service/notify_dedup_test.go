package service

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
)

func notifyFixture(t testing.TB, entries, q int) (config.Config, Engine) {
	t.Helper()
	c, _, _ := fixture(t, 2, 8, 8, q)
	c.Directions.Notify = config.DeviceToClient
	c.Limits.DedupEntries = entries
	for i := range c.Devices {
		c.Devices[i].SSDP.NT = []string{root}
		c.Devices[i].SSDP.NTS = []string{"ssdp:byebye"}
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
func notifyRaw(extra string) []byte {
	return []byte("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:byebye\r\nUSN: uuid:00112233-4455-6677-8899-aabbccddeeff::upnp:rootdevice\r\n" + extra + "\r\n")
}
func notifyMeta(c config.Config, raw []byte, device int, port uint16) policy.Metadata {
	return policy.Metadata{Route: policy.DeviceToClient, Role: policy.NotifyIngress, Side: policy.DeviceSide, Interface: c.Interfaces.Device.Name, Source: netip.AddrPortFrom(c.Devices[device].Address, port), Destination: netip.MustParseAddrPort("239.255.255.250:1900"), DatagramBytes: len(raw), Truncation: policy.Complete, Origin: policy.NonLocal}
}
func reserveNotify(t testing.TB, e Engine, c config.Config, now Tick, extra string) NotifyReservation {
	t.Helper()
	raw := notifyRaw(extra)
	r, err := e.ReserveNotify(now, notifyMeta(c, raw, 0, 50000), raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func notifyDrain(t testing.TB, e Engine, now Tick) {
	t.Helper()
	for n := 0; n < 270000; n++ {
		p, err := e.Advance(now)
		if err != nil || p.Steps > 32 {
			t.Fatal(p, err)
		}
		notifyAudit(t, e)
		if !p.Runnable {
			return
		}
	}
	t.Fatal("quiescent progress bound")
}
func mustNotify(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func codeNotify(t testing.TB, err error, c Code) {
	t.Helper()
	if err != (Error{c}) {
		t.Fatalf("want %v, got %v", c, err)
	}
}

// A storage census independent of hit(), pinned(), unfinished() and production
// counters. Public event tests also compare a separate linear lifecycle model.
func notifyAudit(t testing.TB, e Engine) {
	t.Helper()
	s := e.state
	if s.notify == nil {
		return
	}
	n := s.notify
	used, open, pins := 0, 0, 0
	seen := make([]bool, len(n.records))
	free := 0
	for i := n.free; i >= 0; i = n.records[i].free {
		if int(i) >= len(seen) || seen[i] {
			t.Fatal("free cycle")
		}
		seen[i] = true
		free++
	}
	for i := range n.records {
		r := n.records[i]
		if r.serial == 0 {
			continue
		}
		used++
		pin := (r.phase == 2 || r.phase == 3) && (r.outcome == 0 || r.flags&1 != 0)
		if pin {
			pins++
		}
		if r.phase == 1 || pin {
			open++
		}
		if seen[i] {
			t.Fatal("free occupied")
		}
	}
	if used != n.used || open != n.open || pins != n.pins || free+used != len(n.records) || open > min(len(n.records), s.params.SSDPQueue) {
		t.Fatal("capacity conservation", used, open, pins, n.used, n.open, n.pins, free)
	}
	clear(seen)
	for b, head := range n.buckets {
		prev := int32(-1)
		for i := head; i >= 0; i = n.records[i].next {
			if int(i) >= len(seen) || seen[i] {
				t.Fatal("index cycle")
			}
			seen[i] = true
			r := n.records[i]
			if r.serial == 0 || r.prev != prev || r.key.bucket(len(n.buckets)) != b {
				t.Fatal("index linkage")
			}
			prev = i
		}
	}
	for i := range n.records {
		if seen[i] != (n.records[i].serial != 0) {
			t.Fatal("index coverage")
		}
	}
}

func TestNotifyGoldenKeyAndBoundary(t *testing.T) {
	c, e := notifyFixture(t, 8, 8)
	raw := notifyRaw("")
	m := notifyMeta(c, raw, 0, 50123)
	k, w, ep, err := e.state.notifyPrepare(m, raw)
	mustNotify(t, err)
	// Independent complete concatenation, intentionally unlike streaming helper.
	input := append([]byte("cerbix-relay:ssdp:wire:v1"), 0, 0, 0, 0)
	binary.BigEndian.PutUint32(input[len(input)-4:], uint32(len(w)))
	input = append(input, w...)
	if k.digest != sha256.Sum256(input) || k.digest == sha256.Sum256(w) {
		t.Fatal("domain separation")
	}
	if k.device != 0 || k.protocol != 1 || k.kind != 2 || k.subtype != 2 || k.route != 2 || k.ingressSide != 2 || k.egressSide != 1 || k.version != 1 || int(k.bytes) != len(w) || k.recipient != [4]byte{239, 255, 255, 250} || k.port != 1900 {
		t.Fatal("key layout", k)
	}
	if ep.SourceIP != c.Interfaces.Client.Address || ep.Interface != c.Interfaces.Client.Name {
		t.Fatal("binding")
	}
	m.Source = netip.AddrPortFrom(m.Source.Addr(), 60000)
	k2, _, _, err := e.state.notifyPrepare(m, raw)
	mustNotify(t, err)
	if k2 != k {
		t.Fatal("source port included")
	}
	raw2 := notifyRaw("APPLICATION-URL: http://198.51.100.10/opaque\r\n")
	ko, _, _, err := e.state.notifyPrepare(notifyMeta(c, raw2, 0, 1900), raw2)
	mustNotify(t, err)
	if ko != k {
		t.Fatal("opaque leaked")
	}
	kd, _, _, err := e.state.notifyPrepare(notifyMeta(c, raw, 1, 1900), raw)
	mustNotify(t, err)
	if kd == k {
		t.Fatal("device isolation")
	}
	k3, _, _, err := e.state.notifyPrepare(notifyMeta(c, notifyRaw("CONTENT-LENGTH: 0\r\n"), 0, 1900), notifyRaw("CONTENT-LENGTH: 0\r\n"))
	mustNotify(t, err)
	if k3.digest == k.digest {
		t.Fatal("byte exact")
	}
	r := reserveNotify(t, e, c, 0, "")
	clear(raw)
	clear(r.Payload)
	mustNotify(t, e.DispatchNotify(0, r.Lease))
	mustNotify(t, e.ObserveNotifyOutcome(0, r.Lease, SendOutcome{0, Accepted, true}))
	_, err = e.ReserveNotify(0, m, notifyRaw(""))
	codeNotify(t, err, Denied)
	for _, change := range []func(*policy.Metadata){func(m *policy.Metadata) { m.Source = netip.AddrPortFrom(m.Source.Addr(), 0) }, func(m *policy.Metadata) { m.Origin = policy.Local }, func(m *policy.Metadata) { m.Origin = policy.UnknownOrigin }, func(m *policy.Metadata) { m.Truncation = policy.Truncated }, func(m *policy.Metadata) { m.Interface = "wrong" }, func(m *policy.Metadata) { m.Route = policy.ClientToDevice }, func(m *policy.Metadata) { m.Side = policy.ClientSide }, func(m *policy.Metadata) { m.Role = policy.SearchIngress }, func(m *policy.Metadata) { m.DatagramBytes++ }, func(m *policy.Metadata) { m.Source = netip.AddrPortFrom(c.Interfaces.Device.Address, 1900) }} {
		bad := notifyMeta(c, notifyRaw(""), 0, 1900)
		change(&bad)
		_, err = e.ReserveNotify(0, bad, notifyRaw(""))
		codeNotify(t, err, MetadataDenied)
	}
	_, other := notifyFixture(t, 8, 8)
	codeNotify(t, other.DispatchNotify(0, r.Lease), Reference)
	codeNotify(t, (Engine{}).DispatchNotify(0, r.Lease), Invalid)
	codeNotify(t, e.DispatchNotify(-1, r.Lease), Clock)
}

func TestNotifyConcurrentReservationsAndHistory(t *testing.T) {
	c, e := notifyFixture(t, 8, 8)
	a := reserveNotify(t, e, c, 0, "")
	b := reserveNotify(t, e, c, 0, "")
	d := reserveNotify(t, e, c, 0, "")
	mustNotify(t, e.DispatchNotify(0, a.Lease))
	mustNotify(t, e.DispatchNotify(0, b.Lease))
	codeNotify(t, e.DispatchNotify(0, a.Lease), Transition)
	mustNotify(t, e.ReturnNotifyTX(0, a.Lease)) // return before outcome retains pin
	if e.NotifyStatistics().Pinned != 2 {
		t.Fatal(e.NotifyStatistics())
	}
	mustNotify(t, e.ObserveNotifyOutcome(1, a.Lease, SendOutcome{0, Accepted, true}))
	codeNotify(t, e.DispatchNotify(1, d.Lease), Denied) // recheck a confirmed history
	mustNotify(t, e.ObserveNotifyOutcome(1, b.Lease, SendOutcome{0, Accepted, true}))
	mustNotify(t, e.ReturnNotifyTX(1, b.Lease))
	notifyDrain(t, e, 1)
	if st := e.NotifyStatistics(); st.History != 2 || st.Reservations != 0 || st.Pinned != 0 || st.Records != 2 {
		t.Fatal(st)
	}
	mustNotify(t, e.ObserveNotifyOutcome(2, a.Lease, SendOutcome{0, Accepted, true}))
	w, err := e.Wake()
	mustNotify(t, err)
	if !w.HasDeadline || w.Deadline != Tick(c.SSDP.DedupWindow) {
		t.Fatal(w)
	}
	notifyDrain(t, e, Tick(c.SSDP.DedupWindow))
	if st := e.NotifyStatistics(); st.Records != 0 {
		t.Fatal(st)
	}
	// Old handles cannot operate the new occupant of the freed slot.
	next := reserveNotify(t, e, c, Tick(c.SSDP.DedupWindow), "")
	mustNotify(t, e.ObserveNotifyOutcome(Tick(c.SSDP.DedupWindow), a.Lease, SendOutcome{Kind: NotSent}))
	codeNotify(t, e.DispatchNotify(Tick(c.SSDP.DedupWindow), a.Lease), Reference)
	mustNotify(t, e.DispatchNotify(Tick(c.SSDP.DedupWindow), next.Lease))
}

func TestNotifyOutcomesPinExpiryAndTeardown(t *testing.T) {
	for _, out := range []Outcome{Accepted, FailedSend, Indeterminate, NotSent} {
		for _, firstReturn := range []bool{false, true} {
			t.Run(fmt.Sprint(out, firstReturn), func(t *testing.T) {
				c, e := notifyFixture(t, 4, 4)
				a := reserveNotify(t, e, c, 0, "")
				mustNotify(t, e.DispatchNotify(0, a.Lease))
				o := SendOutcome{0, out, out != NotSent && out != Indeterminate}
				if firstReturn {
					mustNotify(t, e.ReturnNotifyTX(0, a.Lease))
				}
				mustNotify(t, e.ObserveNotifyOutcome(1, a.Lease, o))
				mustNotify(t, e.ObserveNotifyOutcome(1, a.Lease, o))
				mustNotify(t, e.CancelNotify(1, a.Lease))
				if !firstReturn {
					mustNotify(t, e.ReturnNotifyTX(1, a.Lease))
				}
				mustNotify(t, e.ReturnNotifyTX(1, a.Lease))
				notifyDrain(t, e, 1)
				want := 0
				if out == Accepted {
					want = 1
				}
				if e.NotifyStatistics().History != want || e.NotifyStatistics().Pinned != 0 {
					t.Fatal(e.NotifyStatistics())
				}
				notifyDrain(t, e, Tick(c.SSDP.DedupWindow))
				if e.NotifyStatistics().Records != 0 {
					t.Fatal("not reclaimed")
				}
			})
		}
	}
	c, e := notifyFixture(t, 4, 4)
	a := reserveNotify(t, e, c, 0, "")
	mustNotify(t, e.DispatchNotify(0, a.Lease))
	end := Tick(c.SSDP.DedupWindow)
	mustNotify(t, e.ObserveNotifyOutcome(end, a.Lease, SendOutcome{0, Accepted, true}))
	notifyDrain(t, e, end)
	st := e.NotifyStatistics()
	if st.History != 0 || st.Pinned != 1 {
		t.Fatal(st)
	}
	// Expired pinned history is not a veto, though it still consumes E/open.
	b := reserveNotify(t, e, c, end, "")
	mustNotify(t, e.CancelNotify(end, b.Lease))
	mustNotify(t, e.TeardownNotify(end, a.Lease))
	notifyDrain(t, e, end)
	if e.NotifyStatistics().Records != 0 {
		t.Fatal("teardown leak")
	}
	a = reserveNotify(t, e, c, end, "")
	mustNotify(t, e.DispatchNotify(end, a.Lease))
	mustNotify(t, e.TeardownNotify(end, a.Lease))
	notifyDrain(t, e, end)
	if e.NotifyStatistics().Records != 0 {
		t.Fatal("unknown teardown")
	}
	a = reserveNotify(t, e, c, end, "")
	codeNotify(t, e.DispatchNotify(2*end, a.Lease), ExpiredTime)
	notifyDrain(t, e, 2*end)
	if e.NotifyStatistics().Records != 0 {
		t.Fatal("reserved expiration")
	}
}

func TestNotifyFullIndependentSearchResponseAndFault(t *testing.T) {
	c, e := notifyFixture(t, 1, 128)
	a := reserveNotify(t, e, c, 0, "")
	mustNotify(t, e.DispatchNotify(0, a.Lease))
	before := e.Statistics()
	raw := notifyRaw("")
	_, err := e.ReserveNotify(0, notifyMeta(c, raw, 0, 1900), raw)
	codeNotify(t, err, Full)
	if before != e.Statistics() || e.NotifyStatistics().Records != 1 {
		t.Fatal("non atomic full")
	}
	search := admit(t, e, c, 0, 45000, root)
	at := seal(t, e, 0, search.Searches[0])
	mustNotify(t, e.ObserveOutcome(0, at.ID(), SendOutcome{0, Accepted, true}))
	mustNotify(t, e.ReturnTX(0, at.ID()))
	rr := responseWire(t, root, 300)
	_, err = e.ObserveResponse(0, queryMeta(c, len(rr)), rr)
	mustNotify(t, err)
	d := nextDelivery(t, e, 0)
	mustNotify(t, e.CommitDelivery(0, d))
	mustNotify(t, e.ResolveDelivery(0, d, DeliveryNotSent))
	if e.NotifyStatistics().Records != 1 {
		t.Fatal("response touched E")
	}
	// Notify contradiction activates the SAME irreversible fault for all classes.
	mustNotify(t, e.ObserveNotifyOutcome(0, a.Lease, SendOutcome{0, Accepted, true}))
	codeNotify(t, e.ObserveNotifyOutcome(0, a.Lease, SendOutcome{0, FailedSend, true}), Lifecycle)
	if !e.Statistics().Faulted {
		t.Fatal("no global fault")
	}
	_, err = e.AdmitSearch(0, metadata(c, len(wire(root)), 45001), wire(root))
	codeNotify(t, err, Lifecycle)
	_, err = e.ReserveNotify(0, notifyMeta(c, raw, 0, 1900), raw)
	codeNotify(t, err, Lifecycle)
	mustNotify(t, e.TeardownNotify(0, a.Lease))
	notifyDrain(t, e, 0)
	if e.NotifyStatistics().Records != 0 {
		t.Fatal("fault pin leak")
	}
	// Legacy contradiction revokes all Notify dispatch rights immediately.
	c, e = notifyFixture(t, 8, 8)
	a = reserveNotify(t, e, c, 0, "")
	s := admit(t, e, c, 0, 45000, root)
	tx := seal(t, e, 0, s.Searches[0])
	mustNotify(t, e.ObserveOutcome(0, tx.ID(), SendOutcome{0, Accepted, true}))
	codeNotify(t, e.ObserveOutcome(0, tx.ID(), SendOutcome{Kind: NotSent}), Lifecycle)
	codeNotify(t, e.DispatchNotify(0, a.Lease), Lifecycle)
	notifyDrain(t, e, 0)
	if e.NotifyStatistics().Records != 0 {
		t.Fatal("fault reserved cleanup")
	}
}

func TestNotifyLayoutsResourcesAndIdle(t *testing.T) {
	t.Logf("key=%d record=%d lease=%d root=%d pending=%d", unsafe.Sizeof(notifyKey{}), unsafe.Sizeof(notifyRecord{}), unsafe.Sizeof(NotifyLease{}), unsafe.Sizeof(notifyState{}), unsafe.Sizeof(pending{}))
	if unsafe.Sizeof(notifyKey{}) != 48 || unsafe.Sizeof(notifyRecord{}) > 112 || unsafe.Sizeof(NotifyLease{}) > 24 || unsafe.Sizeof(notifyState{})+unsafe.Sizeof(pending{})-328+24 > 256 {
		t.Fatal("individual allowance exceeded (including future registry header)")
	}
	for _, entries := range []int{1, 2, 3, 4096} {
		c, e := notifyFixture(t, entries, 128)
		if e.state.notify != nil {
			t.Fatal("eager slabs")
		}
		v, err := e.Resources()
		mustNotify(t, err)
		bc := 1
		for bc < 2*entries {
			bc *= 2
		}
		want := 112*entries + 4*bc + 256 + 24*min(entries, 128)
		if v.Capacity.NotifySlabs+v.Capacity.NotifyRegistry != want {
			t.Fatal("independent sum", v)
		}
		if entries == 4096 && want != 494848 {
			t.Fatal(want)
		}
		a := reserveNotify(t, e, c, 0, "")
		n := e.state.notify
		if len(n.records) != entries || cap(n.records) != entries || len(n.buckets) != bc || cap(n.buckets) != bc {
			t.Fatal("backing capacity")
		}
		mustNotify(t, e.TeardownNotify(0, a.Lease))
		notifyDrain(t, e, 0)
		for tick := Tick(1); tick < 10; tick++ {
			p, err := e.Advance(tick)
			mustNotify(t, err)
			if p.Steps != 0 || p.Runnable {
				t.Fatal("idle rearm", p)
			}
		}
		// New relevant facts behind the cursor must rearm a full ring, not reset it.
		a = reserveNotify(t, e, c, 10, "")
		_, err = e.Advance(10)
		mustNotify(t, err)
		mustNotify(t, e.CancelNotify(10, a.Lease))
		notifyDrain(t, e, 10)
		if e.NotifyStatistics().Records != 0 {
			t.Fatal("invisible recoverable")
		}
	}
	// Verify the exact approved global envelope via maximum typed limits.
	c, _, _ := fixture(t, 1, 1024, 16, 128)
	c.Limits.MaxDevices = 64
	base := c.Devices[0]
	c.Devices = nil
	for i := 0; i < 64; i++ {
		d := base
		d.ID = fmt.Sprintf("max%d", i)
		d.Address = netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", 10+i))
		s := *base.SSDP
		l := *s.Location
		l.Hosts = []netip.Addr{d.Address}
		s.Location = &l
		d.SSDP = &s
		c.Devices = append(c.Devices, d)
	}
	plan, err := policy.Compile(c)
	mustNotify(t, err)
	e, err := New(plan)
	mustNotify(t, err)
	v, err := e.Resources()
	mustNotify(t, err)
	if v.Capacity.WakeSlabs != 8 || v.Capacity.WakeControl != 0 ||
		v.Capacity.ScopedResident != 39980856 || v.Capacity.ScratchUpper != 5058560 {
		t.Fatal(v.Capacity)
	}
	if 8606720+4096 != 8610816 || (8610816+31)/32 != 269088 {
		t.Fatal("bound arithmetic")
	}
	// No persistent raw/provenance graph: cache root only owns scalar records/heads.
	typ := reflect.TypeOf(notifyRecord{})
	for i := 0; i < typ.NumField(); i++ {
		k := typ.Field(i).Type.Kind()
		if k == reflect.Pointer || k == reflect.Slice || k == reflect.String {
			t.Fatal("transitive retention")
		}
	}
}

func TestNotifyNegativeOverflowAndDisabled(t *testing.T) {
	c, e := notifyFixture(t, 4, 1)
	a := reserveNotify(t, e, c, 0, "")
	raw := notifyRaw("")
	_, err := e.ReserveNotify(0, notifyMeta(c, raw, 0, 1), raw)
	codeNotify(t, err, Full) // metadata cap min(E,Q)
	codeNotify(t, e.ReturnNotifyTX(0, a.Lease), Transition)
	mustNotify(t, e.CancelNotify(0, a.Lease))
	notifyDrain(t, e, 0)
	_, err = e.ReserveNotify(Tick(math.MaxInt64), notifyMeta(c, raw, 0, 1), raw)
	codeNotify(t, err, Overflow)
	c, e = notifyFixture(t, 4, 4)
	now := Tick(math.MaxInt64) - Tick(c.SSDP.DedupWindow)
	a = reserveNotify(t, e, c, now, "")
	mustNotify(t, e.DispatchNotify(now, a.Lease))
	codeNotify(t, e.ObserveNotifyOutcome(Tick(math.MaxInt64), a.Lease, SendOutcome{Tick(math.MaxInt64), Accepted, true}), Overflow)
	if !e.Statistics().Faulted || e.NotifyStatistics().Pinned != 1 {
		t.Fatal("overflow lost ownership")
	}
	mustNotify(t, e.ReturnNotifyTX(Tick(math.MaxInt64), a.Lease))
	notifyDrain(t, e, Tick(math.MaxInt64))
	for _, disabled := range []bool{true, false} {
		c, e = notifyFixture(t, 4, 4)
		if disabled {
			c.SSDP.Enabled = false
			c.Directions.Search = ""
			c.Directions.Response = ""
			c.Directions.Notify = ""
			for i := range c.Devices {
				c.Devices[i].SSDP = nil
			}
		} else {
			c.Directions.Notify = ""
			for i := range c.Devices {
				c.Devices[i].SSDP.NT = nil
				c.Devices[i].SSDP.NTS = nil
			}
		}
		p, err := policy.Compile(c)
		mustNotify(t, err)
		e, err = New(p)
		mustNotify(t, err)
		_, err = e.ReserveNotify(0, notifyMeta(c, raw, 0, 1), raw)
		if disabled {
			codeNotify(t, err, Denied)
		} else {
			codeNotify(t, err, PolicyDenied)
		}
		if e.state.notify != nil {
			t.Fatal("disabled allocated")
		}
	}
	c0, err := config.Decode(strings.NewReader(`{"schema_version":1}`))
	mustNotify(t, err)
	p, err := policy.Compile(c0)
	mustNotify(t, err)
	e, err = New(p)
	mustNotify(t, err)
	_, err = e.ReserveNotify(0, policy.Metadata{}, nil)
	codeNotify(t, err, Denied)
	// Malformed concatenated NOTIFY never yields a partial reservation.
	c, e = notifyFixture(t, 4, 4)
	bad := bytes.Repeat(raw, 2)
	_, err = e.ReserveNotify(0, notifyMeta(c, bad, 0, 1), bad)
	codeNotify(t, err, ParseDenied)
	if e.state.notify != nil {
		t.Fatal("framing allocated")
	}
}

func TestNotifyBucketChainsAndCollisionVetoOnly(t *testing.T) {
	c, e := notifyFixture(t, 128, 128)
	leases := make([]NotifyLease, 128)
	for i := range leases {
		leases[i] = reserveNotify(t, e, c, 0, "").Lease
	}
	notifyAudit(t, e)
	// All 128 authentic operations have the same key and one bucket chain.
	// Remove head, tail and middle without walking that chain in cleanup.
	for _, i := range []int{0, 64, 127} {
		mustNotify(t, e.CancelNotify(0, leases[i]))
	}
	notifyDrain(t, e, 0)
	if e.NotifyStatistics().Records != 125 {
		t.Fatal(e.NotifyStatistics())
	}
	for i, id := range leases {
		if i == 0 || i == 64 || i == 127 {
			continue
		}
		mustNotify(t, e.DispatchNotify(0, id))
	}
	for i, id := range leases {
		if i == 0 || i == 64 || i == 127 {
			continue
		}
		mustNotify(t, e.ObserveNotifyOutcome(0, id, SendOutcome{0, Accepted, true}))
		mustNotify(t, e.ReturnNotifyTX(0, id))
	}
	notifyDrain(t, e, 0)
	raw := notifyRaw("")
	_, err := e.ReserveNotify(0, notifyMeta(c, raw, 0, 1900), raw)
	codeNotify(t, err, Denied)
	// Test-only simulated digest collision: both keys were derived from genuine
	// policy operations. Collision can only cause a negative hit; no insertion,
	// token, payload or send authority is fabricated.
	raw2 := notifyRaw("CONTENT-LENGTH: 0\r\n")
	k, _, _, err := e.state.notifyPrepare(notifyMeta(c, raw, 0, 1900), raw)
	mustNotify(t, err)
	k2, _, _, err := e.state.notifyPrepare(notifyMeta(c, raw2, 0, 1900), raw2)
	mustNotify(t, err)
	k2.digest = k.digest
	k2.bytes = k.bytes // simulate equal-length alternate wire
	if !e.state.notify.hit(k2, 0, false) {
		t.Fatal("collision must veto only")
	}
	for _, dimension := range []func(*notifyKey){func(k *notifyKey) { k.device++ }, func(k *notifyKey) { k.port++ }, func(k *notifyKey) { k.recipient[3]-- }, func(k *notifyKey) { k.route++ }, func(k *notifyKey) { k.kind++ }, func(k *notifyKey) { k.subtype++ }, func(k *notifyKey) { k.version++ }} {
		alter := k2
		dimension(&alter)
		if e.state.notify.hit(alter, 0, false) {
			t.Fatal("cross-scope hash hit")
		}
	}
	notifyDrain(t, e, Tick(c.SSDP.DedupWindow))
	if e.NotifyStatistics().Records != 0 {
		t.Fatal("chain reclamation")
	}
}

func TestNotifyWakePinsAndInterleaver(t *testing.T) {
	c, e := notifyFixture(t, 128, 128)
	a := reserveNotify(t, e, c, 0, "")
	w, err := e.Wake()
	mustNotify(t, err)
	if !w.HasDeadline || w.Deadline != Tick(c.SSDP.DedupWindow) {
		t.Fatal(w)
	}
	mustNotify(t, e.DispatchNotify(0, a.Lease))
	notifyDrain(t, e, 0)
	w, err = e.Wake()
	mustNotify(t, err)
	if w.HasDeadline || w.Progress.Runnable || !w.Progress.BlockedTX || w.Progress.AwaitingOutcome {
		t.Fatal("notify pin is external, Search meaning unchanged", w)
	}
	mustNotify(t, e.ReturnNotifyTX(0, a.Lease))
	notifyDrain(t, e, 0)
	if e.NotifyStatistics().AwaitingOutcome != 1 {
		t.Fatal("missing outcome hidden")
	}
	mustNotify(t, e.ObserveNotifyOutcome(0, a.Lease, SendOutcome{Kind: NotSent}))
	notifyDrain(t, e, 0)
	// All three domains runnable: 16 Notify and 8 each Legacy primitive choices.
	a = reserveNotify(t, e, c, 0, "")
	search := admit(t, e, c, 0, 45000, root)
	at := seal(t, e, 0, search.Searches[0])
	_ = at
	raw := responseWire(t, root, 300)
	observe(t, e, c, 0, raw)
	ns, ls, rs := e.state.notify.sweep, e.state.sweep, e.state.responses.sweep
	p, err := e.Advance(0)
	mustNotify(t, err)
	// Response steps may rearm legacy work, so use persistent cursor/turn and
	// explicit Notify decrement for fairness rather than its cached sweep delta.
	if p.Steps != 32 || ns-e.state.notify.sweep != 16 || e.state.sweep >= ls || e.state.responses.sweep >= rs {
		t.Fatal("hierarchical fairness", p, ns, ls, rs)
	}
	notifyAudit(t, e)
	mustNotify(t, e.CancelNotify(0, a.Lease))
	notifyDrain(t, e, 0)
	if e.NotifyStatistics().Records != 0 {
		t.Fatal("event during sweep lost")
	}
}

func TestNotifyMaximumHistoryCapacity(t *testing.T) {
	c, e := notifyFixture(t, 4096, 128)
	for i := 0; i < 4096; i++ {
		raw := []byte(strings.Replace(string(notifyRaw("")), "aabbccddeeff", fmt.Sprintf("%012x", i), 1))
		a, err := e.ReserveNotify(0, notifyMeta(c, raw, 0, 50000), raw)
		mustNotify(t, err)
		mustNotify(t, e.DispatchNotify(0, a.Lease))
		mustNotify(t, e.ObserveNotifyOutcome(0, a.Lease, SendOutcome{0, Accepted, true}))
		mustNotify(t, e.ReturnNotifyTX(0, a.Lease))
	}
	notifyAudit(t, e)
	st := e.NotifyStatistics()
	if st.Records != 4096 || st.History != 4096 || st.Pinned != 0 || st.Reservations != 0 {
		t.Fatal(st)
	}
	before, _ := e.Resources()
	raw := notifyRaw("CONTENT-LENGTH: 0\r\n")
	_, err := e.ReserveNotify(0, notifyMeta(c, raw, 0, 50000), raw)
	codeNotify(t, err, Full)
	after, _ := e.Resources()
	if before != after {
		t.Fatal("full allocation/occupancy changed")
	}
	end := Tick(c.SSDP.DedupWindow)
	for n := 0; n < 128; n++ {
		p, err := e.Advance(end)
		mustNotify(t, err)
		if p.Steps != 32 {
			t.Fatal(p)
		}
		notifyAudit(t, e)
		if e.NotifyStatistics().Records != 4096-32*(n+1) {
			t.Fatal("one slot per primitive")
		}
	}
	p, err := e.Advance(end)
	mustNotify(t, err)
	if p.Runnable || p.Steps != 0 {
		t.Fatal(p)
	}
	a := reserveNotify(t, e, c, end, "")
	mustNotify(t, e.CancelNotify(end, a.Lease))
	notifyDrain(t, e, end)
	// Counter exhaustion is injected only after an authentic operation, never to
	// fabricate a key/lease. It must not wrap or mutate reusable capacity.
	e.state.notify.next = math.MaxUint64
	_, err = e.ReserveNotify(end, notifyMeta(c, raw, 0, 50000), raw)
	codeNotify(t, err, Overflow)
	notifyAudit(t, e)
}

func TestNotifyNoopDoesNotRearm(t *testing.T) {
	c, e := notifyFixture(t, 128, 128)
	a := reserveNotify(t, e, c, 0, "")
	mustNotify(t, e.DispatchNotify(0, a.Lease))
	mustNotify(t, e.ObserveNotifyOutcome(0, a.Lease, SendOutcome{0, Accepted, true}))
	mustNotify(t, e.ReturnNotifyTX(0, a.Lease))
	notifyDrain(t, e, 0)
	for i := 0; i < 100; i++ {
		mustNotify(t, e.TeardownNotify(0, a.Lease))
		mustNotify(t, e.ReturnNotifyTX(0, a.Lease))
		mustNotify(t, e.ObserveNotifyOutcome(0, a.Lease, SendOutcome{0, Accepted, true}))
		mustNotify(t, e.CancelNotify(0, a.Lease))
		raw := notifyRaw("")
		_, err := e.ReserveNotify(0, notifyMeta(c, raw, 0, 1900), raw)
		codeNotify(t, err, Denied)
		p, err := e.Advance(0)
		mustNotify(t, err)
		if p.Runnable || p.Steps != 0 {
			t.Fatal("no-op rearmed sweep", p)
		}
	}
	if fmt.Sprintf("%x", notifyDigest([]byte("abc"))) != "9fdd40cc27278f2708ce52916452c76430fb92718b6b71d6cd208306e626e392" {
		t.Fatal("golden digest")
	}
}

func TestNotifyAliveUpdateAndEndpointScope(t *testing.T) {
	c, _ := notifyFixture(t, 8, 8)
	for i := range c.Devices {
		c.Devices[i].SSDP.NTS = []string{"ssdp:alive", "ssdp:byebye", "ssdp:update"}
	}
	p, err := policy.Compile(c)
	mustNotify(t, err)
	e, err := New(p)
	mustNotify(t, err)
	for _, sub := range []string{"ssdp:alive", "ssdp:byebye", "ssdp:update"} {
		tail := ""
		if sub == "ssdp:alive" {
			tail = "LOCATION: http://198.51.100.10/desc\r\nSERVER: Test/1 UPnP/1.0 Screen/1\r\nCACHE-CONTROL: max-age=60\r\n"
		}
		if sub == "ssdp:update" {
			tail = "LOCATION: http://198.51.100.10/desc\r\nBOOTID.UPNP.ORG: 1\r\nCONFIGID.UPNP.ORG: 2\r\nNEXTBOOTID.UPNP.ORG: 3\r\n"
		}
		raw := bytes.Replace(notifyRaw(tail), []byte("ssdp:byebye"), []byte(sub), 1)
		r, err := e.ReserveNotify(0, notifyMeta(c, raw, 0, 18000), raw)
		mustNotify(t, err)
		mustNotify(t, e.DispatchNotify(0, r.Lease))
		mustNotify(t, e.ObserveNotifyOutcome(0, r.Lease, SendOutcome{0, Accepted, true}))
		mustNotify(t, e.ReturnNotifyTX(0, r.Lease))
		// Validated nonzero device source port has no dedup identity significance.
		_, err = e.ReserveNotify(0, notifyMeta(c, raw, 0, 18001), raw)
		codeNotify(t, err, Denied)
	}
	if e.NotifyStatistics().History != 3 {
		t.Fatal("subtype isolation")
	}
	// Distinct owners with identical Plan configuration never cross-hit.
	other, err := New(p)
	mustNotify(t, err)
	_ = reserveNotify(t, other, c, 0, "")
}
