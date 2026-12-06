package ratelimit

import "math"

// Catalog holds every bucket specification. OutputGlobal bounds SSDP output
// (Search, Response and Notify); WakeOutput is a separate budget, aggregate
// [0] and per device [1], that only Wake output charges and SSDP never does.
type Catalog struct {
	PreGlobal       [4]Spec
	AdmissionGlobal [4]Spec
	OutputGlobal    Spec
	Multicast       [2]Spec
	Client          [5]Spec
	Device          [6]Spec
	WakeOutput      [2]Spec
}

// Global buckets: 0-3 PreGlobal, 4-7 AdmissionGlobal, 8 OutputGlobal, 9-10
// Multicast, 11 WakeOutput[0]. Device buckets: 0-5 Device, 6 WakeOutput[1].
const (
	globalBuckets = 12
	deviceBuckets = 7
	wakeGlobal    = 11
	wakeDevice    = 6
)

// Limits sizes the bank. Protected ledger records are kept free for
// WakeOutput: another kind is Full once it would leave fewer than
// Protected-minus-Wake-held records free. Wake may use any record.
type Limits struct{ Clients, Devices, Leases, Protected int }

// Copies of Bank are aliases to ONE authoritative allocation. In particular,
// copying *Bank cannot copy bucket balances, the serial or the fault latch.
type Bank struct{ state *bank }
type ClientRef struct {
	owner  *bank
	serial uint64
	slot   int32
}
type Lease struct {
	owner  *bank
	serial uint64
	slot   int32
}
type AdmissionKind uint8

const (
	PreGlobalSearch AdmissionKind = iota + 1
	PreGlobalWake
	PreGlobalQuery
	PreGlobalNotify
	PreClientSearch
	PreClientWake
	PreDeviceQuery
	PreDeviceNotify
	SearchAdmission
	ResponseAdmission
	NotifyAdmission
	WakeAdmission
)

type Admission struct {
	Kind   AdmissionKind
	Client [4]byte
	Device int
	Units  uint64
}
type OutputKind uint8

const (
	SearchOutput OutputKind = iota + 1
	ResponseOutput
	NotifyOutput
	WakeOutput
)

type Output struct {
	Kind   OutputKind
	Client ClientRef
	Device int
}

// Fact is a set of attested facts. Apply preflights the ENTIRE set on bounded
// local copies before committing any balance or disposition. Returned alone is
// deliberately not NoFutureAttempt.
type Fact uint8

const (
	Handoff Fact = 1 << iota
	Started
	Spent
	Uncertain
	NoFutureAttempt
	NotSent
	Returned
	RevokedBeforeHandoff
)

type subscriberPin struct {
	serial  uint64
	slot    int32
	padding uint32
}

type client struct {
	buckets      [5]Bucket
	serial       uint64
	ip           [4]byte
	leases, subs uint32
	loose        uint32
}
type device struct{ buckets [deviceBuckets]Bucket }
type charge struct {
	units   uint64
	ref     uint32
	padding uint32
}
type record struct {
	charges                        [3]charge
	serial                         uint64
	created, end, handoff, started Tick
	free                           int32
	flags                          uint16
	count                          uint8
	kind                           OutputKind
	disposition                    uint8
	padding                        [7]byte
}

const (
	handed uint16 = 1 << iota
	started
	fenced
	returned
	escrow
	correction
)
const (
	paid uint8 = iota + 1
	uncertain
	refunded
)

type bank struct {
	pins        []subscriberPin
	cat         Catalog
	clients     []client
	devices     []device
	globals     []Bucket
	records     []record
	now         Tick
	next        uint64
	free        int32
	fault       bool
	corrections uint64
	// used and wake count allocated ledger records (all, and WakeOutput).
	used, wake, protected int32
}
type Usage struct{ Clients, SubscriberPins, LeasePins, Leases, Escrow, Quarantined int }

func New(c Catalog, lim Limits) (*Bank, error) {
	if lim.Clients < 1 || lim.Clients > 1024 || lim.Devices < 0 || lim.Devices > 64 || lim.Leases < 1 || lim.Leases > 128 || lim.Protected < 0 || lim.Protected >= lim.Leases {
		return nil, fail(Invalid)
	}
	specs := make([]Spec, 0, 24)
	specs = append(specs, c.PreGlobal[:]...)
	specs = append(specs, c.AdmissionGlobal[:]...)
	specs = append(specs, c.OutputGlobal)
	specs = append(specs, c.Multicast[:]...)
	specs = append(specs, c.WakeOutput[0])
	specs = append(specs, c.Client[:]...)
	specs = append(specs, c.Device[:]...)
	specs = append(specs, c.WakeOutput[1])
	for _, s := range specs {
		if !valid(s) {
			return nil, fail(Invalid)
		}
	}
	s := &bank{pins: make([]subscriberPin, lim.Clients), cat: c, clients: make([]client, lim.Clients), devices: make([]device, lim.Devices), globals: make([]Bucket, globalBuckets), records: make([]record, lim.Leases), protected: int32(lim.Protected)}
	for i := range s.globals {
		s.globals[i] = fresh(specs[i], 0)
	}
	for i := range s.devices {
		for j := range s.devices[i].buckets {
			s.devices[i].buckets[j] = fresh(s.deviceSpec(j), 0)
		}
	}
	for i := range s.records {
		s.records[i].free = int32(i + 1)
	}
	s.records[len(s.records)-1].free = -1
	return &Bank{s}, nil
}
func (b *Bank) begin(now Tick, grant bool) (*bank, error) {
	if b == nil || b.state == nil {
		return nil, fail(Invalid)
	}
	s := b.state
	if now < 0 || now < s.now {
		return nil, fail(Clock)
	}
	if grant && s.fault {
		return nil, fail(Faulted)
	}
	s.now = now
	return s, nil
}
func (s *bank) spec(ref uint32) (*Bucket, Spec, bool) {
	if ref < globalBuckets {
		var x Spec
		switch {
		case ref < 4:
			x = s.cat.PreGlobal[ref]
		case ref < 8:
			x = s.cat.AdmissionGlobal[ref-4]
		case ref == 8:
			x = s.cat.OutputGlobal
		case ref == wakeGlobal:
			x = s.cat.WakeOutput[0]
		default:
			x = s.cat.Multicast[ref-9]
		}
		return &s.globals[ref], x, true
	}
	ref -= globalBuckets
	if int(ref) < deviceBuckets*len(s.devices) {
		return &s.devices[ref/deviceBuckets].buckets[ref%deviceBuckets], s.deviceSpec(int(ref % deviceBuckets)), true
	}
	ref -= uint32(deviceBuckets * len(s.devices))
	if int(ref) >= 5*len(s.clients) {
		return nil, Spec{}, false
	}
	return &s.clients[ref/5].buckets[ref%5], s.cat.Client[ref%5], true
}
func (s *bank) deviceSpec(j int) Spec {
	if j == wakeDevice {
		return s.cat.WakeOutput[1]
	}
	return s.cat.Device[j]
}
func (s *bank) cr(i, j int) uint32 {
	return uint32(globalBuckets + deviceBuckets*len(s.devices) + i*5 + j)
}
func (s *bank) dr(i, j int) uint32 { return uint32(globalBuckets + i*deviceBuckets + j) }
func (s *bank) clientRef(c ClientRef) (*client, bool) {
	if c.owner != s || c.serial == 0 || c.slot < 0 || int(c.slot) >= len(s.clients) {
		return nil, false
	}
	v := &s.clients[c.slot]
	return v, v.serial == c.serial
}

// selection never publishes a client, nor changes another client's balances.
func (s *bank) selectClient(ip [4]byte) (int, client, bool) {
	if ip == ([4]byte{}) {
		return -1, client{}, false
	}
	replacement := -1
	for i := range s.clients {
		c := s.clients[i]
		if c.serial != 0 && c.ip == ip {
			return i, c, false
		}
		if replacement < 0 {
			eligible := c.serial == 0
			if !eligible && c.subs == 0 && c.leases == 0 {
				eligible = true
				for j := range c.buckets {
					v, err := c.buckets[j].refill(s.cat.Client[j], s.now)
					if err != nil || v.held != 0 || v.available != s.cat.Client[j].Burst*scale {
						eligible = false
						break
					}
				}
			}
			if eligible {
				replacement = i
			}
		}
	}
	if replacement < 0 {
		return -1, client{}, false
	}
	c := client{ip: ip}
	for j := range c.buckets {
		c.buckets[j] = fresh(s.cat.Client[j], s.now)
	}
	return replacement, c, true
}
func normalize(in [3]charge, n int) ([3]charge, int, error) {
	var out [3]charge
	count := 0
	for i := 0; i < n; i++ {
		if in[i].units == 0 {
			return out, 0, fail(Invalid)
		}
		j := 0
		for j < count && out[j].ref != in[i].ref {
			j++
		}
		if j == count {
			if count == 3 {
				return out, 0, fail(Invalid)
			}
			out[count] = in[i]
			count++
		} else {
			if out[j].units > math.MaxUint64-in[i].units {
				return out, 0, fail(Overflow)
			}
			out[j].units += in[i].units
		}
	}
	for i := 1; i < count; i++ {
		for j := i; j > 0 && out[j].ref < out[j-1].ref; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, count, nil
}
func combine(a, b Availability) Availability {
	if a.Status == Ready {
		return b
	}
	if b.Status == Ready {
		return a
	}
	priority := func(s Status) int {
		switch s {
		case Impossible:
			return 5
		case BlockedExternal:
			return 4
		case NoRepresentableTick:
			return 3
		case TemporaryUnavailable:
			return 2
		}
		return 1
	}
	if priority(a.Status) != priority(b.Status) {
		if priority(b.Status) > priority(a.Status) {
			return b
		}
		return a
	}
	if b.HasAt && b.At > a.At {
		return b
	}
	return a
}
func (s *bank) check(cs [3]charge, n int, ci int, proposed *client) ([3]Bucket, Availability, error) {
	var values [3]Bucket
	a := Availability{Ready, s.now, true}
	for i := 0; i < n; i++ {
		v, spec, ok := s.spec(cs[i].ref)
		if !ok {
			return values, Availability{}, fail(Reference)
		}
		if proposed != nil && ci >= 0 {
			for j := 0; j < 5; j++ {
				if cs[i].ref == s.cr(ci, j) {
					v = &proposed.buckets[j]
					break
				}
			}
		}
		x, err := v.refill(spec, s.now)
		if err != nil {
			return values, Availability{}, err
		}
		values[i] = x
		a = combine(a, x.availability(spec, s.now, cs[i].units))
	}
	return values, a, nil
}
func (b *Bank) SpendAdmission(now Tick, in Admission) (ClientRef, Availability, error) {
	s, err := b.begin(now, true)
	if err != nil {
		return ClientRef{}, Availability{}, err
	}
	if in.Units == 0 {
		return ClientRef{}, Availability{}, fail(Invalid)
	}
	var cs [3]charge
	n := 0
	ci := -1
	var c client
	isNew := false
	push := func(ref uint32) { cs[n] = charge{units: in.Units, ref: ref}; n++ }
	needClient := in.Kind == PreClientSearch || in.Kind == PreClientWake || in.Kind == SearchAdmission || in.Kind == WakeAdmission
	if needClient {
		ci, c, isNew = s.selectClient(in.Client)
		if ci < 0 {
			return ClientRef{}, Availability{Status: Full}, nil
		}
		if isNew && s.next == math.MaxUint64 {
			return ClientRef{}, Availability{}, fail(Overflow)
		}
	}
	needDevice := in.Kind == PreDeviceQuery || in.Kind == PreDeviceNotify || in.Kind == ResponseAdmission || in.Kind == NotifyAdmission || in.Kind == WakeAdmission
	if needDevice && (in.Device < 0 || in.Device >= len(s.devices)) {
		return ClientRef{}, Availability{}, fail(Reference)
	}
	switch in.Kind {
	case PreGlobalSearch, PreGlobalWake, PreGlobalQuery, PreGlobalNotify:
		if in.Units != 1 {
			return ClientRef{}, Availability{}, fail(Invalid)
		}
		push(uint32(in.Kind - PreGlobalSearch))
	case PreClientSearch:
		push(s.cr(ci, 0))
	case PreClientWake:
		push(s.cr(ci, 1))
	case PreDeviceQuery:
		push(s.dr(in.Device, 0))
	case PreDeviceNotify:
		push(s.dr(in.Device, 1))
	case SearchAdmission:
		push(4)
		push(s.cr(ci, 2))
	case ResponseAdmission:
		push(5)
		push(s.dr(in.Device, 2))
	case NotifyAdmission:
		push(6)
		push(s.dr(in.Device, 3))
	case WakeAdmission:
		push(7)
		push(s.cr(ci, 3))
		push(s.dr(in.Device, 4))
	default:
		return ClientRef{}, Availability{}, fail(Invalid)
	}
	values, a, err := s.check(cs, n, ci, &c)
	if err != nil || a.Status != Ready {
		return ClientRef{}, a, err
	}
	if needClient {
		if isNew {
			s.next++
			c.serial = s.next
		}
		s.clients[ci] = c
	}
	for i := 0; i < n; i++ {
		v, _, _ := s.spec(cs[i].ref)
		values[i].available -= cs[i].units * scale
		*v = values[i]
	}
	if !needClient {
		return ClientRef{}, a, nil
	}
	return ClientRef{s, c.serial, int32(ci)}, a, nil
}
func (s *bank) output(out Output) ([3]charge, int, error) {
	if out.Kind == WakeOutput {
		// Wake never charges an SSDP output bucket, and SSDP never this one.
		if out.Device < 0 || out.Device >= len(s.devices) {
			return [3]charge{}, 0, fail(Reference)
		}
		return normalize([3]charge{{units: 1, ref: wakeGlobal}, {units: 1, ref: s.dr(out.Device, wakeDevice)}}, 2)
	}
	cs := [3]charge{{units: 1, ref: 8}}
	n := 1
	push := func(r uint32) { cs[n] = charge{units: 1, ref: r}; n++ }
	switch out.Kind {
	case SearchOutput:
		push(10)
	case ResponseOutput:
		if _, ok := s.clientRef(out.Client); !ok {
			return cs, 0, fail(Reference)
		}
		push(s.cr(int(out.Client.slot), 4))
		fallthrough
	case NotifyOutput:
		if out.Device < 0 || out.Device >= len(s.devices) {
			return cs, 0, fail(Reference)
		}
		push(s.dr(out.Device, 5))
	default:
		return cs, 0, fail(Invalid)
	}
	if out.Kind == NotifyOutput {
		push(9)
	}
	return normalize(cs, n)
}
func (b *Bank) Availability(now Tick, out Output) (Availability, error) {
	s, err := b.begin(now, true)
	if err != nil {
		return Availability{}, err
	}
	cs, n, err := s.output(out)
	if err != nil {
		return Availability{}, err
	}
	_, a, err := s.check(cs, n, -1, nil)
	return a, err
}
func (b *Bank) Reserve(now Tick, out Output, end Tick) (Lease, Availability, error) {
	s, err := b.begin(now, true)
	if err != nil {
		return Lease{}, Availability{}, err
	}
	if end <= now {
		return Lease{}, Availability{}, fail(Invalid)
	}
	cs, n, err := s.output(out)
	if err != nil {
		return Lease{}, Availability{}, err
	}
	values, a, err := s.check(cs, n, -1, nil)
	if err != nil || a.Status != Ready {
		return Lease{}, a, err
	}
	if s.free < 0 || (out.Kind != WakeOutput && s.used >= int32(len(s.records))-max(0, s.protected-s.wake)) {
		return Lease{}, Availability{Status: Full}, nil
	}
	if s.next == math.MaxUint64 {
		return Lease{}, Availability{}, fail(Overflow)
	}
	if out.Kind == ResponseOutput {
		c, _ := s.clientRef(out.Client)
		if c.leases == math.MaxUint32 {
			return Lease{}, Availability{}, fail(Overflow)
		}
	}
	slot := s.free
	s.free = s.records[slot].free
	s.next++
	s.records[slot] = record{charges: cs, serial: s.next, created: now, end: end, count: uint8(n), kind: out.Kind, flags: escrow}
	s.used++
	if out.Kind == WakeOutput {
		s.wake++
	}
	for i := 0; i < n; i++ {
		v, _, _ := s.spec(cs[i].ref)
		values[i].available -= cs[i].units * scale
		values[i].held += cs[i].units
		*v = values[i]
	}
	if out.Kind == ResponseOutput {
		c, _ := s.clientRef(out.Client)
		c.leases++
	}
	return Lease{s, s.next, slot}, a, nil
}
func (s *bank) ref(l Lease) (*record, error) {
	if l.owner != s || l.serial == 0 || l.slot < 0 || int(l.slot) >= len(s.records) {
		return nil, fail(Reference)
	}
	r := &s.records[l.slot]
	if r.serial != l.serial {
		return nil, nil
	}
	return r, nil
}

// LeaseAt reads an occupied ledger slot. It remains available for reconciliation
// after fault; the slot alone confers no policy or handoff authority.
func (b *Bank) LeaseAt(ledgerSlot int) (Lease, error) {
	if b == nil || b.state == nil {
		return Lease{}, fail(Invalid)
	}
	s := b.state
	if ledgerSlot < 0 || ledgerSlot >= len(s.records) {
		return Lease{}, fail(Reference)
	}
	r := &s.records[ledgerSlot]
	if r.serial == 0 {
		return Lease{}, fail(Reference)
	}
	bad := r.count < 1 || r.count > 3 || r.kind < SearchOutput || r.kind > WakeOutput || r.created < 0 || r.end <= r.created || r.disposition > refunded || r.flags & ^uint16(handed|started|fenced|returned|escrow|correction) != 0
	if !bad {
		for i := 0; i < int(r.count); i++ {
			v, _, ok := s.spec(r.charges[i].ref)
			if !ok || r.charges[i].units == 0 || (i > 0 && r.charges[i-1].ref >= r.charges[i].ref) || (r.flags&escrow != 0 && v.held < r.charges[i].units) {
				bad = true
				break
			}
		}
	}
	if bad {
		s.fault = true
		return Lease{}, fail(Contradiction)
	}
	return Lease{s, r.serial, int32(ledgerSlot)}, nil
}

func (b *Bank) Owns(l Lease) bool {
	if b == nil || b.state == nil {
		return false
	}
	r, e := b.state.ref(l)
	return e == nil && r != nil
}
func (b *Bank) Index(l Lease) int {
	if !b.Owns(l) {
		return -1
	}
	return int(l.slot)
}

// Apply preflights combined facts and all affected buckets on local bounded
// copies. Failure commits nothing except an irreversible contradiction latch.
func (b *Bank) Apply(now Tick, l Lease, f Fact) error {
	s, err := b.begin(now, false)
	if err != nil {
		return err
	}
	r, err := s.ref(l)
	if err != nil || r == nil {
		return err
	}
	if f == 0 {
		return fail(Invalid)
	}
	x := *r
	contradiction := func() error {
		s.fault = true
		if r.disposition == refunded && r.flags&correction == 0 {
			r.flags |= correction
			if s.corrections < math.MaxUint64 {
				s.corrections++
			}
		}
		return fail(Contradiction)
	}
	if f&Handoff != 0 {
		if s.fault || x.flags&handed != 0 || x.disposition != 0 || now >= x.end {
			return fail(Transition)
		}
		x.flags |= handed
		x.handoff = now
	}
	if f&RevokedBeforeHandoff != 0 {
		if x.flags&handed != 0 {
			return fail(Transition)
		}
		if f&^(RevokedBeforeHandoff|NotSent|Returned|NoFutureAttempt) != 0 {
			return fail(Invalid)
		}
		x.disposition = refunded
		x.flags |= fenced | returned
	}
	if f&^(Handoff|RevokedBeforeHandoff) != 0 && x.flags&handed == 0 && f&RevokedBeforeHandoff == 0 {
		return fail(Transition)
	}
	if f&Started != 0 {
		if x.disposition == refunded {
			return contradiction()
		}
		if x.flags&started == 0 {
			x.started = now
		}
		x.flags |= started
	}
	if f&NoFutureAttempt != 0 {
		x.flags |= fenced
	}
	if f&NotSent != 0 {
		if x.flags&started != 0 || x.disposition == paid || x.disposition == uncertain || f&(Spent|Uncertain) != 0 {
			return contradiction()
		}
		x.disposition = refunded
		x.flags |= fenced
	}
	if f&Spent != 0 {
		if x.disposition == refunded {
			return contradiction()
		}
		x.disposition = paid
		x.flags |= started
	}
	if f&Uncertain != 0 {
		if x.disposition == refunded {
			return contradiction()
		}
		if x.disposition == 0 {
			x.disposition = uncertain
		}
	}
	if f&Returned != 0 {
		x.flags |= returned
	}
	release := x.flags&escrow != 0 && (x.disposition == refunded || x.flags&started != 0 || (x.disposition == uncertain && x.flags&fenced != 0))
	var values [3]Bucket
	if release {
		for i := 0; i < int(x.count); i++ {
			v, spec, ok := s.spec(x.charges[i].ref)
			if !ok {
				return fail(Reference)
			}
			z, e := v.refill(spec, now)
			if e != nil {
				return e
			}
			n := x.charges[i].units
			if z.held < n {
				return fail(Invalid)
			}
			z.held -= n
			if x.disposition == refunded {
				cap := (spec.Burst - z.held) * scale
				z.available = min(cap, z.available+n*scale)
			}
			values[i] = z
		}
		x.flags &^= escrow
	}
	// No fallible operation beyond this point.
	*r = x
	if release {
		for i := 0; i < int(x.count); i++ {
			v, _, _ := s.spec(x.charges[i].ref)
			*v = values[i]
		}
	}
	if x.disposition != 0 && x.flags&escrow == 0 && x.flags&returned != 0 && x.flags&(started|fenced) != 0 {
		if x.kind == ResponseOutput {
			base := s.cr(0, 0)
			for i := 0; i < int(x.count); i++ {
				if x.charges[i].ref >= base {
					s.clients[(x.charges[i].ref-base)/5].leases--
					break
				}
			}
		}
		if r.kind == WakeOutput {
			s.wake--
		}
		s.used--
		*r = record{free: s.free}
		s.free = l.slot
	}
	return nil
}

// PinSubscriber manages only low-level pins, never subscriber-slot pins.
func (b *Bank) PinSubscriber(c ClientRef) error {
	if b == nil || b.state == nil {
		return fail(Invalid)
	}
	r, ok := b.state.clientRef(c)
	if !ok {
		return fail(Reference)
	}
	if r.subs == math.MaxUint32 || r.loose == math.MaxUint32 {
		return fail(Overflow)
	}
	r.subs++
	r.loose++
	return nil
}
func (b *Bank) UnpinSubscriber(c ClientRef) error {
	if b == nil || b.state == nil {
		return fail(Invalid)
	}
	r, ok := b.state.clientRef(c)
	if !ok || r.loose == 0 || r.subs == 0 {
		return fail(Reference)
	}
	r.subs--
	r.loose--
	return nil
}

// PinSubscriberAt stores a compact generation/slot link owned by this Bank.
// A failed preflight publishes neither the link nor the counter increment.
func (b *Bank) PinSubscriberAt(c ClientRef, subscriberSlot int) error {
	if b == nil || b.state == nil {
		return fail(Invalid)
	}
	s := b.state
	if s.fault {
		return fail(Faulted)
	}
	r, ok := s.clientRef(c)
	if !ok || subscriberSlot < 0 || subscriberSlot >= len(s.pins) {
		return fail(Reference)
	}
	if s.pins[subscriberSlot].serial != 0 {
		return fail(Transition)
	}
	if r.subs == math.MaxUint32 {
		return fail(Overflow)
	}
	s.pins[subscriberSlot] = subscriberPin{serial: c.serial, slot: c.slot}
	r.subs++
	return nil
}

// Only the authoritative Engine recycle path may call this slot primitive.
// Subscriber identity is authenticated by Engine before reaching this boundary.
func (b *Bank) UnpinSubscriberAt(subscriberSlot int) error {
	if b == nil || b.state == nil {
		return fail(Invalid)
	}
	s := b.state
	if subscriberSlot < 0 || subscriberSlot >= len(s.pins) {
		return fail(Reference)
	}
	p := s.pins[subscriberSlot]
	if p.serial == 0 {
		return fail(Transition)
	}
	if p.slot < 0 || int(p.slot) >= len(s.clients) {
		s.fault = true
		return fail(Contradiction)
	}
	r := &s.clients[p.slot]
	if r.serial != p.serial || r.subs <= r.loose {
		s.fault = true
		return fail(Contradiction)
	}
	s.pins[subscriberSlot] = subscriberPin{}
	r.subs--
	return nil
}

// ClientForSubscriberAt reads an existing managed pin, never a policy proof.
// The caller must first authenticate the current resident subscriber identity.
// A successful lookup changes no balance, generation, clock or pin.
func (b *Bank) ClientForSubscriberAt(subscriberSlot int) (ClientRef, error) {
	if b == nil || b.state == nil {
		return ClientRef{}, fail(Invalid)
	}
	s := b.state
	if s.fault {
		return ClientRef{}, fail(Faulted)
	}
	if subscriberSlot < 0 || subscriberSlot >= len(s.pins) {
		return ClientRef{}, fail(Reference)
	}
	p := s.pins[subscriberSlot]
	if p.serial == 0 {
		return ClientRef{}, fail(Reference)
	}
	if p.slot < 0 || int(p.slot) >= len(s.clients) {
		s.fault = true
		return ClientRef{}, fail(Contradiction)
	}
	c := &s.clients[p.slot]
	if c.serial != p.serial || c.subs <= c.loose {
		s.fault = true
		return ClientRef{}, fail(Contradiction)
	}
	return ClientRef{s, p.serial, p.slot}, nil
}

func (b *Bank) Usage(now Tick) (Usage, error) {
	s, err := b.begin(now, false)
	if err != nil {
		return Usage{}, err
	}
	u := Usage{}
	for i := range s.clients {
		c := &s.clients[i]
		if c.serial != 0 {
			u.Clients++
		}
		u.SubscriberPins += int(c.subs)
		u.LeasePins += int(c.leases)
	}
	for i := range s.records {
		r := &s.records[i]
		if r.serial == 0 {
			continue
		}
		u.Leases++
		if r.flags&escrow != 0 {
			u.Escrow++
		}
		if r.flags&escrow != 0 && r.disposition == uncertain && r.flags&(started|fenced) == 0 {
			u.Quarantined++
		}
	}
	return u, nil
}
