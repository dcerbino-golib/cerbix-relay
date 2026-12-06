package transport

import (
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"testing"
)

func ovfl(v uint32) []byte {
	d := make([]byte, 4)
	binary.NativeEndian.PutUint32(d, v)
	return d
}

func join(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// TestParseControlRxqOvfl covers SO_RXQ_OVFL next to IP_PKTINFO: either order,
// one optional drop counter, exact lengths, and no relaxation of the
// IP_PKTINFO rules.
func TestParseControlRxqOvfl(t *testing.T) {
	for _, word := range []int{8, 4} {
		pi := cmsg(word, solIP, ipPktinfo, pkt(3, "192.0.2.2", "239.255.255.250"), -1)
		ov := cmsg(word, solSocket, soRxqOvfl, ovfl(42), -1)
		for name, oob := range map[string][]byte{"pktinfo first": join(pi, ov), "ovfl first": join(ov, pi)} {
			c, bad := parseControl(oob, word)
			if bad != 0 || !c.hasDrops || c.drops != 42 || c.ifindex != 3 || c.dst != group {
				t.Fatal(word, name, c, bad)
			}
		}
		if c, bad := parseControl(pi, word); bad != 0 || c.hasDrops {
			t.Fatal(word, "absent counter means zero drops so far", c, bad)
		}
		cases := map[string]struct {
			oob  []byte
			want RejectReason
		}{
			"ovfl only":          {ov, RejectMissingPktinfo},
			"duplicate ovfl":     {join(pi, ov, ov), RejectMalformedControl},
			"duplicate pktinfo":  {join(pi, ov, pi), RejectMalformedControl},
			"ovfl short":         {join(pi, cmsg(word, solSocket, soRxqOvfl, ovfl(1)[:2], -1)), RejectMalformedControl},
			"ovfl long":          {join(pi, cmsg(word, solSocket, soRxqOvfl, append(ovfl(1), 0, 0, 0, 0), -1)), RejectMalformedControl},
			"ovfl wrong level":   {join(pi, cmsg(word, solIP, soRxqOvfl, ovfl(1), -1)), RejectMalformedControl},
			"other socket cmsg":  {join(pi, cmsg(word, solSocket, 29, ovfl(1), -1)), RejectMalformedControl},
			"ovfl len > buffer":  {join(pi, cmsg(word, solSocket, soRxqOvfl, ovfl(1), 4096)), RejectMalformedControl},
			"ovfl len < header":  {join(pi, cmsg(word, solSocket, soRxqOvfl, ovfl(1), word)), RejectMalformedControl},
			"trailing after two": {append(join(pi, ov), 1, 2, 3), RejectMalformedControl},
		}
		for name, c := range cases {
			if _, got := parseControl(c.oob, word); got != c.want {
				t.Fatal(word, name, got)
			}
		}
	}
	// Room for pktinfo, the counter and one unexpected extra pktinfo, so an
	// extra message is parsed and rejected instead of truncated.
	pi := cmsg(wordSize, solIP, ipPktinfo, pkt(1, "192.0.2.2", "192.0.2.2"), -1)
	ov := cmsg(wordSize, solSocket, soRxqOvfl, ovfl(1), -1)
	if oobSpace < 2*len(pi)+len(ov) {
		t.Fatal("oob space", oobSpace)
	}
}

// TestDropCounterWraparound: cumulative uint32 values become a monotonic
// uint64 total with modular differences.
func TestDropCounterWraparound(t *testing.T) {
	var d dropCounter
	steps := []struct {
		v     uint32
		delta uint64
	}{
		{5, 5}, {5, 0}, {7, 2}, {math.MaxUint32 - 1, math.MaxUint32 - 8}, {math.MaxUint32, 1}, {0, 1}, {9, 9},
	}
	var want uint64
	for i, s := range steps {
		if got := d.observe(s.v); got != s.delta {
			t.Fatal(i, s.v, got, s.delta)
		}
		want += s.delta
		if d.total != want {
			t.Fatal(i, d.total, want)
		}
	}
	if want != uint64(math.MaxUint32)+10 {
		t.Fatal("total across one wrap", want)
	}
}

// TestReceiveKernelDrops: the counter is taken from intact control data even
// when the datagram itself is rejected afterwards, never from control-truncated
// or malformed data, and it is separate from rejections.
func TestReceiveKernelDrops(t *testing.T) {
	tr, conns := fakeTransport(t)
	var client *Socket
	for _, s := range tr.Sockets() {
		if s.Spec().Role == ClientSSDP {
			client = s
		}
	}
	f := conns[ClientSSDP]
	src := netip.MustParseAddrPort("192.0.2.50:50000")
	pi := cmsg(wordSize, solIP, ipPktinfo, pkt(int32(ClientSSDP)+10, "192.0.2.2", "239.255.255.250"), -1)
	recv := func(oob []byte, n int, ctrunc bool) error {
		f.facts = ingressFacts{n: n, oob: oob, from: src, ctrunc: ctrunc}
		_, err := client.Receive()
		return err
	}
	if err := recv(pi, 8, false); err != nil || client.KernelDrops() != 0 {
		t.Fatal(err, client.KernelDrops())
	}
	if err := recv(join(pi, cmsg(wordSize, solSocket, soRxqOvfl, ovfl(3), -1)), 8, false); err != nil || client.KernelDrops() != 3 {
		t.Fatal(err, client.KernelDrops())
	}
	// Rejected (empty) datagram with intact control data: still observed.
	if err := recv(join(pi, cmsg(wordSize, solSocket, soRxqOvfl, ovfl(10), -1)), 0, false); !errors.As(err, new(Rejection)) || client.KernelDrops() != 10 {
		t.Fatal(err, client.KernelDrops())
	}
	// Control-truncated or malformed: not trusted.
	if err := recv(join(pi, cmsg(wordSize, solSocket, soRxqOvfl, ovfl(99), -1)), 8, true); !errors.As(err, new(Rejection)) || client.KernelDrops() != 10 {
		t.Fatal(err, client.KernelDrops())
	}
	bad := join(pi, cmsg(wordSize, solSocket, soRxqOvfl, ovfl(99), -1), cmsg(wordSize, solSocket, soRxqOvfl, ovfl(99), -1))
	if err := recv(bad, 8, false); !errors.As(err, new(Rejection)) || client.KernelDrops() != 10 {
		t.Fatal(err, client.KernelDrops())
	}
	// Counter not repeated: no new drops.
	if err := recv(join(pi, cmsg(wordSize, solSocket, soRxqOvfl, ovfl(10), -1)), 8, false); err != nil || client.KernelDrops() != 10 {
		t.Fatal(err, client.KernelDrops())
	}
}
