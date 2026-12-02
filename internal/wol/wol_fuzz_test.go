package wol_test

import (
	"bytes"
	"testing"

	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

func FuzzParse(f *testing.F) {
	for _, seed := range [][]byte{
		nil,
		fixture(syntheticMAC, false),
		fixture(syntheticMAC, true),
		fixture(wol.MAC{}, false),
		fixture(wol.MAC{0x03, 0, 0, 0, 0, 0x10}, true),
		make([]byte, 103),
		make([]byte, 4096),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		before := bytes.Clone(data)
		packet, err := wol.Parse(data)
		again, againErr := wol.Parse(data)
		if packet != again || err != againErr {
			t.Fatal("nondeterministic Parse")
		}
		if !bytes.Equal(data, before) {
			t.Fatal("Parse modified input")
		}
		wantValid := false
		if len(data) == 102 || len(data) == 113 {
			var expectedMAC wol.MAC
			copy(expectedMAC[:], data[6:12])
			wantValid = expectedMAC != (wol.MAC{}) && expectedMAC[0]&1 == 0 && bytes.Equal(data, fixture(expectedMAC, len(data) == 113))
		}
		if (err == nil) != wantValid {
			t.Fatal("Parse disagrees with independent full-format oracle")
		}
		if err != nil {
			if packet != (wol.Packet{}) {
				t.Fatal("nonzero packet on error")
			}
			return
		}
		if (packet.Format != wol.Standard || len(data) != 102) &&
			(packet.Format != wol.ThinQ || len(data) != 113) {
			t.Fatal("inconsistent accepted format or length")
		}
		if !bytes.Equal(data, fixture(packet.MAC, packet.Format == wol.ThinQ)) {
			t.Fatal("accepted payload differs from independent complete format")
		}
		if packet.MAC == (wol.MAC{}) || packet.MAC[0]&1 != 0 {
			t.Fatal("accepted non-unicast or zero destination")
		}
		standard, buildErr := wol.BuildStandard(packet.MAC)
		if buildErr != nil || len(standard) != 102 {
			t.Fatal("accepted destination cannot be regenerated")
		}
		reparsed, parseErr := wol.Parse(standard[:])
		if parseErr != nil || reparsed.MAC != packet.MAC || reparsed.Format != wol.Standard {
			t.Fatal("regenerated packet does not round-trip")
		}
	})
}

func FuzzBuildStandard(f *testing.F) {
	for _, mac := range []wol.MAC{
		syntheticMAC,
		{},
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		{0x03, 0, 0, 0, 0, 0x10},
		{0, 0, 0, 0, 0, 1},
	} {
		f.Add(mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
	}
	f.Fuzz(func(t *testing.T, a, b, c, d, e, f byte) {
		mac := wol.MAC{a, b, c, d, e, f}
		original := mac
		standard, err := wol.BuildStandard(mac)
		again, againErr := wol.BuildStandard(mac)
		if standard != again || err != againErr {
			t.Fatal("nondeterministic BuildStandard")
		}
		if mac != original {
			t.Fatal("BuildStandard modified input")
		}
		invalid := mac == (wol.MAC{}) || mac[0]&1 != 0
		if invalid {
			if err != wol.ErrInvalidMAC || standard != ([102]byte{}) {
				t.Fatal("invalid destination was not rejected with zero output")
			}
			return
		}
		if err != nil {
			t.Fatal("unicast nonzero destination was rejected")
		}
		if !bytes.Equal(standard[:], fixture(mac, false)) {
			t.Fatal("builder differs from independent complete wire format")
		}
		packet, parseErr := wol.Parse(standard[:])
		if parseErr != nil || packet.MAC != mac || packet.Format != wol.Standard {
			t.Fatal("generated packet does not round-trip")
		}
	})
}
