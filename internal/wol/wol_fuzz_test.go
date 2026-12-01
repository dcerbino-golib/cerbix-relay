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
		f.Add(mac[:])
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) != 6 {
			return
		}
		before := bytes.Clone(data)
		var mac wol.MAC
		copy(mac[:], data)
		original := mac
		standard, err := wol.BuildStandard(mac)
		again, againErr := wol.BuildStandard(mac)
		if standard != again || err != againErr {
			t.Fatal("nondeterministic BuildStandard")
		}
		if mac != original || !bytes.Equal(data, before) {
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
		packet, parseErr := wol.Parse(standard[:])
		if parseErr != nil || packet.MAC != mac || packet.Format != wol.Standard {
			t.Fatal("generated packet does not round-trip")
		}
	})
}
