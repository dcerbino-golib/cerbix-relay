package config

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

func acceptedInvariant(t testing.TB, c Config) {
	t.Helper()
	if c.SchemaVersion != 1 || len(c.Devices) > 64 || len(c.ClientSources) > 64 {
		t.Fatal("accepted cardinality/version")
	}
	if err := Validate(c); err != nil {
		t.Fatal("accepted config does not validate")
	}
	if c.Interfaces != nil && (!c.Interfaces.Client.Address.Is4() || !c.Interfaces.Device.Address.Is4() || c.Interfaces.Client.Prefix.Overlaps(c.Interfaces.Device.Prefix)) {
		t.Fatal("accepted network invariant")
	}
	if c.SSDP.PendingTTL < time.Duration(c.SSDP.MXMaxSeconds*1000+1000)*time.Millisecond {
		t.Fatal("pending invariant")
	}
	for _, d := range c.Devices {
		if !d.Address.Is4() {
			t.Fatal("accepted IPv6")
		}
		if d.WoL != nil {
			if _, err := wol.BuildStandard(d.WoL.MAC); err != nil {
				t.Fatal("accepted invalid MAC")
			}
		}
		if d.SSDP != nil && d.SSDP.Location != nil {
			l := d.SSDP.Location
			if len(l.Hosts) != 1 || l.Hosts[0] != d.Address {
				t.Fatal("accepted location")
			}
		}
	}
}
func FuzzDecode(f *testing.F) {
	for _, seed := range [][]byte{example(f), []byte(`{"schema_version":1}`), nil, []byte(`{"schema_version":1,"schema_\u0076ersion":1}`), []byte(`{"schema_version":1,"wol":{"enabled":null}}`), {0xff}, []byte(`{"schema_version":1,"logging":{"level":"\ud800"}}`)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		before := bytes.Clone(data)
		a, err := decode(data)
		b, again := decode(data)
		if !bytes.Equal(data, before) || !reflect.DeepEqual(a, b) || errorText(err) != errorText(again) {
			t.Fatal("ownership/determinism")
		}
		if err != nil {
			if !reflect.DeepEqual(a, Config{}) {
				t.Fatal("partial result")
			}
			return
		}
		if len(data) > MaxBytes {
			t.Fatal("accepted oversize")
		}
		acceptedInvariant(t, a)
	})
}

// A fresh base for every invocation makes mutable ownership explicit, including
// nested pointers and slices. The target mutates typed values, not JSON syntax.
func FuzzValidate(f *testing.F) {
	base := example(f)
	for i := byte(0); i < 24; i++ {
		seed := make([]byte, 10)
		seed[0] = i
		f.Add(seed)
	}
	f.Add([]byte{0, 255, 255, 255, 255, 255, 255, 255, 255})
	// Include accepted values as well as negative seeds so invariants run from
	// the initial corpus rather than relying on mutations to discover validity.
	for _, seed := range []struct {
		selector byte
		value    int64
		text     string
	}{
		{0, 1, ""}, {1, int64(10 * time.Second), ""}, {2, int64(2 * time.Second), ""}, {3, int64(200 * time.Millisecond), ""},
		{4, 41900, ""}, {5, 9, ""}, {6, 1024, ""}, {7, 65536, ""}, {8, 0, "client0"}, {9, 0, "screen-example"},
		{10, 0, "lg-thinq"}, {11, 0, "urn:example"}, {12, 0, "ssdp:byebye"}, {13, 0, "http"},
		{14, 0, "198.51.100.10"}, {15, 0, "192.0.2.0/24"}, {17, 0, "client-to-device"}, {22, 50, ""}, {23, 0, "info"},
	} {
		data := make([]byte, 9)
		data[0] = seed.selector
		binary.LittleEndian.PutUint64(data[1:], uint64(seed.value))
		data = append(data, seed.text...)
		f.Add(data)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 9 {
			return
		}
		c := mustDecode(t, base)
		n := int64(binary.LittleEndian.Uint64(data[1:9]))
		text := string(data[9:])
		switch data[0] % 24 {
		case 0:
			c.SchemaVersion = int(n)
		case 1:
			c.SSDP.PendingTTL = time.Duration(n)
		case 2:
			c.WoL.Cooldown = time.Duration(n)
		case 3:
			c.WoL.SendInterval = time.Duration(n)
		case 4:
			c.SSDP.QueryPort = uint16(n)
		case 5:
			c.WoL.Port = uint16(n)
		case 6:
			c.Limits.PendingTotal = int(n)
		case 7:
			c.Limits.ResponseBytesPerRequest = int(n)
		case 8:
			c.Interfaces.Client.Name = text
		case 9:
			c.Devices[0].ID = text
		case 10:
			c.Devices[0].SSDP.Profile = Profile(text)
		case 11:
			c.Devices[0].SSDP.ST = []string{text}
		case 12:
			c.Devices[0].SSDP.NTS = []string{text}
		case 13:
			c.Devices[0].SSDP.Location.Schemes = []string{text}
		case 14:
			c.Devices[0].Address, _ = netip.ParseAddr(text)
		case 15:
			c.Interfaces.Client.Prefix, _ = netip.ParsePrefix(text)
		case 16:
			c.ClientSources = []netip.Prefix{{}}
		case 17:
			c.Directions.Wake = Direction(text)
		case 18:
			c.Interfaces = nil
		case 19:
			c.Devices[0].SSDP.Location = nil
		case 20:
			copy(c.Devices[0].WoL.MAC[:], data[1:7])
		case 21:
			c.Devices = make([]Device, int(data[1])%67)
		case 22:
			c.Limits.SearchGlobal.PerSecond = int(n)
		case 23:
			c.LoggingLevel = text
		}
		// Validate must not mutate even configurations containing invalid values.
		before := snapshot(c)
		err := Validate(c)
		again := Validate(c)
		if errorText(err) != errorText(again) || !reflect.DeepEqual(before, snapshot(c)) {
			t.Fatal("validation ownership/determinism")
		}
		if err == nil {
			acceptedInvariant(t, c)
		}
	})
}

// snapshot is a deep, typed copy, also usable on invalid configurations.
func snapshot(c Config) Config {
	if c.Interfaces != nil {
		p := *c.Interfaces
		c.Interfaces = &p
	}
	c.ClientSources = append([]netip.Prefix(nil), c.ClientSources...)
	c.Devices = append([]Device(nil), c.Devices...)
	for i := range c.Devices {
		d := &c.Devices[i]
		if d.WoL != nil {
			p := *d.WoL
			d.WoL = &p
		}
		if d.SSDP != nil {
			p := *d.SSDP
			d.SSDP = &p
			p.ST = append([]string(nil), p.ST...)
			p.NT = append([]string(nil), p.NT...)
			p.NTS = append([]string(nil), p.NTS...)
			if p.Location != nil {
				l := *p.Location
				p.Location = &l
				l.Hosts = append([]netip.Addr(nil), l.Hosts...)
				l.Schemes = append([]string(nil), l.Schemes...)
				l.Ports = append([]uint16(nil), l.Ports...)
				*p.Location = l
			}
			*d.SSDP = p
		}
	}
	return c
}
