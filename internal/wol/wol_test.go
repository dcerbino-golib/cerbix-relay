package wol_test

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/dcerbino-golib/cerbix-relay/internal/wol"
)

var syntheticMAC = wol.MAC{0x02, 0x00, 0x00, 0x00, 0x00, 0x10}

// fixture is an independent wire-format oracle, not a call to BuildStandard.
// Every destination used here is synthetic.
func fixture(mac wol.MAC, thinQ bool) []byte {
	data := append(bytes.Repeat([]byte{0xff}, 6), bytes.Repeat(mac[:], 16)...)
	if thinQ {
		data = append(data, 0, 0, 0, 0, 0, 0, 'T', 'H', 'I', 'N', 'Q')
	}
	return data
}

func assertParse(t *testing.T, data []byte, want wol.Packet, wantErr error) {
	t.Helper()
	before := bytes.Clone(data)
	got, err := wol.Parse(data)
	if got != want || err != wantErr {
		t.Fatalf("Parse result = %v, %v; want %v, %v", got, err, want, wantErr)
	}
	if !bytes.Equal(data, before) {
		t.Fatal("Parse modified its input")
	}
	again, againErr := wol.Parse(data)
	if again != got || againErr != err {
		t.Fatal("Parse is not deterministic")
	}
	if !bytes.Equal(data, before) {
		t.Fatal("second Parse modified its input")
	}
}

func TestParse(t *testing.T) {
	standard := fixture(syntheticMAC, false)
	thinQ := fixture(syntheticMAC, true)
	tests := []struct {
		name string
		data []byte
		want wol.Packet
		err  error
	}{
		{"standard", standard, wol.Packet{MAC: syntheticMAC, Format: wol.Standard}, nil},
		{"thinq", thinQ, wol.Packet{MAC: syntheticMAC, Format: wol.ThinQ}, nil},
		{"nil", nil, wol.Packet{}, wol.ErrInvalidLength},
		{"empty", []byte{}, wol.Packet{}, wol.ErrInvalidLength},
		{"one-byte", []byte{0xff}, wol.Packet{}, wol.ErrInvalidLength},
		{"prefix-only", standard[:6], wol.Packet{}, wol.ErrInvalidLength},
		{"length-101", standard[:101], wol.Packet{}, wol.ErrInvalidLength},
		{"length-103", append(bytes.Clone(standard), 0), wol.Packet{}, wol.ErrInvalidLength},
		{"length-112", thinQ[:112], wol.Packet{}, wol.ErrInvalidLength},
		{"length-114", append(bytes.Clone(thinQ), 0), wol.Packet{}, wol.ErrInvalidLength},
		{"one-megabyte", make([]byte, 1<<20), wol.Packet{}, wol.ErrInvalidLength},
		{"standard-standard", append(bytes.Clone(standard), standard...), wol.Packet{}, wol.ErrInvalidLength},
		{"standard-thinq", append(bytes.Clone(standard), thinQ...), wol.Packet{}, wol.ErrInvalidLength},
		{"thinq-thinq", append(bytes.Clone(thinQ), thinQ...), wol.Packet{}, wol.ErrInvalidLength},
		{"unsupported-suffix", append(bytes.Clone(standard), make([]byte, 11)...), wol.Packet{}, wol.ErrInvalidThinQSuffix},
		{"extra-prefix-byte", append([]byte{0xff}, standard...), wol.Packet{}, wol.ErrInvalidLength},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertParse(t, tt.data, tt.want, tt.err)
		})
	}
}

func TestParseRejectsEveryPrefixAndMACMutation(t *testing.T) {
	for _, format := range []struct {
		name  string
		thinQ bool
	}{{"standard", false}, {"thinq", true}} {
		for i := 0; i < 6; i++ {
			t.Run(fmt.Sprintf("%s/prefix-%d", format.name, i), func(t *testing.T) {
				data := fixture(syntheticMAC, format.thinQ)
				data[i] ^= 1
				assertParse(t, data, wol.Packet{}, wol.ErrInvalidPrefix)
			})
		}
		for i := 0; i < 16*6; i++ {
			t.Run(fmt.Sprintf("%s/repetition-%02d/byte-%d", format.name, i/6, i%6), func(t *testing.T) {
				data := fixture(syntheticMAC, format.thinQ)
				// This mutation preserves a valid unicast destination even when
				// applied to the first repetition, but breaks consistency.
				data[6+i] ^= 0x10
				assertParse(t, data, wol.Packet{}, wol.ErrInconsistentMAC)
			})
		}
	}
}

func TestParseRejectsEveryThinQSuffixMutation(t *testing.T) {
	for i := 0; i < 11; i++ {
		t.Run(fmt.Sprintf("suffix-byte-%d", i), func(t *testing.T) {
			data := fixture(syntheticMAC, true)
			data[102+i] ^= 1
			assertParse(t, data, wol.Packet{}, wol.ErrInvalidThinQSuffix)
		})
	}
}

func TestDestinationValidation(t *testing.T) {
	tests := []struct {
		name string
		mac  wol.MAC
		err  error
	}{
		{"local-unicast", syntheticMAC, nil},
		{"another-local-unicast", wol.MAC{0x06, 0, 0, 0, 0, 0x20}, nil},
		{"synthetic-universal-unicast", wol.MAC{0, 0, 0, 0, 0, 1}, nil},
		{"zero", wol.MAC{}, wol.ErrInvalidMAC},
		{"broadcast", wol.MAC{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, wol.ErrInvalidMAC},
		{"multicast", wol.MAC{0x03, 0, 0, 0, 0, 0x10}, wol.ErrInvalidMAC},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, thinQ := range []bool{false, true} {
				want := wol.Packet{}
				if tt.err == nil {
					want = wol.Packet{MAC: tt.mac, Format: wol.Standard}
					if thinQ {
						want.Format = wol.ThinQ
					}
				}
				assertParse(t, fixture(tt.mac, thinQ), want, tt.err)
			}
			before := tt.mac
			data, err := wol.BuildStandard(tt.mac)
			if err != tt.err || tt.mac != before {
				t.Fatalf("BuildStandard error = %v; want %v; or MAC changed", err, tt.err)
			}
			if err != nil {
				if data != ([102]byte{}) {
					t.Fatal("BuildStandard returned nonzero data on error")
				}
				return
			}
			if !bytes.Equal(data[:], fixture(tt.mac, false)) {
				t.Fatal("BuildStandard differs from independent standard fixture")
			}
			assertParse(t, data[:], wol.Packet{MAC: tt.mac, Format: wol.Standard}, nil)
			again, againErr := wol.BuildStandard(tt.mac)
			if again != data || againErr != err {
				t.Fatal("BuildStandard is not deterministic")
			}
		})
	}
}

func TestThinQConversionAndOwnedResults(t *testing.T) {
	input := fixture(syntheticMAC, true)
	before := bytes.Clone(input)
	packet, err := wol.Parse(input)
	if err != nil {
		t.Fatal(err)
	}
	standard, err := wol.BuildStandard(packet.MAC)
	if err != nil {
		t.Fatal(err)
	}
	if len(standard) != 102 || !bytes.Equal(standard[:], fixture(syntheticMAC, false)) {
		t.Fatal("ThinQ conversion did not produce the standard packet")
	}
	if !bytes.Equal(input, before) {
		t.Fatal("conversion changed the input")
	}
	clear(input)
	if packet.MAC != syntheticMAC {
		t.Fatal("parsed result aliases the input")
	}
	clear(standard[:])
	fresh, err := wol.BuildStandard(syntheticMAC)
	if err != nil || !bytes.Equal(fresh[:], fixture(syntheticMAC, false)) {
		t.Fatal("generated results share mutable storage")
	}
}

func TestValidationOrder(t *testing.T) {
	prefixAndMAC := fixture(wol.MAC{}, false)
	prefixAndMAC[0] = 0
	macAndSuffix := fixture(wol.MAC{}, true)
	macAndSuffix[102] = 1
	repetitionsAndSuffix := fixture(syntheticMAC, true)
	repetitionsAndSuffix[12] ^= 0x10
	repetitionsAndSuffix[102] = 1
	tests := []struct {
		name string
		data []byte
		err  error
	}{
		{"length-before-content", make([]byte, 101), wol.ErrInvalidLength},
		{"prefix-before-destination", prefixAndMAC, wol.ErrInvalidPrefix},
		{"destination-before-suffix", macAndSuffix, wol.ErrInvalidMAC},
		{"repetitions-before-suffix", repetitionsAndSuffix, wol.ErrInconsistentMAC},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertParse(t, tt.data, wol.Packet{}, tt.err)
		})
	}
}

func TestRejectedLengthAllocationsDoNotScale(t *testing.T) {
	var result wol.Packet
	var err error
	measure := func(data []byte) float64 {
		return testing.AllocsPerRun(100, func() {
			result, err = wol.Parse(data)
		})
	}
	small := measure(make([]byte, 103))
	large := measure(make([]byte, 1<<20))
	if large > small {
		t.Fatalf("allocations scale with rejected length: small=%g, large=%g", small, large)
	}
	if result != (wol.Packet{}) || err != wol.ErrInvalidLength {
		t.Fatal("unexpected result while measuring rejected inputs")
	}
}
