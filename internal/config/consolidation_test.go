package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestConsolidatedWireSchema(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var visit func(reflect.Type)
	visit = func(typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || seen[typ] {
			return
		}
		seen[typ] = true
		names := map[string]bool{}
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			name := field.Tag.Get("json")
			if field.Anonymous || field.PkgPath != "" || name == "" || strings.Contains(name, ",") || names[name] {
				t.Fatalf("unsupported schema field %s", field.Name)
			}
			names[name] = true
			ft := field.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			var raw string
			switch ft.Kind() {
			case reflect.Struct:
				raw = "{}"
			case reflect.Slice:
				raw = "[]"
			case reflect.String:
				raw = `"example"`
			case reflect.Bool:
				raw = "false"
			case reflect.Int64:
				raw = "1"
			default:
				t.Fatal("unsupported wire kind")
			}
			canonical := `{"` + name + `":` + raw + `}`
			d := json.NewDecoder(strings.NewReader(canonical))
			d.UseNumber()
			if err := scan(d, typ, "$", 0); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(canonical), reflect.New(typ).Interface()); err != nil {
				t.Fatal("scanner/json disagreement", err)
			}
			alternate := `{"` + strings.ToUpper(name) + `":` + raw + `}`
			d = json.NewDecoder(strings.NewReader(alternate))
			d.UseNumber()
			if err := scan(d, typ, "$", 0); err == nil {
				t.Fatal("case admitted")
			}
			escaped := fmt.Sprintf(`\u%04x`, name[0]) + name[1:]
			duplicate := `{"` + name + `":` + raw + `,"` + escaped + `":` + raw + `}`
			d = json.NewDecoder(strings.NewReader(duplicate))
			d.UseNumber()
			var ce *Error
			if err := scan(d, typ, "$", 0); !errors.As(err, &ce) || ce.Code != "duplicate" {
				t.Fatal("escape duplicate admitted", err)
			}
			visit(field.Type)
		}
	}
	visit(reflect.TypeOf(wireConfig{}))
}

type chunkReader struct {
	data     []byte
	chunk    int
	end      error
	together bool
	read     int
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.end
	}
	n := len(p)
	if n > r.chunk {
		n = r.chunk
	}
	if n > len(r.data) {
		n = len(r.data)
	}
	copy(p, r.data[:n])
	r.data = r.data[n:]
	r.read += n
	if len(r.data) == 0 && r.together {
		return n, r.end
	}
	return n, nil
}
func TestConsolidatedReaders(t *testing.T) {
	if MaxBytes != 65536 || MaxDepth != 12 {
		t.Fatal("decoder contract ceilings changed")
	}
	raw := example(t)
	want := mustDecode(t, raw)
	for _, chunk := range []int{1, 2, 7, 512, MaxBytes + 1} {
		for _, together := range []bool{false, true} {
			r := &chunkReader{data: raw, chunk: chunk, end: io.EOF, together: together}
			got, err := Decode(r)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("partial reader", chunk, err)
			}
			r = &chunkReader{data: raw, chunk: chunk, end: errors.New("PRIVATE_READER_VALUE"), together: together}
			got, err = Decode(r)
			if errorText(err) != "config: read at $" || !reflect.DeepEqual(got, Config{}) {
				t.Fatal("reader error", err)
			}
		}
	}
	for _, length := range []int{65535, 65536, 65537, 1 << 20} {
		data := append([]byte(`{"schema_version":1}`), bytes.Repeat([]byte(" "), length-len(`{"schema_version":1}`))...)
		r := &chunkReader{data: data, chunk: 7, end: io.EOF}
		_, err := Decode(r)
		if (err == nil) != (length <= 65536) || r.read > 65537 {
			t.Fatal("boundary", length, r.read, err)
		}
	}
}
func TestConsolidatedUnicode(t *testing.T) {
	for _, raw := range []string{`"\"\\\/\b\f\n\r\t"`, `"\ud800\udc00"`, `"\uDFFF"`, `"\ud800\\udc00"`, `"\ud800\uDFFF"`, `"\uDC00\uD800"`, `"\ud800\uZZZZ"`, `"\ufffd"`, `"é"`} {
		want := raw != `"\uDFFF"` && raw != `"\ud800\\udc00"` && raw != `"\uDC00\uD800"` && raw != `"\ud800\uZZZZ"`
		if strictUnicode([]byte(raw)) != want {
			t.Fatal("unicode predicate disagreement")
		}
	}
	for _, key := range []string{`\u017Fchema_version`, `SCHEMA_VERSION`, `schema_VerSion`} {
		_, err := decode([]byte(`{"` + key + `":1}`))
		if err == nil {
			t.Fatal("folded key")
		}
	}
	check(t, []byte(`{"schema_version":1,"logging":{"level":"\ufffd"}}`), "level")
}
func TestConsolidatedTypedBoundaries(t *testing.T) {
	base := mustDecode(t, example(t))
	typ := reflect.TypeOf(base.Limits)
	for _, rule := range []struct {
		group, field string
		min, max     int64
	}{
		{"SSDP", "MulticastTTL", 1, 2}, {"SSDP", "MXMaxSeconds", 1, 5}, {"WoL", "SendCount", 1, 3}, {"WoL", "RetryCount", 0, 0},
	} {
		for _, n := range []int64{rule.min - 1, rule.max + 1, 1<<63 - 1} {
			c := snapshot(base)
			reflect.ValueOf(&c).Elem().FieldByName(rule.group).FieldByName(rule.field).SetInt(n)
			if Validate(c) == nil {
				t.Fatal("typed protocol ceiling", rule.field)
			}
		}
	}

	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if field.Type.Kind() == reflect.Int {
			max := limitCeilings[field.Name]
			for _, n := range []int64{-1, 0, max + 1, 1<<63 - 1} {
				c := snapshot(base)
				reflect.ValueOf(&c.Limits).Elem().Field(i).SetInt(n)
				if Validate(c) == nil {
					t.Fatal("typed ceiling", field.Name)
				}
			}
		} else {
			for j := 0; j < 2; j++ {
				max := rateCeilings[field.Name][j]
				for _, n := range []int64{0, max + 1, 1<<63 - 1} {
					c := snapshot(base)
					reflect.ValueOf(&c.Limits).Elem().Field(i).Field(j).SetInt(n)
					if Validate(c) == nil {
						t.Fatal("typed rate ceiling", field.Name)
					}
				}
			}
		}
	}
	for mx := 1; mx <= 5; mx++ {
		for _, delta := range []time.Duration{-time.Nanosecond, 0, time.Millisecond} {
			c := snapshot(base)
			c.SSDP.MXMaxSeconds = mx
			c.SSDP.PendingTTL = time.Duration(mx*1000+1000)*time.Millisecond + delta
			err := Validate(c)
			if (err == nil) != (delta >= 0) {
				t.Fatal("D1 boundary", mx, delta, err)
			}
		}
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Interfaces = &Interfaces{} }, func(c *Config) { c.Interfaces.Device.Prefix = netip.Prefix{} },
		func(c *Config) { c.Interfaces.Client.Address = netip.Addr{} }, func(c *Config) { c.Devices[0].SSDP.Location.Hosts = make([]netip.Addr, 2) },
		func(c *Config) { c.Devices[0].SSDP.Location.Ports = make([]uint16, 17) },
	} {
		c := snapshot(base)
		change(&c)
		if Validate(c) == nil {
			t.Fatal("invalid typed object accepted")
		}
	}
}
func TestConsolidatedProtocolMatrix(t *testing.T) {
	base := mustDecode(t, example(t))
	for _, ssdp := range []bool{false, true} {
		for _, wake := range []bool{false, true} {
			c := snapshot(base)
			c.SSDP.Enabled = ssdp
			c.WoL.Enabled = wake
			c.Devices[0].SSDP.ST = nil
			c.Devices[0].SSDP.NT = nil
			c.Devices[0].SSDP.NTS = nil
			c.Devices[0].SSDP.Location = nil
			c.Devices[0].WoL = nil
			c.Directions = Directions{}
			if err := Validate(c); err != nil {
				t.Fatal("empty allowlists", err)
			}
			c.Devices[0].SSDP.NT = []string{"urn:example"}
			c.Devices[0].SSDP.NTS = []string{"ssdp:byebye"}
			if (Validate(c) == nil) != (!ssdp) {
				t.Fatal("notify direction")
			}
		}
	}
	// JSON MAC aliases must compare as the same binary identity.
	raw := string(example(t))
	var data map[string]any
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		t.Fatal(err)
	}
	original := data["devices"].([]any)[0].(map[string]any)
	original["wol"].(map[string]any)["mac"] = "02:00:00:00:00:ab"
	var copyDev map[string]any
	b, _ := json.Marshal(original)
	_ = json.Unmarshal(b, &copyDev)
	copyDev["id"] = "second"
	copyDev["address"] = "198.51.100.11"
	delete(copyDev, "ssdp")
	copyDev["wol"].(map[string]any)["mac"] = "02:00:00:00:00:AB"
	data["devices"] = []any{original, copyDev}
	b, _ = json.Marshal(data)
	_, err := decode(b)
	if errorText(err) != "config: duplicate at $.devices[1].wol.mac" {
		t.Fatal(err)
	}
}
func TestConsolidatedConcurrentOwnership(t *testing.T) {
	raw := example(t)
	want := mustDecode(t, raw)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				c, err := decode(raw)
				if err != nil || !reflect.DeepEqual(c, want) {
					t.Error("concurrent decode")
					return
				}
				c.Interfaces.Client.Name = "other"
				c.ClientSources[0] = netip.Prefix{}
				c.Devices[0].SSDP.NT[0] = "other"
				c.Devices[0].SSDP.NTS[0] = "other"
				c.Devices[0].SSDP.Location.Hosts[0] = netip.Addr{}
				c.Devices[0].SSDP.Location.Schemes[0] = "other"
				c.Devices[0].SSDP.Location.Ports[0] = 1
			}
		}()
	}
	wg.Wait()
	if !reflect.DeepEqual(want, mustDecode(t, raw)) {
		t.Fatal("shared storage")
	}
}

func TestConsolidatedMalformedBoundaries(t *testing.T) {
	for _, raw := range []string{`{"schema_version":1]`, `{"schema_version":1,"client_sources":["192.0.2.0/24"}`, `{"schema_version":01}`, `{"schema_version":1 "wol":{}}`} {
		if _, err := decode([]byte(raw)); err == nil {
			t.Fatal("malformed input admitted")
		}
	}
	raw := example(t)
	for _, end := range []error{io.EOF, errors.New("PRIVATE_READER_VALUE")} {
		r := &chunkReader{data: raw[:len(raw)/2], chunk: 7, end: end, together: true}
		_, err := Decode(r)
		if err == nil || strings.Contains(errorText(err), "PRIVATE_READER_VALUE") {
			t.Fatal("truncated reader", err)
		}
	}
}
