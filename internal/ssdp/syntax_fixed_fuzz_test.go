package ssdp

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"testing"
)

func FuzzParseDatagramFixed(f *testing.F) {
	for i := byte(0); i < 16; i++ {
		f.Add(i, []byte("synthetic"))
	}
	for _, raw := range [][]byte{nil, []byte("bad\n\n"), synthetic("HTTP/1.1 200 OK", "ST:a", "st:b"), bytes.Repeat(synthetic("HTTP/1.1 200 OK", "X: v"), 8)} {
		f.Add(byte(1), raw)
	}
	f.Fuzz(func(t *testing.T, selector byte, data []byte) {
		limits := Limits{8192, 8, 64, 1024} // Independent contract ceilings, not runtime defaults.
		raw := bytes.Clone(data)
		positive := selector&1 == 0
		if positive {
			value := hex.EncodeToString(data[:min(len(data), 128)])
			start := "HTTP/1.1 200 OK"
			count := 1
			switch selector % 3 {
			case 0:
				start = "M-SEARCH * HTTP/1.1"
			case 1:
				start = "NOTIFY * HTTP/1.1"
			case 2:
				count = 1 + int(selector%8)
			}
			raw = bytes.Repeat([]byte(start+"\r\nX-Generated:"+value+"\r\n\r\n"), count)
		}
		got, err := consolidatedParse(t, raw, limits)
		if err != nil {
			if positive || !knownError(err) {
				t.Fatal("positive generator rejected or nonstatic error")
			}
			return
		}
		assertWire(t, raw, limits, got)
		snapshot := cloneMessages(got)
		clear(raw)
		if !reflect.DeepEqual(snapshot, got) {
			t.Fatal("input alias")
		}
		for i := range got {
			if len(got[i].Headers) == 0 {
				continue
			}
			values := got[i].Values(got[i].Headers[0].Name)
			values[0] = "changed"
			if !reflect.DeepEqual(snapshot, got) {
				t.Fatal("lookup alias")
			}
		}
		for i := range got {
			if len(got[i].Headers) == 0 {
				continue
			}
			got[i].Headers[0].Value = "changed"
			for j := i + 1; j < len(got); j++ {
				if !reflect.DeepEqual(got[j], snapshot[j]) {
					t.Fatal("cross-message alias")
				}
			}
		}
	})
}
