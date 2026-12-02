package ssdp

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func TestConsolidatedSyntaxTokenAndBits(t *testing.T) {
	for i := 0; i < 256; i++ {
		c := byte(i)
		want := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))
		if token(string([]byte{c})) != want {
			t.Fatalf("token byte %d", i)
		}
	}
	if token("") {
		t.Fatal("empty token")
	}
	names := strings.Fields("host man mx st nt nts usn location cache-control server ext date content-length user-agent bootid.upnp.org configid.upnp.org nextbootid.upnp.org searchport.upnp.org securelocation.upnp.org cpfn.upnp.org cpuuid.upnp.org")
	var used uint32
	for _, n := range names {
		b := criticalBit(n)
		if b == 0 || b&(b-1) != 0 || used&b != 0 {
			t.Fatal("bit collision or omission")
		}
		used |= b
	}
	if used != (1<<21)-1 || criticalBit("x-unknown") != 0 {
		t.Fatal("bit domain")
	}
	if !reflect.DeepEqual(names, criticalNames) {
		t.Fatal("test/documented set differs")
	}
	t.Log("256 token bytes; 21 distinct bits; documented/test list matched")
}
func TestConsolidatedSyntaxReadLine(t *testing.T) {
	for n := 0; n <= 1024; n++ {
		prefix := []byte("prefix")
		raw := append(prefix, []byte(strings.Repeat("a", n)+"\r\nTAIL")...)
		for _, limit := range []int{n + 1, n + 2, n + 3} {
			line, next, err := readLine(raw, len(prefix), limit)
			if limit < n+2 {
				if err != ErrLineSize {
					t.Fatal("short boundary")
				}
			} else if err != nil || len(line) != n || next != len(prefix)+n+2 || string(raw[next:]) != "TAIL" {
				t.Fatal("cursor boundary")
			}
		}
	}
	for n := 1; n <= 1024; n++ {
		_, _, err := readLine([]byte(strings.Repeat("a", n+1)), 0, n)
		if err != ErrLineSize {
			t.Fatal("unterminated long line")
		}
	}
	t.Log("1025 exact-line/cursor cases, adjacent limits and unterminated long lines")
}
func TestConsolidatedSyntaxFramingAndOwnership(t *testing.T) {
	frames := [][]byte{synthetic("M-SEARCH * HTTP/1.1", "X: a"), synthetic("NOTIFY * HTTP/1.1", "X: a"), synthetic("HTTP/1.1 200 OK", "X: a")}
	frames = append(frames, bytes.Repeat(frames[2], 2))
	checks := 0
	for _, raw := range frames {
		for i := 0; i < len(raw); i++ {
			for _, c := range []byte{'\r', '\n'} {
				if raw[i] != '\r' && raw[i] != '\n' {
					bad := bytes.Clone(raw)
					bad[i] = c
					got, err := consolidatedParse(t, bad, DefaultLimits())
					if err == nil || got != nil {
						t.Fatal("isolated CR/LF accepted")
					}
					checks++
				}
			}
			if raw[i] == '\r' || raw[i] == '\n' {
				bad := bytes.Clone(raw)
				bad[i] = 'x'
				got, err := consolidatedParse(t, bad, DefaultLimits())
				if err == nil || got != nil {
					t.Fatal("separator mutation accepted")
				}
				checks++
			}
			cut := raw[:i]
			got, err := consolidatedParse(t, cut, DefaultLimits())
			completePrefix := len(raw) == 2*len(frames[2]) && i == len(frames[2])
			if completePrefix {
				if err != nil || len(got) != 1 {
					t.Fatal("complete prefix")
				}
			} else if err == nil || got != nil {
				t.Fatal("partial result")
			}
		}
	}
	for i := 0; i < 256; i++ {
		c := byte(i)
		raw := synthetic("HTTP/1.1 200 OK", "X:a"+string([]byte{c})+"b")
		got, err := consolidatedParse(t, raw, DefaultLimits())
		allowed := c == '\t' || c >= 32 && c != 127
		if allowed {
			if err != nil || got[0].Headers[0].Value != "a"+string([]byte{c})+"b" {
				t.Fatal("value preservation")
			}
		} else if err == nil || got != nil {
			t.Fatal("control accepted")
		}
	}
	raw := bytes.Repeat(synthetic("HTTP/1.1 200 OK", "X: untouched"), 2)
	got, err := consolidatedParse(t, raw, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	clear(raw)
	vs := got[0].Values("x")
	vs[0] = "changed"
	got[0].Headers[0].Value = "changed"
	if got[1].Headers[0].Value != " untouched" {
		t.Fatal("ownership")
	}
	t.Logf("%d CR/LF mutations; all truncation offsets; 256 value bytes; nonempty multi-message ownership", checks)
}

// Every probe checks input immutability and atomic errors, including failures.
func consolidatedParse(t testing.TB, data []byte, limits Limits) ([]Message, error) {
	t.Helper()
	before := bytes.Clone(data)
	m, e := ParseDatagram(data, limits)
	again, e2 := ParseDatagram(data, limits)
	if !bytes.Equal(data, before) || e != e2 || !reflect.DeepEqual(m, again) || e != nil && m != nil {
		t.Fatal("syntax ownership/determinism/atomicity")
	}
	return m, e
}
func TestConsolidatedEmptyLookup(t *testing.T) {
	m := Message{Headers: []Header{{"x", "value"}}}
	if m.Values("") != nil {
		t.Fatal("empty lookup")
	}
}
