package ssdp

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// All fixtures are synthetic and are not captures of LG device traffic.
func synthetic(start string, headers ...string) []byte {
	return []byte(start + "\r\n" + strings.Join(headers, "\r\n") + func() string {
		if len(headers) > 0 {
			return "\r\n"
		}
		return ""
	}() + "\r\n")
}

var criticalNames = []string{"host", "man", "mx", "st", "nt", "nts", "usn", "location", "cache-control", "server", "ext", "date", "content-length", "user-agent", "bootid.upnp.org", "configid.upnp.org", "nextbootid.upnp.org", "searchport.upnp.org", "securelocation.upnp.org", "cpfn.upnp.org", "cpuuid.upnp.org"}

func cloneMessages(in []Message) []Message {
	if in == nil {
		return nil
	}
	out := make([]Message, len(in))
	for i, m := range in {
		out[i] = m
		out[i].StartLine = strings.Clone(m.StartLine)
		if m.Headers != nil {
			out[i].Headers = make([]Header, len(m.Headers))
			for j, h := range m.Headers {
				out[i].Headers[j] = Header{strings.Clone(h.Name), strings.Clone(h.Value)}
			}
		}
	}
	return out
}
func check(t *testing.T, data []byte, l Limits, want error) []Message {
	t.Helper()
	before := bytes.Clone(data)
	got, err := ParseDatagram(data, l)
	again, err2 := ParseDatagram(data, l)
	if err != want {
		t.Fatalf("error %v; want %v", err, want)
	}
	if err != err2 || !reflect.DeepEqual(got, again) || !bytes.Equal(data, before) {
		t.Fatal("nondeterminism or input mutation")
	}
	if err != nil && got != nil {
		t.Fatal("partial result")
	}
	return got
}
func TestMessageKindsAndHeaders(t *testing.T) {
	for _, tt := range []struct {
		line string
		kind MessageKind
	}{{"M-SEARCH * HTTP/1.1", Search}, {"NOTIFY * HTTP/1.1", Notify}, {"HTTP/1.1 200 OK", Response}} {
		t.Run(tt.line, func(t *testing.T) {
			got := check(t, synthetic(tt.line, "hOsT: \t192.0.2.1:1900 \t", "EXT:", "X-Example:One", "x-example: Two", "X-URI: http://198.51.100.10/HTTP/1.1 200 OK"), DefaultLimits(), nil)
			if len(got) != 1 || got[0].Kind != tt.kind || got[0].StartLine != tt.line {
				t.Fatal("kind/start")
			}
			if !reflect.DeepEqual(got[0].Values("HOST"), []string{" \t192.0.2.1:1900 \t"}) || !reflect.DeepEqual(got[0].Values("ext"), []string{""}) {
				t.Fatal("raw whitespace or empty lost")
			}
			if !reflect.DeepEqual(got[0].Values("X-EXAMPLE"), []string{"One", " Two"}) || got[0].Values("missing") != nil || got[0].Values("bad name") != nil || got[0].Values("\u212A") != nil {
				t.Fatal("lookup")
			}
			values := got[0].Values("x-example")
			values[0] = "changed"
			if got[0].Headers[2].Value != "One" {
				t.Fatal("lookup alias")
			}
		})
		// Missing semantic fields and empty values are deliberately not rejected.
		check(t, synthetic(tt.line), DefaultLimits(), nil)
	}
	got := check(t, synthetic("HTTP/1.1 200 OK", "X-Opaque: \x80\xff\t \"A\\B\""), DefaultLimits(), nil)
	if got[0].Headers[0].Value != " \x80\xff\t \"A\\B\"" {
		t.Fatal("opaque bytes changed")
	}
	for _, name := range []string{"!#$%&'*+-.^_`|~", "a0-Z.ORG"} {
		check(t, synthetic("NOTIFY * HTTP/1.1", name+": value"), DefaultLimits(), nil)
	}
}
func TestRejections(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		err  error
	}{
		{"nil", nil, ErrEmpty}, {"empty", []byte{}, ErrEmpty},
		{"unknown-start", synthetic("GET / HTTP/1.1"), ErrStartLine}, {"status", synthetic("HTTP/1.1 201 OK"), ErrStartLine},
		{"case-start", synthetic("m-search * HTTP/1.1"), ErrStartLine}, {"extra-space", synthetic("M-SEARCH  * HTTP/1.1"), ErrStartLine},
		{"trailing-start-space", synthetic("NOTIFY * HTTP/1.1 "), ErrStartLine},
		{"short-start", []byte("HTTP/1.1 200 OK"), ErrTruncated}, {"blank-start", []byte("\r\n\r\n"), ErrStartLine},
		{"lf", []byte("HTTP/1.1 200 OK\n\n"), ErrFraming}, {"cr", []byte("HTTP/1.1 200 OK\rX"), ErrFraming},
		{"end-cr", []byte("HTTP/1.1 200 OK\r"), ErrTruncated}, {"no-separator", []byte("HTTP/1.1 200 OK\r\n"), ErrTruncated},
		{"header-truncated", []byte("HTTP/1.1 200 OK\r\nX: value"), ErrTruncated},
		{"fold-space", synthetic("HTTP/1.1 200 OK", "X: a", " continuation"), ErrHeader},
		{"fold-tab", synthetic("HTTP/1.1 200 OK", "\tX: a"), ErrHeader},
		{"no-colon", synthetic("HTTP/1.1 200 OK", "X"), ErrHeader},
		{"empty-name", synthetic("HTTP/1.1 200 OK", ": value"), ErrHeader},
		{"before-colon", synthetic("HTTP/1.1 200 OK", "X : value"), ErrHeader},
		{"header-name-unicode", synthetic("HTTP/1.1 200 OK", "X-\u212A: value"), ErrHeader},
		{"transfer", synthetic("HTTP/1.1 200 OK", "tRaNsFeR-EnCoDiNg:"), ErrTransferEncoding},
		{"response-body", append(synthetic("HTTP/1.1 200 OK"), []byte("body\r\n\r\n")...), ErrStartLine},
		{"search-body", append(synthetic("M-SEARCH * HTTP/1.1"), []byte("body")...), ErrConcatenation},
		{"trailing-spaces", append(synthetic("HTTP/1.1 200 OK"), []byte(" \t")...), ErrTruncated},
		{"extra-blank", append(synthetic("HTTP/1.1 200 OK"), []byte("\r\n")...), ErrStartLine},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) { check(t, tt.data, DefaultLimits(), tt.err) })
	}
	for c := byte(0); c < 128; c++ {
		if c >= 32 && c != 127 || c == '\t' {
			continue
		}
		want := ErrControl
		if c == '\r' || c == '\n' {
			want = ErrFraming
		}
		t.Run(fmt.Sprintf("control-%d", c), func(t *testing.T) {
			check(t, synthetic("HTTP/1.1 200 OK", "X: a"+string([]byte{c})+"b"), DefaultLimits(), want)
		})
	}
	for _, c := range []byte{'(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}', ' ', '\t', 0x80} {
		if c == ':' {
			continue
		} // The first colon is the separator; later colons belong to the value.
		check(t, synthetic("HTTP/1.1 200 OK", "A"+string([]byte{c})+"B: v"), DefaultLimits(), ErrHeader)
	}
}
func TestContentLengthAndCriticalDuplicates(t *testing.T) {
	for _, v := range []string{"0", " 0", "\t0 \t"} {
		check(t, synthetic("HTTP/1.1 200 OK", "Content-Length:"+v), DefaultLimits(), nil)
	}
	for _, v := range []string{"", " ", "00", "+0", "-0", "0,0", "0.0", "0e0", "1", "999999999999999999999999999999", "0 0"} {
		check(t, synthetic("HTTP/1.1 200 OK", "Content-Length:"+v), DefaultLimits(), ErrContentLength)
	}
	for _, name := range criticalNames {
		t.Run(name, func(t *testing.T) {
			v := "example"
			if name == "content-length" {
				v = "0"
			}
			for _, second := range []string{name, strings.ToUpper(name)} {
				check(t, synthetic("HTTP/1.1 200 OK", name+":"+v, second+":"+v), DefaultLimits(), ErrDuplicateHeader)
			}
		})
	}
	check(t, synthetic("HTTP/1.1 200 OK", "Transfer-Encoding: chunked", "Content-Length: 0"), DefaultLimits(), ErrTransferEncoding)
	check(t, synthetic("HTTP/1.1 200 OK", "Content-Length: 0", "content-length: invalid"), DefaultLimits(), ErrDuplicateHeader)
}
func TestConcatenation(t *testing.T) {
	a := synthetic("HTTP/1.1 200 OK", "ST: urn:example:one", "LOCATION: http://192.0.2.10/one")
	b := synthetic("HTTP/1.1 200 OK", "ST: urn:example:two", "LOCATION: http://198.51.100.10/two")
	for _, n := range []int{1, 2, 8} {
		data := bytes.Clone(a)
		for i := 1; i < n; i++ {
			data = append(data, b...)
		}
		got := check(t, data, DefaultLimits(), nil)
		if len(got) != n {
			t.Fatal("message count")
		}
		if n > 1 && got[1].Headers[0].Value != " urn:example:two" {
			t.Fatal("messages merged")
		}
	}
	check(t, bytes.Repeat(a, 9), DefaultLimits(), ErrMessageCount)
	for _, left := range []string{"M-SEARCH * HTTP/1.1", "NOTIFY * HTTP/1.1", "HTTP/1.1 200 OK"} {
		for _, right := range []string{"M-SEARCH * HTTP/1.1", "NOTIFY * HTTP/1.1", "HTTP/1.1 200 OK"} {
			if left == right && left == "HTTP/1.1 200 OK" {
				continue
			}
			check(t, append(synthetic(left), synthetic(right)...), DefaultLimits(), ErrConcatenation)
		}
	}
	check(t, append(bytes.Clone(a), []byte("HTTP/1.1 200 OK\r\nX: v\r\n")...), DefaultLimits(), ErrTruncated)
	check(t, append(bytes.Clone(a), synthetic("HTTP/1.1 200 OK", "ST: a", "st: a")...), DefaultLimits(), ErrDuplicateHeader)
	check(t, append(bytes.Clone(a), []byte("garbage\r\n\r\n")...), DefaultLimits(), ErrStartLine)
}

func nearLimit() []byte {
	const start = "HTTP/1.1 200 OK\r\n"
	var b strings.Builder
	b.WriteString(start)
	remaining := MaxDatagramBytes - len(start) - 2
	for i := 0; i < 64; i++ {
		lineBytes := remaining / (64 - i)
		name := fmt.Sprintf("X-%02d:", i)
		b.WriteString(name)
		b.WriteString(strings.Repeat("x", lineBytes-len(name)-2))
		b.WriteString("\r\n")
		remaining -= lineBytes
	}
	b.WriteString("\r\n")
	return []byte(b.String())
}
func TestLimits(t *testing.T) {
	base := DefaultLimits()
	minimal := synthetic("HTTP/1.1 200 OK")
	for _, field := range []string{"DatagramBytes", "Messages", "Headers", "LineBytes"} {
		max := reflect.ValueOf(base).FieldByName(field).Int()
		for _, v := range []int64{-1, 0, max + 1, 1<<63 - 1} {
			l := base
			reflect.ValueOf(&l).Elem().FieldByName(field).SetInt(v)
			check(t, minimal, l, ErrLimits)
		}
	}
	l := base
	l.DatagramBytes = 10
	check(t, minimal, l, ErrLimits)
	l = base
	l.Messages = 1
	check(t, append(bytes.Clone(minimal), minimal...), l, ErrMessageCount)
	l = base
	l.Headers = 1
	check(t, synthetic("HTTP/1.1 200 OK", "X:a"), l, nil)
	check(t, synthetic("HTTP/1.1 200 OK", "X:a", "Y:b"), l, ErrHeaderCount)
	headers := make([]string, 64)
	for i := range headers {
		headers[i] = "X: v"
	}
	check(t, synthetic("HTTP/1.1 200 OK", headers...), base, nil)
	check(t, synthetic("HTTP/1.1 200 OK", append(headers, "X: v")...), base, ErrHeaderCount)
	l = base
	l.DatagramBytes = len(minimal)
	l.LineBytes = len(minimal)
	check(t, minimal, l, nil)
	l.DatagramBytes--
	l.LineBytes--
	check(t, minimal, l, ErrDatagramSize)
	l = base
	l.LineBytes = 17
	check(t, minimal, l, nil)
	l.LineBytes = 16
	check(t, minimal, l, ErrLineSize)
	for _, n := range []int{1023, 1024, 1025} {
		data := synthetic("HTTP/1.1 200 OK", "X:"+strings.Repeat("x", n-4))
		want := error(nil)
		if n > 1024 {
			want = ErrLineSize
		}
		check(t, data, base, want)
	}
	check(t, nearLimit(), base, nil)
	check(t, append(nearLimit(), 'x'), base, ErrDatagramSize)
	check(t, make([]byte, 1<<20), base, ErrDatagramSize)
	l = Limits{1, 1, 1, 1}
	if l.Validate() != nil {
		t.Fatal("small positive limits should be valid")
	}
	check(t, minimal, l, ErrDatagramSize)
}
func TestOwnershipAndErrorPrecedence(t *testing.T) {
	raw := bytes.Repeat(synthetic("HTTP/1.1 200 OK", "X-Example: v"), 2)
	before := bytes.Clone(raw)
	got := check(t, raw, DefaultLimits(), nil)
	snapshot := cloneMessages(got)
	clear(raw)
	if !reflect.DeepEqual(got, snapshot) {
		t.Fatal("input alias")
	}
	got[0].Headers[0].Value = "changed"
	if got[1].Headers[0].Value != " v" {
		t.Fatal("message alias")
	}
	fresh := check(t, before, DefaultLimits(), nil)
	if !reflect.DeepEqual(fresh, snapshot) {
		t.Fatal("result alias")
	}
	check(t, make([]byte, MaxDatagramBytes+1), Limits{}, ErrLimits)
	check(t, make([]byte, MaxDatagramBytes+1), DefaultLimits(), ErrDatagramSize)
	l := DefaultLimits()
	l.Headers = 1
	check(t, synthetic("HTTP/1.1 200 OK", "X:v", "invalid"), l, ErrHeaderCount)
	check(t, synthetic("HTTP/1.1 200 OK", "PRIVATE_MARKER no colon"), DefaultLimits(), ErrHeader)
}
func TestConcurrentParsing(t *testing.T) {
	raw := nearLimit()
	want := check(t, raw, DefaultLimits(), nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				got, err := ParseDatagram(raw, DefaultLimits())
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Error("concurrent parsing")
					return
				}
				got[0].Headers[0].Value = "owned"
			}
		}()
	}
	wg.Wait()
}
