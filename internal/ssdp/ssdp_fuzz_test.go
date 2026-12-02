package ssdp

import (
	"bytes"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

var headerTokenOracle = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
var zeroLengthOracle = regexp.MustCompile("^[ \t]*0[ \t]*$")

// oracle independently verifies accepted datagrams using complete delimiter
// splitting instead of the production cursor, token predicate, or bitset.
// This is an assertion oracle for accepted inputs, not a second runtime parser.
func assertWire(t testing.TB, data []byte, l Limits, messages []Message) {
	t.Helper()
	if l.DatagramBytes < 1 || l.DatagramBytes > 8192 || l.Messages < 1 || l.Messages > 8 || l.Headers < 1 || l.Headers > 64 || l.LineBytes < 1 || l.LineBytes > 1024 || l.LineBytes > l.DatagramBytes || len(data) == 0 || len(data) > l.DatagramBytes {
		t.Fatal("accepted invalid size/limits")
	}
	blocks := bytes.Split(data, []byte("\r\n\r\n"))
	if len(blocks) < 2 || len(blocks[len(blocks)-1]) != 0 || len(blocks)-1 != len(messages) || len(messages) > l.Messages {
		t.Fatal("inconsistent framing/count")
	}
	critical := make(map[string]bool)
	for _, n := range strings.Fields("host man mx st nt nts usn location cache-control server ext date content-length user-agent bootid.upnp.org configid.upnp.org nextbootid.upnp.org searchport.upnp.org securelocation.upnp.org cpfn.upnp.org cpuuid.upnp.org") {
		critical[n] = true
	}
	for i, block := range blocks[:len(blocks)-1] {
		lines := bytes.Split(block, []byte("\r\n"))
		m := messages[i]
		if len(lines)-1 != len(m.Headers) || len(m.Headers) > l.Headers {
			t.Fatal("header count invariant")
		}
		var want MessageKind
		switch string(lines[0]) {
		case "M-SEARCH * HTTP/1.1":
			want = Search
		case "NOTIFY * HTTP/1.1":
			want = Notify
		case "HTTP/1.1 200 OK":
			want = Response
		default:
			t.Fatal("unrecognized start")
		}
		if m.Kind != want || m.StartLine != string(lines[0]) || len(messages) > 1 && want != Response {
			t.Fatal("kind/start invariant")
		}
		seen := make(map[string]bool)
		for j, line := range lines {
			if len(line)+2 > l.LineBytes {
				t.Fatal("line bound")
			}
			for _, c := range line {
				if c < 32 && c != 9 || c == 127 {
					t.Fatal("control byte admitted")
				}
			}
			if j == 0 {
				continue
			}
			parts := bytes.SplitN(line, []byte(":"), 2)
			if len(parts) != 2 || !headerTokenOracle.Match(parts[0]) {
				t.Fatal("header syntax invariant")
			}
			name := strings.ToLower(string(parts[0]))
			value := string(parts[1])
			h := m.Headers[j-1]
			if h.Name != name || h.Value != value {
				t.Fatal("header bytes/order changed")
			}
			if name == "transfer-encoding" {
				t.Fatal("transfer encoding admitted")
			}
			if critical[name] && seen[name] {
				t.Fatal("critical duplicate admitted")
			}
			seen[name] = true
			if name == "content-length" && !zeroLengthOracle.Match(parts[1]) {
				t.Fatal("content length invariant")
			}
		}
		if l.LineBytes < 2 {
			t.Fatal("separator line bound")
		}
	}
}
func knownError(err error) bool {
	for _, e := range []error{ErrLimits, ErrDatagramSize, ErrEmpty, ErrLineSize, ErrFraming, ErrTruncated, ErrControl, ErrStartLine, ErrHeader, ErrHeaderCount, ErrDuplicateHeader, ErrTransferEncoding, ErrContentLength, ErrMessageCount, ErrConcatenation} {
		if err == e {
			return true
		}
	}
	return false
}
func FuzzParseDatagram(f *testing.F) {
	l := DefaultLimits()
	seeds := [][]byte{
		nil, synthetic("M-SEARCH * HTTP/1.1", "ST: urn:example"), synthetic("NOTIFY * HTTP/1.1", "NT: urn:example"),
		synthetic("HTTP/1.1 200 OK", "EXT:"), bytes.Repeat(synthetic("HTTP/1.1 200 OK", "X: v"), 2),
		bytes.Repeat(synthetic("HTTP/1.1 200 OK"), 8), bytes.Repeat(synthetic("HTTP/1.1 200 OK"), 9),
		synthetic("HTTP/1.1 200 OK", "Host: a", "HOST: b"), synthetic("HTTP/1.1 200 OK", "Content-Length: \t0 "),
		synthetic("HTTP/1.1 200 OK", "Transfer-Encoding: chunked"), []byte("HTTP/1.1 200 OK\n\n"), nearLimit(),
	}
	for _, seed := range seeds {
		f.Add(seed, l.DatagramBytes, l.Messages, l.Headers, l.LineBytes)
	}
	f.Add([]byte("x"), 0, 1, 1, 1)
	f.Add(synthetic("HTTP/1.1 200 OK"), 100, 1, 1, 17)
	f.Fuzz(func(t *testing.T, data []byte, datagram, messages, headers, line int) {
		limits := Limits{datagram, messages, headers, line}
		input := bytes.Clone(data)
		got, err := ParseDatagram(input, limits)
		again, err2 := ParseDatagram(input, limits)
		if err != err2 || !reflect.DeepEqual(got, again) || !bytes.Equal(input, data) {
			t.Fatal("nondeterminism or input mutation")
		}
		if err != nil {
			if got != nil || !knownError(err) {
				t.Fatal("partial result or nonstatic error")
			}
			return
		}
		assertWire(t, data, limits, got)
		snapshot := cloneMessages(got)
		for i := range input {
			input[i] ^= 0xff
		}
		if !reflect.DeepEqual(got, snapshot) {
			t.Fatal("input alias")
		}
		for i := range got {
			if len(got[i].Headers) > 0 {
				values := got[i].Values(got[i].Headers[0].Name)
				if len(values) == 0 {
					t.Fatal("lookup missing")
				}
				values[0] = "owned lookup"
				if !reflect.DeepEqual(got, snapshot) {
					t.Fatal("lookup alias")
				}
			}
		}
		for i := range got {
			if len(got[i].Headers) > 0 {
				got[i].Headers[0].Value = "owned result"
			}
			for j := i + 1; j < len(got); j++ {
				if !reflect.DeepEqual(got[j], snapshot[j]) {
					t.Fatal("message header alias")
				}
			}
		}

		if !reflect.DeepEqual(again, snapshot) {
			t.Fatal("parse result alias")
		}
	})
}
