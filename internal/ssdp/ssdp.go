// Package ssdp parses header-only SSDP datagrams without network operations.
// It checks syntax and framing, not field semantics or traffic authorization.
package ssdp

import "errors"

const (
	MaxDatagramBytes = 8192
	MaxMessages      = 8
	MaxHeaders       = 64
	MaxLineBytes     = 1024
)

type MessageKind uint8

const (
	Search MessageKind = iota + 1
	Notify
	Response
)

// Header has an ASCII lowercase name and the exact bytes following the colon.
// Value includes leading/trailing SP/HTAB and can contain opaque obs-text bytes.
type Header struct{ Name, Value string }

// Message owns its headers and strings independently of the input datagram.
// Headers retain their original order, including repeated unknown fields.
type Message struct {
	Kind      MessageKind
	StartLine string
	Headers   []Header
}

// Values returns all matching raw values in wire order, without Unicode folding.
// The returned slice is independent of Headers. Nil means absent; an empty
// string in a nonempty result is a present empty value, for example EXT:.
func (m Message) Values(name string) []string {
	if !token(name) {
		return nil
	}
	var values []string
	for _, h := range m.Headers {
		if asciiEqual(h.Name, name) {
			values = append(values, h.Value)
		}
	}
	return values
}

// Limits are explicit; zero never means default or unlimited. LineBytes counts
// CRLF for every line, including the start-line and final empty separator line.
// Small positive limits can be valid yet unable to admit any useful message.
type Limits struct{ DatagramBytes, Messages, Headers, LineBytes int }

func DefaultLimits() Limits { return Limits{MaxDatagramBytes, MaxMessages, MaxHeaders, MaxLineBytes} }
func (l Limits) Validate() error {
	if l.DatagramBytes < 1 || l.DatagramBytes > MaxDatagramBytes || l.Messages < 1 || l.Messages > MaxMessages || l.Headers < 1 || l.Headers > MaxHeaders || l.LineBytes < 1 || l.LineBytes > MaxLineBytes || l.LineBytes > l.DatagramBytes {
		return ErrLimits
	}
	return nil
}

// Fixed sentinels never include input bytes, field names, addresses, or URLs.
var (
	ErrLimits           = errors.New("ssdp: invalid limits")
	ErrDatagramSize     = errors.New("ssdp: datagram exceeds limit")
	ErrEmpty            = errors.New("ssdp: empty datagram")
	ErrLineSize         = errors.New("ssdp: line exceeds limit")
	ErrFraming          = errors.New("ssdp: invalid CRLF framing")
	ErrTruncated        = errors.New("ssdp: incomplete message")
	ErrControl          = errors.New("ssdp: prohibited control byte")
	ErrStartLine        = errors.New("ssdp: unsupported start-line")
	ErrHeader           = errors.New("ssdp: invalid header syntax")
	ErrHeaderCount      = errors.New("ssdp: too many headers")
	ErrDuplicateHeader  = errors.New("ssdp: duplicate critical header")
	ErrTransferEncoding = errors.New("ssdp: transfer encoding prohibited")
	ErrContentLength    = errors.New("ssdp: content length must be zero")
	ErrMessageCount     = errors.New("ssdp: too many messages")
	ErrConcatenation    = errors.New("ssdp: only responses may be concatenated")
)

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}
func asciiEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}
func token(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		default:
			return false
		}
	}
	return true
}
