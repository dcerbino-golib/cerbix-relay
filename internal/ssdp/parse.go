package ssdp

import (
	"bytes"
	"strings"
)

// ParseDatagram accepts exactly one Search/Notify, or 1..Limits.Messages complete
// Responses. The concatenation format is synthetic, not verified device framing.
// Any error returns nil, never a partial set. No semantic headers are required.
// Precedence: limits, datagram size, empty input, then local errors in wire order.
// At message boundaries concatenability precedes the message count. Each line is
// checked for size/framing/controls before its start-line or header is interpreted.
func ParseDatagram(data []byte, limits Limits) ([]Message, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if len(data) > limits.DatagramBytes {
		return nil, ErrDatagramSize
	}
	if len(data) == 0 {
		return nil, ErrEmpty
	}
	var messages []Message
	pos := 0
	for pos < len(data) {
		if len(messages) > 0 && messages[0].Kind != Response {
			return nil, ErrConcatenation
		}
		if len(messages) >= limits.Messages {
			return nil, ErrMessageCount
		}
		line, next, err := readLine(data, pos, limits.LineBytes)
		if err != nil {
			return nil, err
		}
		pos = next
		var msg Message
		switch string(line) {
		case "M-SEARCH * HTTP/1.1":
			msg.Kind = Search
			msg.StartLine = "M-SEARCH * HTTP/1.1"
		case "NOTIFY * HTTP/1.1":
			msg.Kind = Notify
			msg.StartLine = "NOTIFY * HTTP/1.1"
		case "HTTP/1.1 200 OK":
			msg.Kind = Response
			msg.StartLine = "HTTP/1.1 200 OK"
		default:
			return nil, ErrStartLine
		}
		if len(messages) > 0 && msg.Kind != Response {
			return nil, ErrConcatenation
		}
		var seen uint32
		for {
			line, next, err = readLine(data, pos, limits.LineBytes)
			if err != nil {
				return nil, err
			}
			pos = next
			if len(line) == 0 {
				break
			}
			if len(msg.Headers) >= limits.Headers {
				return nil, ErrHeaderCount
			}
			// Leading whitespace would be obsolete folding; whitespace before
			// the colon is not part of the token grammar and is also rejected.
			colon := bytes.IndexByte(line, ':')
			if colon <= 0 || !token(string(line[:colon])) {
				return nil, ErrHeader
			}
			name := strings.ToLower(string(line[:colon]))
			value := string(line[colon+1:])
			if name == "transfer-encoding" {
				return nil, ErrTransferEncoding
			}
			bit := criticalBit(name)
			if bit != 0 && seen&bit != 0 {
				return nil, ErrDuplicateHeader
			}
			seen |= bit
			if name == "content-length" && strings.Trim(value, " \t") != "0" {
				return nil, ErrContentLength
			}
			msg.Headers = append(msg.Headers, Header{Name: name, Value: value})
		}
		messages = append(messages, msg)
	}
	return messages, nil
}

// readLine scans once, forward only. It never searches for start-line substrings.
// HTAB is the only permitted ASCII control within a line; obs-text is opaque.
func readLine(data []byte, start, max int) ([]byte, int, error) {
	for i := start; i < len(data); i++ {
		if i-start+1 > max {
			return nil, start, ErrLineSize
		}
		c := data[i]
		if c == '\r' {
			if i+1 >= len(data) {
				return nil, start, ErrTruncated
			}
			if data[i+1] != '\n' {
				return nil, start, ErrFraming
			}
			if i-start+2 > max {
				return nil, start, ErrLineSize
			}
			return data[start:i], i + 2, nil
		}
		if c == '\n' {
			return nil, start, ErrFraming
		}
		if c < 0x20 && c != '\t' || c == 0x7f {
			return nil, start, ErrControl
		}
	}
	return nil, start, ErrTruncated
}

// Critical is a project-specific singleton set, not a required-field matrix.
// Unknown extensions remain ordered, repeated opaque headers. Any extension
// consumed by future semantic/policy code must have its multiplicity reviewed.
func criticalBit(name string) uint32 {
	switch name {
	case "host":
		return 1 << 0
	case "man":
		return 1 << 1
	case "mx":
		return 1 << 2
	case "st":
		return 1 << 3
	case "nt":
		return 1 << 4
	case "nts":
		return 1 << 5
	case "usn":
		return 1 << 6
	case "location":
		return 1 << 7
	case "cache-control":
		return 1 << 8
	case "server":
		return 1 << 9
	case "ext":
		return 1 << 10
	case "date":
		return 1 << 11
	case "content-length":
		return 1 << 12
	case "user-agent":
		return 1 << 13
	case "bootid.upnp.org":
		return 1 << 14
	case "configid.upnp.org":
		return 1 << 15
	case "nextbootid.upnp.org":
		return 1 << 16
	case "searchport.upnp.org":
		return 1 << 17
	case "securelocation.upnp.org":
		return 1 << 18
	case "cpfn.upnp.org":
		return 1 << 19
	case "cpuuid.upnp.org":
		return 1 << 20
	default:
		return 0
	}
}
