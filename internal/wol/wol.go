// Package wol parses and builds the supported Wake-on-LAN payloads.
// It performs no network operations or transmission authorization.
package wol

import "errors"

const (
	// StandardSize is the size of a standard magic packet in bytes.
	StandardSize = 102
	// ThinQSize is the size of the supported ThinQ variant in bytes.
	ThinQSize = 113
)

// MAC is a comparable six-byte destination address.
type MAC [6]byte

// Format identifies an accepted wire format. The zero value is invalid.
type Format uint8

const (
	Standard Format = iota + 1
	ThinQ
)

// Packet identifies a parsed destination and its wire format.
// Successful parsing does not authorize transmission to the destination.
type Packet struct {
	MAC    MAC
	Format Format
}

var (
	ErrInvalidLength      = errors.New("wol: invalid packet length")
	ErrInvalidPrefix      = errors.New("wol: invalid synchronization prefix")
	ErrInvalidMAC         = errors.New("wol: invalid destination MAC")
	ErrInconsistentMAC    = errors.New("wol: inconsistent destination repetitions")
	ErrInvalidThinQSuffix = errors.New("wol: invalid ThinQ suffix")
)

// Parse accepts only complete standard or ThinQ payloads without modifying data.
// It returns a zero Packet on error. Validation proceeds in this order:
// length, prefix, destination, repetitions, and (for ThinQ) suffix.
// Errors are fixed values and never include input bytes or addresses.
func Parse(data []byte) (Packet, error) {
	var format Format
	switch len(data) {
	case StandardSize:
		format = Standard
	case ThinQSize:
		format = ThinQ
	default:
		return Packet{}, ErrInvalidLength
	}

	for i := 0; i < 6; i++ {
		if data[i] != 0xff {
			return Packet{}, ErrInvalidPrefix
		}
	}

	var mac MAC
	copy(mac[:], data[6:12])
	if !validDestination(mac) {
		return Packet{}, ErrInvalidMAC
	}
	for i := 12; i < StandardSize; i++ {
		if data[i] != mac[(i-6)%len(mac)] {
			return Packet{}, ErrInconsistentMAC
		}
	}

	if format == ThinQ {
		for i := StandardSize; i < StandardSize+6; i++ {
			if data[i] != 0 {
				return Packet{}, ErrInvalidThinQSuffix
			}
		}
		const marker = "THINQ"
		for i := 0; i < len(marker); i++ {
			if data[StandardSize+6+i] != marker[i] {
				return Packet{}, ErrInvalidThinQSuffix
			}
		}
	}

	return Packet{MAC: mac, Format: format}, nil
}

// BuildStandard builds a standard magic packet for a nonzero unicast MAC.
// It returns a zero array and ErrInvalidMAC for invalid destinations.
// The returned array owns its bytes; no shared buffer is used.
func BuildStandard(mac MAC) ([StandardSize]byte, error) {
	var data [StandardSize]byte
	if !validDestination(mac) {
		return data, ErrInvalidMAC
	}
	for i := 0; i < 6; i++ {
		data[i] = 0xff
	}
	for i := 6; i < len(data); i += len(mac) {
		copy(data[i:i+len(mac)], mac[:])
	}
	return data, nil
}

func validDestination(mac MAC) bool {
	// Broadcast is also rejected by the group-address bit check.
	return mac != (MAC{}) && mac[0]&1 == 0
}
