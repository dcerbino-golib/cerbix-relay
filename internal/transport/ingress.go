package transport

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
)

// RejectReason is a closed code for an ingress datagram dropped by the
// transport before policy. No payload, address or identifier is included.
type RejectReason uint8

const (
	RejectTruncated        RejectReason = iota + 1 // MSG_TRUNC or larger than the role limit
	RejectControlTruncated                         // MSG_CTRUNC: ancillary data lost
	RejectMissingPktinfo                           // no IP_PKTINFO control message
	RejectMalformedControl                         // malformed, duplicate or unexpected cmsg
	RejectEmpty                                    // zero-length datagram
	RejectInterface                                // kernel ifindex differs from the socket's interface
	RejectDestination                              // header destination differs from the role's address
	RejectSource                                   // not a usable IPv4 unicast source with nonzero port
	RejectLocalOrigin                              // source is an address of this host (anti-loop)
	RejectUnknownOrigin                            // origin could not be determined
)

var rejectNames = [...]string{"", "truncated", "control-truncated", "missing-pktinfo", "malformed-control", "empty", "interface", "destination", "source", "local-origin", "unknown-origin"}

// Rejection is returned for a consumed and dropped datagram. The socket stays usable.
type Rejection struct{ Reason RejectReason }

func (r Rejection) Error() string {
	if int(r.Reason) < len(rejectNames) && r.Reason != 0 {
		return "transport: ingress rejected: " + rejectNames[r.Reason]
	}
	return "transport: ingress rejected"
}

// Linux ABI constants, fixed by the kernel UAPI (independent of GOOS so the
// parser is testable everywhere).
const (
	solIP       = 0 // SOL_IP / IPPROTO_IP
	ipPktinfo   = 8 // IP_PKTINFO
	pktinfoSize = 12
)

// Linux cmsghdr: size_t cmsg_len; int level; int type; aligned to sizeof(long).
var wordSize = int(unsafe.Sizeof(uintptr(0)))

func cmsgAlign(n, word int) int { return (n + word - 1) &^ (word - 1) }

type pktinfo struct {
	ifindex int
	local   netip.Addr // ipi_spec_dst
	dst     netip.Addr // ipi_addr: header destination
}

// parsePktinfo strictly decodes Linux control data. Exactly one IP_PKTINFO
// with exact length is required; any other or duplicate message is malformed.
func parsePktinfo(oob []byte, word int) (pktinfo, RejectReason) {
	hdr := cmsgAlign(word+8, word)
	var p pktinfo
	found := false
	for len(oob) > 0 {
		if len(oob) < hdr {
			return pktinfo{}, RejectMalformedControl
		}
		var l uint64
		if word == 8 {
			l = binary.NativeEndian.Uint64(oob)
		} else {
			l = uint64(binary.NativeEndian.Uint32(oob))
		}
		level := int32(binary.NativeEndian.Uint32(oob[word:]))
		typ := int32(binary.NativeEndian.Uint32(oob[word+4:]))
		if l < uint64(hdr) || l > uint64(len(oob)) {
			return pktinfo{}, RejectMalformedControl
		}
		if level != solIP || typ != ipPktinfo || l != uint64(hdr+pktinfoSize) || found {
			return pktinfo{}, RejectMalformedControl
		}
		d := oob[hdr:l]
		p.ifindex = int(int32(binary.NativeEndian.Uint32(d)))
		p.local = netip.AddrFrom4([4]byte(d[4:8]))
		p.dst = netip.AddrFrom4([4]byte(d[8:12]))
		found = true
		next := cmsgAlign(int(l), word)
		if next >= len(oob) {
			break
		}
		oob = oob[next:]
	}
	if !found {
		return pktinfo{}, RejectMissingPktinfo
	}
	if p.ifindex <= 0 {
		return pktinfo{}, RejectMalformedControl
	}
	return p, 0
}

// encodePktinfo builds one IP_PKTINFO control message for sendmsg: ifindex
// forces the egress interface, spec_dst the source address. ipi_addr is zero.
func encodePktinfo(dst []byte, ifindex int, source netip.Addr, word int) []byte {
	hdr := cmsgAlign(word+8, word)
	total := cmsgAlign(hdr+pktinfoSize, word)
	b := dst[:total]
	clear(b)
	if word == 8 {
		binary.NativeEndian.PutUint64(b, uint64(hdr+pktinfoSize))
	} else {
		binary.NativeEndian.PutUint32(b, uint32(hdr+pktinfoSize))
	}
	binary.NativeEndian.PutUint32(b[word:], solIP)
	binary.NativeEndian.PutUint32(b[word+4:], ipPktinfo)
	binary.NativeEndian.PutUint32(b[hdr:], uint32(int32(ifindex)))
	a := source.As4()
	copy(b[hdr+4:], a[:])
	return b
}

// oobSpace is the receive/send control buffer: room for two pktinfo messages,
// so an unexpected extra message is parsed and rejected rather than silently cut.
var oobSpace = 2 * cmsgAlign(cmsgAlign(wordSize+8, wordSize)+pktinfoSize, wordSize)

// ingressFacts are the raw kernel results of one recvmsg call.
type ingressFacts struct {
	n                 int // full datagram length (recvmsg with MSG_TRUNC)
	truncated, ctrunc bool
	oob               []byte
	from              netip.AddrPort // zero if the source was not AF_INET
}

// metadata validates facts against the socket's configured role and builds
// policy.Metadata exclusively from them. The order checks cheap structural
// facts before the origin probe.
func (s *SocketSpec) metadata(ifindex int, f ingressFacts, word int, origin func(netip.Addr) policy.Origin) (policy.Metadata, error) {
	if f.ctrunc {
		return policy.Metadata{}, Rejection{RejectControlTruncated}
	}
	if f.truncated || f.n > s.RecvLimit || f.n < 0 {
		return policy.Metadata{}, Rejection{RejectTruncated}
	}
	if f.n == 0 {
		return policy.Metadata{}, Rejection{RejectEmpty}
	}
	p, bad := parsePktinfo(f.oob, word)
	if bad != 0 {
		return policy.Metadata{}, Rejection{bad}
	}
	if p.ifindex != ifindex {
		return policy.Metadata{}, Rejection{RejectInterface}
	}
	if p.dst != s.ExpectedDst {
		return policy.Metadata{}, Rejection{RejectDestination}
	}
	src := f.from.Addr()
	if !src.Is4() || src.IsUnspecified() || src.IsMulticast() || src == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || f.from.Port() == 0 {
		return policy.Metadata{}, Rejection{RejectSource}
	}
	switch origin(src) {
	case policy.NonLocal:
	case policy.Local:
		return policy.Metadata{}, Rejection{RejectLocalOrigin}
	default:
		return policy.Metadata{}, Rejection{RejectUnknownOrigin}
	}
	return policy.Metadata{
		Route: s.Route, Role: s.Ingress, Side: s.Side, Interface: s.Interface.Name,
		Source: f.from, Destination: netip.AddrPortFrom(p.dst, s.Bind.Port()),
		DatagramBytes: f.n, Truncation: policy.Complete, Origin: policy.NonLocal,
	}, nil
}
