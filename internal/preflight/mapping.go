package preflight

import (
	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/ssdp"
)

// MapSSDPLimits maps exactly four fields. It validates only those parser limits;
// Analyze additionally validates the entire Config. Zero is never a default.
func MapSSDPLimits(l config.Limits) (ssdp.Limits, error) {
	out := ssdp.Limits{DatagramBytes: l.SSDPDatagramBytes, Messages: l.SSDPMessages, Headers: l.SSDPHeaders, LineBytes: l.SSDPLineBytes}
	if out.Validate() == nil {
		return out, nil
	}
	path := "$.limits.ssdp_line_bytes"
	switch {
	case l.SSDPDatagramBytes < 1 || l.SSDPDatagramBytes > ssdp.MaxDatagramBytes:
		path = "$.limits.ssdp_datagram_bytes"
	case l.SSDPMessages < 1 || l.SSDPMessages > ssdp.MaxMessages:
		path = "$.limits.ssdp_messages"
	case l.SSDPHeaders < 1 || l.SSDPHeaders > ssdp.MaxHeaders:
		path = "$.limits.ssdp_headers"
	}
	return ssdp.Limits{}, Error{Mapping, path}
}
func mapProfile(p config.Profile) (ssdp.Profile, error) {
	switch p {
	case config.Strict:
		return ssdp.Strict, nil
	case config.LGThinQ:
		return ssdp.LGThinQ, nil
	default:
		return 0, Error{Mapping, "$.devices"}
	}
}
