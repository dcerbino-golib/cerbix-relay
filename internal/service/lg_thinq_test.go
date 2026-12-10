package service

import (
	"bytes"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/dcerbino-golib/cerbix-relay/internal/config"
	"github.com/dcerbino-golib/cerbix-relay/internal/policy"
)

func lgFixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../testdata/ssdp/lg-thinq/" + name + ".ssdp")
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func lgCoordinator(t testing.TB) (config.Config, Coordinator) {
	t.Helper()
	cfg, _, _ := fixture(t, 1, 8, 4, 8)
	cfg.Devices[0].SSDP.Profile = config.LGThinQ
	cfg.Devices[0].SSDP.ST = []string{"urn:lge-com:service:webos-second-screen:1", "urn:schemas-upnp-org:device:MediaRenderer:1"}
	cfg.Devices[0].SSDP.NT = append([]string(nil), cfg.Devices[0].SSDP.ST...)
	cfg.Devices[0].SSDP.NTS = []string{"ssdp:alive"}
	cfg.Devices[0].SSDP.Location.Ports = []uint16{1605, 1747, 1901}
	cfg.Directions.Notify = config.DeviceToClient
	p, err := policy.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCoordinator(p)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, c
}

func TestLGThinQCoordinatorUnicast(t *testing.T) {
	for _, name := range []string{"webos", "renderer"} {
		for _, early := range []bool{false, true} {
			t.Run(name+map[bool]string{true: "/early", false: "/active"}[early], func(t *testing.T) {
				cfg, c := lgCoordinator(t)
				q := lgFixture(t, name+"-search")
				raw := lgFixture(t, name+"-response")
				if _, err := c.AdmitSearch(0, metadata(cfg, len(q), 45000), q); err != nil {
					t.Fatal(err)
				}
				id, err := c.NextSearch(0)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = c.ClaimOnce(0, id); err != nil {
					t.Fatal(err)
				}
				if !early {
					complete(t, c, 0, id, SendOutcome{Kind: Accepted, AttemptKnown: true})
				}
				a, err := c.ObserveResponse(1, queryMeta(cfg, len(raw)), raw)
				if err != nil {
					t.Fatal(err)
				}
				if a.Held != early || a.Queued == early {
					t.Fatal("response lifecycle", a)
				}
				if early {
					complete(t, c, 1, id, SendOutcome{Kind: Accepted, AttemptKnown: true})
					coordDrain(t, c, 1)
				}
				rid, err := c.NextResponse(2, physicalRoom)
				if err != nil {
					t.Fatal(err)
				}
				d, err := c.ClaimOnce(2, rid)
				if err != nil {
					t.Fatal(err)
				}
				ep := d.Endpoint()
				if ep.Destination != metadata(cfg, len(q), 45000).Source || ep.Side != policy.ClientSide || ep.Interface != cfg.Interfaces.Client.Name || ep.SourcePort != 1900 {
					t.Fatal("unicast isolation")
				}
				payload := d.Payload()
				if !strings.Contains(payload, "ext: \r\n") || !strings.HasSuffix(payload, "\r\n\r\n") || !strings.Contains(payload, "server:"+string(bytes.Split(bytes.Split(raw, []byte("Server:"))[1], []byte("\r\n"))[0])) {
					t.Fatal("framing/declaration lost")
				}
				if strings.Contains(payload, "DLNADeviceName") || strings.Contains(payload, "Synthetic%20TV") || strings.Contains(payload, "date:") {
					t.Fatal("opaque egress")
				}
				complete(t, c, 2, rid, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: 2})
				coordDrain(t, c, 2)
			})
		}
	}
}

func TestLGThinQRejectionStages(t *testing.T) {
	cfg, c := lgCoordinator(t)
	raw := lgFixture(t, "webos-response")
	cases := []struct {
		name string
		raw  []byte
		code Code
	}{
		{"no pending", raw, CorrelationDenied},
		{"LF framing", bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), ParseDenied},
		{"server", bytes.ReplaceAll(raw, []byte("WebOS/4.1.0 UPnP/1.0"), []byte("Unknown/1 UPnP/1.0")), SemanticDenied},
		{"port", bytes.ReplaceAll(raw, []byte(":1901/"), []byte(":9999/")), PolicyDenied},
		{"foreign host", bytes.ReplaceAll(raw, []byte("198.51.100.10"), []byte("198.51.100.11")), PolicyDenied},
		{"selector", bytes.ReplaceAll(raw, []byte("webos-second-screen"), []byte("unauthorized-service")), PolicyDenied},
		{"USN relation", bytes.ReplaceAll(raw, []byte("::urn:lge-com:service:webos-second-screen:1"), []byte("::upnp:rootdevice")), SemanticDenied},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			_, err := c.ObserveResponse(0, queryMeta(cfg, len(tt.raw)), tt.raw)
			if err != fail(tt.code) {
				t.Fatalf("want %v got %v", tt.code, err)
			}
		})
	}
	m := queryMeta(cfg, len(raw))
	m.Interface = "wrong"
	if _, err := c.ObserveResponse(0, m, raw); err != fail(MetadataDenied) {
		t.Fatal(err)
	}
	m = queryMeta(cfg, len(raw))
	m.Source = netip.AddrPortFrom(m.Source.Addr().Next(), m.Source.Port())
	if _, err := c.ObserveResponse(0, m, raw); err != fail(PolicyDenied) {
		t.Fatal("unknown device", err)
	}

}

func TestLGThinQNotifyAndConcatenation(t *testing.T) {
	cfg, c := lgCoordinator(t)
	raw := lgFixture(t, "webos-notify")
	id, err := c.Notify(0, notifyMeta(cfg, raw, 0, 1900), raw)
	if err != nil {
		t.Fatal(err)
	}
	d, err := c.ClaimOnce(0, id)
	if err != nil {
		t.Fatal(err)
	}
	if d.Endpoint().Destination.String() != "239.255.255.250:1900" || !strings.Contains(d.Payload(), "server: WebOS/4.0.0 UPnP/1.0\r\n") {
		t.Fatal("notify output")
	}
	complete(t, c, 0, id, SendOutcome{Kind: Accepted, AttemptKnown: true})
	// This concatenation is a synthetic robustness case, not observed framing.
	q := lgFixture(t, "webos-search")
	if _, err = c.AdmitSearch(1, metadata(cfg, len(q), 45000), q); err != nil {
		t.Fatal(err)
	}
	id, err = c.NextSearch(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.ClaimOnce(1, id); err != nil {
		t.Fatal(err)
	}
	complete(t, c, 1, id, SendOutcome{Kind: Accepted, AttemptKnown: true, AttemptAt: 1})
	raw = append(lgFixture(t, "webos-response"), lgFixture(t, "renderer-response")...)
	if _, err = c.ObserveResponse(2, queryMeta(cfg, len(raw)), raw); err != nil {
		t.Fatal(err)
	}
	id, err = c.NextResponse(2, physicalRoom)
	if err != nil {
		t.Fatal(err)
	}
	d, err = c.ClaimOnce(2, id)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(d.Payload(), "HTTP/1.1 200 OK") != 1 || !strings.Contains(d.Payload(), "webos-second-screen") {
		t.Fatal("uncorrelated concatenated response leaked")
	}
}

func TestLGThinQAdmissionRateDiagnostic(t *testing.T) {
	cfg, c := lgCoordinator(t)
	raw := lgFixture(t, "webos-response")
	limited := false
	for i := 0; i < 1000; i++ {
		_, err := c.ObserveResponse(0, queryMeta(cfg, len(raw)), raw)
		if err == fail(RateDenied) {
			limited = true
			break
		}
		if err != fail(CorrelationDenied) {
			t.Fatalf("unexpected gate %v", err)
		}
	}
	if !limited {
		t.Fatal("rate limit not enforced")
	}
}
